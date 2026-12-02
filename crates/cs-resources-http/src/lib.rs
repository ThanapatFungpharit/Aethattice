//! Public resource API under `/api/v2` (M2 contract rev 11 §5, §6.2, §6.3, §7.4, §13; slice
//! B4a), wired to the authorization layer of slice B3.
//!
//! Routes (OpenAPI: `docs/contracts/openapi/m2.yaml`):
//!
//! | Route | Permission (§13) |
//! |---|---|
//! | `GET /api/v2/resources/{id}` | `view` |
//! | `POST /api/v2/resources` (create under `parent`) | `create_child` on the parent |
//! | `PATCH /api/v2/resources/{id}` (rename or metadata, `If-Match`) | `edit` |
//! | `POST /api/v2/resources/{id}:move` | `edit` + `move_out` (source parent) + `create_child` (destination) |
//! | `POST /api/v2/resources/{id}:trash` / `:restore` / `:purge` | `delete` (restore to a new parent: + `create_child`) |
//! | `POST /api/v2/resources:batchMove`, `GET /api/v2/operations/{id}` | per item as move; creator or tenant auditors |
//! | `GET /api/v2/resources/{id}/children`, `GET /api/v2/spaces/{id}/trash` | `view` (batch filter) |
//! | `GET /api/v2/spaces` | lookup of `view` on `core.space` |
//! | `POST /api/v2/spaces` (shared space) | `create_shared_space` on `core.tenant` |
//!
//! The `:verb` routes are dispatched inside the `POST /api/v2/resources/{id}` route (the router
//! has no dynamic suffixes); the path parameter accepts a resource ID or a URN
//! `cs:{tenant}:{type}:{id}`.
//!
//! **Every request** authenticates with the M1 access token, then reads `CS-Consistency` (≤ 4
//! tokens, verified, merged by the ADS) and runs every decision through the node's
//! [`AuthzGate`] (revocation freshness, source-head barrier, requirement merge, caches,
//! fail-closed). The router is wrapped by [`cs_api::protected`], so a stale node answers
//! `unavailable` (`revocation_stale`) before any handler runs.
//!
//! **Error selection (§13, D.3-1)**, identical code path for absent, foreign and hidden
//! resources: the `view` decision is always evaluated (also for IDs that cannot exist, against
//! an empty projection row), then: missing / other tenant / `creating` / `purging` / `purged` /
//! no `view` → `not_found` (one fixed problem body); trashed or hidden by a trashed ancestor
//! (except restore and purge) → `resource_trashed`; missing operation permission →
//! `permission_denied`; then the write's own state checks.
//!
//! **Writes** pass the allowing decisions' inputs as the B1 [`ResourceFence`] with the age
//! fence (`authorized_at` = when authorization started). A fence mismatch re-authorizes once; a
//! second mismatch is `unavailable` (rev 6 (1)). Every mutation requires an `Idempotency-Key`
//! (record and effect in one resources transaction where the write is one transaction) and
//! returns a signed consistency context in the `CS-Consistency` header and the body's
//! `consistency_token`; the context merges the requirement the request carried [R11].

// The HTTP layer works in the platform error `cs_common::Error` (App. D) on the cold path, as
// cs-authz does; its size is accepted.
#![allow(clippy::result_large_err)]

mod admin;
mod directory;
mod handlers;
pub mod saga;
mod sharing;
mod view;

pub use handlers::routes;
pub use saga::GuestShareSaga;

use axum::http::{HeaderMap, Method, Uri, header};
use cs_api::ApiError;
use cs_authz::ads::{Consistency, Decision};
use cs_authz::gate::AuthzGate;
use cs_authz::handles::HandleStore;
use cs_authz::principal::Principal;
use cs_authz::requirement::{Epoch, Requirement};
use cs_authz::secrets::HmacKey;
use cs_authz::tokens::{ContextIssuer, ContextSpec, Expect};
use cs_common::error::{Error, ErrorCode};
use cs_common::id::{PrincipalId, ResourceId, TenantId, UserId};
use cs_common::vector::{ConsistencyVector, DomainId, VectorComponent};
use cs_crypto::sig::KeyResolver;
use cs_identity::auth::{AuthService, RequestCtx};
use cs_ops::saga::{OutboxRef, SagaExecutor};
use cs_resources::fence::{FenceEntry, ResourceFence};
use cs_resources::{Resource, ResourceError, ResourceService, ResourceState};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// The consistency header (§6.3).
pub const CONSISTENCY_HEADER: &str = "cs-consistency";

/// Everything the resource routes need.
pub struct ResourcesApi {
    pub auth: Arc<AuthService>,
    pub gate: AuthzGate,
    pub svc: ResourceService,
    pub exec: Arc<SagaExecutor>,
    /// Resolves `vector` snapshot handles carried in `CS-Consistency`.
    pub handles: HandleStore,
    /// Verifies consistency contexts (the `consistency-context` key versions).
    pub resolver: Arc<dyn KeyResolver>,
    /// Signs the consistency contexts this node returns.
    pub issuer: Arc<ContextIssuer>,
    /// `listing-cursor` HMAC keys, newest first (current, previous).
    pub cursor_keys: Vec<HmacKey>,
    /// Audience of contexts (the deployment's API origin).
    pub aud: String,
    /// Cluster ID of the resources domain (vector components of writes, rev 10).
    pub resources_cluster: Uuid,
    /// Policy `idempotency_retention_hours`.
    pub idempotency_retention_hours: i64,
    /// Sharing, links, admin API and directory (slice B4b).
    pub sharing: SharingParts,
    /// Concurrent link-password verifications on this node (§8.3 [R22]).
    pub(crate) argon: Arc<tokio::sync::Semaphore>,
    /// Bulk operations this node is executing (resume on read happens only when absent).
    running: Mutex<HashSet<Uuid>>,
}

/// Argon2id parameters of link passwords (§15: m = 64 MiB, t = 3, p = 1, fixed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkPasswordParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for LinkPasswordParams {
    fn default() -> Self {
        Self {
            m_kib: 64 * 1024,
            t: 3,
            p: 1,
        }
    }
}

/// The slice B4b parts of [`ResourcesApi`].
#[derive(Clone)]
pub struct SharingParts {
    /// Identity administration (users, groups, directory reads).
    pub admin: cs_identity::admin::IdentityAdmin,
    /// Tenant policy storage (identity domain).
    pub policies: cs_identity::tenant_policy::PolicyStore,
    /// Invitation links (identity domain).
    pub invitations: cs_identity::invitations::Invitations,
    /// The M1 notifier (invitations are never returned, stored or logged, [R1]).
    pub notifier: Arc<dyn cs_identity::notify::Notifier>,
    /// `link+jwt` issuer/verifier (KMS key `link-token`).
    pub links: cs_identity::link_token::LinkTokens,
    /// Link-resolve rate limits (Valkey, local limit/N fallback).
    pub link_limiter: Arc<cs_identity::ratelimit::RateLimiter>,
    /// Cluster ID of the identity domain (vector components of identity writes).
    pub identity_cluster: Uuid,
    /// Policy `link_password_verifications_per_node` (1–64, default 4).
    pub argon2_concurrency: usize,
    /// Policy `link_resolve_per_link_per_min` (3–100, default 10).
    pub link_resolve_per_link_per_min: i64,
    /// Policy `link_resolve_per_source_per_min` (10–1000, default 60).
    pub link_resolve_per_source_per_min: i64,
    /// Fixed in production ([`LinkPasswordParams::default`]); tests may lower it.
    pub argon2_params: LinkPasswordParams,
    /// The registered guest-share saga (its in-memory invitation hand-off).
    pub guest_saga: Arc<GuestShareSaga>,
}

impl std::fmt::Debug for SharingParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharingParts").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ResourcesApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourcesApi")
            .field("aud", &self.aud)
            .finish_non_exhaustive()
    }
}

/// Construction parameters of [`ResourcesApi`].
#[allow(missing_debug_implementations)]
pub struct ResourcesApiParts {
    pub auth: Arc<AuthService>,
    pub gate: AuthzGate,
    pub svc: ResourceService,
    pub exec: Arc<SagaExecutor>,
    pub handles: HandleStore,
    pub resolver: Arc<dyn KeyResolver>,
    pub issuer: Arc<ContextIssuer>,
    pub cursor_keys: Vec<HmacKey>,
    pub aud: String,
    pub resources_cluster: Uuid,
    pub idempotency_retention_hours: i64,
    pub sharing: SharingParts,
}

impl ResourcesApi {
    pub fn new(p: ResourcesApiParts) -> Result<Self, Error> {
        if p.cursor_keys.is_empty() {
            return Err(Error::internal(std::io::Error::other(
                "no listing-cursor key loaded",
            )));
        }
        Ok(Self {
            auth: p.auth,
            gate: p.gate,
            svc: p.svc,
            exec: p.exec,
            handles: p.handles,
            resolver: p.resolver,
            issuer: p.issuer,
            cursor_keys: p.cursor_keys,
            aud: p.aud,
            resources_cluster: p.resources_cluster,
            idempotency_retention_hours: p.idempotency_retention_hours,
            argon: Arc::new(tokio::sync::Semaphore::new(
                p.sharing.argon2_concurrency.clamp(1, 64),
            )),
            sharing: p.sharing,
            running: Mutex::new(HashSet::new()),
        })
    }
}

/// The authenticated caller of one request.
#[derive(Debug, Clone)]
pub(crate) struct Caller {
    pub tenant: TenantId,
    /// The authenticated user (`None` for link principals).
    pub user: Option<UserId>,
    pub principal: Principal,
    /// `user:<id>` or `link:<id>`: the `sub` of contexts and cursors.
    pub sub: String,
    /// The acting principal ID (user ID, or link share ID for link principals).
    pub actor_id: Uuid,
    /// Requirements carried in `CS-Consistency` (verified).
    pub carried: Vec<Requirement>,
    /// The access token's `av` epoch floor (M1 rev 17).
    pub av: Option<Epoch>,
    /// The verified access-token claims (user callers; step-up checks).
    pub claims: Option<cs_identity::jws::AccessClaims>,
}

impl Caller {
    pub fn actor(&self) -> Result<PrincipalId, Error> {
        PrincipalId::from_uuid(self.actor_id).map_err(Error::internal)
    }

    pub fn consistency(&self) -> Consistency<'_> {
        Consistency {
            carried: &self.carried,
            av: self.av,
        }
    }

    /// The user, or `permission_denied` for link principals (they never reach user-only
    /// operations, [R6]).
    pub fn require_user(&self) -> Result<UserId, Error> {
        self.user
            .ok_or_else(|| Error::new(ErrorCode::PermissionDenied))
    }
}

/// A resolved path target: the ID to check, and whether it can exist at all in the caller's
/// tenant (foreign or malformed targets are checked like absent ones and then `not_found`).
#[derive(Debug, Clone)]
pub(crate) struct Target {
    pub id: ResourceId,
    pub possible: bool,
    /// The type named by a URN, which must match the resource's.
    pub urn_type: Option<String>,
}

pub(crate) fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The fixed `not_found` problem (byte-identical apart from `request_id` / `instance`, §13).
pub(crate) fn not_found() -> Error {
    Error::new(ErrorCode::NotFound)
}

pub(crate) fn invalid(detail: &str) -> Error {
    Error::new(ErrorCode::InvalidRequest).with_detail(detail.to_owned())
}

/// What authorized one operation: the target row and the allowing decisions.
#[derive(Debug)]
pub(crate) struct Authorized {
    pub resource: Resource,
    pub decisions: Vec<Decision>,
}

/// Outcome of one authorized attempt (re-authorized once on a fence mismatch).
pub(crate) enum Attempt<T> {
    Done(T),
    Fence,
}

impl ResourcesApi {
    /// Authenticate (M1 access token), then verify `CS-Consistency` for this caller.
    pub(crate) async fn caller(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Result<Caller, ApiError> {
        let authorization: Option<String> = match headers.get(header::AUTHORIZATION) {
            Some(v) => Some(
                v.to_str()
                    .map_err(|_| {
                        Error::new(ErrorCode::Unauthenticated).with_detail("Access token required.")
                    })?
                    .to_owned(),
            ),
            None => None,
        };
        let dpops: Vec<String> = headers
            .get_all("dpop")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();
        if dpops.len() > 1 || dpops.len() != headers.get_all("dpop").iter().count() {
            return Err(Error::new(ErrorCode::Unauthenticated)
                .with_detail("Invalid DPoP proof.")
                .into());
        }
        let (m, path) = (method.as_str().to_owned(), uri.path().to_owned());
        let ctx = RequestCtx {
            method: &m,
            path: &path,
            dpop: dpops.first().map(String::as_str),
        };
        let unauth = || Error::new(ErrorCode::Unauthenticated);
        let bearer = authorization
            .as_deref()
            .and_then(|v| v.split_once(' '))
            .map(|(_, t)| t.trim());
        let (tenant, user, principal, actor_id, av, claims) =
            if bearer.is_some_and(cs_identity::link_token::is_link_token) {
                // [R6] link principals: a `link+jwt` token, never an access token.
                let lc = self
                    .auth
                    .authorize_link(&self.sharing.links, authorization.as_deref(), &ctx)
                    .await?;
                let tenant = lc.tenant().ok_or_else(unauth)?;
                let link = lc.link_id().ok_or_else(unauth)?;
                let principal = Principal::Link {
                    link_share_id: link,
                    acting_user: lc.acting_user(),
                };
                (tenant, None, principal, link, None, None)
            } else {
                let claims = self.auth.authorize(authorization.as_deref(), &ctx).await?;
                let tenant = Uuid::parse_str(&claims.tid)
                    .ok()
                    .and_then(|u| TenantId::from_uuid(u).ok())
                    .ok_or_else(unauth)?;
                let user = Uuid::parse_str(&claims.sub)
                    .ok()
                    .and_then(|u| UserId::from_uuid(u).ok())
                    .ok_or_else(unauth)?;
                let av = claims.av.map(Epoch::from_wire);
                (
                    tenant,
                    Some(user),
                    Principal::User(user),
                    user.into_uuid(),
                    av,
                    Some(claims),
                )
            };
        let sub = principal.subject();
        let mut values: Vec<String> = Vec::new();
        for v in headers.get_all(CONSISTENCY_HEADER).iter() {
            match v.to_str() {
                Ok(s) => values.push(s.to_owned()),
                Err(_) => {
                    return Err(cs_authz::tokens::TokenRejection::Malformed
                        .into_consistency_error()
                        .into());
                }
            }
        }
        let carried = if values.is_empty() {
            Vec::new()
        } else {
            let joined = values.join(",");
            self.handles
                .resolve_header(
                    &joined,
                    self.resolver.as_ref(),
                    &Expect {
                        tid: tenant,
                        sub: &sub,
                        aud: &self.aud,
                        now_s: now_s(),
                    },
                )
                .await?
        };
        Ok(Caller {
            tenant,
            user,
            principal,
            sub,
            actor_id,
            carried,
            av,
            claims,
        })
    }

    /// Parse a path `{id}`: a resource ID or a URN of the caller's tenant.
    pub(crate) fn target(&self, c: &Caller, raw: &str) -> Result<Target, Error> {
        let impossible = || -> Result<Target, Error> {
            Ok(Target {
                id: ResourceId::generate().map_err(Error::internal)?,
                possible: false,
                urn_type: None,
            })
        };
        if raw.starts_with("cs:") {
            let Ok(urn) = cs_common::urn::Urn::parse(raw) else {
                return impossible();
            };
            // 15.2-1, L.5-1: a URN of another tenant is `not_found`.
            let id = urn.resource_id().or_else(|| {
                urn.space_id()
                    .and_then(|s| ResourceId::from_uuid(s.into_uuid()).ok())
            });
            return match id {
                Some(id) if urn.tenant() == c.tenant => Ok(Target {
                    id,
                    possible: true,
                    urn_type: Some(urn.resource_type().as_str().to_owned()),
                }),
                Some(id) => Ok(Target {
                    id,
                    possible: false,
                    urn_type: None,
                }),
                None => impossible(),
            };
        }
        match Uuid::parse_str(raw)
            .ok()
            .and_then(|u| ResourceId::from_uuid(u).ok())
        {
            Some(id) => Ok(Target {
                id,
                possible: true,
                urn_type: None,
            }),
            None => impossible(),
        }
    }

    /// One decision through the node gate.
    pub(crate) async fn check(
        &self,
        c: &Caller,
        id: ResourceId,
        permission: &str,
    ) -> Result<Decision, Error> {
        self.gate
            .check(
                c.tenant,
                c.principal,
                id,
                permission,
                c.consistency(),
                &self.aud,
            )
            .await
            .map(|(d, _)| d)
    }

    /// D.3-1 steps 1–2 for `t`: the `view` decision (always evaluated), then existence,
    /// tenant, state and the trashed rule. Returns the row and the `view` decision.
    pub(crate) async fn visible(
        &self,
        c: &Caller,
        t: &Target,
        allow_trashed: bool,
    ) -> Result<(Resource, Decision), Error> {
        let view = self.check(c, t.id, "view").await?;
        let located = if t.possible {
            self.svc.locate(c.tenant, t.id).await.map_err(Error::from)?
        } else {
            None
        };
        let Some((r, hidden)) = located else {
            return Err(not_found());
        };
        if r.state.is_invisible()
            || !view.allow
            || t.urn_type.as_ref().is_some_and(|ty| *ty != r.type_name)
        {
            return Err(not_found());
        }
        if !allow_trashed && (r.state == ResourceState::Trashed || hidden) {
            return Err(Error::new(ErrorCode::ResourceTrashed));
        }
        Ok((r, view))
    }

    /// D.3-1 step 3: an allowing decision for `permission`, else `permission_denied`.
    pub(crate) async fn require(
        &self,
        c: &Caller,
        id: ResourceId,
        permission: &str,
    ) -> Result<Decision, Error> {
        let d = self.check(c, id, permission).await?;
        if d.allow {
            Ok(d)
        } else {
            Err(Error::new(ErrorCode::PermissionDenied))
        }
    }

    /// The single-target pattern: steps 1–3 for `permission` on `t`.
    pub(crate) async fn authorize(
        &self,
        c: &Caller,
        t: &Target,
        permission: &str,
        allow_trashed: bool,
    ) -> Result<Authorized, Error> {
        let (resource, view) = self.visible(c, t, allow_trashed).await?;
        let mut decisions = vec![view];
        if permission != "view" {
            decisions.push(self.require(c, t.id, permission).await?);
        }
        Ok(Authorized {
            resource,
            decisions,
        })
    }

    /// Move (and restore-to-new-parent) authorization: steps 1–2 for the resource and the
    /// destination, then `edit` + `move_out` on the source parent + `create_child` on the
    /// destination (§5.3, §13 "destination-side errors follow the same rule").
    pub(crate) async fn authorize_move(
        &self,
        c: &Caller,
        t: &Target,
        dest: &Target,
        restore: bool,
    ) -> Result<Authorized, Error> {
        let (resource, view) = self.visible(c, t, restore).await?;
        let (_, dview) = self.visible(c, dest, false).await?;
        let mut decisions = vec![view, dview];
        if restore {
            decisions.push(self.require(c, t.id, "delete").await?);
        } else {
            decisions.push(self.require(c, t.id, "edit").await?);
            if let Some(p) = resource.parent_id {
                decisions.push(self.require(c, p, "move_out").await?);
            }
        }
        decisions.push(self.require(c, dest.id, "create_child").await?);
        Ok(Authorized {
            resource,
            decisions,
        })
    }

    /// The resource fence of the allowing decisions (§6.2 write re-validation).
    pub(crate) fn fence(decisions: &[Decision], started: Instant) -> Result<ResourceFence, Error> {
        let mut entries = Vec::new();
        for d in decisions.iter().filter(|d| d.allow) {
            for i in &d.inputs {
                entries.push(FenceEntry {
                    resource_id: i.resource_id,
                    acl_version: i64::try_from(i.acl_version).map_err(Error::internal)?,
                    generation: i64::try_from(i.generation).map_err(Error::internal)?,
                    inherit: i.inherit,
                    state: ResourceState::parse(&i.state).ok_or_else(|| {
                        Error::internal(std::io::Error::other("unknown projected state"))
                    })?,
                });
            }
        }
        Ok(ResourceFence {
            entries,
            authorized_at: Some(started),
        })
    }

    /// The written requirement of committed outbox positions (resources and identity
    /// domains; other domains do not enter authorization vectors).
    pub(crate) fn written(&self, outbox: &[OutboxRef], epoch: Epoch) -> Result<Requirement, Error> {
        let comps = outbox
            .iter()
            .filter(|o| matches!(o.domain, DomainId::Resources | DomainId::Identity))
            .map(|o| VectorComponent {
                cluster_id: if o.domain == DomainId::Identity {
                    self.sharing.identity_cluster
                } else {
                    self.resources_cluster
                },
                domain_id: o.domain.clone(),
                partition: u32::try_from(o.partition).unwrap_or(0),
                position: u64::try_from(o.sequence).unwrap_or(0),
            });
        let v = ConsistencyVector::from_components(comps).map_err(Error::internal)?;
        Ok(Requirement::new(v, epoch))
    }

    /// A signed consistency context: `written` merged with everything the request carried.
    pub(crate) fn context(
        &self,
        c: &Caller,
        written: &Requirement,
        affected: Vec<cs_authz::tokens::Affected>,
    ) -> Result<String, Error> {
        let carried = Requirement::merge_all(&c.carried)
            .map_err(|_| cs_authz::tokens::TokenRejection::Malformed.into_consistency_error())?;
        self.issuer.issue(ContextSpec {
            tid: c.tenant,
            sub: &c.sub,
            aud: &self.aud,
            written,
            carried: &carried,
            affected,
            now_s: now_s(),
            ttl_s: self.gate.ads().policy().consistency_context_ttl_s,
        })
    }

    pub(crate) fn mark_running(&self, op: Uuid) -> bool {
        match self.running.lock() {
            Ok(mut g) => g.insert(op),
            Err(p) => p.into_inner().insert(op),
        }
    }

    pub(crate) fn mark_done(&self, op: Uuid) {
        match self.running.lock() {
            Ok(mut g) => {
                g.remove(&op);
            }
            Err(p) => {
                p.into_inner().remove(&op);
            }
        }
    }
}

/// Fence mismatches and expired decisions re-authorize once (§6.2, rev 6 (1)).
pub(crate) fn fence_error(e: &ResourceError) -> bool {
    matches!(
        e,
        ResourceError::FenceMismatch(_) | ResourceError::FenceExpired
    )
}

/// Max epoch of the decisions (the writer's epoch in its context).
pub(crate) fn epoch_of(decisions: &[Decision]) -> Epoch {
    decisions
        .iter()
        .map(|d| d.epoch)
        .max()
        .unwrap_or(Epoch::ZERO)
}

/// KMS key name of the consistency-context signing key.
pub const CONTEXT_KEY_NAME: &str = "consistency-context";

/// A resolver that accepts only versions of one named key, and only for consistency contexts
/// and snapshot handles (the KMS resolver itself does not bind keys to contexts).
pub struct ContextKeyResolver {
    pub inner: Arc<dyn KeyResolver>,
    pub key_name: String,
}

impl std::fmt::Debug for ContextKeyResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextKeyResolver")
            .field("key_name", &self.key_name)
            .finish_non_exhaustive()
    }
}

impl KeyResolver for ContextKeyResolver {
    fn resolve(
        &self,
        key_id: &cs_crypto::sig::KeyId,
        context: cs_crypto::sig::Context,
    ) -> Result<cs_crypto::VerifyingKey, cs_crypto::sig::SigError> {
        use cs_crypto::sig::Context as C;
        if key_id.name() != self.key_name
            || !matches!(context, C::ConsistencyContext | C::SnapshotHandle)
        {
            return Err(cs_crypto::sig::SigError::UnknownKey);
        }
        self.inner.resolve(key_id, context)
    }
}

/// The `av` claim source (M1 rev 17): the tenant's authorization epoch pair read from the
/// authz domain, outside every identity transaction.
#[derive(Debug, Clone)]
pub struct AuthzEpochSource(pub cs_db::DomainPool);

#[async_trait::async_trait]
impl cs_identity::auth::AuthzEpochs for AuthzEpochSource {
    async fn epoch(&self, tenant: TenantId) -> Result<[u64; 2], Error> {
        cs_authz::ads::current_epoch(&self.0, tenant)
            .await
            .map(|e| e.to_wire())
    }
}

/// One pass of the invited-guest GC (§8.2 [R14]): candidates older than the smallest allowed
/// `guest_invite_gc_days` (1), filtered by their tenant's policy, the resources share index
/// re-checked, then disabled under the identity row lock with a CAS on the version read before
/// the share check. Returns the number of guests disabled.
pub async fn gc_invited_guests(
    invitations: &cs_identity::invitations::Invitations,
    policies: &cs_identity::tenant_policy::PolicyStore,
    svc: &ResourceService,
    limit: i64,
) -> Result<u64, Error> {
    let candidates = invitations
        .gc_candidates(1, limit)
        .await
        .map_err(|e| e.into_inner())?;
    let mut n = 0;
    for c in candidates {
        let days = match policies.get(c.tenant_id).await {
            Ok((p, _)) => i64::from(p.guest_invite_gc_days),
            Err(_) => continue,
        };
        if svc
            .has_live_share(c.tenant_id, c.user_id.into_uuid())
            .await
            .map_err(Error::from)?
        {
            continue;
        }
        if invitations
            .disable_stale_guest(c, days)
            .await
            .map_err(|e| e.into_inner())?
        {
            n += 1;
        }
    }
    Ok(n)
}

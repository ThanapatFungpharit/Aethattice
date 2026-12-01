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

mod handlers;
mod view;

pub use handlers::routes;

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
    /// Bulk operations this node is executing (resume on read happens only when absent).
    running: Mutex<HashSet<Uuid>>,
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
            running: Mutex::new(HashSet::new()),
        })
    }
}

/// The authenticated caller of one request.
#[derive(Debug, Clone)]
pub(crate) struct Caller {
    pub tenant: TenantId,
    pub user: UserId,
    pub principal: Principal,
    /// `user:<id>`: the `sub` of contexts and cursors.
    pub sub: String,
    /// Requirements carried in `CS-Consistency` (verified).
    pub carried: Vec<Requirement>,
}

impl Caller {
    pub fn actor(&self) -> Result<PrincipalId, Error> {
        PrincipalId::from_uuid(self.user.into_uuid()).map_err(Error::internal)
    }

    pub fn consistency(&self) -> Consistency<'_> {
        Consistency {
            carried: &self.carried,
            // The `av` claim arrives with slice B4b.
            av: None,
        }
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
        let claims = self.auth.authorize(authorization.as_deref(), &ctx).await?;
        let unauth = || Error::new(ErrorCode::Unauthenticated);
        let tenant = Uuid::parse_str(&claims.tid)
            .ok()
            .and_then(|u| TenantId::from_uuid(u).ok())
            .ok_or_else(unauth)?;
        let user = Uuid::parse_str(&claims.sub)
            .ok()
            .and_then(|u| UserId::from_uuid(u).ok())
            .ok_or_else(unauth)?;
        let principal = Principal::User(user);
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
            carried,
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

    /// The written requirement of committed outbox positions (resources domain).
    pub(crate) fn written(&self, outbox: &[OutboxRef], epoch: Epoch) -> Result<Requirement, Error> {
        let comps = outbox
            .iter()
            .filter(|o| o.domain == DomainId::Resources)
            .map(|o| VectorComponent {
                cluster_id: self.resources_cluster,
                domain_id: DomainId::Resources,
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

//! Sharing routes (M2 contract §8.1–§8.3, slice B4b): shares, share-to-email with the
//! guest-share saga, resend-invite, inheritance, link shares and link resolve.
//!
//! Authorization follows §13: `view` then `share` on the resource (D.3-1 order), then
//! `role_above_own` (the caller's effective role, ADS), then the write with the resource fence
//! of the allowing decisions (re-authorized once on a fence mismatch). Every mutation needs an
//! `Idempotency-Key` and returns a consistency context.
//!
//! **Secrets:** an invitation link is never in a response, an idempotency record, a saga
//! receipt or a log [R1]. A link token (`ls1.`) is returned once, in the creating response;
//! the idempotency record of that response omits it (a replay answers `token: null`).

use crate::handlers::{
    ctx_of, digest, json_response, parse_body, render, require_key, scope, store,
};
use crate::{
    Attempt, Caller, ResourcesApi, Target, epoch_of, fence_error, invalid, not_found, now_s,
};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::Response;
use axum::routing::{get, post, put};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cs_api::{ApiError, ApiState, IdempotencyKeyHeader};
use cs_authz::requirement::{Epoch, Requirement};
use cs_authz::schema::Role;
use cs_common::error::{Error, ErrorCode, FieldError};
use cs_common::id::{GroupId, ResourceId, TenantId, UserId};
use cs_common::idempotency::IdempotencyKey;
use cs_common::vector::{ConsistencyVector, DomainId, VectorComponent};
use cs_db::idempotency::{IdempotencyRecords, IdempotencyScope, RequestDigest, StoredResponse};
use cs_identity::tenant_policy::{ExternalSharing, TenantPolicy};
use cs_ops::saga::{OutboxRef, SagaState, StartSaga};
use cs_resources::events::{LinkAudience, SubjectKind, TupleSubject};
use cs_resources::service::Idempotent;
use cs_resources::sharing::{
    IdemOf, LinkChange, LinkShare, NewLink, NewShare, ROLE_ABOVE_OWN, Share, ShareChange,
    ShareReceipt, WOULD_LOCK_OUT, coded, role_rank,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// `errors[].code` (§18).
pub const LINK_SHARING_DISABLED: &str = "link_sharing_disabled";
pub const GUEST_RESTRICTED: &str = "guest_restricted";
/// Route templates digested for idempotency.
const R_SHARES: &str = "/api/v2/resources/{id}/shares";
const R_SHARE: &str = "/api/v2/resources/{id}/shares/{share_id}";
const R_INHERIT: &str = "/api/v2/resources/{id}/inheritance";
const R_LINKS: &str = "/api/v2/resources/{id}/links";
const R_LINK: &str = "/api/v2/resources/{id}/links/{link_id}";
/// Link token format prefix (§8.3).
const LINK_PREFIX: &str = "ls1";
/// Deadline of a guest-share saga before the reconciler takes over.
const SAGA_DEADLINE: Duration = Duration::from_secs(30);

pub(crate) fn routes(r: Router<ApiState>) -> Router<ApiState> {
    r.route(R_SHARES, get(list_shares).post(create_share))
        .route(
            R_SHARE,
            axum::routing::patch(update_share)
                .delete(revoke_share)
                .post(share_action),
        )
        .route(R_INHERIT, put(set_inheritance))
        .route(R_LINKS, get(list_links).post(create_link))
        .route(
            R_LINK,
            axum::routing::patch(update_link).delete(revoke_link),
        )
}

pub(crate) fn public_routes() -> Router<ApiState> {
    Router::new().route("/api/v2/links/resolve", post(resolve_link))
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

/// Written requirement from outbox positions (resources and identity components).
pub(crate) fn written_from(
    rc: Uuid,
    ic: Uuid,
    outbox: &[OutboxRef],
    epoch: Epoch,
) -> Result<Requirement, Error> {
    let comps = outbox
        .iter()
        .filter(|o| matches!(o.domain, DomainId::Resources | DomainId::Identity))
        .map(|o| VectorComponent {
            cluster_id: if o.domain == DomainId::Identity {
                ic
            } else {
                rc
            },
            domain_id: o.domain.clone(),
            partition: u32::try_from(o.partition).unwrap_or(0),
            position: u64::try_from(o.sequence).unwrap_or(0),
        });
    let v = ConsistencyVector::from_components(comps).map_err(Error::internal)?;
    Ok(Requirement::new(v, epoch))
}

/// An idempotency spec rendering `T` with `view` and its outbox positions.
pub(crate) fn idem_of<T: 'static>(
    api: &ResourcesApi,
    c: &Caller,
    key: &IdempotencyKey,
    digest: RequestDigest,
    status: StatusCode,
    epoch: Epoch,
    view: fn(&T) -> (Value, Vec<OutboxRef>),
) -> Result<IdemOf<T>, Error> {
    let (rc, ic) = (api.resources_cluster, api.sharing.identity_cluster);
    Ok(IdemOf {
        scope: scope(c, key)?,
        digest,
        retention_hours: api.idempotency_retention_hours,
        render: Arc::new(move |t: &T| {
            let (v, outbox) = view(t);
            let w = written_from(rc, ic, &outbox, epoch).map_err(cs_db::DbError::app)?;
            store(status, &v, &w, None).map_err(cs_db::DbError::app)
        }),
    })
}

/// Re-run `f` once on a fence mismatch (rev 6 (1)); a second mismatch is `unavailable`.
pub(crate) async fn reauth_loop<T, F, Fut>(f: F) -> Result<T, Error>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<Attempt<T>, Error>>,
{
    for _ in 0..2 {
        match f().await? {
            Attempt::Done(t) => return Ok(t),
            Attempt::Fence => {}
        }
    }
    Err(Error::from(cs_resources::ResourceError::FenceExpired))
}

pub(crate) fn attempt_of<T>(
    r: Result<T, cs_resources::ResourceError>,
) -> Result<Attempt<T>, Error> {
    match r {
        Ok(t) => Ok(Attempt::Done(t)),
        Err(e) if fence_error(&e) => Ok(Attempt::Fence),
        Err(e) => Err(Error::from(e)),
    }
}

/// The stored response of an idempotent write (fresh or replay).
pub(crate) fn stored_of<T>(
    r: Idempotent<T>,
    render: impl Fn(&T) -> Result<StoredResponse, Error>,
) -> Result<StoredResponse, Error> {
    match r {
        Idempotent::Fresh(t) => render(&t),
        Idempotent::Replay(s) => Ok(s),
    }
}

/// Claim the idempotency record of a multi-step operation (committed `in_progress`), or return
/// the stored response of a completed earlier request (`outcome_unknown` while in progress).
pub(crate) async fn claim(
    api: &ResourcesApi,
    sc: &IdempotencyScope,
    digest: RequestDigest,
) -> Result<Option<StoredResponse>, Error> {
    let (sc, retention) = (sc.clone(), api.idempotency_retention_hours);
    api.svc
        .pool()
        .transaction(move |tx| {
            let sc = sc.clone();
            Box::pin(async move {
                Ok(
                    match cs_db::idempotency::IdempotencyRecords::begin(tx, &sc, &digest, retention)
                        .await?
                    {
                        cs_db::idempotency::Begin::Replay(r) => Some(r),
                        cs_db::idempotency::Begin::Started => None,
                    },
                )
            })
        })
        .await
        .map_err(Error::from)
}

/// Record a response whose operation has no other effect (a rejected share-to-email) in one
/// resources transaction.
pub(crate) async fn record_after(
    api: &ResourcesApi,
    sc: &IdempotencyScope,
    digest: RequestDigest,
    stored: StoredResponse,
) -> Result<StoredResponse, Error> {
    IdempotencyRecords::execute(
        api.svc.pool(),
        sc,
        digest,
        api.idempotency_retention_hours,
        move |_tx| {
            let s = stored.clone();
            Box::pin(async move { Ok(s) })
        },
    )
    .await
    .map_err(Error::from)
}

/// A fresh UUIDv7 (share, link and token IDs).
fn new_id() -> Result<Uuid, Error> {
    cs_common::id::new_v7().map_err(Error::internal)
}

fn uuid_or_not_found(raw: &str) -> Result<Uuid, Error> {
    Uuid::parse_str(raw).map_err(|_| not_found())
}

fn subject_json(s: &TupleSubject) -> Value {
    json!({ "kind": s.kind.as_str(), "id": s.id.to_string() })
}

pub(crate) fn share_json(s: &Share) -> Value {
    json!({
        "share_id": s.share_id.to_string(),
        "resource_id": s.resource_id.to_string(),
        "role": s.role,
        "subject": subject_json(&s.subject),
        "state": s.state,
        "sharer_id": s.sharer_id.to_string(),
        "message": s.message,
        "expires_at_us": s.expires_at_us,
        "created_at_us": s.created_at_us,
    })
}

fn share_view(r: &ShareReceipt) -> (Value, Vec<OutboxRef>) {
    (share_json(&r.share), r.outbox.clone())
}

fn link_json(l: &LinkShare, token: Option<&str>) -> Value {
    json!({
        "link_share_id": l.link_share_id.to_string(),
        "resource_id": l.resource_id.to_string(),
        "role": l.role,
        "audience": cs_resources::sharing::audience_str(l.audience),
        "password_protected": l.password_hash.is_some(),
        "expires_at_us": l.expires_at_us,
        "state": l.state,
        "version": l.version,
        "created_at_us": l.created_at_us,
        "token": token,
    })
}

fn link_view(r: &cs_resources::sharing::LinkReceipt) -> (Value, Vec<OutboxRef>) {
    (link_json(&r.link, None), r.outbox.clone())
}

/// §8.1 `role_above_own`: `permission_denied` when `role` ranks above the caller's effective
/// role on the resource.
async fn require_role_within_own(
    api: &ResourcesApi,
    c: &Caller,
    id: ResourceId,
    role: &str,
) -> Result<(), Error> {
    let want = role_rank(role).ok_or_else(|| invalid("Unknown role."))?;
    let own = api
        .gate
        .effective_role(c.tenant, c.principal, id, c.consistency(), &api.aud)
        .await?;
    let own_rank = own.map(|r: Role| role_rank(r.wire()).unwrap_or(0));
    match own_rank {
        Some(o) if want <= o => Ok(()),
        _ => Err(coded(
            ErrorCode::PermissionDenied,
            ROLE_ABOVE_OWN,
            "You cannot grant a role above your own.",
        )),
    }
}

fn lower_role(r: &str) -> Result<String, Error> {
    let l = r.to_ascii_lowercase();
    if role_rank(&l).is_some() {
        Ok(l)
    } else {
        Err(
            invalid("role must be Viewer, Commenter, Editor, Manager or Owner.").with_field_error(
                FieldError {
                    pointer: "/role".to_owned(),
                    code: "invalid".to_owned(),
                    detail: "unknown role".to_owned(),
                },
            ),
        )
    }
}

/// Whether the caller is a guest (§8.2 restrictions).
async fn is_guest(api: &ResourcesApi, c: &Caller) -> Result<bool, Error> {
    let Some(u) = c.user else { return Ok(false) };
    Ok(api
        .sharing
        .admin
        .kind_of(c.tenant, u)
        .await
        .map_err(|e| e.into_inner())?
        .is_some_and(|(k, _)| k == "guest"))
}

/// rev 16 (1) M2-F1: a share or tenant-role grant must name a principal of the caller's tenant.
/// An unknown or foreign user or group answers `not_found`, byte-identical to an unknown ID.
/// The identity domain is read in its own transaction, before any resources/authz write
/// (App. C rule C1); a principal deleted after this check is handled by the deletion
/// reconcilers, which remove its tuples.
pub(crate) async fn require_live_principal(
    api: &ResourcesApi,
    c: &Caller,
    s: &TupleSubject,
) -> Result<(), Error> {
    let live = match s.kind {
        SubjectKind::User => match UserId::from_uuid(s.id) {
            Ok(u) => api
                .sharing
                .admin
                .user(c.tenant, u)
                .await
                .map_err(|e| e.into_inner())?
                .is_some(),
            Err(_) => false,
        },
        SubjectKind::Group => match GroupId::from_uuid(s.id) {
            Ok(g) => api
                .sharing
                .admin
                .group(c.tenant, g)
                .await
                .map_err(|e| e.into_inner())?
                .is_some(),
            Err(_) => false,
        },
        _ => false,
    };
    if live { Ok(()) } else { Err(not_found()) }
}

/// rev 16 (6): guests share only with principals they can see by ID (their filtered
/// directory, §10). Anything else is `not_found`, like an unknown ID.
async fn require_visible_to_guest(
    api: &ResourcesApi,
    c: &Caller,
    s: &TupleSubject,
) -> Result<(), Error> {
    if !is_guest(api, c).await? {
        return Ok(());
    }
    let Some((users, groups)) = crate::directory::scope_of(api, c).await? else {
        return Ok(());
    };
    let seen = match s.kind {
        SubjectKind::User => users.contains(&s.id),
        SubjectKind::Group => groups.contains(&s.id),
        _ => false,
    };
    if seen { Ok(()) } else { Err(not_found()) }
}

async fn tenant_policy(api: &ResourcesApi, tenant: TenantId) -> Result<TenantPolicy, Error> {
    Ok(api
        .sharing
        .policies
        .get(tenant)
        .await
        .map_err(|e| e.into_inner())?
        .0)
}

// ---------------------------------------------------------------------------------------------
// Shares
// ---------------------------------------------------------------------------------------------

async fn list_shares(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let t = api.target(&c, &id)?;
    let (r, _) = api.visible(&c, &t, false).await?;
    let can_share = api.check(&c, t.id, "share").await?.allow;
    // Callers with only `view` see their own grant only (§8.1).
    let only = if can_share {
        None
    } else {
        Some(vec![c.actor_id])
    };
    let shares = api
        .svc
        .list_shares(c.tenant, t.id, only, false, 1000)
        .await
        .map_err(Error::from)?;
    let items: Vec<Value> = shares.iter().map(share_json).collect();
    json_response(
        StatusCode::OK,
        &json!({ "items": items, "inherit": r.inherit }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubjectBody {
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateShareBody {
    subject: SubjectBody,
    role: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    expires_at_us: Option<i64>,
}

async fn create_share(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let b: CreateShareBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let dg = digest(&method, R_SHARES, &[("id", &id)], &body)?;
    let t = api.target(&c, &id)?;
    let role = lower_role(&b.role)?;
    let subject = match (&b.subject.user, &b.subject.group, &b.subject.email) {
        (Some(u), None, None) => TupleSubject {
            kind: SubjectKind::User,
            id: Uuid::parse_str(u).map_err(|_| invalid("subject.user must be a user ID."))?,
            relation: String::new(),
        },
        (None, Some(g), None) => TupleSubject {
            kind: SubjectKind::Group,
            id: Uuid::parse_str(g).map_err(|_| invalid("subject.group must be a group ID."))?,
            relation: "member".to_owned(),
        },
        (None, None, Some(e)) => {
            return share_to_email(&api, &c, &key, dg, &t, e, &role, &b).await;
        }
        _ => {
            return Err(
                invalid("Send exactly one of subject.user, subject.group, subject.email.").into(),
            );
        }
    };
    let new = NewShare {
        share_id: new_id()?,
        subject,
        role: role.clone(),
        message: b.message.clone(),
        expires_at_us: b.expires_at_us,
        pending_approval: false,
    };
    // A replay returns the original result even if the principal changed since (D.3).
    if let Some(s) = IdempotencyRecords::peek(api.svc.pool(), &scope(&c, &key)?, dg)
        .await
        .map_err(Error::from)?
    {
        return render(&api, &c, &s);
    }
    let (rc, ic) = (api.resources_cluster, api.sharing.identity_cluster);
    let stored = reauth_loop(|| async {
        let started = Instant::now();
        let a = api.authorize(&c, &t, "share", false).await?;
        require_role_within_own(&api, &c, t.id, &role).await?;
        require_live_principal(&api, &c, &new.subject).await?;
        require_visible_to_guest(&api, &c, &new.subject).await?;
        let fence = ResourcesApi::fence(&a.decisions, started)?;
        let epoch = epoch_of(&a.decisions);
        let spec = idem_of(&api, &c, &key, dg, StatusCode::CREATED, epoch, share_view)?;
        Ok(
            match attempt_of(
                api.svc
                    .create_share(&ctx_of(&c)?, t.id, &new, &fence, Some(&spec))
                    .await,
            )? {
                Attempt::Fence => Attempt::Fence,
                Attempt::Done(r) => Attempt::Done(stored_of(r, |rc_: &ShareReceipt| {
                    let w = written_from(rc, ic, &rc_.outbox, epoch)?;
                    store(StatusCode::CREATED, &share_json(&rc_.share), &w, None)
                })?),
            },
        )
    })
    .await?;
    render(&api, &c, &stored)
}

/// Share to an email address (§8.2 [R14]): one response shape in every case.
#[allow(clippy::too_many_arguments)]
async fn share_to_email(
    api: &ResourcesApi,
    c: &Caller,
    key: &IdempotencyKey,
    dg: RequestDigest,
    t: &Target,
    raw_email: &str,
    role: &str,
    b: &CreateShareBody,
) -> Result<Response, ApiError> {
    let sc = scope(c, key)?;
    // An `in_progress` claim (a guest-share saga whose request did not finish) is taken over
    // below: the saga is idempotent on its key, so this request drives the same operation and
    // resolves the claim once it is terminal (rev 16 (5)).
    if let Some(s) = taken_over(IdempotencyRecords::peek(api.svc.pool(), &sc, dg).await)? {
        return render(api, c, &s);
    }
    let email = cs_identity::invitations::normalize_email(raw_email)?;
    // D.3-1 order first: view, share, role.
    let started = Instant::now();
    let a = api.authorize(c, t, "share", false).await?;
    require_role_within_own(api, c, t.id, role).await?;
    // rev 16 (6): guests have no `read_directory`, so share-to-email by a guest is refused
    // before any address lookup, whatever the address (§8.2, 5.1-1).
    if is_guest(api, c).await? {
        return Err(coded(
            ErrorCode::PermissionDenied,
            GUEST_RESTRICTED,
            "Guests can share only with people they can see.",
        )
        .into());
    }
    let epoch = epoch_of(&a.decisions);
    let existing = api
        .sharing
        .admin
        .user_by_login(c.tenant, &email)
        .await
        .map_err(|e| e.into_inner())?;
    let uniform = |share_id: Uuid, state: &str, invite: &str| {
        json!({
            "share_id": share_id.to_string(),
            "subject": { "email": email },
            "role": role,
            "state": state,
            "invite": invite,
        })
    };
    // An active tenant member: a normal user share.
    if let Some(u) = existing
        .as_ref()
        .filter(|u| u.kind == "member" && u.status == "active")
    {
        let new = NewShare {
            share_id: new_id()?,
            subject: TupleSubject {
                kind: SubjectKind::User,
                id: u.user_id,
                relation: String::new(),
            },
            role: role.to_owned(),
            message: b.message.clone(),
            expires_at_us: b.expires_at_us,
            pending_approval: false,
        };
        let fence = ResourcesApi::fence(&a.decisions, started)?;
        // One resources transaction with its idempotency record (M0 §5.3). "sent": the same
        // answer a non-member gets (no membership oracle, [R14]).
        let (rc, ic) = (api.resources_cluster, api.sharing.identity_cluster);
        let (em, rl) = (email.clone(), role.to_owned());
        let view = move |x: &ShareReceipt| -> Result<StoredResponse, Error> {
            let w = written_from(rc, ic, &x.outbox, epoch)?;
            store(
                StatusCode::CREATED,
                &json!({
                    "share_id": x.share.share_id.to_string(),
                    "subject": { "email": em },
                    "role": rl,
                    "state": "active",
                    "invite": "sent",
                }),
                &w,
                None,
            )
        };
        let view = Arc::new(view);
        let v2 = view.clone();
        let spec = IdemOf {
            scope: sc.clone(),
            digest: dg,
            retention_hours: api.idempotency_retention_hours,
            render: Arc::new(move |x: &ShareReceipt| v2(x).map_err(cs_db::DbError::app)),
        };
        let r = api
            .svc
            .create_share(&ctx_of(c)?, t.id, &new, &fence, Some(&spec))
            .await
            .map_err(Error::from)?;
        let stored = stored_of(r, |x| view(x))?;
        return render(api, c, &stored);
    }
    let policy = tenant_policy(api, c.tenant).await?;
    if policy.external_sharing == ExternalSharing::Disabled || !policy.guest_domain_allowed(&email)
    {
        let stored = store(
            StatusCode::CREATED,
            &uniform(new_id()?, "rejected", "none"),
            &Requirement::default(),
            None,
        )?;
        let stored = record_after(api, &sc, dg, stored).await?;
        return render(api, c, &stored);
    }
    let pending = policy.external_sharing == ExternalSharing::RequiresApproval;
    let fence = ResourcesApi::fence(&a.decisions, started)?;
    fence
        .check_age(api.svc.policy().write_auth_max_age)
        .map_err(Error::from)?;
    let guest_id = match existing {
        Some(u) => UserId::from_uuid(u.user_id).map_err(Error::internal)?,
        None => UserId::generate().map_err(Error::internal)?,
    };
    let input = crate::saga::GuestShareInput {
        resource_id: t.id,
        share_id: new_id()?,
        email: email.clone(),
        guest_user_id: guest_id,
        role: role.to_owned(),
        message: b.message.clone(),
        expires_at_us: b.expires_at_us,
        pending_approval: pending,
        fence: fence.entries.clone(),
        idem: Some(crate::saga::IdemClaim {
            key: key.as_str().to_owned(),
            epoch,
            resources_cluster: api.resources_cluster,
            identity_cluster: api.sharing.identity_cluster,
        }),
    };
    // Multi-step operation: the record is claimed (`in_progress`) before the saga; whichever
    // node brings the saga to a terminal state resolves it (rev 16 (5)). A retry while the
    // saga is not terminal is `outcome_unknown` (M0 rule).
    match claim(api, &sc, dg).await {
        Ok(Some(s)) => return render(api, c, &s),
        Ok(None) => {}
        Err(e) if *e.code() == ErrorCode::OutcomeUnknown.into() => {}
        Err(e) => return Err(e.into()),
    }
    // Saga key: scoped to the caller (the saga table is unique per tenant and key).
    let saga_key = IdempotencyKey::parse(
        &blake3::hash(format!("{}:{}", c.actor_id, key.as_str()).as_bytes()).to_hex(),
    )
    .map_err(Error::internal)?;
    let exec = &api.exec;
    let op = exec
        .start(StartSaga {
            saga_type: crate::saga::SAGA_TYPE.to_owned(),
            tenant_id: c.tenant,
            actor: c.actor()?,
            idempotency_key: saga_key,
            request_digest: dg,
            deadline: SAGA_DEADLINE,
            input: cs_crypto::cbor::to_canonical(&input).map_err(Error::internal)?,
        })
        .await
        .map_err(Error::from)?;
    let state = exec.drive(c.tenant, op).await.map_err(Error::from)?;
    let rec = exec.load(c.tenant, op).await.map_err(Error::from)?;
    if !matches!(state, SagaState::Completed | SagaState::Compensated) {
        return Err(Error::new(ErrorCode::OutcomeUnknown).into());
    }
    // [R1]: the node that minted the link hands it to its notifier after commit (saga.rs).
    // The executor's terminal hook may already have resolved the claim; the first resolution
    // wins and this returns it.
    match crate::saga::resolve_claim(api.svc.pool(), c.tenant, rec.actor, state, &rec.doc).await? {
        Some(stored) => render(api, c, &stored),
        // An operation started before rev 16 carries no claim reference.
        None => match crate::saga::terminal_response(state, &rec.doc)? {
            Some((_, stored)) => render(api, c, &stored),
            None => Err(Error::new(ErrorCode::OutcomeUnknown).into()),
        },
    }
}

/// `peek` with an `in_progress` record treated as absent (taken over by this request).
fn taken_over(
    r: Result<Option<StoredResponse>, cs_db::DbError>,
) -> Result<Option<StoredResponse>, Error> {
    match r {
        Ok(s) => Ok(s),
        Err(e) => {
            let e = Error::from(e);
            if *e.code() == ErrorCode::OutcomeUnknown.into() {
                Ok(None)
            } else {
                Err(e)
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateShareBody {
    #[serde(default)]
    role: Option<String>,
    #[serde(default, deserialize_with = "nullable_i64")]
    expires_at_us: Option<Option<i64>>,
}

fn nullable_i64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
    Option::<i64>::deserialize(d).map(Some)
}

fn nullable_string<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

async fn update_share(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    Path((id, share)): Path<(String, String)>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let b: UpdateShareBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let dg = digest(
        &method,
        R_SHARE,
        &[("id", &id), ("share_id", &share)],
        &body,
    )?;
    let t = api.target(&c, &id)?;
    let role = b.role.as_deref().map(lower_role).transpose()?;
    let change = ShareChange {
        role: role.clone(),
        expires_at_us: b.expires_at_us,
    };
    let (rc, ic) = (api.resources_cluster, api.sharing.identity_cluster);
    let stored = reauth_loop(|| async {
        let started = Instant::now();
        let a = api.authorize(&c, &t, "share", false).await?;
        let sid = uuid_or_not_found(&share)?;
        if let Some(r) = &role {
            require_role_within_own(&api, &c, t.id, r).await?;
        }
        let fence = ResourcesApi::fence(&a.decisions, started)?;
        let epoch = epoch_of(&a.decisions);
        let spec = idem_of(&api, &c, &key, dg, StatusCode::OK, epoch, share_view)?;
        Ok(
            match attempt_of(
                api.svc
                    .update_share(&ctx_of(&c)?, t.id, sid, &change, &fence, Some(&spec))
                    .await,
            )? {
                Attempt::Fence => Attempt::Fence,
                Attempt::Done(r) => Attempt::Done(stored_of(r, |x: &ShareReceipt| {
                    let w = written_from(rc, ic, &x.outbox, epoch)?;
                    store(StatusCode::OK, &share_json(&x.share), &w, None)
                })?),
            },
        )
    })
    .await?;
    render(&api, &c, &stored)
}

async fn revoke_share(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    Path((id, share)): Path<(String, String)>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let dg = digest(
        &method,
        R_SHARE,
        &[("id", &id), ("share_id", &share)],
        &body,
    )?;
    let t = api.target(&c, &id)?;
    let (rc, ic) = (api.resources_cluster, api.sharing.identity_cluster);
    let stored = reauth_loop(|| async {
        let started = Instant::now();
        let a = api.authorize(&c, &t, "share", false).await?;
        let sid = uuid_or_not_found(&share)?;
        let fence = ResourcesApi::fence(&a.decisions, started)?;
        let epoch = epoch_of(&a.decisions);
        let spec = idem_of(&api, &c, &key, dg, StatusCode::OK, epoch, share_view)?;
        Ok(
            match attempt_of(
                api.svc
                    .revoke_share(&ctx_of(&c)?, t.id, sid, &fence, Some(&spec))
                    .await,
            )? {
                Attempt::Fence => Attempt::Fence,
                Attempt::Done(r) => Attempt::Done(stored_of(r, |x: &ShareReceipt| {
                    let w = written_from(rc, ic, &x.outbox, epoch)?;
                    store(StatusCode::OK, &share_json(&x.share), &w, None)
                })?),
            },
        )
    })
    .await?;
    render(&api, &c, &stored)
}

/// `POST …/shares/{share_id}:resend-invite` (§8.2): a new invitation (the previous one is
/// invalidated), sent through the notifier; the response never contains it.
async fn share_action(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    Path((id, raw)): Path<(String, String)>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let Some((share, "resend-invite")) = raw.rsplit_once(':') else {
        return Err(not_found().into());
    };
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let dg = digest(
        &method,
        &format!("{R_SHARE}:resend-invite"),
        &[("id", &id), ("share_id", share)],
        &body,
    )?;
    let t = api.target(&c, &id)?;
    let a = api.authorize(&c, &t, "share", false).await?;
    let sid = uuid_or_not_found(share)?;
    let s = api
        .svc
        .list_shares(c.tenant, t.id, None, false, 1000)
        .await
        .map_err(Error::from)?
        .into_iter()
        .find(|s| s.share_id == sid)
        .ok_or_else(not_found)?;
    if s.subject.kind != SubjectKind::User || s.state != "active" {
        return Err(Error::new(ErrorCode::Conflict)
            .with_detail("This share has no pending invitation.")
            .into());
    }
    let user = UserId::from_uuid(s.subject.id).map_err(Error::internal)?;
    // One identity transaction with its idempotency record (M0 §5.3, TL rev 14); the new link
    // is sent after commit and is never in the record or the response [R1].
    let (tenant, lifetime) = (c.tenant, api.sharing.invitations.lifetime_secs());
    type Out = (
        Uuid,
        cs_identity::token::IssuedToken,
        String,
        cs_db::outbox::OutboxPosition,
    );
    fn view(o: &Out) -> (Value, Vec<OutboxRef>) {
        (
            json!({ "share_id": o.0.to_string(), "invite": "sent" }),
            crate::admin::pos_ref(&o.3),
        )
    }
    let (stored, fresh) = crate::admin::identity_write(
        &api,
        &c,
        &key,
        dg,
        StatusCode::ACCEPTED,
        epoch_of(&a.decisions),
        move |tx| {
            Box::pin(async move {
                match cs_identity::invitations::mint_in_tx(
                    tx,
                    tenant,
                    user,
                    cs_identity::invitations::PURPOSE_GUEST,
                    lifetime,
                    "resend_invite",
                )
                .await?
                {
                    Some((t, login, pos)) => Ok((sid, t, login, pos)),
                    None => Err(cs_db::DbError::app(
                        Error::new(ErrorCode::Conflict)
                            .with_detail("The invitation was already accepted."),
                    )),
                }
            })
        },
        view,
    )
    .await?;
    if let Some((_, t, login, _)) = fresh {
        cs_identity::invitations::send(api.sharing.notifier.as_ref(), &login, &t.token).await;
    }
    render(&api, &c, &stored)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InheritBody {
    inherit: bool,
}

/// `PUT …/inheritance` (§8.1): needs `share`, and that the caller keeps `share` after the
/// change (`conflict`, `would_lock_out`).
async fn set_inheritance(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let b: InheritBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let dg = digest(&method, R_INHERIT, &[("id", &id)], &body)?;
    let t = api.target(&c, &id)?;
    let (rc, ic) = (api.resources_cluster, api.sharing.identity_cluster);
    fn view(r: &cs_resources::MutationReceipt) -> (Value, Vec<OutboxRef>) {
        (crate::view::resource_json(&r.resource), r.outbox.clone())
    }
    let stored = reauth_loop(|| async {
        let started = Instant::now();
        let a = api.authorize(&c, &t, "share", false).await?;
        if !b.inherit {
            api.gate.ensure_fresh()?;
            let after = api
                .gate
                .ads()
                .check_without_inheritance(
                    c.tenant,
                    c.principal,
                    t.id,
                    "share",
                    c.consistency(),
                    &api.aud,
                )
                .await?;
            if !after.allow {
                return Err(coded(
                    ErrorCode::Conflict,
                    WOULD_LOCK_OUT,
                    "Breaking inheritance would remove your own permission to share.",
                ));
            }
        }
        let fence = ResourcesApi::fence(&a.decisions, started)?;
        let epoch = epoch_of(&a.decisions);
        let spec = idem_of(&api, &c, &key, dg, StatusCode::OK, epoch, view)?;
        Ok(
            match attempt_of(
                api.svc
                    .set_inheritance(&ctx_of(&c)?, t.id, b.inherit, &fence, Some(&spec))
                    .await,
            )? {
                Attempt::Fence => Attempt::Fence,
                Attempt::Done(r) => Attempt::Done(stored_of(r, |x| {
                    let w = written_from(rc, ic, &x.outbox, epoch)?;
                    store(
                        StatusCode::OK,
                        &crate::view::resource_json(&x.resource),
                        &w,
                        None,
                    )
                })?),
            },
        )
    })
    .await?;
    render(&api, &c, &stored)
}

// ---------------------------------------------------------------------------------------------
// Link shares (§8.3)
// ---------------------------------------------------------------------------------------------

fn argon(p: crate::LinkPasswordParams) -> Result<argon2::Argon2<'static>, Error> {
    let params = argon2::Params::new(p.m_kib, p.t, p.p, None).map_err(Error::internal)?;
    Ok(argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params,
    ))
}

async fn hash_password(api: &ResourcesApi, pw: String) -> Result<String, Error> {
    let n = pw.chars().count();
    if !(8..=256).contains(&n) {
        return Err(
            invalid("password must be 8 to 256 characters.").with_field_error(FieldError {
                pointer: "/password".to_owned(),
                code: "invalid".to_owned(),
                detail: "8 to 256 characters".to_owned(),
            }),
        );
    }
    let params = api.sharing.argon2_params;
    let salt = cs_crypto::rand::bytes::<16>().map_err(Error::internal)?;
    tokio::task::spawn_blocking(move || -> Result<String, Error> {
        use argon2::password_hash::{PasswordHasher, SaltString};
        let salt = SaltString::encode_b64(&salt).map_err(Error::internal)?;
        Ok(argon(params)?
            .hash_password(pw.as_bytes(), &salt)
            .map_err(Error::internal)?
            .to_string())
    })
    .await
    .map_err(Error::internal)?
}

fn new_link_token(tenant: TenantId) -> Result<(String, [u8; 32]), Error> {
    let random: [u8; 16] = cs_crypto::rand::bytes().map_err(Error::internal)?;
    let token = format!(
        "{LINK_PREFIX}.{}.{}",
        URL_SAFE_NO_PAD.encode(tenant.as_bytes()),
        URL_SAFE_NO_PAD.encode(random)
    );
    Ok((token.clone(), token_hash(&token)))
}

fn token_hash(token: &str) -> [u8; 32] {
    let mut h = [0u8; 32];
    h.copy_from_slice(&Sha256::digest(token.as_bytes()));
    h
}

/// Parse `ls1.<tenant>.<random>` strictly; the tenant segment is a partition selector only.
fn parse_link_token(token: &str) -> Option<(TenantId, [u8; 32])> {
    let mut it = token.split('.');
    let (Some(p), Some(t), Some(r), None) = (it.next(), it.next(), it.next(), it.next()) else {
        return None;
    };
    if p != LINK_PREFIX || t.len() != 22 || r.len() != 22 {
        return None;
    }
    let tb = URL_SAFE_NO_PAD.decode(t).ok()?;
    let rb = URL_SAFE_NO_PAD.decode(r).ok()?;
    if rb.len() != 16 || URL_SAFE_NO_PAD.encode(&tb) != t || URL_SAFE_NO_PAD.encode(&rb) != r {
        return None;
    }
    let tenant = TenantId::from_slice(&tb).ok()?;
    Some((tenant, token_hash(token)))
}

fn audience_of(s: &str) -> Result<LinkAudience, Error> {
    match s {
        "tenant" => Ok(LinkAudience::Tenant),
        "anyone" => Ok(LinkAudience::Anyone),
        _ => Err(invalid("audience must be tenant or anyone.")),
    }
}

/// Link creation and audience changes need the tenant policy and a member caller.
async fn require_link_policy(
    api: &ResourcesApi,
    c: &Caller,
    audience: LinkAudience,
) -> Result<(), Error> {
    if is_guest(api, c).await? {
        return Err(coded(
            ErrorCode::PermissionDenied,
            LINK_SHARING_DISABLED,
            "Guests cannot create link shares.",
        ));
    }
    let p = tenant_policy(api, c.tenant).await?;
    if !p
        .link_sharing
        .permits(cs_resources::sharing::audience_str(audience))
    {
        return Err(coded(
            ErrorCode::PermissionDenied,
            LINK_SHARING_DISABLED,
            "The tenant policy does not allow links with this audience.",
        ));
    }
    Ok(())
}

async fn list_links(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let t = api.target(&c, &id)?;
    api.authorize(&c, &t, "share", false).await?;
    let links = api
        .svc
        .list_links(c.tenant, t.id, false, 1000)
        .await
        .map_err(Error::from)?;
    let items: Vec<Value> = links.iter().map(|l| link_json(l, None)).collect();
    json_response(StatusCode::OK, &json!({ "items": items }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateLinkBody {
    role: String,
    #[serde(default)]
    audience: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    expires_at_us: Option<i64>,
}

async fn create_link(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let b: CreateLinkBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let dg = digest(&method, R_LINKS, &[("id", &id)], &body)?;
    let t = api.target(&c, &id)?;
    let role = lower_role(&b.role)?;
    if !matches!(role.as_str(), "viewer" | "commenter" | "editor") {
        return Err(invalid("A link role is Viewer, Commenter or Editor.").into());
    }
    let audience = audience_of(b.audience.as_deref().unwrap_or("tenant"))?;
    let password_hash = match b.password.clone() {
        Some(p) => Some(hash_password(&api, p).await?),
        None => None,
    };
    let (token, hash) = new_link_token(c.tenant)?;
    let new = NewLink {
        link_share_id: new_id()?,
        token_hash: hash,
        role: role.clone(),
        audience,
        password_hash,
        expires_at_us: b.expires_at_us,
    };
    let (rc, ic) = (api.resources_cluster, api.sharing.identity_cluster);
    let fresh_token = std::sync::Mutex::new(None::<String>);
    let stored = reauth_loop(|| async {
        let started = Instant::now();
        let a = api.authorize(&c, &t, "share", false).await?;
        require_role_within_own(&api, &c, t.id, &role).await?;
        require_link_policy(&api, &c, audience).await?;
        let fence = ResourcesApi::fence(&a.decisions, started)?;
        let epoch = epoch_of(&a.decisions);
        // The stored response omits the token (replays answer `token: null`).
        let spec = idem_of(&api, &c, &key, dg, StatusCode::CREATED, epoch, link_view)?;
        Ok(
            match attempt_of(
                api.svc
                    .create_link(&ctx_of(&c)?, t.id, &new, &fence, Some(&spec))
                    .await,
            )? {
                Attempt::Fence => Attempt::Fence,
                Attempt::Done(Idempotent::Replay(s)) => Attempt::Done(s),
                Attempt::Done(Idempotent::Fresh(x)) => {
                    if let Ok(mut g) = fresh_token.lock() {
                        *g = Some(token.clone());
                    }
                    let w = written_from(rc, ic, &x.outbox, epoch)?;
                    Attempt::Done(store(
                        StatusCode::CREATED,
                        &link_json(&x.link, None),
                        &w,
                        None,
                    )?)
                }
            },
        )
    })
    .await?;
    let mut r = render(&api, &c, &stored)?;
    let tok = fresh_token.lock().ok().and_then(|g| g.clone());
    if let Some(tok) = tok {
        // Insert the token into the body of this one response only.
        let (parts, body) = r.into_parts();
        let bytes = axum::body::to_bytes(body, 1 << 20)
            .await
            .map_err(Error::internal)?;
        let mut v: Value = serde_json::from_slice(&bytes).map_err(Error::internal)?;
        v["token"] = Value::String(tok);
        let out = serde_json::to_vec(&v).map_err(Error::internal)?;
        let mut resp = Response::from_parts(parts, axum::body::Body::from(out));
        resp.headers_mut().remove(header::CONTENT_LENGTH);
        r = resp;
    }
    Ok(r)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateLinkBody {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    audience: Option<String>,
    #[serde(default, deserialize_with = "nullable_string")]
    password: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable_i64")]
    expires_at_us: Option<Option<i64>>,
}

async fn update_link(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    Path((id, link)): Path<(String, String)>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let b: UpdateLinkBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let dg = digest(&method, R_LINK, &[("id", &id), ("link_id", &link)], &body)?;
    let t = api.target(&c, &id)?;
    let role = b.role.as_deref().map(lower_role).transpose()?;
    if role
        .as_deref()
        .is_some_and(|r| !matches!(r, "viewer" | "commenter" | "editor"))
    {
        return Err(invalid("A link role is Viewer, Commenter or Editor.").into());
    }
    let audience = b.audience.as_deref().map(audience_of).transpose()?;
    let password_hash = match b.password.clone() {
        Some(Some(p)) => Some(Some(hash_password(&api, p).await?)),
        Some(None) => Some(None),
        None => None,
    };
    let change = LinkChange {
        role: role.clone(),
        audience,
        password_hash,
        expires_at_us: b.expires_at_us,
    };
    let (rc, ic) = (api.resources_cluster, api.sharing.identity_cluster);
    let stored = reauth_loop(|| async {
        let started = Instant::now();
        let a = api.authorize(&c, &t, "share", false).await?;
        let lid = uuid_or_not_found(&link)?;
        if let Some(r) = &role {
            require_role_within_own(&api, &c, t.id, r).await?;
        }
        if let Some(aud) = audience {
            require_link_policy(&api, &c, aud).await?;
        }
        let fence = ResourcesApi::fence(&a.decisions, started)?;
        let epoch = epoch_of(&a.decisions);
        let spec = idem_of(&api, &c, &key, dg, StatusCode::OK, epoch, link_view)?;
        Ok(
            match attempt_of(
                api.svc
                    .update_link(&ctx_of(&c)?, t.id, lid, &change, &fence, Some(&spec))
                    .await,
            )? {
                Attempt::Fence => Attempt::Fence,
                Attempt::Done(r) => Attempt::Done(stored_of(r, |x| {
                    let w = written_from(rc, ic, &x.outbox, epoch)?;
                    store(StatusCode::OK, &link_json(&x.link, None), &w, None)
                })?),
            },
        )
    })
    .await?;
    render(&api, &c, &stored)
}

async fn revoke_link(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    Path((id, link)): Path<(String, String)>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let dg = digest(&method, R_LINK, &[("id", &id), ("link_id", &link)], &body)?;
    let t = api.target(&c, &id)?;
    let (rc, ic) = (api.resources_cluster, api.sharing.identity_cluster);
    let stored = reauth_loop(|| async {
        let started = Instant::now();
        let a = api.authorize(&c, &t, "share", false).await?;
        let lid = uuid_or_not_found(&link)?;
        let fence = ResourcesApi::fence(&a.decisions, started)?;
        let epoch = epoch_of(&a.decisions);
        let spec = idem_of(&api, &c, &key, dg, StatusCode::OK, epoch, link_view)?;
        Ok(
            match attempt_of(
                api.svc
                    .revoke_link(&ctx_of(&c)?, t.id, lid, &fence, Some(&spec))
                    .await,
            )? {
                Attempt::Fence => Attempt::Fence,
                Attempt::Done(r) => Attempt::Done(stored_of(r, |x| {
                    let w = written_from(rc, ic, &x.outbox, epoch)?;
                    store(StatusCode::OK, &link_json(&x.link, None), &w, None)
                })?),
            },
        )
    })
    .await?;
    render(&api, &c, &stored)
}

// ---------------------------------------------------------------------------------------------
// Link resolve (§8.3)
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveBody {
    token: String,
    #[serde(default)]
    password: Option<String>,
}

/// A fixed Argon2id hash (same parameters) verified when the link is unknown or has no
/// password, so every resolve runs exactly one verification (equal timing).
static DUMMY_HASH: tokio::sync::OnceCell<String> = tokio::sync::OnceCell::const_new();

async fn verify_password(
    api: &ResourcesApi,
    stored: Option<String>,
    supplied: String,
) -> Result<bool, Error> {
    let params = api.sharing.argon2_params;
    let dummy = DUMMY_HASH
        .get_or_try_init(|| async {
            let salt = [7u8; 16];
            tokio::task::spawn_blocking(move || -> Result<String, Error> {
                use argon2::password_hash::{PasswordHasher, SaltString};
                let salt = SaltString::encode_b64(&salt).map_err(Error::internal)?;
                Ok(argon(params)?
                    .hash_password(b"cs-link-dummy-password", &salt)
                    .map_err(Error::internal)?
                    .to_string())
            })
            .await
            .map_err(Error::internal)?
        })
        .await?
        .clone();
    let real = stored.is_some();
    let phc = stored.unwrap_or(dummy);
    let ok = tokio::task::spawn_blocking(move || {
        use argon2::password_hash::{PasswordHash, PasswordVerifier};
        PasswordHash::new(&phc).is_ok_and(|h| {
            argon(params).is_ok_and(|a| a.verify_password(supplied.as_bytes(), &h).is_ok())
        })
    })
    .await
    .map_err(Error::internal)?;
    Ok(real && ok)
}

/// `POST /api/v2/links/resolve {token, password?}` → a link access token. Unknown, revoked,
/// expired, suspended and wrong-password links all answer the same `not_found`, each after
/// exactly one Argon2id verification; per-link and per-source rate limits and the per-node
/// Argon2 cap answer `rate_limited`.
async fn resolve_link(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    source: cs_identity::http::Source,
    body: Bytes,
) -> Result<Response, ApiError> {
    let b: ResolveBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let parsed = parse_link_token(&b.token);
    let source = source.0;
    // The tenant policy decides link suspension (§6.5); the rate limits are deployment
    // policies (§15).
    let policy = match parsed {
        Some((t, _)) => api
            .sharing
            .policies
            .get(t)
            .await
            .map(|p| p.0)
            .unwrap_or_default(),
        None => TenantPolicy::default(),
    };
    let tok_digest = parsed
        .map(|(_, h)| h)
        .unwrap_or_else(|| token_hash(&b.token));
    use cs_identity::ratelimit::{Dimension, Key};
    api.sharing
        .link_limiter
        .check_limits(&[
            (
                Key::new(Dimension::Account, "link_resolve", &[&tok_digest]),
                api.sharing.link_resolve_per_link_per_min,
            ),
            (
                Key::new(Dimension::Source, "link_resolve", &[source.as_bytes()]),
                api.sharing.link_resolve_per_source_per_min,
            ),
        ])
        .await
        .map_err(|e| e.into_inner())?;
    let Ok(_permit) = api.argon.clone().try_acquire_owned() else {
        return Err(Error::new(ErrorCode::RateLimited)
            .with_detail("Too many link verifications in progress. Try again later.")
            .with_retry_after_ms(1000)
            .into());
    };
    let link = match parsed {
        Some((tenant, hash)) => api
            .svc
            .link_by_token(tenant, hash)
            .await
            .map_err(Error::from)?
            .map(|l| (tenant, l)),
        None => None,
    };
    let pw_ok = verify_password(
        &api,
        link.as_ref().and_then(|(_, l)| l.password_hash.clone()),
        b.password.clone().unwrap_or_default(),
    )
    .await?;
    let Some((tenant, link)) = link else {
        return Err(not_found().into());
    };
    let usable = link.state == "active"
        && !link.expired_now
        && policy
            .link_sharing
            .permits(cs_resources::sharing::audience_str(link.audience))
        && (link.password_hash.is_none() || pw_ok);
    if !usable {
        return Err(not_found().into());
    }
    // Tenant audience: a valid user access token of the same tenant (else the same not_found).
    let (m, path) = (method.as_str().to_owned(), uri.path().to_owned());
    let dpop = headers
        .get("dpop")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let ctx = cs_identity::auth::RequestCtx {
        method: &m,
        path: &path,
        dpop: dpop.as_deref(),
    };
    let authz = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let (act, sid, sgen, cnf) = match link.audience {
        LinkAudience::Tenant => {
            let Some(a) = authz.as_deref() else {
                return Err(not_found().into());
            };
            let Ok(claims) = api.auth.authorize(Some(a), &ctx).await else {
                return Err(not_found().into());
            };
            if claims.tid != tenant.to_string() {
                return Err(not_found().into());
            }
            (
                Some(format!("user:{}", claims.sub)),
                Some(claims.sid.clone()),
                Some(claims.sgen),
                claims.cnf.clone(),
            )
        }
        LinkAudience::Anyone => {
            let jkt = api
                .auth
                .proof_jkt(tenant, &ctx)
                .await
                .map_err(|e| e.into_inner())?;
            (
                None,
                None,
                None,
                jkt.map(|jkt| cs_identity::jws::Confirmation { jkt }),
            )
        }
    };
    let now = i64::try_from(now_s()).unwrap_or(0);
    let mut exp = now + cs_identity::link_token::MAX_TTL_SECS;
    if let Some(e) = link.expires_at_us {
        exp = exp.min(e / 1_000_000);
    }
    let claims = cs_identity::link_token::LinkClaims {
        iss: String::new(),
        aud: String::new(),
        tid: tenant.to_string(),
        sub: format!("link:{}", link.link_share_id),
        lnk: link.link_share_id.to_string(),
        scp: format!("resource:{}", link.resource_id),
        iat: now,
        exp,
        jti: new_id()?.simple().to_string(),
        cnf,
        act,
        sid,
        sgen,
    };
    let tok = api
        .sharing
        .links
        .sign(claims)
        .await
        .map_err(|e| e.into_inner())?;
    json_response(
        StatusCode::OK,
        &json!({
            "link_token": tok,
            "token_type": "Bearer",
            "expires_in": exp - now,
            "resource_id": link.resource_id.to_string(),
            "role": link.role,
        }),
    )
}

//! The HTTP admin API under `/api/v2/admin/…` (M2 contract §12, slice B4b).
//!
//! Every call is authorized by the ADS on the tenant's `core.tenant` resource (`administer`;
//! `audit` for the reads marked so). Every write additionally requires step-up (M1 §2.3,
//! `step_up_required`) and an `Idempotency-Key`. Admin routes are not existence-hidden
//! resources: a caller without the permission gets `permission_denied`.
//!
//! Identity-domain writes (users, groups, policies) are one identity transaction each, with
//! their idempotency record in the identity domain's own `idempotency_records`, claimed and
//! completed in that same transaction (M0 §5.3, TL ruling rev 14): a replay returns the stored
//! result and the effect never runs twice. Tenant roles, ownership transfers and approvals are
//! resources writes with the record in their resources transaction.

use crate::handlers::{
    ctx_of, digest, json_response, parse_body, render, require_key, scope, store,
};
use crate::sharing::{attempt_of, idem_of, reauth_loop, share_json, stored_of, written_from};
use crate::{Attempt, Caller, ResourcesApi, invalid, not_found};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use axum::routing::get;
use cs_api::{ApiError, ApiState, IdempotencyKeyHeader};
use cs_authz::ads::Decision;
use cs_authz::requirement::Epoch;
use cs_common::error::{Error, ErrorCode};
use cs_common::id::{GroupId, ResourceId, UserId};
use cs_common::idempotency::IdempotencyKey;
use cs_db::idempotency::{IdempotencyRecords, RequestDigest, StoredResponse};
use cs_db::outbox::OutboxPosition;
use cs_db::{DbError, DomainTx, TxFuture};
use cs_identity::admin::Member;
use cs_identity::manage::{DirectoryQuery, ProfilePatch, UserView};
use cs_identity::tenant_policy::PolicyPatch;
use cs_ops::saga::OutboxRef;
use cs_resources::events::{SubjectKind, TupleSubject};
use cs_resources::sharing::ShareReceipt;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use uuid::Uuid;

pub(crate) fn routes(r: Router<ApiState>) -> Router<ApiState> {
    use axum::routing::{delete, post};
    r.route("/api/v2/admin/users", get(list_users).post(invite_user))
        .route(
            "/api/v2/admin/users/{id}",
            get(get_user).patch(update_user).post(user_action),
        )
        .route("/api/v2/admin/groups", get(list_groups).post(create_group))
        .route(
            "/api/v2/admin/groups/{id}",
            axum::routing::patch(rename_group).delete(delete_group),
        )
        .route("/api/v2/admin/groups/{id}/members", post(add_member))
        .route(
            "/api/v2/admin/groups/{id}/members/{member}",
            delete(remove_member),
        )
        .route("/api/v2/admin/roles", get(list_roles).post(grant_role))
        .route("/api/v2/admin/roles/{role}/{subject}", delete(revoke_role))
        .route("/api/v2/admin/spaces", get(list_spaces))
        .route("/api/v2/admin/spaces/{id}", post(space_action))
        .route(
            "/api/v2/admin/share-approvals",
            get(list_approvals).post(decide_approval),
        )
        .route(
            "/api/v2/admin/policies",
            get(get_policies).patch(update_policies),
        )
}

// ---------------------------------------------------------------------------------------------
// Guards
// ---------------------------------------------------------------------------------------------

fn tenant_resource(c: &Caller) -> Result<ResourceId, Error> {
    ResourceId::from_uuid(c.tenant.into_uuid()).map_err(Error::internal)
}

/// `audit` (reads) on `core.tenant`.
async fn require_audit(api: &ResourcesApi, c: &Caller) -> Result<Decision, Error> {
    c.require_user()?;
    api.require(c, tenant_resource(c)?, "audit").await
}

/// `administer` on `core.tenant` (reads of approvals and policies; every write), then step-up
/// for writes.
async fn require_admin(api: &ResourcesApi, c: &Caller, write: bool) -> Result<Decision, Error> {
    c.require_user()?;
    let d = api.require(c, tenant_resource(c)?, "administer").await?;
    if write {
        let claims = c
            .claims
            .as_ref()
            .ok_or_else(|| Error::new(ErrorCode::PermissionDenied))?;
        api.auth
            .require_step_up(claims)
            .await
            .map_err(|e| e.into_inner())?;
    }
    Ok(d)
}

/// One identity-domain admin write (TL ruling rev 14, M0 §5.3): the idempotency record is
/// claimed and completed in the identity domain's own `idempotency_records`, in the same
/// identity transaction as the effect. A replay returns the stored result; the effect never
/// runs twice. `view` renders the stored response (never a secret). Returns the stored
/// response and, for a fresh execution, the effect's value.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn identity_write<T, F>(
    api: &ResourcesApi,
    c: &Caller,
    key: &IdempotencyKey,
    dg: RequestDigest,
    status: StatusCode,
    epoch: Epoch,
    effect: F,
    view: fn(&T) -> (Value, Vec<OutboxRef>),
) -> Result<(StoredResponse, Option<T>), Error>
where
    T: Send + 'static,
    F: for<'c> Fn(&'c mut DomainTx) -> TxFuture<'c, T> + Send + Sync + 'static,
{
    let out: Arc<Mutex<Option<T>>> = Arc::new(Mutex::new(None));
    let (rc, ic) = (api.resources_cluster, api.sharing.identity_cluster);
    let (o2, effect) = (out.clone(), Arc::new(effect));
    let stored = IdempotencyRecords::execute(
        api.sharing.invitations.pool(),
        &scope(c, key)?,
        dg,
        api.idempotency_retention_hours,
        move |tx| {
            let (effect, o2) = (effect.clone(), o2.clone());
            Box::pin(async move {
                let t = effect(tx).await?;
                let (v, ob) = view(&t);
                let w = written_from(rc, ic, &ob, epoch).map_err(DbError::app)?;
                let s = store(status, &v, &w, None).map_err(DbError::app)?;
                if let Ok(mut g) = o2.lock() {
                    *g = Some(t);
                }
                Ok(s)
            })
        },
    )
    .await
    .map_err(Error::from)?;
    let t = out.lock().ok().and_then(|mut g| g.take());
    Ok((stored, t))
}

pub(crate) fn pos_ref(p: &OutboxPosition) -> Vec<OutboxRef> {
    vec![OutboxRef::from(p)]
}

fn id_err(e: cs_identity::admin::AdminError) -> Error {
    e.into_inner()
}

fn user_json(u: &UserView) -> Value {
    json!({
        "id": u.user_id.to_string(),
        "login": u.login,
        "status": u.status,
        "kind": u.kind,
        "display_name": u.display_name,
        "title": u.title,
        "department": u.department,
        "manager_id": u.manager_id.map(|m| m.to_string()),
        "version": u.version,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PageQ {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
}

pub(crate) fn page(
    q: Result<Query<PageQ>, axum::extract::rejection::QueryRejection>,
) -> Result<(DirectoryQuery, i64), Error> {
    let q = q
        .map(|Query(q)| q)
        .map_err(|_| invalid("Invalid query parameters."))?;
    let limit = q.limit.unwrap_or(100);
    if !(1..=200).contains(&limit) {
        return Err(invalid("limit must be between 1 and 200."));
    }
    let after = match q.cursor.as_deref() {
        None => None,
        Some(c) => Some(Uuid::parse_str(c).map_err(|_| invalid("Invalid cursor."))?),
    };
    if q.query.as_deref().is_some_and(|s| s.chars().count() > 200) {
        return Err(invalid("query is too long."));
    }
    Ok((
        DirectoryQuery {
            prefix: q.query.filter(|s| !s.is_empty()),
            after,
            limit: limit + 1,
            only: None,
        },
        limit,
    ))
}

/// `{items, next_cursor}` from at most `limit + 1` rows.
pub(crate) fn paged<T>(
    mut rows: Vec<T>,
    limit: i64,
    id: impl Fn(&T) -> Uuid,
) -> (Vec<T>, Option<String>) {
    let lim = usize::try_from(limit).unwrap_or(100);
    let next = if rows.len() > lim {
        rows.truncate(lim);
        rows.last().map(|r| id(r).to_string())
    } else {
        None
    };
    (rows, next)
}

fn parse_user(raw: &str) -> Result<UserId, Error> {
    Uuid::parse_str(raw)
        .ok()
        .and_then(|u| UserId::from_uuid(u).ok())
        .ok_or_else(not_found)
}

fn parse_group(raw: &str) -> Result<GroupId, Error> {
    Uuid::parse_str(raw)
        .ok()
        .and_then(|u| GroupId::from_uuid(u).ok())
        .ok_or_else(not_found)
}

// ---------------------------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------------------------

async fn list_users(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    q: Result<Query<PageQ>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    require_audit(&api, &c).await?;
    let (q, limit) = page(q)?;
    let rows = api
        .sharing
        .admin
        .list_users(c.tenant, q)
        .await
        .map_err(id_err)?;
    let (rows, next) = paged(rows, limit, |u| u.user_id);
    let items: Vec<Value> = rows.iter().map(user_json).collect();
    json_response(
        StatusCode::OK,
        &json!({ "items": items, "next_cursor": next }),
    )
}

async fn get_user(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    require_audit(&api, &c).await?;
    let u = api
        .sharing
        .admin
        .user_view(c.tenant, parse_user(&id)?)
        .await
        .map_err(id_err)?
        .ok_or_else(not_found)?;
    json_response(StatusCode::OK, &user_json(&u))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteBody {
    email: String,
    #[serde(default)]
    display_name: Option<String>,
}

async fn invite_user(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let d = require_admin(&api, &c, true).await?;
    let dg = digest(&method, "/api/v2/admin/users", &[], &body)?;
    let b: InviteBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let email = cs_identity::invitations::normalize_email(&b.email)?;
    if let Some(n) = &b.display_name {
        cs_identity::admin::valid_name("display_name", n).map_err(id_err)?;
    }
    let (tenant, lifetime, dn) = (
        c.tenant,
        api.sharing.invitations.lifetime_secs(),
        b.display_name,
    );
    type Out = (
        UserId,
        cs_identity::token::IssuedToken,
        String,
        OutboxPosition,
    );
    fn view(o: &Out) -> (Value, Vec<OutboxRef>) {
        (
            json!({ "id": o.0.to_string(), "status": "invited", "invite": "sent" }),
            pos_ref(&o.3),
        )
    }
    let (stored, fresh) = identity_write(
        &api,
        &c,
        &key,
        dg,
        StatusCode::CREATED,
        d.epoch,
        move |tx| {
            let (email, dn) = (email.clone(), dn.clone());
            Box::pin(async move {
                cs_identity::invitations::invite_member_in_tx(tx, tenant, email, dn, lifetime).await
            })
        },
        view,
    )
    .await?;
    // After commit, outside the transaction; never in the record or the response [R1].
    if let Some((_, t, login, _)) = fresh {
        cs_identity::invitations::send(api.sharing.notifier.as_ref(), &login, &t.token).await;
    }
    render(&api, &c, &stored)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ProfileBody {
    #[serde(default, deserialize_with = "nullable_s")]
    display_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable_s")]
    title: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable_s")]
    department: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable_s")]
    manager_id: Option<Option<String>>,
}

fn nullable_s<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

async fn update_user(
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
    let d = require_admin(&api, &c, true).await?;
    let dg = digest(&method, "/api/v2/admin/users/{id}", &[("id", &id)], &body)?;
    let user = parse_user(&id)?;
    let b: ProfileBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let manager_id = match b.manager_id {
        None => None,
        Some(None) => Some(None),
        Some(Some(m)) => Some(Some(
            Uuid::parse_str(&m)
                .ok()
                .and_then(|u| UserId::from_uuid(u).ok())
                .ok_or_else(|| invalid("manager_id must be a user ID."))?,
        )),
    };
    for (f, v) in [
        ("display_name", &b.display_name),
        ("title", &b.title),
        ("department", &b.department),
    ] {
        if let Some(Some(s)) = v {
            cs_identity::admin::valid_name(f, s).map_err(id_err)?;
        }
    }
    let im = crate::handlers::if_match(&headers)?;
    let patch = ProfilePatch {
        display_name: b.display_name,
        title: b.title,
        department: b.department,
        manager_id,
    };
    let tenant = c.tenant;
    fn view(o: &(UserView, OutboxPosition)) -> (Value, Vec<OutboxRef>) {
        (user_json(&o.0), pos_ref(&o.1))
    }
    let (stored, _) = identity_write(
        &api,
        &c,
        &key,
        dg,
        StatusCode::OK,
        d.epoch,
        move |tx| {
            let p = patch.clone();
            Box::pin(async move {
                cs_identity::manage::update_profile_in_tx(tx, tenant, user, p, im).await
            })
        },
        view,
    )
    .await?;
    render(&api, &c, &stored)
}

/// `POST /api/v2/admin/users/{id}:disable` / `:enable`.
async fn user_action(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    Path(raw): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let Some((id, verb)) = raw.rsplit_once(':') else {
        return Err(not_found().into());
    };
    if !matches!(verb, "disable" | "enable") {
        return Err(not_found().into());
    }
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let d = require_admin(&api, &c, true).await?;
    let dg = digest(
        &method,
        &format!("/api/v2/admin/users/{{id}}:{verb}"),
        &[("id", id)],
        &body,
    )?;
    let user = parse_user(id)?;
    let disable = verb == "disable";
    if disable && Some(user) == c.user {
        return Err(Error::new(ErrorCode::Conflict)
            .with_detail("You cannot disable yourself.")
            .into());
    }
    let tenant = c.tenant;
    fn view(o: &(UserView, OutboxPosition)) -> (Value, Vec<OutboxRef>) {
        (user_json(&o.0), pos_ref(&o.1))
    }
    let (stored, _) = identity_write(
        &api,
        &c,
        &key,
        dg,
        StatusCode::OK,
        d.epoch,
        move |tx| {
            Box::pin(async move {
                if disable {
                    cs_identity::manage::disable_user_in_tx(tx, tenant, user).await
                } else {
                    cs_identity::manage::enable_user_in_tx(tx, tenant, user).await
                }
            })
        },
        view,
    )
    .await?;
    render(&api, &c, &stored)
}

// ---------------------------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------------------------

async fn list_groups(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    q: Result<Query<PageQ>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    require_audit(&api, &c).await?;
    let (q, limit) = page(q)?;
    let rows = api
        .sharing
        .admin
        .list_groups(c.tenant, q)
        .await
        .map_err(id_err)?;
    let (rows, next) = paged(rows, limit, |g| g.group_id);
    let items: Vec<Value> = rows
        .iter()
        .map(|g| json!({ "id": g.group_id.to_string(), "name": g.name, "membership_version": g.membership_version }))
        .collect();
    json_response(
        StatusCode::OK,
        &json!({ "items": items, "next_cursor": next }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NameBody {
    name: String,
}

async fn create_group(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let d = require_admin(&api, &c, true).await?;
    let dg = digest(&method, "/api/v2/admin/groups", &[], &body)?;
    let b: NameBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    cs_identity::admin::valid_name("name", &b.name).map_err(id_err)?;
    let (tenant, name) = (c.tenant, b.name);
    fn view(g: &cs_identity::admin::GroupRecord) -> (Value, Vec<OutboxRef>) {
        (
            json!({ "id": g.group_id.to_string(), "name": g.name, "membership_version": g.membership_version }),
            Vec::new(),
        )
    }
    let (stored, _) = identity_write(
        &api,
        &c,
        &key,
        dg,
        StatusCode::CREATED,
        d.epoch,
        move |tx| {
            let name = name.clone();
            Box::pin(async move { cs_identity::admin::create_group_in_tx(tx, tenant, name).await })
        },
        view,
    )
    .await?;
    render(&api, &c, &stored)
}

async fn rename_group(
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
    let d = require_admin(&api, &c, true).await?;
    let dg = digest(&method, "/api/v2/admin/groups/{id}", &[("id", &id)], &body)?;
    let b: NameBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    cs_identity::admin::valid_name("name", &b.name).map_err(id_err)?;
    let (tenant, group, name) = (c.tenant, parse_group(&id)?, b.name);
    fn view(o: &(cs_identity::manage::GroupView, OutboxPosition)) -> (Value, Vec<OutboxRef>) {
        (
            json!({ "id": o.0.group_id.to_string(), "name": o.0.name, "membership_version": o.0.membership_version }),
            pos_ref(&o.1),
        )
    }
    let (stored, _) = identity_write(
        &api,
        &c,
        &key,
        dg,
        StatusCode::OK,
        d.epoch,
        move |tx| {
            let name = name.clone();
            Box::pin(async move {
                cs_identity::manage::rename_group_in_tx(tx, tenant, group, name).await
            })
        },
        view,
    )
    .await?;
    render(&api, &c, &stored)
}

async fn delete_group(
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
    let d = require_admin(&api, &c, true).await?;
    let dg = digest(&method, "/api/v2/admin/groups/{id}", &[("id", &id)], &body)?;
    let (tenant, group) = (c.tenant, parse_group(&id)?);
    fn view(o: &(Uuid, OutboxPosition)) -> (Value, Vec<OutboxRef>) {
        (
            json!({ "id": o.0.to_string(), "state": "deleted" }),
            pos_ref(&o.1),
        )
    }
    let (stored, _) = identity_write(
        &api,
        &c,
        &key,
        dg,
        StatusCode::OK,
        d.epoch,
        move |tx| {
            Box::pin(async move {
                let p = cs_identity::manage::delete_group_in_tx(tx, tenant, group).await?;
                Ok((group.into_uuid(), p))
            })
        },
        view,
    )
    .await?;
    render(&api, &c, &stored)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberBody {
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    group: Option<String>,
}

fn member_of(user: Option<&str>, group: Option<&str>) -> Result<Member, Error> {
    match (user, group) {
        (Some(u), None) => Ok(Member::User(
            Uuid::parse_str(u)
                .ok()
                .and_then(|u| UserId::from_uuid(u).ok())
                .ok_or_else(|| invalid("user must be a user ID."))?,
        )),
        (None, Some(g)) => Ok(Member::Group(
            Uuid::parse_str(g)
                .ok()
                .and_then(|u| GroupId::from_uuid(u).ok())
                .ok_or_else(|| invalid("group must be a group ID."))?,
        )),
        _ => Err(invalid("Send exactly one of user or group.")),
    }
}

async fn add_member(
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
    let d = require_admin(&api, &c, true).await?;
    let dg = digest(
        &method,
        "/api/v2/admin/groups/{id}/members",
        &[("id", &id)],
        &body,
    )?;
    let b: MemberBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let m = member_of(b.user.as_deref(), b.group.as_deref())?;
    let (tenant, group, limits) = (
        c.tenant,
        parse_group(&id)?,
        api.sharing.admin.group_limits(),
    );
    let (stored, _) = identity_write(
        &api,
        &c,
        &key,
        dg,
        StatusCode::OK,
        d.epoch,
        move |tx| {
            Box::pin(async move {
                cs_identity::admin::add_member_in_tx(tx, tenant, group, m, None, limits).await
            })
        },
        membership_view,
    )
    .await?;
    render(&api, &c, &stored)
}

fn membership_view(ch: &cs_identity::admin::MembershipChange) -> (Value, Vec<OutboxRef>) {
    (
        json!({
            "group_id": ch.group_id.to_string(),
            "member_id": ch.member.id().to_string(),
            "member_kind": ch.member.kind(),
            "membership_version": ch.membership_version,
        }),
        pos_ref(&ch.event),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KindQ {
    #[serde(default)]
    kind: Option<String>,
}

#[allow(clippy::too_many_arguments)]
async fn remove_member(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    Path((id, member)): Path<(String, String)>,
    q: Result<Query<KindQ>, axum::extract::rejection::QueryRejection>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let d = require_admin(&api, &c, true).await?;
    let q = q
        .map(|Query(q)| q)
        .map_err(|_| invalid("Invalid query parameters."))?;
    let kind = q.kind.unwrap_or_else(|| "user".to_owned());
    let dg = digest(
        &method,
        "/api/v2/admin/groups/{id}/members/{member}",
        &[("id", &id), ("member", &member), ("kind", &kind)],
        &body,
    )?;
    let m = match kind.as_str() {
        "user" => member_of(Some(&member), None)?,
        "group" => member_of(None, Some(&member))?,
        _ => return Err(invalid("kind must be user or group.").into()),
    };
    let (tenant, group) = (c.tenant, parse_group(&id)?);
    let (stored, _) = identity_write(
        &api,
        &c,
        &key,
        dg,
        StatusCode::OK,
        d.epoch,
        move |tx| {
            Box::pin(async move {
                cs_identity::admin::remove_member_in_tx(tx, tenant, group, m, None).await
            })
        },
        membership_view,
    )
    .await?;
    render(&api, &c, &stored)
}

// ---------------------------------------------------------------------------------------------
// Tenant roles (§12 [R21])
// ---------------------------------------------------------------------------------------------

fn role_ok(r: &str) -> Result<&'static str, Error> {
    match r {
        "admin" => Ok("admin"),
        "auditor" => Ok("auditor"),
        "support" => Ok("support"),
        _ => Err(invalid("role must be admin, auditor or support.")),
    }
}

fn subject_str(s: &TupleSubject) -> String {
    format!("{}:{}", s.kind.as_str(), s.id)
}

fn parse_subject(raw: &str) -> Result<TupleSubject, Error> {
    let (k, id) = raw.split_once(':').ok_or_else(not_found)?;
    let id = Uuid::parse_str(id).map_err(|_| not_found())?;
    match k {
        "user" => Ok(TupleSubject {
            kind: SubjectKind::User,
            id,
            relation: String::new(),
        }),
        "group" => Ok(TupleSubject {
            kind: SubjectKind::Group,
            id,
            relation: "member".to_owned(),
        }),
        _ => Err(not_found()),
    }
}

async fn list_roles(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    require_audit(&api, &c).await?;
    let mut out = serde_json::Map::new();
    for r in ["admin", "auditor", "support"] {
        let (subs, _) = api
            .svc
            .tenant_role_tuples(c.tenant, r)
            .await
            .map_err(Error::from)?;
        out.insert(
            r.to_owned(),
            Value::Array(subs.iter().map(|s| Value::String(subject_str(s))).collect()),
        );
    }
    json_response(StatusCode::OK, &Value::Object(out))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleBody {
    role: String,
    subject: String,
}

fn mutation_view(r: &cs_resources::MutationReceipt) -> (Value, Vec<OutboxRef>) {
    (
        json!({ "tenant_resource_acl_version": r.resource.acl_version }),
        r.outbox.clone(),
    )
}

async fn grant_role(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let b: RoleBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let dg = digest(&method, "/api/v2/admin/roles", &[], &body)?;
    let role = role_ok(&b.role)?;
    let subject = parse_subject(&b.subject)
        .map_err(|_| invalid("subject must be user:<id> or group:<id>."))?;
    set_role(&api, &c, &key, dg, role, &subject, true).await
}

async fn revoke_role(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    Path((role, subject)): Path<(String, String)>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let dg = digest(
        &method,
        "/api/v2/admin/roles/{role}/{subject}",
        &[("role", &role), ("subject", &subject)],
        &body,
    )?;
    let role = role_ok(&role).map_err(|_| not_found())?;
    let subject = parse_subject(&subject)?;
    set_role(&api, &c, &key, dg, role, &subject, false).await
}

async fn set_role(
    api: &ResourcesApi,
    c: &Caller,
    key: &IdempotencyKey,
    dg: RequestDigest,
    role: &'static str,
    subject: &TupleSubject,
    grant: bool,
) -> Result<Response, ApiError> {
    let stored = reauth_loop(|| async {
        let started = Instant::now();
        let d = require_admin(api, c, true).await?;
        if grant {
            crate::sharing::require_live_principal(api, c, subject).await?;
        }
        // [R21]: admins counted as direct `admin` tuples of active users.
        let (expected, active) = if !grant && role == "admin" {
            let (subs, v) = api
                .svc
                .tenant_role_tuples(c.tenant, "admin")
                .await
                .map_err(Error::from)?;
            let users: Vec<Uuid> = subs
                .iter()
                .filter(|s| s.kind == SubjectKind::User)
                .map(|s| s.id)
                .collect();
            let st = api
                .sharing
                .admin
                .statuses(c.tenant, users)
                .await
                .map_err(id_err)?;
            (
                Some(v),
                st.into_iter()
                    .filter(|(_, s)| s == "active")
                    .map(|(u, _)| u)
                    .collect(),
            )
        } else {
            (None, Vec::new())
        };
        let fence = ResourcesApi::fence(std::slice::from_ref(&d), started)?;
        let epoch = d.epoch;
        let spec = idem_of(api, c, key, dg, StatusCode::OK, epoch, mutation_view)?;
        let (rc, ic) = (api.resources_cluster, api.sharing.identity_cluster);
        Ok(
            match attempt_of(
                api.svc
                    .set_tenant_role(
                        &ctx_of(c)?,
                        role,
                        subject,
                        grant,
                        expected,
                        active,
                        &fence,
                        Some(&spec),
                    )
                    .await,
            )? {
                Attempt::Fence => Attempt::Fence,
                Attempt::Done(r) => Attempt::Done(stored_of(r, |x| {
                    let (v, o) = mutation_view(x);
                    store(StatusCode::OK, &v, &written_from(rc, ic, &o, epoch)?, None)
                })?),
            },
        )
    })
    .await?;
    render(api, c, &stored)
}

// ---------------------------------------------------------------------------------------------
// Spaces (§12, OP-7)
// ---------------------------------------------------------------------------------------------

async fn list_spaces(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    q: Result<Query<PageQ>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    require_audit(&api, &c).await?;
    let (q, limit) = page(q)?;
    let rows = api
        .svc
        .admin_spaces(c.tenant, q.after, q.limit)
        .await
        .map_err(Error::from)?;
    let (rows, next) = paged(rows, limit, |s| s.space_id);
    let items: Vec<Value> = rows
        .iter()
        .map(|s| {
            json!({
                "id": s.space_id.to_string(),
                "name": s.name,
                "space_kind": s.space_kind,
                "owner_id": s.owner_id.map(|o| o.to_string()),
                "state": s.state,
            })
        })
        .collect();
    json_response(
        StatusCode::OK,
        &json!({ "items": items, "next_cursor": next }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferBody {
    new_owner: String,
}

/// `POST /api/v2/admin/spaces/{id}:transfer-ownership` (OP-7): only when the current owner
/// is disabled or removed; step-up; audit event `admin.space.owner_transferred`.
async fn space_action(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    Path(raw): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let Some((id, "transfer-ownership")) = raw.rsplit_once(':') else {
        return Err(not_found().into());
    };
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let b: TransferBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let dg = digest(
        &method,
        "/api/v2/admin/spaces/{id}:transfer-ownership",
        &[("id", id)],
        &body,
    )?;
    let space = Uuid::parse_str(id)
        .ok()
        .and_then(|u| ResourceId::from_uuid(u).ok())
        .ok_or_else(not_found)?;
    let new_owner = Uuid::parse_str(&b.new_owner)
        .ok()
        .and_then(|u| UserId::from_uuid(u).ok())
        .ok_or_else(|| invalid("new_owner must be a user ID."))?;
    let stored = reauth_loop(|| async {
        let started = Instant::now();
        let d = require_admin(&api, &c, true).await?;
        let r = api
            .svc
            .get(c.tenant, space)
            .await
            .map_err(|_| not_found())?;
        if r.type_name != cs_resources::model::TYPE_SPACE || r.state.is_invisible() {
            return Err(not_found());
        }
        // OP-7: the current owner must be disabled or removed.
        if let Some(o) = r.owner_id {
            let st = api
                .sharing
                .admin
                .statuses(c.tenant, vec![o])
                .await
                .map_err(id_err)?;
            if st.iter().any(|(_, s)| s != "disabled") {
                return Err(Error::new(ErrorCode::Conflict).with_detail(
                    "Ownership can be transferred only when the owner is disabled or removed.",
                ));
            }
        }
        let st = api
            .sharing
            .admin
            .kind_of(c.tenant, new_owner)
            .await
            .map_err(id_err)?;
        if st
            .as_ref()
            .is_none_or(|(k, s)| k != "member" || s != "active")
        {
            return Err(invalid("The new owner must be an active member."));
        }
        let fence = ResourcesApi::fence(std::slice::from_ref(&d), started)?;
        let epoch = d.epoch;
        let spec = idem_of(
            &api,
            &c,
            &key,
            dg,
            StatusCode::OK,
            epoch,
            |x: &cs_resources::MutationReceipt| {
                (crate::view::resource_json(&x.resource), x.outbox.clone())
            },
        )?;
        let (rc, ic) = (api.resources_cluster, api.sharing.identity_cluster);
        Ok(
            match attempt_of(
                api.svc
                    .admin_transfer_owner(&ctx_of(&c)?, space, new_owner, &fence, Some(&spec))
                    .await,
            )? {
                Attempt::Fence => Attempt::Fence,
                Attempt::Done(r) => Attempt::Done(stored_of(r, |x| {
                    store(
                        StatusCode::OK,
                        &crate::view::resource_json(&x.resource),
                        &written_from(rc, ic, &x.outbox, epoch)?,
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
// Share approvals (§8.2)
// ---------------------------------------------------------------------------------------------

async fn list_approvals(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    q: Result<Query<PageQ>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    require_admin(&api, &c, false).await?;
    let (q, limit) = page(q)?;
    let rows = api
        .svc
        .pending_shares(c.tenant, q.after, q.limit)
        .await
        .map_err(Error::from)?;
    let (rows, next) = paged(rows, limit, |s| s.share_id);
    let items: Vec<Value> = rows.iter().map(share_json).collect();
    json_response(
        StatusCode::OK,
        &json!({ "items": items, "next_cursor": next }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionBody {
    share_id: String,
    decision: String,
}

fn share_view(r: &ShareReceipt) -> (Value, Vec<OutboxRef>) {
    (share_json(&r.share), r.outbox.clone())
}

/// `POST /api/v2/admin/share-approvals {share_id, decision: approve|reject}`: approve = tuples
/// + `share.approved` + invitation sent (after commit); reject = `share.rejected`.
async fn decide_approval(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let b: DecisionBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let dg = digest(&method, "/api/v2/admin/share-approvals", &[], &body)?;
    let approve = match b.decision.as_str() {
        "approve" => true,
        "reject" => false,
        _ => return Err(invalid("decision must be approve or reject.").into()),
    };
    let sid = Uuid::parse_str(&b.share_id).map_err(|_| not_found())?;
    let fresh = std::sync::Mutex::new(None::<cs_resources::sharing::Share>);
    let stored = reauth_loop(|| async {
        let started = Instant::now();
        let d = require_admin(&api, &c, true).await?;
        let share = api
            .svc
            .share_by_id(c.tenant, sid)
            .await
            .map_err(Error::from)?
            .ok_or_else(not_found)?;
        let fence = ResourcesApi::fence(std::slice::from_ref(&d), started)?;
        let epoch = d.epoch;
        let spec = idem_of(&api, &c, &key, dg, StatusCode::OK, epoch, share_view)?;
        let (rc, ic) = (api.resources_cluster, api.sharing.identity_cluster);
        let ctx = ctx_of(&c)?;
        let r = if approve {
            api.svc
                .approve_share(&ctx, share.resource_id, sid, &fence, Some(&spec))
                .await
        } else {
            api.svc
                .reject_share(&ctx, share.resource_id, sid, &fence, Some(&spec))
                .await
        };
        Ok(match attempt_of(r)? {
            Attempt::Fence => Attempt::Fence,
            Attempt::Done(r) => {
                if let cs_resources::service::Idempotent::Fresh(x) = &r
                    && let Ok(mut g) = fresh.lock()
                {
                    *g = Some(x.share.clone());
                }
                Attempt::Done(stored_of(r, |x| {
                    store(
                        StatusCode::OK,
                        &share_json(&x.share),
                        &written_from(rc, ic, &x.outbox, epoch)?,
                        None,
                    )
                })?)
            }
        })
    })
    .await?;
    // Approval sends the guest's invitation after commit (never in the response, [R1]).
    let approved = fresh.lock().ok().and_then(|g| g.clone());
    if approve
        && let Some(s) = approved
        && s.subject.kind == SubjectKind::User
        && let Ok(u) = UserId::from_uuid(s.subject.id)
        && let Err(e) = api
            .sharing
            .invitations
            .mint_and_send(
                c.tenant,
                u,
                cs_identity::invitations::PURPOSE_GUEST,
                api.sharing.notifier.as_ref(),
                "share_approval",
            )
            .await
    {
        tracing::warn!(code = %e.into_inner().code(), "invitation after approval not sent; resend-invite recovers");
    }
    render(&api, &c, &stored)
}

// ---------------------------------------------------------------------------------------------
// Policies (§12, §15)
// ---------------------------------------------------------------------------------------------

async fn get_policies(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    require_admin(&api, &c, false).await?;
    let (p, v) = api.sharing.policies.get(c.tenant).await.map_err(id_err)?;
    json_response(StatusCode::OK, &p.to_json(v))
}

async fn update_policies(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let d = require_admin(&api, &c, true).await?;
    let dg = digest(&method, "/api/v2/admin/policies", &[], &body)?;
    let patch: PolicyPatch =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let im = crate::handlers::if_match(&headers)?;
    let tenant = c.tenant;
    fn view(u: &cs_identity::tenant_policy::PolicyUpdated) -> (Value, Vec<OutboxRef>) {
        (
            u.policy.to_json(u.version),
            u.event.as_ref().map(pos_ref).unwrap_or_default(),
        )
    }
    let (stored, _) = identity_write(
        &api,
        &c,
        &key,
        dg,
        StatusCode::OK,
        d.epoch,
        move |tx| {
            let patch = patch.clone();
            Box::pin(async move {
                cs_identity::tenant_policy::update_in_tx(
                    tx,
                    tenant,
                    patch,
                    im,
                    "admin_api".to_owned(),
                )
                .await
            })
        },
        view,
    )
    .await?;
    render(&api, &c, &stored)
}

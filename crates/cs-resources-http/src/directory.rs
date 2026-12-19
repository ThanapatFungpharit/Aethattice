//! The directory (M2 contract §10, slice B4b): users and groups of the caller's tenant.
//!
//! Authorization: `read_directory` on `core.tenant` (members, admins, support, auditors).
//! Guests are never `core.tenant#member`; they see a filtered directory instead: the users and
//! groups that appear as subjects on resources shared with them, plus the users who shared
//! with them (design). The filter is evaluated in the authz projection (ADS) and the sharers in
//! the resources share rows; the identity read then fetches only those IDs (no cross-domain
//! transaction). Link principals are refused ([R6]). Presence is omitted until M6; `photo` is
//! `null` until M3.

use crate::admin::{PageQ, page, paged};
use crate::handlers::json_response;
use crate::{Caller, ResourcesApi, not_found};
use axum::Router;
use axum::extract::{Extension, Path, Query};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use axum::routing::get;
use cs_api::{ApiError, ApiState};
use cs_common::error::Error;
use cs_common::id::{ResourceId, UserId};
use cs_identity::manage::UserView;
use serde_json::{Value, json};
use std::sync::Arc;
use uuid::Uuid;

pub(crate) fn routes(r: Router<ApiState>) -> Router<ApiState> {
    r.route("/api/v2/directory/users", get(users))
        .route("/api/v2/directory/users/{id}", get(user))
        .route("/api/v2/directory/groups", get(groups))
}

fn user_json(u: &UserView) -> Value {
    json!({
        "id": u.user_id.to_string(),
        "display_name": u.display_name,
        "photo": Value::Null,
        "title": u.title,
        "department": u.department,
        "manager_id": u.manager_id.map(|m| m.to_string()),
    })
}

/// `None`: the full directory; `Some((users, groups))`: the guest filter.
pub(crate) async fn scope_of(api: &ResourcesApi, c: &Caller) -> Result<Option<(Vec<Uuid>, Vec<Uuid>)>, Error> {
    let user = c.require_user()?;
    let guest = api
        .sharing
        .admin
        .kind_of(c.tenant, user)
        .await
        .map_err(|e| e.into_inner())?
        .is_some_and(|(k, _)| k == "guest");
    if !guest {
        let t = ResourceId::from_uuid(c.tenant.into_uuid()).map_err(Error::internal)?;
        api.require(c, t, "read_directory").await?;
        return Ok(None);
    }
    api.gate.ensure_fresh()?;
    let (mut users, groups) = api
        .gate
        .ads()
        .guest_visible_subjects(c.tenant, user, c.consistency(), &api.aud)
        .await?;
    // The users who shared with the guest.
    let shared = api
        .svc
        .sharers_of(c.tenant, user.into_uuid())
        .await
        .map_err(Error::from)?;
    users.extend(shared);
    users.sort();
    users.dedup();
    Ok(Some((users, groups)))
}

async fn users(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    q: Result<Query<PageQ>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let (mut q, limit) = page(q)?;
    if let Some((u, _)) = scope_of(&api, &c).await? {
        q.only = Some(u);
    }
    let rows = api
        .sharing
        .admin
        .list_users(c.tenant, q)
        .await
        .map_err(|e| e.into_inner())?;
    let rows: Vec<UserView> = rows
        .into_iter()
        .filter(|u| u.status != "disabled")
        .collect();
    let (rows, next) = paged(rows, limit, |u| u.user_id);
    let items: Vec<Value> = rows.iter().map(user_json).collect();
    json_response(
        StatusCode::OK,
        &json!({ "items": items, "next_cursor": next }),
    )
}

async fn user(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let scope = scope_of(&api, &c).await?;
    let u = Uuid::parse_str(&id)
        .ok()
        .and_then(|u| UserId::from_uuid(u).ok())
        .ok_or_else(not_found)?;
    if scope
        .as_ref()
        .is_some_and(|(users, _)| !users.contains(&u.into_uuid()))
    {
        return Err(not_found().into());
    }
    let v = api
        .sharing
        .admin
        .user_view(c.tenant, u)
        .await
        .map_err(|e| e.into_inner())?
        .filter(|v| v.status != "disabled")
        .ok_or_else(not_found)?;
    json_response(StatusCode::OK, &user_json(&v))
}

async fn groups(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    q: Result<Query<PageQ>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let (mut q, limit) = page(q)?;
    if let Some((_, g)) = scope_of(&api, &c).await? {
        q.only = Some(g);
    }
    let rows = api
        .sharing
        .admin
        .list_groups(c.tenant, q)
        .await
        .map_err(|e| e.into_inner())?;
    let (rows, next) = paged(rows, limit, |g| g.group_id);
    let items: Vec<Value> = rows
        .iter()
        .map(|g| json!({ "id": g.group_id.to_string(), "name": g.name }))
        .collect();
    json_response(
        StatusCode::OK,
        &json!({ "items": items, "next_cursor": next }),
    )
}

//! Route table and handlers (see the crate documentation for the rules every handler follows).

use crate::view::{ViewAuth, entry_json, listing_keys, lookup_keys, resource_json, trash_json};
use crate::{
    Attempt, CONSISTENCY_HEADER, Caller, ResourcesApi, Target, epoch_of, fence_error, invalid,
    not_found, now_s,
};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use cs_api::{ApiError, ApiState, IdempotencyKeyHeader, RevocationGate};
use cs_authz::requirement::{Epoch, Requirement, WireComponent, vector_from_wire, vector_to_wire};
use cs_common::error::{Error, ErrorCode};
use cs_common::id::{PrincipalId, ResourceId};
use cs_common::idempotency::IdempotencyKey;
use cs_db::idempotency::{
    IdempotencyRecords, IdempotencyScope, RequestBody, RequestDigest, StoredResponse,
    request_digest,
};
use cs_resources::bulk::{OperationState, derived_operation_id};
use cs_resources::fence::ResourceFence;
use cs_resources::listing::{ListOrder, ListRequest, TrashRequest};
use cs_resources::service::{IdemSpec, Idempotent, MutationReceipt, RestoreTarget, WriteCtx};
use cs_resources::{CreateRequest, ResourceError, SpaceKind};
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;
use uuid::Uuid;

/// Route templates as digested for idempotency (the `:verb` routes are logical templates).
const R_RESOURCE: &str = "/api/v2/resources/{id}";
const R_CREATE: &str = "/api/v2/resources";
const R_BATCH: &str = "/api/v2/resources:batchMove";
const R_SPACES: &str = "/api/v2/spaces";

/// The `/api/v2` resource routes, wrapped by [`cs_api::protected`] (fail closed while this
/// node's revocation consumer is stale).
pub fn routes(api: Arc<ResourcesApi>, gate: Arc<dyn RevocationGate>) -> Router<ApiState> {
    let r = Router::new()
        .route("/api/v2/resources", axum::routing::post(create_resource))
        .route(
            "/api/v2/resources:batchMove",
            axum::routing::post(batch_move),
        )
        .route(
            "/api/v2/resources/{id}",
            get(get_resource)
                .patch(update_resource)
                .post(resource_action),
        )
        .route("/api/v2/resources/{id}/children", get(children))
        .route("/api/v2/spaces", get(list_spaces).post(create_space))
        .route("/api/v2/spaces/{id}/trash", get(space_trash))
        .route("/api/v2/operations/{id}", get(get_operation));
    let r = crate::sharing::routes(r);
    let r = crate::admin::routes(r);
    let r = crate::directory::routes(r).layer(Extension(api.clone()));
    // Link resolve is public: its not-found path is unaffected by node staleness (§6.7); the
    // tokens it issues are only usable on protected routes.
    let public = crate::sharing::public_routes().layer(Extension(api));
    cs_api::protected(r, gate).merge(public)
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

pub(crate) fn json_response(status: StatusCode, body: &Value) -> Result<Response, ApiError> {
    let bytes = serde_json::to_vec(body).map_err(Error::internal)?;
    let mut r = (status, bytes).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

pub(crate) fn etag_header(r: &mut Response, version: i64) -> Result<(), Error> {
    let v = HeaderValue::from_str(&format!("\"{version}\"")).map_err(Error::internal)?;
    r.headers_mut().insert(header::ETAG, v);
    Ok(())
}

/// `If-Match: "<version>"` (contract §5.2); absent → no precondition.
pub(crate) fn if_match(headers: &HeaderMap) -> Result<Option<i64>, Error> {
    let mut it = headers.get_all(header::IF_MATCH).iter();
    let Some(v) = it.next() else { return Ok(None) };
    let bad = || invalid("If-Match must be a single strong ETag \"<version>\".");
    if it.next().is_some() {
        return Err(bad());
    }
    let s = v.to_str().map_err(|_| bad())?.trim();
    s.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .and_then(|s| s.parse::<i64>().ok())
        .map(Some)
        .ok_or_else(bad)
}

/// A JSON body (`application/json`); `None` when the body is empty and `optional`.
pub(crate) fn parse_body<T: serde::de::DeserializeOwned>(
    headers: &HeaderMap,
    body: &Bytes,
    optional: bool,
) -> Result<Option<T>, Error> {
    if body.is_empty() && optional {
        return Ok(None);
    }
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        return Err(Error::new(ErrorCode::UnsupportedMediaType));
    }
    serde_json::from_slice(body)
        .map(Some)
        .map_err(|_| invalid("The request body is not valid JSON for this operation."))
}

/// The idempotency key every mutation requires (App. C rule C4).
pub(crate) fn require_key(k: IdempotencyKeyHeader) -> Result<IdempotencyKey, Error> {
    k.0.ok_or_else(|| {
        invalid("An Idempotency-Key header is required for this operation.").with_field_error(
            cs_common::error::FieldError {
                pointer: "/headers/Idempotency-Key".to_owned(),
                code: "idempotency_key_required".to_owned(),
                detail: "Idempotency-Key required".to_owned(),
            },
        )
    })
}

pub(crate) fn digest(
    method: &Method,
    route: &str,
    params: &[(&str, &str)],
    body: &Bytes,
) -> Result<RequestDigest, Error> {
    let p: BTreeMap<String, String> = params
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let b = if body.is_empty() {
        RequestBody::Absent
    } else {
        RequestBody::Json(body)
    };
    request_digest(method.as_str(), route, &p, b).map_err(Error::from)
}

pub(crate) fn scope(c: &Caller, key: &IdempotencyKey) -> Result<IdempotencyScope, Error> {
    Ok(IdempotencyScope {
        tenant_id: c.tenant,
        principal_id: c.actor()?,
        key: key.clone(),
    })
}

/// The stored form of a mutation response: everything except the consistency token, which is
/// re-issued from the stored written positions on replay (signing happens after commit).
#[derive(Serialize, Deserialize)]
struct StoredMutation {
    status: u16,
    view: Value,
    vec: Vec<WireComponent>,
    epoch: [u64; 2],
    etag: Option<i64>,
    /// A stored error outcome of a multi-step operation (App. D code and detail), replayed
    /// as the same problem (rev 16 (5)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    problem: Option<(String, Option<String>)>,
}

pub(crate) fn store(
    status: StatusCode,
    view: &Value,
    written: &Requirement,
    etag: Option<i64>,
) -> Result<StoredResponse, Error> {
    let s = StoredMutation {
        status: status.as_u16(),
        view: view.clone(),
        vec: vector_to_wire(&written.vector),
        epoch: written.epoch.to_wire(),
        etag,
        problem: None,
    };
    Ok(StoredResponse {
        status: status.as_u16(),
        body: serde_json::to_vec(&s).map_err(Error::internal)?,
    })
}

/// The stored form of an error outcome (a core App. D code only).
pub(crate) fn store_problem(e: &Error) -> Result<StoredResponse, Error> {
    let cs_common::error::Code::Core(code) = e.code() else {
        return Err(Error::internal(std::io::Error::other(
            "only core codes are stored",
        )));
    };
    let s = StoredMutation {
        status: e.status(),
        view: Value::Null,
        vec: Vec::new(),
        epoch: [0, 0],
        etag: None,
        problem: Some((code.as_str().to_owned(), e.detail().map(str::to_owned))),
    };
    Ok(StoredResponse {
        status: e.status(),
        body: serde_json::to_vec(&s).map_err(Error::internal)?,
    })
}

/// Render a mutation response from its stored form: body + `consistency_token`, the
/// `CS-Consistency` header and the `ETag`.
pub(crate) fn render(
    api: &ResourcesApi,
    c: &Caller,
    stored: &StoredResponse,
) -> Result<Response, ApiError> {
    let s: StoredMutation = serde_json::from_slice(&stored.body).map_err(Error::internal)?;
    if let Some((code, detail)) = s.problem {
        let code: ErrorCode = code
            .parse()
            .map_err(|_| Error::internal(std::io::Error::other("stored problem code")))?;
        let e = Error::new(code);
        return Err(match detail {
            Some(d) => e.with_detail(d),
            None => e,
        }
        .into());
    }
    let written = Requirement::new(
        vector_from_wire(&s.vec).map_err(Error::internal)?,
        Epoch::from_wire(s.epoch),
    );
    let affected = match (s.view.get("id").and_then(Value::as_str), s.etag) {
        (Some(id), Some(v)) => Uuid::parse_str(id)
            .ok()
            .map(|u| vec![("resource".to_owned(), u, u64::try_from(v).unwrap_or(0))])
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let token = api.context(c, &written, affected)?;
    let mut body = s.view;
    if let Value::Object(m) = &mut body {
        m.insert("consistency_token".to_owned(), Value::String(token.clone()));
    }
    let status = StatusCode::from_u16(s.status).map_err(Error::internal)?;
    let mut r = json_response(status, &body)?;
    r.headers_mut().insert(
        CONSISTENCY_HEADER,
        HeaderValue::from_str(&token).map_err(Error::internal)?,
    );
    if let Some(v) = s.etag {
        etag_header(&mut r, v)?;
    }
    Ok(r)
}

/// Run `$body` (authorize + write, an async block yielding `Result<Attempt<T>, Error>`); on
/// a fence mismatch or an expired decision, re-authorize once. A second mismatch is
/// `unavailable` (rev 6 (1), retryable with the same key).
macro_rules! reauth {
    ($body:block) => {{
        let mut tries = 0u8;
        loop {
            let r: Result<Attempt<_>, Error> = async $body.await;
            match r? {
                Attempt::Done(t) => break t,
                Attempt::Fence if tries == 0 => tries += 1,
                Attempt::Fence => {
                    return Err(Error::from(ResourceError::FenceExpired).into());
                }
            }
        }
    }};
}

/// One idempotent single-transaction mutation: authorize (`$auth`, a future of
/// `Result<Authorized, Error>`), write (`$write` with `$ctx`, `$f` (fence), `$s` (idempotency
/// spec) bound), render.
macro_rules! mutate {
    ($api:expr, $c:expr, $key:expr, $digest:expr, $auth:expr, |$ctx:ident, $f:ident, $s:ident| $write:expr $(,)?) => {{
        let api: &ResourcesApi = $api;
        let c: &Caller = $c;
        let ctx_owned = ctx_of(c)?;
        let stored = reauth!({
            let started = Instant::now();
            let a = $auth.await?;
            let fence = ResourcesApi::fence(&a.decisions, started)?;
            let epoch = epoch_of(&a.decisions);
            let spec = idem_spec(api, c, $key, $digest, StatusCode::OK, epoch)?;
            let ($ctx, $f, $s) = (&ctx_owned, &fence, &spec);
            Ok(match attempt($write)? {
                Attempt::Fence => Attempt::Fence,
                Attempt::Done(Idempotent::Replay(s)) => Attempt::Done(s),
                Attempt::Done(Idempotent::Fresh(rc)) => {
                    let written = api.written(&rc.outbox, epoch)?;
                    Attempt::Done(store(
                        StatusCode::OK,
                        &resource_json(&rc.resource),
                        &written,
                        Some(rc.resource.version),
                    )?)
                }
            })
        });
        render(api, c, &stored)
    }};
}

/// Map a write result: fence errors re-authorize, other errors are final.
pub(crate) fn attempt<T>(r: Result<T, ResourceError>) -> Result<Attempt<T>, Error> {
    match r {
        Ok(t) => Ok(Attempt::Done(t)),
        Err(e) if fence_error(&e) => Ok(Attempt::Fence),
        Err(e) => Err(Error::from(e)),
    }
}

/// The idempotency spec of a single-transaction mutation answering `status` with the
/// resource. The response is rendered inside the write transaction from the receipt.
fn idem_spec(
    api: &ResourcesApi,
    c: &Caller,
    key: &IdempotencyKey,
    digest: RequestDigest,
    status: StatusCode,
    epoch: Epoch,
) -> Result<IdemSpec, Error> {
    let cluster = api.resources_cluster;
    Ok(IdemSpec {
        scope: scope(c, key)?,
        digest,
        retention_hours: api.idempotency_retention_hours,
        render: Arc::new(move |rc: &MutationReceipt| {
            let written = written_of(cluster, &rc.outbox, epoch).map_err(cs_db::DbError::app)?;
            store(
                status,
                &resource_json(&rc.resource),
                &written,
                Some(rc.resource.version),
            )
            .map_err(cs_db::DbError::app)
        }),
    })
}

fn written_of(
    cluster: Uuid,
    outbox: &[cs_ops::saga::OutboxRef],
    epoch: Epoch,
) -> Result<Requirement, Error> {
    let comps = outbox
        .iter()
        .filter(|o| o.domain == cs_common::vector::DomainId::Resources)
        .map(|o| cs_common::vector::VectorComponent {
            cluster_id: cluster,
            domain_id: cs_common::vector::DomainId::Resources,
            partition: u32::try_from(o.partition).unwrap_or(0),
            position: u64::try_from(o.sequence).unwrap_or(0),
        });
    let v =
        cs_common::vector::ConsistencyVector::from_components(comps).map_err(Error::internal)?;
    Ok(Requirement::new(v, epoch))
}

pub(crate) fn ctx_of(c: &Caller) -> Result<WriteCtx, Error> {
    Ok(WriteCtx {
        tenant: c.tenant,
        actor: c.actor()?,
    })
}

// ---------------------------------------------------------------------------------------------
// Resources
// ---------------------------------------------------------------------------------------------

async fn get_resource(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let t = api.target(&c, &id)?;
    let a = api.authorize(&c, &t, "view", false).await?;
    let mut r = json_response(StatusCode::OK, &resource_json(&a.resource))?;
    etag_header(&mut r, a.resource.version)?;
    Ok(r)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    #[serde(rename = "type")]
    type_name: String,
    parent: String,
    name: String,
    #[serde(default)]
    metadata: Option<Value>,
}

/// Creation response from the saga outcome (`201`, after the pivot, §5.1).
fn created_response(
    api: &ResourcesApi,
    c: &Caller,
    created: &cs_resources::Created,
    epoch: Epoch,
) -> Result<Response, ApiError> {
    let written = api.written(&created.outbox, epoch)?;
    let stored = store(
        StatusCode::CREATED,
        &resource_json(&created.resource),
        &written,
        Some(created.resource.version),
    )?;
    render(api, c, &stored)
}

async fn create_resource(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let b: CreateBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let digest = digest(&method, R_CREATE, &[], &body)?;
    let parent = api.target(&c, &b.parent)?;
    let ctx = ctx_of(&c)?;
    let req = CreateRequest {
        type_name: b.type_name.clone(),
        parent_id: Some(parent.id),
        name: b.name.clone(),
        space_kind: None,
        owner_id: None,
        metadata: b.metadata.clone(),
        resource_id: None,
    };
    let (created, epoch) = reauth!({
        let started = Instant::now();
        let a = api.authorize(&c, &parent, "create_child", false).await?;
        let fence = ResourcesApi::fence(&a.decisions, started)?;
        Ok(
            match attempt(
                api.svc
                    .create(&api.exec, &ctx, &req, &key, digest, &fence)
                    .await,
            )? {
                Attempt::Done(cr) => Attempt::Done((cr, epoch_of(&a.decisions))),
                Attempt::Fence => Attempt::Fence,
            },
        )
    });
    created_response(&api, &c, &created, epoch)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    metadata: Option<Value>,
}

async fn update_resource(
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
    let b: UpdateBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let im = if_match(&headers)?;
    let digest = digest(&method, R_RESOURCE, &[("id", &id)], &body)?;
    let t = api.target(&c, &id)?;
    // One mutation per request (each is one transaction with one journal entry, §3).
    let (name, md) = match (b.name, b.metadata) {
        (Some(n), None) => (Some(n), None),
        (None, Some(m)) => (None, Some(m)),
        _ => return Err(invalid("Send exactly one of name or metadata.").into()),
    };
    let tid = t.id;
    mutate!(
        &api,
        &c,
        &key,
        digest,
        api.authorize(&c, &t, "edit", false),
        |ctx, f, s| match (&name, &md) {
            (Some(n), _) => api.svc.rename_idem(ctx, tid, n, im, f, Some(s)).await,
            (_, Some(m)) =>
                api.svc
                    .update_metadata_idem(ctx, tid, m, im, f, Some(s))
                    .await,
            _ => Err(ResourceError::Conflict("nothing to update")),
        },
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveBody {
    parent: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RestoreBody {
    #[serde(default)]
    parent: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyBody {}

/// `POST /api/v2/resources/{id}:<verb>`.
async fn resource_action(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    Path(raw): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let Some((id, verb)) = raw.rsplit_once(':') else {
        return Err(Error::new(ErrorCode::NotFound).into());
    };
    if !matches!(verb, "move" | "trash" | "restore" | "purge") {
        return Err(Error::new(ErrorCode::NotFound).into());
    }
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let route = format!("{R_RESOURCE}:{verb}");
    let digest = digest(&method, &route, &[("id", id)], &body)?;
    let im = if_match(&headers)?;
    let t = api.target(&c, id)?;
    let tid = t.id;
    match verb {
        "move" => {
            let b: MoveBody =
                parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
            let dest = api.target(&c, &b.parent)?;
            let did = dest.id;
            mutate!(
                &api,
                &c,
                &key,
                digest,
                api.authorize_move(&c, &t, &dest, false),
                |ctx, f, s| {
                    api.svc
                        .move_resource_idem(ctx, tid, did, im, f, Some(s))
                        .await
                },
            )
        }
        "trash" => {
            parse_body::<EmptyBody>(&headers, &body, true)?;
            mutate!(
                &api,
                &c,
                &key,
                digest,
                api.authorize(&c, &t, "delete", false),
                |ctx, f, s| api.svc.trash_idem(ctx, tid, im, f, Some(s)).await,
            )
        }
        "restore" => {
            let b: RestoreBody = parse_body(&headers, &body, true)?.unwrap_or_default();
            let dest = b.parent.as_deref().map(|p| api.target(&c, p)).transpose()?;
            let target = RestoreTarget {
                new_parent: dest.as_ref().map(|d| d.id),
                new_name: b.name.clone(),
            };
            mutate!(
                &api,
                &c,
                &key,
                digest,
                async {
                    match &dest {
                        Some(d) => api.authorize_move(&c, &t, d, true).await,
                        None => api.authorize(&c, &t, "delete", true).await,
                    }
                },
                |ctx, f, s| {
                    api.svc
                        .restore_idem(ctx, tid, &target, im, f, Some(s))
                        .await
                },
            )
        }
        _ => {
            parse_body::<EmptyBody>(&headers, &body, true)?;
            purge(&api, &c, &key, digest, &t).await
        }
    }
}

/// Explicit purge (§5.5): multi-transaction and resumable. Idempotency: a completed earlier
/// request replays; otherwise the purge runs (resuming a crashed one) and its response is
/// recorded afterwards.
async fn purge(
    api: &ResourcesApi,
    c: &Caller,
    key: &IdempotencyKey,
    digest: RequestDigest,
    t: &Target,
) -> Result<Response, ApiError> {
    let sc = scope(c, key)?;
    if let Some(stored) = IdempotencyRecords::peek(api.svc.pool(), &sc, digest)
        .await
        .map_err(Error::from)?
    {
        return render(api, c, &stored);
    }
    let started = Instant::now();
    let a = api.authorize(c, t, "delete", true).await?;
    let epoch = epoch_of(&a.decisions);
    let first = std::sync::Mutex::new(Some(ResourcesApi::fence(&a.decisions, started)?));
    // Rev 6 (7): a fresh decision on the root before every batch. The first batch uses the
    // decision above (root still trashed); later ones re-authorize.
    let reauth = || -> BoxFuture<'_, Result<ResourceFence, ResourceError>> {
        Box::pin(async {
            let taken = match first.lock() {
                Ok(mut g) => g.take(),
                Err(p) => p.into_inner().take(),
            };
            if let Some(f) = taken {
                return Ok(f);
            }
            // Rev 12 (1): once the root is `purging` the ordinary check no longer grants on
            // it; the dedicated entry point evaluates `delete` on the root with lifecycle
            // visibility ignored. Lifecycle and lock checks stay in the purge transaction.
            let started = Instant::now();
            let d = api
                .gate
                .check_purge_root(c.tenant, c.principal, t.id, c.consistency(), &api.aud)
                .await
                .map_err(ResourceError::from_platform)?;
            if !d.allow {
                return Err(ResourceError::platform(Error::new(
                    ErrorCode::PermissionDenied,
                )));
            }
            ResourcesApi::fence(std::slice::from_ref(&d), started).map_err(ResourceError::platform)
        })
    };
    let ctx = ctx_of(c)?;
    let report = api
        .svc
        .purge(&ctx, t.id, &reauth)
        .await
        .map_err(Error::from)?;
    let written = api.written(&report.outbox, epoch)?;
    let view = json!({ "id": t.id.to_string(), "state": "purged" });
    let stored = store(StatusCode::OK, &view, &written, None)?;
    let s2 = stored.clone();
    let stored = IdempotencyRecords::execute(
        api.svc.pool(),
        &sc,
        digest,
        api.idempotency_retention_hours,
        move |_tx| {
            let s = s2.clone();
            Box::pin(async move { Ok(s) })
        },
    )
    .await
    .map_err(Error::from)?;
    render(api, c, &stored)
}

// ---------------------------------------------------------------------------------------------
// Listings
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageQuery {
    #[serde(default)]
    order: Option<String>,
    #[serde(default)]
    page_size: Option<usize>,
    #[serde(default)]
    cursor: Option<String>,
}

fn query_of(
    q: Result<Query<PageQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<PageQuery, Error> {
    q.map(|Query(q)| q)
        .map_err(|_| invalid("Invalid query parameters."))
}

async fn children(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path(id): Path<String>,
    q: Result<Query<PageQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let q = query_of(q)?;
    let order = match q.order.as_deref() {
        None => ListOrder::Name,
        Some(o) => {
            ListOrder::parse(o).ok_or_else(|| invalid("order must be name, modified or type."))?
        }
    };
    let t = api.target(&c, &id)?;
    let keys = listing_keys(&api.cursor_keys)?;
    let auth = ViewAuth {
        api: &api,
        caller: &c,
    };
    // Foreign or malformed targets take the same path with an ID that cannot exist.
    let folder = t.id;
    let page = api
        .svc
        .list_children(
            &ListRequest {
                tenant: c.tenant,
                sub: &c.sub,
                folder,
                order,
                page_size: q.page_size,
                cursor: q.cursor.as_deref(),
                now_s: now_s(),
            },
            &keys,
            &auth,
        )
        .await
        .map_err(Error::from)?;
    if !t.possible {
        return Err(not_found().into());
    }
    let items: Vec<Value> = page.items.iter().map(entry_json).collect();
    json_response(
        StatusCode::OK,
        &json!({ "items": items, "next_cursor": page.next_cursor }),
    )
}

async fn space_trash(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path(id): Path<String>,
    q: Result<Query<PageQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let q = query_of(q)?;
    if q.order.is_some() {
        return Err(invalid("The trash is ordered by trash time.").into());
    }
    let t = api.target(&c, &id)?;
    let keys = listing_keys(&api.cursor_keys)?;
    let auth = ViewAuth {
        api: &api,
        caller: &c,
    };
    let page = api
        .svc
        .list_trash(
            &TrashRequest {
                tenant: c.tenant,
                sub: &c.sub,
                space: t.id,
                page_size: q.page_size,
                cursor: q.cursor.as_deref(),
                now_s: now_s(),
            },
            &keys,
            &auth,
        )
        .await
        .map_err(Error::from)?;
    if !t.possible {
        return Err(not_found().into());
    }
    let items: Vec<Value> = page.items.iter().map(trash_json).collect();
    json_response(
        StatusCode::OK,
        &json!({ "items": items, "next_cursor": page.next_cursor }),
    )
}

async fn list_spaces(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    q: Result<Query<PageQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let q = query_of(q)?;
    if q.order.is_some() {
        return Err(invalid("Spaces have no sort order parameter.").into());
    }
    let size = match q.page_size {
        None => 100,
        Some(n) if (1..=200).contains(&n) => n,
        Some(_) => return Err(invalid("page_size must be between 1 and 200.").into()),
    };
    api.gate.ensure_fresh()?;
    let keys = lookup_keys(&api.cursor_keys);
    let page = api
        .gate
        .ads()
        .lookup(
            cs_authz::ads::lookup::LookupRequest {
                tenant: c.tenant,
                principal: c.principal,
                permission: "view",
                type_name: Some(cs_resources::model::TYPE_SPACE),
                within: None,
                page_size: size,
                cursor: q.cursor.as_deref(),
                consistency: c.consistency(),
                aud: &api.aud,
                now_s: now_s(),
                cursor_ttl_s: api.svc.policy().listing_cursor_ttl.as_secs(),
            },
            &keys,
        )
        .await?;
    api.gate.ensure_fresh()?;
    let mut items = Vec::new();
    for id in page.resources {
        if let Ok(r) = api.svc.get(c.tenant, id).await
            && r.state == cs_resources::ResourceState::Active
        {
            items.push(resource_json(&r));
        }
    }
    json_response(
        StatusCode::OK,
        &json!({ "items": items, "next_cursor": page.next_cursor }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpaceBody {
    name: String,
}

/// `POST /api/v2/spaces`: a shared space owned by the caller (`create_shared_space` on
/// `core.tenant`, §5.1; guests are never members, §8.2).
async fn create_space(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let b: SpaceBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let digest = digest(&method, R_SPACES, &[], &body)?;
    let tenant_res = ResourceId::from_uuid(c.tenant.into_uuid()).map_err(Error::internal)?;
    let ctx = ctx_of(&c)?;
    let (created, epoch) = reauth!({
        let started = Instant::now();
        let d = api.require(&c, tenant_res, "create_shared_space").await?;
        let fence = ResourcesApi::fence(std::slice::from_ref(&d), started)?;
        Ok(
            match attempt(
                api.svc
                    .create_space(
                        &api.exec,
                        &ctx,
                        SpaceKind::Shared,
                        &b.name,
                        None,
                        &key,
                        digest,
                        &fence,
                    )
                    .await,
            )? {
                Attempt::Done(cr) => Attempt::Done((cr, d.epoch)),
                Attempt::Fence => Attempt::Fence,
            },
        )
    });
    created_response(&api, &c, &created, epoch)
}

// ---------------------------------------------------------------------------------------------
// Bulk operations
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchMoveBody {
    items: Vec<String>,
    destination: String,
}

/// Execute (or resume) a batch move on behalf of its creator, re-authorizing every item.
async fn run_batch(api: Arc<ResourcesApi>, c: Caller, op: Uuid) {
    if !api.mark_running(op) {
        return;
    }
    let res = async {
        let ctx = ctx_of(&c)?;
        // The destination is stored in the operation record.
        let dest = api
            .svc
            .batch_move_destination(c.tenant, op)
            .await
            .map_err(Error::from)?;
        let dest_t = Target {
            id: dest,
            possible: true,
            urn_type: None,
        };
        let authorize = |item: ResourceId| -> BoxFuture<'_, Result<ResourceFence, ResourceError>> {
            let (api, c, dest_t) = (&api, &c, &dest_t);
            Box::pin(async move {
                let started = Instant::now();
                let t = Target {
                    id: item,
                    possible: true,
                    urn_type: None,
                };
                let a = api
                    .authorize_move(c, &t, dest_t, false)
                    .await
                    .map_err(ResourceError::from_platform)?;
                ResourcesApi::fence(&a.decisions, started).map_err(ResourceError::platform)
            })
        };
        api.svc
            .run_batch_move(&ctx, op, &authorize)
            .await
            .map_err(Error::from)
    }
    .await;
    if let Err(e) = res {
        tracing::warn!(operation_id = %op, code = %e.code(), "batch move run stopped; resumes on the next read by its creator");
    }
    api.mark_done(op);
}

async fn batch_move(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    key: IdempotencyKeyHeader,
    body: Bytes,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let key = require_key(key)?;
    let b: BatchMoveBody =
        parse_body(&headers, &body, false)?.ok_or_else(|| invalid("body required"))?;
    let digest = digest(&method, R_BATCH, &[], &body)?;
    let sc = scope(&c, &key)?;
    let op = derived_operation_id(
        "batch_move",
        &[
            c.tenant.as_bytes().as_slice(),
            c.actor_id.as_bytes().as_slice(),
            key.as_str().as_bytes(),
        ],
    );
    let mut items = Vec::with_capacity(b.items.len());
    for i in &b.items {
        // Items of another tenant or malformed IDs cannot exist; they finish `not_found`.
        let t = api.target(&c, i)?;
        items.push(t.id);
    }
    let dest = api.target(&c, &b.destination)?;
    let stored = match IdempotencyRecords::peek(api.svc.pool(), &sc, digest)
        .await
        .map_err(Error::from)?
    {
        Some(s) => s,
        None => {
            api.svc
                .start_batch_move(&ctx_of(&c)?, op, dest.id, &items)
                .await
                .map_err(Error::from)?;
            let view = json!({ "operation_id": op.to_string(), "state": "accepted" });
            let s = StoredResponse {
                status: StatusCode::ACCEPTED.as_u16(),
                body: serde_json::to_vec(&view).map_err(Error::internal)?,
            };
            IdempotencyRecords::execute(
                api.svc.pool(),
                &sc,
                digest,
                api.idempotency_retention_hours,
                move |_tx| {
                    let s = s.clone();
                    Box::pin(async move { Ok(s) })
                },
            )
            .await
            .map_err(Error::from)?
        }
    };
    tokio::spawn(run_batch(api.clone(), c.clone(), op));
    let v: Value = serde_json::from_slice(&stored.body).map_err(Error::internal)?;
    let mut r = json_response(StatusCode::ACCEPTED, &v)?;
    r.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(&format!("/api/v2/operations/{op}")).map_err(Error::internal)?,
    );
    Ok(r)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpQuery {
    #[serde(default)]
    items_from: Option<i64>,
    #[serde(default)]
    limit: Option<i64>,
}

async fn get_operation(
    Extension(api): Extension<Arc<ResourcesApi>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Path(id): Path<String>,
    q: Result<Query<OpQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<Response, ApiError> {
    let c = api.caller(&method, &uri, &headers).await?;
    let q = q
        .map(|Query(q)| q)
        .map_err(|_| invalid("Invalid query parameters."))?;
    let tenant_res = ResourceId::from_uuid(c.tenant.into_uuid()).map_err(Error::internal)?;
    let auditor = api.check(&c, tenant_res, "audit").await?.allow;
    let Ok(op) = Uuid::parse_str(&id) else {
        return Err(not_found().into());
    };
    let actor: PrincipalId = c.actor()?;
    let v = api
        .svc
        .get_operation(
            c.tenant,
            op,
            actor,
            auditor,
            q.items_from.unwrap_or(0),
            q.limit.unwrap_or(1000),
        )
        .await
        .map_err(Error::from)?;
    // Level-triggered resume: an unfinished operation read by its creator continues here
    // (the original node may have stopped).
    if matches!(v.state, OperationState::Accepted | OperationState::Running)
        && api
            .svc
            .operation_actor(c.tenant, op)
            .await
            .map_err(Error::from)?
            == Some(c.actor_id)
    {
        tokio::spawn(run_batch(api.clone(), c.clone(), op));
    }
    let items: Vec<Value> = v
        .items
        .iter()
        .map(|i| json!({ "index": i.index, "resource_id": i.resource_id.to_string(), "code": i.code }))
        .collect();
    json_response(
        StatusCode::OK,
        &json!({
            "operation_id": v.operation_id.to_string(),
            "kind": v.kind.as_str(),
            "state": v.state.as_str(),
            "item_count": v.item_count,
            "progress": v.progress,
            "items": items,
        }),
    )
}

//! Spaces, resources, listings and operations (M2 contract §8.3).

use crate::request::{
    Caller, Ids, IfMatch, OptionalJson, failed, invalid, require_key, resource as resource_id,
};
use crate::services::Services;
use crate::wire::{
    AcceptedState, AllowDeny, KindBody, NameText, OperationAccepted, Page, ResourceBody, SpaceBody,
    SpacePolicyBody, WithContext,
};
use crate::write::{Done, Outcome, json, with_token};
use axum::extract::{Extension, OriginalUri, Query};
use axum::http::StatusCode;
use axum::response::Response;
use cs_api::openapi::schemars::JsonSchema;
use cs_api::openapi::{
    self, Operation, Parameter, Response as RouteResponse, Route, Uuid as UuidText, endpoint,
};
use cs_api::{ApiError, ApiState, RequestContext};
use cs_authz::decision::{Capabilities, Decision};
use cs_authz::listing::space_of;
use cs_authz::schema::Role;
use cs_authz::write::Need;
use cs_common::error::{Error, ErrorCode};
use cs_common::id::{OperationId, ResourceId, TenantId};
use cs_identity::http::{IdemJson, IdemParts};
use cs_identity::idem::IdemRequest;
use cs_ops::saga::{SagaRecord, SagaState};
use cs_resources::bulk_move::{self, MoveRequest};
use cs_resources::creation::{self, CreateRequest, Creation, Target};
use cs_resources::hierarchy;
use cs_resources::listing::{Order, Sort};
use cs_resources::model::{self, Resource, ResourceState, SpaceKind};
use cs_resources::name::ResourceName;
use cs_resources::{space, types};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json as value};
use std::collections::HashMap;
use std::sync::Arc;
use uuid::Uuid;

type Shared = Extension<Arc<Services>>;

/// The `{id}` of a path.
pub(crate) fn id_parameter(name: &'static str) -> Parameter {
    Parameter::Path {
        name,
        schema: openapi::schema_of::<UuidText>,
    }
}

const CTX_READ: Parameter = Parameter::ConsistencyToken;
const KEY: Parameter = Parameter::IdempotencyKey;
const SAGA_KEY: Parameter = Parameter::IdempotencyKeyRequired;

fn written() -> RouteResponse {
    RouteResponse::json::<WithContext<ResourceBody>>("200").carries_consistency_token()
}

pub(crate) fn routes() -> Vec<Route<ApiState>> {
    let accepted = || RouteResponse::json::<OperationAccepted>("202");
    vec![
        endpoint(
            Operation::get("/spaces", "listSpaces")
                .parameter(Parameter::Cursor)
                .parameter(Parameter::PageSize)
                .parameter(CTX_READ)
                .response(RouteResponse::json::<Page<WithContext<SpaceBody>>>("200"))
                .permission("view, per item")
                .consistency_in()
                .errors(&[]),
            list_spaces,
        ),
        endpoint(
            Operation::post("/spaces", "createSpace")
                .parameter(SAGA_KEY)
                .json_body::<NewSpace>()
                .response(
                    RouteResponse::json::<WithContext<SpaceBody>>("201")
                        .carries_consistency_token(),
                )
                .response(accepted())
                .permission("create_space on core.tenant")
                .saga()
                .consistency_out()
                .errors(&["permission_denied"]),
            create_space,
        ),
        endpoint(
            Operation::get("/spaces/{id}/policy", "getSpacePolicy")
                .parameter(id_parameter("id"))
                .parameter(CTX_READ)
                .response(RouteResponse::json::<SpacePolicyBody>("200"))
                .permission("own")
                .consistency_in()
                .errors(&["not_found", "permission_denied", "resource_trashed"]),
            get_space_policy,
        ),
        endpoint(
            Operation::patch("/spaces/{id}/policy", "updateSpacePolicy")
                .parameter(id_parameter("id"))
                .parameter(Parameter::IfMatch)
                .parameter(KEY)
                .json_body::<SpacePolicyChange>()
                .response(RouteResponse::json::<SpacePolicyBody>("200"))
                .permission("own")
                .errors(&[
                    "not_found",
                    "permission_denied",
                    "resource_trashed",
                    "precondition_failed",
                ]),
            update_space_policy,
        ),
        endpoint(
            Operation::post("/resources", "createResource")
                .parameter(SAGA_KEY)
                .json_body::<NewResource>()
                .response(
                    RouteResponse::json::<WithContext<ResourceBody>>("201")
                        .carries_consistency_token(),
                )
                .response(accepted())
                .permission("create_child on the parent")
                .saga()
                .consistency_out()
                .errors(&[
                    "not_found",
                    "permission_denied",
                    "resource_trashed",
                    "invalid_request/type_not_accepted",
                    "invalid_request/depth_limit",
                ]),
            create_resource,
        ),
        endpoint(
            Operation::get("/resources/{id}", "getResource")
                .parameter(id_parameter("id"))
                .parameter(CTX_READ)
                .response(RouteResponse::json::<ResourceBody>("200"))
                .permission("view")
                .consistency_in()
                .errors(&["not_found", "resource_trashed"]),
            get_resource,
        ),
        endpoint(
            Operation::patch("/resources/{id}", "renameResource")
                .parameter(id_parameter("id"))
                .parameter(Parameter::IfMatch)
                .parameter(KEY)
                .json_body::<Rename>()
                .response(RouteResponse::json::<ResourceBody>("200"))
                .permission("edit")
                .errors(&[
                    "not_found",
                    "permission_denied",
                    "resource_trashed",
                    "precondition_failed",
                ]),
            rename,
        ),
        endpoint(
            Operation::post("/resources/{id}/move", "moveResource")
                .parameter(id_parameter("id"))
                .parameter(Parameter::IfMatch)
                .parameter(KEY)
                .json_body::<Move>()
                .response(written())
                .permission("move on the resource and create_child on the destination")
                .consistency_out()
                .errors(&[
                    "not_found",
                    "permission_denied",
                    "resource_trashed",
                    "precondition_failed",
                    "invalid_request/move_cycle",
                    "invalid_request/type_not_accepted",
                    "permission_denied/cross_space_move_denied",
                    "invalid_request/depth_limit",
                ]),
            move_resource,
        ),
        endpoint(
            Operation::post("/resources/{id}/trash", "trashResource")
                .parameter(id_parameter("id"))
                .parameter(Parameter::IfMatch)
                .parameter(KEY)
                .response(written())
                .permission("trash")
                .consistency_out()
                .errors(&[
                    "not_found",
                    "permission_denied",
                    "resource_trashed",
                    "precondition_failed",
                    "locked",
                    "conflict/invalid_transition",
                ]),
            trash,
        ),
        endpoint(
            Operation::post("/resources/{id}/restore", "restoreResource")
                .parameter(id_parameter("id"))
                .parameter(Parameter::IfMatch)
                .parameter(KEY)
                .optional_json_body::<Restore>()
                .response(written())
                .permission("trash on the resource; create_child on a new parent")
                .consistency_out()
                .errors(&[
                    "not_found",
                    "permission_denied",
                    "conflict/invalid_transition",
                    "resource_trashed",
                    "precondition_failed",
                    "invalid_request/move_cycle",
                    "invalid_request/type_not_accepted",
                    "permission_denied/cross_space_move_denied",
                    "invalid_request/depth_limit",
                ]),
            restore,
        ),
        endpoint(
            Operation::get("/resources/{id}/children", "listChildren")
                .parameter(id_parameter("id"))
                .parameter(Parameter::OptionalQuery {
                    name: "order",
                    values: &["name", "modified"],
                    default: Some("name"),
                })
                .parameter(Parameter::OptionalQuery {
                    name: "direction",
                    values: &["asc", "desc"],
                    default: Some("asc"),
                })
                .parameter(Parameter::Cursor)
                .parameter(Parameter::PageSize)
                .parameter(CTX_READ)
                .response(RouteResponse::json::<Page<ResourceBody>>("200"))
                .permission("view on the folder; each item filtered by view")
                .consistency_in()
                .errors(&[
                    "not_found",
                    "resource_trashed",
                    "invalid_request/cursor_invalid",
                ]),
            list_children,
        ),
        endpoint(
            Operation::get("/trash", "listTrash")
                .parameter(Parameter::Cursor)
                .parameter(Parameter::PageSize)
                .parameter(CTX_READ)
                .response(RouteResponse::json::<Page<ResourceBody>>("200"))
                .permission("trash, per item")
                .consistency_in()
                .errors(&["invalid_request/cursor_invalid"]),
            list_trash,
        ),
        endpoint(
            Operation::post("/bulk/move", "bulkMove")
                .parameter(SAGA_KEY)
                .json_body::<BulkMove>()
                .response(accepted())
                .permission("per item as move")
                .saga()
                .errors(&["not_found", "permission_denied"]),
            bulk_move,
        ),
        endpoint(
            Operation::get("/operations/{id}", "getOperation")
                .parameter(id_parameter("id"))
                .parameter(CTX_READ)
                .response(RouteResponse::json::<OperationBody>("200"))
                .permission("the operation's actor")
                .consistency_in()
                .errors(&["not_found"]),
            get_operation,
        ),
    ]
}

/// `cursor` and `page_size`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Paging {
    pub cursor: Option<String>,
    pub page_size: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChildrenQuery {
    order: Option<OrderText>,
    direction: Option<Direction>,
    cursor: Option<String>,
    page_size: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OrderText {
    Name,
    Modified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Direction {
    Asc,
    Desc,
}

pub(crate) type QueryOf<T> = Result<Query<T>, axum::extract::rejection::QueryRejection>;

pub(crate) fn query<T>(query: QueryOf<T>) -> Result<T, ApiError> {
    let refused = |_| invalid("", "invalid", "The query is not valid for this operation.");
    query.map(|Query(query)| query).map_err(refused)
}

/// Default and largest page (§11).
const PAGE_SIZE: u32 = 100;
const MAX_PAGE_SIZE: u32 = 1_000;

pub(crate) fn page_size(asked: Option<u32>) -> Result<usize, ApiError> {
    let size = asked.unwrap_or(PAGE_SIZE);
    if !(1..=MAX_PAGE_SIZE).contains(&size) {
        let detail = "page_size must be from 1 to 1000.";
        return Err(invalid("/page_size", "invalid", detail));
    }
    Ok(usize::try_from(size).map_err(Error::internal)?)
}

fn name(text: &NameText) -> Result<ResourceName, ApiError> {
    ResourceName::parse(&text.0).map_err(|error| invalid("/name", "invalid", &error.to_string()))
}

impl Services {
    /// Require `permission` at the context of the request.
    pub(crate) async fn require(
        &self,
        caller: &Caller,
        resource: ResourceId,
        permission: &str,
    ) -> Result<Decision, ApiError> {
        let (tenant, principal) = (caller.tenant, caller.principal());
        let decision = self
            .decisions
            .check(tenant, principal, resource, permission, &caller.context)
            .await?;
        decision.require()?;
        Ok(decision)
    }

    async fn kinds(
        &self,
        tenant: TenantId,
        spaces: Vec<Uuid>,
    ) -> Result<HashMap<Uuid, SpaceKind>, ApiError> {
        if spaces.is_empty() {
            return Ok(HashMap::new());
        }
        let read = self.resources.pool.transaction(move |tx| {
            let spaces = spaces.clone();
            Box::pin(async move { space::kinds(tx, tenant, &spaces).await })
        });
        Ok(read.await?)
    }

    pub(crate) async fn body(
        &self,
        resource: &Resource,
        space_id: Uuid,
        capabilities: Capabilities,
    ) -> Result<ResourceBody, ApiError> {
        let own_kind = resource.type_name == types::SPACE;
        let ids = own_kind.then(|| resource.resource_id.into_uuid());
        let kinds = self
            .kinds(resource.tenant_id, ids.into_iter().collect())
            .await?;
        let kind = kinds.get(resource.resource_id.as_uuid()).copied();
        ResourceBody::new(resource, space_id, capabilities, kind)
    }

    /// The answer of a write that changed a resource.
    pub(crate) async fn changed(
        &self,
        caller: &Caller,
        done: &Done,
        with_context: bool,
    ) -> Result<Response, ApiError> {
        let Outcome::Resource { resource, space_id } = &done.result else {
            return Err(failed(ErrorCode::Internal));
        };
        let capabilities = self.capabilities(caller, resource).await;
        let body = self.body(resource, *space_id, capabilities).await?;
        if !with_context {
            return json(StatusCode::OK, &body);
        }
        let token = self.token(caller, done).await?;
        let body = WithContext {
            body,
            consistency_token: Some(token.clone()),
        };
        with_token(json(StatusCode::OK, &body)?, &token)
    }
}

fn space_body(resource: ResourceBody, kind: SpaceKind) -> Option<SpaceBody> {
    let kind = match kind {
        SpaceKind::Personal => KindBody::Personal,
        SpaceKind::Shared => KindBody::Shared,
        SpaceKind::AppPrivate => return None,
    };
    Some(SpaceBody { resource, kind })
}

async fn list_spaces(
    Extension(services): Shared,
    caller: Caller,
    paging: QueryOf<Paging>,
) -> Result<Response, ApiError> {
    let paging = query(paging)?;
    let request = caller.page(page_size(paging.page_size)?, paging.cursor.as_deref());
    services
        .limits
        .listing(caller.tenant, caller.accountable())
        .await?;
    let page = services.listings.spaces(request).await?;
    let ids = page.items.iter().map(|item| item.space_id).collect();
    let kinds = services.kinds(caller.tenant, ids).await?;
    let mut items = Vec::with_capacity(page.items.len());
    for item in &page.items {
        let Some(kind) = kinds.get(&item.space_id).copied() else {
            continue;
        };
        let space = space_body(ResourceBody::of(item, Some(kind))?, kind);
        items.extend(space.map(|body| WithContext {
            body,
            consistency_token: None,
        }));
    }
    let next_cursor = page.next_cursor;
    json(StatusCode::OK, &Page { items, next_cursor })
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct NewSpace {
    name: NameText,
}

async fn create_space(
    Extension(services): Shared,
    caller: Caller,
    IdemJson(body, idem): IdemJson<NewSpace>,
) -> Result<Response, ApiError> {
    let name = name(&body.name)?;
    create(&services, &caller, idem, Target::SharedSpace, name).await
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct NewResource {
    #[schemars(with = "UuidText")]
    parent_id: Uuid,
    #[serde(rename = "type")]
    type_name: String,
    name: NameText,
}

async fn create_resource(
    Extension(services): Shared,
    caller: Caller,
    IdemJson(body, idem): IdemJson<NewResource>,
) -> Result<Response, ApiError> {
    let name = name(&body.name)?;
    let target = Target::Child {
        parent_id: resource_id(body.parent_id)?,
        type_name: body.type_name,
    };
    create(&services, &caller, idem, target, name).await
}

async fn create(
    services: &Services,
    caller: &Caller,
    idem: Option<IdemRequest>,
    target: Target,
    name: ResourceName,
) -> Result<Response, ApiError> {
    let creator = caller.creator()?;
    if creator.link.is_some() && target == Target::SharedSpace {
        return Err(failed(ErrorCode::PermissionDenied));
    }
    let idem = require_key(idem)?;
    services
        .limits
        .write(caller.tenant, caller.accountable())
        .await?;
    let request = CreateRequest {
        tenant: caller.tenant,
        principal: creator.user,
        session: Some(creator.session),
        link: creator.link,
        context: caller.context.clone(),
        digest: caller.digest(&idem),
        key: idem.key,
        target,
        name,
    };
    match creation::create(&services.executor, request, services.saga_wait).await? {
        Creation::Created {
            resource,
            space_id,
            outbox,
            ..
        } => {
            let done = Done::created(*resource, space_id, &outbox);
            created(services, caller, &done).await
        }
        Creation::Pending {
            operation_id,
            committed,
        } => accepted(operation_id, committed),
    }
}

fn accepted(operation: OperationId, committed: bool) -> Result<Response, ApiError> {
    let body = OperationAccepted {
        operation_id: operation.into_uuid(),
        state: if committed {
            AcceptedState::Committed
        } else {
            AcceptedState::Accepted
        },
    };
    json(StatusCode::ACCEPTED, &body)
}

async fn created(services: &Services, caller: &Caller, done: &Done) -> Result<Response, ApiError> {
    let token = services.token(caller, done).await?;
    let consistency_token = Some(token.clone());
    let response = match created_body(services, caller, done).await? {
        Made::Space(body) => json(
            StatusCode::CREATED,
            &WithContext {
                body,
                consistency_token,
            },
        )?,
        Made::Resource(body) => json(
            StatusCode::CREATED,
            &WithContext {
                body,
                consistency_token,
            },
        )?,
    };
    with_token(response, &token)
}

enum Made {
    Space(SpaceBody),
    Resource(ResourceBody),
}

/// A creation answers with what its creator, who owns the new resource, may do with it: the
/// projection does not know the resource yet.
async fn created_body(services: &Services, caller: &Caller, done: &Done) -> Result<Made, ApiError> {
    let Outcome::Resource { resource, space_id } = &done.result else {
        return Err(failed(ErrorCode::Internal));
    };
    let creator = caller.creator()?;
    let owner = resource.owner_id == Some(creator.user.into_uuid());
    // A link has its role on the new item too, and only an editor could create it.
    let role = creator.link.map_or(Role::Owner, |_| Role::Editor);
    let capabilities = if owner {
        let type_name = &resource.type_name;
        let by_link = creator.link.is_some();
        let decisions = &services.decisions;
        let found = decisions.capabilities_of(type_name, role, by_link).await;
        // It exists, so the answer must not fail.
        found.unwrap_or_else(|error| {
            tracing::warn!(%error, type_name, "a creation is answered without permissions");
            Capabilities::default()
        })
    } else {
        Capabilities::default()
    };
    if resource.type_name != types::SPACE {
        let body = ResourceBody::new(resource, *space_id, capabilities, None)?;
        return Ok(Made::Resource(body));
    }
    // Only shared spaces are created by request.
    let kind = SpaceKind::Shared;
    let body = ResourceBody::new(resource, *space_id, capabilities, Some(kind))?;
    let body = space_body(body, kind).ok_or_else(|| failed(ErrorCode::Internal))?;
    Ok(Made::Space(body))
}

async fn get_space_policy(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
) -> Result<Response, ApiError> {
    let (tenant, id) = (caller.tenant, resource_id(id)?);
    services.require(&caller, id, "own").await?;
    let read = services
        .resources
        .pool
        .transaction(move |tx| Box::pin(async move { space::policy(tx, tenant, id).await }));
    json(StatusCode::OK, &policy_body(read.await?))
}

fn policy_body(policy: space::SpacePolicy) -> SpacePolicyBody {
    SpacePolicyBody {
        space_id: policy.space_id.into_uuid(),
        moves_in: policy.moves_in.into(),
        moves_out: policy.moves_out.into(),
        version: policy.version,
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars", extend("minProperties" = 1))]
#[serde(deny_unknown_fields)]
struct SpacePolicyChange {
    #[serde(default, deserialize_with = "crate::wire::present")]
    #[schemars(with = "AllowDeny")]
    moves_in: Option<AllowDeny>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    #[schemars(with = "AllowDeny")]
    moves_out: Option<AllowDeny>,
}

async fn update_space_policy(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
    IfMatch(version): IfMatch,
    IdemJson(body, idem): IdemJson<SpacePolicyChange>,
) -> Result<Response, ApiError> {
    let id = resource_id(id)?;
    if body.moves_in.is_none() && body.moves_out.is_none() {
        return Err(invalid("", "invalid", "Name at least one rule to change."));
    }
    let (moves_in, moves_out) = (
        body.moves_in.map(Into::into),
        body.moves_out.map(Into::into),
    );
    let writer = caller.writer(&services);
    let done = services
        .write(&caller, idem, &[Need::new(id, "own")], move |tx, fence| {
            Box::pin(async move {
                let ctx = writer.context(&fence);
                let (policy, event) =
                    space::change_policy(tx, &ctx, id, moves_in, moves_out, Some(version)).await?;
                Ok(Done::policy(Outcome::SpacePolicy(policy), event))
            })
        })
        .await?;
    let Outcome::SpacePolicy(policy) = done.result else {
        return Err(failed(ErrorCode::Internal));
    };
    json(StatusCode::OK, &policy_body(policy))
}

async fn get_resource(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
) -> Result<Response, ApiError> {
    let (tenant, id) = (caller.tenant, resource_id(id)?);
    let decision = services.require(&caller, id, "view").await?;
    let read = services.resources.pool.transaction(move |tx| {
        Box::pin(async move { model::load(tx, tenant, id, model::Lock::None).await })
    });
    let found = read.await?.ok_or_else(|| failed(ErrorCode::NotFound))?;
    // The row may be newer than the decision.
    match found.state {
        ResourceState::Active => {}
        ResourceState::Trashed => return Err(failed(ErrorCode::ResourceTrashed)),
        _ => return Err(failed(ErrorCode::NotFound)),
    }
    let body = services
        .body(&found, space_of(&decision), decision.capabilities)
        .await?;
    json(StatusCode::OK, &body)
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct Rename {
    name: NameText,
}

async fn rename(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
    IfMatch(version): IfMatch,
    IdemJson(body, idem): IdemJson<Rename>,
) -> Result<Response, ApiError> {
    let id = resource_id(id)?;
    let name = Arc::new(name(&body.name)?);
    let writer = caller.writer(&services);
    let done = services
        .write(
            &caller,
            idem,
            &[Need::in_trash(id, "edit")],
            move |tx, fence| {
                let name = name.clone();
                Box::pin(async move {
                    let ctx = writer.context(&fence);
                    let written = hierarchy::rename(tx, &ctx, id, &name, Some(version)).await?;
                    Ok(Done::resource(written))
                })
            },
        )
        .await?;
    services.changed(&caller, &done, false).await
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct Move {
    #[schemars(with = "UuidText")]
    parent_id: Uuid,
}

async fn move_resource(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
    IfMatch(version): IfMatch,
    IdemJson(body, idem): IdemJson<Move>,
) -> Result<Response, ApiError> {
    let (id, parent) = (resource_id(id)?, resource_id(body.parent_id)?);
    let needs = [
        Need::in_trash(id, "move"),
        Need::in_trash(parent, "create_child"),
    ];
    let writer = caller.writer(&services);
    let done = services
        .write(&caller, idem, &needs, move |tx, fence| {
            Box::pin(async move {
                let ctx = writer.context(&fence);
                let written = hierarchy::move_to(tx, &ctx, id, parent, Some(version)).await?;
                Ok(Done::resource(written))
            })
        })
        .await?;
    services.changed(&caller, &done, true).await
}

async fn trash(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
    IfMatch(version): IfMatch,
    idem: IdemParts,
) -> Result<Response, ApiError> {
    let id = resource_id(id)?;
    let idem = idem.absent_body()?;
    let writer = caller.writer(&services);
    let done = services
        .write(
            &caller,
            idem,
            &[Need::in_trash(id, "trash")],
            move |tx, fence| {
                Box::pin(async move {
                    let ctx = writer.context(&fence);
                    let written = hierarchy::trash(tx, &ctx, id, Some(version)).await?;
                    Ok(Done::resource(written))
                })
            },
        )
        .await?;
    services.changed(&caller, &done, true).await
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct Restore {
    #[serde(default, deserialize_with = "crate::wire::present")]
    #[schemars(with = "UuidText")]
    parent_id: Option<Uuid>,
}

async fn restore(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
    IfMatch(version): IfMatch,
    OptionalJson(body, idem): OptionalJson<Restore>,
) -> Result<Response, ApiError> {
    let id = resource_id(id)?;
    let parent = body.parent_id.map(resource_id).transpose()?;
    let mut needs = vec![Need::in_trash(id, "trash")];
    needs.extend(parent.map(|parent| Need::in_trash(parent, "create_child")));
    let writer = caller.writer(&services);
    let done = services
        .write(&caller, idem, &needs, move |tx, fence| {
            Box::pin(async move {
                let ctx = writer.context(&fence);
                let written = hierarchy::restore(tx, &ctx, id, parent, Some(version)).await?;
                Ok(Done::resource(written))
            })
        })
        .await?;
    services.changed(&caller, &done, true).await
}

async fn list_children(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
    asked: QueryOf<ChildrenQuery>,
) -> Result<Response, ApiError> {
    let asked = query(asked)?;
    let folder = resource_id(id)?;
    let sort = Sort {
        order: match asked.order.unwrap_or(OrderText::Name) {
            OrderText::Name => Order::Name,
            OrderText::Modified => Order::Modified,
        },
        descending: asked.direction == Some(Direction::Desc),
    };
    let request = caller.page(page_size(asked.page_size)?, asked.cursor.as_deref());
    services
        .limits
        .listing(caller.tenant, caller.accountable())
        .await?;
    let page = services.listings.children(request, folder, sort).await?;
    listed(page)
}

async fn list_trash(
    Extension(services): Shared,
    caller: Caller,
    paging: QueryOf<Paging>,
) -> Result<Response, ApiError> {
    let paging = query(paging)?;
    let request = caller.page(page_size(paging.page_size)?, paging.cursor.as_deref());
    services
        .limits
        .listing(caller.tenant, caller.accountable())
        .await?;
    let page = services.listings.trash(request).await?;
    listed(page)
}

fn listed(page: cs_authz::listing::Page) -> Result<Response, ApiError> {
    // In the trash, a space is a shared one: no other kind gets there.
    let kind = Some(SpaceKind::Shared);
    let items = page.items.iter().map(|item| ResourceBody::of(item, kind));
    let items = items.collect::<Result<Vec<_>, _>>()?;
    let next_cursor = page.next_cursor;
    json(StatusCode::OK, &Page { items, next_cursor })
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct BulkMove {
    #[schemars(with = "Vec<UuidText>", length(min = 1, max = 1000))]
    items: Vec<Uuid>,
    #[schemars(with = "UuidText")]
    parent_id: Uuid,
}

async fn bulk_move(
    Extension(services): Shared,
    caller: Caller,
    IdemJson(body, idem): IdemJson<BulkMove>,
) -> Result<Response, ApiError> {
    let member = caller.member()?;
    let idem = require_key(idem)?;
    services
        .limits
        .write(caller.tenant, caller.accountable())
        .await?;
    if !(1..=bulk_move::MAX_ITEMS).contains(&body.items.len()) {
        let detail = "Name 1 to 1000 items.";
        return Err(invalid("/items", "invalid", detail));
    }
    let items = body.items.into_iter().map(ResourceId::from_uuid);
    let items = items
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid("/items", "invalid", "An item is not a resource ID."))?;
    let parent = resource_id(body.parent_id)?;
    let request = MoveRequest {
        tenant: caller.tenant,
        principal: caller.principal_id()?,
        session: Some(member.session),
        context: caller.context.clone(),
        key: idem.key,
        digest: idem.digest,
        items,
        parent,
    };
    // Refused at once where it can be. The saga decides again, and what a repeated key gets back is
    // its operation, whatever has become of the destination since.
    let known = bulk_move::find(&services.executor, &request).await?;
    let operation = match known {
        Some(operation) => operation,
        None => {
            services.require(&caller, parent, "create_child").await?;
            bulk_move::start(&services.executor, request).await?
        }
    };
    accepted(operation, false)
}

#[derive(Debug, Clone, Copy, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(rename_all = "snake_case")]
enum OperationState {
    Accepted,
    Committed,
    Completed,
    Failed,
}

#[derive(Debug, Serialize)]
struct ProgressBody {
    done: usize,
    total: usize,
}

fn progress(
    _: &mut cs_api::openapi::schemars::generate::SchemaGenerator,
) -> cs_api::openapi::schemars::Schema {
    cs_api::openapi::schemars::json_schema!({
        "type": "object",
        "properties": { "done": { "type": "integer" }, "total": { "type": "integer" } },
    })
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
struct OperationBody {
    #[schemars(with = "UuidText")]
    id: Uuid,
    #[serde(rename = "type")]
    type_name: String,
    state: OperationState,
    /// What the request would have answered, or a problem.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "anything")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "progress")]
    progress: Option<ProgressBody>,
}

fn anything(
    _: &mut cs_api::openapi::schemars::generate::SchemaGenerator,
) -> cs_api::openapi::schemars::Schema {
    cs_api::openapi::schemars::json_schema!({})
}

async fn get_operation(
    Extension(services): Shared,
    Extension(request): Extension<RequestContext>,
    OriginalUri(uri): OriginalUri,
    caller: Caller,
    Ids([id]): Ids<1>,
) -> Result<Response, ApiError> {
    let missing = || failed(ErrorCode::NotFound);
    let operation = OperationId::from_uuid(id).map_err(|_| missing())?;
    let record = services.executor.load(caller.tenant, operation).await?;
    // Another user's operation, or one of the system's, does not exist for the caller.
    // A link shows its user only what they started through it.
    let link = match record.saga_type.as_str() {
        creation::SAGA_TYPE => creation::link_of(&record)?,
        _ => None,
    };
    let creator = caller.creator().map_err(|_| missing())?;
    if record.actor != creator.user || (creator.link.is_some() && creator.link != link) {
        return Err(missing());
    }
    let problem = |error: &Error| {
        let domain = &services.deployment_domain;
        let problem = error.to_problem(domain, uri.path(), &request.request_id);
        serde_json::to_value(problem).map_err(Error::internal)
    };
    let mut body = OperationBody {
        id,
        type_name: record.saga_type.clone(),
        state: match record.state {
            SagaState::Completed => OperationState::Completed,
            SagaState::Compensated => OperationState::Failed,
            _ if has_pivoted(&record) => OperationState::Committed,
            _ => OperationState::Accepted,
        },
        result: None,
        progress: None,
    };
    let failure = record
        .doc
        .problem
        .as_ref()
        .map(|problem| problem.to_error());
    match record.saga_type.as_str() {
        creation::SAGA_TYPE if record.state == SagaState::Completed => {
            if let Creation::Created {
                resource,
                space_id,
                outbox,
                ..
            } = creation::outcome(record)?
            {
                let done = Done::created(*resource, space_id, &outbox);
                let made = match created_body(&services, &caller, &done).await? {
                    Made::Space(space) => serde_json::to_value(space),
                    Made::Resource(resource) => serde_json::to_value(resource),
                };
                body.result = Some(made.map_err(Error::internal)?);
            }
        }
        _ if record.state == SagaState::Compensated => {
            let rolled_back = || {
                Error::new(ErrorCode::Conflict)
                    .with_detail("The operation was rolled back. Retry with a new Idempotency-Key.")
            };
            body.result = Some(problem(&failure.unwrap_or_else(rolled_back))?);
        }
        bulk_move::SAGA_TYPE => {
            let pool = &services.resources.pool;
            if let Some(found) = bulk_move::progress(pool, caller.tenant, operation).await? {
                body.progress = Some(ProgressBody {
                    done: found.items.len(),
                    total: found.total,
                });
                if matches!(body.state, OperationState::Completed) {
                    let mut items = Vec::with_capacity(found.items.len());
                    for (item, error) in found.items {
                        let error = error.map(|error| problem(&error.into())).transpose()?;
                        items.push(value!({ "resource_id": item, "problem": error }));
                    }
                    body.result = Some(value!({ "items": items }));
                }
            }
        }
        _ => {}
    }
    json(StatusCode::OK, &body)
}

fn has_pivoted(record: &SagaRecord) -> bool {
    let pivot = record
        .doc
        .steps
        .iter()
        .find(|step| step.name == record.pivot);
    pivot.is_some_and(|step| step.done.is_some())
}

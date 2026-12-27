//! Shares, inheritance and permission checks (M2 contract §8.4).

use crate::request::{Caller, Ids, IfMatch, failed, invalid, resource as resource_id};
use crate::resources::{Paging, QueryOf, id_parameter, page_size, query};
use crate::services::Services;
use crate::wire::{
    ConsistencyOnly, Page, Permission, ResourceBody, RoleBody, ShareBody, SubjectBody, SubjectKind,
    WithContext, expiry,
};
use crate::write::{Done, Outcome, json, with_token};
use axum::extract::Extension;
use axum::http::StatusCode;
use axum::response::Response;
use cs_api::openapi::schemars::JsonSchema;
use cs_api::openapi::{
    Operation, Parameter, Response as RouteResponse, Route, Timestamp, Uuid as UuidText, endpoint,
};
use cs_api::{ApiError, ApiState};
use cs_authz::cursor::Scope;
use cs_authz::decision::Decision;
use cs_authz::write::Need;
use cs_common::error::{Error, ErrorCode};
use cs_common::id::{GroupId, ResourceId, TenantId, UserId, new_v7};
use cs_identity::admin::{UserKind, UserStatus};
use cs_identity::http::{IdemJson, IdemParts};
use cs_resources::sharing::{self, Ending, MAX_MESSAGE_BYTES, NewRole, NewShare, Role, Subject};
use futures::{StreamExt, TryStreamExt};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use uuid::Uuid;

type Shared = Extension<Arc<Services>>;

/// Resources of one `POST /authz/check` that are decided at the same time.
const PARALLEL_CHECKS: usize = 4;
const MAX_CHECKS: usize = 50;

pub(crate) fn routes() -> Vec<Route<ApiState>> {
    let key = Parameter::IdempotencyKey;
    let share = |status| RouteResponse::json::<ShareBody>(status).carries_consistency_token();
    vec![
        endpoint(
            Operation::get("/resources/{id}/shares", "listShares")
                .parameter(id_parameter("id"))
                .parameter(Parameter::Cursor)
                .parameter(Parameter::PageSize)
                .parameter(Parameter::ConsistencyToken)
                .response(RouteResponse::json::<Page<ShareBody>>("200"))
                .permission("view_shares")
                .consistency_in()
                .errors(&["not_found", "permission_denied"]),
            list_shares,
        ),
        endpoint(
            Operation::post("/resources/{id}/shares", "createShare")
                .parameter(id_parameter("id"))
                .parameter(key)
                .json_body::<ShareRequest>()
                .response(share("201"))
                .permission("share (the Owner role also needs own)")
                .step_up_when("when the subject is a guest, or a group with one")
                .consistency_out()
                .errors(&[
                    "not_found",
                    "permission_denied",
                    "resource_trashed",
                    "permission_denied/external_sharing_disabled",
                    "quota_exceeded",
                ]),
            create_share,
        ),
        endpoint(
            Operation::patch("/resources/{id}/shares/{share_id}", "updateShare")
                .parameter(id_parameter("id"))
                .parameter(id_parameter("share_id"))
                .parameter(key)
                .json_body::<RoleChange>()
                .response(share("200"))
                .permission("share")
                .step_up_when("when the role of a guest, or of a group with one, is raised")
                .consistency_out()
                .errors(&[
                    "not_found",
                    "permission_denied",
                    "permission_denied/external_sharing_disabled",
                ]),
            update_share,
        ),
        endpoint(
            Operation::delete("/resources/{id}/shares/{share_id}", "revokeShare")
                .parameter(id_parameter("id"))
                .parameter(id_parameter("share_id"))
                .parameter(key)
                .response(consistency_only())
                .permission("share")
                .consistency_out()
                .errors(&["not_found", "permission_denied"]),
            revoke_share,
        ),
        endpoint(
            Operation::put("/resources/{id}/inheritance", "setInheritance")
                .parameter(id_parameter("id"))
                .parameter(Parameter::IfMatch)
                .parameter(key)
                .json_body::<Inheritance>()
                .response(
                    RouteResponse::json::<WithContext<ResourceBody>>("200")
                        .carries_consistency_token(),
                )
                .permission("manage_inheritance")
                .consistency_out()
                .errors(&["not_found", "permission_denied", "precondition_failed"]),
            set_inheritance,
        ),
        endpoint(
            Operation::post("/authz/check", "authzCheck")
                .parameter(Parameter::ConsistencyToken)
                .json_body::<Checks>()
                .response(RouteResponse::json::<Results>("200"))
                .permission("none beyond authentication")
                .consistency_in()
                .errors(&[]),
            check,
        ),
    ]
}

pub(crate) fn consistency_only() -> RouteResponse {
    RouteResponse::json::<ConsistencyOnly>("200").carries_consistency_token()
}

impl Services {
    /// The answer of a write that leaves nothing to show.
    pub(crate) async fn context_only(
        &self,
        caller: &Caller,
        done: &Done,
    ) -> Result<Response, ApiError> {
        self.only_token(&self.token(caller, done).await?)
    }

    pub(crate) fn only_token(&self, token: &str) -> Result<Response, ApiError> {
        let body = ConsistencyOnly {
            consistency_token: token.to_owned(),
        };
        with_token(json(StatusCode::OK, &body)?, token)
    }

    async fn shared(
        &self,
        caller: &Caller,
        status: StatusCode,
        done: &Done,
    ) -> Result<Response, ApiError> {
        let Outcome::Share(share) = &done.result else {
            return Err(failed(ErrorCode::Internal));
        };
        let token = self.token(caller, done).await?;
        let mut body = share.clone();
        body.consistency_token = Some(token.clone());
        with_token(json(status, &body)?, &token)
    }

    /// Whether `subject` can be given something: a user who can still sign in, and whether it is a
    /// guest, or a group. `not_found` otherwise.
    pub(crate) async fn is_guest(
        &self,
        tenant: TenantId,
        subject: SubjectBody,
    ) -> Result<bool, ApiError> {
        let missing = || failed(ErrorCode::NotFound);
        match subject.kind {
            SubjectKind::User => {
                let user = UserId::from_uuid(subject.id).map_err(|_| missing())?;
                let user = self.admin.user(tenant, user).await?;
                let user = user.filter(|user| user.status != UserStatus::Disabled);
                Ok(user.ok_or_else(missing)?.kind == UserKind::Guest)
            }
            SubjectKind::Group => {
                let group = GroupId::from_uuid(subject.id).map_err(|_| missing())?;
                self.admin.group(tenant, group).await?.ok_or_else(missing)?;
                Ok(false)
            }
        }
    }
}

impl Services {
    /// Whether something given to `subject` leaves the tenant (§5.1): to a guest, or to a group with
    /// a guest in it.
    async fn is_external(&self, tenant: TenantId, subject: SubjectBody) -> Result<bool, ApiError> {
        Ok(self.is_guest(tenant, subject).await?
            || self.holds_guest(tenant, subject.into()).await?)
    }

    /// Whether `subject` is a guest or a group with one, whatever has become of them.
    pub(crate) async fn holds_guest(
        &self,
        tenant: TenantId,
        subject: Subject,
    ) -> Result<bool, ApiError> {
        let invalid = |error| ApiError::from(Error::internal(error));
        Ok(match subject {
            Subject::User(id) => {
                let user = UserId::from_uuid(id).map_err(invalid)?;
                let user = self.admin.user(tenant, user).await?;
                user.is_some_and(|user| user.kind == UserKind::Guest)
            }
            Subject::Group(id) => {
                let group = GroupId::from_uuid(id).map_err(invalid)?;
                self.admin.has_guest(tenant, group).await?
            }
        })
    }
}

async fn list_shares(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
    paging: QueryOf<Paging>,
) -> Result<Response, ApiError> {
    let paging = query(paging)?;
    let size = page_size(paging.page_size)?;
    let (tenant, id) = (caller.tenant, resource_id(id)?);
    services
        .limits
        .listing(tenant, caller.accountable())
        .await?;
    let scope = Scope::Shares(id.into_uuid());
    let (after, context) = services
        .listings
        .resume(&caller.page(size, paging.cursor.as_deref()), scope)
        .await?;
    let after = after.map_or(Uuid::nil(), |(_, share)| share);
    let decision = services
        .decisions
        .check(tenant, caller.principal(), id, "view_shares", &context)
        .await?;
    decision.require()?;
    let wanted = i64::try_from(size + 1).map_err(Error::internal)?;
    let read = services.resources.pool.transaction(move |tx| {
        Box::pin(async move { sharing::shares(tx, tenant, id, after, wanted).await })
    });
    let mut found = read.await?;
    let more = found.len() > size;
    found.truncate(size);
    let next_cursor = match found.last().filter(|_| more) {
        Some(last) => {
            let request = caller.page(size, None);
            let listings = &services.listings;
            Some(
                listings
                    .pause(&request, scope, (Vec::new(), last.share_id), &context)
                    .await?,
            )
        }
        None => None,
    };
    let items = found.iter().map(ShareBody::new);
    let items = items.collect::<Result<Vec<_>, _>>()?;
    json(StatusCode::OK, &Page { items, next_cursor })
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct ShareRequest {
    subject: SubjectBody,
    role: RoleBody,
    #[serde(default, deserialize_with = "crate::wire::present")]
    #[schemars(with = "String")]
    message: Option<String>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    #[schemars(with = "Timestamp")]
    expires_at: Option<String>,
}

/// What a change of `role` needs: only an owner deals with owners.
fn needs(resource: ResourceId, owners: bool) -> Vec<Need> {
    let mut needs = vec![Need::new(resource, "share")];
    needs.extend(owners.then(|| Need::new(resource, "own")));
    needs
}

async fn create_share(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
    IdemJson(body, idem): IdemJson<ShareRequest>,
) -> Result<Response, ApiError> {
    let id = resource_id(id)?;
    let member = caller.member()?;
    let too_long = |message: &String| message.len() > MAX_MESSAGE_BYTES;
    if body.message.as_ref().is_some_and(too_long) {
        let detail = "A message has at most 4096 bytes.";
        return Err(invalid("/message", "invalid", detail));
    }
    services.count_write(&caller).await?;
    // A repeat gets its first answer, whatever has become of the subject or of the fresh
    // authentication since (§8.1).
    if let Some(done) = services.earlier(&caller, idem.as_ref()).await? {
        return services.shared(&caller, StatusCode::CREATED, &done).await;
    }
    let expires_at_us = expiry(body.expires_at.as_deref())?;
    let role = Role::from(body.role);
    let needs = needs(id, role == Role::Owner);
    // Whoever may not share learns nothing about who the share is for.
    for need in &needs {
        services
            .require(&caller, need.resource, need.permission)
            .await?;
    }
    let to_guest = services.is_external(caller.tenant, body.subject).await?;
    if to_guest {
        services.auth.require_step_up(member.claims).await?;
    }
    let new = Arc::new(NewShare {
        share_id: new_v7().map_err(Error::internal)?,
        subject: body.subject.into(),
        to_guest,
        role,
        message: body.message,
        expires_at_us,
    });
    let writer = caller.writer(&services);
    let done = services
        .write_counted(&caller, idem, &needs, move |tx, fence| {
            let new = new.clone();
            Box::pin(async move {
                let ctx = writer.context(&fence);
                let (share, written) = sharing::create_share(tx, &ctx, id, &new).await?;
                Ok(Done::new(share_outcome(&share)?, &written))
            })
        })
        .await?;
    services.shared(&caller, StatusCode::CREATED, &done).await
}

fn share_outcome(share: &sharing::Share) -> Result<Outcome, cs_db::DbError> {
    let body = ShareBody::new(share).map_err(|error| cs_db::DbError::app(*error.0))?;
    Ok(Outcome::Share(body))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct RoleChange {
    role: RoleBody,
}

impl Services {
    /// A share as it is now. Only to know what a change of it needs: the write checks it again.
    async fn share_now(
        &self,
        tenant: TenantId,
        resource: ResourceId,
        share: Uuid,
    ) -> Result<Option<sharing::Share>, ApiError> {
        let read = self.resources.pool.transaction(move |tx| {
            Box::pin(async move { sharing::share(tx, tenant, resource, share).await })
        });
        Ok(read.await?)
    }
}

async fn update_share(
    Extension(services): Shared,
    caller: Caller,
    Ids([id, share]): Ids<2>,
    IdemJson(body, idem): IdemJson<RoleChange>,
) -> Result<Response, ApiError> {
    let id = resource_id(id)?;
    let member = caller.member()?;
    let role = Role::from(body.role);
    let now = services.share_now(caller.tenant, id, share).await?;
    let seen = now.as_ref().map(|now| now.role);
    let owners = role == Role::Owner || seen == Some(Role::Owner);
    // Raising a role gives a guest more, as a new share would.
    let raised = now.filter(|now| role > now.role);
    let to_guest = match raised {
        Some(now) => services.holds_guest(caller.tenant, now.subject).await?,
        None => false,
    };
    let needs = needs(id, owners);
    if to_guest && services.earlier(&caller, idem.as_ref()).await?.is_none() {
        // Whoever may not share learns nothing about who the share is for.
        for need in &needs {
            services
                .require(&caller, need.resource, need.permission)
                .await?;
        }
        services.auth.require_step_up(member.claims).await?;
    }
    let writer = caller.writer(&services);
    let done = services
        .write(&caller, idem, &needs, move |tx, fence| {
            Box::pin(async move {
                let ctx = writer.context(&fence);
                let new = NewRole {
                    role,
                    seen,
                    may_own: owners,
                    to_guest,
                };
                let changed = sharing::change_role(tx, &ctx, id, share, new);
                let (share, written) = changed.await?;
                Ok(Done::new(share_outcome(&share)?, &written))
            })
        })
        .await?;
    services.shared(&caller, StatusCode::OK, &done).await
}

async fn revoke_share(
    Extension(services): Shared,
    caller: Caller,
    Ids([id, share]): Ids<2>,
    idem: IdemParts,
) -> Result<Response, ApiError> {
    let id = resource_id(id)?;
    let idem = idem.absent_body()?;
    let owners = services
        .share_now(caller.tenant, id, share)
        .await?
        .is_some_and(|share| share.role == Role::Owner);
    let needs: Vec<Need> = needs(id, owners).into_iter().map(in_trash).collect();
    let writer = caller.writer(&services);
    let done = services
        .write(&caller, idem, &needs, move |tx, fence| {
            Box::pin(async move {
                let ctx = writer.context(&fence);
                let written =
                    sharing::end_share(tx, &ctx, id, share, Ending::Revoked, owners).await?;
                Ok(Done::new(Outcome::Nothing, &written))
            })
        })
        .await?;
    services.context_only(&caller, &done).await
}

/// Access can be taken away from what is in the trash.
pub(crate) fn in_trash(mut need: Need) -> Need {
    need.in_trash = true;
    need
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct Inheritance {
    inherit: bool,
}

async fn set_inheritance(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
    IfMatch(version): IfMatch,
    IdemJson(body, idem): IdemJson<Inheritance>,
) -> Result<Response, ApiError> {
    let id = resource_id(id)?;
    let inherit = body.inherit;
    let writer = caller.writer(&services);
    let needs = [Need::new(id, "manage_inheritance")];
    let done = services
        .write(&caller, idem, &needs, move |tx, fence| {
            Box::pin(async move {
                let ctx = writer.context(&fence);
                let changed = sharing::set_inheritance(tx, &ctx, id, inherit, Some(version));
                Ok(Done::resource(changed.await?))
            })
        })
        .await?;
    services.changed(&caller, &done, true).await
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
struct CheckItem {
    #[schemars(with = "UuidText")]
    resource_id: Uuid,
    permission: Permission,
    /// In results only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "bool")]
    allowed: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct Checks {
    #[schemars(length(min = 1, max = 50))]
    checks: Vec<CheckItem>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
struct Results {
    results: Vec<CheckItem>,
}

/// One decision for each resource says everything about it.
async fn check(
    Extension(services): Shared,
    caller: Caller,
    cs_api::JsonBody(body): cs_api::JsonBody<Checks>,
) -> Result<Response, ApiError> {
    if !(1..=MAX_CHECKS).contains(&body.checks.len()) {
        return Err(invalid("/checks", "invalid", "Name 1 to 50 checks."));
    }
    let resources: BTreeSet<Uuid> = body.checks.iter().map(|one| one.resource_id).collect();
    let resources = resources.into_iter().map(ResourceId::from_uuid);
    // Anything that is not a resource ID names nothing, so nothing is allowed on it.
    let resources: Vec<ResourceId> = resources.filter_map(Result::ok).collect();
    let decide = async |resource: ResourceId| {
        let (tenant, principal) = (caller.tenant, caller.principal());
        let decision = services
            .decisions
            .check(tenant, principal, resource, "view", &caller.context)
            .await?;
        Ok::<_, ApiError>((resource.into_uuid(), decision))
    };
    let decisions: HashMap<Uuid, Decision> = futures::stream::iter(resources)
        .map(decide)
        .buffered(PARALLEL_CHECKS)
        .try_collect()
        .await?;
    let allowed = |one: &CheckItem| {
        let decision = decisions.get(&one.resource_id);
        decision.is_some_and(|decision| {
            let mut names = decision.capabilities.names();
            decision.visible && !decision.trashed && names.any(|n| n == one.permission.as_str())
        })
    };
    let results = body.checks.iter().map(|one| CheckItem {
        allowed: Some(allowed(one)),
        ..*one
    });
    let results = results.collect();
    json(StatusCode::OK, &Results { results })
}

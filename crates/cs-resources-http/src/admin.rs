//! Tenant administration (M2 contract §8.6) and the directory (§8.5). Users and groups are changed
//! in the identity domain, roles and policy in the resources domain.

use crate::request::{
    Caller, Ids, IfMatch, Member as Signed, failed, invalid, resource as resource_id,
};
use crate::resources::{QueryOf, id_parameter, page_size, query};
use crate::services::Services;
use crate::sharing::consistency_only;
use crate::wire::{
    AllowDeny, Items, KindOnly, Page, Permission, SubjectBody, SubjectKind, WithContext, timestamp,
};
use crate::write::{Done, Outcome, json, with_token};
use axum::extract::{Extension, Path};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use cs_api::openapi::schemars::JsonSchema;
use cs_api::openapi::{
    self, Nullable, Operation, Parameter, Response as RouteResponse, Route, Timestamp,
    Uuid as UuidText, endpoint,
};
use cs_api::{ApiError, ApiState};
use cs_authz::context::Affected;
use cs_authz::cursor::Scope;
use cs_authz::decision::Capabilities;
use cs_authz::write::Need;
use cs_common::error::{Error, ErrorCode};
use cs_common::id::{GroupId, ResourceId, TenantId, UserId};
use cs_common::vector::{DomainId, VectorComponent};
use cs_identity::admin::{
    GroupRecord, Member, NewUser, UserKind, UserStatus, checked_email, valid_name,
};
use cs_identity::administration::{Administrator, Change, Changed, UserUpdate};
use cs_identity::directory::{Account, UserFilter};
use cs_identity::http::{IdemJson, IdemParts};
use cs_identity::idem::{Idem, IdemRequest, user_principal};
use cs_resources::provisioning;
use cs_resources::sharing::{self, Subject, TenantRole};
use cs_resources::tenant_policy::{self, TenantPolicy};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::sync::Arc;
use uuid::Uuid;

type Shared = Extension<Arc<Services>>;

/// Most people a guest sees in the directory.
const MAX_COLLABORATORS: i64 = 1_000;

const READ: &str = "admin_read on core.tenant";
const WRITE: &str = "admin_write on core.tenant";

pub(crate) fn routes() -> Vec<Route<ApiState>> {
    let key = Parameter::IdempotencyKey;
    let id = || id_parameter("id");
    let role = || Parameter::Path {
        name: "role",
        schema: openapi::schema_of::<RoleName>,
    };
    let with_context = || RouteResponse::no_content("204").carries_consistency_token();
    let read = |operation: Operation| operation.permission(READ);
    let write = |operation: Operation| operation.parameter(key).permission(WRITE).step_up();
    let paged = |operation: Operation| {
        operation
            .parameter(Parameter::Cursor)
            .parameter(Parameter::PageSize)
    };
    let denied = &["permission_denied", "not_found"];
    vec![
        endpoint(
            paged(
                Operation::get("/directory/users", "listDirectoryUsers")
                    .parameter(Parameter::Query),
            )
            .parameter(Parameter::ConsistencyToken)
            .response(RouteResponse::json::<Page<DirectoryUser>>("200"))
            .permission(
                "tenant member; guests see only people they share resources with (OQ-M2-13)",
            )
            .consistency_in()
            .errors(&[]),
            directory_users,
        ),
        endpoint(
            paged(
                Operation::get("/directory/groups", "listDirectoryGroups")
                    .parameter(Parameter::Query),
            )
            .parameter(Parameter::ConsistencyToken)
            .response(RouteResponse::json::<Page<DirectoryGroup>>("200"))
            .permission("tenant member; guests get an empty page")
            .consistency_in()
            .errors(&[]),
            directory_groups,
        ),
        endpoint(
            read(paged(
                Operation::get("/admin/users", "adminListUsers")
                    .parameter(Parameter::Query)
                    .parameter(Parameter::OptionalQuery {
                        name: "kind",
                        values: &["member", "guest"],
                        default: None,
                    }),
            ))
            .response(RouteResponse::json::<Page<AdminUser>>("200"))
            .errors(denied),
            list_users,
        ),
        endpoint(
            write(Operation::post("/admin/users", "adminCreateUser"))
                .json_body::<NewUserBody>()
                .response(RouteResponse::json::<AdminUser>("201"))
                .errors(&["permission_denied", "not_found", "conflict"]),
            create_user,
        ),
        endpoint(
            read(Operation::get("/admin/users/{id}", "adminGetUser").parameter(id()))
                .response(RouteResponse::json::<AdminUser>("200"))
                .errors(denied),
            get_user,
        ),
        endpoint(
            write(
                Operation::patch("/admin/users/{id}", "adminUpdateUser")
                    .parameter(id())
                    .parameter(Parameter::IfMatch),
            )
            .json_body::<UserChange>()
            .response(
                RouteResponse::json::<WithContext<AdminUser>>("200").carries_consistency_token(),
            )
            .consistency_out()
            .errors(&[
                "permission_denied",
                "not_found",
                "precondition_failed",
                "conflict/invalid_transition",
            ]),
            update_user,
        ),
        endpoint(
            write(
                Operation::post("/admin/users/{id}/setup-link", "adminCreateSetupLink")
                    .parameter(id()),
            )
            .response(RouteResponse::json::<SetupLink>("201"))
            .errors(&[
                "permission_denied",
                "not_found",
                "conflict/invalid_transition",
            ]),
            setup_link,
        ),
        endpoint(
            write(
                Operation::post("/admin/users/{id}/recovery", "adminStartRecovery").parameter(id()),
            )
            .response(RouteResponse::json::<Recovery>("201"))
            .errors(denied),
            recovery,
        ),
        endpoint(
            read(paged(
                Operation::get("/admin/groups", "adminListGroups").parameter(Parameter::Query),
            ))
            .response(RouteResponse::json::<Page<DirectoryGroup>>("200"))
            .errors(denied),
            list_groups,
        ),
        endpoint(
            write(Operation::post("/admin/groups", "adminCreateGroup"))
                .json_body::<NewGroup>()
                .response(RouteResponse::json::<DirectoryGroup>("201"))
                .errors(&["permission_denied", "not_found", "conflict"]),
            create_group,
        ),
        endpoint(
            read(paged(
                Operation::get("/admin/groups/{id}/members", "adminListGroupMembers")
                    .parameter(id()),
            ))
            .response(RouteResponse::json::<Page<SubjectBody>>("200"))
            .errors(denied),
            list_members,
        ),
        endpoint(
            write(
                Operation::put(
                    "/admin/groups/{id}/members/{member_id}",
                    "adminAddGroupMember",
                )
                .parameter(id())
                .parameter(id_parameter("member_id")),
            )
            .json_body::<KindOnly>()
            .response(with_context())
            .consistency_out()
            .errors(&[
                "permission_denied",
                "not_found",
                "invalid_request/group_cycle",
                "invalid_request/group_complexity_limit",
                "permission_denied/external_sharing_disabled",
            ]),
            add_member,
        ),
        endpoint(
            write(
                Operation::delete(
                    "/admin/groups/{id}/members/{member_id}",
                    "adminRemoveGroupMember",
                )
                .parameter(id())
                .parameter(id_parameter("member_id")),
            )
            .response(consistency_only())
            .consistency_out()
            .errors(denied),
            remove_member,
        ),
        endpoint(
            read(Operation::get("/admin/roles", "adminListRoles"))
                .response(RouteResponse::json::<Items<RoleHolder>>("200"))
                .errors(denied),
            list_roles,
        ),
        endpoint(
            write(
                Operation::put("/admin/roles/{role}/members/{subject_id}", "adminGrantRole")
                    .parameter(role())
                    .parameter(id_parameter("subject_id")),
            )
            .json_body::<KindOnly>()
            .response(with_context())
            .consistency_out()
            .errors(denied),
            grant_role,
        ),
        endpoint(
            write(
                Operation::delete(
                    "/admin/roles/{role}/members/{subject_id}",
                    "adminRevokeRole",
                )
                .parameter(role())
                .parameter(id_parameter("subject_id")),
            )
            .response(consistency_only())
            .consistency_out()
            .errors(&["permission_denied", "not_found", "conflict"]),
            revoke_role,
        ),
        endpoint(
            read(Operation::get("/admin/policy", "adminGetPolicy"))
                .response(RouteResponse::json::<TenantPolicyBody>("200"))
                .errors(denied),
            get_policy,
        ),
        endpoint(
            write(
                Operation::patch("/admin/policy", "adminUpdatePolicy")
                    .parameter(Parameter::IfMatch),
            )
            .json_body::<TenantPolicyBody>()
            .response(RouteResponse::json::<TenantPolicyBody>("200"))
            .errors(&[
                "permission_denied",
                "not_found",
                "invalid_request",
                "precondition_failed",
            ]),
            update_policy,
        ),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(rename_all = "snake_case")]
enum KindName {
    Member,
    Guest,
}

impl From<UserKind> for KindName {
    fn from(kind: UserKind) -> Self {
        match kind {
            UserKind::Member => KindName::Member,
            UserKind::Guest => KindName::Guest,
        }
    }
}

impl From<KindName> for UserKind {
    fn from(kind: KindName) -> Self {
        match kind {
            KindName::Member => UserKind::Member,
            KindName::Guest => UserKind::Guest,
        }
    }
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
struct DirectoryUser {
    #[schemars(with = "UuidText")]
    id: Uuid,
    login: String,
    #[schemars(with = "Nullable<String>")]
    display_name: Option<String>,
    kind: KindName,
}

impl From<&Account> for DirectoryUser {
    fn from(account: &Account) -> Self {
        let user = &account.user;
        Self {
            id: user.user_id.into_uuid(),
            login: user.login.clone(),
            display_name: user.display_name.clone(),
            kind: user.kind.into(),
        }
    }
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
struct DirectoryGroup {
    #[schemars(with = "UuidText")]
    id: Uuid,
    name: String,
}

impl From<&GroupRecord> for DirectoryGroup {
    fn from(group: &GroupRecord) -> Self {
        Self {
            id: group.group_id.into_uuid(),
            name: group.name.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(rename_all = "snake_case")]
enum StateName {
    Invited,
    Active,
    Disabled,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
struct AdminUser {
    #[serde(flatten)]
    user: DirectoryUser,
    state: StateName,
    #[schemars(with = "Nullable<String>")]
    email: Option<String>,
    email_verified: bool,
    /// For `If-Match`.
    #[schemars(schema_with = "crate::wire::integer")]
    version: i64,
}

impl From<&Account> for AdminUser {
    fn from(account: &Account) -> Self {
        Self {
            user: account.into(),
            state: match account.user.status {
                UserStatus::Invited => StateName::Invited,
                UserStatus::Active => StateName::Active,
                UserStatus::Disabled => StateName::Disabled,
            },
            email: account.email.clone(),
            email_verified: account.email_verified,
            version: account.user.version,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Search {
    q: Option<String>,
    kind: Option<KindName>,
    cursor: Option<String>,
    page_size: Option<u32>,
}

/// Longest search text: the longest login.
const MAX_SEARCH_BYTES: usize = 254;

impl Search {
    fn starts(&self) -> Result<Option<String>, ApiError> {
        let text = self.q.as_deref().map(str::trim).filter(|q| !q.is_empty());
        if text.is_some_and(|text| text.len() > MAX_SEARCH_BYTES) {
            return Err(invalid("/q", "invalid", "The search text is too long."));
        }
        Ok(text.map(str::to_owned))
    }
}

/// A cursor holds for the search it began with.
fn searched(search: &Search, place: &str) -> Scope {
    let kind = search.kind.map(|kind| UserKind::from(kind).as_str());
    let text = format!(
        "{place}\0{}\0{}",
        kind.unwrap_or(""),
        search.q.as_deref().unwrap_or("")
    );
    Scope::Search(*blake3::hash(text.as_bytes()).as_bytes())
}

impl Services {
    /// Where a page starts: after this key and ID.
    async fn page_after(
        &self,
        caller: &Caller,
        size: usize,
        cursor: Option<&str>,
        scope: Scope,
    ) -> Result<Option<(String, Uuid)>, ApiError> {
        self.limits
            .listing(caller.tenant, caller.accountable())
            .await?;
        let request = caller.page(size, cursor);
        let (after, _) = self.listings.resume(&request, scope).await?;
        let text = |(key, entry)| Some((String::from_utf8(key).ok()?, entry));
        Ok(after.and_then(text))
    }

    /// One page of `found`, which holds one entry more when there is another page.
    async fn page_of<T, B>(
        &self,
        caller: &Caller,
        size: usize,
        scope: Scope,
        mut found: Vec<T>,
        key: impl Fn(&T) -> (String, Uuid),
        body: impl Fn(&T) -> B,
    ) -> Result<Page<B>, ApiError> {
        let more = found.len() > size;
        found.truncate(size);
        let next_cursor = match found.last().filter(|_| more) {
            Some(last) => {
                let (key, entry) = key(last);
                let request = caller.page(size, None);
                let listings = &self.listings;
                let after = (key.into_bytes(), entry);
                Some(
                    listings
                        .pause(&request, scope, after, &caller.context)
                        .await?,
                )
            }
            None => None,
        };
        let items = found.iter().map(body).collect();
        Ok(Page { items, next_cursor })
    }

    async fn users_page<B>(
        &self,
        caller: &Caller,
        search: &Search,
        scope: Scope,
        filter: UserFilter,
        body: impl Fn(&Account) -> B,
    ) -> Result<Page<B>, ApiError> {
        let size = page_size(search.page_size)?;
        let after = self
            .page_after(caller, size, search.cursor.as_deref(), scope)
            .await?;
        let after = after.map(|(login, _)| login);
        let found = self
            .admin
            .users(caller.tenant, filter, after, one_more(size)?);
        let key = |one: &Account| (one.user.login.clone(), one.user.user_id.into_uuid());
        self.page_of(caller, size, scope, found.await?, key, body)
            .await
    }

    async fn groups_page(
        &self,
        caller: &Caller,
        search: &Search,
        scope: Scope,
    ) -> Result<Page<DirectoryGroup>, ApiError> {
        let size = page_size(search.page_size)?;
        let after = self
            .page_after(caller, size, search.cursor.as_deref(), scope)
            .await?;
        let starts = search.starts()?;
        let found = self
            .admin
            .groups(caller.tenant, starts, after, one_more(size)?);
        let key = |one: &GroupRecord| (one.name.clone(), one.group_id.into_uuid());
        self.page_of(caller, size, scope, found.await?, key, |one| one.into())
            .await
    }

    async fn kind_of(&self, caller: &Caller) -> Result<UserKind, ApiError> {
        let member = caller.member()?;
        let user = self.admin.user(caller.tenant, member.user).await?;
        Ok(user.ok_or_else(|| failed(ErrorCode::Unauthenticated))?.kind)
    }

    /// The tenant resource, on which the caller has `permission`. For a guest there is no
    /// administration.
    async fn administer(&self, caller: &Caller, permission: &str) -> Result<ResourceId, ApiError> {
        caller.member()?;
        let found = provisioning::tenant_resource(&self.resources.pool, caller.tenant).await?;
        let resource = found.ok_or_else(|| failed(ErrorCode::Unavailable))?;
        let refused = match self.require(caller, resource, permission).await {
            Ok(_) => return Ok(resource),
            Err(error) => error,
        };
        if *refused.0.code() == ErrorCode::PermissionDenied.into()
            && self.kind_of(caller).await? == UserKind::Guest
        {
            return Err(failed(ErrorCode::NotFound));
        }
        Err(refused)
    }

    /// For a change: also with a recent strong authentication.
    async fn administer_now(&self, caller: &Caller) -> Result<ResourceId, ApiError> {
        let resource = self.administer(caller, "admin_write").await?;
        let member = caller.member()?;
        self.auth.require_step_up(member.claims).await?;
        Ok(resource)
    }

    /// A guest joins no group while the tenant forbids external sharing, since they would get what is
    /// shared with it (owner decision N12). Whoever is in it already stays. The policy is in another
    /// domain than the group, so it is read before the change, like the members of a group before a
    /// share.
    async fn joining(
        &self,
        tenant: TenantId,
        group: GroupId,
        member: Member,
    ) -> Result<Change, ApiError> {
        let subject = match member {
            Member::User(id) => Subject::User(id.into_uuid()),
            Member::Group(id) => Subject::Group(id.into_uuid()),
        };
        if self.holds_guest(tenant, subject).await? {
            let read = self.resources.pool.transaction(move |tx| {
                Box::pin(async move { tenant_policy::read(tx, tenant).await })
            });
            if !read.await?.external_sharing {
                return Ok(Change::KeepMember(group, member));
            }
        }
        Ok(Change::AddMember(group, member))
    }

    /// A change of a user or group.
    async fn identity_change(
        &self,
        caller: &Caller,
        idem: Option<IdemRequest>,
        change: Change,
    ) -> Result<Changed, ApiError> {
        let Signed { user, session, .. } = caller.member()?;
        self.limits
            .write(caller.tenant, caller.accountable())
            .await?;
        let idem = match idem {
            Some(idem) => {
                let keys = self.auth.keys().await?;
                let hours = self.idempotency_retention_hours;
                let principal = user_principal(user)?;
                Some(Idem::new(idem, caller.tenant, principal, keys, hours))
            }
            None => None,
        };
        if let Some(changed) = self.admin.changed_before(idem.as_ref()).await? {
            // A token lets its holder into an account, so it is not shown to a former administrator.
            if matches!(changed, Changed::Token { .. }) {
                self.administer_now(caller).await?;
            }
            return Ok(changed);
        }
        let resource = self.administer_now(caller).await?;
        let need = Need::new(resource, "admin_write");
        let (tenant, principal) = (caller.tenant, caller.principal());
        let deadline = self
            .writes
            .authorize_elsewhere(tenant, principal, need, &caller.context)
            .await?;
        // After that moment, so that a change of the policy counts within the same time.
        let change = match change {
            Change::AddMember(group, member) => self.joining(tenant, group, member).await?,
            other => other,
        };
        let by = Administrator {
            user,
            session,
            deadline,
        };
        Ok(self.admin.change(tenant, by, change, idem).await?)
    }

    /// The consistency token after a change of a user or of a group's members.
    async fn after_change(&self, caller: &Caller, changed: &Changed) -> Result<String, ApiError> {
        let (Changed::Membership(event) | Changed::Account(_, event)) = changed else {
            return Err(failed(ErrorCode::Internal));
        };
        let mut vector = caller.context.clone();
        if let Some((partition, sequence)) = event {
            let component = VectorComponent {
                cluster_id: self.resources.cluster_id,
                domain_id: DomainId::Identity,
                partition: u32::try_from(*partition).map_err(Error::internal)?,
                position: u64::try_from(*sequence).map_err(Error::internal)?,
            };
            vector.advance(component).map_err(Error::internal)?;
        }
        self.sign(caller, vector, Affected::default()).await
    }
}

fn one_more(size: usize) -> Result<i64, ApiError> {
    Ok(i64::try_from(size + 1).map_err(Error::internal)?)
}

fn user_id(id: Uuid) -> Result<UserId, ApiError> {
    UserId::from_uuid(id).map_err(|_| failed(ErrorCode::NotFound))
}

fn group_id(id: Uuid) -> Result<GroupId, ApiError> {
    GroupId::from_uuid(id).map_err(|_| failed(ErrorCode::NotFound))
}

fn account(changed: &Changed) -> Result<AdminUser, ApiError> {
    match changed {
        Changed::Account(account, _) => Ok(account.into()),
        _ => Err(failed(ErrorCode::Internal)),
    }
}

fn no_content(token: &str) -> Result<Response, ApiError> {
    with_token(StatusCode::NO_CONTENT.into_response(), token)
}

async fn directory_users(
    Extension(services): Shared,
    caller: Caller,
    search: QueryOf<Search>,
) -> Result<Response, ApiError> {
    let search = query(search)?;
    if search.kind.is_some() {
        return Err(invalid(
            "/kind",
            "invalid",
            "Only administrators can ask for a kind.",
        ));
    }
    let mut filter = UserFilter {
        starts: search.starts()?,
        enabled: true,
        ..UserFilter::default()
    };
    if services.kind_of(&caller).await? == UserKind::Guest {
        let (tenant, user) = (caller.tenant, caller.id());
        let people =
            services
                .decisions
                .collaborators(tenant, user, &caller.context, MAX_COLLABORATORS);
        filter.among = Some(people.await?);
    }
    let scope = searched(&search, "directory/users");
    let page = services.users_page(&caller, &search, scope, filter, |one| {
        DirectoryUser::from(one)
    });
    json(StatusCode::OK, &page.await?)
}

async fn directory_groups(
    Extension(services): Shared,
    caller: Caller,
    search: QueryOf<Search>,
) -> Result<Response, ApiError> {
    let search = query(search)?;
    if services.kind_of(&caller).await? == UserKind::Guest {
        let empty = Page::<DirectoryGroup> {
            items: Vec::new(),
            next_cursor: None,
        };
        return json(StatusCode::OK, &empty);
    }
    let scope = searched(&search, "directory/groups");
    let page = services.groups_page(&caller, &search, scope).await?;
    json(StatusCode::OK, &page)
}

async fn list_users(
    Extension(services): Shared,
    caller: Caller,
    search: QueryOf<Search>,
) -> Result<Response, ApiError> {
    let search = query(search)?;
    services.administer(&caller, "admin_read").await?;
    let filter = UserFilter {
        starts: search.starts()?,
        kind: search.kind.map(Into::into),
        ..UserFilter::default()
    };
    let scope = searched(&search, "admin/users");
    let page = services.users_page(&caller, &search, scope, filter, |one| AdminUser::from(one));
    json(StatusCode::OK, &page.await?)
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct NewUserBody {
    login: String,
    #[serde(default, deserialize_with = "crate::wire::present")]
    #[schemars(with = "String")]
    display_name: Option<String>,
    kind: KindName,
}

async fn create_user(
    Extension(services): Shared,
    caller: Caller,
    IdemJson(body, idem): IdemJson<NewUserBody>,
) -> Result<Response, ApiError> {
    let new = NewUser {
        login: body.login,
        kind: body.kind.into(),
        display_name: body.display_name,
    };
    let change = Change::CreateUser(new.checked()?);
    let changed = services.identity_change(&caller, idem, change).await?;
    json(StatusCode::CREATED, &account(&changed)?)
}

async fn get_user(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
) -> Result<Response, ApiError> {
    services.administer(&caller, "admin_read").await?;
    let found = services.admin.account(caller.tenant, user_id(id)?).await?;
    let found = found.ok_or_else(|| failed(ErrorCode::NotFound))?;
    json(StatusCode::OK, &AdminUser::from(&found))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(rename_all = "snake_case")]
enum NewState {
    Active,
    Disabled,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct UserChange {
    #[serde(default, deserialize_with = "crate::wire::present")]
    #[schemars(with = "String")]
    display_name: Option<String>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    #[schemars(with = "NewState")]
    state: Option<NewState>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    #[schemars(with = "String")]
    email: Option<String>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    #[schemars(with = "bool")]
    email_verified: Option<bool>,
}

async fn update_user(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
    IfMatch(version): IfMatch,
    IdemJson(body, idem): IdemJson<UserChange>,
) -> Result<Response, ApiError> {
    let user = user_id(id)?;
    if let Some(name) = &body.display_name {
        valid_name("display_name", name)?;
    }
    let update = UserUpdate {
        display_name: body.display_name,
        enabled: body.state.map(|state| state == NewState::Active),
        email: body.email.as_deref().map(checked_email).transpose()?,
        email_verified: body.email_verified,
    };
    let change = Change::UpdateUser {
        user,
        version,
        update,
    };
    let changed = services.identity_change(&caller, idem, change).await?;
    let token = services.after_change(&caller, &changed).await?;
    let body = WithContext {
        body: account(&changed)?,
        consistency_token: Some(token.clone()),
    };
    with_token(json(StatusCode::OK, &body)?, &token)
}

#[derive(Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
struct SetupLink {
    token: String,
    #[schemars(with = "Timestamp")]
    expires_at: String,
}

#[derive(Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
struct Recovery {
    token: String,
    #[schemars(with = "Timestamp")]
    available_at: String,
}

fn shown_once(changed: Changed) -> Result<(String, String), ApiError> {
    match changed {
        Changed::Token { token, at_us } => Ok((token, timestamp(at_us)?)),
        _ => Err(failed(ErrorCode::Internal)),
    }
}

async fn setup_link(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
    idem: IdemParts,
) -> Result<Response, ApiError> {
    let change = Change::SetupLink(user_id(id)?);
    let changed = services.identity_change(&caller, idem.absent_body()?, change);
    let (token, expires_at) = shown_once(changed.await?)?;
    json(StatusCode::CREATED, &SetupLink { token, expires_at })
}

async fn recovery(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
    idem: IdemParts,
) -> Result<Response, ApiError> {
    let change = Change::Recovery(user_id(id)?);
    let changed = services.identity_change(&caller, idem.absent_body()?, change);
    let (token, available_at) = shown_once(changed.await?)?;
    let body = Recovery {
        token,
        available_at,
    };
    json(StatusCode::CREATED, &body)
}

async fn list_groups(
    Extension(services): Shared,
    caller: Caller,
    search: QueryOf<Search>,
) -> Result<Response, ApiError> {
    let search = query(search)?;
    services.administer(&caller, "admin_read").await?;
    let scope = searched(&search, "admin/groups");
    let page = services.groups_page(&caller, &search, scope).await?;
    json(StatusCode::OK, &page)
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct NewGroup {
    name: String,
}

async fn create_group(
    Extension(services): Shared,
    caller: Caller,
    IdemJson(body, idem): IdemJson<NewGroup>,
) -> Result<Response, ApiError> {
    valid_name("name", &body.name)?;
    let change = Change::CreateGroup(body.name);
    let Changed::Group(group) = services.identity_change(&caller, idem, change).await? else {
        return Err(failed(ErrorCode::Internal));
    };
    json(StatusCode::CREATED, &DirectoryGroup::from(&group))
}

async fn list_members(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
    paging: QueryOf<crate::resources::Paging>,
) -> Result<Response, ApiError> {
    let paging = query(paging)?;
    services.administer(&caller, "admin_read").await?;
    let (tenant, group) = (caller.tenant, group_id(id)?);
    let known = services.admin.group(tenant, group).await?;
    known.ok_or_else(|| failed(ErrorCode::NotFound))?;
    let size = page_size(paging.page_size)?;
    let scope = Scope::Members(id);
    let cursor = paging.cursor.as_deref();
    let after = services.page_after(&caller, size, cursor, scope).await?;
    let after = after.map_or(Uuid::nil(), |(_, member)| member);
    let found = services
        .admin
        .members_after(tenant, group, after, one_more(size)?)
        .await?;
    let key = |member: &Member| (String::new(), member.id());
    let body = |member: &Member| SubjectBody {
        kind: match member {
            Member::User(_) => SubjectKind::User,
            Member::Group(_) => SubjectKind::Group,
        },
        id: member.id(),
    };
    let page = services.page_of(&caller, size, scope, found, key, body);
    json(StatusCode::OK, &page.await?)
}

async fn add_member(
    Extension(services): Shared,
    caller: Caller,
    Ids([id, member]): Ids<2>,
    IdemJson(body, idem): IdemJson<KindOnly>,
) -> Result<Response, ApiError> {
    let member = match body.kind {
        SubjectKind::User => Member::User(user_id(member)?),
        SubjectKind::Group => Member::Group(group_id(member)?),
    };
    let change = Change::AddMember(group_id(id)?, member);
    let changed = services.identity_change(&caller, idem, change).await?;
    no_content(&services.after_change(&caller, &changed).await?)
}

async fn remove_member(
    Extension(services): Shared,
    caller: Caller,
    Ids([id, member]): Ids<2>,
    idem: IdemParts,
) -> Result<Response, ApiError> {
    let change = Change::RemoveMember(group_id(id)?, member);
    let changed = services.identity_change(&caller, idem.absent_body()?, change);
    let token = services.after_change(&caller, &changed.await?).await?;
    services.only_token(&token)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(rename_all = "snake_case")]
enum RoleName {
    Admin,
    Auditor,
}

impl From<RoleName> for TenantRole {
    fn from(role: RoleName) -> Self {
        match role {
            RoleName::Admin => TenantRole::Admin,
            RoleName::Auditor => TenantRole::Auditor,
        }
    }
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
struct RoleHolder {
    role: RoleName,
    subject: SubjectBody,
}

async fn list_roles(Extension(services): Shared, caller: Caller) -> Result<Response, ApiError> {
    let resource = services.administer(&caller, "admin_read").await?;
    let tenant = caller.tenant;
    let read = services.resources.pool.transaction(move |tx| {
        Box::pin(async move { sharing::tenant_roles(tx, tenant, resource).await })
    });
    let holder = |(role, subject): (TenantRole, sharing::Subject)| RoleHolder {
        role: match role {
            TenantRole::Admin => RoleName::Admin,
            TenantRole::Auditor => RoleName::Auditor,
        },
        subject: subject.into(),
    };
    let items = read.await?.into_iter().map(holder).collect();
    json(StatusCode::OK, &Items { items })
}

type RolePath = Result<Path<(RoleName, Uuid)>, axum::extract::rejection::PathRejection>;

fn role_and_subject(path: RolePath) -> Result<(TenantRole, Uuid), ApiError> {
    let Path((role, subject)) = path.map_err(|_| failed(ErrorCode::NotFound))?;
    // It has to look like an ID of ours.
    resource_id(subject)?;
    Ok((role.into(), subject))
}

async fn grant_role(
    Extension(services): Shared,
    caller: Caller,
    path: RolePath,
    IdemJson(body, idem): IdemJson<KindOnly>,
) -> Result<Response, ApiError> {
    let (role, id) = role_and_subject(path)?;
    let done = match services.earlier(&caller, idem.as_ref()).await? {
        Some(done) => done,
        None => {
            let resource = services.administer_now(&caller).await?;
            let subject = SubjectBody {
                kind: body.kind,
                id,
            };
            // Administration does not exist for guests.
            if services.is_guest(caller.tenant, subject).await? {
                return Err(failed(ErrorCode::NotFound));
            }
            let writer = caller.writer(&services);
            let needs = [Need::new(resource, "admin_write")];
            let subject = subject.into();
            services
                .write(&caller, idem, &needs, move |tx, fence| {
                    Box::pin(async move {
                        let ctx = writer.context(&fence);
                        let given =
                            sharing::set_tenant_role(tx, &ctx, resource, role, subject, true);
                        Ok(Done::new(Outcome::Nothing, &given.await?))
                    })
                })
                .await?
        }
    };
    no_content(&services.token(&caller, &done).await?)
}

async fn revoke_role(
    Extension(services): Shared,
    caller: Caller,
    path: RolePath,
    idem: IdemParts,
) -> Result<Response, ApiError> {
    let (role, id) = role_and_subject(path)?;
    let idem = idem.absent_body()?;
    let done = match services.earlier(&caller, idem.as_ref()).await? {
        Some(done) => done,
        None => {
            let resource = services.administer_now(&caller).await?;
            let writer = caller.writer(&services);
            let needs = [Need::new(resource, "admin_write")];
            services
                .write(&caller, idem, &needs, move |tx, fence| {
                    Box::pin(async move {
                        let ctx = writer.context(&fence);
                        let taken = sharing::end_tenant_role(tx, &ctx, resource, role, id);
                        Ok(Done::new(Outcome::Nothing, &taken.await?))
                    })
                })
                .await?
        }
    };
    services.context_only(&caller, &done).await
}

/// The fields of the policy; in a change, those to change.
#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
struct TenantPolicyBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "AllowDeny")]
    external_sharing: Option<AllowDeny>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "AllowDeny")]
    link_sharing: Option<AllowDeny>,
    /// For `If-Match`. Not part of a change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "crate::wire::integer")]
    version: Option<i64>,
    /// What the caller may do in the administration. Not part of a change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Vec<Permission>")]
    capabilities: Option<Vec<String>>,
    #[serde(flatten)]
    others: Map<String, Value>,
}

fn policy_body(policy: TenantPolicy, capabilities: Capabilities) -> TenantPolicyBody {
    let value = |allowed| {
        Some(if allowed {
            AllowDeny::Allow
        } else {
            AllowDeny::Deny
        })
    };
    TenantPolicyBody {
        external_sharing: value(policy.external_sharing),
        link_sharing: value(policy.link_sharing),
        version: Some(policy.version),
        capabilities: Some(capabilities.names().map(str::to_owned).collect()),
        others: Map::new(),
    }
}

async fn get_policy(Extension(services): Shared, caller: Caller) -> Result<Response, ApiError> {
    let resource = services.administer(&caller, "admin_read").await?;
    let tenant = caller.tenant;
    let read = services
        .resources
        .pool
        .transaction(move |tx| Box::pin(async move { tenant_policy::read(tx, tenant).await }));
    let policy = read.await?;
    let capabilities = services.capabilities_on(&caller, resource).await;
    json(StatusCode::OK, &policy_body(policy, capabilities))
}

async fn update_policy(
    Extension(services): Shared,
    caller: Caller,
    IfMatch(version): IfMatch,
    IdemJson(body, idem): IdemJson<TenantPolicyBody>,
) -> Result<Response, ApiError> {
    let unknown = body.others.keys().next().map(String::as_str);
    let unknown = unknown.or(body.version.map(|_| "version"));
    let unknown = unknown.or(body.capabilities.as_ref().map(|_| "capabilities"));
    if let Some(field) = unknown {
        let detail = "This is not a policy that can be changed here.";
        return Err(invalid(&format!("/{field}"), "invalid", detail));
    }
    let allows = |value: Option<AllowDeny>| value.map(|value| value == AllowDeny::Allow);
    let (external, links) = (allows(body.external_sharing), allows(body.link_sharing));
    let done = match services.earlier(&caller, idem.as_ref()).await? {
        Some(done) => done,
        None => {
            let resource = services.administer_now(&caller).await?;
            let writer = caller.writer(&services);
            let needs = [Need::new(resource, "admin_write")];
            services
                .write(&caller, idem, &needs, move |tx, fence| {
                    Box::pin(async move {
                        let ctx = writer.context(&fence);
                        let change = (external, links);
                        let policy =
                            tenant_policy::administer(tx, &ctx, resource, change, version).await?;
                        Ok(Done::policy(Outcome::TenantPolicy(policy), None))
                    })
                })
                .await?
        }
    };
    let Outcome::TenantPolicy(policy) = done.result else {
        return Err(failed(ErrorCode::Internal));
    };
    // The change has happened: nothing here may refuse the answer any more.
    let tenant_resource = provisioning::tenant_resource(&services.resources.pool, caller.tenant);
    let capabilities = match tenant_resource.await {
        Ok(Some(resource)) => services.capabilities_on(&caller, resource).await,
        _ => Capabilities::default(),
    };
    json(StatusCode::OK, &policy_body(policy, capabilities))
}

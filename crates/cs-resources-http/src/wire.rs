//! The JSON types of the M2 contract §8.2. The generated OpenAPI document comes from them.

use crate::request::{failed, invalid};
use cs_api::ApiError;
use cs_api::openapi::schemars::JsonSchema;
use cs_api::openapi::{Nullable, Timestamp, Uuid as UuidText};
use cs_authz::decision::Capabilities;
use cs_authz::listing::Item;
use cs_common::error::{Error, ErrorCode};
use cs_common::id::SpaceId;
use cs_common::urn::{ResourceType, Urn};
use cs_resources::model::{Resource, SpaceKind};
use cs_resources::sharing::{self, Audience, Role};
use cs_resources::space::MoveRule;
use cs_resources::types;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

/// RFC 3339 in UTC, from microseconds since 1970.
pub fn timestamp(micros: i64) -> Result<String, ApiError> {
    let time = OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1_000);
    let text = time.map_err(Error::internal)?.format(&Rfc3339);
    Ok(text.map_err(Error::internal)?)
}

pub fn optional_timestamp(micros: Option<i64>) -> Result<Option<String>, ApiError> {
    micros.map(timestamp).transpose()
}

/// `expires_at` of a request, which must be later than now.
pub fn expiry(text: Option<&str>) -> Result<Option<i64>, ApiError> {
    let Some(text) = text else { return Ok(None) };
    let refused = |detail| invalid("/expires_at", "invalid", detail);
    let time = OffsetDateTime::parse(text, &Rfc3339)
        .map_err(|_| refused("expires_at must be an RFC 3339 time."))?;
    if time <= OffsetDateTime::now_utc() {
        return Err(refused("expires_at must be in the future."));
    }
    let micros = i64::try_from(time.unix_timestamp_nanos() / 1_000).map_err(Error::internal)?;
    Ok(Some(micros))
}

/// For an optional field that may be left out but not be `null` (§8.8, rev 11).
pub fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// A permission of §8.7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    View,
    ViewShares,
    Comment,
    Edit,
    CreateChild,
    Move,
    Trash,
    Share,
    ManageInheritance,
    Own,
    AdminRead,
    AdminWrite,
    CreateSpace,
}

impl Permission {
    pub const fn as_str(self) -> &'static str {
        match self {
            Permission::View => "view",
            Permission::ViewShares => "view_shares",
            Permission::Comment => "comment",
            Permission::Edit => "edit",
            Permission::CreateChild => "create_child",
            Permission::Move => "move",
            Permission::Trash => "trash",
            Permission::Share => "share",
            Permission::ManageInheritance => "manage_inheritance",
            Permission::Own => "own",
            Permission::AdminRead => "admin_read",
            Permission::AdminWrite => "admin_write",
            Permission::CreateSpace => "create_space",
        }
    }
}

/// 1 to 255 Unicode scalar values (§8.2). `ResourceName` checks the rest.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(transparent)]
pub struct NameText(#[schemars(length(min = 1, max = 255))] pub String);

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
pub struct ResourceBody {
    #[schemars(with = "UuidText")]
    pub id: Uuid,
    pub urn: String,
    #[serde(rename = "type")]
    pub type_name: String,
    #[schemars(length(min = 1, max = 255))]
    pub name: String,
    #[schemars(with = "Nullable<UuidText>")]
    pub parent_id: Option<Uuid>,
    #[schemars(with = "UuidText")]
    pub space_id: Uuid,
    pub state: String,
    #[schemars(with = "UuidText")]
    pub owner_id: Uuid,
    #[schemars(with = "Timestamp")]
    pub created_at: String,
    #[schemars(with = "Timestamp")]
    pub modified_at: String,
    #[schemars(schema_with = "integer")]
    pub version: i64,
    pub inherit: bool,
    #[schemars(with = "Nullable<Timestamp>")]
    pub trashed_at: Option<String>,
    #[schemars(with = "Vec<Permission>")]
    pub capabilities: Vec<String>,
}

/// `{type: integer}` without a format, as the frozen document has it.
pub fn integer(
    _: &mut cs_api::openapi::schemars::generate::SchemaGenerator,
) -> cs_api::openapi::schemars::Schema {
    cs_api::openapi::schemars::json_schema!({ "type": "integer" })
}

impl ResourceBody {
    /// `kind` for a space, whose own permissions may never be usable (§8.2).
    pub fn new(
        resource: &Resource,
        space_id: Uuid,
        capabilities: Capabilities,
        kind: Option<SpaceKind>,
    ) -> Result<Self, ApiError> {
        let (tenant, id) = (resource.tenant_id, resource.resource_id);
        let is_space = resource.type_name == types::SPACE;
        let urn = if is_space {
            let space = SpaceId::from_uuid(id.into_uuid()).map_err(Error::internal)?;
            Urn::space(tenant, space)
        } else {
            let type_name = ResourceType::parse(&resource.type_name).map_err(Error::internal)?;
            Urn::resource(tenant, type_name, id).map_err(Error::internal)?
        };
        let usable = |name: &&str| match *name {
            "move" => !is_space,
            "trash" => !is_space || kind == Some(SpaceKind::Shared),
            _ => true,
        };
        Ok(Self {
            id: resource.resource_id.into_uuid(),
            urn: urn.to_string(),
            type_name: resource.type_name.clone(),
            name: resource.name.clone(),
            parent_id: resource.parent_id.map(|parent| parent.into_uuid()),
            space_id,
            state: resource.state.as_str().to_owned(),
            // Only `core.tenant` has none, and nobody can view that.
            owner_id: resource
                .owner_id
                .ok_or_else(|| failed(ErrorCode::Internal))?,
            created_at: timestamp(resource.created_at_us)?,
            modified_at: timestamp(resource.modified_at_us)?,
            version: resource.version,
            inherit: resource.inherit,
            trashed_at: optional_timestamp(resource.trashed_at_us)?,
            capabilities: capabilities
                .names()
                .filter(usable)
                .map(str::to_owned)
                .collect(),
        })
    }

    pub fn of(item: &Item, kind: Option<SpaceKind>) -> Result<Self, ApiError> {
        Self::new(&item.resource, item.space_id, item.capabilities, kind)
    }
}

/// The answer of a write that says what a later read depends on (§3.4).
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
pub struct WithContext<T> {
    #[serde(flatten)]
    pub body: T,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub consistency_token: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(rename_all = "snake_case")]
pub enum KindBody {
    Personal,
    Shared,
}

/// A space as listings show it. `consistency_token` is present only when it was just created.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
pub struct SpaceBody {
    #[serde(flatten)]
    pub resource: ResourceBody,
    pub kind: KindBody,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(rename_all = "snake_case")]
pub enum AllowDeny {
    Allow,
    Deny,
}

impl From<MoveRule> for AllowDeny {
    fn from(rule: MoveRule) -> Self {
        match rule {
            MoveRule::Allow => AllowDeny::Allow,
            MoveRule::Deny => AllowDeny::Deny,
        }
    }
}

impl From<AllowDeny> for MoveRule {
    fn from(rule: AllowDeny) -> Self {
        match rule {
            AllowDeny::Allow => MoveRule::Allow,
            AllowDeny::Deny => MoveRule::Deny,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
pub struct SpacePolicyBody {
    #[schemars(with = "UuidText")]
    pub space_id: Uuid,
    pub moves_in: AllowDeny,
    pub moves_out: AllowDeny,
    #[schemars(schema_with = "integer")]
    pub version: i64,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
pub struct Page<T> {
    pub items: Vec<T>,
    #[schemars(with = "Nullable<String>")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
pub struct Items<T> {
    pub items: Vec<T>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    User,
    Group,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
pub struct SubjectBody {
    pub kind: SubjectKind,
    #[schemars(with = "UuidText")]
    pub id: Uuid,
}

/// What the ID in the path is.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
pub struct KindOnly {
    pub kind: SubjectKind,
}

impl From<sharing::Subject> for SubjectBody {
    fn from(subject: sharing::Subject) -> Self {
        let kind = match subject {
            sharing::Subject::User(_) => SubjectKind::User,
            sharing::Subject::Group(_) => SubjectKind::Group,
        };
        Self {
            kind,
            id: subject.id(),
        }
    }
}

impl From<SubjectBody> for sharing::Subject {
    fn from(subject: SubjectBody) -> Self {
        match subject.kind {
            SubjectKind::User => sharing::Subject::User(subject.id),
            SubjectKind::Group => sharing::Subject::Group(subject.id),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(rename_all = "snake_case")]
pub enum RoleBody {
    Viewer,
    Commenter,
    Editor,
    Manager,
    Owner,
}

impl From<Role> for RoleBody {
    fn from(role: Role) -> Self {
        match role {
            Role::Viewer => RoleBody::Viewer,
            Role::Commenter => RoleBody::Commenter,
            Role::Editor => RoleBody::Editor,
            Role::Manager => RoleBody::Manager,
            Role::Owner => RoleBody::Owner,
        }
    }
}

impl From<RoleBody> for Role {
    fn from(role: RoleBody) -> Self {
        match role {
            RoleBody::Viewer => Role::Viewer,
            RoleBody::Commenter => Role::Commenter,
            RoleBody::Editor => Role::Editor,
            RoleBody::Manager => Role::Manager,
            RoleBody::Owner => Role::Owner,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(rename_all = "snake_case")]
pub enum GrantState {
    Active,
    Revoked,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
pub struct ShareBody {
    #[schemars(with = "UuidText")]
    pub id: Uuid,
    #[schemars(with = "UuidText")]
    pub resource_id: Uuid,
    pub subject: SubjectBody,
    pub role: RoleBody,
    #[schemars(with = "UuidText")]
    pub shared_by: Uuid,
    #[schemars(with = "Nullable<String>")]
    pub message: Option<String>,
    #[schemars(with = "Nullable<Timestamp>")]
    pub expires_at: Option<String>,
    #[schemars(with = "Timestamp")]
    pub created_at: String,
    pub state: GrantState,
    /// On the answers of writes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub consistency_token: Option<String>,
}

impl ShareBody {
    pub fn new(share: &sharing::Share) -> Result<Self, ApiError> {
        Ok(Self {
            id: share.share_id,
            resource_id: share.resource_id.into_uuid(),
            subject: share.subject.into(),
            role: share.role.into(),
            shared_by: share.shared_by,
            message: share.message.clone(),
            expires_at: optional_timestamp(share.expires_at_us)?,
            created_at: timestamp(share.created_at_us)?,
            state: GrantState::Active,
            consistency_token: None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(rename_all = "snake_case")]
pub enum LinkRole {
    Viewer,
    Commenter,
    Editor,
}

impl From<LinkRole> for Role {
    fn from(role: LinkRole) -> Self {
        match role {
            LinkRole::Viewer => Role::Viewer,
            LinkRole::Commenter => Role::Commenter,
            LinkRole::Editor => Role::Editor,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(rename_all = "snake_case")]
pub enum AudienceBody {
    Tenant,
    Anyone,
}

impl From<AudienceBody> for Audience {
    fn from(audience: AudienceBody) -> Self {
        match audience {
            AudienceBody::Tenant => Audience::Tenant,
            AudienceBody::Anyone => Audience::Anyone,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
pub struct LinkShareBody {
    #[schemars(with = "UuidText")]
    pub id: Uuid,
    #[schemars(with = "UuidText")]
    pub resource_id: Uuid,
    pub role: LinkRole,
    pub audience: AudienceBody,
    pub has_password: bool,
    #[schemars(with = "Nullable<Timestamp>")]
    pub expires_at: Option<String>,
    #[schemars(with = "Timestamp")]
    pub created_at: String,
    pub state: GrantState,
}

impl LinkShareBody {
    pub fn new(link: &sharing::Link) -> Result<Self, ApiError> {
        Ok(Self {
            id: link.share_id,
            resource_id: link.resource_id.into_uuid(),
            role: match link.role {
                Role::Viewer => LinkRole::Viewer,
                Role::Commenter => LinkRole::Commenter,
                Role::Editor => LinkRole::Editor,
                Role::Manager | Role::Owner => return Err(failed(ErrorCode::Internal)),
            },
            audience: match link.audience {
                Audience::Tenant => AudienceBody::Tenant,
                Audience::Anyone => AudienceBody::Anyone,
            },
            has_password: link.password_verifier.is_some(),
            expires_at: optional_timestamp(link.expires_at_us)?,
            created_at: timestamp(link.created_at_us)?,
            state: GrantState::Active,
        })
    }
}

#[derive(Debug, Clone, Copy, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(rename_all = "snake_case")]
pub enum AcceptedState {
    Accepted,
    Committed,
}

/// `202`: the operation goes on.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars", deny_unknown_fields)]
pub struct OperationAccepted {
    #[schemars(with = "UuidText")]
    pub operation_id: Uuid,
    pub state: AcceptedState,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars", deny_unknown_fields)]
pub struct ConsistencyOnly {
    pub consistency_token: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_rfc_3339_in_utc_with_the_fraction_they_have() {
        assert_eq!(timestamp(0).unwrap(), "1970-01-01T00:00:00Z");
        assert_eq!(timestamp(1_500_000).unwrap(), "1970-01-01T00:00:01.5Z");
        assert_eq!(
            timestamp(1_766_400_000_000_001).unwrap(),
            "2025-12-22T10:40:00.000001Z"
        );
    }

    #[test]
    fn an_expiry_is_a_future_time_with_an_offset() {
        assert_eq!(expiry(None).unwrap(), None);
        assert_eq!(
            expiry(Some("2999-01-01T00:00:00+01:00")).unwrap(),
            Some(32_472_140_400_000_000)
        );
        for wrong in ["2001-01-01T00:00:00Z", "tomorrow", "2999-01-01"] {
            assert!(expiry(Some(wrong)).is_err(), "{wrong}");
        }
    }

    #[test]
    fn every_permission_has_the_name_the_decision_service_knows() {
        for name in cs_authz::decision::PERMISSIONS {
            let permission: Permission =
                serde_json::from_value(serde_json::Value::String(name.to_owned())).unwrap();
            assert_eq!(permission.as_str(), name);
        }
    }
}

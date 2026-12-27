//! Resource rows and lifecycle states (M2 contract §1.1, §7.1; App. F.1).

use cs_common::id::{ResourceId, TenantId};
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Lifecycle states (App. F.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceState {
    Creating,
    Active,
    Trashed,
    Purging,
    Purged,
}

impl ResourceState {
    pub const ALL: [ResourceState; 5] = [
        ResourceState::Creating,
        ResourceState::Active,
        ResourceState::Trashed,
        ResourceState::Purging,
        ResourceState::Purged,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            ResourceState::Creating => "creating",
            ResourceState::Active => "active",
            ResourceState::Trashed => "trashed",
            ResourceState::Purging => "purging",
            ResourceState::Purged => "purged",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.as_str() == text)
    }

    /// States in which a resource does not exist for any caller (§7.2, App. D.3).
    pub const fn is_invisible(self) -> bool {
        matches!(
            self,
            ResourceState::Creating | ResourceState::Purging | ResourceState::Purged
        )
    }

    /// The App. F.1 table. Every other transition is refused with `invalid_transition`.
    pub const fn can_become(self, next: ResourceState) -> bool {
        use ResourceState::{Active, Creating, Purged, Purging, Trashed};
        matches!(
            (self, next),
            (Creating, Active | Purged)
                | (Active, Trashed)
                | (Trashed, Active | Purging)
                | (Purging, Purged)
        )
    }
}

/// Kind of a space (§4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpaceKind {
    Personal,
    Shared,
    AppPrivate,
}

impl SpaceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            SpaceKind::Personal => "personal",
            SpaceKind::Shared => "shared",
            SpaceKind::AppPrivate => "app_private",
        }
    }
}

/// A `resources` row. The space and the depth are not stored: both come from the ancestor walk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub tenant_id: TenantId,
    pub resource_id: ResourceId,
    pub type_name: String,
    /// `None` only for spaces and the tenant resource.
    pub parent_id: Option<ResourceId>,
    pub name: String,
    #[serde(with = "cs_crypto::cbor::bstr")]
    pub sort_key: Vec<u8>,
    pub owner_id: Option<Uuid>,
    pub creator_id: Option<Uuid>,
    pub state: ResourceState,
    /// Timestamps are microseconds since the Unix epoch, set by the database.
    pub trashed_at_us: Option<i64>,
    pub trashed_by: Option<Uuid>,
    /// Legal hold, or a retention time that had not passed when the row was read.
    pub locked: bool,
    pub acl_version: i64,
    pub inherit: bool,
    pub generation: i64,
    pub container_height: i16,
    /// JSON text of the core metadata object.
    pub metadata: String,
    pub created_at_us: i64,
    pub modified_at_us: i64,
    pub version: i64,
}

#[derive(sqlx::FromRow)]
struct Row {
    resource_id: Uuid,
    type_name: String,
    parent_id: Option<Uuid>,
    name: String,
    sort_key: Vec<u8>,
    owner_id: Option<Uuid>,
    creator_id: Option<Uuid>,
    state: String,
    trashed_at_us: Option<i64>,
    trashed_by: Option<Uuid>,
    locked: bool,
    acl_version: i64,
    inherit: bool,
    generation: i64,
    container_height: i16,
    metadata: String,
    created_at_us: i64,
    modified_at_us: i64,
    version: i64,
}

/// Row lock taken by [`load`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock {
    None,
    /// Ancestors on a write path (§4.5, §7.4): shared, so writers never wait on each other.
    Share,
    /// The resource being changed.
    Update,
}

macro_rules! select_resource {
    ($which:literal) => {
        concat!(
            "SELECT resource_id, type_name, parent_id, name, sort_key, owner_id, creator_id, state, \
             (extract(epoch FROM trashed_at) * 1000000)::bigint AS trashed_at_us, trashed_by, \
             legal_hold OR COALESCE(retention_until > now(), false) AS locked, acl_version, inherit, \
             generation, container_height, metadata::text AS metadata, \
             (extract(epoch FROM created_at) * 1000000)::bigint AS created_at_us, \
             (extract(epoch FROM modified_at) * 1000000)::bigint AS modified_at_us, version \
             FROM resources WHERE tenant_id = $1 AND resource_id ",
            $which
        )
    };
}

/// Read one resource of `tenant`, in any state.
pub async fn load(
    tx: &mut DomainTx,
    tenant: TenantId,
    resource: ResourceId,
    lock: Lock,
) -> Result<Option<Resource>, DbError> {
    let sql = match lock {
        Lock::None => select_resource!("= $2"),
        Lock::Share => select_resource!("= $2 FOR SHARE"),
        Lock::Update => select_resource!("= $2 FOR UPDATE"),
    };
    let row: Option<Row> = sqlx::query_as(sql)
        .bind(tenant.as_uuid())
        .bind(resource.as_uuid())
        .fetch_optional(tx.conn())
        .await?;
    row.map(|row| decode(tenant, row)).transpose()
}

/// Read several resources of `tenant`, in any state and any order. Missing ones are left out.
pub async fn load_many(
    tx: &mut DomainTx,
    tenant: TenantId,
    resources: &[ResourceId],
) -> Result<Vec<Resource>, DbError> {
    let ids: Vec<Uuid> = resources.iter().map(|id| id.into_uuid()).collect();
    let rows: Vec<Row> = sqlx::query_as(select_resource!("= ANY($2)"))
        .bind(tenant.as_uuid())
        .bind(ids)
        .fetch_all(tx.conn())
        .await?;
    rows.into_iter().map(|row| decode(tenant, row)).collect()
}

fn decode(tenant: TenantId, row: Row) -> Result<Resource, DbError> {
    let corrupt = |what: &str| DbError::Invalid(format!("corrupt resource row: {what}"));
    Ok(Resource {
        tenant_id: tenant,
        resource_id: ResourceId::from_uuid(row.resource_id).map_err(|_| corrupt("resource_id"))?,
        type_name: row.type_name,
        parent_id: row
            .parent_id
            .map(ResourceId::from_uuid)
            .transpose()
            .map_err(|_| corrupt("parent_id"))?,
        name: row.name,
        sort_key: row.sort_key,
        owner_id: row.owner_id,
        creator_id: row.creator_id,
        state: ResourceState::parse(&row.state).ok_or_else(|| corrupt("state"))?,
        trashed_at_us: row.trashed_at_us,
        trashed_by: row.trashed_by,
        locked: row.locked,
        acl_version: row.acl_version,
        inherit: row.inherit,
        generation: row.generation,
        container_height: row.container_height,
        metadata: row.metadata,
        created_at_us: row.created_at_us,
        modified_at_us: row.modified_at_us,
        version: row.version,
    })
}

/// The journal's before or after image of a resource (§19.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceImage {
    pub resource_id: ResourceId,
    pub type_name: String,
    pub parent_id: Option<ResourceId>,
    pub name: String,
    pub owner_id: Option<Uuid>,
    pub state: ResourceState,
    pub acl_version: i64,
    pub inherit: bool,
    pub generation: i64,
    pub metadata: String,
    pub version: i64,
}

impl From<&Resource> for ResourceImage {
    fn from(resource: &Resource) -> Self {
        Self {
            resource_id: resource.resource_id,
            type_name: resource.type_name.clone(),
            parent_id: resource.parent_id,
            name: resource.name.clone(),
            owner_id: resource.owner_id,
            state: resource.state,
            acl_version: resource.acl_version,
            inherit: resource.inherit,
            generation: resource.generation,
            metadata: resource.metadata.clone(),
            version: resource.version,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ResourceState::{self, *};

    #[test]
    fn only_the_f1_transitions_are_allowed() {
        let allowed = [
            (Creating, Active),
            (Creating, Purged),
            (Active, Trashed),
            (Trashed, Active),
            (Trashed, Purging),
            (Purging, Purged),
        ];
        for from in ResourceState::ALL {
            assert_eq!(ResourceState::parse(from.as_str()), Some(from));
            for to in ResourceState::ALL {
                assert_eq!(
                    from.can_become(to),
                    allowed.contains(&(from, to)),
                    "{from:?} -> {to:?}"
                );
            }
        }
    }
}

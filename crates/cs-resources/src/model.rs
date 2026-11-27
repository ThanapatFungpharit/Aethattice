//! Resource rows, lifecycle states (App. F.1) and the stable hash used for routing.

use cs_common::error::Error as CsError;
use cs_common::id::{ResourceId, TenantId};
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Maximum hierarchy depth (§4.3; a space has depth 0).
pub const MAX_DEPTH: i32 = 256;
/// Maximum metadata size in bytes (contract §3).
pub const MAX_METADATA_BYTES: usize = 16 * 1024;
/// Core type of the per-tenant root resource.
pub const TYPE_TENANT: &str = "core.tenant";
/// Core type of spaces.
pub const TYPE_SPACE: &str = "core.space";

/// `hash(id)` (contract §4.1, design): first 8 bytes of BLAKE3(id bytes) as big-endian u64.
/// Used for journal routing, purge buckets, folder buckets and folder size shards.
pub fn stable_hash(id: &Uuid) -> u64 {
    let h = blake3::hash(id.as_bytes());
    let mut b = [0u8; 8];
    b.copy_from_slice(&h.as_bytes()[..8]);
    u64::from_be_bytes(b)
}

/// `stable_hash(id) mod m` as an `i32` (m ≤ i32::MAX).
pub fn hash_mod(id: &Uuid, m: u32) -> i32 {
    let m = u64::from(m.max(1));
    i32::try_from(stable_hash(id) % m).unwrap_or(0)
}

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

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.as_str() == s)
    }

    /// The App. F.1 transition table. Every other transition is rejected with `conflict`.
    pub const fn can_transition(self, to: ResourceState) -> bool {
        use ResourceState::*;
        matches!(
            (self, to),
            (Creating, Active)
                | (Creating, Purged)
                | (Active, Trashed)
                | (Trashed, Active)
                | (Trashed, Purging)
                | (Purging, Purged)
        )
    }

    /// States in which the resource does not exist for callers (D.3-1 step 1).
    pub const fn is_invisible(self) -> bool {
        matches!(
            self,
            ResourceState::Creating | ResourceState::Purging | ResourceState::Purged
        )
    }

    /// States in which the resource holds its name in `folder_names` (trash releases it and a
    /// trashed resource only moves on to `purging`/`purged`).
    pub const fn holds_name(self) -> bool {
        matches!(self, ResourceState::Creating | ResourceState::Active)
    }
}

/// Kinds of spaces (contract §0.2 OP-8, §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpaceKind {
    Personal,
    Shared,
    /// Defined in M2, created only by applications (M5).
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

    pub fn parse(s: &str) -> Option<Self> {
        [
            SpaceKind::Personal,
            SpaceKind::Shared,
            SpaceKind::AppPrivate,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }
}

/// A journal position (§19.1): routing generation, shard and sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct JournalPosition {
    pub routing_generation: i64,
    pub shard: i32,
    pub sequence: i64,
}

/// A resource row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    pub tenant_id: TenantId,
    pub resource_id: ResourceId,
    pub type_name: String,
    pub space_id: ResourceId,
    pub parent_id: Option<ResourceId>,
    pub name: String,
    pub name_key: Vec<u8>,
    pub owner_id: Option<Uuid>,
    pub creator_id: Uuid,
    pub space_kind: Option<SpaceKind>,
    pub state: ResourceState,
    pub trashed_at_us: Option<i64>,
    pub trashed_by: Option<String>,
    pub purge_due_at_us: Option<i64>,
    pub retention_until_us: Option<i64>,
    /// `retention_until > now()` evaluated by the database when the row was read.
    pub retention_active: bool,
    pub legal_hold: bool,
    pub content_kind: String,
    pub content_ref: Option<Uuid>,
    pub acl_version: i64,
    pub inherit: bool,
    pub generation: i64,
    pub depth: i16,
    pub height_bound: i16,
    /// JSON text of the metadata object (as rendered by the database).
    pub metadata: String,
    pub journal: JournalPosition,
    pub created_at_us: i64,
    pub modified_at_us: i64,
    pub version: i64,
}

impl Resource {
    /// The `ETag` value of the resource (`"<version>"`, contract §5.2).
    pub fn etag(&self) -> String {
        format!("\"{}\"", self.version)
    }

    /// Locked by legal hold or an unexpired retention (contract §5.4).
    pub fn is_locked(&self) -> bool {
        self.legal_hold || self.retention_active
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct Row {
    tenant_id: Uuid,
    resource_id: Uuid,
    type_name: String,
    space_id: Uuid,
    parent_id: Option<Uuid>,
    name: String,
    name_key: Vec<u8>,
    owner_id: Option<Uuid>,
    creator_id: Uuid,
    space_kind: Option<String>,
    state: String,
    trashed_at_us: Option<i64>,
    trashed_by: Option<String>,
    purge_due_at_us: Option<i64>,
    retention_until_us: Option<i64>,
    retention_active: bool,
    legal_hold: bool,
    content_kind: String,
    content_ref: Option<Uuid>,
    acl_version: i64,
    inherit: bool,
    generation: i64,
    depth: i16,
    height_bound: i16,
    metadata: String,
    journal_shard: i32,
    journal_seq: i64,
    routing_generation: i64,
    created_at_us: i64,
    modified_at_us: i64,
    version: i64,
}

fn corrupt(what: &str) -> DbError {
    DbError::app(CsError::internal(std::io::Error::other(format!(
        "corrupt resource row: {what}"
    ))))
}

impl TryFrom<Row> for Resource {
    type Error = DbError;
    fn try_from(r: Row) -> Result<Self, DbError> {
        let rid = |u: Uuid| ResourceId::from_uuid(u).map_err(|_| corrupt("resource id"));
        Ok(Resource {
            tenant_id: TenantId::from_uuid(r.tenant_id).map_err(|_| corrupt("tenant id"))?,
            resource_id: rid(r.resource_id)?,
            type_name: r.type_name,
            space_id: rid(r.space_id)?,
            parent_id: r.parent_id.map(rid).transpose()?,
            name: r.name,
            name_key: r.name_key,
            owner_id: r.owner_id,
            creator_id: r.creator_id,
            space_kind: match r.space_kind {
                None => None,
                Some(s) => Some(SpaceKind::parse(&s).ok_or_else(|| corrupt("space kind"))?),
            },
            state: ResourceState::parse(&r.state).ok_or_else(|| corrupt("state"))?,
            trashed_at_us: r.trashed_at_us,
            trashed_by: r.trashed_by,
            purge_due_at_us: r.purge_due_at_us,
            retention_until_us: r.retention_until_us,
            retention_active: r.retention_active,
            legal_hold: r.legal_hold,
            content_kind: r.content_kind,
            content_ref: r.content_ref,
            acl_version: r.acl_version,
            inherit: r.inherit,
            generation: r.generation,
            depth: r.depth,
            height_bound: r.height_bound,
            metadata: r.metadata,
            journal: JournalPosition {
                routing_generation: r.routing_generation,
                shard: r.journal_shard,
                sequence: r.journal_seq,
            },
            created_at_us: r.created_at_us,
            modified_at_us: r.modified_at_us,
            version: r.version,
        })
    }
}

pub(crate) const COLUMNS: &str = "tenant_id, resource_id, type_name, space_id, parent_id, name, name_key, owner_id, \
    creator_id, space_kind, state, \
    (extract(epoch FROM trashed_at) * 1000000)::bigint AS trashed_at_us, trashed_by, \
    (extract(epoch FROM purge_due_at) * 1000000)::bigint AS purge_due_at_us, \
    (extract(epoch FROM retention_until) * 1000000)::bigint AS retention_until_us, \
    COALESCE(retention_until > now(), false) AS retention_active, legal_hold, content_kind, content_ref, \
    acl_version, inherit, generation, depth, height_bound, metadata::text AS metadata, journal_shard, \
    journal_seq, routing_generation, \
    (extract(epoch FROM created_at) * 1000000)::bigint AS created_at_us, \
    (extract(epoch FROM modified_at) * 1000000)::bigint AS modified_at_us, version";

/// Row lock taken by a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock {
    None,
    Share,
    Update,
}

impl Lock {
    const fn suffix(self) -> &'static str {
        match self {
            Lock::None => "",
            Lock::Share => " FOR SHARE",
            Lock::Update => " FOR UPDATE",
        }
    }
}

/// Load one resource row of `tenant` inside `tx`, optionally locking it.
pub async fn load(
    tx: &mut DomainTx,
    tenant: TenantId,
    id: ResourceId,
    lock: Lock,
) -> Result<Option<Resource>, DbError> {
    let sql = format!(
        "SELECT {COLUMNS} FROM resources WHERE tenant_id = $1 AND resource_id = $2{}",
        lock.suffix()
    );
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(tx.conn())
        .await?;
    row.map(Resource::try_from).transpose()
}

/// The journal before/after image of a resource (deterministic CBOR, ≤ 32 KiB, §19.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceImage {
    pub resource_id: ResourceId,
    pub type_name: String,
    pub space_id: ResourceId,
    pub parent_id: Option<ResourceId>,
    pub name: String,
    pub owner_id: Option<Uuid>,
    pub state: ResourceState,
    pub acl_version: i64,
    pub inherit: bool,
    pub generation: i64,
    pub legal_hold: bool,
    pub content_kind: String,
    pub metadata: String,
    pub version: i64,
}

impl From<&Resource> for ResourceImage {
    fn from(r: &Resource) -> Self {
        Self {
            resource_id: r.resource_id,
            type_name: r.type_name.clone(),
            space_id: r.space_id,
            parent_id: r.parent_id,
            name: r.name.clone(),
            owner_id: r.owner_id,
            state: r.state,
            acl_version: r.acl_version,
            inherit: r.inherit,
            generation: r.generation,
            legal_hold: r.legal_hold,
            content_kind: r.content_kind.clone(),
            metadata: r.metadata.clone(),
            version: r.version,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f1_transition_table() {
        use ResourceState::*;
        let legal = [
            (Creating, Active),
            (Creating, Purged),
            (Active, Trashed),
            (Trashed, Active),
            (Trashed, Purging),
            (Purging, Purged),
        ];
        for a in ResourceState::ALL {
            for b in ResourceState::ALL {
                assert_eq!(
                    a.can_transition(b),
                    legal.contains(&(a, b)),
                    "{a:?} -> {b:?}"
                );
            }
        }
        // purged is terminal; no active -> purging shortcut ([R7]).
        assert!(
            ResourceState::ALL
                .iter()
                .all(|s| !Purged.can_transition(*s))
        );
        assert!(!Active.can_transition(Purging));
    }

    #[test]
    fn hash_is_stable() {
        let h = blake3::hash(&[0u8; 16]);
        let expect = u64::from_be_bytes(h.as_bytes()[..8].try_into().unwrap());
        assert_eq!(stable_hash(&Uuid::nil()), expect);
        assert_eq!(
            hash_mod(&Uuid::nil(), 64),
            i32::try_from(expect % 64).unwrap()
        );
        assert_eq!(hash_mod(&Uuid::nil(), 1), 0);
    }
}

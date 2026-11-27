//! Resource outbox event payloads (M2 contract §9, spec §4.6), event_version 1.
//!
//! Every resources-domain mutation appends exactly one event in the same transaction as the
//! row change, its folder entries and its journal entry. Payloads are deterministic CBOR (the
//! outbox encodes them with `cs_crypto::cbor::to_canonical`); `partition_key` is the subject
//! resource ID. Each payload carries the journal position of the mutation and the resource's
//! authorization-relevant state after it (type, parent, space, inherit, `acl_version`,
//! `generation`, state), which is what the authz projector applies.
//!
//! `resource.acl_changed`, `resource.inherit_changed`, `share.*`, `link_share.*` and
//! `journal.routing_changed` are added by the sharing and shard-split slices (B4, B5).

use crate::model::{JournalPosition, Resource, ResourceState};
use cs_common::id::{ResourceId, TenantId};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Version of every payload in this module.
pub const EVENT_VERSION: i32 = 1;
/// Maximum payload size accepted by [`decode`].
pub const MAX_EVENT_BYTES: usize = 64 * 1024;

pub const RESOURCE_CREATING: &str = "resource.creating";
pub const RESOURCE_CREATED: &str = "resource.created";
pub const RESOURCE_UPDATED: &str = "resource.updated";
pub const RESOURCE_RENAMED: &str = "resource.renamed";
pub const RESOURCE_MOVED: &str = "resource.moved";
pub const RESOURCE_TRASHED: &str = "resource.trashed";
pub const RESOURCE_RESTORED: &str = "resource.restored";
pub const RESOURCE_PURGE_STARTED: &str = "resource.purge_started";
pub const RESOURCE_PURGED: &str = "resource.purged";

/// The resource's state after the mutation (no metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSummary {
    pub type_name: String,
    pub space_id: ResourceId,
    pub parent_id: Option<ResourceId>,
    pub name: String,
    pub owner_id: Option<Uuid>,
    pub state: ResourceState,
    pub acl_version: i64,
    pub generation: i64,
    pub inherit: bool,
    pub version: i64,
}

impl From<&Resource> for ResourceSummary {
    fn from(r: &Resource) -> Self {
        Self {
            type_name: r.type_name.clone(),
            space_id: r.space_id,
            parent_id: r.parent_id,
            name: r.name.clone(),
            owner_id: r.owner_id,
            state: r.state,
            acl_version: r.acl_version,
            generation: r.generation,
            inherit: r.inherit,
            version: r.version,
        }
    }
}

/// What changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceChange {
    /// Creation saga step 1: row inserted `creating`.
    Creating,
    /// Creation saga pivot: `creating → active`.
    Created,
    /// Metadata update.
    Updated,
    Renamed {
        old_name: String,
    },
    /// Parent change; the moved resource's generation was bumped (§6.6).
    Moved {
        old_parent: Option<ResourceId>,
        new_parent: ResourceId,
        old_space: ResourceId,
        new_space: ResourceId,
        new_generation: i64,
    },
    Trashed {
        /// `true` for the system trash of a purge cascade ([R7]).
        by_system: bool,
    },
    Restored {
        /// Set when restored to a new parent.
        new_parent: Option<ResourceId>,
    },
    PurgeStarted,
    Purged,
}

impl ResourceChange {
    /// The outbox event type.
    pub const fn event_type(&self) -> &'static str {
        match self {
            ResourceChange::Creating => RESOURCE_CREATING,
            ResourceChange::Created => RESOURCE_CREATED,
            ResourceChange::Updated => RESOURCE_UPDATED,
            ResourceChange::Renamed { .. } => RESOURCE_RENAMED,
            ResourceChange::Moved { .. } => RESOURCE_MOVED,
            ResourceChange::Trashed { .. } => RESOURCE_TRASHED,
            ResourceChange::Restored { .. } => RESOURCE_RESTORED,
            ResourceChange::PurgeStarted => RESOURCE_PURGE_STARTED,
            ResourceChange::Purged => RESOURCE_PURGED,
        }
    }

    /// The journal operation (contract §4.1) of this change.
    pub const fn journal_operation(&self) -> crate::journal::Operation {
        use crate::journal::Operation;
        match self {
            ResourceChange::Creating => Operation::Create,
            ResourceChange::Created => Operation::Activate,
            ResourceChange::Updated => Operation::Update,
            ResourceChange::Renamed { .. } => Operation::Rename,
            ResourceChange::Moved { .. } => Operation::Move,
            ResourceChange::Trashed { .. } => Operation::Trash,
            ResourceChange::Restored { .. } => Operation::Restore,
            ResourceChange::PurgeStarted => Operation::PurgeStart,
            ResourceChange::Purged => Operation::Purge,
        }
    }
}

/// Payload of every `resource.*` event in this module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceEvent {
    pub tenant_id: TenantId,
    pub resource_id: ResourceId,
    /// Acting principal; `None` for system actions (purge cascade, retention worker).
    pub actor: Option<Uuid>,
    /// Journal position of the mutation (§9).
    pub journal: JournalPosition,
    /// State after the mutation.
    pub resource: ResourceSummary,
    pub change: ResourceChange,
}

/// Decode a payload read from the outbox (`event_version` must be [`EVENT_VERSION`]).
pub fn decode(event_version: i32, payload: &[u8]) -> Result<ResourceEvent, String> {
    if event_version != EVENT_VERSION {
        return Err(format!(
            "unsupported resource event version {event_version}"
        ));
    }
    cs_crypto::cbor::from_canonical(payload, MAX_EVENT_BYTES).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------------------------
// Payloads defined ahead of their emitters (TL ruling, contract rev 7 Q1/Q2). Slice B4 emits
// them; the authz projector (slice B3) consumes them. Additive only: every event above keeps
// its version-1 payload.
// ---------------------------------------------------------------------------------------------

/// `resource.created` payload version carrying the initial tuples (TL ruling rev 7 Q1).
pub const RESOURCE_CREATED_V2: i32 = 2;
/// Version of every sharing / ACL payload below.
pub const SHARING_EVENT_VERSION: i32 = 1;

pub const RESOURCE_ACL_CHANGED: &str = "resource.acl_changed";
pub const RESOURCE_INHERIT_CHANGED: &str = "resource.inherit_changed";
pub const SHARE_CREATED: &str = "share.created";
pub const SHARE_UPDATED: &str = "share.updated";
pub const SHARE_REVOKED: &str = "share.revoked";
pub const SHARE_EXPIRED: &str = "share.expired";
pub const SHARE_APPROVED: &str = "share.approved";
pub const SHARE_REJECTED: &str = "share.rejected";
pub const LINK_SHARE_CREATED: &str = "link_share.created";
pub const LINK_SHARE_UPDATED: &str = "link_share.updated";
pub const LINK_SHARE_REVOKED: &str = "link_share.revoked";
pub const LINK_SHARE_EXPIRED: &str = "link_share.expired";

/// Subject kinds of a relation tuple (§6.1; `relation_tuples.subject_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    User,
    Group,
    Link,
    Resource,
    Service,
}

impl SubjectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            SubjectKind::User => "user",
            SubjectKind::Group => "group",
            SubjectKind::Link => "link",
            SubjectKind::Resource => "resource",
            SubjectKind::Service => "service",
        }
    }
}

/// A tuple subject: `user:<id>`, `group:<id>#member`, `link:<id>`, `resource:<id>#<relation>`.
/// `relation` is empty when the subject is not a subject set.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TupleSubject {
    pub kind: SubjectKind,
    pub id: Uuid,
    pub relation: String,
}

/// One relation tuple on the event's resource (a row of `relation_tuples`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationTuple {
    pub relation: String,
    pub subject: TupleSubject,
    pub share_id: Option<Uuid>,
    /// Unix microseconds; `None` = no expiry.
    pub expires_at_us: Option<i64>,
}

/// `resource.created` version 2: the version-1 fields plus the tuples written in the creation
/// pivot transaction (the `owner` tuple for types with an `owner` relation, TL ruling rev 7 Q1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceCreatedV2 {
    pub tenant_id: TenantId,
    pub resource_id: ResourceId,
    pub actor: Option<Uuid>,
    pub journal: JournalPosition,
    pub resource: ResourceSummary,
    pub initial_tuples: Vec<RelationTuple>,
}

/// Decode a `resource.created` payload of version 2.
pub fn decode_created_v2(event_version: i32, payload: &[u8]) -> Result<ResourceCreatedV2, String> {
    if event_version != RESOURCE_CREATED_V2 {
        return Err(format!(
            "unsupported resource.created version {event_version}"
        ));
    }
    cs_crypto::cbor::from_canonical(payload, MAX_EVENT_BYTES).map_err(|e| e.to_string())
}

/// `resource.acl_changed` (§9): the tuple delta of the transaction. `resource` is the state
/// after the change (carries the new `acl_version`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclChanged {
    pub tenant_id: TenantId,
    pub resource_id: ResourceId,
    pub actor: Option<Uuid>,
    pub journal: JournalPosition,
    pub resource: ResourceSummary,
    pub added: Vec<RelationTuple>,
    pub removed: Vec<RelationTuple>,
}

/// `resource.inherit_changed` (§8.1): `generation` and `acl_version` are bumped; `resource`
/// is the state after the change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InheritChanged {
    pub tenant_id: TenantId,
    pub resource_id: ResourceId,
    pub actor: Option<Uuid>,
    pub journal: JournalPosition,
    pub resource: ResourceSummary,
    pub inherit: bool,
}

/// Share states (`shares.state`, plus `rejected` for `share.rejected`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareState {
    Active,
    PendingApproval,
    Revoked,
    Expired,
    /// The approval was refused (§8.2); no tuple was ever written.
    Rejected,
}

/// Payload of every `share.*` event. `added` / `removed` are the tuples the transaction wrote
/// or deleted (empty for `pending_approval` and `rejected`); `acl_version` is the resource's
/// value after the transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareEvent {
    pub tenant_id: TenantId,
    pub resource_id: ResourceId,
    pub share_id: Uuid,
    pub actor: Option<Uuid>,
    pub journal: Option<JournalPosition>,
    /// Lower-case role name (`viewer` … `owner`).
    pub role: String,
    /// `user:<id>` or `group:<id>#member`.
    pub subject: TupleSubject,
    pub state: ShareState,
    pub expires_at_us: Option<i64>,
    pub acl_version: i64,
    pub added: Vec<RelationTuple>,
    pub removed: Vec<RelationTuple>,
}

/// Link share states (`link_shares.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkShareState {
    Active,
    Revoked,
    Expired,
}

/// Link audiences (§8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkAudience {
    Tenant,
    Anyone,
}

/// Payload of every `link_share.*` event. Never carries the token or the password hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkShareEvent {
    pub tenant_id: TenantId,
    pub resource_id: ResourceId,
    pub link_share_id: Uuid,
    pub actor: Option<Uuid>,
    pub journal: Option<JournalPosition>,
    /// `viewer`, `commenter` or `editor` ([R6]).
    pub role: String,
    pub audience: LinkAudience,
    pub password_protected: bool,
    pub expires_at_us: Option<i64>,
    pub state: LinkShareState,
    /// `link_shares.version` after the transaction.
    pub version: i64,
    pub acl_version: i64,
    pub added: Vec<RelationTuple>,
    pub removed: Vec<RelationTuple>,
}

/// Decode a payload of this section (version [`SHARING_EVENT_VERSION`]).
pub fn decode_sharing<T: serde::de::DeserializeOwned>(
    event_version: i32,
    payload: &[u8],
) -> Result<T, String> {
    if event_version != SHARING_EVENT_VERSION {
        return Err(format!(
            "unsupported sharing event version {event_version}"
        ));
    }
    cs_crypto::cbor::from_canonical(payload, MAX_EVENT_BYTES).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sharing_payloads_roundtrip() {
        let base = sample(ResourceChange::Created);
        let t = RelationTuple {
            relation: "owner".into(),
            subject: TupleSubject {
                kind: SubjectKind::User,
                id: Uuid::from_bytes([9; 16]),
                relation: String::new(),
            },
            share_id: None,
            expires_at_us: Some(5),
        };
        let v2 = ResourceCreatedV2 {
            tenant_id: base.tenant_id,
            resource_id: base.resource_id,
            actor: None,
            journal: base.journal,
            resource: base.resource.clone(),
            initial_tuples: vec![t.clone()],
        };
        let b = cs_crypto::cbor::to_canonical(&v2).unwrap();
        assert_eq!(decode_created_v2(2, &b).unwrap(), v2);
        assert!(decode_created_v2(1, &b).is_err());
        let s = ShareEvent {
            tenant_id: base.tenant_id,
            resource_id: base.resource_id,
            share_id: Uuid::from_bytes([3; 16]),
            actor: None,
            journal: None,
            role: "viewer".into(),
            subject: t.subject.clone(),
            state: ShareState::Active,
            expires_at_us: None,
            acl_version: 2,
            added: vec![t.clone()],
            removed: vec![],
        };
        let b = cs_crypto::cbor::to_canonical(&s).unwrap();
        assert_eq!(decode_sharing::<ShareEvent>(1, &b).unwrap(), s);
        let l = LinkShareEvent {
            tenant_id: base.tenant_id,
            resource_id: base.resource_id,
            link_share_id: Uuid::from_bytes([4; 16]),
            actor: None,
            journal: None,
            role: "editor".into(),
            audience: LinkAudience::Tenant,
            password_protected: true,
            expires_at_us: None,
            state: LinkShareState::Revoked,
            version: 2,
            acl_version: 3,
            added: vec![],
            removed: vec![t],
        };
        let b = cs_crypto::cbor::to_canonical(&l).unwrap();
        assert_eq!(decode_sharing::<LinkShareEvent>(1, &b).unwrap(), l);
    }

    fn sample(change: ResourceChange) -> ResourceEvent {
        let r = ResourceId::generate().unwrap();
        ResourceEvent {
            tenant_id: TenantId::generate().unwrap(),
            resource_id: r,
            actor: Some(Uuid::from_bytes([7; 16])),
            journal: JournalPosition {
                routing_generation: 1,
                shard: 3,
                sequence: 42,
            },
            resource: ResourceSummary {
                type_name: "devfixture.folder".into(),
                space_id: r,
                parent_id: Some(ResourceId::generate().unwrap()),
                name: "Docs".into(),
                owner_id: None,
                state: ResourceState::Active,
                acl_version: 1,
                generation: 2,
                inherit: true,
                version: 3,
            },
            change,
        }
    }

    #[test]
    fn deterministic_cbor_roundtrip() {
        let r = ResourceId::generate().unwrap();
        for c in [
            ResourceChange::Creating,
            ResourceChange::Created,
            ResourceChange::Updated,
            ResourceChange::Renamed {
                old_name: "x".into(),
            },
            ResourceChange::Moved {
                old_parent: None,
                new_parent: r,
                old_space: r,
                new_space: r,
                new_generation: 2,
            },
            ResourceChange::Trashed { by_system: true },
            ResourceChange::Restored { new_parent: None },
            ResourceChange::PurgeStarted,
            ResourceChange::Purged,
        ] {
            let ev = sample(c);
            let bytes = cs_crypto::cbor::to_canonical(&ev).unwrap();
            // Re-encoding is byte-identical (decode_canonical enforces it).
            assert_eq!(decode(EVENT_VERSION, &bytes).unwrap(), ev);
            assert!(decode(2, &bytes).is_err());
            assert!(ev.change.event_type().starts_with("resource."));
        }
    }
}

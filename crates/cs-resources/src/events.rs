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

#[cfg(test)]
mod tests {
    use super::*;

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

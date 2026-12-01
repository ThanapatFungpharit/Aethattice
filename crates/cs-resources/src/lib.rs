//! Resources domain: spaces, registry mirror, hierarchy, namespace journal, trash and purge,
//! resource events (M2 slice B1). Listings, sharing, links, bulk operations, shard split and
//! re-bucketing arrive with later slices.
//!
//! Spec: §4, §19.1, App. E, App. F.1. Contract: `docs/contracts/M2-resources-authz.md` §1,
//! §2.1 (type mirror), §3, §4.1–4.2, §5.1–5.5, §9, §13, §18.

pub mod bulk;
pub mod create;
pub mod error;
pub mod events;
pub mod fence;
pub mod folder;
pub mod journal;
pub mod layout;
pub mod listing;
pub mod model;
pub mod name;
pub mod policy;
pub mod purge;
pub mod routing;
pub mod service;
pub mod split;
pub mod types;

pub use create::{CreateRequest, Created, CreationSaga};
pub use error::{InvalidKind, ResourceError};
pub use fence::{FenceEntry, ResourceFence};
pub use model::{JournalPosition, Resource, ResourceState, SpaceKind};
pub use policy::ResourcesPolicy;
pub use purge::PurgeReport;
pub use service::{MutationReceipt, ResourceService, RestoreTarget, WriteCtx};

use cs_db::migrate::{MigrationError, MigrationSet};

/// Migrations of the resources domain owned by this crate (in addition to
/// `cs_db::migrate::common_migrations`).
pub fn migrations() -> Result<MigrationSet, MigrationError> {
    MigrationSet::from_files(&[(
        "0100_resources_core.expand.sql",
        include_str!("../migrations/resources/0100_resources_core.expand.sql"),
    )])
}

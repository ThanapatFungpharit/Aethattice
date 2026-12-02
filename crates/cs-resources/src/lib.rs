//! Resources domain: spaces, registry mirror, hierarchy, namespace journal with online shard
//! split, trash and purge, resource events (slice B1); live listings with HMAC cursors, folder
//! bucketing with online re-bucketing, resumable bulk operations (slice B5).
//!
//! Spec: §4, §19.1, App. E, App. F.1. Contract: `docs/contracts/M2-resources-authz.md` §1,
//! §2.1 (type mirror), §3, §4.1–4.2, §5.1–5.5, §9, §13, §18.

pub mod acl;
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
pub mod sharing;
pub mod split;
pub mod types;
pub mod worker;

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
    MigrationSet::from_files(&[
        (
            "0100_resources_core.expand.sql",
            include_str!("../migrations/resources/0100_resources_core.expand.sql"),
        ),
        (
            "0101_resources_bootstrap.expand.sql",
            include_str!("../migrations/resources/0101_resources_bootstrap.expand.sql"),
        ),
        (
            "0102_resources_sharing.expand.sql",
            include_str!("../migrations/resources/0102_resources_sharing.expand.sql"),
        ),
    ])
}

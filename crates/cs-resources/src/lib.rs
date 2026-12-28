//! Resources domain: spaces, registry, hierarchy, journal, listings, sharing, versions, upload sessions.
//!
//! Spec: §4, §19, §17.5. Contract: `docs/contracts/M2-resources-authz.md` §1.1, §7. Status: M2 in
//! progress (schema, names, resource rows, journal, hierarchy writes, write fence, creation and
//! provisioning sagas); versions and upload sessions are M3.

pub mod ancestors;
pub mod bulk_move;
pub mod creation;
pub mod error;
pub mod events;
pub mod expiry;
pub mod fence;
pub mod folder;
pub mod hierarchy;
pub mod journal;
pub mod listing;
pub mod model;
pub mod name;
pub mod provisioning;
pub mod rebucket;
pub mod reconcile;
pub mod sharing;
pub mod space;
pub mod tenant_policy;
pub mod types;
pub mod waiting;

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
            "0101_core_resource_types.migrate.sql",
            include_str!("../migrations/resources/0101_core_resource_types.migrate.sql"),
        ),
        (
            "0102_tenant_policies.expand.sql",
            include_str!("../migrations/resources/0102_tenant_policies.expand.sql"),
        ),
        (
            "0103_expiry_indexes.expand.sql",
            include_str!("../migrations/resources/0103_expiry_indexes.expand.sql"),
        ),
        (
            "0104_waiting_changes.expand.sql",
            include_str!("../migrations/resources/0104_waiting_changes.expand.sql"),
        ),
    ])
}

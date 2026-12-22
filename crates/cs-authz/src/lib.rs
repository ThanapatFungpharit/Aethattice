//! Authz domain: permission schemas, projection, Authorization Decision Service, revocation feed.
//!
//! Spec: §6. Contract: `docs/contracts/M2-resources-authz.md` §1.2, §2, §8.7. Status: M2 in progress
//! (domain schema, permission schemas, projection updater, revocation feed and heartbeat, permission
//! check, authorized writes, revocation consumer).

pub mod artifact;
pub mod cache;
pub mod consumer;
pub mod context;
pub mod control;
pub mod core_schemas;
pub mod decision;
pub mod error;
pub mod event;
pub mod feed;
pub mod freshness;
pub mod heartbeat;
pub mod projection;
pub mod schema;
pub mod updater;
pub mod write;
pub mod writer;

use cs_db::migrate::{MigrationError, MigrationSet};

/// Migrations of the authz domain owned by this crate (in addition to
/// `cs_db::migrate::common_migrations`).
pub fn migrations() -> Result<MigrationSet, MigrationError> {
    MigrationSet::from_files(&[
        (
            "0100_authz_core.expand.sql",
            include_str!("../migrations/authz/0100_authz_core.expand.sql"),
        ),
        (
            "0101_core_schemas.migrate.sql",
            include_str!("../migrations/authz/0101_core_schemas.migrate.sql"),
        ),
    ])
}

//! Authorization domain (`cs_authz`): type registry and permission schemas, the projection
//! schema, the Authorization Decision Service, consistency contexts, snapshot handles and
//! decision tickets.
//!
//! Spec: §6 (6.1–6.4), §2.6, App. C. Contract: `docs/contracts/M2-resources-authz.md` rev 4
//! §1, §2, §6.1 (tables), §6.2, §6.3, §6.4, §6.5 (epoch pair), §15, §17, §18.
//!
//! Slice B2 modules:
//! - [`schema`]: schema language parser, model and validator (§2.2).
//! - [`core_schemas`]: `core.tenant`, `core.space` (§2.3) and the dev fixture manifest [OP-1].
//! - [`registry`]: type/schema registration with outbox events (§2.1, §9).
//! - [`requirement`]: the epoch pair (erratum C14) and consistency requirements.
//! - [`ads`]: check, batch check and lookup (§6.2).
//! - [`tokens`]: consistency contexts, decision tickets, handle envelopes (§6.3, §6.4).
//! - [`handles`]: snapshot handle storage and `CS-Consistency` resolution (§6.3).
//! - [`policy`]: the policies this crate uses, with their C13 ranges (§15).
//!
//! Not in this slice: the projector and rebuild (§6.1), the revocation sequencer, feed and
//! heartbeat (§6.5–§6.7, slice B3), caches (§6.8).

// The public API returns the platform error `cs_common::Error` (App. D) directly, as the HTTP
// layer consumes it; errors are the cold path, so its size is accepted here.
#![allow(clippy::result_large_err)]

pub mod ads;
pub mod core_schemas;
pub mod handles;
pub mod policy;
pub mod principal;
pub mod registry;
pub mod requirement;
pub mod schema;
pub mod tokens;

use cs_db::migrate::{MigrationError, MigrationSet};

/// Migrations of the authz domain owned by this crate (in addition to
/// `cs_db::migrate::common_migrations`).
pub fn migrations() -> Result<MigrationSet, MigrationError> {
    MigrationSet::from_files(&[(
        "0100_authz_projection.expand.sql",
        include_str!("../migrations/authz/0100_authz_projection.expand.sql"),
    )])
}

#[cfg(test)]
mod tests {
    #[test]
    fn migrations_parse() {
        let m = super::migrations().unwrap();
        assert_eq!(m.expected_version(), 100);
    }
}

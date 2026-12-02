//! M2 resources and authorization QA gate suite (docs/contracts/M2-resources-authz.md rev 14
//! §19, suites 1–10, plus the log-scan extension). Written from the specification and the
//! frozen contract; binds to the implementation only through `fx` (and the M1 adapter `m1fx`).
//!
//! Run (dev stack up):
//! ```text
//! CS_REQUIRE_DB=1 CS_TEST_DATABASE_URL=postgres://yugabyte@localhost:5433/yugabyte \
//!   CS_TEST_VALKEY_URL=redis://localhost:6379 CARGO_BUILD_JOBS=2 \
//!   cargo test -p cs-qa-tests --features m2-contract --test m2 -- --test-threads=2
//! ```
#![cfg(feature = "m2-contract")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[macro_use]
#[path = "../support/mod.rs"]
mod support;

#[path = "../m1/fx.rs"]
mod m1fx;

mod fx;
mod scn;

mod cross_tenant;
mod existence;
mod revocation;
mod stale;
mod crash;
mod listing;
mod hierarchy;
mod journal;
mod logscan;
mod perf;
mod sharing;

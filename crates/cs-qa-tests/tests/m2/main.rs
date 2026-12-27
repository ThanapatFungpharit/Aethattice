//! M2 gate suite: black-box tests of the M2 contract §13 and §13.1. What covers which point is in
//! docs/qa/M2-test-plan.md.
//!
//! ```text
//! CS_REQUIRE_DB=1 CS_TEST_DATABASE_URL=postgres://yugabyte@localhost:5433/yugabyte \
//!   CS_TEST_VALKEY_URL=redis://localhost:6379 \
//!   cargo test -p cs-qa-tests --features m2-contract --test m2 -- --test-threads=2
//! ```
//! Each test sets up its own deployment (`fx::World`) on four leased databases. Measurements go to
//! `target/qa-m2-logs/`. Ignored tests are run by name: load measurements (`load.rs`), and the
//! existence-hiding timing test, which has its own method (docs/qa/M2-existence-timing.md §10):
//! ```text
//! cargo build --release -p cs
//! CS_QA_BIN=$PWD/target/release/cs … cargo test --release -p cs-qa-tests --features m2-contract \
//!   --test m2 -- --ignored --test-threads=1 existence_hiding_timing
//! ```
#![cfg(feature = "m2-contract")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[macro_use]
#[path = "../support/mod.rs"]
mod support;

#[path = "../m1/fx.rs"]
mod m1fx;

#[path = "../support/timing.rs"]
mod timing;

#[path = "../support/existence_probes.rs"]
mod existence_probes;

mod activity;
mod events;
mod fixture;
mod fx;
mod hierarchy;
mod listing;
mod load;
mod logscan;
mod metering;
mod order;
mod reconcile;
mod revocation;
mod rules;
mod scn;
mod sharing;
mod stale;
mod valkey;

mod clocks;
mod crash;
mod creators;
mod cross_tenant;
mod existence;
mod existence_timing;

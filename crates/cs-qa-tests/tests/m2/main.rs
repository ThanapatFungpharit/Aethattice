//! M2 QA suite. For now: the existence-hiding timing gate test
//! (docs/qa/M2-existence-timing.md, OQ-M2-20), `#[ignore]` until the M2 endpoints exist and
//! `fixture.rs` is bound to them.
//!
//! Gate run (method §10): release build of `cs`, nothing else running, one test thread:
//! ```text
//! cargo build --release -p cs
//! CS_QA_BIN=$PWD/target/release/cs CS_REQUIRE_DB=1 \
//!   CS_TEST_DATABASE_URL=postgres://yugabyte@localhost:5433/yugabyte \
//!   CS_TEST_VALKEY_URL=redis://localhost:6379 \
//!   cargo test --release -p cs-qa-tests --features m2-contract --test m2 -- \
//!     --ignored --test-threads=1 existence_hiding_timing
//! ```
#![cfg(feature = "m2-contract")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../support/timing.rs"]
mod timing;

#[path = "../support/existence_probes.rs"]
mod existence_probes;

mod fixture;

mod existence_timing;

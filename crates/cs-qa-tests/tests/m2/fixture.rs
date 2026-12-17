//! Adapter between the existence-timing gate test and the M2 API (method §10).
//!
//! As with `support/contract.rs` for M0 and M1, this is the ONLY file to bind when the M2
//! endpoints land: the test logic and expected values in `existence_timing.rs`,
//! `support/timing.rs` and `support/existence_probes.rs` are written from the contract and are
//! never changed to match an implementation. Until it is bound, [`bind`] returns `None` and the
//! gate test is `#[ignore]`; run with `--ignored`, it fails loudly instead of passing.

use crate::existence_probes::{Answer, Mode, ProbeSpec};
use std::time::Duration;

/// Targets prepared for one probe and mode, `per_class[class][i]`, in the class order of
/// `timing::Classes` for the probe's class set: one per class in hot mode, `pool` per class in
/// cold mode. Each target is an ID or a token, as the probe's `under_test` names.
#[derive(Debug, Clone)]
pub struct Targets {
    pub per_class: Vec<Vec<String>>,
}

/// What the gate test needs from the M2 API.
#[async_trait::async_trait]
pub trait ExistenceApi: Send + Sync {
    /// Method §2 and §4. Creates the existing targets of every class (hidden, revoked,
    /// trashed_hidden, other_tenant, or the token and operation classes) and generates the
    /// missing IDs as UUIDv7 interleaved with the creates. Waits until every revocation is
    /// applied, using the consistency context, never by sending a probe (that would warm a
    /// cache). Raises rate limits for the measurement tenant only and reports the values in
    /// [`ExistenceApi::environment`].
    async fn prepare(&self, probe: &ProbeSpec, mode: Mode, pool: usize) -> Result<Targets, String>;

    /// Sends one request of `probe` with `target` in the position under test, as the measuring
    /// caller, sequentially on one kept-alive connection. Returns the answer and the wall time
    /// from just before the request is sent until the whole body is read (method §6 step 2).
    /// Writes carry a fresh `Idempotency-Key` and, where the endpoint takes one, a valid
    /// `If-Match`. An `Err` is a transport failure (the run is INVALID).
    async fn send(&self, probe: &ProbeSpec, target: &str) -> Result<(Answer, Duration), String>;

    /// Facts for the gate record (method §7): git SHA, rustc, build profile, CPU, kernel, image
    /// versions, rate-limit values used.
    fn environment(&self) -> Vec<(String, String)>;
}

/// Binds the adapter to the running M2 API. Not bound yet: the M2 endpoints do not exist.
pub async fn bind() -> Option<Box<dyn ExistenceApi>> {
    None
}

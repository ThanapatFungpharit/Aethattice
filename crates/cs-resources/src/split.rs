//! Online journal-shard split (spec §19.1; M2 contract §4.3 `[R15]` `[OP-2]`, rev 6 (5)).
//!
//! An epoch-fenced, resumable operation recorded in `bulk_operations` (kind `shard_split`,
//! deterministic operation ID per (tenant, shard), so a repeated request resumes it). Each step
//! is one resources transaction that also CASes the operation record:
//!
//! 1. **Pause:** `paused_at = next_sequence - 1` on the parent counter (under its row lock).
//!    Mutations routed to it roll back and wait outside their transaction (policy 2 s), then
//!    return `unavailable`; they never write to it.
//! 2. **Children:** two child counters (`next_sequence = 1`) for the disjoint halves of the
//!    parent's hash range (next hash bit). Nothing routes to them yet.
//! 3. **Publish:** routing generation g+1 with the parent leaf replaced by its children, signed
//!    with `journal-routing/v1` *before* the transaction (the key is a parameter, no KMS call
//!    inside a transaction) and inserted only if g is still the latest generation (otherwise
//!    rebased on the newer one and re-signed). M2 retains every entry, so the parent's entries
//!    up to `paused_at` are always replayable (M3: archived first).
//! 4. **Resume:** mutations re-read the routing (cached by generation) and write to the
//!    children; the parent stays closed at `paused_at`. The operation completes.
//!
//! At no point do two shards accept the same hash range: the parent stops accepting (step 1)
//! before any child becomes routable (step 3), and stays paused afterwards.
//!
//! Triggers: [`ResourceService::split_shard`] (manual) and [`SplitTrigger`], fed by the
//! router with the lock wait of every counter lock and one mutation per allocation; it reports
//! shards whose lock-wait p99 exceeded 5 ms for 5 minutes or whose mutation rate exceeded the
//! policy shard budget.

use crate::bulk::derived_operation_id;
use crate::error::{ResourceError, fail};
use crate::routing::Routing;
use crate::service::ResourceService;
use cs_common::error::{Error as CsError, ErrorCode};
use cs_common::id::TenantId;
use cs_crypto::sig::{KeyId, RawSigner};
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Fixed split trigger values (§15: "fixed").
pub const LOCK_WAIT_P99_THRESHOLD: Duration = Duration::from_millis(5);
pub const LOCK_WAIT_WINDOW: Duration = Duration::from_secs(300);
/// Samples kept per shard (bounded memory).
const MAX_SAMPLES: usize = 8192;

#[derive(Debug, Default)]
struct ShardSamples {
    waits: VecDeque<(Instant, Duration)>,
    mutations: VecDeque<Instant>,
}

/// Measured split trigger (per process; every node measures its own traffic, and any node
/// may start the idempotent split operation).
#[derive(Debug)]
pub struct SplitTrigger {
    p99_threshold: Duration,
    window: Duration,
    /// Mutations per second per shard (policy `shard_mutation_budget`).
    budget_per_s: u32,
    samples: Mutex<HashMap<(TenantId, i32), ShardSamples>>,
}

impl SplitTrigger {
    /// The contract trigger: p99 > 5 ms for 5 minutes, or rate > `budget_per_s`.
    pub fn new(budget_per_s: u32) -> Self {
        Self::with_thresholds(LOCK_WAIT_P99_THRESHOLD, LOCK_WAIT_WINDOW, budget_per_s)
    }

    /// Reduced thresholds (tests, contract OP-2).
    pub fn with_thresholds(p99_threshold: Duration, window: Duration, budget_per_s: u32) -> Self {
        Self {
            p99_threshold,
            window,
            budget_per_s,
            samples: Mutex::new(HashMap::new()),
        }
    }

    /// Record one counter-lock wait (= one allocation, i.e. one mutation) on a shard.
    pub fn record(&self, tenant: TenantId, shard: i32, wait: Duration) {
        self.record_at(tenant, shard, wait, Instant::now());
    }

    pub fn record_at(&self, tenant: TenantId, shard: i32, wait: Duration, at: Instant) {
        if let Ok(mut m) = self.samples.lock() {
            let s = m.entry((tenant, shard)).or_default();
            s.waits.push_back((at, wait));
            s.mutations.push_back(at);
            while s.waits.len() > MAX_SAMPLES {
                s.waits.pop_front();
            }
            while s.mutations.len() > MAX_SAMPLES {
                s.mutations.pop_front();
            }
        }
    }

    /// Shards due for a split at `now`.
    pub fn due(&self, now: Instant) -> Vec<(TenantId, i32)> {
        let Ok(mut m) = self.samples.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for ((tenant, shard), s) in m.iter_mut() {
            let horizon = now.checked_sub(self.window);
            if let Some(h) = horizon {
                while s.waits.front().is_some_and(|(t, _)| *t < h) {
                    s.waits.pop_front();
                }
                while s.mutations.front().is_some_and(|t| *t < h) {
                    s.mutations.pop_front();
                }
            }
            // Sustained: the samples must span (almost) the whole window.
            let covers = |first: Option<Instant>| {
                first.is_some_and(|f| now.saturating_duration_since(f) * 10 >= self.window * 9)
            };
            let mut hot = false;
            if covers(s.waits.front().map(|(t, _)| *t)) && !s.waits.is_empty() {
                let mut w: Vec<Duration> = s.waits.iter().map(|(_, d)| *d).collect();
                w.sort_unstable();
                let idx = (w.len() * 99).div_ceil(100).saturating_sub(1);
                hot = w[idx.min(w.len() - 1)] > self.p99_threshold;
            }
            if !hot && covers(s.mutations.front().copied()) {
                let secs = self.window.as_secs_f64().max(0.001);
                hot = (s.mutations.len() as f64) / secs > f64::from(self.budget_per_s);
            }
            if hot {
                out.push((*tenant, *shard));
            }
        }
        out.sort();
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SplitStep {
    Paused,
    Children,
    Published,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct SplitRequest {
    shard: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct SplitCursor {
    step: SplitStep,
    paused_at: i64,
    children: [i32; 2],
    /// The generation that routes to the children (set by the publish step).
    generation: Option<i64>,
}

/// Result of a split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitReport {
    pub operation_id: Uuid,
    pub parent: i32,
    pub paused_at: i64,
    pub children: [i32; 2],
    pub generation: i64,
}

/// A position translated into the current routing (contract §4.3 `translate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranslatedPosition {
    pub shard: i32,
    /// Last sequence already consumed.
    pub after: i64,
    /// For a closed (split) parent: its last sequence. A reader drains the parent up to
    /// `closed_at` before reading its children, so per-resource order is kept.
    pub closed_at: Option<i64>,
}

fn op_id(tenant: TenantId, shard: i32) -> Uuid {
    derived_operation_id(
        "shard_split",
        &[tenant.as_bytes().as_slice(), &shard.to_be_bytes()],
    )
}

fn bad(msg: &str) -> DbError {
    DbError::Invalid(msg.to_owned())
}

fn enc<T: Serialize>(v: &T) -> Result<Vec<u8>, DbError> {
    cs_crypto::cbor::to_canonical(v).map_err(|e| bad(&format!("encoding: {e}")))
}

fn dec<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, DbError> {
    cs_crypto::cbor::from_canonical(b, 65536).map_err(|e| bad(&format!("decoding: {e}")))
}

async fn load_op(
    tx: &mut DomainTx,
    tenant: TenantId,
    id: Uuid,
) -> Result<Option<(SplitCursor, i64)>, DbError> {
    let row: Option<(Option<Vec<u8>>, i64)> = sqlx::query_as(
        "SELECT cursor, version FROM bulk_operations WHERE tenant_id = $1 AND operation_id = $2 \
         AND kind = 'shard_split' FOR UPDATE",
    )
    .bind(tenant.as_uuid())
    .bind(id)
    .fetch_optional(tx.conn())
    .await?;
    match row {
        None => Ok(None),
        Some((c, v)) => Ok(Some((
            dec(&c.ok_or_else(|| bad("split cursor missing"))?)?,
            v,
        ))),
    }
}

async fn save_op(
    tx: &mut DomainTx,
    tenant: TenantId,
    id: Uuid,
    version: i64,
    c: &SplitCursor,
) -> Result<(), DbError> {
    let done = c.step == SplitStep::Done;
    let n = sqlx::query(
        "UPDATE bulk_operations SET cursor = $3, progress = progress + 1, version = version + 1, \
         state = CASE WHEN $4 THEN 'completed' ELSE 'running' END, pivot_state = $5, updated_at = now() \
         WHERE tenant_id = $1 AND operation_id = $2 AND version = $6",
    )
    .bind(tenant.as_uuid())
    .bind(id)
    .bind(enc(c)?)
    .bind(done)
    .bind(format!("{:?}", c.step).to_lowercase())
    .bind(version)
    .execute(tx.conn())
    .await?
    .rows_affected();
    if n != 1 {
        return fail(ResourceError::Conflict(
            "split progress changed concurrently",
        ));
    }
    Ok(())
}

impl ResourceService {
    /// Split journal shard `shard` of `tenant` (manual trigger, or a shard reported by
    /// [`SplitTrigger::due`]). Resumes an interrupted split of the same shard. `signer` /
    /// `key_id` hold the `journal-routing/v1` key in memory.
    pub async fn split_shard(
        &self,
        tenant: TenantId,
        shard: i32,
        signer: &dyn RawSigner,
        key_id: &KeyId,
    ) -> Result<SplitReport, ResourceError> {
        let id = op_id(tenant, shard);
        let (router, j) = (self.router().clone(), self.policy().journal_shards);
        // Step 1: pause (creates the operation record in the same transaction).
        let (mut cur, _) = self
            .pool()
            .transaction(move |tx| {
                let router = router.clone();
                Box::pin(async move {
                    if let Some(found) = load_op(tx, tenant, id).await? {
                        return Ok(found);
                    }
                    let routing = router.current(tx, tenant, j).await?;
                    if routing.leaf(shard).is_none() {
                        return fail(ResourceError::Conflict(
                            "the shard is not an accepting shard of the current routing",
                        ));
                    }
                    let Some(children) = Routing::child_ids(routing.shard_count, shard)
                        .filter(|_| routing.split(shard).is_some())
                    else {
                        return fail(ResourceError::Conflict("maximum split depth reached"));
                    };
                    // Lock (creating if needed) the parent counter and pause it.
                    sqlx::query(
                        "INSERT INTO journal_counters (tenant_id, shard, next_sequence, routing_generation) \
                         VALUES ($1, $2, 1, $3) ON CONFLICT (tenant_id, shard) DO NOTHING",
                    )
                    .bind(tenant.as_uuid())
                    .bind(shard)
                    .bind(routing.generation)
                    .execute(tx.conn())
                    .await?;
                    let (next, paused): (i64, Option<i64>) = sqlx::query_as(
                        "SELECT next_sequence, paused_at FROM journal_counters WHERE tenant_id = $1 AND shard = $2 FOR UPDATE",
                    )
                    .bind(tenant.as_uuid())
                    .bind(shard)
                    .fetch_one(tx.conn())
                    .await?;
                    let paused_at = match paused {
                        Some(p) => p,
                        None => {
                            sqlx::query(
                                "UPDATE journal_counters SET paused_at = $3 WHERE tenant_id = $1 AND shard = $2 AND paused_at IS NULL",
                            )
                            .bind(tenant.as_uuid())
                            .bind(shard)
                            .bind(next - 1)
                            .execute(tx.conn())
                            .await?;
                            next - 1
                        }
                    };
                    let c = SplitCursor {
                        step: SplitStep::Paused,
                        paused_at,
                        children,
                        generation: None,
                    };
                    sqlx::query(
                        "INSERT INTO bulk_operations (tenant_id, operation_id, kind, state, request, cursor, pivot_state, version) \
                         VALUES ($1, $2, 'shard_split', 'running', $3, $4, 'paused', 1)",
                    )
                    .bind(tenant.as_uuid())
                    .bind(id)
                    .bind(enc(&SplitRequest { shard })?)
                    .bind(enc(&c)?)
                    .execute(tx.conn())
                    .await?;
                    Ok((c, 1))
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        self.crash_point("split.paused")?;

        // Step 2: child counters.
        if cur.step == SplitStep::Paused {
            let rg = self.router().clone();
            cur = self
                .pool()
                .transaction(move |tx| {
                    let rg = rg.clone();
                    Box::pin(async move {
                        let (mut c, v) = load_op(tx, tenant, id)
                            .await?
                            .ok_or_else(|| bad("split record missing"))?;
                        if c.step != SplitStep::Paused {
                            return Ok(c);
                        }
                        let routing = rg.current(tx, tenant, j).await?;
                        for child in c.children {
                            sqlx::query(
                                "INSERT INTO journal_counters (tenant_id, shard, next_sequence, routing_generation) \
                                 VALUES ($1, $2, 1, $3) ON CONFLICT (tenant_id, shard) DO NOTHING",
                            )
                            .bind(tenant.as_uuid())
                            .bind(child)
                            .bind(routing.generation + 1)
                            .execute(tx.conn())
                            .await?;
                        }
                        c.step = SplitStep::Children;
                        save_op(tx, tenant, id, v, &c).await?;
                        Ok(c)
                    })
                })
                .await
                .map_err(ResourceError::from_db)?;
            self.crash_point("split.children")?;
        }

        // Step 3: publish generation g+1 (signed outside the transaction; rebased on races).
        while cur.step == SplitStep::Children {
            let rg = self.router().clone();
            let current = self
                .pool()
                .transaction(move |tx| {
                    let rg = rg.clone();
                    Box::pin(async move { rg.current(tx, tenant, j).await })
                })
                .await
                .map_err(ResourceError::from_db)?;
            let next = if current.leaf(shard).is_none() {
                None // already published (crash after publish, before the record update)
            } else {
                Some(
                    current
                        .split(shard)
                        .ok_or(ResourceError::Conflict("maximum split depth reached"))?,
                )
            };
            let envelope = match &next {
                Some(n) => Some(crate::routing::sign_routing(tenant, n, signer, key_id)?),
                None => None,
            };
            let (rg, next_c, env_c) = (
                self.router().clone(),
                std::sync::Arc::new(next),
                std::sync::Arc::new(envelope),
            );
            let current_gen = current.generation;
            let outcome = self
                .pool()
                .transaction(move |tx| {
                    let (rg, next, env) = (rg.clone(), next_c.clone(), env_c.clone());
                    Box::pin(async move {
                        let (mut c, v) = load_op(tx, tenant, id)
                            .await?
                            .ok_or_else(|| bad("split record missing"))?;
                        if c.step != SplitStep::Children {
                            return Ok(Some(c));
                        }
                        let generation = match (next.as_ref(), env.as_ref()) {
                            (Some(n), Some(e)) => {
                                if !rg.publish(tx, tenant, n, e).await? {
                                    return Ok(None); // another generation won: rebase
                                }
                                n.generation
                            }
                            _ => current_gen,
                        };
                        c.step = SplitStep::Published;
                        c.generation = Some(generation);
                        save_op(tx, tenant, id, v, &c).await?;
                        Ok(Some(c))
                    })
                })
                .await
                .map_err(ResourceError::from_db)?;
            if let Some(c) = outcome {
                cur = c;
                self.crash_point("split.published")?;
            }
        }

        // Step 4: resume (writers already route to the children); complete the record.
        if cur.step == SplitStep::Published {
            cur = self
                .pool()
                .transaction(move |tx| {
                    Box::pin(async move {
                        let (mut c, v) = load_op(tx, tenant, id)
                            .await?
                            .ok_or_else(|| bad("split record missing"))?;
                        if c.step == SplitStep::Published {
                            c.step = SplitStep::Done;
                            save_op(tx, tenant, id, v, &c).await?;
                        }
                        Ok(c)
                    })
                })
                .await
                .map_err(ResourceError::from_db)?;
            self.crash_point("split.resumed")?;
        }
        Ok(SplitReport {
            operation_id: id,
            parent: shard,
            paused_at: cur.paused_at,
            children: cur.children,
            generation: cur.generation.unwrap_or(0),
        })
    }

    /// Translate journal positions taken under routing generation `from_gen` into the current
    /// routing (contract §4.3). Every input shard must accept writes under `from_gen`. A shard
    /// split since then is returned with `closed_at` (if not fully consumed) followed by its
    /// children from sequence 0, recursively.
    pub async fn translate(
        &self,
        tenant: TenantId,
        positions: &[(i32, i64)],
        from_gen: i64,
    ) -> Result<Vec<TranslatedPosition>, ResourceError> {
        let positions = std::sync::Arc::new(positions.to_vec());
        let (rg, j) = (self.router().clone(), self.policy().journal_shards);
        self.pool()
            .transaction(move |tx| {
                let (rg, positions) = (rg.clone(), positions.clone());
                Box::pin(async move {
                    let invalid = || {
                        ResourceError::platform(
                            CsError::new(ErrorCode::InvalidRequest)
                                .with_detail("The journal position does not match its routing generation."),
                        )
                    };
                    let Some(from) = rg.at(tx, tenant, from_gen).await? else {
                        return fail(ResourceError::CursorExpired);
                    };
                    let current = rg.current(tx, tenant, j).await?;
                    let mut out = Vec::new();
                    for &(shard, after) in positions.iter() {
                        if from.leaf(shard).is_none() || after < 0 {
                            return fail(invalid());
                        }
                        let mut stack = vec![(shard, after)];
                        let mut guard = 0u32;
                        while let Some((s, a)) = stack.pop() {
                            guard += 1;
                            if guard > 1 << 18 {
                                return Err(bad("routing translation does not terminate"));
                            }
                            if current.leaf(s).is_some() {
                                out.push(TranslatedPosition {
                                    shard: s,
                                    after: a,
                                    closed_at: None,
                                });
                                continue;
                            }
                            let paused: Option<Option<i64>> = sqlx::query_scalar(
                                "SELECT paused_at FROM journal_counters WHERE tenant_id = $1 AND shard = $2",
                            )
                            .bind(tenant.as_uuid())
                            .bind(s)
                            .fetch_optional(tx.conn())
                            .await?;
                            let closed = paused.flatten().ok_or_else(|| bad("split shard not closed"))?;
                            if a > closed {
                                // Beyond the last sequence the closed shard ever had.
                                return fail(invalid());
                            }
                            if a < closed {
                                out.push(TranslatedPosition {
                                    shard: s,
                                    after: a,
                                    closed_at: Some(closed),
                                });
                            }
                            let kids = Routing::child_ids(current.shard_count, s)
                                .ok_or_else(|| bad("child shard id overflow"))?;
                            stack.push((kids[1], 0));
                            stack.push((kids[0], 0));
                        }
                    }
                    Ok(out)
                })
            })
            .await
            .map_err(ResourceError::from_db)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trigger_needs_sustained_p99_or_rate() {
        let t =
            SplitTrigger::with_thresholds(Duration::from_millis(5), Duration::from_secs(10), 50);
        let tenant = TenantId::generate().unwrap();
        let start = Instant::now();
        // High waits but only for 2 s of a 10 s window: not sustained.
        for i in 0..100u64 {
            t.record_at(
                tenant,
                3,
                Duration::from_millis(20),
                start + Duration::from_millis(i * 20),
            );
        }
        assert!(t.due(start + Duration::from_secs(2)).is_empty());
        // Sustained over the window: due.
        let t = SplitTrigger::with_thresholds(
            Duration::from_millis(5),
            Duration::from_secs(10),
            1_000_000,
        );
        for i in 0..200u64 {
            t.record_at(
                tenant,
                3,
                Duration::from_millis(20),
                start + Duration::from_millis(i * 50),
            );
        }
        assert_eq!(t.due(start + Duration::from_secs(10)), vec![(tenant, 3)]);
        // Low waits, low rate: not due.
        let t = SplitTrigger::with_thresholds(
            Duration::from_millis(5),
            Duration::from_secs(10),
            1_000_000,
        );
        for i in 0..200u64 {
            t.record_at(
                tenant,
                1,
                Duration::from_micros(100),
                start + Duration::from_millis(i * 50),
            );
        }
        assert!(t.due(start + Duration::from_secs(10)).is_empty());
        // Rate above budget (20/s > 10/s) over the window: due.
        let t =
            SplitTrigger::with_thresholds(Duration::from_millis(5), Duration::from_secs(10), 10);
        for i in 0..200u64 {
            t.record_at(
                tenant,
                2,
                Duration::from_micros(100),
                start + Duration::from_millis(i * 50),
            );
        }
        assert_eq!(t.due(start + Duration::from_secs(10)), vec![(tenant, 2)]);
    }
}

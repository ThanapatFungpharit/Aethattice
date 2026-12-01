//! API-node revocation consumer and fail-closed staleness (M2 contract §6.6 delivery, §6.7;
//! spec §6.6).
//!
//! Every API node tails `heartbeats` beyond its last `hb_seq` and then the `revocation_feed`
//! of each changed tenant beyond its applied `tenant_seq`, every ≤ 100 ms (policy). Valkey is
//! not on this path. Freshness uses **only the local monotonic clock**, from the instant the
//! node first observed a new `hb_seq` (`emitted_at` is informational).
//!
//! The node is **stale** if any of: it has not (re)started and observed a newer heartbeat;
//! heartbeat age > S; a tenant head advertised in a heartbeat observed more than S ago is not
//! yet applied; an `hb_seq` or `tenant_seq` gap it cannot fill; a signature or decode failure;
//! an epoch regression (either C14 component); an unknown record version. While stale, every
//! protected request fails `unavailable` (`revocation_stale`) and `/readyz` fails the
//! `revocation` barrier; no cached allow is used (the cache checks [`RevocationConsumer::is_fresh`]).
//!
//! Startup: read and verify the latest heartbeat, load every `tenant_feed_heads` row (paged)
//! as the starting positions, with an empty decision cache. Ready after a newer heartbeat has
//! been observed and applied contiguously. A hard failure that persists past the heartbeat
//! retention (10 min) forces the same reload (and a cache flush).

use crate::feed::{self, FeedRejection, RevocationRecord};
use crate::heartbeat::{self, HB_BUCKET, RETENTION_SECS};
use crate::requirement::Epoch;
use cs_common::error::{Error, ErrorCode, FieldError};
use cs_common::id::TenantId;
use cs_crypto::sig::StaticKeyResolver;
use cs_db::DomainPool;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// `errors[].code` while the node is stale (§18).
pub const REVOCATION_STALE: &str = "revocation_stale";

/// Why a node is stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StaleReason {
    /// Not started, or no newer heartbeat observed and applied since the (re)load.
    Starting,
    HeartbeatAge,
    UnappliedHead,
    Gap,
    BadSignature,
    Decode,
    EpochRegression,
    UnknownVersion,
    /// The DB could not be read.
    Unreachable,
}

impl StaleReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            StaleReason::Starting => "starting",
            StaleReason::HeartbeatAge => "heartbeat_age",
            StaleReason::UnappliedHead => "unapplied_head",
            StaleReason::Gap => "gap",
            StaleReason::BadSignature => "bad_signature",
            StaleReason::Decode => "decode",
            StaleReason::EpochRegression => "epoch_regression",
            StaleReason::UnknownVersion => "unknown_version",
            StaleReason::Unreachable => "unreachable",
        }
    }
}

impl From<FeedRejection> for StaleReason {
    fn from(r: FeedRejection) -> Self {
        match r {
            FeedRejection::BadSignature => StaleReason::BadSignature,
            FeedRejection::Decode => StaleReason::Decode,
            FeedRejection::UnknownVersion => StaleReason::UnknownVersion,
        }
    }
}

/// Receives applied records (cache invalidation, §6.7 "Applying a record").
pub trait RecordListener: Send + Sync {
    fn on_record(&self, tenant: TenantId, record: &RevocationRecord);
    /// Drop everything (reload).
    fn flush(&self);
}

/// Consumer settings.
#[derive(Debug, Clone, Copy)]
pub struct ConsumerConfig {
    /// S (`revocation_staleness_ms`, default 2 s).
    pub staleness: Duration,
    /// Feed poll interval (default 100 ms, 10–250 ms).
    pub poll: Duration,
}

impl Default for ConsumerConfig {
    fn default() -> Self {
        Self {
            staleness: Duration::from_millis(2_000),
            poll: Duration::from_millis(100),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct TenantPos {
    applied: u64,
    epoch: Epoch,
}

#[derive(Debug, Default)]
struct State {
    started: bool,
    fresh: bool,
    last_hb_seq: u64,
    last_hb_at: Option<Instant>,
    deployment_epoch: u64,
    tenants: HashMap<TenantId, TenantPos>,
    /// Tenants with an advertised head not yet applied: (head, first observed).
    pending: HashMap<TenantId, (u64, Instant)>,
    hard: Option<(StaleReason, Instant)>,
}

/// The consumer of one API node.
pub struct RevocationConsumer {
    pool: DomainPool,
    cfg: ConsumerConfig,
    resolver: RwLock<Arc<StaticKeyResolver>>,
    state: Mutex<State>,
    listeners: RwLock<Vec<Arc<dyn RecordListener>>>,
}

impl std::fmt::Debug for RevocationConsumer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevocationConsumer")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

fn now_us() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// The API error of a stale node.
pub fn stale_error() -> Error {
    Error::new(ErrorCode::Unavailable)
        .with_detail("Authorization data on this node is not current; retry shortly.")
        .with_retry_after_ms(500)
        .with_field_error(FieldError {
            pointer: String::new(),
            code: REVOCATION_STALE.to_owned(),
            detail: "revocation state is stale".to_owned(),
        })
}

impl RevocationConsumer {
    pub fn new(pool: DomainPool, cfg: ConsumerConfig) -> Self {
        Self {
            pool,
            cfg,
            resolver: RwLock::new(Arc::new(StaticKeyResolver::new())),
            state: Mutex::new(State::default()),
            listeners: RwLock::new(Vec::new()),
        }
    }

    pub fn config(&self) -> ConsumerConfig {
        self.cfg
    }

    pub fn add_listener(&self, l: Arc<dyn RecordListener>) {
        match self.listeners.write() {
            Ok(mut g) => g.push(l),
            Err(p) => p.into_inner().push(l),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    fn listeners(&self) -> Vec<Arc<dyn RecordListener>> {
        match self.listeners.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    fn resolver(&self) -> Arc<StaticKeyResolver> {
        match self.resolver.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    async fn refresh_keys(&self) -> Result<(), Error> {
        let r = crate::signing::load_feed_resolver(&self.pool).await?;
        match self.resolver.write() {
            Ok(mut g) => *g = Arc::new(r),
            Err(p) => *p.into_inner() = Arc::new(r),
        }
        Ok(())
    }

    /// Why the node is stale now, or `None` when fresh. Local monotonic clock only.
    pub fn staleness(&self) -> Option<StaleReason> {
        let s = self.lock();
        if let Some((r, _)) = s.hard {
            return Some(r);
        }
        if !s.started || !s.fresh {
            return Some(StaleReason::Starting);
        }
        match s.last_hb_at {
            Some(t) if t.elapsed() <= self.cfg.staleness => {}
            _ => return Some(StaleReason::HeartbeatAge),
        }
        if s.pending
            .values()
            .any(|(_, t)| t.elapsed() > self.cfg.staleness)
        {
            return Some(StaleReason::UnappliedHead);
        }
        None
    }

    pub fn is_fresh(&self) -> bool {
        self.staleness().is_none()
    }

    /// Fail closed unless fresh (§6.7).
    pub fn ensure_fresh(&self) -> Result<(), Error> {
        match self.staleness() {
            None => Ok(()),
            Some(r) => {
                metrics::counter!("cs_authz_revocation_stale_rejections_total", "reason" => r.as_str())
                    .increment(1);
                Err(stale_error())
            }
        }
    }

    /// Applied `tenant_seq` of a tenant (0 when none seen).
    pub fn applied_seq(&self, tenant: TenantId) -> u64 {
        self.lock().tenants.get(&tenant).map_or(0, |t| t.applied)
    }

    /// The epoch pair this node knows for a tenant.
    pub fn epoch(&self, tenant: TenantId) -> Epoch {
        let s = self.lock();
        let te = s.tenants.get(&tenant).map_or(Epoch::ZERO, |t| t.epoch);
        Epoch::new(s.deployment_epoch.max(te.deployment), te.tenant)
    }

    /// Last verified `hb_seq` (0 before the first).
    pub fn last_hb_seq(&self) -> u64 {
        self.lock().last_hb_seq
    }

    /// Whether a heartbeat has been observed (readiness barrier `projection`).
    pub fn heartbeat_observed(&self) -> bool {
        self.lock().last_hb_at.is_some()
    }

    fn set_hard(&self, r: StaleReason) {
        let mut s = self.lock();
        if s.hard.is_none() {
            tracing::warn!(target: "cs_authz::consumer", reason = r.as_str(), "revocation consumer stale");
            s.hard = Some((r, Instant::now()));
        }
    }

    /// (Re)load: latest heartbeat and every tenant head; empty caches.
    pub async fn reload(&self) -> Result<(), Error> {
        self.refresh_keys().await?;
        let (latest, heads) = self
            .pool
            .evaluation_snapshot(|tx| {
                Box::pin(async move {
                    let seq: i64 =
                        sqlx::query_scalar("SELECT hb_seq FROM heartbeat_state WHERE singleton")
                            .fetch_one(tx.conn())
                            .await?;
                    let b = seq / HB_BUCKET;
                    let latest: Option<(i64, Vec<u8>)> = sqlx::query_as(
                        "SELECT hb_seq, envelope FROM heartbeats WHERE hb_bucket = ANY($1) ORDER BY hb_seq DESC LIMIT 1",
                    )
                    .bind(vec![b, b.saturating_sub(1)])
                    .fetch_optional(tx.conn())
                    .await?;
                    let mut heads: Vec<(Uuid, i64, Option<i64>)> = Vec::new();
                    let mut after = Uuid::nil();
                    loop {
                        let page: Vec<(Uuid, i64, Option<i64>)> = sqlx::query_as(
                            "SELECT h.tenant_id, h.head, (SELECT e.epoch FROM tenant_epochs e WHERE e.tenant_id = h.tenant_id) \
                             FROM tenant_feed_heads h WHERE h.tenant_id > $1 ORDER BY h.tenant_id LIMIT 1000",
                        )
                        .bind(after)
                        .fetch_all(tx.conn())
                        .await?;
                        let n = page.len();
                        if let Some(l) = page.last() {
                            after = l.0;
                        }
                        heads.extend(page);
                        if n < 1000 {
                            break;
                        }
                    }
                    Ok((latest, heads))
                })
            })
            .await
            .map_err(Error::from)?;
        let resolver = self.resolver();
        let (hb_seq, dep) = match latest {
            Some((_, env)) => match heartbeat::verify_heartbeat(&env, resolver.as_ref()) {
                Ok(hb) => (hb.hb_seq, hb.deployment_epoch),
                Err(e) => {
                    self.set_hard(e.into());
                    return Ok(());
                }
            },
            None => (0, 0),
        };
        for l in self.listeners() {
            l.flush();
        }
        let mut s = self.lock();
        if dep < s.deployment_epoch {
            drop(s);
            self.set_hard(StaleReason::EpochRegression);
            return Ok(());
        }
        let mut tenants = HashMap::new();
        for (t, head, ep) in heads {
            let Ok(tid) = TenantId::from_uuid(t) else {
                continue;
            };
            let epoch = Epoch::new(dep, u64::try_from(ep.unwrap_or(0)).unwrap_or(0));
            if let Some(old) = s.tenants.get(&tid)
                && epoch < old.epoch
            {
                drop(s);
                self.set_hard(StaleReason::EpochRegression);
                return Ok(());
            }
            tenants.insert(
                tid,
                TenantPos {
                    applied: u64::try_from(head).unwrap_or(0),
                    epoch,
                },
            );
        }
        s.tenants = tenants;
        s.pending.clear();
        s.deployment_epoch = dep;
        s.last_hb_seq = hb_seq;
        s.last_hb_at = None;
        s.started = true;
        s.fresh = false;
        s.hard = None;
        tracing::info!(target: "cs_authz::consumer", hb_seq, "revocation consumer (re)loaded");
        Ok(())
    }

    /// One poll: heartbeats beyond the last `hb_seq`, then the feed of every changed tenant.
    #[allow(clippy::explicit_counter_loop)]
    pub async fn poll_once(&self) -> Result<(), Error> {
        let (started, hard) = {
            let s = self.lock();
            (s.started, s.hard)
        };
        let retention = Duration::from_secs(u64::try_from(RETENTION_SECS).unwrap_or(600));
        if !started || hard.is_some_and(|(_, t)| t.elapsed() > retention) {
            return self.reload().await;
        }
        let last = self.last_hb_seq();
        let last_i = i64::try_from(last).unwrap_or(i64::MAX);
        let rows: Vec<(i64, Vec<u8>)> = match self
            .pool
            .evaluation_snapshot(move |tx| {
                Box::pin(async move {
                    let b = last_i / HB_BUCKET;
                    let r: Vec<(i64, Vec<u8>)> = sqlx::query_as(
                        "SELECT hb_seq, envelope FROM heartbeats WHERE hb_bucket = ANY($1) AND hb_seq > $2 ORDER BY hb_seq LIMIT 64",
                    )
                    .bind(vec![b, b + 1])
                    .bind(last_i)
                    .fetch_all(tx.conn())
                    .await?;
                    Ok(r)
                })
            })
            .await
        {
            Ok(r) => r,
            Err(e) => return Err(Error::from(e)),
        };
        let mut expected = last + 1;
        for (seq, env) in rows {
            let seq = u64::try_from(seq).unwrap_or(0);
            if seq != expected {
                self.set_hard(StaleReason::Gap);
                return Ok(());
            }
            let mut res = heartbeat::verify_heartbeat(&env, self.resolver().as_ref());
            if matches!(res, Err(FeedRejection::BadSignature)) {
                // Maybe a rotated key: refresh the public keys once.
                self.refresh_keys().await?;
                res = heartbeat::verify_heartbeat(&env, self.resolver().as_ref());
            }
            let hb = match res {
                Ok(h) if h.hb_seq == seq => h,
                Ok(_) => {
                    self.set_hard(StaleReason::Decode);
                    return Ok(());
                }
                Err(e) => {
                    self.set_hard(e.into());
                    return Ok(());
                }
            };
            let now = Instant::now();
            {
                let mut s = self.lock();
                if hb.deployment_epoch < s.deployment_epoch {
                    drop(s);
                    self.set_hard(StaleReason::EpochRegression);
                    return Ok(());
                }
                for (t, head, te) in &hb.changed {
                    let ep = Epoch::new(hb.deployment_epoch, *te);
                    let known = s.tenants.get(t).map(|p| p.epoch);
                    if known.is_some_and(|k| ep < k) {
                        drop(s);
                        self.set_hard(StaleReason::EpochRegression);
                        return Ok(());
                    }
                    let applied = s.tenants.get(t).map_or(0, |p| p.applied);
                    if *head > applied {
                        let e = s.pending.entry(*t).or_insert((*head, now));
                        e.0 = e.0.max(*head);
                    }
                }
                s.deployment_epoch = hb.deployment_epoch;
                s.last_hb_seq = seq;
                s.last_hb_at = Some(now);
            }
            metrics::counter!("cs_authz_heartbeats_observed_total").increment(1);
            if let Ok(e) = u64::try_from(hb.emitted_at) {
                let wall_ms = u64::try_from(now_us() / 1000).unwrap_or(0);
                metrics::histogram!("cs_authz_heartbeat_delivery_seconds")
                    .record(wall_ms.saturating_sub(e) as f64 / 1000.0);
            }
            expected += 1;
        }
        // Feed of every pending tenant.
        let pending: Vec<(TenantId, u64)> = {
            let s = self.lock();
            s.pending.iter().map(|(t, (h, _))| (*t, *h)).collect()
        };
        for (t, head) in pending {
            if !self.apply_feed(t, head).await? {
                return Ok(());
            }
        }
        // Every failure above returns early: reaching this point means everything read so far
        // verified and applied contiguously. A node becomes fresh once a heartbeat newer than
        // its (re)load has been observed and every advertised head is applied; an earlier
        // hard failure that no longer reproduces (e.g. a lagging read now filled) clears.
        let mut s = self.lock();
        if s.last_hb_at.is_some() && s.pending.is_empty() {
            s.hard = None;
            s.fresh = true;
        }
        if let Some(t) = s.last_hb_at {
            metrics::gauge!("cs_authz_heartbeat_age_seconds").set(t.elapsed().as_secs_f64());
        }
        Ok(())
    }

    /// Apply the feed of `tenant` up to `head`. `Ok(false)` on a hard failure.
    async fn apply_feed(&self, tenant: TenantId, head: u64) -> Result<bool, Error> {
        let applied = self.applied_seq(tenant);
        if head <= applied {
            self.lock().pending.remove(&tenant);
            return Ok(true);
        }
        let tid = *tenant.as_uuid();
        let a = i64::try_from(applied).unwrap_or(i64::MAX);
        let h = i64::try_from(head).unwrap_or(i64::MAX);
        let rows: Vec<FeedRow> = self
            .pool
            .evaluation_snapshot(move |tx| {
                Box::pin(async move {
                    let r: Vec<FeedRow> = sqlx::query_as(
                        "SELECT tenant_seq, record, \
                           CASE WHEN source_created_at IS NULL THEN NULL ELSE floor(extract(epoch FROM source_created_at) * 1000000)::bigint END, \
                           floor(extract(epoch FROM created_at) * 1000000)::bigint \
                         FROM revocation_feed WHERE tenant_id = $1 AND tenant_seq > $2 AND tenant_seq <= $3 \
                         ORDER BY tenant_seq LIMIT 1000",
                    )
                    .bind(tid)
                    .bind(a)
                    .bind(h)
                    .fetch_all(tx.conn())
                    .await?;
                    Ok(r)
                })
            })
            .await
            .map_err(Error::from)?;
        let mut expected = applied + 1;
        let listeners = self.listeners();
        for (seq, env, src_us, seq_us) in rows {
            let seq = u64::try_from(seq).unwrap_or(0);
            if seq != expected {
                self.set_hard(StaleReason::Gap);
                return Ok(false);
            }
            let mut res = feed::verify_record(&env, self.resolver().as_ref());
            if matches!(res, Err(FeedRejection::BadSignature)) {
                self.refresh_keys().await?;
                res = feed::verify_record(&env, self.resolver().as_ref());
            }
            let rec = match res {
                Ok(r) if r.tid == tenant && r.tenant_seq == seq => r,
                Ok(_) => {
                    self.set_hard(StaleReason::Decode);
                    return Ok(false);
                }
                Err(e) => {
                    self.set_hard(e.into());
                    return Ok(false);
                }
            };
            let rec_epoch = Epoch::from_wire(rec.epoch);
            {
                let s = self.lock();
                let known = s.tenants.get(&tenant).map_or(Epoch::ZERO, |p| p.epoch);
                if rec_epoch < known {
                    drop(s);
                    self.set_hard(StaleReason::EpochRegression);
                    return Ok(false);
                }
            }
            // Invalidate first, then advance the position (§6.7).
            for l in &listeners {
                l.on_record(tenant, &rec);
            }
            let first_seen = {
                let mut s = self.lock();
                let p = s.tenants.entry(tenant).or_insert(TenantPos {
                    applied: 0,
                    epoch: Epoch::ZERO,
                });
                p.applied = seq;
                p.epoch = p.epoch.max(rec_epoch);
                // An epoch record carries the new tenant epoch.
                if rec.kind == feed::RecordKind::Epoch
                    && let Some(n) = rec
                        .new_generation_or_version
                        .and_then(|v| u64::try_from(v).ok())
                {
                    p.epoch = p.epoch.max(Epoch::new(rec_epoch.deployment, n));
                }
                s.pending.get(&tenant).map(|(_, t)| *t)
            };
            let now = now_us();
            let kind = rec.kind.as_str();
            if let Some(src) = src_us {
                metrics::histogram!("cs_authz_revocation_stage_seconds", "stage" => "commit_to_sequenced", "kind" => kind)
                    .record((seq_us - src).max(0) as f64 / 1e6);
                metrics::histogram!("cs_authz_revocation_stage_seconds", "stage" => "commit_to_applied", "kind" => kind)
                    .record((now - src).max(0) as f64 / 1e6);
            }
            metrics::histogram!("cs_authz_revocation_stage_seconds", "stage" => "sequenced_to_applied", "kind" => kind)
                .record((now - seq_us).max(0) as f64 / 1e6);
            if let Some(t) = first_seen {
                metrics::histogram!("cs_authz_revocation_stage_seconds", "stage" => "observed_to_applied", "kind" => kind)
                    .record(t.elapsed().as_secs_f64());
            }
            expected += 1;
        }
        if expected <= head {
            // Advertised but not readable: a gap this node cannot fill.
            self.set_hard(StaleReason::Gap);
            return Ok(false);
        }
        self.lock().pending.remove(&tenant);
        Ok(true)
    }

    /// Run the consumer loop until `shutdown` resolves.
    pub async fn run(self: Arc<Self>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        let mut tick = tokio::time::interval(self.cfg.poll);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    if let Err(e) = self.poll_once().await {
                        tracing::warn!(target: "cs_authz::consumer", error = %e, "revocation consumer poll failed");
                    }
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() { return; }
                }
            }
        }
    }
}

type FeedRow = (i64, Vec<u8>, Option<i64>, i64);

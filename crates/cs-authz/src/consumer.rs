//! The revocation consumer of a process that takes permission decisions (spec §6.6; M2 contract
//! §2.5): it follows the feed, samples how far the projection is behind, and refuses requests while
//! either is too old.

use crate::artifact::feed_keys;
use crate::cache::Revision;
use crate::decision::{applied_vectors, epochs};
use crate::error::AuthzError;
use crate::feed::{RevocationRecord, open_record, seconds_since};
use crate::freshness::{Feed, StaleReason, Tenants};
use crate::heartbeat::open_heartbeat;
use crate::updater::SourceDomain;
use cs_common::config::{Policy, PolicyKey};
use cs_common::error::{Error, ErrorCode, FieldError};
use cs_common::id::TenantId;
use cs_common::vector::{ConsistencyVector, VectorComponent};
use cs_crypto::sig::StaticKeyResolver;
use cs_db::outbox::Outbox;
use cs_db::{DbError, DomainPool};
use cs_kms::Kms;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::time::{MissedTickBehavior, interval, timeout};
use uuid::Uuid;

/// Records read from one partition at a time.
const RECORDS_PER_PARTITION: i64 = 500;
/// A tenant without a request for this long is no longer sampled.
const SERVED_WINDOW: Duration = Duration::from_secs(10);
/// Time between two samples of a tenant whose first one found something unapplied.
const FIRST_SAMPLE_RETRY: Duration = Duration::from_millis(20);
/// Time between two reports to `consumers`.
const REPORT_INTERVAL: Duration = Duration::from_secs(1);

/// The records of several partitions, each after its own position.
pub const RECORDS: &str = "SELECT r.feed_partition, r.sequence, r.envelope \
    FROM unnest($1::int[], $2::bigint[], $3::bigint[]) AS p (part, low, high) \
    CROSS JOIN LATERAL (SELECT feed_partition, sequence, envelope FROM revocation_records \
      WHERE feed_partition = p.part AND sequence > p.low AND sequence <= p.high \
      ORDER BY sequence LIMIT $4) r ORDER BY r.feed_partition, r.sequence";

/// The times of §2.5; `check-config` has checked their inequalities.
#[derive(Debug, Clone, Copy)]
pub struct Freshness {
    /// S.
    pub staleness: Duration,
    /// q.
    pub poll_interval: Duration,
    /// H.
    pub sampling_interval: Duration,
    /// L_p.
    pub lag_bound: Duration,
}

impl Freshness {
    pub fn from_policy(policy: &Policy) -> Self {
        let ms = |key| Duration::from_millis(policy.get(key).unsigned_abs());
        Self {
            staleness: ms(PolicyKey::RevocationStalenessMs),
            poll_interval: ms(PolicyKey::ConsumerPollIntervalMs),
            sampling_interval: ms(PolicyKey::TenantSamplingIntervalMs),
            lag_bound: ms(PolicyKey::ProjectionLagBoundMs),
        }
    }
}

pub struct Consumer {
    cluster_id: Uuid,
    node_id: Uuid,
    role: String,
    times: Freshness,
    authz: DomainPool,
    sources: Vec<SourceDomain>,
    kms: Arc<dyn Kms>,
    keys: Mutex<Arc<StaticKeyResolver>>,
    feed: Mutex<Feed>,
    tenants: Mutex<Tenants>,
}

impl std::fmt::Debug for Consumer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Consumer")
            .field("node_id", &self.node_id)
            .field("role", &self.role)
            .field("times", &self.times)
            .finish_non_exhaustive()
    }
}

/// The state is valid after every statement, so a panic elsewhere does not spoil it.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn revocation_stale(reason: StaleReason) -> Box<Error> {
    metrics::counter!("cs_authz_stale_refusals_total", "reason" => reason.as_str()).increment(1);
    let error = Error::new(ErrorCode::Unavailable).with_field_error(FieldError {
        pointer: String::new(),
        code: "revocation_stale".to_owned(),
        detail: "The permission data on this server is not current.".to_owned(),
    });
    Box::new(error)
}

/// The time from the source event of a record to a stage of its way here, in seconds.
fn lag(stage: &'static str, record: &RevocationRecord) -> Option<f64> {
    let seconds = seconds_since(record.source.event_id)?;
    metrics::histogram!("cs_authz_revocation_lag_seconds", "stage" => stage).record(seconds);
    Some(seconds)
}

/// Late revocations. An alert on the increase of a counter misses the violation that creates it, so
/// [`Consumer::run`] creates it with 0.
fn violations() -> metrics::Counter {
    metrics::counter!("cs_authz_revocation_violations_total")
}

/// Revocations have no error budget (spec I.3): each one applied later than S is an incident. This
/// process may have refused its requests meanwhile, which `cs_authz_consumer_stale` tells.
fn check_bound(record: &RevocationRecord, seconds: Option<f64>, bound: Duration) {
    let Some(seconds) = seconds.filter(|seconds| *seconds > bound.as_secs_f64()) else {
        return;
    };
    violations().increment(1);
    tracing::error!(
        tenant = %record.tenant_id,
        event = %record.source.event_id,
        seconds,
        bound = bound.as_secs_f64(),
        "a revocation was applied later than the staleness bound"
    );
}

impl Consumer {
    /// `sources`: the identity and the resources domain.
    pub fn new(
        cluster_id: Uuid,
        node_id: Uuid,
        role: &str,
        times: Freshness,
        authz: DomainPool,
        sources: Vec<SourceDomain>,
        kms: Arc<dyn Kms>,
    ) -> Self {
        Self {
            cluster_id,
            node_id,
            role: role.to_owned(),
            times,
            authz,
            sources,
            kms,
            keys: Mutex::default(),
            feed: Mutex::new(Feed::new(cluster_id, times.staleness, times.lag_bound)),
            tenants: Mutex::new(Tenants::new(times.sampling_interval, times.lag_bound)),
        }
    }

    /// Why the whole process has to refuse protected requests, for `/readyz`.
    pub fn stale(&self) -> Option<StaleReason> {
        lock(&self.feed).stale(Instant::now())
    }

    /// Whether decisions for `tenant` may be used now.
    pub fn check(&self, tenant: TenantId) -> Result<(), Box<Error>> {
        if let Some(reason) = self.stale() {
            return Err(revocation_stale(reason));
        }
        if lock(&self.tenants).stale(tenant.into_uuid(), Instant::now()) {
            return Err(revocation_stale(StaleReason::TenantBehind));
        }
        Ok(())
    }

    /// What a decision taken from now on may be reused under (§4.4). `None` while nothing may be.
    pub fn revision(&self, tenant: TenantId) -> Option<Revision> {
        self.check(tenant).ok()?;
        let tenant = tenant.into_uuid();
        let (lapses, sequence, global_epoch) = lock(&self.feed).revision(tenant);
        let (era, tenant_epoch) = lock(&self.tenants).revision(tenant)?;
        Some(Revision {
            lapses,
            sequence,
            global_epoch,
            era,
            tenant_epoch,
        })
    }

    /// Like [`Self::check`], for the start of a request. A tenant that is not known yet has to be
    /// proven first: what the first sample finds may have been waiting for any time. All requests of
    /// the tenant wait for that together, until L_p after the first of them; one of them samples.
    pub async fn admit(&self, tenant: TenantId) -> Result<(), Box<Error>> {
        if let Some(reason) = self.stale() {
            return Err(revocation_stale(reason));
        }
        let id = tenant.into_uuid();
        let touch = || lock(&self.tenants).touch(id, Instant::now());
        let Some(start) = touch() else {
            return self.check(tenant);
        };
        let left = (start.since + self.times.lag_bound).saturating_duration_since(Instant::now());
        if left.is_zero() {
            // The sampler of `run` goes on.
            return self.check(tenant);
        }
        let proven = async {
            loop {
                let _turn = start.turn.lock().await;
                if touch().is_none() {
                    return Ok::<_, DbError>(());
                }
                self.sample(&[id]).await?;
                if touch().is_none() {
                    return Ok(());
                }
                tokio::time::sleep(FIRST_SAMPLE_RETRY).await;
            }
        };
        if let Ok(done) = timeout(left, proven).await {
            done.map_err(|error| Box::new(error.into()))?;
        }
        self.check(tenant)
    }

    /// Follow the feed and sample until dropped. The loops are apart, so a slow source domain does
    /// not delay the feed.
    pub async fn run(&self) {
        violations().increment(0);
        let every = |period| {
            let mut ticks = interval(period);
            ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
            ticks
        };
        let limit = self.times.staleness;
        let feed = async {
            let mut ticks = every(self.times.poll_interval);
            loop {
                ticks.tick().await;
                log("feed poll", timeout(limit, self.poll()).await);
            }
        };
        let samples = async {
            let mut ticks = every(self.times.sampling_interval);
            loop {
                ticks.tick().await;
                let served = lock(&self.tenants).served(SERVED_WINDOW, Instant::now());
                if !served.is_empty() {
                    log("tenant sample", timeout(limit, self.sample(&served)).await);
                }
            }
        };
        let reports = async {
            let mut ticks = every(REPORT_INTERVAL);
            loop {
                ticks.tick().await;
                log("consumer report", timeout(limit, self.report()).await);
            }
        };
        tokio::join!(feed, samples, reports);
    }

    /// One poll: the latest heartbeat, then the records up to its heads. An error of the database
    /// leaves the position as it is; the age rules decide how long that is acceptable.
    pub async fn poll(&self) -> Result<(), AuthzError> {
        let at = Instant::now();
        let result = self.follow(at).await;
        let mut feed = lock(&self.feed);
        match result {
            Ok(Ok(new_heartbeat)) => feed.settle(new_heartbeat),
            Ok(Err(reason)) => feed.latch(reason),
            Err(error) => return Err(error),
        }
        Ok(())
    }

    /// The outer error is the database's, the inner one a broken feed.
    async fn follow(&self, at: Instant) -> Result<Result<bool, StaleReason>, AuthzError> {
        let cluster = self.cluster_id;
        let envelope: Option<Vec<u8>> = self
            .authz
            .transaction(move |tx| {
                Box::pin(async move {
                    let sql = "SELECT envelope FROM heartbeat WHERE cluster_id = $1";
                    Ok(sqlx::query_scalar(sql)
                        .bind(cluster)
                        .fetch_optional(tx.conn())
                        .await?)
                })
            })
            .await?;
        // No writer yet: still starting, or the age rule applies.
        let Some(envelope) = envelope else {
            return Ok(Ok(false));
        };
        let Some(heartbeat) = self.open(|keys| open_heartbeat(&envelope, keys)).await? else {
            return Ok(Err(StaleReason::Invalid));
        };
        let (new_heartbeat, missing) = {
            let mut feed = lock(&self.feed);
            // It may have become stale while the answer was on its way.
            if let Some(reason) = feed.stale(Instant::now())
                && reason != StaleReason::Starting
            {
                feed.latch_once(reason);
            }
            match feed.heartbeat(heartbeat, at) {
                Ok(new_heartbeat) => (new_heartbeat, feed.missing()),
                Err(reason) => return Ok(Err(reason)),
            }
        };
        if missing.is_empty() {
            return Ok(Ok(new_heartbeat));
        }
        for (partition, sequence, envelope) in self.records(&missing).await? {
            let Some(record) = self.open(|keys| open_record(&envelope, keys)).await? else {
                return Ok(Err(StaleReason::Invalid));
            };
            // The row's key is not signed.
            if (record.feed_partition, record.sequence) != (partition, sequence) {
                return Ok(Err(StaleReason::Invalid));
            }
            lag("delivered", &record);
            let applied = lock(&self.feed).apply(&record);
            if let Err(reason) = applied {
                if reason == StaleReason::Gap && self.is_below_floor(partition, sequence).await? {
                    lock(&self.feed).restart();
                    return Ok(Ok(false));
                }
                return Ok(Err(reason));
            }
            check_bound(&record, lag("applied", &record), self.times.staleness);
        }
        // Every record up to the heads had committed before the heartbeat was signed.
        let left = lock(&self.feed).missing();
        let full = |(partition, applied, _): &(i32, i64, i64)| {
            let before = missing.iter().find(|(p, ..)| p == partition);
            before.is_some_and(|(_, low, _)| applied - low >= RECORDS_PER_PARTITION)
        };
        if let Some(lost) = left.iter().find(|partition| !full(partition)) {
            if self.is_below_floor(lost.0, lost.2).await? {
                lock(&self.feed).restart();
                return Ok(Ok(false));
            }
            return Ok(Err(StaleReason::Gap));
        }
        Ok(Ok(new_heartbeat))
    }

    async fn records(
        &self,
        missing: &[(i32, i64, i64)],
    ) -> Result<Vec<(i32, i64, Vec<u8>)>, DbError> {
        let partitions: Vec<i32> = missing.iter().map(|m| m.0).collect();
        let applied: Vec<i64> = missing.iter().map(|m| m.1).collect();
        let heads: Vec<i64> = missing.iter().map(|m| m.2).collect();
        let bounds = Arc::new((partitions, applied, heads));
        self.authz
            .transaction(move |tx| {
                let bounds = bounds.clone();
                Box::pin(async move {
                    Ok(sqlx::query_as(RECORDS)
                        .bind(&bounds.0)
                        .bind(&bounds.1)
                        .bind(&bounds.2)
                        .bind(RECORDS_PER_PARTITION)
                        .fetch_all(tx.conn())
                        .await?)
                })
            })
            .await
    }

    /// Whether the records before `found` ended because they were kept long enough, and not because
    /// one in the middle is missing: then the last applied one is gone too.
    async fn is_below_floor(&self, partition: i32, found: i64) -> Result<bool, DbError> {
        let slot = usize::try_from(partition).unwrap_or(usize::MAX);
        let applied = lock(&self.feed).applied().get(slot).copied().unwrap_or(0);
        if applied == 0 || found <= applied {
            return Ok(false);
        }
        let kept: bool = self
            .authz
            .transaction(move |tx| {
                Box::pin(async move {
                    let sql = "SELECT EXISTS (SELECT 1 FROM revocation_records \
                               WHERE feed_partition = $1 AND sequence = $2)";
                    Ok(sqlx::query_scalar(sql)
                        .bind(partition)
                        .bind(applied)
                        .fetch_one(tx.conn())
                        .await?)
                })
            })
            .await?;
        Ok(!kept)
    }

    /// Open a signed artifact. The keys are read again once, because the writer may have a new one.
    async fn open<T>(
        &self,
        open: impl Fn(&StaticKeyResolver) -> Result<T, AuthzError>,
    ) -> Result<Option<T>, AuthzError> {
        let keys = lock(&self.keys).clone();
        if let Ok(opened) = open(&keys) {
            return Ok(Some(opened));
        }
        let keys = Arc::new(feed_keys(self.kms.as_ref()).await?);
        *lock(&self.keys) = keys.clone();
        match open(&keys) {
            Ok(opened) => Ok(Some(opened)),
            Err(error) => {
                tracing::error!(%error, "the revocation feed holds an invalid artifact");
                Ok(None)
            }
        }
    }

    /// Compare the projection with its sources for `tenants`: one read per source domain and one of
    /// the authz domain, however many tenants there are.
    pub async fn sample(&self, tenants: &[Uuid]) -> Result<(), DbError> {
        let at = Instant::now();
        let reads = self.sources.iter().map(|source| async move {
            let rows = Outbox::heads(&source.pool, tenants).await?;
            Ok::<_, DbError>((source, rows))
        });
        let mut heads: HashMap<Uuid, Vec<VectorComponent>> = HashMap::new();
        for (source, rows) in futures::future::try_join_all(reads).await? {
            for (tenant, partition, sequence) in rows {
                let invalid = |_| DbError::Invalid("outbox head".to_owned());
                heads.entry(tenant).or_default().push(VectorComponent {
                    cluster_id: source.cluster_id,
                    domain_id: source.domain.clone(),
                    partition: u32::try_from(partition).map_err(invalid)?,
                    position: u64::try_from(sequence).map_err(invalid)?,
                });
            }
        }
        // After the heads: what was applied meanwhile only helps.
        let ids: Arc<[Uuid]> = tenants.into();
        let (mut applied, epochs) = self
            .authz
            .transaction(move |tx| {
                let ids = ids.clone();
                Box::pin(async move {
                    let applied = applied_vectors(tx, &ids).await?;
                    Ok((applied, epochs(tx, &ids).await?))
                })
            })
            .await?;
        let mut state = lock(&self.tenants);
        for tenant in tenants {
            let heads = heads.remove(tenant).unwrap_or_default();
            let heads = ConsistencyVector::from_components(heads)
                .map_err(|error| DbError::Invalid(error.to_string()))?;
            let applied = applied.remove(tenant).unwrap_or_default();
            let epoch = epochs.get(tenant).copied().unwrap_or(1);
            state.sample(*tenant, (at, Instant::now()), heads, &applied, epoch);
        }
        Ok(())
    }

    /// Write the state to `consumers`, for operators and the gate's measurements.
    pub async fn report(&self) -> Result<(), DbError> {
        let (node, role) = (self.node_id, self.role.clone());
        let (position, applied, stale) = {
            let feed = lock(&self.feed);
            if let Some(age) = feed.heartbeat_age(Instant::now()) {
                metrics::gauge!("cs_authz_heartbeat_age_seconds").set(age.as_secs_f64());
            }
            let applied = feed.applied().to_vec();
            (feed.position(), applied, feed.stale(Instant::now()))
        };
        metrics::gauge!("cs_authz_consumer_stale").set(if stale.is_some() { 1.0 } else { 0.0 });
        let applied = cs_crypto::cbor::to_canonical(&applied)
            .map_err(|error| DbError::Invalid(error.to_string()))?;
        let reason = stale.map(StaleReason::as_str);
        self.authz
            .transaction(move |tx| {
                let (role, applied) = (role.clone(), applied.clone());
                Box::pin(async move {
                    sqlx::query(
                        "INSERT INTO consumers (node_id, role, writer_generation, \
                         heartbeat_sequence, applied_positions, global_epoch, stale, stale_reason) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7 IS NOT NULL, $7) \
                         ON CONFLICT (node_id, role) DO UPDATE SET writer_generation = $3, \
                         heartbeat_sequence = $4, applied_positions = $5, global_epoch = $6, \
                         stale = $7 IS NOT NULL, stale_reason = $7, reported_at = now()",
                    )
                    .bind(node)
                    .bind(role)
                    .bind(position.0)
                    .bind(position.1)
                    .bind(applied)
                    .bind(position.2)
                    .bind(reason)
                    .execute(tx.conn())
                    .await?;
                    Ok(())
                })
            })
            .await
    }
}

fn log<E: std::fmt::Display>(
    what: &'static str,
    result: Result<Result<(), E>, tokio::time::error::Elapsed>,
) {
    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!(what, %error, "revocation consumer"),
        Err(_) => tracing::warn!(what, "revocation consumer: no answer in time"),
    }
}

//! The control role's authz functions (M2 contract §0.2, §2.3): one process of the cluster is the
//! active writer and runs the updater, the sequencer and the heartbeat; the others stand by.

use crate::error::AuthzError;
use crate::feed::Sequencer;
use crate::heartbeat::Publisher;
use crate::updater::{Provisioner, SourceDomain, Updater};
use crate::writer::{TakeoverClock, Writer, WriterProgress};
use cs_common::config::{Policy, PolicyKey};
use cs_db::DomainPool;
use cs_kms::Kms;
use futures::future::BoxFuture;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::time::{sleep, sleep_until, timeout};
use uuid::Uuid;

/// The times of §2.3; `check-config` has checked their inequalities.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// h: time between the starts of two heartbeats.
    pub heartbeat_interval: Duration,
    /// p: longest time a heartbeat may take before the writer counts itself as failed.
    pub publish_budget: Duration,
    /// q: time between two polls, of a standby and of the idle updater.
    pub poll_interval: Duration,
    /// T_t: how long a standby sees no progress before it takes over.
    pub takeover_delay: Duration,
    /// c: longest time a new writer may take up to its first heartbeat.
    pub start_budget: Duration,
}

impl Timing {
    pub fn from_policy(policy: &Policy) -> Self {
        let ms = |key| Duration::from_millis(policy.get(key).unsigned_abs());
        Self {
            heartbeat_interval: ms(PolicyKey::HeartbeatIntervalMs),
            publish_budget: ms(PolicyKey::HeartbeatPublishBudgetMs),
            poll_interval: ms(PolicyKey::ConsumerPollIntervalMs),
            takeover_delay: ms(PolicyKey::TakeoverDelayMs),
            start_budget: ms(PolicyKey::TakeoverStartBudgetMs),
        }
    }
}

/// Work that runs only in the active writer process, such as the saga driver. It is dropped when the
/// process stops being the writer, so it has to be safe to stop anywhere.
pub type WhileActive = Arc<dyn Fn() -> BoxFuture<'static, ()> + Send + Sync>;

/// One process of the control role.
#[derive(Clone)]
pub struct Control {
    pub cluster_id: Uuid,
    pub node_id: Uuid,
    pub timing: Timing,
    pub authz: DomainPool,
    pub sources: Vec<SourceDomain>,
    pub kms: Arc<dyn Kms>,
    pub provisioner: Arc<dyn Provisioner>,
    pub while_active: WhileActive,
    /// Accept source users with more rights than the updater needs. Development only.
    pub allow_broad_source_user: bool,
}

impl std::fmt::Debug for Control {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Control")
            .field("cluster_id", &self.cluster_id)
            .field("node_id", &self.node_id)
            .field("timing", &self.timing)
            .finish_non_exhaustive()
    }
}

impl Control {
    /// Run until `shutdown` resolves. Nothing has to be handed over: a standby takes over by itself.
    pub async fn run(&self, shutdown: impl Future<Output = ()>) {
        tokio::select! {
            () = shutdown => {}
            never = self.run_forever() => match never {},
        }
        metrics::gauge!("cs_authz_writer_active").set(0.0);
    }

    async fn run_forever(&self) -> Infallible {
        loop {
            metrics::gauge!("cs_authz_writer_active").set(0.0);
            let (updater, publisher, writer) = self.stand_by().await;
            metrics::gauge!("cs_authz_writer_active").set(1.0);
            tracing::info!(generation = writer.generation, "active revocation writer");
            let reason = self.lead(updater, publisher).await;
            tracing::warn!(generation = writer.generation, %reason, "no longer the revocation writer");
        }
    }

    /// Wait until this process is the writer and has published its first heartbeat.
    async fn stand_by(&self) -> (Updater, Publisher, Writer) {
        let mut clock = TakeoverClock::new(self.timing.takeover_delay);
        let mut last_problem = String::new();
        loop {
            match self.try_take_over(&mut clock).await {
                Ok(Some(started)) => return started,
                Ok(None) => last_problem.clear(),
                Err(error) => {
                    let problem = error.to_string();
                    if problem != last_problem {
                        tracing::error!(%error, "cannot become the revocation writer");
                        last_problem = problem;
                    }
                }
            }
            sleep(self.timing.poll_interval).await;
        }
    }

    async fn try_take_over(
        &self,
        clock: &mut TakeoverClock,
    ) -> Result<Option<(Updater, Publisher, Writer)>, AuthzError> {
        let progress = WriterProgress::read(&self.authz, self.cluster_id).await?;
        if !clock.observe(progress, Instant::now()) {
            return Ok(None);
        }
        if !self.allow_broad_source_user {
            for source in &self.sources {
                check_source_user(source).await?;
            }
        }
        let start = async {
            let claimed = Writer::claim(
                &self.authz,
                self.cluster_id,
                self.node_id,
                progress.generation,
            );
            let Some(writer) = claimed.await? else {
                return Ok(None);
            };
            if progress.generation.is_none() {
                // Two clusters may have made their first claim at the same time.
                WriterProgress::read(&self.authz, self.cluster_id).await?;
            }
            let sequencer = Sequencer::new(writer, self.kms.clone()).await?;
            let publisher = Publisher::new(writer, self.kms.clone()).await?;
            let updater = Updater::new(
                writer,
                self.authz.clone(),
                self.sources.clone(),
                sequencer,
                self.provisioner.clone(),
            );
            Ok::<_, AuthzError>(Some((updater, publisher, writer)))
        };
        let Some(mut started) = timeout(self.timing.start_budget, start)
            .await
            .map_err(|_| AuthzError::TooSlow("taking over"))??
        else {
            return Ok(None);
        };
        self.publish(&mut started.1, 0).await?;
        Ok(Some(started))
    }

    /// Publish and update until one of them fails. Returns why.
    async fn lead(&self, mut updater: Updater, mut publisher: Publisher) -> AuthzError {
        let ticks = AtomicU64::new(0);
        let heartbeats = async {
            let mut next = tokio::time::Instant::now();
            loop {
                next += self.timing.heartbeat_interval;
                sleep_until(next).await;
                let tick = ticks.load(Ordering::Relaxed);
                if let Err(error) = self.publish(&mut publisher, tick).await {
                    return error;
                }
            }
        };
        let updates = async {
            loop {
                match updater.cycle(self.timing.heartbeat_interval).await {
                    Err(lost) => return AuthzError::from(lost),
                    Ok(cycle) => {
                        // Without a tick, consumers turn stale after L_p (§2.5): what a source
                        // that cannot be read has revoked is unknown.
                        if cycle.polled {
                            ticks.fetch_add(1, Ordering::Relaxed);
                        }
                        if !cycle.more {
                            sleep(self.timing.poll_interval).await;
                        }
                    }
                }
            }
        };
        let others = async {
            (self.while_active)().await;
            std::future::pending::<Infallible>().await
        };
        tokio::select! {
            error = heartbeats => error,
            error = updates => error,
            never = others => match never {},
        }
    }

    /// A writer that cannot publish in time has failed (§2.3), whatever the reason.
    async fn publish(&self, publisher: &mut Publisher, tick: u64) -> Result<(), AuthzError> {
        let started = Instant::now();
        let published = timeout(
            self.timing.publish_budget,
            publisher.publish(&self.authz, tick),
        )
        .await;
        metrics::histogram!("cs_authz_heartbeat_publish_seconds")
            .record(started.elapsed().as_secs_f64());
        match published {
            Ok(result) => result.map(|_| ()),
            Err(_) => Err(AuthzError::TooSlow("publishing a heartbeat")),
        }
    }
}

/// The updater's user may read the outbox tables and delete activity rows, and nothing else (§0.4).
/// Missing rights are refused as well: an updater that cannot read a source sees no revocations.
pub async fn check_source_user(source: &SourceDomain) -> Result<(), AuthzError> {
    let (missing, excess): (Option<String>, Option<String>) = source
        .pool
        .transaction(|tx| {
            Box::pin(async move {
                // Without USAGE on the schema, to_regclass finds no table. Every schema is searched
                // for rights that are too many, also by column.
                Ok(sqlx::query_as(
                    "SELECT (SELECT string_agg(t.name, ', ' ORDER BY t.name) \
                     FROM (VALUES ('outbox', false), ('outbox_counters', false), \
                     ('outbox_activity', true)) AS t (name, deletes) \
                     WHERE NOT coalesce(has_table_privilege(to_regclass(t.name), 'SELECT') \
                     AND (NOT t.deletes OR has_table_privilege(to_regclass(t.name), 'DELETE')), false)), \
                     (SELECT string_agg(c.relname, ', ' ORDER BY c.relname) FROM pg_class c \
                     JOIN pg_namespace n ON n.oid = c.relnamespace \
                     WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') \
                     AND n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\\_%' \
                     AND (has_any_column_privilege(c.oid, 'INSERT, UPDATE') \
                     OR has_table_privilege(c.oid, 'TRUNCATE') \
                     OR (has_table_privilege(c.oid, 'DELETE') \
                     AND c.oid IS DISTINCT FROM to_regclass('outbox_activity')) \
                     OR (has_any_column_privilege(c.oid, 'SELECT') \
                     AND c.oid IS DISTINCT FROM to_regclass('outbox') \
                     AND c.oid IS DISTINCT FROM to_regclass('outbox_counters') \
                     AND c.oid IS DISTINCT FROM to_regclass('outbox_activity'))))",
                )
                .fetch_one(tx.conn())
                .await?)
            })
        })
        .await?;
    let domain = source.domain.to_string();
    match (excess, missing) {
        (Some(tables), _) => Err(AuthzError::BroadSourceUser { domain, tables }),
        (None, Some(tables)) => Err(AuthzError::MissingSourceRights { domain, tables }),
        (None, None) => Ok(()),
    }
}

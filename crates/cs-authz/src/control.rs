//! The control role's authz functions (M2 contract §0.2, §2.3): one process of the cluster is the
//! active writer and runs the updater, the sequencer and the heartbeat; the others stand by.

use crate::error::AuthzError;
use crate::feed::Sequencer;
use crate::heartbeat::Publisher;
use crate::keys;
use crate::reconcile::ProjectionReconciler;
use crate::sweep;
use crate::updater::{Provisioner, SourceDomain, Updater};
use crate::writer::{TakeoverClock, Writer, WriterProgress};
use cs_common::config::{Policy, PolicyKey};
use cs_db::DomainPool;
use cs_kms::Kms;
use futures::future::BoxFuture;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tokio::time::{sleep, sleep_until, timeout};
use uuid::Uuid;

/// Time between two checks of the source users by a standby. It is shorter than the pools' idle
/// timeout, so that a takeover finds open connections.
const SOURCE_CHECK_INTERVAL: Duration = Duration::from_secs(10);
/// The same after a check that did not pass.
const SOURCE_RETRY_INTERVAL: Duration = Duration::from_secs(1);
/// Time between two looks at the age of the HMAC keys, and after one that failed.
const KEY_CHECK_INTERVAL: Duration = Duration::from_secs(600);
const KEY_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const DAY: Duration = Duration::from_secs(86_400);

/// The times of §2.3; `check-config` has checked their inequalities.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// h: time between the starts of two heartbeats.
    pub heartbeat_interval: Duration,
    /// p: longest time a heartbeat may take before the writer counts itself as failed.
    pub publish_budget: Duration,
    /// q: time between two polls, of a standby and of the idle updater; also what an updater cycle
    /// may spend on turns, and on a provisioning request (§2.5).
    pub poll_interval: Duration,
    /// T_t: how long a standby sees no progress before it takes over.
    pub takeover_delay: Duration,
    /// c: longest time a new writer may take up to its first heartbeat.
    pub start_budget: Duration,
    /// How long an HMAC key signs before the next version (§6).
    pub key_rotation: Duration,
    /// Time in which the projection is compared with its sources once (§2.7).
    pub reconcile_period: Duration,
    /// How long revocation records are kept (§2.5).
    pub record_retention_hours: i32,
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
            key_rotation: DAY
                * u32::try_from(policy.get(PolicyKey::ListingCursorKeyRotationDays)).unwrap_or(1),
            reconcile_period: Duration::from_secs(
                3_600
                    * policy
                        .get(PolicyKey::ProjectionReconcilerFullPassHours)
                        .unsigned_abs(),
            ),
            record_retention_hours: i32::try_from(
                policy.get(PolicyKey::RevocationRecordRetentionHours),
            )
            .unwrap_or(i32::MAX),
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
    /// The identity and the resources domain, read with the reconcilers' own user (§2.7).
    pub reconciled: [SourceDomain; 2],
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
            let reason = self.lead(writer, updater, publisher).await;
            tracing::warn!(generation = writer.generation, %reason, "no longer the revocation writer");
        }
    }

    /// Wait until this process is the writer and has published its first heartbeat. The sources are
    /// checked meanwhile and not during a takeover, which has to finish within the times of §2.3.
    async fn stand_by(&self) -> (Updater, Publisher, Writer) {
        let sources_fit = AtomicBool::new(false);
        tokio::select! {
            started = self.wait_for_takeover(&sources_fit) => started,
            never = self.watch_sources(&sources_fit) => match never {},
        }
    }

    /// Check the sources' users again and again, which also keeps a connection to each source open.
    async fn watch_sources(&self, fit: &AtomicBool) -> Infallible {
        let mut last_problem = String::new();
        loop {
            let [identity, resources] = &self.reconciled;
            let checks = self
                .sources
                .iter()
                .map(|source| (source, &UPDATER))
                .chain([
                    (identity, &RECONCILER_IDENTITY),
                    (resources, &RECONCILER_RESOURCES),
                ])
                .map(|(source, rights)| check_rights(source, rights));
            let mut problem = String::new();
            let mut unknown = false;
            for result in futures::future::join_all(checks).await {
                match result {
                    Ok(()) => {}
                    Err(
                        AuthzError::BroadSourceUser { .. } | AuthzError::MissingSourceRights { .. },
                    ) if self.allow_broad_source_user => {}
                    Err(error) => {
                        // A source that cannot be reached now keeps the result it had.
                        unknown |= matches!(error, AuthzError::Db(_));
                        problem = error.to_string();
                    }
                }
            }
            if !unknown {
                fit.store(problem.is_empty(), Ordering::Relaxed);
            }
            if !problem.is_empty() && problem != last_problem {
                tracing::error!(%problem, "a source domain does not fit the control role");
            }
            sleep(if problem.is_empty() {
                SOURCE_CHECK_INTERVAL
            } else {
                SOURCE_RETRY_INTERVAL
            })
            .await;
            last_problem = problem;
        }
    }

    async fn wait_for_takeover(&self, sources_fit: &AtomicBool) -> (Updater, Publisher, Writer) {
        let mut clock = TakeoverClock::new(self.timing.takeover_delay);
        let mut last_problem = String::new();
        loop {
            match self.try_take_over(&mut clock, sources_fit).await {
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
        sources_fit: &AtomicBool,
    ) -> Result<Option<(Updater, Publisher, Writer)>, AuthzError> {
        let progress = WriterProgress::read(&self.authz, self.cluster_id).await?;
        if !clock.observe(progress, Instant::now()) || !sources_fit.load(Ordering::Relaxed) {
            return Ok(None);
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
                self.timing.poll_interval,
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
    async fn lead(
        &self,
        writer: Writer,
        mut updater: Updater,
        mut publisher: Publisher,
    ) -> AuthzError {
        let gate = updater.gate();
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
                match updater.cycle(self.timing.poll_interval).await {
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
            error = self.maintain_keys(writer) => error,
            error = self.reconcile(writer, gate) => error,
            error = sweep::run(&self.authz, writer, self.timing.record_retention_hours) => error,
        }
    }

    /// Returns only when the generation is lost.
    async fn reconcile(&self, writer: Writer, gate: Arc<Mutex<()>>) -> AuthzError {
        let sequencer = loop {
            match Sequencer::new(writer, self.kms.clone()).await {
                Ok(sequencer) => break sequencer,
                Err(error) => {
                    tracing::error!(%error, "the projection reconciler has no signing key");
                    sleep(KEY_RETRY_INTERVAL).await;
                }
            }
        };
        let [identity, resources] = self.reconciled.clone();
        ProjectionReconciler::new(
            writer,
            self.authz.clone(),
            identity,
            resources,
            sequencer,
            gate,
        )
        .run(self.timing.reconcile_period)
        .await
    }

    /// Returns only when the generation is lost. Any other failure is tried again: it must not cost
    /// the cluster its writer.
    async fn maintain_keys(&self, writer: Writer) -> AuthzError {
        loop {
            let mut pause = KEY_CHECK_INTERVAL;
            for name in keys::ALL {
                let kms = self.kms.as_ref();
                let done =
                    keys::maintain(writer, &self.authz, kms, name, self.timing.key_rotation).await;
                match done {
                    Ok(_) => {}
                    Err(error @ AuthzError::Writer(_)) => return error,
                    Err(error) => {
                        tracing::error!(%error, key = name, "cannot maintain an HMAC key");
                        pause = KEY_RETRY_INTERVAL;
                    }
                }
            }
            sleep(pause).await;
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

/// What a restricted database user may do in one source domain.
#[derive(Debug, Clone, Copy)]
pub struct Rights {
    pub select: &'static [&'static str],
    pub delete: &'static [&'static str],
}

/// The updater reads the outbox tables and deletes activity rows (§0.4).
pub const UPDATER: Rights = Rights {
    select: &["outbox", "outbox_counters", "outbox_activity"],
    delete: &["outbox_activity"],
};
/// What the reconcilers compare (§2.7).
pub const RECONCILER_IDENTITY: Rights = Rights {
    select: &[
        "tenants",
        "users",
        "groups",
        "group_members",
        "setup_links",
        "outbox_counters",
    ],
    delete: &[],
};
pub const RECONCILER_RESOURCES: Rights = Rights {
    select: &[
        "resources",
        "tuples",
        "spaces",
        "journal_shard_counters",
        "journal_entries",
        "outbox_counters",
    ],
    delete: &[],
};

/// Everything the user may do beyond the rights `$1` (`SELECT`) and `$2` (`DELETE`), one line each.
/// System schemas are left out: what they allow, every user may do.
const EXCESS_RIGHTS: &str = "\
    WITH me AS (SELECT * FROM pg_roles WHERE rolname = session_user), \
    schemas AS (SELECT oid, nspname::text AS name FROM pg_namespace \
      WHERE nspname <> 'information_schema' AND nspname NOT LIKE 'pg\\_%'), \
    readable (oid) AS (SELECT to_regclass(name)::oid FROM unnest($1::text[]) AS name), \
    deletable (oid) AS (SELECT to_regclass(name)::oid FROM unnest($2::text[]) AS name), \
    excess (what) AS ( \
      SELECT 'role attributes' FROM me \
        WHERE rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication \
      UNION ALL SELECT 'member of ' || g.rolname FROM me \
        JOIN pg_auth_members m ON m.member = me.oid JOIN pg_roles g ON g.oid = m.roleid \
      UNION ALL SELECT 'CREATE in the database' \
        WHERE has_database_privilege(current_database(), 'CREATE') \
      UNION ALL SELECT 'CREATE in schema ' || name FROM schemas \
        WHERE has_schema_privilege(oid, 'CREATE') \
      UNION ALL SELECT 'function ' || p.proname FROM pg_proc p \
        JOIN schemas n ON n.oid = p.pronamespace \
        WHERE p.prosecdef AND has_function_privilege(p.oid, 'EXECUTE') \
      UNION ALL SELECT 'table ' || c.relname FROM pg_class c \
        JOIN schemas n ON n.oid = c.relnamespace \
        WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') \
        AND (has_any_column_privilege(c.oid, 'INSERT, UPDATE, REFERENCES') \
        OR has_table_privilege(c.oid, 'TRUNCATE, TRIGGER') \
        OR (has_table_privilege(c.oid, 'DELETE') \
          AND NOT EXISTS (SELECT 1 FROM deletable d WHERE d.oid = c.oid)) \
        OR (has_any_column_privilege(c.oid, 'SELECT') \
          AND NOT EXISTS (SELECT 1 FROM readable r WHERE r.oid = c.oid)))) \
    SELECT string_agg(what, ', ' ORDER BY what) FROM excess";

/// Tables of `$1` and `$2` the user cannot use. Without USAGE on the schema, to_regclass finds none.
const MISSING_RIGHTS: &str = "\
    SELECT string_agg(DISTINCT t.name, ', ' ORDER BY t.name) FROM ( \
      SELECT name, 'SELECT' FROM unnest($1::text[]) AS name \
      UNION ALL SELECT name, 'DELETE' FROM unnest($2::text[]) AS name) AS t (name, needed) \
    WHERE NOT coalesce(has_table_privilege(to_regclass(t.name), t.needed), false)";

/// [`check_rights`] of the updater's user.
pub async fn check_source_user(source: &SourceDomain) -> Result<(), AuthzError> {
    check_rights(source, &UPDATER).await
}

/// The user of `source` has exactly `rights`. Missing ones are refused as well: an updater that
/// cannot read a source sees no revocations, and a reconciler no divergence.
pub async fn check_rights(
    source: &SourceDomain,
    rights: &'static Rights,
) -> Result<(), AuthzError> {
    let (excess, missing): (Option<String>, Option<String>) = source
        .pool
        .transaction(move |tx| {
            Box::pin(async move {
                let excess = sqlx::query_scalar(EXCESS_RIGHTS)
                    .bind(rights.select)
                    .bind(rights.delete)
                    .fetch_one(tx.conn())
                    .await?;
                let missing = sqlx::query_scalar(MISSING_RIGHTS)
                    .bind(rights.select)
                    .bind(rights.delete)
                    .fetch_one(tx.conn())
                    .await?;
                Ok((excess, missing))
            })
        })
        .await?;
    let domain = source.domain.to_string();
    match (excess, missing) {
        (Some(rights), _) => Err(AuthzError::BroadSourceUser { domain, rights }),
        (None, Some(tables)) => Err(AuthzError::MissingSourceRights { domain, tables }),
        (None, None) => Ok(()),
    }
}

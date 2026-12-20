//! The projection updater (M2 contract §2.1): finds source partitions with new events through
//! `outbox_activity` and applies them in order, one fenced authz transaction per event.

use crate::error::{AuthzError, WriterError};
use crate::event::{self, Event};
use crate::feed::{self, Sequencer, Source as RecordSource};
use crate::projection::{self, Plan, Position};
use crate::writer::Writer;
use cs_common::id::{TenantId, UserId};
use cs_common::vector::DomainId;
use cs_db::outbox::{Outbox, OutboxActivity, OutboxRecord};
use cs_db::{DbError, DomainPool};
use futures::future::BoxFuture;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Events taken from one partition before the next one gets its turn.
const EVENTS_PER_TURN: i64 = 100;
const ROWS_PER_PAGE: i64 = 1_000;

/// A source domain, reached with the updater's restricted database user (§0.4).
#[derive(Debug, Clone)]
pub struct SourceDomain {
    pub domain: DomainId,
    pub cluster_id: Uuid,
    pub pool: DomainPool,
}

/// What the control role creates when the identity domain announces a tenant or a user (§7.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provision {
    TenantResource(TenantId),
    PersonalSpace(TenantId, UserId),
}

/// Records the work durably and returns; doing it is the saga driver's part. Called at least once per
/// event, so it has to be idempotent.
pub trait Provisioner: Send + Sync {
    fn request(&self, work: Provision) -> BoxFuture<'_, Result<(), cs_common::error::Error>>;
}

/// A source partition: index of its source, tenant, partition.
type PartitionKey = (usize, Uuid, i32);

/// What one cycle did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cycle {
    pub applied: u64,
    /// Every source could be read. Only such a cycle counts for the heartbeat's `updater_tick`.
    pub polled: bool,
    /// The time ran out with partitions left; the next cycle should follow at once.
    pub more: bool,
}

/// The updater of one writer generation.
pub struct Updater {
    writer: Writer,
    authz: DomainPool,
    sources: Vec<SourceDomain>,
    sequencer: Sequencer,
    provisioner: Arc<dyn Provisioner>,
    /// Partitions that cannot go on, with the reason, so that each is reported once.
    stopped: BTreeMap<PartitionKey, String>,
    /// The partition that had the last turn; the next cycle starts after it.
    last_turn: Option<PartitionKey>,
}

impl std::fmt::Debug for Updater {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Updater")
            .field("writer", &self.writer)
            .field("stopped", &self.stopped)
            .finish_non_exhaustive()
    }
}

impl Updater {
    pub fn new(
        writer: Writer,
        authz: DomainPool,
        sources: Vec<SourceDomain>,
        sequencer: Sequencer,
        provisioner: Arc<dyn Provisioner>,
    ) -> Self {
        Self {
            writer,
            authz,
            sources,
            sequencer,
            provisioner,
            stopped: BTreeMap::new(),
            last_turn: None,
        }
    }

    /// Partitions that are stopped, with the reason.
    pub fn stopped(&self) -> impl Iterator<Item = (&DomainId, Uuid, i32, &str)> {
        self.stopped
            .iter()
            .filter_map(|((source, tenant, partition), reason)| {
                let source = self.sources.get(*source)?;
                Some((&source.domain, *tenant, *partition, reason.as_str()))
            })
    }

    /// Poll the sources and give partitions with events a turn each until `budget` is used up, so
    /// that a backlog does not hold back the heartbeat's `updater_tick`. The budget covers the turns
    /// only, and the first one is always taken: a slow poll must not stop all progress. Problems of one partition or
    /// source are logged and leave the others alone; only a lost writer generation is an error.
    pub async fn cycle(&mut self, budget: Duration) -> Result<Cycle, WriterError> {
        let mut partitions = BTreeMap::new();
        let mut polled = true;
        for index in 0..self.sources.len() {
            match OutboxActivity::poll_all_shards(&self.sources[index].pool, ROWS_PER_PAGE).await {
                Ok(rows) => partitions.extend(rows.into_iter().map(|row| {
                    let key = (index, row.tenant_id, row.partition);
                    (key, row.last_sequence)
                })),
                Err(error) => {
                    polled = false;
                    tracing::warn!(domain = %self.sources[index].domain, %error, "cannot poll source domain");
                }
            }
        }
        let mut turns: Vec<(PartitionKey, i64)> = partitions.into_iter().collect();
        if let Some(last) = self.last_turn {
            let next = turns.partition_point(|(key, _)| *key <= last);
            turns.rotate_left(next);
        }
        let mut cycle = Cycle {
            polled,
            ..Cycle::default()
        };
        let started = Instant::now();
        for (turn, (key, last_sequence)) in turns.into_iter().enumerate() {
            if turn > 0 && started.elapsed() >= budget {
                cycle.more = true;
                break;
            }
            self.last_turn = Some(key);
            match self
                .turn(key, last_sequence, started + budget, &mut cycle)
                .await
            {
                Ok(()) => {
                    self.stopped.remove(&key);
                }
                Err(AuthzError::Writer(WriterError::Lost)) => return Err(WriterError::Lost),
                Err(error) => self.stop(key, &error),
            }
        }
        metrics::gauge!("cs_authz_projection_stopped_partitions").set(self.stopped.len() as f64);
        Ok(cycle)
    }

    /// Apply up to [`EVENTS_PER_TURN`] events of one partition, at least one and no more after `end`,
    /// and drop its activity row when all are applied.
    async fn turn(
        &self,
        key: PartitionKey,
        last_sequence: i64,
        end: Instant,
        cycle: &mut Cycle,
    ) -> Result<(), AuthzError> {
        let (index, tenant, partition) = key;
        let source = &self.sources[index];
        let mut applied = self.applied(source, tenant, partition).await?;
        let (records, gap) = match next_events(source, tenant, partition, applied).await {
            // The events before the gap are good.
            Err(DbError::OutboxGap { expected, .. }) if expected > applied + 1 => {
                let before = expected - applied - 1;
                let records =
                    Outbox::read(&source.pool, tenant, partition, applied, before).await?;
                (records, Some(expected))
            }
            records => (records?, None),
        };
        for record in &records {
            self.apply(source, record).await?;
            applied = record.sequence;
            cycle.applied += 1;
            if Instant::now() >= end && applied < last_sequence {
                cycle.more = true;
                return Ok(());
            }
        }
        if let Some(expected) = gap {
            return Err(DbError::OutboxGap {
                partition,
                expected,
                found: None,
            }
            .into());
        }
        if applied >= last_sequence {
            OutboxActivity::delete_taken(&source.pool, tenant, partition, applied).await?;
        } else {
            cycle.more = true;
        }
        Ok(())
    }

    async fn applied(
        &self,
        source: &SourceDomain,
        tenant: Uuid,
        partition: i32,
    ) -> Result<i64, AuthzError> {
        let (domain, cluster) = (source.domain.to_string(), source.cluster_id);
        let sequence: Option<i64> = self
            .authz
            .transaction(move |tx| {
                let domain = domain.clone();
                Box::pin(async move {
                    Ok(sqlx::query_scalar(
                        "SELECT sequence FROM applied_positions WHERE tenant_id = $1 \
                         AND source_domain = $2 AND source_cluster = $3 AND partition = $4",
                    )
                    .bind(tenant)
                    .bind(&domain)
                    .bind(cluster)
                    .bind(partition)
                    .fetch_optional(tx.conn())
                    .await?)
                })
            })
            .await?;
        Ok(sequence.unwrap_or(0))
    }

    async fn apply(&self, source: &SourceDomain, record: &OutboxRecord) -> Result<(), AuthzError> {
        let event = Arc::new(event::decode(&source.domain, record)?);
        let position = Position {
            tenant: record.tenant_id,
            cluster: source.cluster_id,
            partition: record.partition,
            sequence: record.sequence,
        };
        let plan = self.plan(position, event.clone()).await?;
        let records = if plan.revocations.is_empty() {
            Vec::new()
        } else {
            let from = RecordSource {
                domain: source.domain.to_string(),
                partition: record.partition,
                position: record.sequence,
                event_id: record.event_id,
            };
            let tenant = event::tenant_of(record)?;
            self.sequencer
                .prepare(&self.authz, tenant, &from, &plan.revocations)
                .await?
        };
        self.provision(record, &event).await?;
        let (writer, domain) = (self.writer, source.domain.to_string());
        let writes = Arc::new((plan, records, domain));
        self.authz
            .transaction(move |tx| {
                let writes = writes.clone();
                Box::pin(async move {
                    let (plan, records, domain) = writes.as_ref();
                    writer.fence(tx).await?;
                    advance(tx, domain, position).await?;
                    plan.write(tx, position).await?;
                    feed::append(tx, records).await
                })
            })
            .await?;
        Ok(())
    }

    async fn plan(&self, position: Position, event: Arc<Event>) -> Result<Plan, AuthzError> {
        // The inner result keeps "not applicable" apart from database errors.
        self.authz
            .read_snapshot(move |tx| {
                let event = event.clone();
                Box::pin(async move {
                    match projection::plan(tx, position, &event).await {
                        Err(AuthzError::Db(error)) => Err(error),
                        planned => Ok(planned),
                    }
                })
            })
            .await?
    }

    /// Request the resources that a new tenant or member needs, before the event counts as applied.
    /// A failure does not hold back the projection, which carries revocations: the reconcilers find
    /// what is missing (§2.7).
    async fn provision(&self, record: &OutboxRecord, event: &Event) -> Result<(), AuthzError> {
        let work = match event {
            Event::TenantCreated => Provision::TenantResource(event::tenant_of(record)?),
            Event::UserCreated(user) if user.kind == "member" => {
                Provision::PersonalSpace(event::tenant_of(record)?, user.user_id)
            }
            _ => return Ok(()),
        };
        if let Err(error) = self.provisioner.request(work).await {
            metrics::counter!("cs_authz_provisioning_requests_failed_total").increment(1);
            tracing::error!(?work, %error, "provisioning not requested; left to the reconciler");
        }
        Ok(())
    }

    fn stop(&mut self, key: PartitionKey, error: &AuthzError) {
        let (index, tenant, partition) = key;
        let domain = &self.sources[index].domain;
        let reason = error.to_string();
        let alert = match error {
            AuthzError::Db(DbError::OutboxGap { .. }) => "authz.projection.gap",
            AuthzError::Event(_) => "authz.projection.event_not_applicable",
            // Passing trouble: the partition is taken again in the next cycle.
            _ => {
                tracing::warn!(%domain, %tenant, partition, %error, "source partition not applied");
                return;
            }
        };
        if self.stopped.get(&key) != Some(&reason) {
            tracing::error!(alert, %domain, %tenant, partition, %error, "source partition stopped");
            self.stopped.insert(key, reason);
        }
    }
}

async fn next_events(
    source: &SourceDomain,
    tenant: Uuid,
    partition: i32,
    applied: i64,
) -> Result<Vec<OutboxRecord>, DbError> {
    Outbox::read(&source.pool, tenant, partition, applied, EVENTS_PER_TURN).await
}

/// Move the partition's applied position to `position`, which must be the next one.
async fn advance(
    tx: &mut cs_db::DomainTx,
    domain: &str,
    position: Position,
) -> Result<(), DbError> {
    let statement = if position.sequence == 1 {
        "INSERT INTO applied_positions (tenant_id, source_domain, source_cluster, partition, sequence) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (tenant_id, source_domain, source_cluster, partition) DO NOTHING"
    } else {
        "UPDATE applied_positions SET sequence = $5 WHERE tenant_id = $1 AND source_domain = $2 \
         AND source_cluster = $3 AND partition = $4 AND sequence = $5 - 1"
    };
    let advanced = sqlx::query(statement)
        .bind(position.tenant)
        .bind(domain)
        .bind(position.cluster)
        .bind(position.partition)
        .bind(position.sequence)
        .execute(tx.conn())
        .await?
        .rows_affected();
    if advanced != 1 {
        return Err(WriterError::Superseded.into());
    }
    Ok(())
}

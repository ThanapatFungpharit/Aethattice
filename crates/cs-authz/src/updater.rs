//! The projection updater (M2 contract §2.1): finds source partitions with new events through
//! `outbox_activity` and applies them in order, in fenced authz transactions. Events that only
//! change projection rows are applied together, across partitions; whatever revokes something, asks
//! for work or cannot be applied gets a transaction of its own.

use crate::error::{AuthzError, WriterError};
use crate::event::{self, Event};
use crate::feed::{self, Sequencer, Source as RecordSource, seconds_since};
use crate::projection::{self, Plan, Position, Several};
use crate::writer::Writer;
use cs_common::id::{ResourceId, TenantId, UserId};
use cs_common::vector::DomainId;
use cs_db::outbox::{Outbox, OutboxActivity, OutboxRecord};
use cs_db::{DbError, DomainPool};
use futures::future::BoxFuture;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::time::timeout;
use uuid::Uuid;

/// Events taken from one partition before the next one gets its turn.
const EVENTS_PER_TURN: i64 = 100;
/// Partitions whose events are read and applied together.
const PARTITIONS_TOGETHER: usize = 32;
/// Events of one partition among them.
const EVENTS_TOGETHER: i64 = 10;
/// Events in one transaction. A new writer waits for the transaction of the old one, so this one must
/// be done well within the takeover start budget (§2.3).
const EVENTS_PER_TRANSACTION: usize = 25;
/// Provisioning requests kept for another try.
const WAITING_REQUESTS: usize = 10_000;

/// A source domain, reached with the updater's restricted database user (§0.4).
#[derive(Debug, Clone)]
pub struct SourceDomain {
    pub domain: DomainId,
    pub cluster_id: Uuid,
    pub pool: DomainPool,
}

/// Work of the control role that an event asks for (§7.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provision {
    TenantResource(TenantId),
    /// The user completed the setup link of a first administrator.
    FirstAdmin(TenantId, UserId),
    PersonalSpace(TenantId, UserId),
    /// The folder may need more buckets (§6).
    MoreBuckets(TenantId, ResourceId),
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
    /// Every source could be read, and not every turn failed. Only such a cycle counts for the
    /// heartbeat's `updater_tick`.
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
    provisioning: Provisioning,
    /// Partitions that cannot go on, with the reason, so that each is reported once.
    stopped: BTreeMap<PartitionKey, String>,
    /// Partitions whose last turn failed for another reason. They are not applied together with
    /// others, which would fail with them.
    troubled: BTreeSet<PartitionKey>,
    /// The partition that had the last turn; the next cycle starts after it.
    last_turn: Option<PartitionKey>,
    gate: Arc<tokio::sync::Mutex<()>>,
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
        provisioning_budget: Duration,
    ) -> Self {
        Self {
            writer,
            authz,
            sources,
            sequencer,
            provisioning: Provisioning {
                provisioner,
                budget: provisioning_budget,
                failed: false,
                waiting: VecDeque::new(),
            },
            stopped: BTreeMap::new(),
            troubled: BTreeSet::new(),
            last_turn: None,
            gate: Arc::default(),
        }
    }

    /// Held while a change of the projection is planned and written. Whoever else changes it, which
    /// is the reconciler, has to hold it as well.
    pub fn gate(&self) -> Arc<tokio::sync::Mutex<()>> {
        self.gate.clone()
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
        for (index, source) in self.sources.iter().enumerate() {
            match OutboxActivity::poll_all_shards(&source.pool).await {
                Ok(rows) => partitions.extend(rows.into_iter().map(|row| {
                    let key = (index, row.tenant_id, row.partition);
                    (key, row.last_sequence)
                })),
                Err(error) => {
                    polled = false;
                    tracing::warn!(domain = %source.domain, %error, "cannot poll source domain");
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
        self.provisioning.failed = false;
        let (mut worked, mut failed) = (false, false);
        let end = started + budget;
        for (number, group) in turns.chunks(PARTITIONS_TOGETHER).enumerate() {
            if number > 0 && Instant::now() >= end {
                cycle.more = true;
                break;
            }
            // Half of the time that is left belongs to what cannot be applied together, which is
            // where the revocations are.
            let half = Instant::now() + end.saturating_duration_since(Instant::now()) / 2;
            let done = match self.together(group, half, end, &mut cycle).await {
                Err(AuthzError::Writer(WriterError::Lost)) => return Err(WriterError::Lost),
                Err(error) => {
                    // The turns find out whose trouble it is.
                    tracing::warn!(%error, "events not applied together");
                    Together::nothing(group)
                }
                Ok(done) => done,
            };
            worked |= done.alone.len() < done.reached;
            // A turn ends after an event that did not need it, because the next ones can be
            // applied together again. If that has just failed, the turns go as far as it did, to
            // find the event that is the reason.
            let (most, only) = match group.len() {
                1 => (EVENTS_PER_TURN, false),
                _ => (EVENTS_TOGETHER, !done.failed),
            };
            let mut reached = done.reached;
            for (turn, place) in done.alone.into_iter().enumerate() {
                if turn > 0 && Instant::now() >= end {
                    reached = place;
                    break;
                }
                let (key, last_sequence) = group[place];
                match self
                    .turn(key, last_sequence, (most, only), end, &mut cycle)
                    .await
                {
                    Ok(()) => {
                        worked = true;
                        self.stopped.remove(&key);
                        self.troubled.remove(&key);
                    }
                    Err(AuthzError::Writer(WriterError::Lost)) => return Err(WriterError::Lost),
                    Err(error) => {
                        let lasting = self.stop(key, &error);
                        if !lasting {
                            self.troubled.insert(key);
                        }
                        worked |= lasting;
                        failed |= !lasting;
                    }
                }
            }
            if let Some((key, _)) = reached.checked_sub(1).and_then(|last| group.get(last)) {
                self.last_turn = Some(*key);
            }
            if reached < group.len() {
                cycle.more = true;
                break;
            }
        }
        if failed && !worked {
            // Not one partition's trouble: the authz domain or the signing key, for example.
            cycle.polled = false;
        }
        self.provisioning.retry(started + budget).await;
        metrics::gauge!("cs_authz_projection_stopped_partitions").set(self.stopped.len() as f64);
        Ok(cycle)
    }

    /// Apply what can be applied together of the partitions in `group`, at least one event if there
    /// is such, and begin nothing after `end`, or after `half` when a partition needs a turn.
    async fn together(
        &mut self,
        group: &[(PartitionKey, i64)],
        half: Instant,
        end: Instant,
        cycle: &mut Cycle,
    ) -> Result<Together, AuthzError> {
        // Alone, a partition is faster in its turn.
        if group.len() < 2 {
            return Ok(Together::nothing(group));
        }
        let mut done = Together::default();
        for part in group.chunk_by(|((one, ..), _), ((other, ..), _)| one == other) {
            let Some(((index, ..), _)) = part.first() else {
                continue;
            };
            let source = self.sources[*index].clone();
            // What cannot be read is left out before the read, which would fail for all.
            let (apart, sound): (Vec<_>, Vec<_>) =
                (0..part.len()).partition(|place| self.troubled.contains(&part[*place].0));
            let wanted: Vec<_> = sound.iter().map(|place| part[*place]).collect();
            let read = self.queues(&source, &wanted).await?;
            let mut queues: Vec<Queue> = part.iter().map(|_| Queue::default()).collect();
            for (place, queue) in sound.into_iter().zip(read) {
                queues[place] = queue;
            }
            for place in apart {
                (queues[place].reached, queues[place].alone) = (true, true);
            }
            let mut events = Vec::new();
            for (number, queue) in queues.iter_mut().enumerate() {
                let waiting = std::mem::take(&mut queue.waiting);
                events.extend(waiting.into_iter().map(|waiting| (number, waiting)));
            }
            let mut events = events.into_iter().peekable();
            while events.peek().is_some() {
                let alone = !done.alone.is_empty() || queues.iter().any(|queue| queue.alone);
                let end = if alone { half } else { end };
                if cycle.applied > 0 && Instant::now() >= end {
                    break;
                }
                let batch: Vec<_> = events
                    .by_ref()
                    .filter(|(number, _)| !queues[*number].alone)
                    .take(EVENTS_PER_TRANSACTION)
                    .collect();
                if batch.is_empty() {
                    break;
                }
                let batch = Arc::new(batch);
                match self.apply_quiet(&source, &batch, end).await {
                    Ok(outcomes) => {
                        for ((number, waiting), outcome) in batch.iter().zip(outcomes) {
                            let queue = &mut queues[*number];
                            match outcome {
                                Outcome::Applied => {
                                    queue.reached = true;
                                    queue.applied = waiting.position.sequence;
                                    cycle.applied += 1;
                                    record_lag(&source.domain, waiting.event_id);
                                }
                                Outcome::Alone => (queue.reached, queue.alone) = (true, true),
                                Outcome::NotTried => {}
                            }
                        }
                    }
                    Err(AuthzError::Writer(WriterError::Lost)) => {
                        return Err(WriterError::Lost.into());
                    }
                    Err(error) => {
                        tracing::warn!(%error, "events not applied together");
                        done.failed = true;
                        for (number, _) in batch.iter() {
                            (queues[*number].reached, queues[*number].alone) = (true, true);
                        }
                    }
                }
            }

            let mut finished = Vec::new();
            let mut all = true;
            for (place, queue) in queues.iter().enumerate() {
                let (key, last_sequence) = part[place];
                if queue.alone {
                    done.alone.push(done.reached + place);
                } else if queue.applied >= last_sequence {
                    finished.push((key.1, key.2, queue.applied));
                    self.stopped.remove(&key);
                } else if queue.reached {
                    cycle.more = true;
                } else {
                    // The next cycle begins here.
                    done.alone.retain(|alone| *alone < done.reached + place);
                    done.reached += place;
                    all = false;
                    break;
                }
            }
            if !finished.is_empty() {
                OutboxActivity::delete_taken_many(&source.pool, &finished).await?;
            }
            if !all {
                return Ok(done);
            }
            done.reached += part.len();
        }
        Ok(done)
    }

    /// The next events of `partitions`, all of `source`, up to the first of each that has to be
    /// applied alone.
    async fn queues(
        &self,
        source: &SourceDomain,
        partitions: &[(PartitionKey, i64)],
    ) -> Result<Vec<Queue>, AuthzError> {
        let tenants = partitions
            .iter()
            .map(|((_, tenant, _), _)| *tenant)
            .collect();
        let positions = self.positions(source, tenants).await?;
        let from: Vec<(Uuid, i32, i64)> = partitions
            .iter()
            .map(|((_, tenant, partition), _)| {
                let applied = positions.get(&(*tenant, *partition));
                (*tenant, *partition, applied.copied().unwrap_or(0))
            })
            .collect();
        let records = Outbox::read_many(&source.pool, &from, EVENTS_TOGETHER).await?;
        let mut records_of: BTreeMap<(Uuid, i32), Vec<OutboxRecord>> = BTreeMap::new();
        for record in records {
            let key = (record.tenant_id, record.partition);
            records_of.entry(key).or_default().push(record);
        }
        let queue = |((tenant, partition, applied), (_, last_sequence)): (_, &(_, i64))| {
            let records = records_of.remove(&(tenant, partition)).unwrap_or_default();
            let mut queue = Queue {
                applied,
                ..Queue::default()
            };
            for (expected, record) in (applied + 1..).zip(records) {
                let event = event::decode(&source.domain, &record).ok();
                let event =
                    event.filter(|event| record.sequence == expected && !asks_for_work(event));
                let Some(event) = event else {
                    break;
                };
                queue.waiting.push(Waiting {
                    position: Position {
                        tenant,
                        cluster: source.cluster_id,
                        partition,
                        sequence: expected,
                    },
                    event,
                    event_id: record.event_id,
                });
            }
            // Nothing to begin with: the first event is one for a turn, or it is missing.
            queue.alone = queue.waiting.is_empty() && applied < *last_sequence;
            queue
        };
        Ok(from.into_iter().zip(partitions).map(queue).collect())
    }

    /// The applied positions of `tenants`, by tenant and partition.
    async fn positions(
        &self,
        source: &SourceDomain,
        tenants: BTreeSet<Uuid>,
    ) -> Result<BTreeMap<(Uuid, i32), i64>, AuthzError> {
        let (domain, cluster) = (source.domain.to_string(), source.cluster_id);
        let wanted = Arc::new((tenants.into_iter().collect::<Vec<_>>(), domain));
        let found: Vec<(Uuid, i32, i64)> = self
            .authz
            .transaction(move |tx| {
                let wanted = wanted.clone();
                Box::pin(async move {
                    Ok(sqlx::query_as(
                        "SELECT tenant_id, partition, sequence FROM applied_positions \
                         WHERE tenant_id = ANY($1) AND source_domain = $2 AND source_cluster = $3",
                    )
                    .bind(&wanted.0)
                    .bind(&wanted.1)
                    .bind(cluster)
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await?;
        let found = found.into_iter();
        Ok(found.map(|(t, p, sequence)| ((t, p), sequence)).collect())
    }

    /// Apply `events` in one transaction, except those that revoke something or cannot be applied,
    /// and what follows them in their partition.
    async fn apply_quiet(
        &self,
        source: &SourceDomain,
        events: &Arc<Vec<(usize, Waiting)>>,
        end: Instant,
    ) -> Result<Vec<Outcome>, AuthzError> {
        let gate = self.gate.clone();
        let _gate = gate.lock().await;
        let (writer, domain) = (self.writer, source.domain.to_string());
        let events = events.clone();
        self.authz
            .transaction(move |tx| {
                let (events, domain) = (events.clone(), domain.clone());
                Box::pin(async move {
                    writer.fence(tx).await?;
                    let read = events.iter().map(|(_, one)| (one.position, &one.event));
                    let mut several = Several::read(tx, read).await?;
                    let mut outcomes = Vec::with_capacity(events.len());
                    // The last position of each partition, and how many events led there.
                    let mut reached: BTreeMap<usize, (Position, i64)> = BTreeMap::new();
                    let mut alone = None;
                    for (number, waiting) in events.iter() {
                        if alone == Some(*number) {
                            outcomes.push(Outcome::Alone);
                            continue;
                        }
                        if !reached.is_empty() && Instant::now() >= end {
                            break;
                        }
                        let position = waiting.position;
                        let plan = match several.plan(tx, position, &waiting.event).await {
                            Ok(plan) if plan.revocations.is_empty() => plan,
                            Err(AuthzError::Db(error)) => return Err(error),
                            Ok(_) | Err(_) => {
                                alone = Some(*number);
                                outcomes.push(Outcome::Alone);
                                continue;
                            }
                        };
                        several.add(tx, position, plan).await?;
                        let (last, count) = reached.entry(*number).or_insert((position, 0));
                        (*last, *count) = (position, *count + 1);
                        outcomes.push(Outcome::Applied);
                    }
                    several.flush(tx).await?;
                    let reached: Vec<_> = reached.into_values().collect();
                    advance(tx, &domain, &reached).await?;
                    outcomes.resize(events.len(), Outcome::NotTried);
                    Ok(outcomes)
                })
            })
            .await
            .map_err(given_up)
    }

    /// Apply up to `most` events of one partition, at least one and no more after `end`, and with
    /// `only` no more after one that could have been applied together with others,
    /// and drop its activity row when all are applied.
    async fn turn(
        &mut self,
        key: PartitionKey,
        last_sequence: i64,
        (most, only): (i64, bool),
        end: Instant,
        cycle: &mut Cycle,
    ) -> Result<(), AuthzError> {
        let (index, tenant, partition) = key;
        let source = &self.sources[index].clone();
        let mut applied = self.applied(source, tenant, partition).await?;
        let (records, gap) =
            match Outbox::read(&source.pool, tenant, partition, applied, most).await {
                // The events before the gap are good.
                Err(DbError::OutboxGap { expected, .. }) if expected > applied + 1 => {
                    let before = expected - applied - 1;
                    let records = Outbox::read(&source.pool, tenant, partition, applied, before)
                        .await
                        .inspect_err(|_| cycle.polled = false)?;
                    (records, Some(expected))
                }
                Err(error) => {
                    cycle.polled &= matches!(error, DbError::OutboxGap { .. });
                    return Err(error.into());
                }
                Ok(records) => (records, None),
            };
        for record in &records {
            let needed = self.apply(source, record).await?;
            applied = record.sequence;
            cycle.applied += 1;
            record_lag(&source.domain, record.event_id);
            if (Instant::now() >= end || (only && !needed)) && applied < last_sequence {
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

    /// Apply one event. Whether it had to be alone.
    async fn apply(
        &mut self,
        source: &SourceDomain,
        record: &OutboxRecord,
    ) -> Result<bool, AuthzError> {
        let event = Arc::new(event::decode(&source.domain, record)?);
        let position = Position {
            tenant: record.tenant_id,
            cluster: source.cluster_id,
            partition: record.partition,
            sequence: record.sequence,
        };
        let gate = self.gate.clone();
        let _gate = gate.lock().await;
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
        let needed = asks_for_work(&event) || !plan.revocations.is_empty();
        let (writer, domain) = (self.writer, source.domain.to_string());
        let writes = Arc::new((plan, records, domain));
        self.authz
            .transaction(move |tx| {
                let writes = writes.clone();
                Box::pin(async move {
                    let (plan, records, domain) = writes.as_ref();
                    writer.fence(tx).await?;
                    advance(tx, domain, &[(position, 1)]).await?;
                    plan.write(tx, position).await?;
                    feed::append(tx, records).await
                })
            })
            .await
            .map_err(given_up)?;
        Ok(needed)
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
    /// A failure does not hold back the projection, which carries revocations.
    async fn provision(&mut self, record: &OutboxRecord, event: &Event) -> Result<(), AuthzError> {
        let work = match event {
            Event::TenantCreated => Provision::TenantResource(event::tenant_of(record)?),
            Event::UserCreated(user) if user.kind == "member" => {
                Provision::PersonalSpace(event::tenant_of(record)?, user.user_id)
            }
            Event::SetupCompleted(setup) if setup.grants_admin => {
                Provision::FirstAdmin(event::tenant_of(record)?, setup.user_id)
            }
            Event::BucketingCandidate { folder } => {
                let folder = ResourceId::from_uuid(*folder)
                    .map_err(|error| AuthzError::Event(error.to_string()))?;
                Provision::MoreBuckets(event::tenant_of(record)?, folder)
            }
            _ => return Ok(()),
        };
        self.provisioning.request(work).await;
        Ok(())
    }

    /// Record why a partition cannot go on. False for passing trouble, after which the partition is
    /// taken again in the next cycle.
    fn stop(&mut self, key: PartitionKey, error: &AuthzError) -> bool {
        let (index, tenant, partition) = key;
        let domain = &self.sources[index].domain;
        let reason = error.to_string();
        let alert = match error {
            AuthzError::Db(DbError::OutboxGap { .. }) => "authz.projection.gap",
            AuthzError::Event(_) => "authz.projection.event_not_applicable",
            _ => {
                tracing::warn!(%domain, %tenant, partition, %error, "source partition not applied");
                return false;
            }
        };
        if self.stopped.get(&key) != Some(&reason) {
            tracing::error!(alert, %domain, %tenant, partition, %error, "source partition stopped");
            self.stopped.insert(key, reason);
        }
        true
    }
}

/// How far [`Updater::together`] came in a group of partitions.
#[derive(Default)]
struct Together {
    /// So many partitions, from the first one, were looked at.
    reached: usize,
    /// The places of those among them that need a turn.
    alone: Vec<usize>,
    /// A transaction with events of several partitions failed.
    failed: bool,
}

impl Together {
    /// Every partition needs a turn.
    fn nothing(group: &[(PartitionKey, i64)]) -> Self {
        Self {
            reached: group.len(),
            alone: (0..group.len()).collect(),
            failed: true,
        }
    }
}

/// The next events of one partition.
#[derive(Default)]
struct Queue {
    applied: i64,
    waiting: Vec<Waiting>,
    reached: bool,
    /// The event after `applied` needs a turn.
    alone: bool,
}

struct Waiting {
    position: Position,
    event: Event,
    event_id: Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Applied,
    /// This event, or one before it in its partition, has to be applied alone.
    Alone,
    NotTried,
}

/// [`Updater::provision`] requests something for `event`.
fn asks_for_work(event: &Event) -> bool {
    matches!(
        event,
        Event::TenantCreated
            | Event::UserCreated(_)
            | Event::SetupCompleted(_)
            | Event::BucketingCandidate { .. }
    )
}

fn record_lag(domain: &DomainId, event_id: Uuid) {
    if let Some(seconds) = seconds_since(event_id) {
        metrics::histogram!("cs_authz_projection_lag_seconds", "domain" => domain.to_string())
            .record(seconds);
    }
}

/// A transaction with an unknown outcome may still commit, after something else was planned without
/// it. Only another generation fences it.
fn given_up(error: DbError) -> AuthzError {
    match error {
        DbError::OutcomeUnknown(_) => {
            tracing::warn!(%error, "giving up the writer generation");
            WriterError::Lost.into()
        }
        error => error.into(),
    }
}

/// Requests to the operations domain. They get a short time and at most one failure per cycle, so
/// that an unreachable operations domain does not hold back revocations.
struct Provisioning {
    provisioner: Arc<dyn Provisioner>,
    budget: Duration,
    /// A request failed in this cycle.
    failed: bool,
    /// Requests to make again. A crash loses them; the reconcilers then find what is missing (§2.7).
    waiting: VecDeque<Provision>,
}

impl Provisioning {
    async fn request(&mut self, work: Provision) {
        if !self.failed && self.attempt(work).await {
            return;
        }
        if self.waiting.len() < WAITING_REQUESTS {
            self.waiting.push_back(work);
        } else {
            tracing::error!(?work, "provisioning not requested; left to the reconciler");
        }
    }

    /// Make waiting requests again until `end`, at least one unless one has just failed.
    async fn retry(&mut self, end: Instant) {
        while !self.failed
            && let Some(work) = self.waiting.front().copied()
        {
            if self.attempt(work).await {
                self.waiting.pop_front();
            }
            if Instant::now() >= end {
                return;
            }
        }
    }

    async fn attempt(&mut self, work: Provision) -> bool {
        let problem = match timeout(self.budget, self.provisioner.request(work)).await {
            Ok(Ok(())) => return true,
            Ok(Err(error)) => error.to_string(),
            Err(_) => "timed out".to_owned(),
        };
        self.failed = true;
        metrics::counter!("cs_authz_provisioning_requests_failed_total").increment(1);
        tracing::warn!(?work, %problem, "provisioning not requested; trying again");
        false
    }
}

/// Move applied positions to those given, each of which must be so many after the present one of its
/// partition. No partition is given twice.
async fn advance(
    tx: &mut cs_db::DomainTx,
    domain: &str,
    positions: &[(Position, i64)],
) -> Result<(), DbError> {
    let is_first = |one: &&(Position, i64)| one.0.sequence == one.1;
    let (first, later): (Vec<&(Position, i64)>, Vec<_>) = positions.iter().partition(is_first);
    for (rows, statement) in [
        (
            first,
            "INSERT INTO applied_positions (tenant_id, source_domain, source_cluster, partition, \
             sequence) SELECT p.tenant, $1, p.cluster, p.part, p.after \
             FROM unnest($2::uuid[], $3::uuid[], $4::int[], $5::bigint[], $6::bigint[]) \
             AS p (tenant, cluster, part, before, after) \
             ON CONFLICT (tenant_id, source_domain, source_cluster, partition) DO NOTHING",
        ),
        (
            later,
            "/*+ Leading((p a)) YbBatchedNL(p a) IndexScan(a applied_positions_pkey) */ \
             UPDATE applied_positions a SET sequence = p.after \
             FROM unnest($2::uuid[], $3::uuid[], $4::int[], $5::bigint[], $6::bigint[]) \
             AS p (tenant, cluster, part, before, after) \
             WHERE a.tenant_id = p.tenant AND a.source_domain = $1 \
             AND a.source_cluster = p.cluster AND a.partition = p.part AND a.sequence = p.before",
        ),
    ] {
        if rows.is_empty() {
            continue;
        }
        let tenants: Vec<Uuid> = rows.iter().map(|row| row.0.tenant).collect();
        let clusters: Vec<Uuid> = rows.iter().map(|row| row.0.cluster).collect();
        let before: Vec<i64> = rows.iter().map(|row| row.0.sequence - row.1).collect();
        let after: Vec<i64> = rows.iter().map(|row| row.0.sequence).collect();
        let advanced = sqlx::query(statement)
            .bind(domain)
            .bind(tenants)
            .bind(clusters)
            .bind(rows.iter().map(|row| row.0.partition).collect::<Vec<_>>())
            .bind(before)
            .bind(after)
            .execute(tx.conn())
            .await?
            .rows_affected();
        if advanced != rows.len() as u64 {
            return Err(WriterError::Superseded.into());
        }
    }
    Ok(())
}

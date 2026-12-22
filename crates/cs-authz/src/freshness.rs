//! When permission data is too old to be used (spec §6.4, §6.6; M2 contract §2.5). Pure state: the
//! callers pass the time, always of the consumer's own monotonic clock.

use crate::feed::{FEED_PARTITIONS, RevocationRecord};
use crate::heartbeat::Heartbeat;
use cs_common::vector::ConsistencyVector;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Observations kept while something is behind. The oldest one decides.
const MAX_TRAIL: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StaleReason {
    /// Started, but no further heartbeat has confirmed the position yet.
    Starting,
    /// (a) No new heartbeat within S.
    HeartbeatAge,
    /// (b) Records of a heartbeat older than S are not applied.
    Behind,
    /// (c) A record or a head is missing.
    Gap,
    /// (c) A signature, a version or the shape is wrong.
    Invalid,
    /// (c) A writer that had been replaced writes again.
    WriterRegression,
    /// (c) An epoch went back.
    EpochRegression,
    /// (e) The updater has stopped although heartbeats arrive.
    UpdaterStopped,
    /// The projection of one tenant lags, or could not be compared with its sources.
    TenantBehind,
}

impl StaleReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            StaleReason::Starting => "starting",
            StaleReason::HeartbeatAge => "heartbeat_age",
            StaleReason::Behind => "behind",
            StaleReason::Gap => "gap",
            StaleReason::Invalid => "invalid",
            StaleReason::WriterRegression => "writer_regression",
            StaleReason::EpochRegression => "epoch_regression",
            StaleReason::UpdaterStopped => "updater_stopped",
            StaleReason::TenantBehind => "tenant_behind",
        }
    }
}

/// Heads that were observed and are not applied yet, oldest first.
#[derive(Debug)]
struct Trail<H>(VecDeque<(Instant, H)>);

impl<H: PartialEq> Trail<H> {
    fn new() -> Self {
        Self(VecDeque::new())
    }

    fn observe(&mut self, at: Instant, heads: H) {
        if self.0.back().is_some_and(|(_, last)| *last == heads) {
            return;
        }
        if self.0.len() == MAX_TRAIL {
            // Two neighbours become one: the later heads get the earlier time, so they may count as
            // late too early, never too late. Taking those that lie closest together keeps the
            // error small, also for the oldest ones.
            let end = |index: usize| self.0.get(index).map_or(at, |(at, _)| *at);
            let closest = (0..MAX_TRAIL - 1)
                .min_by_key(|&index| end(index + 2).saturating_duration_since(end(index)));
            if let Some(index) = closest
                && let Some((_, later)) = self.0.remove(index + 1)
                && let Some((_, heads)) = self.0.get_mut(index)
            {
                *heads = later;
            }
        }
        self.0.push_back((at, heads));
    }

    fn settle(&mut self, is_applied: impl Fn(&H) -> bool) {
        while self.0.front().is_some_and(|(_, heads)| is_applied(heads)) {
            self.0.pop_front();
        }
    }

    fn older_than(&self, bound: Duration, now: Instant) -> bool {
        let oldest = self.0.front();
        oldest.is_some_and(|(at, _)| now.saturating_duration_since(*at) > bound)
    }
}

#[derive(Debug)]
struct Seen {
    heartbeat: Heartbeat,
    at: Instant,
    /// When `updater_tick` last advanced.
    tick_at: Instant,
}

/// The consumer's position in the revocation feed.
#[derive(Debug)]
pub struct Feed {
    cluster_id: Uuid,
    /// S.
    staleness: Duration,
    /// L_p.
    lag_bound: Duration,
    seen: Option<Seen>,
    /// Last applied sequence of each feed partition.
    applied: Vec<i64>,
    /// Writer generation of the last applied record of each partition.
    generations: Vec<i64>,
    /// `(tenant epoch, tenant sequence)` of the last applied record of each tenant.
    tenants: HashMap<Uuid, (i64, i64)>,
    trail: Trail<Vec<i64>>,
    /// Once stale, the feed stays so until two heartbeats in a row find it contiguous: the one it
    /// recovers with and a further one.
    latched: Option<StaleReason>,
    good_heartbeats: u32,
    /// How often the feed became stale.
    lapses: u64,
}

impl Feed {
    pub fn new(cluster_id: Uuid, staleness: Duration, lag_bound: Duration) -> Self {
        Self {
            cluster_id,
            staleness,
            lag_bound,
            seen: None,
            applied: vec![0; FEED_PARTITIONS],
            generations: vec![0; FEED_PARTITIONS],
            tenants: HashMap::new(),
            trail: Trail::new(),
            latched: Some(StaleReason::Starting),
            good_heartbeats: 0,
            lapses: 0,
        }
    }

    pub fn heartbeat_age(&self, now: Instant) -> Option<Duration> {
        let seen = self.seen.as_ref()?;
        Some(now.saturating_duration_since(seen.at))
    }

    pub fn stale(&self, now: Instant) -> Option<StaleReason> {
        if self.latched.is_some() {
            return self.latched;
        }
        let Some(seen) = &self.seen else {
            return Some(StaleReason::Starting);
        };
        let age = |at| now.saturating_duration_since(at);
        if age(seen.at) > self.staleness {
            Some(StaleReason::HeartbeatAge)
        } else if self.trail.older_than(self.staleness, now) {
            Some(StaleReason::Behind)
        } else if seen.at.saturating_duration_since(seen.tick_at) > self.lag_bound {
            // Up to the last heartbeat: without one, as during a takeover, nothing says that the
            // updater has stopped, and the first rule holds.
            Some(StaleReason::UpdaterStopped)
        } else {
            None
        }
    }

    /// Stay stale until recovered. Without this a feed that was stale between two polls would lose
    /// the need for a further heartbeat.
    pub fn latch(&mut self, reason: StaleReason) {
        if self.latched.is_none() {
            self.lapses += 1;
            tracing::warn!(reason = reason.as_str(), "the revocation feed is stale");
        }
        if self.latched != Some(StaleReason::Starting) || self.seen.is_some() {
            self.latched = Some(reason);
        }
        self.good_heartbeats = 0;
    }

    /// [`Self::latch`] for what [`Self::stale`] found: a recovery that has begun is not set back.
    pub fn latch_once(&mut self, reason: StaleReason) {
        if self.latched.is_none() {
            self.latch(reason);
        }
    }

    /// Take a verified heartbeat that was requested at `at`. The first one gives the start position:
    /// older records are in the projection already. Returns whether it is a new one.
    pub fn heartbeat(&mut self, heartbeat: Heartbeat, at: Instant) -> Result<bool, StaleReason> {
        if heartbeat.cluster_id != self.cluster_id || heartbeat.heads.len() != FEED_PARTITIONS {
            return Err(StaleReason::Invalid);
        }
        let mut tick_at = at;
        match &self.seen {
            None => self.applied.clone_from(&heartbeat.heads),
            Some(seen) => {
                let before = &seen.heartbeat;
                let order = |h: &Heartbeat| (h.writer_generation, h.sequence);
                if order(&heartbeat) == order(before) {
                    return Ok(false);
                }
                if order(&heartbeat) < order(before) {
                    return Err(StaleReason::WriterRegression);
                }
                if heartbeat.global_epoch < before.global_epoch {
                    return Err(StaleReason::EpochRegression);
                }
                let mut heads = heartbeat.heads.iter().zip(&before.heads);
                if heads.any(|(new, old)| new < old) {
                    return Err(StaleReason::Gap);
                }
                let tick = |h: &Heartbeat| (h.writer_generation, h.updater_tick);
                if tick(&heartbeat) <= tick(before) {
                    tick_at = seen.tick_at;
                }
            }
        }
        self.trail.observe(at, heartbeat.heads.clone());
        self.seen = Some(Seen {
            heartbeat,
            at,
            tick_at,
        });
        Ok(true)
    }

    /// `(partition, applied, head)` of the partitions with records to read.
    pub fn missing(&self) -> Vec<(i32, i64, i64)> {
        let heads = self.seen.iter().flat_map(|seen| &seen.heartbeat.heads);
        let rows = self.applied.iter().zip(heads).zip(0..);
        rows.filter(|((applied, head), _)| applied < head)
            .map(|((applied, head), partition)| (partition, *applied, *head))
            .collect()
    }

    /// Apply the next record of a partition.
    pub fn apply(&mut self, record: &RevocationRecord) -> Result<(), StaleReason> {
        let slot = usize::try_from(record.feed_partition).map_err(|_| StaleReason::Invalid)?;
        let (Some(applied), Some(generation)) =
            (self.applied.get_mut(slot), self.generations.get_mut(slot))
        else {
            return Err(StaleReason::Invalid);
        };
        if record.cluster_id != self.cluster_id {
            return Err(StaleReason::Invalid);
        }
        if record.sequence != *applied + 1 {
            return Err(StaleReason::Gap);
        }
        if record.writer_generation < *generation {
            return Err(StaleReason::WriterRegression);
        }
        let tenant = record.tenant_id.into_uuid();
        let known = self.tenants.entry(tenant).or_insert((1, 0));
        if record.tenant_epoch < known.0 {
            return Err(StaleReason::EpochRegression);
        }
        *known = (record.tenant_epoch, record.tenant_sequence);
        *generation = record.writer_generation;
        *applied = record.sequence;
        Ok(())
    }

    /// End of a poll without an error. `new_heartbeat`: it brought one.
    pub fn settle(&mut self, new_heartbeat: bool) {
        let applied = &self.applied;
        let reached = |heads: &Vec<i64>| applied.iter().zip(heads).all(|(a, h)| a >= h);
        self.trail.settle(reached);
        let caught_up = self
            .seen
            .as_ref()
            .is_some_and(|seen| reached(&seen.heartbeat.heads));
        if self.latched.is_some() && new_heartbeat && caught_up {
            self.good_heartbeats += 1;
            if self.good_heartbeats >= 2 {
                self.latched = None;
                tracing::info!("the revocation feed is current");
            }
        }
    }

    /// Begin again as at startup, from the next heartbeat's heads: the records after the held
    /// position are no longer kept. The heartbeat order and the epochs stay known.
    pub fn restart(&mut self) {
        if let Some(seen) = &self.seen {
            self.applied.clone_from(&seen.heartbeat.heads);
        }
        self.latch(StaleReason::Starting);
    }

    /// `(writer generation, heartbeat sequence, global epoch)` of the last heartbeat.
    pub fn position(&self) -> (i64, i64, i64) {
        self.seen.as_ref().map_or((0, 0, 1), |seen| {
            let heartbeat = &seen.heartbeat;
            (
                heartbeat.writer_generation,
                heartbeat.sequence,
                heartbeat.global_epoch,
            )
        })
    }

    /// `(lapses, last applied record of the tenant, global epoch)`: a decision taken before any of
    /// them changed must not be reused.
    pub fn revision(&self, tenant: Uuid) -> (u64, i64, i64) {
        let sequence = self.tenants.get(&tenant).map_or(0, |known| known.1);
        (self.lapses, sequence, self.position().2)
    }

    pub fn applied(&self) -> &[i64] {
        &self.applied
    }
}

/// What the first sample of a tenant has shown.
#[derive(Debug)]
enum Proof {
    /// There is none yet.
    Missing,
    /// Its heads are not applied, and nobody knows how old they are.
    Waiting(ConsistencyVector),
    Given,
}

/// A tenant that is not proven yet. Its requests wait together: whoever holds `turn` samples.
#[derive(Debug, Clone)]
pub struct Unproven {
    /// The first request since the tenant was last forgotten.
    pub since: Instant,
    pub turn: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Debug)]
struct Tenant {
    used_at: Instant,
    sampled_at: Instant,
    trail: Trail<ConsistencyVector>,
    proof: Proof,
    start: Unproven,
    epoch: i64,
    /// Another one after every lapse, and never one that was used before.
    era: u64,
}

impl Tenant {
    fn new(at: Instant) -> Self {
        Self {
            used_at: at,
            sampled_at: at,
            trail: Trail::new(),
            proof: Proof::Missing,
            start: Unproven {
                since: at,
                turn: Arc::default(),
            },
            epoch: 1,
            era: 0,
        }
    }
}

/// How far the projection is behind the source domains, for the tenants this process serves.
#[derive(Debug)]
pub struct Tenants {
    /// H + L_p: older samples prove nothing.
    sample_age: Duration,
    /// L_p.
    lag_bound: Duration,
    tenants: HashMap<Uuid, Tenant>,
    last_era: u64,
}

impl Tenants {
    pub fn new(sampling_interval: Duration, lag_bound: Duration) -> Self {
        Self {
            sample_age: sampling_interval + lag_bound,
            lag_bound,
            tenants: HashMap::new(),
            last_era: 0,
        }
    }

    /// Note a request of the tenant. It has to wait while the tenant is not proven: from now on the
    /// tenant is sampled with the others.
    pub fn touch(&mut self, tenant: Uuid, now: Instant) -> Option<Unproven> {
        let known = self.tenants.entry(tenant);
        let known = known.or_insert_with(|| Tenant::new(now));
        known.used_at = now;
        match known.proof {
            Proof::Given => None,
            Proof::Missing | Proof::Waiting(_) => Some(known.start.clone()),
        }
    }

    /// Take a sample: `heads` were requested at `at`; `applied` and the tenant's `epoch` were read
    /// after them. `now`: when the answer arrived.
    pub fn sample(
        &mut self,
        tenant: Uuid,
        (at, now): (Instant, Instant),
        heads: ConsistencyVector,
        applied: &ConsistencyVector,
        epoch: i64,
    ) {
        let lapsed = self.stale(tenant, now);
        if lapsed {
            self.last_era += 1;
        }
        let known = self.tenants.entry(tenant);
        let known = known.or_insert_with(|| Tenant::new(at));
        if lapsed {
            known.era = self.last_era;
        }
        known.epoch = epoch;
        known.sampled_at = known.sampled_at.max(at);
        let first = match &known.proof {
            Proof::Missing => Some(&heads),
            Proof::Waiting(first) => Some(first),
            Proof::Given => None,
        };
        if let Some(first) = first {
            known.proof = if applied.dominates(first) {
                Proof::Given
            } else {
                Proof::Waiting(first.clone())
            };
        }
        known.trail.observe(at, heads);
        known.trail.settle(|heads| applied.dominates(heads));
    }

    /// `(era, tenant epoch)`, like [`Feed::revision`].
    pub fn revision(&self, tenant: Uuid) -> Option<(u64, i64)> {
        let known = self.tenants.get(&tenant)?;
        Some((known.era, known.epoch))
    }

    pub fn stale(&self, tenant: Uuid, now: Instant) -> bool {
        self.tenants.get(&tenant).is_none_or(|known| {
            !matches!(known.proof, Proof::Given)
                || now.saturating_duration_since(known.sampled_at) > self.sample_age
                || known.trail.older_than(self.lag_bound, now)
        })
    }

    /// The tenants to sample: those with a request within `window`. The others are forgotten and
    /// sampled again before their next decision.
    pub fn served(&mut self, window: Duration, now: Instant) -> Vec<Uuid> {
        self.tenants
            .retain(|_, known| now.saturating_duration_since(known.used_at) <= window);
        self.tenants.keys().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::{RECORD_VERSION, Revocation, RevocationKind, Source};
    use crate::heartbeat::HEARTBEAT_VERSION;
    use cs_common::id::TenantId;
    use cs_common::vector::{DomainId, VectorComponent};

    const S: Duration = Duration::from_millis(2_000);
    const LAG: Duration = Duration::from_millis(1_000);

    fn ms(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    /// Generation 1; the tick equals the sequence.
    #[test]
    fn a_long_delay_is_dated_from_its_beginning_however_many_heads_follow() {
        let start = Instant::now();
        let mut trail = Trail::new();
        for head in 0..1_000u64 {
            trail.observe(start + ms(100 * head), head);
        }
        // Everything up to head 500 is applied: what is left was first seen at 50.1 s.
        trail.settle(|head| *head <= 500);
        let first_seen = start + ms(50_100);
        assert!(trail.older_than(ms(30_000), first_seen + ms(30_001)));
        // The age may be overstated by the space between two kept observations.
        assert!(!trail.older_than(ms(30_000), first_seen + ms(30_000 - 6_400)));
        assert!(trail.0.len() <= MAX_TRAIL);
    }

    fn beat(sequence: i64, head: i64) -> Heartbeat {
        let mut heads = vec![0; FEED_PARTITIONS];
        heads[3] = head;
        Heartbeat {
            v: HEARTBEAT_VERSION,
            cluster_id: Uuid::nil(),
            writer_scope: "all".into(),
            writer_generation: 1,
            sequence,
            global_epoch: 1,
            heads,
            updater_tick: sequence.unsigned_abs(),
            issued_at_ms: 0,
        }
    }

    fn record(sequence: i64) -> RevocationRecord {
        RevocationRecord {
            v: RECORD_VERSION,
            cluster_id: Uuid::nil(),
            writer_generation: 1,
            feed_partition: 3,
            sequence,
            tenant_id: TenantId::generate().unwrap(),
            tenant_sequence: 1,
            tenant_epoch: 1,
            source: Source {
                domain: "resources".into(),
                partition: 0,
                position: 1,
                event_id: Uuid::nil(),
            },
            revocation: Revocation {
                kind: RevocationKind::Resource,
                affected_id: Uuid::nil(),
                new_generation: 2,
            },
        }
    }

    fn take(feed: &mut Feed, heartbeat: Heartbeat, at: Instant) {
        let new = feed.heartbeat(heartbeat, at).unwrap();
        feed.settle(new);
    }

    /// Current since `start + 250 ms`, with heartbeats 1 and 2 taken.
    fn current(start: Instant) -> Feed {
        let mut feed = Feed::new(Uuid::nil(), S, LAG);
        assert_eq!(feed.stale(start), Some(StaleReason::Starting));
        take(&mut feed, beat(1, 5), start);
        assert_eq!(feed.stale(start), Some(StaleReason::Starting));
        // The same heartbeat again confirms nothing.
        take(&mut feed, beat(1, 5), start + ms(100));
        assert_eq!(feed.stale(start), Some(StaleReason::Starting));
        take(&mut feed, beat(2, 5), start + ms(250));
        assert_eq!(feed.stale(start + ms(250)), None);
        feed
    }

    #[test]
    fn a_missing_heartbeat_makes_the_feed_stale_until_two_more_arrive() {
        let start = Instant::now();
        let mut feed = current(start);
        // Longer than L_p, as in a takeover: that alone does not mean that the updater has stopped.
        assert_eq!(feed.stale(start + ms(2_250)), None);
        let late = start + ms(2_251);
        assert_eq!(feed.stale(late), Some(StaleReason::HeartbeatAge));
        feed.latch(StaleReason::HeartbeatAge);
        take(&mut feed, beat(3, 5), late);
        assert!(feed.stale(late).is_some());
        take(&mut feed, beat(4, 5), late + ms(250));
        assert_eq!(feed.stale(late + ms(250)), None);
    }

    #[test]
    fn heartbeats_of_a_stopped_updater_do_not_help() {
        let start = Instant::now();
        let mut feed = current(start);
        for sequence in 3..=7 {
            let mut heartbeat = beat(sequence, 5);
            heartbeat.updater_tick = 2;
            let at = start + ms(250) * u32::try_from(sequence - 1).unwrap();
            take(&mut feed, heartbeat, at);
        }
        let now = start + ms(1_500);
        assert_eq!(feed.stale(now), Some(StaleReason::UpdaterStopped));
    }

    #[test]
    fn unapplied_records_count_from_the_heartbeat_that_named_them() {
        let start = Instant::now();
        let mut feed = current(start);
        for sequence in 3..=11 {
            // One more record each time, and none is applied.
            let at = start + ms(250) * u32::try_from(sequence - 1).unwrap();
            take(&mut feed, beat(sequence, sequence + 3), at);
        }
        assert_eq!(feed.missing(), [(3, 5, 14)]);
        assert_eq!(feed.stale(start + ms(2_500)), None);
        assert_eq!(feed.stale(start + ms(2_501)), Some(StaleReason::Behind));
        // The oldest heads are reached; the next ones are 250 ms younger.
        feed.apply(&record(6)).unwrap();
        feed.settle(false);
        assert_eq!(feed.stale(start + ms(2_501)), None);
        for sequence in 7..=14 {
            feed.apply(&record(sequence)).unwrap();
        }
        assert!(feed.missing().is_empty());
    }

    #[test]
    fn gaps_and_everything_that_goes_back_are_refused() {
        let start = Instant::now();
        let mut feed = current(start);
        take(&mut feed, beat(3, 8), start + ms(500));
        assert_eq!(feed.apply(&record(7)), Err(StaleReason::Gap));
        feed.apply(&record(6)).unwrap();
        assert_eq!(feed.apply(&record(6)), Err(StaleReason::Gap));
        let foreign = RevocationRecord {
            cluster_id: TenantId::generate().unwrap().into_uuid(),
            ..record(7)
        };
        assert_eq!(feed.apply(&foreign), Err(StaleReason::Invalid));
        let newer = RevocationRecord {
            writer_generation: 2,
            tenant_epoch: 2,
            ..record(7)
        };
        feed.apply(&newer).unwrap();
        let old_writer = RevocationRecord {
            tenant_id: newer.tenant_id,
            ..record(8)
        };
        assert_eq!(feed.apply(&old_writer), Err(StaleReason::WriterRegression));
        let old_epoch = RevocationRecord {
            writer_generation: 2,
            ..old_writer
        };
        assert_eq!(feed.apply(&old_epoch), Err(StaleReason::EpochRegression));

        let at = start + ms(600);
        let refused = |feed: &mut Feed, heartbeat| feed.heartbeat(heartbeat, at).unwrap_err();
        assert_eq!(
            refused(&mut feed, beat(2, 8)),
            StaleReason::WriterRegression
        );
        assert_eq!(refused(&mut feed, beat(4, 7)), StaleReason::Gap);
        let epoch = Heartbeat {
            global_epoch: 0,
            ..beat(4, 8)
        };
        assert_eq!(refused(&mut feed, epoch), StaleReason::EpochRegression);
        // A new writer starts its sequence and its ticks again.
        let successor = Heartbeat {
            writer_generation: 2,
            ..beat(1, 8)
        };
        assert_eq!(feed.heartbeat(successor, at), Ok(true));
    }

    #[test]
    fn a_tenant_is_stale_when_a_head_stays_unapplied_or_samples_stop() {
        let heads = |position| {
            ConsistencyVector::from_components([VectorComponent {
                cluster_id: Uuid::nil(),
                domain_id: DomainId::Resources,
                partition: 0,
                position,
            }])
            .unwrap()
        };
        let (tenant, start) = (Uuid::from_u128(1), Instant::now());
        let mut tenants = Tenants::new(ms(100), LAG);
        assert!(tenants.touch(tenant, start).is_some());
        assert!(tenants.stale(tenant, start), "not sampled");
        // Nobody knows how long this has been waiting.
        tenants.sample(tenant, (start, start), heads(4), &heads(3), 1);
        assert!(tenants.stale(tenant, start) && tenants.touch(tenant, start).is_some());
        tenants.sample(tenant, (start, start), heads(5), &heads(4), 1);
        let first = tenants.revision(tenant);
        assert!(tenants.touch(tenant, start).is_none());
        assert!(!tenants.stale(tenant, start), "observed only now");
        // Newer heads do not renew the time of the first one.
        for step in 1..=10 {
            let at = start + ms(100) * step;
            tenants.sample(tenant, (at, at), heads(5 + u64::from(step)), &heads(4), 1);
        }
        assert!(!tenants.stale(tenant, start + ms(1_000)));
        assert!(tenants.stale(tenant, start + ms(1_001)));
        let caught_up = start + ms(1_100);
        assert_eq!(tenants.revision(tenant), first);
        tenants.sample(tenant, (caught_up, caught_up), heads(15), &heads(15), 1);
        let second = tenants.revision(tenant);
        assert_ne!(second, first, "a lapse ends what was decided before");
        assert!(!tenants.stale(tenant, caught_up));
        assert!(!tenants.stale(tenant, caught_up + ms(1_100)));
        assert!(tenants.stale(tenant, caught_up + ms(1_101)), "no sample");
        assert_eq!(tenants.served(ms(5_000), start + ms(5_000)), [tenant]);
        assert!(tenants.served(ms(5_000), start + ms(5_001)).is_empty());
        assert!(tenants.touch(tenant, start).is_some());
        // Forgotten and sampled again: nobody knows what happened meanwhile.
        tenants.sample(tenant, (start, start), heads(15), &heads(15), 1);
        assert!(![first, second].contains(&tenants.revision(tenant)));
    }
}

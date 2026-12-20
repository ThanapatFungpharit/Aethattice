//! Per-domain transactional outbox (contract §5.2 rev 2; spec App. E, App. C rule C2, §18.4).
//!
//! [`Outbox::append`] is the only write path. It takes the domain transaction, so the event
//! commits atomically with the state change. The source partition (§18.4) is the pair
//! `(tenant_id, partition)`. Sequences are allocated from `outbox_counters` with an
//! `INSERT … ON CONFLICT DO UPDATE … RETURNING` (row lock held until commit), which makes them
//! contiguous per source partition and makes commit order equal sequence order within it. A
//! missing sequence is therefore a real gap, and [`Outbox::read`] reports it.
//!
//! Consumer dedup key: `(cluster_id, domain_id, tenant_id, partition, sequence)`.
//!
//! Outbox activity (M0 rev 7; M2 contract §1.1, §2.1): every append also upserts the
//! `outbox_activity` row of its source partition in the same transaction, so the domain's single
//! consumer finds partitions with new events by polling the [`ACTIVITY_SHARDS`] shards through
//! `outbox_activity_activity_shard_idx` ([`OutboxActivity`]) instead of scanning every partition.

use crate::error::DbError;
use crate::pool::{DomainPool, DomainTx};
use cs_common::id::{EventId, TenantId};
use cs_common::vector::DomainId;
use serde::Serialize;
use uuid::Uuid;

/// Maximum payload size (row limit, App. E).
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;

/// Number of partitions per tenant, P (design). Fixed for every domain at creation: changing
/// it would remap partition keys and break per-key ordering, so it is a format constant.
pub const OUTBOX_PARTITIONS: u32 = 16;

/// Number of outbox activity shards, A (M2 contract §2.1, §11). A fixed format constant, not a
/// policy: `CHECK (activity_shard BETWEEN 0 AND 63)` in migration `0004_outbox_activity`.
pub const ACTIVITY_SHARDS: u32 = 64;

/// An event to append.
#[derive(Debug)]
pub struct NewEvent<'a, T: Serialize + ?Sized> {
    /// `None` for domain-level (non-tenant) events, stored as the nil UUID.
    pub tenant_id: Option<TenantId>,
    /// e.g. `resource.created`: `^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`.
    pub event_type: &'a str,
    pub event_version: i32,
    /// Default: the subject resource ID (§11.2).
    pub partition_key: Uuid,
    /// Encoded as deterministic CBOR.
    pub payload: &'a T,
}

/// Where an appended event landed. With the domain's cluster ID this is the consumer dedup key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxPosition {
    pub domain: DomainId,
    /// Nil UUID for domain-level events.
    pub tenant_id: Uuid,
    pub partition: i32,
    pub sequence: i64,
    pub event_id: EventId,
}

/// A stored outbox row.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OutboxRecord {
    pub tenant_id: Uuid,
    pub partition: i32,
    pub sequence: i64,
    pub event_id: Uuid,
    pub event_type: String,
    pub event_version: i32,
    pub partition_key: Uuid,
    pub payload: Vec<u8>,
}

fn valid_event_type(s: &str) -> bool {
    let mut n = 0;
    s.len() <= 128
        && s.split('.').all(|seg| {
            n += 1;
            let b = seg.as_bytes();
            !b.is_empty()
                && b[0].is_ascii_lowercase()
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
        })
        && n >= 2
}

/// Outbox operations.
#[derive(Debug, Clone, Copy, Default)]
pub struct Outbox;

impl Outbox {
    /// `hash(partition_key) mod P`: first 8 bytes of BLAKE3 over the 16 key bytes, big-endian.
    /// Deterministic across nodes and versions.
    pub fn partition_for(key: &Uuid) -> i32 {
        let h = blake3::hash(key.as_bytes());
        let mut b = [0u8; 8];
        b.copy_from_slice(&h.as_bytes()[..8]);
        let p = u64::from_be_bytes(b) % u64::from(OUTBOX_PARTITIONS);
        i32::try_from(p).unwrap_or(0)
    }

    /// Activity shard of the source partition `(tenant_id, partition)` (M2 §2.1): BLAKE3 over the
    /// 16 tenant ID bytes followed by the partition as 4 bytes big-endian (design), first 8
    /// bytes of the hash read big-endian, mod A. Rows created by the seeding migration use
    /// another 0–63 value; nothing looks a row up by its shard.
    pub fn activity_shard_for(tenant_id: &Uuid, partition: i32) -> i32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(tenant_id.as_bytes());
        hasher.update(&partition.to_be_bytes());
        let hash = hasher.finalize();
        let mut first_eight_bytes = [0u8; 8];
        first_eight_bytes.copy_from_slice(&hash.as_bytes()[..8]);
        let shard = u64::from_be_bytes(first_eight_bytes) % u64::from(ACTIVITY_SHARDS);
        i32::try_from(shard).unwrap_or(0)
    }

    /// Append an event inside `tx`.
    pub async fn append<T: Serialize + ?Sized>(
        tx: &mut DomainTx,
        ev: NewEvent<'_, T>,
    ) -> Result<OutboxPosition, DbError> {
        if !valid_event_type(ev.event_type) {
            return Err(DbError::Invalid(format!(
                "invalid event type {:?}",
                ev.event_type
            )));
        }
        if ev.event_version < 1 {
            return Err(DbError::Invalid("event_version must be >= 1".into()));
        }
        let payload = cs_crypto::cbor::to_canonical(ev.payload)
            .map_err(|e| DbError::Invalid(format!("payload encoding: {e}")))?;
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(DbError::Invalid(format!(
                "outbox payload {} bytes exceeds {MAX_PAYLOAD_BYTES}",
                payload.len()
            )));
        }
        let tenant = ev.tenant_id.map_or(Uuid::nil(), TenantId::into_uuid);
        let partition = Self::partition_for(&ev.partition_key);
        let event_id = EventId::generate()?;
        let sequence: i64 = sqlx::query_scalar(
            "INSERT INTO outbox_counters (tenant_id, partition, next_sequence) VALUES ($1, $2, 2) \
             ON CONFLICT (tenant_id, partition) DO UPDATE SET next_sequence = outbox_counters.next_sequence + 1 \
             RETURNING next_sequence - 1",
        )
        .bind(tenant)
        .bind(partition)
        .fetch_one(tx.conn())
        .await?;
        sqlx::query(
            "INSERT INTO outbox (tenant_id, partition, sequence, event_id, event_type, event_version, partition_key, payload) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(tenant)
        .bind(partition)
        .bind(sequence)
        .bind(event_id.as_uuid())
        .bind(ev.event_type)
        .bind(ev.event_version)
        .bind(ev.partition_key)
        .bind(&payload)
        .execute(tx.conn())
        .await?;
        // Activity row (M0 rev 7, M2 §2.1): same transaction as the event, after the counter
        // row lock above, so `last_sequence` only grows and the upsert adds no new hot spot.
        // An existing row keeps its shard.
        sqlx::query(
            "INSERT INTO outbox_activity (tenant_id, partition, activity_shard, last_sequence) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (tenant_id, partition) DO UPDATE \
             SET last_sequence = GREATEST(outbox_activity.last_sequence, EXCLUDED.last_sequence)",
        )
        .bind(tenant)
        .bind(partition)
        .bind(Self::activity_shard_for(&tenant, partition))
        .bind(sequence)
        .execute(tx.conn())
        .await?;
        Ok(OutboxPosition {
            domain: tx.domain().clone(),
            tenant_id: tenant,
            partition,
            sequence,
            event_id,
        })
    }

    /// Read up to `limit` events of source partition `(tenant_id, partition)` with
    /// `sequence > after`, in order. Fails with [`DbError::OutboxGap`] if any sequence between
    /// `after` and the committed head is missing. `tenant_id = Uuid::nil()` reads domain-level
    /// events.
    pub async fn read(
        pool: &DomainPool,
        tenant_id: Uuid,
        partition: i32,
        after: i64,
        limit: i64,
    ) -> Result<Vec<OutboxRecord>, DbError> {
        if limit < 1 || after < 0 {
            return Err(DbError::Invalid("limit must be >= 1 and after >= 0".into()));
        }
        // Read the head first: every sequence below it has committed (commit order equals
        // sequence order), so the rows read afterwards must contain all of them.
        let next: Option<i64> = sqlx::query_scalar(
            "SELECT next_sequence FROM outbox_counters WHERE tenant_id = $1 AND partition = $2",
        )
        .bind(tenant_id)
        .bind(partition)
        .fetch_optional(pool.raw())
        .await?;
        let next = next.unwrap_or(1);
        let rows: Vec<OutboxRecord> = sqlx::query_as(
            "SELECT tenant_id, partition, sequence, event_id, event_type, event_version, partition_key, payload \
             FROM outbox WHERE tenant_id = $1 AND partition = $2 AND sequence > $3 ORDER BY sequence ASC LIMIT $4",
        )
        .bind(tenant_id)
        .bind(partition)
        .bind(after)
        .bind(limit)
        .fetch_all(pool.raw())
        .await?;
        let mut expected = after + 1;
        for r in &rows {
            if r.sequence != expected {
                return Err(DbError::OutboxGap {
                    partition,
                    expected,
                    found: Some(r.sequence),
                });
            }
            expected += 1;
        }
        // Fewer rows than requested but the head is further on: the tail is missing.
        if (rows.len() as i64) < limit && expected < next {
            return Err(DbError::OutboxGap {
                partition,
                expected,
                found: None,
            });
        }
        Ok(rows)
    }
}

/// One `outbox_activity` row: a source partition with events its consumer has not yet taken.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ActivityRow {
    /// Nil UUID for domain-level events.
    pub tenant_id: Uuid,
    pub partition: i32,
    pub activity_shard: i32,
    /// The partition's latest appended sequence when the row was last raised.
    pub last_sequence: i64,
}

/// Consumer side of the outbox activity table (M0 rev 7; M2 contract §2.1). Exactly one
/// consumer per domain uses it (in M2 the authz projection updater, over its read-only
/// connection to the identity and resources domains).
#[derive(Debug, Clone, Copy, Default)]
pub struct OutboxActivity;

impl OutboxActivity {
    /// Read up to `limit` activity rows of one shard through
    /// `outbox_activity_activity_shard_idx`, in `(tenant_id, partition)` order, starting after
    /// `resume_after` (the last `(tenant_id, partition)` of the previous page, if any).
    pub async fn poll_shard(
        pool: &DomainPool,
        activity_shard: i32,
        resume_after: Option<(Uuid, i32)>,
        limit: i64,
    ) -> Result<Vec<ActivityRow>, DbError> {
        let shard_upper_bound = i32::try_from(ACTIVITY_SHARDS).unwrap_or(i32::MAX);
        if !(0..shard_upper_bound).contains(&activity_shard) {
            return Err(DbError::Invalid(format!(
                "activity shard {activity_shard} outside 0..{ACTIVITY_SHARDS}"
            )));
        }
        if limit < 1 {
            return Err(DbError::Invalid("limit must be >= 1".into()));
        }
        let rows = match resume_after {
            None => sqlx::query_as(
                "SELECT tenant_id, partition, activity_shard, last_sequence FROM outbox_activity \
                     WHERE activity_shard = $1 ORDER BY tenant_id ASC, partition ASC LIMIT $2",
            )
            .bind(activity_shard)
            .bind(limit)
            .fetch_all(pool.raw())
            .await?,
            Some((after_tenant_id, after_partition)) => sqlx::query_as(
                "SELECT tenant_id, partition, activity_shard, last_sequence FROM outbox_activity \
                     WHERE activity_shard = $1 AND (tenant_id, partition) > ($2, $3) \
                     ORDER BY tenant_id ASC, partition ASC LIMIT $4",
            )
            .bind(activity_shard)
            .bind(after_tenant_id)
            .bind(after_partition)
            .bind(limit)
            .fetch_all(pool.raw())
            .await?,
        };
        Ok(rows)
    }

    /// Every activity row, in pages of `page_size`. Each page is one statement over all shards,
    /// which reads them through the same index as [`Self::poll_shard`] without a round trip each.
    pub async fn poll_all_shards(
        pool: &DomainPool,
        page_size: i64,
    ) -> Result<Vec<ActivityRow>, DbError> {
        if page_size < 1 {
            return Err(DbError::Invalid("page size must be >= 1".into()));
        }
        let shard_count = i32::try_from(ACTIVITY_SHARDS).unwrap_or(i32::MAX);
        let shards: Vec<i32> = (0..shard_count).collect();
        let mut rows: Vec<ActivityRow> = Vec::new();
        loop {
            let (shard, tenant, partition) = rows.last().map_or((-1, Uuid::nil(), -1), |row| {
                (row.activity_shard, row.tenant_id, row.partition)
            });
            let page: Vec<ActivityRow> = sqlx::query_as(
                "SELECT tenant_id, partition, activity_shard, last_sequence FROM outbox_activity \
                 WHERE activity_shard = ANY($1) AND (activity_shard, tenant_id, partition) > ($2, $3, $4) \
                 ORDER BY activity_shard ASC, tenant_id ASC, partition ASC LIMIT $5",
            )
            .bind(&shards)
            .bind(shard)
            .bind(tenant)
            .bind(partition)
            .bind(page_size)
            .fetch_all(pool.raw())
            .await?;
            let full = page.len() as i64 == page_size;
            rows.extend(page);
            if !full {
                return Ok(rows);
            }
        }
    }

    /// The partition's head: the latest committed sequence of `(tenant_id, partition)`, 0 when
    /// it has none. Every sequence up to it has committed (commit order equals sequence order).
    pub async fn partition_head(
        pool: &DomainPool,
        tenant_id: Uuid,
        partition: i32,
    ) -> Result<i64, DbError> {
        let next_sequence: Option<i64> = sqlx::query_scalar(
            "SELECT next_sequence FROM outbox_counters WHERE tenant_id = $1 AND partition = $2",
        )
        .bind(tenant_id)
        .bind(partition)
        .fetch_optional(pool.raw())
        .await?;
        Ok(next_sequence.map_or(0, |next| next - 1))
    }

    /// Delete the activity row of `(tenant_id, partition)` once its events up to
    /// `applied_position` are applied (M2 §2.1). One source-domain transaction of its own,
    /// never part of a consumer transaction (App. C rule C1). Conditional on
    /// `last_sequence <= applied_position`: if a later append raised `last_sequence`, nothing is
    /// deleted and the row is taken again on the next poll. Returns whether a row was deleted.
    pub async fn delete_taken(
        pool: &DomainPool,
        tenant_id: Uuid,
        partition: i32,
        applied_position: i64,
    ) -> Result<bool, DbError> {
        if applied_position < 0 {
            return Err(DbError::Invalid("applied position must be >= 0".into()));
        }
        pool.transaction(move |tx| {
            Box::pin(async move {
                let deleted = sqlx::query(
                    "DELETE FROM outbox_activity \
                     WHERE tenant_id = $1 AND partition = $2 AND last_sequence <= $3",
                )
                .bind(tenant_id)
                .bind(partition)
                .bind(applied_position)
                .execute(tx.conn())
                .await?
                .rows_affected();
                Ok(deleted > 0)
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partitioning_is_stable() {
        let k = Uuid::from_bytes([1; 16]);
        let p = Outbox::partition_for(&k);
        assert!((0..16).contains(&p));
        assert_eq!(p, Outbox::partition_for(&k));
        // golden value: guards against accidental changes of the hash mapping
        let h = blake3::hash(&[0u8; 16]);
        let expect = (u64::from_be_bytes(h.as_bytes()[..8].try_into().unwrap()) % 16) as i32;
        assert_eq!(Outbox::partition_for(&Uuid::nil()), expect);
    }

    #[test]
    fn activity_shard_is_stable_and_in_range() {
        let tenant_id = Uuid::from_bytes([7; 16]);
        for partition in 0..16 {
            let shard = Outbox::activity_shard_for(&tenant_id, partition);
            assert!((0..64).contains(&shard));
            assert_eq!(shard, Outbox::activity_shard_for(&tenant_id, partition));
        }
        // golden value: BLAKE3(16 tenant bytes || partition as 4 bytes big-endian), first 8
        // bytes big-endian, mod 64. Guards against accidental changes of the shard function.
        let mut input = Vec::from(*Uuid::nil().as_bytes());
        input.extend_from_slice(&3i32.to_be_bytes());
        let hash = blake3::hash(&input);
        let expected = (u64::from_be_bytes(hash.as_bytes()[..8].try_into().unwrap()) % 64) as i32;
        assert_eq!(Outbox::activity_shard_for(&Uuid::nil(), 3), expected);
    }

    #[test]
    fn event_types() {
        assert!(valid_event_type("resource.created"));
        assert!(valid_event_type("a.b_c.d1"));
        for bad in [
            "resource",
            "Resource.created",
            "resource.",
            ".x",
            "a..b",
            "a.b-c",
        ] {
            assert!(!valid_event_type(bad), "{bad}");
        }
    }
}

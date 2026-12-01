//! Namespace journal (spec §19.1, M2 contract §4.1–4.2).
//!
//! - Each tenant has J shards, pinned at initialisation in `journal_routing` generation 1
//!   (J from policy at that moment). Generation 1 routes `hash(resource_id) mod J` exactly
//!   ([R15]); hash = first 8 bytes of BLAKE3(resource_id) big-endian.
//! - A mutation locks its shard's `journal_counters` row (`SELECT … FOR UPDATE`), checks
//!   `paused_at` under that lock, increments `next_sequence` and uses the allocated value. If the
//!   shard is paused the transaction rolls back with [`ResourceError::ShardPaused`]; the caller
//!   waits **outside** the transaction ([`crate::service`]). Aborts roll back the increment, so
//!   sequences are contiguous and a gap is a detectable loss (C.3-7).
//! - Tenant journals are initialised lazily by the first mutation (`INSERT … ON CONFLICT DO
//!   NOTHING`).
//! - Retention (§4.2): nothing is removed in M2 (`low_watermark` = 1). A read below the low
//!   watermark is `cursor_expired`.
//! - Routing and allocation live in [`crate::routing`] (generations ≥ 2 are signed and verified);
//!   the online shard split is [`crate::split`].

use crate::error::{ResourceError, fail};
use crate::model::{JournalPosition, ResourceImage};
pub use crate::routing::{Router, Routing, ShardLeaf, current_routing};
use cs_common::error::Error as CsError;
use cs_common::id::{EventId, ResourceId, TenantId};
use cs_db::{DbError, DomainPool, DomainTx};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Maximum size of one journal image.
pub const MAX_IMAGE_BYTES: usize = 32 * 1024;

/// Journal operations (contract §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Create,
    Activate,
    Update,
    Rename,
    Move,
    Trash,
    Restore,
    PurgeStart,
    Purge,
    AclChange,
    InheritChange,
    /// Reserved for M3.
    HeadChange,
}

impl Operation {
    pub const ALL: [Operation; 12] = [
        Operation::Create,
        Operation::Activate,
        Operation::Update,
        Operation::Rename,
        Operation::Move,
        Operation::Trash,
        Operation::Restore,
        Operation::PurgeStart,
        Operation::Purge,
        Operation::AclChange,
        Operation::InheritChange,
        Operation::HeadChange,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Operation::Create => "create",
            Operation::Activate => "activate",
            Operation::Update => "update",
            Operation::Rename => "rename",
            Operation::Move => "move",
            Operation::Trash => "trash",
            Operation::Restore => "restore",
            Operation::PurgeStart => "purge_start",
            Operation::Purge => "purge",
            Operation::AclChange => "acl_change",
            Operation::InheritChange => "inherit_change",
            Operation::HeadChange => "head_change",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|o| o.as_str() == s)
    }
}

fn encode_image(img: Option<&ResourceImage>) -> Result<Option<Vec<u8>>, DbError> {
    img.map(|i| {
        let b = cs_crypto::cbor::to_canonical(i)
            .map_err(|e| DbError::Invalid(format!("journal image encoding: {e}")))?;
        if b.len() > MAX_IMAGE_BYTES {
            return Err(DbError::Invalid(format!(
                "journal image {} bytes exceeds {MAX_IMAGE_BYTES}",
                b.len()
            )));
        }
        Ok(b)
    })
    .transpose()
}

/// One journal entry to write at an allocated position.
#[derive(Debug, Clone, Copy)]
pub struct EntryWrite<'a> {
    pub tenant: TenantId,
    pub pos: JournalPosition,
    pub resource: ResourceId,
    pub op: Operation,
    pub before: Option<&'a ResourceImage>,
    pub after: Option<&'a ResourceImage>,
    /// The outbox event written in the same transaction.
    pub event_id: EventId,
}

/// Write the journal entry for an allocated position.
pub async fn write_entry(tx: &mut DomainTx, e: EntryWrite<'_>) -> Result<(), DbError> {
    let EntryWrite {
        tenant,
        pos,
        resource,
        op,
        before,
        after,
        event_id,
    } = e;
    let before = encode_image(before)?;
    let after = encode_image(after)?;
    sqlx::query(
        "INSERT INTO journal_entries (tenant_id, shard, sequence, resource_id, operation, before_image, \
         after_image, outbox_event_id, routing_generation) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(tenant.as_uuid())
    .bind(pos.shard)
    .bind(pos.sequence)
    .bind(resource.as_uuid())
    .bind(op.as_str())
    .bind(before)
    .bind(after)
    .bind(event_id.as_uuid())
    .bind(pos.routing_generation)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// A stored journal entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub shard: i32,
    pub sequence: i64,
    pub resource_id: Uuid,
    pub operation: Operation,
    pub before: Option<ResourceImage>,
    pub after: Option<ResourceImage>,
    pub outbox_event_id: Uuid,
    pub routing_generation: i64,
}

#[derive(sqlx::FromRow)]
struct EntryRow {
    shard: i32,
    sequence: i64,
    resource_id: Uuid,
    operation: String,
    before_image: Option<Vec<u8>>,
    after_image: Option<Vec<u8>>,
    outbox_event_id: Uuid,
    routing_generation: i64,
}

fn decode_image(b: Option<Vec<u8>>) -> Result<Option<ResourceImage>, DbError> {
    b.map(|b| {
        cs_crypto::cbor::from_canonical(&b, MAX_IMAGE_BYTES)
            .map_err(|e| DbError::Invalid(format!("journal image: {e}")))
    })
    .transpose()
}

/// Head and watermark of one shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShardHead {
    pub shard: i32,
    /// Last allocated (= committed, since commit order equals sequence order) sequence; 0 when empty.
    pub head: i64,
    pub low_watermark: i64,
    pub paused_at: Option<i64>,
}

/// Journal reader with gap detection (C.3-7).
#[derive(Debug, Clone, Copy, Default)]
pub struct JournalReader;

impl JournalReader {
    /// Read up to `limit` entries of `(tenant, shard)` with `sequence > after`, in one
    /// read-only REPEATABLE READ snapshot. Fails with [`ResourceError::CursorExpired`] when
    /// `after + 1` is below the low watermark and with [`ResourceError::JournalGap`] if any
    /// sequence between `after` and the head is missing.
    pub async fn read(
        pool: &DomainPool,
        tenant: TenantId,
        shard: i32,
        after: i64,
        limit: i64,
    ) -> Result<Vec<JournalEntry>, ResourceError> {
        if limit < 1 || after < 0 {
            return Err(ResourceError::platform(CsError::new(
                cs_common::error::ErrorCode::InvalidRequest,
            )));
        }
        let out = pool
            .read_snapshot(move |tx| {
                Box::pin(async move {
                    let head: Option<(i64, i64)> = sqlx::query_as(
                        "SELECT next_sequence, low_watermark FROM journal_counters WHERE tenant_id = $1 AND shard = $2",
                    )
                    .bind(tenant.as_uuid())
                    .bind(shard)
                    .fetch_optional(tx.conn())
                    .await?;
                    let (next, low) = head.unwrap_or((1, 1));
                    if after + 1 < low {
                        return fail(ResourceError::CursorExpired);
                    }
                    let rows: Vec<EntryRow> = sqlx::query_as(
                        "SELECT shard, sequence, resource_id, operation, before_image, after_image, outbox_event_id, \
                         routing_generation FROM journal_entries WHERE tenant_id = $1 AND shard = $2 AND sequence > $3 \
                         ORDER BY sequence ASC LIMIT $4",
                    )
                    .bind(tenant.as_uuid())
                    .bind(shard)
                    .bind(after)
                    .bind(limit)
                    .fetch_all(tx.conn())
                    .await?;
                    let mut expected = after + 1;
                    let mut out = Vec::with_capacity(rows.len());
                    for r in rows {
                        if r.sequence != expected {
                            return fail(ResourceError::JournalGap {
                                shard,
                                expected,
                                found: Some(r.sequence),
                            });
                        }
                        expected += 1;
                        out.push(JournalEntry {
                            shard: r.shard,
                            sequence: r.sequence,
                            resource_id: r.resource_id,
                            operation: Operation::parse(&r.operation)
                                .ok_or_else(|| DbError::Invalid("corrupt journal operation".into()))?,
                            before: decode_image(r.before_image)?,
                            after: decode_image(r.after_image)?,
                            outbox_event_id: r.outbox_event_id,
                            routing_generation: r.routing_generation,
                        });
                    }
                    if (out.len() as i64) < limit && expected < next {
                        return fail(ResourceError::JournalGap {
                            shard,
                            expected,
                            found: None,
                        });
                    }
                    Ok(out)
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        Ok(out)
    }

    /// Heads of every initialised shard of `tenant`.
    pub async fn heads(
        pool: &DomainPool,
        tenant: TenantId,
    ) -> Result<Vec<ShardHead>, ResourceError> {
        pool.read_snapshot(move |tx| {
            Box::pin(async move {
                let rows: Vec<(i32, i64, i64, Option<i64>)> = sqlx::query_as(
                    "SELECT shard, next_sequence, low_watermark, paused_at FROM journal_counters \
                     WHERE tenant_id = $1",
                )
                .bind(tenant.as_uuid())
                .fetch_all(tx.conn())
                .await?;
                let mut v: Vec<ShardHead> = rows
                    .into_iter()
                    .map(|(shard, next, low, paused_at)| ShardHead {
                        shard,
                        head: next - 1,
                        low_watermark: low,
                        paused_at,
                    })
                    .collect();
                v.sort_by_key(|h| h.shard);
                Ok(v)
            })
        })
        .await
        .map_err(ResourceError::from_db)
    }

    /// Verify the App. C.3 invariant for `tenant`: every shard is contiguous from its low
    /// watermark to its head. Returns the number of entries checked.
    pub async fn verify_contiguity(
        pool: &DomainPool,
        tenant: TenantId,
    ) -> Result<u64, ResourceError> {
        const PAGE: i64 = 1000;
        let mut n = 0u64;
        for h in Self::heads(pool, tenant).await? {
            let mut after = h.low_watermark - 1;
            while after < h.head {
                let page = Self::read(pool, tenant, h.shard, after, PAGE).await?;
                let Some(last) = page.last() else {
                    return Err(ResourceError::JournalGap {
                        shard: h.shard,
                        expected: after + 1,
                        found: None,
                    });
                };
                after = last.sequence;
                n += page.len() as u64;
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operations_roundtrip() {
        for o in Operation::ALL {
            assert_eq!(Operation::parse(o.as_str()), Some(o));
        }
    }

}

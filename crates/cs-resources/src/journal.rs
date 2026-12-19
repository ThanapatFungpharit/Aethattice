//! Namespace journal (spec §19.1; M2 contract §1.1, §2.7).
//!
//! Each tenant has J = 64 shards; a resource always uses shard hash(resource_id) mod J. A mutation
//! takes the next sequence under its shard counter's row lock, in its own transaction, so commit
//! order equals sequence order and a rollback leaves no gap: a missing sequence is a real loss.

use crate::model::ResourceImage;
use cs_common::config::JOURNAL_SHARDS;
use cs_common::id::{ResourceId, TenantId};
use cs_db::{DbError, DomainPool, DomainTx};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Maximum size of one image; two fit a 64 KiB row (App. E).
pub const MAX_IMAGE_BYTES: usize = 30 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operation {
    Created,
    Updated,
    Moved,
    Renamed,
    Trashed,
    Restored,
    Purged,
    PermissionsChanged,
}

impl Operation {
    pub const ALL: [Operation; 8] = [
        Operation::Created,
        Operation::Updated,
        Operation::Moved,
        Operation::Renamed,
        Operation::Trashed,
        Operation::Restored,
        Operation::Purged,
        Operation::PermissionsChanged,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Operation::Created => "created",
            Operation::Updated => "updated",
            Operation::Moved => "moved",
            Operation::Renamed => "renamed",
            Operation::Trashed => "trashed",
            Operation::Restored => "restored",
            Operation::Purged => "purged",
            Operation::PermissionsChanged => "permissions_changed",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|op| op.as_str() == text)
    }
}

/// A position in a tenant's journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct JournalPosition {
    pub shard: i32,
    pub sequence: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub position: JournalPosition,
    pub resource_id: Uuid,
    pub operation: Operation,
    pub before: Option<ResourceImage>,
    pub after: Option<ResourceImage>,
}

#[derive(Debug, Error)]
pub enum JournalError {
    /// The reader's position was removed by retention; it must start from a snapshot.
    #[error("journal position {after} of shard {shard} is below the low watermark {low_watermark}")]
    BelowLowWatermark {
        shard: i32,
        after: i64,
        low_watermark: i64,
    },
    /// Entries are missing: a detectable loss (App. C.3-7). Never skipped or filled.
    #[error("journal gap in shard {shard}: sequence {missing} is missing")]
    Gap { shard: i32, missing: i64 },
    #[error(transparent)]
    Database(#[from] DbError),
}

/// The journal shard of a resource: the first 8 bytes of BLAKE3(resource ID), big-endian, mod J.
pub fn shard_of(resource: ResourceId) -> i32 {
    let hash = blake3::hash(resource.as_uuid().as_bytes());
    let mut first_eight_bytes = [0u8; 8];
    first_eight_bytes.copy_from_slice(&hash.as_bytes()[..8]);
    let shard = u64::from_be_bytes(first_eight_bytes) % u64::from(JOURNAL_SHARDS);
    i32::try_from(shard).unwrap_or(0)
}

fn encode(image: Option<&ResourceImage>) -> Result<Option<Vec<u8>>, DbError> {
    let Some(image) = image else { return Ok(None) };
    let bytes = cs_crypto::cbor::to_canonical(image)
        .map_err(|e| DbError::Invalid(format!("journal image encoding: {e}")))?;
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err(DbError::Invalid(format!(
            "journal image of {} bytes exceeds {MAX_IMAGE_BYTES}",
            bytes.len()
        )));
    }
    Ok(Some(bytes))
}

fn decode(bytes: Option<Vec<u8>>) -> Result<Option<ResourceImage>, DbError> {
    bytes
        .map(|bytes| cs_crypto::cbor::from_canonical(&bytes, MAX_IMAGE_BYTES))
        .transpose()
        .map_err(|e| DbError::Invalid(format!("journal image decoding: {e}")))
}

/// Append an entry for `resource` in the mutation's transaction and return its position. The
/// shard counter stays locked until the transaction ends, so append as late as possible.
pub async fn append(
    tx: &mut DomainTx,
    tenant: TenantId,
    resource: ResourceId,
    operation: Operation,
    before: Option<&ResourceImage>,
    after: Option<&ResourceImage>,
) -> Result<JournalPosition, DbError> {
    let (before, after) = (encode(before)?, encode(after)?);
    let shard = shard_of(resource);
    let sequence: i64 = sqlx::query_scalar(
        "INSERT INTO journal_shard_counters (tenant_id, shard, next_sequence) VALUES ($1, $2, 2) \
         ON CONFLICT (tenant_id, shard) DO UPDATE \
         SET next_sequence = journal_shard_counters.next_sequence + 1, \
             version = journal_shard_counters.version + 1 \
         RETURNING next_sequence - 1",
    )
    .bind(tenant.as_uuid())
    .bind(shard)
    .fetch_one(tx.conn())
    .await?;
    sqlx::query(
        "INSERT INTO journal_entries \
         (tenant_id, shard, sequence, resource_id, operation, before_image, after_image) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(tenant.as_uuid())
    .bind(shard)
    .bind(sequence)
    .bind(resource.as_uuid())
    .bind(operation.as_str())
    .bind(before)
    .bind(after)
    .execute(tx.conn())
    .await?;
    Ok(JournalPosition { shard, sequence })
}

type EntryRow = (i64, Uuid, String, Option<Vec<u8>>, Option<Vec<u8>>);

/// Read up to `limit` entries after sequence `after`, checking that none is missing. Counter and
/// entries are read in one snapshot, so a concurrent append is never mistaken for a gap.
pub async fn read(
    pool: &DomainPool,
    tenant: TenantId,
    shard: i32,
    after: i64,
    limit: i64,
) -> Result<Vec<JournalEntry>, JournalError> {
    if after < 0 || limit < 1 {
        return Err(DbError::Invalid("journal read needs after >= 0 and limit >= 1".into()).into());
    }
    let (counter, rows): (Option<(i64, i64)>, Vec<EntryRow>) = pool
        .read_snapshot(move |tx| {
            Box::pin(async move {
                let counter = sqlx::query_as(
                    "SELECT next_sequence, low_watermark FROM journal_shard_counters \
                     WHERE tenant_id = $1 AND shard = $2",
                )
                .bind(tenant.as_uuid())
                .bind(shard)
                .fetch_optional(tx.conn())
                .await?;
                let rows = sqlx::query_as(
                    "SELECT sequence, resource_id, operation, before_image, after_image \
                     FROM journal_entries WHERE tenant_id = $1 AND shard = $2 AND sequence > $3 \
                     ORDER BY sequence ASC LIMIT $4",
                )
                .bind(tenant.as_uuid())
                .bind(shard)
                .bind(after)
                .bind(limit)
                .fetch_all(tx.conn())
                .await?;
                Ok((counter, rows))
            })
        })
        .await?;
    let (next_sequence, low_watermark) = counter.unwrap_or((1, 1));
    if after + 1 < low_watermark {
        return Err(JournalError::BelowLowWatermark {
            shard,
            after,
            low_watermark,
        });
    }
    let expected_count = (next_sequence - 1 - after).clamp(0, limit);
    let mut entries = Vec::with_capacity(rows.len());
    let mut expected = after + 1;
    for (sequence, resource_id, operation, before, after_image) in rows {
        if sequence != expected {
            return Err(JournalError::Gap {
                shard,
                missing: expected,
            });
        }
        expected += 1;
        entries.push(JournalEntry {
            position: JournalPosition { shard, sequence },
            resource_id,
            operation: Operation::parse(&operation)
                .ok_or_else(|| DbError::Invalid("corrupt journal operation".into()))?,
            before: decode(before)?,
            after: decode(after_image)?,
        });
    }
    if expected - 1 - after < expected_count {
        return Err(JournalError::Gap {
            shard,
            missing: expected,
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shard_function_is_fixed() {
        let resource = ResourceId::generate().unwrap();
        let hash = blake3::hash(resource.as_uuid().as_bytes());
        let expected = u64::from_be_bytes(hash.as_bytes()[..8].try_into().unwrap()) % 64;
        assert_eq!(shard_of(resource), expected as i32);
    }

    #[test]
    fn operations_round_trip() {
        for operation in Operation::ALL {
            assert_eq!(Operation::parse(operation.as_str()), Some(operation));
        }
    }
}

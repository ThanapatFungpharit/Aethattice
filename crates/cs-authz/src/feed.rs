//! Revocation records and their sequences (spec §6.6; M2 contract §1.2, §2.2).
//!
//! A record has two sequences: the tenant's, which spec §6.6 makes authoritative, and that of its
//! feed partition, which consumers follow. Both are contiguous. They are part of the signed bytes,
//! and signing is a KMS call, so [`Sequencer::prepare`] reads the next ones and signs before the
//! transaction, and [`append`] commits only while they are still next. There is one writer, so they
//! are, except after a takeover.

use crate::artifact;
use crate::error::{AuthzError, WriterError};
use crate::writer::Writer;
use cs_common::id::TenantId;
use cs_crypto::sig::{Context, KeyId, KeyResolver};
use cs_db::{DbError, DomainPool, DomainTx};
use cs_kms::Kms;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Feed partitions P (contract §11, a fixed format constant).
pub const FEED_PARTITIONS: usize = 64;
pub const RECORD_VERSION: u32 = 1;
const MAX_RECORD_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationKind {
    Principal,
    Session,
    /// A group whose closure lost members; the generation is its `closure_generation`.
    Group,
    /// The tuples or the inheritance of a resource, and through them its subtree; the generation is
    /// its `acl_version`.
    Acl,
    /// The whole subtree of a resource (6.6-3); the generation is the resource's own.
    Resource,
    Link,
}

impl RevocationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            RevocationKind::Principal => "principal",
            RevocationKind::Session => "session",
            RevocationKind::Group => "group",
            RevocationKind::Acl => "acl",
            RevocationKind::Resource => "resource",
            RevocationKind::Link => "link",
        }
    }
}

/// What a source event revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revocation {
    pub kind: RevocationKind,
    pub affected_id: Uuid,
    /// The new ACL, membership, session or resource generation.
    pub new_generation: i64,
}

/// The source event of a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub domain: String,
    pub partition: i32,
    pub position: i64,
    pub event_id: Uuid,
}

/// How long ago the event with this ID was written, for metrics only: the clocks may differ.
pub(crate) fn seconds_since(event_id: Uuid) -> Option<f64> {
    let (seconds, nanos) = event_id.get_timestamp()?.to_unix();
    let written = UNIX_EPOCH + Duration::new(seconds, nanos);
    let age = SystemTime::now().duration_since(written);
    Some(age.unwrap_or_default().as_secs_f64())
}

/// Payload of `revocation-record/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationRecord {
    pub v: u32,
    pub cluster_id: Uuid,
    pub writer_generation: i64,
    pub feed_partition: i32,
    pub sequence: i64,
    pub tenant_id: TenantId,
    pub tenant_sequence: i64,
    pub tenant_epoch: i64,
    pub source: Source,
    pub revocation: Revocation,
}

/// The feed partition of a tenant: the first 8 bytes of BLAKE3 over its ID, big-endian, mod P.
pub fn feed_partition(tenant: TenantId) -> i32 {
    let hash = blake3::hash(tenant.as_uuid().as_bytes());
    let mut first_eight_bytes = [0u8; 8];
    first_eight_bytes.copy_from_slice(&hash.as_bytes()[..8]);
    let partition = u64::from_be_bytes(first_eight_bytes) % FEED_PARTITIONS as u64;
    i32::try_from(partition).unwrap_or(0)
}

/// Verify and decode a stored record.
pub fn open_record(
    envelope: &[u8],
    keys: &dyn KeyResolver,
) -> Result<RevocationRecord, AuthzError> {
    let record: RevocationRecord =
        artifact::open(envelope, Context::RevocationRecord, keys, MAX_RECORD_BYTES)?;
    if record.v != RECORD_VERSION {
        return Err(artifact::artifact("unknown revocation record version"));
    }
    Ok(record)
}

/// A signed record that is not stored yet.
#[derive(Debug, Clone)]
pub struct SignedRecord {
    record: RevocationRecord,
    envelope: Vec<u8>,
}

/// Signs records for the active writer.
#[derive(Clone)]
pub struct Sequencer {
    writer: Writer,
    kms: Arc<dyn Kms>,
    key: KeyId,
}

impl std::fmt::Debug for Sequencer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sequencer")
            .field("writer", &self.writer)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl Sequencer {
    pub async fn new(writer: Writer, kms: Arc<dyn Kms>) -> Result<Self, AuthzError> {
        let key = artifact::signing_key(kms.as_ref(), artifact::REVOCATION_KEY).await?;
        Ok(Self { writer, kms, key })
    }

    /// Sign the records of one source event for the next sequences.
    pub async fn prepare(
        &self,
        pool: &DomainPool,
        tenant: TenantId,
        source: &Source,
        revocations: &[Revocation],
    ) -> Result<Vec<SignedRecord>, AuthzError> {
        self.sign(pool, tenant, source, revocations, 0).await
    }

    /// The same for a transaction that raises the tenant's epoch before it calls [`append`].
    pub(crate) async fn prepare_in_next_epoch(
        &self,
        pool: &DomainPool,
        tenant: TenantId,
        source: &Source,
        revocations: &[Revocation],
    ) -> Result<Vec<SignedRecord>, AuthzError> {
        self.sign(pool, tenant, source, revocations, 1).await
    }

    async fn sign(
        &self,
        pool: &DomainPool,
        tenant: TenantId,
        source: &Source,
        revocations: &[Revocation],
        epochs_ahead: i64,
    ) -> Result<Vec<SignedRecord>, AuthzError> {
        if revocations.is_empty() {
            return Ok(Vec::new());
        }
        let partition = feed_partition(tenant);
        let (sequence, tenant_sequence, epoch): (i64, i64, i64) = pool
            .transaction(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_as(
                        "SELECT \
                         COALESCE((SELECT next_sequence FROM revocation_partitions WHERE feed_partition = $1), 1), \
                         COALESCE((SELECT next_sequence FROM revocation_tenant_counters WHERE tenant_id = $2), 1), \
                         COALESCE((SELECT epoch FROM authz_epochs WHERE scope = $2), 1)",
                    )
                    .bind(partition)
                    .bind(tenant.as_uuid())
                    .fetch_one(tx.conn())
                    .await?)
                })
            })
            .await?;
        let mut signed = Vec::with_capacity(revocations.len());
        for (offset, revocation) in (0..).zip(revocations) {
            let record = RevocationRecord {
                v: RECORD_VERSION,
                cluster_id: self.writer.cluster_id,
                writer_generation: self.writer.generation,
                feed_partition: partition,
                sequence: sequence + offset,
                tenant_id: tenant,
                tenant_sequence: tenant_sequence + offset,
                tenant_epoch: epoch + epochs_ahead,
                source: source.clone(),
                revocation: *revocation,
            };
            let envelope = artifact::sign(
                self.kms.as_ref(),
                &self.key,
                Context::RevocationRecord,
                &record,
                MAX_RECORD_BYTES,
            )
            .await?;
            signed.push(SignedRecord { record, envelope });
        }
        Ok(signed)
    }
}

/// Store the records of one [`Sequencer::prepare`] in the transaction that applies their event. The
/// caller has run [`Writer::fence`]. Fails with [`WriterError::Superseded`] when their sequences or
/// epoch are no longer current.
pub async fn append(tx: &mut DomainTx, records: &[SignedRecord]) -> Result<(), DbError> {
    let (Some(first), Some(last)) = (records.first(), records.last()) else {
        return Ok(());
    };
    let (first, last) = (&first.record, &last.record);
    let epoch: Option<i64> =
        sqlx::query_scalar("SELECT epoch FROM authz_epochs WHERE scope = $1 FOR SHARE")
            .bind(first.tenant_id.as_uuid())
            .fetch_optional(tx.conn())
            .await?;
    if epoch.unwrap_or(1) != first.tenant_epoch {
        return Err(WriterError::Superseded.into());
    }
    // A missing row counts as 1 and is created by the first record only.
    let partition = if first.sequence == 1 {
        "INSERT INTO revocation_partitions AS p (feed_partition, next_sequence) VALUES ($1, $3) \
         ON CONFLICT (feed_partition) DO UPDATE SET next_sequence = $3, version = p.version + 1 \
         WHERE p.next_sequence = $2"
    } else {
        "UPDATE revocation_partitions SET next_sequence = $3, version = version + 1 \
         WHERE feed_partition = $1 AND next_sequence = $2"
    };
    let advanced = sqlx::query(partition)
        .bind(first.feed_partition)
        .bind(first.sequence)
        .bind(last.sequence + 1)
        .execute(tx.conn())
        .await?
        .rows_affected();
    let tenant = if first.tenant_sequence == 1 {
        "INSERT INTO revocation_tenant_counters AS c (tenant_id, next_sequence) VALUES ($1, $3) \
         ON CONFLICT (tenant_id) DO UPDATE SET next_sequence = $3 WHERE c.next_sequence = $2"
    } else {
        "UPDATE revocation_tenant_counters SET next_sequence = $3 \
         WHERE tenant_id = $1 AND next_sequence = $2"
    };
    let tenant_advanced = sqlx::query(tenant)
        .bind(first.tenant_id.as_uuid())
        .bind(first.tenant_sequence)
        .bind(last.tenant_sequence + 1)
        .execute(tx.conn())
        .await?
        .rows_affected();
    if (advanced, tenant_advanced) != (1, 1) {
        return Err(WriterError::Superseded.into());
    }
    for SignedRecord { record, envelope } in records {
        sqlx::query(
            "INSERT INTO revocation_records (feed_partition, sequence, tenant_id, tenant_sequence, \
             tenant_epoch, source_domain, source_partition, source_position, kind, affected_id, \
             new_generation, event_id, writer_generation, envelope) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        )
        .bind(record.feed_partition)
        .bind(record.sequence)
        .bind(record.tenant_id.as_uuid())
        .bind(record.tenant_sequence)
        .bind(record.tenant_epoch)
        .bind(&record.source.domain)
        .bind(record.source.partition)
        .bind(record.source.position)
        .bind(record.revocation.kind.as_str())
        .bind(record.revocation.affected_id)
        .bind(record.revocation.new_generation)
        .bind(record.source.event_id)
        .bind(record.writer_generation)
        .bind(envelope)
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}

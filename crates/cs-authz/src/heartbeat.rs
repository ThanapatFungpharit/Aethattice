//! The signed watermark heartbeat (spec §6.4, §6.6; M2 contract §2.4).
//!
//! It tells consumers how far the feed goes, so that a missing record and a stopped writer both
//! become visible. Only the latest one is kept.

use crate::artifact;
use crate::error::{AuthzError, WriterError};
use crate::feed::FEED_PARTITIONS;
use crate::writer::Writer;
use cs_crypto::sig::{Context, KeyId, KeyResolver};
use cs_db::DomainPool;
use cs_kms::Kms;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub const HEARTBEAT_VERSION: u32 = 1;
const MAX_HEARTBEAT_BYTES: usize = 16 * 1024;
/// The only `writer_scope` of M2; M8 may split the writer by partition group (§2.3).
const SCOPE_ALL: &str = "all";

/// Payload of `watermark-heartbeat/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Heartbeat {
    pub v: u32,
    pub cluster_id: Uuid,
    pub writer_scope: String,
    pub writer_generation: i64,
    /// Rises by at least one with every heartbeat of a generation.
    pub sequence: i64,
    pub global_epoch: i64,
    /// Last sequence of each feed partition, 0 for an empty one.
    pub heads: Vec<i64>,
    /// Counts the updater's poll cycles, so that a stopped updater shows (§2.5 rule (e)).
    pub updater_tick: u64,
    /// Milliseconds since the Unix epoch. For people only, never used to order or to judge age.
    pub issued_at_ms: u64,
}

/// Verify and decode a heartbeat.
pub fn open_heartbeat(envelope: &[u8], keys: &dyn KeyResolver) -> Result<Heartbeat, AuthzError> {
    let heartbeat: Heartbeat = artifact::open(
        envelope,
        Context::WatermarkHeartbeat,
        keys,
        MAX_HEARTBEAT_BYTES,
    )?;
    if heartbeat.v != HEARTBEAT_VERSION
        || heartbeat.writer_scope != SCOPE_ALL
        || heartbeat.heads.len() != FEED_PARTITIONS
    {
        return Err(artifact::artifact("unknown heartbeat version or shape"));
    }
    Ok(heartbeat)
}

/// Publishes the heartbeats of one writer generation.
pub struct Publisher {
    writer: Writer,
    kms: Arc<dyn Kms>,
    key: KeyId,
    last_sequence: i64,
}

impl std::fmt::Debug for Publisher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Publisher")
            .field("writer", &self.writer)
            .field("last_sequence", &self.last_sequence)
            .finish_non_exhaustive()
    }
}

impl Publisher {
    pub async fn new(writer: Writer, kms: Arc<dyn Kms>) -> Result<Self, AuthzError> {
        let key = artifact::signing_key(kms.as_ref(), artifact::HEARTBEAT_KEY).await?;
        Ok(Self {
            writer,
            kms,
            key,
            last_sequence: 0,
        })
    }

    /// Publish the next heartbeat. The heads are read before it is signed: they are committed by
    /// then, and a later record only means that the next heartbeat carries a higher head.
    pub async fn publish(
        &mut self,
        pool: &DomainPool,
        updater_tick: u64,
    ) -> Result<Heartbeat, AuthzError> {
        // Used up even when the outcome stays unknown, so a sequence never has two contents.
        self.last_sequence += 1;
        let (global_epoch, rows): (i64, Vec<(i32, i64)>) = pool
            .transaction(|tx| {
                Box::pin(async move {
                    let epoch: Option<i64> =
                        sqlx::query_scalar("SELECT epoch FROM authz_epochs WHERE scope = $1")
                            .bind(Uuid::nil())
                            .fetch_optional(tx.conn())
                            .await?;
                    let heads = sqlx::query_as(
                        "SELECT feed_partition, next_sequence - 1 FROM revocation_partitions",
                    )
                    .fetch_all(tx.conn())
                    .await?;
                    Ok((epoch.unwrap_or(1), heads))
                })
            })
            .await?;
        let mut heads = vec![0; FEED_PARTITIONS];
        for (partition, head) in rows {
            let slot = usize::try_from(partition)
                .ok()
                .and_then(|partition| heads.get_mut(partition))
                .ok_or_else(|| artifact::artifact("feed partition out of range"))?;
            *slot = head;
        }
        let issued_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let heartbeat = Heartbeat {
            v: HEARTBEAT_VERSION,
            cluster_id: self.writer.cluster_id,
            writer_scope: SCOPE_ALL.to_owned(),
            writer_generation: self.writer.generation,
            sequence: self.last_sequence,
            global_epoch,
            heads,
            updater_tick,
            issued_at_ms: u64::try_from(issued_at.as_millis()).unwrap_or(u64::MAX),
        };
        let envelope = artifact::sign(
            self.kms.as_ref(),
            &self.key,
            Context::WatermarkHeartbeat,
            &heartbeat,
            MAX_HEARTBEAT_BYTES,
        )
        .await?;
        let (writer, sequence) = (self.writer, self.last_sequence);
        pool.transaction(move |tx| {
            let envelope = envelope.clone();
            Box::pin(async move {
                writer.fence(tx).await?;
                let stored = sqlx::query(
                    "INSERT INTO heartbeat AS h (cluster_id, writer_generation, sequence, envelope) \
                     VALUES ($1, $2, $3, $4) ON CONFLICT (cluster_id) DO UPDATE SET \
                     writer_generation = $2, sequence = $3, envelope = $4, published_at = now() \
                     WHERE (h.writer_generation, h.sequence) < ($2, $3)",
                )
                .bind(writer.cluster_id)
                .bind(writer.generation)
                .bind(sequence)
                .bind(&envelope)
                .execute(tx.conn())
                .await?
                .rows_affected();
                if stored != 1 {
                    return Err(WriterError::Superseded.into());
                }
                Ok(())
            })
        })
        .await?;
        Ok(heartbeat)
    }
}

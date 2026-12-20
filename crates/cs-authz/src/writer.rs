//! The one revocation writer of a cluster (spec §6.6; M2 contract §2.3).
//!
//! `revocation_writer` holds the cluster's writer generation. Every transaction of the writer reads
//! that row `FOR SHARE` first ([`Writer::fence`]) and a takeover updates it, so a write of the old
//! writer either commits before the takeover or sees the new generation and fails. Timing only
//! decides how fast a takeover happens, never whether two processes can write.

use crate::error::{AuthzError, WriterError};
use cs_db::{DbError, DomainPool, DomainTx};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Proof of having claimed a generation; it may have been lost since, which [`Writer::fence`] tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Writer {
    pub cluster_id: Uuid,
    pub generation: i64,
}

impl Writer {
    /// Claim the generation after `seen`, the one last read (`None` when the cluster has no writer
    /// yet). Returns `None` when another process was faster.
    pub async fn claim(
        pool: &DomainPool,
        cluster_id: Uuid,
        node_id: Uuid,
        seen: Option<i64>,
    ) -> Result<Option<Self>, AuthzError> {
        let generation: Option<i64> = pool
            .transaction(move |tx| {
                Box::pin(async move {
                    let claim = match seen {
                        None => sqlx::query_scalar(
                            "INSERT INTO revocation_writer (cluster_id, writer_node_id, writer_generation) \
                             VALUES ($1, $2, 1) ON CONFLICT (cluster_id) DO NOTHING \
                             RETURNING writer_generation",
                        ),
                        Some(_) => sqlx::query_scalar(
                            "UPDATE revocation_writer SET writer_generation = writer_generation + 1, \
                             writer_node_id = $2, version = version + 1, taken_at = now() \
                             WHERE cluster_id = $1 AND writer_generation = $3 \
                             RETURNING writer_generation",
                        ),
                    };
                    let claim = claim.bind(cluster_id).bind(node_id);
                    let claim = match seen {
                        None => claim,
                        Some(generation) => claim.bind(generation),
                    };
                    Ok(claim.fetch_optional(tx.conn()).await?)
                })
            })
            .await?;
        Ok(generation.map(|generation| Self {
            cluster_id,
            generation,
        }))
    }

    /// First statement of every transaction of the writer.
    pub async fn fence(&self, tx: &mut DomainTx) -> Result<(), DbError> {
        let current: Option<i64> = sqlx::query_scalar(
            "SELECT writer_generation FROM revocation_writer WHERE cluster_id = $1 FOR SHARE",
        )
        .bind(self.cluster_id)
        .fetch_optional(tx.conn())
        .await?;
        if current != Some(self.generation) {
            return Err(WriterError::Lost.into());
        }
        Ok(())
    }
}

/// What a standby compares between polls. Any change means a writer is alive or has just taken over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WriterProgress {
    /// The generation in `revocation_writer`.
    pub generation: Option<i64>,
    /// `(writer_generation, sequence)` of the latest heartbeat.
    pub heartbeat: Option<(i64, i64)>,
}

impl WriterProgress {
    /// Fails with [`AuthzError::ForeignCluster`] when the domain has the writer of another cluster.
    pub async fn read(pool: &DomainPool, cluster_id: Uuid) -> Result<Self, AuthzError> {
        let foreign: Option<Uuid> = pool
            .transaction(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_scalar(
                        "SELECT cluster_id FROM revocation_writer WHERE cluster_id <> $1 LIMIT 1",
                    )
                    .bind(cluster_id)
                    .fetch_optional(tx.conn())
                    .await?)
                })
            })
            .await?;
        if let Some(foreign) = foreign {
            return Err(AuthzError::ForeignCluster(foreign));
        }
        let (generation, heartbeat_generation, sequence): (Option<i64>, Option<i64>, Option<i64>) =
            pool.transaction(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_as(
                        "SELECT w.writer_generation, h.writer_generation, h.sequence \
                         FROM (SELECT $1::uuid AS cluster_id) c \
                         LEFT JOIN revocation_writer w ON w.cluster_id = c.cluster_id \
                         LEFT JOIN heartbeat h ON h.cluster_id = c.cluster_id",
                    )
                    .bind(cluster_id)
                    .fetch_one(tx.conn())
                    .await?)
                })
            })
            .await?;
        Ok(Self {
            generation,
            heartbeat: heartbeat_generation.zip(sequence),
        })
    }
}

/// A standby's takeover clock: its own monotonic time since the last progress it saw.
#[derive(Debug)]
pub struct TakeoverClock {
    delay: Duration,
    last: Option<(WriterProgress, Instant)>,
}

impl TakeoverClock {
    /// `delay` is T_t.
    pub fn new(delay: Duration) -> Self {
        Self { delay, last: None }
    }

    /// Record a poll. Returns whether the standby should claim the next generation now.
    pub fn observe(&mut self, progress: WriterProgress, now: Instant) -> bool {
        match self.last {
            // No writer ever existed, so there is nobody to wait for.
            _ if progress.generation.is_none() => true,
            Some((last, since)) if last == progress => {
                now.saturating_duration_since(since) >= self.delay
            }
            _ => {
                self.last = Some((progress, now));
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_standby_waits_the_whole_delay_after_every_sign_of_life() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let progress = |generation, heartbeat| WriterProgress {
            generation: Some(generation),
            heartbeat,
        };
        let mut clock = TakeoverClock::new(Duration::from_millis(650));
        assert!(!clock.observe(progress(1, Some((1, 7))), at(0)));
        assert!(!clock.observe(progress(1, Some((1, 7))), at(649)));
        // A heartbeat restarts the wait.
        assert!(!clock.observe(progress(1, Some((1, 8))), at(660)));
        assert!(!clock.observe(progress(1, Some((1, 8))), at(1_300)));
        assert!(clock.observe(progress(1, Some((1, 8))), at(1_310)));
        // So does a lost race: the winner has the generation but no heartbeat yet.
        assert!(!clock.observe(progress(2, Some((1, 8))), at(1_320)));
        assert!(!clock.observe(progress(2, Some((1, 8))), at(1_960)));
        assert!(clock.observe(progress(2, Some((1, 8))), at(1_970)));
        assert!(TakeoverClock::new(Duration::MAX).observe(WriterProgress::default(), at(0)));
    }
}

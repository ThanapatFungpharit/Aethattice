//! Removing what the authz domain no longer needs: expired snapshot handles (M2 contract §3.3) and
//! revocation records past their retention (§2.5).

use crate::error::AuthzError;
use crate::feed::FEED_PARTITIONS;
use crate::writer::Writer;
use cs_db::DomainPool;
use std::time::Duration;

/// Rows one statement removes.
const BATCH: i64 = 1_000;
/// Time between two rounds, and after one that left something behind.
const PAUSE: Duration = Duration::from_secs(60);
const SHORT_PAUSE: Duration = Duration::from_secs(1);

/// The expression is that of the index `snapshot_handles_expiry_idx`.
const HANDLES: &str = "DELETE FROM snapshot_handles WHERE (tenant_id, handle_id) IN ( \
     SELECT due.tenant_id, due.handle_id FROM generate_series(0, 15) AS bucket, LATERAL ( \
       SELECT tenant_id, handle_id FROM snapshot_handles \
       WHERE (yb_hash_code(tenant_id, handle_id) % 16) = bucket AND expires_at <= now() \
       ORDER BY expires_at LIMIT $1) AS due)";

/// From the oldest record on, up to the first that is too young. The last record of a partition
/// stays: by it a consumer sees that it has missed nothing.
const RECORDS: &str = "DELETE FROM revocation_records WHERE feed_partition = $1 AND sequence <= ( \
     SELECT max(sequence) FROM ( \
       SELECT sequence, bool_and(created_at < now() - make_interval(hours => $2)) \
         OVER (ORDER BY sequence) AS old \
       FROM (SELECT sequence, created_at FROM revocation_records WHERE feed_partition = $1 \
         ORDER BY sequence LIMIT $3) AS oldest) AS aged \
     WHERE old AND sequence < (SELECT next_sequence - 1 FROM revocation_partitions \
       WHERE feed_partition = $1))";

/// Remove one batch of handles, and of records of every partition. True when more may be left.
pub async fn sweep(
    pool: &DomainPool,
    writer: Writer,
    retention_hours: i32,
) -> Result<bool, AuthzError> {
    let handles = pool
        .transaction(move |tx| {
            Box::pin(async move {
                writer.fence(tx).await?;
                let removed = sqlx::query(HANDLES).bind(BATCH / 16);
                Ok(removed.execute(tx.conn()).await?.rows_affected())
            })
        })
        .await?;
    metrics::counter!("cs_authz_swept_rows_total", "table" => "snapshot_handles")
        .increment(handles);
    let mut more = handles >= BATCH.unsigned_abs() / 16;
    for partition in 0..i32::try_from(FEED_PARTITIONS).unwrap_or(0) {
        let records = pool
            .transaction(move |tx| {
                Box::pin(async move {
                    writer.fence(tx).await?;
                    let removed = sqlx::query(RECORDS)
                        .bind(partition)
                        .bind(retention_hours)
                        .bind(BATCH);
                    Ok(removed.execute(tx.conn()).await?.rows_affected())
                })
            })
            .await?;
        metrics::counter!("cs_authz_swept_rows_total", "table" => "revocation_records")
            .increment(records);
        more |= records >= BATCH.unsigned_abs() / 2;
    }
    Ok(more)
}

/// Sweep again and again. Returns when the generation is lost.
pub async fn run(pool: &DomainPool, writer: Writer, retention_hours: i32) -> AuthzError {
    loop {
        let pause = match sweep(pool, writer, retention_hours).await {
            Ok(true) => SHORT_PAUSE,
            Ok(false) => PAUSE,
            Err(error @ AuthzError::Writer(_)) => return error,
            Err(error) => {
                tracing::warn!(%error, "sweeping the authz domain failed");
                PAUSE
            }
        };
        tokio::time::sleep(pause).await;
    }
}

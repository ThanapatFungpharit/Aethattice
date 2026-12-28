//! Ending shares and links whose time is over (M2 contract §5.1): exactly what a manual revoke does,
//! with another reason. Decisions refuse them already before that, by the time in the projected row.

use crate::error::ResourceError;
use crate::folder::BucketingPolicy;
use crate::provisioning::system_write;
use crate::sharing::{self, Ending};
use crate::waiting;
use cs_common::id::{ResourceId, TenantId};
use cs_db::{DbError, DomainPool};
use std::time::Duration;
use uuid::Uuid;

/// The shares of one pass, and as many links. What is left is due in the next one.
const BATCH: i64 = 200;
const BUCKETS: usize = 16;
/// Between two looks for notes of waiting changes that nobody took back.
const SWEEP: Duration = Duration::from_secs(60);

/// Buckets of the expiry indexes, whose expression this repeats.
const DUE: [&str; 2] = [
    "SELECT bucket, due.* FROM generate_series(0, 15) AS bucket, LATERAL ( \
       SELECT tenant_id, resource_id, share_id FROM shares \
       WHERE (yb_hash_code(tenant_id, resource_id) % 16) = bucket \
       AND state = 'active' AND expires_at <= now() ORDER BY expires_at LIMIT $1 OFFSET ($2::bigint[])[bucket + 1]) AS due",
    "SELECT bucket, due.* FROM generate_series(0, 15) AS bucket, LATERAL ( \
       SELECT tenant_id, resource_id, share_id FROM link_shares \
       WHERE (yb_hash_code(tenant_id, token_hash) % 16) = bucket \
       AND state = 'active' AND expires_at <= now() ORDER BY expires_at LIMIT $1 OFFSET ($2::bigint[])[bucket + 1]) AS due",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Expired {
    pub ended: usize,
    /// Left for the next pass after an error.
    pub failed: usize,
    /// More may be due.
    pub more: bool,
}

/// End what is due, one transaction each: they belong to different resources and tenants.
pub async fn end_due(pool: &DomainPool, bucketing: BucketingPolicy) -> Result<Expired, DbError> {
    let mut pass = Expired::default();
    let limit = BATCH / 16;
    for (statement, is_link) in DUE.into_iter().zip([false, true]) {
        // What cannot be ended stays the oldest of its bucket. It must not hide what comes after it.
        let mut skip = [0_i64; BUCKETS];
        loop {
            let due: Vec<(i32, Uuid, Uuid, Uuid)> = pool
                .transaction(move |tx| {
                    Box::pin(async move {
                        Ok(sqlx::query_as(statement)
                            .bind(limit)
                            .bind(skip.as_slice())
                            .fetch_all(tx.conn())
                            .await?)
                    })
                })
                .await?;
            let mut read = [0_i64; BUCKETS];
            let mut left = [0_i64; BUCKETS];
            for (bucket, tenant, resource, share) in due {
                let bucket = usize::try_from(bucket).unwrap_or(0) % BUCKETS;
                read[bucket] += 1;
                match end(pool, bucketing, (tenant, resource, share), is_link).await {
                    Ok(()) => pass.ended += 1,
                    // Revoked meanwhile, or the resource is gone.
                    Err(ResourceError::NotFound) => left[bucket] += 1,
                    Err(error) => {
                        left[bucket] += 1;
                        pass.failed += 1;
                        tracing::warn!(%tenant, %resource, %share, %error, "an expired share was not ended");
                    }
                }
            }
            let full = |bucket: usize| read[bucket] >= limit;
            let mut again = false;
            for (bucket, skip) in skip.iter_mut().enumerate() {
                *skip += left[bucket];
                again |= full(bucket) && left[bucket] > 0;
                pass.more |= full(bucket);
            }
            if !again {
                break;
            }
        }
    }
    Ok(pass)
}

async fn end(
    pool: &DomainPool,
    bucketing: BucketingPolicy,
    (tenant, resource, share): (Uuid, Uuid, Uuid),
    is_link: bool,
) -> Result<(), ResourceError> {
    let invalid = |error: cs_common::id::IdError| {
        ResourceError::from_db(DbError::Invalid(format!("stored ID: {error}")))
    };
    let tenant = TenantId::from_uuid(tenant).map_err(invalid)?;
    let resource = ResourceId::from_uuid(resource).map_err(invalid)?;
    let work = pool.transaction(move |tx| {
        Box::pin(async move {
            let write = system_write(tenant, bucketing);
            if is_link {
                sharing::end_link(tx, &write, resource, share, Ending::Expired).await?;
            } else {
                // The system may also end an ownership.
                sharing::end_share(tx, &write, resource, share, Ending::Expired, true).await?;
            }
            Ok(())
        })
    });
    // The folder may be busy, and the next ones wait for this one.
    let changes = || vec![resource.into_uuid()];
    let ended = waiting::go_first(pool, tenant, share, changes, work).await;
    ended.map_err(ResourceError::from_db)
}

/// End what is due again and again, one pass within `period`.
pub async fn run(pool: &DomainPool, bucketing: BucketingPolicy, period: Duration) {
    // Failed ones come first again, so they must not make the passes follow at once.
    let mut last = std::time::Instant::now();
    let mut swept = last;
    loop {
        if swept.elapsed() >= SWEEP {
            swept = std::time::Instant::now();
            if let Err(error) = waiting::sweep(pool).await {
                tracing::warn!(%error, "sweeping the notes of waiting changes failed");
            }
        }
        match end_due(pool, bucketing).await {
            Ok(pass) => {
                metrics::counter!("cs_resources_shares_expired_total")
                    .increment(u64::try_from(pass.ended).unwrap_or(u64::MAX));
                if pass.more && pass.ended > 0 {
                    continue;
                }
            }
            Err(error) => tracing::warn!(%error, "ending expired shares failed"),
        }
        tokio::time::sleep(period.saturating_sub(last.elapsed())).await;
        last = std::time::Instant::now();
    }
}

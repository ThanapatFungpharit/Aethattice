//! Changes that wait for the row of a busy resource (M2 contract §4.5, rev 35).
//!
//! A write below a resource locks its row shared, a change of the resource exclusively. While shared
//! locks follow each other without a gap, the change would wait for as long as that goes on. So it
//! leaves a note after a while, and writes that are about to begin let it go first. Every statement
//! here is a transaction of its own: nobody holds a lock while waiting.

use crate::fence::Fence;
use cs_common::id::TenantId;
use cs_db::{DbError, DomainPool};
use futures::future::{Either, select};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// A change that has not come through after this time asks others to let it go first.
const PATIENCE: Duration = Duration::from_millis(100);
/// For how long it asks at a time. What a crash leaves behind holds others up no longer than this.
const ASKS_FOR: Duration = Duration::from_secs(3);

/// Run `work`, a transaction on the decision `fence`. While it waits, others let it go first at the
/// rows it changes. `me`: who waits, as given with the decision.
pub async fn go_first<T>(
    pool: &DomainPool,
    tenant: TenantId,
    me: Uuid,
    fence: &Fence,
    work: impl Future<Output = T>,
) -> T {
    let asked = AtomicBool::new(false);
    let asking = async {
        let mut noted = (Vec::new(), Instant::now());
        loop {
            tokio::time::sleep(PATIENCE).await;
            let changes = fence.changed();
            if changes.is_empty() || (changes == noted.0 && noted.1.elapsed() < ASKS_FOR / 2) {
                continue;
            }
            asked.store(true, Ordering::SeqCst);
            match announce(pool, tenant, &changes, me, ASKS_FOR).await {
                Ok(()) => noted = (changes, Instant::now()),
                Err(error) => tracing::warn!(%error, "a waiting change could not be announced"),
            }
        }
    };
    let result = {
        let (work, asking) = (pin!(work), pin!(asking));
        match select(work, asking).await {
            Either::Left((result, _)) => result,
            Either::Right((never, _)) => never,
        }
    };
    if asked.load(Ordering::SeqCst)
        && let Err(error) = withdraw(pool, tenant, &fence.changed(), me).await
    {
        // It ends by itself.
        tracing::warn!(%error, "a waiting change could not be withdrawn");
    }
    result
}

/// Note for `lasts` that `waiter` waits to change `resources`, and drop what others left behind.
pub async fn announce(
    pool: &DomainPool,
    tenant: TenantId,
    resources: &[Uuid],
    waiter: Uuid,
    lasts: Duration,
) -> Result<(), DbError> {
    let (tenant, resources) = (tenant.into_uuid(), resources.to_vec());
    let seconds = lasts.as_secs_f64();
    pool.transaction(move |tx| {
        let resources = resources.clone();
        Box::pin(async move {
            sqlx::query(
                "DELETE FROM waiting_changes \
                 WHERE tenant_id = $1 AND resource_id = ANY($2) AND until < now()",
            )
            .bind(tenant)
            .bind(&resources)
            .execute(tx.conn())
            .await?;
            sqlx::query(
                "INSERT INTO waiting_changes (tenant_id, resource_id, waiter, until) \
                 SELECT $1, resource, $3, now() + $4 * interval '1 second' \
                 FROM unnest($2::uuid[]) AS resource \
                 ON CONFLICT (tenant_id, resource_id, waiter) DO UPDATE SET until = EXCLUDED.until",
            )
            .bind(tenant)
            .bind(&resources)
            .bind(waiter)
            .bind(seconds)
            .execute(tx.conn())
            .await?;
            Ok(())
        })
    })
    .await
}

/// `waiter` does not wait any more.
async fn withdraw(
    pool: &DomainPool,
    tenant: TenantId,
    resources: &[Uuid],
    waiter: Uuid,
) -> Result<(), DbError> {
    let (tenant, resources) = (tenant.into_uuid(), resources.to_vec());
    pool.transaction(move |tx| {
        let resources = resources.clone();
        Box::pin(async move {
            sqlx::query(
                "DELETE FROM waiting_changes \
                 WHERE tenant_id = $1 AND resource_id = ANY($2) AND waiter = $3",
            )
            .bind(tenant)
            .bind(&resources)
            .bind(waiter)
            .execute(tx.conn())
            .await?;
            Ok(())
        })
    })
    .await
}

/// Somebody other than `me` waits to change one of `resources`.
pub async fn others_wait(
    pool: &DomainPool,
    tenant: TenantId,
    resources: &[Uuid],
    me: Uuid,
) -> Result<bool, DbError> {
    let (tenant, resources) = (tenant.into_uuid(), resources.to_vec());
    pool.transaction(move |tx| {
        let resources = resources.clone();
        Box::pin(async move {
            Ok(sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM waiting_changes WHERE tenant_id = $1 \
                 AND resource_id = ANY($2) AND waiter <> $3 AND until > now())",
            )
            .bind(tenant)
            .bind(resources)
            .bind(me)
            .fetch_one(tx.conn())
            .await?)
        })
    })
    .await
}

//! Changes that wait for the row of a busy resource (M2 contract §4.5, rev 35).
//!
//! A write below a resource locks its row shared, a change of the resource exclusively. While shared
//! locks follow each other without a gap, the change would wait for as long as that goes on. So it
//! leaves a note after a while, and writes that are about to begin let it go first. Every statement
//! here is a transaction of its own: nobody holds a lock while waiting.

use cs_common::id::TenantId;
use cs_db::{DbError, DomainPool};
use futures::future::{Either, select};
use std::pin::pin;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// A change that has not come through after this time asks others to let it go first.
const PATIENCE: Duration = Duration::from_millis(100);
/// For how long it asks at a time. What a crash leaves behind holds others up no longer than this.
const ASKS_FOR: Duration = Duration::from_secs(3);

/// Run `work`, a transaction. While it waits, others let it go first at the resources it changes:
/// `changes` tells them, as far as it has come. `me`: who waits, as given with the decision.
pub async fn go_first<T>(
    pool: &DomainPool,
    tenant: TenantId,
    me: Uuid,
    changes: impl Fn() -> Vec<Uuid>,
    work: impl Future<Output = T>,
) -> T {
    let mut work = pin!(work);
    let mut notes = Notes {
        pool,
        tenant,
        me,
        on: Vec::new(),
    };
    let mut renewed = Instant::now();
    let result = loop {
        let pause = pin!(tokio::time::sleep(PATIENCE));
        if let Either::Left((result, _)) = select(work.as_mut(), pause).await {
            break result;
        }
        let changes = changes();
        if changes.is_empty() || (changes == notes.on && renewed.elapsed() < ASKS_FOR / 2) {
            continue;
        }
        notes.on.clone_from(&changes);
        renewed = Instant::now();
        let noting = pin!(announce(pool, tenant, &changes, me, ASKS_FOR));
        let (done, noted) = match select(work.as_mut(), noting).await {
            // The note may be on its way, so it cannot be taken back before it is there.
            Either::Left((result, noting)) => (Some(result), noting.await),
            Either::Right((noted, _)) => (None, noted),
        };
        if let Err(error) = noted {
            tracing::warn!(%error, "a waiting change could not be announced");
        }
        if let Some(result) = done {
            break result;
        }
    };
    let on = std::mem::take(&mut notes.on);
    if !on.is_empty() {
        forget(pool, tenant, on, me).await;
    }
    result
}

/// The notes of a change that has not ended.
struct Notes<'a> {
    pool: &'a DomainPool,
    tenant: TenantId,
    me: Uuid,
    on: Vec<Uuid>,
}

impl Drop for Notes<'_> {
    /// The request was given up, by a client that went away for example.
    fn drop(&mut self) {
        let on = std::mem::take(&mut self.on);
        if on.is_empty() {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let (pool, tenant, me) = (self.pool.clone(), self.tenant, self.me);
            runtime.spawn(async move { forget(&pool, tenant, on, me).await });
        }
    }
}

async fn forget(pool: &DomainPool, tenant: TenantId, on: Vec<Uuid>, me: Uuid) {
    if let Err(error) = withdraw(pool, tenant, &on, me).await {
        // It ends by itself.
        tracing::warn!(%error, "a waiting change could not be withdrawn");
    }
}

/// Remove what crashes have left behind. The table holds a few rows, so this reads all of it.
pub async fn sweep(pool: &DomainPool) -> Result<u64, DbError> {
    pool.transaction(|tx| {
        Box::pin(async move {
            let sql = "DELETE FROM waiting_changes WHERE until < now() - interval '1 minute'";
            Ok(sqlx::query(sql).execute(tx.conn()).await?.rows_affected())
        })
    })
    .await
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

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
use tokio::task::JoinHandle;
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
        pool: pool.clone(),
        tenant,
        me,
        on: Vec::new(),
        noting: None,
    };
    loop {
        let pause = pin!(tokio::time::sleep(PATIENCE));
        match select(work.as_mut(), pause).await {
            Either::Left((result, _)) => return result,
            Either::Right(_) => notes.keep(changes()),
        }
    }
}

/// The notes of a change. They go when this is dropped, in the background: neither the answer to a
/// request waits for that, nor does it matter whether the request was given up.
struct Notes {
    pool: DomainPool,
    tenant: TenantId,
    me: Uuid,
    on: Vec<Uuid>,
    /// When the last note began, and the task that writes it.
    noting: Option<(Instant, JoinHandle<()>)>,
}

impl Notes {
    /// Have a note on each of `changes` that does not end soon.
    fn keep(&mut self, changes: Vec<Uuid>) {
        if let Some((since, task)) = &self.noting
            && (!task.is_finished() || (changes == self.on && since.elapsed() < ASKS_FOR / 2))
        {
            return;
        }
        if changes.is_empty() {
            return;
        }
        self.on.clone_from(&changes);
        let (pool, tenant, me) = (self.pool.clone(), self.tenant, self.me);
        let task = tokio::spawn(async move {
            if let Err(error) = announce(&pool, tenant, &changes, me, ASKS_FOR).await {
                tracing::warn!(%error, "a waiting change could not be announced");
            }
        });
        self.noting = Some((Instant::now(), task));
    }
}

impl Drop for Notes {
    fn drop(&mut self) {
        let Some((_, noting)) = self.noting.take() else {
            return;
        };
        let (pool, tenant, me) = (self.pool.clone(), self.tenant, self.me);
        let on = std::mem::take(&mut self.on);
        // Without a runtime the process is ending, and the notes end by themselves.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                // It cannot be taken back before it is there.
                let _ = noting.await;
                if let Err(error) = withdraw(&pool, tenant, &on, me).await {
                    tracing::warn!(%error, "a waiting change could not be withdrawn");
                }
            });
        }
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

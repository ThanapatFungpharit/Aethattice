//! Changes that wait for the row of a busy resource (M2 contract §4.5, rev 35).
//!
//! A write below a resource locks its row shared, a change of the resource exclusively. While shared
//! locks follow each other without a gap, the change would wait for as long as that goes on. So it
//! leaves a note after a while, and writes that are about to begin let it go first. Every statement
//! here is a transaction of its own: nobody holds a lock while waiting.

use cs_common::id::{ResourceId, TenantId};
use cs_db::{DbError, DomainPool};
use std::time::Duration;
use uuid::Uuid;

/// Note for `lasts` that `waiter` waits to change `resource`, and drop what others left behind.
pub async fn announce(
    pool: &DomainPool,
    tenant: TenantId,
    resource: ResourceId,
    waiter: Uuid,
    lasts: Duration,
) -> Result<(), DbError> {
    let (tenant, resource) = (tenant.into_uuid(), resource.into_uuid());
    let seconds = lasts.as_secs_f64();
    pool.transaction(move |tx| {
        Box::pin(async move {
            sqlx::query(
                "DELETE FROM waiting_changes \
                 WHERE tenant_id = $1 AND resource_id = $2 AND until < now()",
            )
            .bind(tenant)
            .bind(resource)
            .execute(tx.conn())
            .await?;
            sqlx::query(
                "INSERT INTO waiting_changes (tenant_id, resource_id, waiter, until) \
                 VALUES ($1, $2, $3, now() + $4 * interval '1 second') \
                 ON CONFLICT (tenant_id, resource_id, waiter) DO UPDATE SET until = EXCLUDED.until",
            )
            .bind(tenant)
            .bind(resource)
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
pub async fn withdraw(
    pool: &DomainPool,
    tenant: TenantId,
    resource: ResourceId,
    waiter: Uuid,
) -> Result<(), DbError> {
    let (tenant, resource) = (tenant.into_uuid(), resource.into_uuid());
    pool.transaction(move |tx| {
        Box::pin(async move {
            sqlx::query(
                "DELETE FROM waiting_changes \
                 WHERE tenant_id = $1 AND resource_id = $2 AND waiter = $3",
            )
            .bind(tenant)
            .bind(resource)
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

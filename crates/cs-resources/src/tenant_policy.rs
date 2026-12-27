//! What a tenant allows for sharing (spec §6.5; M2 contract §8.6). A share locks the row `FOR SHARE`
//! and a change locks it `FOR UPDATE`, so no share commits after a `deny` on the old value.

use crate::error::ResourceError;
use crate::hierarchy::{self, WriteContext};
use cs_common::id::{ResourceId, TenantId};
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantPolicy {
    /// Shares to guests.
    pub external_sharing: bool,
    pub link_sharing: bool,
    pub version: i64,
}

async fn load(
    tx: &mut DomainTx,
    tenant: TenantId,
    lock: &'static str,
) -> Result<TenantPolicy, DbError> {
    let sql = format!(
        "SELECT external_sharing = 'allow', link_sharing = 'allow', version \
         FROM tenant_policies WHERE tenant_id = $1 {lock}"
    );
    let read = async |tx: &mut DomainTx| {
        let row: Option<(bool, bool, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(sql.clone()))
            .bind(tenant.as_uuid())
            .fetch_optional(tx.conn())
            .await?;
        Ok::<_, DbError>(row)
    };
    let mut row = read(tx).await?;
    if row.is_none() {
        // A row that does not exist cannot be locked.
        sqlx::query("INSERT INTO tenant_policies (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(tenant.as_uuid())
            .execute(tx.conn())
            .await?;
        row = read(tx).await?;
    }
    let (external_sharing, link_sharing, version) =
        row.ok_or_else(|| DbError::Invalid("the tenant policy disappeared".into()))?;
    Ok(TenantPolicy {
        external_sharing,
        link_sharing,
        version,
    })
}

/// The policy, which stays as it is until the transaction ends.
pub async fn read(tx: &mut DomainTx, tenant: TenantId) -> Result<TenantPolicy, DbError> {
    load(tx, tenant, "FOR SHARE").await
}

/// [`change`] on a decision about the `core.tenant` resource: external and link sharing.
pub async fn administer(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    tenant_resource: ResourceId,
    (external_sharing, link_sharing): (Option<bool>, Option<bool>),
    expected_version: i64,
) -> Result<TenantPolicy, DbError> {
    hierarchy::lock_target(tx, ctx, tenant_resource).await?;
    let expected = Some(expected_version);
    change(tx, ctx.tenant, external_sharing, link_sharing, expected).await
}

/// Change the given fields. The caller has checked the decision's rows. `expected_version` is the
/// caller's `If-Match`.
pub async fn change(
    tx: &mut DomainTx,
    tenant: TenantId,
    external_sharing: Option<bool>,
    link_sharing: Option<bool>,
    expected_version: Option<i64>,
) -> Result<TenantPolicy, DbError> {
    let before = load(tx, tenant, "FOR UPDATE").await?;
    if expected_version.is_some_and(|version| version != before.version) {
        return Err(ResourceError::PreconditionFailed.into());
    }
    let mut after = TenantPolicy {
        external_sharing: external_sharing.unwrap_or(before.external_sharing),
        link_sharing: link_sharing.unwrap_or(before.link_sharing),
        version: before.version,
    };
    if after == before {
        return Ok(before);
    }
    after.version += 1;
    let text = |allowed| if allowed { "allow" } else { "deny" };
    sqlx::query(
        "UPDATE tenant_policies SET external_sharing = $2, link_sharing = $3, version = $4, \
         modified_at = now() WHERE tenant_id = $1",
    )
    .bind(tenant.as_uuid())
    .bind(text(after.external_sharing))
    .bind(text(after.link_sharing))
    .bind(after.version)
    .execute(tx.conn())
    .await?;
    Ok(after)
}

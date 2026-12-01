//! Folder entries, sibling-name uniqueness, bucket layout and size sub-counters
//! (spec §18.3, §19.3; M2 contract §3, §7.1).
//!
//! - Entries are derived from the resource row: [`link`] inserts them with `INSERT … SELECT`
//!   from the (already written) row, [`unlink`] deletes them by exact key using the (not yet
//!   rewritten) row. Every mutation therefore re-keys its entry once (`modified_at` changes).
//! - Every entry write reads `folder_layout` `FOR SHARE` inside its transaction and writes
//!   according to the layout read under that lock ([R9]), dual-writing while the folder is
//!   being re-bucketed ([`crate::layout`]).
//! - Names: `folder_names` holds the name of every creating, active or purging child.
//! - Size: one of 16 sub-counters (`hash(entry_id) mod 16`) changes per entry insert / removal,
//!   never a single parent counter (26-3).

use crate::error::{ResourceError, fail};
use crate::model::{Resource, ResourceState, hash_mod, stable_hash};
use cs_common::id::{ResourceId, TenantId};
use cs_db::{DbError, DomainTx};

/// Number of size sub-counters per folder ([R17]).
pub const SIZE_SHARDS: u32 = 16;

/// Create the layout row of a new container (one bucket, stable).
pub async fn create_layout(
    tx: &mut DomainTx,
    tenant: TenantId,
    container: ResourceId,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO folder_layout (tenant_id, parent_id) VALUES ($1, $2) \
         ON CONFLICT (tenant_id, parent_id) DO NOTHING",
    )
    .bind(tenant.as_uuid())
    .bind(container.as_uuid())
    .execute(tx.conn())
    .await?;
    Ok(())
}

fn visible(state: ResourceState) -> bool {
    !state.is_invisible()
}

const INSERT_NAME: &str = "INSERT INTO folder_entries (tenant_id, parent_id, bucket, name_key, entry_id, name, type_name, state_visible, trashed, modified_at) \
     SELECT tenant_id, $2, $3, name_key, resource_id, name, type_name, $5, $6, modified_at FROM resources WHERE tenant_id = $1 AND resource_id = $4";
const INSERT_MODIFIED: &str = "INSERT INTO folder_entries_modified (tenant_id, parent_id, bucket, modified_at, entry_id, name, name_key, type_name, state_visible, trashed) \
     SELECT tenant_id, $2, $3, modified_at, resource_id, name, name_key, type_name, $5, $6 FROM resources WHERE tenant_id = $1 AND resource_id = $4";
const INSERT_TYPE: &str = "INSERT INTO folder_entries_type (tenant_id, parent_id, bucket, type_name, name_key, entry_id, name, state_visible, trashed, modified_at) \
     SELECT tenant_id, $2, $3, type_name, name_key, resource_id, name, $5, $6, modified_at FROM resources WHERE tenant_id = $1 AND resource_id = $4";
// While a layout is changing, the writer's version wins over any copy of the same key.
const UPSERT_NAME: &str = " ON CONFLICT (tenant_id, parent_id, bucket, name_key, entry_id) DO UPDATE SET name = EXCLUDED.name, \
     type_name = EXCLUDED.type_name, state_visible = EXCLUDED.state_visible, trashed = EXCLUDED.trashed, modified_at = EXCLUDED.modified_at";
const UPSERT_MODIFIED: &str = " ON CONFLICT (tenant_id, parent_id, bucket, modified_at, entry_id) DO UPDATE SET name = EXCLUDED.name, \
     name_key = EXCLUDED.name_key, type_name = EXCLUDED.type_name, state_visible = EXCLUDED.state_visible, trashed = EXCLUDED.trashed";
const UPSERT_TYPE: &str = " ON CONFLICT (tenant_id, parent_id, bucket, type_name, name_key, entry_id) DO UPDATE SET name = EXCLUDED.name, \
     state_visible = EXCLUDED.state_visible, trashed = EXCLUDED.trashed, modified_at = EXCLUDED.modified_at";

/// Insert the entry rows of `r` under its parent. The row must already be written. Follows
/// the layout read `FOR SHARE` ([R9]): one bucket when stable, old and new buckets while
/// migrating (dual write), the new bucket once switched.
pub async fn link(tx: &mut DomainTx, r: &Resource) -> Result<(), DbError> {
    let Some(parent) = r.parent_id else {
        return Ok(());
    };
    let layout = crate::layout::for_write(tx, r.tenant_id, parent).await?;
    let h = stable_hash(r.resource_id.as_uuid());
    let (t, p, id) = (
        r.tenant_id.as_uuid(),
        parent.as_uuid(),
        r.resource_id.as_uuid(),
    );
    let vis = visible(r.state);
    let trashed = r.state == ResourceState::Trashed;
    let stable = layout.is_stable();
    for bucket in layout.write_buckets(h) {
        for (ins, ups) in [
            (INSERT_NAME, UPSERT_NAME),
            (INSERT_MODIFIED, UPSERT_MODIFIED),
            (INSERT_TYPE, UPSERT_TYPE),
        ] {
            let sql = if stable {
                ins.to_owned()
            } else {
                format!("{ins}{ups}")
            };
            let n = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(t)
                .bind(p)
                .bind(bucket)
                .bind(id)
                .bind(vis)
                .bind(trashed)
                .execute(tx.conn())
                .await?
                .rows_affected();
            if n != 1 {
                return Err(DbError::Invalid("folder entry source row missing".into()));
            }
        }
    }
    Ok(())
}

/// Delete the entry rows of `r` (its current, not yet rewritten state) under its parent,
/// in every bucket the layout read `FOR SHARE` says it may occupy ([R9]).
pub async fn unlink(tx: &mut DomainTx, r: &Resource) -> Result<(), DbError> {
    let Some(parent) = r.parent_id else {
        return Ok(());
    };
    let layout = crate::layout::for_write(tx, r.tenant_id, parent).await?;
    let h = stable_hash(r.resource_id.as_uuid());
    let (t, p, id) = (
        r.tenant_id.as_uuid(),
        parent.as_uuid(),
        r.resource_id.as_uuid(),
    );
    for (bucket, required) in layout.delete_buckets(h) {
        let n1 = sqlx::query(
            "DELETE FROM folder_entries WHERE tenant_id = $1 AND parent_id = $2 AND bucket = $3 AND name_key = $4 AND entry_id = $5",
        )
        .bind(t)
        .bind(p)
        .bind(bucket)
        .bind(&r.name_key)
        .bind(id)
        .execute(tx.conn())
        .await?
        .rows_affected();
        let n2 = sqlx::query(
            "DELETE FROM folder_entries_modified WHERE tenant_id = $1 AND parent_id = $2 AND bucket = $3 \
             AND modified_at = (SELECT modified_at FROM resources WHERE tenant_id = $1 AND resource_id = $4) AND entry_id = $4",
        )
        .bind(t)
        .bind(p)
        .bind(bucket)
        .bind(id)
        .execute(tx.conn())
        .await?
        .rows_affected();
        let n3 = sqlx::query(
            "DELETE FROM folder_entries_type WHERE tenant_id = $1 AND parent_id = $2 AND bucket = $3 AND type_name = $4 \
             AND name_key = $5 AND entry_id = $6",
        )
        .bind(t)
        .bind(p)
        .bind(bucket)
        .bind(&r.type_name)
        .bind(&r.name_key)
        .bind(id)
        .execute(tx.conn())
        .await?
        .rows_affected();
        let ok = if required {
            (n1, n2, n3) == (1, 1, 1)
        } else {
            n1 <= 1 && n2 <= 1 && n3 <= 1
        };
        if !ok {
            return Err(DbError::Invalid(format!(
                "folder entries of {} out of sync ({n1}, {n2}, {n3})",
                r.resource_id
            )));
        }
    }
    Ok(())
}

/// Adjust the size sub-counter of `parent` for `entry` by `delta`.
pub async fn add_size(
    tx: &mut DomainTx,
    tenant: TenantId,
    parent: ResourceId,
    entry: ResourceId,
    delta: i64,
) -> Result<(), DbError> {
    let shard = hash_mod(entry.as_uuid(), SIZE_SHARDS);
    sqlx::query(
        "INSERT INTO folder_size_shards (tenant_id, parent_id, shard, entry_count) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (tenant_id, parent_id, shard) DO UPDATE SET entry_count = folder_size_shards.entry_count + $4",
    )
    .bind(tenant.as_uuid())
    .bind(parent.as_uuid())
    .bind(shard)
    .bind(delta)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Estimated entry count of a folder (sum of the sub-counters).
pub async fn size_estimate(
    tx: &mut DomainTx,
    tenant: TenantId,
    parent: ResourceId,
) -> Result<i64, DbError> {
    let mut sum = 0i64;
    for shard in 0..SIZE_SHARDS {
        let shard = i32::try_from(shard).unwrap_or(0);
        let n: Option<i64> = sqlx::query_scalar(
            "SELECT entry_count FROM folder_size_shards WHERE tenant_id = $1 AND parent_id = $2 AND shard = $3",
        )
        .bind(tenant.as_uuid())
        .bind(parent.as_uuid())
        .bind(shard)
        .fetch_optional(tx.conn())
        .await?;
        sum += n.unwrap_or(0);
    }
    Ok(sum)
}

/// Reserve `name_key` under `parent` for `entry`. Taken by another child → `name_exists`.
pub async fn claim_name(
    tx: &mut DomainTx,
    tenant: TenantId,
    parent: ResourceId,
    name_key: &[u8],
    entry: ResourceId,
) -> Result<(), DbError> {
    let inserted: Option<bool> = sqlx::query_scalar(
        "INSERT INTO folder_names (tenant_id, parent_id, name_key, entry_id) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (tenant_id, parent_id, name_key) DO NOTHING RETURNING true",
    )
    .bind(tenant.as_uuid())
    .bind(parent.as_uuid())
    .bind(name_key)
    .bind(entry.as_uuid())
    .fetch_optional(tx.conn())
    .await?;
    if inserted.is_some() {
        return Ok(());
    }
    let holder: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT entry_id FROM folder_names WHERE tenant_id = $1 AND parent_id = $2 AND name_key = $3",
    )
    .bind(tenant.as_uuid())
    .bind(parent.as_uuid())
    .bind(name_key)
    .fetch_optional(tx.conn())
    .await?;
    if holder == Some(entry.into_uuid()) {
        return Ok(());
    }
    fail(ResourceError::NameExists)
}

/// Release `name_key` under `parent` if `entry` holds it.
pub async fn release_name(
    tx: &mut DomainTx,
    tenant: TenantId,
    parent: ResourceId,
    name_key: &[u8],
    entry: ResourceId,
) -> Result<(), DbError> {
    sqlx::query(
        "DELETE FROM folder_names WHERE tenant_id = $1 AND parent_id = $2 AND name_key = $3 AND entry_id = $4",
    )
    .bind(tenant.as_uuid())
    .bind(parent.as_uuid())
    .bind(name_key)
    .bind(entry.as_uuid())
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// One child reference read from a folder's entries (all states).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildRef {
    pub resource_id: ResourceId,
    pub type_name: String,
}

/// Every child entry of `parent` (including invisible and trashed ones), for subtree walks.
pub async fn children(
    tx: &mut DomainTx,
    tenant: TenantId,
    parent: ResourceId,
) -> Result<Vec<ChildRef>, DbError> {
    let rows: Vec<(uuid::Uuid, String)> = sqlx::query_as(
        "SELECT entry_id, type_name FROM folder_entries WHERE tenant_id = $1 AND parent_id = $2",
    )
    .bind(tenant.as_uuid())
    .bind(parent.as_uuid())
    .fetch_all(tx.conn())
    .await?;
    rows.into_iter()
        .map(|(id, type_name)| {
            Ok(ChildRef {
                resource_id: ResourceId::from_uuid(id)
                    .map_err(|_| DbError::Invalid("corrupt folder entry id".into()))?,
                type_name,
            })
        })
        .collect()
}

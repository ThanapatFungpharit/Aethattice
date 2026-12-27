//! Folder entries, bucket layout and size counters (spec §19.3; M2 contract §1.1, §1.3, §6).
//!
//! Every container has a `folder_layout` row from its activation. Entry writes read it `FOR SHARE`,
//! so a rebucket cannot switch or finish the layout while a write that used the old one is open.

use crate::events;
use crate::model::Resource;
use cs_common::config::{Policy, PolicyKey};
use cs_common::id::{ResourceId, TenantId};
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};

/// Most buckets a folder can have (§6, §11).
pub const MAX_BUCKETS: i32 = 64;

/// When an insert reports its folder as a candidate for more buckets (§6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BucketingPolicy {
    sub_rows: i64,
    /// One sub-row's share of the size threshold.
    entries_per_sub_row: i64,
    /// One sub-row's share of the inserts in a rate window.
    inserts_per_sub_row: i64,
    window_secs: i64,
    entries: i64,
    inserts_per_window: i64,
}

impl BucketingPolicy {
    pub fn from_policy(policy: &Policy) -> Self {
        let window_secs = policy.get(PolicyKey::WriteRateBucketingWindowSecs);
        Self::new(
            policy.get(PolicyKey::FolderSizeSubRows),
            policy.get(PolicyKey::FolderBucketingSizeThreshold),
            policy.get(PolicyKey::WriteRateBucketingThresholdPerSec) * window_secs,
            window_secs,
        )
    }

    fn new(sub_rows: i64, entries: i64, inserts_per_window: i64, window_secs: i64) -> Self {
        let sub_rows = sub_rows.max(1);
        let share = |total: i64| (total + sub_rows - 1) / sub_rows;
        Self {
            sub_rows,
            entries_per_sub_row: share(entries),
            inserts_per_sub_row: share(inserts_per_window),
            window_secs,
            entries,
            inserts_per_window,
        }
    }

    /// Whether the folder as a whole has reached a threshold (§6).
    pub(crate) async fn is_reached(
        &self,
        tx: &mut DomainTx,
        tenant: TenantId,
        folder: ResourceId,
    ) -> Result<bool, DbError> {
        let (entries, inserts): (i64, i64) = sqlx::query_as(
            "SELECT coalesce(sum(entry_count), 0)::bigint, coalesce(sum(window_inserts) \
             FILTER (WHERE window_start > now() - make_interval(secs => $4)), 0)::bigint \
             FROM folder_size_counters \
             WHERE tenant_id = $1 AND parent_id = $2 AND sub_row = ANY($3)",
        )
        .bind(tenant.as_uuid())
        .bind(folder.as_uuid())
        // Every sub-row a policy allows, as the number may have been changed.
        .bind((0..64).collect::<Vec<i32>>())
        .bind(self.window_secs as f64)
        .fetch_one(tx.conn())
        .await?;
        Ok(entries >= self.entries || inserts >= self.inserts_per_window)
    }

    /// Thresholds below the policy ranges, so tests reach them with few inserts.
    #[doc(hidden)]
    pub fn for_tests(
        sub_rows: i64,
        entries: i64,
        inserts_per_window: i64,
        window_secs: i64,
    ) -> Self {
        Self::new(sub_rows, entries, inserts_per_window, window_secs)
    }
}

/// Payload of `resources.folder.bucketing_candidate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketingCandidate {
    pub tenant_id: TenantId,
    pub folder_id: ResourceId,
}

/// `hash(entry_id) mod B`: the first 8 bytes of BLAKE3, big-endian.
pub fn bucket_of(entry: ResourceId, bucket_count: i32) -> i32 {
    let hash = blake3::hash(entry.as_uuid().as_bytes());
    let mut first_eight_bytes = [0u8; 8];
    first_eight_bytes.copy_from_slice(&hash.as_bytes()[..8]);
    let count = u64::try_from(bucket_count).unwrap_or(1).max(1);
    i32::try_from(u64::from_be_bytes(first_eight_bytes) % count).unwrap_or(0)
}

/// The one-bucket layout of a new container.
pub(crate) async fn create_layout(
    tx: &mut DomainTx,
    tenant: TenantId,
    folder: ResourceId,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO folder_layout (tenant_id, parent_id, bucket_count) VALUES ($1, $2, 1)",
    )
    .bind(tenant.as_uuid())
    .bind(folder.as_uuid())
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// The bucket counts an existing entry may be stored under. The last one takes new entries.
async fn lock_layout(
    tx: &mut DomainTx,
    tenant: TenantId,
    folder: ResourceId,
) -> Result<Vec<i32>, DbError> {
    let layout: Option<(i32, Option<i32>)> = sqlx::query_as(
        "SELECT bucket_count, rebucket_to FROM folder_layout \
         WHERE tenant_id = $1 AND parent_id = $2 FOR SHARE",
    )
    .bind(tenant.as_uuid())
    .bind(folder.as_uuid())
    .fetch_optional(tx.conn())
    .await?;
    let (current, next) =
        layout.ok_or_else(|| DbError::Invalid(format!("folder {folder} has no layout")))?;
    Ok(std::iter::once(current).chain(next).collect())
}

/// Write the entry of `resource` under its parent. `modified_at` is the transaction's time, the
/// same the resource row gets.
pub(crate) async fn put_entry(
    tx: &mut DomainTx,
    resource: &Resource,
    container: bool,
) -> Result<(), DbError> {
    let Some(parent) = resource.parent_id else {
        return Ok(());
    };
    let layouts = lock_layout(tx, resource.tenant_id, parent).await?;
    let bucket_count = layouts.last().copied().unwrap_or(1);
    sqlx::query(
        "INSERT INTO folder_entries (tenant_id, parent_id, bucket, sort_key, entry_id, name, \
         type_name, container, state, modified_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())",
    )
    .bind(resource.tenant_id.as_uuid())
    .bind(parent.as_uuid())
    .bind(bucket_of(resource.resource_id, bucket_count))
    .bind(&resource.sort_key)
    .bind(resource.resource_id.as_uuid())
    .bind(&resource.name)
    .bind(&resource.type_name)
    .bind(container)
    .bind(resource.state.as_str())
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Delete the entry of `resource`, given as it was before the change. During a rebucket the entry
/// is in exactly one of the two layouts.
pub(crate) async fn delete_entry(tx: &mut DomainTx, resource: &Resource) -> Result<(), DbError> {
    let Some(parent) = resource.parent_id else {
        return Ok(());
    };
    let layouts = lock_layout(tx, resource.tenant_id, parent).await?;
    for bucket_count in layouts {
        let deleted = sqlx::query(
            "DELETE FROM folder_entries WHERE tenant_id = $1 AND parent_id = $2 AND bucket = $3 \
             AND sort_key = $4 AND entry_id = $5",
        )
        .bind(resource.tenant_id.as_uuid())
        .bind(parent.as_uuid())
        .bind(bucket_of(resource.resource_id, bucket_count))
        .bind(&resource.sort_key)
        .bind(resource.resource_id.as_uuid())
        .execute(tx.conn())
        .await?
        .rows_affected();
        if deleted == 1 {
            return Ok(());
        }
    }
    Err(DbError::Invalid(format!(
        "folder entry of {} is missing",
        resource.resource_id
    )))
}

fn random_sub_row(policy: &BucketingPolicy) -> Result<i32, DbError> {
    let last = u64::try_from(policy.sub_rows - 1).unwrap_or(0);
    Ok(i32::try_from(cs_crypto::rand::u64_inclusive(last)?).unwrap_or(0))
}

/// Count an entry added to `folder` in one random sub-row. Returns whether the sub-row has reached
/// its share of a threshold and has not reported that threshold in this window (§6).
///
/// Size is "at or above", not "just reached": a folder above the threshold reports again in every
/// window with inserts, so no report is ever the only chance.
pub(crate) async fn count_insert(
    tx: &mut DomainTx,
    tenant: TenantId,
    folder: ResourceId,
    policy: &BucketingPolicy,
) -> Result<bool, DbError> {
    let sub_row = random_sub_row(policy)?;
    let (entry_count, window_inserts, size_reported, rate_reported): (i64, i64, bool, bool) =
        sqlx::query_as(
            "INSERT INTO folder_size_counters AS c (tenant_id, parent_id, sub_row, entry_count, window_inserts) \
             VALUES ($1, $2, $3, 1, 1) \
             ON CONFLICT (tenant_id, parent_id, sub_row) DO UPDATE SET \
               entry_count = c.entry_count + 1, \
               window_inserts = CASE WHEN c.window_start <= now() - make_interval(secs => $4) \
                                     THEN 1 ELSE c.window_inserts + 1 END, \
               window_start = CASE WHEN c.window_start <= now() - make_interval(secs => $4) \
                                   THEN now() ELSE c.window_start END \
             RETURNING entry_count, window_inserts, \
               size_reported_window IS NOT DISTINCT FROM window_start, \
               rate_reported_window IS NOT DISTINCT FROM window_start",
        )
        .bind(tenant.as_uuid())
        .bind(folder.as_uuid())
        .bind(sub_row)
        .bind(policy.window_secs as f64)
        .fetch_one(tx.conn())
        .await?;
    let size = !size_reported && entry_count >= policy.entries_per_sub_row;
    let rate = !rate_reported && window_inserts >= policy.inserts_per_sub_row;
    if !size && !rate {
        return Ok(false);
    }
    // The insert above holds the row's lock.
    sqlx::query(
        "UPDATE folder_size_counters SET \
           size_reported_window = CASE WHEN $4 THEN window_start ELSE size_reported_window END, \
           rate_reported_window = CASE WHEN $5 THEN window_start ELSE rate_reported_window END \
         WHERE tenant_id = $1 AND parent_id = $2 AND sub_row = $3",
    )
    .bind(tenant.as_uuid())
    .bind(folder.as_uuid())
    .bind(sub_row)
    .bind(size)
    .bind(rate)
    .execute(tx.conn())
    .await?;
    Ok(true)
}

/// Count an entry removed from `folder`.
pub(crate) async fn count_removal(
    tx: &mut DomainTx,
    tenant: TenantId,
    folder: ResourceId,
    policy: &BucketingPolicy,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO folder_size_counters AS c (tenant_id, parent_id, sub_row, entry_count) \
         VALUES ($1, $2, $3, -1) \
         ON CONFLICT (tenant_id, parent_id, sub_row) DO UPDATE SET entry_count = c.entry_count - 1",
    )
    .bind(tenant.as_uuid())
    .bind(folder.as_uuid())
    .bind(random_sub_row(policy)?)
    .execute(tx.conn())
    .await?;
    Ok(())
}

pub(crate) async fn report_candidate(
    tx: &mut DomainTx,
    tenant: TenantId,
    folder: ResourceId,
) -> Result<(), DbError> {
    let payload = BucketingCandidate {
        tenant_id: tenant,
        folder_id: folder,
    };
    events::append(tx, tenant, folder, events::BUCKETING_CANDIDATE, &payload).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doubling_the_buckets_keeps_an_entry_or_moves_it_by_the_old_count() {
        for _ in 0..200 {
            let entry = ResourceId::generate().unwrap();
            assert_eq!(bucket_of(entry, 1), 0);
            let (old, new) = (bucket_of(entry, 32), bucket_of(entry, 64));
            assert!(new == old || new == old + 32);
        }
    }

    #[test]
    fn default_thresholds_are_shared_over_the_sub_rows() {
        let policy = BucketingPolicy::from_policy(&Policy::default());
        assert_eq!(policy, BucketingPolicy::new(16, 100_000, 10_000, 10));
        assert_eq!(
            (policy.entries_per_sub_row, policy.inserts_per_sub_row),
            (6_250, 625)
        );
    }
}

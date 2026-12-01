//! Folder bucket layouts and online re-bucketing (spec §19.3; M2 contract §7.1 `[R9]` `[OP-2]`).
//!
//! - B = 1 (bucket 0) below the threshold (policy, default 100,000 entries), else B = 64
//!   (policy `listing_buckets`); bucket = `hash(entry_id) mod B`. Grow when the size estimate
//!   (sum of the 16 `folder_size_shards`, 26-3) reaches the threshold; shrink back to B = 1
//!   below threshold / 4 (hysteresis).
//! - Layout states: `stable` (B = `buckets`), `migrating` (`buckets` → `target_buckets`,
//!   readers use the old layout, writers dual-write), `switched` (readers and writers use the
//!   new layout; old-only rows are being removed), then `stable` again with B = target.
//! - Old and new rows share the folder-entry tables (design, TL-accepted): a row belongs to a
//!   layout of B buckets iff `bucket == hash(entry_id) mod B`. Readers and the copier keep
//!   only the rows valid for the layout they use, so stored buckets are always exactly
//!   `hash mod B` and an entry whose old and new bucket coincide has one row serving both.
//! - `[R9]` Every folder-entry write reads `folder_layout` `FOR SHARE` in its transaction and
//!   writes according to the state read under that lock; state changes take it `FOR UPDATE`.
//!   Listing reads take it `FOR SHARE` too, so old-only rows are never removed under a reader
//!   that still uses the old layout.
//! - The copier works in batches recorded in a `bulk_operations` row (kind `rebucket`),
//!   locking the source rows `FOR UPDATE` so a concurrent writer and the copier serialize per
//!   entry. The switch happens only after a final verification pass under the `FOR UPDATE`
//!   lock (every table: the set of rows valid for the old layout equals the set valid for the
//!   new one, which implies equal counts per bucket). A failed verification removes the new
//!   rows and restarts the copy; it never switches.

use crate::bulk::derived_operation_id;
use crate::error::{ResourceError, fail};
use crate::model::stable_hash;
use crate::policy::ResourcesPolicy;
use crate::service::ResourceService;
use cs_common::id::{ResourceId, TenantId};
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use uuid::Uuid;

/// Rows per copier / cleanup batch.
pub const REBUCKET_BATCH: i64 = 100;

/// Bucketing thresholds (policy values; tests may use reduced ones, contract OP-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutPolicy {
    /// Grow at or above this many entries.
    pub threshold: u64,
    /// B above the threshold.
    pub buckets: u32,
}

impl LayoutPolicy {
    pub fn from_policy(p: &ResourcesPolicy) -> Self {
        Self {
            threshold: p.listing_bucket_threshold,
            buckets: p.listing_buckets,
        }
    }

    /// The layout a folder of `size` entries should move to from `current` buckets, if any.
    pub fn target(&self, current: u32, size: i64) -> Option<u32> {
        let size = u64::try_from(size.max(0)).unwrap_or(0);
        if current == 1 && size >= self.threshold && self.buckets > 1 {
            Some(self.buckets)
        } else if current > 1 && size < self.threshold / 4 {
            Some(1)
        } else {
            None
        }
    }
}

/// Re-bucketing state of a folder layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutState {
    Stable,
    Migrating,
    Switched,
}

/// One `folder_layout` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub buckets: u32,
    pub generation: i64,
    pub state: LayoutState,
    pub target: Option<u32>,
    pub version: i64,
}

fn bad(msg: &str) -> DbError {
    DbError::Invalid(msg.to_owned())
}

/// `hash mod b` as a bucket number.
pub fn bucket_of(h: u64, b: u32) -> i32 {
    i32::try_from(h % u64::from(b.max(1))).unwrap_or(0)
}

impl Layout {
    /// Buckets of the layout readers use: old while migrating, new once switched.
    pub fn read_buckets(&self) -> u32 {
        match (self.state, self.target) {
            (LayoutState::Switched, Some(t)) => t,
            _ => self.buckets,
        }
    }

    /// Buckets an entry write inserts into: `(bucket, required)`, de-duplicated.
    pub(crate) fn write_buckets(&self, h: u64) -> Vec<i32> {
        let old = bucket_of(h, self.buckets);
        match (self.state, self.target) {
            (LayoutState::Migrating, Some(t)) => {
                let new = bucket_of(h, t);
                if new == old {
                    vec![old]
                } else {
                    vec![old, new]
                }
            }
            (LayoutState::Switched, Some(t)) => vec![bucket_of(h, t)],
            _ => vec![old],
        }
    }

    /// Buckets an entry delete removes from: `(bucket, must_exist)`.
    pub(crate) fn delete_buckets(&self, h: u64) -> Vec<(i32, bool)> {
        let old = bucket_of(h, self.buckets);
        match (self.state, self.target) {
            (LayoutState::Migrating, Some(t)) => {
                let new = bucket_of(h, t);
                if new == old {
                    vec![(old, true)]
                } else {
                    // The copier may not have reached this entry yet.
                    vec![(old, true), (new, false)]
                }
            }
            (LayoutState::Switched, Some(t)) => {
                let new = bucket_of(h, t);
                if new == old {
                    vec![(new, true)]
                } else {
                    // Cleanup may already have removed the old row.
                    vec![(new, true), (old, false)]
                }
            }
            _ => vec![(old, true)],
        }
    }

    pub fn is_stable(&self) -> bool {
        self.state == LayoutState::Stable
    }
}

type LayoutRow = (i32, i64, String, Option<i32>, i64);

fn parse_layout(r: LayoutRow) -> Result<Layout, DbError> {
    let (buckets, generation, state, target, version) = r;
    let state = match state.as_str() {
        "stable" => LayoutState::Stable,
        "migrating" => LayoutState::Migrating,
        "switched" => LayoutState::Switched,
        _ => return Err(bad("corrupt folder layout state")),
    };
    let buckets = u32::try_from(buckets).map_err(|_| bad("corrupt folder layout"))?;
    let target = target
        .map(u32::try_from)
        .transpose()
        .map_err(|_| bad("corrupt folder layout target"))?;
    if (state == LayoutState::Stable) != target.is_none() {
        return Err(bad("corrupt folder layout target"));
    }
    Ok(Layout {
        buckets,
        generation,
        state,
        target,
        version,
    })
}

/// Read `parent`'s layout with `suffix` (`FOR SHARE` / `FOR UPDATE` / none), creating the
/// stable one-bucket layout when absent (containers created before their layout row).
pub(crate) async fn read(
    tx: &mut DomainTx,
    tenant: TenantId,
    parent: ResourceId,
    suffix: &str,
) -> Result<Layout, DbError> {
    let sql = format!(
        "SELECT buckets, layout_generation, state, target_buckets, version FROM folder_layout \
         WHERE tenant_id = $1 AND parent_id = $2{suffix}"
    );
    for _ in 0..2 {
        let row: Option<LayoutRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql.clone()))
            .bind(tenant.as_uuid())
            .bind(parent.as_uuid())
            .fetch_optional(tx.conn())
            .await?;
        match row {
            Some(r) => return parse_layout(r),
            None => crate::folder::create_layout(tx, tenant, parent).await?,
        }
    }
    Err(bad("folder layout could not be initialised"))
}

/// The layout a folder-entry write must follow, read `FOR SHARE` ([R9]).
pub(crate) async fn for_write(
    tx: &mut DomainTx,
    tenant: TenantId,
    parent: ResourceId,
) -> Result<Layout, DbError> {
    read(tx, tenant, parent, " FOR SHARE").await
}

/// Persistent request of a re-bucketing operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct RebucketRequest {
    folder: ResourceId,
    from: u32,
    to: u32,
    generation: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Copy,
    Verify,
    Cleanup,
    Done,
}

/// Persistent copier / cleanup position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RebucketCursor {
    phase: Phase,
    bucket: u32,
    last: Option<(Vec<u8>, Uuid)>,
    /// Verification passes that found a mismatch (each restarts the copy).
    repairs: u32,
}

/// What a re-bucketing run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RebucketReport {
    /// Bucket count after the run (`None`: nothing to do).
    pub buckets: Option<u32>,
    pub operation_id: Option<Uuid>,
    pub copy_batches: u32,
    pub cleanup_batches: u32,
    /// Verification passes that failed and restarted the copy (expected 0).
    pub repairs: u32,
}

fn op_id(tenant: TenantId, folder: ResourceId, generation: i64) -> Uuid {
    derived_operation_id(
        "rebucket",
        &[
            tenant.as_bytes().as_slice(),
            folder.as_bytes().as_slice(),
            &generation.to_be_bytes(),
        ],
    )
}

fn cbor<T: Serialize>(v: &T) -> Result<Vec<u8>, DbError> {
    cs_crypto::cbor::to_canonical(v).map_err(|e| bad(&format!("encoding: {e}")))
}

fn uncbor<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, DbError> {
    cs_crypto::cbor::from_canonical(b, 65536).map_err(|e| bad(&format!("decoding: {e}")))
}

/// Load the operation of a migrating layout `FOR UPDATE`.
async fn lock_op(
    tx: &mut DomainTx,
    tenant: TenantId,
    id: Uuid,
) -> Result<(RebucketRequest, RebucketCursor, i64), DbError> {
    let row: Option<(Vec<u8>, Option<Vec<u8>>, i64)> = sqlx::query_as(
        "SELECT request, cursor, version FROM bulk_operations WHERE tenant_id = $1 AND operation_id = $2 \
         AND kind = 'rebucket' FOR UPDATE",
    )
    .bind(tenant.as_uuid())
    .bind(id)
    .fetch_optional(tx.conn())
    .await?;
    let Some((req, cur, version)) = row else {
        return Err(bad("re-bucketing operation record missing"));
    };
    let cur = cur.ok_or_else(|| bad("re-bucketing cursor missing"))?;
    Ok((uncbor(&req)?, uncbor(&cur)?, version))
}

async fn save_cursor(
    tx: &mut DomainTx,
    tenant: TenantId,
    id: Uuid,
    version: i64,
    cur: &RebucketCursor,
    rows: i64,
    completed: bool,
) -> Result<(), DbError> {
    let n = sqlx::query(
        "UPDATE bulk_operations SET cursor = $3, progress = progress + $4, version = version + 1, \
         state = CASE WHEN $5 THEN 'completed' ELSE state END, updated_at = now() \
         WHERE tenant_id = $1 AND operation_id = $2 AND version = $6",
    )
    .bind(tenant.as_uuid())
    .bind(id)
    .bind(cbor(cur)?)
    .bind(rows)
    .bind(completed)
    .bind(version)
    .execute(tx.conn())
    .await?
    .rows_affected();
    if n != 1 {
        return fail(ResourceError::Conflict(
            "re-bucketing progress changed concurrently",
        ));
    }
    Ok(())
}

/// The next batch of name-table rows of `bucket` after `last`, locked `FOR UPDATE`.
async fn batch_rows(
    tx: &mut DomainTx,
    tenant: TenantId,
    folder: ResourceId,
    bucket: i32,
    last: Option<&(Vec<u8>, Uuid)>,
) -> Result<Vec<(Vec<u8>, Uuid)>, DbError> {
    let rows = match last {
        None => {
            sqlx::query_as(
                "SELECT name_key, entry_id FROM folder_entries WHERE tenant_id = $1 AND parent_id = $2 \
                 AND bucket = $3 ORDER BY name_key ASC, entry_id ASC LIMIT $4 FOR UPDATE",
            )
            .bind(tenant.as_uuid())
            .bind(folder.as_uuid())
            .bind(bucket)
            .bind(REBUCKET_BATCH)
            .fetch_all(tx.conn())
            .await?
        }
        Some((k, e)) => {
            sqlx::query_as(
                "SELECT name_key, entry_id FROM folder_entries WHERE tenant_id = $1 AND parent_id = $2 \
                 AND bucket = $3 AND (name_key, entry_id) > ($4, $5) ORDER BY name_key ASC, entry_id ASC \
                 LIMIT $6 FOR UPDATE",
            )
            .bind(tenant.as_uuid())
            .bind(folder.as_uuid())
            .bind(bucket)
            .bind(k)
            .bind(e)
            .bind(REBUCKET_BATCH)
            .fetch_all(tx.conn())
            .await?
        }
    };
    Ok(rows)
}

/// Copy one entry (all three orders) from old bucket `ob` to new bucket `nb`, deriving every
/// row from the (locked) name-table row.
async fn copy_entry(
    tx: &mut DomainTx,
    tenant: TenantId,
    folder: ResourceId,
    ob: i32,
    nb: i32,
    key: &[u8],
    entry: Uuid,
) -> Result<(), DbError> {
    for sql in [
        "INSERT INTO folder_entries (tenant_id, parent_id, bucket, name_key, entry_id, name, type_name, state_visible, trashed, modified_at) \
         SELECT tenant_id, parent_id, $4, name_key, entry_id, name, type_name, state_visible, trashed, modified_at FROM folder_entries \
         WHERE tenant_id = $1 AND parent_id = $2 AND bucket = $3 AND name_key = $5 AND entry_id = $6 ON CONFLICT DO NOTHING",
        "INSERT INTO folder_entries_modified (tenant_id, parent_id, bucket, modified_at, entry_id, name, name_key, type_name, state_visible, trashed) \
         SELECT tenant_id, parent_id, $4, modified_at, entry_id, name, name_key, type_name, state_visible, trashed FROM folder_entries \
         WHERE tenant_id = $1 AND parent_id = $2 AND bucket = $3 AND name_key = $5 AND entry_id = $6 ON CONFLICT DO NOTHING",
        "INSERT INTO folder_entries_type (tenant_id, parent_id, bucket, type_name, name_key, entry_id, name, state_visible, trashed, modified_at) \
         SELECT tenant_id, parent_id, $4, type_name, name_key, entry_id, name, state_visible, trashed, modified_at FROM folder_entries \
         WHERE tenant_id = $1 AND parent_id = $2 AND bucket = $3 AND name_key = $5 AND entry_id = $6 ON CONFLICT DO NOTHING",
    ] {
        sqlx::query(sql)
            .bind(tenant.as_uuid())
            .bind(folder.as_uuid())
            .bind(ob)
            .bind(nb)
            .bind(key)
            .bind(entry)
            .execute(tx.conn())
            .await?;
    }
    Ok(())
}

/// Delete one entry's rows (all three orders) in `bucket`, keyed through its name-table row.
async fn delete_entry_rows(
    tx: &mut DomainTx,
    tenant: TenantId,
    folder: ResourceId,
    bucket: i32,
    key: &[u8],
    entry: Uuid,
) -> Result<(), DbError> {
    for sql in [
        "DELETE FROM folder_entries_modified WHERE tenant_id = $1 AND parent_id = $2 AND bucket = $3 \
         AND modified_at = (SELECT modified_at FROM folder_entries WHERE tenant_id = $1 AND parent_id = $2 \
         AND bucket = $3 AND name_key = $4 AND entry_id = $5) AND entry_id = $5",
        "DELETE FROM folder_entries_type WHERE tenant_id = $1 AND parent_id = $2 AND bucket = $3 \
         AND type_name = (SELECT type_name FROM folder_entries WHERE tenant_id = $1 AND parent_id = $2 \
         AND bucket = $3 AND name_key = $4 AND entry_id = $5) AND name_key = $4 AND entry_id = $5",
        "DELETE FROM folder_entries WHERE tenant_id = $1 AND parent_id = $2 AND bucket = $3 \
         AND name_key = $4 AND entry_id = $5",
    ] {
        sqlx::query(sql)
            .bind(tenant.as_uuid())
            .bind(folder.as_uuid())
            .bind(bucket)
            .bind(key)
            .bind(entry)
            .execute(tx.conn())
            .await?;
    }
    Ok(())
}

/// Every row of one folder-entry table as `(bucket, entry, comparable payload)`.
async fn table_rows(
    tx: &mut DomainTx,
    tenant: TenantId,
    folder: ResourceId,
    table: &str,
) -> Result<Vec<(i32, Uuid, String)>, DbError> {
    let sql = format!(
        "SELECT bucket, entry_id, encode(name_key, 'hex') || '|' || name || '|' || type_name || '|' || \
         state_visible::text || '|' || trashed::text || '|' || modified_at::text FROM {table} \
         WHERE tenant_id = $1 AND parent_id = $2"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant.as_uuid())
        .bind(folder.as_uuid())
        .fetch_all(tx.conn())
        .await?)
}

const TABLES: [&str; 3] = [
    "folder_entries",
    "folder_entries_modified",
    "folder_entries_type",
];

/// Final verification under the `FOR UPDATE` lock: for every table, the rows valid for the
/// old layout equal the rows valid for the new one (as sets without the bucket). Returns the
/// new-only rows to remove when they differ (`None` = verified).
async fn verify(
    tx: &mut DomainTx,
    tenant: TenantId,
    folder: ResourceId,
    from: u32,
    to: u32,
) -> Result<Option<Vec<(i32, Uuid)>>, DbError> {
    let mut ok = true;
    let mut new_only: Vec<(i32, Uuid)> = Vec::new();
    for table in TABLES {
        let rows = table_rows(tx, tenant, folder, table).await?;
        let mut old: BTreeSet<(Uuid, String)> = BTreeSet::new();
        let mut new: BTreeSet<(Uuid, String)> = BTreeSet::new();
        for (b, e, payload) in rows {
            let h = stable_hash(&e);
            let (vo, vn) = (bucket_of(h, from) == b, bucket_of(h, to) == b);
            if vo {
                old.insert((e, payload.clone()));
            }
            if vn {
                new.insert((e, payload));
                if !vo && table == TABLES[0] {
                    new_only.push((b, e));
                }
            }
        }
        if old != new {
            ok = false;
        }
    }
    Ok(if ok { None } else { Some(new_only) })
}

impl ResourceService {
    /// Size trigger (§7.1): read the folder's size estimate (`folder_size_shards`) and layout;
    /// start a grow / shrink when the policy asks for one, and drive any started or
    /// interrupted re-bucketing to completion. Safe with N concurrent callers.
    pub async fn check_layout(
        &self,
        tenant: TenantId,
        folder: ResourceId,
    ) -> Result<RebucketReport, ResourceError> {
        let (layout, size) = self
            .pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    let l = read(tx, tenant, folder, "").await?;
                    let size = crate::folder::size_estimate(tx, tenant, folder).await?;
                    Ok((l, size))
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        if layout.is_stable() {
            match self.layout_policy().target(layout.buckets, size) {
                Some(t) => {
                    self.start_rebucket(tenant, folder, t).await?;
                }
                None => return Ok(RebucketReport::default()),
            }
        }
        self.run_rebucket(tenant, folder).await
    }

    /// `stable → migrating` towards `target` buckets (`FOR UPDATE`), with its operation record
    /// in the same transaction. Returns the operation ID (also when already migrating).
    pub async fn start_rebucket(
        &self,
        tenant: TenantId,
        folder: ResourceId,
        target: u32,
    ) -> Result<Uuid, ResourceError> {
        if !(1..=1024).contains(&target) {
            return Err(ResourceError::platform(cs_common::error::Error::new(
                cs_common::error::ErrorCode::InvalidRequest,
            )));
        }
        let id = self
            .pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    let l = read(tx, tenant, folder, " FOR UPDATE").await?;
                    if !l.is_stable() {
                        return Ok(op_id(tenant, folder, l.generation));
                    }
                    if l.buckets == target {
                        return fail(ResourceError::Conflict("the folder already has this layout"));
                    }
                    let generation = l.generation + 1;
                    sqlx::query(
                        "UPDATE folder_layout SET state = 'migrating', target_buckets = $3, layout_generation = $4, \
                         version = version + 1, updated_at = now() WHERE tenant_id = $1 AND parent_id = $2 AND version = $5",
                    )
                    .bind(tenant.as_uuid())
                    .bind(folder.as_uuid())
                    .bind(i32::try_from(target).unwrap_or(1))
                    .bind(generation)
                    .bind(l.version)
                    .execute(tx.conn())
                    .await?;
                    let id = op_id(tenant, folder, generation);
                    let req = RebucketRequest {
                        folder,
                        from: l.buckets,
                        to: target,
                        generation,
                    };
                    let cur = RebucketCursor {
                        phase: Phase::Copy,
                        bucket: 0,
                        last: None,
                        repairs: 0,
                    };
                    sqlx::query(
                        "INSERT INTO bulk_operations (tenant_id, operation_id, kind, state, request, cursor, version) \
                         VALUES ($1, $2, 'rebucket', 'running', $3, $4, 1) ON CONFLICT DO NOTHING",
                    )
                    .bind(tenant.as_uuid())
                    .bind(id)
                    .bind(cbor(&req)?)
                    .bind(cbor(&cur)?)
                    .execute(tx.conn())
                    .await?;
                    Ok(id)
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        self.crash_point("rebucket.started")?;
        Ok(id)
    }

    /// Drive a started (or interrupted) re-bucketing of `folder` to completion: copy batches,
    /// verification + switch, cleanup batches, final `stable`. Resumes from the operation
    /// record after a crash at any step.
    pub async fn run_rebucket(
        &self,
        tenant: TenantId,
        folder: ResourceId,
    ) -> Result<RebucketReport, ResourceError> {
        let mut report = RebucketReport::default();
        loop {
            let step = self
                .pool()
                .transaction(move |tx| Box::pin(rebucket_step(tx, tenant, folder)))
                .await
                .map_err(ResourceError::from_db)?;
            match step {
                Step::Idle { buckets } => {
                    report.buckets = Some(buckets);
                    return Ok(report);
                }
                Step::Copied(id) => {
                    report.operation_id = Some(id);
                    report.copy_batches += 1;
                    self.crash_point("rebucket.copy_batch")?;
                }
                Step::Verified { id, switched } => {
                    report.operation_id = Some(id);
                    if switched {
                        self.crash_point("rebucket.switched")?;
                    } else {
                        report.repairs += 1;
                        tracing::error!(%folder, "re-bucketing verification failed; copy restarted");
                    }
                }
                Step::Cleaned(id) => {
                    report.operation_id = Some(id);
                    report.cleanup_batches += 1;
                    self.crash_point("rebucket.cleanup_batch")?;
                }
                Step::Finished { id, buckets } => {
                    report.operation_id = Some(id);
                    report.buckets = Some(buckets);
                    self.crash_point("rebucket.finished")?;
                    return Ok(report);
                }
            }
        }
    }
}

enum Step {
    Idle { buckets: u32 },
    Copied(Uuid),
    Verified { id: Uuid, switched: bool },
    Cleaned(Uuid),
    Finished { id: Uuid, buckets: u32 },
}

/// One re-bucketing transaction.
async fn rebucket_step(
    tx: &mut DomainTx,
    tenant: TenantId,
    folder: ResourceId,
) -> Result<Step, DbError> {
    let l = read(tx, tenant, folder, " FOR SHARE").await?;
    if l.is_stable() {
        return Ok(Step::Idle { buckets: l.buckets });
    }
    let id = op_id(tenant, folder, l.generation);
    let (req, mut cur, version) = lock_op(tx, tenant, id).await?;
    if req.generation != l.generation {
        return Err(bad("re-bucketing operation does not match the layout"));
    }
    let (from, to) = (req.from, req.to);
    match (l.state, cur.phase) {
        (LayoutState::Migrating, Phase::Copy) => {
            let b = i32::try_from(cur.bucket).unwrap_or(0);
            let rows = batch_rows(tx, tenant, folder, b, cur.last.as_ref()).await?;
            let mut copied = 0i64;
            for (k, e) in &rows {
                let h = stable_hash(e);
                if bucket_of(h, from) != b {
                    continue; // a new-layout row sharing the bucket number
                }
                let nb = bucket_of(h, to);
                if nb != b {
                    copy_entry(tx, tenant, folder, b, nb, k, *e).await?;
                    copied += 1;
                }
            }
            if i64::try_from(rows.len()).unwrap_or(0) < REBUCKET_BATCH {
                cur.bucket += 1;
                cur.last = None;
                if cur.bucket >= from {
                    cur.phase = Phase::Verify;
                }
            } else {
                cur.last = rows.last().cloned();
            }
            save_cursor(tx, tenant, id, version, &cur, copied, false).await?;
            Ok(Step::Copied(id))
        }
        (LayoutState::Migrating, Phase::Verify) => {
            // Re-read under FOR UPDATE: no writer can commit against this state any more.
            let l2 = read(tx, tenant, folder, " FOR UPDATE").await?;
            if l2.version != l.version {
                return Err(bad("folder layout changed during verification"));
            }
            match verify(tx, tenant, folder, from, to).await? {
                None => {
                    sqlx::query(
                        "UPDATE folder_layout SET state = 'switched', version = version + 1, updated_at = now() \
                         WHERE tenant_id = $1 AND parent_id = $2 AND version = $3",
                    )
                    .bind(tenant.as_uuid())
                    .bind(folder.as_uuid())
                    .bind(l.version)
                    .execute(tx.conn())
                    .await?;
                    cur.phase = Phase::Cleanup;
                    cur.bucket = 0;
                    cur.last = None;
                    save_cursor(tx, tenant, id, version, &cur, 0, false).await?;
                    Ok(Step::Verified { id, switched: true })
                }
                Some(new_only) => {
                    for (b, e) in new_only {
                        let key: Option<Vec<u8>> = sqlx::query_scalar(
                            "SELECT name_key FROM folder_entries WHERE tenant_id = $1 AND parent_id = $2 \
                             AND bucket = $3 AND entry_id = $4",
                        )
                        .bind(tenant.as_uuid())
                        .bind(folder.as_uuid())
                        .bind(b)
                        .bind(e)
                        .fetch_optional(tx.conn())
                        .await?;
                        if let Some(k) = key {
                            delete_entry_rows(tx, tenant, folder, b, &k, e).await?;
                        }
                    }
                    cur.phase = Phase::Copy;
                    cur.bucket = 0;
                    cur.last = None;
                    cur.repairs += 1;
                    save_cursor(tx, tenant, id, version, &cur, 0, false).await?;
                    Ok(Step::Verified {
                        id,
                        switched: false,
                    })
                }
            }
        }
        (LayoutState::Switched, Phase::Cleanup) => {
            if cur.bucket >= from {
                let l2 = read(tx, tenant, folder, " FOR UPDATE").await?;
                sqlx::query(
                    "UPDATE folder_layout SET state = 'stable', buckets = $3, target_buckets = NULL, \
                     version = version + 1, updated_at = now() WHERE tenant_id = $1 AND parent_id = $2 AND version = $4",
                )
                .bind(tenant.as_uuid())
                .bind(folder.as_uuid())
                .bind(i32::try_from(to).unwrap_or(1))
                .bind(l2.version)
                .execute(tx.conn())
                .await?;
                cur.phase = Phase::Done;
                save_cursor(tx, tenant, id, version, &cur, 0, true).await?;
                return Ok(Step::Finished { id, buckets: to });
            }
            let b = i32::try_from(cur.bucket).unwrap_or(0);
            let rows = batch_rows(tx, tenant, folder, b, cur.last.as_ref()).await?;
            let mut removed = 0i64;
            for (k, e) in &rows {
                let h = stable_hash(e);
                if bucket_of(h, from) == b && bucket_of(h, to) != b {
                    delete_entry_rows(tx, tenant, folder, b, k, *e).await?;
                    removed += 1;
                }
            }
            if i64::try_from(rows.len()).unwrap_or(0) < REBUCKET_BATCH {
                cur.bucket += 1;
                cur.last = None;
            } else {
                cur.last = rows.last().cloned();
            }
            save_cursor(tx, tenant, id, version, &cur, removed, false).await?;
            Ok(Step::Cleaned(id))
        }
        _ => Err(bad(
            "re-bucketing operation phase does not match the layout state",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(state: LayoutState, buckets: u32, target: Option<u32>) -> Layout {
        Layout {
            buckets,
            generation: 2,
            state,
            target,
            version: 1,
        }
    }

    #[test]
    fn write_and_delete_buckets_per_state() {
        for h in [0u64, 1, 63, 64, 65, 127, 1_000_003] {
            let s = layout(LayoutState::Stable, 1, None);
            assert_eq!(s.write_buckets(h), vec![0]);
            assert_eq!(s.read_buckets(), 1);
            let m = layout(LayoutState::Migrating, 1, Some(64));
            let nb = bucket_of(h, 64);
            assert_eq!(m.read_buckets(), 1);
            if nb == 0 {
                assert_eq!(m.write_buckets(h), vec![0]);
                assert_eq!(m.delete_buckets(h), vec![(0, true)]);
            } else {
                assert_eq!(m.write_buckets(h), vec![0, nb]);
                assert_eq!(m.delete_buckets(h), vec![(0, true), (nb, false)]);
            }
            let w = layout(LayoutState::Switched, 1, Some(64));
            assert_eq!(w.read_buckets(), 64);
            assert_eq!(w.write_buckets(h), vec![nb]);
            assert_eq!(w.delete_buckets(h)[0], (nb, true));
            // Shrink.
            let m = layout(LayoutState::Migrating, 64, Some(1));
            assert_eq!(m.write_buckets(h)[0], nb);
            assert!(m.write_buckets(h).contains(&0));
        }
    }

    #[test]
    fn hysteresis() {
        let p = LayoutPolicy {
            threshold: 100,
            buckets: 8,
        };
        assert_eq!(p.target(1, 99), None);
        assert_eq!(p.target(1, 100), Some(8));
        assert_eq!(p.target(8, 30), None);
        assert_eq!(p.target(8, 25), None);
        assert_eq!(p.target(8, 24), Some(1));
    }
}

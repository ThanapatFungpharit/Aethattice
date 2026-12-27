//! Spreading a large or busy folder over more buckets while it is in use: the `resources.rebucket`
//! saga (spec §19.3; M2 contract §6, §7.6.5).
//!
//! `switch`, the pivot, sends new entries to the new layout. The batches then move the old entries;
//! each is in exactly one row at any time. `finish` makes the new layout the only one. One pass over
//! the old buckets is enough: after the switch nothing is added to the old layout, because every
//! entry write holds a lock on the layout row that the switch waits for.

use crate::creation::{
    decode, encode, from_ops, resources_pool, resources_step, silent_step, verdict,
};
use crate::error::ResourceError;
use crate::folder::{BucketingPolicy, bucket_of};
use cs_common::config::new_bucket_count;
use cs_common::error::Error as PlatformError;
use cs_common::id::{PrincipalId, ResourceId, TenantId};
use cs_common::idempotency::IdempotencyKey;
use cs_db::{DbError, DomainPool, DomainTx};
use cs_ops::saga::{
    Advance, ReconcileContext, ReconcileVerdict, SagaDefinition, SagaExecutor, SagaState,
    StartSaga, StepContext, StepDef, StepDone,
};
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use uuid::Uuid;

pub const SAGA_TYPE: &str = "resources.rebucket";
const PROTOCOL_VERSION: i32 = 1;
const SWITCH: &str = "switch";
const FINISH: &str = "finish";
const BATCH_ENTRIES: i64 = 1_000;
/// In effect none: a compensated operation would use up its fixed key (§7.6).
const NO_DEADLINE: Duration = Duration::from_secs(100 * 365 * 24 * 3600);

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Input {
    folder: ResourceId,
    to: i32,
}

/// The batches continue after this entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Reached {
    /// The old bucket being moved.
    bucket: i32,
    after: Option<(Bytes, Uuid)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Bytes(#[serde(with = "cs_crypto::cbor::bstr")] Vec<u8>);

/// Start a rebucket if the folder as a whole has reached a threshold and can have more buckets.
/// Asking again is harmless.
pub async fn request(
    executor: &SagaExecutor,
    tenant: TenantId,
    folder: ResourceId,
    policy: &BucketingPolicy,
    cap: i64,
) -> Result<(), ResourceError> {
    let policy = *policy;
    let found: Option<(i32, i64)> = resources_pool(executor.pools())
        .map_err(ResourceError::from_db)?
        .transaction(move |tx| {
            Box::pin(async move {
                if !policy.is_reached(tx, tenant, folder).await? {
                    return Ok(None);
                }
                Ok(sqlx::query_as(
                    "SELECT coalesce(rebucket_to, bucket_count), \
                     (SELECT num_tablets FROM yb_table_properties('folder_entries'::regclass)) \
                     FROM folder_layout WHERE tenant_id = $1 AND parent_id = $2",
                )
                .bind(tenant.as_uuid())
                .bind(folder.as_uuid())
                .fetch_optional(tx.conn())
                .await?)
            })
        })
        .await
        .map_err(ResourceError::from_db)?;
    let Some((buckets, tablets)) = found else {
        return Ok(());
    };
    let tablets = u32::try_from(tablets).unwrap_or(u32::MAX);
    let to = i32::try_from(new_bucket_count(tablets, cap)).unwrap_or(1);
    if buckets >= to {
        metrics::counter!("cs_resources_folders_at_bucket_cap_total").increment(1);
        return Ok(());
    }
    start(executor, tenant, folder, to).await
}

/// Record a rebucket to `to` buckets; the saga driver carries it out.
#[doc(hidden)]
pub async fn start(
    executor: &SagaExecutor,
    tenant: TenantId,
    folder: ResourceId,
    to: i32,
) -> Result<(), ResourceError> {
    let internal = |error| ResourceError::Platform(Box::new(error));
    let key = format!("rebucket:{tenant}:{folder}:{to}");
    executor
        .start(StartSaga {
            saga_type: SAGA_TYPE.to_owned(),
            tenant_id: tenant,
            // No user may read this operation (§7.6).
            actor: PrincipalId::from_uuid(tenant.into_uuid())
                .map_err(|e| internal(PlatformError::internal(e)))?,
            idempotency_key: IdempotencyKey::parse(&key)
                .map_err(|e| internal(PlatformError::internal(e)))?,
            request_digest: *blake3::hash(key.as_bytes()).as_bytes(),
            deadline: NO_DEADLINE,
            input: encode(&Input { folder, to }).map_err(ResourceError::from_db)?,
        })
        .await
        .map_err(from_ops)?;
    Ok(())
}

/// `(bucket_count, rebucket_to, operation_id)`.
type Layout = (i32, Option<i32>, Option<Uuid>);

async fn layout(
    tx: &mut DomainTx,
    tenant: TenantId,
    folder: ResourceId,
    lock: &'static str,
) -> Result<Layout, DbError> {
    let sql = format!(
        "SELECT bucket_count, rebucket_to, operation_id FROM folder_layout \
         WHERE tenant_id = $1 AND parent_id = $2 {lock}"
    );
    let layout: Option<Layout> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant.as_uuid())
        .bind(folder.as_uuid())
        .fetch_optional(tx.conn())
        .await?;
    layout.ok_or_else(|| DbError::Invalid(format!("folder {folder} has no layout")))
}

/// The `resources.rebucket` saga.
#[derive(Debug, Clone, Copy)]
pub struct RebucketSaga;

impl RebucketSaga {
    async fn switch(ctx: &StepContext, tx: &mut DomainTx) -> Result<StepDone, DbError> {
        let input: Input = decode(&ctx.input)?;
        let (tenant, folder) = (ctx.tenant_id, input.folder);
        let (count, running, _) = layout(tx, tenant, folder, "FOR UPDATE").await?;
        if running.is_some() {
            // Another target, after the cap was changed. This one waits for it.
            return Err(DbError::Invalid("the folder is being rebucketed".into()));
        }
        if count < input.to {
            sqlx::query(
                "UPDATE folder_layout SET rebucket_to = $3, operation_id = $4, \
                 modified_at = now(), version = version + 1 \
                 WHERE tenant_id = $1 AND parent_id = $2",
            )
            .bind(tenant.as_uuid())
            .bind(folder.as_uuid())
            .bind(input.to)
            .bind(ctx.operation_id.as_uuid())
            .execute(tx.conn())
            .await?;
            sqlx::query(
                "INSERT INTO bulk_operations (tenant_id, operation_id, kind, plan, results) \
                 VALUES ($1, $2, 'rebucket', $3, $4)",
            )
            .bind(tenant.as_uuid())
            .bind(ctx.operation_id.as_uuid())
            .bind(encode(&input)?)
            .bind(encode(&Reached {
                bucket: 0,
                after: None,
            })?)
            .execute(tx.conn())
            .await?;
        }
        silent_step(tx, ctx, SAGA_TYPE, SWITCH, folder).await
    }

    /// Move up to 1,000 entries of one old bucket.
    async fn batch(ctx: &StepContext, tx: &mut DomainTx) -> Result<Advance, DbError> {
        let input: Input = decode(&ctx.input)?;
        let (tenant, folder, operation) = (ctx.tenant_id, input.folder, ctx.operation_id);
        // The lock on the progress row lets one process at a time move entries.
        let reached: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT results FROM bulk_operations \
             WHERE tenant_id = $1 AND operation_id = $2 AND kind = 'rebucket' FOR UPDATE",
        )
        .bind(tenant.as_uuid())
        .bind(operation.as_uuid())
        .fetch_optional(tx.conn())
        .await?;
        // The switch found nothing to do.
        let Some(reached) = reached else {
            return Ok(Advance::Ready);
        };
        let reached: Reached = decode(&reached)?;
        let (count, _, owner) = layout(tx, tenant, folder, "FOR SHARE").await?;
        if owner != Some(operation.into_uuid()) || reached.bucket >= count {
            return Ok(Advance::Ready);
        }
        let (key, entry) = reached
            .after
            .map_or((Vec::new(), Uuid::nil()), |(key, entry)| (key.0, entry));
        let rows: Vec<(Vec<u8>, Uuid)> = sqlx::query_as(
            "SELECT sort_key, entry_id FROM folder_entries \
             WHERE tenant_id = $1 AND parent_id = $2 AND bucket = $3 \
             AND (sort_key, entry_id) > ($4, $5) ORDER BY sort_key, entry_id LIMIT $6",
        )
        .bind(tenant.as_uuid())
        .bind(folder.as_uuid())
        .bind(reached.bucket)
        .bind(&key)
        .bind(entry)
        .bind(BATCH_ENTRIES)
        .fetch_all(tx.conn())
        .await?;
        let next = if rows.len() < usize::try_from(BATCH_ENTRIES).unwrap_or(usize::MAX) {
            Reached {
                bucket: reached.bucket + 1,
                after: None,
            }
        } else {
            Reached {
                bucket: reached.bucket,
                after: rows.last().map(|(key, id)| (Bytes(key.clone()), *id)),
            }
        };
        let (mut keys, mut ids, mut buckets) = (Vec::new(), Vec::new(), Vec::new());
        for (key, id) in rows {
            let resource = ResourceId::from_uuid(id)
                .map_err(|_| DbError::Invalid("folder entry: id".into()))?;
            let bucket = bucket_of(resource, input.to);
            if bucket != reached.bucket {
                keys.push(key);
                ids.push(id);
                buckets.push(bucket);
            }
        }
        // An entry that was renamed, moved or removed meanwhile is no longer in its old row, and
        // what replaced it is in the new layout already.
        let moved = sqlx::query(MOVE_ENTRIES)
            .bind(tenant.as_uuid())
            .bind(folder.as_uuid())
            .bind(reached.bucket)
            .bind(keys)
            .bind(ids)
            .bind(buckets)
            .execute(tx.conn())
            .await?
            .rows_affected();
        sqlx::query(
            "UPDATE bulk_operations SET results = $3, done = done + $4, modified_at = now(), \
             version = version + 1 WHERE tenant_id = $1 AND operation_id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(operation.as_uuid())
        .bind(encode(&next)?)
        .bind(i64::try_from(moved).unwrap_or(0))
        .execute(tx.conn())
        .await?;
        Ok(Advance::More)
    }

    async fn finish(ctx: &StepContext, tx: &mut DomainTx) -> Result<StepDone, DbError> {
        let input: Input = decode(&ctx.input)?;
        let (tenant, folder) = (ctx.tenant_id, input.folder);
        let (_, _, owner) = layout(tx, tenant, folder, "FOR UPDATE").await?;
        if owner == Some(ctx.operation_id.into_uuid()) {
            sqlx::query(
                "UPDATE folder_layout SET bucket_count = rebucket_to, rebucket_to = NULL, \
                 operation_id = NULL, modified_at = now(), version = version + 1 \
                 WHERE tenant_id = $1 AND parent_id = $2",
            )
            .bind(tenant.as_uuid())
            .bind(folder.as_uuid())
            .execute(tx.conn())
            .await?;
        }
        silent_step(tx, ctx, SAGA_TYPE, FINISH, folder).await
    }
}

/// Delete and insert in one statement, so that no reader sees an entry twice or not at all.
const MOVE_ENTRIES: &str = "\
    WITH wanted AS ( \
      SELECT * FROM unnest($4::bytea[], $5::uuid[], $6::int[]) AS w (sort_key, entry_id, bucket)), \
    moved AS ( \
      DELETE FROM folder_entries e USING wanted w \
      WHERE e.tenant_id = $1 AND e.parent_id = $2 AND e.bucket = $3 \
        AND e.sort_key = w.sort_key AND e.entry_id = w.entry_id \
      RETURNING w.bucket, e.sort_key, e.entry_id, e.name, e.type_name, e.container, e.state, \
        e.modified_at) \
    INSERT INTO folder_entries (tenant_id, parent_id, bucket, sort_key, entry_id, name, type_name, \
      container, state, modified_at) \
    SELECT $1, $2, bucket, sort_key, entry_id, name, type_name, container, state, modified_at \
    FROM moved";

impl SagaDefinition for RebucketSaga {
    fn saga_type(&self) -> &'static str {
        SAGA_TYPE
    }

    fn protocol_version(&self) -> i32 {
        PROTOCOL_VERSION
    }

    fn steps(&self) -> Vec<StepDef> {
        [SWITCH, FINISH].map(resources_step).to_vec()
    }

    fn pivot(&self) -> &'static str {
        SWITCH
    }

    fn advance<'c>(
        &'c self,
        ctx: &'c StepContext,
        pool: &'c DomainPool,
    ) -> BoxFuture<'c, Result<Advance, DbError>> {
        Box::pin(async move {
            let ctx = std::sync::Arc::new(ctx.clone());
            pool.transaction(move |tx| {
                let ctx = ctx.clone();
                Box::pin(async move { Self::batch(&ctx, tx).await })
            })
            .await
        })
    }

    fn apply<'c>(
        &'c self,
        ctx: &'c StepContext,
        tx: &'c mut DomainTx,
    ) -> BoxFuture<'c, Result<StepDone, DbError>> {
        Box::pin(async move {
            if ctx.step == SWITCH {
                Self::switch(ctx, tx).await
            } else {
                Self::finish(ctx, tx).await
            }
        })
    }

    fn compensate<'c>(
        &'c self,
        ctx: &'c StepContext,
        _applied: &'c StepDone,
        _tx: &'c mut DomainTx,
    ) -> BoxFuture<'c, Result<StepDone, DbError>> {
        Box::pin(async move {
            // The pivot is the first step.
            Err(DbError::Invalid(format!("nothing to undo in {}", ctx.step)))
        })
    }

    fn reconcile<'a>(
        &'a self,
        ctx: &'a ReconcileContext<'a>,
    ) -> BoxFuture<'a, Result<ReconcileVerdict, DbError>> {
        Box::pin(async move {
            let input: Input = decode(ctx.input)?;
            let tenant = ctx.tenant_id;
            let found = resources_pool(ctx.pools)?
                .transaction(move |tx| {
                    Box::pin(async move { layout(tx, tenant, input.folder, "").await })
                })
                .await?;
            let ours = found.2 == Some(ctx.operation_id.into_uuid());
            let consistent = match ctx.state {
                SagaState::Completed => !ours && found.0 >= input.to,
                _ => true,
            };
            Ok(verdict(consistent, ctx.state, &found))
        })
    }
}

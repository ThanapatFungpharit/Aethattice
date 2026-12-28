//! Moving many resources to one folder: the `resources.bulk_move` saga (M2 contract §7.6.4).
//!
//! `plan`, the pivot, checks the destination and stores the items. After it every item moves in a
//! transaction of its own, with its own permission decision, and its outcome is stored in the same
//! transaction. An item that cannot move is a part of the result.

use crate::ancestors::Chain;
use crate::creation::{
    decode, encode, fence_of, from_ops, principal_key, resources_pool, resources_step, silent_step,
    verdict,
};
use crate::error::ResourceError;
use crate::fence::{Authority, Authorizer, Fence, StepRequest};
use crate::folder::BucketingPolicy;
use crate::hierarchy::{self, WriteContext};
use crate::waiting;
use cs_common::error::{Code, Error as PlatformError, ErrorCode};
use cs_common::id::{OperationId, PrincipalId, ResourceId, TenantId};
use cs_common::idempotency::IdempotencyKey;
use cs_common::vector::ConsistencyVector;
use cs_db::idempotency::RequestDigest;
use cs_db::{DbError, DomainPool, DomainTx};
use cs_ops::saga::{
    Advance, Prepared, ReconcileContext, ReconcileVerdict, SagaDefinition, SagaExecutor, SagaState,
    StartSaga, StepContext, StepDef, StepDone,
};
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const SAGA_TYPE: &str = "resources.bulk_move";
pub const MAX_ITEMS: usize = 1000;
const PROTOCOL_VERSION: i32 = 1;
const PLAN: &str = "plan";
const FINISH: &str = "finish";
/// How long the operation may stay before its pivot.
const DEADLINE: Duration = Duration::from_secs(60);
/// A batch ends after this many items or this time, whichever is first.
const BATCH_ITEMS: usize = 100;
const BATCH_TIME: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct MoveRequest {
    pub tenant: TenantId,
    pub principal: PrincipalId,
    pub session: Option<Uuid>,
    /// The positions the request depends on (§3.4).
    pub context: ConsistencyVector,
    pub key: IdempotencyKey,
    pub digest: RequestDigest,
    /// 1 to [`MAX_ITEMS`], checked by the caller.
    pub items: Vec<ResourceId>,
    pub parent: ResourceId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Input {
    items: Vec<ResourceId>,
    parent: ResourceId,
    session: Option<Uuid>,
    context: ConsistencyVector,
}

#[derive(Serialize, Deserialize)]
struct Plan {
    items: Vec<ResourceId>,
}

/// How far a bulk move is, and what happened to the items so far, in the order of the request.
#[derive(Debug, Clone)]
pub struct Progress {
    pub total: usize,
    /// `None`: moved, or already there.
    pub items: Vec<(ResourceId, Option<ResourceError>)>,
}

/// Record the operation. The saga driver of the control role carries it out.
pub async fn start(
    executor: &SagaExecutor,
    request: MoveRequest,
) -> Result<OperationId, ResourceError> {
    let input = Input {
        items: request.items,
        parent: request.parent,
        session: request.session,
        context: request.context,
    };
    executor
        .start(StartSaga {
            saga_type: SAGA_TYPE.to_owned(),
            tenant_id: request.tenant,
            actor: request.principal,
            idempotency_key: principal_key(request.principal, &request.key)?,
            request_digest: request.digest,
            deadline: DEADLINE,
            input: encode(&input).map_err(ResourceError::from_db)?,
        })
        .await
        .map_err(from_ops)
}

/// The operation of an earlier request with the same key.
pub async fn find(
    executor: &SagaExecutor,
    request: &MoveRequest,
) -> Result<Option<OperationId>, ResourceError> {
    let key = principal_key(request.principal, &request.key)?;
    executor
        .find(request.tenant, SAGA_TYPE, &key, &request.digest)
        .await
        .map_err(from_ops)
}

/// `None` before the pivot.
pub async fn progress(
    resources: &DomainPool,
    tenant: TenantId,
    operation: OperationId,
) -> Result<Option<Progress>, ResourceError> {
    let row = resources
        .transaction(move |tx| Box::pin(async move { stored(tx, tenant, operation, "").await }))
        .await
        .map_err(ResourceError::from_db)?;
    let Some(row) = row else { return Ok(None) };
    let plan: Plan = decode(&row.plan).map_err(ResourceError::from_db)?;
    let total = plan.items.len();
    let outcomes = row.results.iter().map(|outcome| failure(*outcome));
    Ok(Some(Progress {
        total,
        items: plan.items.into_iter().zip(outcomes).collect(),
    }))
}

struct Stored {
    plan: Vec<u8>,
    /// One byte for each item that is done.
    results: Vec<u8>,
}

async fn stored(
    tx: &mut DomainTx,
    tenant: TenantId,
    operation: OperationId,
    lock: &'static str,
) -> Result<Option<Stored>, DbError> {
    let sql = format!(
        "SELECT plan, coalesce(results, ''::bytea) FROM bulk_operations \
         WHERE tenant_id = $1 AND operation_id = $2 AND kind = 'bulk_move'{lock}"
    );
    let row: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant.as_uuid())
        .bind(operation.as_uuid())
        .fetch_optional(tx.conn())
        .await?;
    Ok(row.map(|(plan, results)| Stored { plan, results }))
}

const MOVED: u8 = 0;
const PERMISSION_DENIED: u8 = 9;

/// The stored form of a failure that repeating does not help (§7.6.4). `None`: repeat it.
fn outcome(error: &ResourceError) -> Option<u8> {
    Some(match error {
        ResourceError::NotFound => 1,
        ResourceError::Trashed => 2,
        ResourceError::Locked => 3,
        ResourceError::MoveCycle => 4,
        ResourceError::DepthLimit => 5,
        ResourceError::TypeNotAccepted => 6,
        ResourceError::CrossSpaceMoveDenied => 7,
        ResourceError::SpaceHasNoParent => 8,
        // As a permission decision reports them.
        ResourceError::Platform(error) => match error.code() {
            Code::Core(ErrorCode::NotFound) => 1,
            Code::Core(ErrorCode::ResourceTrashed) => 2,
            Code::Core(ErrorCode::PermissionDenied) => PERMISSION_DENIED,
            _ => return None,
        },
        _ => return None,
    })
}

fn failure(outcome: u8) -> Option<ResourceError> {
    Some(match outcome {
        MOVED => return None,
        1 => ResourceError::NotFound,
        2 => ResourceError::Trashed,
        3 => ResourceError::Locked,
        4 => ResourceError::MoveCycle,
        5 => ResourceError::DepthLimit,
        6 => ResourceError::TypeNotAccepted,
        7 => ResourceError::CrossSpaceMoveDenied,
        8 => ResourceError::SpaceHasNoParent,
        PERMISSION_DENIED => {
            ResourceError::Platform(Box::new(PlatformError::new(ErrorCode::PermissionDenied)))
        }
        _ => ResourceError::Platform(Box::new(PlatformError::new(ErrorCode::Internal))),
    })
}

/// The `resources.bulk_move` saga.
#[derive(Debug, Clone)]
pub struct BulkMoveSaga {
    pub bucketing: BucketingPolicy,
    pub authorizer: Arc<dyn Authorizer>,
}

impl BulkMoveSaga {
    async fn plan(&self, ctx: &StepContext, tx: &mut DomainTx) -> Result<StepDone, DbError> {
        let input: Input = decode(&ctx.input)?;
        let authority = Authority::Decided(fence_of(ctx)?);
        let chain = Chain::lock(tx, ctx.tenant_id, input.parent, authority)
            .await?
            .ok_or(ResourceError::NotFound)?;
        chain.check_visible()?;
        let total = i64::try_from(input.items.len()).unwrap_or(i64::MAX);
        sqlx::query(
            "INSERT INTO bulk_operations (tenant_id, operation_id, kind, plan, total) \
             VALUES ($1, $2, 'bulk_move', $3, $4)",
        )
        .bind(ctx.tenant_id.as_uuid())
        .bind(ctx.operation_id.as_uuid())
        .bind(encode(&Plan { items: input.items })?)
        .bind(total)
        .execute(tx.conn())
        .await?;
        silent_step(tx, ctx, SAGA_TYPE, PLAN, input.parent).await
    }

    async fn batch(&self, ctx: &StepContext, pool: &DomainPool) -> Result<Advance, DbError> {
        let input: Input = decode(&ctx.input)?;
        let (tenant, operation) = (ctx.tenant_id, ctx.operation_id);
        let row = pool
            .transaction(move |tx| Box::pin(async move { stored(tx, tenant, operation, "").await }))
            .await?;
        let done = row.ok_or_else(missing)?.results.len();
        let end = Instant::now() + BATCH_TIME;
        for (moved, (index, item)) in input.items.iter().enumerate().skip(done).enumerate() {
            if moved == BATCH_ITEMS || (moved > 0 && Instant::now() >= end) {
                return Ok(Advance::More);
            }
            self.item(ctx, pool, &input, index, *item).await?;
        }
        Ok(Advance::Ready)
    }

    /// Move one item and store its outcome. Whoever else works on this operation may be faster; the
    /// lock on the progress decides.
    async fn item(
        &self,
        ctx: &StepContext,
        pool: &DomainPool,
        input: &Input,
        index: usize,
        item: ResourceId,
    ) -> Result<(), DbError> {
        let mut again = false;
        let failed = loop {
            match self.try_item(ctx, pool, input, index, item, again).await {
                Ok(()) => return Ok(()),
                Err(error) if !again && ResourceError::is_stale(&error) => again = true,
                // Nothing of the item was written, so only its outcome is left to store.
                Err(error @ DbError::App(_)) => {
                    let error = ResourceError::from_db(error);
                    match outcome(&error) {
                        Some(outcome) => break outcome,
                        None => return Err(DbError::app(PlatformError::from(error))),
                    }
                }
                Err(error) => return Err(error),
            }
        };
        let (tenant, operation) = (ctx.tenant_id, ctx.operation_id);
        pool.transaction(move |tx| {
            Box::pin(async move {
                if claim(tx, tenant, operation, index).await? {
                    store(tx, tenant, operation, failed).await?;
                }
                Ok(())
            })
        })
        .await
    }

    async fn try_item(
        &self,
        ctx: &StepContext,
        pool: &DomainPool,
        input: &Input,
        index: usize,
        item: ResourceId,
        again: bool,
    ) -> Result<(), DbError> {
        let request = StepRequest {
            tenant: ctx.tenant_id,
            user: ctx.actor.into_uuid(),
            session: input.session,
            link: None,
            needs: vec![(Some(item), "move"), (Some(input.parent), "create_child")],
            context: input.context.clone(),
            waiter: ctx.operation_id.into_uuid(),
            again,
        };
        let fence = self.authorizer.authorize(request).await;
        let fence: Arc<Fence> = Arc::new(fence.map_err(DbError::App)?);
        let (tenant, operation, parent) = (ctx.tenant_id, ctx.operation_id, input.parent);
        let (actor, bucketing) = (ctx.actor.into_uuid(), self.bucketing);
        fence.changes(item);
        let decided = fence.clone();
        let work = pool.transaction(move |tx| {
            let fence = fence.clone();
            Box::pin(async move {
                if !claim(tx, tenant, operation, index).await? {
                    return Ok(());
                }
                let write = WriteContext {
                    tenant,
                    actor: Some(actor),
                    member: None,
                    bucketing,
                    authority: Authority::Decided(&fence),
                };
                hierarchy::move_to(tx, &write, item, parent, None).await?;
                store(tx, tenant, operation, MOVED).await?;
                Ok(fence.check_deadline()?)
            })
        });
        let me = operation.into_uuid();
        waiting::go_first(pool, tenant, me, || decided.changed(), work).await
    }
}

fn missing() -> DbError {
    DbError::Invalid("a bulk move has no progress row".into())
}

/// Lock the progress. False when the item at `index` is done already.
async fn claim(
    tx: &mut DomainTx,
    tenant: TenantId,
    operation: OperationId,
    index: usize,
) -> Result<bool, DbError> {
    let row = stored(tx, tenant, operation, " FOR UPDATE").await?;
    Ok(row.ok_or_else(missing)?.results.len() == index)
}

async fn store(
    tx: &mut DomainTx,
    tenant: TenantId,
    operation: OperationId,
    outcome: u8,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE bulk_operations SET results = coalesce(results, ''::bytea) || $3, \
         done = done + 1, modified_at = now(), version = version + 1 \
         WHERE tenant_id = $1 AND operation_id = $2",
    )
    .bind(tenant.as_uuid())
    .bind(operation.as_uuid())
    .bind(vec![outcome])
    .execute(tx.conn())
    .await?;
    Ok(())
}

impl SagaDefinition for BulkMoveSaga {
    fn saga_type(&self) -> &'static str {
        SAGA_TYPE
    }

    fn protocol_version(&self) -> i32 {
        PROTOCOL_VERSION
    }

    fn steps(&self) -> Vec<StepDef> {
        [PLAN, FINISH].map(resources_step).to_vec()
    }

    fn pivot(&self) -> &'static str {
        PLAN
    }

    fn advance<'c>(
        &'c self,
        ctx: &'c StepContext,
        pool: &'c DomainPool,
    ) -> BoxFuture<'c, Result<Advance, DbError>> {
        Box::pin(self.batch(ctx, pool))
    }

    fn prepare<'c>(
        &'c self,
        ctx: &'c StepContext,
        again: bool,
    ) -> BoxFuture<'c, Result<Option<Prepared>, DbError>> {
        Box::pin(async move {
            if ctx.step != PLAN {
                return Ok(None);
            }
            let input: Input = decode(&ctx.input)?;
            let request = StepRequest {
                tenant: ctx.tenant_id,
                user: ctx.actor.into_uuid(),
                session: input.session,
                link: None,
                needs: vec![(Some(input.parent), "create_child")],
                context: input.context,
                waiter: ctx.operation_id.into_uuid(),
                again,
            };
            let fence = self.authorizer.authorize(request).await;
            Ok(Some(Arc::new(fence.map_err(DbError::App)?) as Prepared))
        })
    }

    fn is_outdated(&self, error: &DbError) -> bool {
        ResourceError::is_stale(error)
    }

    fn before_commit(&self, ctx: &StepContext) -> Result<(), DbError> {
        if ctx.step == PLAN {
            fence_of(ctx)?.check_deadline()?;
        }
        Ok(())
    }

    fn apply<'c>(
        &'c self,
        ctx: &'c StepContext,
        tx: &'c mut DomainTx,
    ) -> BoxFuture<'c, Result<StepDone, DbError>> {
        Box::pin(async move {
            if ctx.step == PLAN {
                return self.plan(ctx, tx).await;
            }
            let input: Input = decode(&ctx.input)?;
            silent_step(tx, ctx, SAGA_TYPE, FINISH, input.parent).await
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
            let found = progress(resources_pool(ctx.pools)?, ctx.tenant_id, ctx.operation_id)
                .await
                .map_err(|error| DbError::app(PlatformError::from(error)))?
                .map(|progress| (progress.items.len(), progress.total));
            let consistent = match ctx.state {
                SagaState::Completed => found.is_some_and(|(done, total)| done == total),
                SagaState::Compensated => found.is_none(),
                _ => true,
            };
            Ok(verdict(consistent, ctx.state, &found))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_stored_outcome_reads_back_as_the_same_failure() {
        assert!(failure(MOVED).is_none());
        for stored in 1..=PERMISSION_DENIED {
            assert_eq!(outcome(&failure(stored).unwrap()), Some(stored));
        }
        let behind = PlatformError::new(ErrorCode::Unavailable);
        assert_eq!(outcome(&ResourceError::Platform(Box::new(behind))), None);
        assert_eq!(outcome(&ResourceError::StaleDecision), None);
    }
}

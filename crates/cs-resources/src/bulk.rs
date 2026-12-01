//! Resumable bulk operations (spec §19.3 "Bulk moves … chunked, resumable operations with
//! explicit pivots and per-batch progress"; M2 contract §5.6 `[R16]`, rev 8 rulings).
//!
//! - The header lives in `bulk_operations` (≤ 64 KiB); items in `bulk_operation_items`.
//!   Creation writes the header `preparing`, inserts the items in transactions of ≤ 1,000 rows,
//!   then CASes the header to `accepted`. Only `accepted` / `running` operations execute; a
//!   crash while `preparing` executes nothing (a repeated request with the same operation ID
//!   resumes the preparation).
//! - **Each item is its own resources transaction** (its pivot) with its own journal entry and
//!   outbox event, and its result (`ok` or an App. D code) is written in that same
//!   transaction, so a result never disagrees with its effect. Items that fail before any write
//!   record their code in a result-only transaction.
//! - Batches of ≤ 100 items run in sequence; the header's progress (index after the last
//!   finished item) is CASed after each batch. Every item is re-authorized through the
//!   caller-supplied callback right before its transaction (a revocation mid-operation makes
//!   the remaining items report `not_found` / `permission_denied`). Items with a result are
//!   skipped, and a move whose resource is already under the destination writes nothing, so
//!   execution is resumable and idempotent per item.
//! - `GET /operations/{id}` ([`ResourceService::get_operation`]): readable only by its creator
//!   and by tenant auditors (`is_auditor` is the caller's decision); anyone else gets the same
//!   `not_found` as for an absent operation. Results are resource IDs and codes, no names.

use crate::error::{ResourceError, fail};
use crate::fence::ResourceFence;
use crate::service::{ResourceService, WriteCtx, move_tx};
use cs_common::error::{Error as CsError, ErrorCode};
use cs_common::id::{PrincipalId, ResourceId, TenantId};
use cs_db::{DbError, DomainTx};
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

/// Maximum items of a batch move (§15, fixed).
pub const MAX_BATCH_MOVE_ITEMS: usize = 10_000;
/// Items per batch (§5.6).
pub const BULK_BATCH: usize = 100;
/// Items inserted per preparation transaction (rev 8).
pub const PREPARE_CHUNK: usize = 1_000;
/// Item result of a successful item.
pub const RESULT_OK: &str = "ok";

/// A deterministic operation ID for system operations (UUID version 8 over BLAKE3).
pub fn derived_operation_id(kind: &str, parts: &[&[u8]]) -> Uuid {
    let mut h = blake3::Hasher::new();
    h.update(b"cs-bulk-operation/v1\0");
    h.update(kind.as_bytes());
    for p in parts {
        h.update(&[0]);
        h.update(p);
    }
    let mut b = [0u8; 16];
    b.copy_from_slice(&h.finalize().as_bytes()[..16]);
    b[6] = (b[6] & 0x0f) | 0x80;
    b[8] = (b[8] & 0x3f) | 0x80;
    Uuid::from_bytes(b)
}

/// Operation kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationKind {
    BatchMove,
    SubtreePurge,
    ShardSplit,
    Rebucket,
}

impl OperationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            OperationKind::BatchMove => "batch_move",
            OperationKind::SubtreePurge => "subtree_purge",
            OperationKind::ShardSplit => "shard_split",
            OperationKind::Rebucket => "rebucket",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        [
            OperationKind::BatchMove,
            OperationKind::SubtreePurge,
            OperationKind::ShardSplit,
            OperationKind::Rebucket,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }
}

/// Operation states (contract §5.6 plus `preparing`, rev 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationState {
    Preparing,
    Accepted,
    Running,
    Completed,
    BlockedForOperator,
}

impl OperationState {
    pub const fn as_str(self) -> &'static str {
        match self {
            OperationState::Preparing => "preparing",
            OperationState::Accepted => "accepted",
            OperationState::Running => "running",
            OperationState::Completed => "completed",
            OperationState::BlockedForOperator => "blocked_for_operator",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        [
            OperationState::Preparing,
            OperationState::Accepted,
            OperationState::Running,
            OperationState::Completed,
            OperationState::BlockedForOperator,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
    }
}

/// One item result: resource ID and code only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemResult {
    pub index: i64,
    pub resource_id: ResourceId,
    /// `None` until the item finished; `ok` or an App. D code.
    pub code: Option<String>,
}

/// The operation resource (`GET /api/v2/operations/{id}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationView {
    pub operation_id: Uuid,
    pub kind: OperationKind,
    pub state: OperationState,
    pub item_count: i64,
    /// Index after the last finished batch.
    pub progress: i64,
    /// One page of item results (by index).
    pub items: Vec<ItemResult>,
}

/// Re-authorizes one item right before its transaction: returns the fence of a fresh decision
/// covering the item's inputs (move: `edit` on the item, `move_out` on its parent,
/// `create_child` on the destination), or the App. D error that denies it.
pub type ItemAuthorize<'a> =
    &'a (dyn Fn(ResourceId) -> BoxFuture<'a, Result<ResourceFence, ResourceError>> + Send + Sync);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct BatchMoveRequest {
    destination: ResourceId,
}

/// What an execution run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BulkReport {
    pub operation_id: Uuid,
    pub completed: bool,
    /// Items finished in this run (each with its own result).
    pub finished: u32,
    pub outbox: Vec<cs_ops::saga::OutboxRef>,
}

fn bad(msg: &str) -> DbError {
    DbError::Invalid(msg.to_owned())
}

fn invalid(detail: &str) -> ResourceError {
    ResourceError::platform(CsError::new(ErrorCode::InvalidRequest).with_detail(detail.to_owned()))
}

pub(crate) struct Header {
    pub kind: OperationKind,
    pub state: OperationState,
    pub actor: Option<Uuid>,
    pub request: Vec<u8>,
    pub item_count: i64,
    pub progress: i64,
    pub version: i64,
}

type HeaderRow = (String, String, Option<Uuid>, Vec<u8>, i64, i64, i64);

pub(crate) async fn load_header(
    tx: &mut DomainTx,
    tenant: TenantId,
    id: Uuid,
    lock: bool,
) -> Result<Option<Header>, DbError> {
    let sql = format!(
        "SELECT kind, state, actor_id, request, item_count, progress, version FROM bulk_operations \
         WHERE tenant_id = $1 AND operation_id = $2{}",
        if lock { " FOR UPDATE" } else { "" }
    );
    let row: Option<HeaderRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant.as_uuid())
        .bind(id)
        .fetch_optional(tx.conn())
        .await?;
    row.map(|(k, s, actor, request, item_count, progress, version)| {
        Ok(Header {
            kind: OperationKind::parse(&k).ok_or_else(|| bad("corrupt operation kind"))?,
            state: OperationState::parse(&s).ok_or_else(|| bad("corrupt operation state"))?,
            actor,
            request,
            item_count,
            progress,
            version,
        })
    })
    .transpose()
}

/// CAS the header's state / progress.
pub(crate) async fn cas_header(
    tx: &mut DomainTx,
    tenant: TenantId,
    id: Uuid,
    version: i64,
    state: OperationState,
    progress: i64,
) -> Result<(), DbError> {
    let n = sqlx::query(
        "UPDATE bulk_operations SET state = $3, progress = $4, version = version + 1, updated_at = now() \
         WHERE tenant_id = $1 AND operation_id = $2 AND version = $5",
    )
    .bind(tenant.as_uuid())
    .bind(id)
    .bind(state.as_str())
    .bind(progress)
    .bind(version)
    .execute(tx.conn())
    .await?
    .rows_affected();
    if n != 1 {
        return fail(ResourceError::Conflict(
            "operation progress changed concurrently",
        ));
    }
    Ok(())
}

/// Write an item's result if it has none (returns whether this call wrote it).
pub(crate) async fn set_result(
    tx: &mut DomainTx,
    tenant: TenantId,
    id: Uuid,
    index: i64,
    code: &str,
) -> Result<bool, DbError> {
    let n = sqlx::query(
        "UPDATE bulk_operation_items SET result_code = $4, version = version + 1 \
         WHERE tenant_id = $1 AND operation_id = $2 AND item_index = $3 AND result_code IS NULL",
    )
    .bind(tenant.as_uuid())
    .bind(id)
    .bind(index)
    .bind(code)
    .execute(tx.conn())
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Items `[from, from + n)` with their current results.
pub(crate) async fn items_page(
    tx: &mut DomainTx,
    tenant: TenantId,
    id: Uuid,
    from: i64,
    n: i64,
) -> Result<Vec<ItemResult>, DbError> {
    let rows: Vec<(i64, Uuid, Option<String>)> = sqlx::query_as(
        "SELECT item_index, resource_id, result_code FROM bulk_operation_items \
         WHERE tenant_id = $1 AND operation_id = $2 AND item_index >= $3 ORDER BY item_index ASC LIMIT $4",
    )
    .bind(tenant.as_uuid())
    .bind(id)
    .bind(from)
    .bind(n)
    .fetch_all(tx.conn())
    .await?;
    rows.into_iter()
        .map(|(index, r, code)| {
            Ok(ItemResult {
                index,
                resource_id: ResourceId::from_uuid(r).map_err(|_| bad("corrupt item id"))?,
                code,
            })
        })
        .collect()
}

/// The App. D code an item failure records.
pub fn result_code(e: &ResourceError) -> String {
    e.code().as_str().to_owned()
}

impl ResourceService {
    /// Create (or resume creating) a bulk operation: header `preparing`, items in chunks of
    /// ≤ 1,000 rows, then CAS to `accepted`. `operation_id` is chosen by the caller (the API
    /// derives it from the request's idempotency key), so a retried request resumes.
    pub(crate) async fn prepare_operation(
        &self,
        tenant: TenantId,
        actor: Option<PrincipalId>,
        operation_id: Uuid,
        kind: OperationKind,
        request: Vec<u8>,
        items: &[(ResourceId, Option<ResourceId>)],
    ) -> Result<(), ResourceError> {
        let count = i64::try_from(items.len()).unwrap_or(i64::MAX);
        let request = Arc::new(request);
        let existing = self
            .pool()
            .transaction(move |tx| {
                let request = request.clone();
                Box::pin(async move {
                    if let Some(h) = load_header(tx, tenant, operation_id, true).await? {
                        // A subtree purge may be resumed by another actor (the retention
                        // worker); a batch move must be the same request by the same caller.
                        let same = h.kind == kind
                            && (kind == OperationKind::SubtreePurge
                                || (h.actor == actor.map(PrincipalId::into_uuid)
                                    && h.item_count == count
                                    && h.request == *request));
                        if !same {
                            return fail(ResourceError::Conflict(
                                "the operation ID is in use by a different operation",
                            ));
                        }
                        if h.state == OperationState::Preparing {
                            // Resume the preparation from scratch: nothing has executed.
                            sqlx::query(
                                "DELETE FROM bulk_operation_items WHERE tenant_id = $1 AND operation_id = $2",
                            )
                            .bind(tenant.as_uuid())
                            .bind(operation_id)
                            .execute(tx.conn())
                            .await?;
                            sqlx::query(
                                "UPDATE bulk_operations SET item_count = $3, request = $4, version = version + 1, \
                                 updated_at = now() WHERE tenant_id = $1 AND operation_id = $2",
                            )
                            .bind(tenant.as_uuid())
                            .bind(operation_id)
                            .bind(count)
                            .bind(request.as_slice())
                            .execute(tx.conn())
                            .await?;
                        }
                        return Ok(Some(h.state));
                    }
                    sqlx::query(
                        "INSERT INTO bulk_operations (tenant_id, operation_id, kind, actor_id, state, request, item_count, version) \
                         VALUES ($1, $2, $3, $4, 'preparing', $5, $6, 1)",
                    )
                    .bind(tenant.as_uuid())
                    .bind(operation_id)
                    .bind(kind.as_str())
                    .bind(actor.map(PrincipalId::into_uuid))
                    .bind(request.as_slice())
                    .bind(count)
                    .execute(tx.conn())
                    .await?;
                    Ok(None)
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        if existing.is_some_and(|s| s != OperationState::Preparing) {
            return Ok(());
        }
        self.crash_point("bulk.header")?;
        for (c, chunk) in items.chunks(PREPARE_CHUNK).enumerate() {
            let base = i64::try_from(c * PREPARE_CHUNK).unwrap_or(i64::MAX);
            let chunk = Arc::new(chunk.to_vec());
            self.pool()
                .transaction(move |tx| {
                    let chunk = chunk.clone();
                    Box::pin(async move {
                        for (i, (r, target)) in chunk.iter().enumerate() {
                            sqlx::query(
                                "INSERT INTO bulk_operation_items (tenant_id, operation_id, item_index, resource_id, target, version) \
                                 VALUES ($1, $2, $3, $4, $5, 1) ON CONFLICT DO NOTHING",
                            )
                            .bind(tenant.as_uuid())
                            .bind(operation_id)
                            .bind(base + i64::try_from(i).unwrap_or(0))
                            .bind(r.as_uuid())
                            .bind(target.map(ResourceId::into_uuid))
                            .execute(tx.conn())
                            .await?;
                        }
                        Ok(())
                    })
                })
                .await
                .map_err(ResourceError::from_db)?;
            self.crash_point("bulk.items_chunk")?;
        }
        self.pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    let Some(h) = load_header(tx, tenant, operation_id, true).await? else {
                        return Err(bad("operation header missing"));
                    };
                    if h.state != OperationState::Preparing {
                        return Ok(());
                    }
                    let n: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM bulk_operation_items WHERE tenant_id = $1 AND operation_id = $2",
                    )
                    .bind(tenant.as_uuid())
                    .bind(operation_id)
                    .fetch_one(tx.conn())
                    .await?;
                    if n != h.item_count {
                        return Err(bad("operation items incomplete"));
                    }
                    cas_header(tx, tenant, operation_id, h.version, OperationState::Accepted, 0)
                        .await
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        self.crash_point("bulk.accepted")
    }

    /// Accept a batch move (`POST /api/v2/resources:batchMove`, ≤ 10,000 distinct items, one
    /// destination). Returns once the operation is `accepted` (the API answers `202`).
    pub async fn start_batch_move(
        &self,
        ctx: &WriteCtx,
        operation_id: Uuid,
        destination: ResourceId,
        items: &[ResourceId],
    ) -> Result<(), ResourceError> {
        if items.is_empty() || items.len() > MAX_BATCH_MOVE_ITEMS {
            return Err(invalid("A batch move takes 1 to 10,000 items."));
        }
        let mut seen = std::collections::BTreeSet::new();
        if !items.iter().all(|i| seen.insert(*i)) {
            return Err(invalid("A batch move lists each item once."));
        }
        let request = cs_crypto::cbor::to_canonical(&BatchMoveRequest { destination })
            .map_err(|e| ResourceError::platform(CsError::internal(e)))?;
        let rows: Vec<(ResourceId, Option<ResourceId>)> =
            items.iter().map(|i| (*i, Some(destination))).collect();
        self.prepare_operation(
            ctx.tenant,
            Some(ctx.actor),
            operation_id,
            OperationKind::BatchMove,
            request,
            &rows,
        )
        .await
    }

    /// Execute (or resume) an accepted batch move on behalf of its creator. Every item is
    /// re-authorized through `authorize` right before its own transaction.
    pub async fn run_batch_move(
        &self,
        ctx: &WriteCtx,
        operation_id: Uuid,
        authorize: ItemAuthorize<'_>,
    ) -> Result<BulkReport, ResourceError> {
        let tenant = ctx.tenant;
        let actor = ctx.actor;
        let mut report = BulkReport {
            operation_id,
            ..BulkReport::default()
        };
        let (header, destination) = self
            .pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    let Some(h) = load_header(tx, tenant, operation_id, true).await? else {
                        return fail(ResourceError::NotFound);
                    };
                    if h.kind != OperationKind::BatchMove || h.actor != Some(actor.into_uuid()) {
                        return fail(ResourceError::NotFound);
                    }
                    let req: BatchMoveRequest = cs_crypto::cbor::from_canonical(&h.request, 65536)
                        .map_err(|_| bad("corrupt batch move request"))?;
                    if h.state == OperationState::Accepted {
                        cas_header(
                            tx,
                            tenant,
                            operation_id,
                            h.version,
                            OperationState::Running,
                            h.progress,
                        )
                        .await?;
                    }
                    Ok((h, req.destination))
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        match header.state {
            OperationState::Preparing => {
                return Err(ResourceError::Conflict(
                    "the operation is still being prepared",
                ));
            }
            OperationState::Completed | OperationState::BlockedForOperator => {
                report.completed = header.state == OperationState::Completed;
                return Ok(report);
            }
            OperationState::Accepted | OperationState::Running => {}
        }
        let mut progress = header.progress;
        let batch = i64::try_from(BULK_BATCH).unwrap_or(100);
        while progress < header.item_count {
            let items = self
                .pool()
                .transaction(move |tx| {
                    Box::pin(
                        async move { items_page(tx, tenant, operation_id, progress, batch).await },
                    )
                })
                .await
                .map_err(ResourceError::from_db)?;
            for item in &items {
                if item.code.is_some() {
                    continue;
                }
                if let Some(out) = self
                    .bulk_move_item(ctx, operation_id, item, destination, authorize)
                    .await?
                {
                    report.outbox.extend(out);
                }
                report.finished += 1;
                self.crash_point("bulk.item")?;
            }
            let next = items.last().map_or(header.item_count, |i| i.index + 1);
            let done = next >= header.item_count;
            self.pool()
                .transaction(move |tx| {
                    Box::pin(async move {
                        let Some(h) = load_header(tx, tenant, operation_id, true).await? else {
                            return Err(bad("operation header missing"));
                        };
                        if h.progress >= next {
                            return Ok(()); // a concurrent executor got here first
                        }
                        let state = if done {
                            OperationState::Completed
                        } else {
                            OperationState::Running
                        };
                        cas_header(tx, tenant, operation_id, h.version, state, next).await
                    })
                })
                .await
                .map_err(ResourceError::from_db)?;
            progress = next;
            self.crash_point("bulk.batch")?;
        }
        report.completed = true;
        Ok(report)
    }

    /// One batch-move item: re-authorize, then move and record the result in one transaction
    /// (or record the denial alone). Returns the outbox positions written.
    async fn bulk_move_item(
        &self,
        ctx: &WriteCtx,
        operation_id: Uuid,
        item: &ItemResult,
        destination: ResourceId,
        authorize: ItemAuthorize<'_>,
    ) -> Result<Option<Vec<cs_ops::saga::OutboxRef>>, ResourceError> {
        let mut attempts = 0;
        let outcome = loop {
            attempts += 1;
            let fence = match authorize(item.resource_id).await {
                Ok(f) => f,
                Err(e) => break Err(e),
            };
            let (ctx2, fence_c, policy, router) = (
                *ctx,
                Arc::new(fence.clone()),
                *self.policy(),
                self.router().clone(),
            );
            let (rid, index) = (item.resource_id, item.index);
            let r = self
                .write(&fence, move |tx| {
                    let (fence, router) = (fence_c.clone(), router.clone());
                    Box::pin(async move {
                        let moved = move_tx(
                            tx,
                            ctx2,
                            rid,
                            destination,
                            None,
                            &fence,
                            policy,
                            &router,
                            true,
                        )
                        .await?;
                        // The result is written in the item's own pivot transaction.
                        set_result(tx, ctx2.tenant, operation_id, index, RESULT_OK).await?;
                        Ok(moved.map(|m| m.outbox).unwrap_or_default())
                    })
                })
                .await;
            match r {
                Err(ResourceError::FenceMismatch(_)) | Err(ResourceError::FenceExpired)
                    if attempts < 2 =>
                {
                    continue; // contract §6.2: re-authorize once
                }
                other => break other,
            }
        };
        match outcome {
            Ok(out) => Ok(Some(out)),
            Err(e) => {
                let code = result_code(&e);
                if matches!(e, ResourceError::Platform(_)) && e.code() == ErrorCode::Internal {
                    // Infrastructure failure: leave the item for a resumed run.
                    return Err(e);
                }
                let (tenant, index) = (ctx.tenant, item.index);
                self.pool()
                    .transaction(move |tx| {
                        let code = code.clone();
                        Box::pin(async move {
                            set_result(tx, tenant, operation_id, index, &code).await?;
                            Ok(())
                        })
                    })
                    .await
                    .map_err(ResourceError::from_db)?;
                Ok(None)
            }
        }
    }

    /// The destination of a batch move (for the API's per-item authorizer); `not_found` for
    /// another kind or an absent operation.
    pub async fn batch_move_destination(
        &self,
        tenant: TenantId,
        operation_id: Uuid,
    ) -> Result<ResourceId, ResourceError> {
        self.pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    let Some(h) = load_header(tx, tenant, operation_id, false).await? else {
                        return fail(ResourceError::NotFound);
                    };
                    if h.kind != OperationKind::BatchMove {
                        return fail(ResourceError::NotFound);
                    }
                    let req: BatchMoveRequest = cs_crypto::cbor::from_canonical(&h.request, 65536)
                        .map_err(|_| bad("corrupt batch move request"))?;
                    Ok(req.destination)
                })
            })
            .await
            .map_err(ResourceError::from_db)
    }

    /// The creator of an operation, if it exists.
    pub async fn operation_actor(
        &self,
        tenant: TenantId,
        operation_id: Uuid,
    ) -> Result<Option<Uuid>, ResourceError> {
        self.pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    Ok(load_header(tx, tenant, operation_id, false)
                        .await?
                        .and_then(|h| h.actor))
                })
            })
            .await
            .map_err(ResourceError::from_db)
    }

    /// `GET /api/v2/operations/{id}`: the operation with up to `limit` (≤ 1,000) item results
    /// from index `items_from`. Only the creator and tenant auditors may read it; everyone else
    /// gets `not_found`, exactly as for an absent operation.
    pub async fn get_operation(
        &self,
        tenant: TenantId,
        operation_id: Uuid,
        caller: PrincipalId,
        is_auditor: bool,
        items_from: i64,
        limit: i64,
    ) -> Result<OperationView, ResourceError> {
        let limit = limit.clamp(0, 1000);
        self.pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    let Some(h) = load_header(tx, tenant, operation_id, false).await? else {
                        return fail(ResourceError::NotFound);
                    };
                    if !(is_auditor || h.actor == Some(caller.into_uuid())) {
                        return fail(ResourceError::NotFound);
                    }
                    let items =
                        items_page(tx, tenant, operation_id, items_from.max(0), limit).await?;
                    Ok(OperationView {
                        operation_id,
                        kind: h.kind,
                        state: h.state,
                        item_count: h.item_count,
                        progress: h.progress,
                        items,
                    })
                })
            })
            .await
            .map_err(ResourceError::from_db)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_ids_are_stable_v8_and_distinct() {
        let a = derived_operation_id("x", &[b"1"]);
        assert_eq!(a, derived_operation_id("x", &[b"1"]));
        assert_ne!(a, derived_operation_id("x", &[b"2"]));
        assert_ne!(a, derived_operation_id("y", &[b"1"]));
        assert_ne!(
            derived_operation_id("x", &[b"ab", b"c"]),
            derived_operation_id("x", &[b"a", b"bc"])
        );
        assert_eq!(a.get_version_num(), 8);
    }
}

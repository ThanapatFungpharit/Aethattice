//! Purge of content-less resources (M2 contract §5.5, App. F.1 `trashed → purging → purged`).
//!
//! - Trigger: trash-retention expiry, found by [`ResourceService::purge_due`] scanning
//!   `purge_schedule`, or an explicit purge (`delete` permission, policy `allow_explicit_purge`).
//! - Condition: no retention or legal hold on the resource or any descendant (a held
//!   descendant blocks the whole purge with `locked`); object-backed types are refused with
//!   `purge_requires_m3` until M3.
//! - `[R7]` Descendants of a trashed container are usually still `active`. The purge moves each
//!   one through legal F.1 transitions only, each its own transaction with its own journal entry
//!   and outbox event: `active → trashed` (system trash, `trashed_by = system:purge`), then
//!   `trashed → purging`, then `purging → purged`, descendants first.
//! - The root goes `trashed → purging` first. From then on the operation is level-triggered: a
//!   crash anywhere leaves the root `purging` with its schedule entry, and a repeated explicit
//!   purge (or the retention worker once the entry is due) resumes it. Every item transaction
//!   re-checks the state it expects, so N concurrent workers are safe.
//! - Contract rev 6 (7): an explicit purge runs in batches of at most `purge_batch` resources;
//!   before each batch the caller's authorization on the root is re-validated (a fresh root
//!   fence from the caller-supplied callback, checked inside a transaction). A mismatch stops the
//!   remaining batches. Descendants are covered by the root's `delete`. Retention purges are
//!   system actions and need no caller authorization.
//! - Contract rev 6 (4): `purging → purged` deletes the resource's folder entries (all orders)
//!   and its `folder_names` row and decrements `folder_size_shards` in the same transaction; the
//!   resource row stays as a tombstone (E-7).
//! - Resumable batching through `bulk_operations` (§5.6) arrives with slice B5.

use crate::error::{ResourceError, fail};
use crate::events::ResourceChange;
use crate::fence::ResourceFence;
use crate::folder;
use crate::model::{Lock, ResourceState, load};
use crate::service::{
    PURGE_BUCKETS, ResourceService, RowUpdate, TrashTime, WriteCtx, finish, unschedule, update_row,
};
use crate::types::{ContentBinding, TypeMirror};
use cs_common::error::{Error as CsError, ErrorCode};
use cs_common::id::{PrincipalId, ResourceId, TenantId};
use cs_ops::saga::OutboxRef;
use futures::future::BoxFuture;
use std::collections::BTreeSet;
use std::sync::Arc;
use uuid::Uuid;

/// `trashed_by` of a purge cascade's system trash ([R7]).
pub const SYSTEM_PURGE: &str = "system:purge";

/// What a purge did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurgeReport {
    /// Resources that reached `purged` in this call (descendants first, root last).
    pub purged: Vec<ResourceId>,
    /// Committed outbox positions, in commit order.
    pub outbox: Vec<OutboxRef>,
}

/// Outcome of one scheduled purge found by the retention worker.
#[derive(Debug)]
pub struct DuePurge {
    pub tenant_id: TenantId,
    pub resource_id: ResourceId,
    pub result: Result<PurgeReport, ResourceError>,
}

/// Supplies a fresh root fence (a new authorization decision) before each purge batch.
pub type Reauthorize<'a> =
    &'a (dyn Fn() -> BoxFuture<'a, Result<ResourceFence, ResourceError>> + Send + Sync);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    SystemTrash,
    StartPurge,
    FinishPurge,
}

impl ResourceService {
    /// Explicit purge by a user (`delete` permission on the root, policy
    /// `allow_explicit_purge`). `reauthorize` returns a fresh root fence (decision inputs) and is
    /// called before every batch; a stale fence stops the remaining batches.
    pub async fn purge(
        &self,
        ctx: &WriteCtx,
        id: ResourceId,
        reauthorize: Reauthorize<'_>,
    ) -> Result<PurgeReport, ResourceError> {
        if !self.policy().allow_explicit_purge {
            return Err(ResourceError::platform(
                CsError::new(ErrorCode::PermissionDenied)
                    .with_detail("Explicit purge is disabled by policy."),
            ));
        }
        self.purge_inner(ctx.tenant, Some(ctx.actor), id, Some(reauthorize))
            .await
    }

    /// Retention worker pass: purge up to `limit` resources whose trash retention expired.
    /// Safe with N concurrent workers.
    pub async fn purge_due(&self, limit: usize) -> Result<Vec<DuePurge>, ResourceError> {
        let mut due: Vec<(Uuid, Uuid)> = Vec::new();
        for bucket in 0..PURGE_BUCKETS {
            if due.len() >= limit {
                break;
            }
            let bucket = i32::try_from(bucket).unwrap_or(0);
            let take = i64::try_from(limit - due.len()).unwrap_or(i64::MAX);
            let rows: Vec<(Uuid, Uuid)> = self
                .pool()
                .transaction(move |tx| {
                    Box::pin(async move {
                        Ok(sqlx::query_as(
                            "SELECT tenant_id, resource_id FROM purge_schedule \
                             WHERE purge_bucket = $1 AND purge_due_at <= now() ORDER BY purge_due_at ASC LIMIT $2",
                        )
                        .bind(bucket)
                        .bind(take)
                        .fetch_all(tx.conn())
                        .await?)
                    })
                })
                .await?;
            due.extend(rows);
        }
        let mut out = Vec::with_capacity(due.len());
        for (t, r) in due {
            let (Ok(tenant), Ok(id)) = (TenantId::from_uuid(t), ResourceId::from_uuid(r)) else {
                continue;
            };
            let result = self.purge_inner(tenant, None, id, None).await;
            out.push(DuePurge {
                tenant_id: tenant,
                resource_id: id,
                result,
            });
        }
        Ok(out)
    }

    async fn purge_inner(
        &self,
        tenant: TenantId,
        actor: Option<PrincipalId>,
        root: ResourceId,
        reauthorize: Option<Reauthorize<'_>>,
    ) -> Result<PurgeReport, ResourceError> {
        let mut report = PurgeReport::default();
        let Some(r) = self.get_raw(tenant, root).await? else {
            return Err(ResourceError::NotFound);
        };
        match r.state {
            ResourceState::Creating => return Err(ResourceError::NotFound),
            ResourceState::Purged => {
                // A stale schedule entry (crash after the final transaction): drop it.
                self.drop_schedule(tenant, root).await?;
                return Err(ResourceError::NotFound);
            }
            ResourceState::Active => {
                return Err(ResourceError::Conflict(
                    "only trashed resources can be purged",
                ));
            }
            ResourceState::Trashed | ResourceState::Purging => {}
        }
        // Subtree, parents before children (breadth first); descendants are processed in
        // reverse order (every child before its parent), the root last.
        let subtree = self.subtree(tenant, root).await?;
        let mut order: Vec<ResourceId> = subtree.iter().skip(1).rev().copied().collect();
        order.push(root);
        let batch = self.purge_batch().max(1);
        for (n, chunk) in order.chunks(batch).enumerate() {
            let fence = match reauthorize {
                Some(f) => Some(f().await?),
                None => None,
            };
            if n == 0 && r.state == ResourceState::Trashed {
                self.check_purgeable(tenant, &subtree).await?;
                let fence = fence.unwrap_or_else(ResourceFence::system);
                report
                    .outbox
                    .push(self.start_root(tenant, actor, root, &fence).await?);
            } else if let Some(fence) = fence {
                self.revalidate_root(tenant, root, &fence).await?;
            }
            for &id in chunk {
                let steps: &[Step] = if id == root {
                    &[Step::FinishPurge]
                } else {
                    &[Step::SystemTrash, Step::StartPurge, Step::FinishPurge]
                };
                for &step in steps {
                    if let Some(out) = self.item(tenant, id, step).await? {
                        report.outbox.push(out);
                        if step == Step::FinishPurge {
                            report.purged.push(id);
                        }
                    }
                }
            }
        }
        Ok(report)
    }

    /// Re-validate the caller's authorization on the purge root between batches: age fence,
    /// then the root fence inside a transaction; the root must still be purging.
    async fn revalidate_root(
        &self,
        tenant: TenantId,
        root: ResourceId,
        fence: &ResourceFence,
    ) -> Result<(), ResourceError> {
        let fence_c = Arc::new(fence.clone());
        self.write(fence, move |tx| {
            let fence = fence_c.clone();
            Box::pin(async move {
                let r = load(tx, tenant, root, Lock::Share).await?;
                fence.validate(tx, tenant).await?;
                match r {
                    Some(r) if r.state == ResourceState::Purging => Ok(()),
                    _ => fail(ResourceError::NotFound),
                }
            })
        })
        .await
    }

    /// Every resource of the subtree rooted at `root` (root first, breadth first), following
    /// folder entries in all states (purged rows have none).
    async fn subtree(
        &self,
        tenant: TenantId,
        root: ResourceId,
    ) -> Result<Vec<ResourceId>, ResourceError> {
        let mut order = vec![root];
        let mut seen: BTreeSet<ResourceId> = BTreeSet::from([root]);
        let mut i = 0;
        while i < order.len() {
            let parent = order[i];
            i += 1;
            let kids = self
                .pool()
                .transaction(move |tx| {
                    Box::pin(async move { folder::children(tx, tenant, parent).await })
                })
                .await?;
            for k in kids {
                if seen.insert(k.resource_id) {
                    order.push(k.resource_id);
                }
            }
        }
        Ok(order)
    }

    /// No hold on any member of the subtree; no object-backed type (until M3); nothing still
    /// `creating` below the root (its saga decides first).
    async fn check_purgeable(
        &self,
        tenant: TenantId,
        subtree: &[ResourceId],
    ) -> Result<(), ResourceError> {
        let ids = Arc::new(subtree.to_vec());
        self.pool()
            .transaction(move |tx| {
                let ids = ids.clone();
                Box::pin(async move {
                    for id in ids.iter() {
                        let Some(r) = load(tx, tenant, *id, Lock::None).await? else {
                            continue;
                        };
                        if r.state == ResourceState::Purged {
                            continue;
                        }
                        if r.state == ResourceState::Creating {
                            return fail(ResourceError::platform(
                                CsError::new(ErrorCode::Unavailable)
                                    .with_retry_after_ms(1000)
                                    .with_detail(
                                        "A resource in the subtree is still being created.",
                                    ),
                            ));
                        }
                        if r.is_locked() {
                            return fail(ResourceError::Locked);
                        }
                        let binding = TypeMirror::get(tx, &r.type_name)
                            .await?
                            .map(|t| t.content_binding);
                        if r.content_kind != ContentBinding::None.as_str()
                            || binding.is_some_and(|b| b != ContentBinding::None)
                        {
                            return fail(ResourceError::PurgeRequiresM3);
                        }
                    }
                    Ok(())
                })
            })
            .await
            .map_err(ResourceError::from_db)
    }

    /// Root `trashed → purging` (fence validated). Its schedule entry stays until it is purged.
    async fn start_root(
        &self,
        tenant: TenantId,
        actor: Option<PrincipalId>,
        root: ResourceId,
        fence: &ResourceFence,
    ) -> Result<OutboxRef, ResourceError> {
        let (fence_c, j) = (Arc::new(fence.clone()), self.policy().journal_shards);
        let router = self.router().clone();
        self.write(fence, move |tx| {
            let (fence, router) = (fence_c.clone(), router.clone());
            Box::pin(async move {
                let r = load(tx, tenant, root, Lock::Update).await?;
                fence.validate(tx, tenant).await?;
                let Some(r) = r else {
                    return fail(ResourceError::NotFound);
                };
                if r.state != ResourceState::Trashed {
                    return fail(ResourceError::Conflict(
                        "only trashed resources can be purged",
                    ));
                }
                if r.is_locked() {
                    return fail(ResourceError::Locked);
                }
                folder::unlink(tx, &r).await?;
                let pos = router.allocate(tx, tenant, root, j).await?;
                let mut u = RowUpdate::from(&r);
                u.state = ResourceState::Purging;
                let after = update_row(tx, &r, &u, pos).await?;
                folder::link(tx, &after).await?;
                finish(tx, actor, Some(&r), &after, ResourceChange::PurgeStarted).await
            })
        })
        .await
    }

    /// One system transition of the cascade, if the row is in the state the step expects.
    async fn item(
        &self,
        tenant: TenantId,
        id: ResourceId,
        step: Step,
    ) -> Result<Option<OutboxRef>, ResourceError> {
        let j = self.policy().journal_shards;
        let router = self.router().clone();
        self.write(&ResourceFence::system(), move |tx| {
            let router = router.clone();
            Box::pin(async move {
                let Some(r) = load(tx, tenant, id, Lock::Update).await? else {
                    return Ok(None);
                };
                let (to, change) = match (step, r.state) {
                    (Step::SystemTrash, ResourceState::Active) => (
                        ResourceState::Trashed,
                        ResourceChange::Trashed { by_system: true },
                    ),
                    (Step::StartPurge, ResourceState::Trashed) => {
                        (ResourceState::Purging, ResourceChange::PurgeStarted)
                    }
                    (Step::FinishPurge, ResourceState::Purging) => {
                        (ResourceState::Purged, ResourceChange::Purged)
                    }
                    (_, ResourceState::Creating) => {
                        return fail(ResourceError::platform(
                            CsError::new(ErrorCode::Unavailable)
                                .with_retry_after_ms(1000)
                                .with_detail("A resource in the subtree is still being created."),
                        ));
                    }
                    _ => return Ok(None),
                };
                if to != ResourceState::Purged && r.is_locked() {
                    return fail(ResourceError::Locked);
                }
                if step == Step::SystemTrash
                    && let Some(p) = r.parent_id
                {
                    folder::release_name(tx, tenant, p, &r.name_key, id).await?;
                }
                if step == Step::FinishPurge || step == Step::StartPurge {
                    unschedule(tx, &r).await?;
                }
                folder::unlink(tx, &r).await?;
                let pos = router.allocate(tx, tenant, id, j).await?;
                let mut u = RowUpdate::from(&r);
                u.state = to;
                if step == Step::SystemTrash {
                    u.trashed_by = Some(SYSTEM_PURGE.to_owned());
                    u.trash_time = TrashTime::SetUnscheduled;
                } else {
                    // The cascade owns the item from here: no separate retention schedule.
                    u.trash_time = TrashTime::Keep;
                }
                let after = update_row(tx, &r, &u, pos).await?;
                if to == ResourceState::Purged {
                    // Rev 6 (4): a purged row keeps no folder entries, name or size share.
                    if let Some(p) = r.parent_id {
                        folder::release_name(tx, tenant, p, &r.name_key, id).await?;
                        folder::add_size(tx, tenant, p, id, -1).await?;
                    }
                } else {
                    folder::link(tx, &after).await?;
                }
                Ok(Some(finish(tx, None, Some(&r), &after, change).await?))
            })
        })
        .await
    }

    async fn drop_schedule(&self, tenant: TenantId, id: ResourceId) -> Result<(), ResourceError> {
        self.pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    sqlx::query(
                        "DELETE FROM purge_schedule WHERE purge_bucket = $1 AND tenant_id = $2 AND resource_id = $3",
                    )
                    .bind(crate::model::hash_mod(id.as_uuid(), PURGE_BUCKETS))
                    .bind(tenant.as_uuid())
                    .bind(id.as_uuid())
                    .execute(tx.conn())
                    .await?;
                    Ok(())
                })
            })
            .await
            .map_err(ResourceError::from_db)
    }
}

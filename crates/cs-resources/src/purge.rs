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
//!   crash anywhere leaves the root `purging`, its schedule entry due now, and the next worker
//!   pass (or a repeated explicit purge) resumes it. Every item transaction re-checks the state
//!   it expects, so N concurrent workers are safe.
//! - Resumable batching through `bulk_operations` (§5.6) arrives with slice B5.

use crate::error::{ResourceError, fail};
use crate::events::ResourceChange;
use crate::fence::ResourceFence;
use crate::folder;
use crate::journal;
use crate::model::{Lock, ResourceState, load};
use crate::service::{
    PURGE_BUCKETS, ResourceService, RowUpdate, TrashTime, WriteCtx, finish, schedule, unschedule,
    update_row,
};
use crate::types::{ContentBinding, TypeMirror};
use cs_common::error::{Error as CsError, ErrorCode};
use cs_common::id::{PrincipalId, ResourceId, TenantId};
use cs_ops::saga::OutboxRef;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    SystemTrash,
    StartPurge,
    FinishPurge,
}

impl ResourceService {
    /// Explicit purge by a user (`delete` permission, policy `allow_explicit_purge`).
    pub async fn purge(
        &self,
        ctx: &WriteCtx,
        id: ResourceId,
        fence: &ResourceFence,
    ) -> Result<PurgeReport, ResourceError> {
        if !self.policy().allow_explicit_purge {
            return Err(ResourceError::platform(
                CsError::new(ErrorCode::PermissionDenied)
                    .with_detail("Explicit purge is disabled by policy."),
            ));
        }
        self.purge_inner(ctx.tenant, Some(ctx.actor), id, fence)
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
            let result = self
                .purge_inner(tenant, None, id, &ResourceFence::system())
                .await;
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
        fence: &ResourceFence,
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
        // Subtree, parents before children (breadth first).
        let subtree = self.subtree(tenant, root).await?;
        if r.state == ResourceState::Trashed {
            self.check_purgeable(tenant, &subtree).await?;
            let out = self.start_root(tenant, actor, root, fence).await?;
            report.outbox.push(out);
        }
        // Descendants first: reverse breadth-first order puts every child before its parent.
        for &id in subtree.iter().skip(1).rev() {
            for step in [Step::SystemTrash, Step::StartPurge, Step::FinishPurge] {
                if let Some(out) = self.item(tenant, id, step).await? {
                    report.outbox.push(out);
                    if step == Step::FinishPurge {
                        report.purged.push(id);
                    }
                }
            }
        }
        if let Some(out) = self.item(tenant, root, Step::FinishPurge).await? {
            report.outbox.push(out);
            report.purged.push(root);
        }
        Ok(report)
    }

    /// Every resource of the subtree rooted at `root` (root first, breadth first), following
    /// folder entries in all states. Purged rows are skipped (their entries stay as tombstones).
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

    /// Root `trashed → purging` (fence validated), its schedule entry due now.
    async fn start_root(
        &self,
        tenant: TenantId,
        actor: Option<PrincipalId>,
        root: ResourceId,
        fence: &ResourceFence,
    ) -> Result<OutboxRef, ResourceError> {
        let (fence_c, j) = (Arc::new(fence.clone()), self.policy().journal_shards);
        self.write(fence, move |tx| {
            let fence = fence_c.clone();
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
                unschedule(tx, &r).await?;
                folder::unlink(tx, &r).await?;
                let pos = journal::allocate(tx, tenant, root, j).await?;
                let mut u = RowUpdate::from(&r);
                u.state = ResourceState::Purging;
                u.trash_time = TrashTime::DueNow;
                let after = update_row(tx, &r, &u, pos).await?;
                folder::link(tx, &after).await?;
                schedule(tx, &after).await?;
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
        self.write(&ResourceFence::system(), move |tx| {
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
                let pos = journal::allocate(tx, tenant, id, j).await?;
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
                folder::link(tx, &after).await?;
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

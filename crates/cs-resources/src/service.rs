//! Hierarchy operations of the resources domain (spec §4.3, §4.4, App. F.1; M2 contract §5).
//!
//! Every mutation is one resources-domain transaction (App. C rule C1) that writes, together:
//! the resource row (CAS on `version`), its folder entries, exactly one journal entry and
//! exactly one outbox event (§9). Each method returns the committed outbox positions.
//!
//! Authorization is the caller's: every mutating method takes the [`ResourceFence`] of the
//! decision(s) that authorized it and validates it inside the write transaction (§6.2).
//! Error selection follows §13: fence (re-authorize) → `not_found` → `resource_trashed` →
//! `precondition_failed` / `conflict` / `locked`.
//!
//! Lock discipline (READ COMMITTED): the written row is locked `FOR UPDATE` first, then the
//! fence rows and any ancestor chain `FOR SHARE` (§5.3). Conflicting lock orders between
//! concurrent moves end in 40P01/40001, which `DomainPool::transaction` retries as a whole.

use crate::error::{InvalidKind, ResourceError, fail};
use crate::events::{ResourceChange, ResourceEvent, ResourceSummary};
use crate::fence::ResourceFence;
use crate::folder;
use crate::journal;
use crate::model::{
    JournalPosition, Lock, MAX_DEPTH, MAX_METADATA_BYTES, Resource, ResourceImage, ResourceState,
    SpaceKind, hash_mod, load,
};
use crate::name::ResourceName;
use crate::policy::{PolicyRangeError, ResourcesPolicy};
use crate::routing::Router;
use crate::types::TypeMirror;
use cs_common::error::{Error as CsError, ErrorCode};
use cs_common::id::{PrincipalId, ResourceId, TenantId};
use cs_db::idempotency::{
    Begin, IdempotencyRecords, IdempotencyScope, RequestDigest, StoredResponse,
};
use cs_db::outbox::{NewEvent, Outbox};
use cs_db::{DbError, DomainPool, DomainTx, TxFuture};
use cs_ops::saga::OutboxRef;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Resources per subtree-purge batch (§5.6: a batch is at most 100 items).
pub const PURGE_BATCH: usize = 100;
/// Number of purge-schedule buckets ([R17]).
pub const PURGE_BUCKETS: u32 = 64;
/// Poll interval while waiting for a paused journal shard (outside any transaction).
pub(crate) const PAUSED_POLL: Duration = Duration::from_millis(50);

/// Who is writing, in which tenant. The tenant comes only from the authenticated token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteCtx {
    pub tenant: TenantId,
    pub actor: PrincipalId,
}

/// What a committed mutation produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationReceipt {
    /// The resource row as committed (its journal position included).
    pub resource: Resource,
    /// Committed outbox positions (one per mutation).
    pub outbox: Vec<OutboxRef>,
}

/// The idempotency record of one HTTP write (D.3, App. C rule C4). `render` builds the stored
/// response from the committed receipt inside the write transaction (no signing, no network:
/// consistency tokens are issued from the stored positions after commit).
#[derive(Clone)]
pub struct IdemSpec {
    pub scope: IdempotencyScope,
    pub digest: RequestDigest,
    pub retention_hours: i64,
    #[allow(clippy::type_complexity)]
    pub render: Arc<dyn Fn(&MutationReceipt) -> Result<StoredResponse, DbError> + Send + Sync>,
}

impl std::fmt::Debug for IdemSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdemSpec")
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// The outcome of an idempotent write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Idempotent<T> {
    /// Executed now.
    Fresh(T),
    /// A completed earlier request with the same key and digest: its stored response.
    Replay(StoredResponse),
}

pub(crate) fn fresh<T>(r: Idempotent<T>) -> Result<T, ResourceError> {
    match r {
        Idempotent::Fresh(t) => Ok(t),
        Idempotent::Replay(_) => Err(ResourceError::platform(CsError::internal(
            std::io::Error::other("replay without an idempotency record"),
        ))),
    }
}

/// Restore target (contract §5.4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreTarget {
    /// Restore under a different parent (needs `create_child` there).
    pub new_parent: Option<ResourceId>,
    /// Restore under a new name (after a `name_exists` conflict).
    pub new_name: Option<String>,
}

/// The resources-domain hierarchy service.
#[derive(Clone)]
pub struct ResourceService {
    pool: DomainPool,
    policy: ResourcesPolicy,
    create_deadline: Duration,
    purge_batch: usize,
    router: Router,
    listing: crate::layout::LayoutPolicy,
    crash: Option<CrashHook>,
}

/// Crash injection for tests of resumable operations: called with a step name after the step
/// committed; returning true aborts the operation there (as if the process died).
pub type CrashHook = Arc<dyn Fn(&str) -> bool + Send + Sync>;

impl std::fmt::Debug for ResourceService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourceService")
            .field("policy", &self.policy)
            .field("router", &self.router)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------------------
// Shared transaction helpers
// ---------------------------------------------------------------------------------------------

/// A slim ancestor-chain node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Node {
    pub id: ResourceId,
    pub parent: Option<ResourceId>,
    pub state: ResourceState,
    pub type_name: String,
    pub height_bound: i16,
}

#[derive(sqlx::FromRow)]
struct NodeRow {
    resource_id: Uuid,
    parent_id: Option<Uuid>,
    state: String,
    type_name: String,
    height_bound: i16,
}

fn corrupt(msg: &str) -> DbError {
    DbError::app(CsError::internal(std::io::Error::other(msg.to_owned())))
}

/// The chain `start, parent(start), …, space root`, each row read with `lock`. `None` when
/// `start` does not exist in `tenant`. Bounded by the maximum depth.
pub(crate) async fn chain(
    tx: &mut DomainTx,
    tenant: TenantId,
    start: ResourceId,
    lock: Lock,
) -> Result<Option<Vec<Node>>, DbError> {
    let suffix = match lock {
        Lock::None => "",
        Lock::Share => " FOR SHARE",
        Lock::Update => " FOR UPDATE",
    };
    let sql = format!(
        "SELECT resource_id, parent_id, state, type_name, height_bound FROM resources \
         WHERE tenant_id = $1 AND resource_id = $2{suffix}"
    );
    let mut out: Vec<Node> = Vec::new();
    let mut next = Some(start);
    while let Some(id) = next {
        if out.len() > usize::try_from(MAX_DEPTH).unwrap_or(256) {
            return Err(corrupt("ancestor chain exceeds the maximum depth"));
        }
        let row: Option<NodeRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql.clone()))
            .bind(tenant.as_uuid())
            .bind(id.as_uuid())
            .fetch_optional(tx.conn())
            .await?;
        let Some(row) = row else {
            if out.is_empty() {
                return Ok(None);
            }
            return Err(corrupt("ancestor row missing"));
        };
        let parent = row
            .parent_id
            .map(ResourceId::from_uuid)
            .transpose()
            .map_err(|_| corrupt("bad parent id"))?;
        out.push(Node {
            id: ResourceId::from_uuid(row.resource_id).map_err(|_| corrupt("bad id"))?,
            parent,
            state: ResourceState::parse(&row.state).ok_or_else(|| corrupt("bad state"))?,
            type_name: row.type_name,
            height_bound: row.height_bound,
        });
        next = parent;
    }
    Ok(Some(out))
}

/// The ancestors of a row whose parent is `parent` (empty for spaces and the tenant).
pub(crate) async fn ancestors(
    tx: &mut DomainTx,
    tenant: TenantId,
    parent: Option<ResourceId>,
    lock: Lock,
) -> Result<Vec<Node>, DbError> {
    match parent {
        None => Ok(Vec::new()),
        Some(p) => chain(tx, tenant, p, lock)
            .await?
            .ok_or_else(|| corrupt("parent row missing")),
    }
}

/// Whether a chain of ancestors hides its descendants (a trashed or purging ancestor, F.1).
pub(crate) fn hides(ancestors: &[Node]) -> bool {
    ancestors.iter().any(|n| {
        matches!(
            n.state,
            ResourceState::Trashed | ResourceState::Purging | ResourceState::Purged
        )
    })
}

/// Raise `height_bound` on each ancestor so that it covers a subtree of height
/// `subtree_height` attached directly below `ancestors[0]` ([R8]). Only rows whose bound
/// actually grows are written; concurrent raises cannot lose an update.
pub(crate) async fn raise_bounds(
    tx: &mut DomainTx,
    tenant: TenantId,
    ancestors: &[Node],
    subtree_height: i16,
) -> Result<(), DbError> {
    for (i, n) in ancestors.iter().enumerate() {
        let need = i32::try_from(i).unwrap_or(i32::MAX) + 1 + i32::from(subtree_height);
        let need = i16::try_from(need.min(MAX_DEPTH)).unwrap_or(256);
        if n.height_bound < need {
            sqlx::query(
                "UPDATE resources SET height_bound = $3 WHERE tenant_id = $1 AND resource_id = $2 AND height_bound < $3",
            )
            .bind(tenant.as_uuid())
            .bind(n.id.as_uuid())
            .bind(need)
            .execute(tx.conn())
            .await?;
        }
    }
    Ok(())
}

/// How a row write changes the trash timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrashTime {
    Keep,
    /// User/application trash: `trashed_at = now()`, purge due after the retention period.
    Set {
        retention_days: u32,
    },
    /// System trash of a purge cascade ([R7]): `trashed_at = now()`, no schedule entry.
    SetUnscheduled,
    /// Restore.
    Clear,
}

impl TrashTime {
    const fn code(self) -> &'static str {
        match self {
            TrashTime::Keep => "keep",
            TrashTime::Set { .. } => "set",
            TrashTime::SetUnscheduled => "set_unscheduled",
            TrashTime::Clear => "clear",
        }
    }
}

/// The new values of a row write.
#[derive(Debug, Clone)]
pub(crate) struct RowUpdate {
    pub parent_id: Option<ResourceId>,
    pub name: String,
    pub name_key: Vec<u8>,
    pub state: ResourceState,
    pub trashed_by: Option<String>,
    pub trash_time: TrashTime,
    /// `None` keeps the metadata.
    pub metadata: Option<String>,
    pub depth: i16,
    pub generation: i64,
}

impl RowUpdate {
    /// An update that keeps every value of `r`.
    pub fn from(r: &Resource) -> Self {
        Self {
            parent_id: r.parent_id,
            name: r.name.clone(),
            name_key: r.name_key.clone(),
            state: r.state,
            trashed_by: r.trashed_by.clone(),
            trash_time: TrashTime::Keep,
            metadata: None,
            depth: r.depth,
            generation: r.generation,
        }
    }
}

/// CAS-write the row `before` (locked `FOR UPDATE` by the caller) with `u` and journal
/// position `pos`; `version` and `modified_at` advance. Returns the committed row.
pub(crate) async fn update_row(
    tx: &mut DomainTx,
    before: &Resource,
    u: &RowUpdate,
    pos: JournalPosition,
) -> Result<Resource, DbError> {
    if !before.state.can_transition(u.state) && before.state != u.state {
        return fail(ResourceError::Conflict("illegal lifecycle transition"));
    }
    let days = match u.trash_time {
        TrashTime::Set { retention_days } => i32::try_from(retention_days).unwrap_or(i32::MAX),
        _ => 0,
    };
    // Contract rev 6 (3): the stored space_id is a hint; every row write recomputes it from
    // the parent chain (≤ 256), so it is correct for the per-space trash index.
    let space_id = match u.parent_id {
        None => before.resource_id,
        Some(p) => chain(tx, before.tenant_id, p, Lock::None)
            .await?
            .and_then(|c| c.last().map(|n| n.id))
            .ok_or_else(|| corrupt("parent row missing"))?,
    };
    let sql = format!(
        "UPDATE resources SET parent_id = $3, space_id = $4, name = $5, name_key = $6, state = $7, trashed_by = $8, \
           trashed_at = CASE $9 WHEN 'set' THEN now() WHEN 'set_unscheduled' THEN now() WHEN 'clear' THEN NULL ELSE trashed_at END, \
           purge_due_at = CASE $9 WHEN 'set' THEN now() + make_interval(days => $10) WHEN 'set_unscheduled' THEN NULL \
             WHEN 'clear' THEN NULL ELSE purge_due_at END, \
           metadata = COALESCE($11::jsonb, metadata), depth = $12, generation = $13, journal_shard = $14, \
           journal_seq = $15, routing_generation = $16, modified_at = now(), version = version + 1 \
         WHERE tenant_id = $1 AND resource_id = $2 AND version = $17 RETURNING {}",
        crate::model::COLUMNS
    );
    let row = sqlx::query_as::<_, crate::model::Row>(sqlx::AssertSqlSafe(sql))
        .bind(before.tenant_id.as_uuid())
        .bind(before.resource_id.as_uuid())
        .bind(u.parent_id.map(ResourceId::into_uuid))
        .bind(space_id.as_uuid())
        .bind(&u.name)
        .bind(&u.name_key)
        .bind(u.state.as_str())
        .bind(u.trashed_by.as_deref())
        .bind(u.trash_time.code())
        .bind(days)
        .bind(u.metadata.as_deref())
        .bind(u.depth)
        .bind(u.generation)
        .bind(pos.shard)
        .bind(pos.sequence)
        .bind(pos.routing_generation)
        .bind(before.version)
        .fetch_optional(tx.conn())
        .await?;
    match row {
        Some(r) => Resource::try_from(r),
        // The caller holds the row lock, so this is a concurrent writer bug, not a race.
        None => fail(ResourceError::Conflict("concurrent modification")),
    }
}

/// Append the outbox event and the journal entry of a mutation whose row is written.
pub(crate) async fn finish(
    tx: &mut DomainTx,
    actor: Option<PrincipalId>,
    before: Option<&Resource>,
    after: &Resource,
    change: ResourceChange,
) -> Result<OutboxRef, DbError> {
    let op = change.journal_operation();
    let event_type = change.event_type();
    let ev = ResourceEvent {
        tenant_id: after.tenant_id,
        resource_id: after.resource_id,
        actor: actor.map(PrincipalId::into_uuid),
        journal: after.journal,
        resource: ResourceSummary::from(after),
        change,
    };
    finish_with(
        tx,
        before,
        after,
        op,
        event_type,
        crate::events::EVENT_VERSION,
        &ev,
    )
    .await
}

/// Append an outbox event with an explicit payload and version (e.g. `resource.created` v2,
/// `resource.acl_changed`) and the journal entry of a mutation whose row is written.
pub(crate) async fn finish_with<P: serde::Serialize + Sync>(
    tx: &mut DomainTx,
    before: Option<&Resource>,
    after: &Resource,
    op: journal::Operation,
    event_type: &'static str,
    event_version: i32,
    payload: &P,
) -> Result<OutboxRef, DbError> {
    let pos = Outbox::append(
        tx,
        NewEvent {
            tenant_id: Some(after.tenant_id),
            event_type,
            event_version,
            partition_key: after.resource_id.into_uuid(),
            payload,
        },
    )
    .await?;
    let before_img = before.map(ResourceImage::from);
    let after_img = ResourceImage::from(after);
    journal::write_entry(
        tx,
        journal::EntryWrite {
            tenant: after.tenant_id,
            pos: after.journal,
            resource: after.resource_id,
            op,
            before: before_img.as_ref(),
            after: Some(&after_img),
            event_id: pos.event_id,
        },
    )
    .await?;
    Ok(OutboxRef::from(&pos))
}

/// Remove `r`'s purge-schedule entry (before its row is rewritten).
pub(crate) async fn unschedule(tx: &mut DomainTx, r: &Resource) -> Result<(), DbError> {
    sqlx::query(
        "DELETE FROM purge_schedule WHERE purge_bucket = $1 \
         AND purge_due_at = (SELECT purge_due_at FROM resources WHERE tenant_id = $2 AND resource_id = $3) \
         AND tenant_id = $2 AND resource_id = $3",
    )
    .bind(hash_mod(r.resource_id.as_uuid(), PURGE_BUCKETS))
    .bind(r.tenant_id.as_uuid())
    .bind(r.resource_id.as_uuid())
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Insert `r`'s purge-schedule entry from its (written) row's `purge_due_at`.
pub(crate) async fn schedule(tx: &mut DomainTx, r: &Resource) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO purge_schedule (purge_bucket, purge_due_at, tenant_id, resource_id) \
         SELECT $1, purge_due_at, tenant_id, resource_id FROM resources \
         WHERE tenant_id = $2 AND resource_id = $3 AND purge_due_at IS NOT NULL \
         ON CONFLICT DO NOTHING",
    )
    .bind(hash_mod(r.resource_id.as_uuid(), PURGE_BUCKETS))
    .bind(r.tenant_id.as_uuid())
    .bind(r.resource_id.as_uuid())
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Lock the target `FOR UPDATE`, validate the fence, and apply D.3-1 steps 1–2.
/// `allow_trashed`: restore and purge operate on trashed resources.
pub(crate) async fn lock_target(
    tx: &mut DomainTx,
    tenant: TenantId,
    id: ResourceId,
    fence: &ResourceFence,
    allow_trashed: bool,
) -> Result<(Resource, Vec<Node>), DbError> {
    let r = load(tx, tenant, id, Lock::Update).await?;
    fence.validate(tx, tenant).await?;
    let Some(r) = r else {
        return fail(ResourceError::NotFound);
    };
    if r.state.is_invisible() {
        return fail(ResourceError::NotFound);
    }
    let anc = ancestors(tx, tenant, r.parent_id, Lock::None).await?;
    if !allow_trashed && (r.state == ResourceState::Trashed || hides(&anc)) {
        return fail(ResourceError::Trashed);
    }
    Ok((r, anc))
}

fn check_if_match(r: &Resource, if_match: Option<i64>) -> Result<(), DbError> {
    match if_match {
        Some(v) if v != r.version => fail(ResourceError::PreconditionFailed),
        _ => Ok(()),
    }
}

/// Validate a metadata value: a JSON object of at most 16 KiB; returns canonical JSON text.
pub(crate) fn canonical_metadata(v: &serde_json::Value) -> Result<String, ResourceError> {
    if !v.is_object() {
        return Err(ResourceError::Invalid(InvalidKind::Metadata));
    }
    let s = serde_json::to_string(v).map_err(|_| ResourceError::Invalid(InvalidKind::Metadata))?;
    if s.len() > MAX_METADATA_BYTES {
        return Err(ResourceError::Invalid(InvalidKind::Metadata));
    }
    Ok(s)
}

/// A destination container resolved under `FOR SHARE` locks.
pub(crate) struct Destination {
    /// `dest, parent(dest), …, space`.
    pub chain: Vec<Node>,
}

impl Destination {
    /// The space root of the destination (found by walking, not from a stored column).
    pub fn space(&self) -> ResourceId {
        self.chain[self.chain.len() - 1].id
    }
    /// Depth of a direct child of the destination.
    pub fn child_depth(&self) -> i32 {
        i32::try_from(self.chain.len()).unwrap_or(i32::MAX)
    }
}

/// Resolve and lock a destination container for a child of type `child_type`
/// (create, move, restore to a new parent). Applies the destination-side D.3 rules.
pub(crate) async fn destination(
    tx: &mut DomainTx,
    tenant: TenantId,
    dest: ResourceId,
    child_type: &str,
) -> Result<Destination, DbError> {
    let Some(chain) = chain(tx, tenant, dest, Lock::Share).await? else {
        return fail(ResourceError::NotFound);
    };
    if chain[0].state.is_invisible() {
        return fail(ResourceError::NotFound);
    }
    if chain[0].state == ResourceState::Trashed || hides(&chain[1..]) {
        return fail(ResourceError::Trashed);
    }
    let t = TypeMirror::require(tx, &chain[0].type_name).await?;
    if !t.accepts(child_type) {
        return fail(ResourceError::Invalid(InvalidKind::TypeNotAccepted));
    }
    Ok(Destination { chain })
}

/// The move transaction (contract §5.3). With `idempotent`, a resource already under
/// `new_parent` is left untouched (`None`): bulk items resumed after a crash (§5.6).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn move_tx(
    tx: &mut DomainTx,
    ctx: WriteCtx,
    id: ResourceId,
    new_parent: ResourceId,
    if_match: Option<i64>,
    fence: &ResourceFence,
    policy: ResourcesPolicy,
    router: &Router,
    idempotent: bool,
) -> Result<Option<MutationReceipt>, DbError> {
    let (r, src_anc) = lock_target(tx, ctx.tenant, id, fence, false).await?;
    if idempotent && r.parent_id == Some(new_parent) {
        // Already at the destination (a resumed bulk item): nothing to write.
        return Ok(None);
    }
    let Some(old_parent) = r.parent_id else {
        // Spaces and the tenant resource have no parent and cannot be moved.
        return fail(ResourceError::Invalid(InvalidKind::TypeNotAccepted));
    };
    // Destination chain FOR SHARE: conflicts with a concurrent move's FOR UPDATE
    // of any chain member, so opposite moves serialize and the loser sees the cycle.
    let dest_chain = chain(tx, ctx.tenant, new_parent, Lock::Share).await?;
    let Some(dest_chain) = dest_chain else {
        return fail(ResourceError::NotFound);
    };
    if dest_chain[0].state.is_invisible() {
        return fail(ResourceError::NotFound);
    }
    if dest_chain[0].state == ResourceState::Trashed || hides(&dest_chain[1..]) {
        return fail(ResourceError::Trashed);
    }
    check_if_match(&r, if_match)?;
    if dest_chain.iter().any(|n| n.id == id) {
        return fail(ResourceError::Invalid(InvalidKind::MoveIntoDescendant));
    }
    let t = TypeMirror::require(tx, &dest_chain[0].type_name).await?;
    if !t.accepts(&r.type_name) {
        return fail(ResourceError::Invalid(InvalidKind::TypeNotAccepted));
    }
    let dest = Destination { chain: dest_chain };
    let src_space = src_anc.last().map_or(r.space_id, |n| n.id);
    if dest.space() != src_space && !policy.allow_cross_space_moves {
        return fail(ResourceError::platform(
            CsError::new(ErrorCode::PermissionDenied)
                .with_detail("Cross-space moves are disabled by policy."),
        ));
    }
    let new_depth = dest.child_depth();
    if new_depth + i32::from(r.height_bound) > MAX_DEPTH {
        return fail(ResourceError::Invalid(InvalidKind::DepthLimit));
    }
    if old_parent != new_parent {
        folder::claim_name(tx, ctx.tenant, new_parent, &r.name_key, id).await?;
        folder::release_name(tx, ctx.tenant, old_parent, &r.name_key, id).await?;
    }
    folder::unlink(tx, &r).await?;
    folder::add_size(tx, ctx.tenant, old_parent, id, -1).await?;
    let pos = router
        .allocate(tx, ctx.tenant, id, policy.journal_shards)
        .await?;
    let mut u = RowUpdate::from(&r);
    u.parent_id = Some(new_parent);
    u.depth = i16::try_from(new_depth).unwrap_or(256);
    u.generation = r.generation + 1;
    let after = update_row(tx, &r, &u, pos).await?;
    folder::link(tx, &after).await?;
    folder::add_size(tx, ctx.tenant, new_parent, id, 1).await?;
    raise_bounds(tx, ctx.tenant, &dest.chain, r.height_bound).await?;
    let out = finish(
        tx,
        Some(ctx.actor),
        Some(&r),
        &after,
        ResourceChange::Moved {
            old_parent: Some(old_parent),
            new_parent,
            old_space: src_space,
            new_space: dest.space(),
            new_generation: after.generation,
        },
    )
    .await?;
    Ok(Some(MutationReceipt {
        resource: after,
        outbox: vec![out],
    }))
}

// ---------------------------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------------------------

impl ResourceService {
    /// A service over the resources-domain pool with validated policy values.
    pub fn new(pool: DomainPool, policy: ResourcesPolicy) -> Result<Self, PolicyRangeError> {
        policy.validate()?;
        Ok(Self {
            pool,
            policy,
            create_deadline: crate::create::DEADLINE,
            purge_batch: PURGE_BATCH,
            router: Router::new(),
            listing: crate::layout::LayoutPolicy::from_policy(&policy),
            crash: None,
        })
    }

    /// Use `router` for journal allocation (verifying key for generations ≥ 2, split trigger).
    pub fn with_router(mut self, router: Router) -> Self {
        self.router = router;
        self
    }

    /// The journal router (share it with the creation saga).
    pub fn router(&self) -> &Router {
        &self.router
    }

    /// Override the re-bucketing thresholds below their policy ranges. Tests only: contract
    /// OP-2 exercises the mechanisms at reduced thresholds; deployments use the policy.
    pub fn with_layout_policy_for_tests(mut self, l: crate::layout::LayoutPolicy) -> Self {
        self.listing = l;
        self
    }

    pub fn layout_policy(&self) -> crate::layout::LayoutPolicy {
        self.listing
    }

    /// Install a crash hook (tests of crash injection).
    pub fn with_crash_hook(mut self, h: CrashHook) -> Self {
        self.crash = Some(h);
        self
    }

    /// Simulate a crash after `step` if the hook asks for it.
    pub(crate) fn crash_point(&self, step: &str) -> Result<(), ResourceError> {
        match &self.crash {
            Some(h) if h(step) => Err(ResourceError::platform(CsError::internal(
                std::io::Error::other(format!("injected crash after {step}")),
            ))),
            _ => Ok(()),
        }
    }

    /// Override the creation saga's pre-pivot deadline (tests of the deadline abort path).
    pub fn with_create_deadline(mut self, d: Duration) -> Self {
        self.create_deadline = d;
        self
    }

    /// Override the subtree-purge batch size (tests of per-batch re-authorization).
    pub fn with_purge_batch(mut self, n: usize) -> Self {
        self.purge_batch = n.max(1);
        self
    }

    /// Resources per subtree-purge batch (§5.6: at most 100).
    pub fn purge_batch(&self) -> usize {
        self.purge_batch
    }

    pub fn create_deadline(&self) -> Duration {
        self.create_deadline
    }

    pub fn pool(&self) -> &DomainPool {
        &self.pool
    }

    pub fn policy(&self) -> &ResourcesPolicy {
        &self.policy
    }

    /// Run a write transaction: age fence at every attempt, paused-shard wait outside the
    /// transaction ([R15]) bounded by the policy, then `unavailable`.
    pub(crate) async fn write<T, F>(&self, fence: &ResourceFence, f: F) -> Result<T, ResourceError>
    where
        T: Send,
        F: for<'c> Fn(&'c mut DomainTx) -> TxFuture<'c, T> + Send + Sync,
    {
        let deadline = Instant::now() + self.policy.paused_shard_wait;
        let max_age = self.policy.write_auth_max_age;
        loop {
            fence.check_age(max_age)?;
            match self
                .pool
                .transaction(&f)
                .await
                .map_err(ResourceError::from_db)
            {
                Err(ResourceError::ShardPaused) if Instant::now() < deadline => {
                    tokio::time::sleep(PAUSED_POLL).await;
                }
                other => return other,
            }
        }
    }

    /// [`Self::write`] with an optional idempotency record claimed and completed in the same
    /// transaction as the effect (App. C rule C4, D.3): a completed record replays its stored
    /// response; a different request under the same key is `idempotency_mismatch`.
    pub(crate) async fn write_idem<F>(
        &self,
        fence: &ResourceFence,
        idem: Option<&IdemSpec>,
        f: F,
    ) -> Result<Idempotent<MutationReceipt>, ResourceError>
    where
        F: for<'c> Fn(&'c mut DomainTx) -> TxFuture<'c, MutationReceipt> + Send + Sync + 'static,
    {
        let idem = idem.cloned().map(Arc::new);
        let f = Arc::new(f);
        self.write(fence, move |tx| {
            let (idem, f) = (idem.clone(), f.clone());
            Box::pin(async move {
                if let Some(i) = &idem {
                    match IdempotencyRecords::begin(tx, &i.scope, &i.digest, i.retention_hours)
                        .await?
                    {
                        Begin::Replay(r) => return Ok(Idempotent::Replay(r)),
                        Begin::Started => {}
                    }
                }
                let receipt = f(tx).await?;
                if let Some(i) = &idem {
                    let stored = (i.render)(&receipt)?;
                    IdempotencyRecords::complete(tx, &i.scope, &stored).await?;
                }
                Ok(Idempotent::Fresh(receipt))
            })
        })
        .await
    }

    // Non-idempotent entry points (tests, workers): the same transactions without a record.

    pub async fn rename(
        &self,
        ctx: &WriteCtx,
        id: ResourceId,
        new_name: &str,
        if_match: Option<i64>,
        fence: &ResourceFence,
    ) -> Result<MutationReceipt, ResourceError> {
        fresh(
            self.rename_idem(ctx, id, new_name, if_match, fence, None)
                .await?,
        )
    }

    pub async fn update_metadata(
        &self,
        ctx: &WriteCtx,
        id: ResourceId,
        metadata: &serde_json::Value,
        if_match: Option<i64>,
        fence: &ResourceFence,
    ) -> Result<MutationReceipt, ResourceError> {
        fresh(
            self.update_metadata_idem(ctx, id, metadata, if_match, fence, None)
                .await?,
        )
    }

    pub async fn move_resource(
        &self,
        ctx: &WriteCtx,
        id: ResourceId,
        new_parent: ResourceId,
        if_match: Option<i64>,
        fence: &ResourceFence,
    ) -> Result<MutationReceipt, ResourceError> {
        fresh(
            self.move_resource_idem(ctx, id, new_parent, if_match, fence, None)
                .await?,
        )
    }

    pub async fn trash(
        &self,
        ctx: &WriteCtx,
        id: ResourceId,
        if_match: Option<i64>,
        fence: &ResourceFence,
    ) -> Result<MutationReceipt, ResourceError> {
        fresh(self.trash_idem(ctx, id, if_match, fence, None).await?)
    }

    pub async fn restore(
        &self,
        ctx: &WriteCtx,
        id: ResourceId,
        target: &RestoreTarget,
        if_match: Option<i64>,
        fence: &ResourceFence,
    ) -> Result<MutationReceipt, ResourceError> {
        fresh(
            self.restore_idem(ctx, id, target, if_match, fence, None)
                .await?,
        )
    }

    /// Read one resource row (no authorization; existence hiding is the caller's). `creating`,
    /// `purging` and `purged` rows are `not_found` (D.3-1 step 1).
    pub async fn get(&self, tenant: TenantId, id: ResourceId) -> Result<Resource, ResourceError> {
        let r = self.get_raw(tenant, id).await?;
        match r {
            Some(r) if !r.state.is_invisible() => Ok(r),
            _ => Err(ResourceError::NotFound),
        }
    }

    /// Read one resource row in any state (internal and test use).
    pub async fn get_raw(
        &self,
        tenant: TenantId,
        id: ResourceId,
    ) -> Result<Option<Resource>, ResourceError> {
        self.pool
            .transaction(move |tx| Box::pin(async move { load(tx, tenant, id, Lock::None).await }))
            .await
            .map_err(ResourceError::from_db)
    }

    /// One row in any state and whether a trashed or purging ancestor hides it, read in one
    /// transaction (the API's D.3-1 error selection, slice B4a).
    pub async fn locate(
        &self,
        tenant: TenantId,
        id: ResourceId,
    ) -> Result<Option<(Resource, bool)>, ResourceError> {
        self.pool
            .transaction(move |tx| {
                Box::pin(async move {
                    let Some(r) = load(tx, tenant, id, Lock::None).await? else {
                        return Ok(None);
                    };
                    let hidden = hides(&ancestors(tx, tenant, r.parent_id, Lock::None).await?);
                    Ok(Some((r, hidden)))
                })
            })
            .await
            .map_err(ResourceError::from_db)
    }

    /// Whether `id` is hidden by a trashed or purging ancestor.
    pub async fn is_hidden(&self, tenant: TenantId, id: ResourceId) -> Result<bool, ResourceError> {
        self.pool
            .transaction(move |tx| {
                Box::pin(async move {
                    let Some(r) = load(tx, tenant, id, Lock::None).await? else {
                        return fail(ResourceError::NotFound);
                    };
                    Ok(hides(
                        &ancestors(tx, tenant, r.parent_id, Lock::None).await?,
                    ))
                })
            })
            .await
            .map_err(ResourceError::from_db)
    }

    /// Rename (contract §5.2). Permission: `edit`.
    pub async fn rename_idem(
        &self,
        ctx: &WriteCtx,
        id: ResourceId,
        new_name: &str,
        if_match: Option<i64>,
        fence: &ResourceFence,
        idem: Option<&IdemSpec>,
    ) -> Result<Idempotent<MutationReceipt>, ResourceError> {
        let name = Arc::new(ResourceName::parse(new_name)?);
        let (ctx, fence_c, j) = (*ctx, Arc::new(fence.clone()), self.policy.journal_shards);
        let router = self.router.clone();
        self.write_idem(fence, idem, move |tx| {
            let (name, fence, router) = (name.clone(), fence_c.clone(), router.clone());
            Box::pin(async move {
                let (r, _) = lock_target(tx, ctx.tenant, id, &fence, false).await?;
                check_if_match(&r, if_match)?;
                if let Some(parent) = r.parent_id
                    && name.key() != r.name_key.as_slice()
                {
                    folder::claim_name(tx, ctx.tenant, parent, name.key(), id).await?;
                    folder::release_name(tx, ctx.tenant, parent, &r.name_key, id).await?;
                }
                folder::unlink(tx, &r).await?;
                let pos = router.allocate(tx, ctx.tenant, id, j).await?;
                let mut u = RowUpdate::from(&r);
                u.name = name.as_str().to_owned();
                u.name_key = name.key().to_vec();
                let after = update_row(tx, &r, &u, pos).await?;
                folder::link(tx, &after).await?;
                let out = finish(
                    tx,
                    Some(ctx.actor),
                    Some(&r),
                    &after,
                    ResourceChange::Renamed {
                        old_name: r.name.clone(),
                    },
                )
                .await?;
                Ok(MutationReceipt {
                    resource: after,
                    outbox: vec![out],
                })
            })
        })
        .await
    }

    /// Update metadata (contract §5.2). Permission: `edit`. Type-schema validation is M5.
    pub async fn update_metadata_idem(
        &self,
        ctx: &WriteCtx,
        id: ResourceId,
        metadata: &serde_json::Value,
        if_match: Option<i64>,
        fence: &ResourceFence,
        idem: Option<&IdemSpec>,
    ) -> Result<Idempotent<MutationReceipt>, ResourceError> {
        let md = Arc::new(canonical_metadata(metadata)?);
        let (ctx, fence_c, j) = (*ctx, Arc::new(fence.clone()), self.policy.journal_shards);
        let router = self.router.clone();
        self.write_idem(fence, idem, move |tx| {
            let (md, fence, router) = (md.clone(), fence_c.clone(), router.clone());
            Box::pin(async move {
                let (r, _) = lock_target(tx, ctx.tenant, id, &fence, false).await?;
                check_if_match(&r, if_match)?;
                folder::unlink(tx, &r).await?;
                let pos = router.allocate(tx, ctx.tenant, id, j).await?;
                let mut u = RowUpdate::from(&r);
                u.metadata = Some(md.as_str().to_owned());
                let after = update_row(tx, &r, &u, pos).await?;
                folder::link(tx, &after).await?;
                let out = finish(
                    tx,
                    Some(ctx.actor),
                    Some(&r),
                    &after,
                    ResourceChange::Updated,
                )
                .await?;
                Ok(MutationReceipt {
                    resource: after,
                    outbox: vec![out],
                })
            })
        })
        .await
    }

    /// Move (contract §5.3). Permissions: `edit` + `move_out` (source parent) +
    /// `create_child` (destination); the fence covers all of their inputs.
    pub async fn move_resource_idem(
        &self,
        ctx: &WriteCtx,
        id: ResourceId,
        new_parent: ResourceId,
        if_match: Option<i64>,
        fence: &ResourceFence,
        idem: Option<&IdemSpec>,
    ) -> Result<Idempotent<MutationReceipt>, ResourceError> {
        let (ctx, fence_c, policy) = (*ctx, Arc::new(fence.clone()), self.policy);
        let router = self.router.clone();
        self.write_idem(fence, idem, move |tx| {
            let (fence, router) = (fence_c.clone(), router.clone());
            Box::pin(async move {
                move_tx(
                    tx, ctx, id, new_parent, if_match, &fence, policy, &router, false,
                )
                .await?
                .ok_or_else(|| corrupt("move wrote nothing"))
            })
        })
        .await
    }

    /// Trash (contract §5.4, F.1 `active → trashed`). Permission: `delete`.
    pub async fn trash_idem(
        &self,
        ctx: &WriteCtx,
        id: ResourceId,
        if_match: Option<i64>,
        fence: &ResourceFence,
        idem: Option<&IdemSpec>,
    ) -> Result<Idempotent<MutationReceipt>, ResourceError> {
        let (ctx, fence_c, policy) = (*ctx, Arc::new(fence.clone()), self.policy);
        let router = self.router.clone();
        self.write_idem(fence, idem, move |tx| {
            let (fence, router) = (fence_c.clone(), router.clone());
            Box::pin(async move {
                let (r, _) = lock_target(tx, ctx.tenant, id, &fence, false).await?;
                check_if_match(&r, if_match)?;
                let t = TypeMirror::require(tx, &r.type_name).await?;
                if !t.trashable {
                    return fail(ResourceError::Conflict(
                        "this resource type is not trashable",
                    ));
                }
                if r.space_kind == Some(SpaceKind::Personal) {
                    return fail(ResourceError::Conflict("personal spaces are not trashable"));
                }
                if r.is_locked() {
                    return fail(ResourceError::Locked);
                }
                if let Some(parent) = r.parent_id {
                    folder::release_name(tx, ctx.tenant, parent, &r.name_key, id).await?;
                }
                folder::unlink(tx, &r).await?;
                let pos = router
                    .allocate(tx, ctx.tenant, id, policy.journal_shards)
                    .await?;
                let mut u = RowUpdate::from(&r);
                u.state = ResourceState::Trashed;
                u.trashed_by = Some(format!("user:{}", ctx.actor));
                u.trash_time = TrashTime::Set {
                    retention_days: policy.trash_retention_days,
                };
                let after = update_row(tx, &r, &u, pos).await?;
                folder::link(tx, &after).await?;
                schedule(tx, &after).await?;
                let out = finish(
                    tx,
                    Some(ctx.actor),
                    Some(&r),
                    &after,
                    ResourceChange::Trashed { by_system: false },
                )
                .await?;
                Ok(MutationReceipt {
                    resource: after,
                    outbox: vec![out],
                })
            })
        })
        .await
    }

    /// Restore (contract §5.4, F.1 `trashed → active`). Permission: `delete` (and
    /// `create_child` on an explicit new parent).
    pub async fn restore_idem(
        &self,
        ctx: &WriteCtx,
        id: ResourceId,
        target: &RestoreTarget,
        if_match: Option<i64>,
        fence: &ResourceFence,
        idem: Option<&IdemSpec>,
    ) -> Result<Idempotent<MutationReceipt>, ResourceError> {
        let new_name = target
            .new_name
            .as_deref()
            .map(ResourceName::parse)
            .transpose()?;
        let args = Arc::new((target.new_parent, new_name));
        let (ctx, fence_c, policy) = (*ctx, Arc::new(fence.clone()), self.policy);
        let router = self.router.clone();
        self.write_idem(fence, idem, move |tx| {
            let (args, fence, router) = (args.clone(), fence_c.clone(), router.clone());
            Box::pin(async move {
                let (explicit_parent, new_name) = (&args.0, &args.1);
                let (r, src_anc) = lock_target(tx, ctx.tenant, id, &fence, true).await?;
                if r.state != ResourceState::Trashed {
                    return fail(ResourceError::Conflict(
                        "only trashed resources can be restored",
                    ));
                }
                check_if_match(&r, if_match)?;
                let (name, key) = match new_name {
                    Some(n) => (n.as_str().to_owned(), n.key().to_vec()),
                    None => (r.name.clone(), r.name_key.clone()),
                };
                let mut u = RowUpdate::from(&r);
                u.state = ResourceState::Active;
                u.trashed_by = None;
                u.trash_time = TrashTime::Clear;
                u.name = name;
                u.name_key = key.clone();
                let mut dest_chain: Option<Destination> = None;
                if let Some(old_parent) = r.parent_id {
                    let target_parent = explicit_parent.unwrap_or(old_parent);
                    let moved = target_parent != old_parent;
                    let dest = if explicit_parent.is_some() {
                        destination(tx, ctx.tenant, target_parent, &r.type_name).await?
                    } else {
                        // Implicit restore: the parent must be active and not hidden (F.1).
                        let Some(c) = chain(tx, ctx.tenant, target_parent, Lock::Share).await?
                        else {
                            return Err(corrupt("parent row missing"));
                        };
                        if c[0].state != ResourceState::Active || hides(&c[1..]) {
                            return fail(ResourceError::Conflict(
                                "the parent is not active; restore to a new parent",
                            ));
                        }
                        Destination { chain: c }
                    };
                    if moved {
                        if dest.chain.iter().any(|n| n.id == id) {
                            return fail(ResourceError::Invalid(InvalidKind::MoveIntoDescendant));
                        }
                        let src_space = src_anc.last().map_or(r.space_id, |n| n.id);
                        if dest.space() != src_space && !policy.allow_cross_space_moves {
                            return fail(ResourceError::platform(
                                CsError::new(ErrorCode::PermissionDenied)
                                    .with_detail("Cross-space moves are disabled by policy."),
                            ));
                        }
                        let new_depth = dest.child_depth();
                        if new_depth + i32::from(r.height_bound) > MAX_DEPTH {
                            return fail(ResourceError::Invalid(InvalidKind::DepthLimit));
                        }
                        u.parent_id = Some(target_parent);
                        u.depth = i16::try_from(new_depth).unwrap_or(256);
                        u.generation = r.generation + 1;
                    }
                    folder::claim_name(tx, ctx.tenant, target_parent, &key, id).await?;
                    dest_chain = Some(dest);
                }
                unschedule(tx, &r).await?;
                folder::unlink(tx, &r).await?;
                let pos = router
                    .allocate(tx, ctx.tenant, id, policy.journal_shards)
                    .await?;
                let after = update_row(tx, &r, &u, pos).await?;
                folder::link(tx, &after).await?;
                let moved_to = match (r.parent_id, after.parent_id) {
                    (Some(a), Some(b)) if a != b => Some(b),
                    _ => None,
                };
                if let (Some(old), Some(new)) = (r.parent_id, moved_to) {
                    folder::add_size(tx, ctx.tenant, old, id, -1).await?;
                    folder::add_size(tx, ctx.tenant, new, id, 1).await?;
                    if let Some(d) = &dest_chain {
                        raise_bounds(tx, ctx.tenant, &d.chain, r.height_bound).await?;
                    }
                }
                let out = finish(
                    tx,
                    Some(ctx.actor),
                    Some(&r),
                    &after,
                    ResourceChange::Restored {
                        new_parent: moved_to,
                    },
                )
                .await?;
                Ok(MutationReceipt {
                    resource: after,
                    outbox: vec![out],
                })
            })
        })
        .await
    }
}

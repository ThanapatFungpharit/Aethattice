//! Create, rename, move, trash and restore (spec §4.3, §4.4; M2 contract §7.1–§7.4, §7.6.1).
//!
//! Every function is one step inside the caller's resources-domain transaction (READ COMMITTED) and
//! writes the resource row, its folder entry, one journal entry and its outbox event together.
//!
//! **Authorization** is decided before the transaction; [`Authority`] fences it (§4.5): every locked
//! target and ancestor is compared with the decision before anything is written.
//!
//! Lock order: the changed resource `FOR UPDATE`, then ancestor chains `FOR SHARE`, then `spaces`
//! and folder rows, then the journal and outbox counters as late as possible. Two moves that would
//! form a cycle lock each other's chain, so the database aborts one; its retry sees the other move
//! (§7.4).

use crate::ancestors::Chain;
use crate::error::ResourceError;
use crate::events::{self, ResourceEvent, SpaceCreated, Tuple};
use crate::fence::{Authority, RowVersion};
use crate::folder::{self, BucketingPolicy};
use crate::journal::{self, JournalPosition, Operation};
use crate::model::{self, Lock, Resource, ResourceImage, ResourceState, SpaceKind};
use crate::name::ResourceName;
use crate::space::{self, MoveRule};
use crate::types::{self, ResourceType};
use cs_common::id::{ResourceId, TenantId};
use cs_db::outbox::OutboxPosition;
use cs_db::{DbError, DomainTx};
use uuid::Uuid;

/// Who writes, in which tenant, under which policy.
#[derive(Debug, Clone, Copy)]
pub struct WriteContext<'a> {
    pub tenant: TenantId,
    /// `None` for system actions.
    pub actor: Option<Uuid>,
    /// The member behind `actor` when that is a link share of audience `tenant`.
    pub member: Option<Uuid>,
    pub bucketing: BucketingPolicy,
    pub authority: Authority<'a>,
}

/// A resource to create.
#[derive(Debug, Clone)]
pub struct NewResource {
    pub resource_id: ResourceId,
    pub type_name: String,
    /// `None` only for a space and the tenant resource.
    pub parent_id: Option<ResourceId>,
    pub name: ResourceName,
    /// The user who gets the `owner` tuple. `None` only for the tenant resource.
    pub owner: Option<Uuid>,
}

/// A resource after a write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    pub resource: Resource,
    pub space_id: ResourceId,
    /// Committed outbox positions; empty when nothing had to change.
    pub outbox: Vec<OutboxPosition>,
}

/// Tuples that a mutation writes and deletes.
#[derive(Debug, Clone, Default)]
pub(crate) struct TupleChange {
    pub added: Vec<Tuple>,
    pub removed: Vec<Tuple>,
}

impl Written {
    pub(crate) fn new(resource: Resource, space_id: ResourceId, event: OutboxPosition) -> Self {
        Self {
            resource,
            space_id,
            outbox: vec![event],
        }
    }
}

/// Saga step S1: insert the resource in `creating`, with its owner tuple. No caller can see it.
pub async fn reserve(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    new: &NewResource,
) -> Result<(), DbError> {
    if let Some(parent) = new.parent_id {
        let parent = destination(tx, ctx, parent).await?;
        let resource_type = types::require(tx, &new.type_name).await?;
        check_accepts(tx, &parent, &new.type_name).await?;
        parent.check_depth(resource_type.container.then_some(0))?;
    } else if new.type_name != types::SPACE && new.type_name != types::TENANT {
        return Err(ResourceError::TypeNotAccepted.into());
    } else {
        ctx.authority.check_all(tx, ctx.tenant).await?;
    }
    if new.owner.is_none() != (new.type_name == types::TENANT) {
        return Err(DbError::Invalid(
            "every resource but the tenant resource needs an owner".into(),
        ));
    }
    sqlx::query(
        "INSERT INTO resources (tenant_id, resource_id, type_name, parent_id, name, sort_key, \
         owner_id, creator_id, state) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'creating')",
    )
    .bind(ctx.tenant.as_uuid())
    .bind(new.resource_id.as_uuid())
    .bind(&new.type_name)
    .bind(new.parent_id.map(ResourceId::into_uuid))
    .bind(new.name.as_str())
    .bind(new.name.sort_key())
    .bind(new.owner)
    // A person, also when they act through a link.
    .bind(ctx.member.or(ctx.actor))
    .execute(tx.conn())
    .await?;
    let Some(owner) = new.owner else {
        return Ok(());
    };
    sqlx::query(
        "INSERT INTO tuples (tenant_id, resource_id, relation, subject_kind, subject_id) \
         VALUES ($1, $2, 'owner', 'user', $3)",
    )
    .bind(ctx.tenant.as_uuid())
    .bind(new.resource_id.as_uuid())
    .bind(owner)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Saga step P, the pivot: `creating → active` while the parent is still active. `space` is the kind
/// of a space and `None` for everything else. The depth is checked again because the parent may have
/// moved since [`reserve`].
pub async fn activate(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
    space: Option<SpaceKind>,
) -> Result<Written, DbError> {
    let before = model::load(tx, ctx.tenant, resource, Lock::Update)
        .await?
        .ok_or(ResourceError::NotFound)?;
    if before.state != ResourceState::Creating {
        return Err(ResourceError::InvalidTransition.into());
    }
    if space.is_some() != (before.type_name == types::SPACE) {
        return Err(DbError::Invalid(
            "a space needs a kind, and only a space".into(),
        ));
    }
    let resource_type = types::require(tx, &before.type_name).await?;
    let height = container_height(&before, &resource_type);
    let mut after = before.clone();
    after.state = ResourceState::Active;

    let mut space_id = resource;
    let mut candidate = None;
    if let Some(parent) = before.parent_id {
        let chain = destination(tx, ctx, parent).await?;
        chain.check_depth(height)?;
        space_id = chain.space();
        candidate = attach(tx, ctx, &after, &chain, height).await?;
    } else {
        ctx.authority.check_all(tx, ctx.tenant).await?;
    }
    if resource_type.container {
        folder::create_layout(tx, ctx.tenant, resource).await?;
    }
    let tuples = TupleChange {
        added: load_tuples(tx, ctx.tenant, resource).await?,
        removed: Vec::new(),
    };
    let (after, event) = record(tx, ctx, Operation::Created, &before, after, tuples).await?;
    let mut outbox = vec![append_event(tx, Operation::Created, &event).await?];
    if let Some(kind) = space {
        let owner = after
            .owner_id
            .ok_or_else(|| DbError::Invalid("a space needs an owner".into()))?;
        sqlx::query(
            "INSERT INTO spaces (tenant_id, space_id, kind, owner, moves_in, moves_out) \
             VALUES ($1, $2, $3, $4, $5, $5)",
        )
        .bind(ctx.tenant.as_uuid())
        .bind(resource.as_uuid())
        .bind(kind.as_str())
        .bind(owner)
        .bind(MoveRule::default_for(kind).as_str())
        .execute(tx.conn())
        .await?;
        let payload = SpaceCreated {
            kind,
            owner,
            resource: event,
        };
        outbox
            .push(events::append(tx, ctx.tenant, resource, events::SPACE_CREATED, &payload).await?);
    }
    report(tx, ctx, candidate).await?;
    Ok(Written {
        resource: after,
        space_id,
        outbox,
    })
}

/// Saga compensation before the pivot: `creating → purged`. The tombstone was never visible, so it
/// has no journal entry and no event. Repeating it changes nothing.
pub async fn discard(
    tx: &mut DomainTx,
    tenant: TenantId,
    resource: ResourceId,
) -> Result<(), DbError> {
    let Some(reserved) = model::load(tx, tenant, resource, Lock::Update).await? else {
        return Ok(());
    };
    match reserved.state {
        ResourceState::Purged => return Ok(()),
        ResourceState::Creating => {}
        _ => return Err(ResourceError::InvalidTransition.into()),
    }
    sqlx::query("DELETE FROM tuples WHERE tenant_id = $1 AND resource_id = $2")
        .bind(tenant.as_uuid())
        .bind(resource.as_uuid())
        .execute(tx.conn())
        .await?;
    sqlx::query(
        "UPDATE resources SET state = 'purged', modified_at = now(), version = version + 1 \
         WHERE tenant_id = $1 AND resource_id = $2",
    )
    .bind(tenant.as_uuid())
    .bind(resource.as_uuid())
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Rename. `expected_version` is the caller's `If-Match`.
pub async fn rename(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
    name: &ResourceName,
    expected_version: Option<i64>,
) -> Result<Written, DbError> {
    let (before, space_id) = lock_visible(tx, ctx, resource).await?;
    if before.state != ResourceState::Active {
        return Err(ResourceError::Trashed.into());
    }
    check_version(&before, expected_version)?;
    if before.name == name.as_str() {
        return Ok(unchanged(before, space_id));
    }
    let resource_type = types::require(tx, &before.type_name).await?;
    let mut after = before.clone();
    after.name = name.as_str().to_owned();
    after.sort_key = name.sort_key().to_vec();
    folder::delete_entry(tx, &before).await?;
    folder::put_entry(tx, &after, resource_type.container).await?;
    finish(tx, ctx, Operation::Renamed, &before, after, space_id, None).await
}

/// Move under `new_parent` (§7.4). Descendants are not rewritten; the new `generation` revokes the
/// whole subtree. A move to another space needs the types and the policies of both spaces to allow
/// it.
pub async fn move_to(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
    new_parent: ResourceId,
    expected_version: Option<i64>,
) -> Result<Written, DbError> {
    let (before, space_id) = lock_visible(tx, ctx, resource).await?;
    if before.state != ResourceState::Active {
        return Err(ResourceError::Trashed.into());
    }
    check_version(&before, expected_version)?;
    if before.parent_id == Some(new_parent) {
        return Ok(unchanged(before, space_id));
    }
    relocate(
        tx,
        ctx,
        Operation::Moved,
        &before,
        before.clone(),
        space_id,
        new_parent,
    )
    .await
}

/// Trash: `active → trashed`. Marks only this resource; its descendants keep their state and are
/// hidden through it. The new `generation` revokes the whole subtree. Only shared spaces can be
/// trashed (§7.3).
pub async fn trash(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
    expected_version: Option<i64>,
) -> Result<Written, DbError> {
    let actor = ctx
        .actor
        .ok_or_else(|| DbError::Invalid("a trashed resource records who trashed it".into()))?;
    let (before, space_id) = lock_visible(tx, ctx, resource).await?;
    check_version(&before, expected_version)?;
    let resource_type = types::require(tx, &before.type_name).await?;
    if !before.state.can_become(ResourceState::Trashed)
        || !resource_type.trashable
        || (before.type_name == types::SPACE
            && !space::is_trashable(tx, ctx.tenant, resource).await?)
    {
        return Err(ResourceError::InvalidTransition.into());
    }
    if before.locked {
        return Err(ResourceError::Locked.into());
    }
    let mut after = before.clone();
    after.state = ResourceState::Trashed;
    after.trashed_by = Some(actor);
    after.generation += 1;
    folder::delete_entry(tx, &before).await?;
    folder::put_entry(tx, &after, resource_type.container).await?;
    finish(tx, ctx, Operation::Trashed, &before, after, space_id, None).await
}

/// Restore: `trashed → active`, under the old parent or under `new_parent` with the move checks.
pub async fn restore(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
    new_parent: Option<ResourceId>,
    expected_version: Option<i64>,
) -> Result<Written, DbError> {
    let before = lock_target(tx, ctx, resource).await?;
    let new_parent = new_parent.filter(|parent| before.parent_id != Some(*parent));
    // In place, a trashed ancestor is reported before anything about the resource itself (§7.5).
    let space_id = match before.parent_id {
        Some(parent) if new_parent.is_none() => destination(tx, ctx, parent).await?.space(),
        _ => resource,
    };
    check_version(&before, expected_version)?;
    if !before.state.can_become(ResourceState::Active) {
        return Err(ResourceError::InvalidTransition.into());
    }
    let mut after = before.clone();
    after.state = ResourceState::Active;
    after.trashed_by = None;
    if let Some(new_parent) = new_parent {
        // The old parent may itself be trashed: only its space matters here.
        let source_space = match before.parent_id {
            Some(parent) => Chain::lock(tx, ctx.tenant, parent, ctx.authority)
                .await?
                .ok_or_else(|| DbError::Invalid("corrupt hierarchy: missing parent".into()))?
                .space(),
            None => resource,
        };
        return relocate(
            tx,
            ctx,
            Operation::Restored,
            &before,
            after,
            source_space,
            new_parent,
        )
        .await;
    }
    let resource_type = types::require(tx, &before.type_name).await?;
    folder::delete_entry(tx, &before).await?;
    folder::put_entry(tx, &after, resource_type.container).await?;
    finish(tx, ctx, Operation::Restored, &before, after, space_id, None).await
}

/// Put `after`, so far in `source_space`, under `new_parent`: cycle, type, policy and depth checks,
/// entries, counters and heights.
async fn relocate(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    operation: Operation,
    before: &Resource,
    mut after: Resource,
    source_space: ResourceId,
    new_parent: ResourceId,
) -> Result<Written, DbError> {
    let Some(old_parent) = before.parent_id else {
        return Err(ResourceError::SpaceHasNoParent.into());
    };
    let chain = Chain::lock(tx, ctx.tenant, new_parent, ctx.authority)
        .await?
        .ok_or(ResourceError::NotFound)?;
    // Before the visibility check: a trashed resource is on its own chain during a restore.
    if chain.contains(before.resource_id) {
        return Err(ResourceError::MoveCycle.into());
    }
    chain.check_visible()?;
    check_accepts(tx, &chain, &before.type_name).await?;
    space::check_move(tx, ctx.tenant, source_space, chain.space()).await?;
    let resource_type = types::require(tx, &before.type_name).await?;
    let height = container_height(before, &resource_type);
    chain.check_depth(height)?;

    after.parent_id = Some(new_parent);
    after.generation += 1;
    folder::delete_entry(tx, before).await?;
    folder::count_removal(tx, ctx.tenant, old_parent, &ctx.bucketing).await?;
    let candidate = attach(tx, ctx, &after, &chain, height).await?;
    finish(tx, ctx, operation, before, after, chain.space(), candidate).await
}

/// Add the entry of `resource` to its new folder. Returns the folder when it became a candidate for
/// more buckets.
async fn attach(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: &Resource,
    chain: &Chain,
    height: Option<i16>,
) -> Result<Option<ResourceId>, DbError> {
    let folder = chain.container().resource_id;
    if let Some(height) = height {
        chain
            .raise_heights(tx, ctx.tenant, height, ctx.authority)
            .await?;
    }
    folder::put_entry(tx, resource, height.is_some()).await?;
    let crossed = folder::count_insert(tx, ctx.tenant, folder, &ctx.bucketing).await?;
    Ok(crossed.then_some(folder))
}

async fn report(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    candidate: Option<ResourceId>,
) -> Result<(), DbError> {
    match candidate {
        Some(folder) => folder::report_candidate(tx, ctx.tenant, folder).await,
        None => Ok(()),
    }
}

/// Lock the resource being changed and compare it with the decision. `not_found` when no caller can
/// see it.
pub(crate) async fn lock_target(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
) -> Result<Resource, DbError> {
    let found = model::load(tx, ctx.tenant, resource, Lock::Update)
        .await?
        .ok_or(ResourceError::NotFound)?;
    ctx.authority.check(resource, &RowVersion::from(&found))?;
    if found.state.is_invisible() {
        return Err(ResourceError::NotFound.into());
    }
    Ok(found)
}

/// Lock a resource for a write and return it with its space. `not_found` when no caller can see it,
/// `resource_trashed` when an ancestor is trashed; its own state is the caller's to check.
pub(crate) async fn lock_visible(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
) -> Result<(Resource, ResourceId), DbError> {
    let found = lock_target(tx, ctx, resource).await?;
    let space = match found.parent_id {
        Some(parent) => destination(tx, ctx, parent).await?.space(),
        None => resource,
    };
    Ok((found, space))
}

/// The same for ending somebody's access, which is possible wherever the resource is.
pub(crate) async fn lock_anywhere(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
) -> Result<(Resource, ResourceId), DbError> {
    let found = lock_target(tx, ctx, resource).await?;
    let space = match found.parent_id {
        Some(parent) => Chain::lock(tx, ctx.tenant, parent, ctx.authority)
            .await?
            .ok_or(ResourceError::NotFound)?
            .space(),
        None => resource,
    };
    Ok((found, space))
}

/// Lock a container and its ancestors; all of them have to be active.
async fn destination(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    container: ResourceId,
) -> Result<Chain, DbError> {
    let chain = Chain::lock(tx, ctx.tenant, container, ctx.authority)
        .await?
        .ok_or(ResourceError::NotFound)?;
    chain.check_visible()?;
    Ok(chain)
}

async fn check_accepts(tx: &mut DomainTx, parent: &Chain, child: &str) -> Result<(), DbError> {
    let parent_type = types::require(tx, &parent.container().type_name).await?;
    if !parent_type.accepts(child) {
        return Err(ResourceError::TypeNotAccepted.into());
    }
    Ok(())
}

pub(crate) fn check_version(
    resource: &Resource,
    expected: Option<i64>,
) -> Result<(), ResourceError> {
    match expected {
        Some(version) if version != resource.version => Err(ResourceError::PreconditionFailed),
        _ => Ok(()),
    }
}

fn container_height(resource: &Resource, resource_type: &ResourceType) -> Option<i16> {
    resource_type.container.then_some(resource.container_height)
}

pub(crate) fn unchanged(resource: Resource, space_id: ResourceId) -> Written {
    Written {
        resource,
        space_id,
        outbox: Vec::new(),
    }
}

async fn load_tuples(
    tx: &mut DomainTx,
    tenant: TenantId,
    resource: ResourceId,
) -> Result<Vec<Tuple>, DbError> {
    let rows: Vec<(String, String, Uuid, String, Option<i64>)> = sqlx::query_as(
        "SELECT relation, subject_kind, subject_id, subject_relation, \
         (extract(epoch FROM expires_at) * 1000000)::bigint FROM tuples \
         WHERE tenant_id = $1 AND resource_id = $2 \
         ORDER BY relation, subject_kind, subject_id, subject_relation",
    )
    .bind(tenant.as_uuid())
    .bind(resource.as_uuid())
    .fetch_all(tx.conn())
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(relation, subject_kind, subject_id, subject_relation, expires_at_us)| Tuple {
                relation,
                subject_kind,
                subject_id,
                subject_relation,
                expires_at_us,
            },
        )
        .collect())
}

pub(crate) async fn append_event(
    tx: &mut DomainTx,
    operation: Operation,
    event: &ResourceEvent,
) -> Result<OutboxPosition, DbError> {
    let event_type = events::resource_event_type(operation);
    events::append(tx, event.tenant_id, event.resource_id, event_type, event).await
}

/// Record the mutation and emit its event and, if any, the bucketing candidate.
async fn finish(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    operation: Operation,
    before: &Resource,
    after: Resource,
    space_id: ResourceId,
    candidate: Option<ResourceId>,
) -> Result<Written, DbError> {
    let (resource, event) =
        record(tx, ctx, operation, before, after, TupleChange::default()).await?;
    let outbox = vec![append_event(tx, operation, &event).await?];
    report(tx, ctx, candidate).await?;
    Ok(Written {
        resource,
        space_id,
        outbox,
    })
}

/// Write the journal entry and the resource row. Returns the row as stored and its event.
pub(crate) async fn record(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    operation: Operation,
    before: &Resource,
    mut after: Resource,
    tuples: TupleChange,
) -> Result<(Resource, ResourceEvent), DbError> {
    after.version = before.version + 1;
    // A resource in `creating` never existed for the journal.
    let before_image = (before.state != ResourceState::Creating).then(|| before.into());
    let after_image = ResourceImage::from(&after);
    let position = journal::append(
        tx,
        ctx.tenant,
        after.resource_id,
        operation,
        before_image.as_ref(),
        Some(&after_image),
    )
    .await?;
    update_row(tx, before.version, &mut after, position).await?;
    let event = ResourceEvent::new(&after, ctx, position, tuples);
    Ok((after, event))
}

async fn update_row(
    tx: &mut DomainTx,
    expected_version: i64,
    after: &mut Resource,
    position: JournalPosition,
) -> Result<(), DbError> {
    let times: Option<(i64, Option<i64>)> = sqlx::query_as(
        "UPDATE resources SET parent_id = $3, name = $4, sort_key = $5, state = $6, trashed_by = $7, \
         trashed_at = CASE WHEN $6 = 'trashed' THEN COALESCE(trashed_at, now()) END, \
         generation = $8, last_journal_shard = $9, last_journal_seq = $10, modified_at = now(), \
         version = $11, acl_version = $13, inherit = $14 \
         WHERE tenant_id = $1 AND resource_id = $2 AND version = $12 \
         RETURNING (extract(epoch FROM modified_at) * 1000000)::bigint, \
                   (extract(epoch FROM trashed_at) * 1000000)::bigint",
    )
    .bind(after.tenant_id.as_uuid())
    .bind(after.resource_id.as_uuid())
    .bind(after.parent_id.map(ResourceId::into_uuid))
    .bind(&after.name)
    .bind(&after.sort_key)
    .bind(after.state.as_str())
    .bind(after.trashed_by)
    .bind(after.generation)
    .bind(position.shard)
    .bind(position.sequence)
    .bind(after.version)
    .bind(expected_version)
    .bind(after.acl_version)
    .bind(after.inherit)
    .fetch_optional(tx.conn())
    .await?;
    // The row is locked FOR UPDATE, so no other writer can have changed the version.
    let (modified_at_us, trashed_at_us) = times
        .ok_or_else(|| DbError::Invalid("the locked resource row changed its version".into()))?;
    after.modified_at_us = modified_at_us;
    after.trashed_at_us = trashed_at_us;
    Ok(())
}

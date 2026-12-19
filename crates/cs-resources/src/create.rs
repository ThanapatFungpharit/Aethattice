//! Creation saga (M2 contract §5.1, App. F.1 `creating → active | purged`).
//!
//! Every create goes through the M0 saga framework, even for content-less types:
//! 1. `insert` (resources, pre-pivot): parent chain `FOR SHARE` ([R8]), fence, type and depth
//!    checks, name reserved in `folder_names`, row inserted `creating` with an invisible folder
//!    entry, ancestors' `height_bound` raised, journal `create`, outbox `resource.creating`;
//! 2. (M3: content steps);
//! 3. `activate` (resources, **pivot**): CAS `creating → active`, entry visible, journal
//!    `activate`, outbox `resource.created`.
//!
//! Compensation of `insert`: CAS `creating → purged`, release the name, journal `purge`,
//! outbox `resource.purged`. Step idempotency is the framework's (step receipts).
//!
//! Before starting a saga the service runs a read-only preflight of the same checks, so an
//! invalid request or a stale fence does not consume the idempotency key; races that the
//! preflight cannot see are caught by step 1 and compensated, and the caller then receives the
//! re-diagnosed error.

use crate::error::{InvalidKind, ResourceError, fail};
use crate::events::{
    RESOURCE_CREATED, RESOURCE_CREATED_V2, ResourceChange, ResourceCreatedV2, ResourceSummary,
};
use crate::fence::{FenceEntry, ResourceFence};
use crate::folder;
use crate::model::{
    Lock, MAX_DEPTH, Resource, ResourceState, SpaceKind, TYPE_SPACE, TYPE_TENANT, load,
};
use crate::name::ResourceName;
use crate::policy::ResourcesPolicy;
use crate::routing::Router;
use crate::service::{
    Destination, RowUpdate, WriteCtx, canonical_metadata, destination, finish, finish_with,
    raise_bounds, update_row,
};
use crate::types::{ContentBinding, TypeMirror};
use cs_common::error::{Error as CsError, ErrorCode};
use cs_common::id::{OperationId, PrincipalId, ResourceId, TenantId};
use cs_common::idempotency::IdempotencyKey;
use cs_common::vector::DomainId;
use cs_db::idempotency::RequestDigest;
use cs_db::{DbError, DomainPool, DomainTx};
use cs_ops::saga::{
    OutboxRef, ReconcileContext, ReconcileVerdict, SagaDefinition, SagaExecutor, SagaState,
    StartSaga, StepContext, StepDef, StepDone,
};
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Saga type name.
pub const SAGA_TYPE: &str = "resources.create";
/// Protocol version of the saga's input and steps.
pub const PROTOCOL_VERSION: i32 = 1;
/// Pre-pivot deadline (design): after it, the reconciler aborts and compensates.
pub const DEADLINE: Duration = Duration::from_secs(60);
const STEP_INSERT: &str = "insert";
const STEP_ACTIVATE: &str = "activate";
const MAX_INPUT_BYTES: usize = 64 * 1024;

/// A create request (contract §5.1). The tenant and actor come from [`WriteCtx`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateRequest {
    pub type_name: String,
    /// `None` only for `core.space` and `core.tenant`.
    pub parent_id: Option<ResourceId>,
    pub name: String,
    /// Required for `core.space`, absent otherwise.
    pub space_kind: Option<SpaceKind>,
    /// Owner principal (spaces: the owning user); defaults to the actor for spaces.
    pub owner_id: Option<Uuid>,
    pub metadata: Option<serde_json::Value>,
    /// Fixed resource ID (the tenant resource); generated when `None`.
    pub resource_id: Option<ResourceId>,
}

/// A completed create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Created {
    pub operation_id: OperationId,
    /// The resource as read after the pivot.
    pub resource: Resource,
    /// Outbox positions of `resource.creating` and `resource.created`.
    pub outbox: Vec<OutboxRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CreateInput {
    resource_id: ResourceId,
    type_name: String,
    parent_id: Option<ResourceId>,
    name: String,
    space_kind: Option<SpaceKind>,
    owner_id: Option<Uuid>,
    creator_id: Uuid,
    metadata: String,
    fence: Vec<FenceEntry>,
}

impl CreateInput {
    fn decode(b: &[u8]) -> Result<Self, DbError> {
        cs_crypto::cbor::from_canonical(b, MAX_INPUT_BYTES)
            .map_err(|e| DbError::Invalid(format!("creation saga input: {e}")))
    }

    fn fence(&self) -> ResourceFence {
        ResourceFence {
            entries: self.fence.clone(),
            authorized_at: None,
        }
    }
}

/// Checks shared by the preflight and step 1. Returns the destination (when there is a
/// parent) and the depth of the new resource.
async fn check_create(
    tx: &mut DomainTx,
    tenant: TenantId,
    input: &CreateInput,
    lock: Lock,
) -> Result<(Option<Destination>, i32, ContentBinding, bool), DbError> {
    input.fence().validate(tx, tenant).await?;
    let t = TypeMirror::require(tx, &input.type_name).await?;
    let (dest, depth) = match input.parent_id {
        None => (None, 0),
        Some(p) => {
            let d = match lock {
                Lock::Share => destination(tx, tenant, p, &input.type_name).await?,
                _ => {
                    // Preflight: same rules without locks.
                    let Some(c) = crate::service::chain(tx, tenant, p, Lock::None).await? else {
                        return fail(ResourceError::NotFound);
                    };
                    if c[0].state.is_invisible() {
                        return fail(ResourceError::NotFound);
                    }
                    if c[0].state == ResourceState::Trashed || crate::service::hides(&c[1..]) {
                        return fail(ResourceError::Trashed);
                    }
                    let pt = TypeMirror::require(tx, &c[0].type_name).await?;
                    if !pt.accepts(&input.type_name) {
                        return fail(ResourceError::Invalid(InvalidKind::TypeNotAccepted));
                    }
                    Destination { chain: c }
                }
            };
            let depth = d.child_depth();
            (Some(d), depth)
        }
    };
    if depth > MAX_DEPTH {
        return fail(ResourceError::Invalid(InvalidKind::DepthLimit));
    }
    if let Some(p) = input.parent_id {
        let key = crate::name::name_key(&input.name);
        let holder: Option<Uuid> = sqlx::query_scalar(
            "SELECT entry_id FROM folder_names WHERE tenant_id = $1 AND parent_id = $2 AND name_key = $3",
        )
        .bind(tenant.as_uuid())
        .bind(p.as_uuid())
        .bind(&key)
        .fetch_optional(tx.conn())
        .await?;
        if holder.is_some_and(|h| h != input.resource_id.into_uuid()) {
            return fail(ResourceError::NameExists);
        }
    }
    if input.space_kind == Some(SpaceKind::Personal)
        && let Some(owner) = input.owner_id
    {
        let other: Option<Uuid> = sqlx::query_scalar(
            "SELECT resource_id FROM resources WHERE tenant_id = $1 AND owner_id = $2 \
             AND space_kind = 'personal' AND state IN ('creating', 'active', 'trashed')",
        )
        .bind(tenant.as_uuid())
        .bind(owner)
        .fetch_optional(tx.conn())
        .await?;
        if other.is_some_and(|o| o != input.resource_id.into_uuid()) {
            return fail(ResourceError::Conflict(
                "the user already has a personal space",
            ));
        }
    }
    Ok((dest, depth, t.content_binding, t.container))
}

/// The creation saga definition.
#[derive(Debug, Clone)]
pub struct CreationSaga {
    policy: ResourcesPolicy,
    router: Router,
}

impl CreationSaga {
    pub fn new(policy: ResourcesPolicy) -> Self {
        Self {
            policy,
            router: Router::new(),
        }
    }

    /// A saga allocating journal positions through `router` (it must verify the same routing
    /// key as the service once routing generations ≥ 2 exist).
    pub fn with_router(policy: ResourcesPolicy, router: Router) -> Self {
        Self { policy, router }
    }

    async fn insert(&self, ctx: &StepContext, tx: &mut DomainTx) -> Result<StepDone, DbError> {
        let input = CreateInput::decode(&ctx.input)?;
        let tenant = ctx.tenant_id;
        let id = input.resource_id;
        if load(tx, tenant, id, Lock::None).await?.is_some() {
            return fail(ResourceError::Conflict("the resource already exists"));
        }
        let (dest, depth, binding, container) =
            check_create(tx, tenant, &input, Lock::Share).await?;
        let name = ResourceName::parse(&input.name).map_err(ResourceError::into_db)?;
        if let Some(p) = input.parent_id {
            folder::claim_name(tx, tenant, p, name.key(), id).await?;
        }
        let pos = self
            .router
            .allocate(tx, tenant, id, self.policy.journal_shards)
            .await?;
        let space_id = match &dest {
            Some(d) => d.space(),
            None => id,
        };
        let sql = format!(
            "INSERT INTO resources (tenant_id, resource_id, type_name, space_id, parent_id, name, name_key, owner_id, \
               creator_id, space_kind, state, content_kind, depth, metadata, journal_shard, journal_seq, \
               routing_generation, version) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'creating', $11, $12, $13::jsonb, $14, $15, $16, 1) \
             RETURNING {}",
            crate::model::COLUMNS
        );
        let row = sqlx::query_as::<_, crate::model::Row>(sqlx::AssertSqlSafe(sql))
            .bind(tenant.as_uuid())
            .bind(id.as_uuid())
            .bind(&input.type_name)
            .bind(space_id.as_uuid())
            .bind(input.parent_id.map(ResourceId::into_uuid))
            .bind(name.as_str())
            .bind(name.key())
            .bind(input.owner_id)
            .bind(input.creator_id)
            .bind(input.space_kind.map(SpaceKind::as_str))
            .bind(binding.as_str())
            .bind(i16::try_from(depth).unwrap_or(256))
            .bind(&input.metadata)
            .bind(pos.shard)
            .bind(pos.sequence)
            .bind(pos.routing_generation)
            .fetch_one(tx.conn())
            .await?;
        let after = Resource::try_from(row)?;
        if container {
            folder::create_layout(tx, tenant, id).await?;
        }
        if let (Some(p), Some(d)) = (input.parent_id, &dest) {
            folder::link(tx, &after).await?;
            folder::add_size(tx, tenant, p, id, 1).await?;
            raise_bounds(tx, tenant, &d.chain, 0).await?;
        }
        let out = finish(tx, Some(ctx.actor), None, &after, ResourceChange::Creating).await?;
        Ok(StepDone {
            result: id.as_bytes().to_vec(),
            outbox: vec![out],
        })
    }

    async fn activate(&self, ctx: &StepContext, tx: &mut DomainTx) -> Result<StepDone, DbError> {
        let input = CreateInput::decode(&ctx.input)?;
        let tenant = ctx.tenant_id;
        let id = input.resource_id;
        let Some(r) = load(tx, tenant, id, Lock::Update).await? else {
            return fail(ResourceError::NotFound);
        };
        if r.state != ResourceState::Creating {
            return fail(ResourceError::Conflict(
                "only creating resources can be activated",
            ));
        }
        folder::unlink(tx, &r).await?;
        let pos = self
            .router
            .allocate(tx, tenant, id, self.policy.journal_shards)
            .await?;
        let mut u = RowUpdate::from(&r);
        u.state = ResourceState::Active;
        let after = update_row(tx, &r, &u, pos).await?;
        folder::link(tx, &after).await?;
        // TL ruling rev 7 (1): the pivot writes the owner tuple for types with an `owner`
        // relation and announces the initial tuples in `resource.created` v2.
        let t = TypeMirror::require(tx, &after.type_name).await?;
        let mut initial_tuples = Vec::new();
        if t.has_relation(crate::acl::OWNER)
            && let Some(owner) = after.owner_id
        {
            let tuple = crate::acl::user_tuple(crate::acl::OWNER, owner);
            crate::acl::insert_tuple(tx, tenant, id, &tuple).await?;
            initial_tuples.push(tuple);
        }
        let ev = ResourceCreatedV2 {
            tenant_id: tenant,
            resource_id: id,
            actor: Some(ctx.actor.into_uuid()),
            journal: after.journal,
            resource: ResourceSummary::from(&after),
            initial_tuples,
        };
        let out = finish_with(
            tx,
            Some(&r),
            &after,
            ResourceChange::Created.journal_operation(),
            RESOURCE_CREATED,
            RESOURCE_CREATED_V2,
            &ev,
        )
        .await?;
        Ok(StepDone {
            result: id.as_bytes().to_vec(),
            outbox: vec![out],
        })
    }

    async fn compensate_insert(
        &self,
        ctx: &StepContext,
        tx: &mut DomainTx,
    ) -> Result<StepDone, DbError> {
        let input = CreateInput::decode(&ctx.input)?;
        let tenant = ctx.tenant_id;
        let id = input.resource_id;
        let Some(r) = load(tx, tenant, id, Lock::Update).await? else {
            return Err(DbError::Invalid(
                "compensating a creation whose row is missing".into(),
            ));
        };
        if r.state != ResourceState::Creating {
            return fail(ResourceError::Conflict(
                "only creating resources can be compensated",
            ));
        }
        if let Some(p) = r.parent_id {
            folder::release_name(tx, tenant, p, &r.name_key, id).await?;
        }
        folder::unlink(tx, &r).await?;
        let pos = self
            .router
            .allocate(tx, tenant, id, self.policy.journal_shards)
            .await?;
        let mut u = RowUpdate::from(&r);
        u.state = ResourceState::Purged;
        let after = update_row(tx, &r, &u, pos).await?;
        // Rev 6 (4): a purged row keeps no folder entries or size share (name released above).
        if let Some(p) = r.parent_id {
            folder::add_size(tx, tenant, p, id, -1).await?;
        }
        let out = finish(
            tx,
            Some(ctx.actor),
            Some(&r),
            &after,
            ResourceChange::Purged,
        )
        .await?;
        Ok(StepDone {
            result: id.as_bytes().to_vec(),
            outbox: vec![out],
        })
    }
}

impl SagaDefinition for CreationSaga {
    fn saga_type(&self) -> &'static str {
        SAGA_TYPE
    }

    fn protocol_version(&self) -> i32 {
        PROTOCOL_VERSION
    }

    fn steps(&self) -> Vec<StepDef> {
        vec![
            StepDef {
                name: STEP_INSERT,
                domain: DomainId::Resources,
            },
            StepDef {
                name: STEP_ACTIVATE,
                domain: DomainId::Resources,
            },
        ]
    }

    fn pivot(&self) -> &'static str {
        STEP_ACTIVATE
    }

    fn apply<'c>(
        &'c self,
        ctx: &'c StepContext,
        tx: &'c mut DomainTx,
    ) -> BoxFuture<'c, Result<StepDone, DbError>> {
        Box::pin(async move {
            match ctx.step {
                STEP_INSERT => self.insert(ctx, tx).await,
                STEP_ACTIVATE => self.activate(ctx, tx).await,
                other => Err(DbError::Invalid(format!("unknown creation step {other}"))),
            }
            .map_err(ResourceError::paused_is_transient)
        })
    }

    fn compensate<'c>(
        &'c self,
        ctx: &'c StepContext,
        _applied: &'c StepDone,
        tx: &'c mut DomainTx,
    ) -> BoxFuture<'c, Result<StepDone, DbError>> {
        Box::pin(async move {
            match ctx.step {
                STEP_INSERT => self.compensate_insert(ctx, tx).await,
                other => Err(DbError::Invalid(format!(
                    "creation step {other} is not compensable"
                ))),
            }
            .map_err(ResourceError::paused_is_transient)
        })
    }

    fn reconcile<'a>(
        &'a self,
        ctx: &'a ReconcileContext<'a>,
    ) -> BoxFuture<'a, Result<ReconcileVerdict, DbError>> {
        Box::pin(async move {
            let input = CreateInput::decode(ctx.input)?;
            let Some(pool) = ctx.pools.get(&DomainId::Resources) else {
                return Err(DbError::Invalid("no resources pool".into()));
            };
            let (tenant, id) = (ctx.tenant_id, input.resource_id);
            let state: Option<String> = pool
                .transaction(move |tx| {
                    Box::pin(async move {
                        Ok(sqlx::query_scalar(
                            "SELECT state FROM resources WHERE tenant_id = $1 AND resource_id = $2",
                        )
                        .bind(tenant.as_uuid())
                        .bind(id.as_uuid())
                        .fetch_optional(tx.conn())
                        .await?)
                    })
                })
                .await?;
            let ok = match ctx.state {
                // Completed: the pivot committed; later user actions may have moved it on.
                SagaState::Completed => state.as_deref().is_some_and(|s| s != "creating"),
                SagaState::Compensated => matches!(state.as_deref(), None | Some("purged")),
                _ => true,
            };
            Ok(if ok {
                ReconcileVerdict::Consistent
            } else {
                ReconcileVerdict::Divergent(format!(
                    "creation saga {} but resource state {state:?}",
                    ctx.state
                ))
            })
        })
    }
}

/// Look up an existing creation saga by idempotency key (plain read on the operations domain,
/// outside any resources transaction).
async fn existing_operation(
    ops: &DomainPool,
    tenant: TenantId,
    key: &IdempotencyKey,
) -> Result<bool, ResourceError> {
    let key = Arc::new(key.as_str().to_owned());
    let found: Option<Uuid> = ops
        .transaction(move |tx| {
            let key = key.clone();
            Box::pin(async move {
                Ok(sqlx::query_scalar(
                    "SELECT operation_id FROM sagas WHERE tenant_id = $1 AND saga_type = $2 AND idempotency_key = $3",
                )
                .bind(tenant.as_uuid())
                .bind(SAGA_TYPE)
                .bind(key.as_str())
                .fetch_optional(tx.conn())
                .await?)
            })
        })
        .await?;
    Ok(found.is_some())
}

impl crate::service::ResourceService {
    /// Create a resource through the creation saga (contract §5.1). Permission: `create_child`
    /// on the parent (or `create_shared_space` on `core.tenant` for shared spaces); `fence` is
    /// that decision's resource-side inputs. Idempotency key required (App. C rule C4): a
    /// repeated request returns the same operation's outcome.
    pub async fn create(
        &self,
        exec: &SagaExecutor,
        ctx: &WriteCtx,
        req: &CreateRequest,
        key: &IdempotencyKey,
        digest: RequestDigest,
        fence: &ResourceFence,
    ) -> Result<Created, ResourceError> {
        let name = ResourceName::parse(&req.name)?;
        let metadata = match &req.metadata {
            Some(v) => canonical_metadata(v)?,
            None => "{}".to_owned(),
        };
        let is_root = req.type_name == TYPE_SPACE || req.type_name == TYPE_TENANT;
        if is_root != req.parent_id.is_none()
            || (req.type_name == TYPE_SPACE) != req.space_kind.is_some()
        {
            return Err(ResourceError::Invalid(InvalidKind::TypeNotAccepted));
        }
        if req.space_kind == Some(SpaceKind::AppPrivate) {
            // App-private spaces are created only by applications (M5).
            return Err(ResourceError::platform(CsError::new(
                ErrorCode::PermissionDenied,
            )));
        }
        let owner_id = match (req.owner_id, req.type_name == TYPE_SPACE) {
            (Some(o), _) => Some(o),
            (None, true) => Some(ctx.actor.into_uuid()),
            (None, false) => (req.type_name != TYPE_TENANT).then(|| ctx.actor.into_uuid()),
        };
        let input = CreateInput {
            resource_id: match req.resource_id {
                Some(id) => id,
                None => ResourceId::generate()?,
            },
            type_name: req.type_name.clone(),
            parent_id: req.parent_id,
            name: name.as_str().to_owned(),
            space_kind: req.space_kind,
            owner_id,
            creator_id: ctx.actor.into_uuid(),
            metadata,
            fence: fence.entries.clone(),
        };
        fence.check_age(self.policy().write_auth_max_age)?;
        let tenant = ctx.tenant;
        let duplicate = existing_operation(exec.operations_pool(), tenant, key).await?;
        if !duplicate {
            self.preflight(tenant, &input).await?;
        }
        let bytes = cs_crypto::cbor::to_canonical(&input)
            .map_err(|e| ResourceError::platform(CsError::internal(e)))?;
        let op = exec
            .start(StartSaga {
                saga_type: SAGA_TYPE.to_owned(),
                tenant_id: tenant,
                actor: ctx.actor,
                idempotency_key: key.clone(),
                request_digest: digest,
                deadline: self.create_deadline(),
                input: bytes,
            })
            .await?;
        // §4.3 step 1 (rev 16 (4)): a step routed to a paused shard waits up to the policy
        // bound for the new routing generation, then answers `unavailable` (retryable); the
        // operation stays pending and a retry with the same key resumes it.
        let paused_until = std::time::Instant::now() + self.policy().paused_shard_wait;
        let drove = loop {
            match exec.drive(tenant, op).await {
                Err(cs_ops::saga::OpsError::Db(DbError::Busy(_))) => {
                    if std::time::Instant::now() >= paused_until {
                        return Err(ResourceError::ShardPaused);
                    }
                    tokio::time::sleep(crate::service::PAUSED_POLL).await;
                }
                other => break other,
            }
        };
        let state = match drove {
            Ok(s) => s,
            Err(cs_ops::saga::OpsError::Db(DbError::App(e))) => {
                return Err(ResourceError::from_platform(*e));
            }
            // Transient failure: the saga continues under the reconciler.
            Err(e) => {
                tracing::warn!(operation = %op, error = %e, "creation saga did not finish");
                return Err(ResourceError::OutcomeUnknown);
            }
        };
        let rec = exec.load(tenant, op).await?;
        let input = CreateInput::decode(&rec.doc.input).map_err(ResourceError::from_db)?;
        match state {
            SagaState::Completed => {
                let resource = self
                    .get_raw(tenant, input.resource_id)
                    .await?
                    .ok_or(ResourceError::NotFound)?;
                let outbox = rec
                    .doc
                    .steps
                    .iter()
                    .filter_map(|s| s.done.as_ref())
                    .flat_map(|d| d.outbox.iter().cloned())
                    .collect();
                Ok(Created {
                    operation_id: op,
                    resource,
                    outbox,
                })
            }
            SagaState::Compensated => {
                // Re-diagnose against the current state for a precise error.
                match self.preflight(tenant, &input).await {
                    Err(e) => Err(e),
                    Ok(()) => Err(ResourceError::Conflict(
                        "the creation was rolled back; retry with a new Idempotency-Key",
                    )),
                }
            }
            SagaState::BlockedForOperator => Err(ResourceError::platform(CsError::internal(
                std::io::Error::other("creation saga blocked for operator"),
            ))),
            _ => Err(ResourceError::OutcomeUnknown),
        }
    }

    /// Read-only run of the step-1 checks (no locks, no writes).
    async fn preflight(&self, tenant: TenantId, input: &CreateInput) -> Result<(), ResourceError> {
        let input = Arc::new(input.clone());
        self.pool()
            .transaction(move |tx| {
                let input = input.clone();
                Box::pin(async move {
                    check_create(tx, tenant, &input, Lock::None).await?;
                    Ok(())
                })
            })
            .await
            .map_err(ResourceError::from_db)
    }

    /// Create a space (`core.space`, contract §4.3, OP-8). Personal spaces are unique per
    /// (tenant, owner).
    #[allow(clippy::too_many_arguments)]
    pub async fn create_space(
        &self,
        exec: &SagaExecutor,
        ctx: &WriteCtx,
        kind: SpaceKind,
        name: &str,
        owner: Option<PrincipalId>,
        key: &IdempotencyKey,
        digest: RequestDigest,
        fence: &ResourceFence,
    ) -> Result<Created, ResourceError> {
        self.create(
            exec,
            ctx,
            &CreateRequest {
                type_name: TYPE_SPACE.to_owned(),
                parent_id: None,
                name: name.to_owned(),
                space_kind: Some(kind),
                owner_id: owner.map(PrincipalId::into_uuid),
                metadata: None,
                resource_id: None,
            },
            key,
            digest,
            fence,
        )
        .await
    }

    /// Create the tenant's `core.tenant` resource (contract §1, §11.1). Its resource ID is the
    /// tenant ID; idempotent per tenant (fixed idempotency key).
    pub async fn create_tenant_resource(
        &self,
        exec: &SagaExecutor,
        tenant: TenantId,
        actor: PrincipalId,
        name: &str,
    ) -> Result<Created, ResourceError> {
        let id = ResourceId::from_uuid(tenant.into_uuid())
            .map_err(|e| ResourceError::platform(CsError::internal(e)))?;
        let key = IdempotencyKey::parse("core.tenant")
            .map_err(|e| ResourceError::platform(CsError::internal(e)))?;
        let digest = *blake3::hash(format!("core.tenant:{tenant}").as_bytes()).as_bytes();
        self.create(
            exec,
            &WriteCtx { tenant, actor },
            &CreateRequest {
                type_name: TYPE_TENANT.to_owned(),
                parent_id: None,
                name: name.to_owned(),
                space_kind: None,
                owner_id: None,
                metadata: None,
                resource_id: Some(id),
            },
            &key,
            digest,
            &ResourceFence::system(),
        )
        .await
    }
}

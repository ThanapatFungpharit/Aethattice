//! Creating resources and shared spaces: the `resources.create` saga (M2 contract §7.6.1; App. F.1).
//!
//! `reserve` inserts the resource in `creating`; `activate`, the pivot, makes it active. Both are
//! resources-domain steps today; M3 puts the content steps between them. Before the pivot a failure
//! is compensated to `purged`.
//!
//! **Authorization is the caller's.** The §4.5 write fence has to run inside both steps; until it
//! exists no API route may call [`create`].

use crate::ancestors::Chain;
use crate::error::ResourceError;
use crate::events::{self, SagaStep};
use crate::folder::BucketingPolicy;
use crate::hierarchy::{self, NewResource, WriteContext};
use crate::model::{self, Lock, Resource, ResourceState, SpaceKind};
use crate::name::ResourceName;
use crate::types;
use cs_common::error::{Error as PlatformError, ErrorCode};
use cs_common::id::{OperationId, PrincipalId, ResourceId, TenantId};
use cs_common::idempotency::IdempotencyKey;
use cs_common::vector::DomainId;
use cs_db::idempotency::RequestDigest;
use cs_db::{DbError, DomainPool, DomainTx};
use cs_ops::saga::{
    MAX_DOC_BYTES, OpsError, OutboxRef, ReconcileContext, ReconcileVerdict, SagaDefinition,
    SagaExecutor, SagaState, StartSaga, StepContext, StepDef, StepDone,
};
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

pub const SAGA_TYPE: &str = "resources.create";
const PROTOCOL_VERSION: i32 = 1;
const RESERVE: &str = "reserve";
const ACTIVATE: &str = "activate";
/// How long a creation may stay before its pivot; after that it is compensated.
const DEADLINE: Duration = Duration::from_secs(60);

/// What to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    SharedSpace,
    Child {
        parent_id: ResourceId,
        type_name: String,
    },
}

#[derive(Debug, Clone)]
pub struct CreateRequest {
    pub tenant: TenantId,
    /// The caller, who becomes creator and owner.
    pub principal: PrincipalId,
    pub key: IdempotencyKey,
    pub digest: RequestDigest,
    pub target: Target,
    pub name: ResourceName,
}

/// Outcome of a creation within the time the caller waited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Creation {
    /// The resource as it is now, which after a repeated request may be a later state.
    Created {
        operation_id: OperationId,
        resource: Box<Resource>,
        space_id: ResourceId,
        /// Positions written by the pivot.
        outbox: Vec<OutboxRef>,
    },
    /// Still running; the reconciler finishes it. `committed` once the pivot is recorded.
    Pending {
        operation_id: OperationId,
        committed: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Input {
    resource_id: ResourceId,
    type_name: String,
    /// `None` for a shared space.
    parent_id: Option<ResourceId>,
    name: String,
}

/// Create a resource or a shared space and wait up to `wait` for it. The saga goes on in the
/// background when the wait ends.
pub async fn create(
    executor: &Arc<SagaExecutor>,
    request: CreateRequest,
    wait: Duration,
) -> Result<Creation, ResourceError> {
    let tenant = request.tenant;
    let (type_name, parent_id) = match request.target {
        Target::SharedSpace => (types::SPACE.to_owned(), None),
        Target::Child {
            parent_id,
            type_name,
        } => (type_name, Some(parent_id)),
    };
    let input = Input {
        resource_id: ResourceId::generate()
            .map_err(DbError::from)
            .map_err(ResourceError::from_db)?,
        type_name,
        parent_id,
        name: request.name.as_str().to_owned(),
    };
    let operation_id = executor
        .start(StartSaga {
            saga_type: SAGA_TYPE.to_owned(),
            tenant_id: tenant,
            actor: request.principal,
            idempotency_key: principal_key(request.principal, &request.key)?,
            request_digest: request.digest,
            deadline: DEADLINE,
            input: encode(&input).map_err(ResourceError::from_db)?,
        })
        .await
        .map_err(from_ops)?;

    // Its own task, so a caller that stops waiting does not cut a step off.
    let driving = tokio::spawn({
        let executor = executor.clone();
        async move { executor.drive(tenant, operation_id).await }
    });
    if let Ok(Ok(Err(error))) = tokio::time::timeout(wait, driving).await {
        tracing::warn!(operation = %operation_id, %error, "creation interrupted; the reconciler continues it");
    }

    // The record decides, never the way the wait ended.
    let record = executor
        .load(tenant, operation_id)
        .await
        .map_err(from_ops)?;
    match record.state {
        SagaState::Completed => {
            // A repeated request gets the resource of the first one.
            let input: Input = decode(&record.doc.input).map_err(ResourceError::from_db)?;
            let pool = resources_pool(executor.pools()).map_err(ResourceError::from_db)?;
            let (resource, space_id) = pool
                .transaction(move |tx| Box::pin(read(tx, tenant, input.resource_id)))
                .await
                .map_err(ResourceError::from_db)?;
            let outbox = record
                .doc
                .steps
                .into_iter()
                .filter(|step| step.name == ACTIVATE)
                .filter_map(|step| step.done)
                .flat_map(|done| done.outbox)
                .collect();
            Ok(Creation::Created {
                operation_id,
                resource: Box::new(resource),
                space_id,
                outbox,
            })
        }
        SagaState::Compensated => Err(ResourceError::Platform(Box::new(
            record.doc.problem.map_or_else(
                || {
                    PlatformError::new(ErrorCode::Conflict).with_detail(
                        "the creation was rolled back; retry with a new Idempotency-Key",
                    )
                },
                |problem| problem.to_error(),
            ),
        ))),
        SagaState::BlockedForOperator => Err(ResourceError::Platform(Box::new(
            PlatformError::internal(std::io::Error::other("the creation is blocked")),
        ))),
        state => Ok(Creation::Pending {
            operation_id,
            committed: matches!(state, SagaState::PivotCommitted | SagaState::Completing),
        }),
    }
}

/// The stored key: operations are unique per tenant, type and key, but a client's key only counts
/// for its principal (§7.6).
fn principal_key(
    principal: PrincipalId,
    key: &IdempotencyKey,
) -> Result<IdempotencyKey, ResourceError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(principal.as_bytes());
    hasher.update(key.as_str().as_bytes());
    IdempotencyKey::parse(hasher.finalize().to_hex().as_str())
        .map_err(|error| ResourceError::Platform(Box::new(PlatformError::internal(error))))
}

async fn read(
    tx: &mut DomainTx,
    tenant: TenantId,
    resource: ResourceId,
) -> Result<(Resource, ResourceId), DbError> {
    let found = model::load(tx, tenant, resource, Lock::None)
        .await?
        .filter(|r| !r.state.is_invisible())
        .ok_or(ResourceError::NotFound)?;
    let space = Chain::lock(tx, tenant, resource)
        .await?
        .ok_or(ResourceError::NotFound)?
        .space();
    Ok((found, space))
}

/// The `resources.create` saga.
#[derive(Debug, Clone)]
pub struct CreationSaga {
    pub bucketing: BucketingPolicy,
}

impl CreationSaga {
    async fn run(&self, ctx: &StepContext, tx: &mut DomainTx) -> Result<StepDone, DbError> {
        let input: Input = decode(&ctx.input)?;
        let actor = ctx.actor.into_uuid();
        let write = WriteContext {
            tenant: ctx.tenant_id,
            actor: Some(actor),
            bucketing: self.bucketing,
        };
        match ctx.step {
            RESERVE => {
                let new = NewResource {
                    resource_id: input.resource_id,
                    type_name: input.type_name,
                    parent_id: input.parent_id,
                    name: ResourceName::parse(&input.name).map_err(ResourceError::from)?,
                    owner: Some(actor),
                };
                hierarchy::reserve(tx, &write, &new).await?;
                silent_step(tx, ctx, SAGA_TYPE, RESERVE, input.resource_id).await
            }
            ACTIVATE => {
                let space = input.parent_id.is_none().then_some(SpaceKind::Shared);
                let written = hierarchy::activate(tx, &write, input.resource_id, space).await?;
                Ok(StepDone {
                    result: input.resource_id.as_bytes().to_vec(),
                    outbox: written.outbox.iter().map(OutboxRef::from).collect(),
                })
            }
            other => Err(DbError::Invalid(format!("unknown creation step {other}"))),
        }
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
        [RESERVE, ACTIVATE].map(resources_step).to_vec()
    }

    fn pivot(&self) -> &'static str {
        ACTIVATE
    }

    fn apply<'c>(
        &'c self,
        ctx: &'c StepContext,
        tx: &'c mut DomainTx,
    ) -> BoxFuture<'c, Result<StepDone, DbError>> {
        Box::pin(self.run(ctx, tx))
    }

    fn compensate<'c>(
        &'c self,
        ctx: &'c StepContext,
        _applied: &'c StepDone,
        tx: &'c mut DomainTx,
    ) -> BoxFuture<'c, Result<StepDone, DbError>> {
        Box::pin(async move {
            let input: Input = decode(&ctx.input)?;
            hierarchy::discard(tx, ctx.tenant_id, input.resource_id).await?;
            silent_step(tx, ctx, SAGA_TYPE, "discard", input.resource_id).await
        })
    }

    fn reconcile<'a>(
        &'a self,
        ctx: &'a ReconcileContext<'a>,
    ) -> BoxFuture<'a, Result<ReconcileVerdict, DbError>> {
        Box::pin(async move {
            let input: Input = decode(ctx.input)?;
            let tenant = ctx.tenant_id;
            let state = resources_pool(ctx.pools)?
                .transaction(move |tx| {
                    Box::pin(model::load(tx, tenant, input.resource_id, Lock::None))
                })
                .await?
                .map(|resource| resource.state);
            let consistent = match ctx.state {
                // Users may have changed the resource since.
                SagaState::Completed => state.is_some_and(|s| s != ResourceState::Creating),
                SagaState::Compensated => matches!(state, None | Some(ResourceState::Purged)),
                _ => true,
            };
            Ok(verdict(consistent, ctx.state, &state))
        })
    }
}

// Shared with the provisioning sagas.

pub(crate) fn resources_step(name: &'static str) -> StepDef {
    StepDef {
        name,
        domain: DomainId::Resources,
    }
}

pub(crate) fn resources_pool(
    pools: &std::collections::BTreeMap<DomainId, DomainPool>,
) -> Result<&DomainPool, DbError> {
    pools
        .get(&DomainId::Resources)
        .ok_or_else(|| DbError::Invalid("the saga executor has no resources pool".into()))
}

pub(crate) fn encode<T: Serialize>(input: &T) -> Result<Vec<u8>, DbError> {
    cs_crypto::cbor::to_canonical(input)
        .map_err(|error| DbError::Invalid(format!("saga input: {error}")))
}

pub(crate) fn decode<T: serde::de::DeserializeOwned>(input: &[u8]) -> Result<T, DbError> {
    cs_crypto::cbor::from_canonical(input, MAX_DOC_BYTES)
        .map_err(|error| DbError::Invalid(format!("saga input: {error}")))
}

/// Finish a step that changed nothing a consumer may see.
pub(crate) async fn silent_step(
    tx: &mut DomainTx,
    ctx: &StepContext,
    saga_type: &str,
    step: &str,
    resource: ResourceId,
) -> Result<StepDone, DbError> {
    let payload = SagaStep {
        tenant_id: ctx.tenant_id,
        operation_id: ctx.operation_id,
        saga_type: saga_type.to_owned(),
        step: step.to_owned(),
        resource_id: resource,
    };
    let position = events::append(tx, ctx.tenant_id, resource, events::SAGA_STEP, &payload).await?;
    Ok(StepDone {
        result: resource.as_bytes().to_vec(),
        outbox: vec![OutboxRef::from(&position)],
    })
}

pub(crate) fn verdict(
    consistent: bool,
    state: SagaState,
    found: &impl std::fmt::Debug,
) -> ReconcileVerdict {
    if consistent {
        ReconcileVerdict::Consistent
    } else {
        ReconcileVerdict::Divergent(format!("saga {state}, resources domain {found:?}"))
    }
}

pub(crate) fn from_ops(error: OpsError) -> ResourceError {
    match error {
        OpsError::Db(error) => ResourceError::from_db(error),
        other => ResourceError::Platform(Box::new(other.into())),
    }
}

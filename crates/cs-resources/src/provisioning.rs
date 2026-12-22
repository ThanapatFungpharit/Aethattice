//! The resources every tenant and member user has: the `tenant.bootstrap` and
//! `user.personal_space` sagas (M2 contract §7.6.2, §7.6.3).
//!
//! Each is one step, the pivot, which creates the resource unless it is already there. The control
//! role calls these functions from the identity events and from its reconcilers, and repeats them
//! until they succeed; the fixed idempotency key and the unique indexes make repeating harmless.

use crate::creation::{
    decode, encode, from_ops, resources_pool, resources_step, silent_step, verdict,
};
use crate::error::ResourceError;
use crate::fence::Authority;
use crate::folder::BucketingPolicy;
use crate::hierarchy::{self, NewResource, WriteContext};
use crate::model::SpaceKind;
use crate::name::ResourceName;
use crate::types;
use cs_common::error::{Error as PlatformError, ErrorCode};
use cs_common::id::{OperationId, PrincipalId, ResourceId, TenantId, UserId};
use cs_common::idempotency::IdempotencyKey;
use cs_db::{DbError, DomainPool, DomainTx};
use cs_ops::saga::{
    OpsError, OutboxRef, ReconcileContext, ReconcileVerdict, SagaDefinition, SagaExecutor,
    SagaState, StartSaga, StepContext, StepDef, StepDone,
};
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use uuid::Uuid;

pub const TENANT_BOOTSTRAP: &str = "tenant.bootstrap";
pub const PERSONAL_SPACE: &str = "user.personal_space";
/// Names of system-created resources (§7.5); not taken from the identity domain.
pub const TENANT_NAME: &str = "Tenant";
pub const PERSONAL_SPACE_NAME: &str = "Personal";

const PROTOCOL_VERSION: i32 = 1;
const CREATE: &str = "create";
/// In effect none: a compensated operation would use up its fixed key (§7.6).
const NO_DEADLINE: Duration = Duration::from_secs(100 * 365 * 24 * 3600);

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Input {
    /// The ID to use if the resource has to be created.
    resource_id: ResourceId,
    /// The owner of a personal space; `None` for the tenant resource.
    user: Option<UserId>,
}

/// Record that the tenant needs its `core.tenant` resource; a saga driver creates it.
pub async fn request_tenant_resource(
    executor: &SagaExecutor,
    tenant: TenantId,
) -> Result<(), ResourceError> {
    request(executor, TENANT_BOOTSTRAP, tenant, None).await?;
    Ok(())
}

/// Record that a member user needs a personal space; a saga driver creates it.
pub async fn request_personal_space(
    executor: &SagaExecutor,
    tenant: TenantId,
    user: UserId,
) -> Result<(), ResourceError> {
    request(executor, PERSONAL_SPACE, tenant, Some(user)).await?;
    Ok(())
}

/// Make sure the tenant has its `core.tenant` resource.
pub async fn bootstrap_tenant(
    executor: &SagaExecutor,
    tenant: TenantId,
) -> Result<ResourceId, ResourceError> {
    provision(executor, TENANT_BOOTSTRAP, tenant, None).await
}

/// Make sure the user has a personal space. Only for member users: guests get none (`OQ-M2-13`), and
/// the resources domain cannot tell, so the caller has to.
pub async fn provision_personal_space(
    executor: &SagaExecutor,
    tenant: TenantId,
    user: UserId,
) -> Result<ResourceId, ResourceError> {
    provision(executor, PERSONAL_SPACE, tenant, Some(user)).await
}

fn internal(error: PlatformError) -> ResourceError {
    ResourceError::Platform(Box::new(error))
}

/// Start the saga, or find the one that was started before under the fixed key.
async fn request(
    executor: &SagaExecutor,
    saga_type: &str,
    tenant: TenantId,
    user: Option<UserId>,
) -> Result<OperationId, ResourceError> {
    let key = match user {
        Some(user) => format!("personal-space:{tenant}:{user}"),
        None => format!("tenant-resource:{tenant}"),
    };
    let input = Input {
        resource_id: ResourceId::generate()
            .map_err(DbError::from)
            .map_err(ResourceError::from_db)?,
        user,
    };
    executor
        .start(StartSaga {
            saga_type: saga_type.to_owned(),
            tenant_id: tenant,
            // No user may read this operation (§7.6).
            actor: PrincipalId::from_uuid(tenant.into_uuid())
                .map_err(|e| internal(PlatformError::internal(e)))?,
            idempotency_key: IdempotencyKey::parse(&key)
                .map_err(|e| internal(PlatformError::internal(e)))?,
            // Not over the input: every attempt proposes another resource ID.
            request_digest: *blake3::hash(key.as_bytes()).as_bytes(),
            deadline: NO_DEADLINE,
            input: encode(&input).map_err(ResourceError::from_db)?,
        })
        .await
        .map_err(from_ops)
}

async fn provision(
    executor: &SagaExecutor,
    saga_type: &str,
    tenant: TenantId,
    user: Option<UserId>,
) -> Result<ResourceId, ResourceError> {
    let operation_id = request(executor, saga_type, tenant, user).await?;
    executor
        .drive(tenant, operation_id)
        .await
        .map_err(from_ops)?;
    let record = executor
        .load(tenant, operation_id)
        .await
        .map_err(from_ops)?;
    match (record.state, record.result) {
        (SagaState::Completed, Some(result)) => {
            ResourceId::from_slice(&result).map_err(|e| from_ops(OpsError::Encoding(e.to_string())))
        }
        (state, _) => Err(internal(
            PlatformError::new(ErrorCode::Unavailable)
                .with_cause(std::io::Error::other(format!("provisioning is {state}"))),
        )),
    }
}

/// Both provisioning sagas; they differ in what they look for and create.
#[derive(Debug, Clone)]
pub struct ProvisioningSaga {
    saga_type: &'static str,
    bucketing: BucketingPolicy,
}

impl ProvisioningSaga {
    pub fn tenant_bootstrap(bucketing: BucketingPolicy) -> Self {
        Self {
            saga_type: TENANT_BOOTSTRAP,
            bucketing,
        }
    }

    pub fn personal_space(bucketing: BucketingPolicy) -> Self {
        Self {
            saga_type: PERSONAL_SPACE,
            bucketing,
        }
    }

    async fn run(&self, ctx: &StepContext, tx: &mut DomainTx) -> Result<StepDone, DbError> {
        let input: Input = decode(&ctx.input)?;
        if let Some(existing) = find(tx, ctx.tenant_id, input.user).await? {
            return silent_step(tx, ctx, self.saga_type, CREATE, existing).await;
        }
        let (type_name, name, space) = match input.user {
            Some(_) => (types::SPACE, PERSONAL_SPACE_NAME, Some(SpaceKind::Personal)),
            None => (types::TENANT, TENANT_NAME, None),
        };
        let write = WriteContext {
            tenant: ctx.tenant_id,
            actor: None,
            bucketing: self.bucketing,
            authority: Authority::System,
        };
        let new = NewResource {
            resource_id: input.resource_id,
            type_name: type_name.to_owned(),
            parent_id: None,
            name: ResourceName::parse(name).map_err(ResourceError::from)?,
            owner: input.user.map(UserId::into_uuid),
        };
        hierarchy::reserve(tx, &write, &new).await?;
        let written = hierarchy::activate(tx, &write, input.resource_id, space).await?;
        Ok(StepDone {
            result: input.resource_id.as_bytes().to_vec(),
            outbox: written.outbox.iter().map(OutboxRef::from).collect(),
        })
    }
}

/// The tenant resource, or the personal space of `user`. Two creations at once are stopped by the
/// unique indexes; the loser finds the other's resource when it is repeated.
/// The tenant's `core.tenant` resource, once it is provisioned.
pub async fn tenant_resource(
    pool: &DomainPool,
    tenant: TenantId,
) -> Result<Option<ResourceId>, DbError> {
    pool.transaction(move |tx| Box::pin(find(tx, tenant, None)))
        .await
}

async fn find(
    tx: &mut DomainTx,
    tenant: TenantId,
    user: Option<UserId>,
) -> Result<Option<ResourceId>, DbError> {
    let found: Option<Uuid> = match user {
        Some(user) => {
            sqlx::query_scalar(
                "SELECT space_id FROM spaces \
                 WHERE tenant_id = $1 AND owner = $2 AND kind = 'personal'",
            )
            .bind(tenant.as_uuid())
            .bind(user.as_uuid())
            .fetch_optional(tx.conn())
            .await?
        }
        None => {
            sqlx::query_scalar(
                "SELECT resource_id FROM resources \
                 WHERE tenant_id = $1 AND type_name = 'core.tenant'",
            )
            .bind(tenant.as_uuid())
            .fetch_optional(tx.conn())
            .await?
        }
    };
    found
        .map(ResourceId::from_uuid)
        .transpose()
        .map_err(|error| DbError::Invalid(format!("corrupt resource ID: {error}")))
}

impl SagaDefinition for ProvisioningSaga {
    fn saga_type(&self) -> &'static str {
        self.saga_type
    }

    fn protocol_version(&self) -> i32 {
        PROTOCOL_VERSION
    }

    fn steps(&self) -> Vec<StepDef> {
        vec![resources_step(CREATE)]
    }

    fn pivot(&self) -> &'static str {
        CREATE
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
        _tx: &'c mut DomainTx,
    ) -> BoxFuture<'c, Result<StepDone, DbError>> {
        Box::pin(async move {
            Err(DbError::Invalid(format!(
                "{} has nothing to compensate",
                ctx.step
            )))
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
                .transaction(move |tx| Box::pin(find(tx, tenant, input.user)))
                .await?;
            let consistent = ctx.state != SagaState::Completed || found.is_some();
            Ok(verdict(consistent, ctx.state, &found))
        })
    }
}

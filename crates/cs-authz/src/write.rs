//! Authorized writes to the resources domain (spec §6.6; M2 contract §4.5).
//!
//! A write decision first waits until the projection has every identity change committed before it,
//! then becomes a [`Fence`] that the transaction compares with the rows it locks. An outdated
//! decision is taken again once.

use crate::decision::{Decision, Decisions, Principal, projection_behind};
use crate::updater::SourceDomain;
use cs_common::error::Error;
use cs_common::id::{ResourceId, TenantId};
use cs_common::vector::{ConsistencyVector, VectorComponent};
use cs_db::outbox::Outbox;
use cs_db::{DbError, DomainTx, TxFuture};
use cs_resources::error::ResourceError;
use cs_resources::fence::{Authorizer, Fence, RowVersion, StepRequest};
use cs_resources::model::ResourceState;
use cs_resources::provisioning;
use futures::future::BoxFuture;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Decisions per write: the first, and one more when it turns out outdated.
const ATTEMPTS: usize = 2;

/// A permission that a write needs. A move needs one on the target and one on the destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Need {
    pub resource: ResourceId,
    pub permission: &'static str,
    /// The resource may be in the trash, as for a restore.
    pub in_trash: bool,
}

impl Need {
    pub fn new(resource: ResourceId, permission: &'static str) -> Self {
        Self {
            resource,
            permission,
            in_trash: false,
        }
    }
}

/// The write side of the Authorization Decision Service.
#[derive(Debug, Clone)]
pub struct Writes {
    decisions: Decisions,
    identity: SourceDomain,
    resources: SourceDomain,
    /// D_w.
    deadline: Duration,
}

impl Writes {
    pub fn new(
        decisions: Decisions,
        identity: SourceDomain,
        resources: SourceDomain,
        deadline: Duration,
    ) -> Self {
        Self {
            decisions,
            identity,
            resources,
            deadline,
        }
    }

    /// Decide whether `principal` has every permission in `needs`. The deadline counts from before
    /// the heads are read, so it also covers the wait: a revocation the decision missed committed
    /// after that moment.
    pub async fn authorize(
        &self,
        tenant: TenantId,
        principal: Principal,
        needs: &[Need],
        context: &ConsistencyVector,
    ) -> Result<Fence, Box<Error>> {
        let deadline = Instant::now() + self.deadline;
        let heads = heads(&self.identity, tenant).await?;
        let context = merge(context, &heads)?;
        let mut rows = Vec::new();
        for need in needs {
            let decision = self
                .decisions
                .check_for_write(tenant, principal, need.resource, need.permission, &context)
                .await?;
            if need.in_trash {
                decision.require_ignoring_trash()?;
            } else {
                decision.require()?;
            }
            rows.extend(versions(decision)?);
        }
        Ok(Fence::new(rows, deadline))
    }

    /// Run `write` in one resources transaction that commits only on a current decision. `write`
    /// passes the fence on as `Authority::Decided` and may run more than once.
    pub async fn run<T, F>(
        &self,
        tenant: TenantId,
        principal: Principal,
        needs: &[Need],
        context: &ConsistencyVector,
        write: F,
    ) -> Result<T, Box<Error>>
    where
        T: Send + 'static,
        F: for<'c> Fn(&'c mut DomainTx, Arc<Fence>) -> TxFuture<'c, T> + Send + Sync,
    {
        let mut context = context.clone();
        for attempt in 1..=ATTEMPTS {
            let fence = self.authorize(tenant, principal, needs, &context).await?;
            let fence = Arc::new(fence);
            let write = &write;
            let result = self
                .resources
                .pool
                .transaction(move |tx| {
                    let fence = fence.clone();
                    let written = write(tx, fence.clone());
                    Box::pin(async move {
                        let written = written.await?;
                        fence.check_deadline()?;
                        Ok(written)
                    })
                })
                .await;
            match result.map_err(ResourceError::from_db) {
                Ok(written) => return Ok(written),
                Err(ResourceError::StaleDecision) => {
                    metrics::counter!("cs_authz_stale_write_decisions_total").increment(1);
                }
                Err(error) => return Err(Box::new(error.into())),
            }
            if attempt < ATTEMPTS {
                // Whatever changed the rows is at or below these heads.
                context = merge(&context, &heads(&self.resources, tenant).await?)?;
            }
        }
        Err(projection_behind().into())
    }
}

impl Authorizer for Writes {
    fn authorize(&self, request: StepRequest) -> BoxFuture<'_, Result<Fence, Box<Error>>> {
        Box::pin(async move {
            let tenant = request.tenant;
            let mut needs = Vec::with_capacity(request.needs.len());
            for (resource, permission) in request.needs {
                let resource = match resource {
                    Some(resource) => resource,
                    // Not there yet right after the tenant was created.
                    None => provisioning::tenant_resource(&self.resources.pool, tenant)
                        .await
                        .map_err(|error| Box::new(error.into()))?
                        .ok_or_else(projection_behind)?,
                };
                needs.push(Need::new(resource, permission));
            }
            let mut context = request.context;
            if request.again {
                context = merge(&context, &heads(&self.resources, tenant).await?)?;
            }
            let user = Principal::User {
                id: request.user,
                session: request.session,
            };
            Writes::authorize(self, tenant, user, &needs, &context).await
        })
    }
}

/// The committed outbox positions of `tenant` in `source`.
async fn heads(source: &SourceDomain, tenant: TenantId) -> Result<ConsistencyVector, Box<Error>> {
    let rows = Outbox::heads(&source.pool, &[tenant.into_uuid()])
        .await
        .map_err(|error| Box::new(error.into()))?;
    let mut heads = ConsistencyVector::new();
    for (_, partition, sequence) in rows {
        let component = VectorComponent {
            cluster_id: source.cluster_id,
            domain_id: source.domain.clone(),
            partition: u32::try_from(partition).map_err(internal)?,
            position: u64::try_from(sequence).map_err(internal)?,
        };
        heads.advance(component).map_err(internal)?;
    }
    Ok(heads)
}

fn merge(a: &ConsistencyVector, b: &ConsistencyVector) -> Result<ConsistencyVector, Box<Error>> {
    a.merge(b).map_err(internal)
}

fn versions(decision: Decision) -> Result<Vec<(uuid::Uuid, RowVersion)>, Box<Error>> {
    let version = |row: crate::decision::Dependency| {
        let state = ResourceState::parse(&row.state)
            .ok_or_else(|| internal(DbError::Invalid(format!("projected state {}", row.state))))?;
        let version = RowVersion {
            parent_id: row.parent_id,
            acl_version: row.acl_version,
            generation: row.generation,
            inherit: row.inherit,
            state,
        };
        Ok((row.resource_id, version))
    };
    decision.dependencies.into_iter().map(version).collect()
}

fn internal(error: impl std::error::Error + Send + Sync + 'static) -> Box<Error> {
    Box::new(Error::internal(error))
}

//! Authorized writes to the resources domain (spec §6.6; M2 contract §4.5).
//!
//! A write decision first waits until the projection has every identity change committed before it,
//! then becomes a [`Fence`] that the transaction compares with the rows it locks. An outdated
//! decision is taken again once.

use crate::decision::{Decision, Decisions, LinkMember, Principal, projection_behind};
use crate::updater::SourceDomain;
use cs_common::error::{Error, ErrorCode};
use cs_common::id::{ResourceId, TenantId};
use cs_common::vector::{ConsistencyVector, VectorComponent};
use cs_db::outbox::Outbox;
use cs_db::{DbError, DomainTx, TxFuture};
use cs_resources::error::ResourceError;
use cs_resources::fence::{Authorizer, Fence, RowVersion, StepRequest};
use cs_resources::model::ResourceState;
use cs_resources::{provisioning, waiting};
use futures::future::BoxFuture;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Decisions per write: the first, and one more when it turns out outdated.
const ATTEMPTS: usize = 2;
/// A change that has not come through after this time asks others to let it go first.
const PATIENCE: Duration = Duration::from_millis(100);
/// For how long it asks at a time. What a crash leaves behind holds others up no longer than this.
const ASKS_FOR: Duration = Duration::from_secs(3);
/// The longest time a write lets others go first.
const GIVES_WAY_FOR: Duration = Duration::from_secs(1);
/// Between two looks whether they still wait.
const LOOKS_EVERY: Duration = Duration::from_millis(25);

/// A permission that a write needs. A move needs one on the target and one on the destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Need {
    pub resource: ResourceId,
    pub permission: &'static str,
    /// The decision does not refuse a resource that is in the trash, or below one that is.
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

    /// For a change that looks at the trash itself, because other errors come before it (§7.5).
    pub fn in_trash(resource: ResourceId, permission: &'static str) -> Self {
        Self {
            in_trash: true,
            ..Self::new(resource, permission)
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
        self.authorize_as(Uuid::nil(), tenant, principal, needs, context)
            .await
    }

    /// [`Self::authorize`] for the change that waits as `me`, if it has to. A change of one of the
    /// rows that waits already goes first: the write locks them shared, and holds none yet.
    async fn authorize_as(
        &self,
        me: Uuid,
        tenant: TenantId,
        principal: Principal,
        needs: &[Need],
        context: &ConsistencyVector,
    ) -> Result<Fence, Box<Error>> {
        let (rows, deadline) = self.decide(tenant, principal, needs, context).await?;
        let locked: Vec<Uuid> = rows.iter().map(|row| row.0).collect();
        let others_wait = async || {
            let pool = &self.resources.pool;
            let found = waiting::others_wait(pool, tenant, &locked, me).await;
            found.map_err(|error| Box::new(Error::from(error)))
        };
        if !others_wait().await? {
            return Ok(Fence::new(rows, deadline));
        }
        metrics::counter!("cs_authz_writes_giving_way_total").increment(1);
        let end = Instant::now() + GIVES_WAY_FOR;
        while Instant::now() < end {
            tokio::time::sleep(LOOKS_EVERY).await;
            if !others_wait().await? {
                break;
            }
        }
        // The change has probably outdated the decision, and the deadline counts from before it.
        let context = merge(context, &heads(&self.resources, tenant).await?)?;
        let (rows, deadline) = self.decide(tenant, principal, needs, &context).await?;
        Ok(Fence::new(rows, deadline))
    }

    async fn decide(
        &self,
        tenant: TenantId,
        principal: Principal,
        needs: &[Need],
        context: &ConsistencyVector,
    ) -> Result<(Vec<(Uuid, RowVersion)>, Instant), Box<Error>> {
        let deadline = Instant::now() + self.deadline;
        let heads = heads(&self.identity, tenant).await?;
        let context = merge(context, &heads)?;
        let started = Instant::now();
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
        metrics::histogram!("cs_authz_write_decision_seconds")
            .record(started.elapsed().as_secs_f64());
        Ok((rows, deadline))
    }

    /// Decide on a write to another domain than resources. It must commit before the returned
    /// moment (§4.5); the rows the decision depends on are not locked by it, so the decision is at
    /// or after everything committed so far in both source domains.
    pub async fn authorize_elsewhere(
        &self,
        tenant: TenantId,
        principal: Principal,
        need: Need,
        context: &ConsistencyVector,
    ) -> Result<Instant, Box<Error>> {
        let deadline = Instant::now() + self.deadline;
        let context = merge(context, &self.resources_head(tenant).await?)?;
        self.authorize(tenant, principal, &[need], &context).await?;
        Ok(deadline)
    }

    /// Everything committed in both source domains so far.
    pub async fn source_heads(&self, tenant: TenantId) -> Result<ConsistencyVector, Box<Error>> {
        let (identity, resources) = tokio::try_join!(
            heads(&self.identity, tenant),
            heads(&self.resources, tenant)
        )?;
        merge(&identity, &resources)
    }

    /// Everything committed in the resources domain so far.
    pub async fn resources_head(&self, tenant: TenantId) -> Result<ConsistencyVector, Box<Error>> {
        heads(&self.resources, tenant).await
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
        let Some(target) = needs.first() else {
            return self
                .attempts(Uuid::nil(), tenant, principal, needs, context, write)
                .await;
        };
        let me = ResourceId::generate().map_err(internal)?.into_uuid();
        let pool = &self.resources.pool;
        let asked = AtomicBool::new(false);
        let asking = async {
            tokio::time::sleep(PATIENCE).await;
            loop {
                asked.store(true, Ordering::SeqCst);
                let asks = waiting::announce(pool, tenant, target.resource, me, ASKS_FOR);
                if let Err(error) = asks.await {
                    tracing::warn!(%error, "a waiting change could not be announced");
                }
                tokio::time::sleep(ASKS_FOR / 2).await;
            }
        };
        let result = tokio::select! {
            result = self.attempts(me, tenant, principal, needs, context, write) => result,
            () = asking => Err(Error::new(ErrorCode::Internal).into()),
        };
        if asked.load(Ordering::SeqCst)
            && let Err(error) = waiting::withdraw(pool, tenant, target.resource, me).await
        {
            // It ends by itself.
            tracing::warn!(%error, "a waiting change could not be withdrawn");
        }
        result
    }

    async fn attempts<T, F>(
        &self,
        me: Uuid,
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
            let fence = self.authorize_as(me, tenant, principal, needs, &context);
            let fence = fence.await?;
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
            let mut all = request.again;
            for (resource, permission) in request.needs {
                let resource = match resource {
                    Some(resource) => resource,
                    // Right after the tenant was created it is not there yet, or not projected yet,
                    // which must not count as a refusal.
                    None => {
                        all = true;
                        provisioning::tenant_resource(&self.resources.pool, tenant)
                            .await
                            .map_err(|error| Box::new(error.into()))?
                            .ok_or_else(projection_behind)?
                    }
                };
                needs.push(Need::new(resource, permission));
            }
            let mut context = request.context;
            if all {
                context = merge(&context, &heads(&self.resources, tenant).await?)?;
            }
            let principal = match (request.link, request.session) {
                (None, session) => Principal::User {
                    id: request.user,
                    session,
                },
                (Some(share), Some(session)) => Principal::Link {
                    share,
                    member: Some(LinkMember {
                        user: request.user,
                        session,
                    }),
                },
                (Some(_), None) => return Err(Error::new(ErrorCode::PermissionDenied).into()),
            };
            Writes::authorize(self, tenant, principal, &needs, &context).await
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

fn versions(decision: Decision) -> Result<Vec<(Uuid, RowVersion)>, Box<Error>> {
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

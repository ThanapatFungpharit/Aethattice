//! Puts the control role together (M2 contract §0.2, §2): the authz functions of `cs-authz` and the
//! saga driver.

use cs_authz::control::{Control, Timing, WhileActive};
use cs_authz::decision::{Currency, Decisions};
use cs_authz::updater::{Provision, Provisioner, SourceDomain};
use cs_authz::write::Writes;
use cs_common::config::{Config, PolicyKey};
use cs_common::error::Error;
use cs_common::vector::DomainId;
use cs_db::{DomainPool, RetryPolicy};
use cs_kms::Kms;
use cs_ops::saga::{Reconciler, SagaDefinition, SagaExecutor};
use cs_resources::bulk_move::BulkMoveSaga;
use cs_resources::creation::CreationSaga;
use cs_resources::expiry;
use cs_resources::folder::BucketingPolicy;
use cs_resources::provisioning::{self, ProvisioningSaga};
use cs_resources::rebucket::{self, RebucketSaga};
use cs_resources::reconcile::{self, ProvisioningReconciler};
use futures::future::BoxFuture;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// What this build's control role does; everything else of the control plane is refused (§0.2).
const FUNCTIONS: &str =
    "projection updater, revocation sequencer, heartbeat publisher, saga driver, reconcilers";
/// Time between two passes over unfinished sagas.
const SAGA_PASS_INTERVAL: Duration = Duration::from_secs(1);
/// Time in which every tenant and member is looked at once, and every journal entry.
const PROVISIONING_PERIOD: Duration = Duration::from_secs(3_600);
const JOURNAL_PERIOD: Duration = Duration::from_secs(86_400);
/// Failed passes in a row before a saga past its pivot waits for an operator: at least ten minutes,
/// longer than a database fails over.
const MAX_FORWARD_ATTEMPTS: u32 = 600;

struct Sagas {
    executor: Arc<SagaExecutor>,
    bucketing: BucketingPolicy,
    /// Most buckets of a folder.
    cap: i64,
}

impl Provisioner for Sagas {
    fn request(&self, work: Provision) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async move {
            match work {
                Provision::TenantResource(tenant) => {
                    provisioning::request_tenant_resource(&self.executor, tenant).await
                }
                Provision::FirstAdmin(tenant, user) => {
                    provisioning::request_first_admin(&self.executor, tenant, user).await
                }
                Provision::PersonalSpace(tenant, user) => {
                    provisioning::request_personal_space(&self.executor, tenant, user).await
                }
                Provision::MoreBuckets(tenant, folder) => {
                    rebucket::request(&self.executor, tenant, folder, &self.bucketing, self.cap)
                        .await
                }
            }
            .map_err(Error::from)
        })
    }
}

/// Runs the resources sagas. An api process starts them and drives those it waits for.
pub fn executor(
    cfg: &Config,
    cluster_id: uuid::Uuid,
    pools: &BTreeMap<DomainId, DomainPool>,
) -> Result<SagaExecutor, String> {
    let operations = pool(pools, &DomainId::Operations)?;
    let bucketing = BucketingPolicy::from_policy(&cfg.policy);
    let own = |domain: DomainId| -> Result<SourceDomain, String> {
        Ok(SourceDomain {
            pool: pool(pools, &domain)?,
            cluster_id,
            domain,
        })
    };
    let budget = |key| Duration::from_millis(cfg.policy.get(key).unsigned_abs());
    let authz = pool(pools, &DomainId::Authz)?;
    let authorizer = Arc::new(Writes::new(
        Decisions::new(
            authz,
            Currency::WriteHeads,
            budget(PolicyKey::ProjectionWaitBudgetMs),
        ),
        own(DomainId::Identity)?,
        own(DomainId::Resources)?,
        budget(PolicyKey::WriteDeadlineMs),
    ));
    let definitions: [Arc<dyn SagaDefinition>; 6] = [
        Arc::new(CreationSaga {
            bucketing,
            authorizer: authorizer.clone(),
        }),
        Arc::new(BulkMoveSaga {
            bucketing,
            authorizer,
        }),
        Arc::new(ProvisioningSaga::tenant_bootstrap(bucketing)),
        Arc::new(ProvisioningSaga::first_admin(bucketing)),
        Arc::new(ProvisioningSaga::personal_space(bucketing)),
        Arc::new(RebucketSaga),
    ];
    let mut executor = SagaExecutor::new(operations, pools.clone())
        .with_max_forward_attempts(MAX_FORWARD_ATTEMPTS);
    for definition in definitions {
        executor
            .register(definition)
            .map_err(|e| format!("cs: control: {e}"))?;
    }
    Ok(executor)
}

fn pool(pools: &BTreeMap<DomainId, DomainPool>, domain: &DomainId) -> Result<DomainPool, String> {
    pools
        .get(domain)
        .cloned()
        .ok_or_else(|| format!("cs: the control role needs [domains.{domain}]"))
}

pub fn build(
    cfg: &Config,
    pools: &[DomainPool],
    kms: Arc<dyn Kms>,
    dev: bool,
) -> Result<Control, String> {
    let pools: BTreeMap<DomainId, DomainPool> = pools
        .iter()
        .map(|pool| (pool.domain().clone(), pool.clone()))
        .collect();
    let cluster_id = cfg
        .cluster
        .id
        .ok_or("cs: the control role needs [cluster].id")?;
    let source = |domain: DomainId, user: &str| -> Result<SourceDomain, String> {
        let restricted = cfg.control.as_ref().map(|control| {
            let connections = match user {
                "sources" => &control.sources,
                _ => &control.reconcilers,
            };
            match domain {
                DomainId::Identity => &connections.identity,
                _ => &connections.resources,
            }
        });
        let pool = match restricted {
            Some(connection) => DomainPool::connect_lazy(
                domain.clone(),
                connection,
                RetryPolicy::from_policy(&cfg.policy),
            )
            .map_err(|e| format!("cs: control.{user}.{domain}: {e}"))?,
            None if dev => pool(&pools, &domain)?,
            None => return Err(format!("cs: the control role needs [control.{user}]")),
        };
        Ok(SourceDomain {
            domain,
            cluster_id,
            pool,
        })
    };
    let of = |user| -> Result<[SourceDomain; 2], String> {
        Ok([
            source(DomainId::Identity, user)?,
            source(DomainId::Resources, user)?,
        ])
    };
    let (sources, reconciled) = (of("sources")?, of("reconcilers")?);
    if cfg.control.is_none() {
        tracing::warn!(
            "[control] not configured: the updater and the reconcilers read the source domains with their own users (--dev only)"
        );
    }
    let executor = Arc::new(executor(cfg, cluster_id, &pools)?);
    let reconciler = Reconciler::new(executor.clone());
    let provisioning = ProvisioningReconciler {
        executor: executor.clone(),
        identity: reconciled[0].pool.clone(),
        resources: reconciled[1].pool.clone(),
    };
    let bucketing = BucketingPolicy::from_policy(&cfg.policy);
    let resources = pool(&pools, &DomainId::Resources)?;
    let expiry_period = cfg.policy.get(PolicyKey::ShareExpiryReconcilerPeriodMs);
    let expiry_period = Duration::from_millis(expiry_period.unsigned_abs());
    let while_active: WhileActive = Arc::new(move || {
        let reconciler = reconciler.clone();
        let provisioning = provisioning.clone();
        let journal = provisioning.resources.clone();
        let resources = resources.clone();
        Box::pin(async move {
            tokio::join!(
                reconciler.run(SAGA_PASS_INTERVAL, std::future::pending()),
                provisioning.run(PROVISIONING_PERIOD),
                reconcile::watch_journal(journal, JOURNAL_PERIOD),
                expiry::run(&resources, bucketing, expiry_period),
            );
        })
    });
    tracing::info!(%cluster_id, functions = FUNCTIONS, "control role (partly implemented)");
    Ok(Control {
        cluster_id,
        node_id: cfg.node_id.into_uuid(),
        timing: Timing::from_policy(&cfg.policy),
        authz: pool(&pools, &DomainId::Authz)?,
        sources: sources.into(),
        reconciled,
        kms,
        provisioner: Arc::new(Sagas {
            executor,
            bucketing,
            cap: cfg.policy.get(PolicyKey::BucketCountCap),
        }),
        while_active,
        // Only `--dev` comes here without [control.sources].
        allow_broad_source_user: cfg.control.is_none(),
    })
}

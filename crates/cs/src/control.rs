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
use cs_resources::creation::CreationSaga;
use cs_resources::folder::BucketingPolicy;
use cs_resources::provisioning::{self, ProvisioningSaga};
use futures::future::BoxFuture;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// What this build's control role does; everything else of the control plane is refused (§0.2).
const FUNCTIONS: &str =
    "projection updater, revocation sequencer, heartbeat publisher, saga driver";
/// Time between two passes over unfinished sagas.
const SAGA_PASS_INTERVAL: Duration = Duration::from_secs(1);

struct Sagas(Arc<SagaExecutor>);

impl Provisioner for Sagas {
    fn request(&self, work: Provision) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async move {
            match work {
                Provision::TenantResource(tenant) => {
                    provisioning::request_tenant_resource(&self.0, tenant).await
                }
                Provision::PersonalSpace(tenant, user) => {
                    provisioning::request_personal_space(&self.0, tenant, user).await
                }
            }
            .map_err(Error::from)
        })
    }
}

fn executor(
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
    let definitions: [Arc<dyn SagaDefinition>; 3] = [
        Arc::new(CreationSaga {
            bucketing,
            authorizer,
        }),
        Arc::new(ProvisioningSaga::tenant_bootstrap(bucketing)),
        Arc::new(ProvisioningSaga::personal_space(bucketing)),
    ];
    let mut executor = SagaExecutor::new(operations, pools.clone());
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
    let source = |domain: DomainId| -> Result<SourceDomain, String> {
        let restricted = cfg.control.as_ref().map(|control| match domain {
            DomainId::Identity => &control.sources.identity,
            _ => &control.sources.resources,
        });
        let pool = match restricted {
            Some(connection) => DomainPool::connect_lazy(
                domain.clone(),
                connection,
                RetryPolicy::from_policy(&cfg.policy),
            )
            .map_err(|e| format!("cs: control.sources.{domain}: {e}"))?,
            None if dev => pool(&pools, &domain)?,
            None => return Err("cs: the control role needs [control.sources]".into()),
        };
        Ok(SourceDomain {
            domain,
            cluster_id,
            pool,
        })
    };
    let sources = vec![source(DomainId::Identity)?, source(DomainId::Resources)?];
    if cfg.control.is_none() {
        tracing::warn!(
            "[control.sources] not configured: the updater reads the source domains with their own users (--dev only)"
        );
    }
    let executor = Arc::new(executor(cfg, cluster_id, &pools)?);
    let reconciler = Reconciler::new(executor.clone());
    let while_active: WhileActive = Arc::new(move || {
        let reconciler = reconciler.clone();
        Box::pin(reconciler.run(SAGA_PASS_INTERVAL, std::future::pending()))
    });
    tracing::info!(%cluster_id, functions = FUNCTIONS, "control role (partly implemented)");
    Ok(Control {
        cluster_id,
        node_id: cfg.node_id.into_uuid(),
        timing: Timing::from_policy(&cfg.policy),
        authz: pool(&pools, &DomainId::Authz)?,
        sources,
        kms,
        provisioner: Arc::new(Sagas(executor)),
        while_active,
        // Only `--dev` comes here without [control.sources].
        allow_broad_source_user: cfg.control.is_none(),
    })
}

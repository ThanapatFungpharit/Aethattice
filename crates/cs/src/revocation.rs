//! The revocation consumer of the api role and its readiness barrier (M2 contract §2.5).

use async_trait::async_trait;
use cs_api::ReadinessBarrier;
use cs_authz::consumer::{Consumer, Freshness};
use cs_authz::updater::SourceDomain;
use cs_common::config::Config;
use cs_common::vector::DomainId;
use cs_db::DomainPool;
use cs_kms::Kms;
use std::sync::Arc;

const ROLE: &str = "api";

/// Fails while this process cannot prove that its revocations are current. A single lagging tenant
/// does not count.
pub struct RevocationCurrent(pub Arc<Consumer>);

#[async_trait]
impl ReadinessBarrier for RevocationCurrent {
    fn name(&self) -> String {
        "revocation_current".to_owned()
    }

    async fn check(&self) -> Result<(), String> {
        match self.0.stale() {
            Some(reason) => Err(reason.as_str().to_owned()),
            None => Ok(()),
        }
    }
}

/// The consumer of an api process. `None` without an authz domain: such a process has no protected
/// routes.
pub fn consumer(
    cfg: &Config,
    pools: &[DomainPool],
    kms: Option<Arc<dyn Kms>>,
) -> Result<Option<Arc<Consumer>>, String> {
    let pool = |domain: DomainId| pools.iter().find(|pool| pool.domain() == &domain).cloned();
    let Some(authz) = pool(DomainId::Authz) else {
        tracing::warn!("no permission decisions: they need [domains.authz]");
        return Ok(None);
    };
    let missing = |what: &str| format!("cs: the api role with [domains.authz] needs {what}");
    let cluster_id = cfg.cluster.id.ok_or_else(|| missing("[cluster].id"))?;
    let kms = kms.ok_or_else(|| missing("[kms]"))?;
    let source = |domain: DomainId| {
        Ok::<_, String>(SourceDomain {
            pool: pool(domain.clone()).ok_or_else(|| missing(&format!("[domains.{domain}]")))?,
            cluster_id,
            domain,
        })
    };
    let consumer = Consumer::new(
        cluster_id,
        cfg.node_id.into_uuid(),
        ROLE,
        Freshness::from_policy(&cfg.policy),
        authz,
        vec![source(DomainId::Identity)?, source(DomainId::Resources)?],
        kms,
    );
    Ok(Some(Arc::new(consumer)))
}

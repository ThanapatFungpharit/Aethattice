//! Puts the resource API of an api process together (M2 contract §4.1, §8).

use crate::control;
use cs_authz::consumer::Consumer;
use cs_authz::context::Contexts;
use cs_authz::decision::{Currency, Decisions};
use cs_authz::keys::{AUTHZ_CACHE, Keyring, LISTING_CURSOR};
use cs_authz::listing::Listings;
use cs_authz::shared::Shared;
use cs_authz::updater::SourceDomain;
use cs_authz::write::Writes;
use cs_common::config::{Config, PolicyKey};
use cs_common::id::TenantId;
use cs_common::vector::DomainId;
use cs_db::DomainPool;
use cs_identity::admin::IdentityAdmin;
use cs_identity::auth::{AuthService, AuthzEpochs};
use cs_kms::Kms;
use cs_resources::folder::BucketingPolicy;
use cs_resources_http::Services;
use cs_resources_http::services::Limits;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// The epochs of the access tokens (M2 contract §8.9).
pub struct TokenEpochs {
    pub decisions: Decisions,
    pub consumer: Arc<Consumer>,
}

#[async_trait::async_trait]
impl AuthzEpochs for TokenEpochs {
    async fn at_issuance(&self, tenant: TenantId) -> (i64, i64) {
        match self.decisions.epochs(tenant).await {
            Ok(epochs) => (epochs.global, epochs.tenant),
            Err(error) => {
                tracing::warn!(%error, "an access token is issued with the lowest epochs");
                (1, 1)
            }
        }
    }

    fn current(&self, tenant: TenantId) -> Option<(i64, i64)> {
        let revision = self.consumer.revision(tenant)?;
        Some((revision.global_epoch, revision.tenant_epoch))
    }
}

/// Within what clients and proxies wait for an answer.
const SAGA_WAIT: Duration = Duration::from_secs(5);

/// Decisions of an api process, which its consumer keeps current.
pub fn decisions(
    cfg: &Config,
    pools: &BTreeMap<DomainId, DomainPool>,
    consumer: Arc<Consumer>,
    kms: Arc<dyn Kms>,
) -> Result<Decisions, String> {
    let authz = pools.get(&DomainId::Authz).cloned();
    let authz = authz.ok_or("cs: decisions need [domains.authz]")?;
    let valkey = cfg.valkey.as_ref();
    let valkey = valkey.map(|valkey| valkey.url.expose_secret().as_str());
    let keys = Keyring::new(authz.clone(), kms, AUTHZ_CACHE);
    let shared =
        Shared::new(valkey, keys).map_err(|error| format!("cs: permission cache: {error}"))?;
    let wait = cfg.policy.get(PolicyKey::ProjectionWaitBudgetMs);
    let wait = Duration::from_millis(wait.unsigned_abs());
    Ok(Decisions::new(authz, Currency::Consumer(consumer), wait).with_shared(Arc::new(shared)))
}

pub fn services(
    cfg: &Config,
    deployment_domain: &str,
    pools: &BTreeMap<DomainId, DomainPool>,
    decisions: Decisions,
    auth: Arc<AuthService>,
    kms: Arc<dyn Kms>,
) -> Result<Services, String> {
    let missing = |what: &str| format!("cs: the api role with [domains.authz] needs {what}");
    let pool = |domain: DomainId| {
        let found = pools.get(&domain).cloned();
        found.ok_or_else(|| missing(&format!("[domains.{domain}]")))
    };
    let cluster_id = cfg.cluster.id.ok_or_else(|| missing("[cluster].id"))?;
    let source = |domain: DomainId| {
        Ok::<_, String>(SourceDomain {
            pool: pool(domain.clone())?,
            cluster_id,
            domain,
        })
    };
    let millis = |key| Duration::from_millis(cfg.policy.get(key).unsigned_abs());
    let seconds = |key| Duration::from_secs(cfg.policy.get(key).unsigned_abs());
    let size = |key| usize::try_from(cfg.policy.get(key)).unwrap_or(usize::MAX);
    let failed =
        |what: &'static str| move |error: &dyn std::fmt::Display| format!("cs: {what}: {error}");
    let authz = pool(DomainId::Authz)?;
    let valkey = cfg.valkey.as_ref();
    let valkey = valkey.map(|valkey| valkey.url.expose_secret().as_str());
    let resources = source(DomainId::Resources)?;
    let writes = Writes::new(
        decisions.clone(),
        source(DomainId::Identity)?,
        resources.clone(),
        millis(PolicyKey::WriteDeadlineMs),
    );
    let listings = Listings::new(
        decisions.clone(),
        resources.pool.clone(),
        Arc::new(Keyring::new(authz.clone(), kms.clone(), LISTING_CURSOR)),
        size(PolicyKey::ListingScanBudget),
        seconds(PolicyKey::ListingCursorLifetimeSecs),
    );
    let contexts = Contexts::new(
        authz,
        kms,
        deployment_domain,
        seconds(PolicyKey::ConsistencyContextLifetimeSecs),
        size(PolicyKey::ConsistencyContextInlineLimitBytes),
    );
    let limits = Limits::new(&cfg.policy, cfg.cluster.node_count, valkey)
        .map_err(|error| failed("invalid valkey.url")(&error))?;
    let admin = IdentityAdmin::with_policy(pool(DomainId::Identity)?, &cfg.policy)
        .map_err(|error| failed("identity administration")(&error))?;
    Ok(Services {
        auth,
        admin,
        decisions,
        writes: Arc::new(writes),
        contexts,
        listings,
        executor: Arc::new(control::executor(cfg, cluster_id, pools)?),
        resources,
        bucketing: BucketingPolicy::from_policy(&cfg.policy),
        limits,
        idempotency_retention_hours: cfg.policy.get(PolicyKey::IdempotencyRetentionHours),
        deployment_domain: deployment_domain.to_owned(),
        link_token_lifetime_secs: cfg.policy.get(PolicyKey::LinkAccessTokenLifetimeSecs),
        saga_wait: SAGA_WAIT,
    })
}

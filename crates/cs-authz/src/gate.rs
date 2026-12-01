//! The authorization entry point of an API node (M2 contract §6.2, §6.7, §6.8): revocation
//! freshness, the source-head barrier, the decision caches and the ADS, with metrics.
//!
//! Routes of later slices call [`AuthzGate::check`] (or [`AuthzGate::ensure_fresh`] for routes
//! without a resource). Order: fail closed if the node is stale (`revocation_stale`); merge the
//! requirement (carried tokens, barrier read now, `av`); record the applied `tenant_seq`; try
//! the caches with the exact usability rule; otherwise evaluate in the ADS; store the decision
//! with the `tenant_seq` recorded **before** evaluation.

use crate::ads::{Ads, Consistency, Decision};
use crate::cache::{CacheKey, DecisionCache, Tier};
use crate::consumer::RevocationConsumer;
use crate::principal::Principal;
use cs_common::error::Error;
use cs_common::id::{ResourceId, TenantId};
use std::sync::Arc;
use std::time::Instant;

/// One node's authorization gate.
#[derive(Clone, Debug)]
pub struct AuthzGate {
    ads: Ads,
    consumer: Arc<RevocationConsumer>,
    cache: Arc<DecisionCache>,
}

impl AuthzGate {
    pub fn new(ads: Ads, consumer: Arc<RevocationConsumer>, cache: Arc<DecisionCache>) -> Self {
        Self {
            ads,
            consumer,
            cache,
        }
    }

    pub fn ads(&self) -> &Ads {
        &self.ads
    }

    pub fn consumer(&self) -> &Arc<RevocationConsumer> {
        &self.consumer
    }

    pub fn cache(&self) -> &Arc<DecisionCache> {
        &self.cache
    }

    /// `unavailable` (`revocation_stale`) unless the node is fresh (§6.7).
    pub fn ensure_fresh(&self) -> Result<(), Error> {
        self.consumer.ensure_fresh()
    }

    /// A cached-or-evaluated decision. Returns `(decision, cached)`.
    pub async fn check(
        &self,
        tenant: TenantId,
        principal: Principal,
        resource: ResourceId,
        permission: &str,
        consistency: Consistency<'_>,
        aud: &str,
    ) -> Result<(Decision, bool), Error> {
        let started = Instant::now();
        self.ensure_fresh()?;
        let req = self.ads.requirement(tenant, consistency).await?;
        let seq_before = self.consumer.applied_seq(tenant);
        let key = CacheKey {
            tenant,
            resource,
            principal: principal.subject(),
            permission: permission.to_owned(),
        };
        if let Some((e, tier)) = self.cache.get(&key, &req).await {
            let tier = match tier {
                Tier::Local => "local",
                Tier::Valkey => "valkey",
            };
            metrics::histogram!("cs_authz_check_seconds", "cached" => "true", "tier" => tier)
                .record(started.elapsed().as_secs_f64());
            return Ok((e.decision, true));
        }
        metrics::counter!("cs_authz_cache_read_through_total").increment(1);
        let d = self
            .ads
            .check_at(tenant, principal, resource, permission, &req, aud)
            .await;
        let d = match d {
            Ok(d) => d,
            Err(e) => {
                metrics::histogram!("cs_authz_check_seconds", "cached" => "false", "tier" => "none")
                    .record(started.elapsed().as_secs_f64());
                return Err(e);
            }
        };
        // A node that went stale during the evaluation still fails closed.
        self.ensure_fresh()?;
        self.cache.put(key, d.clone(), seq_before).await;
        metrics::histogram!("cs_authz_check_seconds", "cached" => "false", "tier" => "none")
            .record(started.elapsed().as_secs_f64());
        Ok((d, false))
    }
}

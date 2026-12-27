//! What the handlers share, and the limits on how often a caller may use them (M2 contract §8.10).

use cs_api::ApiError;
use cs_authz::context::Contexts;
use cs_authz::decision::Decisions;
use cs_authz::listing::Listings;
use cs_authz::updater::SourceDomain;
use cs_authz::write::Writes;
use cs_common::config::{Policy, PolicyKey};
use cs_common::id::TenantId;
use cs_identity::admin::{AdminResult, IdentityAdmin};
use cs_identity::auth::AuthService;
use cs_identity::ratelimit::{Counted, Dimension, Key, RateLimiter, RateLimits};
use cs_ops::saga::SagaExecutor;
use cs_resources::folder::BucketingPolicy;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug)]
pub struct Services {
    pub auth: Arc<AuthService>,
    pub admin: IdentityAdmin,
    pub decisions: Decisions,
    pub writes: Arc<Writes>,
    pub contexts: Contexts,
    pub listings: Listings,
    pub executor: Arc<SagaExecutor>,
    pub resources: SourceDomain,
    pub bucketing: BucketingPolicy,
    pub limits: Limits,
    pub idempotency_retention_hours: i64,
    pub deployment_domain: String,
    pub link_token_lifetime_secs: i64,
    /// How long a request waits for a saga before it answers `202`.
    pub saga_wait: Duration,
}

/// Limits per minute, for each caller and each tenant.
#[derive(Debug)]
pub struct Limits {
    writes: RateLimiter,
    listings: RateLimiter,
    link_opens: RateLimiter,
    link_passwords: RateLimiter,
}

/// An attempt at the password of a link, which counts unless it is taken back.
#[derive(Debug)]
pub struct Attempt {
    keys: [Key; 2],
    counted: Counted,
}

/// Attempts at a password are counted over 15 minutes.
const PASSWORD_WINDOW_SECS: i64 = 15 * 60;

impl Limits {
    pub fn new(policy: &Policy, node_count: i64, valkey_url: Option<&str>) -> AdminResult<Self> {
        let limiter = |caller, tenant| {
            let limits = RateLimits {
                // Not counted here: every caller is known.
                source: i64::MAX,
                account: policy.get(caller),
                tenant: policy.get(tenant),
                node_count: node_count.max(1),
            };
            RateLimiter::new(limits, valkey_url)
        };
        let anonymous = |source, link| RateLimits {
            source: policy.get(source),
            account: link,
            tenant: i64::MAX,
            node_count: node_count.max(1),
        };
        let opens = anonymous(PolicyKey::RateLimitLinkOpenPerSourcePerMin, i64::MAX);
        let attempts = PolicyKey::LinkPasswordAttemptsPer15Min;
        let passwords = anonymous(attempts, policy.get(attempts));
        Ok(Self {
            link_opens: RateLimiter::new(opens, valkey_url)?,
            link_passwords: RateLimiter::new(passwords, valkey_url)?
                .with_window(PASSWORD_WINDOW_SECS),
            writes: limiter(
                PolicyKey::RateLimitWritesPerCallerPerMin,
                PolicyKey::RateLimitWritesPerTenantPerMin,
            )?,
            listings: limiter(
                PolicyKey::RateLimitListingsPerCallerPerMin,
                PolicyKey::RateLimitListingsPerTenantPerMin,
            )?,
        })
    }

    pub async fn write(&self, tenant: TenantId, caller: Uuid) -> Result<(), ApiError> {
        count(&self.writes, "resource_write", tenant, caller).await
    }

    pub async fn listing(&self, tenant: TenantId, caller: Uuid) -> Result<(), ApiError> {
        count(&self.listings, "listing", tenant, caller).await
    }

    pub async fn link_open(&self, source: &str) -> Result<(), ApiError> {
        let key = Key::new(Dimension::Source, "link_open", &[source.as_bytes()]);
        self.link_opens.check(&[key]).await?;
        Ok(())
    }

    pub async fn password_attempt(&self, link: Uuid, source: &str) -> Result<Attempt, ApiError> {
        let class = "link_password";
        let keys = [
            Key::new(Dimension::Account, class, &[link.as_bytes()]),
            Key::new(Dimension::Source, class, &[source.as_bytes()]),
        ];
        let counted = self.link_passwords.check(&keys).await?;
        Ok(Attempt { keys, counted })
    }

    /// The password was right.
    pub async fn forgive(&self, attempt: Attempt) {
        let limiter = &self.link_passwords;
        limiter.forgive(&attempt.keys, attempt.counted).await;
    }
}

async fn count(
    limiter: &RateLimiter,
    class: &'static str,
    tenant: TenantId,
    caller: Uuid,
) -> Result<(), ApiError> {
    let tenant = tenant.as_uuid().as_bytes().as_slice();
    let keys = [
        Key::new(Dimension::Account, class, &[tenant, caller.as_bytes()]),
        Key::new(Dimension::Tenant, class, &[tenant]),
    ];
    limiter.check(&keys).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn minute() -> u64 {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        now.unwrap().as_secs() / 60
    }

    /// How many of `limit + 5` requests from as many callers of one tenant are let through.
    async fn allowed(limit: usize, count: impl AsyncFn(&Limits, TenantId, Uuid) -> bool) -> usize {
        let policy = Policy::default()
            .with_value(PolicyKey::RateLimitWritesPerTenantPerMin, 600)
            .and_then(|it| it.with_value(PolicyKey::RateLimitListingsPerTenantPerMin, 1_200))
            .unwrap();
        loop {
            let limits = Limits::new(&policy, 1, None).unwrap();
            let (tenant, other) = (TenantId::generate().unwrap(), TenantId::generate().unwrap());
            let window = minute();
            let mut passed = 0;
            for _ in 0..limit + 5 {
                passed += usize::from(count(&limits, tenant, Uuid::new_v4()).await);
            }
            assert!(
                count(&limits, other, Uuid::new_v4()).await,
                "another tenant"
            );
            // All of it in one window.
            if minute() == window {
                return passed;
            }
        }
    }

    #[tokio::test]
    async fn a_tenant_is_limited_whoever_asks_and_others_are_not() {
        let write =
            async |limits: &Limits, tenant, caller| limits.write(tenant, caller).await.is_ok();
        assert_eq!(allowed(600, write).await, 600);
        let list =
            async |limits: &Limits, tenant, caller| limits.listing(tenant, caller).await.is_ok();
        assert_eq!(allowed(1_200, list).await, 1_200);
    }
}

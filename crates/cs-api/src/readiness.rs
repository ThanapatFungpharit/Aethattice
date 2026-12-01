//! Readiness barriers (contract §7; spec §2.6, App. C rule C14). Process health alone never
//! means ready: every configured domain must be reachable and at the expected migration
//! version. Revocation currency is added in M2.

use async_trait::async_trait;
use cs_db::DomainPool;
use cs_db::migrate::{MigrationSet, Migrator};

/// One readiness condition. `check` returns a reason on failure; the reason is logged, never
/// sent to clients.
#[async_trait]
pub trait ReadinessBarrier: Send + Sync {
    fn name(&self) -> String;
    async fn check(&self) -> Result<(), String>;
}

/// The domain database answers.
#[derive(Debug)]
pub struct DomainReachable(pub DomainPool);

#[async_trait]
impl ReadinessBarrier for DomainReachable {
    fn name(&self) -> String {
        format!("domain.{}.reachable", self.0.domain())
    }
    async fn check(&self) -> Result<(), String> {
        self.0.ping().await.map_err(|e| e.to_string())
    }
}

/// The domain database is exactly at the migration version this binary expects (no pending
/// migrations, checksums match). `cs serve` never migrates; `cs migrate` does.
#[derive(Debug)]
pub struct MigrationsCurrent {
    pub pool: DomainPool,
    pub set: MigrationSet,
}

#[async_trait]
impl ReadinessBarrier for MigrationsCurrent {
    fn name(&self) -> String {
        format!("domain.{}.migrations", self.pool.domain())
    }
    async fn check(&self) -> Result<(), String> {
        let st = Migrator::status(&self.pool, &self.set)
            .await
            .map_err(|e| e.to_string())?;
        if st.is_current() {
            Ok(())
        } else {
            Err(format!(
                "pending migrations {:?} (expected version {})",
                st.pending, st.expected_version
            ))
        }
    }
}

/// Revocation freshness of this API node (M2 contract §6.7). Implemented over the authz
/// revocation consumer by the binary; `cs-api` stays independent of the authz crate.
pub trait RevocationGate: Send + Sync {
    /// `Err(unavailable, revocation_stale)` while the node is stale. Returns the platform
    /// error directly (cold path), like the rest of the HTTP layer.
    #[allow(clippy::result_large_err)]
    fn ensure_fresh(&self) -> Result<(), cs_common::Error>;
    /// Whether a watermark heartbeat has been observed since the consumer (re)loaded.
    fn heartbeat_observed(&self) -> bool;
}

/// `/readyz` barrier `revocation`: the consumer is not stale (M2 contract §16).
pub struct RevocationBarrier(pub std::sync::Arc<dyn RevocationGate>);

#[async_trait]
impl ReadinessBarrier for RevocationBarrier {
    fn name(&self) -> String {
        "revocation".to_owned()
    }
    async fn check(&self) -> Result<(), String> {
        self.0
            .ensure_fresh()
            .map_err(|_| "revocation consumer is stale".to_owned())
    }
}

/// `/readyz` barrier `projection` (api): the authz domain is reachable and a heartbeat has
/// been observed (M2 contract §16).
pub struct ProjectionBarrier {
    pub authz: DomainPool,
    pub gate: std::sync::Arc<dyn RevocationGate>,
}

#[async_trait]
impl ReadinessBarrier for ProjectionBarrier {
    fn name(&self) -> String {
        "projection".to_owned()
    }
    async fn check(&self) -> Result<(), String> {
        self.authz.ping().await.map_err(|e| e.to_string())?;
        if self.gate.heartbeat_observed() {
            Ok(())
        } else {
            Err("no watermark heartbeat observed yet".to_owned())
        }
    }
}

/// Check function of a [`FnBarrier`].
pub type BarrierFn = std::sync::Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

/// A barrier around a named check function (e.g. KMS key loadability: `listing_cursor_key`,
/// `consistency_key`, M2 contract §16).
pub struct FnBarrier {
    pub name: &'static str,
    pub check: BarrierFn,
}

#[async_trait]
impl ReadinessBarrier for FnBarrier {
    fn name(&self) -> String {
        self.name.to_owned()
    }
    async fn check(&self) -> Result<(), String> {
        (self.check)()
    }
}

impl std::fmt::Debug for RevocationBarrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevocationBarrier").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ProjectionBarrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectionBarrier")
            .field("authz", &self.authz)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for FnBarrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FnBarrier")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

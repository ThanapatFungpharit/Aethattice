//! Continuous checks of the resources domain (M2 contract §2.7): what provisioning lost in a crash,
//! and the contiguity of the journal. They read with the reconcilers' own user and repair only
//! through the provisioning sagas.

use crate::error::ResourceError;
use crate::provisioning;
use cs_common::id::{TenantId, UserId};
use cs_db::{DbError, DomainPool};
use cs_ops::saga::SagaExecutor;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Hash codes of a key, and how many one read covers.
const CODES: i32 = 1 << 16;
const SLICE: i32 = 1 << 10;
/// Journal entries one read counts.
const RANGE: i64 = 10_000;
const RETRY: Duration = Duration::from_secs(5);

const TENANTS: &str = "SELECT tenant_id FROM tenants \
     WHERE yb_hash_code(tenant_id) BETWEEN $1 AND $2 AND state = 'active'";
const MEMBERS: &str = "SELECT tenant_id, user_id FROM users \
     WHERE yb_hash_code(tenant_id, user_id) BETWEEN $1 AND $2 \
     AND status = 'active' AND kind = 'member'";
/// Links of the first version do not count (`grants_admin`): there every user was set up by one.
const FIRST_ADMINS: &str = "SELECT l.tenant_id, l.user_id FROM setup_links l JOIN users u \
     ON u.tenant_id = l.tenant_id AND u.user_id = l.user_id \
     WHERE yb_hash_code(l.tenant_id, l.token_hash) BETWEEN $1 AND $2 \
     AND l.state = 'used' AND l.grants_admin AND u.status = 'active' AND u.kind = 'member'";
const WITHOUT_TENANT_RESOURCE: &str = "SELECT t FROM unnest($1::uuid[]) AS t WHERE NOT EXISTS \
     (SELECT 1 FROM resources WHERE tenant_id = t AND type_name = 'core.tenant')";
const WITHOUT_PERSONAL_SPACE: &str = "SELECT t, u FROM unnest($1::uuid[], $2::uuid[]) AS m (t, u) \
     WHERE NOT EXISTS (SELECT 1 FROM spaces \
     WHERE tenant_id = t AND owner = u AND kind = 'personal')";
/// A tenant that has an administrator needs none, whoever it is.
const WITHOUT_ADMIN: &str = "SELECT t, u FROM unnest($1::uuid[], $2::uuid[]) AS m (t, u) \
     WHERE NOT EXISTS (SELECT 1 FROM resources r JOIN tuples a \
     ON a.tenant_id = r.tenant_id AND a.resource_id = r.resource_id AND a.relation = 'admin' \
     WHERE r.tenant_id = t AND r.type_name = 'core.tenant')";

type Pair = (Uuid, Uuid);

/// Requests again what every tenant and member needs and does not have.
#[derive(Clone)]
pub struct ProvisioningReconciler {
    pub executor: Arc<SagaExecutor>,
    /// Both read with the reconcilers' own user.
    pub identity: DomainPool,
    pub resources: DomainPool,
}

impl std::fmt::Debug for ProvisioningReconciler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvisioningReconciler")
            .finish_non_exhaustive()
    }
}

impl ProvisioningReconciler {
    /// Go through all tenants and users again and again. The first pass does not wait between its
    /// reads: a new writer may have taken over from one that crashed with requests in memory.
    pub async fn run(&self, period: Duration) {
        let mut pause = Duration::ZERO;
        loop {
            let mut low = 0;
            while low < CODES {
                match self.pass(low, low + SLICE - 1).await {
                    Ok(0) => {}
                    Ok(requested) => {
                        metrics::counter!("cs_resources_provisioning_repairs_total")
                            .increment(requested);
                        tracing::warn!(
                            requested,
                            "missing resources of tenants or users requested"
                        );
                    }
                    Err(error) => {
                        tracing::warn!(%error, "provisioning reconciler: slice failed");
                        tokio::time::sleep(RETRY).await;
                        continue;
                    }
                }
                low += SLICE;
                tokio::time::sleep(pause).await;
            }
            pause = period / 64;
        }
    }

    /// One slice of the hash codes. Returns how many requests it made; making one again is harmless,
    /// because their keys are fixed (§7.6).
    pub async fn pass(&self, low: i32, high: i32) -> Result<u64, ResourceError> {
        let mut requested = 0;
        let tenants: Vec<Uuid> = rows(&self.identity, TENANTS, low, high).await?;
        let missing: Vec<Uuid> = if tenants.is_empty() {
            Vec::new()
        } else {
            let read = self.resources.transaction(move |tx| {
                let tenants = tenants.clone();
                Box::pin(async move {
                    Ok(sqlx::query_scalar(WITHOUT_TENANT_RESOURCE)
                        .bind(tenants)
                        .fetch_all(tx.conn())
                        .await?)
                })
            });
            read.await.map_err(ResourceError::from_db)?
        };
        for tenant in missing {
            provisioning::request_tenant_resource(&self.executor, tenant_id(tenant)?).await?;
            requested += 1;
        }
        for (tenant, user) in self
            .missing(MEMBERS, WITHOUT_PERSONAL_SPACE, low, high)
            .await?
        {
            provisioning::request_personal_space(&self.executor, tenant, user).await?;
            requested += 1;
        }
        for (tenant, user) in self.missing(FIRST_ADMINS, WITHOUT_ADMIN, low, high).await? {
            provisioning::request_first_admin(&self.executor, tenant, user).await?;
            requested += 1;
        }
        Ok(requested)
    }

    async fn missing(
        &self,
        wanted: &'static str,
        without: &'static str,
        low: i32,
        high: i32,
    ) -> Result<Vec<(TenantId, UserId)>, ResourceError> {
        let wanted: Vec<Pair> = {
            let read = self.identity.transaction(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_as(wanted)
                        .bind(low)
                        .bind(high)
                        .fetch_all(tx.conn())
                        .await?)
                })
            });
            read.await.map_err(ResourceError::from_db)?
        };
        let mut found = Vec::new();
        for chunk in wanted.chunks(1_000) {
            let (tenants, users): (Vec<Uuid>, Vec<Uuid>) = chunk.iter().copied().unzip();
            let read = self.resources.transaction(move |tx| {
                let (tenants, users) = (tenants.clone(), users.clone());
                Box::pin(async move {
                    Ok(sqlx::query_as::<_, Pair>(without)
                        .bind(tenants)
                        .bind(users)
                        .fetch_all(tx.conn())
                        .await?)
                })
            });
            for (tenant, user) in read.await.map_err(ResourceError::from_db)? {
                let user = UserId::from_uuid(user).map_err(stored)?;
                found.push((tenant_id(tenant)?, user));
            }
        }
        Ok(found)
    }
}

async fn rows(
    pool: &DomainPool,
    statement: &'static str,
    low: i32,
    high: i32,
) -> Result<Vec<Uuid>, ResourceError> {
    pool.transaction(move |tx| {
        Box::pin(async move {
            Ok(sqlx::query_scalar(statement)
                .bind(low)
                .bind(high)
                .fetch_all(tx.conn())
                .await?)
        })
    })
    .await
    .map_err(ResourceError::from_db)
}

fn stored(error: cs_common::id::IdError) -> ResourceError {
    ResourceError::from_db(DbError::Invalid(format!("stored ID: {error}")))
}

fn tenant_id(id: Uuid) -> Result<TenantId, ResourceError> {
    TenantId::from_uuid(id).map_err(stored)
}

/// Entries that are missing between the low watermark and the head of one journal shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalGap {
    pub tenant: Uuid,
    pub shard: i32,
    /// The range that was counted, both ends included.
    pub from: i64,
    pub to: i64,
    pub missing: i64,
}

/// Check that no journal entry is missing (App. C.3-7), over all tenants. Never repairs: a gap is a
/// loss, and [`crate::journal::read`] refuses to read across it.
pub async fn check_journal(
    pool: &DomainPool,
    low: i32,
    high: i32,
) -> Result<Vec<JournalGap>, DbError> {
    let shards: Vec<(Uuid, i32, i64, i64)> = pool
        .transaction(move |tx| {
            Box::pin(async move {
                Ok(sqlx::query_as(
                    "SELECT tenant_id, shard, low_watermark, next_sequence \
                     FROM journal_shard_counters \
                     WHERE yb_hash_code(tenant_id, shard) BETWEEN $1 AND $2",
                )
                .bind(low)
                .bind(high)
                .fetch_all(tx.conn())
                .await?)
            })
        })
        .await?;
    let mut gaps = Vec::new();
    for (tenant, shard, low_watermark, next_sequence) in shards {
        let mut from = low_watermark;
        // Entries up to the head had committed with the counter. The watermark may rise meanwhile,
        // so it is read with each count.
        while from < next_sequence {
            let to = (from + RANGE - 1).min(next_sequence - 1);
            let (count, kept_from): (i64, i64) = pool
                .read_snapshot(move |tx| {
                    Box::pin(async move {
                        Ok(sqlx::query_as(
                            "SELECT (SELECT count(*) FROM journal_entries WHERE tenant_id = $1 \
                             AND shard = $2 AND sequence BETWEEN $3 AND $4), \
                             (SELECT low_watermark FROM journal_shard_counters \
                             WHERE tenant_id = $1 AND shard = $2)",
                        )
                        .bind(tenant)
                        .bind(shard)
                        .bind(from)
                        .bind(to)
                        .fetch_one(tx.conn())
                        .await?)
                    })
                })
                .await?;
            let expected = to - from + 1;
            if count < expected && kept_from <= from {
                metrics::counter!("cs_resources_journal_gaps_total").increment(1);
                tracing::error!(
                    alert = "resources.journal.gap",
                    %tenant, shard, from, to, missing = expected - count,
                    "journal entries are missing"
                );
                gaps.push(JournalGap {
                    tenant,
                    shard,
                    from,
                    to,
                    missing: expected - count,
                });
            }
            from = to + 1;
        }
    }
    Ok(gaps)
}

/// Check the whole journal again and again, one pass within `period`.
pub async fn watch_journal(pool: DomainPool, period: Duration) {
    loop {
        let mut low = 0;
        while low < CODES {
            if let Err(error) = check_journal(&pool, low, low + SLICE - 1).await {
                tracing::warn!(%error, "journal checker: slice failed");
                tokio::time::sleep(RETRY).await;
                continue;
            }
            low += SLICE;
            tokio::time::sleep(period / 128).await;
        }
    }
}

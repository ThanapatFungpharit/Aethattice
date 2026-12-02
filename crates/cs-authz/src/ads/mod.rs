//! Authorization Decision Service (M2 contract §6.2; spec §6.3, §6.4).
//!
//! A library running in every API node against the authz domain; logically one service
//! (6.4-1), and the only component that interprets consistency vectors.
//!
//! `check` follows §6.2:
//! 1. **Requirement** `[R2]`: the merge of every context / vector handle the request carries,
//!    the **source-head barrier** (the tenant's current outbox heads in resources and identity,
//!    read through the caller-supplied [`SourceHeads`] outside any transaction) and the epoch
//!    floor from the token's `av`.
//! 2. In one read-only REPEATABLE READ authz transaction ([`cs_db::DomainPool::evaluation_snapshot`])
//!    read `source_positions` and the epoch pair. Not dominated → leave, poll up to
//!    `ads_wait_ms`, then `unavailable` (`projection_behind`, with the unsatisfied requirement
//!    as `consistency_token`). Never evaluates on an older projection (6.4-4). A tenant that is
//!    rebuilding → `unavailable` (`projection_rebuilding`).
//! 3. Evaluate in the same transaction ([`eval`]), bounded by depth 256 and the row budget.
//! 4. Expired tuples never grant; the link cap applies [R6].

pub mod eval;
pub mod lookup;

use crate::policy::AuthzPolicy;
use crate::policy::limits::BATCH_CHECK_MAX_ITEMS;
use crate::principal::Principal;
use crate::requirement::{Epoch, Requirement, vector_to_wire};
use crate::schema::Schema;
use crate::tokens::{ContextIssuer, ContextSpec, TokenRejection};
use async_trait::async_trait;
use cs_common::error::{Error, ErrorCode, FieldError};
use cs_common::id::{ResourceId, SchemaId, TenantId};
use cs_common::vector::{ConsistencyVector, DomainId, VectorComponent};
use cs_db::{DbError, DomainPool, DomainTx, TxFuture};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// `errors[].code`: requirement not satisfied within the wait budget (§18).
pub const PROJECTION_BEHIND: &str = "projection_behind";
/// `errors[].code`: tenant projection rebuild in progress (§18 `[R13]`).
pub const PROJECTION_REBUILDING: &str = "projection_rebuilding";
/// Poll interval while waiting for the projection (design).
const POLL_INTERVAL: Duration = Duration::from_millis(20);
/// `retry_after_ms` suggested with `projection_behind` / `projection_rebuilding` (design).
const RETRY_AFTER_MS: u64 = 500;
/// Guest directory filter bounds (§10, design).
pub const GUEST_FILTER_MAX_RESOURCES: i64 = 1_000;
pub const GUEST_FILTER_MAX_SUBJECTS: i64 = 4_096;
/// Outbox partitions per tenant (M0 §5.2, P = 16).
const SOURCE_PARTITIONS: i32 = cs_db::outbox::OUTBOX_PARTITIONS as i32;

/// Reads the tenant's current outbox heads in the resources and identity domains (§6.2 step 1
/// (b)): two single-partition-key reads of `outbox_counters`, **outside any transaction**.
/// Supplied by the caller so that `cs-authz` does not depend on other domains' crates.
/// Implementations may share one read between concurrent requests of a tenant only if that
/// read started after they arrived (single-flight).
#[async_trait]
pub trait SourceHeads: Send + Sync {
    /// Components `(cluster_id, resources|identity, partition, head)` for the tenant.
    async fn heads(&self, tenant: TenantId) -> Result<ConsistencyVector, Error>;
}

/// `(schema_id, version)` of the evaluated type; part of every decision and cache key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SchemaVersion {
    pub schema_id: SchemaId,
    pub version: u32,
}

/// A resource-side version an allow depended on (§6.2 `inputs`; the write fence compares
/// `acl_version`, `generation`, `inherit` and `state`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionInput {
    pub resource_id: ResourceId,
    pub acl_version: u64,
    pub generation: u64,
    pub inherit: bool,
    pub state: String,
}

/// The result of a check (§6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub allow: bool,
    /// BLAKE3 of the deterministic CBOR of (tenant, applied vector, epoch).
    pub snapshot_id: [u8; 32],
    /// The applied vector read in step 2.
    pub vector: ConsistencyVector,
    pub epoch: Epoch,
    pub schema_version: Option<SchemaVersion>,
    /// Target first, then every ancestor walked.
    pub inputs: Vec<DecisionInput>,
    /// Authz DB time, unix milliseconds.
    pub evaluated_at_ms: i64,
    /// min(evaluation + cache TTL, earliest expiry of a tuple the allow depended on) [R3].
    pub expires_at_ms: i64,
}

/// State read at the start of an evaluation transaction.
#[derive(Debug, Clone)]
pub(crate) struct StateSnapshot {
    pub tenant: TenantId,
    pub vector: ConsistencyVector,
    pub epoch: Epoch,
    pub now_ms: i64,
    pub rebuilding: bool,
    pub members_create_shared_spaces: bool,
    pub snapshot_id: [u8; 32],
}

impl StateSnapshot {
    pub(crate) fn decision(
        &self,
        allow: bool,
        grant_expiry_ms: Option<i64>,
        inputs: Vec<DecisionInput>,
        schema_version: Option<SchemaVersion>,
        cache_ttl_ms: i64,
    ) -> Decision {
        let ttl_end = self.now_ms.saturating_add(cache_ttl_ms);
        let expires_at_ms = match grant_expiry_ms {
            Some(e) if allow => ttl_end.min(e),
            _ => ttl_end,
        };
        Decision {
            allow,
            snapshot_id: self.snapshot_id,
            vector: self.vector.clone(),
            epoch: self.epoch,
            schema_version,
            inputs,
            evaluated_at_ms: self.now_ms,
            expires_at_ms,
        }
    }
}

/// `snapshot_id` = BLAKE3(deterministic CBOR of (tenant, vector, epoch)).
pub fn snapshot_id(
    tenant: TenantId,
    vector: &ConsistencyVector,
    epoch: Epoch,
) -> Result<[u8; 32], Error> {
    let bytes = cs_crypto::cbor::to_canonical(&(tenant, vector_to_wire(vector), epoch.to_wire()))
        .map_err(Error::internal)?;
    Ok(*blake3::hash(&bytes).as_bytes())
}

/// Read source positions, the epoch pair, rebuild state and the tenant policies the ADS uses.
pub(crate) async fn read_state(
    tx: &mut DomainTx,
    tenant: TenantId,
) -> Result<StateSnapshot, DbError> {
    let now_ms: i64 = sqlx::query_scalar("SELECT floor(extract(epoch FROM now()) * 1000)::bigint")
        .fetch_one(tx.conn())
        .await?;
    let parts: Vec<i32> = (0..SOURCE_PARTITIONS).collect();
    let rows: Vec<(String, i32, i64, Uuid)> = sqlx::query_as(
        "SELECT source_domain, partition, applied_position, cluster_id FROM source_positions \
         WHERE tenant_id = $1 AND source_domain IN ('resources', 'identity') AND partition = ANY($2)",
    )
    .bind(tenant.as_uuid())
    .bind(&parts)
    .fetch_all(tx.conn())
    .await?;
    let registry: Option<(i64, Uuid)> = sqlx::query_as(
        "SELECT applied_position, cluster_id FROM source_positions \
         WHERE tenant_id = $1 AND source_domain = 'authz' AND partition = 0",
    )
    .bind(Uuid::nil())
    .fetch_optional(tx.conn())
    .await?;
    let mut comps = Vec::with_capacity(rows.len() + 1);
    for (domain, partition, pos, cluster) in rows {
        comps.push(VectorComponent {
            cluster_id: cluster,
            domain_id: domain
                .parse()
                .map_err(|_| DbError::Invalid("bad source_domain".into()))?,
            partition: u32::try_from(partition).unwrap_or(0),
            position: u64::try_from(pos).unwrap_or(0),
        });
    }
    if let Some((pos, cluster)) = registry {
        comps.push(VectorComponent {
            cluster_id: cluster,
            domain_id: DomainId::Authz,
            partition: 0,
            position: u64::try_from(pos).unwrap_or(0),
        });
    }
    let vector =
        ConsistencyVector::from_components(comps).map_err(|e| DbError::Invalid(e.to_string()))?;
    let te: Option<(i64, String)> =
        sqlx::query_as("SELECT epoch, state FROM tenant_epochs WHERE tenant_id = $1")
            .bind(tenant.as_uuid())
            .fetch_optional(tx.conn())
            .await?;
    let de: Option<i64> = sqlx::query_scalar("SELECT epoch FROM deployment_epoch WHERE singleton")
        .fetch_optional(tx.conn())
        .await?;
    let mcss: Option<bool> = sqlx::query_scalar(
        "SELECT members_create_shared_spaces FROM proj_tenant_policies WHERE tenant_id = $1",
    )
    .bind(tenant.as_uuid())
    .fetch_optional(tx.conn())
    .await?;
    let epoch = Epoch::new(
        de.and_then(|e| u64::try_from(e).ok()).unwrap_or(0),
        te.as_ref()
            .and_then(|(e, _)| u64::try_from(*e).ok())
            .unwrap_or(0),
    );
    let snapshot_id = snapshot_id(tenant, &vector, epoch).map_err(DbError::app)?;
    Ok(StateSnapshot {
        tenant,
        vector,
        epoch,
        now_ms,
        rebuilding: te.is_some_and(|(_, s)| s == "rebuilding"),
        members_create_shared_spaces: mcss.unwrap_or(true),
        snapshot_id,
    })
}

/// In-memory cache of compiled schemas. Schemas are immutable per `(schema_id, version)`, so
/// caching them is always safe; the type → schema mapping is re-read in each transaction.
#[derive(Debug, Default)]
pub struct SchemaCache {
    inner: Mutex<HashMap<(Uuid, i32), Arc<Schema>>>,
}

impl SchemaCache {
    fn get(&self, k: &(Uuid, i32)) -> Option<Arc<Schema>> {
        match self.inner.lock() {
            Ok(g) => g.get(k).cloned(),
            Err(p) => p.into_inner().get(k).cloned(),
        }
    }

    fn put(&self, k: (Uuid, i32), s: Arc<Schema>) {
        match self.inner.lock() {
            Ok(mut g) => {
                g.insert(k, s);
            }
            Err(p) => {
                p.into_inner().insert(k, s);
            }
        }
    }

    /// The compiled schema of an active registered type, read in `tx`.
    pub(crate) async fn load(
        &self,
        tx: &mut DomainTx,
        type_name: &str,
    ) -> Result<Option<(SchemaVersion, Arc<Schema>)>, DbError> {
        let row: Option<(Uuid, i32)> = sqlx::query_as(
            "SELECT schema_id, schema_version FROM resource_types WHERE type_name = $1 AND state = 'active'",
        )
        .bind(type_name)
        .fetch_optional(tx.conn())
        .await?;
        let Some((sid, ver)) = row else {
            return Ok(None);
        };
        let sv = SchemaVersion {
            schema_id: SchemaId::from_uuid(sid).map_err(|e| DbError::Invalid(e.to_string()))?,
            version: u32::try_from(ver).unwrap_or(0),
        };
        if let Some(s) = self.get(&(sid, ver)) {
            return Ok(Some((sv, s)));
        }
        let compiled: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT compiled FROM schemas WHERE schema_id = $1 AND version = $2",
        )
        .bind(sid)
        .bind(ver)
        .fetch_optional(tx.conn())
        .await?;
        let Some(compiled) = compiled else {
            return Ok(None);
        };
        let s: Schema = cs_crypto::cbor::from_canonical(&compiled, 1 << 16)
            .map_err(|e| DbError::Invalid(format!("stored schema: {e}")))?;
        let s = Arc::new(s);
        self.put((sid, ver), s.clone());
        Ok(Some((sv, s)))
    }
}

/// Consistency inputs of a request (§6.2 step 1 (a), (c)).
#[derive(Debug, Clone, Copy, Default)]
pub struct Consistency<'a> {
    /// Verified contexts and resolved vector handles the request carried.
    pub carried: &'a [Requirement],
    /// Epoch floor from the access token's `av` claim (M1 rev 17: `[deployment, tenant]`).
    pub av: Option<Epoch>,
}

/// The ADS.
#[derive(Clone)]
pub struct Ads {
    pool: DomainPool,
    policy: AuthzPolicy,
    heads: Arc<dyn SourceHeads>,
    issuer: Arc<ContextIssuer>,
    schemas: Arc<SchemaCache>,
}

impl std::fmt::Debug for Ads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ads")
            .field("pool", &self.pool)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

enum Outcome<T> {
    Behind,
    Rebuilding,
    Done(T),
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Work run inside the evaluation snapshot once the requirement is satisfied.
type Work<T> =
    Arc<dyn for<'c> Fn(&'c mut DomainTx, StateSnapshot) -> TxFuture<'c, T> + Send + Sync>;

impl Ads {
    /// Build an ADS over the authz pool. `issuer` signs the `consistency_token` returned with
    /// `projection_behind`.
    pub fn new(
        pool: DomainPool,
        policy: AuthzPolicy,
        heads: Arc<dyn SourceHeads>,
        issuer: ContextIssuer,
    ) -> Result<Self, Error> {
        if pool.domain() != &DomainId::Authz {
            return Err(Error::internal(DbError::Invalid(
                "the ADS needs the authz domain pool".into(),
            )));
        }
        policy.validate()?;
        Ok(Self {
            pool,
            policy,
            heads,
            issuer: Arc::new(issuer),
            schemas: Arc::new(SchemaCache::default()),
        })
    }

    pub fn policy(&self) -> &AuthzPolicy {
        &self.policy
    }

    /// Step 1: merge the carried requirements, the source-head barrier (read now, outside any
    /// transaction) and the `av` epoch floor.
    pub async fn requirement(
        &self,
        tenant: TenantId,
        c: Consistency<'_>,
    ) -> Result<Requirement, Error> {
        let carried = Requirement::merge_all(c.carried)
            .map_err(|_| TokenRejection::Malformed.into_consistency_error())?;
        let barrier = self.heads.heads(tenant).await?;
        let mut req = carried
            .merge(&Requirement::new(barrier, Epoch::ZERO))
            .map_err(Error::internal)?;
        if let Some(av) = c.av {
            req.epoch = req.epoch.max(av);
        }
        Ok(req)
    }

    fn behind_error(&self, tenant: TenantId, req: &Requirement, sub: &str, aud: &str) -> Error {
        let mut e = Error::new(ErrorCode::Unavailable)
            .with_detail("Authorization data is not yet current; retry with the consistency token.")
            .with_retry_after_ms(RETRY_AFTER_MS)
            .with_field_error(FieldError {
                pointer: String::new(),
                code: PROJECTION_BEHIND.to_owned(),
                detail: "the authorization projection has not reached the required position"
                    .to_owned(),
            });
        let token = self.issuer.issue(ContextSpec {
            tid: tenant,
            sub,
            aud,
            written: req,
            carried: &Requirement::default(),
            affected: Vec::new(),
            now_s: now_s(),
            ttl_s: self.policy.consistency_context_ttl_s,
        });
        match token {
            Ok(t) => e = e.with_consistency_token(t),
            Err(err) => {
                tracing::error!(error = %err, "cannot sign projection_behind consistency token")
            }
        }
        e
    }

    fn rebuilding_error() -> Error {
        Error::new(ErrorCode::Unavailable)
            .with_detail("Authorization data is being rebuilt; retry later.")
            .with_retry_after_ms(RETRY_AFTER_MS)
            .with_field_error(FieldError {
                pointer: String::new(),
                code: PROJECTION_REBUILDING.to_owned(),
                detail: "tenant projection rebuild in progress".to_owned(),
            })
    }

    /// Steps 2–3 for arbitrary work: wait (poll) until `req` is satisfied, then run `work` in
    /// the same read-only REPEATABLE READ transaction that verified it.
    pub(crate) async fn run_at<T: Send + 'static>(
        &self,
        tenant: TenantId,
        req: &Requirement,
        sub: &str,
        aud: &str,
        work: Work<T>,
    ) -> Result<T, Error> {
        let start = Instant::now();
        let budget = Duration::from_millis(self.policy.ads_wait_ms);
        loop {
            let req_c = req.clone();
            let work_c = work.clone();
            let out = self
                .pool
                .evaluation_snapshot(move |tx| {
                    let req = req_c.clone();
                    let work = work_c.clone();
                    Box::pin(async move {
                        let st = read_state(tx, tenant).await?;
                        if st.rebuilding {
                            return Ok(Outcome::Rebuilding);
                        }
                        if !req.satisfied_by(&st.vector, st.epoch) {
                            return Ok(Outcome::Behind);
                        }
                        Ok(Outcome::Done(work(tx, st).await?))
                    })
                })
                .await
                .map_err(Error::from)?;
            match out {
                Outcome::Done(t) => return Ok(t),
                Outcome::Rebuilding => return Err(Self::rebuilding_error()),
                Outcome::Behind => {
                    metrics::counter!("cs_authz_ads_waits_total").increment(1);
                    let elapsed = start.elapsed();
                    if elapsed >= budget {
                        metrics_behind();
                        return Err(self.behind_error(tenant, req, sub, aud));
                    }
                    tokio::time::sleep(POLL_INTERVAL.min(budget - elapsed)).await;
                }
            }
        }
    }

    /// `check(tenant, principal, resource, permission, required)` (§6.2). `aud` is the
    /// audience of the consistency token returned with `projection_behind`.
    pub async fn check(
        &self,
        tenant: TenantId,
        principal: Principal,
        resource: ResourceId,
        permission: &str,
        consistency: Consistency<'_>,
        aud: &str,
    ) -> Result<Decision, Error> {
        let req = self.requirement(tenant, consistency).await?;
        self.check_at(tenant, principal, resource, permission, &req, aud)
            .await
    }

    /// Steps 2–4 for an already merged requirement (it must include the barrier).
    pub async fn check_at(
        &self,
        tenant: TenantId,
        principal: Principal,
        resource: ResourceId,
        permission: &str,
        req: &Requirement,
        aud: &str,
    ) -> Result<Decision, Error> {
        let mut v = self
            .batch_check_at(
                tenant,
                principal,
                &[(resource, permission.to_owned())],
                req,
                aud,
            )
            .await?;
        v.pop()
            .ok_or_else(|| Error::internal(DbError::Invalid("empty batch".into())))?
    }

    /// `batch_check` (≤ 1,000 items, one barrier, one transaction). Each item has its own row
    /// budget; an item over budget is `Err(authz_complexity)` without failing the others.
    pub async fn batch_check(
        &self,
        tenant: TenantId,
        principal: Principal,
        items: &[(ResourceId, String)],
        consistency: Consistency<'_>,
        aud: &str,
    ) -> Result<Vec<Result<Decision, Error>>, Error> {
        let req = self.requirement(tenant, consistency).await?;
        self.batch_check_at(tenant, principal, items, &req, aud)
            .await
    }

    /// `batch_check` for an already merged requirement.
    pub async fn batch_check_at(
        &self,
        tenant: TenantId,
        principal: Principal,
        items: &[(ResourceId, String)],
        req: &Requirement,
        aud: &str,
    ) -> Result<Vec<Result<Decision, Error>>, Error> {
        if items.len() > BATCH_CHECK_MAX_ITEMS {
            return Err(Error::new(ErrorCode::InvalidRequest).with_detail(format!(
                "batch_check takes at most {BATCH_CHECK_MAX_ITEMS} items"
            )));
        }
        let items: Arc<Vec<(ResourceId, String)>> = Arc::new(items.to_vec());
        let schemas = self.schemas.clone();
        let max_rows = self.policy.ads_max_rows_per_check;
        let ttl_ms = i64::try_from(self.policy.decision_cache_ttl_s.saturating_mul(1000))
            .unwrap_or(i64::MAX);
        let work: Work<Vec<Result<Decision, Error>>> = Arc::new(move |tx, st| {
            let items = items.clone();
            let schemas = schemas.clone();
            Box::pin(async move {
                let mut out = Vec::with_capacity(items.len());
                for (r, p) in items.iter() {
                    match eval::check_in_tx(tx, &st, &principal, *r, p, &schemas, max_rows, ttl_ms)
                        .await
                    {
                        Ok(d) => out.push(Ok(d)),
                        // Business errors (complexity, group limit) are per item; SQL errors
                        // abort the transaction and are retried / reported as a whole.
                        Err(DbError::App(e)) => out.push(Err(*e)),
                        Err(e) => return Err(e),
                    }
                }
                Ok(out)
            })
        });
        self.run_at(tenant, req, &principal.subject(), aud, work)
            .await
    }
}

impl Ads {
    /// Rev 12 (1): `delete` on the purge root with the root's lifecycle visibility ignored, so
    /// a root that is already `purging` keeps its authorization for the later batches of its
    /// own purge. Authorization only: lifecycle and lock checks stay in the purge transaction.
    /// Used only by the purge executor's per-batch re-authorization; never cached.
    pub async fn check_purge_root(
        &self,
        tenant: TenantId,
        principal: Principal,
        root: ResourceId,
        consistency: Consistency<'_>,
        aud: &str,
    ) -> Result<Decision, Error> {
        let req = self.requirement(tenant, consistency).await?;
        let schemas = self.schemas.clone();
        let max_rows = self.policy.ads_max_rows_per_check;
        let ttl_ms = i64::try_from(self.policy.decision_cache_ttl_s.saturating_mul(1000))
            .unwrap_or(i64::MAX);
        let work: Work<Decision> = Arc::new(move |tx, st| {
            let schemas = schemas.clone();
            Box::pin(async move {
                eval::check_in_tx_opts(
                    tx, &st, &principal, root, "delete", &schemas, max_rows, ttl_ms, true,
                )
                .await
            })
        });
        self.run_at(tenant, &req, &principal.subject(), aud, work)
            .await
    }

    /// §8.1 `would_lock_out`: whether the principal would still hold `permission` on
    /// `resource` if its inheritance were broken (`inherit = false`). Hypothetical
    /// evaluation; never cached.
    pub async fn check_without_inheritance(
        &self,
        tenant: TenantId,
        principal: Principal,
        resource: ResourceId,
        permission: &str,
        consistency: Consistency<'_>,
        aud: &str,
    ) -> Result<Decision, Error> {
        let req = self.requirement(tenant, consistency).await?;
        let schemas = self.schemas.clone();
        let max_rows = self.policy.ads_max_rows_per_check;
        let ttl_ms = i64::try_from(self.policy.decision_cache_ttl_s.saturating_mul(1000))
            .unwrap_or(i64::MAX);
        let permission = permission.to_owned();
        let work: Work<Decision> = Arc::new(move |tx, st| {
            let (schemas, permission) = (schemas.clone(), permission.clone());
            Box::pin(async move {
                eval::check_in_tx_full(
                    tx,
                    &st,
                    &principal,
                    resource,
                    &permission,
                    &schemas,
                    max_rows,
                    ttl_ms,
                    false,
                    true,
                )
                .await
            })
        });
        self.run_at(tenant, &req, &principal.subject(), aud, work)
            .await
    }

    /// The principal's effective role on `resource` (§8.1 `role_above_own`): the highest
    /// standard role R such that the principal holds every permission R's relations grant
    /// there (symbolic role permissions, [`crate::schema::role_permissions`]). `None` when it
    /// holds not even Viewer's, or the resource or its type is unknown. One snapshot, one
    /// barrier; each permission is evaluated once.
    pub async fn effective_role(
        &self,
        tenant: TenantId,
        principal: Principal,
        resource: ResourceId,
        consistency: Consistency<'_>,
        aud: &str,
    ) -> Result<Option<crate::schema::Role>, Error> {
        use crate::schema::{Role, role_permissions};
        let req = self.requirement(tenant, consistency).await?;
        let schemas = self.schemas.clone();
        let max_rows = self.policy.ads_max_rows_per_check;
        let ttl_ms = i64::try_from(self.policy.decision_cache_ttl_s.saturating_mul(1000))
            .unwrap_or(i64::MAX);
        let work: Work<Option<Role>> = Arc::new(move |tx, st| {
            let schemas = schemas.clone();
            Box::pin(async move {
                let ty: Option<String> = sqlx::query_scalar(
                    "SELECT type_name FROM proj_resources WHERE tenant_id = $1 AND resource_id = $2",
                )
                .bind(st.tenant.as_uuid())
                .bind(resource.as_uuid())
                .fetch_optional(tx.conn())
                .await?;
                let Some(ty) = ty else { return Ok(None) };
                let Some((_, schema)) = schemas.load(tx, &ty).await? else {
                    return Ok(None);
                };
                let sets: Vec<(Role, std::collections::BTreeSet<String>)> = Role::ALL
                    .iter()
                    .rev()
                    .map(|r| (*r, role_permissions(&schema, *r)))
                    .collect();
                let mut granted: HashMap<String, bool> = HashMap::new();
                for (i, (role, perms)) in sets.iter().enumerate() {
                    // A role's relations held on the resource or an inherited ancestor.
                    let rels = schema.roles.get(role).cloned().unwrap_or_default();
                    if eval::holds_on_chain(
                        tx, &st, &principal, resource, &rels, &schemas, max_rows,
                    )
                    .await?
                    {
                        return Ok(Some(*role));
                    }
                    // Otherwise every permission of the role, when they are strictly more than
                    // the next lower role's (equal sets cannot tell the roles apart).
                    if sets.get(i + 1).is_some_and(|(_, lower)| lower == perms) {
                        continue;
                    }
                    let mut all = !perms.is_empty();
                    for p in perms {
                        let ok = match granted.get(p) {
                            Some(v) => *v,
                            None => {
                                let d = eval::check_in_tx(
                                    tx, &st, &principal, resource, p, &schemas, max_rows, ttl_ms,
                                )
                                .await?;
                                granted.insert(p.clone(), d.allow);
                                d.allow
                            }
                        };
                        if !ok {
                            all = false;
                            break;
                        }
                    }
                    if all {
                        return Ok(Some(*role));
                    }
                }
                Ok(None)
            })
        });
        self.run_at(tenant, &req, &principal.subject(), aud, work)
            .await
    }

    /// The guest directory filter (§10): users and groups that appear as subjects on the
    /// resources shared with `user` directly or through its groups (live, unexpired grants),
    /// evaluated in the authz projection at the request's requirement. Bounded: at most
    /// [`GUEST_FILTER_MAX_RESOURCES`] resources and [`GUEST_FILTER_MAX_SUBJECTS`] subjects;
    /// subjects only on descendants of shared containers are not included (design).
    pub async fn guest_visible_subjects(
        &self,
        tenant: TenantId,
        user: cs_common::id::UserId,
        consistency: Consistency<'_>,
        aud: &str,
    ) -> Result<(Vec<Uuid>, Vec<Uuid>), Error> {
        let req = self.requirement(tenant, consistency).await?;
        let principal = Principal::User(user);
        let work: Work<(Vec<Uuid>, Vec<Uuid>)> = Arc::new(move |tx, st| {
            Box::pin(async move {
                let t = *st.tenant.as_uuid();
                let groups: Vec<Uuid> = sqlx::query_scalar(
                    "SELECT group_id FROM proj_group_closure WHERE tenant_id = $1 AND principal_id = $2 LIMIT 1000",
                )
                .bind(t)
                .bind(user.as_uuid())
                .fetch_all(tx.conn())
                .await?;
                let resources: Vec<Uuid> = sqlx::query_scalar(
                    "SELECT DISTINCT i.resource_id FROM proj_subject_index i \
                     JOIN proj_resources r ON r.tenant_id = i.tenant_id AND r.resource_id = i.resource_id \
                     WHERE i.tenant_id = $1 AND ((i.subject_kind = 'user' AND i.subject_id = $2) \
                       OR (i.subject_kind = 'group' AND i.subject_id = ANY($3))) \
                       AND (i.expires_at IS NULL OR i.expires_at > now()) AND r.state = 'active' \
                     LIMIT $4",
                )
                .bind(t)
                .bind(user.as_uuid())
                .bind(&groups)
                .bind(GUEST_FILTER_MAX_RESOURCES)
                .fetch_all(tx.conn())
                .await?;
                let subjects: Vec<(String, Uuid)> = sqlx::query_as(
                    "SELECT DISTINCT subject_kind, subject_id FROM proj_tuples \
                     WHERE tenant_id = $1 AND resource_id = ANY($2) AND subject_kind IN ('user', 'group') \
                       AND (expires_at IS NULL OR expires_at > now()) LIMIT $3",
                )
                .bind(t)
                .bind(&resources)
                .bind(GUEST_FILTER_MAX_SUBJECTS)
                .fetch_all(tx.conn())
                .await?;
                let mut users = vec![*user.as_uuid()];
                let mut gs = groups;
                for (k, id) in subjects {
                    if k == "user" {
                        users.push(id);
                    } else {
                        gs.push(id);
                    }
                }
                users.sort();
                users.dedup();
                gs.sort();
                gs.dedup();
                Ok((users, gs))
            })
        });
        self.run_at(tenant, &req, &principal.subject(), aud, work)
            .await
    }

    /// The tenant's current authorization epoch pair (deployment, tenant), for the access-token
    /// claim `av` (M1 rev 17). A plain read outside any other transaction.
    pub async fn current_epoch(&self, tenant: TenantId) -> Result<Epoch, Error> {
        current_epoch(&self.pool, tenant).await
    }
}

/// The current epoch pair of `tenant` read from the authz pool (see [`Ads::current_epoch`]).
pub async fn current_epoch(pool: &DomainPool, tenant: TenantId) -> Result<Epoch, Error> {
    pool.read_snapshot(move |tx| {
        Box::pin(async move {
            let te: Option<i64> =
                sqlx::query_scalar("SELECT epoch FROM tenant_epochs WHERE tenant_id = $1")
                    .bind(tenant.as_uuid())
                    .fetch_optional(tx.conn())
                    .await?;
            let de: Option<i64> =
                sqlx::query_scalar("SELECT epoch FROM deployment_epoch WHERE singleton")
                    .fetch_optional(tx.conn())
                    .await?;
            Ok(Epoch::new(
                de.and_then(|e| u64::try_from(e).ok()).unwrap_or(0),
                te.and_then(|e| u64::try_from(e).ok()).unwrap_or(0),
            ))
        })
    })
    .await
    .map_err(Error::from)
}

fn metrics_behind() {
    metrics::counter!("cs_authz_projection_behind_total").increment(1);
    tracing::info!(
        target: "cs_authz::ads",
        "ads requirement not satisfied within the wait budget (projection_behind)"
    );
}

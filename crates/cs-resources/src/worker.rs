//! Resources worker: cross-domain bootstrapping (M2 contract §2.1, §11, §16; slice B4a).
//!
//! Consumes, under the `worker` role, safe with N concurrent instances:
//!
//! - **authz** registry events (deployment-level, nil tenant): `authz.type.registered` → the
//!   `type_mirror` row ([`TypeMirror::apply`], ordered by `source_version`);
//!   `authz.schema.registered` → the `role_mirror` rows of the type (slice B4b, §8.1).
//! - **identity** events per (tenant, partition): `identity.tenant.created` → the tenant's
//!   `core.tenant` resource (idempotent per tenant); `identity.user.created` (members) → the
//!   user's personal space (idempotent per (tenant, user, kind = personal)); and
//!   `identity.setup_link.completed` → the `admin` tuple on `core.tenant` ([`ResourceService::grant_tenant_admin`]).
//!   Other identity events have no effect here and only advance the position. Guests get no
//!   personal space: policy `guest_personal_space` defaults to off and its storage arrives with
//!   the tenant policies of slice B4b.
//!
//! **Backfill `[R13]`:** a source the worker has no position for (a tenant created before M2,
//! a new tenant, or the registry on first start) is never read from outbox position 0. The
//! worker opens one read-only REPEATABLE READ snapshot of the source domain, reads the outbox
//! heads **and** the authoritative rows (identity `tenants`, member `users`, used
//! `setup_links`; authz `resource_types` with their schemas) in it, applies them, and only then
//! inserts its positions at those heads. Consumption continues from the heads.
//!
//! **Delivery:** at least once. Each effect is its own resources transaction (or creation
//! saga) and is idempotent; the position advances afterwards with a CAS from p to p + 1, so a
//! worker that loses the CAS stops on that partition and no event is ever skipped. A gap or an
//! undecodable relevant event stalls the partition (row in `consumer_stalls`, `alert` log).
//! System actions use the tenant ID as the acting principal; personal spaces and admin grants
//! use the user.

use crate::error::ResourceError;
use crate::model::SpaceKind;
use crate::service::{ResourceService, WriteCtx};
use crate::types::{ContentBinding, TypeInfo, TypeMirror};
use cs_common::error::Error as CsError;
use cs_common::id::{PrincipalId, TenantId, UserId};
use cs_common::idempotency::IdempotencyKey;
use cs_db::outbox::{OUTBOX_PARTITIONS, Outbox, OutboxRecord};
use cs_db::{DbError, DomainPool, DomainTx};
use cs_ops::saga::SagaExecutor;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Source name of identity positions.
pub const SOURCE_IDENTITY: &str = "identity";
/// Source name of authz registry positions.
pub const SOURCE_AUTHZ: &str = "authz";
/// Name of every personal space (design; renameable by its owner).
pub const PERSONAL_SPACE_NAME: &str = "Personal";
/// Name of every `core.tenant` resource (design; not shown to users).
pub const TENANT_RESOURCE_NAME: &str = "Tenant";
const READ_BATCH: i64 = 100;
const SCAN_PAGE: i64 = 1000;

/// What one pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WorkerReport {
    /// Events applied (identity and authz).
    pub applied: u64,
    /// Tenants bootstrapped from a snapshot.
    pub backfilled: Vec<TenantId>,
    /// Whether the type registry was bootstrapped from a snapshot in this pass.
    pub types_backfilled: bool,
    /// `(source, tenant, partition, reason)` of partitions that stalled.
    pub stalled: Vec<(String, Uuid, i32, String)>,
}

/// The resources worker.
#[derive(Clone)]
pub struct ResourcesWorker {
    svc: ResourceService,
    exec: Arc<SagaExecutor>,
    identity: DomainPool,
    authz: DomainPool,
}

impl std::fmt::Debug for ResourcesWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourcesWorker").finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------------------
// Payloads (private: only the fields this worker needs; extra fields are ignored)
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct TenantCreated {
    tenant_id: TenantId,
}

#[derive(Deserialize)]
struct UserCreated {
    user_id: UserId,
    kind: String,
}

#[derive(Deserialize)]
struct SetupLinkCompleted {
    user_id: UserId,
    #[serde(default)]
    purpose: Option<String>,
}

#[derive(Deserialize)]
struct SchemaRegistered {
    schema_id: Uuid,
    version: i32,
    type_name: String,
    roles: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
struct TypeRegistered {
    type_name: String,
    container: bool,
    accepts: Vec<String>,
    content_binding: String,
    trashable: bool,
    version: u64,
    #[serde(default)]
    relations: Vec<String>,
}

#[derive(Deserialize)]
struct CompiledSchema {
    relations: BTreeMap<String, serde::de::IgnoredAny>,
}

/// An effect derived from one event.
enum Effect {
    TenantResource(TenantId),
    PersonalSpace(TenantId, UserId),
    TenantAdmin(TenantId, UserId),
    Type(TypeInfo),
    Roles(SchemaRegistered),
    None,
}

fn dec<T: serde::de::DeserializeOwned>(r: &OutboxRecord) -> Result<T, String> {
    if r.event_version != 1 {
        return Err(format!(
            "{}: unknown event version {}",
            r.event_type, r.event_version
        ));
    }
    cs_crypto::cbor::from_canonical(&r.payload, 64 * 1024).map_err(|e| {
        format!(
            "{} v{}: undecodable payload: {e}",
            r.event_type, r.event_version
        )
    })
}

fn type_info(t: TypeRegistered) -> Result<TypeInfo, String> {
    Ok(TypeInfo {
        content_binding: ContentBinding::parse(&t.content_binding).ok_or_else(|| {
            format!(
                "authz.type.registered: bad content binding for {}",
                t.type_name
            )
        })?,
        source_version: i64::try_from(t.version).map_err(|_| "bad version".to_owned())?,
        type_name: t.type_name,
        container: t.container,
        accepts: t.accepts,
        trashable: t.trashable,
        relations: t.relations,
    })
}

/// Classify one event. `Err` stalls the partition.
fn classify(source: &str, tenant: Uuid, r: &OutboxRecord) -> Result<Effect, String> {
    let tid = || TenantId::from_uuid(tenant).map_err(|e| e.to_string());
    match (source, r.event_type.as_str()) {
        (SOURCE_AUTHZ, "authz.type.registered") => {
            Ok(Effect::Type(type_info(dec::<TypeRegistered>(r)?)?))
        }
        (SOURCE_AUTHZ, "authz.schema.registered") => Ok(Effect::Roles(dec(r)?)),
        (SOURCE_IDENTITY, "identity.tenant.created") => {
            let p: TenantCreated = dec(r)?;
            if p.tenant_id.into_uuid() != tenant {
                return Err("identity.tenant.created: tenant mismatch".into());
            }
            Ok(Effect::TenantResource(p.tenant_id))
        }
        (SOURCE_IDENTITY, "identity.user.created") => {
            let p: UserCreated = dec(r)?;
            match p.kind.as_str() {
                "member" => Ok(Effect::PersonalSpace(tid()?, p.user_id)),
                "guest" => Ok(Effect::None),
                k => Err(format!("identity.user.created: invalid kind {k}")),
            }
        }
        (SOURCE_IDENTITY, "identity.setup_link.completed") => {
            let p: SetupLinkCompleted = dec(r)?;
            // Only the first-administrator setup grants `admin` (§11.1).
            match p.purpose.as_deref() {
                None | Some("first_admin") => Ok(Effect::TenantAdmin(tid()?, p.user_id)),
                Some(_) => Ok(Effect::None),
            }
        }
        _ => Ok(Effect::None),
    }
}

fn principal(u: Uuid) -> Result<PrincipalId, ResourceError> {
    PrincipalId::from_uuid(u).map_err(|e| ResourceError::platform(CsError::internal(e)))
}

impl ResourcesWorker {
    pub fn new(
        svc: ResourceService,
        exec: Arc<SagaExecutor>,
        identity: DomainPool,
        authz: DomainPool,
    ) -> Self {
        Self {
            svc,
            exec,
            identity,
            authz,
        }
    }

    fn pool(&self, source: &str) -> &DomainPool {
        if source == SOURCE_AUTHZ {
            &self.authz
        } else {
            &self.identity
        }
    }

    // -----------------------------------------------------------------------------------------
    // Effects (idempotent)
    // -----------------------------------------------------------------------------------------

    /// The tenant's `core.tenant` resource (creation saga, fixed idempotency key per tenant).
    pub async fn ensure_tenant_resource(&self, tenant: TenantId) -> Result<(), ResourceError> {
        let actor = principal(tenant.into_uuid())?;
        self.svc
            .create_tenant_resource(&self.exec, tenant, actor, TENANT_RESOURCE_NAME)
            .await
            .map(|_| ())
    }

    /// The member's personal space, owned by the user (idempotent per (tenant, user)).
    pub async fn ensure_personal_space(
        &self,
        tenant: TenantId,
        user: UserId,
    ) -> Result<(), ResourceError> {
        let actor = principal(user.into_uuid())?;
        let key = IdempotencyKey::parse(&format!("personal-space:{user}"))
            .map_err(|e| ResourceError::platform(CsError::internal(e)))?;
        let digest = *blake3::hash(format!("personal-space:{tenant}:{user}").as_bytes()).as_bytes();
        match self
            .svc
            .create_space(
                &self.exec,
                &WriteCtx { tenant, actor },
                SpaceKind::Personal,
                PERSONAL_SPACE_NAME,
                Some(actor),
                &key,
                digest,
                &crate::fence::ResourceFence::system(),
            )
            .await
        {
            Ok(_) => Ok(()),
            // Created through another path already (unique per (tenant, owner)).
            Err(ResourceError::Conflict("the user already has a personal space")) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// `admin user:<id>` on `core.tenant` (creating the tenant resource first if needed).
    pub async fn ensure_tenant_admin(
        &self,
        tenant: TenantId,
        user: UserId,
    ) -> Result<(), ResourceError> {
        self.ensure_tenant_resource(tenant).await?;
        self.svc
            .grant_tenant_admin(tenant, user, principal(user.into_uuid())?)
            .await
            .map(|_| ())
    }

    async fn apply(&self, e: Effect) -> Result<(), ResourceError> {
        match e {
            Effect::TenantResource(t) => self.ensure_tenant_resource(t).await,
            Effect::PersonalSpace(t, u) => self.ensure_personal_space(t, u).await,
            Effect::TenantAdmin(t, u) => self.ensure_tenant_admin(t, u).await,
            Effect::Type(info) => TypeMirror::apply(self.svc.pool(), &info).await,
            Effect::Roles(s) => {
                crate::sharing::RoleMirror::apply(
                    self.svc.pool(),
                    &s.type_name,
                    s.schema_id,
                    s.version,
                    &s.roles,
                )
                .await
            }
            Effect::None => Ok(()),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Positions
    // -----------------------------------------------------------------------------------------

    async fn positions(
        &self,
        source: &'static str,
        tenant: Uuid,
    ) -> Result<HashMap<i32, i64>, ResourceError> {
        let rows: Vec<(i32, i64)> = self
            .svc
            .pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_as(
                        "SELECT partition, applied_position FROM consumer_positions \
                         WHERE source = $1 AND tenant_id = $2 AND partition = ANY($3)",
                    )
                    .bind(source)
                    .bind(tenant)
                    .bind(partitions())
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        Ok(rows.into_iter().collect())
    }

    /// Insert the positions of a bootstrapped source at the snapshot heads (insert-if-absent:
    /// a concurrent worker's identical backfill converges).
    async fn init_positions(
        &self,
        source: &'static str,
        tenant: Uuid,
        heads: HashMap<i32, i64>,
    ) -> Result<(), ResourceError> {
        let heads = Arc::new(heads);
        self.svc
            .pool()
            .transaction(move |tx| {
                let heads = heads.clone();
                Box::pin(async move {
                    for p in partitions() {
                        sqlx::query(
                            "INSERT INTO consumer_positions (source, tenant_id, partition, applied_position, version) \
                             VALUES ($1, $2, $3, $4, 1) ON CONFLICT DO NOTHING",
                        )
                        .bind(source)
                        .bind(tenant)
                        .bind(p)
                        .bind(heads.get(&p).copied().unwrap_or(0))
                        .execute(tx.conn())
                        .await?;
                    }
                    Ok(())
                })
            })
            .await
            .map_err(ResourceError::from_db)
    }

    /// CAS the position from `from` to `to`; `false` when another worker moved it.
    async fn advance(
        &self,
        source: &'static str,
        tenant: Uuid,
        partition: i32,
        from: i64,
        to: i64,
    ) -> Result<bool, ResourceError> {
        let n = self
            .svc
            .pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    let n = sqlx::query(
                        "UPDATE consumer_positions SET applied_position = $5, version = version + 1, updated_at = now() \
                         WHERE source = $1 AND tenant_id = $2 AND partition = $3 AND applied_position = $4",
                    )
                    .bind(source)
                    .bind(tenant)
                    .bind(partition)
                    .bind(from)
                    .bind(to)
                    .execute(tx.conn())
                    .await?
                    .rows_affected();
                    sqlx::query(
                        "DELETE FROM consumer_stalls WHERE source = $1 AND tenant_id = $2 AND partition = $3",
                    )
                    .bind(source)
                    .bind(tenant)
                    .bind(partition)
                    .execute(tx.conn())
                    .await?;
                    Ok(n)
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        Ok(n == 1)
    }

    async fn stall(
        &self,
        source: &'static str,
        tenant: Uuid,
        partition: i32,
        position: i64,
        reason: &str,
    ) -> Result<(), ResourceError> {
        tracing::error!(
            target: "cs_resources::worker",
            alert = "resources_worker_stalled",
            source,
            tenant_id = %tenant,
            partition,
            position,
            reason,
            "resources worker partition stalled; nothing is skipped"
        );
        metrics::counter!("cs_resources_worker_stalls_total", "source" => source).increment(1);
        let reason: String = reason.chars().take(1000).collect();
        self.svc
            .pool()
            .transaction(move |tx| {
                let reason = reason.clone();
                Box::pin(async move {
                    sqlx::query(
                        "INSERT INTO consumer_stalls (source, tenant_id, partition, position, reason) \
                         VALUES ($1, $2, $3, $4, $5) ON CONFLICT (source, tenant_id, partition) \
                         DO UPDATE SET position = EXCLUDED.position, reason = EXCLUDED.reason, updated_at = now()",
                    )
                    .bind(source)
                    .bind(tenant)
                    .bind(partition)
                    .bind(position)
                    .bind(&reason)
                    .execute(tx.conn())
                    .await?;
                    Ok(())
                })
            })
            .await
            .map_err(ResourceError::from_db)
    }

    // -----------------------------------------------------------------------------------------
    // Backfill [R13]
    // -----------------------------------------------------------------------------------------

    /// Bootstrap the type mirror from one authz snapshot (registry rows and outbox heads).
    pub async fn backfill_types(&self) -> Result<(), ResourceError> {
        type Row = (String, bool, Vec<String>, bool, String, i64, Vec<u8>);
        type RoleRow = (String, Uuid, i32, String, Vec<String>);
        let (heads, rows, roles): (HashMap<i32, i64>, Vec<Row>, Vec<RoleRow>) = self
            .authz
            .evaluation_snapshot(|tx| {
                Box::pin(async move {
                    let heads = read_heads(tx, Uuid::nil()).await?;
                    let rows: Vec<Row> = sqlx::query_as(
                        "SELECT t.type_name, t.container, t.accepts, t.trashable, t.content_binding, t.version, s.compiled \
                         FROM resource_types t JOIN schemas s ON s.schema_id = t.schema_id AND s.version = t.schema_version",
                    )
                    .fetch_all(tx.conn())
                    .await?;
                    let roles: Vec<RoleRow> = sqlx::query_as(
                        "SELECT t.type_name, m.schema_id, m.version, m.role, m.relations FROM role_mappings m \
                         JOIN resource_types t ON t.schema_id = m.schema_id AND t.schema_version = m.version",
                    )
                    .fetch_all(tx.conn())
                    .await?;
                    Ok((heads, rows, roles))
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        for (type_name, container, accepts, trashable, binding, version, compiled) in rows {
            let schema: CompiledSchema = cs_crypto::cbor::from_canonical(&compiled, 1 << 16)
                .map_err(|e| ResourceError::platform(CsError::internal(e)))?;
            let info = TypeInfo {
                content_binding: ContentBinding::parse(&binding)
                    .ok_or(ResourceError::Conflict("corrupt registry content binding"))?,
                type_name,
                container,
                accepts,
                trashable,
                source_version: version,
                relations: schema.relations.into_keys().collect(),
            };
            TypeMirror::apply(self.svc.pool(), &info).await?;
        }
        let mut by_type: BTreeMap<(String, Uuid, i32), BTreeMap<String, Vec<String>>> =
            BTreeMap::new();
        for (ty, sid, ver, role, rels) in roles {
            by_type
                .entry((ty, sid, ver))
                .or_default()
                .insert(role, rels);
        }
        for ((ty, sid, ver), m) in by_type {
            crate::sharing::RoleMirror::apply(self.svc.pool(), &ty, sid, ver, &m).await?;
        }
        self.init_positions(SOURCE_AUTHZ, Uuid::nil(), heads).await
    }

    /// Bootstrap one tenant from one identity snapshot: tenant row, member users and completed
    /// first-admin setups, at the outbox heads read in the same snapshot.
    pub async fn backfill_tenant(&self, tenant: TenantId) -> Result<(), ResourceError> {
        let tid = tenant.into_uuid();
        type Snap = (HashMap<i32, i64>, bool, Vec<Uuid>, Vec<Uuid>);
        let (heads, exists, members, admins): Snap = self
            .identity
            .evaluation_snapshot(move |tx| {
                Box::pin(async move {
                    let heads = read_heads(tx, tid).await?;
                    let exists: Option<i32> =
                        sqlx::query_scalar("SELECT 1 FROM tenants WHERE tenant_id = $1")
                            .bind(tid)
                            .fetch_optional(tx.conn())
                            .await?;
                    let members: Vec<Uuid> = sqlx::query_scalar(
                        "SELECT user_id FROM users WHERE tenant_id = $1 AND kind = 'member'",
                    )
                    .bind(tid)
                    .fetch_all(tx.conn())
                    .await?;
                    let admins: Vec<Uuid> = sqlx::query_scalar(
                        "SELECT DISTINCT user_id FROM setup_links WHERE tenant_id = $1 AND state = 'used'",
                    )
                    .bind(tid)
                    .fetch_all(tx.conn())
                    .await?;
                    Ok((heads, exists.is_some(), members, admins))
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        if exists {
            self.ensure_tenant_resource(tenant).await?;
            for u in members {
                let u = UserId::from_uuid(u)
                    .map_err(|e| ResourceError::platform(CsError::internal(e)))?;
                self.ensure_personal_space(tenant, u).await?;
            }
            for u in admins {
                let u = UserId::from_uuid(u)
                    .map_err(|e| ResourceError::platform(CsError::internal(e)))?;
                self.ensure_tenant_admin(tenant, u).await?;
            }
        }
        self.init_positions(SOURCE_IDENTITY, tid, heads).await
    }

    // -----------------------------------------------------------------------------------------
    // Consumption
    // -----------------------------------------------------------------------------------------

    async fn consume(
        &self,
        source: &'static str,
        tenant: Uuid,
        partition: i32,
        rep: &mut WorkerReport,
    ) -> Result<(), ResourceError> {
        let Some(mut applied) = self
            .positions(source, tenant)
            .await?
            .get(&partition)
            .copied()
        else {
            return Ok(());
        };
        loop {
            let recs = match Outbox::read(self.pool(source), tenant, partition, applied, READ_BATCH)
                .await
            {
                Ok(r) => r,
                Err(DbError::OutboxGap {
                    expected, found, ..
                }) => {
                    let reason = format!("outbox gap: expected {expected}, found {found:?}");
                    self.stall(source, tenant, partition, applied, &reason)
                        .await?;
                    rep.stalled
                        .push((source.to_owned(), tenant, partition, reason));
                    return Ok(());
                }
                Err(e) => return Err(ResourceError::from_db(e)),
            };
            if recs.is_empty() {
                return Ok(());
            }
            for r in recs {
                let effect = match classify(source, tenant, &r) {
                    Ok(e) => e,
                    Err(reason) => {
                        self.stall(source, tenant, partition, applied, &reason)
                            .await?;
                        rep.stalled
                            .push((source.to_owned(), tenant, partition, reason));
                        return Ok(());
                    }
                };
                // Transient failures return the error; the next pass retries the same event.
                self.apply(effect).await?;
                if !self
                    .advance(source, tenant, partition, applied, r.sequence)
                    .await?
                {
                    return Ok(());
                }
                applied = r.sequence;
                rep.applied += 1;
            }
        }
    }

    /// One pass: the registry, then every identity tenant (backfill or consume). Safe to run
    /// concurrently on N workers.
    pub async fn run_once(&self) -> Result<WorkerReport, ResourceError> {
        let mut rep = WorkerReport::default();
        // Registry.
        let pos = self.positions(SOURCE_AUTHZ, Uuid::nil()).await?;
        if pos.is_empty() {
            self.backfill_types().await?;
            rep.types_backfilled = true;
        } else {
            let heads = Outbox::heads(&self.authz, Uuid::nil())
                .await
                .map_err(ResourceError::from_db)?;
            for (p, head) in heads {
                if head > pos.get(&p).copied().unwrap_or(0) {
                    self.consume(SOURCE_AUTHZ, Uuid::nil(), p, &mut rep).await?;
                }
            }
        }
        // Identity tenants (discovered from outbox counters, paged).
        let mut after = None;
        let mut tenants: BTreeMap<Uuid, Vec<(i32, i64)>> = BTreeMap::new();
        loop {
            let rows = Outbox::scan_heads(&self.identity, after, SCAN_PAGE)
                .await
                .map_err(ResourceError::from_db)?;
            let n = rows.len();
            for (t, p, h) in &rows {
                if !t.is_nil() {
                    tenants.entry(*t).or_default().push((*p, *h));
                }
            }
            match rows.last() {
                Some((t, p, _)) if i64::try_from(n).unwrap_or(0) == SCAN_PAGE => {
                    after = Some((*t, *p))
                }
                _ => break,
            }
        }
        for (tid, parts) in tenants {
            let pos = self.positions(SOURCE_IDENTITY, tid).await?;
            if pos.is_empty() {
                let tenant = TenantId::from_uuid(tid)
                    .map_err(|e| ResourceError::platform(CsError::internal(e)))?;
                self.backfill_tenant(tenant).await?;
                rep.backfilled.push(tenant);
                continue;
            }
            for (p, head) in parts {
                if head > pos.get(&p).copied().unwrap_or(0) {
                    self.consume(SOURCE_IDENTITY, tid, p, &mut rep).await?;
                }
            }
        }
        Ok(rep)
    }

    /// Run passes every `interval` until `shutdown` turns true. Errors are logged and retried.
    pub async fn run(self, interval: Duration, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        loop {
            match self.run_once().await {
                Ok(r) if r.applied > 0 || !r.backfilled.is_empty() => {
                    tracing::debug!(
                        applied = r.applied,
                        backfilled = r.backfilled.len(),
                        "resources worker pass"
                    );
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "resources worker pass failed; retrying");
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                _ = shutdown.wait_for(|v| *v) => return,
            }
        }
    }
}

fn partitions() -> Vec<i32> {
    (0..i32::try_from(OUTBOX_PARTITIONS).unwrap_or(16)).collect()
}

/// Outbox heads of `tenant` read inside a source-domain snapshot.
async fn read_heads(tx: &mut DomainTx, tenant: Uuid) -> Result<HashMap<i32, i64>, DbError> {
    let rows: Vec<(i32, i64)> = sqlx::query_as(
        "SELECT partition, next_sequence - 1 FROM outbox_counters WHERE tenant_id = $1 AND partition = ANY($2)",
    )
    .bind(tenant)
    .bind(partitions())
    .fetch_all(tx.conn())
    .await?;
    Ok(rows.into_iter().collect())
}

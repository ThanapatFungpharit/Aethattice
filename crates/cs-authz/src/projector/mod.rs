//! Authz projector, rebuild and reconciler (M2 contract §6.1, §6.5, §6.8; spec §6.1–§6.2,
//! App. C rules C1, C2, C9).
//!
//! - **Projection:** for each (tenant, source domain ∈ {resources, identity}, outbox partition)
//!   the projector reads the source outbox strictly after `applied_position` with a plain read
//!   on the source domain's pool ([`cs_db::outbox::Outbox::read`], which detects gaps), then
//!   applies each event in **one authz transaction** that also CASes `applied_position` from p
//!   to p+1 and appends the revocation records the event causes (§6.5). No transaction spans
//!   domains. A gap, an undecodable payload or an unknown event type/version **stalls** the
//!   partition (row in `projector_stalls`, `alert` log, metric); nothing is ever skipped.
//! - **N workers:** every step is a CAS on the partition position; a worker that loses the CAS
//!   stops on that partition. Tenants being rebuilt are skipped (lease in `tenant_epochs`).
//! - **Rebuild** `[R13]` (new tenant, or reconciler divergence): never replays outboxes from 0.
//!   Marks the tenant `rebuilding` (every check returns `projection_rebuilding`), reads each
//!   source domain's outbox heads **and** authoritative rows in one REPEATABLE READ snapshot,
//!   rewrites the tenant's projection in bounded authz batches, sets `source_positions` to the
//!   heads and increments the tenant epoch (with its `epoch` record) in the final transaction.
//! - **Reconciler** (§6.8): samples projected rows against authoritative rows where the
//!   projection is exactly at the source head; a divergence is a security alert and triggers a
//!   rebuild. It never fixes by granting.

pub mod apply;
pub(crate) mod event;

pub use apply::ClosureLimits;
pub use event::SourceDomain;

use crate::feed::{self, Affected, RecordKind, RecordSpec};
use crate::tokens::ArtifactSigner;
use apply::{ApplyCtx, Emit};
use cs_common::error::Error;
use cs_common::id::TenantId;
use cs_db::outbox::{OUTBOX_PARTITIONS, Outbox, OutboxRecord};
use cs_db::{DbError, DomainPool, DomainTx};
use event::Classified;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use uuid::Uuid;

/// Cluster IDs of the source domains (vector components, §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceClusters {
    pub resources: Uuid,
    pub identity: Uuid,
}

impl SourceClusters {
    pub fn of(&self, d: SourceDomain) -> Uuid {
        match d {
            SourceDomain::Resources => self.resources,
            SourceDomain::Identity => self.identity,
        }
    }
}

/// Projector settings.
#[derive(Debug, Clone, Copy)]
pub struct ProjectorConfig {
    /// Events read per outbox read.
    pub read_batch: i64,
    /// Rows per authz transaction during a rebuild.
    pub rebuild_batch: usize,
    /// Rebuild lease; an expired lease lets another worker restart the rebuild.
    pub rebuild_lease: Duration,
    pub limits: ClosureLimits,
    /// Rows sampled per tenant and pass by the reconciler.
    pub reconcile_sample: i64,
}

impl Default for ProjectorConfig {
    fn default() -> Self {
        Self {
            read_batch: 100,
            rebuild_batch: 500,
            rebuild_lease: Duration::from_secs(60),
            limits: ClosureLimits::default(),
            reconcile_sample: 16,
        }
    }
}

/// Result of projecting one partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartitionOutcome {
    /// Applied this many events and reached the head read.
    Advanced(u64),
    /// Stalled at this position (gap or undecodable/unknown event).
    Stalled { position: i64, reason: String },
    /// Another worker moved the position, or the tenant is rebuilding.
    Yielded,
}

/// Summary of one projector pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PassReport {
    pub applied: u64,
    pub stalled: Vec<(TenantId, SourceDomain, i32, String)>,
    pub rebuilt: Vec<TenantId>,
}

/// Test hooks for crash injection.
#[derive(Debug, Default)]
pub struct Hooks {
    /// Fail the authz transaction after applying an event, before commit ("crash between
    /// source read and authz commit").
    pub fail_before_commit: AtomicBool,
    /// Stop a rebuild after its batches, before the final transaction.
    pub fail_rebuild_before_final: AtomicBool,
    /// Pause the projector entirely (passes do nothing).
    pub paused: AtomicBool,
}

/// The projector.
#[derive(Clone)]
pub struct Projector {
    authz: DomainPool,
    resources: DomainPool,
    identity: DomainPool,
    clusters: SourceClusters,
    signer: ArtifactSigner,
    cfg: ProjectorConfig,
    worker_id: Uuid,
    hooks: Arc<Hooks>,
}

impl std::fmt::Debug for Projector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Projector")
            .field("worker_id", &self.worker_id)
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

const INJECTED: &str = "injected failure before commit";

impl Projector {
    pub fn new(
        authz: DomainPool,
        resources: DomainPool,
        identity: DomainPool,
        clusters: SourceClusters,
        signer: ArtifactSigner,
        cfg: ProjectorConfig,
    ) -> Result<Self, Error> {
        Ok(Self {
            authz,
            resources,
            identity,
            clusters,
            signer,
            cfg,
            worker_id: cs_common::id::new_v7().map_err(Error::internal)?,
            hooks: Arc::new(Hooks::default()),
        })
    }

    pub fn hooks(&self) -> &Arc<Hooks> {
        &self.hooks
    }

    fn source(&self, d: SourceDomain) -> &DomainPool {
        match d {
            SourceDomain::Resources => &self.resources,
            SourceDomain::Identity => &self.identity,
        }
    }

    /// Discover every (tenant, domain, partition, head) with events (paged plain reads).
    async fn discover(&self) -> Result<BTreeMap<Uuid, Vec<(SourceDomain, i32, i64)>>, Error> {
        let mut out: BTreeMap<Uuid, Vec<(SourceDomain, i32, i64)>> = BTreeMap::new();
        for d in [SourceDomain::Resources, SourceDomain::Identity] {
            let mut after = None;
            loop {
                let rows = Outbox::scan_heads(self.source(d), after, 1000)
                    .await
                    .map_err(Error::from)?;
                let n = rows.len();
                for (t, p, h) in &rows {
                    if !t.is_nil() {
                        out.entry(*t).or_default().push((d, *p, *h));
                    }
                }
                match rows.last() {
                    Some((t, p, _)) if n == 1000 => after = Some((*t, *p)),
                    _ => break,
                }
            }
        }
        Ok(out)
    }

    /// One pass over every tenant: rebuild new tenants, project every partition behind its
    /// head. Safe to run concurrently on N workers.
    pub async fn run_once(&self) -> Result<PassReport, Error> {
        let mut rep = PassReport::default();
        if self.hooks.paused.load(Ordering::SeqCst) {
            return Ok(rep);
        }
        let tenants = self.discover().await?;
        for (tid, parts) in tenants {
            let tenant = TenantId::from_uuid(tid).map_err(Error::internal)?;
            match self.tenant_state(tid).await? {
                TenantState::Missing | TenantState::RebuildExpired => {
                    if self.rebuild_tenant(tenant).await? {
                        rep.rebuilt.push(tenant);
                    }
                    continue;
                }
                TenantState::Rebuilding => continue,
                TenantState::Active(positions) => {
                    for (d, p, head) in parts {
                        let applied = positions.get(&(d, p)).copied().unwrap_or(0);
                        if head <= applied {
                            continue;
                        }
                        match self.project_partition(tenant, d, p).await? {
                            PartitionOutcome::Advanced(n) => rep.applied += n,
                            PartitionOutcome::Stalled { reason, .. } => {
                                rep.stalled.push((tenant, d, p, reason))
                            }
                            PartitionOutcome::Yielded => {}
                        }
                    }
                }
            }
        }
        Ok(rep)
    }

    async fn tenant_state(&self, tid: Uuid) -> Result<TenantState, Error> {
        self.authz
            .transaction(move |tx| {
                Box::pin(async move {
                    let te: Option<(String, bool)> = sqlx::query_as(
                        "SELECT state, COALESCE(rebuild_lease_until < now(), true) FROM tenant_epochs WHERE tenant_id = $1",
                    )
                    .bind(tid)
                    .fetch_optional(tx.conn())
                    .await?;
                    let Some((state, expired)) = te else {
                        return Ok(TenantState::Missing);
                    };
                    if state == "rebuilding" {
                        return Ok(if expired {
                            TenantState::RebuildExpired
                        } else {
                            TenantState::Rebuilding
                        });
                    }
                    let rows: Vec<(String, i32, i64)> = sqlx::query_as(
                        "SELECT source_domain, partition, applied_position FROM source_positions \
                         WHERE tenant_id = $1 AND source_domain IN ('resources', 'identity') AND partition = ANY($2)",
                    )
                    .bind(tid)
                    .bind(partitions())
                    .fetch_all(tx.conn())
                    .await?;
                    let mut m = HashMap::new();
                    for (d, p, a) in rows {
                        let d = if d == "resources" {
                            SourceDomain::Resources
                        } else {
                            SourceDomain::Identity
                        };
                        m.insert((d, p), a);
                    }
                    Ok(TenantState::Active(m))
                })
            })
            .await
            .map_err(Error::from)
    }

    async fn applied(
        &self,
        tenant: Uuid,
        d: SourceDomain,
        p: i32,
    ) -> Result<Option<(i64, Uuid)>, Error> {
        self.authz
            .transaction(move |tx| {
                Box::pin(async move {
                    let v: Option<(i64, Uuid)> = sqlx::query_as(
                        "SELECT applied_position, cluster_id FROM source_positions WHERE tenant_id = $1 AND source_domain = $2 AND partition = $3",
                    )
                    .bind(tenant)
                    .bind(d.as_str())
                    .bind(p)
                    .fetch_optional(tx.conn())
                    .await?;
                    Ok(v)
                })
            })
            .await
            .map_err(Error::from)
    }

    async fn record_stall(
        &self,
        tenant: TenantId,
        d: SourceDomain,
        p: i32,
        position: i64,
        reason: &str,
    ) -> Result<(), Error> {
        tracing::error!(
            target: "cs_authz::projector",
            alert = "projector_stalled",
            tenant_id = %tenant,
            source_domain = d.as_str(),
            partition = p,
            position,
            reason,
            "authz projector partition stalled; the watermark does not advance"
        );
        metrics::counter!("cs_authz_projector_stalls_total", "domain" => d.as_str()).increment(1);
        let tid = *tenant.as_uuid();
        let reason: String = reason.chars().take(1000).collect();
        self.authz
            .transaction(move |tx| {
                let reason = reason.clone();
                Box::pin(async move {
                    sqlx::query(
                        "INSERT INTO projector_stalls (tenant_id, source_domain, partition, position, reason) \
                         VALUES ($1, $2, $3, $4, $5) ON CONFLICT (tenant_id, source_domain, partition) \
                         DO UPDATE SET position = EXCLUDED.position, reason = EXCLUDED.reason, updated_at = now()",
                    )
                    .bind(tid)
                    .bind(d.as_str())
                    .bind(p)
                    .bind(position)
                    .bind(&reason)
                    .execute(tx.conn())
                    .await?;
                    Ok(())
                })
            })
            .await
            .map_err(Error::from)
    }

    /// Project one partition up to the head observed by the outbox read.
    pub async fn project_partition(
        &self,
        tenant: TenantId,
        d: SourceDomain,
        p: i32,
    ) -> Result<PartitionOutcome, Error> {
        let tid = *tenant.as_uuid();
        let Some((mut applied, cluster)) = self.applied(tid, d, p).await? else {
            return Ok(PartitionOutcome::Yielded);
        };
        // A changed source cluster is a projection gap: positions of two clusters are never
        // merged (M2 contract rev 10). Stall and alert; a rebuild re-keys the partition.
        if cluster != self.clusters.of(d) {
            let reason = format!(
                "source cluster_id changed: projected {cluster}, configured {}",
                self.clusters.of(d)
            );
            self.record_stall(tenant, d, p, applied, &reason).await?;
            return Ok(PartitionOutcome::Stalled {
                position: applied,
                reason,
            });
        }
        let mut n = 0u64;
        loop {
            let recs =
                match Outbox::read(self.source(d), tid, p, applied, self.cfg.read_batch).await {
                    Ok(r) => r,
                    Err(DbError::OutboxGap {
                        expected, found, ..
                    }) => {
                        let reason = format!("outbox gap: expected {expected}, found {found:?}");
                        self.record_stall(tenant, d, p, applied, &reason).await?;
                        return Ok(PartitionOutcome::Stalled {
                            position: applied,
                            reason,
                        });
                    }
                    Err(e) => return Err(Error::from(e)),
                };
            if recs.is_empty() {
                return Ok(PartitionOutcome::Advanced(n));
            }
            for r in recs {
                let ev = match event::classify(d, &r) {
                    Classified::Apply(e) => e,
                    Classified::Stall(reason) => {
                        self.record_stall(tenant, d, p, applied, &reason).await?;
                        return Ok(PartitionOutcome::Stalled {
                            position: applied,
                            reason,
                        });
                    }
                };
                // Plain read of the source commit time, outside the authz transaction.
                let committed_us = if event::is_revocation_source(&ev) {
                    Outbox::created_at_us(self.source(d), tid, p, r.sequence)
                        .await
                        .map_err(Error::from)?
                } else {
                    None
                };
                match self.apply_one(tenant, d, &r, ev, committed_us).await {
                    Ok(true) => {
                        applied = r.sequence;
                        n += 1;
                        metrics::gauge!(
                            "cs_authz_projector_applied_position",
                            "domain" => d.as_str(),
                            "partition" => p.to_string()
                        )
                        .set(applied as f64);
                    }
                    Ok(false) => return Ok(PartitionOutcome::Yielded),
                    Err(e) if e.cause().is_some_and(|c| c.to_string().contains(INJECTED)) => {
                        return Err(e);
                    }
                    Err(e) => {
                        // A constraint or data error while applying: never skip, stall.
                        let reason = format!("apply failed: {e}");
                        self.record_stall(tenant, d, p, applied, &reason).await?;
                        return Ok(PartitionOutcome::Stalled {
                            position: applied,
                            reason,
                        });
                    }
                }
            }
        }
    }

    /// Apply one event in one authz transaction. `Ok(false)`: the CAS lost (another worker
    /// applied it) or the tenant is rebuilding.
    async fn apply_one(
        &self,
        tenant: TenantId,
        d: SourceDomain,
        r: &OutboxRecord,
        ev: event::Event,
        committed_us: Option<i64>,
    ) -> Result<bool, Error> {
        let tid = *tenant.as_uuid();
        let cluster = self.clusters.of(d);
        let ctx = ApplyCtx {
            tenant: tid,
            partition: r.partition,
            position: r.sequence,
            template: RecordSpec {
                kind: RecordKind::Resource,
                affected: Affected::tenant(tid),
                new_generation_or_version: None,
                event_id: Some(r.event_id),
                source: Some((
                    self.clusters.of(d),
                    d.as_str().to_owned(),
                    u32::try_from(r.partition).unwrap_or(0),
                    u64::try_from(r.sequence).unwrap_or(0),
                )),
                source_created_at_us: committed_us,
            },
            limits: self.cfg.limits,
        };
        let signer = self.signer.clone();
        let hooks = self.hooks.clone();
        let ev = Arc::new(ev);
        let prev = r.sequence - 1;
        let partition = r.partition;
        let res = self
            .authz
            .transaction(move |tx| {
                let ctx = ctx.clone();
                let signer = signer.clone();
                let hooks = hooks.clone();
                let ev = ev.clone();
                Box::pin(async move {
                    // Serialize with a rebuild of this tenant.
                    let st: Option<String> = sqlx::query_scalar(
                        "SELECT state FROM tenant_epochs WHERE tenant_id = $1 FOR SHARE",
                    )
                    .bind(tid)
                    .fetch_optional(tx.conn())
                    .await?;
                    if st.as_deref() != Some("active") {
                        return Ok(false);
                    }
                    let n = sqlx::query(
                        "UPDATE source_positions SET applied_position = $5, updated_at = now() \
                         WHERE tenant_id = $1 AND source_domain = $2 AND partition = $3 AND applied_position = $4 \
                           AND cluster_id = $6",
                    )
                    .bind(tid)
                    .bind(d.as_str())
                    .bind(partition)
                    .bind(prev)
                    .bind(prev + 1)
                    .bind(cluster)
                    .execute(tx.conn())
                    .await?
                    .rows_affected();
                    if n != 1 {
                        return Ok(false);
                    }
                    let emits = apply::apply(tx, &ctx, &ev).await?;
                    for e in emits {
                        match e {
                            Emit::Record(s) => {
                                feed::append(tx, &signer, tenant, &s).await?;
                            }
                            Emit::EpochBump(s) => {
                                feed::bump_tenant_epoch(tx, &signer, tenant, Some(s)).await?;
                            }
                        }
                    }
                    sqlx::query(
                        "DELETE FROM projector_stalls WHERE tenant_id = $1 AND source_domain = $2 AND partition = $3",
                    )
                    .bind(tid)
                    .bind(d.as_str())
                    .bind(partition)
                    .execute(tx.conn())
                    .await?;
                    if hooks.fail_before_commit.load(Ordering::SeqCst) {
                        return Err(DbError::app(Error::internal(DbError::Invalid(
                            INJECTED.into(),
                        ))));
                    }
                    Ok(true)
                })
            })
            .await;
        res.map_err(Error::from)
    }

    // -----------------------------------------------------------------------------------------
    // Rebuild [R13]
    // -----------------------------------------------------------------------------------------

    /// Take the rebuild lease (marks the tenant `rebuilding`). `false` if another worker holds
    /// a live lease.
    async fn take_lease(&self, tid: Uuid) -> Result<bool, Error> {
        let me = self.worker_id;
        let lease_ms = i64::try_from(self.cfg.rebuild_lease.as_millis()).unwrap_or(60_000);
        let signer = self.signer.clone();
        self.authz
            .transaction(move |tx| {
                let signer = signer.clone();
                Box::pin(async move {
                    let n = sqlx::query(
                        "INSERT INTO tenant_epochs (tenant_id, epoch, state, version, rebuild_owner, rebuild_lease_until) \
                         VALUES ($1, 0, 'rebuilding', 1, $2, now() + ($3::bigint * interval '1 millisecond')) \
                         ON CONFLICT (tenant_id) DO UPDATE SET state = 'rebuilding', rebuild_owner = $2, \
                           rebuild_lease_until = EXCLUDED.rebuild_lease_until, version = tenant_epochs.version + 1, updated_at = now() \
                         WHERE tenant_epochs.state = 'active' OR tenant_epochs.rebuild_owner = $2 \
                            OR tenant_epochs.rebuild_lease_until IS NULL OR tenant_epochs.rebuild_lease_until < now()",
                    )
                    .bind(tid)
                    .bind(me)
                    .bind(lease_ms)
                    .execute(tx.conn())
                    .await?
                    .rows_affected();
                    if n == 1 {
                        // Cached decisions of the tenant become unusable on every node.
                        let tenant =
                            TenantId::from_uuid(tid).map_err(|e| DbError::Invalid(e.to_string()))?;
                        feed::append(
                            tx,
                            &signer,
                            tenant,
                            &RecordSpec {
                                kind: RecordKind::Rebuild,
                                affected: Affected::tenant(tid),
                                new_generation_or_version: None,
                                event_id: None,
                                source: None,
                                source_created_at_us: None,
                            },
                        )
                        .await?;
                    }
                    Ok(n == 1)
                })
            })
            .await
            .map_err(Error::from)
    }

    /// Mark a tenant for rebuild (fail closed immediately) and rebuild it.
    pub async fn rebuild_tenant(&self, tenant: TenantId) -> Result<bool, Error> {
        let tid = *tenant.as_uuid();
        if !self.take_lease(tid).await? {
            return Ok(false);
        }
        tracing::info!(target: "cs_authz::projector", tenant_id = %tenant, "tenant projection rebuild started");
        let res_snap = self.resources_snapshot(tid).await?;
        let id_snap = self.identity_snapshot(tid).await?;
        let me = self.worker_id;
        // Clear the old projection rows of the tenant.
        self.lease_tx(tid, me, |tx, tid| {
            Box::pin(async move {
                for q in [
                    "DELETE FROM proj_resources WHERE tenant_id = $1",
                    "DELETE FROM proj_tuples WHERE tenant_id = $1",
                    "DELETE FROM proj_subject_index WHERE tenant_id = $1",
                    "DELETE FROM proj_group_edges WHERE tenant_id = $1",
                    "DELETE FROM proj_group_closure WHERE tenant_id = $1",
                    "DELETE FROM proj_principals WHERE tenant_id = $1",
                    "DELETE FROM proj_link_shares WHERE tenant_id = $1",
                ] {
                    sqlx::query(q).bind(tid).execute(tx.conn()).await?;
                }
                Ok(())
            })
        })
        .await?;
        let b = self.cfg.rebuild_batch.max(1);
        let res_heads = res_snap.heads.clone();
        for chunk in res_snap.resources.chunks(b) {
            let rows = chunk.to_vec();
            let heads = res_heads.clone();
            self.lease_tx(tid, me, move |tx, tid| {
                let rows = rows.clone();
                let heads = heads.clone();
                Box::pin(async move {
                    for r in &rows {
                        let p = Outbox::partition_for(&r.resource_id);
                        let pos = heads.get(&p).copied().unwrap_or(0);
                        apply::upsert_resource(tx, tid, r.resource_id, &r.summary, p, pos).await?;
                    }
                    Ok(())
                })
            })
            .await?;
        }
        for chunk in res_snap.tuples.chunks(b) {
            let rows = chunk.to_vec();
            self.lease_tx(tid, me, move |tx, tid| {
                let rows = rows.clone();
                Box::pin(async move {
                    for (res, t) in &rows {
                        apply::upsert_tuple(tx, tid, *res, t).await?;
                    }
                    Ok(())
                })
            })
            .await?;
        }
        for chunk in res_snap.links.chunks(b) {
            let rows = chunk.to_vec();
            self.lease_tx(tid, me, move |tx, tid| {
                let rows = rows.clone();
                Box::pin(async move {
                    for l in &rows {
                        sqlx::query(
                            "INSERT INTO proj_link_shares (tenant_id, link_share_id, resource_id, audience, state, expires_at, version) \
                             VALUES ($1, $2, $3, $4, $5, CASE WHEN $6::bigint IS NULL THEN NULL ELSE to_timestamp($6::bigint / 1000000.0) END, $7) \
                             ON CONFLICT (tenant_id, link_share_id) DO UPDATE SET resource_id = EXCLUDED.resource_id, \
                               audience = EXCLUDED.audience, state = EXCLUDED.state, expires_at = EXCLUDED.expires_at, version = EXCLUDED.version",
                        )
                        .bind(tid)
                        .bind(l.0)
                        .bind(l.1)
                        .bind(&l.2)
                        .bind(&l.3)
                        .bind(l.4)
                        .bind(l.5)
                        .execute(tx.conn())
                        .await?;
                    }
                    Ok(())
                })
            })
            .await?;
        }
        for chunk in id_snap.users.chunks(b) {
            let rows = chunk.to_vec();
            self.lease_tx(tid, me, move |tx, tid| {
                let rows = rows.clone();
                Box::pin(async move {
                    for (u, status, kind) in &rows {
                        sqlx::query(
                            "INSERT INTO proj_principals (tenant_id, principal_id, status, kind, membership_version, version) \
                             VALUES ($1, $2, $3, $4, 0, 1) ON CONFLICT (tenant_id, principal_id) \
                             DO UPDATE SET status = EXCLUDED.status, kind = EXCLUDED.kind",
                        )
                        .bind(tid)
                        .bind(u)
                        .bind(status)
                        .bind(kind)
                        .execute(tx.conn())
                        .await?;
                    }
                    Ok(())
                })
            })
            .await?;
        }
        for chunk in id_snap.edges.chunks(b) {
            let rows = chunk.to_vec();
            self.lease_tx(tid, me, move |tx, tid| {
                let rows = rows.clone();
                Box::pin(async move {
                    for (g, k, m) in &rows {
                        sqlx::query(
                            "INSERT INTO proj_group_edges (tenant_id, group_id, member_kind, member_id) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
                        )
                        .bind(tid)
                        .bind(g)
                        .bind(k)
                        .bind(m)
                        .execute(tx.conn())
                        .await?;
                    }
                    Ok(())
                })
            })
            .await?;
        }
        // Closures, computed from the projected edges in bounded batches of users.
        let users: Vec<Uuid> = id_snap.users.iter().map(|u| u.0).collect();
        let limits = self.cfg.limits;
        for chunk in users.chunks(b) {
            let rows = chunk.to_vec();
            self.lease_tx(tid, me, move |tx, tid| {
                let rows = rows.clone();
                Box::pin(async move {
                    for u in &rows {
                        let (g, over) = apply::groups_above(tx, tid, *u, limits).await?;
                        apply::store_closure(tx, tid, *u, &g, over).await?;
                    }
                    Ok(())
                })
            })
            .await?;
        }
        if self.hooks.fail_rebuild_before_final.load(Ordering::SeqCst) {
            return Err(Error::internal(DbError::Invalid(
                "injected failure before the final rebuild transaction".into(),
            )));
        }
        // Final transaction: positions = snapshot heads, epoch++ (with its record), active.
        let clusters = self.clusters;
        let signer = self.signer.clone();
        let rh = res_snap.heads.clone();
        let ih = id_snap.heads.clone();
        let policy = id_snap.policy.clone();
        self.lease_tx(tid, me, move |tx, tid| {
            let signer = signer.clone();
            let rh = rh.clone();
            let ih = ih.clone();
            let policy = policy.clone();
            Box::pin(async move {
                // Rev 10 (5): the projected tenant policy as of the identity snapshot.
                if let Some((link, members)) = &policy {
                    sqlx::query(
                        "INSERT INTO proj_tenant_policies (tenant_id, link_sharing, members_create_shared_spaces, version) \
                         VALUES ($1, $2, $3, 1) ON CONFLICT (tenant_id) DO UPDATE SET link_sharing = EXCLUDED.link_sharing, \
                           members_create_shared_spaces = EXCLUDED.members_create_shared_spaces, \
                           version = proj_tenant_policies.version + 1, updated_at = now()",
                    )
                    .bind(tid)
                    .bind(link)
                    .bind(*members)
                    .execute(tx.conn())
                    .await?;
                }
                for (d, heads) in [
                    (SourceDomain::Resources, &rh),
                    (SourceDomain::Identity, &ih),
                ] {
                    for p in partitions() {
                        let h = heads.get(&p).copied().unwrap_or(0);
                        sqlx::query(
                            "INSERT INTO source_positions (tenant_id, source_domain, partition, applied_position, cluster_id) \
                             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (tenant_id, source_domain, partition) \
                             DO UPDATE SET applied_position = EXCLUDED.applied_position, cluster_id = EXCLUDED.cluster_id, updated_at = now()",
                        )
                        .bind(tid)
                        .bind(d.as_str())
                        .bind(p)
                        .bind(h)
                        .bind(clusters.of(d))
                        .execute(tx.conn())
                        .await?;
                    }
                }
                sqlx::query("DELETE FROM projector_stalls WHERE tenant_id = $1")
                    .bind(tid)
                    .execute(tx.conn())
                    .await?;
                let tenant = TenantId::from_uuid(tid).map_err(|e| DbError::Invalid(e.to_string()))?;
                feed::bump_tenant_epoch(tx, &signer, tenant, None).await?;
                sqlx::query(
                    "UPDATE tenant_epochs SET state = 'active', rebuild_owner = NULL, rebuild_lease_until = NULL, \
                       version = version + 1, updated_at = now() WHERE tenant_id = $1",
                )
                .bind(tid)
                .execute(tx.conn())
                .await?;
                Ok(())
            })
        })
        .await?;
        tracing::info!(target: "cs_authz::projector", tenant_id = %tenant, "tenant projection rebuild completed");
        metrics::counter!("cs_authz_projection_rebuilds_total").increment(1);
        Ok(true)
    }

    /// Run `f` in an authz transaction that first verifies (and extends) this worker's lease.
    async fn lease_tx<F>(&self, tid: Uuid, me: Uuid, f: F) -> Result<(), Error>
    where
        F: for<'c> Fn(&'c mut DomainTx, Uuid) -> cs_db::TxFuture<'c, ()> + Send + Sync + 'static,
    {
        let lease_ms = i64::try_from(self.cfg.rebuild_lease.as_millis()).unwrap_or(60_000);
        let f = Arc::new(f);
        self.authz
            .transaction(move |tx| {
                let f = f.clone();
                Box::pin(async move {
                    let n = sqlx::query(
                        "UPDATE tenant_epochs SET rebuild_lease_until = now() + ($3::bigint * interval '1 millisecond') \
                         WHERE tenant_id = $1 AND state = 'rebuilding' AND rebuild_owner = $2",
                    )
                    .bind(tid)
                    .bind(me)
                    .bind(lease_ms)
                    .execute(tx.conn())
                    .await?
                    .rows_affected();
                    if n != 1 {
                        return Err(DbError::app(
                            Error::new(cs_common::error::ErrorCode::Conflict)
                                .with_detail("rebuild lease lost"),
                        ));
                    }
                    f(tx, tid).await
                })
            })
            .await
            .map_err(Error::from)
    }

    async fn resources_snapshot(&self, tid: Uuid) -> Result<ResourcesSnapshot, Error> {
        self.resources
            .evaluation_snapshot(move |tx| {
                Box::pin(async move {
                    let heads = read_heads(tx, tid).await?;
                    let rows: Vec<ResourceRowRaw> =
                        sqlx::query_as(
                            "SELECT resource_id, type_name, parent_id, space_id, inherit, acl_version, generation, state \
                             FROM resources WHERE tenant_id = $1",
                        )
                        .bind(tid)
                        .fetch_all(tx.conn())
                        .await?;
                    let resources = rows
                        .into_iter()
                        .map(|(id, ty, parent, space, inherit, acl, generation, state)| ResRow {
                            resource_id: id,
                            summary: event::Summary {
                                type_name: ty,
                                space_id: space,
                                parent_id: parent,
                                state,
                                acl_version: acl,
                                generation,
                                inherit,
                            },
                        })
                        .collect();
                    let trows: Vec<TupleRowRaw> =
                        sqlx::query_as(
                            "SELECT resource_id, relation, subject_kind, subject_id, subject_relation, share_id, \
                               CASE WHEN expires_at IS NULL THEN NULL ELSE floor(extract(epoch FROM expires_at) * 1000000)::bigint END \
                             FROM relation_tuples WHERE tenant_id = $1",
                        )
                        .bind(tid)
                        .fetch_all(tx.conn())
                        .await?;
                    let tuples = trows
                        .into_iter()
                        .map(|(r, rel, k, s, sr, share, exp)| {
                            (
                                r,
                                event::Tuple {
                                    relation: rel,
                                    subject: event::Subject {
                                        kind: k,
                                        id: s,
                                        relation: sr,
                                    },
                                    share_id: share,
                                    expires_at_us: exp,
                                },
                            )
                        })
                        .collect();
                    let links: Vec<LinkRow> = sqlx::query_as(
                        "SELECT link_share_id, resource_id, audience, state, \
                           CASE WHEN expires_at IS NULL THEN NULL ELSE floor(extract(epoch FROM expires_at) * 1000000)::bigint END, version \
                         FROM link_shares WHERE tenant_id = $1",
                    )
                    .bind(tid)
                    .fetch_all(tx.conn())
                    .await?;
                    Ok(ResourcesSnapshot {
                        heads,
                        resources,
                        tuples,
                        links,
                    })
                })
            })
            .await
            .map_err(Error::from)
    }

    async fn identity_snapshot(&self, tid: Uuid) -> Result<IdentitySnapshot, Error> {
        self.identity
            .evaluation_snapshot(move |tx| {
                Box::pin(async move {
                    let heads = read_heads(tx, tid).await?;
                    let users: Vec<(Uuid, String, String)> = sqlx::query_as(
                        "SELECT user_id, status, kind FROM users WHERE tenant_id = $1",
                    )
                    .bind(tid)
                    .fetch_all(tx.conn())
                    .await?;
                    let edges: Vec<(Uuid, String, Uuid)> = sqlx::query_as(
                        "SELECT group_id, member_kind, member_id FROM group_members WHERE tenant_id = $1",
                    )
                    .bind(tid)
                    .fetch_all(tx.conn())
                    .await?;
                    // Rev 10 (5): the tenant policy is re-read from the same snapshot.
                    let doc: Option<Vec<u8>> =
                        sqlx::query_scalar("SELECT policy FROM tenants WHERE tenant_id = $1")
                            .bind(tid)
                            .fetch_optional(tx.conn())
                            .await?;
                    let policy = doc.as_deref().map(policy_values).transpose()?;
                    Ok(IdentitySnapshot {
                        heads,
                        users,
                        edges,
                        policy,
                    })
                })
            })
            .await
            .map_err(Error::from)
    }

    // -----------------------------------------------------------------------------------------
    // Reconciler (§6.8)
    // -----------------------------------------------------------------------------------------

    /// Sample the tenant's projection against authoritative rows. Returns the divergences
    /// found (each is a security alert); any divergence triggers a rebuild of the tenant.
    pub async fn reconcile_tenant(&self, tenant: TenantId) -> Result<Vec<String>, Error> {
        let tid = *tenant.as_uuid();
        let n = self.cfg.reconcile_sample;
        // Projection side (one snapshot): positions, sampled resources with their tuples,
        // sampled principals.
        let proj = self
            .authz
            .evaluation_snapshot(move |tx| {
                Box::pin(async move {
                    let pos: Vec<(String, i32, i64)> = sqlx::query_as(
                        "SELECT source_domain, partition, applied_position FROM source_positions \
                         WHERE tenant_id = $1 AND source_domain IN ('resources', 'identity') AND partition = ANY($2)",
                    )
                    .bind(tid)
                    .bind(partitions())
                    .fetch_all(tx.conn())
                    .await?;
                    let res: Vec<Uuid> = sqlx::query_scalar(
                        "SELECT resource_id FROM proj_resources WHERE tenant_id = $1 ORDER BY random() LIMIT $2",
                    )
                    .bind(tid)
                    .bind(n)
                    .fetch_all(tx.conn())
                    .await?;
                    let users: Vec<Uuid> = sqlx::query_scalar(
                        "SELECT principal_id FROM proj_principals WHERE tenant_id = $1 ORDER BY random() LIMIT $2",
                    )
                    .bind(tid)
                    .bind(n)
                    .fetch_all(tx.conn())
                    .await?;
                    Ok((pos, res, users))
                })
            })
            .await
            .map_err(Error::from)?;
        let (pos, mut res_ids, mut user_ids) = proj;
        // Also sample from the authoritative side (rows missing from the projection).
        let auth_res: Vec<Uuid> = self
            .resources
            .evaluation_snapshot(move |tx| {
                Box::pin(async move {
                    let v: Vec<Uuid> = sqlx::query_scalar(
                        "SELECT resource_id FROM resources WHERE tenant_id = $1 ORDER BY random() LIMIT $2",
                    )
                    .bind(tid)
                    .bind(n)
                    .fetch_all(tx.conn())
                    .await?;
                    Ok(v)
                })
            })
            .await
            .map_err(Error::from)?;
        res_ids.extend(auth_res);
        let auth_users: Vec<Uuid> = self
            .identity
            .evaluation_snapshot(move |tx| {
                Box::pin(async move {
                    let v: Vec<Uuid> = sqlx::query_scalar(
                        "SELECT user_id FROM users WHERE tenant_id = $1 ORDER BY random() LIMIT $2",
                    )
                    .bind(tid)
                    .bind(n)
                    .fetch_all(tx.conn())
                    .await?;
                    Ok(v)
                })
            })
            .await
            .map_err(Error::from)?;
        user_ids.extend(auth_users);
        res_ids.sort();
        res_ids.dedup();
        user_ids.sort();
        user_ids.dedup();
        let applied: HashMap<(String, i32), i64> =
            pos.into_iter().map(|(d, p, a)| ((d, p), a)).collect();
        let mut divergences = Vec::new();
        // Resources: compare where the partition's projection equals the source head read in
        // the same snapshot as the authoritative rows (the "recorded position").
        let ids = res_ids.clone();
        let auth = self
            .resources
            .evaluation_snapshot(move |tx| {
                let ids = ids.clone();
                Box::pin(async move {
                    let heads = read_heads(tx, tid).await?;
                    let mut out = Vec::new();
                    for id in ids {
                        let row: Option<(String, Option<Uuid>, bool, i64, i64, String)> = sqlx::query_as(
                            "SELECT type_name, parent_id, inherit, acl_version, generation, state FROM resources \
                             WHERE tenant_id = $1 AND resource_id = $2",
                        )
                        .bind(tid)
                        .bind(id)
                        .fetch_optional(tx.conn())
                        .await?;
                        let tuples: BTreeSet<(String, String, Uuid, String)> = sqlx::query_as(
                            "SELECT relation, subject_kind, subject_id, subject_relation FROM relation_tuples \
                             WHERE tenant_id = $1 AND resource_id = $2",
                        )
                        .bind(tid)
                        .bind(id)
                        .fetch_all(tx.conn())
                        .await?
                        .into_iter()
                        .collect();
                        out.push((id, row, tuples));
                    }
                    Ok((heads, out))
                })
            })
            .await
            .map_err(Error::from)?;
        let (rheads, auth_rows) = auth;
        let ids = res_ids.clone();
        let proj_rows = self
            .authz
            .evaluation_snapshot(move |tx| {
                let ids = ids.clone();
                Box::pin(async move {
                    let mut out = HashMap::new();
                    for id in ids {
                        let row: Option<(String, Option<Uuid>, bool, i64, i64, String)> = sqlx::query_as(
                            "SELECT type_name, parent_id, inherit, acl_version, generation, state FROM proj_resources \
                             WHERE tenant_id = $1 AND resource_id = $2",
                        )
                        .bind(tid)
                        .bind(id)
                        .fetch_optional(tx.conn())
                        .await?;
                        let tuples: BTreeSet<(String, String, Uuid, String)> = sqlx::query_as(
                            "SELECT relation, subject_kind, subject_id, subject_relation FROM proj_tuples \
                             WHERE tenant_id = $1 AND resource_id = $2",
                        )
                        .bind(tid)
                        .bind(id)
                        .fetch_all(tx.conn())
                        .await?
                        .into_iter()
                        .collect();
                        let pos: Option<i64> = sqlx::query_scalar(
                            "SELECT applied_position FROM source_positions WHERE tenant_id = $1 AND source_domain = 'resources' AND partition = $2",
                        )
                        .bind(tid)
                        .bind(Outbox::partition_for(&id))
                        .fetch_optional(tx.conn())
                        .await?;
                        out.insert(id, (row, tuples, pos.unwrap_or(0)));
                    }
                    Ok(out)
                })
            })
            .await
            .map_err(Error::from)?;
        for (id, arow, atuples) in auth_rows {
            let p = Outbox::partition_for(&id);
            let head = rheads.get(&p).copied().unwrap_or(0);
            let Some((prow, ptuples, ppos)) = proj_rows.get(&id) else {
                continue;
            };
            if *ppos != head {
                continue; // lagging or ahead of this snapshot: not comparable
            }
            if arow != *prow || atuples != *ptuples {
                divergences.push(format!("resource {id} diverges at position {head}"));
            }
        }
        // Principals.
        let ids = user_ids.clone();
        let (iheads, auth_users) = self
            .identity
            .evaluation_snapshot(move |tx| {
                let ids = ids.clone();
                Box::pin(async move {
                    let heads = read_heads(tx, tid).await?;
                    let rows: Vec<(Uuid, String, String)> = sqlx::query_as(
                        "SELECT user_id, status, kind FROM users WHERE tenant_id = $1 AND user_id = ANY($2)",
                    )
                    .bind(tid)
                    .bind(&ids)
                    .fetch_all(tx.conn())
                    .await?;
                    Ok((heads, rows))
                })
            })
            .await
            .map_err(Error::from)?;
        let ids = user_ids.clone();
        let proj_users: HashMap<Uuid, (String, String)> = self
            .authz
            .evaluation_snapshot(move |tx| {
                let ids = ids.clone();
                Box::pin(async move {
                    let rows: Vec<(Uuid, String, String)> = sqlx::query_as(
                        "SELECT principal_id, status, kind FROM proj_principals WHERE tenant_id = $1 AND principal_id = ANY($2)",
                    )
                    .bind(tid)
                    .bind(&ids)
                    .fetch_all(tx.conn())
                    .await?;
                    Ok(rows.into_iter().map(|(u, s, k)| (u, (s, k))).collect())
                })
            })
            .await
            .map_err(Error::from)?;
        for (u, s, k) in auth_users {
            let p = Outbox::partition_for(&u);
            let head = iheads.get(&p).copied().unwrap_or(0);
            if applied
                .get(&("identity".to_owned(), p))
                .copied()
                .unwrap_or(-1)
                != head
            {
                continue;
            }
            match proj_users.get(&u) {
                Some((ps, pk)) if *ps == s && *pk == k => {}
                _ => divergences.push(format!("principal {u} diverges at position {head}")),
            }
        }
        if !divergences.is_empty() {
            tracing::error!(
                target: "cs_authz::reconciler",
                alert = "security_incident",
                event = "security_incident",
                tenant_id = %tenant,
                divergences = divergences.len(),
                "authz projection diverges from authoritative rows; rebuilding the tenant (fail closed)"
            );
            metrics::counter!("cs_authz_reconciler_divergences_total")
                .increment(divergences.len() as u64);
            self.rebuild_tenant(tenant).await?;
        }
        Ok(divergences)
    }

    /// Reconcile every tenant with an active projection (one sample each).
    pub async fn reconcile_once(&self) -> Result<usize, Error> {
        let tenants: Vec<Uuid> = self
            .authz
            .transaction(|tx| {
                Box::pin(async move {
                    let v: Vec<Uuid> = sqlx::query_scalar(
                        "SELECT tenant_id FROM tenant_epochs WHERE state = 'active' LIMIT 10000",
                    )
                    .fetch_all(tx.conn())
                    .await?;
                    Ok(v)
                })
            })
            .await
            .map_err(Error::from)?;
        let mut n = 0;
        for t in tenants {
            let tenant = TenantId::from_uuid(t).map_err(Error::internal)?;
            n += self.reconcile_tenant(tenant).await?.len();
        }
        Ok(n)
    }
}

type LinkRow = (Uuid, Uuid, String, String, Option<i64>, i64);
/// (resource, type, parent, space, inherit, acl_version, generation, state).
type ResourceRowRaw = (Uuid, String, Option<Uuid>, Uuid, bool, i64, i64, String);
/// (resource, relation, subject kind, subject, subject relation, share, expires_at µs).
type TupleRowRaw = (
    Uuid,
    String,
    String,
    Uuid,
    String,
    Option<Uuid>,
    Option<i64>,
);

#[derive(Debug, Clone)]
struct ResRow {
    resource_id: Uuid,
    summary: event::Summary,
}

#[derive(Debug)]
struct ResourcesSnapshot {
    heads: HashMap<i32, i64>,
    resources: Vec<ResRow>,
    tuples: Vec<(Uuid, event::Tuple)>,
    links: Vec<LinkRow>,
}

#[derive(Debug)]
struct IdentitySnapshot {
    heads: HashMap<i32, i64>,
    users: Vec<(Uuid, String, String)>,
    edges: Vec<(Uuid, String, Uuid)>,
    /// (link_sharing, members_create_shared_spaces) from `tenants.policy` (rev 10 (5));
    /// `None` when the tenant row is missing.
    policy: Option<(String, bool)>,
}

/// The authorization-relevant keys of the identity tenant policy document
/// (`cs_identity::tenant_policy`, deterministic CBOR; absent keys take the §15 defaults).
#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
struct PolicyDoc {
    link_sharing: Option<String>,
    members_create_shared_spaces: Option<i64>,
}

/// Decode the projected policy values from a stored document (rev 10 (5)).
fn policy_values(doc: &[u8]) -> Result<(String, bool), DbError> {
    let d: PolicyDoc = cs_crypto::cbor::from_canonical(doc, 65_536)
        .map_err(|e| DbError::Invalid(format!("tenant policy document: {e}")))?;
    let link = d.link_sharing.unwrap_or_else(|| "tenant".to_owned());
    if !matches!(link.as_str(), "disabled" | "tenant" | "anyone") {
        return Err(DbError::Invalid(
            "tenant policy document: link_sharing".into(),
        ));
    }
    let members = match d.members_create_shared_spaces {
        None | Some(1) => true,
        Some(0) => false,
        Some(_) => {
            return Err(DbError::Invalid(
                "tenant policy document: members_create_shared_spaces".into(),
            ));
        }
    };
    Ok((link, members))
}

enum TenantState {
    Missing,
    Rebuilding,
    RebuildExpired,
    Active(HashMap<(SourceDomain, i32), i64>),
}

fn partitions() -> Vec<i32> {
    (0..OUTBOX_PARTITIONS as i32).collect()
}

/// Outbox heads of a tenant read inside a source-domain snapshot.
async fn read_heads(tx: &mut DomainTx, tid: Uuid) -> Result<HashMap<i32, i64>, DbError> {
    let rows: Vec<(i32, i64)> = sqlx::query_as(
        "SELECT partition, next_sequence - 1 FROM outbox_counters WHERE tenant_id = $1 AND partition = ANY($2)",
    )
    .bind(tid)
    .bind(partitions())
    .fetch_all(tx.conn())
    .await?;
    Ok(rows.into_iter().collect())
}

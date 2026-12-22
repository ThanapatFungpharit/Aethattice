//! Comparing the projection with its sources and repairing it (spec App. C rule C9; M2 contract
//! §2.7).
//!
//! The rows of both sides have the same hash key, so a pass goes through the hash codes slice by
//! slice, over all tenants. A difference counts only when it cannot be an event on its way: the
//! source row was the same before and after the projection was read, and by then the projection had
//! everything up to the source's head after the first read.
//!
//! A repair writes the source's state in one fenced transaction, under the gate that keeps the
//! updater from planning meanwhile. It always sends a revocation record at a new tenant epoch:
//! versions may not have changed, and caches go by them.

use crate::decision::applied_vectors;
use crate::error::AuthzError;
use crate::feed::{self, Revocation, RevocationKind, Sequencer, Source};
use crate::projection::{groups_above, rebuild_closures};
use crate::updater::SourceDomain;
use crate::writer::Writer;
use cs_common::id::TenantId;
use cs_common::vector::{ConsistencyVector, DomainId};
use cs_db::outbox::Outbox;
use cs_db::{DbError, DomainPool, DomainTx};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use uuid::Uuid;

/// Hash codes of a two-column key.
const CODES: i32 = 1 << 16;
/// Rows of one read (§2.7).
const BATCH: usize = 1_000;
const NAME: &str = "projection";

type Key = (Uuid, Uuid);
type Rows = BTreeMap<Key, (State, i64)>;
/// Relation, subject kind, subject, subject relation, expiry in microseconds.
type TupleRow = (String, String, Uuid, String, Option<i64>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Resource,
    Principal,
    Group,
}

impl Kind {
    const ALL: [Self; 3] = [Self::Resource, Self::Principal, Self::Group];

    const fn as_str(self) -> &'static str {
        match self {
            Kind::Resource => "resource",
            Kind::Principal => "principal",
            Kind::Group => "group",
        }
    }
}

/// What both sides know about a row.
#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Resource {
        parent: Option<Uuid>,
        type_name: String,
        state: String,
        inherit: bool,
        acl_version: i64,
        generation: i64,
        version: i64,
        tuples: BTreeSet<TupleRow>,
    },
    Principal {
        kind: String,
        status: String,
    },
    Group {
        membership_version: i64,
        members: BTreeSet<(Uuid, String)>,
        /// Only for the projection's side: the closure is what the members give.
        closure_fits: bool,
    },
}

impl State {
    /// Nothing can come of the row, so it need not be on the other side.
    fn is_inert(&self) -> bool {
        match self {
            State::Resource { state, .. } => state == "purged" || state == "creating",
            State::Principal { status, .. } => status == "disabled",
            State::Group {
                members,
                closure_fits,
                ..
            } => members.is_empty() && *closure_fits,
        }
    }

    /// The fields that differ, for the alert.
    fn differences(&self, other: &Self) -> Vec<&'static str> {
        let mut found = Vec::new();
        let mut note = |differs: bool, name| {
            if differs {
                found.push(name);
            }
        };
        match (self, other) {
            (State::Resource { state: a, .. }, State::Resource { state: b, .. })
                if a == "purged" && b == "purged" => {}
            (
                State::Resource {
                    parent,
                    type_name,
                    state,
                    inherit,
                    acl_version,
                    generation,
                    version,
                    tuples,
                },
                State::Resource {
                    parent: other_parent,
                    type_name: other_type,
                    state: other_state,
                    inherit: other_inherit,
                    acl_version: other_acl,
                    generation: other_generation,
                    version: other_version,
                    tuples: other_tuples,
                },
            ) => {
                note(parent != other_parent, "parent_id");
                note(type_name != other_type, "type_name");
                note(state != other_state, "state");
                note(inherit != other_inherit, "inherit");
                note(acl_version != other_acl, "acl_version");
                note(generation != other_generation, "generation");
                note(version != other_version, "version");
                note(tuples != other_tuples, "tuples");
            }
            (
                State::Principal { kind, status },
                State::Principal {
                    kind: other_kind,
                    status: other_status,
                },
            ) => {
                note(kind != other_kind, "kind");
                note(status != other_status, "status");
            }
            (
                State::Group {
                    membership_version,
                    members,
                    closure_fits,
                },
                State::Group {
                    membership_version: other_version,
                    members: other_members,
                    closure_fits: other_fits,
                },
            ) => {
                note(membership_version != other_version, "membership_version");
                note(members != other_members, "members");
                note(closure_fits != other_fits, "closure");
            }
            _ => note(true, "kind"),
        }
        found
    }
}

/// The fields in which the two sides differ; empty when they agree.
fn differences(source: Option<&State>, projected: Option<&State>) -> Vec<&'static str> {
    match (source, projected) {
        (Some(source), Some(projected)) => source.differences(projected),
        (Some(one), None) | (None, Some(one)) if !one.is_inert() => vec!["presence"],
        _ => Vec::new(),
    }
}

/// Which rows to read.
#[derive(Debug, Clone)]
enum Which {
    Codes(i32, i32),
    Keys(Vec<Key>),
}

/// Read with `$1` and `$2` bound to the bounds of the codes or to the arrays of the keys.
async fn fetch<T>(
    tx: &mut DomainTx,
    which: &Which,
    id: &'static str,
    select: &'static str,
) -> Result<Vec<T>, DbError>
where
    T: for<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> + Send + Unpin,
{
    let filter = match which {
        Which::Codes(..) => format!("yb_hash_code(tenant_id, {id}) BETWEEN $1 AND $2"),
        Which::Keys(_) => {
            format!("(tenant_id, {id}) IN (SELECT * FROM unnest($1::uuid[], $2::uuid[]))")
        }
    };
    let query = sqlx::query_as(sqlx::AssertSqlSafe(format!("{select} WHERE {filter}")));
    let rows = match which {
        Which::Codes(low, high) => query.bind(*low).bind(*high).fetch_all(tx.conn()).await?,
        Which::Keys(keys) => {
            let (tenants, ids): (Vec<Uuid>, Vec<Uuid>) = keys.iter().copied().unzip();
            query.bind(tenants).bind(ids).fetch_all(tx.conn()).await?
        }
    };
    Ok(rows)
}

type ResourceRow = (
    Uuid,
    Uuid,
    Option<Uuid>,
    String,
    String,
    bool,
    i64,
    i64,
    i64,
);
type StoredTuple = (Uuid, Uuid, String, String, Uuid, String, Option<i64>);
type MemberRow = (Uuid, Uuid, Uuid, String);

/// The rows of one side, read in one snapshot.
async fn read(
    pool: &DomainPool,
    kind: Kind,
    projected: bool,
    which: &Which,
) -> Result<Rows, DbError> {
    let which = Arc::new(which.clone());
    pool.read_snapshot(move |tx| {
        let which = which.clone();
        Box::pin(async move {
            match kind {
                Kind::Resource => read_resources(tx, projected, &which).await,
                Kind::Principal => read_principals(tx, projected, &which).await,
                Kind::Group => read_groups(tx, projected, &which).await,
            }
        })
    })
    .await
}

async fn read_resources(
    tx: &mut DomainTx,
    projected: bool,
    which: &Which,
) -> Result<Rows, DbError> {
    let (resources, tuples) = if projected {
        (
            "SELECT tenant_id, resource_id, parent_id, type_name, state, inherit, acl_version, \
             generation, source_version FROM proj_resources",
            "SELECT tenant_id, resource_id, relation, subject_kind, subject_id, subject_relation, \
             (extract(epoch FROM expires_at) * 1000000)::bigint FROM proj_tuples",
        )
    } else {
        (
            "SELECT tenant_id, resource_id, parent_id, type_name, state, inherit, acl_version, \
             generation, version FROM resources",
            "SELECT tenant_id, resource_id, relation, subject_kind, subject_id, subject_relation, \
             (extract(epoch FROM expires_at) * 1000000)::bigint FROM tuples",
        )
    };
    let mut held: BTreeMap<Key, BTreeSet<TupleRow>> = BTreeMap::new();
    for row in fetch::<StoredTuple>(tx, which, "resource_id", tuples).await? {
        let (tenant, resource, relation, kind, subject, subject_relation, expires) = row;
        held.entry((tenant, resource)).or_default().insert((
            relation,
            kind,
            subject,
            subject_relation,
            expires,
        ));
    }
    let mut rows = Rows::new();
    for row in fetch::<ResourceRow>(tx, which, "resource_id", resources).await? {
        let (tenant, id, parent, type_name, state, inherit, acl_version, generation, version) = row;
        let state = State::Resource {
            parent,
            type_name,
            state,
            inherit,
            acl_version,
            generation,
            version,
            tuples: held.remove(&(tenant, id)).unwrap_or_default(),
        };
        rows.insert((tenant, id), (state, version));
    }
    Ok(rows)
}

async fn read_principals(
    tx: &mut DomainTx,
    projected: bool,
    which: &Which,
) -> Result<Rows, DbError> {
    let (id, select) = if projected {
        (
            "principal_id",
            "SELECT tenant_id, principal_id, kind, status, source_sequence FROM proj_principals",
        )
    } else {
        (
            "user_id",
            "SELECT tenant_id, user_id, kind, status, version FROM users",
        )
    };
    let rows: Vec<(Uuid, Uuid, String, String, i64)> = fetch(tx, which, id, select).await?;
    let row = |(tenant, id, kind, status, version)| {
        ((tenant, id), (State::Principal { kind, status }, version))
    };
    Ok(rows.into_iter().map(row).collect())
}

async fn read_groups(tx: &mut DomainTx, projected: bool, which: &Which) -> Result<Rows, DbError> {
    let (groups, members) = if projected {
        (
            "SELECT tenant_id, group_id, membership_version FROM proj_groups",
            "SELECT tenant_id, group_id, member_id, member_kind FROM proj_group_members",
        )
    } else {
        (
            "SELECT tenant_id, group_id, membership_version FROM groups",
            "SELECT tenant_id, group_id, member_id, member_kind FROM group_members",
        )
    };
    let mut direct: BTreeMap<Key, BTreeSet<(Uuid, String)>> = BTreeMap::new();
    for (tenant, group, member, kind) in fetch::<MemberRow>(tx, which, "group_id", members).await? {
        direct
            .entry((tenant, group))
            .or_default()
            .insert((member, kind));
    }
    let groups: Vec<(Uuid, Uuid, i64)> = fetch(tx, which, "group_id", groups).await?;
    let mut rows = Rows::new();
    for (tenant, group, membership_version) in groups {
        let closure_fits =
            !projected || rebuild_closures(tx, tenant, &BTreeSet::from([group]), false).await?;
        let state = State::Group {
            membership_version,
            members: direct.remove(&(tenant, group)).unwrap_or_default(),
            closure_fits,
        };
        rows.insert((tenant, group), (state, membership_version));
    }
    Ok(rows)
}

/// A row that is wrong in the projection.
#[derive(Debug)]
struct Divergent {
    /// The state of the source.
    wanted: Option<State>,
    fields: Vec<&'static str>,
}

/// What one pass found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pass {
    pub compared: usize,
    pub divergent: usize,
    pub repaired: usize,
}

/// Compares and repairs for one writer generation.
#[derive(Clone)]
pub struct ProjectionReconciler {
    writer: Writer,
    authz: DomainPool,
    /// Read with the reconcilers' own user (§2.7).
    identity: SourceDomain,
    resources: SourceDomain,
    sequencer: Sequencer,
    /// Held by whoever plans a change of the projection.
    gate: Arc<Mutex<()>>,
}

impl std::fmt::Debug for ProjectionReconciler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectionReconciler")
            .field("writer", &self.writer)
            .finish_non_exhaustive()
    }
}

/// Failures in a row, the last one with a single hash code, after which that one waits for the next
/// pass: at least a minute.
const MAX_SLICE_FAILURES: u32 = 12;

impl ProjectionReconciler {
    pub fn new(
        writer: Writer,
        authz: DomainPool,
        identity: SourceDomain,
        resources: SourceDomain,
        sequencer: Sequencer,
        gate: Arc<Mutex<()>>,
    ) -> Self {
        Self {
            writer,
            authz,
            identity,
            resources,
            sequencer,
            gate,
        }
    }

    fn source(&self, kind: Kind) -> &SourceDomain {
        match kind {
            Kind::Resource => &self.resources,
            Kind::Principal | Kind::Group => &self.identity,
        }
    }

    /// Compare everything again and again, one full pass within `period`. Returns when the generation
    /// is lost; other errors leave their slice for later.
    pub async fn run(&self, period: Duration) -> AuthzError {
        let mut width: i32 = 256;
        let mut failures = 0;
        loop {
            let (mut at, mut found) = match self.resume().await {
                Ok(state) => state,
                Err(error) => {
                    tracing::warn!(%error, "projection reconciler: cannot read its state");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            };
            while at < CODES {
                let started = Instant::now();
                let end = (at + width).min(CODES);
                match self.compare(at, end - 1).await {
                    Ok(pass) => {
                        found += i64::try_from(pass.divergent).unwrap_or(i64::MAX);
                        // Half the period, so that slow slices do not make the pass late.
                        let share = f64::from(end - at) / f64::from(CODES);
                        let pace = period.mul_f64(share / 2.0);
                        at = end;
                        failures = 0;
                        if pass.compared > BATCH && width > 1 {
                            width /= 2;
                        } else if pass.compared < BATCH / 4 && width < 1_024 {
                            width *= 2;
                        }
                        if let Err(error) = self.save(at, found).await {
                            if matches!(error, AuthzError::Writer(_)) {
                                return error;
                            }
                            tracing::warn!(%error, "projection reconciler: cannot store its state");
                        }
                        tokio::time::sleep(pace.saturating_sub(started.elapsed())).await;
                    }
                    Err(error @ AuthzError::Writer(_)) => return error,
                    Err(error) => {
                        tracing::warn!(%error, from = at, "projection reconciler: slice failed");
                        metrics::counter!("cs_authz_reconciler_failures_total").increment(1);
                        failures += 1;
                        if width == 1 && failures >= MAX_SLICE_FAILURES {
                            // One bad row must not keep the others from being compared.
                            tracing::error!(%error, from = at, "projection reconciler: slice skipped");
                            metrics::counter!("cs_authz_reconciler_skipped_total").increment(1);
                            at = end;
                            failures = 0;
                        }
                        width = (width / 2).max(1);
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
            }
        }
    }

    /// Where the pass goes on, and how many differences it has found.
    async fn resume(&self) -> Result<(i32, i64), AuthzError> {
        let row: Option<(i32, i64, f64)> = self
            .authz
            .transaction(|tx| {
                Box::pin(async move {
                    Ok(sqlx::query_as(
                        "SELECT position, divergences, extract(epoch FROM now() \
                         - COALESCE(completed_at, started_at))::float8 \
                         FROM reconciler_state WHERE name = $1",
                    )
                    .bind(NAME)
                    .fetch_optional(tx.conn())
                    .await?)
                })
            })
            .await?;
        if let Some((_, _, age)) = row {
            metrics::gauge!("cs_authz_reconciler_age_seconds").set(age);
        }
        Ok(match row {
            Some((position, divergences, _)) if position < CODES => (position, divergences),
            _ => (0, 0),
        })
    }

    async fn save(&self, position: i32, divergences: i64) -> Result<(), AuthzError> {
        let writer = self.writer;
        self.authz
            .transaction(move |tx| {
                Box::pin(async move {
                    writer.fence(tx).await?;
                    sqlx::query(
                        "INSERT INTO reconciler_state AS s (name, position, divergences) \
                         VALUES ($1, $2, $3) ON CONFLICT (name) DO UPDATE SET position = $2, \
                         divergences = $3, \
                         started_at = CASE WHEN s.position >= $4 THEN now() ELSE s.started_at END, \
                         completed_at = CASE WHEN $2 >= $4 THEN now() ELSE s.completed_at END",
                    )
                    .bind(NAME)
                    .bind(position)
                    .bind(divergences)
                    .bind(CODES)
                    .execute(tx.conn())
                    .await?;
                    Ok(())
                })
            })
            .await
            .map_err(AuthzError::from)
    }

    /// Compare the rows with hash codes from `low` to `high` and repair what differs.
    pub async fn compare(&self, low: i32, high: i32) -> Result<Pass, AuthzError> {
        let mut pass = Pass::default();
        for kind in Kind::ALL {
            let which = Which::Codes(low, high);
            let source = &self.source(kind).pool;
            let before = read(source, kind, false, &which).await?;
            let projected = read(&self.authz, kind, true, &which).await?;
            pass.compared = pass.compared.max(before.len());
            let keys: BTreeSet<Key> = before.keys().chain(projected.keys()).copied().collect();
            let suspects: Vec<Key> = keys
                .into_iter()
                .filter(|key| {
                    let one = before.get(key).map(|row| &row.0);
                    !differences(one, projected.get(key).map(|row| &row.0)).is_empty()
                })
                .collect();
            for chunk in suspects.chunks(BATCH) {
                for key in self.confirm(kind, chunk).await? {
                    pass.divergent += 1;
                    if self.repair(kind, key).await? {
                        pass.repaired += 1;
                    }
                }
            }
        }
        Ok(pass)
    }

    /// Those of `keys` whose difference is not an event on its way.
    async fn confirm(&self, kind: Kind, keys: &[Key]) -> Result<Vec<Key>, AuthzError> {
        let mut found = Vec::new();
        for (key, divergent) in self.settled(kind, keys).await? {
            metrics::counter!("cs_authz_projection_divergence_total", "kind" => kind.as_str())
                .increment(1);
            tracing::error!(
                alert = "authz.projection.divergence",
                tenant = %key.0,
                kind = kind.as_str(),
                id = %key.1,
                fields = ?divergent.fields,
                "the projection differs from its source"
            );
            found.push(key);
        }
        Ok(found)
    }

    /// The rows of `keys` that differ although every event about them has been applied, with the
    /// state of the source.
    async fn settled(
        &self,
        kind: Kind,
        keys: &[Key],
    ) -> Result<BTreeMap<Key, Divergent>, AuthzError> {
        let source = self.source(kind);
        let which = Which::Keys(keys.to_vec());
        let mut before = read(&source.pool, kind, false, &which).await?;
        let tenants: BTreeSet<Uuid> = keys.iter().map(|key| key.0).collect();
        let tenants: Arc<[Uuid]> = tenants.into_iter().collect();
        let heads = Outbox::heads(&source.pool, &tenants).await?;
        let applied = {
            let tenants = tenants.clone();
            self.authz
                .transaction(move |tx| {
                    let tenants = tenants.clone();
                    Box::pin(async move { applied_vectors(tx, &tenants).await })
                })
                .await?
        };
        let projected = read(&self.authz, kind, true, &which).await?;
        let after = read(&source.pool, kind, false, &which).await?;
        let arrived = |key: &Key| {
            let partition = Outbox::partition_for(&key.1);
            let head = heads
                .iter()
                .find(|(tenant, number, _)| *tenant == key.0 && *number == partition);
            let Some((_, _, head)) = head else {
                return true;
            };
            let reached = applied
                .get(&key.0)
                .and_then(|vector| position(vector, source, partition));
            reached.unwrap_or(0) >= *head
        };
        let mut found = BTreeMap::new();
        for key in keys {
            let wanted = before.remove(key);
            let projected = projected.get(key).map(|row| &row.0);
            let fields = differences(wanted.as_ref().map(|row| &row.0), projected);
            if wanted.as_ref() == after.get(key) && !fields.is_empty() && arrived(key) {
                let wanted = wanted.map(|row| row.0);
                found.insert(*key, Divergent { wanted, fields });
            }
        }
        Ok(found)
    }

    /// Write the source's state. False when nothing was left to repair, or not now.
    async fn repair(&self, kind: Kind, key: Key) -> Result<bool, AuthzError> {
        // The updater stands still, so what is not applied now cannot be applied before the repair
        // is written. What the source commits from now on follows as an event.
        let _gate = self.gate.lock().await;
        let source = self.source(kind);
        let Some(divergent) = self.settled(kind, &[key]).await?.remove(&key) else {
            return Ok(false);
        };
        let wanted = divergent.wanted;
        let tenant = TenantId::from_uuid(key.0)
            .map_err(|error| AuthzError::Event(format!("projected tenant: {error}")))?;
        let partition = Outbox::partition_for(&key.1);
        let place = Place {
            cluster: source.cluster_id,
            partition,
        };
        let revocation = Revocation {
            kind: match kind {
                Kind::Resource => RevocationKind::Resource,
                Kind::Principal => RevocationKind::Principal,
                Kind::Group => RevocationKind::Group,
            },
            affected_id: key.1,
            new_generation: self.next_generation(kind, key, wanted.as_ref()).await?,
        };
        let from = Source {
            domain: source.domain.to_string(),
            partition,
            position: 0,
            event_id: cs_common::id::new_v7().map_err(DbError::from)?,
        };
        let records = self
            .sequencer
            .prepare_in_next_epoch(&self.authz, tenant, &from, &[revocation])
            .await?;
        let writer = self.writer;
        let writes = Arc::new((wanted, records));
        self.authz
            .transaction(move |tx| {
                let writes = writes.clone();
                Box::pin(async move {
                    let (wanted, records) = writes.as_ref();
                    writer.fence(tx).await?;
                    bump_epoch(tx, key.0).await?;
                    let generation = revocation.new_generation;
                    match kind {
                        Kind::Resource => write_resource(tx, key, place, wanted.as_ref()).await?,
                        Kind::Principal => {
                            write_principal(tx, key, place, wanted.as_ref(), generation).await?;
                        }
                        Kind::Group => write_group(tx, key, wanted.as_ref()).await?,
                    }
                    feed::append(tx, records).await
                })
            })
            .await?;
        tracing::warn!(tenant = %key.0, kind = kind.as_str(), id = %key.1, "projection repaired");
        Ok(true)
    }

    /// The generation after the repair. A resource has the one of its source.
    async fn next_generation(
        &self,
        kind: Kind,
        (tenant, id): Key,
        wanted: Option<&State>,
    ) -> Result<i64, AuthzError> {
        let statement = match (kind, wanted) {
            (Kind::Resource, Some(State::Resource { generation, .. })) => return Ok(*generation),
            (Kind::Resource, _) => {
                "SELECT generation FROM proj_resources WHERE tenant_id = $1 AND resource_id = $2"
            }
            (Kind::Principal, _) => {
                "SELECT generation + 1 FROM proj_principals \
                 WHERE tenant_id = $1 AND principal_id = $2"
            }
            (Kind::Group, _) => {
                "SELECT closure_generation + 1 FROM proj_groups \
                 WHERE tenant_id = $1 AND group_id = $2"
            }
        };
        let generation: Option<i64> = self
            .authz
            .transaction(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_scalar(statement)
                        .bind(tenant)
                        .bind(id)
                        .fetch_optional(tx.conn())
                        .await?)
                })
            })
            .await?;
        Ok(generation.unwrap_or(1))
    }
}

/// Where the source's events of a repaired row come from.
#[derive(Debug, Clone, Copy)]
struct Place {
    cluster: Uuid,
    partition: i32,
}

fn position(vector: &ConsistencyVector, source: &SourceDomain, partition: i32) -> Option<i64> {
    let partition = u32::try_from(partition).ok()?;
    let domain: &DomainId = &source.domain;
    let found = vector.position(&source.cluster_id, domain, partition)?;
    i64::try_from(found).ok()
}

async fn bump_epoch(tx: &mut DomainTx, tenant: Uuid) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO authz_epochs AS e (scope, epoch) VALUES ($1, 2) \
         ON CONFLICT (scope) DO UPDATE SET epoch = e.epoch + 1, version = e.version + 1",
    )
    .bind(tenant)
    .execute(tx.conn())
    .await?;
    Ok(())
}

async fn write_resource(
    tx: &mut DomainTx,
    (tenant, id): Key,
    place: Place,
    wanted: Option<&State>,
) -> Result<(), DbError> {
    sqlx::query("DELETE FROM proj_tuples WHERE tenant_id = $1 AND resource_id = $2")
        .bind(tenant)
        .bind(id)
        .execute(tx.conn())
        .await?;
    let Some(State::Resource {
        parent,
        type_name,
        state,
        inherit,
        acl_version,
        generation,
        version,
        tuples,
    }) = wanted.filter(|wanted| !wanted.is_inert())
    else {
        sqlx::query(
            "UPDATE proj_resources SET state = 'purged' WHERE tenant_id = $1 AND resource_id = $2",
        )
        .bind(tenant)
        .bind(id)
        .execute(tx.conn())
        .await?;
        return Ok(());
    };
    // The source position stays that of the last event; a row that was missing gets the first.
    sqlx::query(
        "INSERT INTO proj_resources (tenant_id, resource_id, parent_id, type_name, schema_version, \
         state, inherit, acl_version, generation, source_version, source_cluster, source_partition, \
         source_sequence) VALUES ($1, $2, $3, $4, \
         (SELECT max(schema_version) FROM schemas WHERE type_name = $4), \
         $5, $6, $7, $8, $9, $10, $11, 1) \
         ON CONFLICT (tenant_id, resource_id) DO UPDATE SET parent_id = $3, type_name = $4, \
         state = $5, inherit = $6, acl_version = $7, generation = $8, source_version = $9",
    )
    .bind(tenant)
    .bind(id)
    .bind(parent)
    .bind(type_name)
    .bind(state)
    .bind(inherit)
    .bind(acl_version)
    .bind(generation)
    .bind(version)
    .bind(place.cluster)
    .bind(place.partition)
    .execute(tx.conn())
    .await?;
    for (relation, kind, subject, subject_relation, expires) in tuples {
        sqlx::query(
            "INSERT INTO proj_tuples (tenant_id, resource_id, relation, subject_kind, subject_id, \
             subject_relation, expires_at, on_space) VALUES ($1, $2, $3, $4, $5, $6, \
             timestamptz 'epoch' + $7 * interval '1 microsecond', $8)",
        )
        .bind(tenant)
        .bind(id)
        .bind(relation)
        .bind(kind)
        .bind(subject)
        .bind(subject_relation)
        .bind(expires)
        .bind(type_name == "core.space")
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}

async fn write_principal(
    tx: &mut DomainTx,
    (tenant, id): Key,
    place: Place,
    wanted: Option<&State>,
    generation: i64,
) -> Result<(), DbError> {
    let Some(State::Principal { kind, status }) = wanted else {
        sqlx::query(
            "UPDATE proj_principals SET status = 'disabled', generation = $3 \
             WHERE tenant_id = $1 AND principal_id = $2",
        )
        .bind(tenant)
        .bind(id)
        .bind(generation)
        .execute(tx.conn())
        .await?;
        return Ok(());
    };
    sqlx::query(
        "INSERT INTO proj_principals (tenant_id, principal_id, kind, status, generation, \
         source_cluster, source_partition, source_sequence) VALUES ($1, $2, $3, $4, $5, $6, $7, 1) \
         ON CONFLICT (tenant_id, principal_id) DO UPDATE SET kind = $3, status = $4, generation = $5",
    )
    .bind(tenant)
    .bind(id)
    .bind(kind)
    .bind(status)
    .bind(generation)
    .bind(place.cluster)
    .bind(place.partition)
    .execute(tx.conn())
    .await?;
    Ok(())
}

async fn write_group(
    tx: &mut DomainTx,
    (tenant, id): Key,
    wanted: Option<&State>,
) -> Result<(), DbError> {
    // Also those that contain it only by the old members.
    let mut affected = groups_above(tx, tenant, id, None).await?;
    affected.insert(id);
    sqlx::query("DELETE FROM proj_group_members WHERE tenant_id = $1 AND group_id = $2")
        .bind(tenant)
        .bind(id)
        .execute(tx.conn())
        .await?;
    if let Some(State::Group {
        membership_version,
        members,
        ..
    }) = wanted
    {
        sqlx::query(
            "INSERT INTO proj_groups (tenant_id, group_id, membership_version, closure_generation) \
             VALUES ($1, $2, $3, 1) \
             ON CONFLICT (tenant_id, group_id) DO UPDATE SET membership_version = $3",
        )
        .bind(tenant)
        .bind(id)
        .bind(membership_version)
        .execute(tx.conn())
        .await?;
        let (ids, kinds): (Vec<Uuid>, Vec<String>) = members.iter().cloned().unzip();
        sqlx::query(
            "INSERT INTO proj_group_members (tenant_id, group_id, member_id, member_kind) \
             SELECT $1, $2, member, kind FROM unnest($3::uuid[], $4::text[]) AS m (member, kind)",
        )
        .bind(tenant)
        .bind(id)
        .bind(ids)
        .bind(kinds)
        .execute(tx.conn())
        .await?;
    }
    rebuild_closures(tx, tenant, &affected, true).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(members: &[Uuid], closure_fits: bool) -> State {
        State::Group {
            membership_version: 1,
            members: members.iter().map(|id| (*id, "user".to_owned())).collect(),
            closure_fits,
        }
    }

    #[test]
    fn a_missing_row_matters_only_if_something_can_come_of_it() {
        let disabled = State::Principal {
            kind: "member".into(),
            status: "disabled".into(),
        };
        let active = State::Principal {
            kind: "member".into(),
            status: "active".into(),
        };
        assert!(differences(None, None).is_empty());
        assert!(differences(None, Some(&disabled)).is_empty());
        assert_eq!(differences(None, Some(&active)), ["presence"]);
        assert_eq!(differences(Some(&active), None), ["presence"]);
        assert_eq!(differences(Some(&active), Some(&disabled)), ["status"]);
    }

    #[test]
    fn a_wrong_closure_is_a_difference_even_with_the_right_members() {
        let member = Uuid::from_u128(1);
        let source = group(&[member], true);
        assert!(differences(Some(&source), Some(&group(&[member], true))).is_empty());
        assert_eq!(
            differences(Some(&source), Some(&group(&[member], false))),
            ["closure"]
        );
        assert_eq!(
            differences(Some(&source), Some(&group(&[], true))),
            ["members"]
        );
    }
}

//! Permission checks (spec §6.3, §6.4; M2 contract §4.2).
//!
//! One read snapshot loads the principal, the ancestor chain, the tuples that name the principal and
//! the applied positions; [`grant`] then decides without touching the database. Anything the
//! projection cannot answer yet is [`projection_behind`], never a guess.

use crate::cache::{Cache, Key};
use crate::consumer::Consumer;
use crate::error::AuthzError;
use crate::schema::{COMPUTED_MEMBER, Schema, Term};
use cs_common::error::{Error, ErrorCode, FieldError};
use cs_common::id::{ResourceId, TenantId, new_v7};
use cs_common::vector::{ConsistencyVector, DomainId, VectorComponent};
use cs_db::{DbError, DomainPool, DomainTx};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Longest chain from a resource to its space, both included (App. H.5).
const MAX_CHAIN: usize = 256;
/// Time between two looks at a projection that has not reached the request's context.
const BEHIND_POLL: Duration = Duration::from_millis(10);

/// The target and its ancestors. The hint keeps every step a point read, whatever the statistics.
pub const CHAIN: &str = "/*+ Leading((c r)) NestLoop(c r) IndexScan(r proj_resources_pkey) */ \
    WITH RECURSIVE chain AS ( \
      SELECT resource_id, parent_id, type_name, schema_version, state, inherit, acl_version, \
        generation, 0 AS depth \
      FROM proj_resources WHERE tenant_id = $1 AND resource_id = $2 \
      UNION ALL \
      SELECT r.resource_id, r.parent_id, r.type_name, r.schema_version, r.state, r.inherit, \
        r.acl_version, r.generation, c.depth + 1 \
      FROM chain c JOIN proj_resources r ON r.tenant_id = $1 AND r.resource_id = c.parent_id \
      WHERE c.depth < 256) \
    SELECT resource_id, parent_id, type_name, schema_version, state, inherit, acl_version, \
      generation FROM chain ORDER BY depth";

/// Unexpired tuples on the chain that name the user, directly or through a group.
const USER_TUPLES: &str = "\
    SELECT t.resource_id, t.relation, t.subject_kind, t.subject_id, \
      (extract(epoch FROM t.expires_at) * 1000000)::bigint \
    FROM proj_tuples t WHERE t.tenant_id = $1 AND t.resource_id = ANY($2) \
    AND (t.expires_at IS NULL OR t.expires_at > now()) AND t.subject_relation IN ('', 'member') \
    AND ((t.subject_kind = 'user' AND t.subject_id = $3) OR (t.subject_kind = 'group' AND EXISTS ( \
      SELECT 1 FROM proj_group_closure c WHERE c.tenant_id = $1 AND c.group_id = t.subject_id \
      AND c.member_id = $3)))";

const LINK_TUPLES: &str = "\
    SELECT t.resource_id, t.relation, t.subject_kind, t.subject_id, \
      (extract(epoch FROM t.expires_at) * 1000000)::bigint \
    FROM proj_tuples t WHERE t.tenant_id = $1 AND t.resource_id = ANY($2) \
    AND (t.expires_at IS NULL OR t.expires_at > now()) \
    AND t.subject_kind = 'link' AND t.subject_id = $3";

/// Who asks. A tenant is always given beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Principal {
    /// A user, with the session of the request if there is one.
    User { id: Uuid, session: Option<Uuid> },
    /// A link share (§5.2). It holds only its own tuples.
    Link(Uuid),
}

/// One resource the decision depends on. The write fence compares these with the authoritative
/// rows (§4.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    pub resource_id: Uuid,
    pub parent_id: Option<Uuid>,
    pub acl_version: i64,
    pub generation: i64,
    pub inherit: bool,
    pub state: String,
}

/// A group whose tuples were used, with its versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupVersion {
    pub group_id: Uuid,
    pub membership_version: i64,
    pub closure_generation: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Epochs {
    pub global: i64,
    pub tenant: i64,
}

/// The result of a check with everything it was based on.
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub snapshot_id: Uuid,
    pub allowed: bool,
    /// When the tuples that allow it expire, in microseconds since 1970.
    pub expires_at_us: Option<i64>,
    /// The principal may know that the resource exists (§9.1).
    pub visible: bool,
    /// The resource or an ancestor is in the trash.
    pub trashed: bool,
    pub vector: ConsistencyVector,
    pub epochs: Epochs,
    /// `(schema type, version)` used, the target's first.
    pub schemas: Vec<(String, i32)>,
    /// The target, then its ancestors up to the space.
    pub dependencies: Vec<Dependency>,
    pub groups: Vec<GroupVersion>,
    /// The user's revocation generation.
    pub principal_generation: Option<i64>,
}

impl Decision {
    /// The error order of §7.5 and §9.1: hidden, not allowed, in the trash.
    pub fn require(&self) -> Result<(), Box<Error>> {
        self.require_ignoring_trash()?;
        if self.trashed {
            return Err(Error::new(ErrorCode::ResourceTrashed).into());
        }
        Ok(())
    }

    /// For operations on trashed resources, such as a restore.
    pub fn require_ignoring_trash(&self) -> Result<(), Box<Error>> {
        if !self.visible {
            return Err(Error::new(ErrorCode::NotFound).into());
        }
        if !self.allowed {
            return Err(Error::new(ErrorCode::PermissionDenied).into());
        }
        Ok(())
    }
}

/// The projection has not reached what the request needs. Retryable (§9.2).
pub fn projection_behind() -> Error {
    Error::new(ErrorCode::Unavailable).with_field_error(FieldError {
        pointer: String::new(),
        code: "projection_behind".to_owned(),
        detail: "The permission data has not caught up yet.".to_owned(),
    })
}

/// A permission that holds until `0`, or without end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Grant(Option<i64>);

impl Grant {
    fn longer(self, other: Self) -> Self {
        Self(self.0.zip(other.0).map(|(a, b)| a.max(b)))
    }
}

/// A resource of the chain as the evaluation sees it.
struct Node {
    schema: Arc<Schema>,
    inherit: bool,
    /// Relations the principal holds here.
    held: Vec<(String, Grant)>,
}

/// Evaluate `name` on `chain[level]`. `member` is the computed relation of `core.tenant`.
fn grant<'a>(
    chain: &'a [Node],
    level: usize,
    name: &'a str,
    member: bool,
    known: &mut HashMap<(usize, &'a str), Option<Grant>>,
) -> Option<Grant> {
    let node = chain.get(level)?;
    if let Some(found) = known.get(&(level, name)) {
        return *found;
    }
    // References inside a schema cannot form a cycle; this only bounds a schema that is not valid.
    known.insert((level, name), None);
    let best = |a: Option<Grant>, b: Option<Grant>| match (a, b) {
        (Some(a), Some(b)) => Some(a.longer(b)),
        (a, b) => a.or(b),
    };
    let found = if node.schema.relations.contains_key(name) {
        let held = node.held.iter().filter(|(relation, _)| relation == name);
        held.map(|(_, grant)| Some(*grant)).fold(None, best)
    } else if node.schema.computed.contains(name) {
        (name == COMPUTED_MEMBER && member).then_some(Grant(None))
    } else {
        let terms = node.schema.permissions.get(name).map_or(&[][..], |t| t);
        let mut found = None;
        for term in terms {
            let term = match term {
                Term::Name(name) => grant(chain, level, name, member, known),
                Term::Parent(name) if node.inherit => grant(chain, level + 1, name, member, known),
                // No tuple has a resource as its subject in M2 (§1.2), so an arrow leads nowhere.
                Term::Parent(_) | Term::Arrow(..) => None,
            };
            found = best(found, term);
        }
        found
    };
    known.insert((level, name), found);
    found
}

/// Schemas by type and version.
type Schemas = HashMap<(String, i32), Arc<Schema>>;

type ChainRow = (Uuid, Option<Uuid>, String, i32, String, bool, i64, i64);

/// What proves that the projection is recent enough (§2.5).
#[derive(Debug, Clone)]
pub enum Currency {
    /// The revocation consumer of this process. For everything that serves requests.
    Consumer(Arc<Consumer>),
    /// Only the source heads that each write decision waits for (§4.5). For the saga driver, which
    /// takes no other decisions.
    WriteHeads,
}

/// The Authorization Decision Service: the only code that interprets the projection and its vector
/// (§4.1). Cheap to clone; clones share the schemas.
#[derive(Debug, Clone)]
pub struct Decisions {
    authz: DomainPool,
    currency: Currency,
    wait_budget: Duration,
    /// A stored schema version never changes.
    schemas: Arc<RwLock<Schemas>>,
    cache: Arc<Cache>,
}

impl Decisions {
    /// `wait_budget`: how long a check waits for the projection.
    pub fn new(authz: DomainPool, currency: Currency, wait_budget: Duration) -> Self {
        Self {
            authz,
            currency,
            wait_budget,
            schemas: Arc::default(),
            cache: Arc::default(),
        }
    }

    /// Decide at or after `context`, the positions the request depends on. Fails with
    /// `revocation_stale` while this process cannot prove that the projection is recent.
    pub async fn check(
        &self,
        tenant: TenantId,
        principal: Principal,
        resource: ResourceId,
        permission: &str,
        context: &ConsistencyVector,
    ) -> Result<Decision, Box<Error>> {
        self.decide(tenant, principal, resource, permission, context, true)
            .await
    }

    /// Like [`Self::check`] and never from the cache, for a write (§4.5).
    pub async fn check_for_write(
        &self,
        tenant: TenantId,
        principal: Principal,
        resource: ResourceId,
        permission: &str,
        context: &ConsistencyVector,
    ) -> Result<Decision, Box<Error>> {
        self.decide(tenant, principal, resource, permission, context, false)
            .await
    }

    async fn decide(
        &self,
        tenant: TenantId,
        principal: Principal,
        resource: ResourceId,
        permission: &str,
        context: &ConsistencyVector,
        may_reuse: bool,
    ) -> Result<Decision, Box<Error>> {
        let end = Instant::now() + self.wait_budget;
        let mut reuse = None;
        if let Currency::Consumer(consumer) = &self.currency {
            consumer.admit(tenant).await?;
            // Read before the evaluation: a revocation applied during it changes the revision, and
            // the decision is not used again.
            if let Some(revision) = consumer.revision(tenant).filter(|_| may_reuse) {
                let key = Key::new(tenant, principal, resource, permission);
                if let Some(decision) = self.cache.get(&key, revision, context) {
                    return Ok(decision);
                }
                reuse = Some((key, revision));
            }
        }
        loop {
            if let Some(decision) = self
                .check_now(tenant, principal, resource, permission, context)
                .await?
            {
                // It may have become stale during the wait.
                if let Currency::Consumer(consumer) = &self.currency {
                    consumer.check(tenant)?;
                }
                if let Some((key, revision)) = reuse {
                    self.cache.put(key, revision, &decision);
                }
                return Ok(decision);
            }
            if Instant::now() >= end {
                return Err(projection_behind().into());
            }
            tokio::time::sleep(BEHIND_POLL).await;
        }
    }

    /// `None` when the projection is behind.
    async fn check_now(
        &self,
        tenant: TenantId,
        principal: Principal,
        resource: ResourceId,
        permission: &str,
        context: &ConsistencyVector,
    ) -> Result<Option<Decision>, Box<Error>> {
        let request = Arc::new((self.clone(), permission.to_owned(), context.clone()));
        let snapshot_id = new_v7().map_err(Error::internal).map_err(Box::new)?;
        let (tenant, resource) = (tenant.into_uuid(), resource.into_uuid());
        self.authz
            .read_snapshot(move |tx| {
                let request = request.clone();
                Box::pin(async move {
                    let (decisions, permission, context) = request.as_ref();
                    let decision = decisions
                        .evaluate(tx, tenant, principal, resource, permission, context)
                        .await?;
                    Ok(decision.map(|decision| Decision {
                        snapshot_id,
                        ..decision
                    }))
                })
            })
            .await
            .map_err(|error| Box::new(error.into()))
    }

    async fn evaluate(
        &self,
        tx: &mut DomainTx,
        tenant: Uuid,
        principal: Principal,
        resource: Uuid,
        permission: &str,
        context: &ConsistencyVector,
    ) -> Result<Option<Decision>, DbError> {
        let mut vectors = applied_vectors(tx, &[tenant]).await?;
        let vector = vectors.remove(&tenant).unwrap_or_default();
        if !vector.dominates(context) {
            return Ok(None);
        }
        let epochs = epochs(tx, &[Uuid::nil(), tenant]).await?;
        let epoch = |scope| epochs.get(&scope).copied().unwrap_or(1);
        let epochs = Epochs {
            global: epoch(Uuid::nil()),
            tenant: epoch(tenant),
        };
        let mut decision = Decision {
            snapshot_id: Uuid::nil(),
            allowed: false,
            expires_at_us: None,
            visible: false,
            trashed: false,
            vector,
            epochs,
            schemas: Vec::new(),
            dependencies: Vec::new(),
            groups: Vec::new(),
            principal_generation: None,
        };
        // Everything is read also for a principal without any access: a hidden resource must not
        // answer faster than a missing one is searched (§9.1).
        let (active, member) = match principal {
            Principal::Link(_) => (true, false),
            Principal::User { id, session } => {
                let row: Option<(String, String, i64, bool)> = sqlx::query_as(
                    "SELECT status, kind, generation, EXISTS (SELECT 1 FROM proj_revoked_sessions s \
                     WHERE s.tenant_id = $1 AND s.session_id = $3) \
                     FROM proj_principals WHERE tenant_id = $1 AND principal_id = $2",
                )
                .bind(tenant)
                .bind(id)
                .bind(session)
                .fetch_optional(tx.conn())
                .await?;
                match row {
                    Some((status, kind, generation, revoked)) => {
                        decision.principal_generation = Some(generation);
                        (status == "active" && !revoked, kind == "member")
                    }
                    None => (false, false),
                }
            }
        };
        let rows: Vec<ChainRow> = sqlx::query_as(CHAIN)
            .bind(tenant)
            .bind(resource)
            .fetch_all(tx.conn())
            .await?;
        // Resources arrive on different source partitions: an ancestor may be missing for a moment,
        // and two moves may form a circle.
        let broken = rows.last().is_some_and(|last| last.1.is_some());
        if broken || rows.len() > MAX_CHAIN {
            return Ok(None);
        }
        let ids: Vec<Uuid> = rows.iter().map(|row| row.0).collect();
        let (statement, subject) = match principal {
            Principal::User { id, .. } => (USER_TUPLES, id),
            Principal::Link(id) => (LINK_TUPLES, id),
        };
        let tuples: Vec<(Uuid, String, String, Uuid, Option<i64>)> = sqlx::query_as(statement)
            .bind(tenant)
            .bind(&ids)
            .bind(subject)
            .fetch_all(tx.conn())
            .await?;
        let groups: BTreeSet<Uuid> = tuples
            .iter()
            .filter(|tuple| tuple.2 == "group")
            .map(|tuple| tuple.3)
            .collect();
        decision.groups = group_versions(tx, tenant, groups.into_iter().collect()).await?;
        let mut held: BTreeMap<Uuid, Vec<(String, Grant)>> = BTreeMap::new();
        for (resource_id, relation, _, _, expires) in tuples {
            let grant = (relation, Grant(expires));
            held.entry(resource_id).or_default().push(grant);
        }
        let mut chain = Vec::with_capacity(rows.len());
        let mut gone = rows.is_empty();
        for (resource_id, parent_id, type_name, schema_version, state, inherit, acl, generation) in
            rows
        {
            chain.push(Node {
                schema: self.schema(tx, &type_name, schema_version).await?,
                inherit,
                held: held.remove(&resource_id).unwrap_or_default(),
            });
            match state.as_str() {
                "active" => {}
                "trashed" => decision.trashed = true,
                _ => gone = true,
            }
            let schema = (type_name, schema_version);
            if !decision.schemas.contains(&schema) {
                decision.schemas.push(schema);
            }
            decision.dependencies.push(Dependency {
                resource_id,
                parent_id,
                acl_version: acl,
                generation,
                inherit,
                state,
            });
        }
        if !active || gone {
            return Ok(Some(decision));
        }
        let known = &mut HashMap::new();
        if let Some(Grant(expires)) = grant(&chain, 0, permission, member, known) {
            decision.allowed = true;
            decision.expires_at_us = expires;
        }
        // `core.tenant` has no `view`: every user of the tenant knows that it exists.
        let has_view = chain[0].schema.permissions.contains_key("view");
        decision.visible = if has_view {
            grant(&chain, 0, "view", member, known).is_some()
        } else {
            matches!(principal, Principal::User { .. })
        };
        Ok(Some(decision))
    }

    async fn schema(
        &self,
        tx: &mut DomainTx,
        type_name: &str,
        version: i32,
    ) -> Result<Arc<Schema>, DbError> {
        let key = (type_name.to_owned(), version);
        let cached = self.schemas.read().ok().and_then(|s| s.get(&key).cloned());
        if let Some(schema) = cached {
            return Ok(schema);
        }
        let definition: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT definition FROM schemas WHERE type_name = $1 AND schema_version = $2",
        )
        .bind(type_name)
        .bind(version)
        .fetch_optional(tx.conn())
        .await?;
        let invalid =
            |what: &str| DbError::Invalid(format!("schema {type_name} {version}: {what}"));
        let definition = definition.ok_or_else(|| invalid("missing"))?;
        let schema: Schema = cs_crypto::cbor::from_canonical(&definition, 65_536)
            .map_err(|error| invalid(&error.to_string()))?;
        let schema = Arc::new(schema);
        if let Ok(mut schemas) = self.schemas.write() {
            schemas.insert(key, schema.clone());
        }
        Ok(schema)
    }
}

/// The positions this snapshot has applied for each tenant.
pub(crate) async fn applied_vectors(
    tx: &mut DomainTx,
    tenants: &[Uuid],
) -> Result<HashMap<Uuid, ConsistencyVector>, DbError> {
    let rows: Vec<(Uuid, String, Uuid, i32, i64)> = sqlx::query_as(
        "/*+ IndexScan(applied_positions applied_positions_pkey) */ \
         SELECT tenant_id, source_domain, source_cluster, partition, sequence \
         FROM applied_positions \
         WHERE tenant_id = ANY($1) AND source_domain IN ('identity', 'resources')",
    )
    .bind(tenants)
    .fetch_all(tx.conn())
    .await?;
    let mut vectors: HashMap<Uuid, ConsistencyVector> = HashMap::new();
    for (tenant, domain, cluster_id, partition, sequence) in rows {
        let invalid = |_| DbError::Invalid("applied position".to_owned());
        vectors
            .entry(tenant)
            .or_default()
            .advance(VectorComponent {
                cluster_id,
                domain_id: match domain.as_str() {
                    "identity" => DomainId::Identity,
                    _ => DomainId::Resources,
                },
                partition: u32::try_from(partition).map_err(invalid)?,
                position: u64::try_from(sequence).map_err(invalid)?,
            })
            .map_err(|error| DbError::Invalid(error.to_string()))?;
    }
    Ok(vectors)
}

/// The epochs of `scopes`; a missing one is 1.
pub(crate) async fn epochs(
    tx: &mut DomainTx,
    scopes: &[Uuid],
) -> Result<HashMap<Uuid, i64>, DbError> {
    let sql = "SELECT scope, epoch FROM authz_epochs WHERE scope = ANY($1)";
    let rows: Vec<(Uuid, i64)> = sqlx::query_as(sql)
        .bind(scopes)
        .fetch_all(tx.conn())
        .await?;
    Ok(rows.into_iter().collect())
}

async fn group_versions(
    tx: &mut DomainTx,
    tenant: Uuid,
    groups: Vec<Uuid>,
) -> Result<Vec<GroupVersion>, DbError> {
    if groups.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<(Uuid, i64, i64)> = sqlx::query_as(
        "SELECT group_id, membership_version, closure_generation FROM proj_groups \
         WHERE tenant_id = $1 AND group_id = ANY($2) ORDER BY group_id",
    )
    .bind(tenant)
    .bind(groups)
    .fetch_all(tx.conn())
    .await?;
    let version = |(group_id, membership_version, closure_generation)| GroupVersion {
        group_id,
        membership_version,
        closure_generation,
    };
    Ok(rows.into_iter().map(version).collect())
}

impl From<AuthzError> for Error {
    fn from(error: AuthzError) -> Self {
        match error {
            AuthzError::Writer(error) => error.into(),
            AuthzError::Db(error) => error.into(),
            error => Error::internal(error),
        }
    }
}

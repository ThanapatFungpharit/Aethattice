//! Permission checks (spec §6.3, §6.4; M2 contract §4.2).
//!
//! One read snapshot loads the principal, the ancestor chain, the tuples that name the principal and
//! the applied positions; [`grant`] then decides without touching the database. Anything the
//! projection cannot answer yet is [`projection_behind`], never a guess.

use crate::cache::{Cache, Key, unix_micros};
use crate::consumer::Consumer;
use crate::error::AuthzError;
use crate::projection;
use crate::schema::{self, COMPUTED_MEMBER, CORE_TENANT, Role, Schema, Term};
use crate::shared::{Found, Scope, Shared};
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

/// Entries of a folder that the projection has in that folder.
pub const ENTRIES: &str = "/*+ IndexScan(proj_resources proj_resources_pkey) */ \
    SELECT resource_id, parent_id, type_name, schema_version, state, inherit, acl_version, \
      generation \
    FROM proj_resources WHERE tenant_id = $1 AND resource_id = ANY($2) AND parent_id = $3";

/// Spaces with a tuple of the user or of one of the user's groups.
pub const USER_SPACES: &str = "SELECT resource_id FROM ( \
      SELECT resource_id FROM proj_tuples \
      WHERE on_space AND tenant_id = $1 AND subject_kind = 'user' AND subject_id = $2 \
        AND resource_id > $3 \
      UNION \
      SELECT t.resource_id FROM proj_group_closure g JOIN proj_tuples t \
        ON t.on_space AND t.tenant_id = $1 AND t.subject_kind = 'group' \
          AND t.subject_id = g.group_id \
      WHERE g.tenant_id = $1 AND g.member_id = $2 AND t.resource_id > $3) AS spaces \
    ORDER BY resource_id LIMIT $4";

const LINK_SPACES: &str = "SELECT DISTINCT resource_id FROM proj_tuples \
    WHERE on_space AND tenant_id = $1 AND subject_kind = 'link' AND subject_id = $2 \
      AND resource_id > $3 ORDER BY resource_id LIMIT $4";

/// Unexpired tuples on the chain that name the user, directly or through a group.
const USER_TUPLES: &str = "\
    SELECT t.resource_id, t.relation, t.subject_kind, t.subject_id, \
      (extract(epoch FROM t.expires_at) * 1000000)::bigint \
    FROM proj_tuples t WHERE t.tenant_id = $1 AND t.resource_id = ANY($2) \
    AND (t.expires_at IS NULL OR t.expires_at > now()) AND t.subject_relation IN ('', 'member') \
    AND ((t.subject_kind = 'user' AND t.subject_id = $3) OR (t.subject_kind = 'group' AND EXISTS ( \
      SELECT 1 FROM proj_group_closure c WHERE c.tenant_id = $1 AND c.group_id = t.subject_id \
      AND c.member_id = $3)))";

const COLLABORATORS: &str = "\
    WITH shared AS (SELECT resource_id FROM ( \
      (SELECT t.resource_id FROM proj_tuples t WHERE t.relation <> 'owner' AND t.tenant_id = $1 \
        AND t.subject_id = $2 AND t.subject_kind = 'user' \
        AND (t.expires_at IS NULL OR t.expires_at > now()) LIMIT $3) UNION \
      (SELECT t.resource_id FROM proj_group_closure c JOIN proj_tuples t \
        ON t.relation <> 'owner' AND t.tenant_id = $1 AND t.subject_id = c.group_id \
        AND t.subject_kind = 'group' AND (t.expires_at IS NULL OR t.expires_at > now()) \
        WHERE c.tenant_id = $1 AND c.member_id = $2 LIMIT $3)) found) \
    SELECT DISTINCT o.subject_id FROM shared JOIN proj_tuples o \
      ON o.tenant_id = $1 AND o.resource_id = shared.resource_id \
      WHERE o.subject_kind = 'user' AND (o.expires_at IS NULL OR o.expires_at > now()) LIMIT $3";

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
    Link {
        share: Uuid,
        /// The member who opened the link signed in, which a link of audience `tenant` needs. It
        /// serves them only while they are an active member and the session lives.
        member: Option<LinkMember>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkMember {
    pub user: Uuid,
    pub session: Uuid,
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

/// The permissions that the API names (§8.7), in the order of the OpenAPI document.
pub const PERMISSIONS: [&str; 13] = [
    "view",
    "view_shares",
    "comment",
    "edit",
    "create_child",
    "move",
    "trash",
    "share",
    "manage_inheritance",
    "own",
    "admin_read",
    "admin_write",
    "create_space",
];

/// Which of [`PERMISSIONS`] a principal has on a resource, whether it is in the trash or not. For
/// the user interface; a write decides again.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capabilities(u16);

impl Capabilities {
    fn new(has: impl Fn(&str) -> bool) -> Self {
        let held = PERMISSIONS.into_iter().enumerate();
        let held = held.filter(|(_, name)| has(name));
        Self(held.fold(0, |all, (place, _)| all | 1 << place))
    }

    pub fn names(self) -> impl Iterator<Item = &'static str> {
        let has = move |(place, _): &(usize, &str)| self.0 & (1 << place) != 0;
        let names = PERMISSIONS.into_iter().enumerate().filter(has);
        names.map(|(_, name)| name)
    }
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
    /// Everything the principal may do here, not only what was asked.
    pub capabilities: Capabilities,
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

/// A loaded resource.
struct Loaded {
    node: Node,
    dependency: Dependency,
    schema: (String, i32),
}

/// Whoever opens a link does not see who else has access, whatever the role of the link (§5.2).
const NOT_BY_LINK: &str = "view_shares";
/// The sharing API does not know `core.tenant` (§8.7).
const SHARING: [&str; 2] = ["share", "view_shares"];

/// What every decision of one snapshot shares.
struct Base {
    vector: ConsistencyVector,
    epochs: Epochs,
    active: bool,
    member: bool,
    link: bool,
    principal_generation: Option<i64>,
}

/// What is known about the resources of one chain, by level and name.
type Known<'a> = HashMap<(usize, &'a str), Option<Grant>>;

impl Base {
    /// Decide on `chain`: the target, then its ancestors. Empty when there is no such resource.
    fn decide<'a>(
        &self,
        chain: &[&'a Loaded],
        groups: Vec<GroupVersion>,
        permission: &'a str,
        known: &mut Known<'a>,
    ) -> Decision {
        let mut decision = Decision {
            snapshot_id: Uuid::nil(),
            allowed: false,
            expires_at_us: None,
            visible: false,
            trashed: false,
            capabilities: Capabilities::default(),
            vector: self.vector.clone(),
            epochs: self.epochs,
            schemas: Vec::new(),
            dependencies: chain.iter().map(|one| one.dependency.clone()).collect(),
            groups,
            principal_generation: self.principal_generation,
        };
        let mut gone = false;
        for one in chain {
            match one.dependency.state.as_str() {
                "active" => {}
                "trashed" => decision.trashed = true,
                _ => gone = true,
            }
            if !decision.schemas.contains(&one.schema) {
                decision.schemas.push(one.schema.clone());
            }
        }
        let nodes: Vec<&Node> = chain.iter().map(|one| &one.node).collect();
        let Some(target) = nodes.first().filter(|_| self.active && !gone) else {
            return decision;
        };
        // A guest has no part in the administration, also not through a group that has (§8.6).
        let closed = target.schema.type_name == CORE_TENANT && !self.member;
        let mut held = |name| {
            if closed || (self.link && name == NOT_BY_LINK) {
                return None;
            }
            grant(&nodes, 0, name, self.member, known)
        };
        if let Some(Grant(expires)) = held(permission) {
            decision.allowed = true;
            decision.expires_at_us = expires;
        }
        // `core.tenant` has no `view`: every user of the tenant knows that it exists.
        decision.visible = if target.schema.permissions.contains_key("view") {
            held("view").is_some()
        } else {
            !self.link && !SHARING.contains(&permission)
        };
        for (place, name) in PERMISSIONS.into_iter().enumerate() {
            let defined = target.schema.permissions.contains_key(name);
            if defined && held(name).is_some() {
                decision.capabilities.0 |= 1 << place;
            }
        }
        decision
    }
}

/// Which entries of a folder the principal has a permission on, all from one snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct Lookup {
    /// The same permission on the folder itself.
    pub folder: Decision,
    /// The entries allowed, with the time the grant expires (microseconds since 1970).
    pub allowed: HashMap<Uuid, Option<i64>>,
    /// What else the principal may do with them.
    pub capabilities: HashMap<Uuid, Capabilities>,
}

/// Evaluate `name` on `chain[level]`. `member` is the computed relation of `core.tenant`.
fn grant<'a>(
    chain: &[&'a Node],
    level: usize,
    name: &'a str,
    member: bool,
    known: &mut Known<'a>,
) -> Option<Grant> {
    let node = *chain.get(level)?;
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

pub(crate) type ChainRow = (Uuid, Option<Uuid>, String, i32, String, bool, i64, i64);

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
    shared: Option<Arc<Shared>>,
}

/// What a decision takes along besides its target.
#[derive(Debug, Default)]
struct Request {
    entries: Vec<Uuid>,
    /// Never together with `entries`, which need the database anyway.
    found: Option<Found>,
}

/// What a chain's resources hold for the principal.
type Held = BTreeMap<Uuid, Vec<(String, Grant)>>;

impl Decisions {
    /// `wait_budget`: how long a check waits for the projection.
    pub fn new(authz: DomainPool, currency: Currency, wait_budget: Duration) -> Self {
        Self {
            authz,
            currency,
            wait_budget,
            schemas: Arc::default(),
            cache: Arc::default(),
            shared: None,
        }
    }

    /// Read access lists and closures from `shared` where they are current.
    pub fn with_shared(mut self, shared: Arc<Shared>) -> Self {
        self.shared = Some(shared);
        self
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
        let started = Instant::now();
        let decision = self
            .decide(tenant, principal, resource, permission, context, true)
            .await;
        metrics::histogram!("cs_authz_check_seconds").record(started.elapsed().as_secs_f64());
        decision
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
        let mut reuse = None;
        if let Currency::Consumer(consumer) = &self.currency
            && may_reuse
        {
            consumer.admit(tenant).await?;
            // Read before the evaluation: a revocation applied during it changes the revision, and
            // the decision is not used again.
            if let Some(revision) = consumer.revision(tenant) {
                let key = Key::new(tenant, principal, resource, permission);
                if let Some(decision) = self.cache.get(&key, revision, context) {
                    return Ok(decision);
                }
                reuse = Some((key, revision));
            }
        }
        let mut request = Request::default();
        let shared = self.shared.as_ref().zip(reuse.as_ref());
        if let Some((shared, (_, revision))) = shared {
            let epochs = Epochs {
                global: revision.global_epoch,
                tenant: revision.tenant_epoch,
            };
            let tenant = tenant.into_uuid();
            let scope = Scope { tenant, epochs };
            request.found = Some(shared.read(scope, resource.into_uuid()).await);
        }
        let request = Arc::new(request);
        let found = self
            .current(tenant, principal, resource, permission, &request, context)
            .await?;
        if let Some((shared, _)) = shared
            && request.found.as_ref().is_some_and(Found::is_absent)
        {
            shared.fill(&self.authz, tenant, resource.into_uuid());
        }
        if let Some((key, revision)) = reuse {
            self.cache.put(key, revision, &found.folder);
        }
        Ok(found.folder)
    }

    /// `lookup` of one page (§4.3): which of `entries`, read from `folder` in the resources domain,
    /// the principal has `permission` on. An entry that the projection does not have in this folder
    /// is left out; a reader who must see it sends the context of the write.
    pub async fn lookup(
        &self,
        tenant: TenantId,
        principal: Principal,
        permission: &str,
        folder: ResourceId,
        entries: &[ResourceId],
        context: &ConsistencyVector,
    ) -> Result<Lookup, Box<Error>> {
        let request = Arc::new(Request {
            entries: entries.iter().map(|entry| entry.into_uuid()).collect(),
            found: None,
        });
        self.current(tenant, principal, folder, permission, &request, context)
            .await
    }

    /// Whether this process may serve requests of the tenant now (§2.5). Every decision asks it too;
    /// this is for requests that are answered without one.
    pub async fn admit(&self, tenant: TenantId) -> Result<(), Box<Error>> {
        match &self.currency {
            Currency::Consumer(consumer) => consumer.admit(tenant).await,
            Currency::WriteHeads => Ok(()),
        }
    }

    /// The epochs in force, for a consistency context.
    pub async fn epochs(&self, tenant: TenantId) -> Result<Epochs, Box<Error>> {
        if let Currency::Consumer(consumer) = &self.currency
            && let Some(revision) = consumer.revision(tenant)
        {
            return Ok(Epochs {
                global: revision.global_epoch,
                tenant: revision.tenant_epoch,
            });
        }
        let tenant = tenant.into_uuid();
        let read = self.authz.read_snapshot(move |tx| {
            Box::pin(async move { epochs(tx, &[Uuid::nil(), tenant]).await })
        });
        let found = read.await.map_err(|error| Box::new(error.into()))?;
        let epoch = |scope| found.get(&scope).copied().unwrap_or(1);
        Ok(Epochs {
            global: epoch(Uuid::nil()),
            tenant: epoch(tenant),
        })
    }

    /// What `role` gives on a resource of `type_name`, held directly or by a link. For the answer
    /// about one that is too new to be in the projection.
    pub async fn capabilities_of(
        &self,
        type_name: &str,
        role: Role,
        by_link: bool,
    ) -> Result<Capabilities, Box<Error>> {
        let (decisions, name) = (self.clone(), type_name.to_owned());
        let read = self.authz.read_snapshot(move |tx| {
            let (decisions, name) = (decisions.clone(), name.clone());
            Box::pin(async move {
                let version = projection::schema_version(tx, &name).await?;
                let missing = || DbError::Invalid(format!("type {name} has no schema"));
                let version = version.ok_or_else(missing)?;
                decisions.schema(tx, &name, version).await
            })
        });
        let schema = read.await.map_err(|error| Box::new(error.into()))?;
        let granted = schema::role_permissions(&schema, role);
        Ok(Capabilities::new(|name| {
            granted.contains(name) && !(by_link && name == NOT_BY_LINK)
        }))
    }

    /// Wait until the projection has `context`, with a proof that it is recent.
    pub(crate) async fn reach(
        &self,
        tenant: TenantId,
        principal: Principal,
        context: &ConsistencyVector,
    ) -> Result<(), Box<Error>> {
        let nowhere = ResourceId::generate().map_err(Error::internal)?;
        let nothing = Arc::new(Request::default());
        self.current(tenant, principal, nowhere, "view", &nothing, context)
            .await?;
        Ok(())
    }

    /// Users who hold something directly on a resource that was shared with `user` or with a group
    /// `user` is in, at most `limit` of them.
    pub async fn collaborators(
        &self,
        tenant: TenantId,
        user: Uuid,
        context: &ConsistencyVector,
        limit: i64,
    ) -> Result<Vec<Uuid>, Box<Error>> {
        let principal = Principal::User {
            id: user,
            session: None,
        };
        self.reach(tenant, principal, context).await?;
        self.authz
            .read_snapshot(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_scalar(COLLABORATORS)
                        .bind(tenant.as_uuid())
                        .bind(user)
                        .bind(limit)
                        .fetch_all(tx.conn())
                        .await?)
                })
            })
            .await
            .map_err(|error| Box::new(error.into()))
    }

    /// Spaces on which `principal` or a group it is in holds something, after `after` in the order
    /// of their IDs. Only candidates: the caller checks each one.
    pub(crate) async fn space_candidates(
        &self,
        tenant: TenantId,
        principal: Principal,
        after: Uuid,
        limit: i64,
    ) -> Result<Vec<Uuid>, Box<Error>> {
        let (statement, subject) = match principal {
            Principal::User { id, .. } => (USER_SPACES, id),
            Principal::Link { share, .. } => (LINK_SPACES, share),
        };
        self.authz
            .read_snapshot(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_scalar(statement)
                        .bind(tenant.as_uuid())
                        .bind(subject)
                        .bind(after)
                        .bind(limit)
                        .fetch_all(tx.conn())
                        .await?)
                })
            })
            .await
            .map_err(|error| Box::new(error.into()))
    }

    /// Evaluate until the projection has what it needs, with a proof before and after
    /// that it is recent.
    async fn current(
        &self,
        tenant: TenantId,
        principal: Principal,
        target: ResourceId,
        permission: &str,
        request: &Arc<Request>,
        context: &ConsistencyVector,
    ) -> Result<Lookup, Box<Error>> {
        let started = Instant::now();
        let end = started + self.wait_budget;
        if let Currency::Consumer(consumer) = &self.currency {
            consumer.admit(tenant).await?;
        }
        metrics::counter!("cs_authz_read_throughs_total").increment(1);
        let mut waited = false;
        loop {
            let found = self
                .evaluate(tenant, principal, target, permission, request, context)
                .await?;
            if let Some(found) = found {
                // It may have become stale during the wait.
                if let Currency::Consumer(consumer) = &self.currency {
                    consumer.check(tenant)?;
                }
                if waited {
                    metrics::histogram!("cs_authz_head_wait_seconds")
                        .record(started.elapsed().as_secs_f64());
                }
                return Ok(found);
            }
            if Instant::now() >= end {
                return Err(projection_behind().into());
            }
            waited = true;
            tokio::time::sleep(BEHIND_POLL).await;
        }
    }

    /// `None` when the projection is behind.
    async fn evaluate(
        &self,
        tenant: TenantId,
        principal: Principal,
        target: ResourceId,
        permission: &str,
        request: &Arc<Request>,
        context: &ConsistencyVector,
    ) -> Result<Option<Lookup>, Box<Error>> {
        let shared = Arc::new((
            self.clone(),
            permission.to_owned(),
            request.clone(),
            context.clone(),
        ));
        let snapshot_id = new_v7().map_err(Error::internal).map_err(Box::new)?;
        let (tenant, target) = (tenant.into_uuid(), target.into_uuid());
        self.authz
            .read_snapshot(move |tx| {
                let shared = shared.clone();
                Box::pin(async move {
                    let (decisions, permission, request, context) = shared.as_ref();
                    let Some(base) = base(tx, tenant, principal, context).await? else {
                        return Ok(None);
                    };
                    let found = decisions
                        .page(tx, tenant, principal, &base, target, permission, request)
                        .await?;
                    Ok(found.map(|mut found| {
                        found.folder.snapshot_id = snapshot_id;
                        found
                    }))
                })
            })
            .await
            .map_err(|error| Box::new(error.into()))
    }

    #[allow(clippy::too_many_arguments)]
    async fn page(
        &self,
        tx: &mut DomainTx,
        tenant: Uuid,
        principal: Principal,
        base: &Base,
        target: Uuid,
        permission: &str,
        request: &Request,
    ) -> Result<Option<Lookup>, DbError> {
        let mut rows: Vec<ChainRow> = sqlx::query_as(CHAIN)
            .bind(tenant)
            .bind(target)
            .fetch_all(tx.conn())
            .await?;
        // Resources arrive on different source partitions: an ancestor may be missing for a moment,
        // and two moves may form a circle.
        let broken = rows.last().is_some_and(|last| last.1.is_some());
        if broken || rows.len() > MAX_CHAIN {
            return Ok(None);
        }
        let depth = rows.len();
        if let Some(found) = &request.found
            && found.scope.epochs == base.epochs
            && let Some((held, groups)) = held(tx, tenant, principal, &rows, found).await?
        {
            let loaded = self.nodes(tx, rows.clone(), held).await?;
            let chain: Vec<&Loaded> = loaded.iter().collect();
            let folder = base.decide(&chain, groups, permission, &mut HashMap::new());
            // Nothing hidden is answered from here: it must take as long as a missing resource.
            if folder.visible {
                return Ok(Some(Lookup {
                    folder,
                    allowed: HashMap::new(),
                    capabilities: HashMap::new(),
                }));
            }
        }
        if !request.entries.is_empty() {
            let entries: Vec<ChainRow> = sqlx::query_as(ENTRIES)
                .bind(tenant)
                .bind(&request.entries)
                .bind(target)
                .fetch_all(tx.conn())
                .await?;
            rows.extend(entries);
        }
        // Read also for a principal without any access: a hidden resource must not answer faster
        // than a missing one is searched (§9.1).
        let (loaded, groups) = self.load(tx, tenant, principal, rows).await?;
        let (chain, entries) = loaded.split_at(depth);
        let mut chain: Vec<&Loaded> = chain.iter().collect();
        let folder = base.decide(&chain, groups, permission, &mut HashMap::new());
        let mut allowed = HashMap::new();
        let mut capabilities = HashMap::new();
        if let Some(first) = entries.first() {
            chain.insert(0, first);
        }
        // The ancestors are the same for every entry, so what is known about them stays.
        let mut known = Known::new();
        for entry in entries {
            known.retain(|(level, _), _| *level > 0);
            chain[0] = entry;
            let decision = base.decide(&chain, Vec::new(), permission, &mut known);
            if decision.require().is_ok() {
                let id = entry.dependency.resource_id;
                allowed.insert(id, decision.expires_at_us);
                capabilities.insert(id, decision.capabilities);
            }
        }
        Ok(Some(Lookup {
            folder,
            allowed,
            capabilities,
        }))
    }

    /// The resources of `rows` in their order, with what the principal holds on them.
    async fn load(
        &self,
        tx: &mut DomainTx,
        tenant: Uuid,
        principal: Principal,
        rows: Vec<ChainRow>,
    ) -> Result<(Vec<Loaded>, Vec<GroupVersion>), DbError> {
        let ids: Vec<Uuid> = rows.iter().map(|row| row.0).collect();
        let (statement, subject) = match principal {
            Principal::User { id, .. } => (USER_TUPLES, id),
            Principal::Link { share, .. } => (LINK_TUPLES, share),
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
        let groups = group_versions(tx, tenant, groups.into_iter().collect()).await?;
        let mut held = Held::new();
        for (resource_id, relation, _, _, expires) in tuples {
            let grant = (relation, Grant(expires));
            held.entry(resource_id).or_default().push(grant);
        }
        Ok((self.nodes(tx, rows, held).await?, groups))
    }

    async fn nodes(
        &self,
        tx: &mut DomainTx,
        rows: Vec<ChainRow>,
        mut held: Held,
    ) -> Result<Vec<Loaded>, DbError> {
        let mut loaded = Vec::with_capacity(rows.len());
        for (resource_id, parent_id, type_name, schema_version, state, inherit, acl, generation) in
            rows
        {
            loaded.push(Loaded {
                node: Node {
                    schema: self.schema(tx, &type_name, schema_version).await?,
                    inherit,
                    held: held.remove(&resource_id).unwrap_or_default(),
                },
                dependency: Dependency {
                    resource_id,
                    parent_id,
                    acl_version: acl,
                    generation,
                    inherit,
                    state,
                },
                schema: (type_name, schema_version),
            });
        }
        Ok(loaded)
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

/// What the principal holds on the chain `rows`, from cached entries of the versions this snapshot
/// has. `None` when one is missing. Always one statement, whatever is cached (§9.1).
async fn held(
    tx: &mut DomainTx,
    tenant: Uuid,
    principal: Principal,
    rows: &[ChainRow],
    found: &Found,
) -> Result<Option<(Held, Vec<GroupVersion>)>, DbError> {
    let lists: Option<Vec<_>> = rows
        .iter()
        .map(|row| Some((row.0, found.acl(row.0, row.6)?)))
        .collect();
    let tuples = lists.iter().flatten().flat_map(|(resource, list)| {
        let unexpired = |at: Option<i64>| at.is_none_or(|at| at > unix_micros());
        let list = list.iter().filter(move |one| unexpired(one.expires_at_us));
        list.map(|tuple| (*resource, tuple))
    });
    let tuples: Vec<_> = tuples.collect();
    let groups: BTreeSet<Uuid> = tuples
        .iter()
        .filter(|(_, tuple)| tuple.kind == "group")
        .map(|(_, tuple)| tuple.subject)
        .collect();
    let versions = read_group_versions(tx, tenant, groups.into_iter().collect()).await?;
    if lists.is_none() {
        return Ok(None);
    }
    let mut own = Vec::new();
    if let Principal::User { id, .. } = principal {
        for version in versions {
            match found.is_member(version.group_id, version.closure_generation, id) {
                None => return Ok(None),
                Some(true) => own.push(version),
                Some(false) => {}
            }
        }
    }
    let mut held = Held::new();
    for (resource, tuple) in tuples {
        let holds = match (principal, tuple.kind.as_str()) {
            (Principal::User { id, .. }, "user") | (Principal::Link { share: id, .. }, "link") => {
                tuple.subject == id
            }
            (Principal::User { .. }, "group") => {
                own.iter().any(|group| group.group_id == tuple.subject)
            }
            _ => false,
        };
        if holds {
            let grant = (tuple.relation.clone(), Grant(tuple.expires_at_us));
            held.entry(resource).or_default().push(grant);
        }
    }
    Ok(Some((held, own)))
}

/// `None` when the snapshot has not reached `context`.
async fn base(
    tx: &mut DomainTx,
    tenant: Uuid,
    principal: Principal,
    context: &ConsistencyVector,
) -> Result<Option<Base>, DbError> {
    let mut vectors = applied_vectors(tx, &[tenant]).await?;
    let vector = vectors.remove(&tenant).unwrap_or_default();
    if !vector.dominates(context) {
        return Ok(None);
    }
    let epochs = epochs(tx, &[Uuid::nil(), tenant]).await?;
    let epoch = |scope| epochs.get(&scope).copied().unwrap_or(1);
    let mut base = Base {
        vector,
        epochs: Epochs {
            global: epoch(Uuid::nil()),
            tenant: epoch(tenant),
        },
        active: false,
        member: false,
        link: false,
        principal_generation: None,
    };
    let (user, session) = match principal {
        Principal::User { id, session } => (id, session),
        Principal::Link { member, .. } => {
            base.link = true;
            let Some(member) = member else {
                base.active = true;
                return Ok(Some(base));
            };
            (member.user, Some(member.session))
        }
    };
    let row: Option<(String, String, i64, bool)> = sqlx::query_as(
        "SELECT status, kind, generation, EXISTS (SELECT 1 FROM proj_revoked_sessions s \
         WHERE s.tenant_id = $1 AND s.session_id = $3) \
         FROM proj_principals WHERE tenant_id = $1 AND principal_id = $2",
    )
    .bind(tenant)
    .bind(user)
    .bind(session)
    .fetch_optional(tx.conn())
    .await?;
    if let Some((status, kind, generation, revoked)) = row {
        let member = kind == "member";
        base.principal_generation = Some(generation);
        base.active = status == "active" && !revoked && (member || !base.link);
        base.member = member && !base.link;
    }
    Ok(Some(base))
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

pub(crate) async fn group_versions(
    tx: &mut DomainTx,
    tenant: Uuid,
    groups: Vec<Uuid>,
) -> Result<Vec<GroupVersion>, DbError> {
    if groups.is_empty() {
        return Ok(Vec::new());
    }
    read_group_versions(tx, tenant, groups).await
}

async fn read_group_versions(
    tx: &mut DomainTx,
    tenant: Uuid,
    groups: Vec<Uuid>,
) -> Result<Vec<GroupVersion>, DbError> {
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

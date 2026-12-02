//! Permission evaluation inside one read-only REPEATABLE READ authz transaction (§6.2 step 3).
//!
//! Walks direct tuples, subject sets, computed relations, group closure, arrows and `parent->`
//! up to the first `inherit = false` or the space root, bounded by depth 256 and a per-check
//! row budget. Expired tuples (`expires_at <= now()` of the authz DB) never grant. Every row
//! read counts against the budget; exceeding it fails closed (`authz_complexity`).

use super::{Decision, DecisionInput, SchemaCache, SchemaVersion, StateSnapshot};
use crate::policy::limits::MAX_DEPTH;
use crate::principal::Principal;
use crate::schema::{COMPUTED_MEMBER, CORE_TENANT, Schema, Term};
use cs_common::error::{Error, ErrorCode, FieldError};
use cs_common::id::ResourceId;
use cs_db::{DbError, DomainTx};
use futures::future::BoxFuture;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use uuid::Uuid;

/// `errors[].code` when the row budget or depth is exceeded (§18).
pub const AUTHZ_COMPLEXITY: &str = "authz_complexity";
/// `errors[].code` for an over-limit group closure (M1 code reused, §18).
pub const GROUP_COMPLEXITY_LIMIT: &str = "group_complexity_limit";
/// Permissions a link principal may ever receive [R6].
pub const LINK_ALLOWED_PERMISSIONS: [&str; 3] = ["view", "comment", "edit"];

pub(crate) fn complexity() -> DbError {
    DbError::app(
        Error::new(ErrorCode::Unavailable)
            .with_detail("The authorization check exceeded its complexity budget.")
            .with_retry_after_ms(1000)
            .with_field_error(FieldError {
                pointer: String::new(),
                code: AUTHZ_COMPLEXITY.to_owned(),
                detail: "authorization complexity budget exceeded".to_owned(),
            }),
    )
}

fn group_limit() -> DbError {
    DbError::app(
        Error::new(ErrorCode::InvalidRequest)
            .with_detail("A group membership limit was reached.")
            .with_field_error(FieldError {
                pointer: String::new(),
                code: GROUP_COMPLEXITY_LIMIT.to_owned(),
                detail: "group depth or cardinality limit reached".to_owned(),
            }),
    )
}

/// An allow and the time it stops holding (`None`: no expiry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Grant(pub Option<i64>);

impl Grant {
    fn and_expiry(self, exp: Option<i64>) -> Grant {
        Grant(match (self.0, exp) {
            (None, e) | (e, None) => e,
            (Some(a), Some(b)) => Some(a.min(b)),
        })
    }
}

/// The better of two alternatives: the one that lasts longer.
fn best(a: Option<Grant>, b: Option<Grant>) -> Option<Grant> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(Grant(None)), _) | (_, Some(Grant(None))) => Some(Grant(None)),
        (Some(Grant(Some(x))), Some(Grant(Some(y)))) => Some(Grant(Some(x.max(y)))),
    }
}

/// The subjects a principal acts as, resolved once per check.
#[derive(Debug, Clone, Default)]
pub(crate) struct Subjects {
    pub user: Option<Uuid>,
    pub groups: Vec<Uuid>,
    /// Only when the link is active, unexpired and permitted by tenant policy.
    pub link: Option<Uuid>,
    /// `core.tenant#member` (computed, [R5]).
    pub member: bool,
}

impl Subjects {
    pub fn is_empty(&self) -> bool {
        self.user.is_none() && self.link.is_none()
    }

    /// Canonical, sorted subject keys (kind, id) for lookup scans.
    pub fn keys(&self) -> Vec<(String, Uuid)> {
        let mut v: Vec<(String, Uuid)> = Vec::new();
        if let Some(u) = self.user {
            v.push(("user".into(), u));
        }
        for g in &self.groups {
            v.push(("group".into(), *g));
        }
        if let Some(l) = self.link {
            v.push(("link".into(), l));
        }
        v.sort();
        v
    }
}

/// Outcome of resolving a principal.
pub(crate) enum PrincipalState {
    /// Deny everything (unknown, disabled, or an unusable link).
    Denied,
    Active(Subjects),
}

/// A projected resource row.
#[derive(Debug, Clone)]
pub(crate) struct ResRow {
    pub type_name: String,
    pub parent_id: Option<Uuid>,
    pub inherit: bool,
    pub acl_version: i64,
    pub generation: i64,
    pub state: String,
}

/// Row-budget accounting shared by every query of one check (or one lookup page).
#[derive(Debug)]
pub(crate) struct Budget {
    pub used: u32,
    pub max: u32,
}

impl Budget {
    pub fn new(max: u32) -> Self {
        Self { used: 0, max }
    }

    /// Rows still allowed, plus one so an overrun is detected.
    pub fn limit(&self) -> i64 {
        i64::from(self.max.saturating_sub(self.used)) + 1
    }

    pub fn charge(&mut self, n: usize) -> Result<(), DbError> {
        self.used = self
            .used
            .saturating_add(u32::try_from(n).unwrap_or(u32::MAX));
        if self.used > self.max {
            Err(complexity())
        } else {
            Ok(())
        }
    }
}

/// Resolve the principal's subjects and computed membership.
pub(crate) async fn resolve_principal(
    tx: &mut DomainTx,
    tenant: Uuid,
    principal: &Principal,
    budget: &mut Budget,
) -> Result<PrincipalState, DbError> {
    let mut s = Subjects::default();
    if let Some(user) = principal.user() {
        let row: Option<(String, String, String)> = sqlx::query_as(
            "SELECT status, kind, closure_state FROM proj_principals WHERE tenant_id = $1 AND principal_id = $2",
        )
        .bind(tenant)
        .bind(user.as_uuid())
        .fetch_optional(tx.conn())
        .await?;
        budget.charge(1)?;
        let Some((status, kind, closure)) = row else {
            return Ok(PrincipalState::Denied);
        };
        // Disabled (or not yet active) users are denied (§6.2).
        if status != "active" {
            return Ok(PrincipalState::Denied);
        }
        if closure != "ok" {
            return Err(group_limit());
        }
        let groups: Vec<Uuid> = sqlx::query_scalar(
            "SELECT group_id FROM proj_group_closure WHERE tenant_id = $1 AND principal_id = $2 ORDER BY group_id LIMIT $3",
        )
        .bind(tenant)
        .bind(user.as_uuid())
        .bind(budget.limit())
        .fetch_all(tx.conn())
        .await?;
        budget.charge(groups.len())?;
        s.user = Some(*user.as_uuid());
        s.groups = groups;
        s.member = kind == "member";
    }
    if let Principal::Link {
        link_share_id,
        acting_user,
    } = principal
    {
        let row: Option<(String, String, bool, Option<String>)> = sqlx::query_as(
            "SELECT l.audience, l.state, (l.expires_at IS NULL OR l.expires_at > now()), \
                    (SELECT p.link_sharing FROM proj_tenant_policies p WHERE p.tenant_id = $1) \
             FROM proj_link_shares l WHERE l.tenant_id = $1 AND l.link_share_id = $2",
        )
        .bind(tenant)
        .bind(link_share_id)
        .fetch_optional(tx.conn())
        .await?;
        budget.charge(2)?;
        let Some((audience, state, unexpired, policy)) = row else {
            return Ok(PrincipalState::Denied);
        };
        let policy = policy.unwrap_or_else(|| "tenant".to_owned());
        let permitted = match policy.as_str() {
            "anyone" => true,
            "tenant" => audience == "tenant",
            _ => false,
        };
        // Tenant-audience links need the acting user (checked active above).
        let audience_ok = audience == "anyone" || acting_user.is_some();
        if state != "active" || !unexpired || !permitted || !audience_ok {
            return Ok(PrincipalState::Denied);
        }
        s.link = Some(*link_share_id);
    }
    if s.is_empty() {
        return Ok(PrincipalState::Denied);
    }
    Ok(PrincipalState::Active(s))
}

/// One check's evaluator.
pub(crate) struct Eval<'t> {
    pub tx: &'t mut DomainTx,
    pub tenant: Uuid,
    pub subjects: &'t Subjects,
    pub members_create_shared_spaces: bool,
    pub budget: Budget,
    pub schemas: &'t SchemaCache,
    res: HashMap<Uuid, Option<ResRow>>,
    types: HashMap<String, Option<(SchemaVersion, Arc<Schema>)>>,
    memo: HashMap<(Uuid, String, bool), Option<Grant>>,
    in_progress: HashSet<(Uuid, String, bool)>,
    /// Target and every ancestor walked through `parent->`, in walk order.
    pub walked: BTreeMap<usize, (Uuid, ResRow)>,
    walked_ids: HashSet<Uuid>,
    /// Rev 12 (1): the purge root, evaluated with lifecycle visibility ignored (only by the
    /// purge executor's per-batch re-authorization, [`super::Ads::check_purge_root`]).
    pub lifecycle_exempt: Option<Uuid>,
    /// §8.1 `would_lock_out`: evaluate as if this resource had `inherit = false`.
    pub assume_no_inherit: Option<Uuid>,
}

impl<'t> Eval<'t> {
    pub fn new(
        tx: &'t mut DomainTx,
        tenant: Uuid,
        subjects: &'t Subjects,
        members_create_shared_spaces: bool,
        budget: Budget,
        schemas: &'t SchemaCache,
    ) -> Self {
        Self {
            tx,
            tenant,
            subjects,
            members_create_shared_spaces,
            budget,
            schemas,
            res: HashMap::new(),
            types: HashMap::new(),
            memo: HashMap::new(),
            in_progress: HashSet::new(),
            walked: BTreeMap::new(),
            walked_ids: HashSet::new(),
            lifecycle_exempt: None,
            assume_no_inherit: None,
        }
    }

    pub async fn resource(&mut self, id: Uuid) -> Result<Option<ResRow>, DbError> {
        if let Some(r) = self.res.get(&id) {
            return Ok(r.clone());
        }
        let row: Option<(String, Option<Uuid>, bool, i64, i64, String)> = sqlx::query_as(
            "SELECT type_name, parent_id, inherit, acl_version, generation, state \
             FROM proj_resources WHERE tenant_id = $1 AND resource_id = $2",
        )
        .bind(self.tenant)
        .bind(id)
        .fetch_optional(self.tx.conn())
        .await?;
        self.budget.charge(1)?;
        let r = row.map(
            |(type_name, parent_id, inherit, acl_version, generation, state)| ResRow {
                type_name,
                parent_id,
                inherit,
                acl_version,
                generation,
                state,
            },
        );
        self.res.insert(id, r.clone());
        Ok(r)
    }

    pub async fn schema(
        &mut self,
        type_name: &str,
    ) -> Result<Option<(SchemaVersion, Arc<Schema>)>, DbError> {
        if let Some(s) = self.types.get(type_name) {
            return Ok(s.clone());
        }
        self.budget.charge(1)?;
        let s = self.schemas.load(self.tx, type_name).await?;
        self.types.insert(type_name.to_owned(), s.clone());
        Ok(s)
    }

    fn record_walk(&mut self, id: Uuid, row: &ResRow) {
        if self.walked_ids.insert(id) {
            let n = self.walked.len();
            self.walked.insert(n, (id, row.clone()));
        }
    }

    /// Evaluate `name` (relation, computed relation or permission) on resource `id`.
    pub fn eval<'s>(
        &'s mut self,
        id: Uuid,
        name: String,
        depth: usize,
        walk: bool,
    ) -> BoxFuture<'s, Result<Option<Grant>, DbError>> {
        Box::pin(async move {
            if depth > MAX_DEPTH {
                return Err(complexity());
            }
            let key = (id, name.clone(), walk);
            if let Some(g) = self.memo.get(&key) {
                return Ok(*g);
            }
            if !self.in_progress.insert(key.clone()) {
                // A data cycle (e.g. mutual subject sets) grants nothing through itself.
                return Ok(None);
            }
            let r = self.eval_uncached(id, &name, depth, walk).await;
            self.in_progress.remove(&key);
            let g = r?;
            self.memo.insert(key, g);
            Ok(g)
        })
    }

    async fn eval_uncached(
        &mut self,
        id: Uuid,
        name: &str,
        depth: usize,
        walk: bool,
    ) -> Result<Option<Grant>, DbError> {
        let Some(row) = self.resource(id).await? else {
            return Ok(None);
        };
        // Only live resources take part (trashed ones still answer for resource_trashed, D.2).
        // The purge root alone is exempt for the purge executor (rev 12 (1)): authorization
        // only; lifecycle and lock checks stay in the purge transaction.
        if row.state != "active" && row.state != "trashed" && self.lifecycle_exempt != Some(id) {
            return Ok(None);
        }
        if walk {
            self.record_walk(id, &row);
        }
        let Some((_, schema)) = self.schema(&row.type_name).await? else {
            return Ok(None);
        };
        if schema.relations.contains_key(name) {
            return self.relation(id, name, depth).await;
        }
        if schema.computed.contains(name) {
            return Ok(self.computed(&row.type_name, name));
        }
        let Some(terms) = schema.permissions.get(name).cloned() else {
            return Ok(None);
        };
        let mut acc: Option<Grant> = None;
        for term in terms {
            if matches!(acc, Some(Grant(None))) {
                break; // cannot get better than a non-expiring allow
            }
            let g = match term {
                Term::Name(n) => {
                    // §2.3: policy members_create_shared_spaces = off removes `member`.
                    if row.type_name == CORE_TENANT
                        && name == "create_shared_space"
                        && n == COMPUTED_MEMBER
                        && !self.members_create_shared_spaces
                    {
                        None
                    } else {
                        self.eval(id, n, depth, walk).await?
                    }
                }
                Term::Parent(p) => {
                    // Inheritance stops at the first inherit = false and at the space root.
                    match (row.inherit, row.parent_id) {
                        (true, Some(parent)) if self.assume_no_inherit != Some(id) => {
                            self.eval(parent, p, depth + 1, walk).await?
                        }
                        _ => None,
                    }
                }
                Term::Arrow(rel, p) => {
                    let targets = self.resource_subjects(id, &rel).await?;
                    let mut best_g = None;
                    for (sid, srel, exp) in targets {
                        if !srel.is_empty() {
                            continue;
                        }
                        let g = self
                            .eval(sid, p.clone(), depth + 1, false)
                            .await?
                            .map(|g| g.and_expiry(exp));
                        best_g = best(best_g, g);
                    }
                    best_g
                }
            };
            acc = best(acc, g);
        }
        Ok(acc)
    }

    fn computed(&self, type_name: &str, name: &str) -> Option<Grant> {
        // [R5] core.tenant#member: proj_principals.kind = member AND status = active (status
        // was checked when the principal was resolved). Guests are never members.
        if type_name == CORE_TENANT && name == COMPUTED_MEMBER && self.subjects.member {
            Some(Grant(None))
        } else {
            None
        }
    }

    async fn relation(
        &mut self,
        id: Uuid,
        rel: &str,
        depth: usize,
    ) -> Result<Option<Grant>, DbError> {
        let s = self.subjects;
        let direct: Vec<(Option<i64>,)> = sqlx::query_as(
            "SELECT CASE WHEN expires_at IS NULL THEN NULL ELSE floor(extract(epoch FROM expires_at) * 1000)::bigint END \
             FROM proj_tuples WHERE tenant_id = $1 AND resource_id = $2 AND relation = $3 \
               AND ((subject_kind = 'user' AND subject_id = $4 AND subject_relation = '') \
                 OR (subject_kind = 'group' AND subject_id = ANY($5) AND subject_relation = 'member') \
                 OR (subject_kind = 'link' AND subject_id = $6 AND subject_relation = '')) \
               AND (expires_at IS NULL OR expires_at > now()) LIMIT $7",
        )
        .bind(self.tenant)
        .bind(id)
        .bind(rel)
        .bind(s.user)
        .bind(&s.groups)
        .bind(s.link)
        .bind(self.budget.limit())
        .fetch_all(self.tx.conn())
        .await?;
        self.budget.charge(direct.len())?;
        let mut acc = None;
        for (exp,) in direct {
            acc = best(acc, Some(Grant(exp)));
        }
        if matches!(acc, Some(Grant(None))) {
            return Ok(acc);
        }
        // Subject sets: resource:<id>#<relation>.
        for (sid, srel, exp) in self.resource_subjects(id, rel).await? {
            if srel.is_empty() {
                continue;
            }
            let g = self
                .eval(sid, srel, depth + 1, false)
                .await?
                .map(|g| g.and_expiry(exp));
            acc = best(acc, g);
        }
        Ok(acc)
    }

    /// Unexpired `resource` subjects of `rel` on `id`: (subject id, subject relation, expiry).
    async fn resource_subjects(
        &mut self,
        id: Uuid,
        rel: &str,
    ) -> Result<Vec<(Uuid, String, Option<i64>)>, DbError> {
        let rows: Vec<(Uuid, String, Option<i64>)> = sqlx::query_as(
            "SELECT subject_id, subject_relation, \
                    CASE WHEN expires_at IS NULL THEN NULL ELSE floor(extract(epoch FROM expires_at) * 1000)::bigint END \
             FROM proj_tuples WHERE tenant_id = $1 AND resource_id = $2 AND relation = $3 \
               AND subject_kind = 'resource' AND (expires_at IS NULL OR expires_at > now()) LIMIT $4",
        )
        .bind(self.tenant)
        .bind(id)
        .bind(rel)
        .bind(self.budget.limit())
        .fetch_all(self.tx.conn())
        .await?;
        self.budget.charge(rows.len())?;
        Ok(rows)
    }

    /// Whether the principal's subjects hold `rel` directly on `id` (no subject sets).
    pub async fn relation_direct(&mut self, id: Uuid, rel: &str) -> Result<bool, DbError> {
        Ok(self.relation(id, rel, 0).await?.is_some())
    }

    /// Whether any subject of the principal has a (live) tuple on `id`; used by lookup.
    pub async fn has_direct_tuple(&mut self, id: Uuid) -> Result<bool, DbError> {
        let s = self.subjects;
        let n: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM proj_tuples WHERE tenant_id = $1 AND resource_id = $2 \
               AND ((subject_kind = 'user' AND subject_id = $3) \
                 OR (subject_kind = 'group' AND subject_id = ANY($4)) \
                 OR (subject_kind = 'link' AND subject_id = $5)) \
               AND (expires_at IS NULL OR expires_at > now()) LIMIT 1",
        )
        .bind(self.tenant)
        .bind(id)
        .bind(s.user)
        .bind(&s.groups)
        .bind(s.link)
        .fetch_optional(self.tx.conn())
        .await?;
        self.budget.charge(1)?;
        Ok(n.is_some())
    }
}

/// §8.1 `role_above_own`: whether the principal holds one of `relations` directly (its
/// user, groups or link subject) on `resource` or on an ancestor reached through inheritance
/// (up to the first `inherit = false` or the space root, depth ≤ 256).
pub(crate) async fn holds_on_chain(
    tx: &mut DomainTx,
    st: &StateSnapshot,
    principal: &Principal,
    resource: ResourceId,
    relations: &[String],
    schemas: &SchemaCache,
    max_rows: u32,
) -> Result<bool, DbError> {
    let tenant = *st.tenant.as_uuid();
    let mut budget = Budget::new(max_rows);
    let subjects = match resolve_principal(tx, tenant, principal, &mut budget).await? {
        PrincipalState::Denied => return Ok(false),
        PrincipalState::Active(s) => s,
    };
    let mut ev = Eval::new(
        tx,
        tenant,
        &subjects,
        st.members_create_shared_spaces,
        budget,
        schemas,
    );
    let mut id = *resource.as_uuid();
    for _ in 0..=MAX_DEPTH {
        let Some(row) = ev.resource(id).await? else {
            return Ok(false);
        };
        if row.state != "active" && row.state != "trashed" {
            return Ok(false);
        }
        let Some((_, schema)) = ev.schema(&row.type_name).await? else {
            return Ok(false);
        };
        for r in relations {
            if schema.relations.contains_key(r) && ev.relation_direct(id, r).await? {
                return Ok(true);
            }
        }
        match (row.inherit, row.parent_id) {
            (true, Some(p)) => id = p,
            _ => return Ok(false),
        }
    }
    Err(complexity())
}

/// Run one full check on an open snapshot (state already read and satisfied).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn check_in_tx(
    tx: &mut DomainTx,
    st: &StateSnapshot,
    principal: &Principal,
    resource: ResourceId,
    permission: &str,
    schemas: &SchemaCache,
    max_rows: u32,
    cache_ttl_ms: i64,
) -> Result<Decision, DbError> {
    check_in_tx_opts(
        tx,
        st,
        principal,
        resource,
        permission,
        schemas,
        max_rows,
        cache_ttl_ms,
        false,
    )
    .await
}

/// [`check_in_tx`]; `exempt_target`: evaluate the target with lifecycle visibility ignored
/// (rev 12 (1), purge executor only).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn check_in_tx_opts(
    tx: &mut DomainTx,
    st: &StateSnapshot,
    principal: &Principal,
    resource: ResourceId,
    permission: &str,
    schemas: &SchemaCache,
    max_rows: u32,
    cache_ttl_ms: i64,
    exempt_target: bool,
) -> Result<Decision, DbError> {
    check_in_tx_full(
        tx,
        st,
        principal,
        resource,
        permission,
        schemas,
        max_rows,
        cache_ttl_ms,
        exempt_target,
        false,
    )
    .await
}

/// [`check_in_tx_opts`]; `no_inherit_target`: evaluate as if the target had `inherit =
/// false` (§8.1 `would_lock_out`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn check_in_tx_full(
    tx: &mut DomainTx,
    st: &StateSnapshot,
    principal: &Principal,
    resource: ResourceId,
    permission: &str,
    schemas: &SchemaCache,
    max_rows: u32,
    cache_ttl_ms: i64,
    exempt_target: bool,
    no_inherit_target: bool,
) -> Result<Decision, DbError> {
    let tenant = *st.tenant.as_uuid();
    let mut budget = Budget::new(max_rows);
    let deny = |inputs: Vec<DecisionInput>, schema_version: Option<SchemaVersion>| {
        Ok(st.decision(false, None, inputs, schema_version, cache_ttl_ms))
    };
    // [R6] link cap: links never get anything beyond view, comment, edit.
    if principal.is_link() && !LINK_ALLOWED_PERMISSIONS.contains(&permission) {
        return deny(Vec::new(), None);
    }
    let subjects = match resolve_principal(tx, tenant, principal, &mut budget).await? {
        PrincipalState::Denied => return deny(Vec::new(), None),
        PrincipalState::Active(s) => s,
    };
    let mut ev = Eval::new(
        tx,
        tenant,
        &subjects,
        st.members_create_shared_spaces,
        budget,
        schemas,
    );
    if exempt_target {
        ev.lifecycle_exempt = Some(*resource.as_uuid());
    }
    if no_inherit_target {
        ev.assume_no_inherit = Some(*resource.as_uuid());
    }
    let grant = ev
        .eval(*resource.as_uuid(), permission.to_owned(), 0, true)
        .await?;
    let schema_version = match ev.resource(*resource.as_uuid()).await? {
        Some(r) => ev.schema(&r.type_name).await?.map(|(v, _)| v),
        None => None,
    };
    let mut inputs = Vec::with_capacity(ev.walked.len());
    for (id, row) in ev.walked.values() {
        inputs.push(DecisionInput {
            resource_id: ResourceId::from_uuid(*id).map_err(|e| DbError::Invalid(e.to_string()))?,
            acl_version: u64::try_from(row.acl_version).unwrap_or(0),
            generation: u64::try_from(row.generation).unwrap_or(0),
            inherit: row.inherit,
            state: row.state.clone(),
        });
    }
    match grant {
        Some(g) => Ok(st.decision(true, g.0, inputs, schema_version, cache_ttl_ms)),
        None => deny(inputs, schema_version),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_combination() {
        assert_eq!(best(None, Some(Grant(Some(5)))), Some(Grant(Some(5))));
        assert_eq!(
            best(Some(Grant(Some(5))), Some(Grant(Some(9)))),
            Some(Grant(Some(9)))
        );
        assert_eq!(
            best(Some(Grant(Some(5))), Some(Grant(None))),
            Some(Grant(None))
        );
        assert_eq!(Grant(None).and_expiry(Some(3)), Grant(Some(3)));
        assert_eq!(Grant(Some(7)).and_expiry(Some(3)), Grant(Some(3)));
        assert_eq!(Grant(Some(2)).and_expiry(None), Grant(Some(2)));
    }

    #[test]
    fn budget_detects_overrun() {
        let mut b = Budget::new(3);
        assert_eq!(b.limit(), 4);
        b.charge(3).unwrap();
        assert_eq!(b.limit(), 1);
        assert!(b.charge(1).is_err());
    }
}

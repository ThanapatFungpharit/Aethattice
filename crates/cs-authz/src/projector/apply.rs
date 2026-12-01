//! Application of one decoded event to the projection, inside the projector's authz
//! transaction (M2 contract §6.1, §6.5). Returns the revocation records (and epoch bumps) the
//! same transaction must append.

use super::event::{Event, LinkChange, PolicyValues, ShareChange, Summary, Tuple};
use crate::feed::{Affected, RecordKind, RecordSpec};
use cs_db::{DbError, DomainTx};
use std::collections::{BTreeSet, HashSet, VecDeque};
use uuid::Uuid;

/// Group closure limits (M1: depth 32, members 10,000; erratum C13 policies
/// `group_max_depth`, `group_max_closure`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosureLimits {
    pub max_depth: usize,
    pub max_closure: usize,
}

impl Default for ClosureLimits {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_closure: 10_000,
        }
    }
}

/// What the transaction must append after applying the event.
#[derive(Debug, Clone)]
pub(crate) enum Emit {
    Record(RecordSpec),
    /// Increment the tenant epoch (emits its own `epoch` record).
    EpochBump(RecordSpec),
}

/// Context of the event being applied.
#[derive(Debug, Clone)]
pub(crate) struct ApplyCtx {
    pub tenant: Uuid,
    pub partition: i32,
    /// Source position of the event (= the new applied position).
    pub position: i64,
    /// Template carrying event ID, source and commit time for every record.
    pub template: RecordSpec,
    pub limits: ClosureLimits,
}

impl ApplyCtx {
    fn record(&self, kind: RecordKind, affected: Affected, version: Option<i64>) -> Emit {
        let mut s = self.template.clone();
        s.kind = kind;
        s.affected = affected;
        s.new_generation_or_version = version;
        Emit::Record(s)
    }
}

const SUBJECT_KINDS: [&str; 5] = ["user", "group", "link", "resource", "service"];
const STATES: [&str; 5] = ["creating", "active", "trashed", "purging", "purged"];

fn invalid(m: impl Into<String>) -> DbError {
    DbError::Invalid(m.into())
}

pub(crate) async fn upsert_resource(
    tx: &mut DomainTx,
    tenant: Uuid,
    resource: Uuid,
    s: &Summary,
    partition: i32,
    position: i64,
) -> Result<(), DbError> {
    if !STATES.contains(&s.state.as_str()) {
        return Err(invalid(format!("unknown resource state {}", s.state)));
    }
    sqlx::query(
        "INSERT INTO proj_resources (tenant_id, resource_id, type_name, parent_id, space_id, inherit, \
           acl_version, generation, state, source_partition, source_position, version) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 1) \
         ON CONFLICT (tenant_id, resource_id) DO UPDATE SET type_name = EXCLUDED.type_name, \
           parent_id = EXCLUDED.parent_id, space_id = EXCLUDED.space_id, inherit = EXCLUDED.inherit, \
           acl_version = EXCLUDED.acl_version, generation = EXCLUDED.generation, state = EXCLUDED.state, \
           source_partition = EXCLUDED.source_partition, source_position = EXCLUDED.source_position, \
           version = proj_resources.version + 1, updated_at = now()",
    )
    .bind(tenant)
    .bind(resource)
    .bind(&s.type_name)
    .bind(s.parent_id)
    .bind(s.space_id)
    .bind(s.inherit)
    .bind(s.acl_version)
    .bind(s.generation)
    .bind(&s.state)
    .bind(partition)
    .bind(position)
    .execute(tx.conn())
    .await?;
    Ok(())
}

pub(crate) async fn upsert_tuple(
    tx: &mut DomainTx,
    tenant: Uuid,
    resource: Uuid,
    t: &Tuple,
) -> Result<(), DbError> {
    if !SUBJECT_KINDS.contains(&t.subject.kind.as_str()) {
        return Err(invalid(format!("unknown subject kind {}", t.subject.kind)));
    }
    sqlx::query(
        "INSERT INTO proj_tuples (tenant_id, resource_id, relation, subject_kind, subject_id, subject_relation, share_id, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $8::bigint IS NULL THEN NULL ELSE to_timestamp($8::bigint / 1000000.0) END) \
         ON CONFLICT (tenant_id, resource_id, relation, subject_kind, subject_id, subject_relation) \
         DO UPDATE SET share_id = EXCLUDED.share_id, expires_at = EXCLUDED.expires_at, updated_at = now()",
    )
    .bind(tenant)
    .bind(resource)
    .bind(&t.relation)
    .bind(&t.subject.kind)
    .bind(t.subject.id)
    .bind(&t.subject.relation)
    .bind(t.share_id)
    .bind(t.expires_at_us)
    .execute(tx.conn())
    .await?;
    sqlx::query(
        "INSERT INTO proj_subject_index (tenant_id, subject_kind, subject_id, resource_id, relation, subject_relation, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $7::bigint IS NULL THEN NULL ELSE to_timestamp($7::bigint / 1000000.0) END) \
         ON CONFLICT (tenant_id, subject_kind, subject_id, resource_id, relation, subject_relation) \
         DO UPDATE SET expires_at = EXCLUDED.expires_at",
    )
    .bind(tenant)
    .bind(&t.subject.kind)
    .bind(t.subject.id)
    .bind(resource)
    .bind(&t.relation)
    .bind(&t.subject.relation)
    .bind(t.expires_at_us)
    .execute(tx.conn())
    .await?;
    Ok(())
}

async fn delete_tuple(
    tx: &mut DomainTx,
    tenant: Uuid,
    resource: Uuid,
    relation: &str,
    kind: &str,
    subject: Uuid,
    subject_relation: &str,
) -> Result<(), DbError> {
    sqlx::query(
        "DELETE FROM proj_tuples WHERE tenant_id = $1 AND resource_id = $2 AND relation = $3 \
           AND subject_kind = $4 AND subject_id = $5 AND subject_relation = $6",
    )
    .bind(tenant)
    .bind(resource)
    .bind(relation)
    .bind(kind)
    .bind(subject)
    .bind(subject_relation)
    .execute(tx.conn())
    .await?;
    sqlx::query(
        "DELETE FROM proj_subject_index WHERE tenant_id = $1 AND subject_kind = $2 AND subject_id = $3 \
           AND resource_id = $4 AND relation = $5 AND subject_relation = $6",
    )
    .bind(tenant)
    .bind(kind)
    .bind(subject)
    .bind(resource)
    .bind(relation)
    .bind(subject_relation)
    .execute(tx.conn())
    .await?;
    Ok(())
}

async fn apply_delta(
    tx: &mut DomainTx,
    tenant: Uuid,
    resource: Uuid,
    added: &[Tuple],
    removed: &[Tuple],
) -> Result<(), DbError> {
    for t in removed {
        delete_tuple(
            tx,
            tenant,
            resource,
            &t.relation,
            &t.subject.kind,
            t.subject.id,
            &t.subject.relation,
        )
        .await?;
    }
    for t in added {
        upsert_tuple(tx, tenant, resource, t).await?;
    }
    Ok(())
}

/// Drop every tuple of a purged resource (§5.5 "the authz projection drops tuples").
async fn drop_tuples(tx: &mut DomainTx, tenant: Uuid, resource: Uuid) -> Result<(), DbError> {
    let rows: Vec<(String, String, Uuid, String)> = sqlx::query_as(
        "SELECT relation, subject_kind, subject_id, subject_relation FROM proj_tuples \
         WHERE tenant_id = $1 AND resource_id = $2",
    )
    .bind(tenant)
    .bind(resource)
    .fetch_all(tx.conn())
    .await?;
    for (rel, kind, sid, srel) in rows {
        delete_tuple(tx, tenant, resource, &rel, &kind, sid, &srel).await?;
    }
    Ok(())
}

async fn raise_acl_version(
    tx: &mut DomainTx,
    tenant: Uuid,
    resource: Uuid,
    acl_version: i64,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE proj_resources SET acl_version = $3, version = version + 1, updated_at = now() \
         WHERE tenant_id = $1 AND resource_id = $2 AND acl_version < $3",
    )
    .bind(tenant)
    .bind(resource)
    .bind(acl_version)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Users transitively below `member` (itself when it is a user). Returns (users, over_limit).
async fn users_below(
    tx: &mut DomainTx,
    tenant: Uuid,
    kind: &str,
    member: Uuid,
    limits: ClosureLimits,
) -> Result<(BTreeSet<Uuid>, bool), DbError> {
    let mut users = BTreeSet::new();
    if kind == "user" {
        users.insert(member);
        return Ok((users, false));
    }
    let mut seen: HashSet<Uuid> = HashSet::from([member]);
    let mut q: VecDeque<(Uuid, usize)> = VecDeque::from([(member, 0)]);
    let mut over = false;
    while let Some((g, d)) = q.pop_front() {
        let rows: Vec<(String, Uuid)> = sqlx::query_as(
            "SELECT member_kind, member_id FROM proj_group_edges WHERE tenant_id = $1 AND group_id = $2",
        )
        .bind(tenant)
        .bind(g)
        .fetch_all(tx.conn())
        .await?;
        for (k, m) in rows {
            if k == "user" {
                users.insert(m);
                if users.len() > limits.max_closure {
                    return Ok((users, true));
                }
            } else if seen.insert(m) {
                if d + 1 > limits.max_depth {
                    over = true;
                    continue;
                }
                q.push_back((m, d + 1));
            }
        }
    }
    Ok((users, over))
}

/// Groups containing `user` transitively. Returns (groups, over_limit).
pub(crate) async fn groups_above(
    tx: &mut DomainTx,
    tenant: Uuid,
    user: Uuid,
    limits: ClosureLimits,
) -> Result<(BTreeSet<Uuid>, bool), DbError> {
    let mut groups = BTreeSet::new();
    let mut frontier = vec![user];
    let mut depth = 0usize;
    while !frontier.is_empty() {
        let rows: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT group_id FROM proj_group_edges WHERE tenant_id = $1 AND member_id = ANY($2)",
        )
        .bind(tenant)
        .bind(&frontier)
        .fetch_all(tx.conn())
        .await?;
        let next: Vec<Uuid> = rows.into_iter().filter(|g| groups.insert(*g)).collect();
        if next.is_empty() {
            break;
        }
        depth += 1;
        if depth > limits.max_depth || groups.len() > limits.max_closure {
            return Ok((groups, true));
        }
        frontier = next;
    }
    Ok((groups, false))
}

/// Recompute and store the closure of `user` (§6.1): replace its closure rows with a new
/// `closure_generation`; an over-limit closure is marked `over_limit` (checks then fail with
/// `group_complexity_limit`, never a partial allow, 6.4-11).
pub(crate) async fn store_closure(
    tx: &mut DomainTx,
    tenant: Uuid,
    user: Uuid,
    groups: &BTreeSet<Uuid>,
    over: bool,
) -> Result<(), DbError> {
    let cgen: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(closure_generation), 0) + 1 FROM ( \
           SELECT closure_generation FROM proj_group_closure WHERE tenant_id = $1 AND principal_id = $2 \
           UNION ALL SELECT closure_generation FROM proj_principals WHERE tenant_id = $1 AND principal_id = $2) g",
    )
    .bind(tenant)
    .bind(user)
    .fetch_one(tx.conn())
    .await?;
    sqlx::query("DELETE FROM proj_group_closure WHERE tenant_id = $1 AND principal_id = $2")
        .bind(tenant)
        .bind(user)
        .execute(tx.conn())
        .await?;
    let gs: Vec<Uuid> = groups.iter().copied().collect();
    if !gs.is_empty() {
        sqlx::query(
            "INSERT INTO proj_group_closure (tenant_id, principal_id, group_id, closure_generation) \
             SELECT $1, $2, g, $3 FROM UNNEST($4::uuid[]) AS g",
        )
        .bind(tenant)
        .bind(user)
        .bind(cgen)
        .bind(&gs)
        .execute(tx.conn())
        .await?;
    }
    sqlx::query(
        "UPDATE proj_principals SET closure_generation = $3, closure_state = $4, version = version + 1, updated_at = now() \
         WHERE tenant_id = $1 AND principal_id = $2",
    )
    .bind(tenant)
    .bind(user)
    .bind(cgen)
    .bind(if over { "over_limit" } else { "ok" })
    .execute(tx.conn())
    .await?;
    if over {
        tracing::error!(
            target: "cs_authz::projector",
            alert = "group_closure_over_limit",
            tenant_id = %tenant,
            principal_id = %user,
            "group closure over limit in the projection; dependent checks fail closed"
        );
    }
    Ok(())
}

async fn recompute_closures(
    tx: &mut DomainTx,
    tenant: Uuid,
    member_kind: &str,
    member: Uuid,
    limits: ClosureLimits,
) -> Result<(), DbError> {
    let (users, over_below) = users_below(tx, tenant, member_kind, member, limits).await?;
    for u in users {
        let (groups, over) = groups_above(tx, tenant, u, limits).await?;
        store_closure(tx, tenant, u, &groups, over || over_below).await?;
    }
    Ok(())
}

fn link_rank(s: &str) -> u8 {
    match s {
        "anyone" => 2,
        "tenant" => 1,
        _ => 0,
    }
}

/// Apply `e` and return what the transaction must append.
pub(crate) async fn apply(
    tx: &mut DomainTx,
    ctx: &ApplyCtx,
    e: &Event,
) -> Result<Vec<Emit>, DbError> {
    let t = ctx.tenant;
    let mut out = Vec::new();
    match e {
        Event::Resource {
            event_type,
            resource_id,
            summary,
            added,
            removed,
        } => {
            upsert_resource(tx, t, *resource_id, summary, ctx.partition, ctx.position).await?;
            apply_delta(tx, t, *resource_id, added, removed).await?;
            match event_type.as_str() {
                "resource.purged" => {
                    drop_tuples(tx, t, *resource_id).await?;
                    out.push(ctx.record(
                        RecordKind::Resource,
                        Affected::resource(*resource_id),
                        Some(summary.generation),
                    ));
                }
                "resource.moved" | "resource.trashed" | "resource.inherit_changed" => {
                    out.push(ctx.record(
                        RecordKind::Resource,
                        Affected::resource(*resource_id),
                        Some(summary.generation),
                    ));
                }
                "resource.acl_changed" => out.push(ctx.record(
                    RecordKind::Resource,
                    Affected::resource(*resource_id),
                    Some(summary.acl_version),
                )),
                _ => {}
            }
        }
        Event::Share {
            change,
            resource_id,
            acl_version,
            added,
            removed,
        } => {
            apply_delta(tx, t, *resource_id, added, removed).await?;
            raise_acl_version(tx, t, *resource_id, *acl_version).await?;
            if matches!(
                change,
                ShareChange::Updated | ShareChange::Revoked | ShareChange::Expired
            ) {
                out.push(ctx.record(
                    RecordKind::Resource,
                    Affected::resource(*resource_id),
                    Some(*acl_version),
                ));
            }
        }
        Event::Link {
            change,
            resource_id,
            link_share_id,
            audience,
            expires_at_us,
            state,
            version,
            acl_version,
            added,
            removed,
        } => {
            sqlx::query(
                "INSERT INTO proj_link_shares (tenant_id, link_share_id, resource_id, audience, state, expires_at, version) \
                 VALUES ($1, $2, $3, $4, $5, CASE WHEN $6::bigint IS NULL THEN NULL ELSE to_timestamp($6::bigint / 1000000.0) END, $7) \
                 ON CONFLICT (tenant_id, link_share_id) DO UPDATE SET resource_id = EXCLUDED.resource_id, \
                   audience = EXCLUDED.audience, state = EXCLUDED.state, expires_at = EXCLUDED.expires_at, \
                   version = EXCLUDED.version, updated_at = now()",
            )
            .bind(t)
            .bind(link_share_id)
            .bind(resource_id)
            .bind(audience)
            .bind(state)
            .bind(expires_at_us)
            .bind(version.max(&1))
            .execute(tx.conn())
            .await?;
            apply_delta(tx, t, *resource_id, added, removed).await?;
            raise_acl_version(tx, t, *resource_id, *acl_version).await?;
            if !matches!(change, LinkChange::Created) {
                out.push(ctx.record(
                    RecordKind::Link,
                    Affected::link(*link_share_id),
                    Some(*version),
                ));
            }
        }
        Event::UserCreated {
            user_id,
            kind,
            status,
        } => {
            sqlx::query(
                "INSERT INTO proj_principals (tenant_id, principal_id, status, kind, membership_version, version) \
                 VALUES ($1, $2, $3, $4, 0, 1) \
                 ON CONFLICT (tenant_id, principal_id) DO UPDATE SET status = EXCLUDED.status, kind = EXCLUDED.kind, \
                   version = proj_principals.version + 1, updated_at = now()",
            )
            .bind(t)
            .bind(user_id)
            .bind(status)
            .bind(kind)
            .execute(tx.conn())
            .await?;
            // Memberships projected before the user row (other partitions) already wrote
            // closure rows; record the closure state on the new row.
            let (groups, over) = groups_above(tx, t, *user_id, ctx.limits).await?;
            store_closure(tx, t, *user_id, &groups, over).await?;
        }
        Event::UserStatus { user_id, status } => {
            let prev: Option<String> = sqlx::query_scalar(
                "SELECT status FROM proj_principals WHERE tenant_id = $1 AND principal_id = $2 FOR UPDATE",
            )
            .bind(t)
            .bind(user_id)
            .fetch_optional(tx.conn())
            .await?;
            let Some(prev) = prev else {
                return Err(invalid("status change for a user not in the projection"));
            };
            sqlx::query(
                "UPDATE proj_principals SET status = $3, version = version + 1, updated_at = now() \
                 WHERE tenant_id = $1 AND principal_id = $2",
            )
            .bind(t)
            .bind(user_id)
            .bind(status)
            .execute(tx.conn())
            .await?;
            if status != "active" && prev != *status {
                out.push(ctx.record(RecordKind::Principal, Affected::user(*user_id), None));
            }
        }
        Event::Membership {
            group_id,
            member_id,
            member_kind,
            removed,
        } => {
            if *removed {
                sqlx::query(
                    "DELETE FROM proj_group_edges WHERE tenant_id = $1 AND group_id = $2 AND member_kind = $3 AND member_id = $4",
                )
                .bind(t)
                .bind(group_id)
                .bind(member_kind)
                .bind(member_id)
                .execute(tx.conn())
                .await?;
            } else {
                sqlx::query(
                    "INSERT INTO proj_group_edges (tenant_id, group_id, member_kind, member_id) VALUES ($1, $2, $3, $4) \
                     ON CONFLICT DO NOTHING",
                )
                .bind(t)
                .bind(group_id)
                .bind(member_kind)
                .bind(member_id)
                .execute(tx.conn())
                .await?;
            }
            recompute_closures(tx, t, member_kind, *member_id, ctx.limits).await?;
            if *removed {
                out.push(ctx.record(RecordKind::Group, Affected::group(*group_id), None));
            }
        }
        Event::SessionRevoked { session_id } => {
            out.push(ctx.record(RecordKind::Session, Affected::session(*session_id), None))
        }
        Event::CredentialsChanged { user_id } => {
            out.push(ctx.record(RecordKind::Principal, Affected::user(*user_id), None))
        }
        Event::PolicyChanged(PolicyValues {
            link_sharing,
            members_create_shared_spaces,
        }) => {
            let prev: Option<(String, bool)> = sqlx::query_as(
                "SELECT link_sharing, members_create_shared_spaces FROM proj_tenant_policies WHERE tenant_id = $1 FOR UPDATE",
            )
            .bind(t)
            .fetch_optional(tx.conn())
            .await?;
            let (pl, pm) = prev.unwrap_or_else(|| ("tenant".to_owned(), true));
            sqlx::query(
                "INSERT INTO proj_tenant_policies (tenant_id, link_sharing, members_create_shared_spaces, version) \
                 VALUES ($1, $2, $3, 1) ON CONFLICT (tenant_id) DO UPDATE SET link_sharing = EXCLUDED.link_sharing, \
                   members_create_shared_spaces = EXCLUDED.members_create_shared_spaces, \
                   version = proj_tenant_policies.version + 1, updated_at = now()",
            )
            .bind(t)
            .bind(link_sharing)
            .bind(members_create_shared_spaces)
            .execute(tx.conn())
            .await?;
            // [R4] tightening: link audience lowered, or members lose shared-space creation.
            let tighter =
                link_rank(link_sharing) < link_rank(&pl) || (pm && !*members_create_shared_spaces);
            if tighter {
                out.push(ctx.record(RecordKind::TenantPolicy, Affected::tenant(t), None));
                let mut s = ctx.template.clone();
                s.kind = RecordKind::Epoch;
                out.push(Emit::EpochBump(s));
            }
        }
        Event::NoEffect => {}
    }
    Ok(out)
}

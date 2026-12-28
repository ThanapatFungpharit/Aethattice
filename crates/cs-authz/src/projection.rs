//! Applying one source event to the projection (spec §6.1; M2 contract §1.2, §2.1).
//!
//! [`plan`] reads what the event meets and works out the new rows and what is revoked; [`Plan::write`]
//! only writes. Records have to be signed between the two. Nothing changes the projection meanwhile:
//! the fenced writer is the only one that writes it and applies one event after another. [`Several`]
//! does the same for many events in one transaction, with few statements.

use crate::error::AuthzError;
use crate::event::{EdgeChange, Event, MemberKind, MembershipChange, ResourceChange};
use crate::feed::{Revocation, RevocationKind};
use cs_db::{DbError, DomainTx};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;

/// Where an event stands in its source partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub tenant: Uuid,
    pub cluster: Uuid,
    pub partition: i32,
    pub sequence: i64,
}

/// The writes of one event.
#[derive(Debug, Default)]
pub struct Plan {
    change: Change,
    pub revocations: Vec<Revocation>,
}

#[derive(Debug, Default)]
enum Change {
    /// Nothing to write, or the projection is already at or past this event.
    #[default]
    None,
    Resource {
        after: ResourceChange,
        schema_version: i32,
    },
    Principal {
        id: Uuid,
        kind: String,
        status: String,
        generation: i64,
    },
    Session {
        id: Uuid,
        principal: Uuid,
        generation: i64,
    },
    Group {
        id: Uuid,
        membership_version: i64,
    },
    Membership {
        edge: MembershipChange,
        /// The new `closure_generation` of the group and of every group that contains it.
        generations: BTreeMap<Uuid, i64>,
        gained: BTreeMap<Uuid, Vec<Uuid>>,
        lost: BTreeMap<Uuid, Vec<Uuid>>,
    },
}

fn revoked(kind: RevocationKind, affected_id: Uuid, new_generation: i64) -> Vec<Revocation> {
    vec![Revocation {
        kind,
        affected_id,
        new_generation,
    }]
}

fn inapplicable(message: impl Into<String>) -> AuthzError {
    AuthzError::Event(message.into())
}

/// Work out what `event` changes. `tx` may be a read-only snapshot.
pub async fn plan(
    tx: &mut DomainTx,
    position: Position,
    event: &Event,
) -> Result<Plan, AuthzError> {
    match event {
        Event::NoEffect
        | Event::TenantCreated
        | Event::SetupCompleted(_)
        | Event::BucketingCandidate { .. } => Ok(Plan::default()),
        Event::Resource(after) => plan_resource(tx, position, after).await,
        Event::UserCreated(created) => {
            let id = created.user_id.into_uuid();
            if principal(tx, position.tenant, id).await?.is_some() {
                return Ok(Plan::default());
            }
            Ok(Plan {
                change: Change::Principal {
                    id,
                    kind: created.kind.clone(),
                    status: created.status.clone(),
                    generation: 1,
                },
                revocations: Vec::new(),
            })
        }
        Event::UserStatus { user, status } => {
            let before = known_principal(tx, position.tenant, *user).await?;
            if before.sequence >= position.sequence {
                return Ok(Plan::default());
            }
            let narrows = before.status == "active" && status != "active";
            Ok(principal_plan(*user, before, status.clone(), narrows))
        }
        Event::CredentialsChanged { user } => {
            let before = known_principal(tx, position.tenant, *user).await?;
            if before.sequence >= position.sequence {
                return Ok(Plan::default());
            }
            let status = before.status.clone();
            Ok(principal_plan(*user, before, status, true))
        }
        Event::SessionRevoked {
            user,
            session,
            generation,
        } => Ok(Plan {
            change: Change::Session {
                id: *session,
                principal: *user,
                generation: *generation,
            },
            revocations: revoked(RevocationKind::Session, *session, *generation),
        }),
        Event::GroupCreated {
            group,
            membership_version,
        } => Ok(Plan {
            change: Change::Group {
                id: *group,
                membership_version: *membership_version,
            },
            revocations: Vec::new(),
        }),
        Event::Membership(edge) => plan_membership(tx, position.tenant, edge).await,
    }
}

/// The version of a type's schema that new projected rows get.
pub(crate) async fn schema_version(
    tx: &mut DomainTx,
    type_name: &str,
) -> Result<Option<i32>, DbError> {
    let sql = "SELECT max(schema_version) FROM schemas WHERE type_name = $1";
    let found = sqlx::query_scalar(sql).bind(type_name);
    Ok(found.fetch_one(tx.conn()).await?)
}

/// `(source_version, generation, acl_version)` of a projected resource.
type Known = (i64, i64, i64);

async fn plan_resource(
    tx: &mut DomainTx,
    position: Position,
    after: &ResourceChange,
) -> Result<Plan, AuthzError> {
    let schema_version = schema_version(tx, &after.type_name).await?;
    let before: Option<Known> = sqlx::query_as(
        "SELECT source_version, generation, acl_version FROM proj_resources \
         WHERE tenant_id = $1 AND resource_id = $2",
    )
    .bind(position.tenant)
    .bind(after.resource_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(DbError::from)?;
    change_of(before, after, schema_version)
}

/// What `after` changes of a resource that is projected as `before`.
fn change_of(
    before: Option<Known>,
    after: &ResourceChange,
    schema_version: Option<i32>,
) -> Result<Plan, AuthzError> {
    let schema_version = schema_version
        .ok_or_else(|| inapplicable(format!("type {} has no schema", after.type_name)))?;
    let revocations = match before {
        None => Vec::new(),
        Some((version, _, _)) if version >= after.version => return Ok(Plan::default()),
        // The resource's own generation covers its subtree, and with it any change of its tuples.
        Some((_, generation, _)) if after.generation > generation || after.state == "purged" => {
            revoked(
                RevocationKind::Resource,
                after.resource_id,
                after.generation,
            )
        }
        Some((_, _, acl_version)) if after.acl_version > acl_version => {
            revoked(RevocationKind::Acl, after.resource_id, after.acl_version)
        }
        Some(_) => Vec::new(),
    };
    Ok(Plan {
        change: Change::Resource {
            after: after.clone(),
            schema_version,
        },
        revocations,
    })
}

/// A tuple's key: tenant, resource, relation, subject kind, subject, subject relation.
type TupleKey = (Uuid, Uuid, String, String, Uuid, String);

/// Several events in one transaction, in their order. Rows of resources are read with one statement
/// per tenant, and written with one for all by [`Several::flush`].
#[derive(Debug, Default)]
pub struct Several {
    schemas: HashMap<String, i32>,
    known: HashMap<(Uuid, Uuid), Known>,
    resources: BTreeMap<(Uuid, Uuid), (Position, ResourceChange, i32)>,
    /// The expiry, and whether the resource is a space.
    tuples: BTreeMap<TupleKey, (Option<i64>, bool)>,
}

impl Several {
    /// Read what `events` meet.
    pub async fn read(
        tx: &mut DomainTx,
        events: impl Iterator<Item = (Position, &Event)>,
    ) -> Result<Self, DbError> {
        let mut types = BTreeSet::new();
        let mut resources: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
        for (position, event) in events {
            if let Event::Resource(after) = event {
                types.insert(after.type_name.clone());
                let of_tenant = resources.entry(position.tenant).or_default();
                of_tenant.insert(after.resource_id);
            }
        }
        let mut several = Self::default();
        if resources.is_empty() {
            return Ok(several);
        }
        let schemas: Vec<(String, i32)> = sqlx::query_as(
            "SELECT type_name, max(schema_version) FROM schemas WHERE type_name = ANY($1) \
             GROUP BY type_name",
        )
        .bind(types.into_iter().collect::<Vec<_>>())
        .fetch_all(tx.conn())
        .await?;
        several.schemas = schemas.into_iter().collect();
        for (tenant, ids) in resources {
            let rows: Vec<(Uuid, i64, i64, i64)> = sqlx::query_as(
                "SELECT resource_id, source_version, generation, acl_version FROM proj_resources \
                 WHERE tenant_id = $1 AND resource_id = ANY($2)",
            )
            .bind(tenant)
            .bind(ids.into_iter().collect::<Vec<_>>())
            .fetch_all(tx.conn())
            .await?;
            for (id, version, generation, acl_version) in rows {
                let known = (version, generation, acl_version);
                several.known.insert((tenant, id), known);
            }
        }
        Ok(several)
    }

    /// As [`plan`], after the events that were added.
    pub async fn plan(
        &self,
        tx: &mut DomainTx,
        position: Position,
        event: &Event,
    ) -> Result<Plan, AuthzError> {
        let Event::Resource(after) = event else {
            return plan(tx, position, event).await;
        };
        let before = self.known.get(&(position.tenant, after.resource_id));
        let schema_version = self.schemas.get(&after.type_name);
        change_of(before.copied(), after, schema_version.copied())
    }

    /// Write `plan`, now or with [`Self::flush`].
    pub async fn add(
        &mut self,
        tx: &mut DomainTx,
        position: Position,
        plan: Plan,
    ) -> Result<(), DbError> {
        let Change::Resource {
            after,
            schema_version,
        } = plan.change
        else {
            return plan.write(tx, position).await;
        };
        let key = (position.tenant, after.resource_id);
        let known = (after.version, after.generation, after.acl_version);
        self.known.insert(key, known);
        if after.state == "purged" || !after.tuples_removed.is_empty() {
            self.flush(tx).await?;
            return write_resource(tx, position, &after, schema_version).await;
        }
        for tuple in &after.tuples_added {
            let key = (
                position.tenant,
                after.resource_id,
                tuple.relation.clone(),
                tuple.subject_kind.clone(),
                tuple.subject_id,
                tuple.subject_relation.clone(),
            );
            let on_space = after.type_name == "core.space";
            self.tuples.insert(key, (tuple.expires_at_us, on_space));
        }
        self.resources
            .insert(key, (position, after, schema_version));
        Ok(())
    }

    /// Write what [`Self::add`] has kept.
    pub async fn flush(&mut self, tx: &mut DomainTx) -> Result<(), DbError> {
        let rows: Vec<_> = std::mem::take(&mut self.resources).into_values().collect();
        if !rows.is_empty() {
            fn all<T>(
                rows: &[(Position, ResourceChange, i32)],
                of: impl Fn(&(Position, ResourceChange, i32)) -> T,
            ) -> Vec<T> {
                rows.iter().map(of).collect()
            }
            sqlx::query(
                "INSERT INTO proj_resources (tenant_id, resource_id, parent_id, type_name, \
                 schema_version, state, inherit, acl_version, generation, source_version, \
                 source_cluster, source_partition, source_sequence) \
                 SELECT * FROM unnest($1::uuid[], $2::uuid[], $3::uuid[], $4::text[], $5::int[], \
                 $6::text[], $7::bool[], $8::bigint[], $9::bigint[], $10::bigint[], $11::uuid[], \
                 $12::int[], $13::bigint[]) \
                 ON CONFLICT (tenant_id, resource_id) DO UPDATE SET \
                 parent_id = EXCLUDED.parent_id, schema_version = EXCLUDED.schema_version, \
                 state = EXCLUDED.state, inherit = EXCLUDED.inherit, \
                 acl_version = EXCLUDED.acl_version, generation = EXCLUDED.generation, \
                 source_version = EXCLUDED.source_version, \
                 source_cluster = EXCLUDED.source_cluster, \
                 source_partition = EXCLUDED.source_partition, \
                 source_sequence = EXCLUDED.source_sequence",
            )
            .bind(all(&rows, |row| row.0.tenant))
            .bind(all(&rows, |row| row.1.resource_id))
            .bind(all(&rows, |row| row.1.parent_id))
            .bind(all(&rows, |row| row.1.type_name.clone()))
            .bind(all(&rows, |row| row.2))
            .bind(all(&rows, |row| row.1.state.clone()))
            .bind(all(&rows, |row| row.1.inherit))
            .bind(all(&rows, |row| row.1.acl_version))
            .bind(all(&rows, |row| row.1.generation))
            .bind(all(&rows, |row| row.1.version))
            .bind(all(&rows, |row| row.0.cluster))
            .bind(all(&rows, |row| row.0.partition))
            .bind(all(&rows, |row| row.0.sequence))
            .execute(tx.conn())
            .await?;
        }
        let tuples: Vec<_> = std::mem::take(&mut self.tuples).into_iter().collect();
        if !tuples.is_empty() {
            fn all<T>(
                rows: &[(TupleKey, (Option<i64>, bool))],
                of: impl Fn(&TupleKey, Option<i64>, bool) -> T,
            ) -> Vec<T> {
                let one = |(key, (expires, on_space)): &_| of(key, *expires, *on_space);
                rows.iter().map(one).collect()
            }
            sqlx::query(
                "INSERT INTO proj_tuples (tenant_id, resource_id, relation, subject_kind, \
                 subject_id, subject_relation, expires_at, on_space) \
                 SELECT t.tenant, t.resource, t.relation, t.kind, t.subject, t.of, \
                 timestamptz 'epoch' + t.expires * interval '1 microsecond', t.on_space \
                 FROM unnest($1::uuid[], $2::uuid[], $3::text[], $4::text[], $5::uuid[], \
                 $6::text[], $7::bigint[], $8::bool[]) \
                 AS t (tenant, resource, relation, kind, subject, of, expires, on_space) \
                 ON CONFLICT (tenant_id, resource_id, relation, subject_kind, subject_id, \
                 subject_relation) DO UPDATE SET expires_at = EXCLUDED.expires_at",
            )
            .bind(all(&tuples, |key, _, _| key.0))
            .bind(all(&tuples, |key, _, _| key.1))
            .bind(all(&tuples, |key, _, _| key.2.clone()))
            .bind(all(&tuples, |key, _, _| key.3.clone()))
            .bind(all(&tuples, |key, _, _| key.4))
            .bind(all(&tuples, |key, _, _| key.5.clone()))
            .bind(all(&tuples, |_, expires, _| expires))
            .bind(all(&tuples, |_, _, on_space| on_space))
            .execute(tx.conn())
            .await?;
        }
        Ok(())
    }
}

#[derive(sqlx::FromRow)]
struct Principal {
    kind: String,
    status: String,
    generation: i64,
    #[sqlx(rename = "source_sequence")]
    sequence: i64,
}

async fn principal(
    tx: &mut DomainTx,
    tenant: Uuid,
    id: Uuid,
) -> Result<Option<Principal>, DbError> {
    Ok(sqlx::query_as(
        "SELECT kind, status, generation, source_sequence FROM proj_principals \
         WHERE tenant_id = $1 AND principal_id = $2",
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(tx.conn())
    .await?)
}

async fn known_principal(
    tx: &mut DomainTx,
    tenant: Uuid,
    id: Uuid,
) -> Result<Principal, AuthzError> {
    principal(tx, tenant, id)
        .await?
        .ok_or_else(|| inapplicable("the user was never created"))
}

fn principal_plan(id: Uuid, before: Principal, status: String, narrows: bool) -> Plan {
    let generation = before.generation + i64::from(narrows);
    Plan {
        change: Change::Principal {
            id,
            kind: before.kind,
            status,
            generation,
        },
        revocations: if narrows {
            revoked(RevocationKind::Principal, id, generation)
        } else {
            Vec::new()
        },
    }
}

// ----- groups -----

async fn plan_membership(
    tx: &mut DomainTx,
    tenant: Uuid,
    edge: &MembershipChange,
) -> Result<Plan, AuthzError> {
    let mut affected = groups_above(tx, tenant, edge.group_id, None).await?;
    affected.insert(edge.group_id);
    let ids: Vec<Uuid> = affected.iter().copied().collect();
    let rows: Vec<(Uuid, i64, i64)> = sqlx::query_as(
        "SELECT group_id, membership_version, closure_generation FROM proj_groups \
         WHERE tenant_id = $1 AND group_id = ANY($2)",
    )
    .bind(tenant)
    .bind(&ids)
    .fetch_all(tx.conn())
    .await
    .map_err(DbError::from)?;
    let applied = rows.iter().find(|(id, ..)| *id == edge.group_id);
    match applied {
        None => return Err(inapplicable("the group was never created")),
        Some((_, version, _)) if *version >= edge.membership_version => {
            return Ok(Plan::default());
        }
        Some(_) => {}
    }
    let generations: BTreeMap<Uuid, i64> = rows
        .into_iter()
        .map(|(id, _, generation)| (id, generation + 1))
        .collect();
    // The users the edge brings in: the member, or everyone in the nested group.
    let users = match edge.member_kind {
        MemberKind::User => BTreeSet::from([edge.member_id]),
        MemberKind::Group => closure(tx, tenant, edge.member_id).await?,
    };
    let mut gained = BTreeMap::new();
    let mut lost: BTreeMap<Uuid, Vec<Uuid>> = BTreeMap::new();
    match (edge.change, edge.member_kind) {
        (EdgeChange::Added, _) => {
            if !users.is_empty() {
                let users: Vec<Uuid> = users.into_iter().collect();
                gained.extend(affected.iter().map(|group| (*group, users.clone())));
            }
        }
        // One user: it stays in the groups it still reaches upwards.
        (EdgeChange::Removed, MemberKind::User) => {
            let kept = groups_above(tx, tenant, edge.member_id, Some(edge.group_id)).await?;
            lost.extend(
                affected
                    .difference(&kept)
                    .map(|group| (*group, vec![edge.member_id])),
            );
        }
        // Many users: look at what each group still reaches downwards.
        (EdgeChange::Removed, MemberKind::Group) => {
            let mut members = edges_below(tx, tenant, &affected).await?;
            if let Some((_, nested)) = members.get_mut(&edge.group_id) {
                nested.remove(&edge.member_id);
            }
            for group in &affected {
                let kept = reachable_users(*group, &members);
                let gone: Vec<Uuid> = users.difference(&kept).copied().collect();
                if !gone.is_empty() {
                    lost.insert(*group, gone);
                }
            }
        }
    }
    let revocations = lost
        .keys()
        .filter_map(|group| Some((*group, *generations.get(group)?)))
        .map(|(affected_id, new_generation)| Revocation {
            kind: RevocationKind::Group,
            affected_id,
            new_generation,
        })
        .collect();
    Ok(Plan {
        change: Change::Membership {
            edge: edge.clone(),
            generations,
            gained,
            lost,
        },
        revocations,
    })
}

/// Every group that contains `member`, directly or not. `without` leaves out the direct edge from
/// that group. Source partitions interleave, so the edges may form a cycle for a moment; the walk
/// visits a group once.
pub(crate) async fn groups_above(
    tx: &mut DomainTx,
    tenant: Uuid,
    member: Uuid,
    without: Option<Uuid>,
) -> Result<BTreeSet<Uuid>, DbError> {
    let mut found = BTreeSet::new();
    let mut level = vec![member];
    while !level.is_empty() {
        let parents: Vec<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT member_id, group_id FROM proj_group_members \
             WHERE tenant_id = $1 AND member_id = ANY($2)",
        )
        .bind(tenant)
        .bind(&level)
        .fetch_all(tx.conn())
        .await?;
        level = parents
            .into_iter()
            .filter(|(child, group)| !(*child == member && Some(*group) == without))
            .filter_map(|(_, group)| found.insert(group).then_some(group))
            .collect();
    }
    Ok(found)
}

async fn closure(tx: &mut DomainTx, tenant: Uuid, group: Uuid) -> Result<BTreeSet<Uuid>, DbError> {
    let users: Vec<Uuid> = sqlx::query_scalar(
        "SELECT member_id FROM proj_group_closure WHERE tenant_id = $1 AND group_id = $2",
    )
    .bind(tenant)
    .bind(group)
    .fetch_all(tx.conn())
    .await?;
    Ok(users.into_iter().collect())
}

/// Direct `(users, groups)` of each group.
type Edges = BTreeMap<Uuid, (BTreeSet<Uuid>, BTreeSet<Uuid>)>;

async fn edges_below(
    tx: &mut DomainTx,
    tenant: Uuid,
    roots: &BTreeSet<Uuid>,
) -> Result<Edges, DbError> {
    let mut edges: Edges = roots
        .iter()
        .map(|root| (*root, Default::default()))
        .collect();
    let mut level: Vec<Uuid> = roots.iter().copied().collect();
    while !level.is_empty() {
        let rows: Vec<(Uuid, Uuid, bool)> = sqlx::query_as(
            "SELECT group_id, member_id, member_kind = 'group' FROM proj_group_members \
             WHERE tenant_id = $1 AND group_id = ANY($2)",
        )
        .bind(tenant)
        .bind(&level)
        .fetch_all(tx.conn())
        .await?;
        level.clear();
        for (group, member, is_group) in rows {
            let (users, groups) = edges.entry(group).or_default();
            if !is_group {
                users.insert(member);
                continue;
            }
            groups.insert(member);
            if let std::collections::btree_map::Entry::Vacant(new) = edges.entry(member) {
                new.insert(Default::default());
                level.push(member);
            }
        }
    }
    Ok(edges)
}

fn reachable_users(group: Uuid, edges: &Edges) -> BTreeSet<Uuid> {
    let mut reached = BTreeSet::new();
    let mut visited = BTreeSet::from([group]);
    let mut open = vec![group];
    while let Some(group) = open.pop() {
        if let Some((users, groups)) = edges.get(&group) {
            reached.extend(users);
            open.extend(
                groups
                    .iter()
                    .copied()
                    .filter(|group| visited.insert(*group)),
            );
        }
    }
    reached
}

// ----- writes -----

const ADD_TO_CLOSURE: &str = "INSERT INTO proj_group_closure (tenant_id, group_id, member_id) \
     SELECT $1, $2, member FROM unnest($3::uuid[]) AS member \
     ON CONFLICT (tenant_id, group_id, member_id) DO NOTHING";
const REMOVE_FROM_CLOSURE: &str = "DELETE FROM proj_group_closure \
     WHERE tenant_id = $1 AND group_id = $2 AND member_id = ANY($3)";

/// Compare the stored closure of `groups` with what the direct members give; with `write`, store it
/// and raise the generation of each group. True when all of them were right.
pub(crate) async fn rebuild_closures(
    tx: &mut DomainTx,
    tenant: Uuid,
    groups: &BTreeSet<Uuid>,
    write: bool,
) -> Result<bool, DbError> {
    let edges = edges_below(tx, tenant, groups).await?;
    let mut fits = true;
    for group in groups {
        let wanted = reachable_users(*group, &edges);
        let stored = closure(tx, tenant, *group).await?;
        fits &= wanted == stored;
        if !write {
            continue;
        }
        let gone: Vec<Uuid> = stored.difference(&wanted).copied().collect();
        let new: Vec<Uuid> = wanted.difference(&stored).copied().collect();
        for (statement, users) in [(REMOVE_FROM_CLOSURE, gone), (ADD_TO_CLOSURE, new)] {
            sqlx::query(statement)
                .bind(tenant)
                .bind(group)
                .bind(users)
                .execute(tx.conn())
                .await?;
        }
        sqlx::query(
            "UPDATE proj_groups SET closure_generation = closure_generation + 1 \
             WHERE tenant_id = $1 AND group_id = $2",
        )
        .bind(tenant)
        .bind(group)
        .execute(tx.conn())
        .await?;
    }
    Ok(fits)
}

impl Plan {
    /// Write the rows. The caller has run the writer's fence and advances the applied position in the
    /// same transaction.
    pub async fn write(&self, tx: &mut DomainTx, position: Position) -> Result<(), DbError> {
        let tenant = position.tenant;
        match &self.change {
            Change::None => {}
            Change::Resource {
                after,
                schema_version,
            } => write_resource(tx, position, after, *schema_version).await?,
            Change::Principal {
                id,
                kind,
                status,
                generation,
            } => {
                sqlx::query(
                    "INSERT INTO proj_principals (tenant_id, principal_id, kind, status, generation, \
                     source_cluster, source_partition, source_sequence) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                     ON CONFLICT (tenant_id, principal_id) DO UPDATE SET kind = $3, status = $4, \
                     generation = $5, source_cluster = $6, source_partition = $7, source_sequence = $8",
                )
                .bind(tenant)
                .bind(id)
                .bind(kind)
                .bind(status)
                .bind(generation)
                .bind(position.cluster)
                .bind(position.partition)
                .bind(position.sequence)
                .execute(tx.conn())
                .await?;
            }
            Change::Session {
                id,
                principal,
                generation,
            } => {
                sqlx::query(
                    "INSERT INTO proj_revoked_sessions (tenant_id, session_id, principal_id, generation) \
                     VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, session_id) DO NOTHING",
                )
                .bind(tenant)
                .bind(id)
                .bind(principal)
                .bind(generation)
                .execute(tx.conn())
                .await?;
            }
            Change::Group {
                id,
                membership_version,
            } => {
                sqlx::query(
                    "INSERT INTO proj_groups (tenant_id, group_id, membership_version, closure_generation) \
                     VALUES ($1, $2, $3, 1) ON CONFLICT (tenant_id, group_id) DO NOTHING",
                )
                .bind(tenant)
                .bind(id)
                .bind(membership_version)
                .execute(tx.conn())
                .await?;
            }
            Change::Membership {
                edge,
                generations,
                gained,
                lost,
            } => {
                write_edge(tx, tenant, edge).await?;
                for (group, generation) in generations {
                    sqlx::query(
                        "UPDATE proj_groups SET closure_generation = $3 \
                         WHERE tenant_id = $1 AND group_id = $2",
                    )
                    .bind(tenant)
                    .bind(group)
                    .bind(generation)
                    .execute(tx.conn())
                    .await?;
                }
                for (groups, statement) in [(gained, ADD_TO_CLOSURE), (lost, REMOVE_FROM_CLOSURE)] {
                    for (group, users) in groups {
                        sqlx::query(statement)
                            .bind(tenant)
                            .bind(group)
                            .bind(users)
                            .execute(tx.conn())
                            .await?;
                    }
                }
            }
        }
        Ok(())
    }
}

async fn write_resource(
    tx: &mut DomainTx,
    position: Position,
    after: &ResourceChange,
    schema_version: i32,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO proj_resources (tenant_id, resource_id, parent_id, type_name, schema_version, \
         state, inherit, acl_version, generation, source_version, source_cluster, source_partition, \
         source_sequence) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
         ON CONFLICT (tenant_id, resource_id) DO UPDATE SET parent_id = $3, schema_version = $5, \
         state = $6, inherit = $7, acl_version = $8, generation = $9, source_version = $10, \
         source_cluster = $11, source_partition = $12, source_sequence = $13",
    )
    .bind(position.tenant)
    .bind(after.resource_id)
    .bind(after.parent_id)
    .bind(&after.type_name)
    .bind(schema_version)
    .bind(&after.state)
    .bind(after.inherit)
    .bind(after.acl_version)
    .bind(after.generation)
    .bind(after.version)
    .bind(position.cluster)
    .bind(position.partition)
    .bind(position.sequence)
    .execute(tx.conn())
    .await?;
    if after.state == "purged" {
        sqlx::query("DELETE FROM proj_tuples WHERE tenant_id = $1 AND resource_id = $2")
            .bind(position.tenant)
            .bind(after.resource_id)
            .execute(tx.conn())
            .await?;
        return Ok(());
    }
    for tuple in &after.tuples_removed {
        sqlx::query(
            "DELETE FROM proj_tuples WHERE tenant_id = $1 AND resource_id = $2 AND relation = $3 \
             AND subject_kind = $4 AND subject_id = $5 AND subject_relation = $6",
        )
        .bind(position.tenant)
        .bind(after.resource_id)
        .bind(&tuple.relation)
        .bind(&tuple.subject_kind)
        .bind(tuple.subject_id)
        .bind(&tuple.subject_relation)
        .execute(tx.conn())
        .await?;
    }
    for tuple in &after.tuples_added {
        sqlx::query(
            "INSERT INTO proj_tuples (tenant_id, resource_id, relation, subject_kind, subject_id, \
             subject_relation, expires_at, on_space) VALUES ($1, $2, $3, $4, $5, $6, \
             timestamptz 'epoch' + $7 * interval '1 microsecond', $8) \
             ON CONFLICT (tenant_id, resource_id, relation, subject_kind, subject_id, subject_relation) \
             DO UPDATE SET expires_at = EXCLUDED.expires_at",
        )
        .bind(position.tenant)
        .bind(after.resource_id)
        .bind(&tuple.relation)
        .bind(&tuple.subject_kind)
        .bind(tuple.subject_id)
        .bind(&tuple.subject_relation)
        .bind(tuple.expires_at_us)
        .bind(after.type_name == "core.space")
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}

async fn write_edge(
    tx: &mut DomainTx,
    tenant: Uuid,
    edge: &MembershipChange,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE proj_groups SET membership_version = $3 WHERE tenant_id = $1 AND group_id = $2",
    )
    .bind(tenant)
    .bind(edge.group_id)
    .bind(edge.membership_version)
    .execute(tx.conn())
    .await?;
    let statement = match edge.change {
        EdgeChange::Added => {
            "INSERT INTO proj_group_members (tenant_id, group_id, member_id, member_kind) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, group_id, member_id) DO NOTHING"
        }
        EdgeChange::Removed => {
            "DELETE FROM proj_group_members \
             WHERE tenant_id = $1 AND group_id = $2 AND member_id = $3 AND member_kind = $4"
        }
    };
    sqlx::query(statement)
        .bind(tenant)
        .bind(edge.group_id)
        .bind(edge.member_id)
        .bind(match edge.member_kind {
            MemberKind::User => "user",
            MemberKind::Group => "group",
        })
        .execute(tx.conn())
        .await?;
    Ok(())
}

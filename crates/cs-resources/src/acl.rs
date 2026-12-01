//! Relation tuples written by the resources domain outside sharing (M2 contract §3, §6.1,
//! §11.1; TL ruling rev 7 (1)).
//!
//! - **Owner tuples:** authorization reads tuples only; `resources.owner_id` is a record
//!   attribute. The creation pivot writes `owner user:<owner_id>` for every type whose schema
//!   declares an `owner` relation (core.tenant has none) and announces it in
//!   `resource.created` v2 ([`crate::create`]). An ownership transfer ([`ResourceService::transfer_owner`])
//!   replaces the previous owner's tuple the same way.
//! - **Tenant admins** (§11.1): `admin user:<id>` on the tenant's `core.tenant` resource, written
//!   by the resources worker on `identity.setup_link.completed` and by
//!   `cs admin grant-tenant-admin` ([`ResourceService::grant_tenant_admin`]).
//!
//! Every tuple change is one resources transaction on the locked resource row: the tuples,
//! `acl_version + 1`, one journal entry `acl_change` and one outbox event
//! `resource.acl_changed` carrying the delta (the authz projector applies it, §6.1).
//! `modified_at` is unchanged (an ACL change is not a content change), so folder entries keep
//! their keys.

use crate::error::{ResourceError, fail};
use crate::events::{
    AclChanged, RESOURCE_ACL_CHANGED, RelationTuple, ResourceSummary, SHARING_EVENT_VERSION,
    SubjectKind, TupleSubject,
};
use crate::fence::ResourceFence;
use crate::journal::Operation;
use crate::model::{JournalPosition, Lock, Resource, ResourceState, TYPE_TENANT, load};
use crate::service::{MutationReceipt, ResourceService, WriteCtx, chain, finish_with};
use crate::types::TypeMirror;
use cs_common::error::Error as CsError;
use cs_common::id::{PrincipalId, ResourceId, TenantId, UserId};
use cs_db::{DbError, DomainTx};
use uuid::Uuid;

/// The owner relation (contract §2.3).
pub const OWNER: &str = "owner";
/// The tenant administrator relation on `core.tenant` (contract §2.3).
pub const ADMIN: &str = "admin";

/// `relation user:<id>` without share or expiry.
pub fn user_tuple(relation: &str, user: Uuid) -> RelationTuple {
    RelationTuple {
        relation: relation.to_owned(),
        subject: TupleSubject {
            kind: SubjectKind::User,
            id: user,
            relation: String::new(),
        },
        share_id: None,
        expires_at_us: None,
    }
}

/// Insert a tuple; `false` when it already exists.
pub(crate) async fn insert_tuple(
    tx: &mut DomainTx,
    tenant: TenantId,
    resource: ResourceId,
    t: &RelationTuple,
) -> Result<bool, DbError> {
    let n = sqlx::query(
        "INSERT INTO relation_tuples (tenant_id, resource_id, relation, subject_kind, subject_id, subject_relation, share_id, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, CASE WHEN $8::bigint IS NULL THEN NULL ELSE to_timestamp($8::bigint / 1000000.0) END) \
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant.as_uuid())
    .bind(resource.as_uuid())
    .bind(&t.relation)
    .bind(t.subject.kind.as_str())
    .bind(t.subject.id)
    .bind(&t.subject.relation)
    .bind(t.share_id)
    .bind(t.expires_at_us)
    .execute(tx.conn())
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Delete a direct (share-less) tuple; `false` when it did not exist.
pub(crate) async fn delete_direct_tuple(
    tx: &mut DomainTx,
    tenant: TenantId,
    resource: ResourceId,
    t: &RelationTuple,
) -> Result<bool, DbError> {
    let n = sqlx::query(
        "DELETE FROM relation_tuples WHERE tenant_id = $1 AND resource_id = $2 AND relation = $3 \
           AND subject_kind = $4 AND subject_id = $5 AND subject_relation = $6 AND share_id IS NULL",
    )
    .bind(tenant.as_uuid())
    .bind(resource.as_uuid())
    .bind(&t.relation)
    .bind(t.subject.kind.as_str())
    .bind(t.subject.id)
    .bind(&t.subject.relation)
    .execute(tx.conn())
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Write an ACL change on the row `before` (locked `FOR UPDATE` by the caller, tuples already
/// written): `acl_version + 1`, optionally a new `owner_id`, journal `acl_change`, outbox
/// `resource.acl_changed` with the delta.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn acl_change_tx(
    tx: &mut DomainTx,
    actor: Option<PrincipalId>,
    before: &Resource,
    added: Vec<RelationTuple>,
    removed: Vec<RelationTuple>,
    new_owner: Option<Uuid>,
    pos: JournalPosition,
) -> Result<MutationReceipt, DbError> {
    // Contract rev 6 (3): every row write recomputes the space from the parent chain.
    let space_id = match before.parent_id {
        None => before.resource_id,
        Some(p) => chain(tx, before.tenant_id, p, Lock::None)
            .await?
            .and_then(|c| c.last().map(|n| n.id))
            .ok_or_else(|| ResourceError::Conflict("parent row missing").into_db())?,
    };
    let sql = format!(
        "UPDATE resources SET acl_version = acl_version + 1, owner_id = COALESCE($3, owner_id), space_id = $4, \
           journal_shard = $5, journal_seq = $6, routing_generation = $7, version = version + 1 \
         WHERE tenant_id = $1 AND resource_id = $2 AND version = $8 RETURNING {}",
        crate::model::COLUMNS
    );
    let row = sqlx::query_as::<_, crate::model::Row>(sqlx::AssertSqlSafe(sql))
        .bind(before.tenant_id.as_uuid())
        .bind(before.resource_id.as_uuid())
        .bind(new_owner)
        .bind(space_id.as_uuid())
        .bind(pos.shard)
        .bind(pos.sequence)
        .bind(pos.routing_generation)
        .bind(before.version)
        .fetch_optional(tx.conn())
        .await?;
    let Some(row) = row else {
        return fail(ResourceError::Conflict("concurrent modification"));
    };
    let after = Resource::try_from(row)?;
    let ev = AclChanged {
        tenant_id: after.tenant_id,
        resource_id: after.resource_id,
        actor: actor.map(PrincipalId::into_uuid),
        journal: after.journal,
        resource: ResourceSummary::from(&after),
        added,
        removed,
    };
    let out = finish_with(
        tx,
        Some(before),
        &after,
        Operation::AclChange,
        RESOURCE_ACL_CHANGED,
        SHARING_EVENT_VERSION,
        &ev,
    )
    .await?;
    Ok(MutationReceipt {
        resource: after,
        outbox: vec![out],
    })
}

fn platform(e: impl std::error::Error + Send + Sync + 'static) -> ResourceError {
    ResourceError::platform(CsError::internal(e))
}

impl ResourceService {
    /// Grant `admin` on the tenant's `core.tenant` resource to `user` (contract §11.1). One
    /// resources transaction; idempotent: `None` when the tuple already exists. `not_found`
    /// while the tenant resource does not exist yet (the worker creates it first).
    pub async fn grant_tenant_admin(
        &self,
        tenant: TenantId,
        user: UserId,
        actor: PrincipalId,
    ) -> Result<Option<MutationReceipt>, ResourceError> {
        let id = ResourceId::from_uuid(tenant.into_uuid()).map_err(platform)?;
        let tuple = user_tuple(ADMIN, user.into_uuid());
        let j = self.policy().journal_shards;
        let router = self.router().clone();
        self.write(&ResourceFence::system(), move |tx| {
            let (tuple, router) = (tuple.clone(), router.clone());
            Box::pin(async move {
                let Some(r) = load(tx, tenant, id, Lock::Update).await? else {
                    return fail(ResourceError::NotFound);
                };
                if r.type_name != TYPE_TENANT || r.state != ResourceState::Active {
                    return fail(ResourceError::NotFound);
                }
                if !insert_tuple(tx, tenant, id, &tuple).await? {
                    return Ok(None);
                }
                let pos = router.allocate(tx, tenant, id, j).await?;
                acl_change_tx(tx, Some(actor), &r, vec![tuple], Vec::new(), None, pos)
                    .await
                    .map(Some)
            })
        })
        .await
    }

    /// Transfer ownership of `id` to the user `new_owner` (TL ruling rev 7 (1); the admin API
    /// route and its OP-7 conditions are slice B4b). Replaces the previous owner's direct
    /// `owner` tuple with the new owner's, sets `owner_id`, bumps `acl_version`. Only for types
    /// with an `owner` relation (`conflict` otherwise). `fence`: the authorizing decision.
    pub async fn transfer_owner(
        &self,
        ctx: &WriteCtx,
        id: ResourceId,
        new_owner: UserId,
        fence: &ResourceFence,
    ) -> Result<MutationReceipt, ResourceError> {
        let (ctx, j) = (*ctx, self.policy().journal_shards);
        let fence_c = std::sync::Arc::new(fence.clone());
        let router = self.router().clone();
        self.write(fence, move |tx| {
            let (fence, router) = (fence_c.clone(), router.clone());
            Box::pin(async move {
                let r = load(tx, ctx.tenant, id, Lock::Update).await?;
                fence.validate(tx, ctx.tenant).await?;
                let Some(r) = r else {
                    return fail(ResourceError::NotFound);
                };
                if r.state.is_invisible() {
                    return fail(ResourceError::NotFound);
                }
                let t = TypeMirror::require(tx, &r.type_name).await?;
                if !t.has_relation(OWNER) {
                    return fail(ResourceError::Conflict("this resource type has no owner"));
                }
                let new = new_owner.into_uuid();
                if r.owner_id == Some(new) {
                    return fail(ResourceError::Conflict(
                        "the user already owns the resource",
                    ));
                }
                let mut removed = Vec::new();
                if let Some(old) = r.owner_id {
                    let t = user_tuple(OWNER, old);
                    if delete_direct_tuple(tx, ctx.tenant, id, &t).await? {
                        removed.push(t);
                    }
                }
                let t = user_tuple(OWNER, new);
                let mut added = Vec::new();
                if insert_tuple(tx, ctx.tenant, id, &t).await? {
                    added.push(t);
                }
                let pos = router.allocate(tx, ctx.tenant, id, j).await?;
                acl_change_tx(tx, Some(ctx.actor), &r, added, removed, Some(new), pos).await
            })
        })
        .await
    }

    /// The direct tuples of a resource (introspection and tests).
    pub async fn tuples(
        &self,
        tenant: TenantId,
        id: ResourceId,
    ) -> Result<Vec<RelationTuple>, ResourceError> {
        type TupleRow = (String, String, Uuid, String, Option<Uuid>, Option<i64>);
        let rows: Vec<TupleRow> = self
            .pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_as(
                        "SELECT relation, subject_kind, subject_id, subject_relation, share_id, \
                           CASE WHEN expires_at IS NULL THEN NULL ELSE floor(extract(epoch FROM expires_at) * 1000000)::bigint END \
                         FROM relation_tuples WHERE tenant_id = $1 AND resource_id = $2",
                    )
                    .bind(tenant.as_uuid())
                    .bind(id.as_uuid())
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        rows.into_iter()
            .map(|(relation, kind, sid, srel, share, exp)| {
                let kind = match kind.as_str() {
                    "user" => SubjectKind::User,
                    "group" => SubjectKind::Group,
                    "link" => SubjectKind::Link,
                    "resource" => SubjectKind::Resource,
                    "service" => SubjectKind::Service,
                    _ => return Err(ResourceError::Conflict("corrupt tuple subject kind")),
                };
                Ok(RelationTuple {
                    relation,
                    subject: TupleSubject {
                        kind,
                        id: sid,
                        relation: srel,
                    },
                    share_id: share,
                    expires_at_us: exp,
                })
            })
            .collect()
    }
}

//! Sharing in the resources domain (M2 contract §8.1–§8.3, §12 tenant roles; slice B4b).
//!
//! Every mutation here is **one resources transaction** on the locked resource row (App. C
//! rule C1): the share / link row, its tuples, `acl_version + 1` (inheritance changes also
//! bump `generation`), one journal entry (`acl_change` / `inherit_change`) and one outbox event
//! with the B3 payloads of [`crate::events`] (`share.*`, `link_share.*`, `resource.acl_changed`,
//! `resource.inherit_changed`), which carry the tuple delta the authz projector applies. HTTP
//! writes claim and complete their idempotency record in the same transaction
//! ([`IdemOf`]).
//!
//! - Roles map to relations through the **role mirror** (`role_mirror`, populated from
//!   `authz.schema.registered` by the resources worker, §8.1); no transaction reads the authz
//!   domain.
//! - Expiry: tuples carry `expires_at` (the ADS never honours expired tuples, §6.2); the
//!   worker additionally expires shares and links through [`ResourceService::expire_due`]
//!   (`share.expired`, `link_share.expired`).
//! - Link shares store only SHA-256 of the `ls1.` token and an Argon2id PHC string of the
//!   password; neither appears in any event.

use crate::acl::{ADMIN, delete_direct_tuple, insert_tuple, user_tuple};
use crate::error::{ResourceError, fail};
use crate::events::{
    InheritChanged, LINK_SHARE_CREATED, LINK_SHARE_EXPIRED, LINK_SHARE_REVOKED, LINK_SHARE_UPDATED,
    LinkAudience, LinkShareEvent, LinkShareState, RESOURCE_INHERIT_CHANGED, RelationTuple,
    ResourceSummary, SHARE_APPROVED, SHARE_CREATED, SHARE_EXPIRED, SHARE_REJECTED, SHARE_REVOKED,
    SHARE_UPDATED, SHARING_EVENT_VERSION, ShareEvent, ShareState, SubjectKind, TupleSubject,
};
use crate::fence::ResourceFence;
use crate::journal::Operation;
use crate::model::{JournalPosition, Lock, Resource, ResourceState, TYPE_TENANT, hash_mod, load};
use crate::service::{
    Idempotent, MutationReceipt, ResourceService, WriteCtx, chain, finish_with, lock_target,
};
use crate::types::TypeMirror;
use cs_common::error::{Error as CsError, ErrorCode, FieldError};
use cs_common::id::{PrincipalId, ResourceId, TenantId, UserId};
use cs_db::idempotency::{
    Begin, IdempotencyRecords, IdempotencyScope, RequestDigest, StoredResponse,
};
use cs_db::{DbError, DomainPool, DomainTx};
use cs_ops::saga::OutboxRef;
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

/// Expiry-schedule buckets ([R17] pattern).
pub const EXPIRY_BUCKETS: u32 = 64;
/// Maximum share message size (§3: ≤ 1 KiB).
pub const MAX_MESSAGE_BYTES: usize = 1024;

/// `errors[].code` values of this module (§18).
pub const ROLE_ABOVE_OWN: &str = "role_above_own";
pub const WOULD_LOCK_OUT: &str = "would_lock_out";
pub const LAST_ADMIN: &str = "last_admin";

/// A platform error with a §18 detail code.
pub fn coded(code: ErrorCode, detail_code: &str, detail: &str) -> CsError {
    CsError::new(code)
        .with_detail(detail.to_owned())
        .with_field_error(FieldError {
            pointer: String::new(),
            code: detail_code.to_owned(),
            detail: detail.to_owned(),
        })
}

fn coded_err(code: ErrorCode, detail_code: &str, detail: &str) -> ResourceError {
    ResourceError::platform(coded(code, detail_code, detail))
}

fn invalid(detail: &str) -> ResourceError {
    ResourceError::platform(CsError::new(ErrorCode::InvalidRequest).with_detail(detail.to_owned()))
}

// ---------------------------------------------------------------------------------------------
// Role mirror
// ---------------------------------------------------------------------------------------------

/// The lower-case standard roles, lowest first.
pub const ROLES: [&str; 5] = ["viewer", "commenter", "editor", "manager", "owner"];

/// Rank of a lower-case role (`viewer` = 0 … `owner` = 4).
pub fn role_rank(role: &str) -> Option<usize> {
    ROLES.iter().position(|r| *r == role)
}

/// Read-only mirror of `role_mappings` (§8.1).
#[derive(Debug, Clone, Copy, Default)]
pub struct RoleMirror;

impl RoleMirror {
    /// Store the role mapping of `type_name` (idempotent; schemas are immutable per version).
    /// `roles` keys are role names in any case.
    pub async fn apply(
        pool: &DomainPool,
        type_name: &str,
        schema_id: Uuid,
        schema_version: i32,
        roles: &BTreeMap<String, Vec<String>>,
    ) -> Result<(), ResourceError> {
        let mut rows = Vec::new();
        for (role, rels) in roles {
            let r = role.to_ascii_lowercase();
            if role_rank(&r).is_none() {
                return Err(ResourceError::Conflict("unknown role in role mapping"));
            }
            rows.push((r, rels.clone()));
        }
        let type_name = type_name.to_owned();
        let rows = Arc::new(rows);
        pool.transaction(move |tx| {
            let (type_name, rows) = (type_name.clone(), rows.clone());
            Box::pin(async move {
                for (role, rels) in rows.iter() {
                    sqlx::query(
                        "INSERT INTO role_mirror (type_name, role, relations, schema_id, schema_version) \
                         VALUES ($1, $2, $3, $4, $5) ON CONFLICT (type_name, role) DO UPDATE SET \
                           relations = EXCLUDED.relations, schema_id = EXCLUDED.schema_id, \
                           schema_version = EXCLUDED.schema_version, updated_at = now() \
                         WHERE role_mirror.schema_version <= EXCLUDED.schema_version",
                    )
                    .bind(&type_name)
                    .bind(role)
                    .bind(rels)
                    .bind(schema_id)
                    .bind(schema_version)
                    .execute(tx.conn())
                    .await?;
                }
                Ok(())
            })
        })
        .await
        .map_err(ResourceError::from_db)
    }

    /// The relations of `role` on `type_name` inside `tx`; `None` when unmapped.
    pub async fn relations(
        tx: &mut DomainTx,
        type_name: &str,
        role: &str,
    ) -> Result<Option<Vec<String>>, DbError> {
        Ok(sqlx::query_scalar(
            "SELECT relations FROM role_mirror WHERE type_name = $1 AND role = $2",
        )
        .bind(type_name)
        .bind(role)
        .fetch_optional(tx.conn())
        .await?)
    }
}

// ---------------------------------------------------------------------------------------------
// Idempotent writes with an arbitrary receipt
// ---------------------------------------------------------------------------------------------

/// The idempotency record of one HTTP write whose receipt is `T` (cf. [`crate::service::IdemSpec`]).
pub struct IdemOf<T> {
    pub scope: IdempotencyScope,
    pub digest: RequestDigest,
    pub retention_hours: i64,
    #[allow(clippy::type_complexity)]
    pub render: Arc<dyn Fn(&T) -> Result<StoredResponse, DbError> + Send + Sync>,
}

impl<T> Clone for IdemOf<T> {
    fn clone(&self) -> Self {
        Self {
            scope: self.scope.clone(),
            digest: self.digest,
            retention_hours: self.retention_hours,
            render: self.render.clone(),
        }
    }
}

impl<T> std::fmt::Debug for IdemOf<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdemOf")
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

type TxFn<T> =
    Arc<dyn for<'c> Fn(&'c mut DomainTx) -> cs_db::TxFuture<'c, T> + Send + Sync + 'static>;

impl ResourceService {
    /// A write transaction with an optional idempotency record claimed and completed in it.
    pub(crate) async fn write_idem_of<T: Send + Sync + 'static>(
        &self,
        fence: &ResourceFence,
        idem: Option<&IdemOf<T>>,
        f: TxFn<T>,
    ) -> Result<Idempotent<T>, ResourceError> {
        let idem = idem.cloned().map(Arc::new);
        self.write(fence, move |tx| {
            let (idem, f) = (idem.clone(), f.clone());
            Box::pin(async move {
                if let Some(i) = &idem {
                    match IdempotencyRecords::begin(tx, &i.scope, &i.digest, i.retention_hours)
                        .await?
                    {
                        Begin::Replay(r) => return Ok(Idempotent::Replay(r)),
                        Begin::Started => {}
                    }
                }
                let t = f(tx).await?;
                if let Some(i) = &idem {
                    let stored = (i.render)(&t)?;
                    IdempotencyRecords::complete(tx, &i.scope, &stored).await?;
                }
                Ok(Idempotent::Fresh(t))
            })
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// ACL row writes
// ---------------------------------------------------------------------------------------------

/// Changes to the resource row of an ACL mutation.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct AclRow {
    pub new_owner: Option<Uuid>,
    pub inherit: Option<bool>,
    pub bump_generation: bool,
}

/// `acl_version + 1` (and the [`AclRow`] changes) on the row `before`, locked `FOR UPDATE` by
/// the caller; the space is recomputed from the parent chain (rev 6 (3)).
pub(crate) async fn acl_row(
    tx: &mut DomainTx,
    before: &Resource,
    pos: JournalPosition,
    ch: AclRow,
) -> Result<Resource, DbError> {
    let space_id = match before.parent_id {
        None => before.resource_id,
        Some(p) => chain(tx, before.tenant_id, p, Lock::None)
            .await?
            .and_then(|c| c.last().map(|n| n.id))
            .ok_or_else(|| ResourceError::Conflict("parent row missing").into_db())?,
    };
    let sql = format!(
        "UPDATE resources SET acl_version = acl_version + 1, owner_id = COALESCE($3, owner_id), space_id = $4, \
           journal_shard = $5, journal_seq = $6, routing_generation = $7, version = version + 1, \
           inherit = COALESCE($9, inherit), generation = generation + $10 \
         WHERE tenant_id = $1 AND resource_id = $2 AND version = $8 RETURNING {}",
        crate::model::COLUMNS
    );
    let row = sqlx::query_as::<_, crate::model::Row>(sqlx::AssertSqlSafe(sql))
        .bind(before.tenant_id.as_uuid())
        .bind(before.resource_id.as_uuid())
        .bind(ch.new_owner)
        .bind(space_id.as_uuid())
        .bind(pos.shard)
        .bind(pos.sequence)
        .bind(pos.routing_generation)
        .bind(before.version)
        .bind(ch.inherit)
        .bind(i64::from(ch.bump_generation))
        .fetch_optional(tx.conn())
        .await?;
    let Some(row) = row else {
        return fail(ResourceError::Conflict("concurrent modification"));
    };
    Resource::try_from(row)
}

/// Delete every tuple of `share_id` (or of the link subject) on `resource`; returns them.
async fn delete_tuples_where(
    tx: &mut DomainTx,
    tenant: TenantId,
    resource: ResourceId,
    share_id: Option<Uuid>,
    link: Option<Uuid>,
) -> Result<Vec<RelationTuple>, DbError> {
    type Row = (String, String, Uuid, String, Option<Uuid>, Option<i64>);
    let rows: Vec<Row> = sqlx::query_as(
        "DELETE FROM relation_tuples WHERE tenant_id = $1 AND resource_id = $2 \
           AND (($3::uuid IS NOT NULL AND share_id = $3) OR ($4::uuid IS NOT NULL AND subject_kind = 'link' AND subject_id = $4)) \
         RETURNING relation, subject_kind, subject_id, subject_relation, share_id, \
           CASE WHEN expires_at IS NULL THEN NULL ELSE floor(extract(epoch FROM expires_at) * 1000000)::bigint END",
    )
    .bind(tenant.as_uuid())
    .bind(resource.as_uuid())
    .bind(share_id)
    .bind(link)
    .fetch_all(tx.conn())
    .await?;
    rows.into_iter()
        .map(|(relation, kind, id, srel, share, exp)| {
            Ok(RelationTuple {
                relation,
                subject: TupleSubject {
                    kind: subject_kind(&kind)?,
                    id,
                    relation: srel,
                },
                share_id: share,
                expires_at_us: exp,
            })
        })
        .collect()
}

fn subject_kind(s: &str) -> Result<SubjectKind, DbError> {
    Ok(match s {
        "user" => SubjectKind::User,
        "group" => SubjectKind::Group,
        "link" => SubjectKind::Link,
        "resource" => SubjectKind::Resource,
        "service" => SubjectKind::Service,
        _ => return Err(DbError::Invalid("corrupt tuple subject kind".into())),
    })
}

/// Insert one tuple per relation for `subject`; returns those written.
async fn insert_role_tuples(
    tx: &mut DomainTx,
    tenant: TenantId,
    resource: ResourceId,
    relations: &[String],
    subject: &TupleSubject,
    share_id: Option<Uuid>,
    expires_at_us: Option<i64>,
) -> Result<Vec<RelationTuple>, DbError> {
    let mut out = Vec::new();
    for rel in relations {
        let t = RelationTuple {
            relation: rel.clone(),
            subject: subject.clone(),
            share_id,
            expires_at_us,
        };
        if insert_tuple(tx, tenant, resource, &t).await? {
            out.push(t);
        } else {
            return fail(ResourceError::Conflict(
                "the subject already holds this relation directly",
            ));
        }
    }
    Ok(out)
}

async fn schedule_expiry(
    tx: &mut DomainTx,
    tenant: TenantId,
    kind: &str,
    item: Uuid,
    resource: ResourceId,
    expires_at_us: Option<i64>,
) -> Result<(), DbError> {
    sqlx::query(
        "DELETE FROM expiry_schedule WHERE bucket = $1 AND tenant_id = $2 AND kind = $3 AND item_id = $4",
    )
    .bind(hash_mod(&item, EXPIRY_BUCKETS))
    .bind(tenant.as_uuid())
    .bind(kind)
    .bind(item)
    .execute(tx.conn())
    .await?;
    if let Some(us) = expires_at_us {
        sqlx::query(
            "INSERT INTO expiry_schedule (bucket, due_at, tenant_id, kind, item_id, resource_id) \
             VALUES ($1, to_timestamp($2::bigint / 1000000.0), $3, $4, $5, $6) ON CONFLICT DO NOTHING",
        )
        .bind(hash_mod(&item, EXPIRY_BUCKETS))
        .bind(us)
        .bind(tenant.as_uuid())
        .bind(kind)
        .bind(item)
        .bind(resource.as_uuid())
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}

/// DB `now()` in unix microseconds.
async fn db_now_us(tx: &mut DomainTx) -> Result<i64, DbError> {
    Ok(
        sqlx::query_scalar("SELECT floor(extract(epoch FROM now()) * 1000000)::bigint")
            .fetch_one(tx.conn())
            .await?,
    )
}

// ---------------------------------------------------------------------------------------------
// Shares
// ---------------------------------------------------------------------------------------------

/// A share row (§3 `shares`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    pub share_id: Uuid,
    pub resource_id: ResourceId,
    /// Lower-case role.
    pub role: String,
    pub subject: TupleSubject,
    pub sharer_id: Uuid,
    pub message: Option<String>,
    pub expires_at_us: Option<i64>,
    /// `active`, `pending_approval`, `revoked`, `expired`.
    pub state: String,
    pub version: i64,
    pub created_at_us: i64,
}

const SHARE_COLS: &str = "share_id, resource_id, role, subject_kind, subject_id, sharer_id, message, \
    CASE WHEN expires_at IS NULL THEN NULL ELSE floor(extract(epoch FROM expires_at) * 1000000)::bigint END, \
    state, version, floor(extract(epoch FROM created_at) * 1000000)::bigint";

type ShareRow = (
    Uuid,
    Uuid,
    String,
    String,
    Uuid,
    Uuid,
    Option<String>,
    Option<i64>,
    String,
    i64,
    i64,
);

fn share_of(r: ShareRow) -> Result<Share, DbError> {
    let (share_id, rid, role, kind, sid, sharer, message, exp, state, version, created) = r;
    let kind = subject_kind(&kind)?;
    Ok(Share {
        share_id,
        resource_id: ResourceId::from_uuid(rid).map_err(|e| DbError::Invalid(e.to_string()))?,
        role,
        subject: TupleSubject {
            kind,
            id: sid,
            relation: if kind == SubjectKind::Group {
                "member".to_owned()
            } else {
                String::new()
            },
        },
        sharer_id: sharer,
        message,
        expires_at_us: exp,
        state,
        version,
        created_at_us: created,
    })
}

async fn load_share(
    tx: &mut DomainTx,
    tenant: TenantId,
    resource: ResourceId,
    share_id: Uuid,
    lock: bool,
) -> Result<Option<Share>, DbError> {
    let sql = format!(
        "SELECT {SHARE_COLS} FROM shares WHERE tenant_id = $1 AND resource_id = $2 AND share_id = $3{}",
        if lock { " FOR UPDATE" } else { "" }
    );
    let row: Option<ShareRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant.as_uuid())
        .bind(resource.as_uuid())
        .bind(share_id)
        .fetch_optional(tx.conn())
        .await?;
    row.map(share_of).transpose()
}

/// Input of [`ResourceService::create_share`].
#[derive(Debug, Clone)]
pub struct NewShare {
    pub share_id: Uuid,
    /// `user:<id>` or `group:<id>#member`.
    pub subject: TupleSubject,
    /// Lower-case role.
    pub role: String,
    pub message: Option<String>,
    pub expires_at_us: Option<i64>,
    /// `pending_approval` (no tuple) instead of `active` (§8.2).
    pub pending_approval: bool,
}

/// What a share mutation committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareReceipt {
    pub share: Share,
    pub resource: Resource,
    pub outbox: Vec<OutboxRef>,
}

/// Changes of [`ResourceService::update_share`].
#[derive(Debug, Clone, Default)]
pub struct ShareChange {
    pub role: Option<String>,
    /// `Some(None)` removes the expiry.
    pub expires_at_us: Option<Option<i64>>,
}

#[allow(clippy::too_many_arguments)]
async fn share_event(
    tx: &mut DomainTx,
    actor: Option<PrincipalId>,
    before: &Resource,
    after: &Resource,
    share: &Share,
    event_type: &'static str,
    state: ShareState,
    added: Vec<RelationTuple>,
    removed: Vec<RelationTuple>,
) -> Result<OutboxRef, DbError> {
    let ev = ShareEvent {
        tenant_id: after.tenant_id,
        resource_id: after.resource_id,
        share_id: share.share_id,
        actor: actor.map(PrincipalId::into_uuid),
        journal: Some(after.journal),
        role: share.role.clone(),
        subject: share.subject.clone(),
        state,
        expires_at_us: share.expires_at_us,
        acl_version: after.acl_version,
        added,
        removed,
    };
    finish_with(
        tx,
        Some(before),
        after,
        Operation::AclChange,
        event_type,
        SHARING_EVENT_VERSION,
        &ev,
    )
    .await
}

fn validate_subject(s: &TupleSubject) -> Result<(), ResourceError> {
    match (s.kind, s.relation.as_str()) {
        (SubjectKind::User, "") | (SubjectKind::Group, "member") => Ok(()),
        _ => Err(invalid("A share subject is a user or a group.")),
    }
}

/// The transaction of [`ResourceService::create_share`] (also the pivot of the guest-share
/// saga, which validates the resource fence of its stored authorization).
#[allow(clippy::too_many_arguments)]
pub async fn create_share_tx(
    tx: &mut DomainTx,
    ctx: WriteCtx,
    resource: ResourceId,
    new: &NewShare,
    fence: &ResourceFence,
    router: &crate::routing::Router,
    j: u32,
) -> Result<ShareReceipt, DbError> {
    let (r, _) = lock_target(tx, ctx.tenant, resource, &fence, false).await?;
    if r.state != ResourceState::Active || r.type_name == TYPE_TENANT {
        return fail(ResourceError::Conflict("this resource cannot be shared"));
    }
    let Some(relations) = RoleMirror::relations(tx, &r.type_name, &new.role).await? else {
        return fail(invalid("The resource type has no mapping for this role."));
    };
    if let Some(exp) = new.expires_at_us
        && exp <= db_now_us(tx).await?
    {
        return fail(invalid("expires_at must be in the future."));
    }
    let dup: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM shares WHERE tenant_id = $1 AND resource_id = $2 AND subject_kind = $3 \
               AND subject_id = $4 AND state IN ('active', 'pending_approval') LIMIT 1",
    )
    .bind(ctx.tenant.as_uuid())
    .bind(resource.as_uuid())
    .bind(new.subject.kind.as_str())
    .bind(new.subject.id)
    .fetch_optional(tx.conn())
    .await?;
    if dup.is_some() {
        return fail(ResourceError::Conflict(
            "the subject already has a share on this resource; change its role instead",
        ));
    }
    let state = if new.pending_approval {
        "pending_approval"
    } else {
        "active"
    };
    let row: ShareRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "INSERT INTO shares (tenant_id, resource_id, share_id, role, subject_kind, subject_id, sharer_id, \
               message, expires_at, state, version) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, \
               CASE WHEN $9::bigint IS NULL THEN NULL ELSE to_timestamp($9::bigint / 1000000.0) END, $10, 1) \
             RETURNING {SHARE_COLS}"
        )))
        .bind(ctx.tenant.as_uuid())
        .bind(resource.as_uuid())
        .bind(new.share_id)
        .bind(&new.role)
        .bind(new.subject.kind.as_str())
        .bind(new.subject.id)
        .bind(ctx.actor.as_uuid())
        .bind(new.message.as_deref())
        .bind(new.expires_at_us)
        .bind(state)
        .fetch_one(tx.conn())
        .await?;
    let share = share_of(row)?;
    let added = if new.pending_approval {
        Vec::new()
    } else {
        schedule_expiry(
            tx,
            ctx.tenant,
            "share",
            share.share_id,
            resource,
            share.expires_at_us,
        )
        .await?;
        insert_role_tuples(
            tx,
            ctx.tenant,
            resource,
            &relations,
            &share.subject,
            Some(share.share_id),
            share.expires_at_us,
        )
        .await?
    };
    let pos = router.allocate(tx, ctx.tenant, resource, j).await?;
    let after = acl_row(tx, &r, pos, AclRow::default()).await?;
    let st = if new.pending_approval {
        ShareState::PendingApproval
    } else {
        ShareState::Active
    };
    let out = share_event(
        tx,
        Some(ctx.actor),
        &r,
        &after,
        &share,
        SHARE_CREATED,
        st,
        added,
        Vec::new(),
    )
    .await?;
    Ok(ShareReceipt {
        share,
        resource: after,
        outbox: vec![out],
    })
}

impl ResourceService {
    /// Create a share (§8.1): share row, the role's tuples (none when pending approval),
    /// `acl_version + 1`, journal `acl_change`, outbox `share.created`. The resource must be
    /// active and visible. `fence`: the authorizing decisions (`share`).
    pub async fn create_share(
        &self,
        ctx: &WriteCtx,
        resource: ResourceId,
        new: &NewShare,
        fence: &ResourceFence,
        idem: Option<&IdemOf<ShareReceipt>>,
    ) -> Result<Idempotent<ShareReceipt>, ResourceError> {
        validate_subject(&new.subject)?;
        if role_rank(&new.role).is_none() {
            return Err(invalid(
                "role must be viewer, commenter, editor, manager or owner.",
            ));
        }
        if new
            .message
            .as_ref()
            .is_some_and(|m| m.len() > MAX_MESSAGE_BYTES)
        {
            return Err(invalid("message must be at most 1 KiB."));
        }
        let (ctx, j, new) = (*ctx, self.policy().journal_shards, Arc::new(new.clone()));
        let fence_c = Arc::new(fence.clone());
        let router = self.router().clone();
        let f: TxFn<ShareReceipt> = Arc::new(move |tx| {
            let (fence, router, new) = (fence_c.clone(), router.clone(), new.clone());
            Box::pin(
                async move { create_share_tx(tx, ctx, resource, &new, &fence, &router, j).await },
            )
        });
        self.write_idem_of(fence, idem, f).await
    }

    /// Change a share's role and/or expiry (§8.1, `share.updated`; a revocation source).
    pub async fn update_share(
        &self,
        ctx: &WriteCtx,
        resource: ResourceId,
        share_id: Uuid,
        change: &ShareChange,
        fence: &ResourceFence,
        idem: Option<&IdemOf<ShareReceipt>>,
    ) -> Result<Idempotent<ShareReceipt>, ResourceError> {
        if change
            .role
            .as_deref()
            .is_some_and(|r| role_rank(r).is_none())
        {
            return Err(invalid(
                "role must be viewer, commenter, editor, manager or owner.",
            ));
        }
        let (ctx, j, change) = (*ctx, self.policy().journal_shards, Arc::new(change.clone()));
        let fence_c = Arc::new(fence.clone());
        let router = self.router().clone();
        let f: TxFn<ShareReceipt> = Arc::new(move |tx| {
            let (fence, router, change) = (fence_c.clone(), router.clone(), change.clone());
            Box::pin(async move {
                let (r, _) = lock_target(tx, ctx.tenant, resource, &fence, false).await?;
                let Some(old) = load_share(tx, ctx.tenant, resource, share_id, true).await? else {
                    return fail(ResourceError::NotFound);
                };
                if old.state != "active" && old.state != "pending_approval" {
                    return fail(ResourceError::Conflict("the share is no longer active"));
                }
                let role = change.role.clone().unwrap_or_else(|| old.role.clone());
                let expires = match change.expires_at_us {
                    Some(e) => e,
                    None => old.expires_at_us,
                };
                if let Some(e) = expires
                    && change.expires_at_us.is_some()
                    && e <= db_now_us(tx).await?
                {
                    return fail(invalid("expires_at must be in the future."));
                }
                let Some(relations) = RoleMirror::relations(tx, &r.type_name, &role).await? else {
                    return fail(invalid("The resource type has no mapping for this role."));
                };
                let row: ShareRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "UPDATE shares SET role = $4, expires_at = CASE WHEN $5::bigint IS NULL THEN NULL \
                       ELSE to_timestamp($5::bigint / 1000000.0) END, version = version + 1, updated_at = now() \
                     WHERE tenant_id = $1 AND resource_id = $2 AND share_id = $3 RETURNING {SHARE_COLS}"
                )))
                .bind(ctx.tenant.as_uuid())
                .bind(resource.as_uuid())
                .bind(share_id)
                .bind(&role)
                .bind(expires)
                .fetch_one(tx.conn())
                .await?;
                let share = share_of(row)?;
                let (added, removed) = if share.state == "active" {
                    let removed =
                        delete_tuples_where(tx, ctx.tenant, resource, Some(share_id), None).await?;
                    let added = insert_role_tuples(
                        tx,
                        ctx.tenant,
                        resource,
                        &relations,
                        &share.subject,
                        Some(share_id),
                        share.expires_at_us,
                    )
                    .await?;
                    schedule_expiry(
                        tx,
                        ctx.tenant,
                        "share",
                        share_id,
                        resource,
                        share.expires_at_us,
                    )
                    .await?;
                    (added, removed)
                } else {
                    (Vec::new(), Vec::new())
                };
                let pos = router.allocate(tx, ctx.tenant, resource, j).await?;
                let after = acl_row(tx, &r, pos, AclRow::default()).await?;
                let st = if share.state == "active" {
                    ShareState::Active
                } else {
                    ShareState::PendingApproval
                };
                let out = share_event(
                    tx,
                    Some(ctx.actor),
                    &r,
                    &after,
                    &share,
                    SHARE_UPDATED,
                    st,
                    added,
                    removed,
                )
                .await?;
                Ok(ShareReceipt {
                    share,
                    resource: after,
                    outbox: vec![out],
                })
            })
        });
        self.write_idem_of(fence, idem, f).await
    }

    /// End a share: `revoked` (`share.revoked`), `expired` (`share.expired`, worker) or a
    /// rejected approval (`share.rejected`, stored as `revoked`; it never had tuples).
    #[allow(clippy::too_many_arguments)]
    async fn end_share(
        &self,
        ctx: &WriteCtx,
        resource: ResourceId,
        share_id: Uuid,
        end: ShareEnd,
        fence: &ResourceFence,
        idem: Option<&IdemOf<ShareReceipt>>,
        allow_trashed: bool,
    ) -> Result<Idempotent<ShareReceipt>, ResourceError> {
        let (ctx, j) = (*ctx, self.policy().journal_shards);
        let fence_c = Arc::new(fence.clone());
        let router = self.router().clone();
        let f: TxFn<ShareReceipt> = Arc::new(move |tx| {
            let (fence, router) = (fence_c.clone(), router.clone());
            Box::pin(async move {
                let (r, _) = lock_target(tx, ctx.tenant, resource, &fence, allow_trashed).await?;
                let Some(old) = load_share(tx, ctx.tenant, resource, share_id, true).await? else {
                    return fail(ResourceError::NotFound);
                };
                let ok = match end {
                    ShareEnd::Revoke => old.state == "active" || old.state == "pending_approval",
                    ShareEnd::Expire => old.state == "active" && old.expires_at_us.is_some(),
                    ShareEnd::Reject => old.state == "pending_approval",
                };
                if !ok {
                    return fail(ResourceError::Conflict(
                        "the share is not in a state for this change",
                    ));
                }
                if end == ShareEnd::Expire {
                    let now = db_now_us(tx).await?;
                    if old.expires_at_us.is_none_or(|e| e > now) {
                        return fail(ResourceError::Conflict("the share has not expired"));
                    }
                }
                let new_state = match end {
                    ShareEnd::Expire => "expired",
                    ShareEnd::Revoke | ShareEnd::Reject => "revoked",
                };
                let row: ShareRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "UPDATE shares SET state = $4, version = version + 1, updated_at = now() \
                     WHERE tenant_id = $1 AND resource_id = $2 AND share_id = $3 RETURNING {SHARE_COLS}"
                )))
                .bind(ctx.tenant.as_uuid())
                .bind(resource.as_uuid())
                .bind(share_id)
                .bind(new_state)
                .fetch_one(tx.conn())
                .await?;
                let share = share_of(row)?;
                let removed =
                    delete_tuples_where(tx, ctx.tenant, resource, Some(share_id), None).await?;
                schedule_expiry(tx, ctx.tenant, "share", share_id, resource, None).await?;
                let pos = router.allocate(tx, ctx.tenant, resource, j).await?;
                let after = acl_row(tx, &r, pos, AclRow::default()).await?;
                let (ty, st) = match end {
                    ShareEnd::Revoke => (SHARE_REVOKED, ShareState::Revoked),
                    ShareEnd::Expire => (SHARE_EXPIRED, ShareState::Expired),
                    ShareEnd::Reject => (SHARE_REJECTED, ShareState::Rejected),
                };
                let actor = (end != ShareEnd::Expire).then_some(ctx.actor);
                let out =
                    share_event(tx, actor, &r, &after, &share, ty, st, Vec::new(), removed).await?;
                Ok(ShareReceipt {
                    share,
                    resource: after,
                    outbox: vec![out],
                })
            })
        });
        self.write_idem_of(fence, idem, f).await
    }

    /// Revoke a share (§8.1, `share.revoked`).
    pub async fn revoke_share(
        &self,
        ctx: &WriteCtx,
        resource: ResourceId,
        share_id: Uuid,
        fence: &ResourceFence,
        idem: Option<&IdemOf<ShareReceipt>>,
    ) -> Result<Idempotent<ShareReceipt>, ResourceError> {
        self.end_share(
            ctx,
            resource,
            share_id,
            ShareEnd::Revoke,
            fence,
            idem,
            false,
        )
        .await
    }

    /// Reject a pending share (§8.2 approvals, `share.rejected`).
    pub async fn reject_share(
        &self,
        ctx: &WriteCtx,
        resource: ResourceId,
        share_id: Uuid,
        fence: &ResourceFence,
        idem: Option<&IdemOf<ShareReceipt>>,
    ) -> Result<Idempotent<ShareReceipt>, ResourceError> {
        self.end_share(ctx, resource, share_id, ShareEnd::Reject, fence, idem, true)
            .await
    }

    /// Approve a pending share (§8.2): tuples written, `share.approved`. The invitation is sent
    /// by the caller after commit.
    pub async fn approve_share(
        &self,
        ctx: &WriteCtx,
        resource: ResourceId,
        share_id: Uuid,
        fence: &ResourceFence,
        idem: Option<&IdemOf<ShareReceipt>>,
    ) -> Result<Idempotent<ShareReceipt>, ResourceError> {
        let (ctx, j) = (*ctx, self.policy().journal_shards);
        let fence_c = Arc::new(fence.clone());
        let router = self.router().clone();
        let f: TxFn<ShareReceipt> = Arc::new(move |tx| {
            let (fence, router) = (fence_c.clone(), router.clone());
            Box::pin(async move {
                let (r, _) = lock_target(tx, ctx.tenant, resource, &fence, false).await?;
                let Some(old) = load_share(tx, ctx.tenant, resource, share_id, true).await? else {
                    return fail(ResourceError::NotFound);
                };
                if old.state != "pending_approval" {
                    return fail(ResourceError::Conflict("the share is not pending approval"));
                }
                let Some(relations) = RoleMirror::relations(tx, &r.type_name, &old.role).await?
                else {
                    return fail(invalid("The resource type has no mapping for this role."));
                };
                let row: ShareRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "UPDATE shares SET state = 'active', version = version + 1, updated_at = now() \
                     WHERE tenant_id = $1 AND resource_id = $2 AND share_id = $3 RETURNING {SHARE_COLS}"
                )))
                .bind(ctx.tenant.as_uuid())
                .bind(resource.as_uuid())
                .bind(share_id)
                .fetch_one(tx.conn())
                .await?;
                let share = share_of(row)?;
                let added = insert_role_tuples(
                    tx,
                    ctx.tenant,
                    resource,
                    &relations,
                    &share.subject,
                    Some(share_id),
                    share.expires_at_us,
                )
                .await?;
                schedule_expiry(
                    tx,
                    ctx.tenant,
                    "share",
                    share_id,
                    resource,
                    share.expires_at_us,
                )
                .await?;
                let pos = router.allocate(tx, ctx.tenant, resource, j).await?;
                let after = acl_row(tx, &r, pos, AclRow::default()).await?;
                let out = share_event(
                    tx,
                    Some(ctx.actor),
                    &r,
                    &after,
                    &share,
                    SHARE_APPROVED,
                    ShareState::Active,
                    added,
                    Vec::new(),
                )
                .await?;
                Ok(ShareReceipt {
                    share,
                    resource: after,
                    outbox: vec![out],
                })
            })
        });
        self.write_idem_of(fence, idem, f).await
    }

    /// Shares of a resource (newest first, at most `limit`), optionally only `subject_ids`'.
    pub async fn list_shares(
        &self,
        tenant: TenantId,
        resource: ResourceId,
        only_subjects: Option<Vec<Uuid>>,
        include_ended: bool,
        limit: i64,
    ) -> Result<Vec<Share>, ResourceError> {
        let rows: Vec<ShareRow> = self
            .pool()
            .read_snapshot(move |tx| {
                let only = only_subjects.clone();
                Box::pin(async move {
                    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "SELECT {SHARE_COLS} FROM shares WHERE tenant_id = $1 AND resource_id = $2 \
                           AND ($3::uuid[] IS NULL OR subject_id = ANY($3)) \
                           AND ($4 OR state IN ('active', 'pending_approval')) \
                         ORDER BY share_id DESC LIMIT $5"
                    )))
                    .bind(tenant.as_uuid())
                    .bind(resource.as_uuid())
                    .bind(only)
                    .bind(include_ended)
                    .bind(limit)
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        rows.into_iter()
            .map(|r| share_of(r).map_err(ResourceError::from_db))
            .collect()
    }

    /// One share by ID within the tenant (any resource).
    pub async fn share_by_id(
        &self,
        tenant: TenantId,
        share_id: Uuid,
    ) -> Result<Option<Share>, ResourceError> {
        let row: Option<ShareRow> = self
            .pool()
            .read_snapshot(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "SELECT {SHARE_COLS} FROM shares WHERE tenant_id = $1 AND share_id = $2"
                    )))
                    .bind(tenant.as_uuid())
                    .bind(share_id)
                    .fetch_optional(tx.conn())
                    .await?)
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        row.map(share_of)
            .transpose()
            .map_err(ResourceError::from_db)
    }

    /// Pending-approval shares of the tenant (admin API, §8.2), oldest first after `after`.
    pub async fn pending_shares(
        &self,
        tenant: TenantId,
        after: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<Share>, ResourceError> {
        let rows: Vec<ShareRow> = self
            .pool()
            .read_snapshot(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "SELECT {SHARE_COLS} FROM shares WHERE tenant_id = $1 AND state = 'pending_approval' \
                           AND ($2::uuid IS NULL OR share_id > $2) ORDER BY share_id LIMIT $3"
                    )))
                    .bind(tenant.as_uuid())
                    .bind(after)
                    .bind(limit)
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        rows.into_iter()
            .map(|r| share_of(r).map_err(ResourceError::from_db))
            .collect()
    }

    /// Whether `user` has an active or pending share anywhere in the tenant (guest GC re-check,
    /// §8.2 [R14]).
    pub async fn has_live_share(
        &self,
        tenant: TenantId,
        user: Uuid,
    ) -> Result<bool, ResourceError> {
        let n: Option<i32> = self
            .pool()
            .read_snapshot(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_scalar(
                        "SELECT 1 FROM shares WHERE tenant_id = $1 AND subject_kind = 'user' AND subject_id = $2 \
                           AND state IN ('active', 'pending_approval') LIMIT 1",
                    )
                    .bind(tenant.as_uuid())
                    .bind(user)
                    .fetch_optional(tx.conn())
                    .await?)
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        Ok(n.is_some())
    }

    // -----------------------------------------------------------------------------------------
    // Inheritance (§8.1)
    // -----------------------------------------------------------------------------------------

    /// Break or restore inheritance: `inherit`, `generation + 1`, `acl_version + 1`, journal
    /// `inherit_change`, outbox `resource.inherit_changed`. `would_lock_out` is decided by the
    /// caller before this write (it needs the ADS); the fence makes a concurrent ACL change
    /// re-authorize.
    pub async fn set_inheritance(
        &self,
        ctx: &WriteCtx,
        resource: ResourceId,
        inherit: bool,
        fence: &ResourceFence,
        idem: Option<&IdemOf<MutationReceipt>>,
    ) -> Result<Idempotent<MutationReceipt>, ResourceError> {
        let (ctx, j) = (*ctx, self.policy().journal_shards);
        let fence_c = Arc::new(fence.clone());
        let router = self.router().clone();
        let f: TxFn<MutationReceipt> = Arc::new(move |tx| {
            let (fence, router) = (fence_c.clone(), router.clone());
            Box::pin(async move {
                let (r, _) = lock_target(tx, ctx.tenant, resource, &fence, false).await?;
                if r.type_name == TYPE_TENANT {
                    return fail(ResourceError::Conflict(
                        "the tenant resource has no inheritance",
                    ));
                }
                let pos = router.allocate(tx, ctx.tenant, resource, j).await?;
                let after = acl_row(
                    tx,
                    &r,
                    pos,
                    AclRow {
                        inherit: Some(inherit),
                        bump_generation: true,
                        ..AclRow::default()
                    },
                )
                .await?;
                let ev = InheritChanged {
                    tenant_id: after.tenant_id,
                    resource_id: after.resource_id,
                    actor: Some(ctx.actor.into_uuid()),
                    journal: after.journal,
                    resource: ResourceSummary::from(&after),
                    inherit,
                };
                let out = finish_with(
                    tx,
                    Some(&r),
                    &after,
                    Operation::InheritChange,
                    RESOURCE_INHERIT_CHANGED,
                    SHARING_EVENT_VERSION,
                    &ev,
                )
                .await?;
                Ok(MutationReceipt {
                    resource: after,
                    outbox: vec![out],
                })
            })
        });
        self.write_idem_of(fence, idem, f).await
    }

    // -----------------------------------------------------------------------------------------
    // Tenant roles (§12 [R21])
    // -----------------------------------------------------------------------------------------

    /// The direct tuples of `relation` on the tenant's `core.tenant` resource and its
    /// `acl_version` (for the last-admin check, §12 [R21]).
    pub async fn tenant_role_tuples(
        &self,
        tenant: TenantId,
        relation: &str,
    ) -> Result<(Vec<TupleSubject>, i64), ResourceError> {
        let id = ResourceId::from_uuid(tenant.into_uuid())
            .map_err(|e| ResourceError::platform(CsError::internal(e)))?;
        let relation = relation.to_owned();
        let (rows, v): (Vec<(String, Uuid, String)>, Option<i64>) = self
            .pool()
            .read_snapshot(move |tx| {
                let relation = relation.clone();
                Box::pin(async move {
                    let v: Option<i64> = sqlx::query_scalar(
                        "SELECT acl_version FROM resources WHERE tenant_id = $1 AND resource_id = $2",
                    )
                    .bind(tenant.as_uuid())
                    .bind(id.as_uuid())
                    .fetch_optional(tx.conn())
                    .await?;
                    let rows = sqlx::query_as(
                        "SELECT subject_kind, subject_id, subject_relation FROM relation_tuples \
                         WHERE tenant_id = $1 AND resource_id = $2 AND relation = $3 AND share_id IS NULL",
                    )
                    .bind(tenant.as_uuid())
                    .bind(id.as_uuid())
                    .bind(&relation)
                    .fetch_all(tx.conn())
                    .await?;
                    Ok((rows, v))
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        let Some(v) = v else {
            return Err(ResourceError::NotFound);
        };
        let subjects = rows
            .into_iter()
            .map(|(k, id, rel)| {
                Ok(TupleSubject {
                    kind: subject_kind(&k).map_err(ResourceError::from_db)?,
                    id,
                    relation: rel,
                })
            })
            .collect::<Result<Vec<_>, ResourceError>>()?;
        Ok((subjects, v))
    }

    /// Grant (`grant = true`) or revoke a tenant role (`admin`, `auditor`, `support`) on
    /// `core.tenant`: one resources transaction with the tuple, `acl_version + 1`, journal
    /// `acl_change`, outbox `resource.acl_changed`.
    ///
    /// Revoking `admin` ([R21]): `expected_acl_version` is the `acl_version` at which the
    /// caller read the admin tuples and `active_admins` the users among them that the identity
    /// domain reported active. The transaction CASes `acl_version` (a concurrent role change
    /// re-reads) and refuses with `conflict` (`last_admin`) when no direct `admin` tuple of an
    /// active user would remain. Group grants and disabled users do not count.
    #[allow(clippy::too_many_arguments)]
    pub async fn set_tenant_role(
        &self,
        ctx: &WriteCtx,
        relation: &str,
        subject: &TupleSubject,
        grant: bool,
        expected_acl_version: Option<i64>,
        active_admins: Vec<Uuid>,
        fence: &ResourceFence,
        idem: Option<&IdemOf<MutationReceipt>>,
    ) -> Result<Idempotent<MutationReceipt>, ResourceError> {
        if !matches!(relation, "admin" | "auditor" | "support") {
            return Err(invalid("role must be admin, auditor or support."));
        }
        validate_subject(subject)?;
        let id = ResourceId::from_uuid(ctx.tenant.into_uuid())
            .map_err(|e| ResourceError::platform(CsError::internal(e)))?;
        let (ctx, j) = (*ctx, self.policy().journal_shards);
        let fence_c = Arc::new(fence.clone());
        let router = self.router().clone();
        let (relation, subject) = (relation.to_owned(), subject.clone());
        let active = Arc::new(active_admins);
        let f: TxFn<MutationReceipt> = Arc::new(move |tx| {
            let (fence, router, relation, subject, active) = (
                fence_c.clone(),
                router.clone(),
                relation.clone(),
                subject.clone(),
                active.clone(),
            );
            Box::pin(async move {
                let r = load(tx, ctx.tenant, id, Lock::Update).await?;
                fence.validate(tx, ctx.tenant).await?;
                let Some(r) = r else {
                    return fail(ResourceError::NotFound);
                };
                if r.type_name != TYPE_TENANT || r.state != ResourceState::Active {
                    return fail(ResourceError::NotFound);
                }
                let t = RelationTuple {
                    relation: relation.clone(),
                    subject: subject.clone(),
                    share_id: None,
                    expires_at_us: None,
                };
                let (added, removed) = if grant {
                    if !insert_tuple(tx, ctx.tenant, id, &t).await? {
                        return fail(ResourceError::Conflict(
                            "the subject already holds this role",
                        ));
                    }
                    (vec![t], Vec::new())
                } else {
                    if relation == ADMIN {
                        if expected_acl_version.is_some_and(|v| v != r.acl_version) {
                            return fail(ResourceError::FenceMismatch(id));
                        }
                        let remaining: Vec<Uuid> = sqlx::query_scalar(
                            "SELECT subject_id FROM relation_tuples WHERE tenant_id = $1 AND resource_id = $2 \
                               AND relation = 'admin' AND subject_kind = 'user' AND subject_relation = '' \
                               AND share_id IS NULL AND NOT (subject_kind = $3 AND subject_id = $4)",
                        )
                        .bind(ctx.tenant.as_uuid())
                        .bind(id.as_uuid())
                        .bind(subject.kind.as_str())
                        .bind(subject.id)
                        .fetch_all(tx.conn())
                        .await?;
                        if !remaining.iter().any(|u| active.contains(u)) {
                            return fail(coded_err(
                                ErrorCode::Conflict,
                                LAST_ADMIN,
                                "The tenant's last administrator cannot be removed.",
                            ));
                        }
                    }
                    if !delete_direct_tuple(tx, ctx.tenant, id, &t).await? {
                        return fail(ResourceError::NotFound);
                    }
                    (Vec::new(), vec![t])
                };
                let pos = router.allocate(tx, ctx.tenant, id, j).await?;
                crate::acl::acl_change_tx(tx, Some(ctx.actor), &r, added, removed, None, pos).await
            })
        });
        self.write_idem_of(fence, idem, f).await
    }

    /// OP-7 ownership transfer by a tenant admin: [`ResourceService::transfer_owner`]'s
    /// transaction plus the audit event `admin.space.owner_transferred` (M4). The caller has
    /// verified that the current owner is disabled or removed.
    pub async fn admin_transfer_owner(
        &self,
        ctx: &WriteCtx,
        space: ResourceId,
        new_owner: UserId,
        fence: &ResourceFence,
        idem: Option<&IdemOf<MutationReceipt>>,
    ) -> Result<Idempotent<MutationReceipt>, ResourceError> {
        let (ctx, j) = (*ctx, self.policy().journal_shards);
        let fence_c = Arc::new(fence.clone());
        let router = self.router().clone();
        let f: TxFn<MutationReceipt> = Arc::new(move |tx| {
            let (fence, router) = (fence_c.clone(), router.clone());
            Box::pin(async move {
                let (r, _) = lock_target(tx, ctx.tenant, space, &fence, true).await?;
                if r.type_name != crate::model::TYPE_SPACE {
                    return fail(ResourceError::Conflict("only spaces are transferred"));
                }
                let t = TypeMirror::require(tx, &r.type_name).await?;
                if !t.has_relation(crate::acl::OWNER) {
                    return fail(ResourceError::Conflict("this resource type has no owner"));
                }
                let new = new_owner.into_uuid();
                if r.owner_id == Some(new) {
                    return fail(ResourceError::Conflict("the user already owns the space"));
                }
                let mut removed = Vec::new();
                let previous = r.owner_id;
                if let Some(old) = r.owner_id {
                    let t = user_tuple(crate::acl::OWNER, old);
                    if delete_direct_tuple(tx, ctx.tenant, space, &t).await? {
                        removed.push(t);
                    }
                }
                let t = user_tuple(crate::acl::OWNER, new);
                let mut added = Vec::new();
                if insert_tuple(tx, ctx.tenant, space, &t).await? {
                    added.push(t);
                }
                let pos = router.allocate(tx, ctx.tenant, space, j).await?;
                let rc = crate::acl::acl_change_tx(
                    tx,
                    Some(ctx.actor),
                    &r,
                    added,
                    removed,
                    Some(new),
                    pos,
                )
                .await?;
                let audit = cs_db::outbox::Outbox::append(
                    tx,
                    cs_db::outbox::NewEvent {
                        tenant_id: Some(ctx.tenant),
                        event_type: ADMIN_SPACE_OWNER_TRANSFERRED,
                        event_version: 1,
                        partition_key: space.into_uuid(),
                        payload: &OwnerTransferred {
                            tenant_id: ctx.tenant,
                            space_id: space,
                            previous_owner: previous,
                            new_owner: new,
                            actor: ctx.actor.into_uuid(),
                        },
                    },
                )
                .await?;
                let mut outbox = rc.outbox;
                outbox.push(OutboxRef::from(&audit));
                Ok(MutationReceipt {
                    resource: rc.resource,
                    outbox,
                })
            })
        });
        self.write_idem_of(fence, idem, f).await
    }
}

/// Audit event of an OP-7 ownership transfer (M4 consumes it).
pub const ADMIN_SPACE_OWNER_TRANSFERRED: &str = "admin.space.owner_transferred";

/// Payload of [`ADMIN_SPACE_OWNER_TRANSFERRED`] (event_version 1).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OwnerTransferred {
    pub tenant_id: TenantId,
    pub space_id: ResourceId,
    pub previous_owner: Option<Uuid>,
    pub new_owner: Uuid,
    pub actor: Uuid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShareEnd {
    Revoke,
    Expire,
    Reject,
}

// ---------------------------------------------------------------------------------------------
// Link shares (§8.3)
// ---------------------------------------------------------------------------------------------

/// A link share row (never the token; the password only as "protected").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkShare {
    pub link_share_id: Uuid,
    pub resource_id: ResourceId,
    /// `viewer`, `commenter`, `editor`.
    pub role: String,
    pub audience: LinkAudience,
    pub password_hash: Option<String>,
    pub created_by: Uuid,
    pub expires_at_us: Option<i64>,
    /// `active`, `revoked`, `expired`.
    pub state: String,
    pub version: i64,
    pub created_at_us: i64,
    /// `expires_at <= now()` of the database when the row was read.
    pub expired_now: bool,
}

const LINK_COLS: &str = "link_share_id, resource_id, role, audience, password_hash, created_by, \
    CASE WHEN expires_at IS NULL THEN NULL ELSE floor(extract(epoch FROM expires_at) * 1000000)::bigint END, \
    state, version, floor(extract(epoch FROM created_at) * 1000000)::bigint, \
    COALESCE(expires_at <= now(), false)";

type LinkRow = (
    Uuid,
    Uuid,
    String,
    String,
    Option<String>,
    Uuid,
    Option<i64>,
    String,
    i64,
    i64,
    bool,
);

fn link_of(r: LinkRow) -> Result<LinkShare, DbError> {
    let (id, rid, role, aud, pw, by, exp, state, version, created, expired_now) = r;
    Ok(LinkShare {
        link_share_id: id,
        resource_id: ResourceId::from_uuid(rid).map_err(|e| DbError::Invalid(e.to_string()))?,
        role,
        audience: match aud.as_str() {
            "tenant" => LinkAudience::Tenant,
            "anyone" => LinkAudience::Anyone,
            _ => return Err(DbError::Invalid("corrupt link audience".into())),
        },
        password_hash: pw,
        created_by: by,
        expires_at_us: exp,
        state,
        version,
        created_at_us: created,
        expired_now,
    })
}

/// The wire name of an audience.
pub const fn audience_str(a: LinkAudience) -> &'static str {
    match a {
        LinkAudience::Tenant => "tenant",
        LinkAudience::Anyone => "anyone",
    }
}

/// Input of [`ResourceService::create_link`].
#[derive(Debug, Clone)]
pub struct NewLink {
    pub link_share_id: Uuid,
    /// SHA-256 of the whole `ls1.` token.
    pub token_hash: [u8; 32],
    /// `viewer`, `commenter` or `editor` ([R6]).
    pub role: String,
    pub audience: LinkAudience,
    /// Argon2id PHC string.
    pub password_hash: Option<String>,
    pub expires_at_us: Option<i64>,
}

/// Changes of [`ResourceService::update_link`].
#[derive(Debug, Clone, Default)]
pub struct LinkChange {
    pub role: Option<String>,
    pub audience: Option<LinkAudience>,
    /// `Some(None)` removes the password.
    pub password_hash: Option<Option<String>>,
    /// `Some(None)` removes the expiry.
    pub expires_at_us: Option<Option<i64>>,
}

/// What a link mutation committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkReceipt {
    pub link: LinkShare,
    pub resource: Resource,
    pub outbox: Vec<OutboxRef>,
}

fn link_subject(id: Uuid) -> TupleSubject {
    TupleSubject {
        kind: SubjectKind::Link,
        id,
        relation: String::new(),
    }
}

fn link_role_ok(role: &str) -> bool {
    matches!(role, "viewer" | "commenter" | "editor")
}

#[allow(clippy::too_many_arguments)]
async fn link_event(
    tx: &mut DomainTx,
    actor: Option<PrincipalId>,
    before: &Resource,
    after: &Resource,
    l: &LinkShare,
    event_type: &'static str,
    state: LinkShareState,
    added: Vec<RelationTuple>,
    removed: Vec<RelationTuple>,
) -> Result<OutboxRef, DbError> {
    let ev = LinkShareEvent {
        tenant_id: after.tenant_id,
        resource_id: after.resource_id,
        link_share_id: l.link_share_id,
        actor: actor.map(PrincipalId::into_uuid),
        journal: Some(after.journal),
        role: l.role.clone(),
        audience: l.audience,
        password_protected: l.password_hash.is_some(),
        expires_at_us: l.expires_at_us,
        state,
        version: l.version,
        acl_version: after.acl_version,
        added,
        removed,
    };
    finish_with(
        tx,
        Some(before),
        after,
        Operation::AclChange,
        event_type,
        SHARING_EVENT_VERSION,
        &ev,
    )
    .await
}

async fn load_link(
    tx: &mut DomainTx,
    tenant: TenantId,
    link_id: Uuid,
    lock: bool,
) -> Result<Option<LinkShare>, DbError> {
    let sql = format!(
        "SELECT {LINK_COLS} FROM link_shares WHERE tenant_id = $1 AND link_share_id = $2{}",
        if lock { " FOR UPDATE" } else { "" }
    );
    let row: Option<LinkRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant.as_uuid())
        .bind(link_id)
        .fetch_optional(tx.conn())
        .await?;
    row.map(link_of).transpose()
}

impl ResourceService {
    /// Create a link share (§8.3): row, `link:<id>` tuples of the role, `acl_version + 1`,
    /// journal `acl_change`, outbox `link_share.created`. Manager / Owner are refused ([R6]).
    pub async fn create_link(
        &self,
        ctx: &WriteCtx,
        resource: ResourceId,
        new: &NewLink,
        fence: &ResourceFence,
        idem: Option<&IdemOf<LinkReceipt>>,
    ) -> Result<Idempotent<LinkReceipt>, ResourceError> {
        if !link_role_ok(&new.role) {
            return Err(invalid("A link role is viewer, commenter or editor."));
        }
        let (ctx, j, new) = (*ctx, self.policy().journal_shards, Arc::new(new.clone()));
        let fence_c = Arc::new(fence.clone());
        let router = self.router().clone();
        let f: TxFn<LinkReceipt> = Arc::new(move |tx| {
            let (fence, router, new) = (fence_c.clone(), router.clone(), new.clone());
            Box::pin(async move {
                let (r, _) = lock_target(tx, ctx.tenant, resource, &fence, false).await?;
                if r.state != ResourceState::Active || r.type_name == TYPE_TENANT {
                    return fail(ResourceError::Conflict("this resource cannot be shared"));
                }
                let Some(relations) = RoleMirror::relations(tx, &r.type_name, &new.role).await?
                else {
                    return fail(invalid("The resource type has no mapping for this role."));
                };
                if let Some(exp) = new.expires_at_us
                    && exp <= db_now_us(tx).await?
                {
                    return fail(invalid("expires_at must be in the future."));
                }
                let row: LinkRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO link_shares (tenant_id, token_hash, link_share_id, resource_id, role, audience, \
                       password_hash, created_by, expires_at, state, version) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, \
                       CASE WHEN $9::bigint IS NULL THEN NULL ELSE to_timestamp($9::bigint / 1000000.0) END, 'active', 1) \
                     RETURNING {LINK_COLS}"
                )))
                .bind(ctx.tenant.as_uuid())
                .bind(new.token_hash.as_slice())
                .bind(new.link_share_id)
                .bind(resource.as_uuid())
                .bind(&new.role)
                .bind(audience_str(new.audience))
                .bind(new.password_hash.as_deref())
                .bind(ctx.actor.as_uuid())
                .bind(new.expires_at_us)
                .fetch_one(tx.conn())
                .await?;
                let link = link_of(row)?;
                let added = insert_role_tuples(
                    tx,
                    ctx.tenant,
                    resource,
                    &relations,
                    &link_subject(link.link_share_id),
                    None,
                    link.expires_at_us,
                )
                .await?;
                schedule_expiry(
                    tx,
                    ctx.tenant,
                    "link",
                    link.link_share_id,
                    resource,
                    link.expires_at_us,
                )
                .await?;
                let pos = router.allocate(tx, ctx.tenant, resource, j).await?;
                let after = acl_row(tx, &r, pos, AclRow::default()).await?;
                let out = link_event(
                    tx,
                    Some(ctx.actor),
                    &r,
                    &after,
                    &link,
                    LINK_SHARE_CREATED,
                    LinkShareState::Active,
                    added,
                    Vec::new(),
                )
                .await?;
                Ok(LinkReceipt {
                    link,
                    resource: after,
                    outbox: vec![out],
                })
            })
        });
        self.write_idem_of(fence, idem, f).await
    }

    /// Change a link's role, audience, password or expiry (`link_share.updated`, a revocation
    /// source, [R4]).
    pub async fn update_link(
        &self,
        ctx: &WriteCtx,
        resource: ResourceId,
        link_id: Uuid,
        change: &LinkChange,
        fence: &ResourceFence,
        idem: Option<&IdemOf<LinkReceipt>>,
    ) -> Result<Idempotent<LinkReceipt>, ResourceError> {
        if change.role.as_deref().is_some_and(|r| !link_role_ok(r)) {
            return Err(invalid("A link role is viewer, commenter or editor."));
        }
        let (ctx, j, change) = (*ctx, self.policy().journal_shards, Arc::new(change.clone()));
        let fence_c = Arc::new(fence.clone());
        let router = self.router().clone();
        let f: TxFn<LinkReceipt> = Arc::new(move |tx| {
            let (fence, router, change) = (fence_c.clone(), router.clone(), change.clone());
            Box::pin(async move {
                let (r, _) = lock_target(tx, ctx.tenant, resource, &fence, false).await?;
                let Some(old) = load_link(tx, ctx.tenant, link_id, true).await? else {
                    return fail(ResourceError::NotFound);
                };
                if old.resource_id != resource {
                    return fail(ResourceError::NotFound);
                }
                if old.state != "active" {
                    return fail(ResourceError::Conflict("the link is no longer active"));
                }
                let role = change.role.clone().unwrap_or_else(|| old.role.clone());
                let audience = change.audience.unwrap_or(old.audience);
                let pw = match &change.password_hash {
                    Some(p) => p.clone(),
                    None => old.password_hash.clone(),
                };
                let exp = match change.expires_at_us {
                    Some(e) => e,
                    None => old.expires_at_us,
                };
                if let Some(Some(e)) = change.expires_at_us
                    && e <= db_now_us(tx).await?
                {
                    return fail(invalid("expires_at must be in the future."));
                }
                let Some(relations) = RoleMirror::relations(tx, &r.type_name, &role).await? else {
                    return fail(invalid("The resource type has no mapping for this role."));
                };
                let row: LinkRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "UPDATE link_shares SET role = $3, audience = $4, password_hash = $5, \
                       expires_at = CASE WHEN $6::bigint IS NULL THEN NULL ELSE to_timestamp($6::bigint / 1000000.0) END, \
                       version = version + 1, updated_at = now() \
                     WHERE tenant_id = $1 AND link_share_id = $2 RETURNING {LINK_COLS}"
                )))
                .bind(ctx.tenant.as_uuid())
                .bind(link_id)
                .bind(&role)
                .bind(audience_str(audience))
                .bind(pw.as_deref())
                .bind(exp)
                .fetch_one(tx.conn())
                .await?;
                let link = link_of(row)?;
                let (added, removed) = if role != old.role || exp != old.expires_at_us {
                    let removed =
                        delete_tuples_where(tx, ctx.tenant, resource, None, Some(link_id)).await?;
                    let added = insert_role_tuples(
                        tx,
                        ctx.tenant,
                        resource,
                        &relations,
                        &link_subject(link_id),
                        None,
                        link.expires_at_us,
                    )
                    .await?;
                    (added, removed)
                } else {
                    (Vec::new(), Vec::new())
                };
                schedule_expiry(
                    tx,
                    ctx.tenant,
                    "link",
                    link_id,
                    resource,
                    link.expires_at_us,
                )
                .await?;
                let pos = router.allocate(tx, ctx.tenant, resource, j).await?;
                let after = acl_row(tx, &r, pos, AclRow::default()).await?;
                let out = link_event(
                    tx,
                    Some(ctx.actor),
                    &r,
                    &after,
                    &link,
                    LINK_SHARE_UPDATED,
                    LinkShareState::Active,
                    added,
                    removed,
                )
                .await?;
                Ok(LinkReceipt {
                    link,
                    resource: after,
                    outbox: vec![out],
                })
            })
        });
        self.write_idem_of(fence, idem, f).await
    }

    /// Revoke (`expire = false`) or expire (worker) a link: state, tuples removed,
    /// `link_share.revoked` / `link_share.expired`.
    async fn end_link(
        &self,
        ctx: &WriteCtx,
        resource: ResourceId,
        link_id: Uuid,
        expire: bool,
        fence: &ResourceFence,
        idem: Option<&IdemOf<LinkReceipt>>,
    ) -> Result<Idempotent<LinkReceipt>, ResourceError> {
        let (ctx, j) = (*ctx, self.policy().journal_shards);
        let fence_c = Arc::new(fence.clone());
        let router = self.router().clone();
        let f: TxFn<LinkReceipt> = Arc::new(move |tx| {
            let (fence, router) = (fence_c.clone(), router.clone());
            Box::pin(async move {
                let (r, _) = lock_target(tx, ctx.tenant, resource, &fence, expire).await?;
                let Some(old) = load_link(tx, ctx.tenant, link_id, true).await? else {
                    return fail(ResourceError::NotFound);
                };
                if old.resource_id != resource {
                    return fail(ResourceError::NotFound);
                }
                if old.state != "active" || (expire && !old.expired_now) {
                    return fail(ResourceError::Conflict(
                        "the link is not in a state for this change",
                    ));
                }
                let row: LinkRow = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                    "UPDATE link_shares SET state = $3, version = version + 1, updated_at = now() \
                     WHERE tenant_id = $1 AND link_share_id = $2 RETURNING {LINK_COLS}"
                )))
                .bind(ctx.tenant.as_uuid())
                .bind(link_id)
                .bind(if expire { "expired" } else { "revoked" })
                .fetch_one(tx.conn())
                .await?;
                let link = link_of(row)?;
                let removed =
                    delete_tuples_where(tx, ctx.tenant, resource, None, Some(link_id)).await?;
                schedule_expiry(tx, ctx.tenant, "link", link_id, resource, None).await?;
                let pos = router.allocate(tx, ctx.tenant, resource, j).await?;
                let after = acl_row(tx, &r, pos, AclRow::default()).await?;
                let (ty, st, actor) = if expire {
                    (LINK_SHARE_EXPIRED, LinkShareState::Expired, None)
                } else {
                    (LINK_SHARE_REVOKED, LinkShareState::Revoked, Some(ctx.actor))
                };
                let out =
                    link_event(tx, actor, &r, &after, &link, ty, st, Vec::new(), removed).await?;
                Ok(LinkReceipt {
                    link,
                    resource: after,
                    outbox: vec![out],
                })
            })
        });
        self.write_idem_of(fence, idem, f).await
    }

    /// Revoke a link (§8.3, `link_share.revoked`).
    pub async fn revoke_link(
        &self,
        ctx: &WriteCtx,
        resource: ResourceId,
        link_id: Uuid,
        fence: &ResourceFence,
        idem: Option<&IdemOf<LinkReceipt>>,
    ) -> Result<Idempotent<LinkReceipt>, ResourceError> {
        self.end_link(ctx, resource, link_id, false, fence, idem)
            .await
    }

    /// Links of a resource (newest first).
    pub async fn list_links(
        &self,
        tenant: TenantId,
        resource: ResourceId,
        include_ended: bool,
        limit: i64,
    ) -> Result<Vec<LinkShare>, ResourceError> {
        let rows: Vec<LinkRow> = self
            .pool()
            .read_snapshot(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "SELECT {LINK_COLS} FROM link_shares WHERE tenant_id = $1 AND resource_id = $2 \
                           AND ($3 OR state = 'active') ORDER BY link_share_id DESC LIMIT $4"
                    )))
                    .bind(tenant.as_uuid())
                    .bind(resource.as_uuid())
                    .bind(include_ended)
                    .bind(limit)
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        rows.into_iter()
            .map(|r| link_of(r).map_err(ResourceError::from_db))
            .collect()
    }

    /// The link with this token hash in `tenant` (link resolve, §8.3). A plain read keyed by
    /// the partition the token's tenant segment selects.
    pub async fn link_by_token(
        &self,
        tenant: TenantId,
        token_hash: [u8; 32],
    ) -> Result<Option<LinkShare>, ResourceError> {
        let row: Option<LinkRow> = self
            .pool()
            .read_snapshot(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "SELECT {LINK_COLS} FROM link_shares WHERE tenant_id = $1 AND token_hash = $2"
                    )))
                    .bind(tenant.as_uuid())
                    .bind(token_hash.as_slice())
                    .fetch_optional(tx.conn())
                    .await?)
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        row.map(link_of).transpose().map_err(ResourceError::from_db)
    }

    /// One link by ID.
    pub async fn link_by_id(
        &self,
        tenant: TenantId,
        link_id: Uuid,
    ) -> Result<Option<LinkShare>, ResourceError> {
        self.pool()
            .read_snapshot(move |tx| {
                Box::pin(async move { load_link(tx, tenant, link_id, false).await })
            })
            .await
            .map_err(ResourceError::from_db)
    }

    // -----------------------------------------------------------------------------------------
    // Expiry worker
    // -----------------------------------------------------------------------------------------

    /// Expire up to `limit` due shares and links (worker, §8.1): each its own transaction
    /// (`share.expired` / `link_share.expired`). Safe with N concurrent workers: a lost race is
    /// a `conflict` / `not_found` on the item, which is skipped; the schedule row is removed by
    /// the transaction that ends the item. Returns the number expired.
    pub async fn expire_due(&self, limit: i64) -> Result<u64, ResourceError> {
        type Due = (Uuid, String, Uuid, Uuid);
        let due: Vec<Due> = self
            .pool()
            .read_snapshot(move |tx| {
                Box::pin(async move {
                    let mut out = Vec::new();
                    for b in 0..i32::try_from(EXPIRY_BUCKETS).unwrap_or(64) {
                        let rows: Vec<Due> = sqlx::query_as(
                            "SELECT tenant_id, kind, item_id, resource_id FROM expiry_schedule \
                             WHERE bucket = $1 AND due_at <= now() ORDER BY due_at LIMIT $2",
                        )
                        .bind(b)
                        .bind(limit)
                        .fetch_all(tx.conn())
                        .await?;
                        out.extend(rows);
                        if i64::try_from(out.len()).unwrap_or(i64::MAX) >= limit {
                            break;
                        }
                    }
                    Ok(out)
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        let mut n = 0;
        for (tenant, kind, item, resource) in due {
            let (Ok(tenant), Ok(resource)) =
                (TenantId::from_uuid(tenant), ResourceId::from_uuid(resource))
            else {
                continue;
            };
            let actor = PrincipalId::from_uuid(tenant.into_uuid())
                .map_err(|e| ResourceError::platform(CsError::internal(e)))?;
            let ctx = WriteCtx { tenant, actor };
            let sys = ResourceFence::system();
            let r = if kind == "share" {
                self.end_share(&ctx, resource, item, ShareEnd::Expire, &sys, None, true)
                    .await
                    .map(|_| ())
            } else {
                self.end_link(&ctx, resource, item, true, &sys, None)
                    .await
                    .map(|_| ())
            };
            match r {
                Ok(()) => n += 1,
                // Ended or changed concurrently: drop the stale schedule row.
                Err(ResourceError::Conflict(_) | ResourceError::NotFound) => {
                    self.unschedule_expiry(tenant, &kind, item).await?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(n)
    }

    async fn unschedule_expiry(
        &self,
        tenant: TenantId,
        kind: &str,
        item: Uuid,
    ) -> Result<(), ResourceError> {
        let kind = kind.to_owned();
        self.pool()
            .transaction(move |tx| {
                let kind = kind.clone();
                Box::pin(async move {
                    // Only rows that are due: a re-dated expiry keeps its future row.
                    sqlx::query(
                        "DELETE FROM expiry_schedule WHERE bucket = $1 AND tenant_id = $2 AND kind = $3 \
                           AND item_id = $4 AND due_at <= now() \
                           AND NOT EXISTS (SELECT 1 FROM shares s WHERE $3 = 'share' AND s.tenant_id = $2 \
                             AND s.share_id = $4 AND s.state = 'active' AND s.expires_at > now())",
                    )
                    .bind(hash_mod(&item, EXPIRY_BUCKETS))
                    .bind(tenant.as_uuid())
                    .bind(&kind)
                    .bind(item)
                    .execute(tx.conn())
                    .await?;
                    Ok(())
                })
            })
            .await
            .map_err(ResourceError::from_db)
    }
}

/// One space as the admin API lists it (§12 "list all (audit, names only)").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceSummary {
    pub space_id: Uuid,
    pub name: String,
    pub space_kind: Option<String>,
    pub owner_id: Option<Uuid>,
    pub state: String,
}

impl ResourceService {
    /// Every live space of the tenant ordered by ID after `after` (admin API, names only).
    pub async fn admin_spaces(
        &self,
        tenant: TenantId,
        after: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<SpaceSummary>, ResourceError> {
        type Row = (Uuid, String, Option<String>, Option<Uuid>, String);
        let rows: Vec<Row> = self
            .pool()
            .read_snapshot(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_as(
                        "SELECT resource_id, name, space_kind, owner_id, state FROM resources \
                         WHERE tenant_id = $1 AND type_name = 'core.space' AND state IN ('active', 'trashed') \
                           AND ($2::uuid IS NULL OR resource_id > $2) ORDER BY resource_id LIMIT $3",
                    )
                    .bind(tenant.as_uuid())
                    .bind(after)
                    .bind(limit)
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await
            .map_err(ResourceError::from_db)?;
        Ok(rows
            .into_iter()
            .map(
                |(space_id, name, space_kind, owner_id, state)| SpaceSummary {
                    space_id,
                    name,
                    space_kind,
                    owner_id,
                    state,
                },
            )
            .collect())
    }
}

impl ResourceService {
    /// The users who shared with `user` (directly, active or pending shares; directory guest
    /// filter, §10 design). At most 1,000.
    pub async fn sharers_of(
        &self,
        tenant: TenantId,
        user: Uuid,
    ) -> Result<Vec<Uuid>, ResourceError> {
        self.pool()
            .read_snapshot(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_scalar(
                        "SELECT DISTINCT sharer_id FROM shares WHERE tenant_id = $1 AND subject_kind = 'user' \
                           AND subject_id = $2 AND state IN ('active', 'pending_approval') LIMIT 1000",
                    )
                    .bind(tenant.as_uuid())
                    .bind(user)
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await
            .map_err(ResourceError::from_db)
    }
}

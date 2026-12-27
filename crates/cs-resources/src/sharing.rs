//! Shares, links, inheritance and tenant roles (spec §6.5; M2 contract §5, §8.6).
//!
//! Every change writes the metadata, the tuples, the `acl_version` bump, the journal entry and one
//! event in one transaction, behind the write fence. A tuple holds what the active shares of its
//! subject and role add up to: it ends with the last of them, and never before the ownership the
//! resource was created with.

use crate::error::ResourceError;
use crate::events::{self, LinkShareEvent, ResourceEvent, ShareEvent, Tuple};
use crate::hierarchy::{self, TupleChange, WriteContext, Written};
use crate::journal::Operation;
use crate::model::{Resource, ResourceState};
use crate::tenant_policy;
use crate::types;
use cs_common::id::{ResourceId, TenantId};
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Active shares of one resource.
pub const MAX_SHARES: i64 = 1_000;
/// Active links of one resource.
pub const MAX_LINKS: i64 = 100;
pub const MAX_MESSAGE_BYTES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Commenter,
    Editor,
    Manager,
    Owner,
}

impl Role {
    /// Also the name of the relation, in every schema (§8.7).
    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Commenter => "commenter",
            Role::Editor => "editor",
            Role::Manager => "manager",
            Role::Owner => "owner",
        }
    }

    fn parse(text: &str) -> Result<Self, DbError> {
        Ok(match text {
            "viewer" => Role::Viewer,
            "commenter" => Role::Commenter,
            "editor" => Role::Editor,
            "manager" => Role::Manager,
            "owner" => Role::Owner,
            _ => return Err(corrupt("role")),
        })
    }

    /// A link never gets the rights of a manager or an owner.
    pub const fn fits_link(self) -> bool {
        matches!(self, Role::Viewer | Role::Commenter | Role::Editor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Subject {
    User(Uuid),
    Group(Uuid),
}

impl Subject {
    pub const fn kind(self) -> &'static str {
        match self {
            Subject::User(_) => "user",
            Subject::Group(_) => "group",
        }
    }

    pub const fn id(self) -> Uuid {
        match self {
            Subject::User(id) | Subject::Group(id) => id,
        }
    }

    fn parse(kind: &str, id: Uuid) -> Result<Self, DbError> {
        match kind {
            "user" => Ok(Subject::User(id)),
            "group" => Ok(Subject::Group(id)),
            _ => Err(corrupt("subject")),
        }
    }

    fn tuple(self, relation: &str, expires_at_us: Option<i64>) -> Tuple {
        Tuple {
            relation: relation.to_owned(),
            subject_kind: self.kind().to_owned(),
            subject_id: self.id(),
            subject_relation: match self {
                Subject::User(_) => String::new(),
                Subject::Group(_) => "member".to_owned(),
            },
            expires_at_us,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    pub share_id: Uuid,
    pub resource_id: ResourceId,
    pub role: Role,
    pub subject: Subject,
    pub shared_by: Uuid,
    pub message: Option<String>,
    pub expires_at_us: Option<i64>,
    pub created_at_us: i64,
}

#[derive(Debug, Clone)]
pub struct NewShare {
    pub share_id: Uuid,
    pub subject: Subject,
    /// The subject is a guest, whom the tenant policy may exclude.
    pub to_guest: bool,
    pub role: Role,
    pub message: Option<String>,
    pub expires_at_us: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Audience {
    /// Signed-in members of the tenant.
    Tenant,
    Anyone,
}

impl Audience {
    pub const fn as_str(self) -> &'static str {
        match self {
            Audience::Tenant => "tenant",
            Audience::Anyone => "anyone",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    pub share_id: Uuid,
    pub resource_id: ResourceId,
    pub role: Role,
    pub audience: Audience,
    /// Argon2id.
    pub password_verifier: Option<String>,
    pub expires_at_us: Option<i64>,
    pub created_at_us: i64,
}

#[derive(Debug, Clone)]
pub struct NewLink {
    pub share_id: Uuid,
    /// SHA-256 of the whole token.
    pub token_hash: [u8; 32],
    pub role: Role,
    pub audience: Audience,
    pub password_verifier: Option<String>,
    pub expires_at_us: Option<i64>,
}

/// Why a share or link ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ending {
    Revoked,
    Expired,
}

impl Ending {
    pub const fn as_str(self) -> &'static str {
        match self {
            Ending::Revoked => "revoked",
            Ending::Expired => "expired",
        }
    }
}

/// `core.tenant` roles, which only the admin API writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantRole {
    Admin,
    Auditor,
}

impl TenantRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            TenantRole::Admin => "admin",
            TenantRole::Auditor => "auditor",
        }
    }
}

fn corrupt(what: &str) -> DbError {
    DbError::Invalid(format!("corrupt share: {what}"))
}

const SHARE_COLUMNS: &str = "share_id, role, subject_kind, subject_id, shared_by, message, \
     (extract(epoch FROM expires_at) * 1000000)::bigint, \
     (extract(epoch FROM created_at) * 1000000)::bigint";
type ShareRow = (
    Uuid,
    String,
    String,
    Uuid,
    Uuid,
    Option<String>,
    Option<i64>,
    i64,
);

fn decode_share(resource_id: ResourceId, row: ShareRow) -> Result<Share, DbError> {
    let (share_id, role, kind, subject, shared_by, message, expires_at_us, created_at_us) = row;
    Ok(Share {
        share_id,
        resource_id,
        role: Role::parse(&role)?,
        subject: Subject::parse(&kind, subject)?,
        shared_by,
        message,
        expires_at_us,
        created_at_us,
    })
}

/// Active shares of a resource in the order of their IDs, after `after`.
pub async fn shares(
    tx: &mut DomainTx,
    tenant: TenantId,
    resource: ResourceId,
    after: Uuid,
    limit: i64,
) -> Result<Vec<Share>, DbError> {
    let sql = format!(
        "SELECT {SHARE_COLUMNS} FROM shares WHERE tenant_id = $1 AND resource_id = $2 \
         AND share_id > $3 AND state = 'active' AND (expires_at IS NULL OR expires_at > now()) \
         ORDER BY share_id LIMIT $4"
    );
    let rows: Vec<ShareRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant.as_uuid())
        .bind(resource.as_uuid())
        .bind(after)
        .bind(limit)
        .fetch_all(tx.conn())
        .await?;
    let shares = rows.into_iter().map(|row| decode_share(resource, row));
    shares.collect()
}

/// An active share. Its resource must be locked when the answer has to stay true.
pub async fn share(
    tx: &mut DomainTx,
    tenant: TenantId,
    resource: ResourceId,
    share_id: Uuid,
) -> Result<Option<Share>, DbError> {
    let sql = format!(
        "SELECT {SHARE_COLUMNS} FROM shares WHERE tenant_id = $1 AND resource_id = $2 \
         AND share_id = $3 AND state = 'active'"
    );
    let row: Option<ShareRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant.as_uuid())
        .bind(resource.as_uuid())
        .bind(share_id)
        .fetch_optional(tx.conn())
        .await?;
    row.map(|row| decode_share(resource, row)).transpose()
}

/// Lock a resource whose sharing changes. `core.tenant` has none.
async fn lock(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
) -> Result<(Resource, ResourceId), DbError> {
    not_tenant(hierarchy::lock_visible(tx, ctx, resource).await?)
}

/// The same for ending a share or link: it must not wait until a trashed folder is restored.
async fn lock_to_end(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
) -> Result<(Resource, ResourceId), DbError> {
    not_tenant(hierarchy::lock_anywhere(tx, ctx, resource).await?)
}

fn not_tenant(found: (Resource, ResourceId)) -> Result<(Resource, ResourceId), DbError> {
    if found.0.type_name == types::TENANT {
        return Err(ResourceError::NotFound.into());
    }
    Ok(found)
}

fn require_active(resource: &Resource) -> Result<(), ResourceError> {
    match resource.state {
        ResourceState::Active => Ok(()),
        _ => Err(ResourceError::Trashed),
    }
}

fn actor(ctx: &WriteContext<'_>) -> Result<Uuid, DbError> {
    ctx.actor
        .ok_or_else(|| DbError::Invalid("a share records who made it".into()))
}

async fn check_count(
    tx: &mut DomainTx,
    table: &'static str,
    tenant: TenantId,
    resource: ResourceId,
    most: i64,
) -> Result<(), DbError> {
    let sql = format!(
        "SELECT count(*) FROM {table} \
         WHERE tenant_id = $1 AND resource_id = $2 AND state = 'active'"
    );
    let active: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(tenant.as_uuid())
        .bind(resource.as_uuid())
        .fetch_one(tx.conn())
        .await?;
    if active >= most {
        return Err(ResourceError::TooManyShares.into());
    }
    Ok(())
}

/// Bring the tuple of (`role`, `subject`) in line with the active shares.
async fn settle(
    tx: &mut DomainTx,
    resource: &Resource,
    role: Role,
    subject: Subject,
    change: &mut TupleChange,
) -> Result<(), DbError> {
    let (active, endless, latest): (i64, Option<bool>, Option<i64>) = sqlx::query_as(
        "SELECT count(*), bool_or(expires_at IS NULL), \
         (extract(epoch FROM max(expires_at)) * 1000000)::bigint \
         FROM shares WHERE tenant_id = $1 AND resource_id = $2 AND state = 'active' \
         AND role = $3 AND subject_kind = $4 AND subject_id = $5",
    )
    .bind(resource.tenant_id.as_uuid())
    .bind(resource.resource_id.as_uuid())
    .bind(role.as_str())
    .bind(subject.kind())
    .bind(subject.id())
    .fetch_one(tx.conn())
    .await?;
    let original = role == Role::Owner && resource.owner_id.map(Subject::User) == Some(subject);
    if original {
        // Shares give the owner of a resource nothing, and take nothing away.
        return Ok(());
    }
    if active == 0 {
        change.removed.push(subject.tuple(role.as_str(), None));
    } else {
        let expires = latest.filter(|_| endless != Some(true));
        change.added.push(subject.tuple(role.as_str(), expires));
    }
    Ok(())
}

/// Write the changed tuples and everything that goes with them. Returns the resource event, not
/// yet sent.
async fn apply(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    before: &Resource,
    inherit: bool,
    change: TupleChange,
) -> Result<(Resource, ResourceEvent), DbError> {
    let (tenant, resource) = (ctx.tenant.as_uuid(), before.resource_id.as_uuid());
    for tuple in &change.removed {
        sqlx::query(
            "DELETE FROM tuples WHERE tenant_id = $1 AND resource_id = $2 AND relation = $3 \
             AND subject_kind = $4 AND subject_id = $5 AND subject_relation = $6",
        )
        .bind(tenant)
        .bind(resource)
        .bind(&tuple.relation)
        .bind(&tuple.subject_kind)
        .bind(tuple.subject_id)
        .bind(&tuple.subject_relation)
        .execute(tx.conn())
        .await?;
    }
    for tuple in &change.added {
        sqlx::query(
            "INSERT INTO tuples (tenant_id, resource_id, relation, subject_kind, subject_id, \
             subject_relation, expires_at) VALUES ($1, $2, $3, $4, $5, $6, \
             timestamptz 'epoch' + $7 * interval '1 microsecond') \
             ON CONFLICT (tenant_id, resource_id, relation, subject_kind, subject_id, subject_relation) \
             DO UPDATE SET expires_at = EXCLUDED.expires_at",
        )
        .bind(tenant)
        .bind(resource)
        .bind(&tuple.relation)
        .bind(&tuple.subject_kind)
        .bind(tuple.subject_id)
        .bind(&tuple.subject_relation)
        .bind(tuple.expires_at_us)
        .execute(tx.conn())
        .await?;
    }
    let mut after = before.clone();
    after.inherit = inherit;
    after.acl_version += 1;
    hierarchy::record(
        tx,
        ctx,
        Operation::PermissionsChanged,
        before,
        after,
        change,
    )
    .await
}

/// Share `resource`. The caller has checked that the subject exists.
pub async fn create_share(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
    new: &NewShare,
) -> Result<(Share, Written), DbError> {
    let shared_by = actor(ctx)?;
    let (before, space_id) = lock(tx, ctx, resource).await?;
    require_active(&before)?;
    if new.to_guest && !tenant_policy::read(tx, ctx.tenant).await?.external_sharing {
        return Err(ResourceError::ExternalSharingDisabled.into());
    }
    check_count(tx, "shares", ctx.tenant, resource, MAX_SHARES).await?;
    let sql = format!(
        "INSERT INTO shares (tenant_id, resource_id, share_id, role, subject_kind, subject_id, \
         shared_by, message, expires_at, state) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, \
         timestamptz 'epoch' + $9 * interval '1 microsecond', 'active') RETURNING {SHARE_COLUMNS}"
    );
    let row: ShareRow = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(ctx.tenant.as_uuid())
        .bind(resource.as_uuid())
        .bind(new.share_id)
        .bind(new.role.as_str())
        .bind(new.subject.kind())
        .bind(new.subject.id())
        .bind(shared_by)
        .bind(&new.message)
        .bind(new.expires_at_us)
        .fetch_one(tx.conn())
        .await?;
    let share = decode_share(resource, row)?;
    let mut change = TupleChange::default();
    settle(tx, &before, new.role, new.subject, &mut change).await?;
    let (after, event) = apply(tx, ctx, &before, before.inherit, change).await?;
    let event = ShareEvent::new(&share, event, None);
    let position = events::append(tx, ctx.tenant, resource, events::SHARE_CREATED, &event).await?;
    Ok((share, Written::new(after, space_id, position)))
}

/// Another role for a share, and what was found out for it before the write.
#[derive(Debug, Clone, Copy)]
pub struct NewRole {
    pub role: Role,
    /// The role the share had then. The write is refused when it has another one by now.
    pub seen: Option<Role>,
    /// The caller's decision covers `own`, which giving or taking the owner role needs.
    pub may_own: bool,
    /// The share is for a guest, or for a group with one.
    pub to_guest: bool,
}

/// Give a share another role.
pub async fn change_role(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
    share_id: Uuid,
    new: NewRole,
) -> Result<(Share, Written), DbError> {
    let NewRole {
        role,
        seen,
        may_own,
        to_guest,
    } = new;
    let (before, space_id) = lock(tx, ctx, resource).await?;
    let mut share = share(tx, ctx.tenant, resource, share_id)
        .await?
        .ok_or(ResourceError::NotFound)?;
    if seen != Some(share.role) {
        return Err(ResourceError::StaleDecision.into());
    }
    check_own(&[share.role, role], may_own)?;
    if to_guest && role > share.role && !tenant_policy::read(tx, ctx.tenant).await?.external_sharing
    {
        return Err(ResourceError::ExternalSharingDisabled.into());
    }
    if share.role == role {
        return Ok((share, hierarchy::unchanged(before, space_id)));
    }
    sqlx::query(
        "UPDATE shares SET role = $4, modified_at = now(), version = version + 1 \
         WHERE tenant_id = $1 AND resource_id = $2 AND share_id = $3",
    )
    .bind(ctx.tenant.as_uuid())
    .bind(resource.as_uuid())
    .bind(share_id)
    .bind(role.as_str())
    .execute(tx.conn())
    .await?;
    let mut change = TupleChange::default();
    settle(tx, &before, share.role, share.subject, &mut change).await?;
    settle(tx, &before, role, share.subject, &mut change).await?;
    share.role = role;
    let (after, event) = apply(tx, ctx, &before, before.inherit, change).await?;
    let position = hierarchy::append_event(tx, Operation::PermissionsChanged, &event).await?;
    Ok((share, Written::new(after, space_id, position)))
}

fn check_own(roles: &[Role], may_own: bool) -> Result<(), ResourceError> {
    if roles.contains(&Role::Owner) && !may_own {
        return Err(ResourceError::OwnRequired);
    }
    Ok(())
}

/// End a share: its row stays, its tuple goes unless another share holds it.
pub async fn end_share(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
    share_id: Uuid,
    ending: Ending,
    may_own: bool,
) -> Result<Written, DbError> {
    let (before, space_id) = lock_to_end(tx, ctx, resource).await?;
    let share = share(tx, ctx.tenant, resource, share_id)
        .await?
        .ok_or(ResourceError::NotFound)?;
    check_own(&[share.role], may_own)?;
    sqlx::query(
        "UPDATE shares SET state = $4, modified_at = now(), version = version + 1 \
         WHERE tenant_id = $1 AND resource_id = $2 AND share_id = $3",
    )
    .bind(ctx.tenant.as_uuid())
    .bind(resource.as_uuid())
    .bind(share_id)
    .bind(ending.as_str())
    .execute(tx.conn())
    .await?;
    let mut change = TupleChange::default();
    settle(tx, &before, share.role, share.subject, &mut change).await?;
    let (after, event) = apply(tx, ctx, &before, before.inherit, change).await?;
    let event = ShareEvent::new(&share, event, Some(ending));
    let position = events::append(tx, ctx.tenant, resource, events::SHARE_REVOKED, &event).await?;
    Ok(Written::new(after, space_id, position))
}

/// Whether the resource takes its parent's permissions. A space has no parent.
pub async fn set_inheritance(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
    inherit: bool,
    expected_version: Option<i64>,
) -> Result<Written, DbError> {
    let (before, space_id) = lock(tx, ctx, resource).await?;
    require_active(&before)?;
    hierarchy::check_version(&before, expected_version)?;
    if before.parent_id.is_none() {
        return Err(ResourceError::SpaceHasNoParent.into());
    }
    if before.inherit == inherit {
        return Ok(hierarchy::unchanged(before, space_id));
    }
    let (after, event) = apply(tx, ctx, &before, inherit, TupleChange::default()).await?;
    let position = hierarchy::append_event(tx, Operation::PermissionsChanged, &event).await?;
    Ok(Written::new(after, space_id, position))
}

const LINK_COLUMNS: &str = "share_id, resource_id, role, audience, password_verifier, \
     (extract(epoch FROM expires_at) * 1000000)::bigint, \
     (extract(epoch FROM created_at) * 1000000)::bigint";
type LinkRow = (Uuid, Uuid, String, String, Option<String>, Option<i64>, i64);

fn decode_link(row: LinkRow) -> Result<Link, DbError> {
    let (share_id, resource, role, audience, password_verifier, expires_at_us, created_at_us) = row;
    Ok(Link {
        share_id,
        resource_id: ResourceId::from_uuid(resource).map_err(|_| corrupt("resource"))?,
        role: Role::parse(&role)?,
        audience: match audience.as_str() {
            "tenant" => Audience::Tenant,
            "anyone" => Audience::Anyone,
            _ => return Err(corrupt("audience")),
        },
        password_verifier,
        expires_at_us,
        created_at_us,
    })
}

/// The active links of a resource, at most [`MAX_LINKS`].
pub async fn links(
    tx: &mut DomainTx,
    tenant: TenantId,
    resource: ResourceId,
) -> Result<Vec<Link>, DbError> {
    let sql = format!(
        "SELECT {LINK_COLUMNS} FROM link_shares WHERE tenant_id = $1 AND resource_id = $2 \
         AND state = 'active' AND (expires_at IS NULL OR expires_at > now()) ORDER BY share_id"
    );
    let rows: Vec<LinkRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant.as_uuid())
        .bind(resource.as_uuid())
        .fetch_all(tx.conn())
        .await?;
    rows.into_iter().map(decode_link).collect()
}

/// The active link of a token.
pub async fn link_of(
    tx: &mut DomainTx,
    tenant: TenantId,
    token_hash: [u8; 32],
) -> Result<Option<Link>, DbError> {
    let sql = format!(
        "SELECT {LINK_COLUMNS} FROM link_shares WHERE tenant_id = $1 AND token_hash = $2 \
         AND state = 'active' AND (expires_at IS NULL OR expires_at > now())"
    );
    let row: Option<LinkRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant.as_uuid())
        .bind(token_hash.to_vec())
        .fetch_optional(tx.conn())
        .await?;
    row.map(decode_link).transpose()
}

fn link_tuple(share_id: Uuid, role: Role, expires_at_us: Option<i64>) -> Tuple {
    Tuple {
        relation: role.as_str().to_owned(),
        subject_kind: "link".to_owned(),
        subject_id: share_id,
        subject_relation: String::new(),
        expires_at_us,
    }
}

pub async fn create_link(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
    new: &NewLink,
) -> Result<(Link, Written), DbError> {
    let shared_by = actor(ctx)?;
    if !new.role.fits_link() {
        return Err(DbError::Invalid("a link cannot hold this role".into()));
    }
    let (before, space_id) = lock(tx, ctx, resource).await?;
    require_active(&before)?;
    if !tenant_policy::read(tx, ctx.tenant).await?.link_sharing {
        return Err(ResourceError::LinkSharingDisabled.into());
    }
    check_count(tx, "link_shares", ctx.tenant, resource, MAX_LINKS).await?;
    let sql = format!(
        "INSERT INTO link_shares (tenant_id, token_hash, resource_id, share_id, role, audience, \
         password_verifier, shared_by, expires_at, state) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, \
         timestamptz 'epoch' + $9 * interval '1 microsecond', 'active') RETURNING {LINK_COLUMNS}"
    );
    let row: LinkRow = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(ctx.tenant.as_uuid())
        .bind(new.token_hash.to_vec())
        .bind(resource.as_uuid())
        .bind(new.share_id)
        .bind(new.role.as_str())
        .bind(new.audience.as_str())
        .bind(&new.password_verifier)
        .bind(shared_by)
        .bind(new.expires_at_us)
        .fetch_one(tx.conn())
        .await?;
    let link = decode_link(row)?;
    let change = TupleChange {
        added: vec![link_tuple(link.share_id, link.role, link.expires_at_us)],
        removed: Vec::new(),
    };
    let (after, event) = apply(tx, ctx, &before, before.inherit, change).await?;
    let event = LinkShareEvent::new(&link, event, None);
    let kind = events::LINK_SHARE_CREATED;
    let position = events::append(tx, ctx.tenant, resource, kind, &event).await?;
    Ok((link, Written::new(after, space_id, position)))
}

pub async fn end_link(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    resource: ResourceId,
    share_id: Uuid,
    ending: Ending,
) -> Result<Written, DbError> {
    let (before, space_id) = lock_to_end(tx, ctx, resource).await?;
    let sql = format!(
        "UPDATE link_shares SET state = $4, modified_at = now(), version = version + 1 \
         WHERE tenant_id = $1 AND resource_id = $2 AND share_id = $3 AND state = 'active' \
         RETURNING {LINK_COLUMNS}"
    );
    let row: Option<LinkRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(ctx.tenant.as_uuid())
        .bind(resource.as_uuid())
        .bind(share_id)
        .bind(ending.as_str())
        .fetch_optional(tx.conn())
        .await?;
    let link = decode_link(row.ok_or(ResourceError::NotFound)?)?;
    let change = TupleChange {
        added: Vec::new(),
        removed: vec![link_tuple(link.share_id, link.role, None)],
    };
    let (after, event) = apply(tx, ctx, &before, before.inherit, change).await?;
    let event = LinkShareEvent::new(&link, event, Some(ending));
    let kind = events::LINK_SHARE_REVOKED;
    let position = events::append(tx, ctx.tenant, resource, kind, &event).await?;
    Ok(Written::new(after, space_id, position))
}

/// Who holds the roles of a tenant. `tenant_resource` is its `core.tenant` resource.
pub async fn tenant_roles(
    tx: &mut DomainTx,
    tenant: TenantId,
    tenant_resource: ResourceId,
) -> Result<Vec<(TenantRole, Subject)>, DbError> {
    let rows: Vec<(String, String, Uuid)> = sqlx::query_as(
        "SELECT relation, subject_kind, subject_id FROM tuples \
         WHERE tenant_id = $1 AND resource_id = $2 ORDER BY relation, subject_kind, subject_id",
    )
    .bind(tenant.as_uuid())
    .bind(tenant_resource.as_uuid())
    .fetch_all(tx.conn())
    .await?;
    let holder = |(relation, kind, id): (String, String, Uuid)| {
        let role = match relation.as_str() {
            "admin" => TenantRole::Admin,
            "auditor" => TenantRole::Auditor,
            _ => return Err(corrupt("tenant role")),
        };
        Ok((role, Subject::parse(&kind, id)?))
    };
    rows.into_iter().map(holder).collect()
}

/// Take a role from the holder of this ID, whatever its kind.
pub async fn end_tenant_role(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    tenant_resource: ResourceId,
    role: TenantRole,
    holder: Uuid,
) -> Result<Written, DbError> {
    let holders = tenant_roles(tx, ctx.tenant, tenant_resource).await?;
    let found = holders
        .iter()
        .find(|one| one.0 == role && one.1.id() == holder);
    let subject = found.ok_or(ResourceError::NotFound)?.1;
    set_tenant_role(tx, ctx, tenant_resource, role, subject, false).await
}

/// Give (`holds`) or take a role of the tenant. Taking the last direct admin's is a conflict.
pub async fn set_tenant_role(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    tenant_resource: ResourceId,
    role: TenantRole,
    subject: Subject,
    holds: bool,
) -> Result<Written, DbError> {
    let before = hierarchy::lock_target(tx, ctx, tenant_resource).await?;
    if before.type_name != types::TENANT {
        return Err(ResourceError::NotFound.into());
    }
    let holders = tenant_roles(tx, ctx.tenant, tenant_resource).await?;
    if holders.contains(&(role, subject)) == holds {
        return if holds {
            Ok(hierarchy::unchanged(before, tenant_resource))
        } else {
            Err(ResourceError::NotFound.into())
        };
    }
    let mut change = TupleChange::default();
    let tuple = subject.tuple(role.as_str(), None);
    if holds {
        change.added.push(tuple);
    } else {
        // A group does not count: it can be empty.
        let another = |one: &(TenantRole, Subject)| {
            one.0 == TenantRole::Admin && matches!(one.1, Subject::User(_)) && one.1 != subject
        };
        if role == TenantRole::Admin && !holders.iter().any(another) {
            return Err(ResourceError::LastAdmin.into());
        }
        change.removed.push(tuple);
    }
    let (after, event) = apply(tx, ctx, &before, before.inherit, change).await?;
    let position = hierarchy::append_event(tx, Operation::PermissionsChanged, &event).await?;
    Ok(Written::new(after, tenant_resource, position))
}

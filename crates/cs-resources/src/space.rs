//! Space policies (spec §4.3; M2 contract §7.4): whether resources may move into and out of a
//! space.
//!
//! A cross-space move reads both rows `FOR SHARE` and a change locks its row `FOR UPDATE`, so no
//! move commits after a `deny` on the old value. Lock order: resource rows, then `spaces` rows.

use crate::ancestors::Chain;
use crate::error::ResourceError;
use crate::events::{self, SpacePolicyChanged};
use crate::fence::Authority;
use crate::hierarchy::WriteContext;
use crate::model::SpaceKind;
use crate::types;
use cs_common::id::{ResourceId, TenantId};
use cs_db::outbox::OutboxPosition;
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoveRule {
    Allow,
    Deny,
}

impl MoveRule {
    pub const fn as_str(self) -> &'static str {
        match self {
            MoveRule::Allow => "allow",
            MoveRule::Deny => "deny",
        }
    }

    fn parse(text: &str) -> Result<Self, DbError> {
        match text {
            "allow" => Ok(MoveRule::Allow),
            "deny" => Ok(MoveRule::Deny),
            _ => Err(DbError::Invalid("corrupt space row: move rule".into())),
        }
    }

    /// The rule of a new space, in both directions.
    pub(crate) const fn default_for(kind: SpaceKind) -> Self {
        match kind {
            SpaceKind::Personal | SpaceKind::Shared => MoveRule::Allow,
            SpaceKind::AppPrivate => MoveRule::Deny,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpacePolicy {
    pub space_id: ResourceId,
    pub moves_in: MoveRule,
    pub moves_out: MoveRule,
    /// Version of the policy, not of the space resource.
    pub version: i64,
}

#[derive(Debug, Clone, Copy)]
enum Lock {
    Share,
    Update,
}

/// The policy of a visible space; `not_found` for any other resource.
pub async fn policy(
    tx: &mut DomainTx,
    tenant: TenantId,
    space: ResourceId,
) -> Result<SpacePolicy, DbError> {
    check_space(tx, tenant, space, Authority::System).await?;
    load(tx, tenant, space, Lock::Share).await
}

/// Change the given rules. `expected_version` is the caller's `If-Match`. Returns no outbox
/// position when nothing had to change.
pub async fn change_policy(
    tx: &mut DomainTx,
    ctx: &WriteContext<'_>,
    space: ResourceId,
    moves_in: Option<MoveRule>,
    moves_out: Option<MoveRule>,
    expected_version: Option<i64>,
) -> Result<(SpacePolicy, Option<OutboxPosition>), DbError> {
    check_space(tx, ctx.tenant, space, ctx.authority).await?;
    let before = load(tx, ctx.tenant, space, Lock::Update).await?;
    if expected_version.is_some_and(|version| version != before.version) {
        return Err(ResourceError::PreconditionFailed.into());
    }
    let mut after = before;
    after.moves_in = moves_in.unwrap_or(before.moves_in);
    after.moves_out = moves_out.unwrap_or(before.moves_out);
    if after == before {
        return Ok((before, None));
    }
    after.version += 1;
    sqlx::query(
        "UPDATE spaces SET moves_in = $3, moves_out = $4, version = $5 \
         WHERE tenant_id = $1 AND space_id = $2",
    )
    .bind(ctx.tenant.as_uuid())
    .bind(space.as_uuid())
    .bind(after.moves_in.as_str())
    .bind(after.moves_out.as_str())
    .bind(after.version)
    .execute(tx.conn())
    .await?;
    let payload = SpacePolicyChanged {
        tenant_id: ctx.tenant,
        space_id: space,
        actor: ctx.actor,
        moves_in: after.moves_in,
        moves_out: after.moves_out,
        version: after.version,
    };
    let position = events::append(
        tx,
        ctx.tenant,
        space,
        events::SPACE_POLICY_CHANGED,
        &payload,
    )
    .await?;
    Ok((after, Some(position)))
}

/// Refuse a move that either space forbids. A move inside one space reads no policy.
pub(crate) async fn check_move(
    tx: &mut DomainTx,
    tenant: TenantId,
    source: ResourceId,
    destination: ResourceId,
) -> Result<(), DbError> {
    if source == destination {
        return Ok(());
    }
    let source = load(tx, tenant, source, Lock::Share).await?;
    let destination = load(tx, tenant, destination, Lock::Share).await?;
    if source.moves_out == MoveRule::Deny || destination.moves_in == MoveRule::Deny {
        return Err(ResourceError::CrossSpaceMoveDenied.into());
    }
    Ok(())
}

/// The kinds of `spaces`, which never change.
pub async fn kinds(
    tx: &mut DomainTx,
    tenant: TenantId,
    spaces: &[Uuid],
) -> Result<HashMap<Uuid, SpaceKind>, DbError> {
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT space_id, kind FROM spaces WHERE tenant_id = $1 AND space_id = ANY($2)",
    )
    .bind(tenant.as_uuid())
    .bind(spaces)
    .fetch_all(tx.conn())
    .await?;
    let kinds = rows.into_iter().map(|(id, kind)| {
        let known = [
            SpaceKind::Personal,
            SpaceKind::Shared,
            SpaceKind::AppPrivate,
        ];
        let kind = known.into_iter().find(|one| one.as_str() == kind);
        Ok((
            id,
            kind.ok_or_else(|| DbError::Invalid("corrupt space: kind".into()))?,
        ))
    });
    kinds.collect()
}

/// Whether a space of this kind can be trashed (§7.3). The kind never changes, so no lock.
pub(crate) async fn is_trashable(
    tx: &mut DomainTx,
    tenant: TenantId,
    space: ResourceId,
) -> Result<bool, DbError> {
    let kind: Option<String> =
        sqlx::query_scalar("SELECT kind FROM spaces WHERE tenant_id = $1 AND space_id = $2")
            .bind(tenant.as_uuid())
            .bind(space.as_uuid())
            .fetch_optional(tx.conn())
            .await?;
    let kind = kind.ok_or_else(|| missing(space))?;
    Ok(kind == SpaceKind::Shared.as_str())
}

async fn check_space(
    tx: &mut DomainTx,
    tenant: TenantId,
    space: ResourceId,
    authority: Authority<'_>,
) -> Result<(), DbError> {
    let chain = Chain::lock(tx, tenant, space, authority)
        .await?
        .filter(|chain| chain.container().type_name == types::SPACE)
        .ok_or(ResourceError::NotFound)?;
    Ok(chain.check_visible()?)
}

async fn load(
    tx: &mut DomainTx,
    tenant: TenantId,
    space: ResourceId,
    lock: Lock,
) -> Result<SpacePolicy, DbError> {
    let sql = match lock {
        Lock::Share => {
            "SELECT moves_in, moves_out, version FROM spaces \
             WHERE tenant_id = $1 AND space_id = $2 FOR SHARE"
        }
        Lock::Update => {
            "SELECT moves_in, moves_out, version FROM spaces \
             WHERE tenant_id = $1 AND space_id = $2 FOR UPDATE"
        }
    };
    let row: Option<(String, String, i64)> = sqlx::query_as(sql)
        .bind(tenant.as_uuid())
        .bind(space.as_uuid())
        .fetch_optional(tx.conn())
        .await?;
    let (moves_in, moves_out, version) = row.ok_or_else(|| missing(space))?;
    Ok(SpacePolicy {
        space_id: space,
        moves_in: MoveRule::parse(&moves_in)?,
        moves_out: MoveRule::parse(&moves_out)?,
        version,
    })
}

fn missing(space: ResourceId) -> DbError {
    DbError::Invalid(format!("space {space} has no spaces row"))
}

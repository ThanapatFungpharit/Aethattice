//! Identity side of the M2 HTTP admin API (§12) and the directory (§10).
//!
//! Every write is one identity transaction with one outbox event (no network call inside).
//! Disabling a user also revokes every active session of the user (generation bump, refresh
//! families revoked, `identity.session.revoked` per session) in the same transaction, so the
//! user's access tokens stop at the next request (M1 rev 14) and the ADS denies the disabled
//! principal through the projection (§6.2).

use crate::admin::{
    AdminResult, IdentityAdmin, app, group_version, lock_tenant_membership, require_active_tenant,
    valid_name,
};
use crate::events::{USER_DISABLED, USER_ENABLED, UserDisabled, UserEnabled};
use cs_common::error::{Error, ErrorCode};
use cs_common::id::{GroupId, SessionId, TenantId, UserId};
use cs_db::outbox::{NewEvent, Outbox, OutboxPosition};
use cs_db::{DbError, DomainTx};
use serde::Serialize;
use uuid::Uuid;

/// A user as the admin API and the directory see it (never credentials).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserView {
    pub user_id: Uuid,
    pub login: String,
    pub status: String,
    pub kind: String,
    pub display_name: Option<String>,
    pub title: Option<String>,
    pub department: Option<String>,
    pub manager_id: Option<Uuid>,
    pub version: i64,
}

/// A group as the admin API and the directory see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupView {
    pub group_id: Uuid,
    pub name: String,
    pub membership_version: i64,
}

/// Profile changes (`None` = unchanged, `Some(None)` = cleared).
#[derive(Debug, Clone, Default)]
pub struct ProfilePatch {
    pub display_name: Option<Option<String>>,
    pub title: Option<Option<String>>,
    pub department: Option<Option<String>>,
    pub manager_id: Option<Option<UserId>>,
}

type UserRow = (
    Uuid,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<Uuid>,
    i64,
);

const USER_COLS: &str =
    "user_id, login, status, kind, display_name, title, department, manager_id, version";

fn user_of(r: UserRow) -> UserView {
    UserView {
        user_id: r.0,
        login: r.1,
        status: r.2,
        kind: r.3,
        display_name: r.4,
        title: r.5,
        department: r.6,
        manager_id: r.7,
        version: r.8,
    }
}

#[derive(Serialize)]
struct UserUpdated<'a> {
    tenant_id: TenantId,
    user_id: UserId,
    status: &'a str,
    version: i64,
    via: &'a str,
}

#[derive(Serialize)]
struct GroupChanged<'a> {
    tenant_id: TenantId,
    group_id: GroupId,
    name: Option<&'a str>,
    via: &'a str,
}

/// Directory query: a case-insensitive prefix on display name or login.
#[derive(Debug, Clone, Default)]
pub struct DirectoryQuery {
    pub prefix: Option<String>,
    /// Exclusive lower bound on `user_id` / `group_id` (cursor).
    pub after: Option<Uuid>,
    pub limit: i64,
    /// Guest filter (§10): only these IDs.
    pub only: Option<Vec<Uuid>>,
}

fn like_prefix(p: &str) -> String {
    let mut s = String::with_capacity(p.len() + 1);
    for c in p.to_lowercase().chars() {
        if matches!(c, '%' | '_' | '\\') {
            s.push('\\');
        }
        s.push(c);
    }
    s.push('%');
    s
}

async fn revoke_user_sessions(
    tx: &mut DomainTx,
    tenant: TenantId,
    user: UserId,
) -> Result<(), DbError> {
    let sids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT session_id FROM sessions WHERE tenant_id = $1 AND user_id = $2 AND state = 'active'",
    )
    .bind(tenant.as_uuid())
    .bind(user.as_uuid())
    .fetch_all(tx.conn())
    .await?;
    for s in sids {
        let sid = SessionId::from_uuid(s).map_err(|e| DbError::Invalid(e.to_string()))?;
        crate::session::revoke_session(tx, tenant, sid, "user_disabled").await?;
    }
    Ok(())
}

impl IdentityAdmin {
    /// Users of the tenant ordered by ID (admin list, `audit`).
    pub async fn list_users(
        &self,
        tenant: TenantId,
        q: DirectoryQuery,
    ) -> AdminResult<Vec<UserView>> {
        let rows: Vec<UserRow> = self
            .pool()
            .read_snapshot(move |tx| {
                let q = q.clone();
                Box::pin(async move {
                    let prefix = q.prefix.as_deref().map(like_prefix);
                    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "SELECT {USER_COLS} FROM users WHERE tenant_id = $1 \
                           AND ($2::uuid IS NULL OR user_id > $2) \
                           AND ($3::text IS NULL OR lower(display_name) LIKE $3 OR login LIKE $3) \
                           AND ($4::uuid[] IS NULL OR user_id = ANY($4)) \
                         ORDER BY user_id LIMIT $5"
                    )))
                    .bind(tenant.as_uuid())
                    .bind(q.after)
                    .bind(prefix)
                    .bind(q.only)
                    .bind(q.limit)
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await?;
        Ok(rows.into_iter().map(user_of).collect())
    }

    /// One user (`None` when absent).
    pub async fn user_view(&self, tenant: TenantId, user: UserId) -> AdminResult<Option<UserView>> {
        let row: Option<UserRow> = self
            .pool()
            .read_snapshot(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "SELECT {USER_COLS} FROM users WHERE tenant_id = $1 AND user_id = $2"
                    )))
                    .bind(tenant.as_uuid())
                    .bind(user.as_uuid())
                    .fetch_optional(tx.conn())
                    .await?)
                })
            })
            .await?;
        Ok(row.map(user_of))
    }

    /// The user with this normalized login (`None` when absent).
    pub async fn user_by_login(
        &self,
        tenant: TenantId,
        login: &str,
    ) -> AdminResult<Option<UserView>> {
        let login = login.to_owned();
        let row: Option<UserRow> = self
            .pool()
            .read_snapshot(move |tx| {
                let login = login.clone();
                Box::pin(async move {
                    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "SELECT {USER_COLS} FROM users WHERE tenant_id = $1 AND login = $2"
                    )))
                    .bind(tenant.as_uuid())
                    .bind(&login)
                    .fetch_optional(tx.conn())
                    .await?)
                })
            })
            .await?;
        Ok(row.map(user_of))
    }

    /// Statuses of `users` (missing users are absent from the result).
    pub async fn statuses(
        &self,
        tenant: TenantId,
        users: Vec<Uuid>,
    ) -> AdminResult<Vec<(Uuid, String)>> {
        let r = self
            .pool()
            .read_snapshot(move |tx| {
                let users = users.clone();
                Box::pin(async move {
                    Ok(sqlx::query_as(
                        "SELECT user_id, status FROM users WHERE tenant_id = $1 AND user_id = ANY($2)",
                    )
                    .bind(tenant.as_uuid())
                    .bind(&users)
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await?;
        Ok(r)
    }

    /// Disable a user (§12): status `disabled`, every session revoked, outbox
    /// `identity.user.disabled`.
    pub async fn disable_user(
        &self,
        tenant: TenantId,
        user: UserId,
    ) -> AdminResult<(UserView, OutboxPosition)> {
        let r = self
            .pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    require_active_tenant(tx, tenant).await?;
                    let row: Option<UserRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "UPDATE users SET status = 'disabled', version = version + 1, updated_at = now() \
                         WHERE tenant_id = $1 AND user_id = $2 AND status <> 'disabled' RETURNING {USER_COLS}"
                    )))
                    .bind(tenant.as_uuid())
                    .bind(user.as_uuid())
                    .fetch_optional(tx.conn())
                    .await?;
                    let Some(row) = row else {
                        return Err(app(ErrorCode::Conflict, "the user is unknown or already disabled"));
                    };
                    let v = user_of(row);
                    revoke_user_sessions(tx, tenant, user).await?;
                    let pos = Outbox::append(
                        tx,
                        NewEvent {
                            tenant_id: Some(tenant),
                            event_type: USER_DISABLED,
                            event_version: crate::events::EVENT_VERSION,
                            partition_key: user.into_uuid(),
                            payload: &UserDisabled {
                                tenant_id: tenant,
                                user_id: user,
                                status: "disabled".to_owned(),
                                version: v.version,
                                via: "admin_api".to_owned(),
                            },
                        },
                    )
                    .await?;
                    Ok((v, pos))
                })
            })
            .await?;
        Ok(r)
    }

    /// Enable a disabled user (§12): `active` when it has credentials, else `invited`; outbox
    /// `identity.user.enabled`.
    pub async fn enable_user(
        &self,
        tenant: TenantId,
        user: UserId,
    ) -> AdminResult<(UserView, OutboxPosition)> {
        let r = self
            .pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    require_active_tenant(tx, tenant).await?;
                    let row: Option<UserRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "UPDATE users SET status = CASE WHEN EXISTS (SELECT 1 FROM opaque_registrations o \
                             WHERE o.tenant_id = users.tenant_id AND o.user_id = users.user_id) \
                           THEN 'active' ELSE 'invited' END, version = version + 1, updated_at = now() \
                         WHERE tenant_id = $1 AND user_id = $2 AND status = 'disabled' RETURNING {USER_COLS}"
                    )))
                    .bind(tenant.as_uuid())
                    .bind(user.as_uuid())
                    .fetch_optional(tx.conn())
                    .await?;
                    let Some(row) = row else {
                        return Err(app(ErrorCode::Conflict, "the user is unknown or not disabled"));
                    };
                    let v = user_of(row);
                    let pos = Outbox::append(
                        tx,
                        NewEvent {
                            tenant_id: Some(tenant),
                            event_type: USER_ENABLED,
                            event_version: crate::events::EVENT_VERSION,
                            partition_key: user.into_uuid(),
                            payload: &UserEnabled {
                                tenant_id: tenant,
                                user_id: user,
                                status: v.status.clone(),
                                version: v.version,
                                via: "admin_api".to_owned(),
                            },
                        },
                    )
                    .await?;
                    Ok((v, pos))
                })
            })
            .await?;
        Ok(r)
    }

    /// Update profile fields (§12); optional CAS on `version`; outbox `identity.user.updated`.
    pub async fn update_profile(
        &self,
        tenant: TenantId,
        user: UserId,
        p: ProfilePatch,
        expected_version: Option<i64>,
    ) -> AdminResult<(UserView, OutboxPosition)> {
        for (f, v) in [
            ("display_name", &p.display_name),
            ("title", &p.title),
            ("department", &p.department),
        ] {
            if let Some(Some(s)) = v {
                valid_name(f, s)?;
            }
        }
        let r = self
            .pool()
            .transaction(move |tx| {
                let p = p.clone();
                Box::pin(async move {
                    require_active_tenant(tx, tenant).await?;
                    if let Some(Some(m)) = p.manager_id {
                        let ok: Option<i32> = sqlx::query_scalar(
                            "SELECT 1 FROM users WHERE tenant_id = $1 AND user_id = $2",
                        )
                        .bind(tenant.as_uuid())
                        .bind(m.as_uuid())
                        .fetch_optional(tx.conn())
                        .await?;
                        if ok.is_none() || m == user {
                            return Err(app(ErrorCode::InvalidRequest, "manager_id is not a valid user"));
                        }
                    }
                    let row: Option<UserRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                        "UPDATE users SET \
                           display_name = CASE WHEN $3 THEN $4 ELSE display_name END, \
                           title = CASE WHEN $5 THEN $6 ELSE title END, \
                           department = CASE WHEN $7 THEN $8 ELSE department END, \
                           manager_id = CASE WHEN $9 THEN $10 ELSE manager_id END, \
                           version = version + 1, updated_at = now() \
                         WHERE tenant_id = $1 AND user_id = $2 AND ($11::bigint IS NULL OR version = $11) \
                         RETURNING {USER_COLS}"
                    )))
                    .bind(tenant.as_uuid())
                    .bind(user.as_uuid())
                    .bind(p.display_name.is_some())
                    .bind(p.display_name.clone().flatten())
                    .bind(p.title.is_some())
                    .bind(p.title.clone().flatten())
                    .bind(p.department.is_some())
                    .bind(p.department.clone().flatten())
                    .bind(p.manager_id.is_some())
                    .bind(p.manager_id.flatten().map(UserId::into_uuid))
                    .bind(expected_version)
                    .fetch_optional(tx.conn())
                    .await?;
                    let Some(row) = row else {
                        let exists: Option<i32> = sqlx::query_scalar(
                            "SELECT 1 FROM users WHERE tenant_id = $1 AND user_id = $2",
                        )
                        .bind(tenant.as_uuid())
                        .bind(user.as_uuid())
                        .fetch_optional(tx.conn())
                        .await?;
                        return Err(if exists.is_some() {
                            app(ErrorCode::PreconditionFailed, "the user changed; reload and retry")
                        } else {
                            app(ErrorCode::NotFound, "user not found")
                        });
                    };
                    let v = user_of(row);
                    let pos = Outbox::append(
                        tx,
                        NewEvent {
                            tenant_id: Some(tenant),
                            event_type: "identity.user.updated",
                            event_version: 1,
                            partition_key: user.into_uuid(),
                            payload: &UserUpdated {
                                tenant_id: tenant,
                                user_id: user,
                                status: &v.status,
                                version: v.version,
                                via: "admin_api",
                            },
                        },
                    )
                    .await?;
                    Ok((v, pos))
                })
            })
            .await?;
        Ok(r)
    }

    /// Groups of the tenant ordered by ID, optional name prefix / ID filter.
    pub async fn list_groups(
        &self,
        tenant: TenantId,
        q: DirectoryQuery,
    ) -> AdminResult<Vec<GroupView>> {
        let rows: Vec<(Uuid, String, i64)> = self
            .pool()
            .read_snapshot(move |tx| {
                let q = q.clone();
                Box::pin(async move {
                    let prefix = q.prefix.as_deref().map(like_prefix);
                    Ok(sqlx::query_as(
                        "SELECT group_id, name, membership_version FROM groups WHERE tenant_id = $1 \
                           AND ($2::uuid IS NULL OR group_id > $2) \
                           AND ($3::text IS NULL OR lower(name) LIKE $3) \
                           AND ($4::uuid[] IS NULL OR group_id = ANY($4)) \
                         ORDER BY group_id LIMIT $5",
                    )
                    .bind(tenant.as_uuid())
                    .bind(q.after)
                    .bind(prefix)
                    .bind(q.only)
                    .bind(q.limit)
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await?;
        Ok(rows
            .into_iter()
            .map(|(group_id, name, membership_version)| GroupView {
                group_id,
                name,
                membership_version,
            })
            .collect())
    }

    /// Rename a group (§12); outbox `identity.group.renamed`.
    pub async fn rename_group(
        &self,
        tenant: TenantId,
        group: GroupId,
        name: &str,
    ) -> AdminResult<(GroupView, OutboxPosition)> {
        valid_name("name", name)?;
        let name = name.to_owned();
        let r = self
            .pool()
            .transaction(move |tx| {
                let name = name.clone();
                Box::pin(async move {
                    require_active_tenant(tx, tenant).await?;
                    let row: Option<i64> = sqlx::query_scalar(
                        "UPDATE groups SET name = $3, updated_at = now() WHERE tenant_id = $1 AND group_id = $2 \
                         RETURNING membership_version",
                    )
                    .bind(tenant.as_uuid())
                    .bind(group.as_uuid())
                    .bind(&name)
                    .fetch_optional(tx.conn())
                    .await?;
                    let Some(mv) = row else {
                        return Err(app(ErrorCode::NotFound, "group not found"));
                    };
                    let pos = Outbox::append(
                        tx,
                        NewEvent {
                            tenant_id: Some(tenant),
                            event_type: "identity.group.renamed",
                            event_version: 1,
                            partition_key: group.into_uuid(),
                            payload: &GroupChanged {
                                tenant_id: tenant,
                                group_id: group,
                                name: Some(&name),
                                via: "admin_api",
                            },
                        },
                    )
                    .await?;
                    Ok((
                        GroupView {
                            group_id: group.into_uuid(),
                            name,
                            membership_version: mv,
                        },
                        pos,
                    ))
                })
            })
            .await?;
        Ok(r)
    }

    /// Delete an empty group (§12 "delete (empty only)"): it must have no members and belong
    /// to no group (`conflict` otherwise). Outbox `identity.group.deleted`.
    pub async fn delete_group(
        &self,
        tenant: TenantId,
        group: GroupId,
    ) -> AdminResult<OutboxPosition> {
        let r = self
            .pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    lock_tenant_membership(tx, tenant).await?;
                    if group_version(tx, tenant, group).await?.is_none() {
                        return Err(app(ErrorCode::NotFound, "group not found"));
                    }
                    let used: Option<i32> = sqlx::query_scalar(
                        "SELECT 1 FROM group_members WHERE tenant_id = $1 AND (group_id = $2 \
                           OR (member_kind = 'group' AND member_id = $2)) LIMIT 1",
                    )
                    .bind(tenant.as_uuid())
                    .bind(group.as_uuid())
                    .fetch_optional(tx.conn())
                    .await?;
                    if used.is_some() {
                        return Err(app(
                            ErrorCode::Conflict,
                            "only an empty group that belongs to no group can be deleted",
                        ));
                    }
                    sqlx::query("DELETE FROM groups WHERE tenant_id = $1 AND group_id = $2")
                        .bind(tenant.as_uuid())
                        .bind(group.as_uuid())
                        .execute(tx.conn())
                        .await?;
                    let pos = Outbox::append(
                        tx,
                        NewEvent {
                            tenant_id: Some(tenant),
                            event_type: "identity.group.deleted",
                            event_version: 1,
                            partition_key: group.into_uuid(),
                            payload: &GroupChanged {
                                tenant_id: tenant,
                                group_id: group,
                                name: None,
                                via: "admin_api",
                            },
                        },
                    )
                    .await?;
                    Ok(pos)
                })
            })
            .await?;
        Ok(r)
    }

    /// The tenant's kind of `user` (`member` / `guest`) and status, `None` when absent.
    pub async fn kind_of(
        &self,
        tenant: TenantId,
        user: UserId,
    ) -> AdminResult<Option<(String, String)>> {
        Ok(self
            .user_view(tenant, user)
            .await?
            .map(|u| (u.kind, u.status)))
    }
}

/// `not_found` for admin reads of absent rows.
pub fn not_found() -> Error {
    Error::new(ErrorCode::NotFound)
}

//! Users and groups as the directory and the administration show them (M2 contract §8.5, §8.6).
//! These read the identity domain itself, so a change is visible as soon as it is committed.

use crate::admin::{
    AdminResult, GroupRecord, IdentityAdmin, Member, UserKind, UserRecord, UserStatus,
};
use cs_common::id::{GroupId, TenantId, UserId};
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

/// A user, with what only administrators see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub user: UserRecord,
    pub email: Option<String>,
    pub email_verified: bool,
}

#[derive(Debug, Clone, Default)]
pub struct UserFilter {
    /// How the login or the display name starts, in any case.
    pub starts: Option<String>,
    pub kind: Option<UserKind>,
    /// Users who are not disabled.
    pub enabled: bool,
    /// Only these.
    pub among: Option<Vec<Uuid>>,
}

/// Where a page ended: the key it is ordered by, then the ID.
pub type After = Option<(String, Uuid)>;

type AccountRow = (
    Uuid,
    String,
    String,
    String,
    Option<String>,
    i64,
    Option<String>,
    bool,
);

const ACCOUNT: &str = "user_id, login, status, kind, display_name, version, email, \
                       email_verified_at IS NOT NULL";

fn account(tenant: TenantId, row: AccountRow) -> Result<Account, DbError> {
    let (user, login, status, kind, display_name, version, email, email_verified) = row;
    Ok(Account {
        user: UserRecord {
            tenant_id: tenant,
            user_id: UserId::from_uuid(user).map_err(|e| DbError::Invalid(e.to_string()))?,
            login,
            status: UserStatus::parse(&status)?,
            kind: UserKind::parse(&kind)?,
            display_name,
            version,
        },
        email,
        email_verified,
    })
}

pub(crate) async fn account_in(
    tx: &mut DomainTx,
    tenant: TenantId,
    user: UserId,
) -> Result<Option<Account>, DbError> {
    let sql = format!("SELECT {ACCOUNT} FROM users WHERE tenant_id = $1 AND user_id = $2");
    let row: Option<AccountRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tenant.as_uuid())
        .bind(user.as_uuid())
        .fetch_optional(tx.conn())
        .await?;
    row.map(|row| account(tenant, row)).transpose()
}

/// The first text after every text that starts with `start`.
fn end_of(start: &str) -> String {
    format!("{start}\u{10ffff}")
}

impl IdentityAdmin {
    pub async fn account(&self, tenant: TenantId, user: UserId) -> AdminResult<Option<Account>> {
        let read = self
            .pool()
            .read_snapshot(move |tx| Box::pin(account_in(tx, tenant, user)));
        Ok(read.await?)
    }

    /// At most `limit` users in the order of their logins.
    pub async fn users(
        &self,
        tenant: TenantId,
        filter: UserFilter,
        after: Option<String>,
        limit: i64,
    ) -> AdminResult<Vec<Account>> {
        // Each branch reads one index range. The second one is sorted, so its size is that of the
        // matches.
        let rest = "AND ($2::text IS NULL OR login COLLATE \"C\" > $2) \
                    AND ($3::text IS NULL OR kind = $3) AND ($4 = false OR status <> 'disabled') \
                    AND ($5::uuid[] IS NULL OR user_id = ANY($5))";
        let sql = if filter.starts.is_some() {
            format!(
                "SELECT * FROM ((SELECT {ACCOUNT} FROM users WHERE tenant_id = $1 {rest} \
                 AND login COLLATE \"C\" >= $7 AND login COLLATE \"C\" < $8 \
                 ORDER BY login COLLATE \"C\" LIMIT $6) UNION \
                 (SELECT {ACCOUNT} FROM users WHERE tenant_id = $1 {rest} \
                 AND display_name IS NOT NULL AND lower(display_name) COLLATE \"C\" >= $7 \
                 AND lower(display_name) COLLATE \"C\" < $8 \
                 ORDER BY login COLLATE \"C\" LIMIT $6)) found \
                 ORDER BY login COLLATE \"C\" LIMIT $6"
            )
        } else {
            format!(
                "SELECT {ACCOUNT} FROM users WHERE tenant_id = $1 {rest} \
                 AND ($7::text IS NULL AND $8::text IS NULL) \
                 ORDER BY login COLLATE \"C\" LIMIT $6"
            )
        };
        let start = filter.starts.as_ref().map(|text| text.to_lowercase());
        let end = start.as_deref().map(end_of);
        let asked = Arc::new((sql, filter, after, start, end));
        let read = self.pool().read_snapshot(move |tx| {
            let asked = asked.clone();
            Box::pin(async move {
                let (sql, filter, after, start, end) = asked.as_ref();
                let rows: Vec<AccountRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql.clone()))
                    .bind(tenant.as_uuid())
                    .bind(after)
                    .bind(filter.kind.map(UserKind::as_str))
                    .bind(filter.enabled)
                    .bind(&filter.among)
                    .bind(limit)
                    .bind(start)
                    .bind(end)
                    .fetch_all(tx.conn())
                    .await?;
                rows.into_iter().map(|row| account(tenant, row)).collect()
            })
        });
        Ok(read.await?)
    }

    /// At most `limit` groups in the order of their names.
    pub async fn groups(
        &self,
        tenant: TenantId,
        starts: Option<String>,
        after: After,
        limit: i64,
    ) -> AdminResult<Vec<GroupRecord>> {
        let start = starts.map(|text| text.to_lowercase());
        let end = start.as_deref().map(end_of);
        let asked = Arc::new((start, end, after.unzip()));
        let read = self.pool().read_snapshot(move |tx| {
            let asked = asked.clone();
            Box::pin(async move {
                let (start, end, (after_name, after_id)) = asked.as_ref();
                let rows: Vec<(Uuid, String, i64)> = sqlx::query_as(
                    "SELECT group_id, name, membership_version FROM groups WHERE tenant_id = $1 \
                     AND ($2::text IS NULL OR (lower(name) COLLATE \"C\" >= $2 \
                       AND lower(name) COLLATE \"C\" < $3)) \
                     AND ($4::text IS NULL OR lower(name) COLLATE \"C\" > lower($4) COLLATE \"C\" \
                       OR (lower(name) COLLATE \"C\" = lower($4) COLLATE \"C\" AND group_id > $5)) \
                     ORDER BY lower(name) COLLATE \"C\", group_id LIMIT $6",
                )
                .bind(tenant.as_uuid())
                .bind(start)
                .bind(end)
                .bind(after_name)
                .bind(after_id)
                .bind(limit)
                .fetch_all(tx.conn())
                .await?;
                let group = |(id, name, membership_version)| {
                    Ok(GroupRecord {
                        tenant_id: tenant,
                        group_id: GroupId::from_uuid(id)
                            .map_err(|e| DbError::Invalid(e.to_string()))?,
                        name,
                        membership_version,
                    })
                };
                rows.into_iter().map(group).collect()
            })
        });
        Ok(read.await?)
    }

    /// At most `limit` direct members in the order of their IDs.
    pub async fn members_after(
        &self,
        tenant: TenantId,
        group: GroupId,
        after: Uuid,
        limit: i64,
    ) -> AdminResult<Vec<Member>> {
        let read = self.pool().read_snapshot(move |tx| {
            Box::pin(async move {
                let rows: Vec<(Uuid, String)> = sqlx::query_as(
                    "SELECT member_id, member_kind FROM group_members WHERE tenant_id = $1 \
                     AND group_id = $2 AND member_id > $3 ORDER BY member_id LIMIT $4",
                )
                .bind(tenant.as_uuid())
                .bind(group.as_uuid())
                .bind(after)
                .bind(limit)
                .fetch_all(tx.conn())
                .await?;
                let member = |(id, kind): (Uuid, String)| Member::from_row(id, &kind);
                rows.into_iter().map(member).collect()
            })
        });
        Ok(read.await?)
    }
}

//! What an administrator changes through the API (M2 contract §8.6). The decision that they may was
//! taken on the projection; here, in the identity transaction, their session and account are held
//! in place, so that a change by someone whose access has ended does not commit.

use crate::admin::{
    self, AdminResult, GroupRecord, IdentityAdmin, Member, NewUser, Purpose, UserStatus, Via,
};
use crate::directory::{Account, account_in};
use crate::idem::{Entry, Idem, Opened, Ran, Reply, run};
use crate::recovery;
use crate::token;
use cs_common::error::{Error, ErrorCode, FieldError};
use cs_common::id::{GroupId, TenantId, UserId};
use cs_db::outbox::OutboxPosition;
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Instant;
use uuid::Uuid;

/// Who changes something, and until when the decision that they may is good (M2 §4.5).
#[derive(Debug, Clone, Copy)]
pub struct Administrator {
    pub user: UserId,
    pub session: Uuid,
    pub deadline: Instant,
}

#[derive(Debug, Clone)]
pub enum Change {
    CreateUser(NewUser),
    UpdateUser {
        user: UserId,
        version: i64,
        update: UserUpdate,
    },
    /// A link that sets up an account.
    SetupLink(UserId),
    Recovery(UserId),
    CreateGroup(String),
    AddMember(GroupId, Member),
    /// For a member with a guest, while the tenant forbids external sharing: changes nothing, and
    /// refuses whoever is not in the group yet.
    KeepMember(GroupId, Member),
    /// Whichever kind the member has.
    RemoveMember(GroupId, Uuid),
}

#[derive(Debug, Clone, Default)]
pub struct UserUpdate {
    pub display_name: Option<String>,
    pub enabled: Option<bool>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Changed {
    /// With `(partition, sequence)` of the event of an update.
    Account(Account, Option<(i32, i64)>),
    Group(GroupRecord),
    /// A token that is shown once, and microseconds since 1970: when a setup link expires, or from
    /// when a recovery is possible.
    Token {
        token: String,
        at_us: i64,
    },
    /// `(partition, sequence)` of the event, if there was anything to change.
    Membership(Option<(i32, i64)>),
}

impl Administrator {
    async fn hold(&self, tx: &mut DomainTx, tenant: TenantId) -> Result<(), DbError> {
        // The session first, like everything that ends one.
        let session: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM sessions WHERE tenant_id = $1 AND session_id = $2 AND user_id = $3 \
             AND state = 'active' FOR SHARE",
        )
        .bind(tenant.as_uuid())
        .bind(self.session)
        .bind(self.user.as_uuid())
        .fetch_optional(tx.conn())
        .await?;
        let member: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM users WHERE tenant_id = $1 AND user_id = $2 AND status = 'active' \
             AND kind = 'member' FOR SHARE",
        )
        .bind(tenant.as_uuid())
        .bind(self.user.as_uuid())
        .fetch_optional(tx.conn())
        .await?;
        if session.is_none() || member.is_none() {
            return Err(DbError::app(Error::new(ErrorCode::Unauthenticated)));
        }
        Ok(())
    }

    fn check_deadline(&self) -> Result<(), DbError> {
        if Instant::now() >= self.deadline {
            let detail = "The decision for this change is too old. Try again.";
            let error = Error::new(ErrorCode::Unavailable).with_detail(detail);
            return Err(DbError::app(error));
        }
        Ok(())
    }
}

fn encode(changed: &Changed) -> Result<Entry, DbError> {
    let reply = Reply::json(200, changed)?;
    Ok(match changed {
        // As long as a repeat may come; the link itself has its own expiry.
        Changed::Token { .. } => Entry::secret(reply, i64::MAX),
        _ => Entry::plain(reply),
    })
}

fn decode(idem: &Idem, stored: crate::idem::Replayed) -> AdminResult<Changed> {
    match idem.open(stored)? {
        Opened::Reply(reply) => Ok(serde_json::from_slice(&reply.body).map_err(Error::internal)?),
        Opened::Session(_) => Err(Error::new(ErrorCode::Internal).into()),
    }
}

impl IdentityAdmin {
    /// The outcome of an earlier request with the same key.
    pub async fn changed_before(&self, idem: Option<&Idem>) -> AdminResult<Option<Changed>> {
        let Some(idem) = idem else { return Ok(None) };
        let stored = idem.peek(self.pool()).await?;
        stored.map(|stored| decode(idem, stored)).transpose()
    }

    /// One change in one identity transaction, with its events.
    pub async fn change(
        &self,
        tenant: TenantId,
        by: Administrator,
        change: Change,
        idem: Option<Idem>,
    ) -> AdminResult<Changed> {
        let change = Arc::new(change);
        let settings = self.settings();
        let ran = run(
            self.pool(),
            idem.clone(),
            move |tx| {
                let change = change.clone();
                Box::pin(async move {
                    by.hold(tx, tenant).await?;
                    let changed = apply(tx, tenant, settings, &change).await?;
                    by.check_deadline()?;
                    Ok(changed)
                })
            },
            encode,
        );
        match ran.await? {
            Ran::Fresh(changed) => Ok(changed),
            Ran::Replay(stored) => {
                let idem = idem.ok_or_else(|| Error::new(ErrorCode::Internal))?;
                decode(&idem, stored)
            }
        }
    }
}

async fn apply(
    tx: &mut DomainTx,
    tenant: TenantId,
    settings: admin::Settings,
    change: &Change,
) -> Result<Changed, DbError> {
    let position = |event: OutboxPosition| Some((event.partition, event.sequence));
    Ok(match change {
        Change::CreateUser(new) => {
            let user = admin::create_user_in(tx, tenant, new, Via::Api).await?;
            let account = Account {
                user,
                email: None,
                email_verified: false,
            };
            Changed::Account(account, None)
        }
        Change::UpdateUser {
            user,
            version,
            update,
        } => {
            let event = update_user(tx, tenant, *user, *version, update).await?;
            let found = account_in(tx, tenant, *user).await?;
            Changed::Account(
                found.ok_or_else(|| missing("user"))?,
                event.and_then(position),
            )
        }
        Change::SetupLink(user) => {
            let lifetime = settings.setup_link_lifetime_secs;
            let purpose = Purpose::Account;
            let link = admin::setup_link_in(tx, tenant, *user, purpose, lifetime, Via::Api).await?;
            Changed::Token {
                token: link.token.expose_secret().clone(),
                at_us: link.expires_at_us,
            }
        }
        Change::Recovery(user) => {
            let link = token::generate(tenant)?;
            let wait = settings.recovery_wait_secs;
            let at_us =
                recovery::request_by_email_in(tx, tenant, *user, wait, None, "admin", &link.hash)
                    .await?;
            Changed::Token {
                token: link.token.expose_secret().clone(),
                at_us,
            }
        }
        Change::CreateGroup(name) => {
            Changed::Group(admin::create_group_in(tx, tenant, name, true, Via::Api).await?)
        }
        Change::AddMember(group, member) => {
            let added =
                admin::add_member_in(tx, tenant, *group, *member, None, settings.limits, Via::Api);
            match added.await? {
                Some(change) => Changed::Membership(position(change.event)),
                None => Changed::Membership(None),
            }
        }
        Change::KeepMember(group, member) => {
            if !admin::is_member_in(tx, tenant, *group, *member).await? {
                let refused =
                    Error::new(ErrorCode::PermissionDenied).with_field_error(FieldError {
                        pointer: String::new(),
                        code: "external_sharing_disabled".to_owned(),
                        detail: "The tenant does not allow guests in groups.".to_owned(),
                    });
                return Err(DbError::app(refused));
            }
            Changed::Membership(None)
        }
        Change::RemoveMember(group, id) => {
            let kind: Option<String> = sqlx::query_scalar(
                "SELECT member_kind FROM group_members \
                 WHERE tenant_id = $1 AND group_id = $2 AND member_id = $3",
            )
            .bind(tenant.as_uuid())
            .bind(group.as_uuid())
            .bind(id)
            .fetch_optional(tx.conn())
            .await?;
            let member = Member::from_row(*id, &kind.ok_or_else(|| missing("member"))?)?;
            let removed = admin::remove_member_in(tx, tenant, *group, member, None, Via::Api);
            Changed::Membership(position(removed.await?.event))
        }
    })
}

fn missing(what: &str) -> DbError {
    DbError::app(Error::new(ErrorCode::NotFound).with_detail(format!("{what} not found")))
}

async fn update_user(
    tx: &mut DomainTx,
    tenant: TenantId,
    user: UserId,
    version: i64,
    update: &UserUpdate,
) -> Result<Option<OutboxPosition>, DbError> {
    let row: Option<(String, i64, bool, bool)> = sqlx::query_as(
        "SELECT status, version, email IS NOT NULL, EXISTS (SELECT 1 FROM opaque_registrations r \
         WHERE r.tenant_id = u.tenant_id AND r.user_id = u.user_id) \
         FROM users u WHERE tenant_id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(tenant.as_uuid())
    .bind(user.as_uuid())
    .fetch_optional(tx.conn())
    .await?;
    let (status, current, has_email, registered) = row.ok_or_else(|| missing("user"))?;
    if current != version {
        let error = Error::new(ErrorCode::PreconditionFailed);
        return Err(DbError::app(error.with_detail("The user has changed.")));
    }
    let status = UserStatus::parse(&status)?;
    let enabled = match (status, update.enabled) {
        (UserStatus::Disabled, Some(true)) if registered => Some(UserStatus::Active),
        // They never set up their account, so they are invited again.
        (UserStatus::Disabled, Some(true)) => Some(UserStatus::Invited),
        (UserStatus::Invited, Some(true)) => {
            return Err(DbError::app(admin::invalid_transition(
                "An invited user becomes active by setting up the account.",
            )));
        }
        _ => None,
    };
    if update.email_verified == Some(true) && update.email.is_none() && !has_email {
        return Err(DbError::app(admin::invalid_field(
            "/email_verified",
            "The user has no email address.",
        )));
    }
    let edits =
        update.display_name.is_some() || update.email.is_some() || update.email_verified.is_some();
    // Every event of a user goes to one partition, so the last one stands for all.
    let mut event = None;
    if edits || enabled.is_some() {
        let status = enabled.unwrap_or(status);
        let verified: bool = sqlx::query_scalar(
            "UPDATE users SET display_name = coalesce($3, display_name), \
             email = coalesce($4, email), email_verified_at = CASE \
               WHEN $5 THEN coalesce(CASE WHEN $4 IS NULL OR $4 = email \
                 THEN email_verified_at END, now()) \
               WHEN NOT $5 THEN NULL \
               WHEN $4 IS NOT NULL AND $4 IS DISTINCT FROM email THEN NULL \
               ELSE email_verified_at END, \
             status = $6, version = version + 1, updated_at = now() \
             WHERE tenant_id = $1 AND user_id = $2 RETURNING email_verified_at IS NOT NULL",
        )
        .bind(tenant.as_uuid())
        .bind(user.as_uuid())
        .bind(&update.display_name)
        .bind(&update.email)
        .bind(update.email_verified)
        .bind(status.as_str())
        .fetch_one(tx.conn())
        .await?;
        event = Some(admin::user_updated(tx, tenant, user, status, verified).await?);
    }
    if update.enabled == Some(false) {
        let disabled = admin::disable_user_in(tx, tenant, user, None, Via::Api).await?;
        event = disabled.event.or(event);
    }
    Ok(event)
}

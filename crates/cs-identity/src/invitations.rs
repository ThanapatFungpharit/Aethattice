//! Guests and invitations (M2 contract §8.2 [R1] [R14], §12 "create invitation").
//!
//! - **Guest step** of the guest-share saga ([`ensure_guest_in_tx`]): find or create the guest
//!   user for a normalized address, idempotent on (tenant, address), `kind = guest`,
//!   `status = invited`. No secret is created there. Every call touches `invited_at`
//!   (`version + 1`), which the invitation GC uses to never race a later saga for the same
//!   address.
//! - **Invitation links** ([`mint_in_tx`]): the M1 `rt1` format, stored as SHA-256 only in
//!   `invitations`; minting revokes the user's earlier active links. The token is handed to the
//!   M1 [`Notifier`] **after commit, outside the transaction** ([`send`]). It is never returned
//!   by an API, stored in an idempotency record or a saga receipt, or logged; the outbox event
//!   `identity.invitation.issued` carries no secret.
//! - **GC** ([`Invitations::gc_candidates`] + [`Invitations::disable_stale_guest`]): invited
//!   guests without an active or pending share after `guest_invite_gc_days` are disabled. The
//!   disable re-checks the row under its lock with a CAS on `version`, after the caller checked
//!   the resources share index, so a saga that touched the guest meanwhile always wins. No
//!   compensation ever disables a user [R14].

// Errors are the platform error (App. D) on the cold path.
#![allow(clippy::result_large_err)]

use crate::admin::{
    AdminResult, UserKind, UserStatus, app, is_unique_violation, require_active_tenant,
};
use crate::events::{USER_DISABLED, UserDisabled};
use crate::login::normalize_login;
use crate::notify::Notifier;
use crate::token::{self, IssuedToken};
use cs_common::error::{Error, ErrorCode, FieldError};
use cs_common::id::{TenantId, UserId};
use cs_common::secret::Secret;
use cs_db::outbox::{NewEvent, Outbox, OutboxPosition};
use cs_db::{DbError, DomainPool, DomainTx};
use serde::Serialize;
use uuid::Uuid;

/// Invitation purposes (`invitations.purpose`).
pub const PURPOSE_GUEST: &str = "guest_invite";
pub const PURPOSE_MEMBER: &str = "member_invite";
/// Outbox event of a minted invitation (no secret).
pub const INVITATION_ISSUED: &str = "identity.invitation.issued";
/// Outbox event of a guest-saga touch of an existing invited guest (no authz effect).
pub const GUEST_INVITED: &str = "identity.guest.invited";
/// Buckets of `users_invited_guests_idx`.
const INVITE_BUCKETS: i16 = 16;

#[derive(Serialize)]
struct InvitationIssued<'a> {
    tenant_id: TenantId,
    user_id: UserId,
    purpose: &'a str,
    revoked_previous: u64,
    via: &'a str,
}

#[derive(Serialize)]
struct GuestInvited<'a> {
    tenant_id: TenantId,
    user_id: UserId,
    version: i64,
    via: &'a str,
}

#[derive(Serialize)]
struct UserCreated<'a> {
    tenant_id: TenantId,
    user_id: UserId,
    kind: &'a str,
    status: &'a str,
    version: i64,
    via: &'a str,
}

/// A normalized email address (the login of a guest), or `invalid_request`.
pub fn normalize_email(raw: &str) -> Result<String, Error> {
    let bad = || {
        Error::new(ErrorCode::InvalidRequest)
            .with_detail("The email address is not valid.")
            .with_field_error(FieldError {
                pointer: "/subject/email".to_owned(),
                code: "invalid".to_owned(),
                detail: "invalid email address".to_owned(),
            })
    };
    let l = normalize_login(raw).map_err(|_| bad())?;
    let Some((local, domain)) = l.rsplit_once('@') else {
        return Err(bad());
    };
    if local.is_empty() || crate::tenant_policy::normalize_domain(domain).is_none() {
        return Err(bad());
    }
    Ok(l)
}

fn bucket(user: &UserId) -> i16 {
    let b = user.as_uuid().as_bytes();
    i16::from(b[15]) % INVITE_BUCKETS
}

/// The resolved guest of a guest-share saga step.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GuestRef {
    pub user_id: UserId,
    /// `member` when the address belongs to a member after all (created concurrently).
    pub kind: String,
    pub status: String,
    pub created: bool,
}

/// Guest-share saga step (1) (§8.2): find or create the invited guest for `email` (already
/// normalized) inside `tx`. Writes one outbox event (`identity.user.created` for a new guest,
/// `identity.guest.invited` otherwise).
pub async fn ensure_guest_in_tx(
    tx: &mut DomainTx,
    tenant: TenantId,
    email: &str,
    new_id: UserId,
    via: &str,
) -> Result<(GuestRef, OutboxPosition), DbError> {
    require_active_tenant(tx, tenant).await?;
    // Two passes: a concurrent saga may insert the same address between our read and insert
    // (READ COMMITTED: the second read sees its committed row).
    let mut inserted = None;
    for _ in 0..2 {
        let row: Option<(Uuid, String, String)> = sqlx::query_as(
            "SELECT user_id, kind, status FROM users WHERE tenant_id = $1 AND login = $2 FOR UPDATE",
        )
        .bind(tenant.as_uuid())
        .bind(email)
        .fetch_optional(tx.conn())
        .await?;
        if let Some((uid, kind, status)) = row {
            let user = UserId::from_uuid(uid).map_err(|e| DbError::Invalid(e.to_string()))?;
            let version: i64 = sqlx::query_scalar(
                "UPDATE users SET invited_at = CASE WHEN status = 'invited' AND kind = 'guest' THEN now() ELSE invited_at END, \
                   invite_bucket = CASE WHEN status = 'invited' AND kind = 'guest' THEN $3 ELSE invite_bucket END, \
                   version = version + 1, updated_at = now() \
                 WHERE tenant_id = $1 AND user_id = $2 RETURNING version",
            )
            .bind(tenant.as_uuid())
            .bind(uid)
            .bind(bucket(&user))
            .fetch_one(tx.conn())
            .await?;
            let pos = Outbox::append(
                tx,
                NewEvent {
                    tenant_id: Some(tenant),
                    event_type: GUEST_INVITED,
                    event_version: 1,
                    partition_key: uid,
                    payload: &GuestInvited {
                        tenant_id: tenant,
                        user_id: user,
                        version,
                        via,
                    },
                },
            )
            .await?;
            return Ok((
                GuestRef {
                    user_id: user,
                    kind,
                    status,
                    created: false,
                },
                pos,
            ));
        }
        let user = new_id;
        let n = sqlx::query(
            "INSERT INTO users (tenant_id, user_id, login, status, kind, version, invited_at, invite_bucket) \
             VALUES ($1, $2, $3, 'invited', 'guest', 1, now(), $4) ON CONFLICT DO NOTHING",
        )
        .bind(tenant.as_uuid())
        .bind(user.as_uuid())
        .bind(email)
        .bind(bucket(&user))
        .execute(tx.conn())
        .await?
        .rows_affected();
        if n == 1 {
            inserted = Some(user);
            break;
        }
    }
    let Some(user) = inserted else {
        return Err(DbError::Invalid(
            "guest row neither found nor inserted".into(),
        ));
    };
    let pos = Outbox::append(
        tx,
        NewEvent {
            tenant_id: Some(tenant),
            event_type: "identity.user.created",
            event_version: 1,
            partition_key: user.into_uuid(),
            payload: &UserCreated {
                tenant_id: tenant,
                user_id: user,
                kind: UserKind::Guest.as_str(),
                status: UserStatus::Invited.as_str(),
                version: 1,
                via,
            },
        },
    )
    .await?;
    Ok((
        GuestRef {
            user_id: user,
            kind: "guest".to_owned(),
            status: "invited".to_owned(),
            created: true,
        },
        pos,
    ))
}

/// Mint an invitation link for the `invited` user (revoking earlier active ones) inside `tx`.
/// Returns `None` (and writes nothing) when the user is no longer `invited`. The returned
/// token must be sent only after commit ([`send`]) and never stored elsewhere.
pub async fn mint_in_tx(
    tx: &mut DomainTx,
    tenant: TenantId,
    user: UserId,
    purpose: &'static str,
    lifetime_secs: i64,
    via: &str,
) -> Result<Option<(IssuedToken, String, OutboxPosition)>, DbError> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT status, login FROM users WHERE tenant_id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(tenant.as_uuid())
    .bind(user.as_uuid())
    .fetch_optional(tx.conn())
    .await?;
    let Some((status, login)) = row else {
        return Ok(None);
    };
    if status != UserStatus::Invited.as_str() {
        return Ok(None);
    }
    let revoked = sqlx::query(
        "UPDATE invitations SET state = 'revoked', version = version + 1 \
         WHERE tenant_id = $1 AND user_id = $2 AND state = 'active'",
    )
    .bind(tenant.as_uuid())
    .bind(user.as_uuid())
    .execute(tx.conn())
    .await?
    .rows_affected();
    let issued = token::generate(tenant)?;
    sqlx::query(
        "INSERT INTO invitations (tenant_id, token_hash, user_id, purpose, state, expires_at, version) \
         VALUES ($1, $2, $3, $4, 'active', now() + make_interval(secs => $5::float8), 1)",
    )
    .bind(tenant.as_uuid())
    .bind(issued.hash.as_bytes().as_slice())
    .bind(user.as_uuid())
    .bind(purpose)
    .bind(lifetime_secs as f64)
    .execute(tx.conn())
    .await?;
    let pos = Outbox::append(
        tx,
        NewEvent {
            tenant_id: Some(tenant),
            event_type: INVITATION_ISSUED,
            event_version: 1,
            partition_key: user.into_uuid(),
            payload: &InvitationIssued {
                tenant_id: tenant,
                user_id: user,
                purpose,
                revoked_previous: revoked,
                via,
            },
        },
    )
    .await?;
    Ok(Some((issued, login, pos)))
}

/// Hand a committed invitation to the notifier (after commit, outside every transaction).
/// Delivery is best effort (M1 rev 13); a failure is logged without the token or address.
pub async fn send(notifier: &dyn Notifier, to: &str, token: &Secret<String>) {
    if let Err(e) = notifier.invitation_link(to, token).await {
        tracing::warn!(code = %e.code(), "invitation not handed to the notifier");
    }
}

/// An invited guest that may be stale (GC candidate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcCandidate {
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub version: i64,
}

/// Invitation operations over the identity pool.
#[derive(Debug, Clone)]
pub struct Invitations {
    pool: DomainPool,
    lifetime_secs: i64,
}

impl Invitations {
    /// `lifetime_secs`: policy `setup_link_lifetime_secs` (invitations use the setup-link
    /// lifetime).
    pub fn new(pool: DomainPool, lifetime_secs: i64) -> Self {
        Self {
            pool,
            lifetime_secs,
        }
    }

    pub fn pool(&self) -> &DomainPool {
        &self.pool
    }

    pub fn lifetime_secs(&self) -> i64 {
        self.lifetime_secs
    }

    /// Mint a fresh invitation for an invited user (resend, approval) and send it after
    /// commit. `Ok(false)` when the user is not (or no longer) `invited`.
    pub async fn mint_and_send(
        &self,
        tenant: TenantId,
        user: UserId,
        purpose: &'static str,
        notifier: &dyn Notifier,
        via: &str,
    ) -> AdminResult<bool> {
        let lifetime = self.lifetime_secs;
        let via = via.to_owned();
        let minted = self
            .pool
            .transaction(move |tx| {
                let via = via.clone();
                Box::pin(async move {
                    Ok(mint_in_tx(tx, tenant, user, purpose, lifetime, &via)
                        .await?
                        .map(|(t, login, _)| (t, login)))
                })
            })
            .await?;
        match minted {
            Some((t, login)) => {
                send(notifier, &login, &t.token).await;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Whether the token hash belongs to the user's current active invitation (after a saga
    /// step committed, before sending the token it minted).
    pub async fn is_current(&self, tenant: TenantId, hash: [u8; 32]) -> AdminResult<bool> {
        let n: Option<i32> = self
            .pool
            .read_snapshot(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_scalar(
                        "SELECT 1 FROM invitations WHERE tenant_id = $1 AND token_hash = $2 AND state = 'active'",
                    )
                    .bind(tenant.as_uuid())
                    .bind(hash.as_slice())
                    .fetch_optional(tx.conn())
                    .await?)
                })
            })
            .await?;
        Ok(n.is_some())
    }

    /// Invited guests whose last invitation is older than `min_days` (the smallest
    /// `guest_invite_gc_days` of any tenant is 1), at most `limit`, across tenants.
    pub async fn gc_candidates(&self, min_days: i64, limit: i64) -> AdminResult<Vec<GcCandidate>> {
        let rows: Vec<(Uuid, Uuid, i64)> = self
            .pool
            .read_snapshot(move |tx| {
                Box::pin(async move {
                    let mut out = Vec::new();
                    for b in 0..INVITE_BUCKETS {
                        let rows: Vec<(Uuid, Uuid, i64)> = sqlx::query_as(
                            "SELECT tenant_id, user_id, version FROM users \
                             WHERE invite_bucket = $1 AND invited_at IS NOT NULL AND status = 'invited' \
                               AND kind = 'guest' AND invited_at < now() - make_interval(days => $2::int) \
                             ORDER BY invited_at LIMIT $3",
                        )
                        .bind(b)
                        .bind(i32::try_from(min_days).unwrap_or(1))
                        .bind(limit)
                        .fetch_all(tx.conn())
                        .await?;
                        out.extend(rows);
                    }
                    Ok(out)
                })
            })
            .await?;
        rows.into_iter()
            .map(|(t, u, version)| {
                Ok(GcCandidate {
                    tenant_id: TenantId::from_uuid(t).map_err(Error::internal)?,
                    user_id: UserId::from_uuid(u).map_err(Error::internal)?,
                    version,
                })
            })
            .collect()
    }

    /// Disable one stale invited guest (§8.2 [R14]) if, under its row lock, it is still the
    /// same version, still `invited`, and its invitation is older than `days`. The caller has
    /// checked the resources share index after reading the candidate. Revokes its active
    /// invitations; outbox `identity.user.disabled` (`via = guest_invite_gc`).
    pub async fn disable_stale_guest(&self, c: GcCandidate, days: i64) -> AdminResult<bool> {
        let r = self
            .pool
            .transaction(move |tx| {
                Box::pin(async move {
                    let n: Option<i64> = sqlx::query_scalar(
                        "UPDATE users SET status = 'disabled', version = version + 1, updated_at = now() \
                         WHERE tenant_id = $1 AND user_id = $2 AND version = $3 AND status = 'invited' \
                           AND kind = 'guest' AND invited_at < now() - make_interval(days => $4::int) \
                         RETURNING version",
                    )
                    .bind(c.tenant_id.as_uuid())
                    .bind(c.user_id.as_uuid())
                    .bind(c.version)
                    .bind(i32::try_from(days).unwrap_or(30))
                    .fetch_optional(tx.conn())
                    .await?;
                    let Some(version) = n else {
                        return Ok(false);
                    };
                    sqlx::query(
                        "UPDATE invitations SET state = 'revoked', version = version + 1 \
                         WHERE tenant_id = $1 AND user_id = $2 AND state = 'active'",
                    )
                    .bind(c.tenant_id.as_uuid())
                    .bind(c.user_id.as_uuid())
                    .execute(tx.conn())
                    .await?;
                    Outbox::append(
                        tx,
                        NewEvent {
                            tenant_id: Some(c.tenant_id),
                            event_type: USER_DISABLED,
                            event_version: crate::events::EVENT_VERSION,
                            partition_key: c.user_id.into_uuid(),
                            payload: &UserDisabled {
                                tenant_id: c.tenant_id,
                                user_id: c.user_id,
                                status: "disabled".to_owned(),
                                version,
                                via: "guest_invite_gc".to_owned(),
                            },
                        },
                    )
                    .await?;
                    Ok(true)
                })
            })
            .await?;
        Ok(r)
    }

    /// Create an `invited` member and mint its invitation in one identity transaction, then
    /// send the link after commit (admin API "create invitation", §12). Returns the user ID.
    pub async fn invite_member(
        &self,
        tenant: TenantId,
        email: &str,
        display_name: Option<String>,
        notifier: &dyn Notifier,
    ) -> AdminResult<(UserId, OutboxPosition)> {
        let email = normalize_email(email)?;
        if let Some(d) = &display_name {
            crate::admin::valid_name("display_name", d)?;
        }
        let lifetime = self.lifetime_secs;
        let (user, token, login, pos) = self
            .pool
            .transaction(move |tx| {
                let (email, display_name) = (email.clone(), display_name.clone());
                Box::pin(async move {
                    require_active_tenant(tx, tenant).await?;
                    let user = UserId::generate()?;
                    let r = sqlx::query(
                        "INSERT INTO users (tenant_id, user_id, login, status, kind, display_name, version) \
                         VALUES ($1, $2, $3, 'invited', 'member', $4, 1)",
                    )
                    .bind(tenant.as_uuid())
                    .bind(user.as_uuid())
                    .bind(&email)
                    .bind(display_name.as_deref())
                    .execute(tx.conn())
                    .await
                    .map_err(DbError::from);
                    match r {
                        Err(e) if is_unique_violation(&e) => {
                            return Err(app(
                                ErrorCode::Conflict,
                                "a user with this login already exists in the tenant",
                            ));
                        }
                        Err(e) => return Err(e),
                        Ok(_) => {}
                    }
                    Outbox::append(
                        tx,
                        NewEvent {
                            tenant_id: Some(tenant),
                            event_type: "identity.user.created",
                            event_version: 1,
                            partition_key: user.into_uuid(),
                            payload: &UserCreated {
                                tenant_id: tenant,
                                user_id: user,
                                kind: UserKind::Member.as_str(),
                                status: UserStatus::Invited.as_str(),
                                version: 1,
                                via: "admin_api",
                            },
                        },
                    )
                    .await?;
                    let Some((t, login, pos)) =
                        mint_in_tx(tx, tenant, user, PURPOSE_MEMBER, lifetime, "admin_api").await?
                    else {
                        return Err(DbError::Invalid("new user is not invited".into()));
                    };
                    Ok((user, t, login, pos))
                })
            })
            .await?;
        send(notifier, &login, &token.token).await;
        Ok((user, pos))
    }
}

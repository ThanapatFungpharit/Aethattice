//! The guest-share saga (M2 contract §8.2 [R1] [R14]), on the M0 saga framework.
//!
//! Steps: (1) `guest`, identity: find or create the invited guest for the normalized address
//! (idempotent on (tenant, address); the user ID is chosen before the saga starts, so the
//! pivot knows it without reading the identity domain); (2) **pivot** `share`, resources: the
//! share and its tuples (`active`), or `pending_approval` without tuples, validating the
//! stored resource fence of the authorizing decision; (3) `invite`, identity, post-pivot and
//! forward-only: mint an invitation link (SHA-256 stored) when the share is active and the
//! guest still `invited`.
//!
//! **The link never enters a durable record [R1]:** the minted token stays in the memory of
//! the node that runs the step. That node (the HTTP node, or the worker's saga reconciler, TL
//! ruling rev 14) hands it to its own M1 `Notifier` after commit, outside every transaction:
//! a hand-off task waits until the token's hash is the guest's committed active invitation
//! and then sends it once; a transaction that rolled back (its token never becomes active)
//! or a later resend (which revokes it) sends nothing. Step results and receipts hold IDs and
//! states only.
//!
//! **No compensation disables a user [R14]:** compensating the guest step writes only an audit
//! event; an invited guest left without shares is disabled later by the invitation GC.

use cs_common::id::{OperationId, ResourceId, UserId};
use cs_common::secret::Secret;
use cs_common::vector::DomainId;
use cs_db::{DbError, DomainTx};
use cs_db::DomainPool;
use cs_db::idempotency::{IdempotencyRecords, IdempotencyScope, StoredResponse};
use cs_ops::saga::{
    OutboxRef, ReconcileContext, ReconcileVerdict, SagaDefinition, SagaDoc, SagaState,
    StepContext, StepDef, StepDone, TerminalContext,
};
use cs_resources::fence::{FenceEntry, ResourceFence};
use cs_resources::routing::Router;
use cs_resources::service::WriteCtx;
use cs_resources::sharing::{NewShare, create_share_tx};
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

pub const SAGA_TYPE: &str = "guest_share";
const STEP_GUEST: &str = "guest";
const STEP_SHARE: &str = "share";
const STEP_INVITE: &str = "invite";

/// Saga input (no secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestShareInput {
    pub resource_id: ResourceId,
    pub share_id: Uuid,
    pub email: String,
    pub guest_user_id: UserId,
    pub role: String,
    pub message: Option<String>,
    pub expires_at_us: Option<i64>,
    pub pending_approval: bool,
    pub fence: Vec<FenceEntry>,
    /// The request's idempotency claim (rev 16 (5)): whichever node completes the saga
    /// resolves it. Absent on operations started before rev 16.
    #[serde(default)]
    pub idem: Option<IdemClaim>,
}

/// Where the claim of the request lives and what its response needs (no secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdemClaim {
    /// The client's `Idempotency-Key` (scope = tenant, saga actor, key).
    pub key: String,
    /// Epoch pair of the authorizing decisions.
    pub epoch: cs_authz::requirement::Epoch,
    pub resources_cluster: Uuid,
    pub identity_cluster: Uuid,
}

impl GuestShareInput {
    fn decode(b: &[u8]) -> Result<Self, DbError> {
        cs_crypto::cbor::from_canonical(b, 64 * 1024).map_err(|e| DbError::Invalid(e.to_string()))
    }
}

/// Result of the share step (no secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareStepResult {
    pub share_id: Uuid,
    pub state: String,
}

/// Result of the invite step: `sent` (minted), `pending_approval`, or `none` (nothing minted:
/// the guest is no longer invited).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteStepResult {
    pub invite: String,
}

#[derive(Serialize)]
struct Deferred<'a> {
    tenant_id: cs_common::id::TenantId,
    user_id: UserId,
    reason: &'a str,
}

/// How long a hand-off task waits for the minting transaction to commit.
const HANDOFF_WAIT: Duration = Duration::from_secs(30);
const HANDOFF_POLL: Duration = Duration::from_millis(50);

/// The saga definition, with this node's invitation hand-off to its notifier.
pub struct GuestShareSaga {
    router: Router,
    journal_shards: u32,
    invitations: cs_identity::invitations::Invitations,
    notifier: Arc<dyn cs_identity::notify::Notifier>,
}

impl std::fmt::Debug for GuestShareSaga {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestShareSaga").finish_non_exhaustive()
    }
}

fn enc<T: Serialize>(t: &T) -> Result<Vec<u8>, DbError> {
    cs_crypto::cbor::to_canonical(t).map_err(|e| DbError::Invalid(e.to_string()))
}

impl GuestShareSaga {
    /// `invitations` carries the invitation lifetime (policy `setup_link_lifetime_secs`).
    pub fn new(
        router: Router,
        journal_shards: u32,
        invitations: cs_identity::invitations::Invitations,
        notifier: Arc<dyn cs_identity::notify::Notifier>,
    ) -> Self {
        Self {
            router,
            journal_shards,
            invitations,
            notifier,
        }
    }

    /// Hand a minted token to the notifier once its transaction committed (see the module
    /// docs). Never blocks the step; never logs the token or the address.
    fn hand_off(
        &self,
        tenant: cs_common::id::TenantId,
        op: OperationId,
        to: String,
        token: Secret<String>,
    ) {
        let (inv, notifier) = (self.invitations.clone(), self.notifier.clone());
        let hash = *cs_identity::token::TokenHash::of(token.expose_secret()).as_bytes();
        tokio::spawn(async move {
            let start = tokio::time::Instant::now();
            while start.elapsed() < HANDOFF_WAIT {
                match inv.is_current(tenant, hash).await {
                    Ok(true) => {
                        cs_identity::invitations::send(notifier.as_ref(), &to, &token).await;
                        return;
                    }
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!(operation = %op, code = %e.into_inner().code(), "invitation state unreadable");
                    }
                }
                tokio::time::sleep(HANDOFF_POLL).await;
            }
            tracing::debug!(operation = %op, "minted invitation never became current; not sent");
        });
    }

    async fn guest(&self, ctx: &StepContext, tx: &mut DomainTx) -> Result<StepDone, DbError> {
        let input = GuestShareInput::decode(&ctx.input)?;
        let (g, pos) = cs_identity::invitations::ensure_guest_in_tx(
            tx,
            ctx.tenant_id,
            &input.email,
            input.guest_user_id,
            "guest_share",
        )
        .await?;
        if g.user_id != input.guest_user_id {
            // The address now belongs to another user: the handler restarts with it.
            return Err(DbError::app(
                cs_common::Error::new(cs_common::error::ErrorCode::Conflict)
                    .with_detail("the address changed owner; retry"),
            ));
        }
        Ok(StepDone {
            result: enc(&g)?,
            outbox: vec![OutboxRef::from(&pos)],
        })
    }

    async fn share(&self, ctx: &StepContext, tx: &mut DomainTx) -> Result<StepDone, DbError> {
        let input = GuestShareInput::decode(&ctx.input)?;
        let new = NewShare {
            share_id: input.share_id,
            subject: cs_resources::events::TupleSubject {
                kind: cs_resources::events::SubjectKind::User,
                id: input.guest_user_id.into_uuid(),
                relation: String::new(),
            },
            role: input.role.clone(),
            message: input.message.clone(),
            expires_at_us: input.expires_at_us,
            pending_approval: input.pending_approval,
        };
        // Resource fence of the stored authorization (§6.2); the age fence was checked when
        // the saga started.
        let fence = ResourceFence {
            entries: input.fence.clone(),
            authorized_at: None,
        };
        let rc = create_share_tx(
            tx,
            WriteCtx {
                tenant: ctx.tenant_id,
                actor: ctx.actor,
            },
            input.resource_id,
            &new,
            &fence,
            &self.router,
            self.journal_shards,
        )
        .await?;
        Ok(StepDone {
            result: enc(&ShareStepResult {
                share_id: rc.share.share_id,
                state: rc.share.state.clone(),
            })?,
            outbox: rc.outbox,
        })
    }

    async fn invite(&self, ctx: &StepContext, tx: &mut DomainTx) -> Result<StepDone, DbError> {
        let input = GuestShareInput::decode(&ctx.input)?;
        let deferred = |reason: &'static str| Deferred {
            tenant_id: ctx.tenant_id,
            user_id: input.guest_user_id,
            reason,
        };
        let (invite, pos) = if input.pending_approval {
            let pos = cs_db::outbox::Outbox::append(
                tx,
                cs_db::outbox::NewEvent {
                    tenant_id: Some(ctx.tenant_id),
                    event_type: "identity.invitation.deferred",
                    event_version: 1,
                    partition_key: input.guest_user_id.into_uuid(),
                    payload: &deferred("pending_approval"),
                },
            )
            .await?;
            ("pending_approval", pos)
        } else {
            match cs_identity::invitations::mint_in_tx(
                tx,
                ctx.tenant_id,
                input.guest_user_id,
                cs_identity::invitations::PURPOSE_GUEST,
                self.invitations.lifetime_secs(),
                "guest_share",
            )
            .await?
            {
                Some((t, login, pos)) => {
                    // In memory only; sent by this node after commit [R1].
                    self.hand_off(ctx.tenant_id, ctx.operation_id, login, t.token);
                    ("sent", pos)
                }
                None => {
                    let pos = cs_db::outbox::Outbox::append(
                        tx,
                        cs_db::outbox::NewEvent {
                            tenant_id: Some(ctx.tenant_id),
                            event_type: "identity.invitation.deferred",
                            event_version: 1,
                            partition_key: input.guest_user_id.into_uuid(),
                            payload: &deferred("not_invited"),
                        },
                    )
                    .await?;
                    ("none", pos)
                }
            }
        };
        Ok(StepDone {
            result: enc(&InviteStepResult {
                invite: invite.to_owned(),
            })?,
            outbox: vec![OutboxRef::from(&pos)],
        })
    }

    async fn compensate_guest(
        &self,
        ctx: &StepContext,
        tx: &mut DomainTx,
    ) -> Result<StepDone, DbError> {
        let input = GuestShareInput::decode(&ctx.input)?;
        let pos = cs_db::outbox::Outbox::append(
            tx,
            cs_db::outbox::NewEvent {
                tenant_id: Some(ctx.tenant_id),
                event_type: "identity.guest.share_abandoned",
                event_version: 1,
                partition_key: input.guest_user_id.into_uuid(),
                payload: &Deferred {
                    tenant_id: ctx.tenant_id,
                    user_id: input.guest_user_id,
                    reason: "share_not_created",
                },
            },
        )
        .await?;
        Ok(StepDone {
            result: Vec::new(),
            outbox: vec![OutboxRef::from(&pos)],
        })
    }
}

impl SagaDefinition for GuestShareSaga {
    fn saga_type(&self) -> &'static str {
        SAGA_TYPE
    }

    fn protocol_version(&self) -> i32 {
        1
    }

    fn steps(&self) -> Vec<StepDef> {
        vec![
            StepDef {
                name: STEP_GUEST,
                domain: DomainId::Identity,
            },
            StepDef {
                name: STEP_SHARE,
                domain: DomainId::Resources,
            },
            StepDef {
                name: STEP_INVITE,
                domain: DomainId::Identity,
            },
        ]
    }

    fn pivot(&self) -> &'static str {
        STEP_SHARE
    }

    fn apply<'c>(
        &'c self,
        ctx: &'c StepContext,
        tx: &'c mut DomainTx,
    ) -> BoxFuture<'c, Result<StepDone, DbError>> {
        Box::pin(async move {
            match ctx.step {
                STEP_GUEST => self.guest(ctx, tx).await,
                STEP_SHARE => self.share(ctx, tx).await,
                STEP_INVITE => self.invite(ctx, tx).await,
                other => Err(DbError::Invalid(format!(
                    "unknown guest-share step {other}"
                ))),
            }
        })
    }

    fn compensate<'c>(
        &'c self,
        ctx: &'c StepContext,
        _applied: &'c StepDone,
        tx: &'c mut DomainTx,
    ) -> BoxFuture<'c, Result<StepDone, DbError>> {
        Box::pin(async move {
            match ctx.step {
                STEP_GUEST => self.compensate_guest(ctx, tx).await,
                other => Err(DbError::Invalid(format!(
                    "guest-share step {other} is not compensable"
                ))),
            }
        })
    }

    fn on_terminal<'a>(
        &'a self,
        ctx: &'a TerminalContext<'a>,
    ) -> BoxFuture<'a, Result<(), DbError>> {
        Box::pin(async move {
            let Some(pool) = ctx.pools.get(&DomainId::Resources) else {
                return Ok(());
            };
            resolve_claim(pool, ctx.tenant_id, ctx.actor, ctx.state, ctx.doc)
                .await
                .map_err(DbError::app)?;
            Ok(())
        })
    }

    fn reconcile<'a>(
        &'a self,
        _ctx: &'a ReconcileContext<'a>,
    ) -> BoxFuture<'a, Result<ReconcileVerdict, DbError>> {
        // Every step is idempotent through the framework's receipts and the share row is the
        // pivot's own record; there is no derived state to compare.
        Box::pin(async move { Ok(ReconcileVerdict::Consistent) })
    }
}

/// The response the original share-to-email request returns for a terminal guest-share saga
/// (rev 16 (5)): the uniform [R14] shape for `completed`, the `conflict` problem for
/// `compensated`, `None` otherwise (the outcome is not known yet). Never a secret [R1].
pub(crate) fn terminal_response(
    state: SagaState,
    doc: &SagaDoc,
) -> Result<Option<(GuestShareInput, StoredResponse)>, cs_common::Error> {
    let input: GuestShareInput =
        cs_crypto::cbor::from_canonical(&doc.input, 64 * 1024).map_err(cs_common::Error::internal)?;
    let Some(idem) = input.idem.clone() else {
        return Ok(None);
    };
    let stored = match state {
        SagaState::Completed => {
            let mut share_state = "active".to_owned();
            let mut invite = "sent".to_owned();
            let mut outbox = Vec::new();
            for s in &doc.steps {
                let Some(d) = &s.done else { continue };
                outbox.extend(d.outbox.iter().cloned());
                if s.name == STEP_SHARE
                    && let Ok(r) = cs_crypto::cbor::from_canonical::<ShareStepResult>(&d.result, 4096)
                {
                    share_state = r.state;
                }
                if s.name == STEP_INVITE
                    && let Ok(r) =
                        cs_crypto::cbor::from_canonical::<InviteStepResult>(&d.result, 4096)
                {
                    invite = r.invite;
                }
            }
            // An active guest needs no invitation; the answer stays the uniform "sent".
            if invite == "none" {
                invite = "sent".to_owned();
            }
            let w = crate::sharing::written_from(
                idem.resources_cluster,
                idem.identity_cluster,
                &outbox,
                idem.epoch,
            )?;
            crate::handlers::store(
                axum::http::StatusCode::CREATED,
                &serde_json::json!({
                    "share_id": input.share_id.to_string(),
                    "subject": { "email": input.email },
                    "role": input.role,
                    "state": share_state,
                    "invite": invite,
                }),
                &w,
                None,
            )?
        }
        SagaState::Compensated => crate::handlers::store_problem(&compensated_error())?,
        _ => return Ok(None),
    };
    Ok(Some((input, stored)))
}

/// The answer to a share-to-email whose saga was compensated.
pub(crate) fn compensated_error() -> cs_common::Error {
    cs_common::Error::new(cs_common::error::ErrorCode::Conflict)
        .with_detail("The share could not be created; retry with a new Idempotency-Key.")
}

/// Resolve the request's idempotency claim from a terminal saga, in one resources-domain
/// transaction (any node). Returns the stored response (the first resolution wins), or `None`
/// when the saga is not terminal or carries no claim.
pub(crate) async fn resolve_claim(
    pool: &DomainPool,
    tenant: cs_common::id::TenantId,
    actor: cs_common::id::PrincipalId,
    state: SagaState,
    doc: &SagaDoc,
) -> Result<Option<StoredResponse>, cs_common::Error> {
    let Some((input, stored)) = terminal_response(state, doc)? else {
        return Ok(None);
    };
    let Some(idem) = input.idem else {
        return Ok(None);
    };
    let scope = IdempotencyScope {
        tenant_id: tenant,
        principal_id: actor,
        key: cs_common::idempotency::IdempotencyKey::parse(&idem.key)
            .map_err(cs_common::Error::internal)?,
    };
    let r = pool
        .transaction(move |tx| {
            let (scope, stored) = (scope.clone(), stored.clone());
            Box::pin(async move { IdempotencyRecords::resolve(tx, &scope, &stored).await })
        })
        .await
        .map_err(cs_common::Error::from)?;
    Ok(r)
}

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
//! **The link never enters a durable record [R1]:** the minted token is kept only in this
//! node's in-memory hand-off ([`GuestShareSaga::take_invitation`]); the HTTP handler sends it
//! through the M1 `Notifier` after the saga completed, outside every transaction, and only if
//! its hash is still the guest's active invitation. Step results and receipts hold IDs and
//! states only. If the step was completed by another node (reconciler), no email goes out; the
//! sharer recovers with `:resend-invite`.
//!
//! **No compensation disables a user [R14]:** compensating the guest step writes only an audit
//! event; an invited guest left without shares is disabled later by the invitation GC.

use cs_common::id::{OperationId, ResourceId, UserId};
use cs_common::secret::Secret;
use cs_common::vector::DomainId;
use cs_db::{DbError, DomainTx};
use cs_ops::saga::{
    OutboxRef, ReconcileContext, ReconcileVerdict, SagaDefinition, StepContext, StepDef, StepDone,
};
use cs_resources::fence::{FenceEntry, ResourceFence};
use cs_resources::routing::Router;
use cs_resources::service::WriteCtx;
use cs_resources::sharing::{NewShare, create_share_tx};
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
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

/// The saga definition, with this node's in-memory invitation hand-off.
pub struct GuestShareSaga {
    router: Router,
    journal_shards: u32,
    invite_lifetime_secs: i64,
    mailbox: Mutex<HashMap<Uuid, (String, Secret<String>)>>,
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
    pub fn new(router: Router, journal_shards: u32, invite_lifetime_secs: i64) -> Self {
        Self {
            router,
            journal_shards,
            invite_lifetime_secs,
            mailbox: Mutex::new(HashMap::new()),
        }
    }

    /// Take the invitation minted by this node for `op` (address, token).
    pub fn take_invitation(&self, op: OperationId) -> Option<(String, Secret<String>)> {
        match self.mailbox.lock() {
            Ok(mut m) => m.remove(op.as_uuid()),
            Err(p) => p.into_inner().remove(op.as_uuid()),
        }
    }

    fn put(&self, op: OperationId, v: (String, Secret<String>)) {
        match self.mailbox.lock() {
            Ok(mut m) => {
                m.insert(op.into_uuid(), v);
            }
            Err(p) => {
                p.into_inner().insert(op.into_uuid(), v);
            }
        }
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
                self.invite_lifetime_secs,
                "guest_share",
            )
            .await?
            {
                Some((t, login, pos)) => {
                    // In memory only; sent after commit by the handler [R1].
                    self.put(ctx.operation_id, (login, t.token));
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

    fn reconcile<'a>(
        &'a self,
        _ctx: &'a ReconcileContext<'a>,
    ) -> BoxFuture<'a, Result<ReconcileVerdict, DbError>> {
        // Every step is idempotent through the framework's receipts and the share row is the
        // pivot's own record; there is no derived state to compare.
        Box::pin(async move { Ok(ReconcileVerdict::Consistent) })
    }
}

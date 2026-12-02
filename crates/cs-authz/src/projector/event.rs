//! Decoding of the source events the projector consumes (M2 contract §9; payloads in
//! `cs_resources::events` and the identity outbox, TL ruling rev 7 Q2).
//!
//! The projector decodes into private structs holding only the fields it needs. Payloads are
//! deterministic CBOR (`from_canonical` rejects non-canonical bytes); extra fields are ignored,
//! so additive payload changes stay readable. Any other failure (unknown type, unknown
//! version, missing field) is a [`Classified::Stall`]: the partition stops and alerts, nothing
//! is skipped (§6.1). The DB tests encode the real payload types of `cs-resources` and
//! `cs-identity` to prove the two sides agree.

use cs_db::outbox::OutboxRecord;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

const MAX: usize = 64 * 1024;

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Summary {
    pub type_name: String,
    pub space_id: Uuid,
    pub parent_id: Option<Uuid>,
    pub state: String,
    pub acl_version: i64,
    pub generation: i64,
    pub inherit: bool,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub(crate) struct Subject {
    pub kind: String,
    pub id: Uuid,
    pub relation: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub(crate) struct Tuple {
    pub relation: String,
    pub subject: Subject,
    pub share_id: Option<Uuid>,
    pub expires_at_us: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
struct ResourcePayload {
    resource_id: Uuid,
    resource: Summary,
    #[serde(default)]
    initial_tuples: Vec<Tuple>,
    #[serde(default)]
    added: Vec<Tuple>,
    #[serde(default)]
    removed: Vec<Tuple>,
}

#[derive(Debug, Clone, Deserialize)]
struct SharePayload {
    resource_id: Uuid,
    acl_version: i64,
    added: Vec<Tuple>,
    removed: Vec<Tuple>,
}

#[derive(Debug, Clone, Deserialize)]
struct LinkPayload {
    resource_id: Uuid,
    link_share_id: Uuid,
    audience: String,
    expires_at_us: Option<i64>,
    state: String,
    version: i64,
    acl_version: i64,
    added: Vec<Tuple>,
    removed: Vec<Tuple>,
}

#[derive(Debug, Clone, Deserialize)]
struct UserCreatedPayload {
    user_id: Uuid,
    kind: String,
    status: String,
}

#[derive(Debug, Clone, Deserialize)]
struct UserStatusPayload {
    user_id: Uuid,
    status: String,
}

#[derive(Debug, Clone, Deserialize)]
struct MembershipPayload {
    group_id: Uuid,
    member_id: Uuid,
    member_kind: String,
    change: String,
}

#[derive(Debug, Clone, Deserialize)]
struct SessionPayload {
    session_id: Uuid,
}

#[derive(Debug, Clone, Deserialize)]
struct UserPayload {
    user_id: Uuid,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct PolicyValues {
    pub link_sharing: String,
    pub members_create_shared_spaces: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct PolicyPayload {
    values: PolicyValues,
}

/// Which source domain an event came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceDomain {
    Resources,
    Identity,
}

impl SourceDomain {
    pub const fn as_str(self) -> &'static str {
        match self {
            SourceDomain::Resources => "resources",
            SourceDomain::Identity => "identity",
        }
    }
}

/// Share event flavours (§6.5: updated, revoked and expired revoke).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShareChange {
    Created,
    Updated,
    Revoked,
    Expired,
    Approved,
    Rejected,
}

/// Link share event flavours (§6.5: updated, revoked and expired revoke).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinkChange {
    Created,
    Updated,
    Revoked,
    Expired,
}

/// A decoded event, ready to apply.
#[derive(Debug, Clone)]
pub(crate) enum Event {
    /// Any `resource.*` lifecycle event: upsert the projected row from the summary.
    Resource {
        event_type: String,
        resource_id: Uuid,
        summary: Summary,
        /// `resource.created` v2 initial tuples, or the `acl_changed` delta.
        added: Vec<Tuple>,
        removed: Vec<Tuple>,
    },
    Share {
        change: ShareChange,
        resource_id: Uuid,
        acl_version: i64,
        added: Vec<Tuple>,
        removed: Vec<Tuple>,
    },
    Link {
        change: LinkChange,
        resource_id: Uuid,
        link_share_id: Uuid,
        audience: String,
        expires_at_us: Option<i64>,
        state: String,
        version: i64,
        acl_version: i64,
        added: Vec<Tuple>,
        removed: Vec<Tuple>,
    },
    UserCreated {
        user_id: Uuid,
        kind: String,
        status: String,
    },
    UserStatus {
        user_id: Uuid,
        status: String,
    },
    Membership {
        group_id: Uuid,
        member_id: Uuid,
        member_kind: String,
        removed: bool,
    },
    SessionRevoked {
        session_id: Uuid,
    },
    CredentialsChanged {
        user_id: Uuid,
    },
    PolicyChanged(PolicyValues),
    /// A known event with no authorization effect: advance only.
    NoEffect,
}

/// Outcome of classifying one outbox record.
#[derive(Debug, Clone)]
pub(crate) enum Classified {
    Apply(Event),
    /// Stall the partition with this reason (never skip).
    Stall(String),
}

fn dec<T: DeserializeOwned>(r: &OutboxRecord) -> Result<T, String> {
    cs_crypto::cbor::from_canonical(&r.payload, MAX).map_err(|e| {
        format!(
            "{} v{}: undecodable payload: {e}",
            r.event_type, r.event_version
        )
    })
}

fn version(r: &OutboxRecord, ok: &[i32]) -> Result<(), String> {
    if ok.contains(&r.event_version) {
        Ok(())
    } else {
        Err(format!(
            "{}: unknown event version {}",
            r.event_type, r.event_version
        ))
    }
}

const RESOURCE_V1: &[&str] = &[
    "resource.creating",
    "resource.updated",
    "resource.renamed",
    "resource.moved",
    "resource.trashed",
    "resource.restored",
    "resource.purge_started",
    "resource.purged",
];

const IDENTITY_NO_EFFECT: &[&str] = &[
    "identity.tenant.created",
    "identity.group.created",
    "identity.setup_link.issued",
    "identity.setup_link.completed",
    "identity.recovery.requested",
    "identity.recovery.approved",
    "identity.recovery.granted",
    "identity.recovery.cancelled",
    "identity.recovery.completed",
    // M2 slice B4b (admin API, invitations): no authorization effect.
    "identity.group.renamed",
    "identity.group.deleted",
    "identity.invitation.issued",
    "identity.guest.invited",
    "identity.guest.share_abandoned",
    "identity.invitation.deferred",
];

fn classify_resources(r: &OutboxRecord) -> Result<Event, String> {
    let t = r.event_type.as_str();
    if RESOURCE_V1.contains(&t) || t == "resource.created" {
        version(
            r,
            if t == "resource.created" {
                &[1, 2]
            } else {
                &[1]
            },
        )?;
        let p: ResourcePayload = dec(r)?;
        return Ok(Event::Resource {
            event_type: t.to_owned(),
            resource_id: p.resource_id,
            summary: p.resource,
            added: p.initial_tuples,
            removed: Vec::new(),
        });
    }
    match t {
        "resource.acl_changed" | "resource.inherit_changed" => {
            version(r, &[1])?;
            let p: ResourcePayload = dec(r)?;
            Ok(Event::Resource {
                event_type: t.to_owned(),
                resource_id: p.resource_id,
                summary: p.resource,
                added: p.added,
                removed: p.removed,
            })
        }
        "share.created" | "share.updated" | "share.revoked" | "share.expired"
        | "share.approved" | "share.rejected" => {
            version(r, &[1])?;
            let p: SharePayload = dec(r)?;
            let change = match t {
                "share.created" => ShareChange::Created,
                "share.updated" => ShareChange::Updated,
                "share.revoked" => ShareChange::Revoked,
                "share.expired" => ShareChange::Expired,
                "share.approved" => ShareChange::Approved,
                _ => ShareChange::Rejected,
            };
            Ok(Event::Share {
                change,
                resource_id: p.resource_id,
                acl_version: p.acl_version,
                added: p.added,
                removed: p.removed,
            })
        }
        "link_share.created" | "link_share.updated" | "link_share.revoked"
        | "link_share.expired" => {
            version(r, &[1])?;
            let p: LinkPayload = dec(r)?;
            let change = match t {
                "link_share.created" => LinkChange::Created,
                "link_share.updated" => LinkChange::Updated,
                "link_share.revoked" => LinkChange::Revoked,
                _ => LinkChange::Expired,
            };
            if !matches!(p.audience.as_str(), "tenant" | "anyone")
                || !matches!(p.state.as_str(), "active" | "revoked" | "expired")
            {
                return Err(format!("{t}: invalid audience or state"));
            }
            Ok(Event::Link {
                change,
                resource_id: p.resource_id,
                link_share_id: p.link_share_id,
                audience: p.audience,
                expires_at_us: p.expires_at_us,
                state: p.state,
                version: p.version,
                acl_version: p.acl_version,
                added: p.added,
                removed: p.removed,
            })
        }
        "journal.routing_changed" => {
            version(r, &[1])?;
            Ok(Event::NoEffect)
        }
        // M2 §12 [OP-7]: audit record of an admin ownership transfer (M4 consumes it); the
        // tuple change travels in the same transaction's `resource.acl_changed`.
        "admin.space.owner_transferred" => {
            version(r, &[1])?;
            Ok(Event::NoEffect)
        }
        _ => Err(format!("unknown resources event type {t}")),
    }
}

fn status_ok(s: &str) -> bool {
    matches!(s, "invited" | "active" | "disabled")
}

fn classify_identity(r: &OutboxRecord) -> Result<Event, String> {
    let t = r.event_type.as_str();
    version(r, &[1])?;
    if IDENTITY_NO_EFFECT.contains(&t) {
        return Ok(Event::NoEffect);
    }
    match t {
        "identity.user.created" => {
            let p: UserCreatedPayload = dec(r)?;
            if !status_ok(&p.status) || !matches!(p.kind.as_str(), "member" | "guest") {
                return Err(format!("{t}: invalid status or kind"));
            }
            Ok(Event::UserCreated {
                user_id: p.user_id,
                kind: p.kind,
                status: p.status,
            })
        }
        "identity.user.updated" | "identity.user.disabled" | "identity.user.enabled" => {
            let p: UserStatusPayload = dec(r)?;
            if !status_ok(&p.status)
                || (t == "identity.user.disabled" && p.status != "disabled")
                || (t == "identity.user.enabled" && p.status == "disabled")
            {
                return Err(format!("{t}: invalid status"));
            }
            Ok(Event::UserStatus {
                user_id: p.user_id,
                status: p.status,
            })
        }
        "identity.group.membership_changed" => {
            let p: MembershipPayload = dec(r)?;
            let removed = match p.change.as_str() {
                "added" => false,
                "removed" => true,
                _ => return Err(format!("{t}: invalid change")),
            };
            if !matches!(p.member_kind.as_str(), "user" | "group") {
                return Err(format!("{t}: invalid member_kind"));
            }
            Ok(Event::Membership {
                group_id: p.group_id,
                member_id: p.member_id,
                member_kind: p.member_kind,
                removed,
            })
        }
        "identity.session.revoked" => {
            let p: SessionPayload = dec(r)?;
            Ok(Event::SessionRevoked {
                session_id: p.session_id,
            })
        }
        "identity.credentials.changed" => {
            let p: UserPayload = dec(r)?;
            Ok(Event::CredentialsChanged { user_id: p.user_id })
        }
        "identity.tenant.policy_changed" => {
            let p: PolicyPayload = dec(r)?;
            if !matches!(
                p.values.link_sharing.as_str(),
                "disabled" | "tenant" | "anyone"
            ) {
                return Err(format!("{t}: invalid link_sharing"));
            }
            Ok(Event::PolicyChanged(p.values))
        }
        _ => Err(format!("unknown identity event type {t}")),
    }
}

/// Classify one outbox record of `domain`.
pub(crate) fn classify(domain: SourceDomain, r: &OutboxRecord) -> Classified {
    let res = match domain {
        SourceDomain::Resources => classify_resources(r),
        SourceDomain::Identity => classify_identity(r),
    };
    match res {
        Ok(e) => Classified::Apply(e),
        Err(reason) => Classified::Stall(reason),
    }
}

/// Whether applying `e` emits at least one revocation record (the projector then reads the
/// source commit time for the latency metrics, outside the transaction).
pub(crate) fn is_revocation_source(e: &Event) -> bool {
    match e {
        Event::Resource { event_type, .. } => matches!(
            event_type.as_str(),
            "resource.moved"
                | "resource.trashed"
                | "resource.purged"
                | "resource.acl_changed"
                | "resource.inherit_changed"
        ),
        Event::Share { change, .. } => matches!(
            change,
            ShareChange::Updated | ShareChange::Revoked | ShareChange::Expired
        ),
        Event::Link { change, .. } => !matches!(change, LinkChange::Created),
        Event::UserStatus { .. }
        | Event::SessionRevoked { .. }
        | Event::CredentialsChanged { .. }
        | Event::PolicyChanged(_)
        | Event::Membership { .. } => true,
        Event::UserCreated { .. } | Event::NoEffect => false,
    }
}

//! The identity and resources events the projection reads (M2 contract §2.1).
//!
//! Every type is listed: an unknown one stops its partition, because it could be a revocation this
//! build does not understand.

use crate::error::AuthzError;
use cs_common::id::{TenantId, UserId};
use cs_common::vector::DomainId;
use cs_db::outbox::{MAX_PAYLOAD_BYTES, OutboxRecord};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

const EVENT_VERSION: i32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Resource(ResourceChange),
    UserCreated(UserCreated),
    UserStatus {
        user: Uuid,
        status: String,
    },
    CredentialsChanged {
        user: Uuid,
    },
    SessionRevoked {
        user: Uuid,
        session: Uuid,
        generation: i64,
    },
    GroupCreated {
        group: Uuid,
        membership_version: i64,
    },
    Membership(MembershipChange),
    TenantCreated,
    /// Changes nothing the projection holds.
    NoEffect,
}

/// The state of a resource after a mutation.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ResourceChange {
    tenant_id: Uuid,
    pub resource_id: Uuid,
    pub type_name: String,
    pub parent_id: Option<Uuid>,
    pub state: String,
    pub inherit: bool,
    pub acl_version: i64,
    pub generation: i64,
    pub version: i64,
    pub tuples_added: Vec<Tuple>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Tuple {
    pub relation: String,
    pub subject_kind: String,
    pub subject_id: Uuid,
    pub subject_relation: String,
    pub expires_at_us: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UserCreated {
    tenant_id: Uuid,
    pub user_id: UserId,
    pub kind: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MembershipChange {
    tenant_id: Uuid,
    pub group_id: Uuid,
    pub member_id: Uuid,
    pub member_kind: MemberKind,
    pub change: EdgeChange,
    pub membership_version: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberKind {
    User,
    Group,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeChange {
    Added,
    Removed,
}

#[derive(Deserialize)]
struct SpaceCreated {
    resource: ResourceChange,
}

#[derive(Deserialize)]
struct UserStatus {
    tenant_id: Uuid,
    user_id: Uuid,
    status: String,
}

#[derive(Deserialize)]
struct CredentialsChanged {
    tenant_id: Uuid,
    user_id: Uuid,
}

#[derive(Deserialize)]
struct SessionRevoked {
    tenant_id: Uuid,
    session_id: Uuid,
    user_id: Uuid,
    generation: i64,
}

#[derive(Deserialize)]
struct GroupCreated {
    tenant_id: Uuid,
    group_id: Uuid,
    membership_version: i64,
}

#[derive(Deserialize)]
struct TenantOnly {
    tenant_id: Uuid,
}

fn payload<T: DeserializeOwned>(record: &OutboxRecord) -> Result<T, AuthzError> {
    cs_crypto::cbor::from_canonical(&record.payload, MAX_PAYLOAD_BYTES)
        .map_err(|error| AuthzError::Event(format!("{}: {error}", record.event_type)))
}

/// Decode an event of `domain`.
pub fn decode(domain: &DomainId, record: &OutboxRecord) -> Result<Event, AuthzError> {
    if record.event_version != EVENT_VERSION {
        return Err(AuthzError::Event(format!(
            "{} has version {}",
            record.event_type, record.event_version
        )));
    }
    let (tenant, event) = match (domain, record.event_type.as_str()) {
        (
            DomainId::Resources,
            "resources.resource.created"
            | "resources.resource.updated"
            | "resources.resource.moved"
            | "resources.resource.renamed"
            | "resources.resource.trashed"
            | "resources.resource.restored"
            | "resources.resource.purged"
            | "resources.resource.permissions_changed",
        ) => {
            let change: ResourceChange = payload(record)?;
            (change.tenant_id, Event::Resource(change))
        }
        (DomainId::Resources, "resources.space.created") => {
            let created: SpaceCreated = payload(record)?;
            (
                created.resource.tenant_id,
                Event::Resource(created.resource),
            )
        }
        (
            DomainId::Resources,
            "resources.space.policy_changed"
            | "resources.saga.step"
            | "resources.folder.bucketing_candidate",
        )
        | (
            DomainId::Identity,
            "identity.setup_link.issued"
            | "identity.setup_link.completed"
            | "identity.recovery.requested"
            | "identity.recovery.approved"
            | "identity.recovery.granted"
            | "identity.recovery.cancelled"
            | "identity.recovery.completed",
        ) => (record.tenant_id, Event::NoEffect),
        (DomainId::Identity, "identity.tenant.created") => {
            let created: TenantOnly = payload(record)?;
            (created.tenant_id, Event::TenantCreated)
        }
        (DomainId::Identity, "identity.user.created") => {
            let created: UserCreated = payload(record)?;
            (created.tenant_id, Event::UserCreated(created))
        }
        (DomainId::Identity, "identity.user.updated" | "identity.user.disabled") => {
            let changed: UserStatus = payload(record)?;
            let event = Event::UserStatus {
                user: changed.user_id,
                status: changed.status,
            };
            (changed.tenant_id, event)
        }
        (DomainId::Identity, "identity.credentials.changed") => {
            let changed: CredentialsChanged = payload(record)?;
            let event = Event::CredentialsChanged {
                user: changed.user_id,
            };
            (changed.tenant_id, event)
        }
        (DomainId::Identity, "identity.session.revoked") => {
            let revoked: SessionRevoked = payload(record)?;
            let event = Event::SessionRevoked {
                user: revoked.user_id,
                session: revoked.session_id,
                generation: revoked.generation,
            };
            (revoked.tenant_id, event)
        }
        (DomainId::Identity, "identity.group.created") => {
            let created: GroupCreated = payload(record)?;
            let event = Event::GroupCreated {
                group: created.group_id,
                membership_version: created.membership_version,
            };
            (created.tenant_id, event)
        }
        (DomainId::Identity, "identity.group.membership_changed") => {
            let change: MembershipChange = payload(record)?;
            (change.tenant_id, Event::Membership(change))
        }
        (_, unknown) => {
            return Err(AuthzError::Event(format!("unknown type {unknown}")));
        }
    };
    if tenant != record.tenant_id {
        return Err(AuthzError::Event(format!(
            "{} names another tenant than its partition",
            record.event_type
        )));
    }
    Ok(event)
}

/// The tenant of a record that concerns one.
pub(crate) fn tenant_of(record: &OutboxRecord) -> Result<TenantId, AuthzError> {
    TenantId::from_uuid(record.tenant_id)
        .map_err(|error| AuthzError::Event(format!("{}: {error}", record.event_type)))
}

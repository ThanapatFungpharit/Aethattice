//! The identity and resources events the projection reads (M2 contract §2.1).
//!
//! Every type is listed: an unknown one stops its partition, because it could be a revocation this
//! build does not understand.

use crate::error::AuthzError;
use cs_common::id::{TenantId, UserId};
use cs_common::vector::DomainId;
use cs_db::outbox::{MAX_PAYLOAD_BYTES, OutboxRecord};
use serde::Deserialize;
use serde::de::{DeserializeOwned, IgnoredAny};
use uuid::Uuid;

const EVENT_VERSION: i32 = 1;

#[derive(Debug, Clone, PartialEq)]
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
    SetupCompleted(SetupCompleted),
    /// The folder may need more buckets. Changes nothing the projection holds.
    BucketingCandidate {
        folder: Uuid,
    },
    /// Changes nothing the projection holds.
    NoEffect,
}

/// The state of a resource after a mutation. Every field of the event is listed: a field this build
/// does not know could take a right away, so the event is refused.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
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
    pub tuples_removed: Vec<Tuple>,
    #[serde(rename = "actor")]
    _actor: IgnoredAny,
    #[serde(rename = "member", default)]
    _member: IgnoredAny,
    #[serde(rename = "journal")]
    _journal: IgnoredAny,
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
pub struct SetupCompleted {
    tenant_id: Uuid,
    pub user_id: UserId,
    pub purpose: String,
    /// Absent in events of the first version, whose links give no role.
    #[serde(default)]
    pub grants_admin: bool,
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

/// A share or link that was created or ended. What counts for the projection is the resource.
#[derive(Deserialize)]
struct ShareChanged {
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
struct BucketingCandidate {
    tenant_id: Uuid,
    folder_id: Uuid,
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
            "resources.share.created"
            | "resources.share.revoked"
            | "resources.link_share.created"
            | "resources.link_share.revoked",
        ) => {
            let share: ShareChanged = payload(record)?;
            (share.resource.tenant_id, Event::Resource(share.resource))
        }
        (DomainId::Resources, "resources.space.policy_changed" | "resources.saga.step")
        | (
            DomainId::Identity,
            "identity.setup_link.issued"
            | "identity.recovery.requested"
            | "identity.recovery.approved"
            | "identity.recovery.granted"
            | "identity.recovery.cancelled"
            | "identity.recovery.completed",
        ) => (record.tenant_id, Event::NoEffect),
        (DomainId::Resources, "resources.folder.bucketing_candidate") => {
            let candidate: BucketingCandidate = payload(record)?;
            let event = Event::BucketingCandidate {
                folder: candidate.folder_id,
            };
            (candidate.tenant_id, event)
        }
        (DomainId::Identity, "identity.tenant.created") => {
            let created: TenantOnly = payload(record)?;
            (created.tenant_id, Event::TenantCreated)
        }
        (DomainId::Identity, "identity.setup_link.completed") => {
            let completed: SetupCompleted = payload(record)?;
            (completed.tenant_id, Event::SetupCompleted(completed))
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;

    #[derive(Serialize)]
    struct Resource {
        tenant_id: Uuid,
        resource_id: Uuid,
        actor: Option<Uuid>,
        type_name: &'static str,
        parent_id: Option<Uuid>,
        state: &'static str,
        inherit: bool,
        acl_version: i64,
        generation: i64,
        version: i64,
        journal: (i32, i64),
        tuples_added: [(); 0],
        tuples_removed: [(); 0],
        #[serde(skip_serializing_if = "Option::is_none")]
        denies: Option<[(); 0]>,
    }

    #[test]
    fn a_resource_event_with_an_unknown_field_is_refused() {
        let tenant = Uuid::from_bytes([1; 16]);
        let decoded = |denies| {
            let resource = Resource {
                tenant_id: tenant,
                resource_id: tenant,
                actor: None,
                type_name: "core.folder",
                parent_id: None,
                state: "active",
                inherit: true,
                acl_version: 1,
                generation: 1,
                version: 1,
                journal: (0, 1),
                tuples_added: [],
                tuples_removed: [],
                denies,
            };
            let record = OutboxRecord {
                tenant_id: tenant,
                partition: 0,
                sequence: 1,
                event_id: tenant,
                event_type: "resources.resource.permissions_changed".into(),
                event_version: EVENT_VERSION,
                partition_key: tenant,
                payload: cs_crypto::cbor::to_canonical(&resource).unwrap(),
            };
            decode(&DomainId::Resources, &record)
        };
        assert!(matches!(decoded(None), Ok(Event::Resource(_))));
        assert!(matches!(decoded(Some([])), Err(AuthzError::Event(_))));
    }
}

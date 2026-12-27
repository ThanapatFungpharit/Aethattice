//! Outbox events of the resources domain (spec §4.6; M2 contract §1.1). The partition key is the
//! resource ID, so all events of one resource are ordered.

use crate::hierarchy::{TupleChange, WriteContext};
use crate::journal::{JournalPosition, Operation};
use crate::model::{Resource, ResourceState, SpaceKind};
use crate::sharing::{Audience, Ending, Link, Role, Share, Subject};
use crate::space::MoveRule;
use cs_common::id::{OperationId, ResourceId, TenantId};
use cs_db::outbox::{NewEvent, Outbox, OutboxPosition};
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const EVENT_VERSION: i32 = 1;

pub const SPACE_CREATED: &str = "resources.space.created";
pub const SPACE_POLICY_CHANGED: &str = "resources.space.policy_changed";
pub const SHARE_CREATED: &str = "resources.share.created";
pub const SHARE_REVOKED: &str = "resources.share.revoked";
pub const LINK_SHARE_CREATED: &str = "resources.link_share.created";
pub const LINK_SHARE_REVOKED: &str = "resources.link_share.revoked";
pub const SAGA_STEP: &str = "resources.saga.step";
pub const BUCKETING_CANDIDATE: &str = "resources.folder.bucketing_candidate";

/// The event of a resource mutation.
pub const fn resource_event_type(operation: Operation) -> &'static str {
    match operation {
        Operation::Created => "resources.resource.created",
        Operation::Updated => "resources.resource.updated",
        Operation::Moved => "resources.resource.moved",
        Operation::Renamed => "resources.resource.renamed",
        Operation::Trashed => "resources.resource.trashed",
        Operation::Restored => "resources.resource.restored",
        Operation::Purged => "resources.resource.purged",
        Operation::PermissionsChanged => "resources.resource.permissions_changed",
    }
}

/// A relationship tuple on the event's resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tuple {
    pub relation: String,
    pub subject_kind: String,
    pub subject_id: Uuid,
    /// Empty when the subject is not a subject set.
    pub subject_relation: String,
    pub expires_at_us: Option<i64>,
}

/// Payload of every `resources.resource.*` event: the state after the mutation, which is what the
/// authorization projection stores (§1.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceEvent {
    pub tenant_id: TenantId,
    pub resource_id: ResourceId,
    /// `None` for system actions.
    pub actor: Option<Uuid>,
    /// The member who opened the link share that `actor` is, if they were signed in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<Uuid>,
    pub type_name: String,
    pub parent_id: Option<ResourceId>,
    pub state: ResourceState,
    pub inherit: bool,
    pub acl_version: i64,
    pub generation: i64,
    pub version: i64,
    pub journal: JournalPosition,
    /// Tuples this mutation wrote.
    pub tuples_added: Vec<Tuple>,
    /// Tuples it deleted. Their expiry does not matter.
    pub tuples_removed: Vec<Tuple>,
}

impl ResourceEvent {
    pub(crate) fn new(
        resource: &Resource,
        ctx: &WriteContext<'_>,
        journal: JournalPosition,
        tuples: TupleChange,
    ) -> Self {
        Self {
            tenant_id: resource.tenant_id,
            resource_id: resource.resource_id,
            actor: ctx.actor,
            member: ctx.member,
            type_name: resource.type_name.clone(),
            parent_id: resource.parent_id,
            state: resource.state,
            inherit: resource.inherit,
            acl_version: resource.acl_version,
            generation: resource.generation,
            version: resource.version,
            journal,
            tuples_added: tuples.added,
            tuples_removed: tuples.removed,
        }
    }
}

/// Payload of `resources.space.created`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceCreated {
    pub kind: SpaceKind,
    pub owner: Uuid,
    pub resource: ResourceEvent,
}

/// Payload of `resources.share.created` and `resources.share.revoked`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareEvent {
    pub share_id: Uuid,
    pub role: Role,
    pub subject: Subject,
    pub shared_by: Uuid,
    pub expires_at_us: Option<i64>,
    /// `None` when it was created.
    pub reason: Option<Ending>,
    pub resource: ResourceEvent,
}

impl ShareEvent {
    pub(crate) fn new(share: &Share, resource: ResourceEvent, reason: Option<Ending>) -> Self {
        Self {
            share_id: share.share_id,
            role: share.role,
            subject: share.subject,
            shared_by: share.shared_by,
            expires_at_us: share.expires_at_us,
            reason,
            resource,
        }
    }
}

/// Payload of `resources.link_share.created` and `resources.link_share.revoked`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkShareEvent {
    pub share_id: Uuid,
    pub role: Role,
    pub audience: Audience,
    pub expires_at_us: Option<i64>,
    /// `None` when it was created.
    pub reason: Option<Ending>,
    pub resource: ResourceEvent,
}

impl LinkShareEvent {
    pub(crate) fn new(link: &Link, resource: ResourceEvent, reason: Option<Ending>) -> Self {
        Self {
            share_id: link.share_id,
            role: link.role,
            audience: link.audience,
            expires_at_us: link.expires_at_us,
            reason,
            resource,
        }
    }
}

/// Payload of `resources.space.policy_changed`: the policy after the change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpacePolicyChanged {
    pub tenant_id: TenantId,
    pub space_id: ResourceId,
    pub actor: Option<Uuid>,
    pub moves_in: MoveRule,
    pub moves_out: MoveRule,
    pub version: i64,
}

/// Payload of `resources.saga.step`: a saga step that changed nothing a consumer may see (contract
/// §7.6). Consumers only advance past it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SagaStep {
    pub tenant_id: TenantId,
    pub operation_id: OperationId,
    pub saga_type: String,
    pub step: String,
    pub resource_id: ResourceId,
}

pub(crate) async fn append<P: Serialize + Sync>(
    tx: &mut DomainTx,
    tenant: TenantId,
    resource: ResourceId,
    event_type: &str,
    payload: &P,
) -> Result<OutboxPosition, DbError> {
    Outbox::append(
        tx,
        NewEvent {
            tenant_id: Some(tenant),
            event_type,
            event_version: EVENT_VERSION,
            partition_key: resource.into_uuid(),
            payload,
        },
    )
    .await
}

//! The write fence (M2 contract §4.5): a write commits only while the rows its permission decision
//! was based on are unchanged.
//!
//! Every row lock on a target or an ancestor goes through [`Authority::check`]. A revocation changes
//! one of those rows, so it either commits first and the write stops, or waits for the write.

use crate::error::ResourceError;
use crate::model::{Resource, ResourceState};
use cs_common::error::Error as PlatformError;
use cs_common::id::{ResourceId, TenantId};
use cs_common::vector::ConsistencyVector;
use cs_db::{DbError, DomainTx};
use futures::future::BoxFuture;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;
use uuid::Uuid;

/// The columns of a resource that a permission decision depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowVersion {
    pub parent_id: Option<Uuid>,
    pub acl_version: i64,
    pub generation: i64,
    pub inherit: bool,
    pub state: ResourceState,
}

impl From<&Resource> for RowVersion {
    fn from(resource: &Resource) -> Self {
        Self {
            parent_id: resource.parent_id.map(ResourceId::into_uuid),
            acl_version: resource.acl_version,
            generation: resource.generation,
            inherit: resource.inherit,
            state: resource.state,
        }
    }
}

/// What the decisions of one write were based on, and until when the write may commit.
#[derive(Debug, Clone)]
pub struct Fence {
    /// `None` when two decisions of the write saw different versions: one of them is outdated.
    rows: HashMap<Uuid, Option<RowVersion>>,
    deadline: Instant,
    /// The resources that the write changes, as far as it has come.
    changes: Arc<Mutex<BTreeSet<Uuid>>>,
}

impl Fence {
    pub fn new(rows: impl IntoIterator<Item = (Uuid, RowVersion)>, deadline: Instant) -> Self {
        let mut known: HashMap<Uuid, Option<RowVersion>> = HashMap::new();
        for (id, row) in rows {
            let first = known.entry(id).or_insert_with(|| Some(row.clone()));
            if first.as_ref() != Some(&row) {
                *first = None;
            }
        }
        Self {
            rows: known,
            deadline,
            changes: Arc::default(),
        }
    }

    /// The write is about to lock `resource` exclusively. If it has to wait for the row, others let
    /// it go first (see [`crate::waiting`]).
    pub fn changes(&self, resource: ResourceId) {
        let mut changes = self.changes.lock().unwrap_or_else(PoisonError::into_inner);
        changes.insert(resource.into_uuid());
    }

    /// What [`Self::changes`] was called for.
    pub fn changed(&self) -> Vec<Uuid> {
        let changes = self.changes.lock().unwrap_or_else(PoisonError::into_inner);
        changes.iter().copied().collect()
    }

    /// The last thing before COMMIT: the write deadline D_w bounds how long a revocation of another
    /// domain can go unseen.
    pub fn check_deadline(&self) -> Result<(), ResourceError> {
        if Instant::now() >= self.deadline {
            return Err(ResourceError::StaleDecision);
        }
        Ok(())
    }
}

/// The permissions that a saga step needs. The step may run long after the request and in another
/// process, so it decides again each time.
#[derive(Debug, Clone)]
pub struct StepRequest {
    pub tenant: TenantId,
    pub user: Uuid,
    pub session: Option<Uuid>,
    /// The link share through which the user acts, with its rights and not their own.
    pub link: Option<Uuid>,
    /// Resource and permission. `None` is the tenant resource, which holds the permission to create
    /// spaces.
    pub needs: Vec<(Option<ResourceId>, &'static str)>,
    /// The positions the request depends on.
    pub context: ConsistencyVector,
    /// As whom the step waits for the rows it changes (see [`crate::waiting`]).
    pub waiter: Uuid,
    /// The last decision was outdated: decide at the current state of the resources domain.
    pub again: bool,
}

/// Takes the permission decisions of saga steps. `cs-authz` implements it.
pub trait Authorizer: std::fmt::Debug + Send + Sync {
    fn authorize(&self, request: StepRequest) -> BoxFuture<'_, Result<Fence, Box<PlatformError>>>;
}

/// On whose authority a write happens.
#[derive(Debug, Clone, Copy)]
pub enum Authority<'a> {
    /// The system's own work, such as provisioning. Never for a request.
    System,
    /// A permission decision.
    Decided(&'a Fence),
}

impl Authority<'_> {
    /// See [`Fence::changes`].
    pub(crate) fn changes(&self, resource: ResourceId) {
        if let Authority::Decided(fence) = self {
            fence.changes(resource);
        }
    }

    /// Compare a row that this transaction has locked with the decision. A row the decision did not
    /// read is a difference too: the resource has other ancestors now.
    pub(crate) fn check(&self, id: ResourceId, row: &RowVersion) -> Result<(), ResourceError> {
        match self {
            Authority::System => Ok(()),
            Authority::Decided(fence) => match fence.rows.get(id.as_uuid()) {
                Some(Some(decided)) if decided == row => Ok(()),
                _ => Err(ResourceError::StaleDecision),
            },
        }
    }

    /// Lock and compare every row of the decision. For a write that locks none of them itself: a
    /// new space has no parent, and its permission comes from the tenant resource.
    pub(crate) async fn check_all(
        &self,
        tx: &mut DomainTx,
        tenant: TenantId,
    ) -> Result<(), DbError> {
        let Authority::Decided(fence) = self else {
            return Ok(());
        };
        let mut ids: Vec<Uuid> = fence.rows.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            let id = ResourceId::from_uuid(id)
                .map_err(|_| DbError::Invalid("a decision names an invalid resource".into()))?;
            let row = crate::model::load(tx, tenant, id, crate::model::Lock::Share)
                .await?
                .ok_or(ResourceError::StaleDecision)?;
            self.check(id, &RowVersion::from(&row))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_row_that_differs_or_was_not_read_stops_the_write() {
        let id = || ResourceId::generate().unwrap();
        let (target, disputed) = (id(), id());
        let row = RowVersion {
            parent_id: None,
            acl_version: 1,
            generation: 1,
            inherit: true,
            state: ResourceState::Active,
        };
        let newer = RowVersion {
            acl_version: 2,
            ..row.clone()
        };
        let fence = Fence::new(
            [
                (target.into_uuid(), row.clone()),
                (target.into_uuid(), row.clone()),
                (disputed.into_uuid(), row.clone()),
                (disputed.into_uuid(), newer.clone()),
            ],
            Instant::now() + Duration::from_secs(60),
        );
        let decided = Authority::Decided(&fence);
        assert!(decided.check(target, &row).is_ok());
        assert!(fence.check_deadline().is_ok());
        for changed in [
            newer.clone(),
            RowVersion {
                parent_id: Some(disputed.into_uuid()),
                ..row.clone()
            },
            RowVersion {
                generation: 2,
                ..row.clone()
            },
            RowVersion {
                inherit: false,
                ..row.clone()
            },
            RowVersion {
                state: ResourceState::Trashed,
                ..row.clone()
            },
        ] {
            assert!(decided.check(target, &changed).is_err(), "{changed:?}");
        }
        assert!(decided.check(disputed, &row).is_err());
        assert!(decided.check(disputed, &newer).is_err());
        assert!(decided.check(id(), &row).is_err());
        assert!(Authority::System.check(id(), &row).is_ok());
        assert!(Fence::new([], Instant::now()).check_deadline().is_err());
    }
}

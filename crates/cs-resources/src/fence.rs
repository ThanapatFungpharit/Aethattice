//! Write re-validation fences (M2 contract §6.2 "Write re-validation" [R2] [OP-5]).
//!
//! Authorization is decided by the ADS (another slice). A write authorized by a Decision passes
//! the resource-side inputs that decision depended on as a [`ResourceFence`]. Inside the write
//! transaction every fenced row is locked (`FOR SHARE`; rows the write modifies are already
//! locked `FOR UPDATE` by the operation) and compared with the fence: any difference in
//! `acl_version`, `generation`, `inherit` or `state` rolls the transaction back with
//! [`ResourceError::FenceMismatch`], on which the caller re-authorizes once. The age fence
//! rejects a decision older than `write_auth_max_age_ms` when the transaction opens.

use crate::error::{ResourceError, fail};
use crate::model::{Lock, ResourceState, load};
use cs_common::id::{ResourceId, TenantId};
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

/// One resource-side input of a Decision: (resource, `acl_version`, `generation`, `inherit`,
/// `state`) as the decision saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FenceEntry {
    pub resource_id: ResourceId,
    pub acl_version: i64,
    pub generation: i64,
    pub inherit: bool,
    pub state: ResourceState,
}

/// The resource-side inputs of the decision(s) authorizing one write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceFence {
    pub entries: Vec<FenceEntry>,
    /// When the authorization started (age fence). Process-local; not serialized.
    #[serde(skip)]
    pub authorized_at: Option<Instant>,
}

impl ResourceFence {
    /// A fence over `entries`, authorized now.
    pub fn new(entries: Vec<FenceEntry>) -> Self {
        Self {
            entries,
            authorized_at: Some(Instant::now()),
        }
    }

    /// A fence with no resource inputs (system operations: workers acting under policy).
    pub fn system() -> Self {
        Self {
            entries: Vec::new(),
            authorized_at: None,
        }
    }

    /// Fence entries sorted and de-duplicated by resource ID (deterministic lock order).
    fn sorted(&self) -> Vec<FenceEntry> {
        let mut v = self.entries.clone();
        v.sort_by_key(|e| e.resource_id);
        v.dedup();
        v
    }

    /// Age fence: the decision must be at most `max_age` old when the transaction opens.
    pub fn check_age(&self, max_age: Duration) -> Result<(), ResourceError> {
        match self.authorized_at {
            Some(t) if t.elapsed() > max_age => Err(ResourceError::FenceExpired),
            _ => Ok(()),
        }
    }

    /// Resource fence: lock every fenced row `FOR SHARE` and compare. Must run inside the
    /// write transaction, after the operation has locked the rows it modifies `FOR UPDATE`.
    pub async fn validate(&self, tx: &mut DomainTx, tenant: TenantId) -> Result<(), DbError> {
        for e in self.sorted() {
            let cur = load(tx, tenant, e.resource_id, Lock::Share).await?;
            let ok = cur.is_some_and(|r| {
                r.acl_version == e.acl_version
                    && r.generation == e.generation
                    && r.inherit == e.inherit
                    && r.state == e.state
            });
            if !ok {
                return fail(ResourceError::FenceMismatch(e.resource_id));
            }
        }
        Ok(())
    }
}

impl From<&crate::model::Resource> for FenceEntry {
    fn from(r: &crate::model::Resource) -> Self {
        Self {
            resource_id: r.resource_id,
            acl_version: r.acl_version,
            generation: r.generation,
            inherit: r.inherit,
            state: r.state,
        }
    }
}

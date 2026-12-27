//! Decisions kept for reuse in this process (spec §6.4; M2 contract §4.4). An accelerator only: a
//! miss costs time and never access.
//!
//! Only allowed decisions are kept. Whatever takes access away gives a revocation record (§2.2),
//! which changes the tenant's [`Revision`]; a new grant may give none, so a refusal is never reused.

use crate::decision::{Decision, Principal};
use cs_common::id::{ResourceId, TenantId};
use cs_common::vector::ConsistencyVector;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Decisions kept, in two halves.
const CAPACITY: usize = 100_000;
/// Longest time a decision is reused. Bounds what an unknown error could do.
const MAX_AGE: Duration = Duration::from_secs(60);

/// The state of revocations for one tenant in this process. A decision is reused only while every
/// part is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revision {
    /// How often the feed was stale.
    pub lapses: u64,
    /// The tenant's last applied revocation record.
    pub sequence: i64,
    pub global_epoch: i64,
    /// Changes when the tenant's projection lagged too far.
    pub era: u64,
    pub tenant_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    tenant: Uuid,
    /// With its session, which can be revoked alone.
    principal: Principal,
    resource: Uuid,
    permission: String,
}

impl Key {
    pub fn new(
        tenant: TenantId,
        principal: Principal,
        resource: ResourceId,
        permission: &str,
    ) -> Self {
        Self {
            tenant: tenant.into_uuid(),
            principal,
            resource: resource.into_uuid(),
            permission: permission.to_owned(),
        }
    }
}

#[derive(Debug, Clone)]
struct Entry {
    revision: Revision,
    kept_at: Instant,
    decision: Decision,
}

/// New and reused entries go to `recent`. When it is full it becomes `older`, and the entries nobody
/// used since the last time are gone.
#[derive(Debug)]
pub(crate) struct Halves<K, V> {
    recent: HashMap<K, V>,
    older: HashMap<K, V>,
    capacity: usize,
}

impl<K: Clone + Eq + Hash, V> Halves<K, V> {
    pub fn new(capacity: usize) -> Self {
        Self {
            recent: HashMap::new(),
            older: HashMap::new(),
            capacity,
        }
    }

    pub fn insert(&mut self, key: K, value: V) {
        if self.recent.len() >= self.capacity / 2 {
            self.older = std::mem::take(&mut self.recent);
        }
        self.recent.insert(key, value);
    }

    pub fn get(&mut self, key: &K) -> Option<&V> {
        if let Some(value) = self.older.remove(key)
            && !self.recent.contains_key(key)
        {
            self.insert(key.clone(), value);
        }
        self.recent.get(key)
    }

    fn remove(&mut self, key: &K) {
        self.recent.remove(key);
    }
}

#[derive(Debug)]
pub struct Cache(Mutex<Halves<Key, Entry>>);

impl Default for Cache {
    fn default() -> Self {
        Self(Mutex::new(Halves::new(CAPACITY)))
    }
}

impl Cache {
    fn lock(&self) -> MutexGuard<'_, Halves<Key, Entry>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A decision at least as fresh as `context`, taken under the same `revision`.
    pub fn get(
        &self,
        key: &Key,
        revision: Revision,
        context: &ConsistencyVector,
    ) -> Option<Decision> {
        let mut halves = self.lock();
        let entry = halves.get(key)?;
        let expired = entry
            .decision
            .expires_at_us
            .is_some_and(|at| at <= unix_micros());
        let usable = entry.revision == revision && entry.kept_at.elapsed() < MAX_AGE && !expired;
        if !usable {
            halves.remove(key);
            return None;
        }
        let found = entry.decision.vector.dominates(context);
        let decision = found.then(|| entry.decision.clone());
        let result = if found { "hit" } else { "behind" };
        metrics::counter!("cs_authz_decision_cache_total", "result" => result).increment(1);
        decision
    }

    pub fn put(&self, key: Key, revision: Revision, decision: &Decision) {
        metrics::counter!("cs_authz_decision_cache_total", "result" => "miss").increment(1);
        if !decision.allowed || !decision.visible || decision.trashed {
            return;
        }
        // The feed may lag behind the epochs the decision has read.
        let epochs = (decision.epochs.global, decision.epochs.tenant);
        if epochs != (revision.global_epoch, revision.tenant_epoch) {
            return;
        }
        let entry = Entry {
            revision,
            kept_at: Instant::now(),
            decision: decision.clone(),
        };
        self.lock().insert(key, entry);
    }
}

pub(crate) fn unix_micros() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    i64::try_from(now.unwrap_or_default().as_micros()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision::Capabilities;
    use crate::decision::Epochs;
    use cs_common::vector::{DomainId, VectorComponent};

    fn vector(position: u64) -> ConsistencyVector {
        ConsistencyVector::from_components([VectorComponent {
            cluster_id: Uuid::nil(),
            domain_id: DomainId::Resources,
            partition: 0,
            position,
        }])
        .unwrap()
    }

    fn allowed() -> Decision {
        Decision {
            snapshot_id: Uuid::nil(),
            allowed: true,
            expires_at_us: None,
            visible: true,
            trashed: false,
            capabilities: Capabilities::default(),
            vector: vector(5),
            epochs: Epochs {
                global: 1,
                tenant: 1,
            },
            schemas: Vec::new(),
            dependencies: Vec::new(),
            groups: Vec::new(),
            principal_generation: Some(1),
        }
    }

    const NOW: Revision = Revision {
        lapses: 1,
        sequence: 7,
        global_epoch: 1,
        era: 1,
        tenant_epoch: 1,
    };

    fn key(session: u128, permission: &str) -> Key {
        let principal = Principal::User {
            id: Uuid::from_u128(1),
            session: Some(Uuid::from_u128(session)),
        };
        Key {
            tenant: Uuid::from_u128(1),
            principal,
            resource: Uuid::from_u128(1),
            permission: permission.to_owned(),
        }
    }

    #[test]
    fn a_decision_is_reused_only_while_nothing_was_revoked() {
        let reused = |now: Revision, context: u64| {
            let cache = Cache::default();
            cache.put(key(1, "view"), NOW, &allowed());
            cache.get(&key(1, "view"), now, &vector(context)).is_some()
        };
        assert!(reused(NOW, 5));
        assert!(!reused(NOW, 6), "older than the request's context");
        for changed in [
            Revision { lapses: 2, ..NOW },
            Revision { sequence: 8, ..NOW },
            Revision { era: 2, ..NOW },
            Revision {
                global_epoch: 2,
                ..NOW
            },
            Revision {
                tenant_epoch: 2,
                ..NOW
            },
        ] {
            assert!(!reused(changed, 5), "{changed:?}");
        }
        let cache = Cache::default();
        cache.put(key(1, "view"), NOW, &allowed());
        assert!(cache.get(&key(2, "view"), NOW, &vector(5)).is_none());
        assert!(cache.get(&key(1, "edit"), NOW, &vector(5)).is_none());
    }

    #[test]
    fn refusals_expired_grants_and_decisions_of_another_epoch_are_not_kept() {
        let base = allowed();
        for decision in [
            Decision {
                allowed: false,
                ..base.clone()
            },
            Decision {
                trashed: true,
                ..base.clone()
            },
            Decision {
                expires_at_us: Some(unix_micros() - 1),
                ..base.clone()
            },
            Decision {
                epochs: Epochs {
                    global: 2,
                    tenant: 1,
                },
                ..base.clone()
            },
        ] {
            let cache = Cache::default();
            cache.put(key(1, "view"), NOW, &decision);
            let found = cache.get(&key(1, "view"), NOW, &vector(5));
            assert!(found.is_none(), "{decision:?}");
        }
    }

    #[test]
    fn the_cache_stays_bounded_and_keeps_what_is_used() {
        let cache = Cache::default();
        let session = |n: usize| key(n as u128, "view");
        for n in 0..CAPACITY + 10 {
            cache.put(session(n), NOW, &allowed());
            if n % 1_000 == 0 {
                assert!(cache.get(&session(0), NOW, &vector(5)).is_some(), "{n}");
            }
        }
        let halves = cache.lock();
        assert!(halves.recent.len() + halves.older.len() <= CAPACITY);
        drop(halves);
        assert!(cache.get(&session(1), NOW, &vector(5)).is_none());
    }
}

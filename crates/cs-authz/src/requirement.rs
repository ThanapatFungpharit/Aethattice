//! Authorization epochs (erratum C14) and consistency requirements (M2 contract §6.2 step 1,
//! §6.3).
//!
//! - [`Epoch`] is the pair (deployment epoch, tenant epoch), ordered lexicographically: a
//!   deployment restore bumps the deployment epoch, which outranks every tenant epoch.
//! - [`Requirement`] is what a decision must be evaluated at or after: a consistency vector
//!   (component-wise) and an epoch floor. Merging is the component-wise maximum and never
//!   loses a component; overflow (> 64 components) is an error, never a truncation.

use cs_common::vector::{ConsistencyVector, DomainId, VectorComponent, VectorError};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The authorization epoch pair (deployment, tenant), compared lexicographically (C14).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
pub struct Epoch {
    pub deployment: u64,
    pub tenant: u64,
}

impl Epoch {
    pub const ZERO: Epoch = Epoch {
        deployment: 0,
        tenant: 0,
    };

    pub const fn new(deployment: u64, tenant: u64) -> Self {
        Self { deployment, tenant }
    }

    /// Wire form `[deployment, tenant]`.
    pub fn to_wire(self) -> [u64; 2] {
        [self.deployment, self.tenant]
    }

    pub fn from_wire(w: [u64; 2]) -> Self {
        Self::new(w[0], w[1])
    }
}

/// Wire form of a vector component: `[cluster_id, domain, partition, position]` (§6.3).
pub type WireComponent = (Uuid, String, u32, u64);

/// Encode a vector as its wire list.
pub fn vector_to_wire(v: &ConsistencyVector) -> Vec<WireComponent> {
    v.components()
        .iter()
        .map(|c| {
            (
                c.cluster_id,
                c.domain_id.as_str().into_owned(),
                c.partition,
                c.position,
            )
        })
        .collect()
}

/// Decode and normalize a wire list. Unknown domains are rejected.
pub fn vector_from_wire(w: &[WireComponent]) -> Result<ConsistencyVector, RequirementError> {
    let mut comps = Vec::with_capacity(w.len());
    for (cluster, domain, partition, position) in w {
        let domain_id: DomainId = domain
            .parse()
            .map_err(|_| RequirementError::UnknownDomain)?;
        comps.push(VectorComponent {
            cluster_id: *cluster,
            domain_id,
            partition: *partition,
            position: *position,
        });
    }
    // Strict: the wire list must already be normalized (sorted, no duplicate keys).
    let v = ConsistencyVector::from_components(comps)?;
    if v.len() != w.len() || vector_to_wire(&v) != w {
        return Err(RequirementError::NotNormalized);
    }
    Ok(v)
}

/// Requirement failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RequirementError {
    #[error(transparent)]
    Vector(#[from] VectorError),
    #[error("unknown domain in consistency vector")]
    UnknownDomain,
    #[error("consistency vector is not normalized")]
    NotNormalized,
}

/// What a decision must be evaluated at or after.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Requirement {
    pub vector: ConsistencyVector,
    pub epoch: Epoch,
}

impl Requirement {
    pub fn new(vector: ConsistencyVector, epoch: Epoch) -> Self {
        Self { vector, epoch }
    }

    /// Component-wise maximum of vectors and the larger epoch. Errors on overflow.
    pub fn merge(&self, other: &Requirement) -> Result<Requirement, RequirementError> {
        Ok(Requirement {
            vector: self.vector.merge(&other.vector)?,
            epoch: self.epoch.max(other.epoch),
        })
    }

    /// Merge many requirements.
    pub fn merge_all<'a>(
        items: impl IntoIterator<Item = &'a Requirement>,
    ) -> Result<Requirement, RequirementError> {
        let mut acc = Requirement::default();
        for r in items {
            acc = acc.merge(r)?;
        }
        Ok(acc)
    }

    /// Whether an applied state (vector, epoch) satisfies this requirement.
    pub fn satisfied_by(&self, applied: &ConsistencyVector, epoch: Epoch) -> bool {
        epoch >= self.epoch && dominates_with_zero(applied, &self.vector)
    }
}

/// `applied` dominates `required`, where a required position 0 is always satisfied (nothing
/// has to be applied for it).
pub fn dominates_with_zero(applied: &ConsistencyVector, required: &ConsistencyVector) -> bool {
    required.components().iter().all(|c| {
        c.position == 0
            || applied
                .position(&c.cluster_id, &c.domain_id, c.partition)
                .is_some_and(|p| p >= c.position)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(cluster: u8, d: DomainId, p: u32, pos: u64) -> VectorComponent {
        VectorComponent {
            cluster_id: Uuid::from_bytes([cluster; 16]),
            domain_id: d,
            partition: p,
            position: pos,
        }
    }

    fn v(cs: Vec<VectorComponent>) -> ConsistencyVector {
        ConsistencyVector::from_components(cs).unwrap()
    }

    #[test]
    fn epoch_order_is_lexicographic() {
        assert!(Epoch::new(1, 0) > Epoch::new(0, 999));
        assert!(Epoch::new(1, 5) > Epoch::new(1, 4));
        assert_eq!(
            Epoch::from_wire(Epoch::new(3, 4).to_wire()),
            Epoch::new(3, 4)
        );
    }

    #[test]
    fn merge_never_loses_a_component() {
        let a = Requirement::new(
            v(vec![
                c(1, DomainId::Resources, 0, 5),
                c(1, DomainId::Identity, 3, 2),
            ]),
            Epoch::new(0, 2),
        );
        let b = Requirement::new(
            v(vec![
                c(1, DomainId::Resources, 0, 3),
                c(1, DomainId::Resources, 7, 9),
                c(2, DomainId::Resources, 0, 1),
            ]),
            Epoch::new(0, 1),
        );
        let m = a.merge(&b).unwrap();
        for r in [&a, &b] {
            assert!(m.vector.dominates(&r.vector));
            assert!(m.epoch >= r.epoch);
        }
        assert_eq!(m.vector.len(), 4);
        assert_eq!(m.epoch, Epoch::new(0, 2));
        // Associative / commutative.
        assert_eq!(b.merge(&a).unwrap(), m);
        let all = Requirement::merge_all([&a, &b, &Requirement::default()]).unwrap();
        assert_eq!(all, m);
        // Overflow is an error, never a truncation.
        let big = Requirement::new(
            v((0..64).map(|p| c(1, DomainId::Events, p, 1)).collect()),
            Epoch::ZERO,
        );
        assert!(big.merge(&a).is_err());
    }

    #[test]
    fn satisfaction() {
        let r = Requirement::new(
            v(vec![
                c(1, DomainId::Resources, 0, 5),
                c(1, DomainId::Identity, 0, 0),
            ]),
            Epoch::new(0, 2),
        );
        let applied = v(vec![c(1, DomainId::Resources, 0, 5)]);
        assert!(r.satisfied_by(&applied, Epoch::new(0, 2)));
        assert!(r.satisfied_by(&applied, Epoch::new(1, 0)));
        assert!(!r.satisfied_by(&applied, Epoch::new(0, 1)));
        let behind = v(vec![c(1, DomainId::Resources, 0, 4)]);
        assert!(!r.satisfied_by(&behind, Epoch::new(0, 2)));
        // Another cluster's position never satisfies.
        let other = v(vec![c(2, DomainId::Resources, 0, 50)]);
        assert!(!r.satisfied_by(&other, Epoch::new(0, 2)));
    }

    #[test]
    fn wire_roundtrip_and_strictness() {
        let x = v(vec![
            c(1, DomainId::Resources, 0, 5),
            c(1, DomainId::Authz, 0, 1),
        ]);
        let w = vector_to_wire(&x);
        assert_eq!(vector_from_wire(&w).unwrap(), x);
        let mut rev = w.clone();
        rev.reverse();
        assert_eq!(vector_from_wire(&rev), Err(RequirementError::NotNormalized));
        let mut dup = w.clone();
        dup.push(w[0].clone());
        assert!(vector_from_wire(&dup).is_err());
        let bad = vec![(Uuid::nil(), "nope".to_owned(), 0, 1)];
        assert_eq!(vector_from_wire(&bad), Err(RequirementError::UnknownDomain));
    }
}

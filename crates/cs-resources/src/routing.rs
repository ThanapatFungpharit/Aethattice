//! Journal routing generations and sequence allocation (spec §19.1; M2 contract §4.1, §4.3,
//! rev 6 (5)).
//!
//! - Generation 1 is the implicit `hash(resource_id) mod J` (unsigned, empty map) `[R15]`.
//! - A split subdivides one leaf of a residue class by the next hash bit
//!   (`(hash / J) >> depth & 1`), so children receive disjoint hash ranges and unsplit residues
//!   keep `hash mod J`. Child shard IDs are deterministic (design, TL-accepted): shard =
//!   `residue + J × heap_index`, the root of a residue has index 0 and the children of index `n`
//!   are `2n + 1` (bit 0) and `2n + 2` (bit 1). Concurrent splits of different shards therefore
//!   never collide.
//! - Every generation ≥ 2 is signed with `journal-routing/v1` over exactly the stored map; the
//!   [`Router`] verifies it before use (CPU only, no KMS call) and caches it by generation.
//!   Unsigned or invalid generations ≥ 2 are refused (fail closed).

use crate::error::{ResourceError, fail};
use crate::model::JournalPosition;
use cs_common::error::Error as CsError;
use cs_common::id::{ResourceId, TenantId};
use cs_crypto::sig::{self, Context, KeyId, KeyResolver, RawSigner};
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Instant;

/// Maximum split depth below one residue class (shard IDs must stay within `i32`).
pub const MAX_SPLIT_DEPTH: u8 = 16;
/// Maximum size of a signed routing envelope.
pub const MAX_ROUTING_ENVELOPE: usize = 60 * 1024;

/// One split leaf of a residue class: the resources with `hash mod J == residue` and
/// `(hash / J) mod 2^depth == path` go to `shard`. Bit `d` of `path` is the choice taken at
/// depth `d`, i.e. `(hash / J) >> d & 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ShardLeaf {
    pub residue: u32,
    pub depth: u8,
    pub path: u64,
    pub shard: i32,
}

/// The routing of one generation of a tenant's journal. Residues without leaves are unsplit
/// and route to shard `residue` (generation 1 has no leaves: exactly `hash mod J`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routing {
    pub generation: i64,
    pub shard_count: u32,
    /// Split leaves, sorted.
    pub leaves: Vec<ShardLeaf>,
}

fn heap_child(shard_count: u32, shard: i32, bit: i64) -> Option<i32> {
    let j = i64::from(shard_count.max(1));
    let s = i64::from(shard);
    let (r, n) = (s % j, s / j);
    let c = n.checked_mul(2)?.checked_add(1 + bit)?;
    i32::try_from(r.checked_add(j.checked_mul(c)?)?).ok()
}

fn mask(depth: u8) -> u64 {
    if depth >= 64 {
        u64::MAX
    } else {
        (1u64 << depth) - 1
    }
}

impl Routing {
    /// Generation 1 of a tenant with `shard_count` shards.
    pub fn initial(shard_count: u32) -> Self {
        Self {
            generation: 1,
            shard_count,
            leaves: Vec::new(),
        }
    }

    /// The shard of a resource hash under this routing.
    pub fn shard_for_hash(&self, h: u64) -> i32 {
        let j = u64::from(self.shard_count.max(1));
        let residue = u32::try_from(h % j).unwrap_or(0);
        let q = h / j;
        for l in self.leaves.iter().filter(|l| l.residue == residue) {
            if q & mask(l.depth) == l.path {
                return l.shard;
            }
        }
        i32::try_from(residue).unwrap_or(0)
    }

    /// The shard of `resource` under this routing. Generation 1: `hash mod J`.
    pub fn shard_for(&self, resource: &ResourceId) -> i32 {
        self.shard_for_hash(crate::model::stable_hash(resource.as_uuid()))
    }

    /// Whether `h` falls into `leaf`'s hash range.
    pub fn leaf_covers(&self, leaf: &ShardLeaf, h: u64) -> bool {
        let j = u64::from(self.shard_count.max(1));
        h % j == u64::from(leaf.residue) && (h / j) & mask(leaf.depth) == leaf.path
    }

    /// The leaf of `shard`, if `shard` accepts writes under this routing.
    pub fn leaf(&self, shard: i32) -> Option<ShardLeaf> {
        if let Some(l) = self.leaves.iter().find(|l| l.shard == shard) {
            return Some(*l);
        }
        let residue = u32::try_from(shard).ok()?;
        (residue < self.shard_count && !self.leaves.iter().any(|l| l.residue == residue)).then_some(
            ShardLeaf {
                residue,
                depth: 0,
                path: 0,
                shard,
            },
        )
    }

    /// Every shard that accepts writes under this routing, sorted.
    pub fn accepting_shards(&self) -> Vec<i32> {
        let mut v: Vec<i32> = (0..self.shard_count)
            .filter(|r| !self.leaves.iter().any(|l| l.residue == *r))
            .filter_map(|r| i32::try_from(r).ok())
            .collect();
        v.extend(self.leaves.iter().map(|l| l.shard));
        v.sort_unstable();
        v
    }

    /// The child shard IDs of `shard` (bit 0, bit 1), whether or not it is split.
    pub fn child_ids(shard_count: u32, shard: i32) -> Option<[i32; 2]> {
        Some([
            heap_child(shard_count, shard, 0)?,
            heap_child(shard_count, shard, 1)?,
        ])
    }

    /// The routing of generation `generation + 1` after splitting leaf `shard`. `None` when
    /// `shard` is not a leaf or is at the maximum split depth.
    pub fn split(&self, shard: i32) -> Option<Routing> {
        let leaf = self.leaf(shard)?;
        if leaf.depth >= MAX_SPLIT_DEPTH {
            return None;
        }
        let [c0, c1] = Self::child_ids(self.shard_count, shard)?;
        let d = leaf.depth;
        let mut leaves: Vec<ShardLeaf> = self
            .leaves
            .iter()
            .copied()
            .filter(|l| l.shard != shard)
            .collect();
        leaves.push(ShardLeaf {
            residue: leaf.residue,
            depth: d + 1,
            path: leaf.path,
            shard: c0,
        });
        leaves.push(ShardLeaf {
            residue: leaf.residue,
            depth: d + 1,
            path: leaf.path | (1u64 << d),
            shard: c1,
        });
        leaves.sort();
        Some(Routing {
            generation: self.generation + 1,
            shard_count: self.shard_count,
            leaves,
        })
    }

    fn encode_map(&self) -> Result<Vec<u8>, DbError> {
        if self.leaves.is_empty() {
            return Ok(Vec::new());
        }
        cs_crypto::cbor::to_canonical(&self.leaves)
            .map_err(|e| DbError::Invalid(format!("routing map encoding: {e}")))
    }
}

/// The signed payload of a routing generation ≥ 2 (`journal-routing/v1`, contract §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingPayload {
    pub tid: TenantId,
    pub generation: i64,
    pub shard_count: u32,
    pub leaves: Vec<ShardLeaf>,
}

/// Sign routing `r` of `tenant` with an in-memory key (no I/O; called outside transactions).
pub fn sign_routing(
    tenant: TenantId,
    r: &Routing,
    signer: &dyn RawSigner,
    key_id: &KeyId,
) -> Result<Vec<u8>, ResourceError> {
    let payload = RoutingPayload {
        tid: tenant,
        generation: r.generation,
        shard_count: r.shard_count,
        leaves: r.leaves.clone(),
    };
    let bytes = cs_crypto::cbor::to_canonical(&payload)
        .map_err(|e| ResourceError::platform(CsError::internal(e)))?;
    sig::sign_payload_bytes(
        Context::JournalRouting,
        key_id,
        &bytes,
        signer,
        MAX_ROUTING_ENVELOPE,
    )
    .map_err(|e| ResourceError::platform(CsError::internal(e)))
}

/// Verifies routing generations ≥ 2 (cached by generation) and allocates journal positions.
#[derive(Clone, Default)]
pub struct Router {
    resolver: Option<Arc<dyn KeyResolver>>,
    cache: Arc<RwLock<HashMap<(TenantId, i64), Routing>>>,
    trigger: Option<Arc<crate::split::SplitTrigger>>,
}

impl std::fmt::Debug for Router {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Router")
            .field("resolver", &self.resolver.is_some())
            .field("trigger", &self.trigger.is_some())
            .finish()
    }
}

type GenRow = (i64, i32, Vec<u8>, Option<Vec<u8>>);

fn internal(msg: &str) -> DbError {
    DbError::app(CsError::internal(std::io::Error::other(msg.to_owned())))
}

impl Router {
    /// A router without a verifying key: any generation ≥ 2 is refused.
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify generations ≥ 2 with `resolver` (keys authorized for `journal-routing/v1`).
    pub fn with_resolver(mut self, resolver: Arc<dyn KeyResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Feed lock-wait and mutation measurements to a split trigger (§4.3 trigger hook).
    pub fn with_trigger(mut self, trigger: Arc<crate::split::SplitTrigger>) -> Self {
        self.trigger = Some(trigger);
        self
    }

    pub fn trigger(&self) -> Option<&Arc<crate::split::SplitTrigger>> {
        self.trigger.as_ref()
    }

    fn cached(&self, tenant: TenantId, generation: i64) -> Option<Routing> {
        self.cache
            .read()
            .ok()
            .and_then(|c| c.get(&(tenant, generation)).cloned())
    }

    /// Check one stored generation (contract rev 6 (5)).
    fn verify_row(
        &self,
        tenant: TenantId,
        generation: i64,
        shard_count: i32,
        map: &[u8],
        signed: Option<&[u8]>,
    ) -> Result<Routing, DbError> {
        let shard_count =
            u32::try_from(shard_count).map_err(|_| internal("corrupt shard count"))?;
        if generation == 1 {
            if !map.is_empty() {
                return Err(internal(
                    "routing generation 1 must be the implicit hash mod J",
                ));
            }
            return Ok(Routing::initial(shard_count));
        }
        if let Some(r) = self.cached(tenant, generation) {
            return Ok(r);
        }
        let Some(envelope) = signed else {
            return Err(internal("unsigned journal routing generation refused"));
        };
        let Some(resolver) = self.resolver.as_deref() else {
            return Err(internal(
                "journal routing generation > 1 cannot be verified: no routing key configured",
            ));
        };
        let v: sig::Verified<RoutingPayload> = sig::verify(
            envelope,
            Context::JournalRouting,
            resolver,
            MAX_ROUTING_ENVELOPE,
        )
        .map_err(|_| internal("journal routing signature invalid"))?;
        let leaves: Vec<ShardLeaf> = cs_crypto::cbor::from_canonical(map, MAX_ROUTING_ENVELOPE)
            .map_err(|_| internal("corrupt routing map"))?;
        let p = v.payload;
        if p.tid != tenant
            || p.generation != generation
            || p.shard_count != shard_count
            || p.leaves != leaves
        {
            return Err(internal("journal routing row does not match its signature"));
        }
        let r = Routing {
            generation,
            shard_count,
            leaves,
        };
        if let Ok(mut c) = self.cache.write() {
            c.insert((tenant, generation), r.clone());
        }
        Ok(r)
    }

    /// The tenant's current (latest) routing, initialising generation 1 with `default_shards`
    /// if absent.
    pub async fn current(
        &self,
        tx: &mut DomainTx,
        tenant: TenantId,
        default_shards: u32,
    ) -> Result<Routing, DbError> {
        for _ in 0..2 {
            let row: Option<GenRow> = sqlx::query_as(
                "SELECT routing_generation, shard_count, shard_map, signed FROM journal_routing \
                 WHERE tenant_id = $1 ORDER BY routing_generation DESC LIMIT 1",
            )
            .bind(tenant.as_uuid())
            .fetch_optional(tx.conn())
            .await?;
            if let Some((generation, shard_count, map, signed)) = row {
                return self.verify_row(tenant, generation, shard_count, &map, signed.as_deref());
            }
            let j =
                i32::try_from(default_shards).map_err(|_| internal("shard count out of range"))?;
            sqlx::query(
                "INSERT INTO journal_routing (tenant_id, routing_generation, shard_count, state) \
                 VALUES ($1, 1, $2, 'active') ON CONFLICT (tenant_id, routing_generation) DO NOTHING",
            )
            .bind(tenant.as_uuid())
            .bind(j)
            .execute(tx.conn())
            .await?;
        }
        Err(internal("journal routing could not be initialised"))
    }

    /// The verified routing of one stored generation.
    pub async fn at(
        &self,
        tx: &mut DomainTx,
        tenant: TenantId,
        generation: i64,
    ) -> Result<Option<Routing>, DbError> {
        let row: Option<(i32, Vec<u8>, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT shard_count, shard_map, signed FROM journal_routing \
             WHERE tenant_id = $1 AND routing_generation = $2",
        )
        .bind(tenant.as_uuid())
        .bind(generation)
        .fetch_optional(tx.conn())
        .await?;
        row.map(|(j, map, signed)| self.verify_row(tenant, generation, j, &map, signed.as_deref()))
            .transpose()
    }

    /// Insert generation `r` with its signed `envelope` iff the latest stored generation is
    /// `r.generation - 1` (lock on that row serializes publishers); older generations become
    /// `superseded`. Returns false when another generation was published first.
    pub(crate) async fn publish(
        &self,
        tx: &mut DomainTx,
        tenant: TenantId,
        r: &Routing,
        envelope: &[u8],
    ) -> Result<bool, DbError> {
        let map = r.encode_map()?;
        let j = i32::try_from(r.shard_count).map_err(|_| internal("shard count"))?;
        // Never publish a generation readers would refuse.
        self.verify_row(tenant, r.generation, j, &map, Some(envelope))?;
        let latest: Option<i64> = sqlx::query_scalar(
            "SELECT routing_generation FROM journal_routing WHERE tenant_id = $1 \
             ORDER BY routing_generation DESC LIMIT 1 FOR UPDATE",
        )
        .bind(tenant.as_uuid())
        .fetch_optional(tx.conn())
        .await?;
        if latest != Some(r.generation - 1) {
            return Ok(false);
        }
        let inserted: Option<bool> = sqlx::query_scalar(
            "INSERT INTO journal_routing (tenant_id, routing_generation, shard_count, shard_map, signed, state) \
             VALUES ($1, $2, $3, $4, $5, 'active') ON CONFLICT (tenant_id, routing_generation) DO NOTHING RETURNING true",
        )
        .bind(tenant.as_uuid())
        .bind(r.generation)
        .bind(j)
        .bind(&map)
        .bind(envelope)
        .fetch_optional(tx.conn())
        .await?;
        if inserted.is_none() {
            return Ok(false);
        }
        sqlx::query(
            "UPDATE journal_routing SET state = 'superseded' WHERE tenant_id = $1 \
             AND routing_generation < $2 AND state = 'active'",
        )
        .bind(tenant.as_uuid())
        .bind(r.generation)
        .execute(tx.conn())
        .await?;
        Ok(true)
    }

    /// Allocate the next sequence of `resource`'s shard under the counter row lock
    /// (contract §4.1). A paused shard fails with [`ResourceError::ShardPaused`]; the caller
    /// waits outside the transaction and retries, re-reading the routing `[R15]`.
    pub async fn allocate(
        &self,
        tx: &mut DomainTx,
        tenant: TenantId,
        resource: ResourceId,
        default_shards: u32,
    ) -> Result<JournalPosition, DbError> {
        let routing = self.current(tx, tenant, default_shards).await?;
        let shard = routing.shard_for(&resource);
        for _ in 0..2 {
            let started = Instant::now();
            let row: Option<(i64, Option<i64>)> = sqlx::query_as(
                "SELECT next_sequence, paused_at FROM journal_counters \
                 WHERE tenant_id = $1 AND shard = $2 FOR UPDATE",
            )
            .bind(tenant.as_uuid())
            .bind(shard)
            .fetch_optional(tx.conn())
            .await?;
            if let Some((next, paused)) = row {
                if let Some(t) = &self.trigger {
                    t.record(tenant, shard, started.elapsed());
                }
                if paused.is_some() {
                    return fail(ResourceError::ShardPaused);
                }
                sqlx::query(
                    "UPDATE journal_counters SET next_sequence = next_sequence + 1 \
                     WHERE tenant_id = $1 AND shard = $2",
                )
                .bind(tenant.as_uuid())
                .bind(shard)
                .execute(tx.conn())
                .await?;
                return Ok(JournalPosition {
                    routing_generation: routing.generation,
                    shard,
                    sequence: next,
                });
            }
            sqlx::query(
                "INSERT INTO journal_counters (tenant_id, shard, next_sequence, routing_generation) \
                 VALUES ($1, $2, 1, $3) ON CONFLICT (tenant_id, shard) DO NOTHING",
            )
            .bind(tenant.as_uuid())
            .bind(shard)
            .bind(routing.generation)
            .execute(tx.conn())
            .await?;
        }
        Err(internal("journal counter could not be initialised"))
    }
}

/// The tenant's current routing through a router without a verifying key.
pub async fn current_routing(
    tx: &mut DomainTx,
    tenant: TenantId,
    default_shards: u32,
) -> Result<Routing, DbError> {
    Router::new().current(tx, tenant, default_shards).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_one_is_hash_mod_j() {
        let r = ResourceId::generate().unwrap();
        let routing = Routing::initial(64);
        let h = blake3::hash(r.as_bytes());
        let expect = u64::from_be_bytes(h.as_bytes()[..8].try_into().unwrap()) % 64;
        assert_eq!(routing.shard_for(&r), i32::try_from(expect).unwrap());
    }

    #[test]
    fn split_subdivides_by_next_hash_bit_and_ranges_stay_disjoint() {
        let g1 = Routing::initial(4);
        let g2 = g1.split(1).unwrap();
        assert_eq!(g2.generation, 2);
        assert_eq!(g2.accepting_shards(), vec![0, 2, 3, 5, 9]);
        let g3 = g2.split(9).unwrap();
        assert_eq!(g3.accepting_shards(), vec![0, 2, 3, 5, 21, 25]);
        assert!(g3.leaf(1).is_none() && g3.leaf(9).is_none());
        assert!(g3.split(9).is_none());
        for h in 0u64..4096 {
            let s3 = g3.shard_for_hash(h);
            if h % 4 == 1 {
                let q = h / 4;
                let want = match (q & 1, (q >> 1) & 1) {
                    (0, _) => 5,
                    (1, 0) => 21,
                    _ => 25,
                };
                assert_eq!(s3, want, "h={h}");
            } else {
                assert_eq!(s3, g1.shard_for_hash(h));
            }
            let n = g3
                .accepting_shards()
                .iter()
                .filter(|s| g3.leaf_covers(&g3.leaf(**s).unwrap(), h))
                .count();
            assert_eq!(n, 1, "exactly one accepting shard per hash");
        }
        assert_eq!(Routing::child_ids(4, 1), Some([5, 9]));
    }

    #[test]
    fn signed_generation_verifies_and_unsigned_is_refused() {
        use cs_crypto::sig::{LocalSigner, StaticKeyResolver};
        let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let kid = KeyId::new("journal-routing", 1).unwrap();
        let signer = LocalSigner::new(kid.clone(), sk);
        let mut res = StaticKeyResolver::new();
        res.insert(
            kid.clone(),
            signer.verifying_key(),
            &[Context::JournalRouting],
        );
        let tenant = TenantId::generate().unwrap();
        let g2 = Routing::initial(8).split(3).unwrap();
        let env = sign_routing(tenant, &g2, &signer, &kid).unwrap();
        let map = g2.encode_map().unwrap();
        let router = Router::new().with_resolver(Arc::new(res));
        assert_eq!(
            router.verify_row(tenant, 2, 8, &map, Some(&env)).unwrap(),
            g2
        );
        let fresh = Router {
            cache: Arc::default(),
            ..router.clone()
        };
        assert!(fresh.verify_row(tenant, 2, 8, &map, None).is_err());
        // Another tenant's or another generation's row never verifies under this envelope.
        let other = TenantId::generate().unwrap();
        assert!(fresh.verify_row(other, 2, 8, &map, Some(&env)).is_err());
        assert!(fresh.verify_row(tenant, 3, 8, &map, Some(&env)).is_err());
        // No resolver: refused.
        assert!(
            Router::new()
                .verify_row(tenant, 2, 8, &map, Some(&env))
                .is_err()
        );
    }
}

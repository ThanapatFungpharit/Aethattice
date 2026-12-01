//! Decision caches (M2 contract §6.8 [R3]; spec §6.6, §18.5).
//!
//! An entry stores the full [`Decision`] (vector, epoch, inputs, `expires_at`) and the
//! `tenant_seq` the node had applied for the tenant **before** the decision was evaluated.
//! Key: (tenant, resource, principal, permission); the schema version is stored in the entry
//! (schema-version changes bump the tenant epoch, M5, which makes the entry unusable).
//!
//! An entry is usable only if **all** hold ([`usable`]): the node is not stale; the entry's
//! vector dominates the request requirement (which includes the source-head barrier) and its
//! epoch is at least the requirement's; its epoch equals the node's current epoch for the
//! tenant; `expires_at` is in the future; and the node has not applied a revocation record for
//! the tenant above the entry's `tenant_seq`. Otherwise it is a miss.
//!
//! Tiers: an in-process LRU (bounded) and Valkey (`cs:{tenant}:authz:…`, TTL ≤ 60 s). Valkey
//! entries are checked by the same rule, so an entry written by another node is never usable
//! on a node that applied a later record or whose requirement is newer. A stale or starting
//! node never reads Valkey. Valkey errors are misses (6.3-3, 8.2-2, 18.5-1).

use crate::ads::{Decision, DecisionInput, SchemaVersion};
use crate::consumer::{RecordListener, RevocationConsumer};
use crate::feed::RevocationRecord;
use crate::requirement::{
    Epoch, Requirement, WireComponent, dominates_with_zero, vector_from_wire, vector_to_wire,
};
use cs_common::id::{ResourceId, SchemaId, TenantId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Cache key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub tenant: TenantId,
    pub resource: ResourceId,
    /// Subject form of the principal (`user:<id>`, `link:<id>`, …).
    pub principal: String,
    pub permission: String,
}

impl CacheKey {
    fn valkey_key(&self) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"cs-authz-cache/v1\0");
        h.update(self.resource.as_uuid().as_bytes());
        h.update(self.principal.as_bytes());
        h.update(&[0]);
        h.update(self.permission.as_bytes());
        format!(
            "cs:{{{}}}:authz:{}",
            self.tenant.as_uuid(),
            h.finalize().to_hex()
        )
    }
}

/// A stored entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheEntry {
    pub decision: Decision,
    pub tenant_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireInput {
    resource_id: ResourceId,
    acl_version: u64,
    generation: u64,
    inherit: bool,
    state: String,
}

/// Valkey wire form (deterministic CBOR).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireEntry {
    v: u64,
    allow: bool,
    #[serde(with = "cs_crypto::cbor::bstr")]
    snapshot_id: Vec<u8>,
    vector: Vec<WireComponent>,
    epoch: [u64; 2],
    schema: Option<(SchemaId, u32)>,
    inputs: Vec<WireInput>,
    evaluated_at_ms: i64,
    expires_at_ms: i64,
    tenant_seq: u64,
}

impl CacheEntry {
    fn to_bytes(&self) -> Option<Vec<u8>> {
        let d = &self.decision;
        let w = WireEntry {
            v: 1,
            allow: d.allow,
            snapshot_id: d.snapshot_id.to_vec(),
            vector: vector_to_wire(&d.vector),
            epoch: d.epoch.to_wire(),
            schema: d.schema_version.map(|s| (s.schema_id, s.version)),
            inputs: d
                .inputs
                .iter()
                .map(|i| WireInput {
                    resource_id: i.resource_id,
                    acl_version: i.acl_version,
                    generation: i.generation,
                    inherit: i.inherit,
                    state: i.state.clone(),
                })
                .collect(),
            evaluated_at_ms: d.evaluated_at_ms,
            expires_at_ms: d.expires_at_ms,
            tenant_seq: self.tenant_seq,
        };
        cs_crypto::cbor::to_canonical(&w).ok()
    }

    fn from_bytes(b: &[u8]) -> Option<Self> {
        let w: WireEntry = cs_crypto::cbor::from_canonical(b, 64 * 1024).ok()?;
        if w.v != 1 {
            return None;
        }
        Some(CacheEntry {
            decision: Decision {
                allow: w.allow,
                snapshot_id: w.snapshot_id.try_into().ok()?,
                vector: vector_from_wire(&w.vector).ok()?,
                epoch: Epoch::from_wire(w.epoch),
                schema_version: w
                    .schema
                    .map(|(schema_id, version)| SchemaVersion { schema_id, version }),
                inputs: w
                    .inputs
                    .into_iter()
                    .map(|i| DecisionInput {
                        resource_id: i.resource_id,
                        acl_version: i.acl_version,
                        generation: i.generation,
                        inherit: i.inherit,
                        state: i.state,
                    })
                    .collect(),
                evaluated_at_ms: w.evaluated_at_ms,
                expires_at_ms: w.expires_at_ms,
            },
            tenant_seq: w.tenant_seq,
        })
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// The exact usability rule of §6.8 [R3].
pub fn usable(
    e: &CacheEntry,
    req: &Requirement,
    consumer: &RevocationConsumer,
    tenant: TenantId,
    now_ms: i64,
) -> bool {
    consumer.is_fresh()
        && dominates_with_zero(&e.decision.vector, &req.vector)
        && e.decision.epoch >= req.epoch
        && e.decision.epoch == consumer.epoch(tenant)
        && e.decision.expires_at_ms > now_ms
        && e.tenant_seq >= consumer.applied_seq(tenant)
}

#[derive(Debug, Default)]
struct Lru {
    cap: usize,
    tick: u64,
    map: HashMap<CacheKey, (CacheEntry, u64)>,
    order: BTreeMap<u64, CacheKey>,
}

impl Lru {
    fn get(&mut self, k: &CacheKey) -> Option<CacheEntry> {
        self.tick += 1;
        let t = self.tick;
        let (e, old) = self.map.get_mut(k)?;
        let out = e.clone();
        self.order.remove(old);
        *old = t;
        self.order.insert(t, k.clone());
        Some(out)
    }

    fn put(&mut self, k: CacheKey, e: CacheEntry) {
        self.tick += 1;
        let t = self.tick;
        if let Some((_, old)) = self.map.insert(k.clone(), (e, t)) {
            self.order.remove(&old);
        }
        self.order.insert(t, k);
        while self.map.len() > self.cap {
            let Some((&t0, _)) = self.order.iter().next() else {
                break;
            };
            if let Some(k0) = self.order.remove(&t0) {
                self.map.remove(&k0);
            }
        }
    }

    fn remove_where(&mut self, f: impl Fn(&CacheKey, &CacheEntry) -> bool) {
        let doomed: Vec<(CacheKey, u64)> = self
            .map
            .iter()
            .filter(|(k, (e, _))| f(k, e))
            .map(|(k, (_, t))| (k.clone(), *t))
            .collect();
        for (k, t) in doomed {
            self.map.remove(&k);
            self.order.remove(&t);
        }
    }
}

/// Cache tier of a hit (metrics label).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Local,
    Valkey,
}

/// Valkey client used by the cache (connection manager, short timeouts; errors = misses).
pub struct ValkeyTier {
    client: redis::Client,
    manager: tokio::sync::Mutex<Option<redis::aio::ConnectionManager>>,
    timeout: Duration,
}

impl std::fmt::Debug for ValkeyTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValkeyTier").finish_non_exhaustive()
    }
}

impl ValkeyTier {
    pub fn new(url: &str) -> Result<Self, cs_common::Error> {
        Ok(Self {
            client: redis::Client::open(url).map_err(cs_common::Error::internal)?,
            manager: tokio::sync::Mutex::new(None),
            timeout: Duration::from_millis(50),
        })
    }

    async fn conn(&self) -> Option<redis::aio::ConnectionManager> {
        let mut g = self.manager.lock().await;
        if let Some(c) = g.as_ref() {
            return Some(c.clone());
        }
        let cfg = redis::aio::ConnectionManagerConfig::new()
            .set_connection_timeout(Some(self.timeout))
            .set_response_timeout(Some(self.timeout))
            .set_number_of_retries(0);
        let c = tokio::time::timeout(
            self.timeout * 4,
            redis::aio::ConnectionManager::new_with_config(self.client.clone(), cfg),
        )
        .await
        .ok()?
        .ok()?;
        *g = Some(c.clone());
        Some(c)
    }

    async fn get(&self, key: &str) -> Option<Vec<u8>> {
        let mut c = self.conn().await?;
        let r: Result<Option<Vec<u8>>, _> =
            tokio::time::timeout(self.timeout, redis::cmd("GET").arg(key).query_async(&mut c))
                .await
                .ok()?;
        r.ok().flatten()
    }

    async fn set(&self, key: &str, value: &[u8], ttl_s: u64) {
        let Some(mut c) = self.conn().await else {
            return;
        };
        let _ = tokio::time::timeout(
            self.timeout,
            redis::cmd("SET")
                .arg(key)
                .arg(value)
                .arg("EX")
                .arg(ttl_s.max(1))
                .query_async::<()>(&mut c),
        )
        .await;
    }
}

/// The two-tier decision cache of one node.
pub struct DecisionCache {
    lru: Mutex<Lru>,
    valkey: Option<ValkeyTier>,
    consumer: Arc<RevocationConsumer>,
    ttl_s: u64,
}

impl std::fmt::Debug for DecisionCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecisionCache")
            .field("ttl_s", &self.ttl_s)
            .finish_non_exhaustive()
    }
}

impl DecisionCache {
    /// `capacity`: LRU entries; `ttl_s`: Valkey TTL (≤ 60 s by default, policy 1–300 s).
    pub fn new(
        consumer: Arc<RevocationConsumer>,
        valkey: Option<ValkeyTier>,
        capacity: usize,
        ttl_s: u64,
    ) -> Arc<Self> {
        let c = Arc::new(Self {
            lru: Mutex::new(Lru {
                cap: capacity.max(1),
                ..Lru::default()
            }),
            valkey,
            consumer: consumer.clone(),
            ttl_s,
        });
        consumer.add_listener(c.clone());
        c
    }

    fn lru(&self) -> std::sync::MutexGuard<'_, Lru> {
        match self.lru.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// Number of entries in the local tier.
    pub fn local_len(&self) -> usize {
        self.lru().map.len()
    }

    /// Look up a usable entry. Never reads Valkey on a stale or starting node.
    pub async fn get(&self, key: &CacheKey, req: &Requirement) -> Option<(CacheEntry, Tier)> {
        if !self.consumer.is_fresh() {
            return None;
        }
        let now = now_ms();
        let local = self.lru().get(key);
        if let Some(e) = local {
            if usable(&e, req, &self.consumer, key.tenant, now) {
                metrics::counter!("cs_authz_cache_total", "tier" => "local", "result" => "hit")
                    .increment(1);
                return Some((e, Tier::Local));
            }
            metrics::counter!("cs_authz_cache_total", "tier" => "local", "result" => "unusable")
                .increment(1);
        } else {
            metrics::counter!("cs_authz_cache_total", "tier" => "local", "result" => "miss")
                .increment(1);
        }
        let v = self.valkey.as_ref()?;
        let bytes = v.get(&key.valkey_key()).await;
        let Some(e) = bytes.as_deref().and_then(CacheEntry::from_bytes) else {
            metrics::counter!("cs_authz_cache_total", "tier" => "valkey", "result" => "miss")
                .increment(1);
            return None;
        };
        if usable(&e, req, &self.consumer, key.tenant, now_ms()) {
            metrics::counter!("cs_authz_cache_total", "tier" => "valkey", "result" => "hit")
                .increment(1);
            self.lru().put(key.clone(), e.clone());
            return Some((e, Tier::Valkey));
        }
        metrics::counter!("cs_authz_cache_total", "tier" => "valkey", "result" => "unusable")
            .increment(1);
        None
    }

    /// Store a decision evaluated after the node had applied `tenant_seq` for the tenant.
    pub async fn put(&self, key: CacheKey, decision: Decision, tenant_seq: u64) {
        if !self.consumer.is_fresh() {
            return;
        }
        let e = CacheEntry {
            decision,
            tenant_seq,
        };
        let remaining_s =
            u64::try_from((e.decision.expires_at_ms - now_ms()).max(0) / 1000).unwrap_or(0);
        self.lru().put(key.clone(), e.clone());
        if let Some(v) = &self.valkey
            && remaining_s >= 1
            && let Some(b) = e.to_bytes()
        {
            v.set(&key.valkey_key(), &b, remaining_s.min(self.ttl_s))
                .await;
        }
    }
}

impl RecordListener for DecisionCache {
    /// Invalidate local entries of the tenant affected by the record. The usability rule
    /// already rejects every entry stored before the record (tenant_seq); removal frees memory
    /// and covers resource subtrees through `inputs` (§6.7).
    fn on_record(&self, tenant: TenantId, record: &RevocationRecord) {
        let affected = record.affected.id.clone();
        let res: Option<Uuid> = (record.affected.kind == "resource")
            .then(|| affected.parse().ok())
            .flatten();
        self.lru().remove_where(|k, e| {
            k.tenant == tenant
                && match res {
                    Some(r) => {
                        *k.resource.as_uuid() == r
                            || e.decision
                                .inputs
                                .iter()
                                .any(|i| *i.resource_id.as_uuid() == r)
                    }
                    // Principal, session, group, link, tenant, epoch: every entry of the tenant.
                    None => true,
                }
        });
    }

    fn flush(&self) {
        self.lru().remove_where(|_, _| true);
    }
}

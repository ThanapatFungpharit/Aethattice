//! Ancestor chains, access lists and group closures kept in this process and in Valkey (spec §6.3;
//! M2 contract §4.4). They only save reads: an access list counts at the `acl_version`, and a closure
//! at the `closure_generation`, that the snapshot of the decision has. A chain only says which
//! entries to fetch before the snapshot opens; the snapshot reads the chain itself.
//!
//! Every entry in Valkey carries a MAC over its key and content, because a forged one could grant
//! access.

use crate::cache::Halves;
use crate::decision::{CHAIN, ChainRow, Epochs, epochs, group_versions};
use crate::keys::Keyring;
use cs_common::error::Error;
use cs_common::id::TenantId;
use cs_db::{DbError, DomainPool};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::time::timeout;
use uuid::Uuid;

/// MAC prefix of an entry.
const DOMAIN: &str = "authz-cache/v1";
const VERSION_LEN: usize = 4;
/// Entries of all kinds kept in this process, in two halves.
const LOCAL_CAPACITY: usize = 50_000;
/// Most tuples of a chain, and most members of its groups together. Larger ones stay in the database.
const MAX_ROWS: usize = 5_000;
const MAX_ENTRY_BYTES: usize = 1 << 20;
const TTL_SECS: u64 = 3_600;
/// Longest wait for Valkey. After a failure it is left alone for `PAUSE`.
const VALKEY_TIMEOUT: Duration = Duration::from_millis(20);
const PAUSE: Duration = Duration::from_secs(1);
/// Entries are made for this many resources at once.
const MAX_FILLING: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Tuple {
    pub relation: String,
    pub kind: String,
    pub subject: Uuid,
    pub expires_at_us: Option<i64>,
}

/// One entry. Its key says which of the fields count.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Item {
    /// Too large to keep: ask the database.
    pub omitted: bool,
    /// Of a chain: its resources with their `acl_version`, and the groups in their access lists with
    /// their `closure_generation`. No resources: there was no such resource.
    pub resources: Vec<(Uuid, i64)>,
    pub groups: Vec<(Uuid, i64)>,
    /// Of an access list.
    pub tuples: Vec<Tuple>,
    /// Of a closure, sorted.
    pub members: Vec<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Scope {
    pub tenant: Uuid,
    pub epochs: Epochs,
}

impl Scope {
    fn key(&self, kind: &str, id: Uuid, version: i64) -> String {
        let Epochs { global, tenant } = self.epochs;
        format!(
            "cs:authz:{kind}:{}:{global}:{tenant}:{id}:{version}",
            self.tenant
        )
    }

    fn chain(&self, target: Uuid) -> String {
        self.key("chain", target, 0)
    }

    fn acl(&self, (resource, acl_version): (Uuid, i64)) -> String {
        self.key("acl", resource, acl_version)
    }

    fn closure(&self, (group, generation): (Uuid, i64)) -> String {
        self.key("closure", group, generation)
    }
}

type Items = HashMap<String, Arc<Item>>;

/// What was found for one target, before the snapshot opened.
#[derive(Debug)]
pub(crate) struct Found {
    pub scope: Scope,
    items: Items,
    /// An entry the decision needed was not there.
    absent: AtomicBool,
}

impl Found {
    fn get(&self, key: &str) -> Option<&Item> {
        let item = self.items.get(key);
        if item.is_none() {
            self.absent.store(true, Ordering::Relaxed);
        }
        item.map(AsRef::as_ref).filter(|item| !item.omitted)
    }

    pub fn acl(&self, resource: Uuid, acl_version: i64) -> Option<&[Tuple]> {
        let item = self.get(&self.scope.acl((resource, acl_version)))?;
        Some(&item.tuples)
    }

    /// Whether the user is a member of the group. `None`: ask the database.
    pub fn is_member(&self, group: Uuid, generation: i64, user: Uuid) -> Option<bool> {
        let item = self.get(&self.scope.closure((group, generation)))?;
        Some(item.members.binary_search(&user).is_ok())
    }

    pub fn is_absent(&self) -> bool {
        self.absent.load(Ordering::Relaxed)
    }
}

struct Valkey {
    client: redis::Client,
    timeout: Duration,
    manager: tokio::sync::Mutex<Option<redis::aio::ConnectionManager>>,
    failed_at: Mutex<Option<Instant>>,
}

impl Valkey {
    async fn connection(&self) -> Option<redis::aio::ConnectionManager> {
        let mut manager = self.manager.lock().await;
        if manager.is_none() {
            let config = redis::aio::ConnectionManagerConfig::new()
                .set_connection_timeout(Some(self.timeout))
                .set_response_timeout(Some(self.timeout))
                .set_number_of_retries(0);
            let client = self.client.clone();
            let made = redis::aio::ConnectionManager::new_with_config(client, config);
            *manager = made.await.ok();
        }
        manager.clone()
    }

    async fn run<T: redis::FromRedisValue>(&self, commands: &redis::Pipeline) -> Option<T> {
        let paused = lock(&self.failed_at).is_some_and(|at| at.elapsed() < PAUSE);
        if paused {
            return None;
        }
        let run = async {
            let mut connection = self.connection().await?;
            commands.query_async(&mut connection).await.ok()
        };
        let done = timeout(self.timeout, run).await.ok().flatten();
        if done.is_none() {
            metrics::counter!("cs_authz_shared_cache_errors_total").increment(1);
            *lock(&self.failed_at) = Some(Instant::now());
        }
        done
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The cache of one process.
pub struct Shared {
    valkey: Option<Valkey>,
    keyring: Keyring,
    local: Mutex<Halves<String, Arc<Item>>>,
    filling: Mutex<HashSet<(Uuid, Uuid)>>,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared")
            .field("valkey", &self.valkey.is_some())
            .finish_non_exhaustive()
    }
}

impl Shared {
    /// Without a Valkey URL the entries stay in this process. `keyring`: the versions of
    /// [`crate::keys::AUTHZ_CACHE`].
    pub fn new(valkey_url: Option<&str>, keyring: Keyring) -> Result<Self, Box<Error>> {
        let valkey = match valkey_url {
            None => None,
            Some(url) => Some(Valkey {
                client: redis::Client::open(url).map_err(|e| Box::new(Error::internal(e)))?,
                timeout: VALKEY_TIMEOUT,
                manager: tokio::sync::Mutex::default(),
                failed_at: Mutex::default(),
            }),
        };
        Ok(Self {
            valkey,
            keyring,
            local: Mutex::new(Halves::new(LOCAL_CAPACITY)),
            filling: Mutex::default(),
        })
    }

    /// Wait up to `timeout` for Valkey. For tests of what it keeps, which a slow host would
    /// otherwise make this process do without.
    #[must_use]
    pub fn with_valkey_timeout(mut self, timeout: Duration) -> Self {
        if let Some(valkey) = &mut self.valkey {
            valkey.timeout = timeout;
        }
        self
    }

    /// Everything known about `target`. Asks Valkey as often for a resource that does not exist as
    /// for one that does (§9.1).
    pub(crate) async fn read(&self, scope: Scope, target: Uuid) -> Found {
        let chain = scope.chain(target);
        let known = self.get(vec![chain.clone()]).await.remove(&chain);
        // Also when nothing exists: then that is kept, and later requests ask Valkey as rarely as
        // for a hidden resource.
        let absent = known.is_none();
        let keys = match known {
            Some(chain) => {
                let acls = chain.resources.iter().map(|one| scope.acl(*one));
                let closures = chain.groups.iter().map(|one| scope.closure(*one));
                acls.chain(closures).collect()
            }
            None => vec![scope.acl((target, 0))],
        };
        Found {
            scope,
            items: self.get(keys).await,
            absent: AtomicBool::new(absent),
        }
    }

    async fn get(&self, keys: Vec<String>) -> Items {
        let mut items = Items::new();
        let mut missing = Vec::new();
        {
            let mut local = lock(&self.local);
            for key in keys {
                match local.get(&key) {
                    Some(item) => {
                        items.insert(key, item.clone());
                    }
                    None => missing.push(key),
                }
            }
        }
        let Some(valkey) = self.valkey.as_ref().filter(|_| !missing.is_empty()) else {
            return items;
        };
        let mut commands = redis::pipe();
        commands.cmd("MGET").arg(&missing);
        let found: Option<(Vec<Option<Vec<u8>>>,)> = valkey.run(&commands).await;
        for (key, stored) in missing.into_iter().zip(found.unwrap_or_default().0) {
            let Some(stored) = stored else { continue };
            match self.open(&key, &stored).await {
                Some(item) => {
                    let item = Arc::new(item);
                    lock(&self.local).insert(key.clone(), item.clone());
                    items.insert(key, item);
                }
                None => {
                    metrics::counter!("cs_authz_shared_cache_refused_total").increment(1);
                    tracing::warn!("an entry of the shared authorization cache does not verify");
                }
            }
        }
        items
    }

    /// `None` unless this cluster made the entry for exactly this key.
    async fn open(&self, key: &str, stored: &[u8]) -> Option<Item> {
        let (version, rest) = stored.split_first_chunk::<VERSION_LEN>()?;
        let (tag, content) = rest.split_first_chunk::<{ cs_crypto::hmac::TAG_LEN }>()?;
        let version = i32::from_be_bytes(*version);
        let mac_key = self.keyring.version(version).await.ok().flatten()?;
        cs_crypto::hmac::verify(&mac_key, DOMAIN, &protected(key, content), tag).ok()?;
        cs_crypto::cbor::from_canonical(content, MAX_ENTRY_BYTES).ok()
    }

    async fn seal(&self, key: &str, item: &Item) -> Option<Vec<u8>> {
        let (version, mac_key) = self.keyring.signing().await.ok()?;
        let content = cs_crypto::cbor::to_canonical(item).ok()?;
        if content.len() > MAX_ENTRY_BYTES {
            return None;
        }
        let tag = cs_crypto::hmac::tag(&mac_key, DOMAIN, &protected(key, &content)).ok()?;
        Some([&version.to_be_bytes()[..], &tag, &content].concat())
    }

    /// Make the entries of `target` in the background, unless that is going on already.
    pub(crate) fn fill(self: &Arc<Self>, authz: &DomainPool, tenant: TenantId, target: Uuid) {
        let work = (tenant.into_uuid(), target);
        {
            let mut filling = lock(&self.filling);
            if filling.len() >= MAX_FILLING || !filling.insert(work) {
                return;
            }
        }
        let (shared, authz) = (self.clone(), authz.clone());
        tokio::spawn(async move {
            match entries(&authz, work.0, target).await {
                Ok(items) => shared.put(items).await,
                Err(error) => tracing::warn!(%error, "authorization cache not filled"),
            }
            lock(&shared.filling).remove(&work);
        });
    }

    async fn put(&self, items: Vec<(String, Item)>) {
        let mut commands = redis::pipe();
        let mut any = false;
        for (key, item) in items {
            // That a resource does not exist stays here: anyone can ask for any number of them.
            let nothing = item == Item::default() && key.contains(":chain:");
            if self.valkey.is_some()
                && !nothing
                && let Some(sealed) = self.seal(&key, &item).await
            {
                let set = commands.cmd("SET").arg(&key).arg(sealed);
                set.arg("EX").arg(TTL_SECS).ignore();
                any = true;
            }
            lock(&self.local).insert(key, Arc::new(item));
        }
        if let Some(valkey) = self.valkey.as_ref().filter(|_| any) {
            let _: Option<()> = valkey.run(&commands).await;
        }
    }
}

/// The key is protected with the content, so no entry can take the place of another.
fn protected(key: &str, content: &[u8]) -> Vec<u8> {
    [key.as_bytes(), &[0], content].concat()
}

/// The entries of `target`, all from one snapshot. None while the projection of its chain is
/// incomplete.
async fn entries(
    authz: &DomainPool,
    tenant: Uuid,
    target: Uuid,
) -> Result<Vec<(String, Item)>, DbError> {
    authz
        .read_snapshot(move |tx| {
            Box::pin(async move {
                let epochs = epochs(tx, &[Uuid::nil(), tenant]).await?;
                let epoch = |scope| epochs.get(&scope).copied().unwrap_or(1);
                let scope = Scope {
                    tenant,
                    epochs: Epochs {
                        global: epoch(Uuid::nil()),
                        tenant: epoch(tenant),
                    },
                };
                let rows: Vec<ChainRow> = sqlx::query_as(CHAIN)
                    .bind(tenant)
                    .bind(target)
                    .fetch_all(tx.conn())
                    .await?;
                if rows.last().is_some_and(|last| last.1.is_some()) {
                    return Ok(Vec::new());
                }
                let resources: Vec<(Uuid, i64)> = rows.iter().map(|row| (row.0, row.6)).collect();
                let ids: Vec<Uuid> = resources.iter().map(|one| one.0).collect();
                let limit = i64::try_from(MAX_ROWS + 1).unwrap_or(i64::MAX);
                let tuples: Vec<(Uuid, String, String, Uuid, Option<i64>)> = sqlx::query_as(
                    "SELECT resource_id, relation, subject_kind, subject_id, \
                       (extract(epoch FROM expires_at) * 1000000)::bigint \
                     FROM proj_tuples WHERE tenant_id = $1 AND resource_id = ANY($2) \
                     AND subject_relation IN ('', 'member') LIMIT $3",
                )
                .bind(tenant)
                .bind(&ids)
                .bind(limit)
                .fetch_all(tx.conn())
                .await?;
                let omitted = tuples.len() > MAX_ROWS;
                let mut acls: BTreeMap<Uuid, Vec<Tuple>> = BTreeMap::new();
                let mut groups = BTreeSet::new();
                for (resource, relation, kind, subject, expires_at_us) in
                    tuples.into_iter().filter(|_| !omitted)
                {
                    if kind == "group" {
                        groups.insert(subject);
                    }
                    acls.entry(resource).or_default().push(Tuple {
                        relation,
                        kind,
                        subject,
                        expires_at_us,
                    });
                }
                let versions = group_versions(tx, tenant, groups.into_iter().collect()).await?;
                let groups: Vec<(Uuid, i64)> = versions
                    .iter()
                    .map(|group| (group.group_id, group.closure_generation))
                    .collect();
                let mut items: Vec<(String, Item)> = resources
                    .iter()
                    .map(|one| {
                        let tuples = acls.remove(&one.0).unwrap_or_default();
                        let item = Item {
                            omitted,
                            tuples,
                            ..Item::default()
                        };
                        (scope.acl(*one), item)
                    })
                    .collect();
                if !groups.is_empty() {
                    let ids: Vec<Uuid> = groups.iter().map(|one| one.0).collect();
                    let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
                        "SELECT group_id, member_id FROM proj_group_closure \
                         WHERE tenant_id = $1 AND group_id = ANY($2) LIMIT $3",
                    )
                    .bind(tenant)
                    .bind(ids)
                    .bind(limit)
                    .fetch_all(tx.conn())
                    .await?;
                    let omitted = rows.len() > MAX_ROWS;
                    let mut closures: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
                    for (group, member) in rows.into_iter().filter(|_| !omitted) {
                        closures.entry(group).or_default().insert(member);
                    }
                    for group in &groups {
                        let members = closures.remove(&group.0).unwrap_or_default();
                        let item = Item {
                            omitted,
                            members: members.into_iter().collect(),
                            ..Item::default()
                        };
                        items.push((scope.closure(*group), item));
                    }
                }
                let chain = Item {
                    resources,
                    groups,
                    ..Item::default()
                };
                items.push((scope.chain(target), chain));
                Ok(items)
            })
        })
        .await
}

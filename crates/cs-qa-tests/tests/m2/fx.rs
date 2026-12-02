//! M2 adapter and fixtures: the ONLY module of the M2 suite that names M2 implementation APIs
//! (cs-authz, cs-resources, cs-resources-http) besides the M1 adapter it reuses (`m1fx`).
//!
//! A [`World`] is one deployment, assembled exactly as `cs serve --dev` assembles the `api` and
//! `worker` roles (crates/cs/src/main.rs `serve`, `start_authz_worker`, `start_authz_api`,
//! `start_resources_worker`, `build_resources_api`), over four leased QA pool databases
//! (authz, resources, identity, operations):
//!
//! * N **API nodes**, each with its own revocation consumer, decision cache (optional Valkey
//!   tier, real or unreachable), ADS, gate and `ResourcesApi`, behind the M0 middleware with
//!   `public_routes` + identity routes + resource routes (the `cs serve` router).
//! * One **worker**: projector (every 50 ms), heartbeat publisher (every 250 ms), resources
//!   worker (every 250 ms), saga reconciler, share expiry. Each loop can be stopped
//!   independently (stopped publisher, paused projector, paused resources worker).
//!
//! Everything a test does to the product goes through HTTP on a node router, except where
//! contract §19 needs the database (journal contiguity, crash injection, stale-feed injection):
//! those use the public library entry points named here or plain SQL on contract §3/§6 tables.
//!
//! Users are real: the first admin registers with a setup link (`cs admin` path) and members
//! through `POST /api/v2/admin/users` and the emailed invitation; everyone signs in with OPAQUE.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::m1fx::{self, Req};
use crate::support::db::TestDb;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cs_common::id::{TenantId, UserId};
use cs_common::secret::Secret;
use cs_common::vector::DomainId;
use cs_db::migrate::{MigrationSet, Migrator, common_migrations};
use cs_db::{DomainPool, RetryPolicy};
use cs_identity::admin::{IdentityAdmin, NewUser, UserKind};
use cs_identity::auth::AuthService;
use cs_identity::session::SessionPolicy;
use cs_kms::{KeyPurpose, Kms as _, LocalSoftwareKms};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tower::ServiceExt as _;
use uuid::Uuid;

pub use cs_authz::consumer::StaleReason;
pub use cs_ops::saga::CrashPoint;

pub const DOMAIN: &str = m1fx::DOMAIN;
pub const AUD: &str = m1fx::ORIGIN;
/// Dev cluster IDs (rev 10: `--dev` uses labelled fixed IDs; any fixed UUID per domain).
pub const AC: Uuid = Uuid::from_bytes([0x0a; 16]);
pub const RC: Uuid = Uuid::from_bytes([0x0b; 16]);
pub const IC: Uuid = Uuid::from_bytes([0x0c; 16]);
/// S (`revocation_staleness_ms` default, spec §6.6).
pub const S: Duration = Duration::from_millis(2_000);
/// ADS wait budget (`ads_wait_ms` default, §15).
pub const ADS_WAIT: Duration = Duration::from_millis(1_000);
pub const PW: &str = "correct horse battery staple";

pub fn uniq(p: &str) -> String {
    m1fx::uniq(p)
}

pub fn key() -> String {
    Uuid::now_v7().to_string()
}

// ============================================================================ HTTP

#[derive(Debug, Clone)]
pub struct R {
    pub status: u16,
    pub headers: HeaderMap,
    pub raw: Vec<u8>,
    pub body: Value,
    pub elapsed: Duration,
}

impl R {
    pub fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or("")
    }
    pub fn details(&self) -> Vec<String> {
        self.body["errors"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|e| e["code"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }
    pub fn has_detail(&self, d: &str) -> bool {
        self.details().iter().any(|x| x == d)
    }
    pub fn s(&self, k: &str) -> String {
        self.body[k].as_str().unwrap_or_default().to_owned()
    }
    pub fn id(&self) -> String {
        self.s("id")
    }
    pub fn ctx(&self) -> Option<String> {
        self.headers
            .get("cs-consistency")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }
    /// The raw body with the per-request members (`request_id`, `instance`) blanked: the unit
    /// of the §13 byte-identity comparison.
    pub fn normalized(&self) -> String {
        let s = String::from_utf8_lossy(&self.raw).into_owned();
        let re = regex::Regex::new(r#""(request_id|instance|trace_id)"\s*:\s*"[^"]*""#).unwrap();
        re.replace_all(&s, r#""$1":"…""#).into_owned()
    }
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
    #[track_caller]
    pub fn expect(&self, status: u16) -> &Self {
        assert_eq!(
            self.status,
            status,
            "unexpected status; body: {}",
            String::from_utf8_lossy(&self.raw)
        );
        self
    }
    #[track_caller]
    pub fn expect_code(&self, status: u16, code: &str) -> &Self {
        assert_eq!(
            (self.status, self.code()),
            (status, code),
            "body: {}",
            String::from_utf8_lossy(&self.raw)
        );
        self
    }
    pub fn items(&self) -> Vec<Value> {
        self.body["items"].as_array().cloned().unwrap_or_default()
    }
    pub fn item_ids(&self) -> Vec<String> {
        self.items()
            .iter()
            .filter_map(|i| i["id"].as_str().map(str::to_owned))
            .collect()
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.raw).into_owned()
    }
}

/// Secrets of M2 requests and responses that must never be logged (contract §19 log scan).
fn register_m2(v: &Value) {
    if let Some(o) = v.as_object() {
        for (k, x) in o {
            if let Value::String(s) = x {
                match k.as_str() {
                    "token" | "link_token" => m1fx::secret(&format!("M2 {k}"), s),
                    "password" => m1fx::secret("link password", s),
                    _ => {}
                }
            }
        }
    }
}

pub struct ApiNode {
    pub router: axum::Router,
    pub consumer: Arc<cs_authz::consumer::RevocationConsumer>,
    pub gate: cs_authz::gate::AuthzGate,
    pub api: Arc<cs_resources_http::ResourcesApi>,
    pub auth: Arc<AuthService>,
    /// The consumer polls while true.
    pub polling: Arc<AtomicBool>,
}

impl ApiNode {
    pub async fn call(&self, r: Req) -> R {
        m1fx::register_req(&r);
        if let Some(b) = r.body_bytes()
            && let Ok(v) = serde_json::from_slice::<Value>(b)
        {
            register_m2(&v);
        }
        let mut b = Request::builder().method(r.method()).uri(r.path());
        for (k, v) in r.header_list() {
            b = b.header(k.as_str(), v.as_str());
        }
        let mut req = b
            .body(
                r.body_bytes()
                    .map(|x| Body::from(x.to_vec()))
                    .unwrap_or_else(Body::empty),
            )
            .unwrap();
        let ip = r
            .source_ip()
            .unwrap_or_else(|| "198.51.100.7".parse().unwrap());
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(ip, 40000)));
        let t0 = Instant::now();
        let res = self.router.clone().oneshot(req).await.unwrap();
        let (status, headers) = (res.status().as_u16(), res.headers().clone());
        let raw = res.into_body().collect().await.unwrap().to_bytes().to_vec();
        let elapsed = t0.elapsed();
        let body = if raw.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&raw)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&raw).into()))
        };
        // Problem bodies carry no secrets (their `code` member is an App. D code, not an M1
        // recovery code); only successful bodies are registered.
        if (200..300).contains(&status) {
            m1fx::register_json(&body);
        }
        register_m2(&body);
        BODIES
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(format!(
                "{status} {headers:?} {}",
                String::from_utf8_lossy(&raw)
            ));
        if let Some(c) = headers.get("set-cookie").and_then(|v| v.to_str().ok())
            && let Some(rt) = c.strip_prefix("__Secure-cs_rt=")
        {
            m1fx::secret("refresh token", rt.split(';').next().unwrap_or(""));
        }
        R {
            status,
            headers,
            raw,
            body,
            elapsed,
        }
    }

    pub fn fresh(&self) -> bool {
        self.consumer.is_fresh()
    }
    pub fn staleness(&self) -> Option<StaleReason> {
        self.consumer.staleness()
    }
}

impl m1fx::Caller for ApiNode {
    async fn call(&self, r: Req) -> m1fx::Resp {
        let x = ApiNode::call(self, r).await;
        m1fx::Resp {
            status: x.status,
            headers: x.headers,
            body: x.body,
        }
    }
}

// ============================================================================ notifier

/// Captures every notifier hand-off. Invitation and recovery links are secrets: registered for
/// the log scan and read only by tests.
#[derive(Default)]
pub struct Capture {
    pub invitations: Mutex<Vec<(String, String)>>,
    pub recovery: Mutex<Vec<(String, String)>>,
}

#[async_trait::async_trait]
impl cs_identity::notify::Notifier for Capture {
    async fn recovery_link(
        &self,
        to: &str,
        token: &Secret<String>,
    ) -> Result<(), cs_common::Error> {
        m1fx::secret("recovery link", token.expose_secret());
        self.recovery
            .lock()
            .unwrap()
            .push((to.to_owned(), token.expose_secret().clone()));
        Ok(())
    }
    async fn invitation_link(
        &self,
        to: &str,
        token: &Secret<String>,
    ) -> Result<(), cs_common::Error> {
        m1fx::secret("invitation link", token.expose_secret());
        self.invitations
            .lock()
            .unwrap()
            .push((to.to_owned(), token.expose_secret().clone()));
        Ok(())
    }
}

impl Capture {
    pub fn invitations_to(&self, to: &str) -> Vec<String> {
        self.invitations
            .lock()
            .unwrap()
            .iter()
            .filter(|(t, _)| t.eq_ignore_ascii_case(to))
            .map(|(_, l)| l.clone())
            .collect()
    }
    pub fn all_links(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .invitations
            .lock()
            .unwrap()
            .iter()
            .map(|(_, l)| l.clone())
            .collect();
        v.extend(self.recovery.lock().unwrap().iter().map(|(_, l)| l.clone()));
        v
    }
}

// ============================================================================ crash slots

type SagaHook = Box<dyn Fn(&CrashPoint) -> bool + Send + Sync>;
type StepHook = Box<dyn Fn(&str) -> bool + Send + Sync>;

/// Shared, swappable crash hooks of the node saga executors and resource services.
#[derive(Default, Clone)]
pub struct Crash {
    saga: Arc<Mutex<Option<SagaHook>>>,
    step: Arc<Mutex<Option<StepHook>>>,
    /// Every step name the services passed through (with the hook installed or not).
    pub seen: Arc<Mutex<Vec<String>>>,
}

impl Crash {
    pub fn saga_at(&self, f: impl Fn(&CrashPoint) -> bool + Send + Sync + 'static) {
        *self.saga.lock().unwrap() = Some(Box::new(f));
    }
    pub fn step_at(&self, f: impl Fn(&str) -> bool + Send + Sync + 'static) {
        *self.step.lock().unwrap() = Some(Box::new(f));
    }
    pub fn clear(&self) {
        *self.saga.lock().unwrap() = None;
        *self.step.lock().unwrap() = None;
    }
    fn saga_hook(&self) -> cs_ops::saga::CrashHook {
        let s = self.saga.clone();
        Arc::new(move |p: &CrashPoint| s.lock().unwrap().as_ref().is_some_and(|f| f(p)))
    }
    fn step_hook(&self) -> cs_resources::service::CrashHook {
        let (s, seen) = (self.step.clone(), self.seen.clone());
        Arc::new(move |p: &str| {
            seen.lock().unwrap().push(p.to_owned());
            s.lock().unwrap().as_ref().is_some_and(|f| f(p))
        })
    }
}

// ============================================================================ world

#[derive(Debug, Clone)]
pub enum Valkey {
    None,
    Real,
    Down,
}

#[derive(Debug, Clone)]
pub struct Opts {
    pub nodes: Vec<Valkey>,
    /// Reduced listing thresholds (OP-2 "tests at reduced thresholds").
    pub layout: Option<(u64, u32)>,
    /// Journal shards J (default 64).
    pub journal_shards: u32,
    pub ads_wait_ms: u64,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            nodes: vec![Valkey::None],
            layout: None,
            journal_shards: 64,
            ads_wait_ms: 1_000,
        }
    }
}

fn set_for(d: &DomainId) -> MigrationSet {
    let c = common_migrations().unwrap();
    match d {
        DomainId::Authz => c.merge(cs_authz::migrations().unwrap()).unwrap(),
        DomainId::Resources => c.merge(cs_resources::migrations().unwrap()).unwrap(),
        DomainId::Operations => c.merge(cs_ops::migrations().unwrap()).unwrap(),
        _ => c.merge(cs_identity::migrations().unwrap()).unwrap(),
    }
}

pub fn pool_for(d: DomainId, url: &str) -> DomainPool {
    let cfg = cs_common::config::DomainConfig {
        url: Secret::new(url.to_owned()),
        pool: cs_common::config::PoolConfig {
            max_connections: 16,
            idle_timeout_ms: 1000,
            ..cs_common::config::PoolConfig::default()
        },
    };
    DomainPool::connect_lazy(d, &cfg, RetryPolicy::default()).unwrap()
}

/// Journal-routing signing key (`journal-routing/v1`), held in memory as §4.3 requires.
pub struct RoutingKey {
    pub signer: cs_crypto::sig::LocalSigner,
    pub kid: cs_crypto::sig::KeyId,
    pub resolver: Arc<cs_crypto::sig::StaticKeyResolver>,
}

fn routing_key() -> RoutingKey {
    use cs_crypto::sig::{Context, KeyId, LocalSigner, StaticKeyResolver};
    let kid = KeyId::new("journal-routing", 1).unwrap();
    let sk = ed25519_dalek::SigningKey::from_bytes(&m1fx::rand_bytes::<32>());
    let signer = LocalSigner::new(kid.clone(), sk);
    let mut res = StaticKeyResolver::new();
    res.insert(
        kid.clone(),
        signer.verifying_key(),
        &[Context::JournalRouting],
    );
    RoutingKey {
        signer,
        kid,
        resolver: Arc::new(res),
    }
}

pub struct World {
    dbs: Vec<TestDb>,
    pub az: DomainPool,
    pub rs: DomainPool,
    pub id: DomainPool,
    pub ops: DomainPool,
    pub kms: Arc<LocalSoftwareKms>,
    _dir: tempfile::TempDir,
    pub admin: IdentityAdmin,
    pub notifier: Arc<Capture>,
    pub nodes: Vec<ApiNode>,
    pub projector: cs_authz::projector::Projector,
    pub publisher: cs_authz::heartbeat::Publisher,
    pub feed: cs_authz::tokens::ArtifactSigner,
    /// The resources service the worker and the DB-level tests use (same router as the nodes).
    pub svc: cs_resources::ResourceService,
    pub worker: cs_resources::worker::ResourcesWorker,
    pub exec: Arc<cs_ops::saga::SagaExecutor>,
    pub routing: RoutingKey,
    pub crash: Crash,
    pub publishing: Arc<AtomicBool>,
    pub resources_worker_on: Arc<AtomicBool>,
    pub reconciler_on: Arc<AtomicBool>,
    stop: tokio::sync::watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    pub opts: Opts,
    log_start: usize,
}

impl World {
    pub async fn new(o: Opts) -> Option<World> {
        m1fx::init_logs();
        let log_start = world_started();
        let admin_url = crate::support::db::admin_url().await?;
        let mut dbs = Vec::new();
        let doms = [
            DomainId::Authz,
            DomainId::Resources,
            DomainId::Identity,
            DomainId::Operations,
        ];
        let mut pools = Vec::new();
        for d in &doms {
            let db = TestDb::create(&admin_url, &format!("m2{}", d.as_str())).await;
            let pool = pool_for(d.clone(), &db.url);
            {
                let _g = crate::support::db::ddl_guard().await;
                let set = set_for(d);
                let mut last = String::new();
                let mut ok = false;
                for attempt in 0..5u64 {
                    match Migrator::run(&pool, &set).await {
                        Ok(_) => {
                            ok = true;
                            break;
                        }
                        Err(e) => {
                            last = e.to_string();
                            tokio::time::sleep(Duration::from_millis(500 * (attempt + 1))).await;
                        }
                    }
                }
                assert!(ok, "{d} migrations failed: {last}");
            }
            dbs.push(db);
            pools.push(pool);
        }
        let (az, rs, id, ops) = (
            pools[0].clone(),
            pools[1].clone(),
            pools[2].clone(),
            pools[3].clone(),
        );
        let dir = tempfile::tempdir().unwrap();
        let kms = Arc::new(LocalSoftwareKms::init(&dir.path().join("root.key"), None).unwrap());
        let root = std::fs::read(dir.path().join("root.key")).unwrap();
        m1fx::secret("KMS root key", String::from_utf8_lossy(&root).trim());
        m1fx::secret("KMS root key (hex)", &hex::encode(&root));

        // ---- worker role, authz side (start_authz_worker, --dev).
        let reg = cs_authz::registry::Registry::new(az.clone(), AC);
        reg.register_core().await.unwrap();
        reg.register_dev_fixtures(true).await.unwrap();
        let feed = cs_authz::signing::load_feed_signer(&az, kms.as_ref())
            .await
            .unwrap();
        let projector = cs_authz::projector::Projector::new(
            az.clone(),
            rs.clone(),
            id.clone(),
            cs_authz::projector::SourceClusters {
                resources: RC,
                identity: IC,
            },
            feed.clone(),
            cs_authz::projector::ProjectorConfig::default(),
        )
        .unwrap();
        let publisher = cs_authz::heartbeat::Publisher::new(
            az.clone(),
            feed.clone(),
            &format!("https://{DOMAIN}"),
        )
        .unwrap();

        // ---- resources service (shared policy of every node and the worker).
        let mut policy = cs_resources::ResourcesPolicy {
            journal_shards: o.journal_shards,
            ..cs_resources::ResourcesPolicy::default()
        };
        if o.layout.is_some() {
            policy.listing_bucket_threshold = 1_000;
        }
        let routing = routing_key();
        let crash = Crash::default();
        let make_svc = |hook: bool| {
            let mut s = cs_resources::ResourceService::new(rs.clone(), policy)
                .unwrap()
                .with_router(
                    cs_resources::routing::Router::new().with_resolver(routing.resolver.clone()),
                );
            if let Some((threshold, buckets)) = o.layout {
                s = s.with_layout_policy_for_tests(cs_resources::layout::LayoutPolicy {
                    threshold,
                    buckets,
                });
            }
            if hook {
                s = s.with_crash_hook(crash.step_hook());
            }
            s
        };
        let svc = make_svc(true);
        let notifier = Arc::new(Capture::default());
        let lifetime = 86_400;
        let guest_saga = |svc: &cs_resources::ResourceService| {
            Arc::new(cs_resources_http::GuestShareSaga::new(
                svc.router().clone(),
                svc.policy().journal_shards,
                cs_identity::invitations::Invitations::new(id.clone(), lifetime),
                notifier.clone(),
            ))
        };
        let executor = |svc: &cs_resources::ResourceService,
                        gs: Arc<cs_resources_http::GuestShareSaga>,
                        hook: Option<cs_ops::saga::CrashHook>| {
            let mut pools = BTreeMap::new();
            pools.insert(DomainId::Resources, rs.clone());
            pools.insert(DomainId::Identity, id.clone());
            let mut e = cs_ops::saga::SagaExecutor::new(ops.clone(), pools);
            e.register(Arc::new(cs_resources::CreationSaga::with_router(
                *svc.policy(),
                svc.router().clone(),
            )))
            .unwrap();
            e.register(gs).unwrap();
            if let Some(h) = hook {
                e = e.with_crash_hook(h);
            }
            Arc::new(e)
        };
        // Worker executor: no crash hook (it plays the surviving process).
        let worker_svc = make_svc(false);
        let exec = executor(&worker_svc, guest_saga(&worker_svc), None);
        let worker = cs_resources::worker::ResourcesWorker::new(
            worker_svc.clone(),
            exec.clone(),
            id.clone(),
            az.clone(),
        );

        // ---- API nodes (start_authz_api + build_resources_api).
        let ctx_key = match kms.current(cs_resources_http::CONTEXT_KEY_NAME).await {
            Ok(k) => k,
            Err(_) => kms
                .generate_key(cs_resources_http::CONTEXT_KEY_NAME, KeyPurpose::Signing)
                .await
                .unwrap(),
        };
        let cursor_keys =
            cs_authz::secrets::load(&az, kms.as_ref(), cs_authz::secrets::LISTING_CURSOR_KEY)
                .await
                .unwrap();
        for k in &cursor_keys {
            m1fx::secret("listing-cursor HMAC key (hex)", &hex::encode(&k.key[..]));
            m1fx::secret(
                "listing-cursor HMAC key (b64url)",
                &URL_SAFE_NO_PAD.encode(&k.key[..]),
            );
            m1fx::secret(
                "listing-cursor HMAC key (b64)",
                &base64::engine::general_purpose::STANDARD.encode(&k.key[..]),
            );
        }
        let mut nodes = Vec::new();
        for v in &o.nodes {
            let consumer = Arc::new(cs_authz::consumer::RevocationConsumer::new(
                az.clone(),
                cs_authz::consumer::ConsumerConfig {
                    staleness: S,
                    poll: Duration::from_millis(100),
                },
            ));
            let apolicy = cs_authz::policy::AuthzPolicy {
                ads_wait_ms: o.ads_wait_ms,
                ..cs_authz::policy::AuthzPolicy::default()
            };
            let valkey = match v {
                Valkey::None => None,
                Valkey::Real => {
                    Some(cs_authz::cache::ValkeyTier::new(&m1fx::valkey_url()).unwrap())
                }
                Valkey::Down => Some(cs_authz::cache::ValkeyTier::new(m1fx::VALKEY_DOWN).unwrap()),
            };
            let cache = cs_authz::cache::DecisionCache::new(
                consumer.clone(),
                valkey,
                10_000,
                apolicy.decision_cache_ttl_s,
            );
            let heads = Arc::new(cs_authz::heads::OutboxSourceHeads::new(
                rs.clone(),
                id.clone(),
                RC,
                IC,
            ));
            let signer = cs_authz::tokens::ArtifactSigner {
                key_id: ctx_key.clone(),
                signer: kms.clone(),
            };
            let issuer = cs_authz::tokens::ContextIssuer {
                iss: AUD.to_owned(),
                signer: signer.clone(),
            };
            let ads = cs_authz::ads::Ads::new(az.clone(), apolicy, heads, issuer.clone()).unwrap();
            let gate = cs_authz::gate::AuthzGate::new(ads, consumer.clone(), cache);
            let auth = Arc::new(
                AuthService::new(id.clone(), kms.clone(), DOMAIN, SessionPolicy::default())
                    .with_rate_limiter(cs_identity::ratelimit::RateLimiter::local_only(
                        m1fx::generous(),
                    ))
                    .with_notifier(notifier.clone())
                    .with_epochs(Arc::new(cs_resources_http::AuthzEpochSource(az.clone()))),
            );
            let nsvc = make_svc(true);
            let gs = guest_saga(&nsvc);
            let nexec = executor(&nsvc, gs.clone(), Some(crash.saga_hook()));
            let sharing = cs_resources_http::SharingParts {
                admin: IdentityAdmin::new(id.clone()).unwrap(),
                policies: cs_identity::tenant_policy::PolicyStore::new(id.clone()),
                invitations: cs_identity::invitations::Invitations::new(id.clone(), lifetime),
                notifier: notifier.clone(),
                links: cs_identity::link_token::LinkTokens::new(kms.clone(), DOMAIN),
                link_limiter: Arc::new(cs_identity::ratelimit::RateLimiter::local_only(
                    cs_identity::ratelimit::RateLimits::default(),
                )),
                identity_cluster: IC,
                argon2_concurrency: 4,
                link_resolve_per_link_per_min: 100,
                link_resolve_per_source_per_min: 1000,
                argon2_params: cs_resources_http::LinkPasswordParams::default(),
                guest_saga: gs,
            };
            let api = Arc::new(
                cs_resources_http::ResourcesApi::new(cs_resources_http::ResourcesApiParts {
                    auth: auth.clone(),
                    gate: gate.clone(),
                    svc: nsvc,
                    exec: nexec,
                    handles: cs_authz::handles::HandleStore::new(az.clone(), signer),
                    resolver: Arc::new(cs_resources_http::ContextKeyResolver {
                        inner: kms.clone(),
                        key_name: cs_resources_http::CONTEXT_KEY_NAME.into(),
                    }),
                    issuer: Arc::new(issuer),
                    cursor_keys: cursor_keys.clone(),
                    aud: AUD.into(),
                    resources_cluster: RC,
                    idempotency_retention_hours: 24,
                    sharing,
                })
                .unwrap(),
            );
            let rg: Arc<dyn cs_api::RevocationGate> = Arc::new(Gate(consumer.clone()));
            let barriers: Vec<Arc<dyn cs_api::ReadinessBarrier>> = vec![
                Arc::new(cs_api::RevocationBarrier(rg.clone())),
                Arc::new(cs_api::ProjectionBarrier {
                    authz: az.clone(),
                    gate: rg.clone(),
                }),
            ];
            let state = cs_api::ApiState::new(DOMAIN, barriers, Duration::from_secs(2));
            let routes = cs_api::public_routes()
                .merge(cs_identity::http::routes(auth.clone()))
                .merge(cs_resources_http::routes(api.clone(), rg))
                .layer(axum::Extension(gate.clone()));
            let router = cs_api::with_middleware(routes, state, 1 << 20);
            nodes.push(ApiNode {
                router,
                consumer,
                gate,
                api,
                auth,
                polling: Arc::new(AtomicBool::new(true)),
            });
        }
        let admin = IdentityAdmin::new(id.clone()).unwrap();
        let (stop, _) = tokio::sync::watch::channel(false);
        let mut w = World {
            dbs,
            az,
            rs,
            id,
            ops,
            kms,
            _dir: dir,
            admin,
            notifier,
            nodes,
            projector,
            publisher,
            feed,
            svc,
            worker,
            exec,
            routing,
            crash,
            publishing: Arc::new(AtomicBool::new(true)),
            resources_worker_on: Arc::new(AtomicBool::new(true)),
            reconciler_on: Arc::new(AtomicBool::new(true)),
            stop,
            tasks: Vec::new(),
            opts: o,
            log_start,
        };
        w.start_loops();
        for i in 0..w.nodes.len() {
            w.until(
                &format!("node {i} fresh"),
                Duration::from_secs(20),
                || async { w.nodes[i].fresh() },
            )
            .await;
        }
        Some(w)
    }

    fn start_loops(&mut self) {
        let every = |period: Duration,
                     on: Arc<AtomicBool>,
                     mut rx: tokio::sync::watch::Receiver<bool>,
                     f: Box<
            dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
                + Send
                + Sync,
        >| {
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(period);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = tick.tick() => { if on.load(Ordering::SeqCst) { f().await } }
                        _ = rx.changed() => { if *rx.borrow() { return } }
                    }
                }
            })
        };
        let rx = self.stop.subscribe();
        let always = Arc::new(AtomicBool::new(true));
        // Projector (paused through its own hook, `Hooks::paused`).
        let p = self.projector.clone();
        self.tasks.push(every(
            Duration::from_millis(50),
            always.clone(),
            rx.clone(),
            Box::new(move || {
                let p = p.clone();
                Box::pin(async move {
                    let _ = p.run_once().await;
                })
            }),
        ));
        let hb = self.publisher.clone();
        self.tasks.push(every(
            Duration::from_millis(250),
            self.publishing.clone(),
            rx.clone(),
            Box::new(move || {
                let hb = hb.clone();
                Box::pin(async move {
                    let _ = hb.publish_once().await;
                })
            }),
        ));
        let w = self.worker.clone();
        self.tasks.push(every(
            Duration::from_millis(250),
            self.resources_worker_on.clone(),
            rx.clone(),
            Box::new(move || {
                let w = w.clone();
                Box::pin(async move {
                    let _ = w.run_once().await;
                })
            }),
        ));
        let rec = Arc::new(cs_ops::saga::Reconciler::new(self.exec.clone()));
        self.tasks.push(every(
            Duration::from_millis(500),
            self.reconciler_on.clone(),
            rx.clone(),
            Box::new(move || {
                let rec = rec.clone();
                Box::pin(async move {
                    let _ = rec.run_once().await;
                })
            }),
        ));
        let svc = self.worker.clone();
        let _ = svc;
        let s2 = self.svc.clone();
        self.tasks.push(every(
            Duration::from_millis(500),
            always.clone(),
            rx.clone(),
            Box::new(move || {
                let s2 = s2.clone();
                Box::pin(async move {
                    let _ = s2.expire_due(100).await;
                })
            }),
        ));
        for n in &self.nodes {
            let c = n.consumer.clone();
            self.tasks.push(every(
                Duration::from_millis(100),
                n.polling.clone(),
                rx.clone(),
                Box::new(move || {
                    let c = c.clone();
                    Box::pin(async move {
                        let _ = c.poll_once().await;
                    })
                }),
            ));
        }
    }

    pub async fn finish(mut self) {
        let _ = self.stop.send(true);
        for t in self.tasks.drain(..) {
            let _ = t.await;
        }
        for p in [&self.az, &self.rs, &self.id, &self.ops] {
            p.close().await;
        }
        for db in self.dbs.drain(..) {
            db.drop_now().await;
        }
        let found = scan_logs_from(self.log_start);
        assert!(
            found.is_empty(),
            "contract §19 log scan: secrets in the captured log:\n{}",
            found.join("\n")
        );
    }

    /// Poll `f` until true.
    pub async fn until<F, Fut>(&self, what: &str, max: Duration, f: F)
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let start = Instant::now();
        while !f().await {
            assert!(start.elapsed() < max, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub fn n(&self, i: usize) -> &ApiNode {
        &self.nodes[i]
    }

    pub async fn call(&self, r: Req) -> R {
        self.nodes[0].call(r).await
    }

    // ----------------------------------------------------------------- SQL fixtures

    pub fn db(&self, d: DomainId) -> &TestDb {
        let i = match d {
            DomainId::Authz => 0,
            DomainId::Resources => 1,
            DomainId::Identity => 2,
            _ => 3,
        };
        &self.dbs[i]
    }
    pub async fn exec(&self, d: DomainId, sql: &str) {
        self.db(d).exec(sql).await;
    }
    pub async fn i64(&self, d: DomainId, sql: &str) -> i64 {
        self.db(d).scalar_i64(sql).await
    }
    pub async fn rows(&self, d: DomainId, sql: &str) -> Vec<Vec<String>> {
        use sqlx::Row as _;
        let mut c = self.db(d).connect().await;
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .fetch_all(&mut c)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
        rows.iter()
            .map(|r| {
                (0..r.len())
                    .map(|i| {
                        r.try_get::<Option<String>, _>(i)
                            .ok()
                            .flatten()
                            .unwrap_or_default()
                    })
                    .collect()
            })
            .collect()
    }
    /// Every row of every table of a domain, as text (secret scan of stored records).
    pub async fn dump(&self, d: DomainId) -> String {
        let tables = self
            .rows(
                d.clone(),
                "SELECT table_name::text FROM information_schema.tables \
                 WHERE table_schema = 'public' AND table_type = 'BASE TABLE'",
            )
            .await;
        let mut out = String::new();
        for t in tables {
            let rows = self
                .rows(
                    d.clone(),
                    &format!("SELECT (t.*)::text FROM \"{}\" t", t[0]),
                )
                .await;
            for r in rows {
                out.push_str(&t[0]);
                out.push(' ');
                out.push_str(&r[0]);
                out.push('\n');
            }
        }
        out
    }

    // ----------------------------------------------------------------- identities

    pub async fn tenant(&self) -> TenantId {
        self.admin
            .create_tenant(&uniq("qa-m2-"))
            .await
            .unwrap()
            .tenant_id
    }

    async fn register_grant(&self, t: TenantId, grant: &str, login: &str) {
        let n = &self.nodes[0];
        let (start, c) = m1fx::Env::reg_start(n, json!({"grant": grant, "login": login}), PW).await;
        assert_eq!(start.status, 200, "register/start: {}", start.body);
        let f = m1fx::Env::reg_finish(
            n,
            &start,
            c,
            &t.as_uuid().to_string(),
            &login.to_lowercase(),
            PW,
            None,
        )
        .await;
        assert_eq!(f.status, 204, "register/finish: {}", f.body);
    }

    /// A tenant's first admin (setup link, the `cs admin` path); signs in.
    pub async fn first_admin(&self, t: TenantId) -> U {
        let login = format!("{}@qa.example", uniq("admin"));
        let u = self
            .admin
            .create_user(
                t,
                NewUser {
                    login: login.clone(),
                    kind: UserKind::Member,
                    display_name: Some("QA Admin".into()),
                },
            )
            .await
            .unwrap();
        let link = self.admin.issue_setup_link(t, u.user_id).await.unwrap();
        m1fx::secret("setup link", link.token.expose_secret());
        self.register_grant(t, link.token.expose_secret(), &login)
            .await;
        let mut x = U {
            tenant: t,
            id: u.user_id,
            login,
            at: String::new(),
            sid: String::new(),
        };
        self.login(&mut x).await;
        // The admin tuple is written by the resources worker from identity.setup_link.completed.
        let at = x.at.clone();
        self.until(
            "first admin can administer",
            Duration::from_secs(30),
            || async {
                self.call(Req::get("/api/v2/admin/policies").bearer(&at))
                    .await
                    .status
                    == 200
            },
        )
        .await;
        x
    }

    /// A member invited by `admin` through the admin API and registered from the emailed
    /// invitation; signs in.
    pub async fn member(&self, admin: &U, name: &str) -> U {
        let email = format!("{}@qa.example", uniq(name));
        let r = self
            .call(
                Req::post("/api/v2/admin/users")
                    .bearer(&admin.at)
                    .idem(&key())
                    .json(json!({"email": email, "display_name": name})),
            )
            .await;
        assert!(r.ok(), "invite: {}", r.text());
        let uid = r.s("id");
        let link = self
            .notifier
            .invitations_to(&email)
            .pop()
            .expect("invitation delivered to the notifier");
        self.register_grant(admin.tenant, &link, &email).await;
        let mut u = U {
            tenant: admin.tenant,
            id: UserId::from_uuid(Uuid::parse_str(&uid).unwrap()).unwrap(),
            login: email,
            at: String::new(),
            sid: String::new(),
        };
        self.login(&mut u).await;
        u
    }

    pub async fn login(&self, u: &mut U) {
        let (_, f) = m1fx::Env::login_raw(
            &self.nodes[0],
            &u.tenant.as_uuid().to_string(),
            &u.login,
            PW,
            None,
        )
        .await;
        assert_eq!(f.status, 200, "login: {}", f.body);
        u.at = f.body["access_token"].as_str().unwrap().to_owned();
        u.sid = f.body["session_id"].as_str().unwrap_or_default().to_owned();
    }

    /// The caller's personal space (created by the resources worker).
    pub async fn personal_space(&self, u: &U) -> String {
        let start = Instant::now();
        loop {
            let r = self.call(Req::get("/api/v2/spaces").bearer(&u.at)).await;
            if r.status == 200 {
                for it in r.items() {
                    if it["space_kind"] == "personal" {
                        return it["id"].as_str().unwrap().to_owned();
                    }
                }
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "no personal space: {}",
                r.text()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    // ----------------------------------------------------------------- resource helpers

    pub async fn create_on(&self, node: usize, u: &U, parent: &str, ty: &str, name: &str) -> R {
        self.nodes[node]
            .call(
                Req::post("/api/v2/resources")
                    .bearer(&u.at)
                    .idem(&key())
                    .json(json!({"type": ty, "parent": parent, "name": name})),
            )
            .await
    }
    pub async fn create(&self, u: &U, parent: &str, ty: &str, name: &str) -> R {
        self.create_on(0, u, parent, ty, name).await
    }
    pub async fn folder(&self, u: &U, parent: &str, name: &str) -> String {
        let r = self.create(u, parent, "devfixture.folder", name).await;
        assert_eq!(r.status, 201, "create folder: {}", r.text());
        r.id()
    }
    pub async fn item(&self, u: &U, parent: &str, name: &str) -> String {
        let r = self.create(u, parent, "devfixture.item", name).await;
        assert_eq!(r.status, 201, "create item: {}", r.text());
        r.id()
    }
    pub async fn shared_space(&self, u: &U, name: &str) -> String {
        let r = self
            .call(
                Req::post("/api/v2/spaces")
                    .bearer(&u.at)
                    .idem(&key())
                    .json(json!({"name": name})),
            )
            .await;
        assert_eq!(r.status, 201, "create space: {}", r.text());
        r.id()
    }
    pub async fn share_user(&self, owner: &U, res: &str, to: &U, role: &str) -> R {
        self.call(
            Req::post(&format!("/api/v2/resources/{res}/shares"))
                .bearer(&owner.at)
                .idem(&key())
                .json(json!({"subject": {"user": to.id.as_uuid().to_string()}, "role": role})),
        )
        .await
    }
    pub async fn get_on(&self, node: usize, u: &U, res: &str) -> R {
        self.nodes[node]
            .call(Req::get(&format!("/api/v2/resources/{res}")).bearer(&u.at))
            .await
    }
    pub async fn get(&self, u: &U, res: &str) -> R {
        self.get_on(0, u, res).await
    }
    pub async fn rename_on(&self, node: usize, u: &U, res: &str, name: &str) -> R {
        self.nodes[node]
            .call(
                Req::new("PATCH", &format!("/api/v2/resources/{res}"))
                    .bearer(&u.at)
                    .idem(&key())
                    .json(json!({"name": name})),
            )
            .await
    }
    pub async fn verb(&self, u: &U, res: &str, verb: &str, body: Value) -> R {
        self.call(
            Req::post(&format!("/api/v2/resources/{res}:{verb}"))
                .bearer(&u.at)
                .idem(&key())
                .json(body),
        )
        .await
    }
    pub async fn children(&self, u: &U, folder: &str, q: &str) -> R {
        self.call(Req::get(&format!("/api/v2/resources/{folder}/children?{q}")).bearer(&u.at))
            .await
    }
    /// Wait until `u` can view `res` (projection caught up).
    pub async fn await_view(&self, u: &U, res: &str) {
        self.until("view", Duration::from_secs(20), || async {
            self.get(u, res).await.status == 200
        })
        .await;
    }

    // ----------------------------------------------------------------- authz controls

    pub fn pause_projector(&self, on: bool) {
        self.projector.hooks().paused.store(on, Ordering::SeqCst);
    }
    pub fn projector_fail_before_commit(&self, on: bool) {
        self.projector
            .hooks()
            .fail_before_commit
            .store(on, Ordering::SeqCst);
    }
    pub fn projector_fail_rebuild(&self, on: bool) {
        self.projector
            .hooks()
            .fail_rebuild_before_final
            .store(on, Ordering::SeqCst);
    }
    pub fn publish(&self, on: bool) {
        self.publishing.store(on, Ordering::SeqCst);
    }
    pub async fn rebuild(&self, t: TenantId) -> bool {
        self.projector.rebuild_tenant(t).await.unwrap_or(false)
    }
    pub async fn reconcile_sagas(&self) {
        let rec = cs_ops::saga::Reconciler::new(self.exec.clone());
        let _ = rec.run_once().await;
    }
    pub async fn reload_node(&self, i: usize) {
        let _ = self.nodes[i].consumer.reload().await;
    }

    /// A `vector` snapshot handle of tenant `t` for `sub` (handles are issued by the server
    /// when a requirement exceeds the context limit; issued here directly, §6.3).
    pub async fn issue_vector_handle(&self, t: TenantId, sub: &str) -> String {
        let req = cs_authz::requirement::Requirement::default();
        let (_, h) = self.nodes[0]
            .api
            .handles
            .issue_vector(t, sub, AUD, &req, now_s(), 600)
            .await
            .unwrap();
        h
    }

    /// The listing-cursor HMAC keys (current, previous).
    pub fn cursor_key(&self) -> Vec<u8> {
        self.nodes[0].api.cursor_keys[0].key.to_vec()
    }

    /// A second heartbeat publisher (another worker node) with the same in-memory feed key.
    pub fn second_publisher(&self) -> cs_authz::heartbeat::Publisher {
        cs_authz::heartbeat::Publisher::new(
            self.az.clone(),
            self.feed.clone(),
            &format!("https://{DOMAIN}"),
        )
        .unwrap()
    }

    /// Every retained heartbeat, verified with the feed keys and decoded (hb_seq, JSON).
    pub async fn heartbeats(&self) -> Vec<(u64, Value)> {
        let resolver = cs_authz::signing::load_feed_resolver(&self.az)
            .await
            .unwrap();
        let mut c = self.db(DomainId::Authz).connect().await;
        let rows: Vec<(i64, Vec<u8>)> =
            sqlx::query_as("SELECT hb_seq, envelope FROM heartbeats ORDER BY hb_seq")
                .fetch_all(&mut c)
                .await
                .unwrap();
        rows.into_iter()
            .map(|(s, e)| {
                let hb = cs_authz::heartbeat::verify_heartbeat(&e, &resolver)
                    .unwrap_or_else(|r| panic!("heartbeat {s} does not verify: {r:?}"));
                (s as u64, serde_json::to_value(&hb).unwrap())
            })
            .collect()
    }

    // ----------------------------------------------------------------- DB-level operations

    pub async fn journal_heads(&self, t: TenantId) -> Vec<(i32, i64)> {
        self.rows(
            DomainId::Resources,
            &format!(
                "SELECT shard::text, (next_sequence)::text FROM journal_counters WHERE tenant_id = '{}' ORDER BY shard",
                t.as_uuid()
            ),
        )
        .await
        .iter()
        .map(|r| (r[0].parse().unwrap(), r[1].parse().unwrap()))
        .collect()
    }

    pub async fn split_shard(&self, t: TenantId, shard: i32) -> Result<(), String> {
        self.svc
            .split_shard(t, shard, &self.routing.signer, &self.routing.kid)
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:?}"))
    }
    pub async fn translate(
        &self,
        t: TenantId,
        positions: &[(i32, i64)],
        from_gen: i64,
    ) -> Result<Vec<String>, String> {
        self.svc
            .translate(t, positions, from_gen)
            .await
            .map(|v| v.iter().map(|p| format!("{p:?}")).collect())
            .map_err(|e| format!("{e:?}"))
    }
    pub async fn verify_contiguity(&self, t: TenantId) -> Result<(), String> {
        cs_resources::journal::JournalReader::verify_contiguity(self.svc.pool(), t)
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:?}"))
    }
    pub async fn start_rebucket(
        &self,
        t: TenantId,
        folder: &str,
        target: u32,
    ) -> Result<(), String> {
        self.svc
            .start_rebucket(t, rid(folder), target)
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:?}"))
    }
    pub async fn run_rebucket(&self, t: TenantId, folder: &str) -> Result<(), String> {
        self.svc
            .run_rebucket(t, rid(folder))
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:?}"))
    }
    pub async fn check_layout(&self, t: TenantId, folder: &str) -> Result<(), String> {
        self.svc
            .check_layout(t, rid(folder))
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:?}"))
    }
}

pub fn rid(s: &str) -> cs_common::id::ResourceId {
    cs_common::id::ResourceId::from_uuid(Uuid::parse_str(s).unwrap()).unwrap()
}

pub fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Gate(Arc<cs_authz::consumer::RevocationConsumer>);

impl cs_api::RevocationGate for Gate {
    fn ensure_fresh(&self) -> Result<(), cs_common::Error> {
        self.0.ensure_fresh()
    }
    fn heartbeat_observed(&self) -> bool {
        self.0.heartbeat_observed()
    }
}

#[derive(Debug, Clone)]
pub struct U {
    pub tenant: TenantId,
    pub id: UserId,
    pub login: String,
    pub at: String,
    pub sid: String,
}

impl U {
    pub fn uid(&self) -> String {
        self.id.as_uuid().to_string()
    }
    pub fn tid(&self) -> String {
        self.tenant.as_uuid().to_string()
    }
}

// ============================================================================ log scan

/// M2 secret shapes added to the M1 patterns: `ls1` link tokens (§8.3), `lc1` cursors are not
/// secrets, but their HMAC keys are (registered from the KMS-loaded keys).
pub fn m2_patterns() -> Vec<(&'static str, regex::Regex)> {
    vec![(
        "ls1 link token",
        regex::Regex::new(r"ls1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{22}").unwrap(),
    )]
}

/// Scan `log` for every registered secret (one pass: one alternation of the distinct
/// literals) and every secret shape (M1 shapes + `ls1`). Returns findings without the secrets.
pub fn scan_text(log: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut secrets = m1fx::secrets_snapshot();
    secrets.sort_by(|a, b| a.1.cmp(&b.1));
    secrets.dedup_by(|a, b| a.1 == b.1);
    if !secrets.is_empty() {
        let alt = secrets
            .iter()
            .map(|(_, v)| regex::escape(v))
            .collect::<Vec<_>>()
            .join("|");
        let re = regex::RegexBuilder::new(&alt)
            .size_limit(1 << 30)
            .dfa_size_limit(1 << 30)
            .build()
            .unwrap();
        for m in re.find_iter(log).take(20) {
            let kind = secrets
                .iter()
                .find(|(_, v)| v == m.as_str())
                .map(|(k, _)| k.clone())
                .unwrap_or_default();
            let start = log[..m.start()].rfind('\n').map(|i| i + 1).unwrap_or(0);
            let ctx = &log[start..m.start()];
            found.push(format!(
                "{kind} (len {}) appears in the log after: {:?}",
                m.as_str().len(),
                &ctx[ctx.len().saturating_sub(160)..]
            ));
        }
    }
    for (name, re) in m1fx::secret_patterns().into_iter().chain(m2_patterns()) {
        if let Some(m) = re.find(log) {
            let start = log[..m.start()].rfind('\n').map(|i| i + 1).unwrap_or(0);
            let ctx = &log[start..m.start()];
            found.push(format!(
                "{name}-shaped value in the log after: {:?}",
                &ctx[ctx.len().saturating_sub(160)..]
            ));
        }
    }
    found
}

/// Absolute log offsets at which live worlds started (the log before the minimum has been
/// scanned by every world that could have produced it, and is discarded to bound memory).
static LIVE: Mutex<Vec<usize>> = Mutex::new(Vec::new());

pub fn world_started() -> usize {
    let at = m1fx::log_abs_len();
    LIVE.lock().unwrap_or_else(|p| p.into_inner()).push(at);
    at
}

/// Scan the log written since `start` (this world's lifetime, including concurrent tests'
/// output), then discard what no live world still needs.
pub fn scan_logs_from(start: usize) -> Vec<String> {
    let log = m1fx::log_from(start);
    let found = scan_text(&log);
    if !found.is_empty() {
        let dir =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/qa-m2-logs");
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(
            dir.join(format!("leak-{}-{start}.jsonl", std::process::id())),
            &log,
        );
    }
    let mut live = LIVE.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(i) = live.iter().position(|x| *x == start) {
        live.remove(i);
    }
    let keep = live.iter().copied().min().unwrap_or_else(m1fx::log_abs_len);
    m1fx::log_discard_before(keep.min(start.max(keep)));
    found
}

// ============================================================================ measurements

/// Record a measurement line in `target/qa-m2-logs/measurements.txt` (gate evidence).
pub fn record(line: &str) {
    use std::io::Write as _;
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/qa-m2-logs");
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("measurements.txt"))
    {
        let _ = writeln!(f, "{line}");
    }
    eprintln!("MEASURE {line}");
}

pub fn pct(v: &mut [Duration], p: f64) -> Duration {
    if v.is_empty() {
        return Duration::ZERO;
    }
    v.sort();
    let i = ((v.len() as f64 - 1.0) * p).round() as usize;
    v[i.min(v.len() - 1)]
}

impl Drop for World {
    /// A world dropped without `finish` (panicking test) stops pinning the captured log.
    fn drop(&mut self) {
        let mut live = LIVE.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(i) = live.iter().position(|x| *x == self.log_start) {
            live.remove(i);
        }
    }
}

/// Every response (status, headers, body) of this process: scanned for invitation links (§19
/// suite 10, [R1]).
pub static BODIES: Mutex<Vec<String>> = Mutex::new(Vec::new());

pub fn all_responses() -> String {
    BODIES.lock().unwrap_or_else(|p| p.into_inner()).join("\n")
}

pub fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

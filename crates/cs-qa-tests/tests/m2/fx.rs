//! M2 adapter: the only module of the suite, besides the M1 one it reuses (`m1fx`), that names
//! product APIs. Tests talk HTTP to a node and look at the databases with SQL.
//!
//! A [`World`] is one deployment over four leased QA databases, put together as `cs serve` does it
//! (`crates/cs/src/{main,resources,control,revocation}.rs`):
//! * N API nodes, each with its own revocation consumer, decision cache, limits and executor. The
//!   executors have a crash hook ([`Crash`]), so a node can "die" at any point of a saga.
//! * One control side. By default ([`ControlSide::Split`]) its parts run as separate tasks that a
//!   test can stop one by one: updater, heartbeat, sagas, expiry. [`ControlSide::Real`] runs the
//!   product's `Control` instead, for takeovers.
//!
//! What differs from `cs serve`: the source databases are read with their owner's user (as with
//! `--dev`), users get their session by SQL and their token from the product's own signer (OPAQUE is
//! M1's subject and slow), and unfinished sagas are picked up every 250 ms instead of every second.
#![allow(dead_code)]

use crate::m1fx::{self, Req};
use crate::support::db::TestDb;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cs_api::ReadinessBarrier;
use cs_authz::consumer::{Consumer, Freshness};
use cs_authz::context::{Affected, Contexts};
use cs_authz::control::{Control, Timing, WhileActive};
use cs_authz::decision::{Currency, Decisions, LinkMember, Principal};
use cs_authz::feed::Sequencer;
use cs_authz::heartbeat::Publisher;
use cs_authz::keys::{self, AUTHZ_CACHE, Keyring, LISTING_CURSOR};
use cs_authz::listing::Listings;
use cs_authz::reconcile::ProjectionReconciler;
use cs_authz::shared::Shared;
use cs_authz::updater::{Provision, Provisioner, SourceDomain, Updater};
use cs_authz::write::Writes;
use cs_authz::writer::Writer;
use cs_common::config::{Policy, PolicyKey};
use cs_common::id::{OperationId, ResourceId, SessionId, TenantId, UserId, new_v7};
use cs_common::secret::Secret;
use cs_common::vector::{ConsistencyVector, DomainId};
use cs_db::migrate::{Migrator, common_migrations};
use cs_db::outbox::{NewEvent, Outbox, OutboxActivity};
use cs_db::{DomainPool, RetryPolicy};
use cs_identity::admin::{IdentityAdmin, NewUser, UserKind};
use cs_identity::auth::{AuthService, AuthzEpochs};
use cs_identity::jws::{AccessClaims, Confirmation};
use cs_identity::ratelimit::{Backend, Counted, Dimension, Key, RateLimiter, RateLimits};
use cs_identity::session::SessionPolicy;
use cs_kms::{Kms, LocalSoftwareKms};
use cs_ops::saga::{Reconciler, SagaDefinition, SagaExecutor};
use cs_resources::bulk_move::BulkMoveSaga;
use cs_resources::creation::CreationSaga;
use cs_resources::events::{LinkShareEvent, ResourceEvent, ShareEvent};
use cs_resources::folder::BucketingPolicy;
use cs_resources::provisioning::{self, ProvisioningSaga};
use cs_resources::rebucket::{self, RebucketSaga};
use cs_resources::{expiry, journal, reconcile};
use cs_resources_http::Services;
use cs_resources_http::services::Limits;
use futures::future::BoxFuture;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tower::ServiceExt as _;
use uuid::Uuid;

pub use cs_ops::saga::CrashPoint;

pub const DOMAIN: &str = m1fx::DOMAIN;
pub const MEMBER: UserKind = UserKind::Member;
pub const GUEST: UserKind = UserKind::Guest;
pub const CONTEXT: &str = "cs-consistency-token";
/// S of the worlds that measure times: the default (§11).
pub const S: Duration = Duration::from_millis(2_000);
/// S of the others, so that a slow host does not make a node stale.
const LENIENT_S_MS: i64 = 30_000;

pub fn uniq(prefix: &str) -> String {
    m1fx::uniq(prefix)
}

/// A new UUIDv7, for keys and for IDs of resources that do not exist.
pub fn new_id() -> String {
    new_v7().unwrap().to_string()
}

pub fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

// ============================================================================ HTTP

/// An answer.
#[derive(Debug, Clone)]
pub struct R {
    pub status: u16,
    pub headers: HeaderMap,
    pub raw: Vec<u8>,
    pub body: Value,
}

impl R {
    pub fn is_ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
    pub fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or("")
    }
    /// The code of the first entry of `errors[]`, or `""`.
    pub fn detail(&self) -> &str {
        self.body["errors"][0]["code"].as_str().unwrap_or("")
    }
    pub fn s(&self, member: &str) -> String {
        self.body[member].as_str().unwrap_or_default().to_owned()
    }
    pub fn id(&self) -> String {
        self.s("id")
    }
    pub fn version(&self) -> i64 {
        self.body["version"].as_i64().expect("a version")
    }
    pub fn items(&self) -> Vec<Value> {
        self.body["items"].as_array().cloned().unwrap_or_default()
    }
    pub fn context(&self) -> Option<String> {
        let value = self.headers.get(CONTEXT)?;
        value.to_str().ok().map(str::to_owned)
    }
    pub fn text(&self) -> String {
        format!("{} {}", self.status, String::from_utf8_lossy(&self.raw))
    }
    /// The bytes of the body without what differs in every answer by design.
    pub fn normalized(&self) -> String {
        let text = String::from_utf8_lossy(&self.raw).into_owned();
        let per_request = r#""(request_id|instance|trace_id)"\s*:\s*"[^"]*""#;
        let per_request = regex::Regex::new(per_request).unwrap();
        per_request.replace_all(&text, r#""$1":"""#).into_owned()
    }
    #[track_caller]
    pub fn expect(self, status: u16) -> Self {
        assert_eq!(self.status, status, "{}", self.text());
        self
    }
    /// A problem with this code, and with this entry in `errors[]` (`""`: with none).
    #[track_caller]
    pub fn refused(&self, status: u16, code: &str, detail: &str) -> &Self {
        let got = (self.status, self.code(), self.detail());
        assert_eq!(got, (status, code, detail), "{}", self.text());
        self
    }
    #[track_caller]
    pub fn not_found(&self) -> &Self {
        self.refused(404, "not_found", "")
    }
}

/// M2 secrets of a body: link tokens, passwords, consistency tokens (contract §13, log scan).
fn register_m2(body: &Value) {
    for member in ["token", "password", "access_token", "consistency_token"] {
        if let Some(value) = body[member].as_str() {
            m1fx::secret(&format!("M2 {member}"), value);
        }
    }
}

struct RevocationCurrent(Arc<Consumer>);

#[async_trait::async_trait]
impl ReadinessBarrier for RevocationCurrent {
    fn name(&self) -> String {
        "revocation_current".to_owned()
    }
    async fn check(&self) -> Result<(), String> {
        match self.0.stale() {
            Some(reason) => Err(reason.as_str().to_owned()),
            None => Ok(()),
        }
    }
}

struct TokenEpochs {
    decisions: Decisions,
    consumer: Arc<Consumer>,
}

#[async_trait::async_trait]
impl AuthzEpochs for TokenEpochs {
    async fn at_issuance(&self, tenant: TenantId) -> (i64, i64) {
        let epochs = self.decisions.epochs(tenant).await;
        epochs.map_or((1, 1), |epochs| (epochs.global, epochs.tenant))
    }
    fn current(&self, tenant: TenantId) -> Option<(i64, i64)> {
        let revision = self.consumer.revision(tenant)?;
        Some((revision.global_epoch, revision.tenant_epoch))
    }
}

/// One `api` process.
pub struct Node {
    router: axum::Router,
    consumer: Arc<Consumer>,
    auth: Arc<AuthService>,
    decisions: Decisions,
    polling: Mutex<Option<JoinHandle<()>>>,
}

impl m1fx::Caller for Node {
    async fn call(&self, request: Req) -> m1fx::Resp {
        let answer = Node::call(self, request).await;
        m1fx::Resp {
            status: answer.status,
            headers: answer.headers,
            body: answer.body,
        }
    }
}

impl Node {
    pub async fn call(&self, request: Req) -> R {
        m1fx::register_req(&request);
        for (name, value) in request.header_list() {
            if name.eq_ignore_ascii_case(CONTEXT) {
                m1fx::secret("consistency token", value);
            }
        }
        let body = request.body_bytes().map(<[u8]>::to_vec);
        if let Some(body) = body.as_deref().and_then(|b| serde_json::from_slice(b).ok()) {
            register_m2(&body);
        }
        let mut http = Request::builder()
            .method(request.method())
            .uri(request.path());
        for (name, value) in request.header_list() {
            http = http.header(name.as_str(), value.as_str());
        }
        let mut http = http
            .body(body.map_or_else(Body::empty, Body::from))
            .unwrap();
        let source = request.source_ip();
        let source = source.unwrap_or_else(|| "198.51.100.7".parse().unwrap());
        http.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(source, 40_000)));
        let answer = self.router.clone().oneshot(http).await.unwrap();
        let (status, headers) = (answer.status().as_u16(), answer.headers().clone());
        let raw = answer.into_body().collect().await.unwrap().to_bytes();
        let body = match raw.is_empty() {
            true => Value::Null,
            false => serde_json::from_slice(&raw)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&raw).into())),
        };
        // The members of a problem are no secrets.
        if (200..300).contains(&status) {
            register_m2(&body);
        }
        R {
            status,
            headers,
            raw: raw.to_vec(),
            body,
        }
    }

    /// Why the node is stale, as `/readyz` says it.
    pub fn stale(&self) -> Option<&'static str> {
        self.consumer.stale().map(|reason| reason.as_str())
    }

    /// The last revocation record of `tenant` that this node applied. `None` while it is stale.
    pub fn applied(&self, tenant: TenantId) -> Option<i64> {
        self.consumer.revision(tenant).map(|r| r.sequence)
    }

    pub async fn ready(&self) -> R {
        self.call(Req::get("/readyz")).await
    }

    /// One decision without HTTP, and how long it took. `Err`: the code of the refusal.
    async fn decide(
        &self,
        tenant: TenantId,
        who: Principal,
        id: &str,
    ) -> (Result<bool, String>, Duration) {
        let nothing = ConsistencyVector::new();
        let began = Instant::now();
        let decided = self.decisions.check(tenant, who, rid(id), "view", &nothing);
        let decided = decided.await;
        let took = began.elapsed();
        let decided = decided.map(|decision| decision.allowed && !decision.trashed);
        (decided.map_err(|error| error.code().to_string()), took)
    }

    /// Whether `user` may view the resource.
    pub async fn may_view(&self, user: &U, id: &str) -> (Result<bool, String>, Duration) {
        let who = Principal::User {
            id: user.id.into_uuid(),
            session: Some(user.session),
        };
        self.decide(user.tenant, who, id).await
    }

    /// Whether the link that `opener` has opened gives the right to view the resource. Unlike a
    /// request, this does not look at the session in the identity domain.
    pub async fn link_may_view(&self, link: &str, opener: &U, id: &str) -> Result<bool, String> {
        let who = Principal::Link {
            share: link.parse().unwrap(),
            member: Some(LinkMember {
                user: opener.id.into_uuid(),
                session: opener.session,
            }),
        };
        self.decide(opener.tenant, who, id).await.0
    }

    /// Whether `/readyz` fails for `revocation_current`.
    pub async fn unready_for_revocations(&self) -> bool {
        let answer = self.ready().await;
        answer.status == 503 && answer.text().contains("revocation_current")
    }

    /// The node no longer reads the feed.
    pub async fn stop_polling(&self) {
        let task = lock(&self.polling).take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }

    pub fn start_polling(&self) {
        let consumer = self.consumer.clone();
        *lock(&self.polling) = Some(tokio::spawn(async move { consumer.run().await }));
    }
}

// ============================================================================ crashes

type Hook = Box<dyn Fn(&CrashPoint) -> bool + Send + Sync>;

/// The crash hook of the executors that a test may let die.
#[derive(Default, Clone)]
pub struct Crash {
    hook: Arc<Mutex<Option<Hook>>>,
}

impl Crash {
    pub fn at(&self, hook: impl Fn(&CrashPoint) -> bool + Send + Sync + 'static) {
        *lock(&self.hook) = Some(Box::new(hook));
    }

    pub fn clear(&self) {
        *lock(&self.hook) = None;
    }

    /// Die at `point` (its `Debug` text), the `nth` time (from 0) it is reached. The flag tells
    /// whether that happened.
    pub fn once(&self, point: &str, nth: usize) -> Arc<AtomicBool> {
        let fired = Arc::new(AtomicBool::new(false));
        let (flag, point) = (fired.clone(), point.to_owned());
        let seen = AtomicU64::new(0);
        self.at(move |here| {
            if format!("{here:?}") != point {
                return false;
            }
            let now = seen.fetch_add(1, Ordering::SeqCst) == nth as u64;
            if now {
                flag.store(true, Ordering::SeqCst);
            }
            now
        });
        fired
    }

    /// Records the points that are reached, in order. Nothing dies.
    pub fn trace(&self) -> Arc<Mutex<Vec<String>>> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let list = seen.clone();
        self.at(move |here| {
            lock(&list).push(format!("{here:?}"));
            false
        });
        seen
    }
}

// ============================================================================ control side

/// Switches one part of the control side on and off.
#[derive(Clone)]
pub struct Switch {
    on: Arc<AtomicBool>,
    turn: Arc<tokio::sync::Mutex<()>>,
}

impl Switch {
    fn new() -> Self {
        Self {
            on: Arc::new(AtomicBool::new(true)),
            turn: Arc::default(),
        }
    }

    /// When this returns, the part does nothing until [`Self::start`].
    pub async fn stop(&self) {
        self.on.store(false, Ordering::SeqCst);
        drop(self.turn.lock().await);
    }

    pub fn start(&self) {
        self.on.store(true, Ordering::SeqCst);
    }

    /// The right to do one round of work. Waits while the part is stopped.
    async fn round(&self) -> tokio::sync::MutexGuard<'_, ()> {
        loop {
            let turn = self.turn.lock().await;
            if self.on.load(Ordering::SeqCst) {
                return turn;
            }
            drop(turn);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlSide {
    Split,
    /// This many processes of the real control role.
    Real(usize),
}

struct Sagas {
    executor: Arc<SagaExecutor>,
    bucketing: BucketingPolicy,
    cap: i64,
}

impl Provisioner for Sagas {
    fn request(&self, work: Provision) -> BoxFuture<'_, Result<(), cs_common::error::Error>> {
        Box::pin(async move {
            let executor = &self.executor;
            match work {
                Provision::TenantResource(tenant) => {
                    provisioning::request_tenant_resource(executor, tenant).await
                }
                Provision::FirstAdmin(tenant, user) => {
                    provisioning::request_first_admin(executor, tenant, user).await
                }
                Provision::PersonalSpace(tenant, user) => {
                    provisioning::request_personal_space(executor, tenant, user).await
                }
                Provision::MoreBuckets(tenant, folder) => {
                    rebucket::request(executor, tenant, folder, &self.bucketing, self.cap).await
                }
            }
            .map_err(cs_common::error::Error::from)
        })
    }
}

// ============================================================================ world

#[derive(Debug, Clone)]
pub struct Opts {
    /// The Valkey of each API node.
    pub nodes: Vec<m1fx::Valkey>,
    /// Where `Valkey::Real` is, instead of the one of the development host.
    pub valkey: Option<String>,
    pub control: ControlSide,
    /// S. Everything that is derived from it follows.
    pub staleness_ms: i64,
    /// Further policy values.
    pub policy: Vec<(PolicyKey, i64)>,
    /// Folder thresholds below the policy's range: entries, and inserts per 10 s.
    pub bucketing: Option<(i64, i64)>,
}

impl Default for Opts {
    /// One node and generous times: for everything that measures none.
    fn default() -> Self {
        Self {
            nodes: vec![m1fx::Valkey::None],
            valkey: None,
            control: ControlSide::Split,
            staleness_ms: LENIENT_S_MS,
            policy: vec![
                (PolicyKey::ProjectionWaitBudgetMs, 10_000),
                (PolicyKey::WriteDeadlineMs, 15_000),
                (PolicyKey::ProjectionLagBoundMs, 29_000),
            ],
            bucketing: None,
        }
    }
}

impl Opts {
    pub fn nodes(n: usize) -> Self {
        Self {
            nodes: vec![m1fx::Valkey::None; n],
            ..Self::default()
        }
    }

    /// The times of a deployment with the default policy: S = 2 s and what follows from it.
    pub fn timed(n: usize) -> Self {
        Self {
            staleness_ms: 2_000,
            policy: Vec::new(),
            ..Self::nodes(n)
        }
    }

    pub fn with(mut self, key: PolicyKey, value: i64) -> Self {
        self.policy.push((key, value));
        self
    }
}

const DOMAINS: [DomainId; 4] = [
    DomainId::Identity,
    DomainId::Resources,
    DomainId::Authz,
    DomainId::Operations,
];

struct Pools {
    identity: DomainPool,
    resources: DomainPool,
    authz: DomainPool,
    operations: DomainPool,
}

impl Pools {
    fn all(&self) -> BTreeMap<DomainId, DomainPool> {
        let Self {
            identity,
            resources,
            authz,
            operations,
        } = self;
        BTreeMap::from([
            (DomainId::Identity, identity.clone()),
            (DomainId::Resources, resources.clone()),
            (DomainId::Authz, authz.clone()),
            (DomainId::Operations, operations.clone()),
        ])
    }

    fn source(&self, domain: DomainId, cluster_id: Uuid) -> SourceDomain {
        let pool = match domain {
            DomainId::Identity => &self.identity,
            _ => &self.resources,
        };
        SourceDomain {
            pool: pool.clone(),
            cluster_id,
            domain,
        }
    }
}

pub struct World {
    dbs: Vec<TestDb>,
    pools: Pools,
    kms: Arc<dyn Kms>,
    key_dir: tempfile::TempDir,
    pub policy: Policy,
    bucketing: BucketingPolicy,
    pub cluster: Uuid,
    pub admin: IdentityAdmin,
    pub nodes: Vec<Node>,
    pub crash: Crash,
    /// Dies at the points of [`Self::crash`], for sagas that no API node starts.
    mortal: Arc<SagaExecutor>,
    /// Of the control side. Never dies.
    executor: Arc<SagaExecutor>,
    writer: Option<Writer>,
    pub updater: Switch,
    pub heartbeat: Switch,
    pub sagas: Switch,
    pub expiry: Switch,
    /// Held by an updater cycle, and by the projection reconciler.
    gate: Arc<tokio::sync::Mutex<()>>,
    /// Why parts of the control side ended.
    pub ended: Arc<Mutex<Vec<String>>>,
    tasks: Vec<JoinHandle<()>>,
    /// The processes of [`ControlSide::Real`] and their node IDs.
    controls: Vec<(Uuid, JoinHandle<()>)>,
    log_start: usize,
}

fn pool_for(domain: DomainId, url: &str) -> DomainPool {
    let config = cs_common::config::DomainConfig {
        url: Secret::new(url.to_owned()),
        pool: cs_common::config::PoolConfig {
            max_connections: 16,
            idle_timeout_ms: 5_000,
            ..cs_common::config::PoolConfig::default()
        },
    };
    DomainPool::connect_lazy(domain, &config, RetryPolicy::default()).unwrap()
}

async fn database(admin_url: &str, domain: DomainId) -> (TestDb, DomainPool) {
    let db = TestDb::create(admin_url, &format!("m2_{domain}")).await;
    let pool = pool_for(domain.clone(), &db.url);
    let own = match domain {
        DomainId::Identity => cs_identity::migrations(),
        DomainId::Resources => cs_resources::migrations(),
        DomainId::Authz => cs_authz::migrations(),
        _ => cs_ops::migrations(),
    };
    let set = common_migrations().unwrap().merge(own.unwrap()).unwrap();
    let _one_at_a_time = crate::support::db::ddl_guard().await;
    let mut attempt = 0;
    while let Err(error) = Migrator::run(&pool, &set).await {
        attempt += 1;
        assert!(attempt < 5, "{domain} migrations: {error}");
        tokio::time::sleep(Duration::from_millis(500 * attempt)).await;
    }
    (db, pool)
}

/// What the parts of a deployment share while it is put together.
struct Builder<'a> {
    pools: &'a Pools,
    kms: Arc<dyn Kms>,
    policy: &'a Policy,
    bucketing: BucketingPolicy,
    cluster: Uuid,
    crash: &'a Crash,
}

impl Builder<'_> {
    fn millis(&self, key: PolicyKey) -> Duration {
        Duration::from_millis(self.policy.get(key).unsigned_abs())
    }

    fn seconds(&self, key: PolicyKey) -> Duration {
        Duration::from_secs(self.policy.get(key).unsigned_abs())
    }

    fn source(&self, domain: DomainId) -> SourceDomain {
        self.pools.source(domain, self.cluster)
    }

    fn writes(&self, decisions: Decisions) -> Arc<Writes> {
        Arc::new(Writes::new(
            decisions,
            self.source(DomainId::Identity),
            self.source(DomainId::Resources),
            self.millis(PolicyKey::WriteDeadlineMs),
        ))
    }

    fn executor(&self, mortal: bool) -> Arc<SagaExecutor> {
        let wait = self.millis(PolicyKey::ProjectionWaitBudgetMs);
        let decisions = Decisions::new(self.pools.authz.clone(), Currency::WriteHeads, wait);
        let authorizer = self.writes(decisions);
        let bucketing = self.bucketing;
        let definitions: [Arc<dyn SagaDefinition>; 6] = [
            Arc::new(CreationSaga {
                bucketing,
                authorizer: authorizer.clone(),
            }),
            Arc::new(BulkMoveSaga {
                bucketing,
                authorizer,
            }),
            Arc::new(ProvisioningSaga::tenant_bootstrap(bucketing)),
            Arc::new(ProvisioningSaga::first_admin(bucketing)),
            Arc::new(ProvisioningSaga::personal_space(bucketing)),
            Arc::new(RebucketSaga),
        ];
        let operations = self.pools.operations.clone();
        let mut executor =
            SagaExecutor::new(operations, self.pools.all()).with_max_forward_attempts(600);
        for definition in definitions {
            executor.register(definition).unwrap();
        }
        if mortal {
            let hook = self.crash.hook.clone();
            executor = executor.with_crash_hook(Arc::new(move |point: &CrashPoint| {
                lock(&hook).as_ref().is_some_and(|hook| hook(point))
            }));
        }
        Arc::new(executor)
    }

    fn node(&self, valkey: Option<String>, node_count: i64) -> Node {
        let (authz, identity) = (&self.pools.authz, &self.pools.identity);
        let sources = vec![
            self.source(DomainId::Identity),
            self.source(DomainId::Resources),
        ];
        let consumer = Arc::new(Consumer::new(
            self.cluster,
            new_v7().unwrap(),
            "api",
            Freshness::from_policy(self.policy),
            authz.clone(),
            sources,
            self.kms.clone(),
        ));
        let keyring = |name| Keyring::new(authz.clone(), self.kms.clone(), name);
        let shared = Shared::new(valkey.as_deref(), keyring(AUTHZ_CACHE)).unwrap();
        let wait = self.millis(PolicyKey::ProjectionWaitBudgetMs);
        let decisions = Decisions::new(authz.clone(), Currency::Consumer(consumer.clone()), wait);
        let decisions = decisions.with_shared(Arc::new(shared));
        let sessions = SessionPolicy::from_policy(self.policy);
        let auth = AuthService::new(identity.clone(), self.kms.clone(), DOMAIN, sessions)
            .with_rate_limiter(RateLimiter::local_only(m1fx::generous()))
            .with_epochs(Arc::new(TokenEpochs {
                decisions: decisions.clone(),
                consumer: consumer.clone(),
            }));
        let auth = Arc::new(auth);
        let size = |key| usize::try_from(self.policy.get(key)).unwrap();
        let services = Services {
            auth: auth.clone(),
            admin: IdentityAdmin::with_policy(identity.clone(), self.policy).unwrap(),
            decisions: decisions.clone(),
            writes: self.writes(decisions.clone()),
            contexts: Contexts::new(
                authz.clone(),
                self.kms.clone(),
                DOMAIN,
                self.seconds(PolicyKey::ConsistencyContextLifetimeSecs),
                size(PolicyKey::ConsistencyContextInlineLimitBytes),
            ),
            listings: Listings::new(
                decisions.clone(),
                self.pools.resources.clone(),
                Arc::new(keyring(LISTING_CURSOR)),
                size(PolicyKey::ListingScanBudget),
                self.seconds(PolicyKey::ListingCursorLifetimeSecs),
            ),
            executor: self.executor(true),
            resources: self.source(DomainId::Resources),
            bucketing: self.bucketing,
            limits: Limits::new(self.policy, node_count, valkey.as_deref()).unwrap(),
            idempotency_retention_hours: self.policy.get(PolicyKey::IdempotencyRetentionHours),
            deployment_domain: DOMAIN.to_owned(),
            link_token_lifetime_secs: self.policy.get(PolicyKey::LinkAccessTokenLifetimeSecs),
            saga_wait: Duration::from_secs(5),
        };
        let barrier: Arc<dyn ReadinessBarrier> = Arc::new(RevocationCurrent(consumer.clone()));
        let state = cs_api::ApiState::new(DOMAIN, vec![barrier], Duration::from_secs(2));
        let routes = cs_api::public_routes()
            .merge(cs_resources_http::routes(Arc::new(services)))
            .merge(cs_identity::http::routes(auth.clone()));
        let node = Node {
            router: cs_api::with_middleware(routes, state, 1 << 20),
            consumer,
            auth,
            decisions,
            polling: Mutex::new(None),
        };
        node.start_polling();
        node
    }

    fn provisioner(&self, executor: &Arc<SagaExecutor>) -> Arc<dyn Provisioner> {
        Arc::new(Sagas {
            executor: executor.clone(),
            bucketing: self.bucketing,
            cap: self.policy.get(PolicyKey::BucketCountCap),
        })
    }

    fn control(&self, executor: &Arc<SagaExecutor>) -> (Uuid, JoinHandle<()>) {
        let node_id = new_v7().unwrap();
        let executor_of_sagas = executor.clone();
        let while_active: WhileActive = Arc::new(move || {
            let reconciler = Reconciler::new(executor_of_sagas.clone());
            Box::pin(reconciler.run(Duration::from_millis(250), std::future::pending()))
        });
        let sources = [
            self.source(DomainId::Identity),
            self.source(DomainId::Resources),
        ];
        let control = Control {
            cluster_id: self.cluster,
            node_id,
            timing: Timing::from_policy(self.policy),
            authz: self.pools.authz.clone(),
            sources: sources.to_vec(),
            reconciled: sources,
            kms: self.kms.clone(),
            provisioner: self.provisioner(executor),
            while_active,
            allow_broad_source_user: true,
        };
        let running = tokio::spawn(async move { control.run(std::future::pending()).await });
        (node_id, running)
    }
}

impl World {
    /// `None`: there is no database, and the run does not demand one.
    pub async fn new(opts: Opts) -> Option<World> {
        m1fx::init_logs();
        let admin_url = crate::support::db::admin_url().await?;
        let log_start = world_started();
        let mut policy = Policy::default()
            .with_value(PolicyKey::RevocationStalenessMs, opts.staleness_ms)
            .unwrap();
        // Limits are tested with the values that a test sets.
        for (key, value) in [
            (PolicyKey::RateLimitWritesPerCallerPerMin, 6_000),
            (PolicyKey::RateLimitWritesPerTenantPerMin, 60_000),
            (PolicyKey::RateLimitListingsPerCallerPerMin, 12_000),
            (PolicyKey::RateLimitListingsPerTenantPerMin, 120_000),
            (PolicyKey::RateLimitLinkOpenPerSourcePerMin, 1_000),
        ]
        .iter()
        .chain(&opts.policy)
        {
            policy = policy.with_value(*key, *value).unwrap();
        }
        // The suite proves nothing about a deployment that `check-config` refuses.
        assert_eq!(policy.timing_constraint_violations(), Vec::<String>::new());

        let mut dbs = Vec::new();
        let mut pools = Vec::new();
        for domain in DOMAINS {
            let (db, pool) = database(&admin_url, domain).await;
            dbs.push(db);
            pools.push(pool);
        }
        let pools = Pools {
            identity: pools[0].clone(),
            resources: pools[1].clone(),
            authz: pools[2].clone(),
            operations: pools[3].clone(),
        };
        let key_dir = tempfile::tempdir().unwrap();
        let root = key_dir.path().join("root.key");
        let kms: Arc<dyn Kms> = Arc::new(LocalSoftwareKms::init(&root, None).unwrap());
        let root = std::fs::read(&root).unwrap();
        m1fx::secret("KMS root key", String::from_utf8_lossy(&root).trim());
        m1fx::secret("KMS root key (hex)", &hex::encode(&root));

        let crash = Crash::default();
        let bucketing = match opts.bucketing {
            Some((entries, inserts)) => BucketingPolicy::for_tests(1, entries, inserts, 10),
            None => BucketingPolicy::from_policy(&policy),
        };
        let cluster = new_v7().unwrap();
        let builder = Builder {
            pools: &pools,
            kms: kms.clone(),
            policy: &policy,
            bucketing,
            cluster,
            crash: &crash,
        };
        let executor = builder.executor(false);
        let mortal = builder.executor(true);
        let mut controls = Vec::new();
        let mut writer = None;
        match opts.control {
            ControlSide::Real(processes) => {
                controls.extend((0..processes).map(|_| builder.control(&executor)));
            }
            ControlSide::Split => {
                let claimed = Writer::claim(&pools.authz, cluster, new_v7().unwrap(), None).await;
                let claimed = claimed.unwrap().expect("the first writer");
                let month = builder.seconds(PolicyKey::ListingCursorKeyRotationDays) * 86_400;
                for name in keys::ALL {
                    let made =
                        keys::maintain(claimed, &pools.authz, kms.as_ref(), name, month).await;
                    made.unwrap();
                }
                writer = Some(claimed);
            }
        }
        let node_count = i64::try_from(opts.nodes.len()).unwrap();
        let real = opts.valkey.clone().unwrap_or_else(m1fx::valkey_url);
        let nodes = opts.nodes.iter().map(|valkey| {
            let url = match valkey {
                m1fx::Valkey::None => None,
                m1fx::Valkey::Real => Some(real.clone()),
                m1fx::Valkey::Down => Some(m1fx::VALKEY_DOWN.to_owned()),
            };
            builder.node(url, node_count)
        });
        let nodes = nodes.collect();
        let provisioner = builder.provisioner(&executor);
        let admin = IdentityAdmin::with_policy(pools.identity.clone(), &policy).unwrap();
        let mut world = World {
            dbs,
            pools,
            kms,
            key_dir,
            policy,
            bucketing,
            cluster,
            admin,
            nodes,
            crash,
            mortal,
            executor,
            writer,
            updater: Switch::new(),
            heartbeat: Switch::new(),
            sagas: Switch::new(),
            expiry: Switch::new(),
            gate: Arc::default(),
            ended: Arc::default(),
            tasks: Vec::new(),
            controls,
            log_start,
        };
        if let Some(writer) = world.writer {
            world.start_parts(writer, provisioner).await;
        }
        world.register_hmac_keys().await;
        for node in &world.nodes {
            let current = || async { node.stale().is_none() };
            world.until("node current", 60, current).await;
        }
        Some(world)
    }

    async fn start_parts(&mut self, writer: Writer, provisioner: Arc<dyn Provisioner>) {
        let timing = Timing::from_policy(&self.policy);
        let sequencer = Sequencer::new(writer, self.kms.clone()).await.unwrap();
        let authz = self.pools.authz.clone();
        let sources = vec![
            self.pools.source(DomainId::Identity, self.cluster),
            self.pools.source(DomainId::Resources, self.cluster),
        ];
        let mut updater = Updater::new(
            writer,
            authz.clone(),
            sources,
            sequencer,
            provisioner,
            timing.poll_interval,
        );
        self.gate = updater.gate();
        let ticks = Arc::new(AtomicU64::new(0));
        let (part, ended, counter) = (self.updater.clone(), self.ended.clone(), ticks.clone());
        self.tasks.push(tokio::spawn(async move {
            loop {
                let round = part.round().await;
                let cycle = updater.cycle(timing.poll_interval).await;
                drop(round);
                match cycle {
                    Ok(cycle) => {
                        if cycle.polled {
                            counter.fetch_add(1, Ordering::Relaxed);
                        }
                        if !cycle.more {
                            tokio::time::sleep(timing.poll_interval).await;
                        }
                    }
                    Err(error) => {
                        lock(&ended).push(format!("updater: {error}"));
                        return;
                    }
                }
            }
        }));

        let mut publisher = Publisher::new(writer, self.kms.clone()).await.unwrap();
        let (part, ended) = (self.heartbeat.clone(), self.ended.clone());
        self.tasks.push(tokio::spawn(async move {
            let mut every = tokio::time::interval(timing.heartbeat_interval);
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                every.tick().await;
                let _round = part.round().await;
                let tick = ticks.load(Ordering::Relaxed);
                match publisher.publish(&authz, tick).await {
                    Ok(_) => {}
                    Err(error @ cs_authz::error::AuthzError::Writer(_)) => {
                        lock(&ended).push(format!("heartbeat: {error}"));
                        return;
                    }
                    Err(error) => tracing::warn!(%error, "QA: heartbeat"),
                }
            }
        }));

        let driver = Reconciler::new(self.executor.clone());
        let part = self.sagas.clone();
        self.tasks.push(tokio::spawn(async move {
            loop {
                let round = part.round().await;
                if let Err(error) = driver.run_once().await {
                    tracing::warn!(%error, "QA: saga driver");
                }
                drop(round);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }));

        let (part, resources) = (self.expiry.clone(), self.pools.resources.clone());
        let bucketing = self.bucketing;
        let period = self.policy.get(PolicyKey::ShareExpiryReconcilerPeriodMs);
        let period = Duration::from_millis(period.unsigned_abs());
        self.tasks.push(tokio::spawn(async move {
            loop {
                let round = part.round().await;
                if let Err(error) = expiry::end_due(&resources, bucketing).await {
                    tracing::warn!(%error, "QA: expiry");
                }
                drop(round);
                tokio::time::sleep(period).await;
            }
        }));
    }

    /// The plain HMAC keys must never be logged (contract §13).
    async fn register_hmac_keys(&self) {
        for name in keys::ALL {
            let made = || async move {
                let sql = format!("SELECT count(*) FROM hmac_keys WHERE key_name = '{name}'");
                self.count(DomainId::Authz, &sql).await > 0
            };
            self.until("HMAC keys", 60, made).await;
            let keyring = Keyring::new(self.pools.authz.clone(), self.kms.clone(), name);
            let (_, key) = keyring.signing().await.unwrap();
            m1fx::secret(&format!("{name} key (hex)"), &hex::encode(key.as_slice()));
            let base64 = URL_SAFE_NO_PAD.encode(key.as_slice());
            m1fx::secret(&format!("{name} key (base64)"), &base64);
        }
    }

    /// Stop everything, give the databases back, and look for secrets in the log.
    pub async fn finish(mut self) {
        let mut tasks = std::mem::take(&mut self.tasks);
        tasks.extend(self.controls.drain(..).map(|(_, task)| task));
        for node in &self.nodes {
            tasks.extend(lock(&node.polling).take());
        }
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let ended = task.await;
            // A part that panicked is a finding, not a detail.
            if let Err(error) = ended {
                assert!(error.is_cancelled(), "a background task failed: {error}");
            }
        }
        for pool in self.pools.all().values() {
            pool.close().await;
        }
        TestDb::drop_all(std::mem::take(&mut self.dbs)).await;
        let found = scan_logs_from(self.log_start);
        assert!(
            found.is_empty(),
            "secrets in the log:\n{}",
            found.join("\n")
        );
    }

    /// Start the `cs` binary as one more API node of this deployment, with `policy` lines and more
    /// variables in its environment.
    pub async fn join_binary(
        &self,
        policy: &str,
        env: &[(&str, String)],
    ) -> crate::support::server::Server {
        let port = crate::support::server::free_port();
        let ours = |name: &str| DOMAINS.iter().position(|one| one.to_string() == name);
        let url = |name: &str| ours(name).map_or(String::new(), |at| self.dbs[at].url.clone());
        let config =
            crate::support::contract::config_toml(port, &["api"], &url, self.key_dir.path());
        // Without the domains that M2 does not have.
        let sections = config.split("\n\n").filter(|section| {
            let domain = section.strip_prefix("[domains.");
            let name = domain.and_then(|rest| rest.split([']', '.']).next());
            name.is_none_or(|name| ours(name).is_some())
        });
        let config = sections.collect::<Vec<_>>().join("\n\n");
        let cluster = config.split("[cluster]\nid = \"").nth(1).unwrap();
        let cluster = cluster.split('"').next().unwrap().to_owned();
        let config = config
            .replace(&cluster, &self.cluster.to_string())
            .replacen("[policy]\n", &format!("[policy]\n{policy}\n"), 1);
        let valkey = m1fx::valkey_url();
        let config = format!("{config}\n\n[valkey]\nurl = \"{valkey}\"\n");
        crate::support::server::Server::join(&config, port, env).await
    }

    // ------------------------------------------------------------------ databases

    fn pool(&self, domain: DomainId) -> &DomainPool {
        match domain {
            DomainId::Identity => &self.pools.identity,
            DomainId::Resources => &self.pools.resources,
            DomainId::Authz => &self.pools.authz,
            _ => &self.pools.operations,
        }
    }

    /// One statement. Returns the number of rows it changed.
    pub async fn exec(&self, domain: DomainId, sql: &str) -> u64 {
        let statement = sql.to_owned();
        let done = self.pool(domain).transaction(move |tx| {
            let statement = sqlx::query(sqlx::AssertSqlSafe(statement.clone()));
            Box::pin(async move { Ok(statement.execute(tx.conn()).await?.rows_affected()) })
        });
        done.await.unwrap_or_else(|error| panic!("{sql}: {error}"))
    }

    /// One `bigint`.
    pub async fn count(&self, domain: DomainId, sql: &str) -> i64 {
        let query = sql.to_owned();
        let read = self.pool(domain).transaction(move |tx| {
            let query = sqlx::query_scalar(sqlx::AssertSqlSafe(query.clone()));
            Box::pin(async move { Ok(query.fetch_one(tx.conn()).await?) })
        });
        read.await.unwrap_or_else(|error| panic!("{sql}: {error}"))
    }

    /// The first column, a text, of every row.
    pub async fn texts(&self, domain: DomainId, sql: &str) -> Vec<String> {
        let query = sql.to_owned();
        let read = self.pool(domain).transaction(move |tx| {
            let query = sqlx::query_scalar(sqlx::AssertSqlSafe(query.clone()));
            Box::pin(async move { Ok(query.fetch_all(tx.conn()).await?) })
        });
        read.await.unwrap_or_else(|error| panic!("{sql}: {error}"))
    }

    /// Nobody reaches this domain any more, until the world ends.
    pub async fn lose(&self, domain: DomainId) {
        self.pool(domain).close().await;
    }

    /// For each of `events`: how many errors in the log of this world name it and `tenant`.
    pub fn errors_about(&self, tenant: TenantId, events: &[String]) -> Vec<usize> {
        let log = m1fx::log_from(self.log_start);
        let tenant = tenant.to_string();
        let errors = log
            .lines()
            .filter(|line| line.contains("\"level\":\"ERROR\""));
        let errors: Vec<&str> = errors.filter(|line| line.contains(&tenant)).collect();
        let named = |event: &String| errors.iter().filter(|line| line.contains(event)).count();
        events.iter().map(named).collect()
    }

    /// Every event about `resource` that §4.6 of the spec names, in order.
    pub async fn told(&self, resource: &str) -> Vec<Told> {
        fn read<T: serde::de::DeserializeOwned>(payload: &[u8]) -> T {
            cs_crypto::cbor::from_canonical(payload, payload.len()).unwrap()
        }
        let sql = format!(
            "SELECT event_type || ' ' || encode(payload, 'hex') FROM outbox \
             WHERE event_type ~ '^resources[.](resource|share|link_share)[.]' \
             AND partition_key = '{resource}' ORDER BY sequence"
        );
        let rows = self.texts(DomainId::Resources, &sql).await;
        let told = rows.iter().map(|row| {
            let (kind, payload) = row.split_once(' ').unwrap();
            let payload = hex::decode(payload).unwrap();
            let (about, ending) = if kind.starts_with("resources.share.") {
                let event: ShareEvent = read(&payload);
                (event.resource, event.reason)
            } else if kind.starts_with("resources.link_share.") {
                let event: LinkShareEvent = read(&payload);
                (event.resource, event.reason)
            } else {
                (read(&payload), None)
            };
            Told {
                kind: kind.to_owned(),
                about,
                ending: ending.map(|ending| ending.as_str()),
            }
        });
        told.collect()
    }

    /// Who the last event of this type about `resource` names: (actor, member).
    pub async fn actor_of(
        &self,
        resource: &str,
        event_type: &str,
    ) -> (Option<String>, Option<String>) {
        let mut told = self.told(resource).await;
        told.retain(|event| event.kind == event_type);
        let about = told.pop().expect("such an event").about;
        let text = |id: Option<Uuid>| id.map(|id| id.to_string());
        (text(about.actor), text(about.member))
    }

    /// [`Self::texts`] in the resources domain, after the statement `setting` in its transaction.
    pub async fn texts_with(&self, setting: &'static str, sql: &str) -> Vec<String> {
        let query = sql.to_owned();
        let read = self.pool(DomainId::Resources).transaction(move |tx| {
            let query = sqlx::query_scalar(sqlx::AssertSqlSafe(query.clone()));
            Box::pin(async move {
                sqlx::query(setting).execute(tx.conn()).await?;
                Ok(query.fetch_all(tx.conn()).await?)
            })
        });
        read.await.unwrap_or_else(|error| panic!("{sql}: {error}"))
    }

    /// Wait until `done`, at most `seconds`.
    pub async fn until<F, Fut>(&self, what: &str, seconds: u64, done: F)
    where
        F: Fn() -> Fut,
        Fut: Future<Output = bool>,
    {
        let end = Instant::now() + Duration::from_secs(seconds);
        while !done().await {
            assert!(Instant::now() < end, "not within {seconds} s: {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Wait until the projection has applied everything that `tenant`'s sources hold now.
    pub async fn settle(&self, tenant: TenantId) {
        for domain in [DomainId::Identity, DomainId::Resources] {
            let sql = format!(
                "SELECT partition || ':' || (next_sequence - 1) FROM outbox_counters \
                 WHERE tenant_id = '{tenant}'"
            );
            let heads = self.texts(domain.clone(), &sql).await;
            for head in &heads {
                let (partition, sequence) = head.split_once(':').unwrap();
                let sql = format!(
                    "SELECT count(*) FROM applied_positions WHERE tenant_id = '{tenant}' \
                     AND source_domain = '{domain}' AND partition = {partition} \
                     AND sequence >= {sequence}"
                );
                let applied = || async { self.count(DomainId::Authz, &sql).await > 0 };
                self.until(&format!("{domain} applied up to {head}"), 60, applied)
                    .await;
            }
        }
    }

    // ------------------------------------------------------------------ tenants and users

    /// A tenant as identity makes it; its resources follow by sagas.
    pub async fn bare_tenant(&self) -> TenantId {
        let made = self.admin.create_tenant(&uniq("tenant")).await;
        made.unwrap().tenant_id
    }

    /// A tenant whose tenant resource is there.
    pub async fn tenant(&self) -> TenantId {
        let tenant = self.bare_tenant().await;
        self.until("the tenant resource", 60, || async move {
            let found = provisioning::tenant_resource(&self.pools.resources, tenant).await;
            found.unwrap().is_some()
        })
        .await;
        self.settle(tenant).await;
        tenant
    }

    /// A signed-in user, who authenticated strongly just now.
    pub async fn user(&self, tenant: TenantId, login: &str, kind: UserKind) -> U {
        let new = NewUser {
            login: login.to_owned(),
            kind,
            display_name: None,
        };
        let id = self.admin.create_user(tenant, new).await.unwrap().user_id;
        let email = format!("{login}@{DOMAIN}");
        let sql = format!(
            "UPDATE users SET status = 'active' WHERE tenant_id = '{tenant}' AND user_id = '{id}'"
        );
        self.exec(DomainId::Identity, &sql).await;
        // Its event tells the projection the new status.
        let changed = self.admin.set_email(tenant, id, &email, true).await;
        changed.unwrap();
        self.session(tenant, id).await
    }

    /// A new session of a user.
    pub async fn session(&self, tenant: TenantId, id: UserId) -> U {
        let session = SessionId::generate().unwrap().into_uuid();
        let sql = format!(
            "INSERT INTO sessions (tenant_id, session_id, user_id, state, amr, auth_time, \
             last_strong_auth_at, idle_expires_at, absolute_expires_at, generation, version) \
             VALUES ('{tenant}', '{session}', '{id}', 'active', ARRAY['opaque'], now(), now(), \
             now() + interval '2 hours', now() + interval '2 hours', 1, 1)"
        );
        self.exec(DomainId::Identity, &sql).await;
        let mut user = U {
            tenant,
            id,
            session,
            token: String::new(),
            seen: Arc::default(),
        };
        user.token = self.access_token(&user, 0, None).await;
        user
    }

    /// An access token of the user's session, made `ahead` seconds ahead of now, with the epochs
    /// `av`.
    pub async fn access_token(&self, user: &U, ahead: i64, av: Option<(i64, i64)>) -> String {
        self.signed(user, ahead, av, None).await
    }

    /// An access token that only the holder of `key` may use.
    pub async fn bound_access_token(&self, user: &U, key: &m1fx::DKey) -> String {
        let jkt = key.jkt();
        self.signed(user, 0, None, Some(Confirmation { jkt })).await
    }

    async fn signed(
        &self,
        user: &U,
        ahead: i64,
        av: Option<(i64, i64)>,
        cnf: Option<Confirmation>,
    ) -> String {
        let made = m1fx::now() + ahead;
        let claims = AccessClaims {
            iss: String::new(),
            aud: String::new(),
            sub: user.id.to_string(),
            tid: user.tenant.to_string(),
            sid: user.session.to_string(),
            sgen: 1,
            amr: vec!["opaque".into()],
            auth_time: made,
            iat: made,
            exp: made + 3_600,
            jti: new_id(),
            cnf,
            scp: None,
            av,
        };
        let token = self.nodes[0].auth.access_tokens().sign(claims).await;
        let token = token.unwrap();
        m1fx::secret("access token", &token);
        token
    }

    /// The last strong authentication of the session was yesterday.
    pub async fn forget_strong_auth(&self, user: &U) {
        let sql = format!(
            "UPDATE sessions SET last_strong_auth_at = now() - interval '1 day' \
             WHERE session_id = '{}'",
            user.session
        );
        self.exec(DomainId::Identity, &sql).await;
    }

    /// The `admin` role on the tenant, as `cs admin tenant grant-admin` gives it.
    pub async fn grant_admin(&self, user: &U) {
        let resources = &self.pools.resources;
        let granted =
            provisioning::grant_admin(resources, self.bucketing, user.tenant, user.id).await;
        assert!(granted.unwrap());
        self.settle(user.tenant).await;
    }

    /// The ID of the user's personal space.
    pub async fn personal_space(&self, user: &U) -> String {
        let sql = format!(
            "SELECT space_id::text FROM spaces WHERE tenant_id = '{}' AND owner = '{}' \
             AND kind = 'personal'",
            user.tenant, user.id
        );
        let found = || async { !self.texts(DomainId::Resources, &sql).await.is_empty() };
        self.until("the personal space", 60, found).await;
        self.settle(user.tenant).await;
        self.texts(DomainId::Resources, &sql).await.remove(0)
    }

    /// `count` copies of the resource `original`, written with SQL into both domains as creations
    /// leave them, because a request for each would take too long. All of them are beside the
    /// original or, as a `chain`, each one is in the one before and the first one in the original.
    /// They have no owner tuple, no journal entry and no event: who sees them does so from above.
    pub async fn copies(
        &self,
        tenant: TenantId,
        original: &str,
        count: usize,
        chain: bool,
    ) -> Vec<String> {
        let prefix = uniq("c").to_lowercase();
        let ids: Vec<String> = (0..count).map(|_| new_id()).collect();
        for (batch, some) in ids.chunks(2_000).enumerate() {
            let first = batch * 2_000;
            let numbers = first..first + some.len();
            let names: Vec<String> = numbers.clone().map(|n| format!("{prefix}{n:07}")).collect();
            let parents: Vec<&str> = numbers
                .map(|n| match n {
                    _ if !chain => "NULL",
                    0 => original,
                    n => &ids[n - 1],
                })
                .collect();
            let made = format!(
                "unnest('{{{}}}'::uuid[], '{{{}}}'::uuid[], '{{{}}}'::text[]) AS n (id, parent, name)",
                some.join(","),
                parents.join(","),
                names.join(",")
            );
            // The names are lower-case ASCII, so they are their own sort keys.
            let key = "convert_to(n.name, 'UTF8')";
            let row = |table: &str, more: &str| {
                format!(
                    "INSERT INTO {table} SELECT c.* FROM {table} r CROSS JOIN {made} \
                     CROSS JOIN LATERAL jsonb_populate_record(NULL::{table}, to_jsonb(r) || \
                     jsonb_build_object('resource_id', n.id, \
                     'parent_id', coalesce(n.parent, r.parent_id){more})) AS c \
                     WHERE r.tenant_id = '{tenant}' AND r.resource_id = '{original}'"
                )
            };
            let named = format!(", 'name', n.name, 'sort_key', '\\x' || encode({key}, 'hex')");
            let entries = format!(
                "INSERT INTO folder_entries (tenant_id, parent_id, bucket, sort_key, entry_id, \
                 name, type_name, container, state, modified_at) \
                 SELECT e.tenant_id, coalesce(n.parent, e.parent_id), 0, {key}, n.id, n.name, \
                 e.type_name, e.container, e.state, e.modified_at \
                 FROM folder_entries e CROSS JOIN {made} WHERE e.tenant_id = '{tenant}' \
                 AND e.parent_id = (SELECT parent_id FROM resources WHERE tenant_id = '{tenant}' \
                 AND resource_id = '{original}') AND e.bucket = 0 AND e.entry_id = '{original}'"
            );
            let layouts = format!(
                "INSERT INTO folder_layout (tenant_id, parent_id, bucket_count) \
                 SELECT l.tenant_id, n.id, 1 FROM folder_layout l CROSS JOIN {made} \
                 WHERE l.tenant_id = '{tenant}' AND l.parent_id = '{original}'"
            );
            let all = u64::try_from(some.len()).unwrap();
            for (domain, sql) in [
                (DomainId::Resources, row("resources", &named)),
                (DomainId::Resources, entries),
                (DomainId::Authz, row("proj_resources", "")),
            ] {
                assert_eq!(self.exec(domain, &sql).await, all);
            }
            // Only containers have one.
            self.exec(DomainId::Resources, &layouts).await;
        }
        ids
    }

    // ------------------------------------------------------------------ the product without HTTP

    /// Drive an operation as a process that dies at the points of [`Self::crash`]. Returns whether
    /// it got to the end.
    pub async fn drive_mortal(&self, tenant: TenantId, operation: &str) -> bool {
        let operation: OperationId = operation.parse().unwrap();
        // One call does one batch of a step after the pivot.
        for _ in 0..10_000 {
            match self.mortal.drive(tenant, operation).await {
                Ok(state) if state.is_terminal() => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        panic!("operation {operation} has no end");
    }

    /// Run a step again, as a second delivery of the same work does.
    pub async fn redeliver(&self, tenant: TenantId, operation: &str, step: usize) {
        let operation: OperationId = operation.parse().unwrap();
        let again = self.executor.redeliver_step(tenant, operation, step).await;
        again.unwrap();
    }

    /// Record a rebucket of `folder` to `buckets`; the saga driver carries it out.
    pub async fn start_rebucket(&self, tenant: TenantId, folder: &str, buckets: i32) {
        let started = rebucket::start(&self.executor, tenant, rid(folder), buckets).await;
        started.unwrap();
    }

    pub async fn request_personal_space(&self, user: &U) {
        let asked = provisioning::request_personal_space(&self.executor, user.tenant, user.id);
        asked.await.unwrap();
    }

    pub async fn request_tenant_resource(&self, tenant: TenantId) {
        let asked = provisioning::request_tenant_resource(&self.executor, tenant).await;
        asked.unwrap();
    }

    pub async fn request_first_admin(&self, user: &U) {
        let asked = provisioning::request_first_admin(&self.executor, user.tenant, user.id);
        asked.await.unwrap();
    }

    /// Compare the whole projection with its sources: (divergent, repaired).
    pub async fn reconcile_projection(&self) -> (usize, usize) {
        let writer = self.writer.expect("a split control side");
        let sequencer = Sequencer::new(writer, self.kms.clone()).await.unwrap();
        let reconciler = ProjectionReconciler::new(
            writer,
            self.pools.authz.clone(),
            self.pools.source(DomainId::Identity, self.cluster),
            self.pools.source(DomainId::Resources, self.cluster),
            sequencer,
            self.gate.clone(),
        );
        let pass = reconciler.compare(0, 65_535).await.unwrap();
        (pass.divergent, pass.repaired)
    }

    /// The projection reconciler in the background, as fast as it goes, from hash code `from` on.
    pub async fn run_projection_reconciler(&mut self, from: i64) {
        let sql = format!(
            "INSERT INTO reconciler_state (name, position) VALUES ('projection', {from}) \
             ON CONFLICT (name) DO UPDATE SET position = {from}"
        );
        assert_eq!(self.exec(DomainId::Authz, &sql).await, 1);
        let writer = self.writer.expect("a split control side");
        let reconciler = ProjectionReconciler::new(
            writer,
            self.pools.authz.clone(),
            self.pools.source(DomainId::Identity, self.cluster),
            self.pools.source(DomainId::Resources, self.cluster),
            Sequencer::new(writer, self.kms.clone()).await.unwrap(),
            self.gate.clone(),
        );
        let ended = self.ended.clone();
        self.tasks.push(tokio::spawn(async move {
            let error = reconciler.run(Duration::ZERO).await;
            lock(&ended).push(format!("projection reconciler: {error}"));
        }));
    }

    /// One pass of the provisioning reconciler. Returns how much it had to request.
    pub async fn reconcile_provisioning(&self) -> u64 {
        let reconciler = reconcile::ProvisioningReconciler {
            executor: self.executor.clone(),
            identity: self.pools.identity.clone(),
            resources: self.pools.resources.clone(),
        };
        reconciler.pass(0, 65_535).await.unwrap()
    }

    /// An invited member with the setup link of `cs admin setup-link`: (user, login, token).
    pub async fn invite(&self, tenant: TenantId) -> (UserId, String, String) {
        let login = uniq("invited");
        let new = NewUser {
            login: login.clone(),
            kind: MEMBER,
            display_name: None,
        };
        let user = self.admin.create_user(tenant, new).await.unwrap().user_id;
        let link = self.admin.issue_setup_link(tenant, user).await.unwrap();
        let token = link.token.expose_secret().clone();
        m1fx::secret("setup link", &token);
        (user, login, token)
    }

    /// Set up an account with a setup link. Returns the status of the last answer; 204 is success.
    pub async fn set_up(&self, tenant: TenantId, login: &str, link: &str) -> u16 {
        let (node, password) = (&self.nodes[0], "correct horse battery");
        let body = json!({ "grant": link, "login": login });
        let (start, state) = m1fx::Env::reg_start(node, body, password).await;
        if start.status != 200 {
            return start.status;
        }
        let tenant = tenant.to_string();
        let login = login.to_lowercase();
        let done =
            m1fx::Env::reg_finish(node, &start, state, &tenant, &login, password, None).await;
        done.status
    }

    /// The event of a used setup link as M1 wrote it, before it had `grants_admin`.
    pub async fn announce_old_setup(&self, user: &U) {
        #[derive(Clone, Copy, serde::Serialize)]
        struct Old {
            tenant_id: TenantId,
            user_id: UserId,
            purpose: &'static str,
        }
        let old = Old {
            tenant_id: user.tenant,
            user_id: user.id,
            purpose: "first_admin",
        };
        let written = self.pools.identity.transaction(move |tx| {
            Box::pin(async move {
                let event = NewEvent {
                    tenant_id: Some(old.tenant_id),
                    event_type: "identity.setup_link.completed",
                    event_version: 1,
                    partition_key: old.user_id.into_uuid(),
                    payload: &old,
                };
                Outbox::append(tx, event).await
            })
        });
        written.await.unwrap();
    }

    /// A consumer that has applied `partition` up to `applied` deletes its activity row now.
    /// Whether it did.
    pub async fn take_activity(&self, tenant: TenantId, partition: i32, applied: i64) -> bool {
        let (pool, tenant) = (&self.pools.resources, tenant.into_uuid());
        let gone = OutboxActivity::delete_taken(pool, tenant, partition, applied).await;
        gone.unwrap()
    }

    /// How long the updater's poll of a source domain takes (§2.1).
    pub async fn poll_activity(&self, domain: DomainId) -> Duration {
        let began = Instant::now();
        let rows = OutboxActivity::poll_all_shards(self.pool(domain)).await;
        rows.unwrap();
        began.elapsed()
    }

    /// What a consumer of the journal reads from one shard after `after`: (sequence, resource).
    /// `Err`: why it is not served.
    pub async fn read_journal(
        &self,
        tenant: TenantId,
        shard: i32,
        after: i64,
    ) -> Result<Vec<(i64, String)>, String> {
        let read = journal::read(&self.pools.resources, tenant, shard, after, 1_000).await;
        let entry = |one: journal::JournalEntry| (one.position.sequence, one.resource_id);
        let entries = read.map(|all| all.into_iter().map(entry).collect::<Vec<_>>());
        let entries = entries.map_err(|error| error.to_string())?;
        let text = entries.into_iter().map(|(at, id)| (at, id.to_string()));
        Ok(text.collect())
    }

    /// The journal records that are missing, over all tenants.
    pub async fn journal_gaps(&self) -> i64 {
        let gaps = reconcile::check_journal(&self.pools.resources, 0, 65_535).await;
        gaps.unwrap().iter().map(|gap| gap.missing).sum()
    }

    /// A consistency token that the product did not send: for `audience`, valid for `lifetime`, and
    /// as a snapshot handle if `handle`.
    pub async fn forge_context(
        &self,
        user: &U,
        audience: &str,
        lifetime: Duration,
        handle: bool,
    ) -> String {
        let limit = if handle { 0 } else { 4_096 };
        let (authz, kms) = (self.pools.authz.clone(), self.kms.clone());
        let contexts = Contexts::new(authz, kms, audience, lifetime, limit);
        let epochs = self.nodes[0].decisions.epochs(user.tenant).await.unwrap();
        let token = contexts.issue(
            user.tenant,
            user.id.into_uuid(),
            epochs,
            ConsistencyVector::new(),
            Affected::default(),
        );
        let token = token.await.unwrap();
        m1fx::secret("consistency token", &token);
        token
    }

    /// Another process claims to be the revocation writer, as a standby does that saw no progress.
    /// Its first heartbeat is published.
    pub async fn usurp_writer(&self) -> i64 {
        let authz = &self.pools.authz;
        let sql = "SELECT max(writer_generation) FROM revocation_writer";
        let seen = self.count(DomainId::Authz, sql).await;
        let claimed = Writer::claim(authz, self.cluster, new_v7().unwrap(), Some(seen)).await;
        let writer = claimed.unwrap().expect("the claim");
        let publisher = Publisher::new(writer, self.kms.clone()).await;
        publisher.unwrap().publish(authz, 1).await.unwrap();
        writer.generation
    }

    /// One more process of [`ControlSide::Real`].
    pub fn add_control(&mut self) {
        let builder = Builder {
            pools: &self.pools,
            kms: self.kms.clone(),
            policy: &self.policy,
            bucketing: self.bucketing,
            cluster: self.cluster,
            crash: &self.crash,
        };
        let control = builder.control(&self.executor);
        self.controls.push(control);
    }

    /// Kill the process of [`ControlSide::Real`] that is the writer. Returns its generation.
    pub async fn kill_writer(&mut self) -> i64 {
        let sql = "SELECT writer_node_id::text || ' ' || writer_generation FROM revocation_writer";
        let writer = self.texts(DomainId::Authz, sql).await.remove(0);
        let (node, generation) = writer.split_once(' ').unwrap();
        let mut controls = self.controls.iter();
        let index = controls.position(|(id, _)| id.to_string() == node);
        let (_, control) = self
            .controls
            .remove(index.expect("a process of this world"));
        control.abort();
        let _ = control.await;
        generation.parse().unwrap()
    }
}

impl Drop for World {
    /// A failed test no longer needs its part of the log.
    fn drop(&mut self) {
        world_ended(self.log_start);
    }
}

/// An event about a resource, as its consumers read it (§1.1).
#[derive(Debug)]
pub struct Told {
    pub kind: String,
    pub about: ResourceEvent,
    /// Why a share or a link ended.
    pub ending: Option<&'static str>,
}

pub fn rid(id: &str) -> ResourceId {
    id.parse().unwrap()
}

/// A signed-in user.
#[derive(Debug, Clone)]
pub struct U {
    pub tenant: TenantId,
    pub id: UserId,
    pub session: Uuid,
    pub token: String,
    /// The last consistency token this client got, which its next request carries (§3.4).
    seen: Arc<Mutex<Option<String>>>,
}

impl U {
    pub fn context(&self) -> Option<String> {
        lock(&self.seen).clone()
    }

    pub fn subject(&self) -> Value {
        json!({ "kind": "user", "id": self.id })
    }
}

// ============================================================================ requests

fn api(method: &str, path: &str) -> Req {
    Req::new(method, &format!("/api/v2{path}"))
}

pub fn get(path: &str) -> Req {
    api("GET", path)
}

pub fn post(path: &str, body: Value) -> Req {
    api("POST", path).json(body)
}

/// A request without a body.
pub fn bare(method: &str, path: &str) -> Req {
    api(method, path)
}

pub fn patch(path: &str, body: Value) -> Req {
    api("PATCH", path).json(body)
}

pub fn put(path: &str, body: Value) -> Req {
    api("PUT", path).json(body)
}

pub fn delete(path: &str) -> Req {
    api("DELETE", path)
}

pub fn if_match(request: Req, version: i64) -> Req {
    request.header("if-match", &version.to_string())
}

/// With this consistency token.
pub fn after(request: Req, context: &str) -> Req {
    request.header(CONTEXT, context)
}

impl World {
    /// `request` as `user` on node `node`, with the client's last consistency token unless the
    /// request carries one, and with a new idempotency key if it writes and carries none.
    pub async fn on(&self, node: usize, user: &U, request: Req) -> R {
        let has = |request: &Req, name: &str| {
            let mut headers = request.header_list().iter();
            headers.any(|(one, _)| one.eq_ignore_ascii_case(name))
        };
        let mut request = request.bearer(&user.token);
        if request.method() != "GET" && !has(&request, "idempotency-key") {
            request = request.idem(&new_id());
        }
        let without = request.clone();
        let mut attached = false;
        if !has(&request, CONTEXT)
            && let Some(seen) = user.context()
        {
            request = after(request, &seen);
            attached = true;
        }
        // With the short S of the timed worlds, a slow host makes a node refuse now and then
        // (§2.5). It says that the request may be sent again, so this does, and records it. Tests
        // that look at the refusal itself use `with_token`.
        let mut answer = self.nodes[node].call(request.clone()).await;
        for _ in 0..50 {
            if (answer.status, answer.detail()) != (503, "revocation_stale") {
                break;
            }
            record(&format!(
                "stale_in_passing reason={:?}",
                self.nodes[node].stale()
            ));
            tokio::time::sleep(Duration::from_millis(100)).await;
            answer = self.nodes[node].call(request.clone()).await;
        }
        // On a slow host a test can outlive its last token (10 min). The client goes on without it.
        if attached && (answer.status, answer.detail()) == (400, "consistency_context_expired") {
            record("context_expired_in_passing");
            *lock(&user.seen) = None;
            answer = self.nodes[node].call(without).await;
        }
        if let Some(context) = answer.context() {
            *lock(&user.seen) = Some(context);
        }
        answer
    }

    pub async fn by(&self, user: &U, request: Req) -> R {
        self.on(0, user, request).await
    }

    /// `request` with the token of a link share, or of anybody, and nothing else.
    pub async fn with_token(&self, node: usize, token: &str, request: Req) -> R {
        self.nodes[node].call(request.bearer(token)).await
    }

    pub async fn space(&self, user: &U, name: &str) -> Value {
        let made = self.by(user, post("/spaces", json!({ "name": name })));
        self.created(user, made.await).await
    }

    pub async fn create(&self, user: &U, parent: &str, type_name: &str, name: &str) -> R {
        let body = json!({ "parent_id": parent, "type": type_name, "name": name });
        self.by(user, post("/resources", body)).await
    }

    pub async fn folder(&self, user: &U, parent: &str, name: &str) -> Value {
        let made = self.create(user, parent, "drive.folder", name).await;
        self.created(user, made).await
    }

    pub async fn file(&self, user: &U, parent: &str, name: &str) -> Value {
        let made = self.create(user, parent, "drive.file", name).await;
        self.created(user, made).await
    }

    /// The resource of a creation, also when the host was too slow for a `201` (§8.1).
    async fn created(&self, user: &U, answer: R) -> Value {
        if answer.status != 202 {
            return answer.expect(201).body;
        }
        let done = self.operation(user, &answer.s("operation_id")).await;
        assert_eq!(done["state"], "completed", "{done}");
        self.settle(user.tenant).await;
        done["result"].clone()
    }

    /// Wait for the end of an operation.
    pub async fn operation(&self, user: &U, id: &str) -> Value {
        let end = Instant::now() + Duration::from_secs(90);
        loop {
            let read = self.by(user, get(&format!("/operations/{id}"))).await;
            let read = read.expect(200).body;
            if ["completed", "failed"].contains(&read["state"].as_str().unwrap_or("")) {
                return read;
            }
            assert!(Instant::now() < end, "operation without an end: {read}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub async fn read(&self, user: &U, id: &str) -> R {
        self.by(user, get(&format!("/resources/{id}"))).await
    }

    /// `reader` reads after what `writer` has done.
    pub async fn read_after(&self, node: usize, reader: &U, writer: &U, id: &str) -> R {
        let context = writer.context().expect("a write");
        let request = after(get(&format!("/resources/{id}")), &context);
        self.on(node, reader, request).await
    }

    pub async fn rename(&self, user: &U, id: &str, version: i64, name: &str) -> R {
        let request = patch(&format!("/resources/{id}"), json!({ "name": name }));
        self.by(user, if_match(request, version)).await
    }

    pub async fn move_to(&self, user: &U, id: &str, version: i64, parent: &str) -> R {
        let request = post(
            &format!("/resources/{id}/move"),
            json!({ "parent_id": parent }),
        );
        self.by(user, if_match(request, version)).await
    }

    pub async fn trash(&self, user: &U, id: &str, version: i64) -> R {
        let request = bare("POST", &format!("/resources/{id}/trash"));
        self.by(user, if_match(request, version)).await
    }

    /// The version of a resource that is not in the trash.
    pub async fn current(&self, user: &U, id: &str) -> i64 {
        self.read(user, id).await.expect(200).version()
    }

    /// Trash the current version. Returns the new one.
    pub async fn trash_now(&self, user: &U, id: &str) -> i64 {
        let version = self.current(user, id).await;
        self.trash(user, id, version).await.expect(200).version()
    }

    pub async fn restore(&self, user: &U, id: &str, version: i64) -> R {
        let request = bare("POST", &format!("/resources/{id}/restore"));
        self.by(user, if_match(request, version)).await
    }

    /// Returns the ID of the share.
    pub async fn share(&self, by: &U, id: &str, with: &U, role: &str) -> String {
        let body = json!({ "subject": with.subject(), "role": role });
        let made = self.by(by, post(&format!("/resources/{id}/shares"), body));
        made.await.expect(201).id()
    }

    pub async fn unshare(&self, by: &U, id: &str, share: &str) -> R {
        self.by(by, delete(&format!("/resources/{id}/shares/{share}")))
            .await
    }

    /// Returns the ID of the link share and the token that opens it.
    pub async fn link(&self, by: &U, id: &str, body: Value) -> (String, String) {
        let made = self.by(by, post(&format!("/resources/{id}/link-shares"), body));
        let made = made.await.expect(201);
        let share = made.body["link_share"]["id"].as_str().unwrap().to_owned();
        (share, made.s("token"))
    }

    pub async fn unlink(&self, by: &U, id: &str, share: &str) -> R {
        self.by(by, delete(&format!("/resources/{id}/link-shares/{share}")))
            .await
    }

    /// Open a link, as `user` or as nobody.
    pub async fn open(&self, node: usize, user: Option<&U>, token: &str, pw: Option<&str>) -> R {
        let mut body = json!({ "token": token });
        if let Some(password) = pw {
            body["password"] = password.into();
        }
        let request = post("/link-shares/open", body);
        match user {
            Some(user) => self.on(node, user, request).await,
            None => self.nodes[node].call(request).await,
        }
    }

    /// The whole listing of a folder, page by page: (ID, name).
    pub async fn list(
        &self,
        user: &U,
        folder: &str,
        query: &str,
        page_size: usize,
    ) -> Vec<(String, String)> {
        let mut found = Vec::new();
        let mut cursor = String::new();
        loop {
            let path = format!("/resources/{folder}/children?page_size={page_size}{query}{cursor}");
            let page = self.by(user, get(&path)).await.expect(200);
            assert!(page.items().len() <= page_size, "{}", page.text());
            for item in page.items() {
                let text = |member: &str| item[member].as_str().unwrap().to_owned();
                found.push((text("id"), text("name")));
            }
            match page.body["next_cursor"].as_str() {
                Some(next) => cursor = format!("&cursor={next}"),
                None => return found,
            }
        }
    }
}

pub fn id(resource: &Value) -> &str {
    resource["id"].as_str().expect("an ID")
}

pub fn version(resource: &Value) -> i64 {
    resource["version"].as_i64().expect("a version")
}

/// RFC 3339, `after` from now. By hand, as the suite has no calendar crate.
pub fn rfc3339_in(after: Duration) -> String {
    let now = std::time::SystemTime::now() + after;
    let now = now.duration_since(std::time::UNIX_EPOCH).unwrap();
    let (seconds, millis) = (now.as_secs() as i64, now.subsec_millis());
    let (days, rest) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // Days to a date (proleptic Gregorian), with years that begin in March.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let of_era = shifted.rem_euclid(146_097);
    let year = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let month = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month + 2) / 5 + 1;
    let (month, next) = if month < 10 {
        (month + 3, 0)
    } else {
        (month - 9, 1)
    };
    format!(
        "{:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        era * 400 + year + next,
        rest / 3_600,
        rest / 60 % 60,
        rest % 60
    )
}

#[test]
fn the_calendar_is_right() {
    let now = std::time::SystemTime::now();
    let since = now.duration_since(std::time::UNIX_EPOCH).unwrap();
    let at = |unix: u64| rfc3339_in(Duration::from_secs(unix.saturating_sub(since.as_secs())));
    // Taken from `date -u -d @…`; the second may turn while the test runs.
    assert!(
        at(4_107_542_399).starts_with("2100-02-28T23:5")
            || at(4_107_542_399).starts_with("2100-03-01T00:00:0")
    );
    assert!(
        at(1_835_438_400).starts_with("2028-02-29T12:00:0"),
        "{}",
        at(1_835_438_400)
    );
}

// ============================================================================ log scan

const LINK_TOKEN: &str = r"ls1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{22}";

/// Every registered secret and everything shaped like one. The findings do not hold the secret.
pub fn scan_text(log: &str) -> Vec<String> {
    let before = |at: usize| {
        let start = log[..at].rfind('\n').map_or(0, |i| i + 1);
        let line: Vec<char> = log[start..at].chars().collect();
        line[line.len().saturating_sub(160)..]
            .iter()
            .collect::<String>()
    };
    let mut found = Vec::new();
    let mut secrets = m1fx::secrets_snapshot();
    secrets.sort_by(|a, b| a.1.cmp(&b.1));
    secrets.dedup_by(|a, b| a.1 == b.1);
    // In parts, and of long ones only the end: one expression over tens of thousands of secrets takes
    // too much memory. The end of a token is its signature, which no other one has.
    let end = |secret: &str| {
        let from = secret.len().saturating_sub(100);
        secret.get(from..).unwrap_or(secret).to_owned()
    };
    for some in secrets.chunks(2_000) {
        let any: Vec<String> = some.iter().map(|(_, v)| regex::escape(&end(v))).collect();
        let any = regex::RegexBuilder::new(&any.join("|"))
            .size_limit(1 << 28)
            .build()
            .unwrap();
        for hit in any.find_iter(log).take(20) {
            let kind = some.iter().find(|(_, value)| end(value) == hit.as_str());
            let kind = kind.map_or("a secret", |(kind, _)| kind);
            found.push(format!("{kind} after {:?}", before(hit.start())));
        }
    }
    let shapes = m1fx::secret_patterns();
    let link = ("link token", regex::Regex::new(LINK_TOKEN).unwrap());
    for (shape, expression) in shapes.into_iter().chain([link]) {
        if let Some(hit) = expression.find(log) {
            found.push(format!(
                "a {shape} by its shape after {:?}",
                before(hit.start())
            ));
        }
    }
    found
}

/// Where the log of each living world starts. What is older than all of them is dropped.
static LIVE: Mutex<Vec<usize>> = Mutex::new(Vec::new());

fn world_started() -> usize {
    let mut live = lock(&LIVE);
    let at = m1fx::log_abs_len();
    live.push(at);
    at
}

fn world_ended(start: usize) {
    let mut live = lock(&LIVE);
    if let Some(index) = live.iter().position(|one| *one == start) {
        live.remove(index);
    }
    let oldest = live.iter().copied().min();
    m1fx::log_discard_before(oldest.unwrap_or_else(m1fx::log_abs_len));
}

fn scan_logs_from(start: usize) -> Vec<String> {
    let log = m1fx::log_from(start);
    assert!(
        !log.is_empty(),
        "nothing was logged: the capture does not work"
    );
    let found = scan_text(&log);
    if !found.is_empty() {
        let name = format!("leak-{}-{start}.jsonl", std::process::id());
        let _ = std::fs::write(evidence_dir().join(name), &log);
    }
    found
}

// ============================================================================ attempts

/// Attempts of one caller, counted over windows of a minute as those at link passwords are counted
/// over 15, by a node whose clock a test moves.
pub struct Attempts {
    limiter: RateLimiter,
    clock_ms: Arc<AtomicI64>,
    key: [Key; 1],
}

impl Attempts {
    pub fn new(per_window: i64, valkey: Option<&str>) -> Self {
        let limits = RateLimits {
            source: i64::MAX,
            account: per_window,
            tenant: i64::MAX,
            node_count: 1,
        };
        let clock_ms = Arc::new(AtomicI64::new(m1fx::now() * 1_000));
        let clock = clock_ms.clone();
        let limiter = RateLimiter::new(limits, valkey).unwrap();
        let caller = new_id();
        Self {
            limiter: limiter.with_clock(Arc::new(move || clock.load(Ordering::SeqCst))),
            clock_ms,
            key: [Key::new(
                Dimension::Account,
                "qa_attempts",
                &[caller.as_bytes()],
            )],
        }
    }

    /// `None`: refused.
    pub async fn attempt(&self) -> Option<Counted> {
        self.limiter.check(&self.key).await.ok()
    }

    pub fn is_in_valkey(attempt: Counted) -> bool {
        attempt.by == Backend::Valkey
    }

    pub async fn take_back(&self, attempt: Counted) {
        self.limiter.forgive(&self.key, attempt).await;
    }

    pub fn next_window(&self) {
        self.clock_ms.fetch_add(60_000, Ordering::SeqCst);
    }
}

// ============================================================================ measurements

/// `target/qa-m2-logs`: evidence for the gate report.
pub fn evidence_dir() -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/qa-m2-logs");
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Add a line to `target/qa-m2-logs/measurements.txt`.
pub fn record(line: &str) {
    use std::io::Write as _;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(evidence_dir().join("measurements.txt"));
    writeln!(file.unwrap(), "{} {line}", m1fx::now()).unwrap();
    eprintln!("MEASURED {line}");
}

pub fn percentile(times: &mut [Duration], part: f64) -> Duration {
    times.sort();
    // The smallest value that at least this part of the values does not exceed.
    let rank = (times.len() as f64 * part).ceil() as usize;
    times[rank.clamp(1, times.len()) - 1]
}

pub fn ms(time: Duration) -> f64 {
    time.as_secs_f64() * 1_000.0
}

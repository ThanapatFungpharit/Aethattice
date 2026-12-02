//! Harness for HTTP-level DB tests of the `/api/v2` resource routes: four leased domains
//! (authz, resources, identity, operations), the real router behind the M0 middleware, a
//! background loop playing the worker role (projector, heartbeat publisher, resources worker)
//! and the API node's revocation consumer.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use cs_api::ApiState;
use cs_authz::ads::Ads;
use cs_authz::cache::DecisionCache;
use cs_authz::consumer::{ConsumerConfig, RevocationConsumer};
use cs_authz::gate::AuthzGate;
use cs_authz::heads::OutboxSourceHeads;
use cs_authz::heartbeat::Publisher;
use cs_authz::policy::AuthzPolicy;
use cs_authz::projector::{Projector, ProjectorConfig, SourceClusters};
use cs_authz::registry::Registry;
use cs_authz::tokens::{ArtifactSigner, ContextIssuer};
use cs_common::id::{TenantId, UserId};
use cs_common::vector::DomainId;
use cs_db::DomainPool;
use cs_db::migrate::{MigrationSet, Migrator, common_migrations};
use cs_db::outbox::{NewEvent, Outbox};
use cs_db::testing::TestDomains;
use cs_identity::admin::{IdentityAdmin, NewUser, UserKind};
use cs_identity::auth::AuthService;
use cs_identity::session::{NewSession, SessionPolicy, create_session};
use cs_kms::{KeyPurpose, Kms, LocalSoftwareKms};
use cs_ops::saga::SagaExecutor;
use cs_resources::worker::ResourcesWorker;
use cs_resources::{CreationSaga, ResourceService, ResourcesPolicy};
use cs_resources_http::{ContextKeyResolver, ResourcesApi, ResourcesApiParts};
use http_body_util::BodyExt;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tower::ServiceExt;
use uuid::Uuid;

pub const AC: Uuid = Uuid::from_bytes([0xa1; 16]);
pub const RC: Uuid = Uuid::from_bytes([0xb2; 16]);
pub const IC: Uuid = Uuid::from_bytes([0xc3; 16]);
pub const AZ: DomainId = DomainId::Authz;
pub const RS: DomainId = DomainId::Resources;
pub const ID: DomainId = DomainId::Identity;
pub const OPS: DomainId = DomainId::Operations;
pub const DOMAIN: &str = "api.example.test";
pub const AUD: &str = "https://api.example.test";
pub const S: Duration = Duration::from_millis(2_000);

fn set(d: &DomainId) -> MigrationSet {
    let c = common_migrations().unwrap();
    match d {
        DomainId::Authz => c.merge(cs_authz::migrations().unwrap()).unwrap(),
        DomainId::Resources => c.merge(cs_resources::migrations().unwrap()).unwrap(),
        DomainId::Operations => c.merge(cs_ops::migrations().unwrap()).unwrap(),
        _ => c.merge(cs_identity::migrations().unwrap()).unwrap(),
    }
}

struct Gate(Arc<RevocationConsumer>);

impl cs_api::RevocationGate for Gate {
    fn ensure_fresh(&self) -> Result<(), cs_common::Error> {
        self.0.ensure_fresh()
    }
    fn heartbeat_observed(&self) -> bool {
        self.0.heartbeat_observed()
    }
}

/// Captures every notifier hand-off (invitation links are secrets: only tests read them).
#[derive(Default)]
pub struct Capture {
    pub sent: std::sync::Mutex<Vec<(String, String)>>,
}

#[async_trait::async_trait]
impl cs_identity::notify::Notifier for Capture {
    async fn recovery_link(
        &self,
        to: &str,
        token: &cs_common::secret::Secret<String>,
    ) -> Result<(), cs_common::Error> {
        self.sent
            .lock()
            .unwrap()
            .push((to.to_owned(), token.expose_secret().clone()));
        Ok(())
    }
    async fn invitation_link(
        &self,
        to: &str,
        token: &cs_common::secret::Secret<String>,
    ) -> Result<(), cs_common::Error> {
        self.sent
            .lock()
            .unwrap()
            .push((to.to_owned(), token.expose_secret().clone()));
        Ok(())
    }
}

pub struct Env {
    pub t: Option<TestDomains>,
    pub az: DomainPool,
    pub rs: DomainPool,
    pub id: DomainPool,
    pub ops: DomainPool,
    _dir: tempfile::TempDir,
    pub kms: Arc<LocalSoftwareKms>,
    pub router: Router,
    pub api: Arc<ResourcesApi>,
    pub gate: AuthzGate,
    pub consumer: Arc<RevocationConsumer>,
    pub projector: Projector,
    pub worker: ResourcesWorker,
    pub svc: ResourceService,
    pub admin: IdentityAdmin,
    pub auth: Arc<AuthService>,
    pub tenant: TenantId,
    pub notifier: Arc<Capture>,
    /// Heartbeats are published while true (false: the node goes stale after S).
    pub heartbeats: Arc<AtomicBool>,
    /// The background resources worker runs while false.
    pub worker_paused: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    bg: Option<tokio::task::JoinHandle<()>>,
}

pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub raw: Vec<u8>,
    pub json: Value,
}

impl Resp {
    pub fn code(&self) -> &str {
        self.json.get("code").and_then(Value::as_str).unwrap_or("")
    }
    pub fn detail_codes(&self) -> Vec<String> {
        self.json
            .get("errors")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|e| e.get("code").and_then(Value::as_str).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }
    pub fn token(&self) -> Option<String> {
        self.headers
            .get("cs-consistency")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }
    pub fn s(&self, k: &str) -> String {
        self.json
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    }
}

pub async fn setup() -> Option<Env> {
    let t = TestDomains::create(&[AZ, RS, ID, OPS]).await?;
    for d in [AZ, RS, ID, OPS] {
        Migrator::run(t.pool(&d), &set(&d)).await.unwrap();
    }
    let (az, rs, id, ops) = (
        t.pool(&AZ).clone(),
        t.pool(&RS).clone(),
        t.pool(&ID).clone(),
        t.pool(&OPS).clone(),
    );
    let reg = Registry::new(az.clone(), AC);
    reg.register_core().await.unwrap();
    reg.register_dev_fixtures(true).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let kms = Arc::new(LocalSoftwareKms::init(&dir.path().join("root.key"), None).unwrap());
    let feed = cs_authz::signing::load_feed_signer(&az, kms.as_ref())
        .await
        .unwrap();
    let projector = Projector::new(
        az.clone(),
        rs.clone(),
        id.clone(),
        SourceClusters {
            resources: RC,
            identity: IC,
        },
        feed.clone(),
        ProjectorConfig::default(),
    )
    .unwrap();
    let publisher = Publisher::new(az.clone(), feed, "https://worker.test").unwrap();
    let consumer = Arc::new(RevocationConsumer::new(
        az.clone(),
        ConsumerConfig {
            staleness: S,
            poll: Duration::from_millis(50),
        },
    ));
    let cache = DecisionCache::new(consumer.clone(), None, 1000, 60);
    let heads = Arc::new(OutboxSourceHeads::new(rs.clone(), id.clone(), RC, IC));
    let key = kms
        .generate_key(cs_resources_http::CONTEXT_KEY_NAME, KeyPurpose::Signing)
        .await
        .unwrap();
    let signer = ArtifactSigner {
        key_id: key,
        signer: kms.clone(),
    };
    let issuer = ContextIssuer {
        iss: AUD.into(),
        signer: signer.clone(),
    };
    let policy = AuthzPolicy {
        ads_wait_ms: 400,
        ..AuthzPolicy::default()
    };
    let ads = Ads::new(az.clone(), policy, heads, issuer.clone()).unwrap();
    let gate = AuthzGate::new(ads, consumer.clone(), cache);
    let svc = ResourceService::new(rs.clone(), ResourcesPolicy::default()).unwrap();
    let mut pools = BTreeMap::new();
    pools.insert(RS, rs.clone());
    pools.insert(ID, id.clone());
    let mut exec = SagaExecutor::new(ops.clone(), pools);
    exec.register(Arc::new(CreationSaga::with_router(
        ResourcesPolicy::default(),
        svc.router().clone(),
    )))
    .unwrap();
    let notifier = Arc::new(Capture::default());
    let guest_saga = Arc::new(cs_resources_http::GuestShareSaga::new(
        svc.router().clone(),
        64,
        cs_identity::invitations::Invitations::new(id.clone(), 86_400),
        notifier.clone(),
    ));
    exec.register(guest_saga.clone()).unwrap();
    let exec = Arc::new(exec);
    let auth = Arc::new(
        AuthService::new(id.clone(), kms.clone(), DOMAIN, SessionPolicy::default())
            .with_epochs(Arc::new(cs_resources_http::AuthzEpochSource(az.clone()))),
    );
    let sharing = cs_resources_http::SharingParts {
        // Small group limits so the HTTP tests reach the limit errors quickly.
        admin: IdentityAdmin::new(id.clone()).unwrap().with_group_limits(
            cs_identity::admin::GroupLimits {
                max_depth: 3,
                max_closure: 10_000,
            },
        ),
        policies: cs_identity::tenant_policy::PolicyStore::new(id.clone()),
        invitations: cs_identity::invitations::Invitations::new(id.clone(), 86_400),
        notifier: notifier.clone(),
        links: cs_identity::link_token::LinkTokens::new(kms.clone(), DOMAIN),
        link_limiter: Arc::new(cs_identity::ratelimit::RateLimiter::local_only(
            cs_identity::ratelimit::RateLimits::default(),
        )),
        identity_cluster: IC,
        argon2_concurrency: 4,
        link_resolve_per_link_per_min: 10,
        link_resolve_per_source_per_min: 60,
        argon2_params: cs_resources_http::LinkPasswordParams::default(),
        guest_saga,
    };
    let cursor_keys = cs_authz::secrets::load(&az, kms.as_ref(), "listing-cursor")
        .await
        .unwrap();
    let api = Arc::new(
        ResourcesApi::new(ResourcesApiParts {
            auth: auth.clone(),
            gate: gate.clone(),
            svc: svc.clone(),
            exec: exec.clone(),
            handles: cs_authz::handles::HandleStore::new(az.clone(), signer),
            resolver: Arc::new(ContextKeyResolver {
                inner: kms.clone(),
                key_name: cs_resources_http::CONTEXT_KEY_NAME.into(),
            }),
            issuer: Arc::new(issuer),
            cursor_keys,
            aud: AUD.into(),
            resources_cluster: RC,
            idempotency_retention_hours: 48,
            sharing,
        })
        .unwrap(),
    );
    let rg: Arc<dyn cs_api::RevocationGate> = Arc::new(Gate(consumer.clone()));
    let state = ApiState::new(DOMAIN, Vec::new(), Duration::from_secs(2));
    let router =
        cs_api::with_middleware(cs_resources_http::routes(api.clone(), rg), state, 1 << 20);
    let worker = ResourcesWorker::new(svc.clone(), exec, id.clone(), az.clone());
    let admin = IdentityAdmin::new(id.clone()).unwrap();
    let tenant = admin.create_tenant("Acme").await.unwrap().tenant_id;
    let heartbeats = Arc::new(AtomicBool::new(true));
    let worker_paused = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let bg = {
        let wp = worker_paused.clone();
        let (p, pubr, c, w, hb, stop) = (
            projector.clone(),
            publisher,
            consumer.clone(),
            worker.clone(),
            heartbeats.clone(),
            stop.clone(),
        );
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                let _ = p.run_once().await;
                if !wp.load(Ordering::SeqCst) {
                    let _ = w.run_once().await;
                }
                let _ = p.run_once().await;
                if hb.load(Ordering::SeqCst) {
                    let _ = pubr.publish_once().await;
                }
                let _ = c.poll_once().await;
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
    };
    let env = Env {
        t: Some(t),
        az,
        rs,
        id,
        ops,
        _dir: dir,
        kms,
        router,
        api,
        gate,
        consumer,
        projector,
        worker,
        svc,
        admin,
        auth,
        tenant,
        notifier,
        heartbeats,
        worker_paused,
        stop,
        bg: Some(bg),
    };
    env.until("node fresh", || async { env.consumer.is_fresh() })
        .await;
    Some(env)
}

impl Env {
    pub async fn cleanup(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(bg) = self.bg.take() {
            let _ = bg.await;
        }
        if let Some(t) = self.t.take() {
            t.cleanup().await;
        }
    }

    /// Poll `f` until true (10 s).
    pub async fn until<F, Fut>(&self, what: &str, f: F)
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let start = Instant::now();
        while !f().await {
            assert!(
                start.elapsed() < Duration::from_secs(15),
                "timed out: {what}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// An active member of `tenant`.
    pub async fn member(&self, tenant: TenantId, login: &str) -> UserId {
        let u = self
            .admin
            .create_user(
                tenant,
                NewUser {
                    login: login.into(),
                    kind: UserKind::Member,
                    display_name: None,
                },
            )
            .await
            .unwrap()
            .user_id;
        self.id_event(
            tenant,
            cs_identity::events::USER_ENABLED,
            u,
            &cs_identity::events::UserEnabled {
                tenant_id: tenant,
                user_id: u,
                status: "active".into(),
                version: 2,
                via: "test".into(),
            },
            true,
        )
        .await;
        u
    }

    /// Append an identity event (optionally activating the user in the same transaction).
    pub async fn id_event<P: serde::Serialize + Clone + Send + Sync + 'static>(
        &self,
        tenant: TenantId,
        event_type: &'static str,
        u: UserId,
        payload: &P,
        activate: bool,
    ) {
        let p = payload.clone();
        self.id
            .transaction(move |tx| {
                let p = p.clone();
                Box::pin(async move {
                    if activate {
                        sqlx::query(
                            "UPDATE users SET status = 'active', version = version + 1 WHERE tenant_id = $1 AND user_id = $2",
                        )
                        .bind(tenant.as_uuid())
                        .bind(u.as_uuid())
                        .execute(tx.conn())
                        .await?;
                    }
                    Outbox::append(
                        tx,
                        NewEvent {
                            tenant_id: Some(tenant),
                            event_type,
                            event_version: 1,
                            partition_key: u.into_uuid(),
                            payload: &p,
                        },
                    )
                    .await?;
                    Ok(())
                })
            })
            .await
            .unwrap();
    }

    /// A bearer access token for `u` (a real M1 session).
    pub async fn token(&self, tenant: TenantId, u: UserId) -> String {
        let nt = self
            .id
            .transaction(move |tx| {
                Box::pin(async move {
                    create_session(
                        tx,
                        tenant,
                        u,
                        NewSession {
                            amr: vec!["pwd"],
                            ..NewSession::default()
                        },
                        SessionPolicy::default(),
                    )
                    .await
                })
            })
            .await
            .unwrap();
        self.auth.access_tokens().sign(nt.claims).await.unwrap()
    }

    pub async fn call(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: Option<Value>,
        extra: &[(&str, &str)],
    ) -> Resp {
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {token}"));
        for (k, v) in extra {
            b = b.header(*k, *v);
        }
        let req = match body {
            Some(v) => b
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&v).unwrap()))
                .unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let raw = resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        let json = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        Resp {
            status,
            headers,
            raw,
            json,
        }
    }

    /// The caller's personal space ID (created by the resources worker after user creation).
    pub async fn personal_space(&self, token: &str) -> String {
        let mut found = String::new();
        let start = Instant::now();
        while found.is_empty() {
            let r = self
                .call(Method::GET, "/api/v2/spaces", token, None, &[])
                .await;
            if r.status == StatusCode::OK {
                for it in r.json["items"].as_array().cloned().unwrap_or_default() {
                    if it["space_kind"] == "personal" {
                        found = it["id"].as_str().unwrap().to_owned();
                    }
                }
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "no personal space: {} {}",
                r.status,
                r.json
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        found
    }

    /// Create a resource as `token` (fresh key); returns the response.
    pub async fn create(&self, token: &str, parent: &str, ty: &str, name: &str) -> Resp {
        let key = cs_common::id::ResourceId::generate().unwrap().to_string();
        self.call(
            Method::POST,
            "/api/v2/resources",
            token,
            Some(serde_json::json!({"type": ty, "parent": parent, "name": name})),
            &[("idempotency-key", &key)],
        )
        .await
    }
}

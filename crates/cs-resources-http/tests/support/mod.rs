//! The API on real databases, with the projection kept up by a task, and users who are signed in.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use cs_api::ApiState;
use cs_authz::context::Contexts;
use cs_authz::decision::{Currency, Decisions};
use cs_authz::feed::Sequencer;
use cs_authz::keys::{self, Keyring, LISTING_CURSOR};
use cs_authz::listing::Listings;
use cs_authz::updater::{Provision, Provisioner, SourceDomain, Updater};
use cs_authz::write::Writes;
use cs_authz::writer::Writer;
use cs_common::config::{Policy, PolicyKey};
use cs_common::error::Error;
use cs_common::id::{ResourceId, SessionId, TenantId, UserId, new_v7};
use cs_common::vector::DomainId;
use cs_db::migrate::{Migrator, common_migrations};
use cs_db::testing::TestDomains;
use cs_identity::admin::{IdentityAdmin, NewUser, UserKind};
use cs_identity::auth::AuthService;
use cs_identity::jws::AccessClaims;
use cs_identity::session::SessionPolicy;
use cs_kms::{Kms, LocalSoftwareKms};
use cs_ops::saga::SagaExecutor;
use cs_resources::bulk_move::BulkMoveSaga;
use cs_resources::creation::CreationSaga;
use cs_resources::folder::BucketingPolicy;
use cs_resources::provisioning::{self, ProvisioningSaga};
use cs_resources_http::Services;
use cs_resources_http::services::Limits;
use futures::future::BoxFuture;
use http_body_util::BodyExt;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, OwnedMutexGuard};
use tokio::task::JoinHandle;
use tower::ServiceExt;
use uuid::Uuid;

const DOMAIN: &str = "cloud.example";
/// Larger than any wait of a test, so that a slow database fails no assertion.
const WAIT: Duration = Duration::from_secs(30);

/// Does what the control role does with the events, at once.
struct Now {
    executor: Arc<SagaExecutor>,
}

impl Provisioner for Now {
    fn request(&self, work: Provision) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async move {
            let executor = &self.executor;
            match work {
                Provision::TenantResource(tenant) => {
                    provisioning::bootstrap_tenant(executor, tenant).await?;
                }
                Provision::PersonalSpace(tenant, user) => {
                    provisioning::provision_personal_space(executor, tenant, user).await?;
                }
                Provision::FirstAdmin(..) | Provision::MoreBuckets(..) => {}
            }
            Ok(())
        })
    }
}

pub struct Api {
    pub domains: TestDomains,
    pub admin: IdentityAdmin,
    pub auth: Arc<AuthService>,
    pub executor: Arc<SagaExecutor>,
    pub tenant: TenantId,
    router: Router,
    projection: JoinHandle<()>,
    turn: Arc<Mutex<()>>,
    /// The last consistency token of each access token, as a client keeps it.
    seen: std::sync::Mutex<HashMap<String, String>>,
    _keys: tempfile::TempDir,
}

/// A signed-in user.
#[derive(Clone)]
pub struct User {
    pub id: UserId,
    pub session: Uuid,
    pub token: String,
}

pub struct Answer {
    pub status: StatusCode,
    pub context: Option<String>,
    pub body: Value,
}

impl Answer {
    /// The body of an answer with this status.
    pub fn ok(self, status: u16) -> Value {
        assert_eq!(self.status.as_u16(), status, "{}", self.body);
        self.body
    }

    /// The first field code, or else the code, of a problem.
    pub fn problem(&self) -> &str {
        let field = &self.body["errors"][0]["code"];
        field
            .as_str()
            .or(self.body["code"].as_str())
            .unwrap_or("no problem")
    }
}

/// A request being put together.
pub struct Call<'a> {
    api: &'a Api,
    method: &'static str,
    path: String,
    headers: Vec<(&'static str, String)>,
    body: Option<Value>,
    token: Option<String>,
}

impl Call<'_> {
    pub fn by(self, user: &User) -> Self {
        self.with_token(&user.token)
    }

    pub fn with_token(mut self, token: &str) -> Self {
        self.token = Some(token.to_owned());
        self.headers
            .push(("authorization", format!("Bearer {token}")));
        self
    }

    pub fn body(mut self, body: Value) -> Self {
        self.body = Some(body);
        self
    }

    pub fn key(mut self, key: &str) -> Self {
        self.headers.push(("idempotency-key", key.to_owned()));
        self
    }

    pub fn version(mut self, resource: &Value) -> Self {
        let version = resource["version"].as_i64().expect("a version");
        self.headers.push(("if-match", format!("\"{version}\"")));
        self
    }

    /// Continue from this token and not from the last one of the client.
    pub fn after(mut self, context: &str) -> Self {
        self.headers
            .push(("cs-consistency-token", context.to_owned()));
        self
    }

    pub async fn send(mut self) -> Answer {
        let token = self.token.take().unwrap_or_default();
        if !self
            .headers
            .iter()
            .any(|one| one.0 == "cs-consistency-token")
        {
            let last = self.api.seen.lock().unwrap().get(&token).cloned();
            let last = last.map(|last| ("cs-consistency-token", last));
            self.headers.extend(last);
        }
        let mut request = Request::builder()
            .method(self.method)
            .uri(format!("/api/v2{}", self.path));
        for (name, value) in self.headers {
            request = request.header(name, value);
        }
        let body = match self.body {
            Some(body) => {
                request = request.header("content-type", "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let request = request.body(body).unwrap();
        let response: Response<Body> = self.api.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let context = response.headers().get("cs-consistency-token");
        let context = context.map(|value| value.to_str().unwrap().to_owned());
        if let Some(context) = context.clone().filter(|_| !token.is_empty()) {
            self.api.seen.lock().unwrap().insert(token, context);
        }
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = match bytes.is_empty() {
            true => Value::Null,
            false => serde_json::from_slice(&bytes).unwrap(),
        };
        Answer {
            status,
            context,
            body,
        }
    }
}

impl Api {
    pub async fn new() -> Option<Self> {
        // Shown for a failed test.
        let _ = tracing_subscriber::fmt().with_test_writer().try_init();
        let all = [
            DomainId::Identity,
            DomainId::Resources,
            DomainId::Authz,
            DomainId::Operations,
        ];
        let domains = TestDomains::create(&all).await?;
        for (domain, own) in [
            (DomainId::Identity, cs_identity::migrations().unwrap()),
            (DomainId::Resources, cs_resources::migrations().unwrap()),
            (DomainId::Authz, cs_authz::migrations().unwrap()),
            (DomainId::Operations, cs_ops::migrations().unwrap()),
        ] {
            let set = common_migrations().unwrap().merge(own).unwrap();
            Migrator::run(domains.pool(&domain), &set).await.unwrap();
        }
        let key_dir = tempfile::tempdir().unwrap();
        let kms = LocalSoftwareKms::init(&key_dir.path().join("root.key"), None).unwrap();
        let kms: Arc<dyn Kms> = Arc::new(kms);
        let policy = Policy::default();
        let cluster = ResourceId::generate().unwrap().into_uuid();
        let source = |domain: DomainId| SourceDomain {
            pool: domains.pool(&domain).clone(),
            cluster_id: cluster,
            domain,
        };
        let identity = domains.pool(&DomainId::Identity).clone();
        let authz = domains.pool(&DomainId::Authz).clone();
        let writer = Writer::claim(&authz, cluster, cluster, None).await;
        let writer = writer.unwrap().unwrap();
        let day = Duration::from_secs(86_400);
        keys::maintain(writer, &authz, kms.as_ref(), LISTING_CURSOR, day)
            .await
            .unwrap();

        // The test's updater proves nothing about its age, so decisions go by positions alone.
        let decisions = Decisions::new(authz.clone(), Currency::WriteHeads, WAIT);
        let writes = Arc::new(Writes::new(
            decisions.clone(),
            source(DomainId::Identity),
            source(DomainId::Resources),
            WAIT,
        ));
        let bucketing = BucketingPolicy::from_policy(&policy);
        let pools = all
            .iter()
            .map(|one| (one.clone(), domains.pool(one).clone()));
        let operations = domains.pool(&DomainId::Operations).clone();
        let mut executor = SagaExecutor::new(operations, pools.collect());
        executor
            .register(Arc::new(CreationSaga {
                bucketing,
                authorizer: writes.clone(),
            }))
            .unwrap();
        executor
            .register(Arc::new(BulkMoveSaga {
                bucketing,
                authorizer: writes.clone(),
            }))
            .unwrap();
        for saga in [
            ProvisioningSaga::tenant_bootstrap(bucketing),
            ProvisioningSaga::personal_space(bucketing),
        ] {
            executor.register(Arc::new(saga)).unwrap();
        }
        let executor = Arc::new(executor);

        let sessions = SessionPolicy::from_policy(&policy);
        let auth = AuthService::new(identity.clone(), kms.clone(), DOMAIN, sessions);
        let auth = Arc::new(auth);
        let admin = IdentityAdmin::with_policy(identity, &policy).unwrap();
        let services = Services {
            auth: auth.clone(),
            admin: admin.clone(),
            decisions: decisions.clone(),
            writes,
            contexts: Contexts::new(authz.clone(), kms.clone(), DOMAIN, day, 2_048),
            listings: Listings::new(
                decisions,
                domains.pool(&DomainId::Resources).clone(),
                Arc::new(Keyring::new(authz.clone(), kms.clone(), LISTING_CURSOR)),
                2_000,
                day,
            ),
            executor: executor.clone(),
            resources: source(DomainId::Resources),
            bucketing,
            limits: Limits::new(&policy, 1, None).unwrap(),
            idempotency_retention_hours: policy.get(PolicyKey::IdempotencyRetentionHours),
            deployment_domain: DOMAIN.to_owned(),
            link_token_lifetime_secs: 900,
            saga_wait: WAIT,
        };
        let state = ApiState::new(DOMAIN, Vec::new(), WAIT);
        let routes = cs_resources_http::routes(Arc::new(services));
        let router = cs_api::with_middleware(routes, state, 1 << 20);

        let sequencer = Sequencer::new(writer, kms).await.unwrap();
        let mut updater = Updater::new(
            writer,
            authz,
            vec![source(DomainId::Identity), source(DomainId::Resources)],
            sequencer,
            Arc::new(Now {
                executor: executor.clone(),
            }),
            WAIT,
        );
        let turn = Arc::new(Mutex::new(()));
        let gate = turn.clone();
        let projection = tokio::spawn(async move {
            loop {
                let running = gate.lock().await;
                let cycle = updater.cycle(WAIT).await.expect("projection");
                drop(running);
                if cycle.applied == 0 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        });
        let tenant = admin.create_tenant("Acme").await.unwrap().tenant_id;
        let resources = domains.pool(&DomainId::Resources);
        while provisioning::tenant_resource(resources, tenant)
            .await
            .unwrap()
            .is_none()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Some(Self {
            domains,
            admin,
            auth,
            executor,
            tenant,
            router,
            projection,
            turn,
            seen: std::sync::Mutex::default(),
            _keys: key_dir,
        })
    }

    /// The projection stands still until the guard is dropped.
    pub async fn hold_projection(&self) -> OwnedMutexGuard<()> {
        self.turn.clone().lock_owned().await
    }

    pub async fn cleanup(self) {
        self.projection.abort();
        let _ = self.projection.await;
        self.domains.cleanup().await;
    }

    pub fn call(&self, method: &'static str, path: impl Into<String>) -> Call<'_> {
        Call {
            api: self,
            method,
            path: path.into(),
            headers: Vec::new(),
            body: None,
            token: None,
        }
    }

    /// A user with an active account and a session, whose last strong authentication was just now.
    pub async fn user(&self, login: &str, kind: UserKind) -> User {
        let new = NewUser {
            login: login.into(),
            kind,
            display_name: None,
        };
        let id = self
            .admin
            .create_user(self.tenant, new)
            .await
            .unwrap()
            .user_id;
        // Sign-in itself is tested with the identity domain.
        let email = format!("{login}@example.com");
        let set = self.admin.set_email(self.tenant, id, &email, true);
        set.await.unwrap();
        let session = SessionId::generate().unwrap().into_uuid();
        let (tenant, user) = (self.tenant.into_uuid(), id.into_uuid());
        let identity = self.domains.pool(&DomainId::Identity);
        let active = identity.transaction(move |tx| {
            Box::pin(async move {
                sqlx::query("UPDATE users SET status = 'active' WHERE tenant_id = $1 AND user_id = $2")
                    .bind(tenant)
                    .bind(user)
                    .execute(tx.conn())
                    .await?;
                sqlx::query(
                    "INSERT INTO sessions (tenant_id, session_id, user_id, state, amr, auth_time, \
                     last_strong_auth_at, idle_expires_at, absolute_expires_at, generation, version) \
                     VALUES ($1, $2, $3, 'active', ARRAY['opaque'], now(), now(), \
                     now() + interval '1 hour', now() + interval '1 hour', 1, 1)",
                )
                .bind(tenant)
                .bind(session)
                .bind(user)
                .execute(tx.conn())
                .await?;
                Ok(())
            })
        });
        active.await.unwrap();
        // Now the event of an update carries the new status.
        let set = self.admin.set_email(self.tenant, id, &email, true);
        set.await.unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let now = i64::try_from(now).unwrap();
        let claims = AccessClaims {
            iss: String::new(),
            aud: String::new(),
            sub: id.to_string(),
            tid: self.tenant.to_string(),
            sid: session.to_string(),
            sgen: 1,
            amr: vec!["opaque".into()],
            auth_time: now,
            iat: now,
            exp: now + 3_600,
            jti: new_v7().unwrap().to_string(),
            cnf: None,
            scp: None,
            av: None,
        };
        let token = self.auth.access_tokens().sign(claims).await.unwrap();
        User { id, session, token }
    }

    /// The last strong authentication of `user` was long ago.
    pub async fn make_stale(&self, user: &User) {
        let sql = "UPDATE sessions SET last_strong_auth_at = now() - interval '1 day' \
                   WHERE session_id = $1";
        self.change_session(user, sql).await;
    }

    /// Without its event: only what reads the session itself can notice.
    pub async fn end_session(&self, user: &User) {
        let sql = "UPDATE sessions SET state = 'revoked' WHERE session_id = $1";
        self.change_session(user, sql).await;
    }

    async fn change_session(&self, user: &User, sql: &'static str) {
        let session = user.session;
        let identity = self.domains.pool(&DomainId::Identity);
        let changed = identity.transaction(move |tx| {
            Box::pin(async move {
                sqlx::query(sql).bind(session).execute(tx.conn()).await?;
                Ok(())
            })
        });
        changed.await.unwrap();
    }

    pub async fn make_admin(&self, user: &User) {
        let bucketing = BucketingPolicy::from_policy(&Policy::default());
        let resources = self.domains.pool(&DomainId::Resources);
        let granted = provisioning::grant_admin(resources, bucketing, self.tenant, user.id);
        assert!(granted.await.unwrap());
    }

    /// A shared space of `user`.
    pub async fn space(&self, user: &User, name: &str) -> Value {
        let body = serde_json::json!({ "name": name });
        let key = new_v7().unwrap().to_string();
        let made = self.call("POST", "/spaces").by(user).key(&key).body(body);
        made.send().await.ok(201)
    }

    pub async fn folder(&self, user: &User, parent: &Value, name: &str) -> Value {
        let body = serde_json::json!({
            "parent_id": parent["id"], "type": "drive.folder", "name": name,
        });
        let key = new_v7().unwrap().to_string();
        let made = self
            .call("POST", "/resources")
            .by(user)
            .key(&key)
            .body(body);
        made.send().await.ok(201)
    }

    pub async fn share(&self, by: &User, resource: &Value, with: &User, role: &str) -> Value {
        let body = serde_json::json!({
            "subject": { "kind": "user", "id": with.id }, "role": role,
        });
        let path = format!("{}/shares", path(resource));
        self.call("POST", path)
            .by(by)
            .body(body)
            .send()
            .await
            .ok(201)
    }
}

pub fn path(resource: &Value) -> String {
    format!("/resources/{}", resource["id"].as_str().expect("an ID"))
}

/// The consistency token of a write.
pub fn context(answer: &Value) -> &str {
    answer["consistency_token"]
        .as_str()
        .expect("a consistency token")
}

pub fn names(page: &Value) -> Vec<&str> {
    let items = page["items"].as_array().expect("items").iter();
    items.map(|item| item["name"].as_str().unwrap()).collect()
}

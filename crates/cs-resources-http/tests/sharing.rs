//! HTTP-level DB tests of slice B4b (M2 contract §8, §10, §12, §17; rev 12 (1)): shares,
//! guests, link shares, the admin API, the directory, the `av` epoch floor and the subtree
//! purge re-authorization, against the real router, gate, projector and workers.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use axum::http::{Method, StatusCode};
use common::{Env, Resp, S, setup};
use cs_common::id::{PrincipalId, ResourceId, SessionId, TenantId, UserId};
use serde_json::{Value, json};
use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use uuid::Uuid;

// ---------------------------------------------------------------------------------------------
// Log capture (the [R1] scan covers logs too)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;
    fn make_writer(&'a self) -> LogBuf {
        self.clone()
    }
}

fn logs() -> &'static LogBuf {
    static L: OnceLock<LogBuf> = OnceLock::new();
    L.get_or_init(|| {
        let b = LogBuf::default();
        let _ = tracing_subscriber::fmt()
            .with_writer(b.clone())
            .with_max_level(tracing::Level::DEBUG)
            .try_init();
        b
    })
}

fn log_text() -> String {
    String::from_utf8_lossy(&logs().0.lock().unwrap()).into_owned()
}

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

fn key() -> String {
    ResourceId::generate().unwrap().to_string()
}

/// Call until the answer is not a retryable `unavailable` (projection catching up), with the
/// same idempotency key every time.
async fn settle(
    env: &Env,
    m: Method,
    path: &str,
    token: &str,
    body: Option<Value>,
    extra: &[(&str, &str)],
) -> Resp {
    let start = Instant::now();
    loop {
        let r = env.call(m.clone(), path, token, body.clone(), extra).await;
        if r.status != StatusCode::SERVICE_UNAVAILABLE || start.elapsed() > Duration::from_secs(15)
        {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn write(env: &Env, m: Method, path: &str, token: &str, body: Option<Value>) -> Resp {
    let k = key();
    settle(env, m, path, token, body, &[("idempotency-key", &k)]).await
}

/// Poll a GET until it answers `want` (or fail after `limit`); returns the elapsed time.
async fn until_status(
    env: &Env,
    path: &str,
    token: &str,
    want: StatusCode,
    limit: Duration,
) -> Duration {
    let start = Instant::now();
    loop {
        let r = env.call(Method::GET, path, token, None, &[]).await;
        if r.status == want {
            return start.elapsed();
        }
        assert!(
            start.elapsed() < limit,
            "{path}: wanted {want}, last {} {}",
            r.status,
            r.json
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn tenant_res(t: TenantId) -> ResourceId {
    ResourceId::from_uuid(t.into_uuid()).unwrap()
}

/// A member with `admin` on core.tenant, and its token.
async fn admin(env: &Env, login: &str) -> (UserId, String) {
    let u = env.member(env.tenant, login).await;
    let t = env.token(env.tenant, u).await;
    env.until("tenant resource", || async {
        env.svc
            .get(env.tenant, tenant_res(env.tenant))
            .await
            .is_ok()
    })
    .await;
    env.svc
        .grant_tenant_admin(
            env.tenant,
            u,
            PrincipalId::from_uuid(u.into_uuid()).unwrap(),
        )
        .await
        .unwrap();
    (u, t)
}

async fn set_policy(env: &Env, admin_token: &str, p: Value) {
    let r = write(
        env,
        Method::PATCH,
        "/api/v2/admin/policies",
        admin_token,
        Some(p),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
}

async fn folder(env: &Env, token: &str, parent: &str, name: &str) -> String {
    let r = env.create(token, parent, "devfixture.folder", name).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    r.s("id")
}

async fn share_user(env: &Env, token: &str, res: &str, user: UserId, role: &str) -> Resp {
    write(
        env,
        Method::POST,
        &format!("/api/v2/resources/{res}/shares"),
        token,
        Some(json!({"subject": {"user": user.to_string()}, "role": role})),
    )
    .await
}

/// A `not_found` body without its per-request members.
fn problem_shape(r: &Resp) -> Value {
    let mut v = r.json.clone();
    if let Value::Object(m) = &mut v {
        m.remove("request_id");
        m.remove("instance");
    }
    v
}

async fn session_of(env: &Env, token: &str) -> SessionId {
    let now = cs_identity::auth::unix_now();
    let c = env.auth.access_tokens().verify(token, now).await.unwrap();
    SessionId::from_uuid(Uuid::parse_str(&c.sid).unwrap()).unwrap()
}

// ---------------------------------------------------------------------------------------------
// Shares
// ---------------------------------------------------------------------------------------------

/// §8.1: a share grants within the bound; a revocation denies within S; `role_above_own`;
/// `would_lock_out`; callers with only `view` list their own grant only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shares_grant_revoke_roles_and_inheritance() {
    let Some(env) = setup().await else { return };
    let alice = env.member(env.tenant, "alice@example.test").await;
    let bob = env.member(env.tenant, "bob@example.test").await;
    let carol = env.member(env.tenant, "carol@example.test").await;
    let (ta, tb, tc) = (
        env.token(env.tenant, alice).await,
        env.token(env.tenant, bob).await,
        env.token(env.tenant, carol).await,
    );
    let space = env.personal_space(&ta).await;
    let f = folder(&env, &ta, &space, "Team").await;
    let child = folder(&env, &ta, &f, "Child").await;
    let path = format!("/api/v2/resources/{child}");
    // Bob cannot see it before the share.
    let r = settle(&env, Method::GET, &path, &tb, None, &[]).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // Grant: Manager on the parent folder; Bob views the child through inheritance.
    let s = share_user(&env, &ta, &f, bob, "Manager").await;
    assert_eq!(s.status, StatusCode::CREATED, "{}", s.json);
    assert!(s.token().is_some());
    let share_id = s.s("share_id");
    let granted = until_status(&env, &path, &tb, StatusCode::OK, S * 3).await;
    // Bob (Manager) cannot grant Owner (role_above_own) but can grant Viewer.
    let r = share_user(&env, &tb, &f, carol, "Owner").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    assert!(r.detail_codes().contains(&"role_above_own".to_owned()));
    let r = share_user(&env, &tb, &f, carol, "Viewer").await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    // Carol (view only) lists her own grant only; Bob lists all.
    until_status(
        &env,
        &format!("/api/v2/resources/{f}"),
        &tc,
        StatusCode::OK,
        S * 3,
    )
    .await;
    let l = settle(
        &env,
        Method::GET,
        &format!("/api/v2/resources/{f}/shares"),
        &tc,
        None,
        &[],
    )
    .await;
    assert_eq!(l.status, StatusCode::OK, "{}", l.json);
    let items = l.json["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["subject"]["id"], carol.to_string());
    let l = settle(
        &env,
        Method::GET,
        &format!("/api/v2/resources/{f}/shares"),
        &tb,
        None,
        &[],
    )
    .await;
    assert_eq!(l.json["items"].as_array().unwrap().len(), 2);
    // would_lock_out: Bob's `share` on the child comes only through the parent.
    let inh = format!("/api/v2/resources/{child}/inheritance");
    let r = write(
        &env,
        Method::PUT,
        &inh,
        &tb,
        Some(json!({"inherit": false})),
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json);
    assert!(r.detail_codes().contains(&"would_lock_out".to_owned()));
    // Alice owns the child directly: she may break inheritance; Bob loses the child.
    let r = write(
        &env,
        Method::PUT,
        &inh,
        &ta,
        Some(json!({"inherit": false})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["inherit"], false);
    until_status(&env, &path, &tb, StatusCode::NOT_FOUND, S).await;
    let r = write(&env, Method::PUT, &inh, &ta, Some(json!({"inherit": true}))).await;
    assert_eq!(r.status, StatusCode::OK);
    until_status(&env, &path, &tb, StatusCode::OK, S * 3).await;
    // Revoke: Bob loses access within S.
    let r = write(
        &env,
        Method::DELETE,
        &format!("/api/v2/resources/{f}/shares/{share_id}"),
        &ta,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["state"], "revoked");
    let revoked = until_status(&env, &path, &tb, StatusCode::NOT_FOUND, S).await;
    eprintln!("share granted after {granted:?}, revoked after {revoked:?}");
    env.cleanup().await;
}

// ---------------------------------------------------------------------------------------------
// External sharing (§8.2)
// ---------------------------------------------------------------------------------------------

/// [R14] one response shape for member and non-member addresses; [R1] no invitation link in
/// responses, idempotency records, saga receipts or logs; the link reaches only the notifier.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn share_to_email_is_uniform_and_never_leaks_the_invitation() {
    let _ = logs();
    let Some(env) = setup().await else { return };
    let (_, ta) = admin(&env, "admin@example.test").await;
    let bob = env.member(env.tenant, "bob@example.test").await;
    let space = env.personal_space(&ta).await;
    let f = folder(&env, &ta, &space, "Shared").await;
    let path = format!("/api/v2/resources/{f}/shares");
    // Disabled (default): non-members are rejected in the same shape.
    let r = write(
        &env,
        Method::POST,
        &path,
        &ta,
        Some(json!({"subject": {"email": "Outsider@Example.ORG"}, "role": "Viewer"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    assert_eq!(r.json["state"], "rejected");
    assert_eq!(r.json["invite"], "none");
    set_policy(&env, &ta, json!({"external_sharing": "allowed"})).await;
    let mut shapes = Vec::new();
    let mut raws = Vec::new();
    for email in ["bob@example.test", "guest@example.org"] {
        let k = key();
        let body = json!({"subject": {"email": email}, "role": "Viewer"});
        let r = settle(
            &env,
            Method::POST,
            &path,
            &ta,
            Some(body.clone()),
            &[("idempotency-key", &k)],
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{email}: {}", r.json);
        // Replay: same status and body apart from the re-signed token.
        let again = settle(
            &env,
            Method::POST,
            &path,
            &ta,
            Some(body),
            &[("idempotency-key", &k)],
        )
        .await;
        assert_eq!(again.status, StatusCode::CREATED);
        assert_eq!(again.json["share_id"], r.json["share_id"]);
        raws.push(String::from_utf8_lossy(&r.raw).into_owned());
        raws.push(String::from_utf8_lossy(&again.raw).into_owned());
        let mut v = r.json.clone();
        let m = v.as_object_mut().unwrap();
        m.remove("share_id");
        m.remove("consistency_token");
        m.insert("subject".into(), json!({}));
        shapes.push(v);
    }
    assert_eq!(shapes[0], shapes[1], "member and non-member answers differ");
    assert_eq!(shapes[0]["invite"], "sent");
    // The invitation went to the notifier only.
    // The saga's node hands the link to its notifier after commit (asynchronously).
    env.until("invitation handed to the notifier", || async {
        !env.notifier.sent.lock().unwrap().is_empty()
    })
    .await;
    let sent = env.notifier.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].0, "guest@example.org");
    let link = sent[0].1.clone();
    let secret = link.rsplit('.').next().unwrap().to_owned();
    // Resend mints a new link and invalidates the previous one (never in the response).
    let guest_share = {
        let l = settle(&env, Method::GET, &path, &ta, None, &[]).await;
        l.json["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["subject"]["id"] != json!(bob.to_string()) && s["state"] == "active")
            .map(|s| s["share_id"].as_str().unwrap().to_owned())
            .unwrap()
    };
    let r = write(
        &env,
        Method::POST,
        &format!("{path}/{guest_share}:resend-invite"),
        &ta,
        None,
    )
    .await;
    raws.push(String::from_utf8_lossy(&r.raw).into_owned());
    let sent = env.notifier.sent.lock().unwrap().clone();
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json);
    assert_eq!(r.json["invite"], "sent");
    assert_eq!(sent.len(), 2);
    let secrets = vec![secret, sent[1].1.rsplit('.').next().unwrap().to_owned()];
    // Scan responses, idempotency records, saga records and receipts, and logs.
    let mut stored = Vec::new();
    for pool in [&env.rs, &env.id, &env.ops] {
        let rows: Vec<Vec<u8>> = pool
            .transaction(|tx| {
                Box::pin(async move {
                    Ok(sqlx::query_scalar(
                        "SELECT COALESCE(response, ''::bytea) FROM idempotency_records",
                    )
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await
            .unwrap_or_default();
        stored.extend(rows);
        let rows: Vec<Vec<u8>> = pool
            .transaction(|tx| {
                Box::pin(async move {
                    Ok(sqlx::query_scalar("SELECT result FROM saga_step_receipts")
                        .fetch_all(tx.conn())
                        .await?)
                })
            })
            .await
            .unwrap_or_default();
        stored.extend(rows);
    }
    let sagas: Vec<Vec<u8>> = env
        .ops
        .transaction(|tx| {
            Box::pin(async move {
                Ok(sqlx::query_scalar("SELECT steps FROM sagas")
                    .fetch_all(tx.conn())
                    .await?)
            })
        })
        .await
        .unwrap();
    assert!(!sagas.is_empty(), "the guest-share saga ran");
    stored.extend(sagas);
    let logs = log_text();
    for s in &secrets {
        for r in &raws {
            assert!(!r.contains(s.as_str()), "invitation in a response");
        }
        for b in &stored {
            assert!(
                !String::from_utf8_lossy(b).contains(s.as_str()),
                "invitation in a stored record"
            );
        }
        assert!(!logs.contains(s.as_str()), "invitation in the logs");
    }
    env.cleanup().await;
}

// ---------------------------------------------------------------------------------------------
// Link shares (§8.3)
// ---------------------------------------------------------------------------------------------

async fn create_link(env: &Env, token: &str, res: &str, body: Value) -> Resp {
    write(
        env,
        Method::POST,
        &format!("/api/v2/resources/{res}/links"),
        token,
        Some(body),
    )
    .await
}

async fn resolve(env: &Env, token: Option<&str>, link: &str, pw: Option<&str>) -> Resp {
    let mut body = json!({"token": link});
    if let Some(p) = pw {
        body["password"] = json!(p);
    }
    match token {
        Some(t) => {
            env.call(Method::POST, "/api/v2/links/resolve", t, Some(body), &[])
                .await
        }
        None => {
            // No Authorization header.
            let req = axum::http::Request::builder()
                .method(Method::POST)
                .uri("/api/v2/links/resolve")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap();
            use http_body_util::BodyExt;
            use tower::ServiceExt;
            let resp = env.router.clone().oneshot(req).await.unwrap();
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
    }
}

/// Unknown, revoked, expired, suspended and wrong-password links: one identical `not_found`;
/// link and access tokens never verify as each other; link principals are capped; a foreign
/// tenant's user gets `not_found`; tenant-audience link tokens die with the session; policy
/// tightening suspends links within S.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_resolve_cap_and_revocation() {
    let Some(env) = setup().await else { return };
    let (_, ta) = admin(&env, "owner@example.test").await;
    let bob = env.member(env.tenant, "bob@example.test").await;
    let tb = env.token(env.tenant, bob).await;
    let space = env.personal_space(&ta).await;
    let f = folder(&env, &ta, &space, "Linked").await;
    set_policy(&env, &ta, json!({"link_sharing": "anyone"})).await;
    // Anyone-link, Editor, password protected.
    let l = create_link(
        &env,
        &ta,
        &f,
        json!({"role": "Editor", "audience": "anyone", "password": "correct horse"}),
    )
    .await;
    assert_eq!(l.status, StatusCode::CREATED, "{}", l.json);
    let token = l.s("token");
    assert!(token.starts_with("ls1."));
    let link_id = l.s("link_share_id");
    // Manager links are refused.
    let r = create_link(&env, &ta, &f, json!({"role": "Manager"})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Resolve: right password → link token.
    let ok = resolve(&env, None, &token, Some("correct horse")).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.json);
    let lt = ok.s("link_token");
    let fpath = format!("/api/v2/resources/{f}");
    until_status(&env, &fpath, &lt, StatusCode::OK, S * 3).await;
    // Token separation (M1 rev 17 (b)).
    let now = cs_identity::auth::unix_now();
    assert!(env.auth.access_tokens().verify(&lt, now).await.is_err());
    assert!(env.api.sharing.links.verify(&ta, now).await.is_err());
    assert!(env.api.sharing.links.verify(&lt, now).await.is_ok());
    // [R6] cap: no create, move, trash or share.
    let r = env.create(&lt, &f, "devfixture.item", "x").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    let item = env.create(&ta, &f, "devfixture.item", "item").await.s("id");
    until_status(
        &env,
        &format!("/api/v2/resources/{item}"),
        &lt,
        StatusCode::OK,
        S * 3,
    )
    .await;
    let r = write(
        &env,
        Method::POST,
        &format!("/api/v2/resources/{item}:move"),
        &lt,
        Some(json!({"parent": space})),
    )
    .await;
    assert!(
        matches!(r.status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
        "{}",
        r.json
    );
    let r = write(
        &env,
        Method::POST,
        &format!("/api/v2/resources/{item}:trash"),
        &lt,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    let r = share_user(&env, &lt, &f, bob, "Viewer").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    // Editor links may edit existing resources.
    let r = write(
        &env,
        Method::PATCH,
        &format!("/api/v2/resources/{item}"),
        &lt,
        Some(json!({"name": "renamed"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    // Uniform not_found: unknown, wrong password, suspended, expired, revoked.
    let unknown = {
        let mut t = token.clone();
        t.pop();
        t.push(if token.ends_with('A') { 'Q' } else { 'A' });
        t
    };
    let mut bodies = Vec::new();
    let mut times = Vec::new();
    let mut nf = |r: &Resp, what: &str| {
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{what}: {}", r.json);
        bodies.push((what.to_owned(), problem_shape(r)));
    };
    let t0 = Instant::now();
    let r = resolve(&env, None, &unknown, Some("correct horse")).await;
    times.push(t0.elapsed());
    nf(&r, "unknown");
    let t0 = Instant::now();
    let r = resolve(&env, None, &token, Some("wrong password")).await;
    times.push(t0.elapsed());
    nf(&r, "wrong password");
    let r = resolve(&env, None, "garbage", None).await;
    nf(&r, "malformed");
    // Foreign tenant: a tenant-audience link resolved with another tenant's user token.
    let tl = create_link(
        &env,
        &ta,
        &f,
        json!({"role": "Viewer", "audience": "tenant"}),
    )
    .await;
    let ttoken = tl.s("token");
    let other = env.admin.create_tenant("Other").await.unwrap().tenant_id;
    let eve = env.member(other, "eve@example.test").await;
    let te = env.token(other, eve).await;
    let r = resolve(&env, Some(&te), &ttoken, None).await;
    nf(&r, "foreign tenant user");
    let r = resolve(&env, None, &ttoken, None).await;
    nf(&r, "tenant link without user");
    // Tenant audience with Bob's token: the link token dies with Bob's session.
    let r = resolve(&env, Some(&tb), &ttoken, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let blt = r.s("link_token");
    until_status(&env, &fpath, &blt, StatusCode::OK, S * 3).await;
    let sid = session_of(&env, &tb).await;
    let tenant = env.tenant;
    env.id
        .transaction(move |tx| {
            Box::pin(async move {
                cs_identity::session::revoke_session(tx, tenant, sid, "test").await?;
                Ok(())
            })
        })
        .await
        .unwrap();
    let r = env.call(Method::GET, &fpath, &blt, None, &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.json);
    // Expired.
    let soon = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros()
        + 1_500_000) as i64;
    let el = create_link(
        &env,
        &ta,
        &f,
        json!({"role": "Viewer", "audience": "anyone", "expires_at_us": soon}),
    )
    .await;
    assert_eq!(el.status, StatusCode::CREATED, "{}", el.json);
    tokio::time::sleep(Duration::from_millis(1_600)).await;
    let r = resolve(&env, None, &el.s("token"), None).await;
    nf(&r, "expired");
    // Policy tightening suspends the anyone-link within S (the link token stops working).
    set_policy(&env, &ta, json!({"link_sharing": "tenant"})).await;
    let suspended = until_status(&env, &fpath, &lt, StatusCode::NOT_FOUND, S).await;
    let r = resolve(&env, None, &token, Some("correct horse")).await;
    nf(&r, "suspended");
    set_policy(&env, &ta, json!({"link_sharing": "anyone"})).await;
    // Revoked.
    let r = write(
        &env,
        Method::DELETE,
        &format!("/api/v2/resources/{f}/links/{link_id}"),
        &ta,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let r = resolve(&env, None, &token, Some("correct horse")).await;
    nf(&r, "revoked");
    let first = bodies[0].1.clone();
    for (what, b) in &bodies {
        assert_eq!(*b, first, "{what} differs from unknown");
    }
    // Equal timing: both paths run exactly one Argon2id verification.
    let (a, b) = (times[0].as_secs_f64(), times[1].as_secs_f64());
    assert!(
        a > 0.0 && b > 0.0 && a.max(b) / a.min(b) < 5.0,
        "timing {a} vs {b}"
    );
    eprintln!("link suspended after {suspended:?}");
    env.cleanup().await;
}

// ---------------------------------------------------------------------------------------------
// Admin API (§12)
// ---------------------------------------------------------------------------------------------

/// Admin writes need `administer` and step-up; last_admin; directory guest filtering.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_step_up_last_admin_and_directory() {
    let Some(env) = setup().await else { return };
    let (alice, ta) = admin(&env, "alice@example.test").await;
    let bob = env.member(env.tenant, "bob@example.test").await;
    let tb = env.token(env.tenant, bob).await;
    // Non-admins: permission_denied on reads and writes.
    let r = settle(&env, Method::GET, "/api/v2/admin/policies", &tb, None, &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    let r = write(
        &env,
        Method::PATCH,
        "/api/v2/admin/policies",
        &tb,
        Some(json!({"guest_invite_gc_days": 10})),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Admin reads policies.
    let r = settle(&env, Method::GET, "/api/v2/admin/policies", &ta, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["link_sharing"], "tenant");
    // Out of range is refused.
    let r = write(
        &env,
        Method::PATCH,
        "/api/v2/admin/policies",
        &ta,
        Some(json!({"guest_invite_gc_days": 0})),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Without a recent strong authentication: step_up_required.
    let stale = env.token(env.tenant, alice).await;
    let sid = session_of(&env, &stale).await;
    let tenant = env.tenant;
    env.id
        .transaction(move |tx| {
            Box::pin(async move {
                sqlx::query(
                    "UPDATE sessions SET last_strong_auth_at = now() - interval '1 hour' WHERE tenant_id = $1 AND session_id = $2",
                )
                .bind(tenant.as_uuid())
                .bind(sid.as_uuid())
                .execute(tx.conn())
                .await?;
                Ok(())
            })
        })
        .await
        .unwrap();
    let r = write(
        &env,
        Method::PATCH,
        "/api/v2/admin/policies",
        &stale,
        Some(json!({"guest_invite_gc_days": 10})),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.json);
    assert!(r.detail_codes().contains(&"step_up_required".to_owned()));
    // Missing Idempotency-Key.
    let r = env
        .call(
            Method::PATCH,
            "/api/v2/admin/policies",
            &ta,
            Some(json!({"guest_invite_gc_days": 10})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // last_admin: Alice is the only direct admin.
    let me = format!("/api/v2/admin/roles/admin/user:{alice}");
    let r = write(&env, Method::DELETE, &me, &ta, None).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json);
    assert!(r.detail_codes().contains(&"last_admin".to_owned()));
    let r = write(
        &env,
        Method::POST,
        "/api/v2/admin/roles",
        &ta,
        Some(json!({"role": "admin", "subject": format!("user:{bob}")})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let r = write(&env, Method::DELETE, &me, &ta, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    // Directory: members see everyone; a guest sees only the subjects around what it shares.
    let carol = env.member(env.tenant, "carol@example.test").await;
    let guest = env
        .admin
        .create_user(
            env.tenant,
            cs_identity::admin::NewUser {
                login: "guest@example.org".into(),
                kind: cs_identity::admin::UserKind::Guest,
                display_name: Some("Guest".into()),
            },
        )
        .await
        .unwrap()
        .user_id;
    env.id_event(
        env.tenant,
        cs_identity::events::USER_ENABLED,
        guest,
        &cs_identity::events::UserEnabled {
            tenant_id: env.tenant,
            user_id: guest,
            status: "active".into(),
            version: 2,
            via: "test".into(),
        },
        true,
    )
    .await;
    let tg = env.token(env.tenant, guest).await;
    let ids = |r: &Resp| -> Vec<String> {
        r.json["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let r = settle(&env, Method::GET, "/api/v2/directory/users", &tb, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert!(ids(&r).contains(&carol.to_string()));
    let space = env.personal_space(&tb).await;
    let f = folder(&env, &tb, &space, "ForGuest").await;
    let s = share_user(&env, &tb, &f, guest, "Viewer").await;
    assert_eq!(s.status, StatusCode::CREATED, "{}", s.json);
    until_status(
        &env,
        &format!("/api/v2/resources/{f}"),
        &tg,
        StatusCode::OK,
        S * 3,
    )
    .await;
    let r = settle(&env, Method::GET, "/api/v2/directory/users", &tg, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let seen = ids(&r);
    assert!(seen.contains(&bob.to_string()), "{seen:?}");
    assert!(seen.contains(&guest.to_string()));
    assert!(
        !seen.contains(&carol.to_string()),
        "guest sees an unrelated member"
    );
    let r = settle(
        &env,
        Method::GET,
        &format!("/api/v2/directory/users/{carol}"),
        &tg,
        None,
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // Guests cannot create links.
    let r = create_link(&env, &tg, &f, json!({"role": "Viewer"})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json);
    env.cleanup().await;
}

// ---------------------------------------------------------------------------------------------
// av epoch floor (M1 rev 17) and subtree purge (rev 12 (1))
// ---------------------------------------------------------------------------------------------

/// A token whose `av` exceeds the projection's epoch never evaluates on the older epoch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn av_epoch_floor_and_large_subtree_purge() {
    let Some(env) = setup().await else { return };
    let alice = env.member(env.tenant, "alice@example.test").await;
    let ta = env.token(env.tenant, alice).await;
    let space = env.personal_space(&ta).await;
    let tenant = env.tenant;
    // Tokens issued by the identity service (here: a refresh) carry the epoch pair as `av`.
    let nt0 = env
        .id
        .transaction(move |tx| {
            Box::pin(async move {
                cs_identity::session::create_session(
                    tx,
                    tenant,
                    alice,
                    cs_identity::session::NewSession {
                        amr: vec!["pwd"],
                        ..Default::default()
                    },
                    cs_identity::session::SessionPolicy::default(),
                )
                .await
            })
        })
        .await
        .unwrap();
    let ctx = cs_identity::auth::RequestCtx {
        method: "POST",
        path: "/api/v2/auth/token/refresh",
        dpop: None,
    };
    let refreshed = env
        .auth
        .refresh(nt0.refresh.token.expose_secret(), &key(), &ctx)
        .await
        .unwrap();
    let now = cs_identity::auth::unix_now();
    let claims = env
        .auth
        .access_tokens()
        .verify(refreshed.access_token.expose_secret(), now)
        .await
        .unwrap();
    let av = claims.av.expect("av claim missing");
    let current = cs_authz::ads::current_epoch(&env.az, tenant).await.unwrap();
    assert_eq!(av, current.to_wire());
    // A future epoch: projection_behind, never an allow.
    let nt = env
        .id
        .transaction(move |tx| {
            Box::pin(async move {
                cs_identity::session::create_session(
                    tx,
                    tenant,
                    alice,
                    cs_identity::session::NewSession {
                        amr: vec!["pwd"],
                        ..Default::default()
                    },
                    cs_identity::session::SessionPolicy::default(),
                )
                .await
            })
        })
        .await
        .unwrap();
    let mut c = nt.claims;
    c.av = Some([0, 1_000_000]);
    let future = env.auth.access_tokens().sign(c).await.unwrap();
    let r = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{space}"),
            &future,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.json);
    assert!(r.detail_codes().contains(&"projection_behind".to_owned()));
    // Purge of a subtree larger than one batch (> 100 items): every batch re-authorizes on the
    // purging root.
    let f = folder(&env, &ta, &space, "Big").await;
    let mut items = Vec::new();
    for i in 0..105 {
        let r = env
            .create(&ta, &f, "devfixture.item", &format!("i{i}"))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
        items.push(r.s("id"));
    }
    let r = write(
        &env,
        Method::POST,
        &format!("/api/v2/resources/{f}:trash"),
        &ta,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let r = write(
        &env,
        Method::POST,
        &format!("/api/v2/resources/{f}:purge"),
        &ta,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["state"], "purged");
    for id in [&f].into_iter().chain(items.iter()) {
        let rid = ResourceId::from_uuid(Uuid::parse_str(id).unwrap()).unwrap();
        let row = env.svc.get_raw(env.tenant, rid).await.unwrap().unwrap();
        assert_eq!(row.state, cs_resources::ResourceState::Purged, "{id}");
    }
    env.cleanup().await;
}

/// §8.1 expiry worker (`share.expired`) and §8.2 [R14] invited-guest GC: a guest with a live
/// share is never disabled; once its share is gone and its invitation is older than the
/// policy, it is disabled (and nothing else ever disables it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn share_expiry_and_guest_gc() {
    let Some(env) = setup().await else { return };
    let (_, ta) = admin(&env, "admin@example.test").await;
    let bob = env.member(env.tenant, "bob@example.test").await;
    let tb = env.token(env.tenant, bob).await;
    let space = env.personal_space(&ta).await;
    let f = folder(&env, &ta, &space, "Expiring").await;
    let soon = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros()
        + 1_500_000) as i64;
    let r = write(
        &env,
        Method::POST,
        &format!("/api/v2/resources/{f}/shares"),
        &ta,
        Some(
            json!({"subject": {"user": bob.to_string()}, "role": "Viewer", "expires_at_us": soon}),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    let fpath = format!("/api/v2/resources/{f}");
    until_status(&env, &fpath, &tb, StatusCode::OK, S * 3).await;
    tokio::time::sleep(Duration::from_millis(1_600)).await;
    // The ADS never honours the expired tuple, before the worker runs.
    until_status(&env, &fpath, &tb, StatusCode::NOT_FOUND, S).await;
    assert!(env.svc.expire_due(100).await.unwrap() >= 1);
    let shares = env
        .svc
        .list_shares(
            env.tenant,
            ResourceId::from_uuid(Uuid::parse_str(&f).unwrap()).unwrap(),
            None,
            true,
            10,
        )
        .await
        .unwrap();
    assert_eq!(shares[0].state, "expired");
    // Guest GC.
    set_policy(
        &env,
        &ta,
        json!({"external_sharing": "allowed", "guest_invite_gc_days": 1}),
    )
    .await;
    let r = write(
        &env,
        Method::POST,
        &format!("/api/v2/resources/{f}/shares"),
        &ta,
        Some(json!({"subject": {"email": "visitor@example.org"}, "role": "Viewer"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
    let share_id = r.s("share_id");
    let tenant = env.tenant;
    let age = |days: i32| {
        let id = env.id.clone();
        async move {
            id.transaction(move |tx| {
                Box::pin(async move {
                    sqlx::query(
                        "UPDATE users SET invited_at = now() - make_interval(days => $2) WHERE tenant_id = $1 AND login = 'visitor@example.org'",
                    )
                    .bind(tenant.as_uuid())
                    .bind(days)
                    .execute(tx.conn())
                    .await?;
                    Ok(())
                })
            })
            .await
            .unwrap();
        }
    };
    let gc = || {
        cs_resources_http::gc_invited_guests(
            &env.api.sharing.invitations,
            &env.api.sharing.policies,
            &env.svc,
            100,
        )
    };
    age(3).await;
    // A live share protects the guest.
    assert_eq!(gc().await.unwrap(), 0);
    let r = write(
        &env,
        Method::DELETE,
        &format!("/api/v2/resources/{f}/shares/{share_id}"),
        &ta,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    age(3).await;
    assert_eq!(gc().await.unwrap(), 1);
    let status: String = env
        .id
        .transaction(move |tx| {
            Box::pin(async move {
                Ok(sqlx::query_scalar(
                    "SELECT status FROM users WHERE tenant_id = $1 AND login = 'visitor@example.org'",
                )
                .bind(tenant.as_uuid())
                .fetch_one(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap();
    assert_eq!(status, "disabled");
    env.cleanup().await;
}

/// Gate §19 suite 6: crash injection after every step of the guest-share saga. Each run crashes
/// at the k-th crash point of a fresh saga; the reconciler (a second executor, as on a worker
/// node) finishes it. Whatever node completes the post-pivot step sends the invitation through
/// its own notifier (TL ruling rev 14): exactly one invitation per completed saga, the share
/// exists exactly when the pivot committed, and no guest is ever disabled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guest_saga_crash_injection_and_reconciler_delivers_invitation() {
    use cs_ops::saga::{CrashPoint, Reconciler, SagaExecutor, SagaState, StartSaga};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let Some(env) = setup().await else { return };
    let alice = env.member(env.tenant, "alice@example.test").await;
    let ta = env.token(env.tenant, alice).await;
    let space = env.personal_space(&ta).await;
    let f = folder(&env, &ta, &space, "Crash").await;
    let res = ResourceId::from_uuid(Uuid::parse_str(&f).unwrap()).unwrap();
    let executor = |notifier: Arc<common::Capture>, hook: Option<cs_ops::saga::CrashHook>| {
        let mut pools = BTreeMap::new();
        pools.insert(cs_common::vector::DomainId::Resources, env.rs.clone());
        pools.insert(cs_common::vector::DomainId::Identity, env.id.clone());
        let mut e = SagaExecutor::new(env.ops.clone(), pools);
        e.register(Arc::new(cs_resources_http::GuestShareSaga::new(
            env.svc.router().clone(),
            64,
            cs_identity::invitations::Invitations::new(env.id.clone(), 86_400),
            notifier,
        )))
        .unwrap();
        if let Some(h) = hook {
            e = e.with_crash_hook(h);
        }
        Arc::new(e)
    };
    let mut k = 0usize;
    loop {
        let (n1, n2) = (
            Arc::new(common::Capture::default()),
            Arc::new(common::Capture::default()),
        );
        let seen = Arc::new(AtomicUsize::new(0));
        let points = Arc::new(Mutex::new(Vec::<String>::new()));
        let hook: cs_ops::saga::CrashHook = {
            let (seen, points) = (seen.clone(), points.clone());
            Arc::new(move |p: &CrashPoint| {
                points.lock().unwrap().push(format!("{p:?}"));
                seen.fetch_add(1, Ordering::SeqCst) == k
            })
        };
        let crashing = executor(n1.clone(), Some(hook));
        let email = format!("crash{k}@example.org");
        let input = cs_resources_http::saga::GuestShareInput {
            resource_id: res,
            share_id: cs_common::id::new_v7().unwrap(),
            email: email.clone(),
            guest_user_id: UserId::generate().unwrap(),
            role: "viewer".into(),
            message: None,
            expires_at_us: None,
            pending_approval: false,
            fence: Vec::new(),
        };
        let op = crashing
            .start(StartSaga {
                saga_type: cs_resources_http::saga::SAGA_TYPE.into(),
                tenant_id: env.tenant,
                actor: PrincipalId::from_uuid(alice.into_uuid()).unwrap(),
                idempotency_key: cs_common::idempotency::IdempotencyKey::parse(&key()).unwrap(),
                request_digest: [k as u8; 32],
                deadline: Duration::from_secs(30),
                input: cs_crypto::cbor::to_canonical(&input).unwrap(),
            })
            .await
            .unwrap();
        let crashed = crashing.drive(env.tenant, op).await.is_err();
        // The reconciler on "another node" finishes whatever is left.
        let rec = executor(n2.clone(), None);
        for _ in 0..5 {
            Reconciler::new(rec.clone()).run_once().await.unwrap();
        }
        let state = rec.load(env.tenant, op).await.unwrap().state;
        assert_eq!(
            state,
            SagaState::Completed,
            "k = {k}: {:?}",
            points.lock().unwrap()
        );
        // Exactly one invitation, from whichever node completed the invite step.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let total = n1.sent.lock().unwrap().len() + n2.sent.lock().unwrap().len();
            if total >= 1 || Instant::now() > deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let total = n1.sent.lock().unwrap().len() + n2.sent.lock().unwrap().len();
        assert_eq!(total, 1, "k = {k}: invitations sent");
        let share = env
            .svc
            .share_by_id(env.tenant, input.share_id)
            .await
            .unwrap();
        assert_eq!(share.map(|s| s.state), Some("active".to_owned()), "k = {k}");
        if !crashed {
            break;
        }
        k += 1;
        assert!(k < 20, "too many crash points");
    }
    // No guest was ever disabled by a compensation.
    let tenant = env.tenant;
    let disabled: i64 = env
        .id
        .transaction(move |tx| {
            Box::pin(async move {
                Ok(sqlx::query_scalar(
                    "SELECT count(*) FROM users WHERE tenant_id = $1 AND kind = 'guest' AND status = 'disabled'",
                )
                .bind(tenant.as_uuid())
                .fetch_one(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap();
    assert_eq!(disabled, 0);
    eprintln!("crash points exercised: {k}");
    env.cleanup().await;
}

async fn count_events(env: &Env, event_type: &'static str) -> i64 {
    let tenant = env.tenant;
    env.id
        .transaction(move |tx| {
            Box::pin(async move {
                Ok(sqlx::query_scalar(
                    "SELECT count(*) FROM outbox WHERE tenant_id = $1 AND event_type = $2",
                )
                .bind(tenant.as_uuid())
                .bind(event_type)
                .fetch_one(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap()
}

fn without_token(r: &Resp) -> Value {
    let mut v = r.json.clone();
    if let Value::Object(m) = &mut v {
        m.remove("consistency_token");
    }
    v
}

/// TL rev 14 (Q2): identity admin writes keep their idempotency record in the identity domain,
/// in the effect's transaction. A replay returns the stored result; a lost response retried,
/// and concurrent duplicates, never execute twice; another body under the key is a mismatch.
/// Group routes report cycle and limit errors (M1 §6.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_idempotency_and_group_errors() {
    let Some(env) = setup().await else { return };
    let (_, ta) = admin(&env, "admin@example.test").await;
    let bob = env.member(env.tenant, "bob@example.test").await;
    let path = format!("/api/v2/admin/users/{bob}:disable");
    let k = key();
    let hdr = [("idempotency-key", k.as_str())];
    let before = count_events(&env, "identity.user.disabled").await;
    // Concurrent duplicates.
    let (a, b) = tokio::join!(
        settle(&env, Method::POST, &path, &ta, None, &hdr),
        settle(&env, Method::POST, &path, &ta, None, &hdr),
    );
    let ok: Vec<&Resp> = [&a, &b]
        .into_iter()
        .filter(|r| r.status == StatusCode::OK)
        .collect();
    assert!(
        !ok.is_empty(),
        "{} {} / {} {}",
        a.status,
        a.json,
        b.status,
        b.json
    );
    for r in [&a, &b] {
        assert!(
            r.status == StatusCode::OK || r.code() == "outcome_unknown",
            "{} {}",
            r.status,
            r.json
        );
    }
    // The response was "lost": the retry replays the stored result.
    let again = settle(&env, Method::POST, &path, &ta, None, &hdr).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.json);
    assert_eq!(without_token(&again), without_token(ok[0]));
    assert_eq!(again.json["status"], "disabled");
    assert_eq!(
        count_events(&env, "identity.user.disabled").await,
        before + 1
    );
    // The record lives in the identity domain.
    let tenant = env.tenant;
    let kk = k.clone();
    let n: i64 = env
        .id
        .transaction(move |tx| {
            let kk = kk.clone();
            Box::pin(async move {
                Ok(sqlx::query_scalar(
                    "SELECT count(*) FROM idempotency_records WHERE tenant_id = $1 AND key = $2 AND state = 'completed'",
                )
                .bind(tenant.as_uuid())
                .bind(&kk)
                .fetch_one(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap();
    assert_eq!(n, 1);
    // Same key, another request: idempotency_mismatch.
    let r = settle(
        &env,
        Method::POST,
        &format!("/api/v2/admin/users/{bob}:enable"),
        &ta,
        None,
        &hdr,
    )
    .await;
    assert_eq!(r.code(), "idempotency_mismatch", "{}", r.json);
    // Groups: create, rename, cycle, depth limit (harness limit: depth 3).
    let mut groups = Vec::new();
    for i in 0..5 {
        let r = write(
            &env,
            Method::POST,
            "/api/v2/admin/groups",
            &ta,
            Some(json!({"name": format!("g{i}")})),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
        groups.push(r.s("id"));
    }
    let r = write(
        &env,
        Method::PATCH,
        &format!("/api/v2/admin/groups/{}", groups[0]),
        &ta,
        Some(json!({"name": "renamed"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["name"], "renamed");
    let add = |parent: &str, child: &str| {
        let (p, ch) = (parent.to_owned(), child.to_owned());
        let (env, ta) = (&env, &ta);
        async move {
            write(
                env,
                Method::POST,
                &format!("/api/v2/admin/groups/{p}/members"),
                ta,
                Some(json!({"group": ch})),
            )
            .await
        }
    };
    let r = add(&groups[0], &groups[1]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let r = add(&groups[1], &groups[0]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
    assert!(
        r.detail_codes().contains(&"group_cycle".to_owned()),
        "{}",
        r.json
    );
    let r = add(&groups[1], &groups[2]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let r = add(&groups[2], &groups[3]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    let r = add(&groups[3], &groups[4]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json);
    assert!(
        r.detail_codes()
            .contains(&"group_complexity_limit".to_owned()),
        "{}",
        r.json
    );
    // A non-empty group cannot be deleted; an empty one can.
    let r = write(
        &env,
        Method::DELETE,
        &format!("/api/v2/admin/groups/{}", groups[3]),
        &ta,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json);
    let r = write(
        &env,
        Method::DELETE,
        &format!("/api/v2/admin/groups/{}", groups[4]),
        &ta,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    env.cleanup().await;
}

/// §8.2 approvals over HTTP: a share needing approval is pending without tuples and without an
/// invitation; approve writes the tuples and sends the invitation; reject ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn share_approvals_approve_and_reject() {
    let Some(env) = setup().await else { return };
    let (_, ta) = admin(&env, "admin@example.test").await;
    let space = env.personal_space(&ta).await;
    let f = folder(&env, &ta, &space, "Approvals").await;
    set_policy(&env, &ta, json!({"external_sharing": "requires_approval"})).await;
    let mut ids = Vec::new();
    for email in ["one@example.org", "two@example.org"] {
        let r = write(
            &env,
            Method::POST,
            &format!("/api/v2/resources/{f}/shares"),
            &ta,
            Some(json!({"subject": {"email": email}, "role": "Viewer"})),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json);
        assert_eq!(r.json["state"], "pending_approval");
        assert_eq!(r.json["invite"], "pending_approval");
        ids.push(r.s("share_id"));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        env.notifier.sent.lock().unwrap().is_empty(),
        "no invitation before approval"
    );
    let l = settle(
        &env,
        Method::GET,
        "/api/v2/admin/share-approvals",
        &ta,
        None,
        &[],
    )
    .await;
    assert_eq!(l.status, StatusCode::OK, "{}", l.json);
    assert_eq!(l.json["items"].as_array().unwrap().len(), 2);
    let r = write(
        &env,
        Method::POST,
        "/api/v2/admin/share-approvals",
        &ta,
        Some(json!({"share_id": ids[0], "decision": "approve"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["state"], "active");
    env.until("invitation after approval", || async {
        env.notifier
            .sent
            .lock()
            .unwrap()
            .iter()
            .any(|(to, _)| to == "one@example.org")
    })
    .await;
    let r = write(
        &env,
        Method::POST,
        "/api/v2/admin/share-approvals",
        &ta,
        Some(json!({"share_id": ids[1], "decision": "reject"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["state"], "revoked");
    let l = settle(
        &env,
        Method::GET,
        "/api/v2/admin/share-approvals",
        &ta,
        None,
        &[],
    )
    .await;
    assert!(l.json["items"].as_array().unwrap().is_empty());
    // A rejected share sends nothing; deciding it again is a conflict.
    assert!(
        !env.notifier
            .sent
            .lock()
            .unwrap()
            .iter()
            .any(|(to, _)| to == "two@example.org")
    );
    let r = write(
        &env,
        Method::POST,
        "/api/v2/admin/share-approvals",
        &ta,
        Some(json!({"share_id": ids[1], "decision": "approve"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json);
    env.cleanup().await;
}

/// §8.3 [R22]: link-resolve rate limits per link (deployment policy, default 10/min) and the
/// per-node cap on concurrent Argon2 verifications (harness: 4) answer `rate_limited`.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn link_resolve_rate_limits_and_argon2_cap() {
    let Some(env) = setup().await else { return };
    let tenant_seg = {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(env.tenant.as_bytes())
    };
    let tok = |i: u8| {
        use base64::Engine as _;
        format!(
            "ls1.{tenant_seg}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([i; 16])
        )
    };
    // Per link: 10 attempts pass (as not_found), the 11th is rate_limited.
    let mut codes = Vec::new();
    for _ in 0..11 {
        let r = resolve(&env, None, &tok(1), None).await;
        codes.push(r.status);
    }
    assert!(
        codes[..10].iter().all(|s| *s == StatusCode::NOT_FOUND),
        "{codes:?}"
    );
    assert_eq!(codes[10], StatusCode::TOO_MANY_REQUESTS);
    // Argon2 cap: 16 concurrent resolves of distinct links; at most 4 verify at a time.
    let futs: Vec<_> = (2u8..18)
        .map(|i| {
            let t = tok(i);
            let env = &env;
            async move { resolve(env, None, &t, None).await }
        })
        .collect();
    let rs = futures::future::join_all(futs).await;
    let limited = rs
        .iter()
        .filter(|r| r.status == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert!(
        limited >= 1,
        "no rate_limited among {:?}",
        rs.iter().map(|r| r.status).collect::<Vec<_>>()
    );
    for r in &rs {
        assert!(matches!(
            r.status,
            StatusCode::NOT_FOUND | StatusCode::TOO_MANY_REQUESTS
        ));
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(r.code(), "rate_limited");
            assert!(r.json["retry_after_ms"].as_u64().is_some());
        }
    }
    env.cleanup().await;
}

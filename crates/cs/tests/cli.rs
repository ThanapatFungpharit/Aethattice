//! `cs` binary tests: role validation, configuration errors, serve/migrate separation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cs_common::id::NodeId;
use cs_common::vector::DomainId;
use cs_db::testing::TestDomains;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const BIN: &str = env!("CARGO_BIN_EXE_cs");

/// A port that was free a moment ago. Only for a second port while the first is still held by a
/// listener; for `api.listen` + `api.admin_listen` use [`distinct_free_ports`].
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Two free ports that are guaranteed to differ: both listeners stay bound until both ports are
/// read. Two separate `free_port()` calls can return the same port (the first listener is already
/// dropped), and then config validation refuses "api.admin_listen: must differ from api.listen"
/// before the check under test runs.
fn distinct_free_ports() -> (u16, u16) {
    let api_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let admin_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let api_port = api_listener.local_addr().unwrap().port();
    let admin_port = admin_listener.local_addr().unwrap().port();
    assert_ne!(api_port, admin_port, "two bound listeners share a port");
    (api_port, admin_port)
}

fn config(roles: &str, domains: &str, port: u16, admin: u16, extra: &str) -> String {
    format!(
        "[node]\nid = \"{}\"\nroles = [{roles}]\n\n{domains}\n[api]\nlisten = \"127.0.0.1:{port}\"\nadmin_listen = \"127.0.0.1:{admin}\"\ndeployment_domain = \"test.example\"\n\n[telemetry]\nlog_format = \"json\"\n{extra}",
        NodeId::generate().unwrap()
    )
}

const CLUSTER: &str = "\n[cluster]\nid = \"0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b\"\n";

fn kms_section(root_key: &Path) -> String {
    format!(
        "\n[kms]\nbackend = \"local_software\"\nroot_key_path = \"{}\"\n",
        root_key.display()
    )
}

fn write(dir: &Path, text: &str) -> std::path::PathBuf {
    let p = dir.join("cs.toml");
    std::fs::write(&p, text).unwrap();
    p
}

fn run(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(BIN).args(args).output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn unimplemented_roles_are_refused_with_a_clear_message() {
    let d = tempfile::tempdir().unwrap();
    for role in ["storage", "edge", "realtime", "worker", "search"] {
        let (api_port, admin_port) = distinct_free_ports();
        let p = write(
            d.path(),
            &config(
                &format!("\"api\", \"{role}\""),
                "",
                api_port,
                admin_port,
                "",
            ),
        );
        let (code, _, err) = run(&["serve", "--config", p.to_str().unwrap()]);
        assert_ne!(code, 0, "{role}");
        assert!(
            err.contains(role) && err.contains("not implemented"),
            "{role}: {err}"
        );
    }
}

#[test]
fn invalid_configuration_is_rejected_before_anything_starts() {
    let d = tempfile::tempdir().unwrap();
    let secret_url =
        "[domains.identity]\nurl = \"postgres://u:hunter2@127.0.0.1:1/x\"\nbogus = 1\n";
    let (api_port, admin_port) = distinct_free_ports();
    let p = write(
        d.path(),
        &config("\"api\"", secret_url, api_port, admin_port, ""),
    );
    let (code, _, err) = run(&["serve", "--config", p.to_str().unwrap()]);
    assert_ne!(code, 0);
    assert!(err.contains("unknown field"), "{err}");
    assert!(
        !err.contains("hunter2"),
        "secrets must not be echoed: {err}"
    );
    let (api_port, admin_port) = distinct_free_ports();
    let p = write(
        d.path(),
        &config(
            "\"api\"",
            "",
            api_port,
            admin_port,
            "\n[policy]\nrevocation_staleness_ms = 31000\n",
        ),
    );
    let (code, _, err) = run(&["check-config", "--config", p.to_str().unwrap()]);
    assert_ne!(code, 0);
    assert!(err.contains("revocation_staleness_ms"), "{err}");
    let (code, _, err) = run(&["serve", "--config", "/nonexistent/cs.toml"]);
    assert_ne!(code, 0);
    assert!(err.contains("cannot read"), "{err}");
}

/// M2 contract §13.1 tests 16 and 22: `check-config` refuses the §11 defaults at S = 1 s, naming
/// the failing inequality, and accepts them once h and p are lowered.
#[test]
fn check_config_names_the_failing_timing_inequality() {
    let config_dir = tempfile::tempdir().unwrap();
    let defaults_at_one_second = write(
        config_dir.path(),
        &config(
            "\"api\"",
            "",
            free_port(),
            free_port(),
            "\n[policy]\nrevocation_staleness_ms = 1000\n",
        ),
    );
    let (code, _, err) = run(&[
        "check-config",
        "--config",
        defaults_at_one_second.to_str().unwrap(),
    ]);
    assert_ne!(code, 0);
    assert!(err.contains("3q + T_t + c + p < S fails"), "{err}");
    let lowered_heartbeat = write(
        config_dir.path(),
        &config(
            "\"api\"",
            "",
            free_port(),
            free_port(),
            "\n[policy]\nrevocation_staleness_ms = 1000\nheartbeat_interval_ms = 100\nheartbeat_publish_budget_ms = 100\n",
        ),
    );
    let (code, _, err) = run(&[
        "check-config",
        "--config",
        lowered_heartbeat.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{err}");
    let slow_heartbeat = write(
        config_dir.path(),
        &config(
            "\"api\"",
            "",
            free_port(),
            free_port(),
            "\n[policy]\nheartbeat_interval_ms = 400\nheartbeat_publish_budget_ms = 200\nwrite_deadline_ms = 2000\n",
        ),
    );
    let (code, _, err) = run(&["check-config", "--config", slow_heartbeat.to_str().unwrap()]);
    assert_ne!(code, 0);
    assert!(err.contains("h + p <= 500 ms fails"), "{err}");
    assert!(err.contains("D_w < S fails"), "{err}");
}

/// M1 contract §4 rev 13 / [R7]: the dev_log notifier is refused without --dev by both
/// check-config and serve; SMTP settings are validated by check-config without echoing secrets.
#[test]
fn dev_log_notifier_needs_dev_and_smtp_config_is_validated() {
    let d = tempfile::tempdir().unwrap();
    let dev = "\n[notifier]\nkind = \"dev_log\"\n";
    let (api_port, admin_port) = distinct_free_ports();
    let p = write(d.path(), &config("\"api\"", "", api_port, admin_port, dev));
    let path = p.to_str().unwrap();
    for cmd in ["check-config", "serve"] {
        let (code, _, err) = run(&[cmd, "--config", path]);
        assert_ne!(code, 0, "{cmd}");
        assert!(
            err.contains("--dev") && err.contains("dev_log"),
            "{cmd}: {err}"
        );
    }
    // `--dev` also starts `control` (M2 contract §2.8), which needs more than this.
    let (code, _, err) = run(&["check-config", "--config", path, "--dev"]);
    assert_ne!(code, 0);
    assert!(
        !err.contains("dev_log") && err.contains("domains.authz") && err.contains("cluster.id"),
        "{err}"
    );
    let database =
        |name: &str| format!("[domains.{name}]\nurl = \"postgres://u@localhost/{name}\"\n");
    let domains = ["identity", "operations", "resources", "authz"].map(database);
    let extra = format!("{dev}{}{CLUSTER}", kms_section(&d.path().join("root.key")));
    let p = write(
        d.path(),
        &config("\"api\"", &domains.concat(), api_port, admin_port, &extra),
    );
    let (code, out, err) = run(&["check-config", "--config", p.to_str().unwrap(), "--dev"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("configuration valid"), "{out}");

    let smtp = |tls: &str, host: &str, from: &str| {
        format!(
            "\n[notifier]\nkind = \"smtp\"\n[notifier.smtp]\nhost = \"{host}\"\nport = 587\ntls = \"{tls}\"\nusername = \"relay\"\npassword = \"pw-hunter3\"\nfrom = \"{from}\"\n"
        )
    };
    let ok = smtp(
        "starttls",
        "smtp.example.com",
        "Cloud System <no-reply@example.com>",
    );
    let (api_port, admin_port) = distinct_free_ports();
    let p = write(d.path(), &config("\"api\"", "", api_port, admin_port, &ok));
    let (code, _, err) = run(&["check-config", "--config", p.to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    for (bad, what) in [
        (
            smtp("none", "smtp.example.com", "a@example.com"),
            "loopback",
        ),
        (
            smtp("tls", "smtp.example.com", "no-reply@@example.com"),
            "from",
        ),
    ] {
        let (api_port, admin_port) = distinct_free_ports();
        let p = write(d.path(), &config("\"api\"", "", api_port, admin_port, &bad));
        let (code, _, err) = run(&["check-config", "--config", p.to_str().unwrap()]);
        assert_ne!(code, 0, "{what}");
        assert!(err.contains(what), "{what}: {err}");
        assert!(!err.contains("pw-hunter3"), "{err}");
    }
}

#[test]
fn kms_root_key_must_be_initialised_explicitly() {
    let d = tempfile::tempdir().unwrap();
    let key = d.path().join("root.key");
    let kms = kms_section(&key);
    let (api_port, admin_port) = distinct_free_ports();
    let p = write(d.path(), &config("\"api\"", "", api_port, admin_port, &kms));
    let (code, _, err) = run(&["serve", "--config", p.to_str().unwrap()]);
    assert_ne!(code, 0);
    assert!(err.contains("init-kms"), "{err}");
    let (code, out, _) = run(&["init-kms", "--config", p.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(out.contains("single-node"));
    let (code, _, _) = run(&["init-kms", "--config", p.to_str().unwrap()]);
    assert_ne!(code, 0, "init-kms never overwrites an existing root key");
}

async fn http_get(port: u16, path: &str) -> Option<(u16, String)> {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .ok()?;
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .ok()?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.ok()?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, text))
}

#[tokio::test]
async fn serve_never_migrates_and_readyz_tracks_migrate() {
    let Some(t) = TestDomains::create(&[DomainId::Identity, DomainId::Operations]).await else {
        return;
    };
    let base = t.admin_url().rsplit_once('/').unwrap().0.to_owned();
    let domains = format!(
        "[domains.identity]\nurl = \"{base}/{}\"\n\n[domains.operations]\nurl = \"{base}/{}\"\n",
        t.database_name(&DomainId::Identity),
        t.database_name(&DomainId::Operations)
    );
    let (port, admin) = distinct_free_ports();
    let d = tempfile::tempdir().unwrap();
    let p = write(d.path(), &config("\"api\"", &domains, port, admin, ""));
    let mut child = Command::new(BIN)
        .args(["serve", "--config", p.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some((200, _)) = http_get(port, "/healthz").await {
            break;
        }
        assert!(Instant::now() < deadline, "server did not start");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // live but not ready: nothing migrated, and serve does not migrate
    let (status, body) = http_get(port, "/readyz").await.unwrap();
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("application/problem+json"));
    assert!(body.contains("/barriers/domain.identity.migrations"));
    assert!(body.contains("/barriers/domain.operations.migrations"));
    assert!(body.to_ascii_lowercase().contains("x-request-id"));
    // The OpenAPI document is public (no token) and is exactly the one built from the route
    // tables, which `tests/openapi_drift.rs` checks against the frozen contract file.
    let (status, response) = http_get(port, "/api/v2/openapi.json").await.unwrap();
    assert_eq!(status, 200, "{response}");
    assert!(
        response
            .to_ascii_lowercase()
            .contains("content-type: application/json"),
        "{response}"
    );
    let (_, served_body) = response.split_once("\r\n\r\n").unwrap();
    let served_document: serde_json::Value = serde_json::from_str(served_body).unwrap();
    let mut routes = cs_identity::http::route_table();
    routes.extend(cs_resources_http::route_table());
    let expected_document =
        cs_api::openapi::api_document(routes.iter().map(cs_api::openapi::Route::operation));
    assert_eq!(served_document, expected_document);
    // metrics only on the admin listener
    assert_eq!(http_get(port, "/metrics").await.unwrap().0, 404);
    assert_eq!(http_get(admin, "/metrics").await.unwrap().0, 200);

    let (code, out, err) = run(&["migrate", "--config", p.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("domain operations"), "{out}");
    let (status, body) = http_get(port, "/readyz").await.unwrap();
    assert_eq!(status, 200, "{body}");
    // migrate is idempotent
    let (code, out, _) = run(&["migrate", "--config", p.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(out.contains("applied []"), "{out}");

    let _ = child.kill();
    let _ = child.wait();
    t.cleanup().await;
}

fn kv(out: &str, key: &str) -> String {
    out.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("no {key}= in {out:?}"))
        .to_owned()
}

/// `cs admin` (M1 contract §0 [R4]): standalone, identity domain only, no listener and no
/// `control` role needed; refuses an unmigrated schema; each action is one identity-domain
/// transaction with an outbox event (outbox contents are covered by cs-identity's tests).
#[tokio::test]
async fn admin_cli_manages_tenants_users_groups_and_setup_links() {
    let Some(t) = TestDomains::create(&[DomainId::Identity]).await else {
        return;
    };
    let base = t.admin_url().rsplit_once('/').unwrap().0.to_owned();
    let domains = format!(
        "[domains.identity]\nurl = \"{base}/{}\"\n",
        t.database_name(&DomainId::Identity)
    );
    // Hold the configured API port: `cs admin` must never try to listen.
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let d = tempfile::tempdir().unwrap();
    // `control` lacks most of what it needs here, but `cs admin` is not a server role.
    let p = write(
        d.path(),
        &config("\"api\", \"control\"", &domains, port, free_port(), ""),
    );
    let cfg = p.to_str().unwrap();
    let admin = |args: &[&str]| {
        let mut v = vec!["admin", "--config", cfg];
        v.extend_from_slice(args);
        run(&v)
    };

    let (code, _, err) = admin(&["tenant", "create", "--name", "Acme"]);
    assert_ne!(code, 0);
    assert!(err.contains("cs migrate"), "{err}");
    let (code, out, err) = run(&["migrate", "--config", cfg]);
    assert_eq!(code, 0, "{out}{err}");

    let (code, out, err) = admin(&["tenant", "create", "--name", "Acme"]);
    assert_eq!(code, 0, "{err}");
    let tenant = kv(&out, "tenant_id");
    let (code, out, err) = admin(&[
        "user",
        "create",
        "--tenant",
        &tenant,
        "--login",
        "Admin@Acme.test",
    ]);
    assert_eq!(code, 0, "{err}");
    let user = kv(&out, "user_id");
    assert_eq!(kv(&out, "login"), "admin@acme.test");
    assert_eq!(kv(&out, "status"), "invited");
    let (code, out, err) = admin(&[
        "user",
        "create",
        "--tenant",
        &tenant,
        "--login",
        "admin@acme.test",
    ]);
    assert_ne!(code, 0, "{out}");
    assert!(err.contains("conflict"), "{err}");

    let (_, out, _) = admin(&["group", "create", "--tenant", &tenant, "--name", "Admins"]);
    let g1 = kv(&out, "group_id");
    let (_, out, _) = admin(&["group", "create", "--tenant", &tenant, "--name", "Ops"]);
    let g2 = kv(&out, "group_id");
    let add = |g: &str, m: &str, kind: &str, extra: &[&str]| {
        let mut v = vec![
            "group",
            "add-member",
            "--tenant",
            &tenant,
            "--group",
            g,
            "--member",
            m,
            "--kind",
            kind,
        ];
        v.extend_from_slice(extra);
        admin(&v)
    };
    let (code, out, err) = add(&g1, &user, "user", &["--expected-version", "1"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(kv(&out, "membership_version"), "2");
    let (code, _, err) = add(&g1, &g2, "group", &["--expected-version", "1"]);
    assert_ne!(code, 0);
    assert!(err.contains("precondition_failed"), "{err}");
    let (code, out, err) = add(&g1, &g2, "group", &[]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(kv(&out, "membership_version"), "3");
    let (code, _, err) = add(&g2, &g1, "group", &[]);
    assert_ne!(code, 0);
    assert!(
        err.contains("invalid_request") && err.contains("cycle"),
        "{err}"
    );
    let (code, out, err) = admin(&[
        "group",
        "remove-member",
        "--tenant",
        &tenant,
        "--group",
        &g1,
        "--member",
        &g2,
        "--kind",
        "group",
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(kv(&out, "membership_version"), "4");

    let (code, out, err) = admin(&["setup-link", "--tenant", &tenant, "--user", &user]);
    assert_eq!(code, 0, "{err}");
    let tok = kv(&out, "setup_token");
    assert!(!err.contains(&tok), "token must not reach stderr");
    let parsed = cs_identity::token::parse(&tok).unwrap();
    assert_eq!(parsed.tenant_id.to_string(), tenant);
    let a = cs_identity::admin::IdentityAdmin::new(t.pool(&DomainId::Identity).clone()).unwrap();
    let (state, u) = a
        .setup_link_state(parsed.tenant_id, parsed.hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((state.as_str(), u.to_string()), ("active", user.clone()));

    // `cs admin user disable` (M1 contract §1 rev 17): a stale expected version is refused, the
    // matching one disables, and a repeat changes nothing.
    let (code, _, err) = admin(&[
        "user",
        "disable",
        "--tenant",
        &tenant,
        "--user",
        &user,
        "--expected-version",
        "99",
    ]);
    assert_ne!(code, 0);
    assert!(err.contains("precondition_failed"), "{err}");
    let (code, out, err) = admin(&[
        "user",
        "disable",
        "--tenant",
        &tenant,
        "--user",
        &user,
        "--expected-version",
        "1",
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(kv(&out, "status"), "disabled");
    assert_eq!(kv(&out, "version"), "2");
    assert_eq!(kv(&out, "changed"), "true");
    // The user never signed in, so there was no session to end.
    assert_eq!(kv(&out, "revoked_sessions"), "0");
    let (code, out, err) = admin(&["user", "disable", "--tenant", &tenant, "--user", &user]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(kv(&out, "changed"), "false");

    drop(held);
    t.cleanup().await;
}

/// Kills the process when the test ends, also by a panic.
struct Process(std::process::Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Two `control` processes create what a new tenant and its members need, also after one of them is
/// killed, and the api process becomes ready (M2 contract §2.3, §2.5, §2.8, §7.6.2, §7.6.3).
#[tokio::test]
async fn control_processes_provision_tenants_and_members_and_replace_each_other() {
    const DOMAINS: [DomainId; 4] = [
        DomainId::Identity,
        DomainId::Operations,
        DomainId::Resources,
        DomainId::Authz,
    ];
    let Some(t) = TestDomains::create(&DOMAINS).await else {
        return;
    };
    let base = t.admin_url().rsplit_once('/').unwrap().0.to_owned();
    let domains: String = DOMAINS
        .iter()
        .map(|d| format!("[domains.{d}]\nurl = \"{base}/{}\"\n", t.database_name(d)))
        .collect();
    let keys = tempfile::tempdir().unwrap();
    // Generous times: this test is not about the speed of the machine it runs on.
    let policy = "\n[policy]\nrevocation_staleness_ms = 30000\ntakeover_delay_ms = 5000\n\
                  heartbeat_publish_budget_ms = 250\ntakeover_start_budget_ms = 500\n";
    let extra = format!(
        "{}{CLUSTER}{policy}",
        kms_section(&keys.path().join("root.key"))
    );
    let mut directories = Vec::new();
    let mut configs = Vec::new();
    let mut api_port = 0;
    // With `--dev` an api process is a control process too.
    for role in ["\"control\"", "\"api\""] {
        let d = tempfile::tempdir().unwrap();
        let (port, admin) = distinct_free_ports();
        api_port = port;
        let text = config(role, &domains, port, admin, &extra);
        configs.push(write(d.path(), &text).to_str().unwrap().to_owned());
        directories.push(d);
    }
    let cfg = configs[0].as_str();
    for command in ["init-kms", "migrate"] {
        let (code, out, err) = run(&[command, "--config", cfg]);
        assert_eq!(code, 0, "{command}: {out}{err}");
    }
    // Outside development the updater needs its own database users.
    let (code, _, err) = run(&["serve", "--config", cfg]);
    assert_ne!(code, 0);
    assert!(err.contains("control.sources"), "{err}");

    let start = |cfg: &str| {
        let child = Command::new(BIN)
            .args(["serve", "--dev", "--config", cfg])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        Process(child.unwrap())
    };
    let admin = |args: &[&str]| {
        let mut all = vec!["admin", "--config", cfg];
        all.extend_from_slice(args);
        let (code, out, err) = run(&all);
        assert_eq!(code, 0, "{out}{err}");
        out
    };
    let provisioned = async |spaces: i64| {
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let found: (i64, i64) = t
                .pool(&DomainId::Resources)
                .transaction(|tx| {
                    Box::pin(async move {
                        Ok(sqlx::query_as(
                            "SELECT count(*) FILTER (WHERE type_name = 'core.tenant'), \
                             count(*) FILTER (WHERE type_name = 'core.space') \
                             FROM resources WHERE state = 'active'",
                        )
                        .fetch_one(tx.conn())
                        .await?)
                    })
                })
                .await
                .unwrap();
            if found == (1, spaces) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "found {found:?}, want {spaces} spaces"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };

    let first = start(&configs[0]);
    let tenant = kv(&admin(&["tenant", "create", "--name", "Acme"]), "tenant_id");
    let user = |login: &str, kind: &str| {
        admin(&[
            "user", "create", "--tenant", &tenant, "--login", login, "--kind", kind,
        ])
    };
    user("guest", "guest");
    user("a", "member");
    provisioned(1).await;
    let second = start(&configs[1]);
    drop(first);
    user("b", "member");
    provisioned(2).await;
    // Ready only once the revocation consumer has followed the new writer's heartbeats.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let answer = http_get(api_port, "/readyz").await;
        if let Some((200, body)) = &answer {
            assert!(body.contains("revocation_current"), "{body}");
            break;
        }
        assert!(Instant::now() < deadline, "never ready: {answer:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    drop(second);
    t.cleanup().await;
}

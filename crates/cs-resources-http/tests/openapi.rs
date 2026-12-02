//! `docs/contracts/openapi/m2.yaml` matches the router (row 3.4-1, slice B4a): every
//! (path, method) the axum router serves (M0 health, M1 identity, M2 resources) is documented,
//! and every documented operation is routed. No database is needed: pools connect lazily and
//! nothing is called.
//!
//! Router paths come from the router's `Debug` output (axum 0.8 lists every registered path);
//! methods per path from the `Allow` header of a `405` to an unrouted method. Documented
//! `{id}:verb` custom methods are dispatched inside the `{id}` route and count as its `POST`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use cs_api::ApiState;
use cs_authz::ads::Ads;
use cs_authz::cache::DecisionCache;
use cs_authz::consumer::{ConsumerConfig, RevocationConsumer};
use cs_authz::gate::AuthzGate;
use cs_authz::heads::OutboxSourceHeads;
use cs_authz::policy::AuthzPolicy;
use cs_authz::secrets::HmacKey;
use cs_authz::tokens::{ArtifactSigner, ContextIssuer};
use cs_common::config::{DomainConfig, PoolConfig};
use cs_common::secret::Secret;
use cs_common::vector::DomainId;
use cs_db::{DomainPool, RetryPolicy};
use cs_identity::auth::AuthService;
use cs_identity::session::SessionPolicy;
use cs_kms::{KeyPurpose, Kms, LocalSoftwareKms};
use cs_ops::saga::SagaExecutor;
use cs_resources::{ResourceService, ResourcesPolicy};
use cs_resources_http::{ResourcesApi, ResourcesApiParts};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

struct Fresh;

impl cs_api::RevocationGate for Fresh {
    fn ensure_fresh(&self) -> Result<(), cs_common::Error> {
        Ok(())
    }
    fn heartbeat_observed(&self) -> bool {
        true
    }
}

fn lazy(d: DomainId) -> DomainPool {
    DomainPool::connect_lazy(
        d,
        &DomainConfig {
            url: Secret::new("postgres://nobody@127.0.0.1:1/none".to_owned()),
            pool: PoolConfig::default(),
        },
        RetryPolicy::default(),
    )
    .unwrap()
}

async fn full_router() -> (axum::Router, tempfile::TempDir) {
    let (az, rs, id, ops) = (
        lazy(DomainId::Authz),
        lazy(DomainId::Resources),
        lazy(DomainId::Identity),
        lazy(DomainId::Operations),
    );
    let dir = tempfile::tempdir().unwrap();
    let kms = Arc::new(LocalSoftwareKms::init(&dir.path().join("root.key"), None).unwrap());
    let key = kms
        .generate_key("consistency-context", KeyPurpose::Signing)
        .await
        .unwrap();
    let signer = ArtifactSigner {
        key_id: key,
        signer: kms.clone(),
    };
    let issuer = ContextIssuer {
        iss: "https://x.test".into(),
        signer: signer.clone(),
    };
    let consumer = Arc::new(RevocationConsumer::new(
        az.clone(),
        ConsumerConfig {
            staleness: Duration::from_secs(2),
            poll: Duration::from_millis(100),
        },
    ));
    let heads = Arc::new(OutboxSourceHeads::new(
        rs.clone(),
        id.clone(),
        Uuid::nil(),
        Uuid::nil(),
    ));
    let ads = Ads::new(az.clone(), AuthzPolicy::default(), heads, issuer.clone()).unwrap();
    let gate = AuthzGate::new(
        ads,
        consumer.clone(),
        DecisionCache::new(consumer, None, 10, 60),
    );
    let auth = Arc::new(AuthService::new(
        id.clone(),
        kms.clone(),
        "x.test",
        SessionPolicy::default(),
    ));
    let svc = ResourceService::new(rs, ResourcesPolicy::default()).unwrap();
    let guest_saga = Arc::new(cs_resources_http::GuestShareSaga::new(
        svc.router().clone(),
        64,
        cs_identity::invitations::Invitations::new(id.clone(), 3600),
        Arc::new(cs_identity::notify::Discard),
    ));
    let sharing = cs_resources_http::SharingParts {
        admin: cs_identity::admin::IdentityAdmin::new(id.clone()).unwrap(),
        policies: cs_identity::tenant_policy::PolicyStore::new(id.clone()),
        invitations: cs_identity::invitations::Invitations::new(id.clone(), 3600),
        notifier: Arc::new(cs_identity::notify::Discard),
        links: cs_identity::link_token::LinkTokens::new(kms.clone(), "x.test"),
        link_limiter: Arc::new(cs_identity::ratelimit::RateLimiter::local_only(
            cs_identity::ratelimit::RateLimits::default(),
        )),
        identity_cluster: Uuid::nil(),
        argon2_concurrency: 4,
        link_resolve_per_link_per_min: 10,
        link_resolve_per_source_per_min: 60,
        argon2_params: cs_resources_http::LinkPasswordParams::default(),
        guest_saga,
    };
    let api = ResourcesApi::new(ResourcesApiParts {
        auth: auth.clone(),
        gate,
        svc,
        exec: Arc::new(SagaExecutor::new(ops, BTreeMap::new())),
        handles: cs_authz::handles::HandleStore::new(az, signer),
        resolver: kms,
        issuer: Arc::new(issuer),
        cursor_keys: vec![HmacKey {
            version: 1,
            key: Arc::from([0u8; 32].as_slice()),
        }],
        aud: "https://x.test".into(),
        resources_cluster: Uuid::nil(),
        idempotency_retention_hours: 48,
        sharing,
    })
    .unwrap();
    let routes = cs_api::public_routes()
        .merge(cs_identity::http::routes(auth))
        .merge(cs_resources_http::routes(Arc::new(api), Arc::new(Fresh)));
    let state = ApiState::new("x.test", Vec::new(), Duration::from_secs(1));
    (routes.with_state(state), dir)
}

fn yaml_operations() -> BTreeSet<(String, String)> {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/contracts/openapi/m2.yaml"
    ))
    .unwrap();
    let mut out = BTreeSet::new();
    let mut in_paths = false;
    let mut path = String::new();
    for line in text.lines() {
        if line == "paths:" {
            in_paths = true;
            continue;
        }
        if in_paths && !line.starts_with(' ') && !line.is_empty() {
            in_paths = false;
        }
        if !in_paths {
            continue;
        }
        if let Some(p) = line.strip_prefix("  /") {
            path = format!("/{}", p.trim_end_matches(':'));
        } else if let Some(m) = line.strip_prefix("    ")
            && !m.starts_with(' ')
        {
            let m = m.trim_end_matches(':');
            if ["get", "post", "put", "patch", "delete"].contains(&m) {
                out.insert((path.clone(), m.to_owned()));
            }
        }
    }
    out
}

/// `{id}:verb` → the `{id}` route's POST.
fn routed(path: &str, method: &str) -> (String, String) {
    match path.rsplit_once("}:") {
        Some((head, _verb)) => (format!("{head}}}"), method.to_owned()),
        None => (path.to_owned(), method.to_owned()),
    }
}

#[tokio::test]
async fn every_routed_operation_is_documented_and_vice_versa() {
    let (router, _dir) = full_router().await;
    let dbg = format!("{router:?}");
    let re = regex::Regex::new(r#""(/[^"]*)""#).unwrap();
    let paths: BTreeSet<String> = re
        .captures_iter(&dbg)
        .map(|c| c[1].to_owned())
        .filter(|p| !p.contains("__private__"))
        .collect();
    assert!(paths.contains("/api/v2/resources/{id}"), "{paths:?}");
    let mut served = BTreeSet::new();
    for p in &paths {
        let concrete = p
            .replace("{id}", "x")
            .replace("{sid}", "x")
            .replace("{share_id}", "x")
            .replace("{link_id}", "x")
            .replace("{member}", "x")
            .replace("{role}", "x")
            .replace("{subject}", "x");
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::from_bytes(b"PROPFIND").unwrap())
                    .uri(&concrete)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // Strings in the Debug output that are not routes (e.g. `/`) answer 404.
        if resp.status() == StatusCode::NOT_FOUND {
            continue;
        }
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED, "{p}");
        let allow = resp.headers()["allow"].to_str().unwrap().to_owned();
        for m in allow.split(',').map(str::trim) {
            if m != "HEAD" {
                served.insert((p.clone(), m.to_ascii_lowercase()));
            }
        }
    }
    // M0 (2) + M1 (28) + M2 (B4a: 10 routed operations, the four `:verb` methods share one
    // POST; B4b: 34 routed operations, `:verb` methods sharing their route's POST).
    assert_eq!(served.len(), 74, "{served:?}");
    let documented: BTreeSet<(String, String)> = yaml_operations()
        .iter()
        .map(|(p, m)| routed(p, m))
        .collect();
    let undocumented: Vec<_> = served.difference(&documented).collect();
    let unrouted: Vec<_> = documented.difference(&served).collect();
    assert!(
        undocumented.is_empty() && unrouted.is_empty(),
        "undocumented routes: {undocumented:?}\nunrouted documented operations: {unrouted:?}"
    );
}

#[test]
fn every_operation_lists_its_codes() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/contracts/openapi/m2.yaml"
    ))
    .unwrap();
    let ops = yaml_operations().len();
    assert_eq!(text.matches("      x-cs-codes: [").count(), ops);
    assert_eq!(text.matches("      x-cs-error-details: [").count(), ops);
    // Every listed code is an App. D code.
    let re = regex::Regex::new(r"x-cs-codes: \[([^\]]*)\]").unwrap();
    for c in re.captures_iter(&text) {
        for code in c[1].split(',').map(|s| s.trim().trim_matches('"')) {
            if !code.is_empty() {
                assert!(
                    code.parse::<cs_common::error::ErrorCode>().is_ok(),
                    "{code} is not an App. D code"
                );
            }
        }
    }
}

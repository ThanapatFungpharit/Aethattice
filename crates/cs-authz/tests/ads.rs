//! Authz domain DB tests: registry, ADS evaluation over seeded projection rows, waits and
//! fail-closed behaviour, row budget, batch check, lookup and snapshot handles
//! (M2 contract §2, §6.1–§6.4). Each test leases pooled databases (cs_db::testing).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::result_large_err
)]

use async_trait::async_trait;
use cs_authz::ads::lookup::{CursorKey, LookupRequest};
use cs_authz::ads::{
    Ads, Consistency, Decision, PROJECTION_BEHIND, PROJECTION_REBUILDING, SourceHeads,
};
use cs_authz::handles::{HandleStore, ResolvedHandle};
use cs_authz::policy::AuthzPolicy;
use cs_authz::principal::Principal;
use cs_authz::registry::Registry;
use cs_authz::requirement::{Epoch, Requirement};
use cs_authz::tokens::{ArtifactSigner, ContextIssuer, ContextSpec, Expect, TokenRejection};
use cs_common::error::{Code, Error, ErrorCode};
use cs_common::id::{ResourceId, TenantId, UserId};
use cs_common::vector::{ConsistencyVector, DomainId, VectorComponent};
use cs_crypto::SigningKey;
use cs_crypto::sig::{Context, KeyId, LocalSigner, StaticKeyResolver};
use cs_db::DomainPool;
use cs_db::migrate::{MigrationSet, Migrator, common_migrations};
use cs_db::testing::TestDomains;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

const AZ: DomainId = DomainId::Authz;
const CLUSTER: Uuid = Uuid::from_bytes([0x11; 16]);
const AUD: &str = "https://api.example.test";

fn set() -> MigrationSet {
    common_migrations()
        .unwrap()
        .merge(cs_authz::migrations().unwrap())
        .unwrap()
}

/// A `SourceHeads` returning whatever the test sets.
#[derive(Default)]
struct Heads(Mutex<ConsistencyVector>);

#[async_trait]
impl SourceHeads for Heads {
    async fn heads(&self, _tenant: TenantId) -> Result<ConsistencyVector, Error> {
        Ok(self.0.lock().unwrap().clone())
    }
}

impl Heads {
    fn set(&self, comps: &[(DomainId, u32, u64)]) {
        *self.0.lock().unwrap() =
            ConsistencyVector::from_components(comps.iter().map(|(d, p, pos)| VectorComponent {
                cluster_id: CLUSTER,
                domain_id: d.clone(),
                partition: *p,
                position: *pos,
            }))
            .unwrap();
    }
}

struct Env {
    t: TestDomains,
    pool: DomainPool,
    ads: Ads,
    heads: Arc<Heads>,
    resolver: StaticKeyResolver,
    handles: HandleStore,
    tenant: TenantId,
}

fn signer(name: &str, seed: u8) -> (ArtifactSigner, KeyId, cs_crypto::VerifyingKey) {
    let kid = KeyId::new(name, 1).unwrap();
    let s = Arc::new(LocalSigner::new(
        kid.clone(),
        SigningKey::from_bytes(&[seed; 32]),
    ));
    let vk = s.verifying_key();
    (
        ArtifactSigner {
            key_id: kid.clone(),
            signer: s,
        },
        kid,
        vk,
    )
}

async fn setup(policy: AuthzPolicy) -> Option<Env> {
    let t = TestDomains::create(&[AZ]).await?;
    let pool = t.pool(&AZ).clone();
    Migrator::run(&pool, &set()).await.unwrap();
    let reg = Registry::new(pool.clone(), CLUSTER);
    reg.register_core().await.unwrap();
    reg.register_dev_fixtures(true).await.unwrap();
    let heads = Arc::new(Heads::default());
    let (cs, ck, cv) = signer("consistency", 1);
    let (hs, hk, hv) = signer("snapshot-handle", 2);
    let mut resolver = StaticKeyResolver::new();
    resolver.insert(ck, cv, &[Context::ConsistencyContext]);
    resolver.insert(hk, hv, &[Context::SnapshotHandle]);
    let ads = Ads::new(
        pool.clone(),
        policy,
        heads.clone(),
        ContextIssuer {
            iss: "https://issuer.example.test".into(),
            signer: cs,
        },
    )
    .unwrap();
    let handles = HandleStore::new(pool.clone(), hs);
    Some(Env {
        t,
        pool,
        ads,
        heads,
        resolver,
        handles,
        tenant: TenantId::generate().unwrap(),
    })
}

fn fast() -> AuthzPolicy {
    AuthzPolicy {
        ads_wait_ms: 300,
        ..AuthzPolicy::default()
    }
}

async fn exec(p: &DomainPool, sql: String) {
    p.transaction(move |tx| {
        let sql = sql.clone();
        Box::pin(async move {
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(tx.conn())
                .await?;
            Ok(())
        })
    })
    .await
    .unwrap();
}

/// Projection seeding (the projector is slice B3's; tests write rows directly).
impl Env {
    fn tid(&self) -> Uuid {
        *self.tenant.as_uuid()
    }

    async fn resource(&self, id: ResourceId, ty: &str, parent: Option<ResourceId>, inherit: bool) {
        let parent = parent.map_or("NULL".to_owned(), |p| format!("'{p}'"));
        exec(
            &self.pool,
            format!(
                "INSERT INTO proj_resources (tenant_id, resource_id, type_name, parent_id, inherit, acl_version, generation, state, source_partition, source_position, version) \
                 VALUES ('{}', '{id}', '{ty}', {parent}, {inherit}, 1, 1, 'active', 0, 1, 1)",
                self.tid()
            ),
        )
        .await;
    }

    async fn tuple(
        &self,
        res: ResourceId,
        rel: &str,
        kind: &str,
        subj: Uuid,
        srel: &str,
        expires: Option<&str>,
    ) {
        let exp = expires.map_or("NULL".to_owned(), |e| e.to_owned());
        exec(
            &self.pool,
            format!(
                "INSERT INTO proj_tuples (tenant_id, resource_id, relation, subject_kind, subject_id, subject_relation, expires_at) \
                 VALUES ('{t}', '{res}', '{rel}', '{kind}', '{subj}', '{srel}', {exp}); \
                 INSERT INTO proj_subject_index (tenant_id, subject_kind, subject_id, resource_id, relation, subject_relation, expires_at) \
                 VALUES ('{t}', '{kind}', '{subj}', '{res}', '{rel}', '{srel}', {exp})",
                t = self.tid()
            ),
        )
        .await;
    }

    async fn user(&self, u: UserId, status: &str, kind: &str, groups: &[Uuid]) {
        let mut sql = format!(
            "INSERT INTO proj_principals (tenant_id, principal_id, status, kind, membership_version, version) \
             VALUES ('{}', '{u}', '{status}', '{kind}', 1, 1);",
            self.tid()
        );
        for g in groups {
            sql.push_str(&format!(
                "INSERT INTO proj_group_closure (tenant_id, principal_id, group_id, closure_generation) VALUES ('{}', '{u}', '{g}', 1);",
                self.tid()
            ));
        }
        exec(&self.pool, sql).await;
    }

    async fn link(&self, id: Uuid, res: ResourceId, audience: &str, state: &str) {
        exec(
            &self.pool,
            format!(
                "INSERT INTO proj_link_shares (tenant_id, link_share_id, resource_id, audience, state, version) \
                 VALUES ('{}', '{id}', '{res}', '{audience}', '{state}', 1)",
                self.tid()
            ),
        )
        .await;
    }

    /// Set applied positions and make the barrier report the same heads.
    async fn positions(&self, comps: &[(DomainId, u32, u64)]) {
        for (d, p, pos) in comps {
            exec(
                &self.pool,
                format!(
                    "INSERT INTO source_positions (tenant_id, source_domain, partition, applied_position, cluster_id) \
                     VALUES ('{}', '{d}', {p}, {pos}, '{CLUSTER}') \
                     ON CONFLICT (tenant_id, source_domain, partition) DO UPDATE SET applied_position = EXCLUDED.applied_position",
                    self.tid()
                ),
            )
            .await;
        }
    }

    async fn check(&self, p: Principal, r: ResourceId, perm: &str) -> Result<Decision, Error> {
        self.ads
            .check(self.tenant, p, r, perm, Consistency::default(), AUD)
            .await
    }

    async fn allows(&self, p: Principal, r: ResourceId, perm: &str) -> bool {
        self.check(p, r, perm).await.unwrap().allow
    }
}

fn rid() -> ResourceId {
    ResourceId::generate().unwrap()
}

fn uid() -> UserId {
    UserId::generate().unwrap()
}

fn gid() -> Uuid {
    cs_common::id::GroupId::generate().unwrap().into_uuid()
}

fn detail_code(e: &Error) -> String {
    e.field_errors()
        .first()
        .map(|f| f.code.clone())
        .unwrap_or_default()
}

#[tokio::test]
async fn registry_registers_core_and_fixtures_with_outbox_events() {
    let Some(env) = setup(fast()).await else {
        return;
    };
    let reg = Registry::new(env.pool.clone(), CLUSTER);
    // Events: 2 core types + 2 fixture types (schema + type each) + core.space accepts update.
    let rows: Vec<(String,)> = env
        .pool
        .read_snapshot(|tx| {
            Box::pin(async move {
                Ok(sqlx::query_as("SELECT event_type FROM outbox WHERE tenant_id = '00000000-0000-0000-0000-000000000000'")
                    .fetch_all(tx.conn())
                    .await?)
            })
        })
        .await
        .unwrap();
    let types: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(
        types
            .iter()
            .filter(|t| **t == "authz.schema.registered")
            .count(),
        4
    );
    assert_eq!(
        types
            .iter()
            .filter(|t| **t == "authz.type.registered")
            .count(),
        5
    );
    // Idempotent replay: nothing new, same head.
    let again = reg.register_core().await.unwrap();
    assert!(again.registered.is_empty());
    let fx = reg.register_dev_fixtures(true).await.unwrap();
    assert!(fx.registered.is_empty());
    assert_eq!(
        fx.requirement
            .vector
            .position(&CLUSTER, &DomainId::Authz, 0),
        Some(2),
        "two registrations advanced schema_seq"
    );
    // Fixtures outside dev are refused, even as a replay.
    let e = reg.register_dev_fixtures(false).await.unwrap_err();
    assert_eq!(e.code(), &Code::Core(ErrorCode::InvalidRequest));
    assert_eq!(detail_code(&e), "schema_invalid");
    // A changed schema for a registered type is refused (immutable per version).
    let mut changed = cs_authz::core_schemas::core_types();
    changed[1].schema = changed[1].schema.replace(
        "permission move_out = edit",
        "permission move_out = edit + share",
    );
    let e = reg.register(changed, false).await.unwrap_err();
    assert_eq!(detail_code(&e), "schema_invalid");
    // core.space accepts the fixture types.
    let accepts: Vec<String> = env
        .pool
        .read_snapshot(|tx| {
            Box::pin(async move {
                Ok(sqlx::query_scalar(
                    "SELECT accepts FROM resource_types WHERE type_name = 'core.space'",
                )
                .fetch_one(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap();
    assert_eq!(accepts, vec!["devfixture.folder", "devfixture.item"]);
    env.t.cleanup().await;
}

#[tokio::test]
async fn non_dev_registry_never_gets_fixture_types() {
    let Some(t) = TestDomains::create(&[AZ]).await else {
        return;
    };
    let pool = t.pool(&AZ).clone();
    Migrator::run(&pool, &set()).await.unwrap();
    let reg = Registry::new(pool.clone(), CLUSTER);
    reg.register_core().await.unwrap();
    let e = reg.register_dev_fixtures(false).await.unwrap_err();
    assert_eq!(detail_code(&e), "schema_invalid");
    let n: i64 = pool
        .read_snapshot(|tx| {
            Box::pin(async move {
                Ok(sqlx::query_scalar(
                    "SELECT count(*) FROM resource_types WHERE type_name LIKE 'devfixture.%'",
                )
                .fetch_one(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap();
    assert_eq!(n, 0);
    t.cleanup().await;
}

/// Hierarchy used by the evaluation tests:
///
/// ```text
/// tenant T (core.tenant)
/// space S (core.space, tenant -> T)       owner: O; viewer: group G
/// └─ folder F (devfixture.folder)         viewer: V; viewer: link L (tenant audience)
///    ├─ item I (devfixture.item)          viewer: resource F2#editor (subject set)
///    └─ folder F2 (inherit = false)       editor: E
///       └─ item I2
/// ```
struct World {
    t: ResourceId,
    s: ResourceId,
    f: ResourceId,
    i: ResourceId,
    f2: ResourceId,
    i2: ResourceId,
    owner: UserId,
    viewer: UserId,
    editor: UserId,
    direct_group_member: UserId,
    nested_group_member: UserId,
    admin: UserId,
    member: UserId,
    guest: UserId,
    disabled: UserId,
    link: Uuid,
    editor_link: Uuid,
}

async fn world(env: &Env) -> World {
    let w = World {
        t: rid(),
        s: rid(),
        f: rid(),
        i: rid(),
        f2: rid(),
        i2: rid(),
        owner: uid(),
        viewer: uid(),
        editor: uid(),
        direct_group_member: uid(),
        nested_group_member: uid(),
        admin: uid(),
        member: uid(),
        guest: uid(),
        disabled: uid(),
        link: gid(),
        editor_link: gid(),
    };
    let (g, g_inner) = (gid(), gid());
    env.resource(w.t, "core.tenant", None, true).await;
    env.resource(w.s, "core.space", None, true).await;
    env.resource(w.f, "devfixture.folder", Some(w.s), true)
        .await;
    env.resource(w.i, "devfixture.item", Some(w.f), true).await;
    env.resource(w.f2, "devfixture.folder", Some(w.f), false)
        .await;
    env.resource(w.i2, "devfixture.item", Some(w.f2), true)
        .await;
    env.tuple(w.s, "tenant", "resource", *w.t.as_uuid(), "", None)
        .await;
    env.tuple(w.s, "owner", "user", *w.owner.as_uuid(), "", None)
        .await;
    env.tuple(w.s, "viewer", "group", g, "member", None).await;
    env.tuple(w.f, "viewer", "user", *w.viewer.as_uuid(), "", None)
        .await;
    env.tuple(w.f, "viewer", "link", w.link, "", None).await;
    env.tuple(w.f, "editor", "link", w.editor_link, "", None)
        .await;
    env.tuple(w.i, "viewer", "resource", *w.f2.as_uuid(), "editor", None)
        .await;
    env.tuple(w.f2, "editor", "user", *w.editor.as_uuid(), "", None)
        .await;
    env.tuple(w.t, "admin", "user", *w.admin.as_uuid(), "", None)
        .await;
    for u in [w.owner, w.viewer, w.editor, w.admin, w.member] {
        env.user(u, "active", "member", &[]).await;
    }
    env.user(w.direct_group_member, "active", "member", &[g])
        .await;
    // Nested: member of g_inner, which is a member of g (closure holds both).
    env.user(w.nested_group_member, "active", "guest", &[g_inner, g])
        .await;
    env.user(w.guest, "active", "guest", &[]).await;
    env.user(w.disabled, "disabled", "member", &[g]).await;
    env.link(w.link, w.f, "tenant", "active").await;
    env.link(w.editor_link, w.f, "anyone", "active").await;
    env.positions(&[(DomainId::Resources, 0, 10), (DomainId::Identity, 0, 5)])
        .await;
    env.heads
        .set(&[(DomainId::Resources, 0, 10), (DomainId::Identity, 0, 5)]);
    w
}

#[tokio::test]
async fn ads_evaluates_tuples_groups_subject_sets_inheritance_and_break() {
    let Some(env) = setup(fast()).await else {
        return;
    };
    let w = world(&env).await;
    let u = Principal::User;
    // Direct tuple and inheritance down the tree.
    assert!(env.allows(u(w.owner), w.s, "view").await);
    assert!(env.allows(u(w.owner), w.i, "delete").await);
    assert!(env.allows(u(w.viewer), w.i, "view").await);
    assert!(!env.allows(u(w.viewer), w.i, "edit").await);
    assert!(
        !env.allows(u(w.viewer), w.s, "view").await,
        "grants do not flow upward"
    );
    // Group and nested group (closure).
    assert!(env.allows(u(w.direct_group_member), w.i, "view").await);
    assert!(env.allows(u(w.nested_group_member), w.f, "view").await);
    assert!(!env.allows(u(w.nested_group_member), w.f, "edit").await);
    // Inheritance break: F2 has inherit = false.
    assert!(!env.allows(u(w.owner), w.f2, "view").await);
    assert!(!env.allows(u(w.owner), w.i2, "view").await);
    assert!(!env.allows(u(w.viewer), w.i2, "view").await);
    assert!(env.allows(u(w.editor), w.i2, "edit").await);
    // Subject set: I#viewer includes F2#editor.
    assert!(env.allows(u(w.editor), w.i, "view").await);
    assert!(!env.allows(u(w.editor), w.i, "edit").await);
    // Arrow: tenant admins administer the space but do not view its content.
    assert!(env.allows(u(w.admin), w.s, "administer").await);
    assert!(!env.allows(u(w.admin), w.s, "view").await);
    assert!(env.allows(u(w.owner), w.s, "administer").await);
    // Disabled users are denied whatever they hold.
    assert!(!env.allows(u(w.disabled), w.i, "view").await);
    // Unknown principal / resource: deny (never an error that leaks existence).
    assert!(!env.allows(u(uid()), w.i, "view").await);
    assert!(!env.allows(u(w.owner), rid(), "view").await);
    // Decision content.
    let d = env.check(u(w.owner), w.i, "view").await.unwrap();
    let walked: Vec<ResourceId> = d.inputs.iter().map(|i| i.resource_id).collect();
    assert_eq!(
        walked,
        vec![w.i, w.f, w.s],
        "target first, then every ancestor walked"
    );
    assert_eq!(d.epoch, Epoch::ZERO);
    assert_eq!(
        d.vector.position(&CLUSTER, &DomainId::Resources, 0),
        Some(10)
    );
    assert_eq!(d.vector.position(&CLUSTER, &DomainId::Authz, 0), Some(2));
    assert!(d.schema_version.is_some());
    assert!(d.expires_at_ms > d.evaluated_at_ms && d.expires_at_ms <= d.evaluated_at_ms + 60_000);
    let d2 = env.check(u(w.viewer), w.i, "view").await.unwrap();
    assert_eq!(
        d.snapshot_id, d2.snapshot_id,
        "same tenant, vector and epoch"
    );
    env.t.cleanup().await;
}

#[tokio::test]
async fn computed_member_excludes_guests_and_policy_removes_member() {
    let Some(env) = setup(fast()).await else {
        return;
    };
    let w = world(&env).await;
    let u = Principal::User;
    assert!(env.allows(u(w.member), w.t, "read_directory").await);
    assert!(
        !env.allows(u(w.guest), w.t, "read_directory").await,
        "guests are never members"
    );
    assert!(
        !env.allows(u(w.nested_group_member), w.t, "read_directory")
            .await
    );
    assert!(env.allows(u(w.member), w.t, "create_shared_space").await);
    assert!(!env.allows(u(w.member), w.t, "administer").await);
    assert!(env.allows(u(w.admin), w.t, "administer").await);
    exec(
        &env.pool,
        format!(
            "INSERT INTO proj_tenant_policies (tenant_id, members_create_shared_spaces, version) VALUES ('{}', false, 1)",
            env.tid()
        ),
    )
    .await;
    assert!(!env.allows(u(w.member), w.t, "create_shared_space").await);
    assert!(env.allows(u(w.admin), w.t, "create_shared_space").await);
    env.t.cleanup().await;
}

#[tokio::test]
async fn link_cap_audience_and_policy() {
    let Some(env) = setup(fast()).await else {
        return;
    };
    let w = world(&env).await;
    let anyone = Principal::Link {
        link_share_id: w.editor_link,
        acting_user: None,
    };
    // The default link_sharing policy (tenant) suspends anyone-audience links.
    assert!(!env.allows(anyone, w.i, "view").await);
    exec(
        &env.pool,
        format!(
            "INSERT INTO proj_tenant_policies (tenant_id, link_sharing, version) VALUES ('{}', 'anyone', 1)",
            env.tid()
        ),
    )
    .await;
    // Editor link: view, comment, edit on existing resources, inherited.
    assert!(env.allows(anyone, w.i, "view").await);
    assert!(env.allows(anyone, w.i, "edit").await);
    // [R6] never create, move, delete or share, whatever the schema says.
    for p in ["create_child", "move_out", "delete", "share"] {
        assert!(!env.allows(anyone, w.f, p).await, "{p}");
    }
    // Tenant-audience link needs the acting user.
    let tenant_link = Principal::Link {
        link_share_id: w.link,
        acting_user: None,
    };
    assert!(!env.allows(tenant_link, w.i, "view").await);
    let with_user = Principal::Link {
        link_share_id: w.link,
        acting_user: Some(w.member),
    };
    assert!(env.allows(with_user, w.i, "view").await);
    assert!(!env.allows(with_user, w.i, "edit").await);
    // Policy tightening suspends links: link_sharing = tenant suspends the anyone link.
    exec(
        &env.pool,
        format!(
            "UPDATE proj_tenant_policies SET link_sharing = 'tenant' WHERE tenant_id = '{}'",
            env.tid()
        ),
    )
    .await;
    assert!(!env.allows(anyone, w.i, "view").await);
    assert!(env.allows(with_user, w.i, "view").await);
    exec(
        &env.pool,
        format!(
            "UPDATE proj_tenant_policies SET link_sharing = 'disabled' WHERE tenant_id = '{}'",
            env.tid()
        ),
    )
    .await;
    assert!(!env.allows(with_user, w.i, "view").await);
    exec(
        &env.pool,
        format!(
            "UPDATE proj_tenant_policies SET link_sharing = 'anyone' WHERE tenant_id = '{}'",
            env.tid()
        ),
    )
    .await;
    assert!(
        env.allows(anyone, w.i, "view").await,
        "re-loosening restores links"
    );
    // Revoked link.
    exec(&env.pool, format!("UPDATE proj_link_shares SET state = 'revoked' WHERE tenant_id = '{}' AND link_share_id = '{}'", env.tid(), w.editor_link)).await;
    assert!(!env.allows(anyone, w.i, "view").await);
    env.t.cleanup().await;
}

#[tokio::test]
async fn expired_tuples_never_grant_and_bound_decision_expiry() {
    let Some(env) = setup(fast()).await else {
        return;
    };
    let w = world(&env).await;
    let (a, b) = (uid(), uid());
    env.user(a, "active", "member", &[]).await;
    env.user(b, "active", "member", &[]).await;
    env.tuple(
        w.f,
        "viewer",
        "user",
        *a.as_uuid(),
        "",
        Some("now() - interval '1 second'"),
    )
    .await;
    env.tuple(
        w.f,
        "viewer",
        "user",
        *b.as_uuid(),
        "",
        Some("now() + interval '20 seconds'"),
    )
    .await;
    assert!(!env.allows(Principal::User(a), w.i, "view").await);
    let d = env.check(Principal::User(b), w.i, "view").await.unwrap();
    assert!(d.allow);
    // [R3] expires_at = min(evaluation + cache TTL, earliest contributing tuple expiry).
    assert!(d.expires_at_ms <= d.evaluated_at_ms + 20_000, "{d:?}");
    assert!(d.expires_at_ms > d.evaluated_at_ms + 15_000, "{d:?}");
    env.t.cleanup().await;
}

#[tokio::test]
async fn never_evaluates_on_an_older_projection() {
    let Some(env) = setup(fast()).await else {
        return;
    };
    let w = world(&env).await;
    let p = Principal::User(w.owner);
    // A revocation committed before the request: the barrier reports a head the projector has
    // not applied yet. The ADS waits, then fails closed with the requirement as token.
    env.heads
        .set(&[(DomainId::Resources, 0, 11), (DomainId::Identity, 0, 5)]);
    let started = Instant::now();
    let e = env.check(p, w.i, "view").await.unwrap_err();
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert_eq!(e.code(), &Code::Core(ErrorCode::Unavailable));
    assert_eq!(detail_code(&e), PROJECTION_BEHIND);
    assert!(e.retry_after_ms().is_some());
    let problem = e.to_problem(
        "example.test",
        "/x",
        &cs_common::id::RequestId::generate().unwrap(),
    );
    let token = problem
        .consistency_token
        .expect("projection_behind carries the requirement");
    let v = cs_authz::tokens::verify_context(
        &token,
        &env.resolver,
        &Expect {
            tid: env.tenant,
            sub: &p.subject(),
            aud: AUD,
            now_s: now_s(),
        },
    )
    .unwrap();
    assert_eq!(
        v.requirement
            .vector
            .position(&CLUSTER, &DomainId::Resources, 0),
        Some(11)
    );
    // The projector catches up while a request waits: it then evaluates.
    let pool = env.pool.clone();
    let tid = env.tid();
    let bg = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        exec(&pool, format!("UPDATE source_positions SET applied_position = 11 WHERE tenant_id = '{tid}' AND source_domain = 'resources' AND partition = 0")).await;
    });
    assert!(env.allows(p, w.i, "view").await);
    bg.await.unwrap();
    // A carried context from another cluster can never be satisfied here.
    let foreign = Requirement::new(
        ConsistencyVector::from_components([VectorComponent {
            cluster_id: Uuid::from_bytes([0x22; 16]),
            domain_id: DomainId::Resources,
            partition: 0,
            position: 1,
        }])
        .unwrap(),
        Epoch::ZERO,
    );
    let e = env
        .ads
        .check(
            env.tenant,
            p,
            w.i,
            "view",
            Consistency {
                carried: &[foreign],
                av: None,
            },
            AUD,
        )
        .await
        .unwrap_err();
    assert_eq!(detail_code(&e), PROJECTION_BEHIND);
    // Epoch floor from `av` above the projection's epoch: unavailable, never an older epoch.
    let e = env
        .ads
        .check(
            env.tenant,
            p,
            w.i,
            "view",
            Consistency {
                carried: &[],
                av: Some(Epoch::new(0, 1)),
            },
            AUD,
        )
        .await
        .unwrap_err();
    assert_eq!(detail_code(&e), PROJECTION_BEHIND);
    exec(
        &env.pool,
        format!(
            "INSERT INTO tenant_epochs (tenant_id, epoch, version) VALUES ('{}', 1, 1)",
            env.tid()
        ),
    )
    .await;
    let d = env
        .ads
        .check(
            env.tenant,
            p,
            w.i,
            "view",
            Consistency {
                carried: &[],
                av: Some(Epoch::new(0, 1)),
            },
            AUD,
        )
        .await
        .unwrap();
    assert_eq!(d.epoch, Epoch::new(0, 1));
    // A rebuilding tenant fails closed immediately.
    exec(
        &env.pool,
        format!(
            "UPDATE tenant_epochs SET state = 'rebuilding' WHERE tenant_id = '{}'",
            env.tid()
        ),
    )
    .await;
    let e = env.check(p, w.i, "view").await.unwrap_err();
    assert_eq!(detail_code(&e), PROJECTION_REBUILDING);
    env.t.cleanup().await;
}

fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn row_budget_and_group_limit_fail_closed() {
    let Some(env) = setup(AuthzPolicy {
        ads_max_rows_per_check: 256,
        ..fast()
    })
    .await
    else {
        return;
    };
    let w = world(&env).await;
    // A user in 300 groups: resolving the closure alone exceeds the 256-row budget.
    let many: Vec<Uuid> = (0..300).map(|_| gid()).collect();
    let big = uid();
    env.user(big, "active", "member", &many).await;
    let e = env
        .check(Principal::User(big), w.i, "view")
        .await
        .unwrap_err();
    assert_eq!(e.code(), &Code::Core(ErrorCode::Unavailable));
    assert_eq!(detail_code(&e), "authz_complexity");
    // Over-limit closure: typed error, never a partial allow.
    let over = uid();
    env.user(over, "active", "member", &[]).await;
    exec(&env.pool, format!("UPDATE proj_principals SET closure_state = 'over_limit' WHERE tenant_id = '{}' AND principal_id = '{over}'", env.tid())).await;
    let e = env
        .check(Principal::User(over), w.i, "view")
        .await
        .unwrap_err();
    assert_eq!(e.code(), &Code::Core(ErrorCode::InvalidRequest));
    assert_eq!(detail_code(&e), "group_complexity_limit");
    // batch_check reports the over-budget item and still answers the others.
    let out = env
        .ads
        .batch_check(
            env.tenant,
            Principal::User(big),
            &[(w.i, "view".into())],
            Consistency::default(),
            AUD,
        )
        .await
        .unwrap();
    assert_eq!(
        detail_code(out[0].as_ref().unwrap_err()),
        "authz_complexity"
    );
    let out = env
        .ads
        .batch_check(
            env.tenant,
            Principal::User(w.viewer),
            &[
                (w.i, "view".into()),
                (w.s, "view".into()),
                (w.f, "edit".into()),
            ],
            Consistency::default(),
            AUD,
        )
        .await
        .unwrap();
    let allows: Vec<bool> = out.into_iter().map(|d| d.unwrap().allow).collect();
    assert_eq!(allows, vec![true, false, false]);
    env.t.cleanup().await;
}

#[tokio::test]
async fn lookup_pages_are_exact_and_bounded() {
    let Some(env) = setup(fast()).await else {
        return;
    };
    let w = world(&env).await;
    // More children under F so that pages split.
    let mut extra = Vec::new();
    for _ in 0..5 {
        let r = rid();
        env.resource(r, "devfixture.item", Some(w.f), true).await;
        extra.push(r);
    }
    let keys = [CursorKey {
        version: 1,
        key: Arc::from(vec![5u8; 32]),
    }];
    let collect = |principal: Principal,
                   within: Option<ResourceId>,
                   ty: Option<&'static str>,
                   page: usize| {
        let env = &env;
        let keys = &keys;
        async move {
            let mut all = Vec::new();
            let mut cursor: Option<String> = None;
            for _ in 0..100 {
                let p = env
                    .ads
                    .lookup(
                        LookupRequest {
                            tenant: env.tenant,
                            principal,
                            permission: "view",
                            type_name: ty,
                            within,
                            page_size: page,
                            cursor: cursor.as_deref(),
                            consistency: Consistency::default(),
                            aud: AUD,
                            now_s: now_s(),
                            cursor_ttl_s: 3600,
                        },
                        keys,
                    )
                    .await
                    .unwrap();
                all.extend(p.resources);
                match p.next_cursor {
                    Some(c) => cursor = Some(c),
                    None => return all,
                }
            }
            panic!("lookup did not terminate");
        }
    };
    let set = |v: Vec<ResourceId>| -> BTreeSet<ResourceId> {
        let n = v.len();
        let s: BTreeSet<_> = v.into_iter().collect();
        assert_eq!(s.len(), n, "a resource was returned twice");
        s
    };
    let mut want_owner: BTreeSet<ResourceId> = [w.s, w.f, w.i].into_iter().collect();
    want_owner.extend(extra.iter().copied());
    for page in [1, 2, 200] {
        assert_eq!(
            set(collect(Principal::User(w.owner), None, None, page).await),
            want_owner,
            "page {page}"
        );
    }
    let mut want_viewer: BTreeSet<ResourceId> = [w.f, w.i].into_iter().collect();
    want_viewer.extend(extra.iter().copied());
    assert_eq!(
        set(collect(Principal::User(w.viewer), None, None, 3).await),
        want_viewer
    );
    // Editor: F2, I2 (descendant) and I (subject set? not a direct tuple: not reachable by the
    // index), confirmed by check.
    let ed = set(collect(Principal::User(w.editor), None, None, 2).await);
    assert!(ed.contains(&w.f2) && ed.contains(&w.i2));
    // Type filter and `within`.
    let spaces = set(collect(Principal::User(w.owner), None, Some("core.space"), 10).await);
    assert_eq!(spaces, [w.s].into_iter().collect());
    let mut within_f: BTreeSet<ResourceId> = [w.i].into_iter().collect();
    within_f.extend(extra.iter().copied());
    assert_eq!(
        set(collect(Principal::User(w.owner), Some(w.f), None, 2).await),
        within_f
    );
    // Cursor bound to principal and request.
    let first = env
        .ads
        .lookup(
            LookupRequest {
                tenant: env.tenant,
                principal: Principal::User(w.owner),
                permission: "view",
                type_name: None,
                within: None,
                page_size: 1,
                cursor: None,
                consistency: Consistency::default(),
                aud: AUD,
                now_s: now_s(),
                cursor_ttl_s: 3600,
            },
            &keys,
        )
        .await
        .unwrap();
    let c = first.next_cursor.unwrap();
    let e = env
        .ads
        .lookup(
            LookupRequest {
                tenant: env.tenant,
                principal: Principal::User(w.viewer),
                permission: "view",
                type_name: None,
                within: None,
                page_size: 1,
                cursor: Some(&c),
                consistency: Consistency::default(),
                aud: AUD,
                now_s: now_s(),
                cursor_ttl_s: 3600,
            },
            &keys,
        )
        .await
        .unwrap_err();
    assert_eq!(detail_code(&e), "cursor_invalid");
    // [R10] a later page enforces the cursor's requirement: the projection now trails it.
    env.positions(&[(DomainId::Resources, 0, 9)]).await;
    env.heads.set(&[]);
    let e = env
        .ads
        .lookup(
            LookupRequest {
                tenant: env.tenant,
                principal: Principal::User(w.owner),
                permission: "view",
                type_name: None,
                within: None,
                page_size: 1,
                cursor: Some(&c),
                consistency: Consistency::default(),
                aud: AUD,
                now_s: now_s(),
                cursor_ttl_s: 3600,
            },
            &keys,
        )
        .await
        .unwrap_err();
    assert_eq!(detail_code(&e), PROJECTION_BEHIND);
    env.t.cleanup().await;
}

fn rejection(e: &Error) -> TokenRejection {
    std::error::Error::source(e)
        .and_then(|c| c.downcast_ref::<TokenRejection>())
        .cloned()
        .unwrap_or_else(|| panic!("no rejection cause in {e:?}"))
}

#[tokio::test]
async fn snapshot_handles_vector_and_ancestry() {
    let Some(env) = setup(fast()).await else {
        return;
    };
    let w = world(&env).await;
    let sub = "user:someone";
    let req = Requirement::new(
        ConsistencyVector::from_components([VectorComponent {
            cluster_id: CLUSTER,
            domain_id: DomainId::Resources,
            partition: 4,
            position: 77,
        }])
        .unwrap(),
        Epoch::new(0, 3),
    );
    let now = now_s();
    let expect = Expect {
        tid: env.tenant,
        sub,
        aud: AUD,
        now_s: now,
    };
    let (_, h) = env
        .handles
        .issue_vector(env.tenant, sub, AUD, &req, now, 600)
        .await
        .unwrap();
    assert_eq!(
        env.handles
            .resolve(&h, &env.resolver, &expect)
            .await
            .unwrap(),
        ResolvedHandle::Vector(req.clone())
    );
    // Binding: wrong subject, audience and tenant.
    let e = env
        .handles
        .resolve(
            &h,
            &env.resolver,
            &Expect {
                sub: "user:other",
                ..expect
            },
        )
        .await
        .unwrap_err();
    assert_eq!(rejection(&e), TokenRejection::WrongSubject);
    assert_eq!(detail_code(&e), "consistency_token_invalid");
    let e = env
        .handles
        .resolve(&h, &env.resolver, &Expect { aud: "x", ..expect })
        .await
        .unwrap_err();
    assert_eq!(rejection(&e), TokenRejection::WrongAudience);
    let e = env
        .handles
        .resolve(
            &h,
            &env.resolver,
            &Expect {
                tid: TenantId::generate().unwrap(),
                ..expect
            },
        )
        .await
        .unwrap_err();
    assert_eq!(rejection(&e), TokenRejection::WrongTenant);
    // Tamper.
    let mut b = h.clone().into_bytes();
    let i = b.len() / 3;
    b[i] = if b[i] == b'A' { b'B' } else { b'A' };
    let e = env
        .handles
        .resolve(&String::from_utf8(b).unwrap(), &env.resolver, &expect)
        .await
        .unwrap_err();
    assert!(matches!(
        rejection(&e),
        TokenRejection::BadSignature | TokenRejection::Malformed
    ));
    // Expired row (signed expiry still in the verifier's future): rejected by the store.
    let (_, old) = env
        .handles
        .issue_vector(env.tenant, sub, AUD, &req, 1000, 60)
        .await
        .unwrap();
    let e = env
        .handles
        .resolve(
            &old,
            &env.resolver,
            &Expect {
                now_s: 1001,
                ..expect
            },
        )
        .await
        .unwrap_err();
    assert_eq!(rejection(&e), TokenRejection::Expired);
    // Unknown handle (row gone).
    let (hid, gone) = env
        .handles
        .issue_vector(env.tenant, sub, AUD, &req, now, 600)
        .await
        .unwrap();
    exec(
        &env.pool,
        format!("DELETE FROM context_handles WHERE handle_id = '{hid}'"),
    )
    .await;
    let e = env
        .handles
        .resolve(&gone, &env.resolver, &expect)
        .await
        .unwrap_err();
    assert_eq!(rejection(&e), TokenRejection::UnknownHandle);
    // Ancestry [R18]: chain from the resource to the root, root last.
    let (_, ah, content) = env
        .handles
        .issue_ancestry(env.tenant, sub, AUD, w.i, now, 600)
        .await
        .unwrap();
    let chain: Vec<ResourceId> = content.chain.iter().map(|c| c.0).collect();
    assert_eq!(chain, vec![w.i, w.f, w.s]);
    assert_eq!(content.acl_versions.len(), 32);
    match env
        .handles
        .resolve(&ah, &env.resolver, &expect)
        .await
        .unwrap()
    {
        ResolvedHandle::Ancestry(a) => assert_eq!(a, content),
        other => panic!("{other:?}"),
    }
    // CS-Consistency: contexts and vector handles merge; an ancestry handle is the wrong kind.
    let (cs, ck, cv) = signer("consistency", 1);
    let _ = (ck, cv);
    let ctx = ContextIssuer {
        iss: "i".into(),
        signer: cs,
    }
    .issue(ContextSpec {
        tid: env.tenant,
        sub,
        aud: AUD,
        written: &Requirement::default(),
        carried: &Requirement::default(),
        affected: vec![],
        now_s: now,
        ttl_s: 600,
    })
    .unwrap();
    let reqs = env
        .handles
        .resolve_header(&format!("{ctx}, {h}"), &env.resolver, &expect)
        .await
        .unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[1], req);
    let e = env
        .handles
        .resolve_header(&format!("{ctx},{ah}"), &env.resolver, &expect)
        .await
        .unwrap_err();
    assert_eq!(rejection(&e), TokenRejection::WrongKind);
    let e = env
        .handles
        .resolve_header(&format!("{h},{h},{h},{h},{h}"), &env.resolver, &expect)
        .await
        .unwrap_err();
    assert_eq!(rejection(&e), TokenRejection::TooMany);
    env.t.cleanup().await;
}

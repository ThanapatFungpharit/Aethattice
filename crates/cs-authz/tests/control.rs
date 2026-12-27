//! Two processes of the control role and the updater's database user (M2 contract §0.4, §2.3, §13.1
//! tests 3 and 7).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cs_authz::artifact::feed_keys;
use cs_authz::control::{Control, Timing, check_source_user};
use cs_authz::error::AuthzError;
use cs_authz::heartbeat::{Heartbeat, open_heartbeat};
use cs_authz::updater::{Provision, Provisioner, SourceDomain};
use cs_authz::writer::WriterProgress;
use cs_common::Secret;
use cs_common::config::{DomainConfig, PoolConfig};
use cs_common::error::Error;
use cs_common::id::{TenantId, UserId};
use cs_common::vector::DomainId;
use cs_db::migrate::{Migrator, common_migrations};
use cs_db::testing::TestDomains;
use cs_db::{DomainPool, RetryPolicy};
use cs_identity::admin::{IdentityAdmin, Member, NewUser, UserKind};
use cs_kms::{Kms, LocalSoftwareKms};
use futures::future::BoxFuture;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use uuid::Uuid;

struct Ignore;

impl Provisioner for Ignore {
    fn request(&self, _: Provision) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async { Ok(()) })
    }
}

/// Generous budgets: the test is about the order of things, not about this machine's speed.
const TIMING: Timing = Timing {
    heartbeat_interval: Duration::from_millis(250),
    publish_budget: Duration::from_secs(5),
    poll_interval: Duration::from_millis(100),
    takeover_delay: Duration::from_secs(6),
    start_budget: Duration::from_secs(5),
    key_rotation: Duration::from_secs(86_400),
    reconcile_period: Duration::from_secs(3_600),
    record_retention_hours: 24,
};

fn id() -> Uuid {
    TenantId::generate().unwrap().into_uuid()
}

async fn execute(pool: &DomainPool, sql: String) {
    pool.transaction(move |tx| {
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

async fn heartbeat(pool: &DomainPool, kms: &dyn Kms) -> Option<Heartbeat> {
    let envelope: Option<Vec<u8>> = pool
        .transaction(|tx| {
            Box::pin(async move {
                Ok(sqlx::query_scalar("SELECT envelope FROM heartbeat")
                    .fetch_optional(tx.conn())
                    .await?)
            })
        })
        .await
        .unwrap();
    let keys = feed_keys(kms).await.unwrap();
    envelope.map(|envelope| open_heartbeat(&envelope, &keys).unwrap())
}

/// Wait for a heartbeat that satisfies `wanted`.
async fn heartbeat_with(
    pool: &DomainPool,
    kms: &dyn Kms,
    what: &str,
    wanted: impl Fn(&Heartbeat) -> bool,
) -> Heartbeat {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let last = heartbeat(pool, kms).await;
        if let Some(found) = last.as_ref().filter(|h| wanted(h)) {
            return found.clone();
        }
        assert!(
            Instant::now() < end,
            "no heartbeat with {what}; the last one: {last:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Wait until the check of the source's user finds `excess`, or nothing: other sessions see changed
/// rights a moment later.
async fn source_user_becomes(source: &SourceDomain, excess: Option<&str>) {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let found = check_source_user(source).await;
        match (&found, excess) {
            (Ok(()), None) => return,
            (Err(AuthzError::BroadSourceUser { rights, .. }), Some(excess))
                if rights.contains(excess) =>
            {
                return;
            }
            _ => assert!(Instant::now() < end, "want {excess:?}, found {found:?}"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn a_standby_takes_over_from_a_killed_writer_without_gaps() {
    // Shown when the test fails: the role reports its problems only in the log.
    let _ = tracing_subscriber::fmt()
        .with_env_filter("warn,cs_authz=debug")
        .with_test_writer()
        .try_init();
    let domains = [DomainId::Identity, DomainId::Resources, DomainId::Authz];
    let Some(domains) = TestDomains::create(&domains).await else {
        return;
    };
    for (domain, own) in [
        (DomainId::Identity, cs_identity::migrations().unwrap()),
        (DomainId::Resources, cs_resources::migrations().unwrap()),
        (DomainId::Authz, cs_authz::migrations().unwrap()),
    ] {
        let set = common_migrations().unwrap().merge(own).unwrap();
        Migrator::run(domains.pool(&domain), &set).await.unwrap();
    }
    let authz = domains.pool(&DomainId::Authz);
    let keys = tempfile::tempdir().unwrap();
    let root_key = keys.path().join("root.key");
    LocalSoftwareKms::init(&root_key, None).unwrap();

    // The updater's own user, with the rights of the grants file and no more.
    let user = format!("cs_test_updater_{}", id().simple());
    execute(authz, format!("CREATE ROLE {user} LOGIN")).await;
    let grants =
        include_str!("../sql/updater_source_grants.sql").replace("cs_authz_updater", &user);
    let server = domains.admin_url().rsplit_once('/').unwrap().0;
    let host = server.rsplit_once('@').unwrap().1;
    let mut sources = Vec::new();
    let cluster_id = id();
    for domain in [DomainId::Identity, DomainId::Resources] {
        let url = format!(
            "postgres://{user}@{host}/{}",
            domains.database_name(&domain)
        );
        let connection = DomainConfig {
            url: Secret::new(url),
            pool: PoolConfig::default(),
        };
        let pool =
            DomainPool::connect_lazy(domain.clone(), &connection, RetryPolicy::default()).unwrap();
        let source = SourceDomain {
            domain,
            cluster_id,
            pool,
        };
        match check_source_user(&source).await {
            Err(AuthzError::MissingSourceRights { tables, .. }) => {
                assert_eq!(tables, "outbox, outbox_activity, outbox_counters");
            }
            other => panic!("{other:?}"),
        }
        execute(domains.pool(&source.domain), grants.clone()).await;
        check_source_user(&source).await.unwrap();
        sources.push(source);
    }
    let broad = SourceDomain {
        pool: domains.pool(&DomainId::Identity).clone(),
        ..sources[0].clone()
    };
    match check_source_user(&broad).await {
        Err(AuthzError::BroadSourceUser { rights, .. }) => assert!(rights.contains("table users")),
        other => panic!("{other:?}"),
    }

    // Rights that a look at the outbox tables alone would miss.
    let group = format!("{user}_group");
    let identity = domains.pool(&DomainId::Identity);
    execute(identity, format!("CREATE ROLE {group}")).await;
    for (grant, revoke, found) in [
        (
            format!("ALTER ROLE {user} NOINHERIT; GRANT {group} TO {user}"),
            format!("REVOKE {group} FROM {user}"),
            "member of",
        ),
        (
            format!("ALTER ROLE {user} CREATEROLE"),
            format!("ALTER ROLE {user} NOCREATEROLE"),
            "role attributes",
        ),
        (
            format!("GRANT TRIGGER ON outbox TO {user}"),
            format!("REVOKE TRIGGER ON outbox FROM {user}"),
            "table outbox",
        ),
        (
            format!("GRANT SELECT (tenant_id) ON users TO {user}"),
            format!("REVOKE SELECT (tenant_id) ON users FROM {user}"),
            "table users",
        ),
        (
            format!("GRANT CREATE ON SCHEMA public TO {user}"),
            format!("REVOKE CREATE ON SCHEMA public FROM {user}"),
            "CREATE in schema public",
        ),
    ] {
        execute(identity, grant).await;
        source_user_becomes(&sources[0], Some(found)).await;
        execute(identity, revoke).await;
        source_user_becomes(&sources[0], None).await;
    }
    execute(identity, format!("DROP ROLE {group}")).await;

    // The reconcilers' user is the subject of tests/reconcile.rs.
    let mut reconciled = Vec::new();
    let reconciler = format!("{user}_reconciler");
    execute(authz, format!("CREATE ROLE {reconciler} LOGIN")).await;
    for (domain, grants) in [
        (
            DomainId::Identity,
            include_str!("../sql/reconciler_grants.identity.sql"),
        ),
        (
            DomainId::Resources,
            include_str!("../sql/reconciler_grants.resources.sql"),
        ),
    ] {
        let grants = grants.replace("cs_authz_reconciler", &reconciler);
        execute(domains.pool(&domain), grants).await;
        let connection = DomainConfig {
            url: Secret::new(format!(
                "postgres://{reconciler}@{host}/{}",
                domains.database_name(&domain)
            )),
            pool: PoolConfig::default(),
        };
        let retry = RetryPolicy::default();
        let pool = DomainPool::connect_lazy(domain.clone(), &connection, retry).unwrap();
        reconciled.push(SourceDomain {
            domain,
            cluster_id,
            pool,
        });
    }
    let reconciled: [SourceDomain; 2] = reconciled.try_into().unwrap();

    let active = Arc::new(AtomicUsize::new(0));
    let process = |sources: &[SourceDomain]| {
        let active = active.clone();
        let control = Control {
            cluster_id,
            node_id: id(),
            timing: TIMING,
            authz: authz.clone(),
            sources: sources.to_vec(),
            reconciled: reconciled.clone(),
            // Each process opens the key store itself.
            kms: Arc::new(LocalSoftwareKms::open(&root_key, None).unwrap()),
            provisioner: Arc::new(Ignore),
            while_active: Arc::new(move || {
                active.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {})
            }),
            allow_broad_source_user: false,
        };
        tokio::spawn(async move { control.run(std::future::pending()).await })
    };
    let kms = LocalSoftwareKms::open(&root_key, None).unwrap();
    // A process whose updater has too many rights never becomes the writer.
    let refused = process(&[broad]);
    tokio::time::sleep(Duration::from_secs(2)).await;
    refused.abort();
    assert!(heartbeat(authz, &kms).await.is_none());
    let first = process(&sources);
    let began = heartbeat_with(authz, &kms, "a tick", |h| h.updater_tick > 0).await;
    assert_eq!(began.writer_generation, 1);
    let second = process(&sources);

    // A revocation, applied by the first writer.
    let admin = IdentityAdmin::new(domains.pool(&DomainId::Identity).clone()).unwrap();
    let tenant = admin.create_tenant("Acme").await.unwrap().tenant_id;
    let group = admin.create_group(tenant, "G").await.unwrap().group_id;
    let mut users: Vec<UserId> = Vec::new();
    for login in ["a", "b"] {
        let new = NewUser {
            login: login.into(),
            kind: UserKind::Member,
            display_name: None,
        };
        let user = admin.create_user(tenant, new).await.unwrap().user_id;
        admin
            .add_member(tenant, group, Member::User(user), None)
            .await
            .unwrap();
        users.push(user);
    }
    let remove = async |user| {
        admin
            .remove_member(tenant, group, Member::User(user), None)
            .await
            .unwrap()
    };
    remove(users[0]).await;
    let total = |h: &Heartbeat| h.heads.iter().sum::<i64>();
    let before = heartbeat_with(authz, &kms, "one record", |h| total(h) == 1).await;
    assert_eq!(
        before.writer_generation, 1,
        "an idle standby never takes over"
    );
    assert_eq!(active.load(Ordering::SeqCst), 1);

    first.abort();
    remove(users[1]).await;
    let after = heartbeat_with(authz, &kms, "two records", |h| total(h) == 2).await;
    assert_eq!(after.writer_generation, 2);
    assert_eq!(active.load(Ordering::SeqCst), 2);
    let sequences: Vec<(i64, i64, i64)> = authz
        .transaction(|tx| {
            Box::pin(async move {
                Ok(sqlx::query_as(
                    "SELECT sequence, tenant_sequence, writer_generation FROM revocation_records \
                     ORDER BY sequence",
                )
                .fetch_all(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap();
    assert_eq!(sequences, [(1, 1, 1), (2, 2, 2)]);

    // A process of another cluster never writes here.
    let foreign = WriterProgress::read(authz, id()).await;
    assert!(matches!(foreign, Err(AuthzError::ForeignCluster(c)) if c == cluster_id));
    second.abort();
    let _ = second.await;
    for (sources, user) in [(&sources[..], &user), (&reconciled[..], &reconciler)] {
        for source in sources {
            source.pool.close().await;
            let owned = format!("DROP OWNED BY {user}");
            execute(domains.pool(&source.domain), owned).await;
        }
        execute(authz, format!("DROP ROLE {user}")).await;
    }
    domains.cleanup().await;
}

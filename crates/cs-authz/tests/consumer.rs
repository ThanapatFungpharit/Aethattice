//! The revocation consumer against a real writer and real source domains (spec §6.6; M2 contract
//! §2.5, §13.1 test 2). The rules with exact times are unit tests in `freshness.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use cs_authz::consumer::{Consumer, Freshness, RECORDS};
use cs_authz::decision::{Currency, Decisions, Principal};
use cs_authz::freshness::StaleReason;
use cs_authz::heartbeat::Publisher;
use cs_authz::keys::{self, AUTHZ_CACHE, Keyring};
use cs_authz::shared::Shared;
use cs_common::error::Error;
use cs_common::id::ResourceId;
use cs_common::vector::{ConsistencyVector, DomainId};
use cs_db::DomainPool;
use cs_db::outbox::Outbox;
use cs_identity::admin::{NewUser, UserKind};
use std::sync::Arc;
use std::time::{Duration, Instant};
use support::{Env, drain, source};

/// Long enough that a slow database does not count as stale.
const RELAXED: Freshness = Freshness {
    staleness: Duration::from_secs(60),
    poll_interval: Duration::from_millis(100),
    sampling_interval: Duration::from_secs(20),
    lag_bound: Duration::from_secs(30),
};

fn authz(env: &Env) -> &DomainPool {
    env.domains.pool(&DomainId::Authz)
}

fn consumer(env: &Env, times: Freshness) -> Arc<Consumer> {
    let source = |domain| source(&env.domains, env.cluster, domain);
    Arc::new(Consumer::new(
        env.cluster,
        env.cluster,
        "api",
        times,
        authz(env).clone(),
        vec![source(DomainId::Identity), source(DomainId::Resources)],
        env.kms.clone(),
    ))
}

async fn execute(env: &Env, sql: &'static str) {
    let run = authz(env).transaction(move |tx| {
        Box::pin(async move {
            sqlx::raw_sql(sql).execute(tx.conn()).await?;
            Ok(())
        })
    });
    run.await.unwrap();
}

fn reason(error: &Error) -> &str {
    &error.field_errors()[0].code
}

#[tokio::test]
async fn decisions_need_a_feed_that_is_proven_current() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let space = env.create("core.space", None).await;
    let folder = env.create("drive.folder", Some(space)).await;
    drain(&mut env.updater).await;
    let mut publisher = Publisher::new(env.writer, env.kms.clone()).await.unwrap();
    let pool = authz(&env).clone();
    let consumer = consumer(&env, RELAXED);
    let wait = Duration::from_millis(100);
    let decisions = Decisions::new(pool.clone(), Currency::Consumer(consumer.clone()), wait);
    let (tenant, owner, none) = (env.tenant, env.owner(), ConsistencyVector::new());
    let check = || decisions.check(tenant, owner, space, "view", &none);

    // Current only after a second heartbeat.
    consumer.poll().await.unwrap();
    assert_eq!(consumer.stale(), Some(StaleReason::Starting));
    publisher.publish(&pool, 1).await.unwrap();
    consumer.poll().await.unwrap();
    consumer.poll().await.unwrap();
    assert_eq!(consumer.stale(), Some(StaleReason::Starting));
    assert_eq!(reason(&check().await.unwrap_err()), "revocation_stale");
    publisher.publish(&pool, 2).await.unwrap();
    consumer.poll().await.unwrap();
    assert_eq!(consumer.stale(), None);
    assert!(check().await.unwrap().allowed);

    // Two records, applied in order.
    env.trash(folder).await;
    let other = env.create("drive.folder", Some(space)).await;
    env.trash(other).await;
    drain(&mut env.updater).await;
    publisher.publish(&pool, 3).await.unwrap();
    consumer.poll().await.unwrap();
    assert_eq!(consumer.stale(), None);
    consumer.report().await.unwrap();

    // A record in the middle disappears: refused until it is back.
    let third = env.create("drive.folder", Some(space)).await;
    env.trash(third).await;
    let fourth = env.create("drive.folder", Some(space)).await;
    env.trash(fourth).await;
    drain(&mut env.updater).await;
    publisher.publish(&pool, 4).await.unwrap();
    execute(
        &env,
        "CREATE TABLE kept AS SELECT * FROM revocation_records WHERE sequence = 3; \
         DELETE FROM revocation_records WHERE sequence = 3",
    )
    .await;
    consumer.poll().await.unwrap();
    assert_eq!(consumer.stale(), Some(StaleReason::Gap));
    assert_eq!(reason(&check().await.unwrap_err()), "revocation_stale");
    publisher.publish(&pool, 5).await.unwrap();
    consumer.poll().await.unwrap();
    assert_eq!(consumer.stale(), Some(StaleReason::Gap));

    // A record with another content than the signed one.
    execute(
        &env,
        "INSERT INTO revocation_records SELECT * FROM kept; \
         UPDATE revocation_records SET envelope = \
         (SELECT envelope FROM revocation_records WHERE sequence = 1) WHERE sequence = 3",
    )
    .await;
    consumer.poll().await.unwrap();
    assert_eq!(consumer.stale(), Some(StaleReason::Invalid));
    execute(
        &env,
        "UPDATE revocation_records SET envelope = (SELECT envelope FROM kept) WHERE sequence = 3; \
         DROP TABLE kept",
    )
    .await;
    for tick in [6, 7] {
        assert!(consumer.stale().is_some());
        publisher.publish(&pool, tick).await.unwrap();
        consumer.poll().await.unwrap();
    }
    assert_eq!(consumer.stale(), None);

    // Everything the consumer has not read yet is past its retention: it starts again.
    let fifth = env.create("drive.folder", Some(space)).await;
    env.trash(fifth).await;
    drain(&mut env.updater).await;
    execute(&env, "DELETE FROM revocation_records").await;
    publisher.publish(&pool, 8).await.unwrap();
    consumer.poll().await.unwrap();
    assert_eq!(consumer.stale(), Some(StaleReason::Starting));
    for tick in [9, 10] {
        publisher.publish(&pool, tick).await.unwrap();
        consumer.poll().await.unwrap();
    }
    assert_eq!(consumer.stale(), None);
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_tenant_whose_projection_lags_is_refused_alone() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let other = env.admin.create_tenant("Other").await.unwrap().tenant_id;
    drain(&mut env.updater).await;
    let times = Freshness {
        lag_bound: Duration::from_secs(3),
        ..RELAXED
    };
    let consumer = consumer(&env, times);
    let mut publisher = Publisher::new(env.writer, env.kms.clone()).await.unwrap();
    let pool = authz(&env).clone();
    let tenants = [env.tenant.into_uuid(), other.into_uuid()];
    let mut tick = 0;
    let mut beat = async || {
        tick += 1;
        publisher.publish(&pool, tick).await.unwrap();
        consumer.poll().await.unwrap();
    };
    beat().await;
    beat().await;
    consumer.admit(other).await.unwrap();

    // The updater does not run. A new head may still be unapplied.
    consumer.admit(env.tenant).await.unwrap();
    env.create("core.space", None).await;
    consumer.sample(&tenants).await.unwrap();
    consumer.admit(env.tenant).await.unwrap();
    tokio::time::sleep(Duration::from_millis(3_100)).await;
    beat().await;
    beat().await;
    consumer.sample(&tenants).await.unwrap();
    let refused = consumer.admit(env.tenant).await.unwrap_err();
    assert_eq!(reason(&refused), "revocation_stale");
    consumer.admit(other).await.unwrap();
    assert_eq!(consumer.stale(), None, "the process itself is current");
    drain(&mut env.updater).await;
    beat().await;
    consumer.sample(&tenants).await.unwrap();
    consumer.admit(env.tenant).await.unwrap();

    // Nothing here may read a whole table, whatever the statistics say.
    let plans = [
        (
            &DomainId::Resources,
            format!("EXPLAIN {}", heads_with_literals()),
        ),
        (
            &DomainId::Authz,
            format!(
                "EXPLAIN {}",
                RECORDS
                    .replace("$1", "'{1,2}'")
                    .replace("$2", "'{0,5}'")
                    .replace("$3", "'{9,9}'")
                    .replace("$4", "500")
            ),
        ),
    ];
    for (domain, sql) in plans {
        let plan: Vec<String> = env
            .domains
            .pool(domain)
            .transaction(move |tx| {
                let sql = sql.clone();
                Box::pin(async move {
                    let sql = sqlx::AssertSqlSafe(sql);
                    Ok(sqlx::query_scalar(sql).fetch_all(tx.conn()).await?)
                })
            })
            .await
            .unwrap();
        let plan = plan.join("\n");
        assert!(!plan.contains("Seq Scan"), "{plan}");
    }
    env.domains.cleanup().await;
}

fn heads_with_literals() -> String {
    Outbox::HEADS
        .replace("$1", "'{00000000-0000-0000-0000-000000000001}'")
        .replace("$2", "'{0,1,2}'")
}

#[tokio::test]
async fn a_stopped_updater_makes_every_consumer_refuse_within_s() {
    let Some(env) = Env::new().await else { return };
    let staleness = Duration::from_secs(4);
    let times = Freshness {
        staleness,
        lag_bound: Duration::from_secs(2),
        ..RELAXED
    };
    let consumer = consumer(&env, times);
    let mut publisher = Publisher::new(env.writer, env.kms.clone()).await.unwrap();
    let pool = authz(&env).clone();
    let running = tokio::spawn({
        let consumer = consumer.clone();
        async move { consumer.run().await }
    });
    // The updater's tick rises until the consumer is current, then stops; heartbeats go on.
    let mut tick = 0;
    let began = Instant::now();
    while consumer.stale().is_some() {
        assert!(began.elapsed() < Duration::from_secs(20), "never current");
        tick += 1;
        publisher.publish(&pool, tick).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let stopped = Instant::now();
    while consumer.stale().is_none() {
        assert!(stopped.elapsed() < staleness, "still allowed after S");
        publisher.publish(&pool, tick).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(consumer.stale(), Some(StaleReason::UpdaterStopped));
    assert!(consumer.admit(env.tenant).await.is_err());
    consumer.report().await.unwrap();
    let reported: (bool, Option<String>) = pool
        .transaction(|tx| {
            Box::pin(async move {
                let sql = "SELECT stale, stale_reason FROM consumers WHERE role = 'api'";
                Ok(sqlx::query_as(sql).fetch_one(tx.conn()).await?)
            })
        })
        .await
        .unwrap();
    assert_eq!(reported, (true, Some("updater_stopped".into())));
    running.abort();
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_decision_is_reused_until_a_revocation_arrives() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let space = env.create("core.space", None).await;
    let folder = env.create("drive.folder", Some(space)).await;
    drain(&mut env.updater).await;
    let mut publisher = Publisher::new(env.writer, env.kms.clone()).await.unwrap();
    let pool = authz(&env).clone();
    let consumer = consumer(&env, RELAXED);
    for tick in [1, 2] {
        publisher.publish(&pool, tick).await.unwrap();
        consumer.poll().await.unwrap();
    }
    let wait = Duration::from_millis(100);
    let decisions = Decisions::new(pool.clone(), Currency::Consumer(consumer.clone()), wait);
    let (tenant, owner, none) = (env.tenant, env.owner(), ConsistencyVector::new());
    let check = async || {
        let decision = decisions.check(tenant, owner, folder, "view", &none).await;
        decision.unwrap()
    };
    let first = check().await;
    assert!(first.require().is_ok());
    assert_eq!(check().await.snapshot_id, first.snapshot_id);
    let write = decisions
        .check_for_write(tenant, owner, folder, "view", &none)
        .await
        .unwrap();
    assert_ne!(write.snapshot_id, first.snapshot_id);

    // Trashing the space takes the folder below it away, by one record for the space.
    env.trash(space).await;
    drain(&mut env.updater).await;
    publisher.publish(&pool, 3).await.unwrap();
    consumer.poll().await.unwrap();
    let after = check().await;
    assert_ne!(after.snapshot_id, first.snapshot_id);
    assert!(after.trashed && after.require().is_err());
    // A refusal is evaluated each time.
    assert_ne!(check().await.snapshot_id, after.snapshot_id);

    // An epoch that changed ends every decision of the tenant, with no record.
    let other = env.create("core.space", None).await;
    drain(&mut env.updater).await;
    let view = async || {
        let decision = decisions.check(tenant, owner, other, "view", &none).await;
        decision.unwrap().snapshot_id
    };
    let kept = view().await;
    assert_eq!(view().await, kept);
    execute(
        &env,
        "INSERT INTO authz_epochs (scope, epoch) \
         SELECT DISTINCT tenant_id, 2 FROM proj_principals",
    )
    .await;
    consumer.sample(&[tenant.into_uuid()]).await.unwrap();
    assert_ne!(view().await, kept);
    env.domains.cleanup().await;
}

/// Entries under `prefix` in the test Valkey.
async fn stored(connection: &mut redis::aio::MultiplexedConnection, prefix: &str) -> Vec<String> {
    let mut keys = redis::cmd("KEYS");
    keys.arg(format!("{prefix}*"));
    keys.query_async(connection).await.unwrap()
}

#[tokio::test]
async fn cached_permission_data_counts_only_at_its_version_and_only_when_genuine() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let Ok(url) = std::env::var("CS_TEST_VALKEY_URL") else {
        assert!(std::env::var("CS_REQUIRE_DB").is_err(), "no test Valkey");
        return;
    };
    let member = NewUser {
        login: "member@example.com".into(),
        kind: UserKind::Member,
        display_name: None,
    };
    let member = env.admin.create_user(env.tenant, member).await.unwrap();
    let member = member.user_id.into_uuid();
    let space = env.create("core.space", None).await;
    let folder = env.create("drive.folder", Some(space)).await;
    drain(&mut env.updater).await;
    let tenant = env.tenant;
    let group = ResourceId::generate().unwrap();
    let run = async |sql: String| {
        let run = authz(&env).transaction(move |tx| {
            let sql = sql.clone();
            Box::pin(async move {
                let sql = sqlx::AssertSqlSafe(sql);
                sqlx::raw_sql(sql).execute(tx.conn()).await?;
                Ok(())
            })
        });
        run.await.unwrap();
    };
    run(format!(
        "UPDATE proj_principals SET status = 'active'; \
         INSERT INTO proj_groups (tenant_id, group_id, membership_version, closure_generation) \
         VALUES ('{tenant}', '{group}', 1, 1); \
         INSERT INTO proj_group_closure (tenant_id, group_id, member_id) \
         VALUES ('{tenant}', '{group}', '{member}'); \
         INSERT INTO proj_tuples VALUES ('{tenant}', '{space}', 'viewer', 'group', '{group}', 'member')"
    ))
    .await;
    let mut publisher = Publisher::new(env.writer, env.kms.clone()).await.unwrap();
    let pool = authz(&env).clone();
    let consumer = consumer(&env, RELAXED);
    for tick in [1, 2] {
        publisher.publish(&pool, tick).await.unwrap();
        consumer.poll().await.unwrap();
    }
    let day = Duration::from_secs(86_400);
    let made = keys::maintain(env.writer, &pool, env.kms.as_ref(), AUTHZ_CACHE, day).await;
    assert!(made.unwrap());
    // Another process: nothing in memory, the same Valkey.
    let process = || {
        let keyring = Keyring::new(pool.clone(), env.kms.clone(), AUTHZ_CACHE);
        let shared = Shared::new(Some(&url), keyring).unwrap();
        Arc::new(shared.with_valkey_timeout(Duration::from_secs(10)))
    };
    let principal = Principal::User {
        id: member,
        session: None,
    };
    // Without a decision cache that could answer.
    let check = async |shared: &Arc<Shared>, resource| {
        let currency = Currency::Consumer(consumer.clone());
        let decisions = Decisions::new(pool.clone(), currency, Duration::from_millis(100));
        let decisions = decisions.with_shared(shared.clone());
        let none = ConsistencyVector::new();
        let decision = decisions.check(tenant, principal, resource, "view", &none);
        decision.await.unwrap()
    };

    let first = check(&process(), folder).await;
    assert!(first.allowed);
    assert_eq!(first.groups.len(), 1);
    // Two resources, one group, one chain.
    let client = redis::Client::open(url.as_str()).unwrap();
    let mut valkey = client.get_multiplexed_async_connection().await.unwrap();
    let mut keys = Vec::new();
    for _ in 0..600 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        for kind in ["chain", "acl", "closure"] {
            keys.extend(stored(&mut valkey, &format!("cs:authz:{kind}:{tenant}")).await);
        }
        if keys.len() == 4 {
            break;
        }
        keys.clear();
    }
    assert_eq!(keys.len(), 4);
    // Entries of a version hold what the version was, so this shows that they are used.
    run(
        "CREATE TABLE kept AS SELECT * FROM proj_tuples; DELETE FROM proj_tuples; \
         CREATE TABLE members AS SELECT * FROM proj_group_closure; \
         DELETE FROM proj_group_closure"
            .into(),
    )
    .await;
    let again = check(&process(), folder).await;
    assert!(again.allowed);
    assert_eq!(
        (again.groups, again.dependencies),
        (first.groups, first.dependencies)
    );
    // An entry of one resource in the place of another, and one with other content.
    let mut acls = keys.iter().filter(|key| key.contains(":acl:"));
    let (one, two) = (acls.next().unwrap(), acls.next().unwrap());
    let read = async |valkey: &mut redis::aio::MultiplexedConnection, key: &str| -> Vec<u8> {
        redis::cmd("GET")
            .arg(key)
            .query_async(valkey)
            .await
            .unwrap()
    };
    let (first_entry, second) = (read(&mut valkey, one).await, read(&mut valkey, two).await);
    let mut changed = first_entry.clone();
    *changed.last_mut().unwrap() ^= 1;
    for (one_entry, two_entry) in [(&second, &first_entry), (&changed, &second)] {
        for (key, entry) in [(one, one_entry), (two, two_entry)] {
            let mut set = redis::cmd("SET");
            set.arg(key).arg(entry);
            set.query_async::<()>(&mut valkey).await.unwrap();
        }
        assert!(!check(&process(), folder).await.allowed);
        // That made the entries again, from the tables as they are.
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    run("INSERT INTO proj_tuples SELECT * FROM kept; \
         INSERT INTO proj_group_closure SELECT * FROM members; \
         UPDATE proj_resources SET acl_version = acl_version + 1"
        .into())
    .await;
    let shared = process();
    assert!(check(&shared, folder).await.allowed);
    tokio::time::sleep(Duration::from_millis(500)).await;
    // A new closure generation and an unknown resource.
    run("DELETE FROM proj_group_closure; \
         UPDATE proj_groups SET closure_generation = closure_generation + 1"
        .into())
    .await;
    assert!(!check(&shared, folder).await.allowed);
    let missing = ResourceId::generate().unwrap();
    assert!(!check(&shared, missing).await.visible);
    // No Valkey: slower, and right.
    let keyring = Keyring::new(pool.clone(), env.kms.clone(), AUTHZ_CACHE);
    let alone = Arc::new(Shared::new(Some("redis://127.0.0.1:1"), keyring).unwrap());
    let started = Instant::now();
    assert!(!check(&alone, folder).await.allowed);
    assert!(started.elapsed() < Duration::from_secs(5));
    let keys = stored(&mut valkey, "cs:authz:").await;
    let own = keys.iter().filter(|key| key.contains(&tenant.to_string()));
    for key in own {
        let mut del = redis::cmd("DEL");
        del.arg(key);
        del.query_async::<()>(&mut valkey).await.unwrap();
    }
    env.domains.cleanup().await;
}

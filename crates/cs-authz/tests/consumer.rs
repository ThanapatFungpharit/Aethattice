//! The revocation consumer against a real writer and real source domains (spec §6.6; M2 contract
//! §2.5, §13.1 test 2). The rules with exact times are unit tests in `freshness.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use cs_authz::consumer::{Consumer, Freshness, RECORDS};
use cs_authz::decision::{Currency, Decisions};
use cs_authz::freshness::StaleReason;
use cs_authz::heartbeat::Publisher;
use cs_common::error::Error;
use cs_common::vector::{ConsistencyVector, DomainId};
use cs_db::DomainPool;
use cs_db::outbox::Outbox;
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

    // The updater does not run. A head seen for the first time may still be unapplied.
    env.create("core.space", None).await;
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

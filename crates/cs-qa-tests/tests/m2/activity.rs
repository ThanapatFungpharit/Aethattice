//! Contract §2.1, §13.1 numbers 20 and 21: the rows by which the updater finds what is new.

use crate::fx::{MEMBER, Opts, World, get, uniq};
use crate::scn;
use cs_common::vector::DomainId;
use std::time::{Duration, Instant};

/// Number 20. The writer that has lost a takeover had applied one event and not yet deleted its
/// row; the delete arrives after the next event of the same partition, which is a revocation.
#[tokio::test]
async fn a_late_delete_hides_no_new_event() {
    let Some(w) = World::new(Opts::nodes(1)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let share = w.share(&o.alice, &o.file, &o.bob, "viewer").await;
    w.settle(o.tenant).await;
    w.on(0, &o.bob, get(&format!("/resources/{}", o.file)))
        .await
        .expect(200);
    w.updater.stop().await;
    let last = format!(
        "SELECT partition || ' ' || sequence FROM outbox WHERE partition_key = '{}' \
         ORDER BY sequence DESC LIMIT 1",
        o.file
    );
    let last = async || {
        let row = w.texts(DomainId::Resources, &last).await.remove(0);
        let (partition, sequence) = row.split_once(' ').unwrap();
        (partition.parse().unwrap(), sequence.parse().unwrap())
    };
    let (partition, applied): (i32, i64) = last().await;
    w.unshare(&o.alice, &o.file, &share).await.expect(200);
    let (same, new) = last().await;
    assert_eq!(same, partition, "the events of a resource have one order");
    assert!(new > applied);

    assert!(!w.take_activity(o.tenant, partition, applied).await);
    let row = format!(
        "SELECT last_sequence::text FROM outbox_activity \
         WHERE tenant_id = '{}' AND partition = {partition}",
        o.tenant
    );
    // Other resources of the partition may have added something since.
    let row = w.texts(DomainId::Resources, &row).await;
    let named: Vec<i64> = row.iter().map(|last| last.parse().unwrap()).collect();
    assert!(
        matches!(named[..], [last] if last >= new),
        "{named:?}, {new}"
    );
    w.updater.start();
    w.settle(o.tenant).await;
    let read = w.read_after(0, &o.bob, &o.alice, &o.file).await;
    read.not_found();
    w.finish().await;
}

/// The step of the upgrade that announces what is already there (§2.1 `[R39]`).
const SEED: &str =
    include_str!("../../../cs-db/migrations/common/0005_outbox_activity_seed.migrate.sql");

/// Number 21. An identity domain of M1 has events and no activity rows.
#[tokio::test]
async fn events_from_before_the_upgrade_are_found() {
    let Some(w) = World::new(Opts::timed(1)).await else {
        return;
    };
    w.updater.stop().await;
    let mut users = Vec::new();
    for _ in 0..3 {
        let tenant = w.bare_tenant().await;
        for _ in 0..4 {
            users.push(w.user(tenant, &uniq("old"), MEMBER).await);
        }
    }
    let ids: Vec<String> = users.iter().map(|u| format!("'{}'", u.tenant)).collect();
    let of_them = format!("WHERE tenant_id IN ({})", ids.join(","));
    let partitions = format!("SELECT count(*) FROM outbox_counters {of_them}");
    let partitions = w.count(DomainId::Identity, &partitions).await;
    assert!(partitions > 3, "the events are in {partitions} partitions");
    let forget = format!("DELETE FROM outbox_activity {of_them}");
    let forgotten = w.exec(DomainId::Identity, &forget).await;
    assert_eq!(i64::try_from(forgotten).unwrap(), partitions);

    // Without the seeding they stay unknown, so the test does show what it does.
    w.updater.start();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let applied = format!(
        "SELECT count(*) FROM applied_positions {of_them} AND source_domain = 'identity' \
         AND sequence > 0"
    );
    assert_eq!(w.count(DomainId::Authz, &applied).await, 0);

    let seeded = w.exec(DomainId::Identity, SEED).await;
    assert!(i64::try_from(seeded).unwrap() >= partitions);
    // Again, as after a crash of the upgrade.
    w.exec(DomainId::Identity, SEED).await;
    for user in &users {
        w.settle(user.tenant).await;
    }
    assert_eq!(w.count(DomainId::Authz, &applied).await, partitions);
    for user in &users {
        w.personal_space(user).await;
        w.on(0, user, get("/spaces")).await.expect(200);
    }
    // No tenant is stale, nor becomes it.
    let end = Instant::now() + crate::fx::S * 2;
    while Instant::now() < end {
        for user in users.iter().step_by(4) {
            w.on(0, user, get("/spaces")).await.expect(200);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    w.finish().await;
}

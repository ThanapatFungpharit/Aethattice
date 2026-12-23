//! Transactional outbox (App. C rule C2, App. E, §11.1, §18.4, contract §5.2).
//! Activity rows (M0 rev 7; M2 contract §2.1 and the end of §13.1): the last four tests.
//! Traceability: 2.4-4, 11.1-2, 18.4-10, C.2-2, C.3-7, E-8, E-10, CT.M0-18, CT.M0-19.
#![cfg(any(feature = "m0-contract", feature = "qa-selfcheck"))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[macro_use]
mod support;

use sqlx::Row;
use std::collections::BTreeMap;
use std::sync::Arc;
use support::contract as c;
use support::db::TestDb;
use support::spec;
use uuid::Uuid;

async fn fx(admin: &str, label: &str) -> (TestDb, c::Domain) {
    let db = TestDb::create(admin, label).await;
    let dom = c::domain_open("resources", &db.url).await.unwrap();
    {
        let _g = support::db::ddl_guard().await;
        c::domain_migrate(&dom).await.unwrap();
    }
    (db, dom)
}

/// All sequences per source partition (contract rev 2: the source partition is the pair
/// (tenant_id, partition)), via plain SQL on the frozen schema.
async fn sequences(db: &TestDb) -> BTreeMap<(Uuid, i32), Vec<i64>> {
    let mut conn = db.connect().await;
    let rows = sqlx::query(
        "SELECT tenant_id, partition, sequence FROM outbox ORDER BY tenant_id, partition, sequence",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    let mut m: BTreeMap<(Uuid, i32), Vec<i64>> = BTreeMap::new();
    for r in rows {
        m.entry((r.get::<Uuid, _>(0), r.get::<i32, _>(1)))
            .or_default()
            .push(r.get::<i64, _>(2));
    }
    m
}

fn assert_contiguous(m: &BTreeMap<(Uuid, i32), Vec<i64>>) {
    for (p, seqs) in m {
        for w in seqs.windows(2) {
            assert_eq!(
                w[1],
                w[0] + 1,
                "partition {p:?}: gap or duplicate between {} and {}",
                w[0],
                w[1]
            );
        }
        assert!(
            seqs[0] <= 1,
            "partition {p:?}: first sequence {} (expected 0 or 1; earlier values lost?)",
            seqs[0]
        );
    }
}

#[tokio::test]
async fn outbox_schema_matches_contract() {
    let admin = require_db!();
    let (db, _dom) = fx(&admin, "obx_schema").await;
    let cols = db
        .scalar_i64(
            "SELECT count(*) FROM information_schema.columns WHERE table_name = 'outbox' AND (column_name, data_type, is_nullable) IN (
              ('tenant_id','uuid','NO'),('partition','integer','NO'),('sequence','bigint','NO'),('event_id','uuid','NO'),
              ('event_type','text','NO'),('event_version','integer','NO'),('partition_key','uuid','NO'),('payload','bytea','NO'),
              ('created_at','timestamp with time zone','NO'))",
        )
        .await;
    assert_eq!(cols, 9, "outbox columns differ from contract §5.2");
    let counters = db
        .scalar_i64(
            "SELECT count(*) FROM information_schema.columns WHERE table_name = 'outbox_counters' AND
             (column_name, data_type) IN (('tenant_id','uuid'),('partition','integer'),('next_sequence','bigint'))",
        )
        .await;
    assert_eq!(
        counters, 3,
        "outbox_counters columns differ from contract §5.2"
    );
    let created_default = db
        .scalar_i64(
            "SELECT count(*) FROM information_schema.columns WHERE table_name = 'outbox' AND column_name = 'created_at'
             AND column_default ILIKE '%now()%'",
        )
        .await;
    assert_eq!(
        created_default, 1,
        "created_at must default to now() (DB-set time, App. E)"
    );
    db.drop_now().await;
}

#[tokio::test]
async fn concurrent_writers_contiguous_sequences() {
    let admin = require_db!();
    let (db, dom) = fx(&admin, "obx_conc").await;
    let dom = Arc::new(dom);
    let tenant = Uuid::now_v7();
    // A few partition keys so several writers contend on the same partition counter.
    let keys: Vec<Uuid> = (0..4).map(|_| Uuid::now_v7()).collect();
    let writers = 16;
    let per_writer = 25;
    let mut tasks = Vec::new();
    for w in 0..writers {
        let (dom, keys) = (dom.clone(), keys.clone());
        tasks.push(tokio::spawn(async move {
            let mut committed = Vec::new();
            for i in 0..per_writer {
                let commit = (w + i) % 5 != 0; // every 5th transaction rolls back
                let key = keys[(w * 7 + i) % keys.len()];
                match c::outbox_append(
                    &dom,
                    tenant,
                    key,
                    "qa.event",
                    vec![w as u8, i as u8],
                    commit,
                )
                .await
                {
                    Ok(Some(a)) => committed.push(a),
                    Ok(None) => {}
                    Err(e) => assert!(e.retryable, "non-retryable error under contention: {e:?}"),
                }
            }
            committed
        }));
    }
    let mut acked = Vec::new();
    for t in tasks {
        acked.extend(t.await.unwrap());
    }
    let m = sequences(&db).await;
    assert_contiguous(&m);
    let total: usize = m.values().map(Vec::len).sum();
    assert_eq!(
        total,
        acked.len(),
        "rows in outbox != acknowledged appends (lost or phantom events)"
    );
    let mut seen = std::collections::HashSet::new();
    for a in &acked {
        assert!(
            seen.insert((a.partition, a.sequence)),
            "duplicate (partition, sequence) {a:?}"
        );
        assert!(
            m[&(tenant, a.partition)].contains(&a.sequence),
            "acknowledged {a:?} not in table"
        );
    }
    db.drop_now().await;
}

#[tokio::test]
async fn rollback_leaves_no_gap() {
    let admin = require_db!();
    let (db, dom) = fx(&admin, "obx_rb").await;
    let tenant = Uuid::now_v7();
    let key = Uuid::now_v7();
    let a = c::outbox_append(&dom, tenant, key, "qa.event", vec![1], true)
        .await
        .unwrap()
        .unwrap();
    for _ in 0..3 {
        assert!(
            c::outbox_append(&dom, tenant, key, "qa.event", vec![2], false)
                .await
                .unwrap()
                .is_none()
        );
    }
    let b = c::outbox_append(&dom, tenant, key, "qa.event", vec![3], true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.partition, b.partition);
    assert_eq!(
        b.sequence,
        a.sequence + 1,
        "rolled-back appends consumed sequence numbers"
    );
    let rows = c::outbox_read(&dom, tenant, a.partition, a.sequence - 1, 100)
        .await
        .unwrap();
    assert_eq!(
        rows.iter().map(|r| r.0).collect::<Vec<_>>(),
        vec![a.sequence, b.sequence]
    );
    assert_eq!(
        db.scalar_i64("SELECT count(*) FROM outbox").await,
        2,
        "rolled-back event persisted"
    );
    db.drop_now().await;
}

#[tokio::test]
async fn gap_detected_after_row_deletion() {
    let admin = require_db!();
    let (db, dom) = fx(&admin, "obx_gap").await;
    let tenant = Uuid::now_v7();
    let key = Uuid::now_v7();
    let mut appended = Vec::new();
    for i in 0..5u8 {
        appended.push(
            c::outbox_append(&dom, tenant, key, "qa.event", vec![i], true)
                .await
                .unwrap()
                .unwrap(),
        );
    }
    let p = appended[0].partition;
    let victim = appended[2].sequence;
    db.exec(&format!(
        "DELETE FROM outbox WHERE tenant_id = '{tenant}' AND partition = {p} AND sequence = {victim}"
    ))
    .await;
    let r = c::outbox_read(&dom, tenant, p, appended[0].sequence - 1, 100).await;
    assert!(
        r.is_err(),
        "reader silently skipped deleted sequence {victim}: {r:?}"
    );
    // Reading past the gap must not hide it either.
    let r = c::outbox_read(&dom, tenant, p, appended[1].sequence, 100).await;
    assert!(
        r.is_err(),
        "reader starting right before the gap did not detect it: {r:?}"
    );
    // Reading entirely before the gap is fine.
    let ok = c::outbox_read(&dom, tenant, p, appended[0].sequence - 1, 2)
        .await
        .unwrap();
    assert_eq!(ok.len(), 2);
    db.drop_now().await;
}

#[tokio::test]
async fn same_partition_key_same_partition() {
    let admin = require_db!();
    let (db, dom) = fx(&admin, "obx_part").await;
    let tenant = Uuid::now_v7();
    let mut partitions = std::collections::HashSet::new();
    for _ in 0..64 {
        let key = Uuid::now_v7();
        let a = c::outbox_append(&dom, tenant, key, "qa.event", vec![], true)
            .await
            .unwrap()
            .unwrap();
        let b = c::outbox_append(&dom, Uuid::now_v7(), key, "qa.other", vec![], true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            a.partition, b.partition,
            "partition depends on something other than the partition key"
        );
        assert!(a.partition >= 0);
        partitions.insert(a.partition);
    }
    let p_count = db.scalar_i64("SELECT count(*) FROM outbox_counters").await;
    assert!(
        partitions.len() as i64 <= p_count.max(1),
        "more partitions used than counters exist"
    );
    db.drop_now().await;
}

#[tokio::test]
async fn oversized_payload_rejected() {
    let admin = require_db!();
    let (db, dom) = fx(&admin, "obx_big").await;
    let tenant = Uuid::now_v7();
    let key = Uuid::now_v7();
    let e = c::outbox_append(
        &dom,
        tenant,
        key,
        "qa.event",
        vec![0u8; spec::MAX_ROW_PAYLOAD + 1],
        true,
    )
    .await
    .unwrap_err();
    // The payload is built by the server, so an oversize is a server-side defect: any of these
    // codes is acceptable (retryability is fixed by D.2 per code). Never success or truncation.
    assert!(
        ["payload_too_large", "internal", "invalid_request"].contains(&e.code.as_str()),
        "oversized payload must be rejected with a size/internal error, got {e:?}"
    );
    assert_eq!(db.scalar_i64("SELECT count(*) FROM outbox").await, 0);
    // The failed append must not burn a sequence number either.
    let a = c::outbox_append(&dom, tenant, key, "qa.event", vec![1], true)
        .await
        .unwrap()
        .unwrap();
    let b = c::outbox_append(&dom, tenant, key, "qa.event", vec![2], true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(b.sequence, a.sequence + 1);
    assert!(
        a.sequence <= 1,
        "failed oversized append consumed a sequence"
    );
    db.drop_now().await;
}

#[tokio::test]
async fn event_ids_are_uuidv7() {
    let admin = require_db!();
    let (db, dom) = fx(&admin, "obx_ids").await;
    let tenant = Uuid::now_v7();
    let mut prev: Option<Uuid> = None;
    for _ in 0..20 {
        let a = c::outbox_append(&dom, tenant, Uuid::now_v7(), "qa.event", vec![], true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            a.event_id.get_version_num(),
            7,
            "event_id {} is not UUIDv7",
            a.event_id
        );
        if let Some(p) = prev {
            assert_ne!(p, a.event_id);
        }
        prev = Some(a.event_id);
    }
    db.drop_now().await;
}

/// One event for `key`, committed. Returns its partition and sequence.
async fn event(dom: &c::Domain, tenant: Uuid, key: Uuid) -> (i32, i64) {
    let made = c::outbox_append(dom, tenant, key, "qa.event", vec![1], true).await;
    let made = made.unwrap().unwrap();
    (made.partition, made.sequence)
}

/// Partitions with an event after `applied` whose activity row is missing or names another head.
async fn unannounced(db: &TestDb, applied: i64) -> i64 {
    db.scalar_i64(&format!(
        "SELECT count(*) FROM outbox_counters c \
         LEFT JOIN outbox_activity a ON a.tenant_id = c.tenant_id AND a.partition = c.partition \
         WHERE c.next_sequence - 1 > {applied} \
         AND a.last_sequence IS DISTINCT FROM c.next_sequence - 1"
    ))
    .await
}

const ACTIVITY_ROWS: &str = "SELECT count(*) FROM outbox_activity";

#[tokio::test]
async fn an_activity_row_commits_with_its_event_or_not_at_all() {
    let admin = require_db!();
    let (db, dom) = fx(&admin, "act_tx").await;
    let (tenant, key) = (Uuid::now_v7(), Uuid::now_v7());
    let undone = c::outbox_append(&dom, tenant, key, "qa.event", vec![1], false).await;
    assert!(undone.unwrap().is_none());
    assert_eq!(db.scalar_i64(ACTIVITY_ROWS).await, 0, "a row without event");
    let (partition, first) = event(&dom, tenant, key).await;
    assert_eq!(db.scalar_i64(ACTIVITY_ROWS).await, 1);
    assert_eq!(unannounced(&db, 0).await, 0);
    // An append that is rolled back does not raise the row, either.
    let undone = c::outbox_append(&dom, tenant, key, "qa.event", vec![1], false).await;
    assert!(undone.unwrap().is_none());
    let last = "SELECT max(last_sequence) FROM outbox_activity";
    assert_eq!(db.scalar_i64(last).await, first);
    let second = event(&dom, tenant, key).await;
    assert_eq!(second, (partition, first + 1));
    assert_eq!(db.scalar_i64(last).await, first + 1);
    assert_eq!(db.scalar_i64(ACTIVITY_ROWS).await, 1, "one row a partition");
    db.drop_now().await;
}

/// The consumer deletes the row of what it has applied while others append.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_append_beside_a_delete_never_leaves_an_event_without_a_row() {
    let admin = require_db!();
    let (db, dom) = fx(&admin, "act_race").await;
    let (tenant, key) = (Uuid::now_v7(), Uuid::now_v7());
    let (partition, mut applied) = event(&dom, tenant, key).await;
    for round in 0..40 {
        // Every other round begins without a row.
        if round % 2 == 0 {
            let gone = c::outbox_taken(&dom, tenant, partition, applied).await;
            assert!(gone.unwrap(), "round {round}: there was nothing to delete");
        }
        let taken = || c::outbox_taken(&dom, tenant, partition, applied);
        let (one, two, deleted, again) = tokio::join!(
            event(&dom, tenant, key),
            event(&dom, tenant, key),
            taken(),
            taken()
        );
        let mut both = [one.1, two.1];
        both.sort();
        assert_eq!(both, [applied + 1, applied + 2]);
        deleted.unwrap();
        again.unwrap();
        assert_eq!(unannounced(&db, applied).await, 0, "round {round}");
        applied += 2;
    }
    db.drop_now().await;
}

#[tokio::test]
async fn a_late_delete_removes_nothing_new() {
    let admin = require_db!();
    let (db, dom) = fx(&admin, "act_late").await;
    let (tenant, key) = (Uuid::now_v7(), Uuid::now_v7());
    let (partition, old) = event(&dom, tenant, key).await;
    let (_, new) = event(&dom, tenant, key).await;
    // For the older position, for one in another partition and for another tenant.
    for (tenant, partition, applied) in [
        (tenant, partition, old),
        (tenant, partition, 0),
        (tenant, (partition + 1) % 16, new),
        (Uuid::now_v7(), partition, new),
    ] {
        let gone = c::outbox_taken(&dom, tenant, partition, applied).await;
        assert!(!gone.unwrap());
        assert_eq!(unannounced(&db, 0).await, 0);
    }
    assert!(c::outbox_taken(&dom, tenant, partition, new).await.unwrap());
    assert_eq!(db.scalar_i64(ACTIVITY_ROWS).await, 0);
    db.drop_now().await;
}

/// Rev 8, also with statistics, which make a sequential scan look cheap.
#[tokio::test]
async fn the_activity_poll_reads_its_index() {
    let admin = require_db!();
    let (db, _dom) = fx(&admin, "act_plan").await;
    db.exec(
        "INSERT INTO outbox_activity (tenant_id, partition, activity_shard, last_sequence) \
         SELECT gen_random_uuid(), n % 16, n % 64, 1 FROM generate_series(1, 2000) n",
    )
    .await;
    let shards: Vec<String> = (0..64).map(|shard| shard.to_string()).collect();
    let shards = format!("'{{{}}}'::int[]", shards.join(","));
    let explain = format!("EXPLAIN {}", c::ACTIVITY_POLL.replace("$1", &shards));
    for statistics in [false, true] {
        if statistics {
            let _one_at_a_time = support::db::ddl_guard().await;
            db.exec("ANALYZE outbox_activity").await;
        }
        let mut conn = db.connect().await;
        let plan = sqlx::query(sqlx::AssertSqlSafe(explain.clone()));
        let plan = plan.fetch_all(&mut conn).await.unwrap();
        let plan: Vec<String> = plan.iter().map(|row| row.get(0)).collect();
        let plan = plan.join("\n");
        assert!(
            plan.contains("outbox_activity_activity_shard_idx"),
            "{plan}"
        );
        assert!(!plan.contains("Seq Scan"), "{plan}");
    }
    db.drop_now().await;
}

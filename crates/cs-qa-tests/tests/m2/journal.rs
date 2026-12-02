//! §19 suite 7 — namespace journal (spec §19.1, App. C.3-7; contract §4 [R15]): contiguity per
//! shard under concurrent writers, gap detection, positions on resource rows, routing
//! generation 1 = BLAKE3 hash mod J (computed independently here), split correctness under
//! concurrent writers.

use crate::fx::{Opts, World};
use crate::scn;
use cs_common::vector::DomainId;
use std::sync::atomic::{AtomicBool, Ordering};

async fn independent_checks(w: &World, t: &str, j: u64, gen1_only: bool) {
    // Contiguity 1..max per shard (low watermark 1 in M2, §4.2).
    let rows = w
        .rows(
            DomainId::Resources,
            &format!(
                "SELECT shard::text, count(*)::text, min(sequence)::text, max(sequence)::text \
                 FROM journal_entries WHERE tenant_id = '{t}' GROUP BY shard"
            ),
        )
        .await;
    assert!(!rows.is_empty());
    for r in &rows {
        assert_eq!(r[2], "1", "shard {} does not start at 1", r[0]);
        assert_eq!(
            r[1], r[3],
            "shard {} has a gap (count {} max {})",
            r[0], r[1], r[3]
        );
    }
    // Every resource row's stored position names one of its own journal entries.
    let bad = w
        .i64(
            DomainId::Resources,
            &format!(
                "SELECT count(*) FROM resources r WHERE r.tenant_id = '{t}' AND NOT EXISTS ( \
                   SELECT 1 FROM journal_entries e WHERE e.tenant_id = r.tenant_id \
                   AND e.shard = r.journal_shard AND e.sequence = r.journal_seq AND e.resource_id = r.resource_id)"
            ),
        )
        .await;
    assert_eq!(
        bad, 0,
        "resource rows whose journal position is not their own entry"
    );
    if gen1_only {
        // [R15] routing generation 1 is exactly hash(resource_id) mod J.
        let rows = w
            .rows(
                DomainId::Resources,
                &format!("SELECT DISTINCT shard::text, resource_id::text FROM journal_entries WHERE tenant_id = '{t}'"),
            )
            .await;
        for r in rows {
            let h = crate::crash::route_hash(&r[1]);
            assert_eq!(
                (h % j).to_string(),
                r[0],
                "entry of {} in the wrong shard",
                r[1]
            );
        }
    }
}

#[tokio::test]
async fn contiguity_under_concurrent_writers_and_gap_detection() {
    let Some(w) = scn::world_with(Opts {
        journal_shards: 8,
        nodes: vec![crate::fx::Valkey::None, crate::fx::Valkey::None],
        ..Opts::default()
    })
    .await
    else {
        return;
    };
    let o = scn::org(&w).await;
    let writer = |node: usize, tag: usize| {
        let (w, o) = (&w, &o);
        async move {
            for i in 0..12 {
                let r = w
                    .create_on(
                        node,
                        &o.alice,
                        &o.folder,
                        "devfixture.item",
                        &format!("j{tag}-{i}"),
                    )
                    .await;
                assert_eq!(r.status, 201, "{}", r.text());
                w.rename_on(node, &o.alice, &r.id(), &format!("k{tag}-{i}"))
                    .await
                    .expect(200);
            }
        }
    };
    tokio::join!(
        writer(0, 0),
        writer(1, 1),
        writer(0, 2),
        writer(1, 3),
        writer(0, 4),
        writer(1, 5)
    );
    let t = o.alice.tid();
    w.verify_contiguity(o.alice.tenant).await.unwrap();
    independent_checks(&w, &t, 8, true).await;
    // Gap detection: remove one entry in the middle of a shard.
    let victim = w
        .rows(
            DomainId::Resources,
            &format!(
                "SELECT shard::text, (max(sequence) / 2)::text FROM journal_entries WHERE tenant_id = '{t}' \
                 GROUP BY shard HAVING max(sequence) > 3 LIMIT 1"
            ),
        )
        .await;
    w.exec(
        DomainId::Resources,
        &format!(
            "DELETE FROM journal_entries WHERE tenant_id = '{t}' AND shard = {} AND sequence = {}",
            victim[0][0], victim[0][1]
        ),
    )
    .await;
    let r = w.verify_contiguity(o.alice.tenant).await;
    assert!(
        r.is_err(),
        "a removed journal entry was not detected as a gap"
    );
    assert!(format!("{r:?}").to_lowercase().contains("gap"), "{r:?}");
    w.finish().await;
}

#[tokio::test]
async fn split_under_concurrent_writers_loses_nothing() {
    let Some(w) = scn::world_with(Opts {
        journal_shards: 4,
        ..Opts::default()
    })
    .await
    else {
        return;
    };
    let o = scn::org(&w).await;
    let stop = AtomicBool::new(false);
    let created = std::sync::Mutex::new(Vec::<String>::new());
    let writer = |tag: usize| {
        let (w, o, stop, created) = (&w, &o, &stop, &created);
        async move {
            let mut i = 0;
            while !stop.load(Ordering::SeqCst) {
                i += 1;
                let name = format!("s{tag}-{i}");
                let r = w
                    .create(&o.alice, &o.folder, "devfixture.item", &name)
                    .await;
                if r.status == 201 {
                    created.lock().unwrap().push(name);
                } else {
                    // Only the bounded paused-shard wait may refuse (§4.3 step 1).
                    assert_eq!(r.code(), "unavailable", "{}", r.text());
                }
            }
        }
    };
    let splitter = async {
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        w.split_shard(o.alice.tenant, 2).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        // Split a child again (depth 2).
        let child = w
            .rows(
                DomainId::Resources,
                &format!(
                    "SELECT min(shard)::text FROM journal_counters WHERE tenant_id = '{}' AND shard >= 4 AND shard % 4 = 2",
                    o.alice.tid()
                ),
            )
            .await;
        let c: i32 = child[0][0].parse().unwrap();
        w.split_shard(o.alice.tenant, c).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        stop.store(true, Ordering::SeqCst);
    };
    tokio::join!(writer(0), writer(1), writer(2), splitter);
    w.verify_contiguity(o.alice.tenant).await.unwrap();
    independent_checks(&w, &o.alice.tid(), 4, false).await;
    crate::crash::check_split(&w, o.alice.tenant, 2, 4).await;
    // Every acknowledged create is listed exactly once.
    let mut names = Vec::new();
    let mut c = String::new();
    loop {
        let q = if c.is_empty() {
            "page_size=200".to_owned()
        } else {
            format!("page_size=200&cursor={c}")
        };
        let r = w.children(&o.alice, &o.folder, &q).await;
        r.expect(200);
        names.extend(
            r.items()
                .iter()
                .map(|i| i["name"].as_str().unwrap().to_owned()),
        );
        c = r.s("next_cursor");
        if c.is_empty() {
            break;
        }
    }
    let created = created.lock().unwrap().clone();
    crate::fx::record(&format!(
        "journal split-under-writers acknowledged_creates={}",
        created.len()
    ));
    for n in &created {
        assert_eq!(names.iter().filter(|x| *x == n).count(), 1, "{n}");
    }
    w.finish().await;
}

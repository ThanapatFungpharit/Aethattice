//! §19 suite 9 — hierarchy races (spec §4.3, App. F.1; contract §5.3 [R8], §5.5 [R7]):
//! concurrent opposite moves never create a cycle; depth never exceeds 256, also with a create
//! racing a deepening move; subtree purge uses only F.1 transitions.

use crate::fx::{World, key, uniq};
use crate::m1fx::Req;
use crate::scn;
use cs_common::vector::DomainId;
use serde_json::json;

/// Maximum depth (edges from the space root) of every non-purged resource of tenant `t`, and
/// whether a cycle exists (a walk longer than 300 steps).
async fn max_depth(w: &World, t: &str) -> i64 {
    w.i64(
        DomainId::Resources,
        &format!(
            "WITH RECURSIVE walk(id, parent, d) AS ( \
               SELECT resource_id, parent_id, 0 FROM resources WHERE tenant_id = '{t}' AND state <> 'purged' \
               UNION ALL \
               SELECT w.id, r.parent_id, w.d + 1 FROM walk w JOIN resources r \
                 ON r.tenant_id = '{t}' AND r.resource_id = w.parent \
               WHERE w.d < 300) \
             SELECT coalesce(max(d), 0)::bigint FROM walk"
        ),
    )
    .await
}

#[tokio::test]
async fn concurrent_opposite_moves_never_create_a_cycle() {
    let Some(w) = scn::world_with(crate::fx::Opts {
        nodes: vec![crate::fx::Valkey::None, crate::fx::Valkey::None],
        ..crate::fx::Opts::default()
    })
    .await
    else {
        return;
    };
    let o = scn::org(&w).await;
    let mut both = 0;
    let mut outcomes = std::collections::BTreeMap::<String, usize>::new();
    for round in 0..15 {
        let a = w.folder(&o.alice, &o.folder, &format!("A{round}")).await;
        let b = w.folder(&o.alice, &o.folder, &format!("B{round}")).await;
        let mv = |node: usize, x: String, y: String| {
            let (w, o) = (&w, &o);
            async move {
                w.n(node)
                    .call(
                        Req::post(&format!("/api/v2/resources/{x}:move"))
                            .bearer(&o.alice.at)
                            .idem(&key())
                            .json(json!({"parent": y})),
                    )
                    .await
            }
        };
        let (r1, r2) = tokio::join!(mv(0, a.clone(), b.clone()), mv(1, b.clone(), a.clone()));
        for r in [&r1, &r2] {
            let k = format!("{} {} {:?}", r.status, r.code(), r.details());
            *outcomes.entry(k).or_default() += 1;
        }
        if r1.ok() && r2.ok() {
            both += 1;
        }
        for r in [&r1, &r2] {
            if !r.ok() {
                assert!(
                    r.has_detail("move_into_descendant")
                        || r.code() == "unavailable"
                        || r.code() == "conflict",
                    "loser: {}",
                    r.text()
                );
            }
        }
    }
    crate::fx::record(&format!("hierarchy opposite-moves outcomes={outcomes:?}"));
    assert_eq!(both, 0, "both opposite moves succeeded");
    assert!(max_depth(&w, &o.alice.tid()).await < 300, "a cycle exists");
    w.finish().await;
}

#[tokio::test]
async fn depth_256_and_create_racing_a_deepening_move() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    let t = o.alice.tid();
    // A chain from the space root until the create is refused.
    let mut parent = o.space.clone();
    let mut chain = vec![o.space.clone()];
    let refused = loop {
        let r = w.create(&o.alice, &parent, "devfixture.folder", "d").await;
        if r.status != 201 {
            break r;
        }
        parent = r.id();
        chain.push(parent.clone());
        assert!(chain.len() < 300, "no depth limit");
    };
    refused.expect_code(400, "invalid_request");
    assert!(refused.has_detail("depth_limit"), "{}", refused.text());
    let deepest = (chain.len() - 1) as i64;
    crate::fx::record(&format!(
        "hierarchy depth-limit deepest_accepted_depth={deepest}"
    ));
    assert_eq!(deepest, 256, "deepest accepted depth must be exactly 256");
    assert_eq!(max_depth(&w, &t).await, 256);
    // A move that would exceed 256 is refused.
    let sub = w.folder(&o.alice, &o.space, "sub").await;
    let r = w
        .verb(&o.alice, &sub, "move", json!({"parent": chain[256]}))
        .await;
    r.expect_code(400, "invalid_request");
    assert!(r.has_detail("depth_limit"), "{}", r.text());
    // [R8] create-under vs deepening move: S (height 3) moves under depth 252 (→ 256) while a
    // child is created under S's deepest node (→ 257 if both commit).
    let mut outcomes = Vec::new();
    for round in 0..8 {
        let s = w.folder(&o.alice, &o.space, &format!("S{round}")).await;
        let s1 = w.folder(&o.alice, &s, "s1").await;
        let s2 = w.folder(&o.alice, &s1, "s2").await;
        let s3 = w.folder(&o.alice, &s2, "s3").await;
        let dest = chain[252].clone();
        let xname = uniq("x");
        let (m, c) = tokio::join!(
            w.verb(&o.alice, &s, "move", json!({"parent": dest})),
            w.create(&o.alice, &s3, "devfixture.item", &xname)
        );
        outcomes.push(format!(
            "move {} {:?} / create {} {:?}",
            m.status,
            m.details(),
            c.status,
            c.details()
        ));
        let d = max_depth(&w, &t).await;
        assert!(
            d <= 256,
            "round {round}: depth {d} > 256 ({})",
            outcomes.last().unwrap()
        );
        // Move S back for the next round if it moved.
        if m.ok() {
            w.verb(&o.alice, &s, "move", json!({"parent": o.space}))
                .await;
        }
    }
    crate::fx::record(&format!(
        "hierarchy create-vs-deepening-move outcomes={outcomes:?}"
    ));
    w.finish().await;
}

/// Journal operations of one resource in commit order (created_at, then sequence).
async fn ops_of(w: &World, t: &str, id: &str) -> Vec<String> {
    w.rows(
        DomainId::Resources,
        &format!(
            "SELECT operation FROM journal_entries WHERE tenant_id = '{t}' AND resource_id = '{id}' ORDER BY created_at, sequence"
        ),
    )
    .await
    .into_iter()
    .map(|r| r[0].clone())
    .collect()
}

#[tokio::test]
async fn subtree_purge_uses_only_f1_transitions() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    let t = o.alice.tid();
    let root = w.folder(&o.alice, &o.space, "PurgeRoot").await;
    let mid = w.folder(&o.alice, &root, "mid").await;
    let mut ids = vec![mid.clone()];
    // > 100 descendants so the purge runs several batches (contract rev 12 (1)).
    for i in 0..60 {
        ids.push(w.item(&o.alice, &root, &format!("r{i}")).await);
        ids.push(w.item(&o.alice, &mid, &format!("m{i}")).await);
    }
    // One descendant is already trashed by the user.
    let pre = ids[5].clone();
    w.verb(&o.alice, &pre, "trash", json!({})).await.expect(200);
    w.verb(&o.alice, &root, "trash", json!({}))
        .await
        .expect(200);
    let r = w.verb(&o.alice, &root, "purge", json!({})).await;
    assert!(r.ok(), "purge: {}", r.text());
    w.until("subtree purged", std::time::Duration::from_secs(60), || async {
        w.i64(
            DomainId::Resources,
            &format!(
                "SELECT count(*) FROM resources WHERE tenant_id = '{t}' AND resource_id = ANY(ARRAY[{}]::uuid[]) AND state <> 'purged'",
                ids.iter().chain([&root]).map(|i| format!("'{i}'")).collect::<Vec<_>>().join(",")
            ),
        )
        .await
            == 0
    })
    .await;
    for id in &ids {
        let ops = ops_of(&w, &t, id).await;
        let tail: Vec<&str> = ops
            .iter()
            .map(String::as_str)
            .filter(|o| ["trash", "purge_start", "purge"].contains(o))
            .collect();
        // active → trashed (user or system) → purging → purged; never active → purging.
        assert_eq!(
            tail,
            vec!["trash", "purge_start", "purge"],
            "{id}: journal {ops:?}"
        );
    }
    let sys = w
        .i64(
            DomainId::Resources,
            &format!(
                "SELECT count(*) FROM resources WHERE tenant_id = '{t}' AND trashed_by = 'system:purge' AND resource_id = ANY(ARRAY[{}]::uuid[])",
                ids.iter().map(|i| format!("'{i}'")).collect::<Vec<_>>().join(",")
            ),
        )
        .await;
    let _ = sys; // trashed_by is cleared or kept on purged tombstones; the journal is the evidence.
    // The purged resources are not_found for their owner.
    w.get(&o.alice, &root).await.expect_code(404, "not_found");
    w.get(&o.alice, &ids[7]).await.expect_code(404, "not_found");
    // Explicit purge of an active resource is refused (F.1: only trashed → purging).
    let live = w.item(&o.alice, &o.folder, "live").await;
    let r = w.verb(&o.alice, &live, "purge", json!({})).await;
    r.expect_code(409, "conflict");
    w.finish().await;
}

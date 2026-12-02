//! §19 suite 2 — existence hiding (App. D.3, contract §13): byte-identical `not_found` for
//! absent, foreign, hidden and purged resources; `permission_denied` only with `view`;
//! `resource_trashed` only with `view`; the §13 selection order.

use crate::fx::{R, U, World, key, record};
use crate::m1fx::Req;
use crate::scn;
use serde_json::json;
use std::time::{Duration, Instant};

fn ops(id: &str, dest: &str) -> Vec<(&'static str, Req)> {
    let base = format!("/api/v2/resources/{id}");
    vec![
        ("get", Req::get(&base)),
        (
            "rename",
            Req::new("PATCH", &base)
                .idem(&key())
                .json(json!({"name": "n"})),
        ),
        (
            "move",
            Req::post(&format!("{base}:move"))
                .idem(&key())
                .json(json!({"parent": dest})),
        ),
        (
            "trash",
            Req::post(&format!("{base}:trash"))
                .idem(&key())
                .json(json!({})),
        ),
        (
            "restore",
            Req::post(&format!("{base}:restore"))
                .idem(&key())
                .json(json!({})),
        ),
        (
            "purge",
            Req::post(&format!("{base}:purge"))
                .idem(&key())
                .json(json!({})),
        ),
        ("children", Req::get(&format!("{base}/children"))),
        ("shares", Req::get(&format!("{base}/shares"))),
        ("links", Req::get(&format!("{base}/links"))),
        (
            "inheritance",
            Req::new("PUT", &format!("{base}/inheritance"))
                .idem(&key())
                .json(json!({"inherit": false})),
        ),
        (
            "create under",
            Req::post("/api/v2/resources")
                .idem(&key())
                .json(json!({"type": "devfixture.item", "parent": id, "name": "c"})),
        ),
    ]
}

async fn all(w: &World, u: &U, id: &str, dest: &str) -> Vec<(&'static str, R)> {
    let mut out = Vec::new();
    for (what, r) in ops(id, dest) {
        out.push((what, w.call(r.bearer(&u.at)).await));
    }
    out
}

/// App. D.3 / §13: absent, foreign (other tenant, by ID and by URN), hidden (no `view`),
/// malformed and purged targets give one byte-identical `not_found` per operation.
#[tokio::test]
async fn not_found_byte_identical_for_absent_foreign_hidden_purged() {
    let Some(w) = scn::world().await else { return };
    let a = scn::org(&w).await;
    let other = scn::org(&w).await;
    let bob = &a.bob;
    let dest = w.folder(bob, &w.personal_space(bob).await, "BobDest").await;
    // Purged: alice trashes and purges an item bob once could view.
    let gone = w.item(&a.alice, &a.folder, "Gone").await;
    w.share_user(&a.alice, &gone, bob, "Viewer").await;
    w.await_view(bob, &gone).await;
    w.verb(&a.alice, &gone, "trash", json!({}))
        .await
        .expect(200);
    let p = w.verb(&a.alice, &gone, "purge", json!({})).await;
    assert!(p.ok(), "purge: {}", p.text());
    let absent = uuid::Uuid::now_v7().to_string();
    let targets = vec![
        ("absent", absent.clone()),
        (
            "absent urn",
            format!("cs:{}:devfixture.item:{absent}", a.alice.tid()),
        ),
        ("foreign", other.item.clone()),
        ("foreign folder", other.folder.clone()),
        (
            "foreign urn",
            format!("cs:{}:devfixture.item:{}", other.alice.tid(), other.item),
        ),
        ("hidden", a.item.clone()),
        ("hidden folder", a.folder.clone()),
        ("hidden space", a.space.clone()),
        ("purged", gone.clone()),
        ("malformed", "not-a-resource".to_owned()),
    ];
    let mut reference: Vec<(&str, String)> = Vec::new();
    for (label, id) in &targets {
        let res = all(&w, bob, id, &dest).await;
        for (i, (what, r)) in res.iter().enumerate() {
            assert_eq!(
                (r.status, r.code()),
                (404, "not_found"),
                "{label} {what}: {}",
                r.text()
            );
            if reference.len() <= i {
                reference.push((what, r.normalized()));
            } else {
                assert_eq!(
                    r.normalized(),
                    reference[i].1,
                    "{label} {what}: not_found differs from the absent case"
                );
            }
        }
    }
    // Destination-side errors in a move follow the same rule (§13).
    let mine = w.item(bob, &dest, "Mine").await;
    let mut first: Option<String> = None;
    for (label, d) in [
        ("absent", &absent),
        ("foreign", &other.folder),
        ("hidden", &a.folder),
    ] {
        let r = w.verb(bob, &mine, "move", json!({"parent": d})).await;
        r.expect_code(404, "not_found");
        let n = r.normalized();
        match &first {
            None => first = Some(n),
            Some(f) => assert_eq!(&n, f, "move destination {label}"),
        }
    }
    // Timing (design): recorded, not asserted.
    let mut t: Vec<(String, f64)> = Vec::new();
    for (label, id) in [
        ("absent", &absent),
        ("foreign", &other.item),
        ("hidden", &a.item),
    ] {
        let mut v = Vec::new();
        for _ in 0..15 {
            let s = Instant::now();
            w.get(bob, id).await;
            v.push(s.elapsed());
        }
        t.push((label.to_owned(), crate::fx::ms(crate::fx::pct(&mut v, 0.5))));
    }
    record(&format!("existence: GET not_found median ms {t:?}"));
    w.finish().await;
}

/// §13 order: (1) no view → not_found; (2) trashed or hidden by a trashed ancestor →
/// resource_trashed (callers with view), except restore/purge; (3) view without the
/// operation's permission → permission_denied; (4) only then state checks (conflict, …).
#[tokio::test]
async fn permission_denied_and_resource_trashed_only_with_view() {
    let Some(w) = scn::world().await else { return };
    let a = scn::org(&w).await;
    let carol = w.member(&a.admin, "carol").await;
    let bob = &a.bob;
    let other = w.item(&a.alice, &a.folder, "Other").await;
    w.share_user(&a.alice, &a.folder, bob, "Viewer")
        .await
        .expect(201);
    w.await_view(bob, &a.item).await;
    let dest = w.folder(bob, &w.personal_space(bob).await, "BobDest").await;

    // (3) viewer: permission_denied on every operation it lacks.
    for (what, r) in all(&w, bob, &a.item, &dest).await {
        if what == "get" || what == "links" || what == "shares" && false {
            continue;
        }
        match what {
            "get" => r.expect(200),
            "children" => continue, // item: leaf, view suffices or invalid_request
            "shares" => {
                // A viewer sees its own grant only (§8.1).
                assert!(r.status == 200 || r.status == 403, "{}", r.text());
                &r
            }
            "restore" => {
                // Not trashed: the state check comes after the permission check.
                r.expect_code(403, "permission_denied")
            }
            _ => r.expect_code(403, "permission_denied"),
        };
    }
    // (3) before (4): a rename that would also conflict is permission_denied, not conflict.
    let r = w.rename_on(0, bob, &a.item, "Other").await;
    r.expect_code(403, "permission_denied");
    let _ = other;
    // (1) carol (no view): not_found on the same operations.
    for (what, r) in all(&w, &carol, &a.item, &dest).await {
        assert_eq!(
            (r.status, r.code()),
            (404, "not_found"),
            "{what}: {}",
            r.text()
        );
    }

    // (2) trash `sub`: the folder itself and the leaf below it are resource_trashed for bob,
    // not_found for carol (byte-identical with absent).
    w.verb(&a.alice, &a.sub, "trash", json!({}))
        .await
        .expect(200);
    for id in [&a.sub, &a.leaf] {
        let r = w.get(bob, id).await;
        r.expect_code(409, "resource_trashed");
        let r = w.rename_on(0, bob, id, "zz").await;
        assert_eq!(
            r.code(),
            "resource_trashed",
            "rule 2 before rule 3: {}",
            r.text()
        );
        let c = w.get(&carol, id).await;
        c.expect_code(404, "not_found");
        let absent = w.get(&carol, &uuid::Uuid::now_v7().to_string()).await;
        assert_eq!(c.normalized(), absent.normalized());
    }
    // Restore/purge are exempt from rule 2: bob (view, no delete) gets permission_denied.
    let r = w.verb(bob, &a.sub, "restore", json!({})).await;
    r.expect_code(403, "permission_denied");
    let r = w.verb(bob, &a.sub, "purge", json!({})).await;
    r.expect_code(403, "permission_denied");
    // Listing a trashed folder: resource_trashed for viewers (§7.3), not_found otherwise.
    w.children(bob, &a.sub, "")
        .await
        .expect_code(409, "resource_trashed");
    w.children(&carol, &a.sub, "")
        .await
        .expect_code(404, "not_found");
    // The owner restores; bob sees it again.
    w.verb(&a.alice, &a.sub, "restore", json!({}))
        .await
        .expect(200);
    w.until("restored visible", Duration::from_secs(10), || async {
        w.get(bob, &a.leaf).await.status == 200
    })
    .await;
    w.finish().await;
}

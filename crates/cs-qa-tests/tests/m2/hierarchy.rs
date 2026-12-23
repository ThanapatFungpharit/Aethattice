//! Contract §7: moves, trash and space policies against each other, from two API nodes; §13.1
//! numbers 5, 11, 18, 24, 25 and 26. Depth is tested by the engineers on the domain, and at its
//! limit over HTTP by `load.rs`, because 256 levels take minutes.

use crate::fx::{
    self, Opts, R, World, bare, get, if_match, new_id, patch, post, put, record, version,
};
use crate::m1fx::Req;
use crate::scn::{self, own};
use cs_common::vector::DomainId;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

fn moving(id: &str, version: i64, to: &str) -> Req {
    let path = format!("/resources/{id}/move");
    if_match(post(&path, json!({ "parent_id": to })), version)
}

/// Resources of the tenant that are their own ancestor. Such a walk does not end by itself.
async fn cycles(w: &World, tenant: &str) -> i64 {
    let sql = format!(
        "WITH RECURSIVE walk(id, parent, depth) AS ( \
         SELECT resource_id, parent_id, 0 FROM resources WHERE tenant_id = '{tenant}' \
         UNION ALL SELECT walk.id, r.parent_id, depth + 1 FROM walk \
         JOIN resources r ON r.tenant_id = '{tenant}' AND r.resource_id = walk.parent \
         WHERE depth < 40) SELECT count(*) FROM walk WHERE depth = 40"
    );
    w.count(DomainId::Resources, &sql).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crossing_moves_never_make_a_cycle() {
    let Some(w) = World::new(Opts::nodes(2)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let alice = &o.alice;
    // Into its own descendant, at any distance.
    let version_of_folder = w.current(alice, &o.folder).await;
    let deep = own(&w.folder(alice, &o.sub, "deep").await);
    for below in [&o.folder, &o.sub, &deep] {
        let got = w.move_to(alice, &o.folder, version_of_folder, below).await;
        got.refused(400, "invalid_request", "move_cycle");
    }

    let mut outcomes: BTreeMap<String, usize> = BTreeMap::new();
    for round in 0..10 {
        // Two or three folders in a ring, each moved into the next one at the same time.
        let size = 2 + round % 2;
        let mut ring = Vec::new();
        for n in 0..size {
            ring.push(w.folder(alice, &o.space, &format!("r{round}-{n}")).await);
        }
        w.settle(o.tenant).await;
        let moves = (0..size).map(|n| {
            let (one, next) = (&ring[n], &ring[(n + 1) % size]);
            let request = moving(fx::id(one), version(one), fx::id(next));
            w.with_token(n % 2, &alice.token, request.idem(&new_id()))
        });
        let mut answers: Vec<R> = futures::future::join_all(moves).await;
        let moved = answers.iter().filter(|a| a.status == 200).count();
        // All but one can succeed. None at all would be a refusal without a reason.
        assert!(
            (1..size).contains(&moved),
            "round {round}: {moved} of {size}"
        );
        for (n, answer) in answers.iter_mut().enumerate() {
            // Outdated twice (§4.5): the caller may ask again, and then gets the real reason.
            if answer.detail() == "projection_behind" {
                *outcomes.entry("asked again".to_owned()).or_default() += 1;
                w.settle(o.tenant).await;
                let (one, next) = (&ring[n], &ring[(n + 1) % size]);
                let again = moving(fx::id(one), version(one), fx::id(next));
                *answer = w
                    .with_token(n % 2, &alice.token, again.idem(&new_id()))
                    .await;
            }
            let what = format!("{} {} {}", answer.status, answer.code(), answer.detail());
            if answer.status != 200 {
                assert_eq!(answer.detail(), "move_cycle", "{}", answer.text());
            }
            *outcomes.entry(what).or_default() += 1;
        }
    }
    record(&format!("crossing_moves outcomes={outcomes:?}"));
    assert_eq!(cycles(&w, &o.tenant.to_string()).await, 0);
    w.finish().await;
}

/// Number 18: containers made below a folder raise its height, which nobody who edits it notices.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edits_of_a_folder_do_not_notice_what_is_created_below() {
    let Some(w) = World::new(Opts::nodes(2)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let top = w.folder(&o.alice, &o.space, "top").await;
    let (top, mut version) = (own(&top), version(&top));
    let mut below = top.clone();
    for n in 0..8 {
        let rename = patch(
            &format!("/resources/{top}"),
            json!({"name": format!("n{n}")}),
        );
        let rename = if_match(rename, version).idem(&new_id());
        // Each new one is a level deeper, so each raises every height above it.
        let (made, renamed) = tokio::join!(
            w.folder(&o.alice, &below, "below"),
            w.with_token(1, &o.alice.token, rename)
        );
        version = renamed.expect(200).version();
        below = own(&made);
    }
    assert_eq!(w.current(&o.alice, &top).await, version);

    // Two edits with the same version: exactly one is made.
    let edit = |node: usize| {
        let path = format!("/resources/{top}");
        let request = if_match(
            patch(&path, json!({ "name": format!("by {node}") })),
            version,
        );
        w.with_token(node, &o.alice.token, request.idem(&new_id()))
    };
    let (one, two) = tokio::join!(edit(0), edit(1));
    let mut both = [one.status, two.status];
    both.sort();
    assert_eq!(both, [200, 412]);
    w.finish().await;
}

/// Number 24: after a space forbids it, nothing moves in or out any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_move_commits_after_the_policy_forbids_it() {
    let Some(w) = World::new(Opts::nodes(2)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let alice = &o.alice;
    let other = own(&w.space(alice, "Other").await);
    let mine = own(&w.folder(alice, &o.space, "mine").await);
    let policy = |space: &str| format!("/spaces/{space}/policy");
    for (space, denied) in [(&o.space, "moves_out"), (&other, "moves_in")] {
        let trashed = w.file(alice, &mine, "trashed").await;
        let trashed = own(&trashed);
        let trashed_version = w.trash_now(alice, &trashed).await;
        let file = w.file(alice, &mine, "back and forth").await;
        let (file, mut version) = (own(&file), version(&file));
        w.settle(o.tenant).await;
        let forbidden = AtomicBool::new(false);
        let moving_on = async {
            for out in 0..400 {
                let before = !forbidden.load(Ordering::SeqCst);
                let request = moving(&file, version, &other).idem(&new_id());
                let done = w.with_token(1, &alice.token, request).await;
                if done.status == 403 {
                    done.refused(403, "permission_denied", "cross_space_move_denied");
                    return out;
                }
                let done = done.expect(200);
                assert!(before, "{denied}: a move began after the change");
                let request = moving(&file, done.version(), &mine).idem(&new_id());
                version = w
                    .with_token(1, &alice.token, request)
                    .await
                    .expect(200)
                    .version();
            }
            panic!("{denied}: never refused");
        };
        let deny = async |value: &str| {
            let now = w.by(alice, get(&policy(space))).await.expect(200);
            let change = patch(&policy(space), json!({ denied: value }));
            w.by(alice, if_match(change, now.version()))
                .await
                .expect(200)
        };
        let denying = async {
            tokio::time::sleep(Duration::from_millis(400)).await;
            deny("deny").await;
            forbidden.store(true, Ordering::SeqCst);
        };
        let (out, ()) = tokio::join!(moving_on, denying);
        assert!(out > 0, "nothing moved before");

        // The other two ways, and the way that is no way out.
        let restore = post(
            &format!("/resources/{trashed}/restore"),
            json!({ "parent_id": other }),
        );
        let restored = w.by(alice, if_match(restore, trashed_version)).await;
        restored.refused(403, "permission_denied", "cross_space_move_denied");
        let body = json!({ "items": [file], "parent_id": other });
        let bulk = w.by(alice, post("/bulk/move", body)).await.expect(202);
        let bulk = w.operation(alice, &bulk.s("operation_id")).await;
        let problem = &bulk["result"]["items"][0]["problem"];
        assert_eq!(problem["code"], "permission_denied", "{bulk}");
        assert_eq!(problem["errors"][0]["code"], "cross_space_move_denied");
        let inside = w.current(alice, &file).await;
        let inside = w.move_to(alice, &file, inside, &o.folder).await;
        inside.expect(200);
        deny("allow").await;
    }
    w.finish().await;
}

/// Numbers 11, 25 and 26.
#[tokio::test]
async fn what_the_trash_refuses() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, bob) = (&o.alice, &o.bob);

    // 11. Both kinds of lock; without them it can be trashed.
    for lock in [
        "legal_hold = true",
        "retention_until = now() + interval '1 day'",
    ] {
        let file = own(&w.file(alice, &o.folder, "locked").await);
        let sql = format!("UPDATE resources SET {lock} WHERE resource_id = '{file}'");
        assert_eq!(w.exec(DomainId::Resources, &sql).await, 1);
        let version = w.current(alice, &file).await;
        let got = w.trash(alice, &file, version).await;
        got.refused(423, "locked", "");
        // The version comes first (§7.5).
        let got = w.trash(alice, &file, version + 1).await;
        got.refused(412, "precondition_failed", "");
        let free = "legal_hold = false, retention_until = NULL";
        let sql = format!("UPDATE resources SET {free} WHERE resource_id = '{file}'");
        w.exec(DomainId::Resources, &sql).await;
        w.trash(alice, &file, version).await.expect(200);
    }
    // A retention that has ended holds nothing.
    let file = own(&w.file(alice, &o.folder, "held once").await);
    let over = "retention_until = now() - interval '1 second'";
    let sql = format!("UPDATE resources SET {over} WHERE resource_id = '{file}'");
    assert_eq!(w.exec(DomainId::Resources, &sql).await, 1);
    w.trash_now(alice, &file).await;

    // 25. By its owner, and by a manager.
    let personal = w.personal_space(alice).await;
    w.share(alice, &personal, bob, "manager").await;
    w.settle(o.tenant).await;
    for who in [alice, bob] {
        let read = w.read(who, &personal).await.expect(200);
        let can = read.body["capabilities"].as_array().unwrap().clone();
        assert!(can.contains(&json!("share")), "{can:?}");
        assert!(!can.contains(&json!("trash")) && !can.contains(&json!("move")));
        let got = w.trash(who, &personal, read.version()).await;
        got.refused(409, "conflict", "invalid_transition");
        let spaces = w.by(who, get("/spaces")).await.expect(200).items();
        assert!(spaces.iter().any(|space| fx::id(space) == personal));
    }
    // A space has no place to be moved to (§7.5).
    let version = w.current(alice, &o.space).await;
    let got = w.move_to(alice, &o.space, version, &personal).await;
    got.refused(400, "invalid_request", "");

    // 26. Each change of the sharing of a trashed resource makes the version old.
    let folder = own(&w.folder(alice, &o.space, "shared").await);
    let share = w.share(alice, &folder, bob, "viewer").await;
    let seen = w.trash_now(alice, &folder).await;
    w.unshare(alice, &folder, &share).await.expect(200);
    let got = w.restore(alice, &folder, seen).await;
    got.refused(412, "precondition_failed", "");
    // Granting does not work in the trash, and neither does breaking the inheritance (§5.3).
    let body = json!({ "subject": bob.subject(), "role": "viewer" });
    let got = w.by(alice, post(&format!("/resources/{folder}/shares"), body));
    got.await.refused(409, "resource_trashed", "");
    let alone = put(
        &format!("/resources/{folder}/inheritance"),
        json!({ "inherit": false }),
    );
    let got = w.by(alice, if_match(alone, seen + 1)).await;
    got.refused(409, "resource_trashed", "");
    w.restore(alice, &folder, seen + 1).await.expect(200);

    // Without `If-Match` nothing is changed (§8.1).
    for request in [
        bare("POST", &format!("/resources/{folder}/trash")),
        patch(&format!("/resources/{folder}"), json!({ "name": "n" })),
    ] {
        let got = w.by(alice, request).await;
        got.refused(400, "invalid_request", "if_match_required");
    }
    w.finish().await;
}

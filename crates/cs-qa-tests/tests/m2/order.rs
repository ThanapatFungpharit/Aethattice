//! Contract §7.5, §13.1 number 32: a request to which two errors apply gets the one that the order
//! names first. One case for each two neighbours in the order that a request can meet together, and
//! some that are further apart.
//!
//! What the authorization decision refuses comes before all of it (§9.1): a resource or destination
//! that the caller cannot see, and a permission the caller lacks. `existence.rs` has these.

use crate::fx::{Opts, R, U, World, bare, id, if_match, patch, post, uniq, version};
use crate::m1fx::Req;
use crate::scn::{self, own};
use cs_common::vector::DomainId;
use serde_json::json;

/// Status, code, and the code in `errors[]`.
type Refusal = (u16, &'static str, &'static str);
const TRASHED: Refusal = (409, "resource_trashed", "");
const OLD: Refusal = (412, "precondition_failed", "");
const STATE: Refusal = (409, "conflict", "invalid_transition");
const NO_PLACE: Refusal = (400, "invalid_request", "");
const CYCLE: Refusal = (400, "invalid_request", "move_cycle");
const TYPE: Refusal = (400, "invalid_request", "type_not_accepted");
const SPACE: Refusal = (403, "permission_denied", "cross_space_move_denied");
const DEPTH: Refusal = (400, "invalid_request", "depth_limit");

/// A version that no resource here has.
const WRONG: i64 = 77;

fn rename(id: &str, version: i64) -> Req {
    let request = patch(&format!("/resources/{id}"), json!({ "name": "n" }));
    if_match(request, version)
}

fn moving(id: &str, version: i64, to: &str) -> Req {
    let request = post(&format!("/resources/{id}/move"), json!({ "parent_id": to }));
    if_match(request, version)
}

fn trashing(id: &str, version: i64) -> Req {
    let request = bare("POST", &format!("/resources/{id}/trash"));
    if_match(request, version)
}

fn restoring(id: &str, version: i64, to: &str) -> Req {
    let request = post(
        &format!("/resources/{id}/restore"),
        json!({ "parent_id": to }),
    );
    if_match(request, version)
}

fn creating(parent: &str, kind: &str) -> Req {
    let body = json!({ "parent_id": parent, "type": kind, "name": "n" });
    post("/resources", body)
}

/// Sends each request and collects what was answered otherwise, so that one run shows everything.
async fn wrong(w: &World, by: &U, cases: Vec<(&str, Req, Refusal)>) -> Vec<String> {
    let mut wrong = Vec::new();
    for (what, request, (status, code, detail)) in cases {
        let got: R = w.by(by, request).await;
        if (got.status, got.code(), got.detail()) != (status, code, detail) {
            wrong.push(format!(
                "{what}: {status} {code} {detail} is due, got {} {} {}",
                got.status,
                got.code(),
                got.detail()
            ));
        }
    }
    wrong
}

async fn sql(w: &World, statement: String) {
    assert_eq!(w.exec(DomainId::Resources, &statement).await, 1);
}

/// Which types a folder takes.
async fn folders_accept(w: &World, types: &str) {
    let statement = format!(
        "UPDATE resource_types SET accepted_child_types = '{{{types}}}' \
         WHERE type_name = 'drive.folder'"
    );
    sql(w, statement).await;
}

#[tokio::test]
async fn of_two_errors_the_first_in_the_order_is_returned() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let alice = &o.alice;
    let hold =
        |id: &str| format!("UPDATE resources SET legal_hold = true WHERE resource_id = '{id}'");

    let file = w.file(alice, &o.space, &uniq("file")).await;
    let (file, file_now) = (own(&file), version(&file));
    // A folder in the trash, and an active file under a lock in it.
    let gone = own(&w.folder(alice, &o.space, &uniq("gone")).await);
    let inside = w.file(alice, &gone, &uniq("inside")).await;
    let (inside, inside_now) = (own(&inside), version(&inside));
    w.trash_now(alice, &gone).await;
    sql(&w, hold(&inside)).await;
    // Two files in the trash, one of them under a lock.
    let dead = own(&w.file(alice, &o.space, &uniq("dead")).await);
    let dead_now = w.trash_now(alice, &dead).await;
    let held = own(&w.file(alice, &o.space, &uniq("held")).await);
    let held_now = w.trash_now(alice, &held).await;
    sql(&w, hold(&held)).await;
    // A folder that is too tall for every place, with a folder in it, and one in it in the trash.
    let tall = w.folder(alice, &o.space, &uniq("tall")).await;
    let (tall, tall_now) = (own(&tall), version(&tall));
    let below = own(&w.folder(alice, &tall, &uniq("below")).await);
    let dead_below = own(&w.folder(alice, &tall, &uniq("dead")).await);
    w.trash_now(alice, &dead_below).await;
    let statement =
        format!("UPDATE resources SET container_height = 255 WHERE resource_id = '{tall}'");
    sql(&w, statement).await;
    // Another space, into which nothing may be moved.
    let other = w.space(alice, &uniq("Other")).await;
    let closed = own(&w.folder(alice, id(&other), &uniq("closed")).await);
    let closed_gone = own(&w.folder(alice, id(&other), &uniq("closed gone")).await);
    w.trash_now(alice, &closed_gone).await;
    let path = format!("/spaces/{}/policy", id(&other));
    let policy = w.by(alice, crate::fx::get(&path)).await.expect(200);
    let deny = patch(&path, json!({ "moves_in": "deny" }));
    w.by(alice, if_match(deny, policy.version()))
        .await
        .expect(200);
    let space_now = w.current(alice, &o.space).await;
    w.settle(o.tenant).await;

    let mut wrongs = wrong(
        &w,
        alice,
        vec![
            // The resource itself: a trashed ancestor, the version, the state, the lock.
            (
                "rename, folder trashed, old version",
                rename(&inside, WRONG),
                TRASHED,
            ),
            (
                "rename, trashed, old version",
                rename(&dead, WRONG),
                TRASHED,
            ),
            (
                "move, trashed, old version",
                moving(&dead, WRONG, &o.folder),
                TRASHED,
            ),
            (
                "trash, folder trashed, old version",
                trashing(&inside, WRONG),
                TRASHED,
            ),
            (
                "trash, folder trashed, locked",
                trashing(&inside, inside_now),
                TRASHED,
            ),
            ("trash, trashed", trashing(&dead, dead_now), STATE),
            ("trash, trashed, old version", trashing(&dead, WRONG), OLD),
            ("trash, trashed, locked", trashing(&held, held_now), STATE),
            // The resource before the destination.
            (
                "move, old version, closed",
                moving(&file, WRONG, &closed),
                OLD,
            ),
            (
                "move, old version, to a trashed one",
                moving(&file, WRONG, &gone),
                OLD,
            ),
            (
                "move, old version, cycle",
                moving(&tall, WRONG, &below),
                OLD,
            ),
            (
                "restore, old version, closed",
                restoring(&dead, WRONG, &closed),
                OLD,
            ),
            (
                "restore, active, closed",
                restoring(&file, file_now, &closed),
                STATE,
            ),
            (
                "restore, active, to a trashed one",
                restoring(&file, file_now, &gone),
                STATE,
            ),
            // The destination: a cycle, the trash, the type, the space, the depth.
            (
                "move, cycle, too deep",
                moving(&tall, tall_now, &below),
                CYCLE,
            ),
            (
                "move, cycle, to a trashed one",
                moving(&tall, tall_now, &dead_below),
                CYCLE,
            ),
            (
                "move, to a trashed one, closed",
                moving(&file, file_now, &closed_gone),
                TRASHED,
            ),
            (
                "move, to a trashed one, too deep",
                moving(&tall, tall_now, &gone),
                TRASHED,
            ),
            (
                "move, closed, too deep",
                moving(&tall, tall_now, &closed),
                SPACE,
            ),
            (
                "restore, closed",
                restoring(&dead, dead_now, &closed),
                SPACE,
            ),
            ("move, too deep", moving(&tall, tall_now, &o.folder), DEPTH),
            // A space has no place, whatever the destination is, but its version comes first.
            (
                "move a space, old version",
                moving(&o.space, WRONG, &closed),
                OLD,
            ),
            (
                "move a space",
                moving(&o.space, space_now, &closed),
                NO_PLACE,
            ),
            (
                "move a space to a trashed one",
                moving(&o.space, space_now, &gone),
                NO_PLACE,
            ),
            // Creation: the parent in the trash, then the type.
            (
                "create, trashed parent, type",
                creating(&gone, "no.such"),
                TRASHED,
            ),
            ("create, type", creating(&o.folder, "no.such"), TYPE),
        ],
    )
    .await;

    // A chain of 255 folders below the space, so that nothing with children fits below it.
    let top = own(&w.folder(alice, &o.space, &uniq("top")).await);
    w.settle(o.tenant).await;
    let deepest = w.copies(o.tenant, &top, 254, true).await.pop().unwrap();
    let deeper = || creating(&deepest, "drive.folder");
    wrongs.extend(wrong(&w, alice, vec![("create, too deep", deeper(), DEPTH)]).await);
    folders_accept(&w, "drive.file").await;
    let again = wrong(
        &w,
        alice,
        vec![
            ("create, type, too deep", deeper(), TYPE),
            ("move, cycle, type", moving(&tall, tall_now, &below), CYCLE),
            (
                "move, to a trashed one, type",
                moving(&tall, tall_now, &gone),
                TRASHED,
            ),
            (
                "move, type, closed, too deep",
                moving(&tall, tall_now, &closed),
                TYPE,
            ),
            (
                "move, type, too deep",
                moving(&tall, tall_now, &o.folder),
                TYPE,
            ),
        ],
    )
    .await;
    wrongs.extend(again);
    folders_accept(&w, "drive.folder,drive.file").await;

    // Out of a folder in the trash: only to another place (§7.5).
    let child = own(&w.folder(alice, &o.space, &uniq("parent")).await);
    let leaving = own(&w.file(alice, &child, &uniq("leaving")).await);
    let leaving_now = w.trash_now(alice, &leaving).await;
    w.trash_now(alice, &child).await;
    let in_place = |version| {
        let request = bare("POST", &format!("/resources/{leaving}/restore"));
        if_match(request, version)
    };
    let again = wrong(
        &w,
        alice,
        vec![
            (
                "restore in place, folder trashed",
                in_place(leaving_now),
                TRASHED,
            ),
            (
                "restore in place, folder trashed, old version",
                in_place(WRONG),
                TRASHED,
            ),
            (
                "restore to the same folder",
                restoring(&leaving, leaving_now, &child),
                TRASHED,
            ),
        ],
    )
    .await;
    wrongs.extend(again);
    let elsewhere = restoring(&leaving, leaving_now, &o.folder);
    w.by(alice, elsewhere).await.expect(200);
    w.finish().await;
    assert!(wrongs.is_empty(), "{}", wrongs.join("\n"));
}

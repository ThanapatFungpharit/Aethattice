//! Contract §9.1 and §13, existence hiding (D.3-1): the answers. Their timing is measured by
//! `existence_timing.rs`.

use crate::fx::{self, GUEST, Opts, World, bare, delete, get, if_match, new_id, post, put};
use crate::scn::{Ids, every_request, org};
use serde_json::json;

/// Every endpoint answers for a resource the caller may not see as for one that does not exist, in
/// every state the resource can have.
#[tokio::test]
async fn a_hidden_resource_is_a_missing_one() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = org(&w).await;
    let ids = Ids::of(&w, &o).await;
    let own_space = w.personal_space(&o.bob).await;
    let mine = fx::id(&w.folder(&o.bob, &own_space, "mine").await).to_owned();
    // `bob` no longer sees what was shared with them.
    let request = delete(&format!("/resources/{}/shares/{}", o.sub, ids.share));
    w.by(&o.alice, request).await.expect(200);
    let seen = o.alice.context().unwrap();

    let mut trashed = 0;
    let states = ["active", "in a trashed folder", "trashed"];
    for state in states {
        match state {
            "in a trashed folder" => {
                trashed = w.trash_now(&o.alice, &o.folder).await;
            }
            "trashed" => {
                w.restore(&o.alice, &o.folder, trashed).await.expect(200);
                w.trash_now(&o.alice, &o.sub).await;
            }
            _ => {}
        }
        w.settle(o.tenant).await;
        let bob = o.bob.id.to_string();
        let real = every_request(&ids, &mine, &bob, &new_id());
        let missing = every_request(&Ids::missing(), &mine, &bob, &new_id());
        for (real, missing) in real.into_iter().zip(missing) {
            // Users and groups are no secret to a member; `bob` may not administer them.
            if !real.names || real.operation.contains("/admin/") {
                continue;
            }
            // `alice` is in the same tenant, so sharing one's own folder with them is allowed.
            if real.request.path().contains(&mine) && real.operation.starts_with("POST") {
                continue;
            }
            let what = format!("{}, {state}", real.operation);
            let got = w.by(&o.bob, fx::after(real.request, &seen)).await;
            let nothing = w.by(&o.bob, missing.request).await;
            assert_eq!(got.not_found().normalized(), nothing.normalized(), "{what}");
            let names = |answer: &fx::R| {
                let headers = answer.headers.keys().map(ToString::to_string);
                let mut names: Vec<String> = headers.collect();
                names.sort();
                names
            };
            assert_eq!(names(&got), names(&nothing), "{what}");
        }
        let check = json!({ "checks": [
            { "resource_id": o.sub, "permission": "view" },
            { "resource_id": new_id(), "permission": "view" },
        ]});
        let got = w.by(&o.bob, post("/authz/check", check)).await.expect(200);
        for result in got.body["results"].as_array().unwrap() {
            assert_eq!(result["allowed"], false, "{state}");
        }
    }
    w.finish().await;
}

/// `permission_denied`, `resource_trashed` and `precondition_failed` are only for callers who see
/// the resource; and between two errors, the one that §7.5 lists first is given (number 32).
#[tokio::test]
async fn who_sees_a_resource_learns_what_is_wrong() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = org(&w).await;
    let guest = w.user(o.tenant, &fx::uniq("guest"), GUEST).await;
    w.settle(o.tenant).await;
    w.share(&o.alice, &o.folder, &o.bob, "viewer").await;
    w.settle(o.tenant).await;
    let sub = |rest: &str| format!("/resources/{}{rest}", o.sub);
    let everything = |if_version: i64| {
        let name = json!({ "name": "n" });
        let create = json!({ "parent_id": o.sub, "type": "drive.file", "name": "n" });
        let share = json!({ "subject": guest.subject(), "role": "viewer" });
        let link = json!({ "role": "viewer", "audience": "tenant" });
        let to = json!({ "parent_id": o.folder });
        vec![
            ("rename", if_match(fx::patch(&sub(""), name), if_version)),
            ("create", post("/resources", create)),
            ("move", if_match(post(&sub("/move"), to), if_version)),
            ("trash", if_match(bare("POST", &sub("/trash")), if_version)),
            ("share", post(&sub("/shares"), share)),
            ("link", post(&sub("/link-shares"), link)),
            (
                "inheritance",
                if_match(
                    put(&sub("/inheritance"), json!({ "inherit": false })),
                    if_version,
                ),
            ),
        ]
    };
    // No permission comes before a wrong version.
    for (what, request) in everything(77) {
        let got = w.by(&o.bob, request).await;
        assert_eq!(
            (got.status, got.code()),
            (403, "permission_denied"),
            "{what}"
        );
    }
    let got = w.by(&o.bob, get(&sub("/link-shares"))).await;
    got.refused(403, "permission_denied", "");
    // Someone without view gets no other answer, also when more is wrong.
    for (what, request) in everything(77) {
        let got = w.by(&guest, request).await;
        if what == "link" {
            // A guest makes no links at all (§5.2), so this tells nothing, if it is the same
            // for what does not exist.
            got.refused(403, "permission_denied", "");
            let body = json!({ "role": "viewer", "audience": "tenant" });
            let path = format!("/resources/{}/link-shares", new_id());
            let missing = w.by(&guest, post(&path, body)).await;
            missing.refused(403, "permission_denied", "");
            continue;
        }
        assert_eq!(got.status, 404, "{what}: {}", got.text());
    }

    // An ancestor in the trash comes before the version, and before the destination.
    let trashed = w.trash_now(&o.alice, &o.folder).await;
    for (what, request) in everything(77) {
        let got = w.by(&o.alice, request).await;
        assert_eq!(
            (got.status, got.code()),
            (409, "resource_trashed"),
            "{what}"
        );
    }
    w.read(&o.alice, &o.sub)
        .await
        .refused(409, "resource_trashed", "");
    let listed = w.by(&o.alice, get(&sub("/children"))).await;
    listed.refused(409, "resource_trashed", "");
    // For someone without view it is still not there.
    w.read(&guest, &o.sub).await.not_found();
    w.restore(&o.alice, &o.folder, trashed).await.expect(200);

    // The version comes before the state and before the destination.
    let current = w.current(&o.alice, &o.sub).await;
    let into_itself = w.move_to(&o.alice, &o.sub, 77, &o.sub).await;
    into_itself.refused(412, "precondition_failed", "");
    let active = w.restore(&o.alice, &o.sub, 77).await;
    active.refused(412, "precondition_failed", "");
    let active = w.restore(&o.alice, &o.sub, current).await;
    active.refused(409, "conflict", "invalid_transition");
    // A destination that does not exist comes before one that would be a cycle.
    let nowhere = w.move_to(&o.alice, &o.sub, current, &new_id()).await;
    nowhere.not_found();
    let cycle = w.move_to(&o.alice, &o.sub, current, &o.sub).await;
    cycle.refused(400, "invalid_request", "move_cycle");
    // Creation: the parent, then the type.
    let bad = w.create(&o.alice, &new_id(), "no.such", "n").await;
    bad.not_found();
    let bad = w.create(&o.alice, &o.folder, "no.such", "n").await;
    bad.refused(400, "invalid_request", "type_not_accepted");
    // Alice owns the file, and owners have `create_child` on `drive.file` too (§8.7).
    let into_file = w.move_to(&o.alice, &o.sub, current, &o.file).await;
    let in_file = w.create(&o.alice, &o.file, "drive.file", "n").await;
    into_file.refused(400, "invalid_request", "type_not_accepted");
    in_file.refused(400, "invalid_request", "type_not_accepted");
    w.finish().await;
}

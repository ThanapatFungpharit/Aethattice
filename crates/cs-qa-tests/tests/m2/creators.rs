//! Owner decision N10 (rev 27, §5.3): who creates something owns it, also through an editor link,
//! and what a link that names a member gives, takes away and shows.

use crate::fx::{
    self, GUEST, MEMBER, Opts, R, U, World, after, delete, get, id, if_match, new_id, patch, post,
    put, rfc3339_in,
};
use crate::m1fx::Req;
use crate::scn::{self, Org, own};
use cs_common::id::TenantId;
use cs_common::vector::DomainId;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

const AUDIENCES: [&str; 2] = ["tenant", "anyone"];

fn new_item(parent: &str, type_name: &str, name: &str, key: &str) -> Req {
    let body = json!({ "parent_id": parent, "type": type_name, "name": name });
    post("/resources", body).idem(key)
}

fn new_folder(parent: &str, name: &str, key: &str) -> Req {
    new_item(parent, "drive.folder", name, key)
}

fn resource(id: &str) -> Req {
    get(&format!("/resources/{id}"))
}

fn operation(id: &str) -> Req {
    get(&format!("/operations/{id}"))
}

/// (share ID, token) of a new link of `alice`.
async fn link(w: &World, o: &Org, id: &str, role: &str, audience: &str) -> (String, String) {
    let body = json!({ "role": role, "audience": audience });
    let made = w.link(&o.alice, id, body).await;
    w.settle(o.tenant).await;
    made
}

/// The access token of a link, opened by `user` or by nobody.
async fn open(w: &World, user: Option<&U>, token: &str) -> String {
    let opened = w.open(0, user, token, None).await.expect(200);
    opened.s("access_token")
}

/// The last operation of `actor`.
async fn last_operation(w: &World, tenant: TenantId, actor: &U, saga_type: &str) -> String {
    let sql = format!(
        "SELECT operation_id::text FROM sagas WHERE tenant_id = '{tenant}' \
         AND actor = '{}' AND saga_type = '{saga_type}' ORDER BY created_at DESC LIMIT 1",
        actor.id
    );
    let mut found = w.texts(DomainId::Operations, &sql).await;
    found.pop().expect("an operation of the user")
}

/// How many children `parent` has in the database that are not tombstones.
async fn children(w: &World, parent: &str) -> i64 {
    let sql = format!(
        "SELECT count(*) FROM resources WHERE parent_id = '{parent}' AND state <> 'purged'"
    );
    w.count(DomainId::Resources, &sql).await
}

fn capabilities(resource: &Value) -> BTreeSet<String> {
    let listed = resource["capabilities"].as_array().expect("capabilities");
    let listed = listed.iter().map(|one| one.as_str().unwrap().to_owned());
    listed.collect()
}

async fn sign_out(w: &World, user: &U) {
    let end = delete(&format!("/me/sessions/{}", user.session));
    let done = w.by(user, end).await;
    assert!(done.is_ok(), "{}", done.text());
}

async fn set_state(w: &World, o: &Org, user: &U, state: &str) {
    let path = format!("/admin/users/{}", user.id);
    let version = w.by(&o.admin, get(&path)).await.expect(200).version();
    let change = if_match(patch(&path, json!({ "state": state })), version);
    w.by(&o.admin, change).await.expect(200);
}

/// The member owns what they create, in the row, the tuple and the event; it stays theirs when the
/// link ends, and nothing else does.
#[tokio::test]
async fn who_creates_through_a_link_owns_it() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, bob) = (&o.alice, &o.bob);
    for (audience, parent) in [("tenant", &o.folder), ("anyone", &o.space)] {
        let (share, token) = link(&w, &o, parent, "editor", audience).await;
        let visitor = open(&w, Some(bob), &token).await;
        let made = new_folder(parent, &fx::uniq("by bob"), &new_id());
        let made = w.with_token(0, &visitor, made).await.expect(201);
        let item = made.id();
        assert_eq!(made.s("owner_id"), bob.id.to_string(), "{audience}");
        assert_eq!(&made.s("parent_id"), parent);

        let row = format!(
            "SELECT owner_id || ' ' || creator_id FROM resources WHERE resource_id = '{item}'"
        );
        let row = w.texts(DomainId::Resources, &row).await;
        assert_eq!(row, [format!("{0} {0}", bob.id)], "{audience}");
        let tuples = format!(
            "SELECT relation || ' ' || subject_kind || ' ' || subject_id FROM tuples \
             WHERE resource_id = '{item}'"
        );
        let tuples = w.texts(DomainId::Resources, &tuples).await;
        assert_eq!(tuples, [format!("owner user {}", bob.id)], "{audience}");
        let (actor, member) = w.actor_of(&item, "resources.resource.created").await;
        assert_eq!(actor.as_deref(), Some(share.as_str()), "{audience}");
        assert_eq!(member, Some(bob.id.to_string()), "{audience}");

        // Through the link, no more than the link gives: also on the member's own item.
        let context = made.context().expect("a token of the write");
        let shared = json!({ "subject": alice.subject(), "role": "viewer" });
        let alone = put(
            &format!("/resources/{item}/inheritance"),
            json!({ "inherit": false }),
        );
        let trash = fx::bare("POST", &format!("/resources/{item}/trash"));
        for beyond in [
            post(&format!("/resources/{item}/shares"), shared),
            if_match(alone, made.version()),
            if_match(trash, made.version()),
        ] {
            let beyond = after(beyond.idem(&new_id()), &context);
            let got = w.with_token(0, &visitor, beyond).await;
            got.refused(403, "permission_denied", "");
        }
        // And without the link, nothing of the folder it is in.
        w.settle(o.tenant).await;
        w.read(bob, parent).await.not_found();
        let mine = w.read(bob, &item).await.expect(200);
        for right in ["share", "own", "trash", "manage_inheritance"] {
            assert!(capabilities(&mine.body).contains(right), "{right}");
        }
        // Whoever has the folder has it too.
        w.read(alice, &item).await.expect(200);

        w.unlink(alice, parent, &share).await.expect(200);
        w.settle(o.tenant).await;
        // Without the context of the revocation, access may last up to S (§2.5).
        let revoked = alice.context().unwrap();
        let read = after(resource(&item), &revoked);
        w.with_token(0, &visitor, read).await.not_found();
        let late = new_folder(parent, "late", &new_id());
        w.with_token(0, &visitor, late).await.not_found();
        w.read(bob, &item).await.expect(200);
        let below = w.create(bob, &item, "drive.file", "below").await;
        below.expect(201);
        w.read(bob, parent).await.not_found();
    }
    assert_eq!(w.journal_gaps().await, 0);
    w.finish().await;
}

/// §8.1, §5.3: the answer to a creation lists the permissions of the owner, or of the link it was
/// made through. They are those that a read finds.
#[tokio::test]
async fn the_answer_to_a_creation_lists_what_its_creator_may_do() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (_, token) = link(&w, &o, &o.folder, "editor", "tenant").await;
    let visitor = open(&w, Some(&o.bob), &token).await;
    let mut wrong = Vec::new();
    for (how, token) in [("directly", &o.alice.token), ("through a link", &visitor)] {
        for type_name in ["drive.folder", "drive.file"] {
            let new = new_item(&o.folder, type_name, &fx::uniq("n"), &new_id());
            let made = w.with_token(0, token, new).await.expect(201);
            let read = after(resource(&made.id()), &made.context().unwrap());
            let read = w.with_token(0, token, read).await.expect(200);
            let (said, found) = (capabilities(&made.body), capabilities(&read.body));
            if said != found {
                wrong.push(format!(
                    "{type_name} {how}: answered {said:?}, read {found:?}"
                ));
            }
        }
    }
    let new = post("/spaces", json!({ "name": fx::uniq("s") }));
    let made = w.by(&o.alice, new).await.expect(201);
    let read = w.read(&o.alice, &made.id()).await.expect(200);
    let (said, found) = (capabilities(&made.body), capabilities(&read.body));
    if said != found {
        wrong.push(format!("core.space: answered {said:?}, read {found:?}"));
    }
    w.finish().await;
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Where no member is known, nobody could be the owner; and no link gives more than its role.
#[tokio::test]
async fn nobody_without_an_account_creates() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let (o, foreign) = (scn::org(&w).await, scn::org(&w).await);
    let guest = w.user(o.tenant, &fx::uniq("guest"), GUEST).await;
    let gone = w.user(o.tenant, &fx::uniq("gone"), MEMBER).await;
    w.settle(o.tenant).await;
    let (_, anyone) = link(&w, &o, &o.folder, "editor", "anyone").await;
    let named = open(&w, Some(&o.bob), &anyone).await;
    sign_out(&w, &gone).await;
    let before = children(&w, &o.folder).await;

    let mut nameless = vec![("not signed in", open(&w, None, &anyone).await)];
    for (who, user) in [
        ("a guest", &guest),
        ("a user of another tenant", &foreign.bob),
        ("a session that has ended", &gone),
    ] {
        nameless.push((who, open(&w, Some(user), &anyone).await));
    }
    // A link token is nobody's either, also when it names a member.
    let request = post("/link-shares/open", json!({ "token": anyone }));
    let twice = w.with_token(0, &named, request).await.expect(200);
    nameless.push(("a link token", twice.s("access_token")));
    for (who, token) in &nameless {
        // The link itself works.
        w.with_token(0, token, resource(&o.file)).await.expect(200);
        let here = w.with_token(0, token, new_folder(&o.folder, "n", &new_id()));
        let here = here.await;
        let nowhere = w.with_token(0, token, new_folder(&new_id(), "n", &new_id()));
        let nowhere = nowhere.await;
        assert_eq!(here.status, 403, "{who}: {}", here.text());
        here.refused(403, "permission_denied", "");
        assert_eq!(here.normalized(), nowhere.normalized(), "{who}");
    }

    // A member creates nothing where the link does not reach, or with a lower role.
    let elsewhere = w.with_token(0, &named, new_folder(&o.space, "n", &new_id()));
    elsewhere.await.not_found();
    for role in ["viewer", "commenter"] {
        for audience in AUDIENCES {
            let (_, token) = link(&w, &o, &o.folder, role, audience).await;
            let token = open(&w, Some(&o.bob), &token).await;
            let got = w.with_token(0, &token, new_folder(&o.folder, "n", &new_id()));
            got.await.refused(403, "permission_denied", "");
        }
    }
    // No spaces and no bulk moves (§5.3), and nobody says who the owner is.
    let bulk = json!({ "items": [o.leaf], "parent_id": o.folder });
    for request in [
        post("/spaces", json!({ "name": "n" })),
        post("/bulk/move", bulk),
    ] {
        let got = w.with_token(0, &named, request.idem(&new_id())).await;
        got.refused(403, "permission_denied", "");
    }
    for member in ["owner_id", "creator_id", "link"] {
        let mut body = json!({ "parent_id": o.folder, "type": "drive.file", "name": "n" });
        body[member] = o.alice.id.to_string().into();
        let request = post("/resources", body).idem(&new_id());
        let got = w.with_token(0, &named, request).await;
        assert_eq!(got.status, 400, "{member}: {}", got.text());
    }
    assert_eq!(children(&w, &o.folder).await, before);
    w.finish().await;
}

/// §5.3: `GET /operations/{id}` shows the user of a link only what they started through that link,
/// and everything else like an operation that does not exist.
#[tokio::test]
async fn a_link_shows_only_its_own_operations() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let bob = &o.bob;
    let carol = w.user(o.tenant, &fx::uniq("carol"), MEMBER).await;
    w.settle(o.tenant).await;
    let create = "resources.create";

    // What the member does without a link.
    let space = own(&w.space(bob, "Mine").await);
    let of_space = last_operation(&w, o.tenant, bob, create).await;
    let a = own(&w.folder(bob, &space, "a").await);
    let directly = last_operation(&w, o.tenant, bob, create).await;
    let b = own(&w.folder(bob, &space, "b").await);
    let bulk = json!({ "items": [b], "parent_id": a });
    let bulk = w.by(bob, post("/bulk/move", bulk)).await.expect(202);
    let bulk = bulk.s("operation_id");
    w.operation(bob, &bulk).await;

    let mut started = Vec::new();
    for audience in AUDIENCES {
        let (_, token) = link(&w, &o, &o.folder, "editor", audience).await;
        let visitor = open(&w, Some(bob), &token).await;
        let made = w.with_token(0, &visitor, new_folder(&o.folder, audience, &new_id()));
        let made = made.await.expect(201).id();
        let done = last_operation(&w, o.tenant, bob, create).await;
        started.push((audience, token, visitor, made, done));
    }
    let [(_, _, one, _, by_one), (_, _, two, _, by_two)] = started.as_slice() else {
        unreachable!()
    };
    let hidden = [
        (one, vec![&of_space, &directly, &bulk, by_two]),
        (two, vec![&of_space, &directly, &bulk, by_one]),
    ];
    for (visitor, others) in hidden {
        let nothing = w.with_token(0, visitor, operation(&new_id())).await;
        nothing.not_found();
        for other in others {
            let got = w.with_token(0, visitor, operation(other)).await;
            assert_eq!(got.not_found().normalized(), nothing.normalized());
        }
    }
    for (audience, token, visitor, made, done) in &started {
        // The first token, and that of another opening.
        let again = open(&w, Some(bob), token).await;
        for visitor in [visitor, &again] {
            let got = w.with_token(0, visitor, operation(done)).await.expect(200);
            assert_eq!(got.s("state"), "completed");
            assert_eq!(id(&got.body["result"]), made, "{audience}");
            let can = capabilities(&got.body["result"]);
            assert!(!can.contains("own") && !can.contains("share"), "{can:?}");
        }
        // The same link in other hands.
        let carols = open(&w, Some(&carol), token).await;
        w.with_token(0, &carols, operation(done)).await.not_found();
        w.by(&carol, operation(done)).await.not_found();
        w.by(&o.alice, operation(done)).await.not_found();
        if *audience == "anyone" {
            let nobody = open(&w, None, token).await;
            w.with_token(0, &nobody, operation(done)).await.not_found();
        }
    }
    // The member sees all of them.
    for one in [&of_space, &directly, &bulk, by_one, by_two] {
        w.by(bob, operation(one)).await.expect(200);
    }
    w.finish().await;
}

/// §4.5, §7.6.1: each step of a creation through a link is decided for the link and its member. What
/// ends one of them between the steps stops it, and what does not concern them does not.
#[tokio::test]
async fn a_creation_through_a_link_needs_the_link_and_its_member_until_the_end() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    w.sagas.stop().await;
    let trace = w.crash.trace();
    w.folder(&o.alice, &o.folder, "traced").await;
    let reserved = fx::lock(&trace).clone();
    let reserved = reserved.into_iter().find(|point| point.contains("reserve"));
    let reserved = reserved.expect("a point after the first step");
    w.crash.clear();

    for (cause, audience) in [
        ("link revoked", "tenant"),
        ("link expired", "anyone"),
        ("session ended", "anyone"),
        ("session ended", "tenant"),
        ("member disabled", "anyone"),
        ("own share revoked", "tenant"),
    ] {
        let what = format!("{cause}, {audience}");
        let parent = own(&w.folder(&o.alice, &o.space, &fx::uniq("parent")).await);
        let user = w.user(o.tenant, &fx::uniq("member"), MEMBER).await;
        let elsewhere = w.session(o.tenant, user.id).await;
        // They could do it without the link as well, and that must not count.
        let direct = w.share(&o.alice, &parent, &user, "editor").await;
        let mut new = json!({ "role": "editor", "audience": audience });
        let lifetime = Duration::from_secs(15);
        if cause == "link expired" {
            new["expires_at"] = rfc3339_in(lifetime).into();
        }
        let began = std::time::Instant::now();
        let (share, token) = w.link(&o.alice, &parent, new).await;
        w.settle(o.tenant).await;
        let visitor = open(&w, Some(&user), &token).await;
        let (name, key) = (fx::uniq("half"), new_id());
        let fired = w.crash.once(&reserved, 0);
        let first = w.with_token(0, &visitor, new_folder(&parent, &name, &key));
        let saga = first.await.expect(202).s("operation_id");
        assert!(fired.load(Ordering::SeqCst), "{what}");
        w.crash.clear();

        match cause {
            "link revoked" => {
                w.unlink(&o.alice, &parent, &share).await.expect(200);
            }
            "link expired" => {
                let left = (lifetime + Duration::from_secs(2)).saturating_sub(began.elapsed());
                tokio::time::sleep(left).await;
            }
            "session ended" => sign_out(&w, &user).await,
            "member disabled" => set_state(&w, &o, &user, "disabled").await,
            _ => {
                w.unshare(&o.alice, &parent, &direct).await.expect(200);
            }
        }
        w.sagas.start();
        let state = format!("SELECT state FROM sagas WHERE operation_id = '{saga}'");
        let ended = || async {
            let state = w.texts(DomainId::Operations, &state).await;
            ["completed", "compensated"].contains(&state[0].as_str())
        };
        w.until(&what, 60, ended).await;
        w.sagas.stop().await;
        let state = w.texts(DomainId::Operations, &state).await.remove(0);
        if cause == "own share revoked" {
            assert_eq!(state, "completed", "{what}");
            let done = w.by(&user, operation(&saga)).await.expect(200);
            assert_eq!(done.body["result"]["owner_id"], user.id.to_string());
            continue;
        }
        assert_eq!(state, "compensated", "{what}");
        assert_eq!(children(&w, &parent).await, 0, "{what}");
        let entries = format!("SELECT count(*) FROM folder_entries WHERE parent_id = '{parent}'");
        assert_eq!(w.count(DomainId::Resources, &entries).await, 0, "{what}");
        if cause != "member disabled" {
            let failed = w.by(&elsewhere, operation(&saga)).await.expect(200);
            assert_eq!(failed.s("state"), "failed", "{what}");
            assert_eq!(failed.body["result"]["code"], "not_found", "{what}");
        }
    }
    w.finish().await;
}

/// §5.2 (rev 28): a link token is bound to the member's session, so it is worth nothing after that,
/// for anything: also not for what needs no permission, like an operation or a repeated request. If
/// only the link has ended, the member still gets the answers to what they did (§8.1).
#[tokio::test]
async fn a_link_token_ends_with_the_session_it_was_opened_in() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    for (cause, audience) in [
        ("session ended", "tenant"),
        ("session ended", "anyone"),
        ("member disabled", "tenant"),
        ("member disabled", "anyone"),
        ("link revoked", "tenant"),
        ("link revoked", "anyone"),
    ] {
        let what = format!("{cause}, {audience}");
        let user = w.user(o.tenant, &fx::uniq("member"), MEMBER).await;
        let elsewhere = w.session(o.tenant, user.id).await;
        let (share, token) = link(&w, &o, &o.folder, "editor", audience).await;
        let visitor = open(&w, Some(&user), &token).await;
        let nobody = match audience {
            "anyone" => Some(open(&w, None, &token).await),
            _ => None,
        };
        let make = new_folder(&o.folder, &fx::uniq("n"), &new_id());
        let made = w.with_token(0, &visitor, make.clone()).await.expect(201);
        let item = made.id();
        let rename = patch(&format!("/resources/{item}"), json!({ "name": "r" }));
        let rename = if_match(rename, made.version()).idem(&new_id());
        let context = made.context().unwrap();
        let renamed = w.with_token(0, &visitor, after(rename.clone(), &context));
        let renamed = renamed.await.expect(200);
        let saga = last_operation(&w, o.tenant, &user, "resources.create").await;
        w.settle(o.tenant).await;

        // The end of another session, and a refresh of this one, do not concern the token.
        sign_out(&w, &elsewhere).await;
        let refresh = format!(
            "UPDATE sessions SET generation = generation + 1 WHERE session_id = '{}'",
            user.session
        );
        w.exec(DomainId::Identity, &refresh).await;
        w.with_token(0, &user.token, get("/me/sessions"))
            .await
            .refused(401, "unauthenticated", "");
        let still = w.with_token(0, &visitor, operation(&saga)).await;
        still.expect(200);

        let third = w.session(o.tenant, user.id).await;
        match cause {
            "session ended" => {
                let end = delete(&format!("/me/sessions/{}", user.session));
                assert!(w.by(&third, end).await.is_ok(), "{what}");
            }
            "member disabled" => set_state(&w, &o, &user, "disabled").await,
            _ => {
                w.unlink(&o.alice, &o.folder, &share).await.expect(200);
            }
        }
        let asked = [
            ("operation", operation(&saga)),
            ("repeated creation", make),
            ("repeated rename", rename),
        ];
        if cause == "link revoked" {
            w.settle(o.tenant).await;
            // Without the context of the revocation, access may last up to S (§2.5).
            let read = after(resource(&item), &o.alice.context().unwrap());
            w.with_token(0, &visitor, read).await.not_found();
            for (request, status) in asked.iter().zip([200, 201, 200]) {
                let got = w.with_token(0, &visitor, request.1.clone()).await;
                assert_eq!(got.status, status, "{what}: {}: {}", request.0, got.text());
            }
            let again = w.with_token(0, &visitor, asked[2].1.clone()).await;
            assert_eq!(again.version(), renamed.version(), "{what}");
            continue;
        }
        // At once, without waiting for the projection.
        let read = w.with_token(0, &visitor, resource(&item)).await;
        read.refused(401, "unauthenticated", "");
        for (request, call) in asked {
            let got = w.with_token(0, &visitor, call).await;
            assert_eq!(got.status, 401, "{what}: {request}: {}", got.text());
            got.refused(401, "unauthenticated", "");
        }
        let late = new_folder(&o.folder, "late", &new_id());
        let late = w.with_token(0, &visitor, late).await;
        late.refused(401, "unauthenticated", "");
        // Whoever else uses the link goes on.
        if let Some(nobody) = nobody {
            w.with_token(0, &nobody, resource(&o.file))
                .await
                .expect(200);
        }
    }
    w.finish().await;
}

/// §5.3 (rev 28): a key counts for the member, and what they did themselves is another request than
/// the same through a link, or through another link. So a key makes one thing, and a link shows with
/// it nothing that it does not reach.
#[tokio::test]
async fn a_key_is_the_members_with_and_without_the_link() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let bob = &o.bob;
    let carol = w.user(o.tenant, &fx::uniq("carol"), MEMBER).await;
    w.settle(o.tenant).await;
    let ask = async |token: &str, request: &Req| w.with_token(0, token, request.clone()).await;
    for (audience, second) in [("tenant", "anyone"), ("anyone", "tenant")] {
        let parent = own(&w.folder(&o.alice, &o.space, &fx::uniq("parent")).await);
        w.share(&o.alice, &parent, bob, "editor").await;
        let (_, token) = link(&w, &o, &parent, "editor", audience).await;
        let (_, other) = link(&w, &o, &parent, "editor", second).await;
        let visitor = open(&w, Some(bob), &token).await;
        let other = open(&w, Some(bob), &other).await;

        // Made through the link. All three ways may create here, and only the first is repeated.
        let key = new_id();
        let make = new_folder(&parent, "once", &key);
        let made = ask(&visitor, &make).await.expect(201);
        let again = open(&w, Some(bob), &token).await;
        assert_eq!(ask(&again, &make).await.expect(201).id(), made.id());
        let changed = new_folder(&parent, "changed", &key);
        for (token, request) in [
            (&bob.token, &make),
            (&other, &make),
            (&visitor, &changed),
            (&visitor, &new_folder(&o.space, "once", &key)),
        ] {
            let got = ask(token, request).await;
            got.refused(422, "idempotency_mismatch", "");
        }
        assert_eq!(ask(&visitor, &make).await.expect(201).id(), made.id());
        assert_eq!(children(&w, &parent).await, 1);
        // The same key of somebody else on the same link is another one.
        let carols = open(&w, Some(&carol), &token).await;
        let hers = ask(&carols, &make).await.expect(201);
        assert_ne!(hers.id(), made.id());
        assert_eq!(hers.s("owner_id"), carol.id.to_string());
        if audience == "anyone" {
            let nobody = open(&w, None, &token).await;
            let got = ask(&nobody, &make).await;
            got.refused(403, "permission_denied", "");
        }

        // Made without the link, here and where the link does not reach.
        let private = own(&w.space(bob, &fx::uniq("Private")).await);
        // The requests below carry no context.
        w.settle(o.tenant).await;
        for parent in [&parent, &private] {
            let make = new_folder(parent, "directly", &new_id());
            let made = ask(&bob.token, &make).await.expect(201);
            for token in [&visitor, &other] {
                let got = ask(token, &make).await;
                got.refused(422, "idempotency_mismatch", "");
                assert!(!got.text().contains(&made.id()), "{}", got.text());
            }
            assert_eq!(ask(&bob.token, &make).await.expect(201).id(), made.id());
        }
        assert_eq!(children(&w, &parent).await, 3);

        // Refused in one way, and then asked in the other.
        let make = new_folder(&private, "refused through the link", &new_id());
        ask(&visitor, &make).await.not_found();
        let got = ask(&bob.token, &make).await;
        got.refused(422, "idempotency_mismatch", "");
        let make = new_folder(&parent, "refused directly", &new_id());
        w.settle(o.tenant).await;
        let dora = w.user(o.tenant, &fx::uniq("dora"), MEMBER).await;
        w.settle(o.tenant).await;
        ask(&dora.token, &make).await.not_found();
        let doras = open(&w, Some(&dora), &token).await;
        let got = ask(&doras, &make).await;
        got.refused(422, "idempotency_mismatch", "");

        // The same for a write in one transaction.
        let item = made.id();
        w.settle(o.tenant).await;
        let version = w.current(bob, &item).await;
        let rename = |name: &str, version: i64| {
            let change = patch(&format!("/resources/{item}"), json!({ "name": name }));
            if_match(change, version).idem(&new_id())
        };
        let direct = rename("directly", version);
        let done = ask(&bob.token, &direct).await.expect(200);
        for token in [&visitor, &other] {
            let got = ask(token, &direct).await;
            got.refused(422, "idempotency_mismatch", "");
        }
        let by_link = rename("through the link", done.version());
        let done = ask(&visitor, &by_link).await.expect(200);
        for token in [&bob.token, &other] {
            let got = ask(token, &by_link).await;
            got.refused(422, "idempotency_mismatch", "");
        }
        let again = ask(&visitor, &by_link).await.expect(200);
        assert_eq!(again.version(), done.version());
        assert_eq!(w.current(bob, &item).await, done.version());
    }
    w.finish().await;
}

/// Rev 27: an `anyone` link names a member who opens it. They get no less than anybody would, and
/// nobody else learns of it before they create something.
#[tokio::test]
async fn an_anyone_link_serves_its_members_like_everybody() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let bob = &o.bob;
    let guest = w.user(o.tenant, &fx::uniq("guest"), GUEST).await;
    let leaver = w.user(o.tenant, &fx::uniq("leaver"), MEMBER).await;
    let disabled = w.user(o.tenant, &fx::uniq("disabled"), MEMBER).await;
    w.share(&o.alice, &o.folder, &guest, "viewer").await;
    let (_, token) = link(&w, &o, &o.folder, "editor", "anyone").await;
    let opened = async |who: Option<&U>| w.open(0, who, &token, None).await;
    let everybody = opened(None).await.expect(200);
    let can = capabilities(&everybody.body["resource"]);
    let named = opened(Some(bob)).await.expect(200);
    assert_eq!(capabilities(&named.body["resource"]), can);
    let (anybody, visitor) = (everybody.s("access_token"), named.s("access_token"));

    // What they do through it is not seen to be theirs.
    let version = w.current(&o.alice, &o.file).await;
    let rename = patch(
        &format!("/resources/{}", o.file),
        json!({ "name": "renamed" }),
    );
    let rename = if_match(rename, version).idem(&new_id());
    w.with_token(0, &visitor, rename).await.expect(200);
    w.settle(o.tenant).await;
    let unnamed = |got: R| {
        let text = got.expect(200).text();
        for secret in [bob.id.to_string(), bob.session.to_string()] {
            assert!(!text.contains(&secret), "{text}");
        }
    };
    let at = |rest: &str| get(&format!("/resources/{}{rest}", o.folder));
    for reader in [&anybody, &guest.token, &o.alice.token] {
        for request in [resource(&o.file), at(""), at("/children")] {
            unnamed(w.with_token(0, reader, request).await);
        }
    }
    for reader in [&guest.token, &o.alice.token] {
        unnamed(w.with_token(0, reader, at("/shares")).await);
    }
    // A link does not show who else has access (rev 33).
    for reader in [&anybody, &visitor] {
        let shares = w.with_token(0, reader, at("/shares")).await;
        shares.refused(403, "permission_denied", "");
    }
    unnamed(w.by(&o.alice, at("/link-shares")).await);
    // Tokens that name no member are ignored, whatever is wrong with them.
    sign_out(&w, &leaver).await;
    set_state(&w, &o, &disabled, "disabled").await;
    let body = json!({ "token": token });
    for header in [
        "Bearer x".to_owned(),
        "Basic eDp5".to_owned(),
        format!("DPoP {}", bob.token),
        format!("Bearer {}", leaver.token),
        format!("Bearer {}", disabled.token),
        format!("Bearer {}", guest.token),
    ] {
        let request = post("/link-shares/open", body.clone()).header("authorization", &header);
        let got = w.nodes[0].call(request).await;
        let scheme = header.split(' ').next().unwrap();
        assert_eq!(got.status, 200, "{scheme}: {}", got.text());
    }

    // Also somebody whose account the projection does not know yet: the opening waits for it (rev
    // 28), and nobody else does.
    w.settle(o.tenant).await;
    let (_, for_members) = link(&w, &o, &o.folder, "editor", "tenant").await;
    w.updater.stop().await;
    let new = w.user(o.tenant, &fx::uniq("new"), MEMBER).await;
    opened(None).await.expect(200);
    let later = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        w.updater.start();
    };
    let members = w.open(0, Some(&new), &for_members, None);
    let (early, members, ()) = tokio::join!(opened(Some(&new)), members, later);
    for opened in [early, members] {
        let visitor = opened.expect(200).s("access_token");
        let make = new_folder(&o.folder, "by a new member", &new_id());
        let made = w.with_token(0, &visitor, make).await.expect(201);
        assert_eq!(made.s("owner_id"), new.id.to_string());
    }
    w.finish().await;
}

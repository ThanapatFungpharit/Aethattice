//! Rules of rev 23, from the review of slices 6 to 8 (§15.11): who becomes an administrator, what a
//! guest gets through a group, what gives a guest more, and what still ends below the trash. And
//! owner decision N12 (rev 27, §8.6): which guests join a group.

use crate::fx::{
    self, GUEST, MEMBER, Opts, R, U, World, delete, get, if_match, new_id, patch, post, put,
    record, rfc3339_in,
};
use crate::m1fx::Req;
use crate::scn::{self, Ids, Org, every_request, own};
use cs_common::id::TenantId;
use cs_common::vector::DomainId;
use serde_json::{Value, json};
use std::time::Duration;

/// Who holds the `admin` relation of the tenant: subject IDs.
async fn admins(w: &World, tenant: TenantId) -> Vec<String> {
    let sql = format!(
        "SELECT t.subject_id::text FROM tuples t JOIN resources r \
         ON r.tenant_id = t.tenant_id AND r.resource_id = t.resource_id \
         WHERE t.tenant_id = '{tenant}' AND t.relation = 'admin' AND r.type_name = 'core.tenant'"
    );
    w.texts(DomainId::Resources, &sql).await
}

/// Everything that was requested for the tenant has ended.
async fn sagas_end(w: &World, tenant: TenantId) {
    let sql = format!(
        "SELECT count(*) FROM sagas WHERE tenant_id = '{tenant}' \
         AND state NOT IN ('completed', 'compensated')"
    );
    let ended = || async { w.count(DomainId::Operations, &sql).await == 0 };
    w.until("the sagas of the tenant end", 60, ended).await;
}

async fn first_admin_sagas(w: &World, tenant: TenantId) -> i64 {
    let sql = format!(
        "SELECT count(*) FROM sagas WHERE tenant_id = '{tenant}' \
         AND saga_type = 'tenant.first_admin'"
    );
    w.count(DomainId::Operations, &sql).await
}

async fn external_sharing(w: &World, admin: &U, value: &str) {
    let now = w.by(admin, get("/admin/policy")).await.expect(200);
    let change = patch("/admin/policy", json!({ "external_sharing": value }));
    w.by(admin, if_match(change, now.version()))
        .await
        .expect(200);
}

async fn give_role(w: &World, admin: &U, role: &str, kind: &str, subject: &str) {
    let path = format!("/admin/roles/{role}/members/{subject}");
    let given = w.by(admin, put(&path, json!({ "kind": kind }))).await;
    given.expect(204);
}

/// Another session of the user, whose last strong authentication was yesterday.
async fn long_signed_in(w: &World, user: &U) -> U {
    let session = w.session(user.tenant, user.id).await;
    w.forget_strong_auth(&session).await;
    session
}

/// S68-F1, §7.6.3a.
#[tokio::test]
async fn only_a_link_that_says_so_makes_the_first_administrator() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    // A link of `cs admin setup-link`, as it is issued now.
    let tenant = w.tenant().await;
    let (user, login, link) = w.invite(tenant).await;
    assert_eq!(w.set_up(tenant, &login, &link).await, 204);
    let made = || async { !admins(&w, tenant).await.is_empty() };
    w.until("the first administrator", 60, made).await;
    assert_eq!(admins(&w, tenant).await, [user.to_string()]);
    w.settle(tenant).await;
    let admin = w.session(tenant, user).await;
    w.by(&admin, get("/admin/users")).await.expect(200);
    // The next link of the same kind makes no second one.
    let (_, login, link) = w.invite(tenant).await;
    assert_eq!(w.set_up(tenant, &login, &link).await, 204);
    w.settle(tenant).await;
    sagas_end(&w, tenant).await;
    assert_eq!(admins(&w, tenant).await, [user.to_string()]);

    // A link that M1 issued: the row has the default of the new column.
    let old = w.tenant().await;
    let (user, login, link) = w.invite(old).await;
    let from_m1 = format!(
        "UPDATE setup_links SET grants_admin = DEFAULT WHERE tenant_id = '{old}' \
         AND user_id = '{user}' AND purpose = 'first_admin' AND state = 'active'"
    );
    assert_eq!(w.exec(DomainId::Identity, &from_m1).await, 1);
    assert_eq!(w.set_up(old, &login, &link).await, 204);
    // An event of M1, which has no such field at all.
    let member = w.user(old, &fx::uniq("member"), MEMBER).await;
    w.announce_old_setup(&member).await;
    w.settle(old).await;
    // The reconciler looks at the used links, and finds nothing to request for this tenant.
    w.reconcile_provisioning().await;
    sagas_end(&w, old).await;
    assert_eq!(first_admin_sagas(&w, old).await, 0);
    assert_eq!(admins(&w, old).await, Vec::<String>::new());
    let user = w.session(old, user).await;
    for user in [&user, &member] {
        let refused = w.by(user, get("/admin/users")).await;
        refused.refused(403, "permission_denied", "");
    }

    // Two at once, for two users of a tenant that has none.
    for _ in 0..5 {
        let tenant = w.tenant().await;
        let one = w.user(tenant, &fx::uniq("one"), MEMBER).await;
        let two = w.user(tenant, &fx::uniq("two"), MEMBER).await;
        tokio::join!(w.request_first_admin(&one), w.request_first_admin(&two));
        sagas_end(&w, tenant).await;
        assert_eq!(first_admin_sagas(&w, tenant).await, 2);
        let found = admins(&w, tenant).await;
        assert_eq!(found.len(), 1, "{found:?}");
        assert!([one.id.to_string(), two.id.to_string()].contains(&found[0]));
    }
    w.finish().await;
}

/// S68-F2, §8.6.
#[tokio::test]
async fn a_guest_gets_nothing_from_a_group_that_administers() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let ids = Ids::of(&w, &o).await;
    let tenant = format!(
        "SELECT resource_id::text FROM resources WHERE tenant_id = '{}' \
         AND type_name = 'core.tenant'",
        o.tenant
    );
    let tenant = w.texts(DomainId::Resources, &tenant).await.remove(0);
    for role in ["admin", "auditor"] {
        // Directly in the group, and through a group in it.
        let direct = w.user(o.tenant, &fx::uniq("guest"), GUEST).await;
        let nested = w.user(o.tenant, &fx::uniq("guest"), GUEST).await;
        let member = w.user(o.tenant, &fx::uniq("member"), MEMBER).await;
        let outer = scn::group(&w, &o.admin, "outer").await;
        let inner = scn::group(&w, &o.admin, "inner").await;
        scn::join(&w, &o.admin, &outer, "user", &direct.id.to_string()).await;
        scn::join(&w, &o.admin, &inner, "user", &nested.id.to_string()).await;
        scn::join(&w, &o.admin, &inner, "user", &member.id.to_string()).await;
        scn::join(&w, &o.admin, &outer, "group", &inner).await;
        give_role(&w, &o.admin, role, "group", &outer).await;
        w.settle(o.tenant).await;

        // The role works, for a member.
        w.by(&member, get("/admin/users")).await.expect(200);
        for guest in [&direct, &nested] {
            for ask in every_request(&ids, &o.folder, &o.bob.id.to_string(), &ids.group) {
                if ask.operation.contains(" /admin/") {
                    let got = w.by(guest, ask.request).await;
                    let what = format!("{role}: {}: {}", ask.operation, got.text());
                    assert_eq!((got.status, got.code()), (404, "not_found"), "{what}");
                }
            }
            let checks = ["admin_read", "admin_write", "create_space"]
                .map(|permission| json!({ "resource_id": tenant, "permission": permission }));
            let checked = post("/authz/check", json!({ "checks": checks }));
            let checked = w.by(guest, checked).await.expect(200);
            for result in checked.body["results"].as_array().unwrap() {
                assert_eq!(result["allowed"], false, "{role}: {result}");
            }
        }
    }
    w.finish().await;
}

/// S68-F3, §5.3: a guest gets more only after a step-up and if the tenant allows it, however the
/// share reaches them. Less is always possible.
#[tokio::test]
async fn giving_a_guest_more_needs_policy_and_step_up() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, tired) = (&o.alice, &long_signed_in(&w, &o.alice).await);
    let guest = w.user(o.tenant, &fx::uniq("guest"), GUEST).await;
    let id = guest.id.to_string();
    let direct = scn::group(&w, &o.admin, "direct").await;
    scn::join(&w, &o.admin, &direct, "user", &id).await;
    let inner = scn::group(&w, &o.admin, "inner").await;
    scn::join(&w, &o.admin, &inner, "user", &id).await;
    let middle = scn::group(&w, &o.admin, "middle").await;
    scn::join(&w, &o.admin, &middle, "group", &inner).await;
    let nested = scn::group(&w, &o.admin, "nested").await;
    scn::join(&w, &o.admin, &nested, "group", &middle).await;
    let members = scn::group(&w, &o.admin, "members").await;
    scn::join(&w, &o.admin, &members, "user", &o.bob.id.to_string()).await;
    w.settle(o.tenant).await;
    let group = |id: &str| json!({ "kind": "group", "id": id });

    let shares = format!("/resources/{}/shares", o.folder);
    let give = |subject: &Value| {
        let body = json!({ "subject": subject, "role": "commenter" });
        post(&shares, body)
    };
    let set = |share: &str, role: &str| {
        let path = format!("{shares}/{share}");
        patch(&path, json!({ "role": role }))
    };
    for (what, subject) in [
        ("guest", guest.subject()),
        ("group", group(&direct)),
        ("nested group", group(&nested)),
    ] {
        external_sharing(&w, &o.admin, "allow").await;
        let step_up = |got: R| {
            assert_eq!(got.status, 401, "{what}: {}", got.text());
            got.refused(401, "unauthenticated", "step_up_required");
        };
        step_up(w.by(tired, give(&subject)).await);
        let share = w.by(alice, give(&subject)).await.expect(201).id();
        step_up(w.by(tired, set(&share, "editor")).await);
        w.by(alice, set(&share, "editor")).await.expect(200);
        let less = w.by(tired, set(&share, "commenter")).await.expect(200);
        assert_eq!(less.s("role"), "commenter", "{what}");

        external_sharing(&w, &o.admin, "deny").await;
        for request in [give(&subject), set(&share, "editor")] {
            let refused = w.by(alice, request).await;
            assert_eq!(refused.status, 403, "{what}: {}", refused.text());
            refused.refused(403, "permission_denied", "external_sharing_disabled");
        }
        let kept = w.by(alice, get(&shares)).await.expect(200).items();
        let kept = kept.iter().find(|one| fx::id(one) == share).unwrap();
        assert_eq!(kept["role"], "commenter", "{what}: a refusal changed it");
        w.by(tired, set(&share, "viewer")).await.expect(200);
        w.unshare(tired, &o.folder, &share).await.expect(200);
    }
    // None of this is for members.
    for subject in [o.bob.subject(), group(&members)] {
        let share = w.by(tired, give(&subject)).await.expect(201).id();
        w.by(tired, set(&share, "manager")).await.expect(200);
    }
    w.finish().await;
}

/// The states of shares and links of a resource, from the database: `GET` refuses in the trash.
async fn states(w: &World, resource: &str) -> Vec<String> {
    let sql = format!(
        "SELECT 'share ' || state FROM shares WHERE resource_id = '{resource}' \
         UNION ALL SELECT 'link ' || state FROM link_shares WHERE resource_id = '{resource}' \
         ORDER BY 1"
    );
    w.texts(DomainId::Resources, &sql).await
}

/// S68-F4, §5.3: shares and links end below a trashed folder; nothing new begins there.
#[tokio::test]
async fn what_was_shared_ends_below_a_trashed_folder() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, bob) = (&o.alice, &o.bob);
    let for_members = json!({ "role": "viewer", "audience": "tenant" });
    // By hand on the leaf, two levels below the folder.
    let share = w.share(alice, &o.leaf, bob, "viewer").await;
    let (link, token) = w.link(alice, &o.leaf, for_members.clone()).await;
    let opened = w.open(0, Some(bob), &token, None).await.expect(200);
    let visitor = opened.s("access_token");
    // By time on the file.
    w.expiry.stop().await;
    let soon = rfc3339_in(Duration::from_secs(3));
    let shares = |id: &str| format!("/resources/{id}/shares");
    let links = |id: &str| format!("/resources/{id}/link-shares");
    let body = json!({ "subject": bob.subject(), "role": "viewer", "expires_at": soon });
    w.by(alice, post(&shares(&o.file), body)).await.expect(201);
    let body = json!({ "role": "viewer", "audience": "tenant", "expires_at": soon });
    w.by(alice, post(&links(&o.file), body)).await.expect(201);

    let trashed = w.trash_now(alice, &o.folder).await;
    let body = json!({ "subject": bob.subject(), "role": "editor" });
    let version = 1;
    let alone = put(
        &format!("/resources/{}/inheritance", o.leaf),
        json!({ "inherit": false }),
    );
    for request in [
        post(&shares(&o.leaf), body),
        patch(
            &format!("{}/{share}", shares(&o.leaf)),
            json!({ "role": "editor" }),
        ),
        post(&links(&o.leaf), for_members),
        if_match(alone, version),
    ] {
        let refused = w.by(alice, request).await;
        refused.refused(409, "resource_trashed", "");
    }
    // Not by somebody without `share`.
    let not_bob = w.unshare(bob, &o.leaf, &share).await;
    assert!([403, 409].contains(&not_bob.status), "{}", not_bob.text());
    assert_eq!(states(&w, &o.leaf).await, ["link active", "share active"]);
    w.unshare(alice, &o.leaf, &share).await.expect(200);
    w.unlink(alice, &o.leaf, &link).await.expect(200);
    assert_eq!(states(&w, &o.leaf).await, ["link revoked", "share revoked"]);

    w.expiry.start();
    let ended = || async { states(&w, &o.file).await == ["link expired", "share expired"] };
    w.until("both expire below the trash", 30, ended).await;
    // Nothing comes back with the folder.
    w.restore(alice, &o.folder, trashed).await.expect(200);
    for id in [&o.leaf, &o.file] {
        w.read_after(0, bob, alice, id).await.not_found();
    }
    let path = format!("/resources/{}", o.leaf);
    let through = w.with_token(0, &visitor, get(&path)).await;
    assert!([401, 404].contains(&through.status), "{}", through.text());
    w.finish().await;
}

/// §2.7: rows that cannot be ended do not hide later ones, also if there are more than one pass
/// takes (200). These name resources that do not exist.
#[tokio::test]
async fn stuck_shares_do_not_keep_others_from_ending() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    w.expiry.stop().await;
    for (table, columns, values) in [
        (
            "shares",
            "subject_kind, subject_id",
            "'user', gen_random_uuid()",
        ),
        (
            "link_shares",
            "token_hash, audience",
            "sha256(gen_random_uuid()::text::bytea), 'tenant'",
        ),
    ] {
        let stuck = format!(
            "INSERT INTO {table} (tenant_id, resource_id, share_id, role, shared_by, expires_at, \
             state, {columns}) SELECT '{}', gen_random_uuid(), gen_random_uuid(), 'viewer', \
             gen_random_uuid(), now() - interval '1 day', 'active', {values} \
             FROM generate_series(1, 450)",
            o.tenant
        );
        assert_eq!(w.exec(DomainId::Resources, &stuck).await, 450);
    }
    // Several, so that they are in several buckets of the index.
    let mut files = Vec::new();
    for n in 0..10 {
        let file = own(&w.file(&o.alice, &o.folder, &format!("f{n}")).await);
        let soon = rfc3339_in(Duration::from_secs(2));
        let share = json!({ "subject": o.bob.subject(), "role": "viewer", "expires_at": soon });
        let share = post(&format!("/resources/{file}/shares"), share);
        w.by(&o.alice, share).await.expect(201);
        let link = json!({ "role": "viewer", "audience": "tenant", "expires_at": soon });
        let link = post(&format!("/resources/{file}/link-shares"), link);
        w.by(&o.alice, link).await.expect(201);
        files.push(file);
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    w.expiry.start();
    // Many passes of 1 s.
    let mut open = Vec::new();
    for _ in 0..60 {
        open.clear();
        for file in &files {
            let active = states(&w, file).await.into_iter();
            open.extend(active.filter(|state| state.ends_with("active")));
        }
        if open.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    record(&format!(
        "expiry beside 450 stuck rows: {} of 20 left",
        open.len()
    ));
    w.finish().await;
    assert!(open.is_empty(), "not ended after a minute: {open:?}");
}

/// S68-F6, §8.6.
#[tokio::test]
async fn a_setup_link_does_not_outlive_the_disabling_of_its_user() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let login = fx::uniq("invited");
    let new = json!({ "login": login, "kind": "member" });
    let user = w.by(&o.admin, post("/admin/users", new)).await.expect(201);
    let path = format!("/admin/users/{}", user.id());
    let link = async || {
        let made = fx::bare("POST", &format!("{path}/setup-link"));
        w.by(&o.admin, made).await.expect(201).s("token")
    };
    let set = async |state: &str, version: i64| {
        let change = if_match(patch(&path, json!({ "state": state })), version);
        w.by(&o.admin, change).await.expect(200)
    };
    let before = link().await;
    let disabled = set(
        "disabled",
        w.by(&o.admin, get(&path)).await.expect(200).version(),
    )
    .await;
    assert_ne!(w.set_up(o.tenant, &login, &before).await, 204);
    let again = set("active", disabled.version()).await;
    assert_eq!(again.s("state"), "invited");
    assert_ne!(
        w.set_up(o.tenant, &login, &before).await,
        204,
        "the old link"
    );
    let now = w.by(&o.admin, get(&path)).await.expect(200);
    assert_eq!(now.s("state"), "invited");
    let after = link().await;
    assert_eq!(w.set_up(o.tenant, &login, &after).await, 204, "a new link");
    w.finish().await;
}

/// S68-F7, §8.6: the token of a setup link or a recovery is shown again only to an administrator
/// who authenticated just now.
#[tokio::test]
async fn a_repeated_request_shows_a_token_only_to_an_administrator() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let second = w.user(o.tenant, &fx::uniq("second"), MEMBER).await;
    w.grant_admin(&second).await;
    let new = json!({ "login": fx::uniq("invited"), "kind": "member" });
    let invited = w.by(&o.admin, post("/admin/users", new)).await.expect(201);
    let mut asks: Vec<(Req, String)> = Vec::new();
    for path in [
        format!("/admin/users/{}/setup-link", invited.id()),
        format!("/admin/users/{}/recovery", o.bob.id),
    ] {
        let ask = fx::bare("POST", &path).idem(&new_id());
        let first = w.by(&o.admin, ask.clone()).await.expect(201);
        let again = w.by(&o.admin, ask.clone()).await.expect(201);
        assert_eq!(first.s("token"), again.s("token"), "{path}");
        asks.push((ask, first.s("token")));
    }
    let tired = long_signed_in(&w, &o.admin).await;
    for (ask, token) in &asks {
        let refused = w.by(&tired, ask.clone()).await;
        refused.refused(401, "unauthenticated", "step_up_required");
        assert!(!refused.text().contains(token));
    }
    let end = delete(&format!("/admin/roles/admin/members/{}", o.admin.id));
    w.by(&second, end).await.expect(200);
    w.settle(o.tenant).await;
    // Fresh, but an administrator no more.
    let former = w.session(o.tenant, o.admin.id).await;
    for (ask, token) in &asks {
        let refused = w.by(&former, ask.clone()).await;
        refused.refused(403, "permission_denied", "");
        assert!(!refused.text().contains(token));
    }
    w.finish().await;
}

/// §8.6: a group with the role does not count, since it can be empty.
#[tokio::test]
async fn the_last_administrator_is_a_user() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o: Org = scn::org(&w).await;
    let group = scn::group(&w, &o.admin, "admins").await;
    scn::join(&w, &o.admin, &group, "user", &o.bob.id.to_string()).await;
    give_role(&w, &o.admin, "admin", "group", &group).await;
    w.settle(o.tenant).await;
    // Bob administers, through the group.
    w.by(&o.bob, get("/admin/users")).await.expect(200);
    let end = || delete(&format!("/admin/roles/admin/members/{}", o.admin.id));
    for by in [&o.admin, &o.bob] {
        let refused = w.by(by, end()).await;
        assert_eq!((refused.status, refused.code()), (409, "conflict"));
    }
    give_role(&w, &o.admin, "admin", "user", &o.bob.id.to_string()).await;
    w.by(&o.bob, end()).await.expect(200);
    // The group may always go, and now Bob is the last one.
    let group = delete(&format!("/admin/roles/admin/members/{group}"));
    w.by(&o.bob, group).await.expect(200);
    let last = delete(&format!("/admin/roles/admin/members/{}", o.bob.id));
    let refused = w.by(&o.bob, last).await;
    assert_eq!((refused.status, refused.code()), (409, "conflict"));
    assert_eq!(admins(&w, o.tenant).await, [o.bob.id.to_string()]);
    w.finish().await;
}

/// S68-F10, §5.3: members who opened the same `tenant` link do not share their keys; each has them
/// again after opening it once more.
#[tokio::test]
async fn members_on_one_link_have_their_own_keys() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let carol = w.user(o.tenant, &fx::uniq("carol"), MEMBER).await;
    w.settle(o.tenant).await;
    let body = json!({ "role": "editor", "audience": "tenant" });
    let (_, link) = w.link(&o.alice, &o.folder, body).await;
    w.settle(o.tenant).await;
    let open = async |user: &U| {
        let opened = w.open(0, Some(user), &link, None).await.expect(200);
        opened.s("access_token")
    };
    let (bob, carols) = (open(&o.bob).await, open(&carol).await);
    let key = new_id();
    let rename = |id: &str, name: &str, version: i64| {
        let change = patch(&format!("/resources/{id}"), json!({ "name": name }));
        if_match(change, version).idem(&key)
    };
    let (file, leaf) = (
        w.current(&o.alice, &o.file).await,
        w.current(&o.alice, &o.leaf).await,
    );
    let first = w.with_token(0, &bob, rename(&o.file, "by bob", file)).await;
    let first = first.expect(200);
    let other = w.with_token(0, &carols, rename(&o.leaf, "by carol", leaf));
    let other = other.await.expect(200);
    assert_eq!(
        (other.id(), other.s("name")),
        (o.leaf.clone(), "by carol".into())
    );
    // Bob's key is known, also with the token of another opening; another request with it is not.
    let bob = open(&o.bob).await;
    let again = w.with_token(0, &bob, rename(&o.file, "by bob", file)).await;
    let again = again.expect(200);
    assert_eq!(again.version(), first.version());
    let mixed = w.with_token(0, &bob, rename(&o.leaf, "by carol", leaf));
    mixed.await.refused(422, "idempotency_mismatch", "");
    w.finish().await;
}

/// S68-F9, §2.7: one row that cannot be read keeps the reconciler from its slice, not from the
/// others. Takes a minute, which the reconciler gives a slice before it goes on.
#[tokio::test]
async fn a_slice_that_keeps_failing_is_left_out() {
    let Some(mut w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    for n in 0..6 {
        w.file(&o.alice, &o.folder, &format!("f{n}")).await;
    }
    w.settle(o.tenant).await;
    let by_code = format!(
        "SELECT yb_hash_code(tenant_id, resource_id) || ' ' || resource_id FROM proj_resources \
         WHERE tenant_id = '{}' AND type_name = 'drive.file' \
         ORDER BY yb_hash_code(tenant_id, resource_id)",
        o.tenant
    );
    let files = w.texts(DomainId::Authz, &by_code).await;
    let (code, bad) = files[0].split_once(' ').unwrap();
    let (_, wrong) = files.last().unwrap().split_once(' ').unwrap();
    // This time has no number, so the row cannot be read.
    let unreadable =
        format!("UPDATE proj_tuples SET expires_at = 'infinity' WHERE resource_id = '{bad}'");
    assert!(w.exec(DomainId::Authz, &unreadable).await >= 1);
    let lies = format!("UPDATE proj_resources SET inherit = false WHERE resource_id = '{wrong}'");
    assert_eq!(w.exec(DomainId::Authz, &lies).await, 1);
    let began = std::time::Instant::now();
    w.run_projection_reconciler(code.parse().unwrap()).await;
    let right =
        format!("SELECT count(*) FROM proj_resources WHERE resource_id = '{wrong}' AND inherit");
    let repaired = || async { w.count(DomainId::Authz, &right).await == 1 };
    w.until("the rows after the bad one are compared", 240, repaired)
        .await;
    record(&format!(
        "reconciler: behind a failing slice after {:.0} s",
        began.elapsed().as_secs_f64()
    ));
    assert_eq!(*fx::lock(&w.ended), Vec::<String>::new());
    w.finish().await;
}

/// S68-F5: a change of the policy that has happened is answered as one, whatever a decision would
/// say by then; and what is refused has not happened.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_change_that_happened_is_never_refused() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let second = w.user(o.tenant, &fx::uniq("second"), MEMBER).await;
    w.grant_admin(&second).await;
    let policy = async || w.by(&second, get("/admin/policy")).await.expect(200);
    let role = format!("/admin/roles/admin/members/{}", o.admin.id);
    let (mut done, mut refused) = (0, 0);
    let mut last = None;
    for round in 0..12 {
        let before = policy().await;
        let value = if before.s("external_sharing") == "allow" {
            "deny"
        } else {
            "allow"
        };
        let change = patch("/admin/policy", json!({ "external_sharing": value }));
        let change = if_match(change, before.version()).idem(&new_id());
        // The role goes away before, during or after the change.
        let wait = |steps: u64| tokio::time::sleep(Duration::from_millis(steps * 15));
        let changing = async {
            wait(6_u64.saturating_sub(round)).await;
            w.with_token(0, &o.admin.token, change.clone()).await
        };
        let ending = async {
            wait(round.saturating_sub(6)).await;
            w.by(&second, delete(&role)).await.expect(200);
        };
        let (answer, ()) = tokio::join!(changing, ending);
        w.settle(o.tenant).await;
        let after = policy().await;
        let happened = after.version() != before.version();
        assert_eq!(answer.status == 200, happened, "{round}: {}", answer.text());
        if happened {
            assert_eq!(answer.version(), after.version(), "{round}");
            assert_eq!(answer.s("external_sharing"), value, "{round}");
            // Asked again by somebody who may not do it any more: the same answer (§8.1).
            let again = w.with_token(0, &o.admin.token, change.clone()).await;
            assert_eq!(again.expect(200).version(), answer.version());
            done += 1;
            last = Some(change);
        } else {
            refused += 1;
        }
        give_role(&w, &second, "admin", "user", &o.admin.id.to_string()).await;
        w.settle(o.tenant).await;
    }
    record(&format!(
        "policy change against the end of the role: done={done} refused={refused}"
    ));
    assert!(last.is_some(), "no change was fast enough");
    w.finish().await;
}

fn member_path(group: &str, member: &str) -> String {
    format!("/admin/groups/{group}/members/{member}")
}

fn joining(group: &str, kind: &str, member: &str) -> Req {
    put(&member_path(group, member), json!({ "kind": kind })).idem(&new_id())
}

/// Whether `member` is in the group itself.
async fn is_in(w: &World, group: &str, member: &str) -> bool {
    let sql = format!(
        "SELECT count(*) FROM group_members WHERE group_id = '{group}' AND member_id = '{member}'"
    );
    w.count(DomainId::Identity, &sql).await == 1
}

/// N12, §8.6: no guest gets into a group while the tenant forbids external sharing, alone or inside
/// another group. Who is a member stays one, and nobody else is concerned.
#[tokio::test]
async fn no_guest_joins_a_group_while_external_sharing_is_forbidden() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let admin = &o.admin;
    let mut guests = Vec::new();
    for name in ["inside", "late", "disabled", "leaver"] {
        guests.push(w.user(o.tenant, &fx::uniq(name), GUEST).await);
    }
    let ids: Vec<String> = guests.iter().map(|guest| guest.id.to_string()).collect();
    let [inside, late, disabled, leaver] = ids.as_slice() else {
        unreachable!()
    };
    // One who has never signed in.
    let new = json!({ "login": fx::uniq("invited"), "kind": "guest" });
    let invited = w.by(admin, post("/admin/users", new)).await.expect(201);
    let invited = invited.id();
    let mut groups = Vec::new();
    for name in ["low", "middle", "high", "other", "members"] {
        groups.push(scn::group(&w, admin, name).await);
    }
    let [low, middle, high, other, members] = groups.as_slice() else {
        unreachable!()
    };
    scn::join(&w, admin, low, "user", inside).await;
    scn::join(&w, admin, middle, "group", low).await;
    scn::join(&w, admin, members, "user", &o.bob.id.to_string()).await;
    let left = joining(low, "user", leaver);
    w.by(admin, left.clone()).await.expect(204);
    w.by(admin, delete(&member_path(low, leaver)))
        .await
        .expect(200);
    let account = format!("/admin/users/{disabled}");
    let version = w.by(admin, get(&account)).await.expect(200).version();
    let disable = if_match(patch(&account, json!({ "state": "disabled" })), version);
    w.by(admin, disable).await.expect(200);
    scn::share_with_group(&w, &o.alice, &o.folder, members, "viewer").await;

    external_sharing(&w, admin, "deny").await;
    let outsiders = [
        ("a guest", other, "user", late),
        ("a guest, into the group of members", members, "user", late),
        ("a guest beside another one", low, "user", late),
        ("an invited guest", other, "user", &invited),
        ("a disabled guest", other, "user", disabled),
        ("a guest who has left", low, "user", leaver),
        (
            "a guest who is inside through a group",
            middle,
            "user",
            inside,
        ),
        ("a group with a guest", other, "group", low),
        ("a group with a group with a guest", high, "group", middle),
        (
            "such a group, into that of members",
            members,
            "group",
            middle,
        ),
    ];
    for (what, group, kind, member) in outsiders {
        let got = w.by(admin, joining(group, kind, member)).await;
        assert_eq!(got.status, 403, "{what}: {}", got.text());
        got.refused(403, "permission_denied", "external_sharing_disabled");
        assert!(!is_in(&w, group, member).await, "{what}");
    }
    // A group that does not exist is missing, as ever.
    for (kind, member) in [("user", late), ("group", low)] {
        w.by(admin, joining(&new_id(), kind, member))
            .await
            .not_found();
    }
    // A repeated request is answered, and does not happen again.
    w.by(admin, left).await.expect(204);
    assert!(!is_in(&w, low, leaver).await);
    // Who may not administer learns that, and not the policy.
    let auditor = w.user(o.tenant, &fx::uniq("auditor"), MEMBER).await;
    give_role(&w, admin, "auditor", "user", &auditor.id.to_string()).await;
    let tired = long_signed_in(&w, admin).await;
    w.settle(o.tenant).await;
    let ask = || joining(other, "user", late);
    w.by(&auditor, ask())
        .await
        .refused(403, "permission_denied", "");
    w.by(&o.bob, ask())
        .await
        .refused(403, "permission_denied", "");
    w.by(&guests[1], ask()).await.not_found();
    w.by(&tired, ask())
        .await
        .refused(401, "unauthenticated", "step_up_required");
    // What was shared with the members' group has reached no guest.
    for guest in &guests[..2] {
        w.read(guest, &o.folder).await.not_found();
    }

    // Members stay, and members join.
    let (alice, bob) = (o.alice.id.to_string(), o.bob.id.to_string());
    for (group, kind, member) in [
        (low, "user", inside),
        (middle, "group", low),
        (members, "user", &bob),
        (low, "user", &alice),
        (high, "group", members),
        (low, "group", other),
    ] {
        w.by(admin, joining(group, kind, member)).await.expect(204);
        assert!(is_in(&w, group, member).await);
    }
    // Leaving is always possible, and a group without its guest is one of members.
    w.by(admin, delete(&member_path(low, inside)))
        .await
        .expect(200);
    w.by(admin, joining(high, "group", middle))
        .await
        .expect(204);
    let got = w.by(admin, joining(low, "user", inside)).await;
    got.refused(403, "permission_denied", "external_sharing_disabled");

    external_sharing(&w, admin, "allow").await;
    w.by(admin, joining(low, "user", inside)).await.expect(204);
    w.by(admin, joining(other, "user", late)).await.expect(204);
    w.finish().await;
}

/// N12 with a change of the policy at the same moment: what is asked after the change was answered
/// is refused, and an answer says what happened.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_and_a_change_of_the_policy_have_an_order() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let admin = &o.admin;
    let guest = w.user(o.tenant, &fx::uniq("guest"), GUEST).await;
    let guest = guest.id.to_string();
    let inner = scn::group(&w, admin, "inner").await;
    scn::join(&w, admin, &inner, "user", &guest).await;
    let (mut let_in, mut refused) = (0, 0);
    let mut latest = Duration::ZERO;
    for round in 0..6_u64 {
        external_sharing(&w, admin, "allow").await;
        let mut groups = Vec::new();
        for n in 0..6 {
            groups.push(scn::group(&w, admin, &format!("g{round}{n}")).await);
        }
        let policy = w.by(admin, get("/admin/policy")).await.expect(200);
        let deny = patch("/admin/policy", json!({ "external_sharing": "deny" }));
        let deny = if_match(deny, policy.version()).idem(&new_id());
        let denied = async {
            tokio::time::sleep(Duration::from_millis(60)).await;
            w.with_token(0, &admin.token, deny).await.expect(200);
            std::time::Instant::now()
        };
        let join = async |n: usize| {
            tokio::time::sleep(Duration::from_millis(n as u64 * (20 + round * 10))).await;
            let request = match n % 2 {
                0 => joining(&groups[n], "user", &guest),
                _ => joining(&groups[n], "group", &inner),
            };
            let asked = std::time::Instant::now();
            let got = w.with_token(0, &admin.token, request).await;
            (n, asked, got, std::time::Instant::now())
        };
        let joins = futures::future::join_all((0..groups.len()).map(join));
        let (denied, joins) = tokio::join!(denied, joins);
        for (n, asked, got, answered) in joins {
            let member = if n % 2 == 0 { &guest } else { &inner };
            let inside = is_in(&w, &groups[n], member).await;
            if got.status == 204 {
                assert!(inside, "{round}, {n}");
                assert!(asked < denied, "{round}, {n}: let in after the change");
                latest = latest.max(answered.saturating_duration_since(denied));
                let_in += 1;
            } else {
                got.refused(403, "permission_denied", "external_sharing_disabled");
                assert!(!inside, "{round}, {n}");
                refused += 1;
            }
        }
        let last = scn::group(&w, admin, "last").await;
        let late = w.by(admin, joining(&last, "user", &guest)).await;
        late.refused(403, "permission_denied", "external_sharing_disabled");
    }
    record(&format!(
        "guests joining during a change to deny: let_in={let_in} refused={refused} \
         latest_answer_after_it_ms={:.0}",
        fx::ms(latest)
    ));
    w.finish().await;
}

/// N12: "whoever is a member already stays, and repeating the request for them is still a `204`".
/// If they are removed at the same moment, they are gone, whichever of the two comes first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repeated_request_brings_no_removed_guest_back() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let admin = &o.admin;
    let guest = w.user(o.tenant, &fx::uniq("guest"), GUEST).await;
    let guest = guest.id.to_string();
    let mut groups = Vec::new();
    for n in 0..16 {
        let group = scn::group(&w, admin, &format!("g{n}")).await;
        scn::join(&w, admin, &group, "user", &guest).await;
        groups.push(group);
    }
    external_sharing(&w, admin, "deny").await;
    w.settle(o.tenant).await;
    let mut back = Vec::new();
    for (n, group) in groups.iter().enumerate() {
        let repeat = w.with_token(0, &admin.token, joining(group, "user", &guest));
        let remove = async {
            tokio::time::sleep(Duration::from_millis(n as u64 * 10)).await;
            let remove = delete(&member_path(group, &guest)).idem(&new_id());
            w.with_token(0, &admin.token, remove).await.expect(200)
        };
        let (repeat, _) = tokio::join!(repeat, remove);
        assert!([204, 403].contains(&repeat.status), "{}", repeat.text());
        if is_in(&w, group, &guest).await {
            back.push(format!("removed {} ms later: {}", n * 10, repeat.status));
        }
    }
    record(&format!(
        "guest removed beside a repeated request, external sharing forbidden: back {} of {}",
        back.len(),
        groups.len()
    ));
    w.finish().await;
    assert!(back.is_empty(), "{back:#?}");
}

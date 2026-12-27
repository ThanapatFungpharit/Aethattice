//! Contract §5 and §8.4 to §8.6: links, guests and administration; §13.1 numbers 9, 10, 13 and 19.

use crate::fx::{
    self, GUEST, MEMBER, Opts, R, U, World, delete, get, if_match, new_id, patch, post, rfc3339_in,
};
use crate::m1fx::Req;
use crate::scn::{self, Ids, every_request, own};
use cs_common::config::PolicyKey;
use cs_common::vector::DomainId;
use serde_json::{Value, json};
use std::time::Duration;

async fn set_policy(w: &World, admin: &U, change: Value) {
    let now = w.by(admin, get("/admin/policy")).await.expect(200);
    let request = if_match(patch("/admin/policy", change), now.version());
    w.by(admin, request).await.expect(200);
}

/// Numbers 10 and 19.
#[tokio::test]
async fn links_open_only_for_whom_they_are() {
    let opts = Opts::default().with(PolicyKey::LinkPasswordAttemptsPer15Min, 4);
    let Some(w) = World::new(opts).await else {
        return;
    };
    let (o, foreign) = (scn::org(&w).await, scn::org(&w).await);
    let alice = &o.alice;
    let guest = w.user(o.tenant, &fx::uniq("guest"), GUEST).await;
    // The guest may see the file by a share, and still not through the link.
    w.share(alice, &o.file, &guest, "viewer").await;
    let unknown = {
        let tenant = crate::m1fx::b64(o.tenant.into_uuid().as_bytes());
        w.open(0, None, &format!("ls1.{tenant}.{}", "A".repeat(22)), None)
            .await
    };
    unknown.not_found();
    let same = |got: R| assert_eq!(got.not_found().normalized(), unknown.normalized());

    // `tenant`: a member, signed in, of this tenant.
    let for_members = json!({ "role": "viewer", "audience": "tenant" });
    let (_, token) = w.link(alice, &o.file, for_members.clone()).await;
    same(w.open(0, None, &token, None).await);
    same(w.open(0, Some(&guest), &token, None).await);
    same(w.open(0, Some(&foreign.alice), &token, None).await);
    let opened = w.open(0, Some(&o.bob), &token, None).await.expect(200);
    let link_token = opened.s("access_token");
    // Not with the token of a link, either.
    let body = json!({ "token": token });
    same(
        w.with_token(0, &link_token, post("/link-shares/open", body))
            .await,
    );
    // The grant comes from the link, not from the member and not to the member (§5.2).
    w.read(&o.bob, &o.file).await.not_found();
    let through = w.with_token(0, &link_token, get(&format!("/resources/{}", o.file)));
    let through = through.await.expect(200);
    let mut can: Vec<&str> = {
        let listed = through.body["capabilities"].as_array().unwrap();
        listed.iter().filter_map(Value::as_str).collect()
    };
    can.sort();
    assert_eq!(can, ["view"]);
    // Who else has access, and what they were told, is not for the holder of a link (rev 33).
    let shares = get(&format!("/resources/{}/shares", o.file));
    let shares = w.with_token(0, &link_token, shares).await;
    shares.refused(403, "permission_denied", "");

    // `anyone`: needs step-up to make, and nothing to open.
    let for_all = json!({ "role": "editor", "audience": "anyone" });
    w.forget_strong_auth(alice).await;
    let make = post(
        &format!("/resources/{}/link-shares", o.sub),
        for_all.clone(),
    );
    let refused = w.by(alice, make).await;
    refused.refused(401, "unauthenticated", "step_up_required");
    let alice = &w.session(o.tenant, alice.id).await;
    let (link, token) = w.link(alice, &o.sub, for_all).await;
    let opened = w.open(0, None, &token, None).await.expect(200);
    let visitor = opened.s("access_token");
    let path = format!("/resources/{}", o.leaf);
    let leaf = w.with_token(0, &visitor, get(&path)).await.expect(200);
    let rename = if_match(
        patch(&path, json!({ "name": "by a visitor" })),
        leaf.version(),
    );
    w.with_token(0, &visitor, rename).await.expect(200);
    let shares = get(&format!("/resources/{}/shares", o.sub));
    let shares = w.with_token(0, &visitor, shares).await;
    shares.refused(403, "permission_denied", "");
    let check = json!({ "checks": [{ "resource_id": o.sub, "permission": "view_shares" }] });
    let check = w.with_token(0, &visitor, post("/authz/check", check)).await;
    assert_eq!(check.expect(200).body["results"][0]["allowed"], false);
    // What a link never gives, whatever its role (§5.2, §5.3).
    let file = json!({ "parent_id": o.sub, "type": "drive.file", "name": "n" });
    let bulk = json!({ "items": [o.leaf], "parent_id": o.sub });
    let more = json!({ "role": "viewer", "audience": "tenant" });
    for request in [
        post("/resources", file),
        post("/bulk/move", bulk),
        post(&format!("{path}/link-shares"), more),
        post("/spaces", json!({ "name": "n" })),
    ] {
        let got = w.with_token(0, &visitor, request.idem(&new_id())).await;
        assert_eq!(
            (got.status, got.code()),
            (403, "permission_denied"),
            "{}",
            got.text()
        );
    }
    w.unlink(alice, &o.sub, &link).await.expect(200);
    same(w.open(0, None, &token, None).await);

    // Passwords. Right ones do not count; wrong ones do, for the link and for the source.
    let password = format!("correct horse {}", new_id());
    let secret = json!({ "role": "viewer", "audience": "tenant", "password": password });
    let (_, locked) = w.link(alice, &o.sub, secret.clone()).await;
    let from = |ip: &str, token: &str, password: Option<&str>| {
        let mut body = json!({ "token": token });
        if let Some(password) = password {
            body["password"] = password.into();
        }
        let request = post("/link-shares/open", body).from(ip);
        w.with_token(0, &o.bob.token, request)
    };
    for _ in 0..6 {
        from("203.0.113.1", &locked, Some(&password))
            .await
            .expect(200);
    }
    let none = from("203.0.113.1", &locked, None).await;
    none.refused(401, "unauthenticated", "link_password_required");
    // Four wrong ones, each from another source: then the link is closed for every source.
    for n in 0..4 {
        let source = format!("203.0.113.{}", 10 + n);
        let wrong = from(&source, &locked, Some("not the password")).await;
        wrong.refused(401, "unauthenticated", "link_password_required");
    }
    for source in ["203.0.113.1", "203.0.113.99"] {
        let limited = from(source, &locked, Some(&password)).await;
        assert_eq!((limited.status, limited.code()), (429, "rate_limited"));
    }
    // Four wrong ones from one source on several links: then the source is refused everywhere, and
    // others are not.
    let mut links = Vec::new();
    for _ in 0..5 {
        links.push(w.link(alice, &o.sub, secret.clone()).await.1);
    }
    for link in &links[..4] {
        let wrong = from("203.0.113.50", link, Some("not the password")).await;
        assert_eq!(wrong.status, 401, "{}", wrong.text());
    }
    let limited = from("203.0.113.50", &links[4], Some(&password)).await;
    assert_eq!(limited.status, 429, "{}", limited.text());
    from("203.0.113.51", &links[4], Some(&password))
        .await
        .expect(200);
    // It does not matter for links without a password.
    let (_, open) = w.link(alice, &o.sub, for_members).await;
    from("203.0.113.50", &open, None).await.expect(200);
    w.finish().await;
}

/// Tokens of links cannot be guessed at speed (§8.10): a separate deployment, for its own limit.
#[tokio::test]
async fn opening_links_is_limited_for_each_source() {
    let opts = Opts::default().with(PolicyKey::RateLimitLinkOpenPerSourcePerMin, 5);
    let Some(w) = World::new(opts).await else {
        return;
    };
    let guess = |ip: &str| {
        let token = format!("ls1.{}.{}", "A".repeat(22), "B".repeat(22));
        let request = post("/link-shares/open", json!({ "token": token })).from(ip);
        w.nodes[0].call(request)
    };
    let mut answers = Vec::new();
    for _ in 0..12 {
        answers.push(guess("203.0.113.1").await.status);
    }
    assert!(
        answers[..5].iter().all(|status| *status == 404),
        "{answers:?}"
    );
    assert!(answers.contains(&429), "{answers:?}");
    guess("203.0.113.2").await.not_found();
    w.finish().await;
}

/// Number 13, and what a tenant's policy and step-up say about guests (§5.1, §5.3).
#[tokio::test]
async fn guests_and_policies() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let guest = w.user(o.tenant, &fx::uniq("guest"), GUEST).await;
    w.settle(o.tenant).await;
    let users = async || {
        let found = w.by(&guest, get("/directory/users")).await.expect(200);
        found.items().iter().map(own).collect::<Vec<_>>()
    };
    let known = users().await;
    assert!(!known.contains(&o.alice.id.to_string()), "{known:?}");
    assert!(!known.contains(&o.bob.id.to_string()), "{known:?}");

    // Sharing with a guest: allowed by the tenant, and after a fresh authentication.
    let share = || {
        let body = json!({ "subject": guest.subject(), "role": "manager" });
        post(&format!("/resources/{}/shares", o.folder), body)
    };
    set_policy(&w, &o.admin, json!({ "external_sharing": "deny" })).await;
    let refused = w.by(&o.alice, share()).await;
    refused.refused(403, "permission_denied", "external_sharing_disabled");
    set_policy(&w, &o.admin, json!({ "external_sharing": "allow" })).await;
    w.forget_strong_auth(&o.alice).await;
    let refused = w.by(&o.alice, share()).await;
    refused.refused(401, "unauthenticated", "step_up_required");
    let alice = w.session(o.tenant, o.alice.id).await;
    w.by(&alice, share()).await.expect(201);
    w.settle(o.tenant).await;

    // As a manager of the folder, the guest can do what a manager can, except make links.
    w.read(&guest, &o.leaf).await.expect(200);
    let link = json!({ "role": "viewer", "audience": "tenant" });
    let refused = w.by(
        &guest,
        post(&format!("/resources/{}/link-shares", o.folder), link),
    );
    refused.await.refused(403, "permission_denied", "");
    let refused = w.by(&guest, post("/spaces", json!({ "name": "n" }))).await;
    refused.refused(403, "permission_denied", "");
    let known = users().await;
    assert!(!known.contains(&o.bob.id.to_string()), "{known:?}");
    let groups = w.by(&guest, get("/directory/groups")).await.expect(200);
    assert_eq!(groups.items().len(), 0);
    let spaces = w.by(&guest, get("/spaces")).await.expect(200).items();
    assert!(!spaces.iter().any(|space| space["kind"] == "personal"));
    // Administration does not exist for a guest, and is not for a member (§8.6).
    let ids = Ids::of(&w, &o).await;
    for (who, status, code) in [
        (&guest, 404, "not_found"),
        (&o.bob, 403, "permission_denied"),
    ] {
        for ask in every_request(&ids, &o.folder, &o.bob.id.to_string(), &ids.group) {
            if ask.operation.contains(" /admin/") {
                let got = w.by(who, ask.request).await;
                assert_eq!(
                    (got.status, got.code()),
                    (status, code),
                    "{}",
                    ask.operation
                );
            }
        }
    }

    // Links, by policy.
    set_policy(&w, &o.admin, json!({ "link_sharing": "deny" })).await;
    let link = json!({ "role": "viewer", "audience": "tenant" });
    let refused = w.by(
        &alice,
        post(&format!("/resources/{}/link-shares", o.folder), link),
    );
    refused
        .await
        .refused(403, "permission_denied", "link_sharing_disabled");
    // An expiry has to be in the future.
    let past = json!({
        "subject": o.bob.subject(), "role": "viewer", "expires_at": "2020-01-01T00:00:00Z",
    });
    let refused = w.by(
        &alice,
        post(&format!("/resources/{}/shares", o.folder), past),
    );
    assert_eq!(refused.await.status, 400);
    // The Owner role needs `own`, which a manager does not have (§5.3).
    let owner = json!({ "subject": o.bob.subject(), "role": "owner" });
    let refused = w.by(
        &guest,
        post(&format!("/resources/{}/shares", o.folder), owner),
    );
    refused.await.refused(403, "permission_denied", "");
    w.finish().await;
}

/// Number 9: every write of the administration needs a fresh authentication; reads do not.
#[tokio::test]
async fn administration_needs_a_fresh_authentication() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let ids = Ids::of(&w, &o).await;
    let auditor = w.user(o.tenant, &fx::uniq("auditor"), MEMBER).await;
    let role = format!("/admin/roles/auditor/members/{}", auditor.id);
    w.by(&o.admin, fx::put(&role, json!({ "kind": "user" })))
        .await
        .expect(204);
    w.settle(o.tenant).await;
    let bob = o.bob.id.to_string();
    let asks = || {
        let all = every_request(&ids, &o.folder, &bob, &ids.group).into_iter();
        all.filter(|ask| ask.operation.contains(" /admin/"))
    };
    let writes = |request: &Req| request.method() != "GET";
    // An auditor reads and never writes.
    for ask in asks() {
        let write = writes(&ask.request);
        let got = w.by(&auditor, ask.request).await;
        assert_eq!(
            got.status,
            if write { 403 } else { 200 },
            "{}",
            ask.operation
        );
    }
    w.forget_strong_auth(&o.admin).await;
    for ask in asks() {
        let write = writes(&ask.request);
        let got = w.by(&o.admin, ask.request).await;
        if write {
            got.refused(401, "unauthenticated", "step_up_required");
        } else {
            assert_eq!(got.status, 200, "{}: {}", ask.operation, got.text());
        }
    }
    // Nothing has changed: `alice` is still in the group and has no role.
    let members = w.by(
        &o.admin,
        get(&format!("/admin/groups/{}/members", ids.group)),
    );
    let members = members.await.expect(200).items();
    assert_eq!(members, [o.alice.subject()]);
    let roles = w
        .by(&o.admin, get("/admin/roles"))
        .await
        .expect(200)
        .items();
    assert_eq!(roles.len(), 2, "{roles:?}");

    // The last administrator cannot be removed.
    let admin = w.session(o.tenant, o.admin.id).await;
    let last = delete(&format!("/admin/roles/admin/members/{}", admin.id));
    let refused = w.by(&admin, last).await;
    assert_eq!((refused.status, refused.code()), (409, "conflict"));
    w.finish().await;
}

/// The same role twice: access lasts as long as one of the shares does (§5.3).
#[tokio::test]
async fn access_lasts_as_long_as_one_share_does() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, bob) = (&o.alice, &o.bob);
    let forever = w.share(alice, &o.sub, bob, "viewer").await;
    let body = json!({
        "subject": bob.subject(), "role": "viewer",
        "expires_at": rfc3339_in(Duration::from_secs(5)),
    });
    let path = format!("/resources/{}/shares", o.sub);
    let short = w.by(alice, post(&path, body)).await.expect(201).id();
    w.read_after(0, bob, alice, &o.leaf).await.expect(200);
    let ended = || async {
        let shares = w.by(alice, get(&path)).await.expect(200).items();
        !shares
            .iter()
            .any(|one| fx::id(one) == short && one["state"] == "active")
    };
    w.until("the short share ends", 30, ended).await;
    w.settle(o.tenant).await;
    w.read(bob, &o.leaf).await.expect(200);
    // A share on the way down gives access from there on only.
    w.read(bob, &o.folder).await.not_found();
    w.unshare(alice, &o.sub, &forever).await.expect(200);
    w.read_after(0, bob, alice, &o.leaf).await.not_found();
    w.finish().await;
}

/// §8.1 and §5.3 (rev 33): a repeated share gets its first answer, whatever has become of the fresh
/// authentication or of the subject since. Whoever may not share learns nothing about a subject, and
/// the tenant's own resource cannot be shared (§8.7).
#[tokio::test]
async fn a_repeated_share_gets_the_first_answer() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let guest = w.user(o.tenant, &fx::uniq("guest"), GUEST).await;
    w.settle(o.tenant).await;
    let to = |id: &str, subject: Value, role: &str| {
        let body = json!({ "subject": subject, "role": role });
        post(&format!("/resources/{id}/shares"), body)
    };
    let alice = w.session(o.tenant, o.alice.id).await;
    let key = new_id();
    let share = || to(&o.folder, guest.subject(), "viewer").idem(&key);
    let first = w.by(&alice, share()).await.expect(201).id();
    w.forget_strong_auth(&alice).await;
    assert_eq!(w.by(&alice, share()).await.expect(201).id(), first);
    // Another request with the key is no repeat, and a new share is asked for authentication.
    let other = to(&o.folder, guest.subject(), "editor");
    let got = w.by(&alice, other.clone().idem(&key)).await;
    got.refused(422, "idempotency_mismatch", "");
    let got = w.by(&alice, other).await;
    got.refused(401, "unauthenticated", "step_up_required");
    let gone = w.admin.disable_user(o.tenant, guest.id, None).await;
    gone.unwrap();
    assert_eq!(w.by(&alice, share()).await.expect(201).id(), first);
    let listed = get(&format!("/resources/{}/shares?page_size=100", o.folder));
    let listed = w.by(&alice, listed).await.expect(200).items();
    assert_eq!(listed.iter().filter(|one| own(one) == first).count(), 1);

    // Bob may see the folder and not share it: a guest, a member and nobody are all the same.
    w.share(&alice, &o.folder, &o.bob, "viewer").await;
    w.settle(o.tenant).await;
    let nobody = json!({ "kind": "user", "id": new_id() });
    for subject in [guest.subject(), o.admin.subject(), nobody] {
        let got = w.by(&o.bob, to(&o.folder, subject, "viewer")).await;
        got.refused(403, "permission_denied", "");
    }
    let tenant = format!(
        "SELECT resource_id::text FROM resources WHERE tenant_id = '{}' \
         AND type_name = 'core.tenant'",
        o.tenant
    );
    let tenant = w.texts(DomainId::Resources, &tenant).await.remove(0);
    for who in [&o.admin, &o.bob] {
        let got = w.by(who, to(&tenant, o.alice.subject(), "viewer")).await;
        got.not_found();
        let got = w.by(who, get(&format!("/resources/{tenant}/shares"))).await;
        got.not_found();
    }
    w.finish().await;
}

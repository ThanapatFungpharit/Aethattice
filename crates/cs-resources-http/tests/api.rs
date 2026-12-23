//! The HTTP API of resources, sharing and administration on real databases.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use cs_common::id::{ResourceId, new_v7};
use cs_identity::admin::UserKind;
use serde_json::{Value, json};
use support::{Api, User, context, names, path};

/// What `user` gets for `GET /resources/{id}` after `answer`: the first code of a problem, or `ok`.
async fn sees(api: &Api, token: &str, resource: &Value, after: &str) -> String {
    let call = api.call("GET", path(resource)).with_token(token);
    let answer = call.after(after).send().await;
    match answer.status.as_u16() {
        200 => "ok".to_owned(),
        _ => answer.problem().to_owned(),
    }
}

fn can(resource: &Value, permission: &str) -> bool {
    let capabilities = resource["capabilities"].as_array().expect("capabilities");
    capabilities.iter().any(|one| one == permission)
}

#[tokio::test]
async fn resources_are_created_changed_listed_and_trashed() {
    let Some(api) = Api::new().await else { return };
    let owner = api.user("owner", UserKind::Member).await;
    let space = api.space(&owner, "Projects").await;
    assert_eq!(space["kind"], "shared");
    assert!(can(&space, "own") && !can(&space, "move"), "{space}");

    // The new space and the personal one, and nothing of anybody else.
    let listed = api.call("GET", "/spaces").by(&owner).after(context(&space));
    let listed = listed.send().await.ok(200);
    let mut found = names(&listed);
    found.sort_unstable();
    assert_eq!(found, ["Personal", "Projects"]);

    let folder = api.folder(&owner, &space, "Drafts").await;
    let inner = api.folder(&owner, &folder, "Notes").await;
    let read = api
        .call("GET", path(&folder))
        .by(&owner)
        .after(context(&inner));
    let read = read.send().await.ok(200);
    assert_eq!(read["name"], "Drafts");
    assert!(can(&read, "move") && can(&read, "trash"), "{read}");

    // A rename needs the version it is based on.
    let rename = || api.call("PATCH", path(&folder)).by(&owner);
    let unnamed = rename().body(json!({ "name": "Plans" })).send().await;
    assert_eq!(unnamed.problem(), "if_match_required");
    let renamed = rename().version(&read).body(json!({ "name": "Plans" }));
    let renamed = renamed.send().await.ok(200);
    assert_eq!(renamed["name"], "Plans");
    let old = rename()
        .version(&read)
        .body(json!({ "name": "Other" }))
        .send()
        .await;
    assert_eq!(
        (old.status.as_u16(), old.problem()),
        (412, "precondition_failed")
    );

    let children = format!("{}/children", path(&space));
    let children = |query: &str| api.call("GET", format!("{children}{query}")).by(&owner);
    let second = api.folder(&owner, &space, "Archive").await;
    let page = children("?page_size=1")
        .after(context(&second))
        .send()
        .await
        .ok(200);
    assert_eq!(names(&page), ["Archive"]);
    let cursor = page["next_cursor"].as_str().unwrap();
    let rest = children(&format!("?page_size=1&cursor={cursor}"))
        .send()
        .await
        .ok(200);
    assert_eq!(names(&rest), ["Plans"]);
    assert_eq!(rest["next_cursor"], Value::Null);
    let wrong = children("?order=name&direction=desc&cursor=abc")
        .send()
        .await;
    assert_eq!(wrong.problem(), "cursor_invalid");
    assert_eq!(children("?page_size=0").send().await.status.as_u16(), 400);

    let moved = api
        .call("POST", format!("{}/move", path(&inner)))
        .by(&owner);
    let moved = moved
        .version(&inner)
        .body(json!({ "parent_id": second["id"] }));
    let moved = moved.send().await.ok(200);
    assert_eq!(moved["parent_id"], second["id"]);
    let cycle = api
        .call("POST", format!("{}/move", path(&second)))
        .by(&owner);
    let cycle = cycle
        .version(&second)
        .body(json!({ "parent_id": inner["id"] }));
    assert_eq!(
        cycle.after(context(&moved)).send().await.problem(),
        "move_cycle"
    );

    let trashed = api
        .call("POST", format!("{}/trash", path(&moved)))
        .by(&owner);
    let trashed = trashed.version(&moved).send().await.ok(200);
    assert_eq!(trashed["state"], "trashed");
    let seen = sees(&api, &owner.token, &inner, context(&trashed)).await;
    assert_eq!(seen, "resource_trashed");
    let trash = api
        .call("GET", "/trash")
        .by(&owner)
        .after(context(&trashed));
    assert_eq!(names(&trash.send().await.ok(200)), ["Notes"]);
    let restored = api
        .call("POST", format!("{}/restore", path(&inner)))
        .by(&owner);
    let restored = restored.version(&trashed).send().await.ok(200);
    assert_eq!(restored["state"], "active");
    assert_eq!(
        sees(&api, &owner.token, &inner, context(&restored)).await,
        "ok"
    );
    api.cleanup().await;
}

#[tokio::test]
async fn nobody_else_learns_that_a_resource_exists() {
    let Some(api) = Api::new().await else { return };
    let owner = api.user("owner", UserKind::Member).await;
    let other = api.user("other", UserKind::Member).await;
    let space = api.space(&owner, "Secret").await;
    let folder = api.folder(&owner, &space, "Plans").await;
    let after = context(&folder);
    let missing = json!({ "id": ResourceId::generate().unwrap() });
    for resource in [&folder, &missing, &json!({ "id": "not-an-id" })] {
        assert_eq!(
            sees(&api, &other.token, resource, "").await.as_str(),
            "consistency_context_invalid"
        );
        let read = api.call("GET", path(resource)).by(&other).send().await;
        assert_eq!((read.status.as_u16(), read.problem()), (404, "not_found"));
        let shares = api
            .call("GET", format!("{}/shares", path(resource)))
            .by(&other);
        assert_eq!(shares.send().await.problem(), "not_found");
        let trash = api
            .call("POST", format!("{}/trash", path(resource)))
            .by(&other);
        let trash = trash.version(&json!({ "version": 1 })).send().await;
        assert_eq!(trash.problem(), "not_found");
    }
    // A context belongs to whom it was issued.
    let stolen = sees(&api, &other.token, &folder, after).await;
    assert_eq!(stolen, "not_found");
    let anonymous = api.call("GET", path(&folder)).send().await;
    assert_eq!(anonymous.status.as_u16(), 401);

    let checks = json!({ "checks": [
        { "resource_id": folder["id"], "permission": "view" },
        { "resource_id": folder["id"], "permission": "admin_read" },
        { "resource_id": missing["id"], "permission": "view" },
    ] });
    let check = |user: &User| {
        api.call("POST", "/authz/check")
            .by(user)
            .body(checks.clone())
    };
    let allowed = |answer: Value| -> Vec<bool> {
        let results = answer["results"].as_array().unwrap().iter();
        results
            .map(|one| one["allowed"].as_bool().unwrap())
            .collect()
    };
    let own = check(&owner).after(after).send().await.ok(200);
    assert_eq!(allowed(own), [true, false, false]);
    assert_eq!(
        allowed(check(&other).send().await.ok(200)),
        [false, false, false]
    );
    api.cleanup().await;
}

#[tokio::test]
async fn a_share_works_until_it_is_revoked() {
    let Some(api) = Api::new().await else { return };
    let owner = api.user("owner", UserKind::Member).await;
    let friend = api.user("friend", UserKind::Member).await;
    let space = api.space(&owner, "Team").await;
    let folder = api.folder(&owner, &space, "Plans").await;
    let shares = format!("{}/shares", path(&folder));
    let share = api.share(&owner, &folder, &friend, "editor").await;
    assert_eq!(share["role"], "editor");

    // The friend's own client has no context of the share, and gets it from its first read.
    let mut seen = String::new();
    for _ in 0..200 {
        let read = api.call("GET", path(&folder)).by(&friend).send().await;
        if read.status.is_success() {
            assert!(
                can(&read.body, "edit") && !can(&read.body, "share"),
                "{}",
                read.body
            );
            seen = "ok".into();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(seen, "ok");
    let refused = api
        .call("GET", shares.clone())
        .by(&friend)
        .send()
        .await
        .ok(200);
    assert_eq!(refused["items"][0]["id"], share["id"]);
    let give = json!({ "subject": { "kind": "user", "id": owner.id }, "role": "viewer" });
    let give = api
        .call("POST", shares.clone())
        .by(&friend)
        .body(give)
        .send()
        .await;
    assert_eq!(give.problem(), "permission_denied");

    let one = format!("{shares}/{}", share["id"].as_str().unwrap());
    let less = api
        .call("PATCH", one.clone())
        .by(&owner)
        .body(json!({ "role": "viewer" }));
    let less = less.send().await.ok(200);
    assert_eq!(less["role"], "viewer");
    let rename = api
        .call("PATCH", path(&folder))
        .by(&friend)
        .version(&folder);
    let rename = rename.body(json!({ "name": "Mine" })).send().await;
    assert_eq!(rename.problem(), "permission_denied");

    // The same request twice, with one key, is one request.
    let revoke = || api.call("DELETE", one.clone()).by(&owner).key("revoke-1");
    let first = revoke().send().await;
    assert!(first.context.is_some());
    first.ok(200);
    revoke().send().await.ok(200);
    let again = api
        .call("DELETE", one.clone())
        .by(&owner)
        .key("revoke-2")
        .send()
        .await;
    assert_eq!(again.problem(), "not_found");
    let write = api
        .call("PATCH", path(&folder))
        .by(&friend)
        .version(&folder);
    let write = write.body(json!({ "name": "Mine" })).send().await;
    assert_eq!(write.problem(), "not_found");
    api.cleanup().await;
}

#[tokio::test]
async fn a_repeated_creation_makes_one_resource() {
    let Some(api) = Api::new().await else { return };
    let owner = api.user("owner", UserKind::Member).await;
    let space = api.space(&owner, "Team").await;
    let body = json!({ "parent_id": space["id"], "type": "drive.folder", "name": "Once" });
    let create = |body: &Value| api.call("POST", "/resources").by(&owner).body(body.clone());
    assert_eq!(
        create(&body).send().await.problem(),
        "idempotency_key_required"
    );
    let first = create(&body).key("one").send().await.ok(201);
    let second = create(&body).key("one").send().await.ok(201);
    assert_eq!(first["id"], second["id"]);
    let other = json!({ "parent_id": space["id"], "type": "drive.folder", "name": "Twice" });
    let other = create(&other).key("one").send().await;
    assert_eq!(other.problem(), "idempotency_mismatch");
    api.cleanup().await;
}

#[tokio::test]
async fn a_bulk_move_reports_each_item() {
    let Some(api) = Api::new().await else { return };
    let owner = api.user("owner", UserKind::Member).await;
    let other = api.user("other", UserKind::Member).await;
    let space = api.space(&owner, "Team").await;
    let from = api.folder(&owner, &space, "From").await;
    let to = api.folder(&owner, &space, "To").await;
    let item = api.folder(&owner, &from, "Item").await;
    let gone = ResourceId::generate().unwrap();
    let body = json!({ "items": [item["id"], gone], "parent_id": to["id"] });
    let start = api
        .call("POST", "/bulk/move")
        .by(&owner)
        .key("bulk")
        .body(body);
    let started = start.after(context(&item)).send().await.ok(202);
    let operation = started["operation_id"].as_str().unwrap();
    let id = operation.parse().unwrap();
    api.executor.drive(api.tenant, id).await.unwrap();
    let operation = format!("/operations/{operation}");
    let done = api
        .call("GET", operation.clone())
        .by(&owner)
        .send()
        .await
        .ok(200);
    assert_eq!(done["state"], "completed");
    assert_eq!(done["progress"], json!({ "done": 2, "total": 2 }));
    let items = done["result"]["items"].as_array().unwrap();
    assert_eq!(
        items[0],
        json!({ "resource_id": item["id"], "problem": null })
    );
    assert_eq!(items[1]["problem"]["code"], "not_found");
    let foreign = api.call("GET", operation).by(&other).send().await;
    assert_eq!(foreign.problem(), "not_found");
    api.cleanup().await;
}

#[tokio::test]
async fn a_revocation_during_a_bulk_move_counts_for_the_items_left() {
    let Some(api) = Api::new().await else { return };
    let owner = api.user("owner", UserKind::Member).await;
    let mover = api.user("mover", UserKind::Member).await;
    let space = api.space(&owner, "Team").await;
    let to = api.folder(&owner, &space, "To").await;
    let kept = api.folder(&owner, &space, "Kept").await;
    let taken = api.folder(&owner, &space, "Taken").await;
    api.share(&owner, &to, &mover, "manager").await;
    api.share(&owner, &kept, &mover, "manager").await;
    let share = api.share(&owner, &taken, &mover, "manager").await;
    let body = json!({ "items": [taken["id"], kept["id"]], "parent_id": to["id"] });
    let start = api.call("POST", "/bulk/move").by(&mover).key("bulk");
    let start = start.after(context(&share)).body(body);
    let started = start.send().await.ok(202);
    let revoke = format!("{}/shares/{}", path(&taken), share["id"].as_str().unwrap());
    api.call("DELETE", revoke).by(&owner).send().await.ok(200);
    let operation = started["operation_id"].as_str().unwrap();
    let id = operation.parse().unwrap();
    api.executor.drive(api.tenant, id).await.unwrap();
    let read = api.call("GET", format!("/operations/{operation}"));
    let done = read.by(&mover).send().await.ok(200);
    assert_eq!(done["state"], "completed", "{done}");
    let items = done["result"]["items"].as_array().unwrap();
    assert_eq!(items[0]["problem"]["code"], "not_found");
    assert_eq!(items[1]["problem"], Value::Null);
    api.cleanup().await;
}

/// A link share of `resource` and the token that opens it.
async fn link(api: &Api, by: &User, resource: &Value, body: Value) -> (Value, String) {
    let made = api.call("POST", format!("{}/link-shares", path(resource)));
    let made = made.by(by).body(body).send().await.ok(201);
    let token = made["token"].as_str().unwrap().to_owned();
    let url = made["url"].as_str().unwrap();
    assert_eq!(url, format!("https://cloud.example/s/{token}"));
    (made, token)
}

#[tokio::test]
async fn whoever_has_a_link_gets_its_role_until_it_is_revoked() {
    let Some(api) = Api::new().await else { return };
    let owner = api.user("owner", UserKind::Member).await;
    let space = api.space(&owner, "Team").await;
    let folder = api.folder(&owner, &space, "Plans").await;
    let anyone = json!({ "role": "editor", "audience": "anyone" });
    let (made, token) = link(&api, &owner, &folder, anyone).await;
    let open = |token: &str| {
        let body = json!({ "token": token });
        api.call("POST", "/link-shares/open").body(body)
    };
    let opened = open(&token).send().await.ok(200);
    assert_eq!(opened["resource"]["id"], folder["id"]);
    assert!(can(&opened["resource"], "edit"), "{opened}");
    let visitor = opened["access_token"].as_str().unwrap();

    // It reaches what is below the link and nothing else.
    assert_eq!(sees_now(&api, visitor, &folder).await, "ok");
    assert_eq!(sees_now(&api, visitor, &space).await, "not_found");
    let rename = api
        .call("PATCH", path(&folder))
        .with_token(visitor)
        .version(&opened["resource"]);
    let renamed = rename.body(json!({ "name": "Ours" })).send().await.ok(200);
    assert_eq!(renamed["name"], "Ours");
    let sharing = api.call("POST", format!("{}/link-shares", path(&folder)));
    let body = json!({ "role": "viewer", "audience": "anyone" });
    let refused = sharing.with_token(visitor).body(body).send().await;
    assert_eq!(refused.problem(), "permission_denied");
    let create = json!({ "parent_id": folder["id"], "type": "drive.folder", "name": "New" });
    let create = api
        .call("POST", "/resources")
        .with_token(visitor)
        .key("new")
        .body(create);
    assert_eq!(create.send().await.problem(), "permission_denied");
    for closed in ["/directory/users", "/admin/users"] {
        let closed = api.call("GET", closed).with_token(visitor).send().await;
        assert_eq!(closed.problem(), "permission_denied");
    }

    let id = made["link_share"]["id"].as_str().unwrap();
    let revoke = format!("{}/link-shares/{id}", path(&folder));
    api.call("DELETE", revoke).by(&owner).send().await.ok(200);
    let write = api
        .call("PATCH", path(&folder))
        .with_token(visitor)
        .version(&renamed);
    let write = write.body(json!({ "name": "Late" })).send().await;
    assert_eq!(write.problem(), "not_found");
    // Revoked, altered and unknown look the same.
    let altered = format!("{}A", &token[..token.len() - 1]);
    for token in [token.as_str(), &altered, "ls1.x.y", ""] {
        let answer = open(token).send().await;
        assert_eq!(
            (answer.status.as_u16(), answer.problem()),
            (404, "not_found")
        );
    }
    api.cleanup().await;
}

#[tokio::test]
async fn a_write_through_a_link_that_is_revoked_meanwhile_is_refused() {
    let Some(api) = Api::new().await else { return };
    let owner = api.user("owner", UserKind::Member).await;
    let space = api.space(&owner, "Team").await;
    let folder = api.folder(&owner, &space, "Plans").await;
    let anyone = json!({ "role": "editor", "audience": "anyone" });
    let (made, token) = link(&api, &owner, &folder, anyone).await;
    let open = api.call("POST", "/link-shares/open");
    let opened = open.body(json!({ "token": token })).send().await.ok(200);
    let visitor = opened["access_token"].as_str().unwrap();
    assert_eq!(sees_now(&api, visitor, &folder).await, "ok");

    // The write is decided on a projection that does not know the revocation yet.
    let held = api.hold_projection().await;
    let id = made["link_share"]["id"].as_str().unwrap();
    let revoke = format!("{}/link-shares/{id}", path(&folder));
    let revoked = api.call("DELETE", revoke).by(&owner).send().await.ok(200);
    // Whoever depends on the revocation is told to wait for it, not given the older answer.
    let early = api.call("GET", path(&folder)).by(&owner);
    let early = early.after(context(&revoked)).send().await;
    assert_eq!(early.problem(), "projection_behind");
    let told = early.ok(503);
    assert_eq!(context(&told), context(&revoked));
    let write = api
        .call("PATCH", path(&folder))
        .with_token(visitor)
        .version(&opened["resource"])
        .body(json!({ "name": "Late" }));
    let release = async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        drop(held);
    };
    let (write, ()) = tokio::join!(write.send(), release);
    assert_eq!(write.problem(), "not_found");
    let kept = api.call("GET", path(&folder)).by(&owner).send().await;
    assert_eq!(kept.ok(200)["name"], "Plans");
    api.cleanup().await;
}

async fn sees_now(api: &Api, token: &str, resource: &Value) -> String {
    let answer = api
        .call("GET", path(resource))
        .with_token(token)
        .send()
        .await;
    match answer.status.as_u16() {
        200 => "ok".to_owned(),
        _ => answer.problem().to_owned(),
    }
}

#[tokio::test]
async fn links_ask_for_what_they_were_made_with() {
    let Some(api) = Api::new().await else { return };
    let owner = api.user("owner", UserKind::Member).await;
    let member = api.user("member", UserKind::Member).await;
    let guest = api.user("guest", UserKind::Guest).await;
    let space = api.space(&owner, "Team").await;
    let folder = api.folder(&owner, &space, "Plans").await;
    let open = |token: &str, password: Option<&str>| {
        let mut body = json!({ "token": token });
        if let Some(password) = password {
            body["password"] = password.into();
        }
        api.call("POST", "/link-shares/open").body(body)
    };

    // The same key gives the same link and the same token; the password is part of the request.
    let locked = |password: &str| {
        let body = json!({ "role": "viewer", "audience": "anyone", "password": password });
        let made = api.call("POST", format!("{}/link-shares", path(&folder)));
        made.by(&owner).key("locked").body(body)
    };
    let made = locked("open sesame").send().await.ok(201);
    assert_eq!(made["link_share"]["has_password"], true);
    assert_eq!(
        locked("open sesame").send().await.ok(201)["token"],
        made["token"]
    );
    assert_eq!(
        locked("something else").send().await.problem(),
        "idempotency_mismatch"
    );
    let token = made["token"].as_str().unwrap();
    for wrong in [None, Some("close sesame"), Some("")] {
        let answer = open(token, wrong).send().await;
        assert_eq!(answer.status.as_u16(), 401);
        assert_eq!(answer.problem(), "link_password_required");
    }
    // Right passwords do not use up attempts.
    for _ in 0..12 {
        open(token, Some("open sesame")).send().await.ok(200);
    }
    for _ in 0..9 {
        open(token, Some("guess")).send().await;
    }
    let locked_out = open(token, Some("open sesame")).send().await;
    assert_eq!(locked_out.problem(), "rate_limited");

    let tenant = json!({ "role": "viewer", "audience": "tenant" });
    let (_, token) = link(&api, &owner, &folder, tenant).await;
    assert_eq!(open(&token, None).send().await.problem(), "not_found");
    assert_eq!(
        open(&token, None).by(&guest).send().await.problem(),
        "not_found"
    );
    let opened = open(&token, None).by(&member).send().await.ok(200);
    let visitor = opened["access_token"].as_str().unwrap();
    assert_eq!(sees_now(&api, visitor, &folder).await, "ok");
    // It ends with the account of the member who opened it.
    api.admin
        .disable_user(api.tenant, member.id, None)
        .await
        .unwrap();
    let mut last = String::new();
    for _ in 0..200 {
        last = sees_now(&api, visitor, &folder).await;
        if last != "ok" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(last, "not_found");

    // Step-up for the public, none for the tenant.
    api.make_stale(&owner).await;
    let links = format!("{}/link-shares", path(&folder));
    let public = json!({ "role": "viewer", "audience": "anyone" });
    let public = api
        .call("POST", links.clone())
        .by(&owner)
        .body(public)
        .send()
        .await;
    assert_eq!(public.problem(), "step_up_required");
    let listed = api.call("GET", links).by(&owner).send().await.ok(200);
    assert_eq!(listed["items"].as_array().unwrap().len(), 2);
    api.cleanup().await;
}

#[tokio::test]
async fn administrators_manage_users_groups_roles_and_policy() {
    let Some(api) = Api::new().await else { return };
    let admin = api.user("admin", UserKind::Member).await;
    let member = api.user("member", UserKind::Member).await;
    let guest = api.user("guest", UserKind::Guest).await;
    api.make_admin(&admin).await;
    // Everyone else is told apart: a member may not, a guest finds nothing.
    let mut first = api.call("GET", "/admin/users").by(&admin).send().await;
    for _ in 0..200 {
        if first.status.is_success() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        first = api.call("GET", "/admin/users").by(&admin).send().await;
    }
    let logins = |page: &Value| -> Vec<String> {
        let items = page["items"].as_array().unwrap().iter();
        items
            .map(|one| one["login"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(logins(&first.ok(200)), ["admin", "guest", "member"]);
    // An account that the projection does not have yet is told as little as a guest.
    for _ in 0..200 {
        let known = api.call("GET", "/admin/users").by(&member).send().await;
        if known.problem() != "not_found" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for (user, code) in [(&member, "permission_denied"), (&guest, "not_found")] {
        for path in [
            "/admin/users",
            "/admin/groups",
            "/admin/roles",
            "/admin/policy",
        ] {
            assert_eq!(api.call("GET", path).by(user).send().await.problem(), code);
        }
        let new = json!({ "login": "x", "kind": "member" });
        let new = api
            .call("POST", "/admin/users")
            .by(user)
            .body(new)
            .send()
            .await;
        assert_eq!(new.problem(), code);
    }

    let new = json!({ "login": "New@Example.com", "display_name": "Nia", "kind": "member" });
    let create = || {
        api.call("POST", "/admin/users")
            .by(&admin)
            .body(new.clone())
    };
    let created = create().key("user").send().await.ok(201);
    assert_eq!(created["state"], "invited");
    assert_eq!(
        create().key("user").send().await.ok(201)["id"],
        created["id"]
    );
    assert_eq!(create().send().await.problem(), "conflict");
    let user = format!("/admin/users/{}", created["id"].as_str().unwrap());
    let link = || {
        api.call("POST", format!("{user}/setup-link"))
            .by(&admin)
            .key("link")
    };
    let token = link().send().await.ok(201)["token"].clone();
    assert!(token.as_str().unwrap().starts_with("rt1."));
    assert_eq!(link().send().await.ok(201)["token"], token);
    let change = |version: &Value, body: Value| {
        api.call("PATCH", user.clone())
            .by(&admin)
            .version(version)
            .body(body)
    };
    let early = change(&created, json!({ "state": "active" })).send().await;
    assert_eq!(early.problem(), "invalid_transition");
    let changed = json!({ "email": "nia@example.com", "email_verified": true });
    let changed = change(&created, changed).send().await.ok(200);
    assert_eq!(
        (&changed["email"], &changed["email_verified"]),
        (&json!("nia@example.com"), &json!(true))
    );
    // A read can be made to depend on the change of a user.
    let spaces = |token: &str| api.call("GET", "/spaces").by(&admin).after(token);
    spaces(context(&changed)).send().await.ok(200);
    let held = api.hold_projection().await;
    let disable = change(&changed, json!({ "state": "disabled" }));
    let disabled = disable.send().await.ok(200);
    let early = spaces(context(&disabled)).send().await;
    assert_eq!(early.problem(), "projection_behind");
    drop(held);
    assert_eq!(disabled["state"], "disabled");
    let stale = change(&changed, json!({ "display_name": "N" }))
        .send()
        .await;
    assert_eq!(stale.problem(), "precondition_failed");
    let back = change(&disabled, json!({ "state": "active" }))
        .send()
        .await
        .ok(200);
    assert_eq!(back["state"], "invited");

    let group = json!({ "name": "Editors" });
    let make = || {
        api.call("POST", "/admin/groups")
            .by(&admin)
            .body(group.clone())
    };
    let made = make().send().await.ok(201);
    assert_eq!(make().send().await.problem(), "conflict");
    let members = format!("/admin/groups/{}/members", made["id"].as_str().unwrap());
    let one = format!("{members}/{}", member.id);
    let add = || {
        api.call("PUT", one.clone())
            .by(&admin)
            .body(json!({ "kind": "user" }))
    };
    let added = add().send().await;
    assert!(added.context.is_some());
    added.ok(204);
    add().send().await.ok(204);
    let listed = api
        .call("GET", members.clone())
        .by(&admin)
        .send()
        .await
        .ok(200);
    assert_eq!(
        listed["items"],
        json!([{ "kind": "user", "id": member.id }])
    );
    let itself = format!("{members}/{}", made["id"].as_str().unwrap());
    let itself = api
        .call("PUT", itself)
        .by(&admin)
        .body(json!({ "kind": "group" }));
    assert_eq!(itself.send().await.problem(), "group_cycle");
    api.call("DELETE", one.clone())
        .by(&admin)
        .send()
        .await
        .ok(200);
    let gone = api.call("DELETE", one).by(&admin).send().await;
    assert_eq!(gone.problem(), "not_found");

    // A guest in a group of administrators is still no administrator.
    let group_role = format!(
        "/admin/roles/admin/members/{}",
        made["id"].as_str().unwrap()
    );
    let group_role = api.call("PUT", group_role).by(&admin);
    let group_role = group_role.body(json!({ "kind": "group" })).send().await;
    group_role.ok(204);
    let joined = api
        .call("PUT", format!("{members}/{}", guest.id))
        .by(&admin)
        .body(json!({ "kind": "user" }))
        .send()
        .await;
    let after = joined.context.clone().unwrap();
    joined.ok(204);
    let visit = api.call("GET", "/admin/users").by(&guest).after(&after);
    assert_eq!(visit.send().await.problem(), "not_found");

    // The last direct administrator stays.
    let own = format!("/admin/roles/admin/members/{}", admin.id);
    let last = api.call("DELETE", own).by(&admin).send().await;
    assert_eq!((last.status.as_u16(), last.problem()), (409, "conflict"));
    let auditor = format!("/admin/roles/auditor/members/{}", member.id);
    let grant = api
        .call("PUT", auditor)
        .by(&admin)
        .body(json!({ "kind": "user" }));
    grant.send().await.ok(204);
    let roles = api
        .call("GET", "/admin/roles")
        .by(&admin)
        .send()
        .await
        .ok(200);
    assert_eq!(roles["items"].as_array().unwrap().len(), 3);
    let to_guest = format!("/admin/roles/admin/members/{}", guest.id);
    let to_guest = api
        .call("PUT", to_guest)
        .by(&admin)
        .body(json!({ "kind": "user" }));
    assert_eq!(to_guest.send().await.problem(), "not_found");

    let policy = api
        .call("GET", "/admin/policy")
        .by(&admin)
        .send()
        .await
        .ok(200);
    let set = |version: &Value, body: Value| {
        api.call("PATCH", "/admin/policy")
            .by(&admin)
            .version(version)
            .body(body)
    };
    let unknown = set(&policy, json!({ "color": "red" })).send().await;
    assert_eq!(unknown.status.as_u16(), 400);
    let denied = set(&policy, json!({ "link_sharing": "deny" }))
        .send()
        .await
        .ok(200);
    assert_eq!(denied["link_sharing"], "deny");
    assert_eq!(
        set(&policy, json!({})).send().await.problem(),
        "precondition_failed"
    );
    let space = api.space(&member, "Mine").await;
    let body = json!({ "role": "viewer", "audience": "tenant" });
    let refused = api.call("POST", format!("{}/link-shares", path(&space)));
    let refused = refused.by(&member).body(body).send().await;
    assert_eq!(refused.problem(), "link_sharing_disabled");

    api.make_stale(&admin).await;
    // Also for seeing the token of an earlier request again.
    assert_eq!(link().send().await.problem(), "step_up_required");
    let stale = json!({ "login": "late", "kind": "member" });
    let stale = api
        .call("POST", "/admin/users")
        .by(&admin)
        .body(stale)
        .send()
        .await;
    assert_eq!(stale.problem(), "step_up_required");
    api.cleanup().await;
}

#[tokio::test]
async fn guests_see_only_whom_they_work_with() {
    let Some(api) = Api::new().await else { return };
    let owner = api.user("owner", UserKind::Member).await;
    let friend = api.user("friend", UserKind::Member).await;
    let stranger = api.user("stranger", UserKind::Member).await;
    let guest = api.user("guest", UserKind::Guest).await;
    let space = api.space(&owner, "Team").await;
    let folder = api.folder(&owner, &space, "Plans").await;
    api.share(&owner, &folder, &friend, "viewer").await;
    api.share(&owner, &folder, &guest, "viewer").await;
    let logins = async |user: &User, query: &str| -> Vec<String> {
        let page = api.call("GET", format!("/directory/users{query}")).by(user);
        let page = page.send().await.ok(200);
        let items = page["items"].as_array().unwrap().iter();
        items
            .map(|one| one["login"].as_str().unwrap().to_owned())
            .collect()
    };
    let everyone = ["friend", "guest", "owner", "stranger"];
    assert_eq!(logins(&stranger, "").await, everyone);
    assert_eq!(logins(&stranger, "?q=FR").await, ["friend"]);
    let mut seen = Vec::new();
    for _ in 0..200 {
        seen = logins(&guest, "").await;
        if seen.len() == 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(seen, ["friend", "guest", "owner"]);
    assert_eq!(logins(&guest, "?q=str").await, Vec::<String>::new());
    let groups = api
        .call("GET", "/directory/groups")
        .by(&guest)
        .send()
        .await
        .ok(200);
    assert_eq!(groups["items"], json!([]));

    let space = api.call("POST", "/spaces").by(&guest).key("space");
    let space = space.body(json!({ "name": "Mine" })).send().await;
    assert_eq!(space.problem(), "permission_denied");
    let new = new_v7().unwrap().to_string();
    let linked = api
        .call("POST", format!("{}/link-shares", path(&folder)))
        .by(&guest)
        .key(&new);
    let linked = linked
        .body(json!({ "role": "viewer", "audience": "tenant" }))
        .send()
        .await;
    assert_eq!(linked.problem(), "permission_denied");
    api.cleanup().await;
}

#[tokio::test]
async fn giving_a_guest_more_needs_a_step_up_and_the_policy() {
    let Some(api) = Api::new().await else { return };
    let owner = api.user("owner", UserKind::Member).await;
    let guest = api.user("guest", UserKind::Guest).await;
    api.make_admin(&owner).await;
    let space = api.space(&owner, "Team").await;
    let folder = api.folder(&owner, &space, "Plans").await;
    let mut group = api.call("POST", "/admin/groups").by(&owner);
    group = group.body(json!({ "name": "Partners" }));
    let mut made = group.send().await;
    for _ in 0..200 {
        if made.status.is_success() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let again = api.call("POST", "/admin/groups").by(&owner);
        made = again.body(json!({ "name": "Partners" })).send().await;
    }
    let group = made.ok(201)["id"].clone();
    let member = format!(
        "/admin/groups/{}/members/{}",
        group.as_str().unwrap(),
        guest.id
    );
    let member = api.call("PUT", member).by(&owner);
    let member = member.body(json!({ "kind": "user" })).send().await;
    member.ok(204);

    // While the policy forbids external sharing, no other guest gets in, also not with a group.
    let put = |group: &Value, kind: &str, id: String| {
        let one = format!("/admin/groups/{}/members/{id}", group.as_str().unwrap());
        let call = api.call("PUT", one).by(&owner);
        call.body(json!({ "kind": kind }))
    };
    let late = api.user("late", UserKind::Guest).await;
    let colleague = api.user("colleague", UserKind::Member).await;
    let outer = api.call("POST", "/admin/groups").by(&owner);
    let outer = outer.body(json!({ "name": "All" })).send().await.ok(201)["id"].clone();
    let set_policy = async |value: &str| {
        let now = api.call("GET", "/admin/policy").by(&owner).send().await;
        let change = api.call("PATCH", "/admin/policy").by(&owner);
        let change = change.version(&now.ok(200));
        let change = change.body(json!({ "external_sharing": value }));
        change.send().await.ok(200);
    };
    set_policy("deny").await;
    let inner = group.as_str().unwrap().to_owned();
    for refused in [
        put(&group, "user", late.id.to_string()),
        put(&outer, "group", inner.clone()),
    ] {
        let refused = refused.send().await;
        assert_eq!(refused.problem(), "external_sharing_disabled");
    }
    // Members get in, and nothing changes for the guest who is there already.
    for allowed in [
        put(&group, "user", colleague.id.to_string()),
        put(&group, "user", guest.id.to_string()),
    ] {
        allowed.send().await.ok(204);
    }
    set_policy("allow").await;
    put(&outer, "group", inner).send().await.ok(204);
    put(&group, "user", late.id.to_string())
        .send()
        .await
        .ok(204);

    let shares = format!("{}/shares", path(&folder));
    let to_group = json!({ "subject": { "kind": "group", "id": group }, "role": "viewer" });
    let give = || {
        api.call("POST", shares.clone())
            .by(&owner)
            .body(to_group.clone())
    };
    let share = give().send().await.ok(201);
    let one = format!("{shares}/{}", share["id"].as_str().unwrap());
    let set = |role: &str| {
        api.call("PATCH", one.clone())
            .by(&owner)
            .body(json!({ "role": role }))
    };
    set("commenter").send().await.ok(200);

    api.make_stale(&owner).await;
    assert_eq!(give().send().await.problem(), "step_up_required");
    assert_eq!(set("editor").send().await.problem(), "step_up_required");
    // Less is always possible.
    assert_eq!(set("viewer").send().await.ok(200)["role"], "viewer");
    api.cleanup().await;
}

#[tokio::test]
async fn whoever_creates_something_through_a_link_owns_it() {
    let Some(api) = Api::new().await else { return };
    let owner = api.user("owner", UserKind::Member).await;
    let member = api.user("member", UserKind::Member).await;
    let guest = api.user("guest", UserKind::Guest).await;
    let space = api.space(&owner, "Team").await;
    let folder = api.folder(&owner, &space, "Plans").await;
    let create = |token: &str, name: &str| {
        let new = json!({ "parent_id": folder["id"], "type": "drive.folder", "name": name });
        api.call("POST", "/resources")
            .with_token(token)
            .key(name)
            .body(new)
    };
    let private = api.space(&member, "Private").await;
    for audience in ["tenant", "anyone"] {
        let editor = json!({ "role": "editor", "audience": audience });
        let (made, token) = link(&api, &owner, &folder, editor).await;
        let open = || {
            let body = json!({ "token": token });
            api.call("POST", "/link-shares/open").body(body)
        };
        let opened = open().by(&member).send().await.ok(200);
        let visitor = opened["access_token"].as_str().unwrap();
        assert_eq!(sees_now(&api, visitor, &folder).await, "ok");
        let new = create(visitor, audience).send().await.ok(201);
        assert_eq!(new["owner_id"], json!(member.id), "{audience}");
        assert_eq!(new["parent_id"], folder["id"]);
        // The link still gives no more than its role.
        assert!(can(&new, "edit") && !can(&new, "share"), "{new}");
        // A repeat is the same request only in the same way.
        let again = create(visitor, audience).send().await.ok(201);
        assert_eq!(again["id"], new["id"]);
        let direct = create(&member.token, audience).send().await;
        assert_eq!(direct.problem(), "idempotency_mismatch");
        let secret = |token: &str| {
            let new = json!({ "parent_id": private["id"], "type": "drive.file", "name": audience });
            let call = api.call("POST", "/resources").with_token(token);
            call.key(&format!("secret {audience}")).body(new)
        };
        let file = secret(&member.token).send().await.ok(201);
        assert!(can(&file, "own") && !can(&file, "create_child"), "{file}");
        assert_eq!(
            secret(visitor).send().await.problem(),
            "idempotency_mismatch"
        );
        let space = api.call("POST", "/spaces").with_token(visitor).key("space");
        let space = space.body(json!({ "name": "Mine" })).send().await;
        assert_eq!(space.problem(), "permission_denied");

        // What they own stays theirs when the link ends; the folder does not.
        let id = made["link_share"]["id"].as_str().unwrap();
        let revoke = format!("{}/link-shares/{id}", path(&folder));
        api.call("DELETE", revoke).by(&owner).send().await.ok(200);
        let late = create(visitor, "late").send().await;
        assert_eq!(late.problem(), "not_found");
        // Their own session has no context of it, so it may take a moment to appear.
        let mut seen = String::new();
        for _ in 0..200 {
            seen = sees_now(&api, &member.token, &new).await;
            if seen == "ok" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(seen, "ok");
        let own = api.call("GET", path(&new)).by(&member).send().await.ok(200);
        assert!(can(&own, "share") && can(&own, "own"), "{own}");
        assert_eq!(sees_now(&api, &member.token, &folder).await, "not_found");
    }

    // Nothing is answered any more once the session is over in which the link was opened.
    let editor = json!({ "role": "editor", "audience": "anyone" });
    let (_, token) = link(&api, &owner, &folder, editor).await;
    let open = api.call("POST", "/link-shares/open").by(&member);
    let opened = open.body(json!({ "token": token })).send().await.ok(200);
    let visitor = opened["access_token"].as_str().unwrap();
    create(visitor, "before").send().await.ok(201);
    api.end_session(&member).await;
    let after = create(visitor, "before").send().await;
    assert_eq!(after.problem(), "unauthenticated");
    assert_eq!(sees_now(&api, visitor, &folder).await, "unauthenticated");

    // Without an account there is nobody who could own it, and a guest is not named by a link.
    let editor = json!({ "role": "editor", "audience": "anyone" });
    let (_, token) = link(&api, &owner, &folder, editor).await;
    let open = api.call("POST", "/link-shares/open");
    let unknown = open.body(json!({ "token": token })).send().await.ok(200);
    let open = api.call("POST", "/link-shares/open").by(&guest);
    let guest = open.body(json!({ "token": token })).send().await.ok(200);
    for opened in [unknown, guest] {
        let visitor = opened["access_token"].as_str().unwrap();
        assert_eq!(sees_now(&api, visitor, &folder).await, "ok");
        let refused = create(visitor, "nobody").send().await;
        assert_eq!(refused.problem(), "permission_denied");
    }
    api.cleanup().await;
}

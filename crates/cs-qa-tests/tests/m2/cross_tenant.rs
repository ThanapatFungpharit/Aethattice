//! Contract §13, cross-tenant suite (L.5 subset), and §13.1 number 4: whatever a user or an
//! administrator of tenant B does with something of tenant A gets the very answer it gets for
//! something that does not exist.

use crate::fx::{self, MEMBER, Opts, U, World, after, get, new_id, post, version};
use crate::scn::{self, Ids, every_request, org};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use std::collections::BTreeSet;
use std::time::Duration;

#[tokio::test]
async fn nothing_of_another_tenant_can_be_told_from_nothing() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let (a, b) = (org(&w).await, org(&w).await);
    let theirs = Ids::of(&w, &a).await;
    let mine = Ids::of(&w, &b).await;

    let mut asked = BTreeSet::new();
    let bobs = b.bob.id.to_string();
    // `admin` may use the administration of B, `alice` has a folder of her own to name.
    for (who, folder) in [(&b.alice, &b.folder), (&b.admin, &b.folder)] {
        let real = every_request(&theirs, folder, &bobs, &mine.group);
        let missing = every_request(&Ids::missing(), folder, &bobs, &mine.group);
        for (real, missing) in real.into_iter().zip(missing) {
            asked.insert(real.operation.to_owned());
            let what = format!("{} as {}", real.operation, who.id);
            let got = w.by(who, real.request).await;
            for secret in theirs.all().iter().chain([&a.space, &a.folder]) {
                // `instance` repeats the path of the request, and a check its question.
                let echo = real.operation == "POST /authz/check";
                assert!(
                    echo || !got.normalized().contains(secret.as_str()),
                    "{what}: {}",
                    got.text()
                );
            }
            if real.operation == "POST /authz/check" {
                assert_eq!(got.body["results"][0]["allowed"], false, "{what}");
            }
            if real.names {
                assert!([403, 404].contains(&got.status), "{what}: {}", got.text());
                let nothing = w.by(who, missing.request).await;
                assert_eq!(got.normalized(), nothing.normalized(), "{what}");
                assert_eq!(got.status, nothing.status, "{what}");
            }
        }
    }
    // No endpoint is forgotten, also not one that is added later.
    asked.insert(scn::BY_TOKEN.to_owned());
    let contract: BTreeSet<String> = scn::contract_operations().into_iter().collect();
    assert_eq!(asked, contract);

    // Items of a bulk move are refused one by one (§8.3).
    let body = json!({ "items": [a.leaf, new_id()], "parent_id": b.folder });
    let started = w.by(&b.alice, post("/bulk/move", body)).await.expect(202);
    let done = w.operation(&b.alice, &started.s("operation_id")).await;
    let items = done["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{done}");
    for item in items {
        assert_eq!(item["problem"]["code"], "not_found", "{done}");
    }

    // Nothing of A has changed.
    let leaf = w.read(&a.alice, &a.leaf).await.expect(200);
    assert_eq!(leaf.s("parent_id"), a.sub);
    let sub = w.read(&a.alice, &a.sub).await.expect(200);
    assert_eq!(sub.body["state"], "active");
    assert_eq!(sub.body["inherit"], true);
    let shares = w.by(&a.alice, get(&format!("/resources/{}/shares", a.sub)));
    let shares = shares.await.expect(200).items();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0]["role"], "viewer");
    w.finish().await;
}

/// Cursors, consistency contexts and snapshot handles, of another tenant, folder, principal and
/// audience: `not_found` with no detail. Malformed ones: `invalid_request` (§3.3, §6).
#[tokio::test]
async fn tokens_work_only_where_they_were_issued_for() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let (a, b) = (org(&w).await, org(&w).await);
    for n in 0..3 {
        w.file(&a.alice, &a.folder, &format!("f{n}")).await;
    }
    let children =
        |folder: &str, rest: &str| get(&format!("/resources/{folder}/children?page_size=2{rest}"));

    // Cursors.
    w.share(&a.alice, &a.folder, &a.bob, "viewer").await;
    w.settle(a.tenant).await;
    let page = w.by(&a.alice, children(&a.folder, "")).await.expect(200);
    let cursor = format!("&cursor={}", page.s("next_cursor"));
    assert!(cursor.len() > 20, "{}", page.text());
    let wrong_place = [
        ("another tenant", &b.alice, &b.folder),
        ("another tenant, their folder", &b.alice, &a.folder),
        ("another folder", &a.alice, &a.sub),
        ("another principal", &a.bob, &a.folder),
    ];
    for (what, who, folder) in wrong_place {
        let got = w.by(who, children(folder, &cursor)).await;
        assert_eq!(
            (got.status, got.detail()),
            (404, ""),
            "{what}: {}",
            got.text()
        );
    }
    let other_sort = format!("{cursor}&order=modified");
    let got = w.by(&a.alice, children(&a.folder, &other_sort)).await;
    got.refused(400, "invalid_request", "cursor_invalid");
    // One changed character, at every tenth place.
    let token = page.s("next_cursor");
    for at in (0..token.len()).step_by(10) {
        let flipped = if &token[at..=at] == "A" { "B" } else { "A" };
        let bad = format!("&cursor={}{flipped}{}", &token[..at], &token[at + 1..]);
        let got = w.by(&a.alice, children(&a.folder, &bad)).await;
        got.refused(400, "invalid_request", "cursor_invalid");
    }
    // The names of entries are not in it for anyone to read (§6, rev 20).
    let entries = page.items();
    for part in token.split('.') {
        let Ok(plain) = URL_SAFE_NO_PAD.decode(part) else {
            continue;
        };
        for entry in &entries {
            let (id, name) = (fx::id(entry), entry["name"].as_str().unwrap());
            let raw = id.parse::<uuid::Uuid>().unwrap();
            for secret in [name.as_bytes(), id.as_bytes(), raw.as_bytes()] {
                assert!(!plain.windows(secret.len()).any(|bytes| bytes == secret));
            }
        }
    }
    // The right one still works.
    w.by(&a.alice, children(&a.folder, &cursor))
        .await
        .expect(200);

    // Contexts and handles. All are signed by the deployment's own key.
    let long = Duration::from_secs(300);
    let short = Duration::from_millis(1);
    let read = |id: &str, context: &str| after(get(&format!("/resources/{id}")), context);
    for handle in [false, true] {
        let good = w.forge_context(&a.alice, fx::DOMAIN, long, handle).await;
        w.by(&a.alice, read(&a.file, &good)).await.expect(200);
        w.by(&b.alice, read(&b.file, &good)).await.not_found();
        let elsewhere = w.forge_context(&a.alice, "other.example", long, handle);
        let elsewhere = elsewhere.await;
        w.by(&a.alice, read(&a.file, &elsewhere)).await.not_found();
        // A context may be passed on inside the tenant, a handle may not (rev 18).
        let passed_on = w.by(&a.bob, read(&a.file, &good)).await;
        assert_eq!(passed_on.status, if handle { 404 } else { 200 });

        let old = w.forge_context(&a.alice, fx::DOMAIN, short, handle).await;
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        let expired = w.by(&a.alice, read(&a.file, &old)).await;
        expired.refused(400, "invalid_request", "consistency_context_expired");
        // To another tenant it is not even expired.
        w.by(&b.alice, read(&b.file, &old)).await.not_found();

        let last = good.len() - 5;
        let flipped = if &good[last..=last] == "A" { "B" } else { "A" };
        let forged = format!("{}{flipped}{}", &good[..last], &good[last + 1..]);
        for bad in [forged.as_str(), "x", &"A".repeat(20_000)] {
            let got = w.by(&a.alice, read(&a.file, bad)).await;
            got.refused(400, "invalid_request", "consistency_context_invalid");
        }
        // Writes accept a context by the same rules.
        let write = post(
            "/resources",
            json!({ "parent_id": b.folder, "type": "drive.file", "name": "n" }),
        );
        w.by(&b.alice, after(write, &good)).await.not_found();
    }

    // Link tokens and the tokens they give.
    let body = json!({ "role": "editor", "audience": "tenant" });
    let (_, link) = w.link(&a.alice, &a.sub, body).await;
    let opened = w.open(0, Some(&a.bob), &link, None).await.expect(200);
    let unknown = format!("{}{}", &link[..link.len() - 22], "A".repeat(22));
    let nothing = w.open(0, Some(&a.bob), &unknown, None).await;
    nothing.not_found();
    let mut parts: Vec<&str> = link.split('.').collect();
    let of_b = crate::m1fx::b64(b.tenant.into_uuid().as_bytes());
    parts[1] = &of_b;
    let swapped = parts.join(".");
    for (who, token) in [(&b.alice, &link), (&b.alice, &swapped), (&a.bob, &swapped)] {
        let got = w.open(0, Some(who), token, None).await;
        assert_eq!(got.not_found().normalized(), nothing.normalized());
    }
    let link_token = opened.s("access_token");
    let below = w.with_token(0, &link_token, get(&format!("/resources/{}", a.leaf)));
    below.await.expect(200);
    for other in [&b.file, &a.file, &a.folder] {
        let got = w.with_token(0, &link_token, get(&format!("/resources/{other}")));
        got.await.not_found();
    }
    w.finish().await;
}

/// Two principals of one tenant, and one of another, use the same idempotency key (§7.6, number 28):
/// each gets a resource of their own, and nobody sees another's operation.
#[tokio::test]
async fn an_idempotency_key_belongs_to_its_principal() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let (a, b) = (org(&w).await, org(&w).await);
    w.share(&a.alice, &a.folder, &a.bob, "editor").await;
    w.settle(a.tenant).await;
    let key = new_id();
    let create = |parent: &str| {
        let body = json!({ "parent_id": parent, "type": "drive.file", "name": "same" });
        post("/resources", body).idem(&key)
    };
    let mut made = BTreeSet::new();
    let people: [(&U, &str); 3] = [
        (&a.alice, &a.folder),
        (&a.bob, &a.folder),
        (&b.alice, &b.folder),
    ];
    for (who, parent) in people {
        let first = w.by(who, create(parent)).await.expect(201);
        let again = w.by(who, create(parent)).await.expect(201);
        assert_eq!(first.id(), again.id());
        assert_eq!(first.s("owner_id"), who.id.to_string());
        made.insert(first.id());
    }
    assert_eq!(made.len(), 3);

    let body = |item: &str, parent: &str| json!({ "items": [item], "parent_id": parent });
    let file = w.file(&a.bob, &a.folder, "to move").await;
    assert_eq!(version(&file), 1);
    let key = new_id();
    let request = post("/bulk/move", body(fx::id(&file), &a.folder)).idem(&key);
    let of_bob = w.by(&a.bob, request).await.expect(202).s("operation_id");
    let request = post("/bulk/move", body(&a.file, &a.folder)).idem(&key);
    let of_alice = w.by(&a.alice, request).await.expect(202).s("operation_id");
    assert_ne!(of_bob, of_alice);
    let nothing = w
        .by(&a.bob, get(&format!("/operations/{}", new_id())))
        .await;
    for (who, operation) in [
        (&a.bob, &of_alice),
        (&a.alice, &of_bob),
        (&a.admin, &of_bob),
        (&b.alice, &of_bob),
    ] {
        let got = w.by(who, get(&format!("/operations/{operation}"))).await;
        assert_eq!(got.not_found().normalized(), nothing.normalized());
    }
    let newcomer = w.user(a.tenant, &fx::uniq("late"), MEMBER).await;
    let got = w.by(&newcomer, get(&format!("/operations/{of_bob}"))).await;
    got.not_found();
    w.finish().await;
}

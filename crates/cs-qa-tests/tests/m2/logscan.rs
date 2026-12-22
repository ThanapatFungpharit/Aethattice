//! Contract §13, log scan: link tokens, link passwords, the HMAC keys of cursors and caches, and
//! signed contexts never reach the log. Every world of this suite ends with a scan of what was
//! logged while it lived, at every level (`World::finish`). This test sends each secret through
//! each path that could log it, also the ones that fail.

use crate::fx::{self, GUEST, Opts, World, after, delete, get, new_id, post, put};
use crate::m1fx;
use crate::scn;
use cs_common::config::PolicyKey;
use serde_json::json;

#[tokio::test]
async fn secrets_do_not_reach_the_log() {
    let opts = Opts {
        nodes: vec![m1fx::Valkey::Real],
        ..Opts::default()
    }
    .with(PolicyKey::ConsistencyContextInlineLimitBytes, 512);
    let Some(w) = World::new(opts).await else {
        return;
    };
    let before = m1fx::secrets_registered();
    let o = scn::org(&w).await;
    let password = format!("password {}", new_id());
    let body = json!({ "role": "editor", "audience": "anyone", "password": password });
    let (link, token) = w.link(&o.alice, &o.sub, body).await;
    let wrong = format!("wrong {}", new_id());
    w.open(0, None, &token, Some(&wrong)).await;
    let opened = w.open(0, None, &token, Some(&password)).await.expect(200);
    let visitor = opened.s("access_token");
    w.with_token(0, &visitor, get(&format!("/resources/{}", o.leaf)))
        .await
        .expect(200);
    // The token where it does not belong: in a path, as a bearer, as an ID.
    w.with_token(0, &token, get("/spaces")).await;
    let not_json = post("/link-shares/open", json!({ "token": [token] }));
    w.nodes[0].call(not_json).await;

    // Contexts, inline and as handles; good, forged and too long.
    for handle in [false, true] {
        let life = std::time::Duration::from_secs(60);
        let context = w.forge_context(&o.alice, fx::DOMAIN, life, handle).await;
        let read = |context: &str| after(get(&format!("/resources/{}", o.file)), context);
        w.by(&o.alice, read(&context)).await.expect(200);
        w.by(&o.alice, read(&format!("{context}x"))).await;
        w.by(&o.bob, read(&context)).await;
    }
    // Cursors.
    let first = format!("/resources/{}/children?page_size=1", o.folder);
    let page = w.by(&o.alice, get(&first)).await.expect(200);
    let cursor = page.s("next_cursor");
    for bad in [cursor.clone(), format!("{cursor}x")] {
        w.by(&o.alice, get(&format!("{first}&cursor={bad}"))).await;
    }
    // Links for setting up and recovering accounts are secrets of M1 that M2 hands out.
    let guest = w.user(o.tenant, &fx::uniq("guest"), GUEST).await;
    let account = format!("/admin/users/{}", guest.id);
    for path in ["setup-link", "recovery"] {
        let request = fx::bare("POST", &format!("{account}/{path}"));
        w.by(&o.admin, request).await;
    }
    w.unlink(&o.alice, &o.sub, &link).await.expect(200);
    w.with_token(0, &visitor, get("/spaces")).await;
    // Errors of the server itself: the database refuses, the projection stands still.
    w.updater.stop().await;
    let role = format!("/admin/roles/auditor/members/{}", o.bob.id);
    w.by(&o.admin, put(&role, json!({ "kind": "user" }))).await;
    w.by(&o.admin, delete(&role)).await;
    w.updater.start();
    assert!(m1fx::secrets_registered() > before + 10);
    w.finish().await;
}

#[test]
fn the_scan_finds_every_kind() {
    let password = "a link password of the self-test";
    m1fx::secret("self-test", password);
    let shapes = [
        format!("ls1.{}.{}", "A".repeat(22), "B".repeat(22)),
        format!("eyJ{}.eyJ{}.sig", "a".repeat(20), "b".repeat(20)),
        password.to_owned(),
    ];
    for secret in shapes {
        let found = fx::scan_text(&format!("{{\"message\":\"before {secret} after\"}}\n"));
        assert!(!found.is_empty(), "missed {secret}");
        assert!(!found.join("").contains(&secret), "the finding repeats it");
    }
    assert_eq!(
        fx::scan_text("{\"message\":\"nothing\"}"),
        Vec::<String>::new()
    );
}

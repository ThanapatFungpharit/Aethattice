//! Log-scan extension (contract §19 "Plus"): link tokens, link passwords, invitation links and
//! cursors' HMAC keys never appear in logs. Every test of this suite ends with
//! `World::finish`, which scans the captured TRACE log (every crate, JSON) for each secret
//! registered from requests, responses, the notifier and the KMS-loaded cursor keys, plus the
//! M1 shapes and the `ls1` link-token shape. This test runs every secret-bearing M2 flow in
//! one world; the scanner self-test proves the scan cannot pass vacuously.

use crate::fx::{self, key, uniq};
use crate::m1fx::{self, Req};
use crate::scn;
use serde_json::json;
use std::time::Duration;

#[tokio::test]
async fn m2_secret_flows_leave_no_secret_in_the_log() {
    let Some(w) = scn::world().await else { return };
    let before = m1fx::secrets_registered();
    let o = scn::org(&w).await;
    scn::patch_policy(
        &w,
        &o.admin,
        json!({"external_sharing": "allowed", "link_sharing": "anyone"}),
    )
    .await
    .expect(200);
    // Link with a password, resolved (wrong and right password), updated, revoked.
    let pw = format!("pw-{}-{}", uniq(""), uniq(""));
    let (lid, tok) = scn::link(
        &w,
        &o.alice,
        &o.item,
        json!({"role": "Viewer", "audience": "anyone", "password": pw}),
    )
    .await;
    scn::resolve(&w, &tok, Some("definitely-wrong-password"), None).await;
    let lt = scn::resolve(&w, &tok, Some(&pw), None)
        .await
        .s("link_token");
    assert!(!lt.is_empty());
    w.call(Req::get(&format!("/api/v2/resources/{}", o.item)).bearer(&lt))
        .await
        .expect(200);
    let pw2 = format!("pw2-{}-{}", uniq(""), uniq(""));
    w.call(
        Req::new(
            "PATCH",
            &format!("/api/v2/resources/{}/links/{lid}", o.item),
        )
        .bearer(&o.alice.at)
        .idem(&key())
        .json(json!({"password": pw2})),
    )
    .await;
    // Guest invitation and resend; admin member invitation.
    let email = format!("{}@external.example", uniq("g"));
    let s = w
        .call(
            Req::post(&format!("/api/v2/resources/{}/shares", o.folder))
                .bearer(&o.alice.at)
                .idem(&key())
                .json(json!({"subject": {"email": email}, "role": "Viewer"})),
        )
        .await;
    w.until("invitation", Duration::from_secs(20), || async {
        !w.notifier.invitations_to(&email).is_empty()
    })
    .await;
    w.call(
        Req::post(&format!(
            "/api/v2/resources/{}/shares/{}:resend-invite",
            o.folder,
            s.s("share_id")
        ))
        .bearer(&o.alice.at)
        .idem(&key())
        .json(json!({})),
    )
    .await;
    // Cursors (HMAC keys registered by the adapter at load).
    for i in 0..5 {
        w.item(&o.alice, &o.folder, &format!("l{i}")).await;
    }
    let p = w.children(&o.alice, &o.folder, "page_size=2").await;
    w.children(
        &o.alice,
        &o.folder,
        &format!("page_size=2&cursor={}", p.s("next_cursor")),
    )
    .await;
    w.call(
        Req::delete(&format!("/api/v2/resources/{}/links/{lid}", o.item))
            .bearer(&o.alice.at)
            .idem(&key()),
    )
    .await;
    assert!(
        m1fx::secrets_registered() > before + 6,
        "the flows registered their secrets"
    );
    w.finish().await; // scans
}

#[test]
fn scanner_detects_each_m2_secret_shape() {
    m1fx::secret("link password (self-test)", "self-test-link-password-0123");
    let cases = [
        "ls1.AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBB",
        "eyJhbGciOiJFZERTQSIsInR5cCI6ImxpbmsrandUIn0.eyJzdWIiOiJsaW5rOngifQ.sig",
        "self-test-link-password-0123",
    ];
    for c in cases {
        let found = fx::scan_text(&format!("{{\"msg\":\"x {c} y\"}}"));
        assert!(!found.is_empty(), "scanner missed {c}");
    }
    assert!(fx::scan_text("{\"msg\":\"nothing here\"}").is_empty());
}

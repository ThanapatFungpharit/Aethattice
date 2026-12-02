//! §19 suite 3 (stale-node part) and suite 5 — fail-closed (spec §6.6, §18.5; contract §6.2
//! step 2, §6.6, §6.7, §6.8).
//!
//! * Stopped heartbeat publisher, injected feed gap, corrupt heartbeat signature and epoch
//!   regression: the API node is stale within S, every protected request is `unavailable`
//!   (`revocation_stale`, 503, retryable), `/readyz` fails, public routes are unaffected.
//! * Paused projector plus a write's consistency token: `unavailable` (`projection_behind`)
//!   within the ADS wait budget, never an allow on the older projection.
//! * Valkey unreachable: decisions stay correct (misses only).

use crate::fx::{ADS_WAIT, Opts, R, S, Valkey, World, key, ms, record};
use crate::m1fx::Req;
use crate::scn;
use cs_common::vector::DomainId;
use serde_json::json;
use std::time::{Duration, Instant};

fn is_stale(r: &R) -> bool {
    r.status == 503 && r.code() == "unavailable" && r.has_detail("revocation_stale")
}

/// Time from `t0` until a protected GET on node 0 answers `revocation_stale`.
async fn time_to_stale(w: &World, o: &scn::Org, t0: Instant) -> Duration {
    loop {
        let r = w.get(&o.alice, &o.item).await;
        if is_stale(&r) {
            assert!(
                r.body["retryable"].as_bool().unwrap_or(false),
                "{}",
                r.text()
            );
            assert!(r.body["retry_after_ms"].is_number(), "{}", r.text());
            return t0.elapsed();
        }
        assert_eq!(
            r.status,
            200,
            "unexpected answer before staleness: {}",
            r.text()
        );
        assert!(
            t0.elapsed() < S + Duration::from_secs(5),
            "node never went stale"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn stale_checks(w: &World, o: &scn::Org, what: &str) {
    // Every protected route fails closed, including writes and listings.
    for r in [
        w.get(&o.alice, &o.item).await,
        w.rename_on(0, &o.alice, &o.item, "x").await,
        w.children(&o.alice, &o.folder, "").await,
        w.call(Req::get("/api/v2/spaces").bearer(&o.alice.at)).await,
        w.call(Req::get("/api/v2/admin/policies").bearer(&o.admin.at))
            .await,
    ] {
        assert!(
            is_stale(&r),
            "{what}: protected request not refused: {}",
            r.text()
        );
    }
    // Readiness fails the revocation barrier; public routes are unaffected (§6.7).
    let rz = w.call(Req::get("/readyz")).await;
    assert_eq!(
        rz.status,
        503,
        "{what}: /readyz must fail while stale: {}",
        rz.text()
    );
    w.call(Req::get("/healthz")).await.expect(200);
    w.call(Req::get("/api/v2/auth/jwks")).await.expect(200);
    // Link resolve's not-found path stays public.
    let r = scn::resolve(
        w,
        "ls1.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA",
        None,
        None,
    )
    .await;
    assert_ne!(r.status, 200, "{}", r.text());
}

#[tokio::test]
async fn stopped_heartbeat_publisher_makes_node_stale_within_s() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    w.call(Req::get("/readyz")).await.expect(200);
    w.publish(false);
    let t0 = Instant::now();
    let d = time_to_stale(&w, &o, t0).await;
    record(&format!(
        "stale stopped-publisher stop→stale_ms={:.1}",
        ms(d)
    ));
    // The last heartbeat was observed at most one interval + one poll before the stop.
    assert!(d <= S + Duration::from_millis(150), "stale after {d:?} > S");
    stale_checks(&w, &o, "stopped publisher").await;
    // Heartbeats resume → the node recovers (no cached allow used meanwhile).
    w.publish(true);
    w.until("fresh again", Duration::from_secs(10), || async {
        w.get(&o.alice, &o.item).await.status == 200
    })
    .await;
    w.finish().await;
}

#[tokio::test]
async fn injected_feed_gap_makes_node_stale_within_s() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    // A real revocation so the tenant has a feed head.
    let sh = w
        .share_user(&o.alice, &o.item, &o.bob, "Viewer")
        .await
        .s("share_id");
    w.call(
        Req::delete(&format!("/api/v2/resources/{}/shares/{sh}", o.item))
            .bearer(&o.alice.at)
            .idem(&key()),
    )
    .await;
    let t = o.alice.tid();
    w.until("feed head", Duration::from_secs(10), || async {
        w.i64(
            DomainId::Authz,
            &format!(
                "SELECT count(*) FROM tenant_feed_heads WHERE tenant_id = '{t}' AND NOT dirty"
            ),
        )
        .await
            == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Advertise two records that do not exist in the feed.
    let t0 = Instant::now();
    w.exec(
        DomainId::Authz,
        &format!(
            "UPDATE tenant_feed_heads SET head = head + 2, dirty = true WHERE tenant_id = '{t}'"
        ),
    )
    .await;
    let d = time_to_stale(&w, &o, t0).await;
    record(&format!(
        "stale feed-gap inject→stale_ms={:.1} reason={:?}",
        ms(d),
        w.n(0).staleness()
    ));
    assert!(d <= S + Duration::from_millis(500), "stale after {d:?}");
    stale_checks(&w, &o, "feed gap").await;
    w.finish().await;
}

#[tokio::test]
async fn corrupt_heartbeat_signature_makes_node_stale() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    w.publish(false);
    tokio::time::sleep(Duration::from_millis(400)).await;
    w.get(&o.alice, &o.item).await.expect(200);
    let t0 = Instant::now();
    // The next heartbeat, copied from the latest one with one signature bit flipped.
    w.exec(
        DomainId::Authz,
        "INSERT INTO heartbeats (hb_bucket, hb_seq, envelope) \
         SELECT (hb_seq + 1) / 4096, hb_seq + 1, \
                set_byte(envelope, length(envelope) - 1, get_byte(envelope, length(envelope) - 1) # 1) \
         FROM heartbeats ORDER BY hb_seq DESC LIMIT 1",
    )
    .await;
    w.exec(
        DomainId::Authz,
        "UPDATE heartbeat_state SET hb_seq = hb_seq + 1 WHERE singleton",
    )
    .await;
    let d = time_to_stale(&w, &o, t0).await;
    let reason = w.n(0).staleness();
    record(&format!(
        "stale corrupt-signature inject→stale_ms={:.1} reason={reason:?}",
        ms(d)
    ));
    // A signature failure is immediate (§6.6 "checksum failures … make the consumer stale
    // immediately"), well within S.
    assert!(d <= S, "stale after {d:?}");
    stale_checks(&w, &o, "corrupt signature").await;
    w.finish().await;
}

#[tokio::test]
async fn epoch_regression_makes_node_stale() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    w.exec(
        DomainId::Authz,
        "UPDATE deployment_epoch SET epoch = epoch + 1, version = version + 1 WHERE singleton",
    )
    .await;
    // The node applies the higher deployment epoch from the next heartbeats.
    w.until("epoch observed", Duration::from_secs(10), || async {
        w.n(0).consumer.epoch(o.alice.tenant).deployment >= 1
    })
    .await;
    // The existing session's token (av at the old epoch) stays usable at the higher epoch.
    w.get(&o.alice, &o.item).await.expect(200);
    let t0 = Instant::now();
    w.exec(
        DomainId::Authz,
        "UPDATE deployment_epoch SET epoch = epoch - 1, version = version + 1 WHERE singleton",
    )
    .await;
    let o2 = o;
    let d = time_to_stale(&w, &o2, t0).await;
    record(&format!(
        "stale epoch-regression inject→stale_ms={:.1} reason={:?}",
        ms(d),
        w.n(0).staleness()
    ));
    assert!(d <= S, "stale after {d:?}");
    stale_checks(&w, &o2, "epoch regression").await;
    w.finish().await;
}

/// Suite 5: paused projector + a write's consistency token → `unavailable`
/// (`projection_behind`) within the ADS wait budget, never an allow on the older projection.
#[tokio::test]
async fn paused_projector_with_write_token_fails_closed_within_budget() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    w.share_user(&o.alice, &o.folder, &o.bob, "Viewer")
        .await
        .expect(201);
    w.await_view(&o.bob, &o.item).await;
    w.pause_projector(true);
    let wr = w.rename_on(0, &o.alice, &o.item, "Renamed").await;
    wr.expect(200);
    let ctx = wr.ctx().unwrap();
    assert_eq!(
        wr.s("consistency_token"),
        ctx,
        "body and header carry the same context"
    );
    let mut worst = Duration::ZERO;
    for _ in 0..3 {
        let r = w
            .call(
                Req::get(&format!("/api/v2/resources/{}", o.item))
                    .bearer(&o.alice.at)
                    .header("cs-consistency", &ctx),
            )
            .await;
        r.expect_code(503, "unavailable");
        assert!(r.has_detail("projection_behind"), "{}", r.text());
        assert!(r.body["retryable"].as_bool().unwrap(), "{}", r.text());
        assert!(r.body["retry_after_ms"].is_number(), "{}", r.text());
        assert!(r.body["consistency_token"].is_string(), "{}", r.text());
        worst = worst.max(r.elapsed);
        // Without a token the source-head barrier binds the same write (§6.2 step 1).
        let r = w.get(&o.bob, &o.item).await;
        r.expect_code(503, "unavailable");
        assert!(r.has_detail("projection_behind"), "{}", r.text());
    }
    record(&format!(
        "stale-projection projection_behind worst_ms={:.1} budget_ms={}",
        ms(worst),
        ADS_WAIT.as_millis()
    ));
    assert!(
        worst <= ADS_WAIT + Duration::from_millis(500),
        "answer after {worst:?}"
    );
    w.pause_projector(false);
    w.until("caught up", Duration::from_secs(10), || async {
        let r = w
            .call(
                Req::get(&format!("/api/v2/resources/{}", o.item))
                    .bearer(&o.alice.at)
                    .header("cs-consistency", &ctx),
            )
            .await;
        r.status == 200 && r.body["name"] == "Renamed"
    })
    .await;
    w.finish().await;
}

/// Suite 5: a node whose Valkey is unreachable decides correctly (misses only, §6.8,
/// 18.5-1); its readiness does not depend on Valkey.
#[tokio::test]
async fn valkey_down_means_misses_only() {
    let Some(w) = scn::world_with(Opts {
        nodes: vec![Valkey::Down, Valkey::Real],
        ..Opts::default()
    })
    .await
    else {
        return;
    };
    let o = scn::org(&w).await;
    w.n(0).call(Req::get("/readyz")).await.expect(200);
    let sh = w
        .share_user(&o.alice, &o.item, &o.bob, "Viewer")
        .await
        .s("share_id");
    for n in 0..2 {
        w.until("allowed", Duration::from_secs(10), || async {
            w.get_on(n, &o.bob, &o.item).await.status == 200
        })
        .await;
        for _ in 0..5 {
            w.get_on(n, &o.bob, &o.item).await.expect(200);
            w.get_on(n, &o.bob, &o.leaf)
                .await
                .expect_code(404, "not_found");
        }
    }
    w.call(
        Req::delete(&format!("/api/v2/resources/{}/shares/{sh}", o.item))
            .bearer(&o.alice.at)
            .idem(&key()),
    )
    .await;
    for n in 0..2 {
        for _ in 0..5 {
            assert_ne!(w.get_on(n, &o.bob, &o.item).await.status, 200, "node {n}");
        }
    }
    // Writes work on the Valkey-less node.
    w.rename_on(0, &o.alice, &o.item, "kv").await.expect(200);
    let _ = json!({});
    w.finish().await;
}

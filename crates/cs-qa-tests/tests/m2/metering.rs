//! Contract §8.10 (25.2-4): each metric named there is emitted, with its label, by a real request or
//! event. Read as an operator's scraper reads it, from the Prometheus text.
//!
//! The recorder belongs to the thread. The world runs on one thread, so only what this world does is
//! counted, whatever other tests do at the same time.

use crate::fx::{self, MEMBER, Opts, World, after, get, if_match, new_id, patch};
use crate::scn;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use serde_json::json;
use std::time::Duration;

/// The sum of all series of `name` that have `label`. A histogram has its number of samples as
/// `<name>_count`.
pub fn value(metrics: &PrometheusHandle, name: &str, label: &str) -> f64 {
    let text = metrics.render();
    let series = text.lines().filter_map(|line| {
        let (series, value) = line.rsplit_once(' ')?;
        let own = series.split('{').next() == Some(name) && series.contains(label);
        own.then(|| value.parse::<f64>().unwrap())
    });
    series.sum()
}

#[tokio::test]
async fn every_metric_of_the_contract_is_emitted() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, bob) = (&o.alice, &o.bob);
    let read = get(&format!("/resources/{}", o.file));
    let share = w.share(alice, &o.file, bob, "viewer").await;
    w.settle(o.tenant).await;
    let mut missing = Vec::new();
    // Compares with the value before a step; later steps may add to it as well.
    let mut grew = |what: &str, before: f64, name: &str, label: &str| {
        let now = value(&metrics, name, label);
        if now <= before {
            missing.push(format!("{what}: {name}{{{label}}} stayed at {now}"));
        }
    };
    let cache = "cs_authz_decision_cache_total";
    let result = |of: &str| format!("result=\"{of}\"");

    // A decision that has to be made, and the same one again.
    let checks = value(&metrics, "cs_authz_check_seconds_count", "");
    let throughs = value(&metrics, "cs_authz_read_throughs_total", "");
    let missed = value(&metrics, cache, &result("miss"));
    w.with_token(0, &bob.token, read.clone()).await.expect(200);
    grew("a first read", checks, "cs_authz_check_seconds_count", "");
    grew("a first read", throughs, "cs_authz_read_throughs_total", "");
    grew("a first read", missed, cache, &result("miss"));
    let hits = value(&metrics, cache, &result("hit"));
    let throughs = value(&metrics, "cs_authz_read_throughs_total", "");
    w.with_token(0, &bob.token, read.clone()).await.expect(200);
    grew("the same read", hits, cache, &result("hit"));
    let now = value(&metrics, "cs_authz_read_throughs_total", "");
    assert!(now <= throughs, "a hit reads nothing from the authz domain");

    // What is in the cache is older than the change that the client has seen.
    let behind = value(&metrics, cache, &result("behind"));
    let decided = value(&metrics, "cs_authz_write_decision_seconds_count", "");
    let version = w.current(alice, &o.file).await;
    w.rename(alice, &o.file, version, "new").await.expect(200);
    grew(
        "a write",
        decided,
        "cs_authz_write_decision_seconds_count",
        "",
    );
    let context = alice.context().unwrap();
    let later = after(read.clone(), &context);
    w.with_token(0, &bob.token, later).await.expect(200);
    grew("a read after a write", behind, cache, &result("behind"));

    // The way of the events to the projection, and of a revocation to the node.
    let lag = "cs_authz_projection_lag_seconds_count";
    let of_resources = value(&metrics, lag, "domain=\"resources\"");
    let of_identity = value(&metrics, lag, "domain=\"identity\"");
    let stages = ["delivered", "applied"].map(|stage| format!("stage=\"{stage}\""));
    let revocation = "cs_authz_revocation_lag_seconds_count";
    let before = stages
        .each_ref()
        .map(|stage| value(&metrics, revocation, stage));
    w.unshare(alice, &o.file, &share).await.expect(200);
    w.user(o.tenant, &fx::uniq("new"), MEMBER).await;
    w.settle(o.tenant).await;
    w.until("the end of the share", 40, || async {
        w.with_token(0, &bob.token, read.clone()).await.status == 404
    })
    .await;
    grew("a change", of_resources, lag, "domain=\"resources\"");
    grew("a new user", of_identity, lag, "domain=\"identity\"");
    let applied = || async { value(&metrics, revocation, &stages[1]) > before[1] };
    w.until("the record is applied", 40, applied).await;
    for (stage, before) in stages.iter().zip(before) {
        grew("a revocation", before, revocation, stage);
    }

    // An access token from before the epochs of its tenant.
    let refusals = "cs_access_token_refusals_total";
    let before = value(&metrics, refusals, "reason=\"epoch\"");
    let old = w.access_token(alice, 0, Some((0, 1))).await;
    let refused = w.with_token(0, &old, read.clone()).await;
    assert_eq!(refused.status, 401, "{}", refused.text());
    grew("an old access token", before, refusals, "reason=\"epoch\"");

    // Contexts that are not accepted.
    let hour = Duration::from_secs(3_600);
    let elsewhere = w.forge_context(alice, "other.example", hour, false).await;
    let zero = Duration::ZERO;
    let expired = w.forge_context(alice, fx::DOMAIN, zero, false).await;
    for (reason, context, status) in [
        ("consistency_context_invalid", "x", 400),
        ("consistency_context_expired", expired.as_str(), 400),
        ("other_caller", elsewhere.as_str(), 404),
    ] {
        let label = format!("reason=\"{reason}\"");
        let rejections = "cs_authz_context_rejections_total";
        let before = value(&metrics, rejections, &label);
        let got = w.with_token(0, &alice.token, after(read.clone(), context));
        assert_eq!(got.await.status, status, "{reason}");
        grew("a bad context", before, rejections, &label);
    }

    // A write decided on a projection that does not know the last change: it is refused by its
    // fence, waits for the change, and is decided again.
    let stale = value(&metrics, "cs_authz_stale_write_decisions_total", "");
    let waits = value(&metrics, "cs_authz_head_wait_seconds_count", "");
    let version = w.current(alice, &o.file).await;
    w.updater.stop().await;
    let changed = w.rename(alice, &o.file, version, "newer").await.expect(200);
    let again = patch(
        &format!("/resources/{}", o.file),
        json!({ "name": "newest" }),
    );
    let again = if_match(again.idem(&new_id()), changed.version());
    let restart = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        w.updater.start();
    };
    let (again, ()) = tokio::join!(w.with_token(0, &alice.token, again), restart);
    again.expect(200);
    let name = "cs_authz_stale_write_decisions_total";
    grew("a stale decision", stale, name, "");
    let name = "cs_authz_head_wait_seconds_count";
    grew("a wait for the projection", waits, name, "");

    // The age of the last heartbeat grows while there is none, and falls again.
    let age = || value(&metrics, "cs_authz_heartbeat_age_seconds", "");
    w.heartbeat.stop().await;
    w.until("an old heartbeat", 20, || async { age() > 2.5 })
        .await;
    w.heartbeat.start();
    w.until("a new heartbeat", 20, || async { age() < 2.0 })
        .await;

    // No label may have a value for each tenant, user or resource.
    let text = metrics.render();
    let id = regex::Regex::new(r#"="[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?"#).unwrap();
    let unbounded: Vec<&str> = text.lines().filter(|line| id.is_match(line)).collect();
    assert!(unbounded.is_empty(), "{}", unbounded.join("\n"));
    w.finish().await;
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

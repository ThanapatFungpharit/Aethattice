//! Contract §8.10: each metric named there is emitted, with its label, by a real request or event
//! (25.2-4), a refused access token counts once under its reason, and every revocation that comes
//! too late is told (I.3-2). Read as an operator's scraper reads it, from the Prometheus text.
//!
//! The recorder belongs to the thread. The world runs on one thread, so only what this world does is
//! counted, whatever other tests do at the same time.

use crate::fx::{self, MEMBER, Opts, U, World, after, delete, get, if_match, new_id, patch};
use crate::m1fx::{self, Req};
use crate::scn::{self, own};
use cs_common::vector::DomainId;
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
    // The share came with a record. Until the node has it, it would end what is cached below.
    let sql = format!(
        "SELECT max(tenant_sequence)::text FROM revocation_records WHERE tenant_id = '{}'",
        o.tenant
    );
    let last: i64 = w.texts(DomainId::Authz, &sql).await[0].parse().unwrap();
    w.until("the record of the share is applied", 60, || async {
        w.with_token(0, &alice.token, read.clone()).await;
        w.nodes[0].applied(o.tenant) == Some(last)
    })
    .await;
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
    // A creation gives a context and ends nobody's cached decisions. A rename gives none, and a
    // share comes with a record that ends them all.
    w.file(alice, &o.folder, &fx::uniq("later")).await;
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
    w.settle(o.tenant).await;
    w.updater.stop().await;
    w.share(alice, &o.file, &o.admin, "viewer").await;
    let again = patch(
        &format!("/resources/{}", o.file),
        json!({ "name": "newest" }),
    );
    let again = if_match(again.idem(&new_id()), version + 1);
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

/// `token` with another first character in one of its three parts.
fn altered(token: &str, part: usize) -> String {
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    let other = if parts[part].starts_with('A') {
        "B"
    } else {
        "A"
    };
    parts[part].replace_range(..1, other);
    parts.join(".")
}

/// 25.2-4 and §8.10: `invalid`, `expired`, `epoch`, `session` and `binding`. Each refused token
/// counts once, under one reason, and nothing else counts.
#[tokio::test]
async fn a_refused_access_token_counts_once_under_its_reason() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, bob) = (&o.alice, &o.bob);
    let read = || get(&format!("/resources/{}", o.file));
    let body = json!({ "role": "viewer", "audience": "tenant" });
    let (_, link) = w.link(alice, &o.file, body).await;
    w.settle(o.tenant).await;
    let opened = async |by: &U| {
        let opened = w.open(0, Some(by), &link, None).await.expect(200);
        opened.s("access_token")
    };
    let (gone, rotated) = (
        w.user(o.tenant, &fx::uniq("gone"), MEMBER).await,
        w.user(o.tenant, &fx::uniq("rotated"), MEMBER).await,
    );
    let (by_bob, by_gone) = (opened(bob).await, opened(&gone).await);
    let key = m1fx::DKey::ed25519();
    let bound = w.bound_access_token(alice, &key).await;
    let refusals = |label: &str| value(&metrics, "cs_access_token_refusals_total", label);

    // Requests that no token is refused for: good ones, one of a user who has no access, and one
    // without a token.
    let proven = read().dpop(&bound, &key);
    for (what, request, status) in [
        ("a token", read().bearer(&alice.token), 200),
        ("the token of a link", read().bearer(&by_bob), 200),
        ("a bound token", proven.clone(), 200),
        ("a token without access", read().bearer(&bob.token), 404),
        ("no token", read(), 401),
    ] {
        let got = w.nodes[0].call(request).await;
        assert_eq!(got.status, status, "{what}: {}", got.text());
        assert_eq!(refusals(""), 0.0, "{what}");
    }

    // One session ends, and one goes on with a later generation, as after a refresh.
    let other = w.session(o.tenant, gone.id).await;
    let end = delete(&format!("/me/sessions/{}", gone.session));
    let ended = w.by(&other, end).await;
    assert!(ended.is_ok(), "{}", ended.text());
    let refresh = format!(
        "UPDATE sessions SET generation = 2 WHERE session_id = '{}'",
        rotated.session
    );
    assert_eq!(w.exec(DomainId::Identity, &refresh).await, 1);

    let parts = |token: &str| -> Vec<String> { token.split('.').map(str::to_owned).collect() };
    let (of_alice, of_bob) = (parts(&alice.token), parts(&bob.token));
    let mixed = [
        of_alice[0].as_str(),
        of_bob[1].as_str(),
        of_alice[2].as_str(),
    ]
    .join(".");
    let ahead = w.access_token(alice, 3_600, None).await;
    let expired = w.access_token(alice, -7_200, None).await;
    let old = w.access_token(alice, 0, Some((0, 1))).await;
    let unproven = read().header("authorization", &format!("DPoP {}", alice.token));
    let stranger = m1fx::DKey::ed25519();
    let cases: Vec<(&str, &str, Req)> = vec![
        ("invalid", "no token at all", read().bearer("nothing")),
        (
            "invalid",
            "another signature",
            read().bearer(&altered(&alice.token, 2)),
        ),
        ("invalid", "the claims of another", read().bearer(&mixed)),
        (
            "invalid",
            "a link token with another signature",
            read().bearer(&altered(&by_bob, 2)),
        ),
        ("invalid", "issued in an hour", read().bearer(&ahead)),
        ("expired", "an hour ago", read().bearer(&expired)),
        ("epoch", "older than a restore", read().bearer(&old)),
        ("session", "it has ended", read().bearer(&gone.token)),
        ("session", "it was refreshed", read().bearer(&rotated.token)),
        ("session", "the opener's has ended", read().bearer(&by_gone)),
        ("binding", "DPoP for an unbound token", unproven),
        ("binding", "a bound token as Bearer", read().bearer(&bound)),
        (
            "binding",
            "the proof of another key",
            read().dpop(&bound, &stranger),
        ),
        ("binding", "a proof used before", proven),
    ];
    let mut wrong = Vec::new();
    for (reason, what, request) in cases {
        let label = format!("reason=\"{reason}\"");
        let before = (refusals(&label), refusals(""));
        let got = w.nodes[0].call(request).await;
        let grown = (refusals(&label) - before.0, refusals("") - before.1);
        if (got.status, grown) != (401, (1.0, 1.0)) {
            wrong.push(format!(
                "{reason}, {what}: status {}, its reason grew by {}, all by {}",
                got.status, grown.0, grown.1
            ));
        }
    }

    // A database that does not answer says nothing about the token.
    let before = refusals("");
    w.lose(DomainId::Identity).await;
    let got = w.nodes[0].call(read().bearer(&alice.token)).await;
    assert!(got.status >= 500, "{}: {}", got.status, got.text());
    assert_eq!(refusals(""), before, "an unreachable database");
    w.finish().await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// I.3-2 and §8.10: a revocation has no error budget. Each record that a node applies later than S
/// after its source event is counted and logged as an error with its tenant and event, by that node
/// and once. This holds for whatever was late, and also when the node refused its requests
/// meanwhile. What comes in time is neither counted nor logged.
#[tokio::test]
async fn each_revocation_after_the_bound_is_an_incident() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _guard = metrics::set_default_local_recorder(&recorder);
    // Long enough that a slow host is in time with what nothing holds back.
    let bound = Duration::from_secs(6);
    let opts = Opts {
        staleness_ms: 6_000,
        ..Opts::timed(2)
    };
    let Some(w) = World::new(opts).await else {
        return;
    };
    let o = scn::org(&w).await;
    let alice = &o.alice;
    let mut shared = Vec::new();
    for _ in 0..4 {
        let file = own(&w.file(alice, &o.folder, &fx::uniq("f")).await);
        let share = w.share(alice, &file, &o.bob, "viewer").await;
        shared.push((file, share));
    }
    let group = scn::group(&w, &o.admin, "g").await;
    scn::join(&w, &o.admin, &group, "user", &o.bob.id.to_string()).await;
    // What is made in the background for new users is done before anything is counted.
    for user in [&o.admin, alice, &o.bob] {
        w.personal_space(user).await;
    }

    let violations = || value(&metrics, "cs_authz_revocation_violations_total", "");
    // The source events of all records so far, the oldest first.
    let events = async || {
        w.settle(o.tenant).await;
        let sql = format!(
            "SELECT event_id::text FROM revocation_records WHERE tenant_id = '{}' \
             ORDER BY tenant_sequence",
            o.tenant
        );
        w.texts(DomainId::Authz, &sql).await
    };
    // Both nodes serve the tenant and have applied `records` of it.
    let applied = async |node: usize, records: usize| {
        let read = || get(&format!("/resources/{}", o.folder));
        w.until("the records are applied", 60, || async {
            w.with_token(node, &alice.token, read()).await;
            let last = w.nodes[node].applied(o.tenant);
            last == Some(i64::try_from(records).unwrap())
        })
        .await;
    };
    let refuses = async |node: usize| {
        let read = get(&format!("/resources/{}", o.folder));
        let got = w.with_token(node, &alice.token, read).await;
        assert_eq!((got.status, got.detail()), (503, "revocation_stale"));
    };
    let told = |events: &[String]| w.errors_about(o.tenant, events);
    let end = async |n: usize| {
        let (file, share) = &shared[n];
        w.unshare(alice, file, share).await.expect(200);
    };

    // In time.
    end(0).await;
    let first = events().await;
    for node in [0, 1] {
        applied(node, first.len()).await;
    }
    assert_eq!(violations(), 0.0, "nothing was late yet");
    // The counter exists before the first violation, or an alert on its increase would miss that one.
    let text = metrics.render();
    assert!(text.contains("\ncs_authz_revocation_violations_total 0\n"));

    // One node does not read the feed; the other one is in time with the same records.
    w.nodes[1].stop_polling().await;
    end(1).await;
    let member = format!("/admin/groups/{group}/members/{}", o.bob.id);
    let left = w.by(&o.admin, delete(&member)).await;
    assert!(left.is_ok(), "{}", left.text());
    let second = events().await;
    let late = &second[first.len()..];
    assert!(late.len() >= 2, "a share and a membership ended: {late:?}");
    applied(0, second.len()).await;
    assert_eq!(violations(), 0.0, "the first node was in time");
    tokio::time::sleep(bound + Duration::from_secs(1)).await;
    refuses(1).await;
    w.nodes[1].start_polling();
    applied(1, second.len()).await;
    let one_node = late.len();
    assert_eq!(violations(), one_node as f64, "one node, {late:?}");
    assert_eq!(told(late), vec![1; one_node]);

    // The projection stands still, so the record itself is late, for both.
    w.updater.stop().await;
    end(2).await;
    tokio::time::sleep(bound + Duration::from_secs(1)).await;
    for node in [0, 1] {
        refuses(node).await;
    }
    w.updater.start();
    let third = events().await;
    let late = &third[second.len()..];
    assert!(!late.is_empty());
    for node in [0, 1] {
        applied(node, third.len()).await;
    }
    let all = one_node + 2 * late.len();
    assert_eq!(violations(), all as f64, "two nodes, {late:?}");
    assert_eq!(told(late), vec![2; late.len()]);

    // In time again.
    end(3).await;
    let last = events().await;
    for node in [0, 1] {
        applied(node, last.len()).await;
    }
    assert_eq!(violations(), all as f64, "the last one was in time");
    let in_time = [&first[..], &last[third.len()..]].concat();
    assert_eq!(told(&in_time), vec![0; in_time.len()]);
    w.finish().await;
}

//! The evidence of contract §3.1 for risk R2 (row 26-6), on this host: size and cost of consistency
//! tokens, how often the decision cache answers, with and without revocations, and the time of a
//! check, also through large nested groups. With H.2-1, the cached check alone.

use super::{report, unlimited};
use crate::fx::{
    self, MEMBER, Opts, U, World, after, get, if_match, new_id, patch, percentile, record, version,
};
use crate::metering::value;
use crate::scn::{self, own};
use cs_common::config::PolicyKey;
use cs_common::vector::DomainId;
use futures::future::join_all;
use metrics_exporter_prometheus::PrometheusBuilder;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// The decisions of `user` on `ids`, one after another, that all have to be `may`. What a node
/// refuses as stale is asked again and not counted.
async fn decide(w: &World, user: &U, ids: &[String], may: bool) -> Vec<Duration> {
    let mut times = Vec::with_capacity(ids.len());
    for id in ids {
        let mut tries = 0;
        loop {
            match w.nodes[0].may_view(user, id).await {
                (Ok(got), took) => {
                    assert_eq!(got, may, "{id}");
                    times.push(took);
                    break;
                }
                (Err(error), _) => {
                    tries += 1;
                    assert!(tries < 100, "{id}: {error}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }
    times
}

/// H.2-1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the documentation of `load`"]
async fn a_cached_check_alone() {
    let Some(w) = World::new(Opts::timed(1)).await else {
        return;
    };
    let o = scn::org(&w).await;
    w.share(&o.alice, &o.folder, &o.bob, "viewer").await;
    w.settle(o.tenant).await;
    let same = vec![o.leaf.clone(); 10_000];
    decide(&w, &o.bob, &same[..100], true).await;
    let mut alone = decide(&w, &o.bob, &same, true).await;
    report("check cached one_at_a_time (H.2: 0.2 / 2)", &mut alone);
    let together = (0..8).map(|_| decide(&w, &o.bob, &same, true));
    let mut together: Vec<_> = join_all(together).await.into_iter().flatten().collect();
    report("check cached 8_at_once (H.2: 0.2 / 2)", &mut together);
    w.finish().await;
}

/// Token size after a chain of writes, and what a read with it costs, inline and as a handle. The
/// two limits are the ends of the range of the inline limit, so that every size is seen both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the documentation of `load`"]
async fn size_and_cost_of_consistency_tokens() {
    for limit in [4_096, 512] {
        let key = PolicyKey::ConsistencyContextInlineLimitBytes;
        let opts = unlimited(Opts::timed(1)).with(key, limit);
        let Some(w) = World::new(opts).await else {
            return;
        };
        let o = scn::org(&w).await;
        let mut files = Vec::new();
        for n in 0..100 {
            let file = w.file(&o.alice, &o.folder, &format!("f{n}")).await;
            files.push((own(&file), version(&file)));
        }
        w.settle(o.tenant).await;
        let handles = async || {
            let sql = "SELECT count(*) FROM snapshot_handles";
            w.count(DomainId::Authz, sql).await
        };
        // A client that starts without a token, and passes on what each answer brings.
        let mut token: Option<String> = None;
        let mut writes = Vec::new();
        for (n, (file, version)) in (1..).zip(&files) {
            let rename = patch(&format!("/resources/{file}"), json!({ "name": "new" }));
            let mut rename = if_match(rename, *version).idem(&new_id());
            if let Some(token) = &token {
                rename = after(rename, token);
            }
            let before = handles().await;
            let began = Instant::now();
            let done = w.with_token(0, &o.alice.token, rename).await.expect(200);
            writes.push(began.elapsed());
            let new = done.context().expect("the token of a write");
            if [1, 2, 5, 10, 20, 50, 100].contains(&n) {
                let stored = handles().await > before;
                let kind = if stored { "handle" } else { "inline" };
                let read = after(get(&format!("/resources/{file}")), &new);
                // The first one waits for the projection.
                let first = w.with_token(0, &o.alice.token, read.clone()).await;
                first.expect(200);
                let mut times = Vec::new();
                for _ in 0..100 {
                    let began = Instant::now();
                    let got = w.with_token(0, &o.alice.token, read.clone()).await;
                    got.expect(200);
                    times.push(began.elapsed());
                }
                let what = format!(
                    "context limit={limit} writes={n} bytes={} {kind}, reads with it",
                    new.len()
                );
                report(&what, &mut times);
                report(&format!("context limit={limit} writes"), &mut writes);
                writes.clear();
            }
            token = Some(new);
        }
        w.finish().await;
    }
}

/// How often the decision cache answers. One thread, because the recorder belongs to it.
#[tokio::test]
#[ignore = "load measurement; command in the documentation of `load`"]
async fn cache_hits_with_and_without_revocations() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _guard = metrics::set_default_local_recorder(&recorder);
    let Some(w) = World::new(unlimited(Opts::timed(1))).await else {
        return;
    };
    let o = scn::org(&w).await;
    let mut files = w.copies(o.tenant, &o.file, 99, false).await;
    files.push(o.file.clone());
    w.share(&o.alice, &o.folder, &o.bob, "viewer").await;
    w.settle(o.tenant).await;
    let lasts = Duration::from_secs(20);
    // In the same tenant, on a file that nobody here reads.
    for per_second in [0_u32, 1, 5] {
        let count = |result: &str| {
            let label = format!("result=\"{result}\"");
            value(&metrics, "cs_authz_decision_cache_total", &label)
        };
        let before = ["hit", "miss", "behind"].map(count);
        let end = Instant::now() + lasts;
        let next = AtomicUsize::new(0);
        let read = async || {
            let mut times = Vec::new();
            while Instant::now() < end {
                let file = &files[next.fetch_add(1, Ordering::SeqCst) % files.len()];
                let (may, took) = w.nodes[0].may_view(&o.bob, file).await;
                if may == Ok(true) {
                    times.push(took);
                }
                // A decision from the cache never waits, and this is the only thread.
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            times
        };
        let revoke = async {
            let mut done = 0;
            while per_second > 0 && Instant::now() < end {
                let began = Instant::now();
                let share = w.share(&o.alice, &o.leaf, &o.admin, "viewer").await;
                w.unshare(&o.alice, &o.leaf, &share).await.expect(200);
                done += 1;
                let every = Duration::from_secs(1) / per_second;
                tokio::time::sleep(every.saturating_sub(began.elapsed())).await;
            }
            done
        };
        let (readers, revoked) = tokio::join!(join_all((0..4).map(|_| read())), revoke);
        let after = ["hit", "miss", "behind"].map(count);
        let [hit, miss, behind] = [0, 1, 2].map(|n| after[n] - before[n]);
        let rate = f64::from(revoked) / lasts.as_secs_f64();
        let mut times: Vec<_> = readers.into_iter().flatten().collect();
        report(
            &format!("cache revocations_per_s={rate:.1}, checks"),
            &mut times,
        );
        // A `behind` is followed by a miss, so it is no further check. Writes are not from the
        // cache and are not counted here.
        record(&format!(
            "cache revocations_per_s={rate:.1} hits={hit} misses={miss} behind={behind} \
             hit_rate={:.3}",
            hit / (hit + miss)
        ));
    }
    w.finish().await;
}

/// `count` more members of the innermost group of `chain`, which starts with the outermost one,
/// written with SQL into the source and the projection.
async fn enlarge(w: &World, o: &scn::Org, chain: &[String], count: usize) {
    let tenant = o.tenant;
    let inner = chain.last().unwrap();
    let members: Vec<String> = (0..count).map(|_| new_id()).collect();
    for some in members.chunks(2_000) {
        let ids = format!("unnest('{{{}}}'::uuid[])", some.join(","));
        let direct = |table: &str| {
            format!(
                "INSERT INTO {table} (tenant_id, group_id, member_id, member_kind) \
                 SELECT '{tenant}', '{inner}', m, 'user' FROM {ids} AS m"
            )
        };
        w.exec(DomainId::Identity, &direct("group_members")).await;
        w.exec(DomainId::Authz, &direct("proj_group_members")).await;
        for group in chain {
            let closure = format!(
                "INSERT INTO proj_group_closure (tenant_id, group_id, member_id) \
                 SELECT '{tenant}', '{group}', m FROM {ids} AS m"
            );
            w.exec(DomainId::Authz, &closure).await;
        }
    }
    let newer = "membership_version = membership_version + 1";
    let own = format!("WHERE tenant_id = '{tenant}' AND group_id = '{inner}'");
    for (domain, table) in [
        (DomainId::Identity, "groups"),
        (DomainId::Authz, "proj_groups"),
    ] {
        let sql = format!("UPDATE {table} SET {newer} {own}");
        assert_eq!(w.exec(domain, &sql).await, 1);
    }
    let sql = format!(
        "UPDATE proj_groups SET closure_generation = closure_generation + 1 \
         WHERE tenant_id = '{tenant}' AND group_id = ANY('{{{}}}'::uuid[])",
        chain.join(",")
    );
    let groups = u64::try_from(chain.len()).unwrap();
    assert_eq!(w.exec(DomainId::Authz, &sql).await, groups);
}

/// Closures of up to 5,000 members are cached (§4.4), larger ones are asked from the database.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the documentation of `load`"]
async fn checks_through_large_nested_groups() {
    let Some(w) = World::new(unlimited(Opts::timed(1))).await else {
        return;
    };
    let o = scn::org(&w).await;
    for (depth, members) in [(1, 10), (1, 1_000), (2, 4_000), (2, 8_000), (16, 1_000)] {
        let mut chain: Vec<String> = Vec::new();
        for _ in 0..depth {
            let group = scn::group(&w, &o.admin, "g").await;
            if let Some(outer) = chain.last() {
                scn::join(&w, &o.admin, outer, "group", &group).await;
            }
            chain.push(group);
        }
        let member = w.user(o.tenant, &fx::uniq("member"), MEMBER).await;
        let inner = chain.last().unwrap();
        scn::join(&w, &o.admin, inner, "user", &member.id.to_string()).await;
        let folder = own(&w.folder(&o.alice, &o.space, &fx::uniq("shared")).await);
        scn::share_with_group(&w, &o.alice, &folder, &chain[0], "viewer").await;
        let file = own(&w.file(&o.alice, &folder, "f").await);
        w.settle(o.tenant).await;
        enlarge(&w, &o, &chain, members - 1).await;
        let files = w.copies(o.tenant, &file, 300, false).await;
        // The first check loads the closure.
        let what = format!("check groups depth={depth} members={members}");
        let mut first = decide(&w, &member, &[file], true).await;
        record(&format!(
            "{what} first_ms={:.1}",
            fx::ms(percentile(&mut first, 1.0))
        ));
        for (kind, user, may) in [
            ("fresh", &member, true),
            ("cached", &member, true),
            ("refused", &o.bob, false),
        ] {
            let mut times = decide(&w, user, &files, may).await;
            report(&format!("{what} {kind}"), &mut times);
        }
    }
    // What the SQL wrote is what the product would have made of it.
    assert_eq!(w.reconcile_projection().await, (0, 0));
    w.finish().await;
}

//! Measurements of contract §13 that need a budget from the TL: freshness sampling (§13.1 number
//! 17), activity churn, the hot spot of row 26-3 and number 6, and latencies. They assert only that
//! the work was done and write the numbers to `target/qa-m2-logs/measurements.txt`. The last test
//! asserts, but takes minutes.
//!
//! All are ignored. Run them alone, on an idle host with mains power, in release mode:
//! ```text
//! CS_REQUIRE_DB=1 CS_TEST_DATABASE_URL=… cargo test --release -p cs-qa-tests \
//!   --features m2-contract --test m2 -- --ignored --test-threads=1 load::
//! ```

use crate::fx::{
    self, MEMBER, Opts, R, U, World, delete, get, if_match, ms, new_id, patch, percentile, post,
    record,
};
use crate::scn::{self, own};
use cs_common::vector::DomainId;
use futures::future::join_all;
use serde_json::json;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const DOMAINS: [DomainId; 3] = [DomainId::Identity, DomainId::Resources, DomainId::Authz];

fn from_env(name: &str, default: usize) -> usize {
    let set = std::env::var(name).ok();
    set.map_or(default, |n| {
        n.parse().unwrap_or_else(|_| panic!("{name} is a number"))
    })
}

fn report(what: &str, times: &mut [Duration]) {
    assert!(!times.is_empty(), "{what}: nothing was measured");
    let [p50, p95, p99, max] = [0.5, 0.95, 0.99, 1.0].map(|part| ms(percentile(times, part)));
    record(&format!(
        "{what} n={} p50_ms={p50:.1} p95_ms={p95:.1} p99_ms={p99:.1} max_ms={max:.1}",
        times.len()
    ));
}

/// Statements that this world's databases have run, and the time they took in ms.
async fn statements(w: &World) -> (i64, i64) {
    let (mut calls, mut time) = (0, 0);
    for domain in DOMAINS {
        // The name of the time column depends on the version of PostgreSQL.
        let of = |column: &str| {
            format!(
                "SELECT coalesce(sum(({column})::float8), 0)::bigint \
                 FROM pg_stat_statements s, to_jsonb(s) j \
                 WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database())"
            )
        };
        calls += w.count(domain.clone(), &of("j->>'calls'")).await;
        let spent = of("coalesce(j->>'total_exec_time', j->>'total_time')");
        time += w.count(domain, &spent).await;
    }
    (calls, time)
}

/// `CS_QA_TENANTS` (default 50) tenants, each with one request every 5 s, so that all are sampled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the module documentation"]
async fn sampling_of_many_tenants() {
    let Some(w) = World::new(Opts::timed(1)).await else {
        return;
    };
    let count = from_env("CS_QA_TENANTS", 50);
    let mut users = Vec::new();
    for n in 0..count {
        let tenant = w.bare_tenant().await;
        users.push(w.user(tenant, &format!("user{n}"), MEMBER).await);
    }
    for user in &users {
        w.personal_space(user).await;
    }
    let interval = Duration::from_secs(20);
    let measure = async |active: &[U]| {
        let (calls, time) = statements(&w).await;
        let began = Instant::now();
        let mut stale = 0;
        while began.elapsed() < interval {
            let round = Instant::now();
            for user in active {
                let answer = w.with_token(0, &user.token, get("/spaces")).await;
                stale += usize::from(answer.status == 503);
            }
            let rest = Duration::from_secs(5).saturating_sub(round.elapsed());
            tokio::time::sleep(rest).await;
        }
        let seconds = began.elapsed().as_secs_f64();
        let (calls_after, time_after) = statements(&w).await;
        record(&format!(
            "sampling tenants={} statements_per_s={:.0} database_ms_per_s={:.0} refused={stale}",
            active.len(),
            (calls_after - calls) as f64 / seconds,
            (time_after - time) as f64 / seconds
        ));
    };
    // The window of §2.5 is 10 s: before each measurement, nothing is sampled any more.
    for part in [0, 1, count / 5, count] {
        tokio::time::sleep(Duration::from_secs(11)).await;
        measure(&users[..part]).await;
    }
    w.finish().await;
}

/// Create files for `time` with `writers` at once; each has its folder from `folders`.
async fn write_for(
    w: &World,
    user: &U,
    folders: &[String],
    writers: usize,
    time: Duration,
) -> Vec<Duration> {
    let times = Mutex::new(Vec::new());
    let end = Instant::now() + time;
    let one = async |n: usize| {
        while Instant::now() < end {
            let parent = &folders[n % folders.len()];
            let body = json!({ "parent_id": parent, "type": "drive.file", "name": "n" });
            let began = Instant::now();
            let request = post("/resources", body).idem(&new_id());
            let made: R = w.with_token(n % w.nodes.len(), &user.token, request).await;
            assert!([201, 202, 429].contains(&made.status), "{}", made.text());
            if made.status == 201 {
                fx::lock(&times).push(began.elapsed());
            }
        }
    };
    join_all((0..writers).map(one)).await;
    times.into_inner().unwrap()
}

/// Row 26-3: many writers in one folder against as many folders, while the folder itself is renamed
/// (the fence) and gets deeper (the height).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the module documentation"]
async fn one_folder_against_many() {
    let Some(w) = World::new(Opts::nodes(2)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let writers = from_env("CS_QA_WRITERS", 16);
    let mut folders = Vec::new();
    for n in 0..writers {
        folders.push(own(&w.folder(&o.alice, &o.space, &format!("f{n}")).await));
    }
    let time = Duration::from_secs(30);
    for round in 0..2 {
        let mut many = write_for(&w, &o.alice, &folders, writers, time).await;
        report(&format!("hot_spot many_folders round={round}"), &mut many);
        let mut one = write_for(&w, &o.alice, &folders[..1], writers, time).await;
        report(&format!("hot_spot one_folder round={round}"), &mut one);
        let over = AtomicBool::new(false);
        let (hot, below) = (&folders[0], Mutex::new(folders[0].clone()));
        let editing = async {
            let mut renames = Vec::new();
            while !over.load(Ordering::SeqCst) {
                let version = w.current(&o.alice, hot).await;
                let path = format!("/resources/{hot}");
                let rename = patch(&path, json!({ "name": fx::uniq("n") }));
                let began = Instant::now();
                w.by(&o.alice, if_match(rename, version)).await.expect(200);
                renames.push(began.elapsed());
                let parent = fx::lock(&below).clone();
                let deeper = own(&w.folder(&o.alice, &parent, "deeper").await);
                *fx::lock(&below) = deeper;
            }
            renames
        };
        let writing = async {
            let times = write_for(&w, &o.alice, &folders[..1], writers, time).await;
            over.store(true, Ordering::SeqCst);
            times
        };
        let (mut busy, mut renames) = tokio::join!(writing, editing);
        report(
            &format!("hot_spot one_folder_edited round={round}"),
            &mut busy,
        );
        report(
            &format!("hot_spot renames_of_it round={round}"),
            &mut renames,
        );
    }
    w.finish().await;
}

/// The poll of the activity rows, idle and under sustained writes (§2.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the module documentation"]
async fn activity_poll_under_writes() {
    let Some(w) = World::new(Opts::nodes(2)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let mut folders = Vec::new();
    for n in 0..8 {
        folders.push(own(&w.folder(&o.alice, &o.space, &format!("f{n}")).await));
    }
    let poll = async |time: Duration| {
        let (end, mut times) = (Instant::now() + time, Vec::new());
        while Instant::now() < end {
            times.push(w.poll_activity(DomainId::Resources).await);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        times
    };
    let mut idle = poll(Duration::from_secs(20)).await;
    report("activity_poll idle", &mut idle);
    // Each minute of churn leaves more dead rows behind.
    for minute in 0..from_env("CS_QA_MINUTES", 3) {
        let time = Duration::from_secs(60);
        let writing = write_for(&w, &o.alice, &folders, 8, time);
        let (writes, mut polls) = tokio::join!(writing, poll(time));
        record(&format!("activity_poll writes_in_minute={}", writes.len()));
        report(&format!("activity_poll minute={minute}"), &mut polls);
    }
    w.finish().await;
}

/// Number 6: a tenant takes back many shares while another one writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the module documentation"]
async fn mass_revocation_beside_another_tenant() {
    let Some(w) = World::new(Opts::timed(2)).await else {
        return;
    };
    let (a, b) = (scn::org(&w).await, scn::org(&w).await);
    let count = from_env("CS_QA_SHARES", 400);
    let mut shares = Vec::new();
    for n in 0..count {
        let folder = own(&w.folder(&a.alice, &a.space, &format!("f{n}")).await);
        let share = w.share(&a.alice, &folder, &a.bob, "viewer").await;
        shares.push(format!("/resources/{folder}/shares/{share}"));
    }
    w.settle(a.tenant).await;
    let folders = [b.folder.clone(), b.sub.clone()];
    let mut alone = write_for(&w, &b.alice, &folders, 4, Duration::from_secs(20)).await;
    report("mass_revocation other_tenant_alone", &mut alone);
    let next = AtomicUsize::new(0);
    let refused = AtomicUsize::new(0);
    let revoke = async |node: usize| {
        while let Some(path) = shares.get(next.fetch_add(1, Ordering::SeqCst)) {
            let request = delete(path).idem(&new_id());
            let done = w.with_token(node % 2, &a.alice.token, request).await;
            if done.status != 200 {
                refused.fetch_add(1, Ordering::SeqCst);
            }
        }
    };
    let revoking = async {
        let began = Instant::now();
        join_all((0..8).map(revoke)).await;
        w.settle(a.tenant).await;
        began.elapsed()
    };
    let writing = write_for(&w, &b.alice, &folders, 4, Duration::from_secs(20));
    let (took, mut beside) = tokio::join!(revoking, writing);
    record(&format!(
        "mass_revocation shares={count} not_done={} applied_after_ms={:.0}",
        refused.load(Ordering::SeqCst),
        ms(took)
    ));
    report("mass_revocation other_tenant_beside", &mut beside);
    w.finish().await;
}

/// The latencies of App. H.2 that M2 has, on this host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the module documentation"]
async fn latencies() {
    let Some(w) = World::new(Opts::timed(1)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let folder = own(&w.folder(&o.alice, &o.space, "Many").await);
    let (mut create, mut files) = (Vec::new(), Vec::new());
    for n in 0..200 {
        let began = Instant::now();
        files.push(own(&w.file(&o.alice, &folder, &format!("f{n:03}")).await));
        create.push(began.elapsed());
    }
    w.share(&o.alice, &folder, &o.bob, "viewer").await;
    w.settle(o.tenant).await;
    let read = async |path: String| {
        let began = Instant::now();
        w.with_token(0, &o.bob.token, get(&path)).await.expect(200);
        began.elapsed()
    };
    let (mut cold, mut warm, mut pages, mut renames) = (vec![], vec![], vec![], vec![]);
    for file in &files {
        cold.push(read(format!("/resources/{file}")).await);
    }
    for file in &files {
        warm.push(read(format!("/resources/{file}")).await);
    }
    for _ in 0..50 {
        pages.push(read(format!("/resources/{folder}/children?page_size=100")).await);
    }
    for file in &files {
        let rename = patch(&format!("/resources/{file}"), json!({ "name": "new" }));
        let began = Instant::now();
        w.by(&o.alice, if_match(rename, 1)).await.expect(200);
        renames.push(began.elapsed());
    }
    report("latency create", &mut create);
    report("latency read_first", &mut cold);
    report("latency read_again", &mut warm);
    report("latency page_of_100", &mut pages);
    report("latency rename", &mut renames);
    w.finish().await;
}

/// §7.2 and §7.4 at the limit: 256 levels, and a creation against a move that both fit alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "takes minutes, because it creates 256 levels; command in the module documentation"]
async fn nothing_gets_deeper_than_the_limit() {
    let Some(w) = World::new(Opts::nodes(2)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let mut chain = vec![o.space.clone()];
    let refused = loop {
        let parent = chain.last().unwrap();
        let made = w.create(&o.alice, parent, "drive.folder", "d").await;
        if made.status != 201 {
            break made;
        }
        chain.push(made.id());
        assert!(chain.len() < 300, "there is no limit");
    };
    refused.refused(400, "invalid_request", "depth_limit");
    // The last level is kept for what is no container.
    assert_eq!(chain.len() - 1, 255);
    w.file(&o.alice, &chain[255], "leaf").await;
    let depth = format!(
        "WITH RECURSIVE walk(parent, depth) AS ( \
         SELECT parent_id, 0 FROM resources WHERE tenant_id = '{0}' AND state <> 'purged' \
         UNION ALL SELECT r.parent_id, depth + 1 FROM walk \
         JOIN resources r ON r.tenant_id = '{0}' AND r.resource_id = walk.parent \
         WHERE depth < 300) SELECT max(depth)::bigint FROM walk WHERE parent IS NULL",
        o.tenant
    );
    for round in 0..8 {
        // Three levels that fit below level 251, and a fourth that does not.
        let top = w.folder(&o.alice, &o.space, &format!("top {round}")).await;
        let mut last = own(&top);
        for _ in 0..3 {
            last = own(&w.folder(&o.alice, &last, "below").await);
        }
        let path = format!("/resources/{}/move", fx::id(&top));
        let to = json!({ "parent_id": chain[251] });
        let moving = if_match(post(&path, to), fx::version(&top)).idem(&new_id());
        let body = json!({ "parent_id": last, "type": "drive.folder", "name": "one more" });
        let creating = post("/resources", body).idem(&new_id());
        let (moved, made) = tokio::join!(
            w.with_token(0, &o.alice.token, moving),
            w.with_token(1, &o.alice.token, creating)
        );
        record(&format!(
            "depth_race move={} create={}",
            moved.status, made.status
        ));
        assert!(
            !(moved.status == 200 && made.status == 201),
            "both were done"
        );
        let deepest = w.count(DomainId::Resources, &depth).await;
        assert!(deepest <= 256, "{deepest} levels");
    }
    w.finish().await;
}

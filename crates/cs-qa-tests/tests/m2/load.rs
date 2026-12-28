//! Measurements of contract §13 against the budgets of the TL for the development host: freshness
//! sampling (§13.1 number 17), activity churn, the hot spot of row 26-3 and number 6, and latencies.
//! They write the numbers to `target/qa-m2-logs/measurements.txt`; those with a budget fail when it
//! is missed. The last test has no budget, but takes minutes. The evidence that §3.1 asks for (row
//! 26-6) is in `decisions`, and what the provisional values of §11 need in `folders`.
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
use crate::m1fx::Req;
use crate::scn::{self, own};
use cs_common::config::PolicyKey;
use cs_common::vector::DomainId;
use futures::future::join_all;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

mod decisions;
mod folders;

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
        "{what} n={} p50_ms={p50:.3} p95_ms={p95:.3} p99_ms={p99:.3} max_ms={max:.3}",
        times.len()
    ));
}

/// Record a number next to its budget. A miss fails the test at its end, after everything has been
/// measured.
fn judge(what: &str, value: f64, budget: f64) -> bool {
    let kept = value <= budget;
    let verdict = if kept { "kept" } else { "MISSED" };
    record(&format!(
        "budget {what}: {value:.2}, allowed {budget:.2}: {verdict}"
    ));
    kept
}

/// What the statements of the freshness sampling (§2.5) cost since the last reset.
#[derive(Default)]
struct Sampling {
    calls: i64,
    exec_ms: i64,
    /// The worst p99 of one of the statements, from the database's own histogram.
    p99_ms: f64,
}

/// The heads of the sources, the applied positions, and the epochs.
const SAMPLED: [(DomainId, &str); 4] = [
    (DomainId::Identity, "outbox_counters"),
    (DomainId::Resources, "outbox_counters"),
    (DomainId::Authz, "applied_positions"),
    (DomainId::Authz, "authz_epochs"),
];

async fn forget_statements(w: &World) {
    for domain in DOMAINS {
        let sql = "SELECT count(*) FROM (SELECT pg_stat_statements_reset(0, oid) FROM pg_database \
                   WHERE datname = current_database()) r";
        w.count(domain, sql).await;
    }
}

async fn sampling(w: &World) -> Sampling {
    let mut all = Sampling::default();
    for (domain, table) in SAMPLED {
        let of = |column: &str| {
            format!(
                "SELECT coalesce({column}, 0)::bigint FROM pg_stat_statements \
                 WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) \
                 AND query ~ 'SELECT.*FROM {table} .*= ANY' AND query !~ 'pg_stat_statements'"
            )
        };
        let calls = w.count(domain.clone(), &of("sum(calls)")).await;
        let spent = w.count(domain.clone(), &of("sum(total_exec_time)")).await;
        let p99 = of("max(yb_get_percentile(yb_latency_histogram, 99)) * 1000");
        let p99 = w.count(domain, &p99).await as f64 / 1_000.0;
        record(&format!(
            "sampling statement={table} calls={calls} exec_ms={spent} p99_ms={p99:.1}"
        ));
        all.calls += calls;
        all.exec_ms += spent;
        all.p99_ms = all.p99_ms.max(p99);
    }
    all
}

/// CPU time in seconds of the database's server and backends, by process. The database runs on
/// this host; what else uses it is in here too.
fn database_cpu() -> HashMap<u32, f64> {
    let mut all = HashMap::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse().ok()) else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        if !(stat.contains("(yb-tserver)") || stat.contains("(postgres)")) {
            continue;
        }
        let rest = &stat[stat.rfind(')').unwrap() + 2..];
        let fields: Vec<&str> = rest.split(' ').collect();
        let ticks: f64 = fields[11].parse::<f64>().unwrap() + fields[12].parse::<f64>().unwrap();
        // USER_HZ is 100 on Linux.
        all.insert(pid, ticks / 100.0);
    }
    all
}

/// Cores used between two readings, by the processes that are in both.
fn cores(before: &HashMap<u32, f64>, after: &HashMap<u32, f64>, seconds: f64) -> f64 {
    let used = after
        .iter()
        .filter_map(|(pid, now)| before.get(pid).map(|then| now - then));
    used.sum::<f64>() / seconds
}

/// One request for each of `users` every 5 s, so that their tenants stay sampled; four at once.
/// Returns how many were refused as stale.
async fn keep_active(w: &World, users: &[&U], time: Duration) -> usize {
    let refused = AtomicUsize::new(0);
    let end = Instant::now() + time;
    while Instant::now() < end {
        let round = Instant::now();
        let next = AtomicUsize::new(0);
        let ask = async || {
            while let Some(user) = users.get(next.fetch_add(1, Ordering::SeqCst)) {
                let answer = w.with_token(0, &user.token, get("/spaces")).await;
                refused.fetch_add(usize::from(answer.status == 503), Ordering::SeqCst);
            }
        };
        tokio::join!(ask(), ask(), ask(), ask());
        let pause = Duration::from_secs(5).saturating_sub(round.elapsed());
        tokio::time::sleep(pause.min(end.saturating_duration_since(Instant::now()))).await;
    }
    refused.load(Ordering::SeqCst)
}

/// Poll the activity rows of the resources domain as the updater does.
async fn poll_for(w: &World, time: Duration) -> Vec<Duration> {
    let (end, mut times) = (Instant::now() + time, Vec::new());
    while Instant::now() < end {
        times.push(w.poll_activity(DomainId::Resources).await);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    times
}

/// §13 `[R32]`, `[R38]`: `CS_QA_TENANTS` (default 200) active tenants at one process; then the
/// activity poll under sustained writes for `CS_QA_MINUTES` (default 3), next to that load.
///
/// The CPU of the sampling is what remains when the same requests come from one tenant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the module documentation"]
async fn sampling_and_activity_stay_within_their_budgets() {
    let Some(w) = World::new(Opts::timed(1)).await else {
        return;
    };
    let count = from_env("CS_QA_TENANTS", 200);
    let mut users = Vec::new();
    for n in 0..count {
        let tenant = w.bare_tenant().await;
        users.push(w.user(tenant, &format!("user{n}"), MEMBER).await);
    }
    for user in &users {
        w.personal_space(user).await;
    }
    let time = Duration::from_secs(60);
    let nobody: Vec<&U> = Vec::new();
    let one = vec![&users[0]];
    let one_as_many: Vec<&U> = users.iter().map(|_| &users[0]).collect();
    let all: Vec<&U> = users.iter().collect();
    let phases = [
        ("nobody", &nobody),
        ("one_tenant", &one),
        ("one_tenant_with_all_requests", &one_as_many),
        ("all_tenants", &all),
        ("nobody_again", &nobody),
    ];
    let mut used = Vec::new();
    let mut sampled = Sampling::default();
    for (phase, active) in phases {
        // The window of §2.5 is 10 s: after it, nothing is sampled any more.
        tokio::time::sleep(Duration::from_secs(11)).await;
        forget_statements(&w).await;
        let (began, before) = (Instant::now(), database_cpu());
        let refused = keep_active(&w, active, time).await;
        let seconds = began.elapsed().as_secs_f64();
        let cpu = cores(&before, &database_cpu(), seconds);
        let cost = sampling(&w).await;
        record(&format!(
            "sampling phase={phase} tenants={count} seconds={seconds:.0} refused={refused} \
             queries_per_s={:.1} exec_ms_per_s={:.1} p99_ms={:.1} database_cores={cpu:.3}",
            cost.calls as f64 / seconds,
            cost.exec_ms as f64 / seconds,
            cost.p99_ms
        ));
        used.push(cpu);
        if phase == "all_tenants" {
            sampled = cost;
        }
    }
    assert!(sampled.calls > 0, "the sampling statements were not found");
    let mut kept = judge("sampling query p99 ms", sampled.p99_ms, 100.0);
    // Two idle phases tell how exact the CPU numbers are.
    let noise = (used[0] - used[4]).abs();
    let cpu = (used[3] - used[2]) + (used[1] - (used[0] + used[4]) / 2.0);
    record(&format!("sampling cpu_cores={cpu:.3} noise={noise:.3}"));
    if noise < 0.025 {
        kept &= judge("sampling % of a database core", cpu * 100.0, 5.0);
    } else {
        let rate = sampled.calls as f64 / time.as_secs_f64();
        kept &= judge("sampling queries/s (CPU too noisy)", rate, 10.0);
    }

    let o = scn::org(&w).await;
    let mut folders = Vec::new();
    for n in 0..8 {
        folders.push(own(&w.folder(&o.alice, &o.space, &format!("f{n}")).await));
    }
    let mut quiet = poll_for(&w, Duration::from_secs(20)).await;
    report("activity_poll quiet", &mut quiet);
    // Each minute of churn leaves more dead rows behind.
    for minute in 0..from_env("CS_QA_MINUTES", 3) {
        forget_statements(&w).await;
        let (writes, mut polls, refused) = tokio::join!(
            write_for(&w, &o.alice, &folders, 8, time),
            poll_for(&w, time),
            keep_active(&w, &all, time)
        );
        let beside = sampling(&w).await.p99_ms;
        record(&format!(
            "activity_poll minute={minute} writes={} refused={refused} sampling_p99_ms={beside:.1}",
            writes.len()
        ));
        report(&format!("activity_poll minute={minute}"), &mut polls);
        let p99 = ms(percentile(&mut polls, 0.99));
        kept &= judge(
            &format!("activity poll p99 ms, minute {minute}"),
            p99,
            100.0,
        );
    }
    w.finish().await;
    assert!(kept, "a budget was missed, see the lines above");
}

/// As many requests as the ranges of §11 allow, for what is not about the limits.
pub fn unlimited(opts: Opts) -> Opts {
    opts.with(PolicyKey::RateLimitWritesPerCallerPerMin, 6_000)
        .with(PolicyKey::RateLimitWritesPerTenantPerMin, 60_000)
        .with(PolicyKey::RateLimitListingsPerCallerPerMin, 12_000)
        .with(PolicyKey::RateLimitListingsPerTenantPerMin, 120_000)
        .with(PolicyKey::RateLimitLinkOpenPerSourcePerMin, 1_000)
}

/// Create files for `time` with `writers` at once; each has its folder from `folders`. What is refused
/// because the projection is behind goes on record.
async fn write_for(
    w: &World,
    user: &U,
    folders: &[String],
    writers: usize,
    time: Duration,
) -> Vec<Duration> {
    let (times, refused) = (Mutex::new(Vec::new()), Mutex::new(Vec::new()));
    let began = Instant::now();
    let end = began + time;
    let one = async |n: usize| {
        while Instant::now() < end {
            let parent = &folders[n % folders.len()];
            let body = json!({ "parent_id": parent, "type": "drive.file", "name": "n" });
            let asked = Instant::now();
            let request = post("/resources", body).idem(&new_id());
            let made: R = w.with_token(n % w.nodes.len(), &user.token, request).await;
            match made.status {
                201 => fx::lock(&times).push(asked.elapsed()),
                202 | 429 => {}
                503 => {
                    fx::lock(&refused).push(ms(began.elapsed()));
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                _ => panic!("{}", made.text()),
            }
        }
    };
    join_all((0..writers).map(one)).await;
    let refused = refused.into_inner().unwrap();
    if let (Some(first), Some(last)) = (refused.first(), refused.last()) {
        record(&format!(
            "refused while writing: {} of {writers} writers, from {first:.0} to {last:.0} ms",
            refused.len()
        ));
    }
    times.into_inner().unwrap()
}

/// How many changes a second the projection applies, and how far it is behind while `CS_QA_WRITERS`
/// (default 4, 8 and 16) create files. More than L_p behind, the tenant is refused (§2.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the module documentation"]
async fn the_projection_beside_many_writers() {
    let Some(w) = World::new(unlimited(Opts::timed(1))).await else {
        return;
    };
    let o = scn::org(&w).await;
    let set = from_env("CS_QA_WRITERS", 0);
    let writers = if set > 0 { vec![set] } else { vec![4, 8, 16] };
    let heads = format!(
        "SELECT coalesce(sum(next_sequence - 1), 0)::bigint FROM outbox_counters \
         WHERE tenant_id = '{}'",
        o.tenant
    );
    let applied = format!(
        "SELECT coalesce(sum(sequence), 0)::bigint FROM applied_positions \
         WHERE tenant_id = '{}' AND source_domain = 'resources'",
        o.tenant
    );
    for writers in writers {
        w.settle(o.tenant).await;
        let folders = [o.folder.clone(), o.sub.clone()];
        let over = AtomicBool::new(false);
        let reasons: Mutex<HashMap<String, usize>> = Mutex::default();
        let before = w.count(DomainId::Authz, &applied).await;
        let began = Instant::now();
        let writing = async {
            let one = async |n: usize| {
                let mut made = 0;
                while began.elapsed() < Duration::from_secs(20) {
                    let body = json!({
                        "parent_id": folders[n % 2], "type": "drive.file", "name": "n",
                    });
                    let request = post("/resources", body).idem(&new_id());
                    let got = w.with_token(0, &o.alice.token, request).await;
                    match got.status {
                        201 => made += 1,
                        _ => {
                            let reason = got.body["errors"][0]["code"].as_str();
                            let reason = reason.unwrap_or(got.body["code"].as_str().unwrap_or("?"));
                            *fx::lock(&reasons).entry(reason.to_owned()).or_insert(0) += 1;
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
                made
            };
            let made: usize = join_all((0..writers).map(one)).await.into_iter().sum();
            over.store(true, Ordering::SeqCst);
            (made, began.elapsed())
        };
        let watching = async {
            let mut worst = Duration::ZERO;
            while !over.load(Ordering::SeqCst) {
                let head = w.count(DomainId::Resources, &heads).await;
                let seen = Instant::now();
                while w.count(DomainId::Authz, &applied).await < head {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                worst = worst.max(seen.elapsed());
            }
            worst
        };
        let ((made, wrote), worst) = tokio::join!(writing, watching);
        w.settle(o.tenant).await;
        let events = w.count(DomainId::Authz, &applied).await - before;
        record(&format!(
            "projection writers={writers} created_per_s={:.0} refused={:?} events_per_s={:.0} \
             behind_ms={:.0}",
            made as f64 / wrote.as_secs_f64(),
            fx::lock(&reasons),
            events as f64 / began.elapsed().as_secs_f64(),
            ms(worst)
        ));
    }
    w.finish().await;
}

/// The longest time a transaction waited for each row, until `over`. Looks every 50 ms, so a wait
/// may have been that much longer, and a shorter one may be missed.
async fn lock_waits(w: &World, over: &AtomicBool) -> HashMap<String, Duration> {
    // Without the setting, the view leaves out the locks of transactions younger than a second.
    let sql = "SELECT coalesce(c.relname, '?') || ' ' || coalesce(l.ybdetails->'keyrangedetails', \
               l.ybdetails)::text || ' | ' || \
               (extract(epoch FROM clock_timestamp() - l.waitstart) * 1000)::bigint \
               FROM pg_locks l LEFT JOIN pg_class c ON c.oid = l.relation \
               WHERE NOT l.granted AND l.waitstart IS NOT NULL \
               AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())";
    let mut longest: HashMap<String, Duration> = HashMap::new();
    while !over.load(Ordering::SeqCst) {
        for line in w
            .texts_with("SET LOCAL yb_locks_min_txn_age = 0", sql)
            .await
        {
            let (row, waited) = line.rsplit_once(" | ").unwrap();
            let waited = Duration::from_millis(waited.parse().unwrap_or(0));
            let known = longest.entry(row.to_owned()).or_default();
            *known = waited.max(*known);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    longest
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
    let (hot, below) = (&folders[0], Mutex::new(folders[0].clone()));
    // The same edits run beside both loads.
    let edited = async |parents: &[String], what: &str| {
        let over = AtomicBool::new(false);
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
            let times = write_for(&w, &o.alice, parents, writers, time).await;
            over.store(true, Ordering::SeqCst);
            times
        };
        let (mut writes, mut renames, waits) =
            tokio::join!(writing, editing, lock_waits(&w, &over));
        report(&format!("hot_spot {what}"), &mut writes);
        report(&format!("hot_spot {what}, renames"), &mut renames);
        let mut waits: Vec<_> = waits.into_iter().collect();
        waits.sort_by_key(|(_, waited)| std::cmp::Reverse(*waited));
        for (row, waited) in waits.iter().take(5) {
            record(&format!(
                "hot_spot {what}, waited_ms={:.0} for {row}",
                ms(*waited)
            ));
        }
        let longest = waits.first().map_or(0.0, |(_, waited)| ms(*waited));
        (ms(percentile(&mut writes, 0.99)), longest)
    };
    let mut kept = true;
    for round in 0..2 {
        let (many, _) = edited(&folders, &format!("many_folders round={round}")).await;
        let (one, longest) = edited(&folders[..1], &format!("one_folder round={round}")).await;
        kept &= judge("one folder: p99 / p99 of many folders", one / many, 5.0);
        kept &= judge("one folder: longest row wait / p99", longest / one, 0.5);
    }
    w.finish().await;
    assert!(kept, "a budget was missed, see the lines above");
}

/// How long a change of a folder waits for `CS_QA_WRITERS` (default 16) who create files in it:
/// taking back a share must not wait for a gap between them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the module documentation"]
async fn changes_of_a_busy_folder() {
    let Some(w) = World::new(unlimited(Opts::timed(1))).await else {
        return;
    };
    let o = scn::org(&w).await;
    let writers = from_env("CS_QA_WRITERS", 16);
    let folders = [o.folder.clone()];
    let mut shares = Vec::new();
    for _ in 0..20 {
        let user = w.user(o.tenant, &fx::uniq("user"), MEMBER).await;
        shares.push(w.share(&o.alice, &o.folder, &user, "viewer").await);
    }
    w.settle(o.tenant).await;
    let changing = async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let began = Instant::now();
        let mut revokes = Vec::new();
        for share in &shares {
            let path = format!("/resources/{}/shares/{share}", o.folder);
            let asked = Instant::now();
            w.by(&o.alice, delete(&path)).await.expect(200);
            revokes.push(asked.elapsed());
            if began.elapsed() > Duration::from_secs(50) {
                break;
            }
        }
        revokes
    };
    let began = Instant::now();
    let watching = async {
        let positions = |table: &str, column: &str, only: &str| {
            format!(
                "SELECT partition || ':' || {column} FROM {table} WHERE tenant_id = '{}' {only}",
                o.tenant
            )
        };
        let heads = positions("outbox_counters", "(next_sequence - 1)", "");
        let applied = positions(
            "applied_positions",
            "sequence",
            "AND source_domain = 'resources'",
        );
        let parse = |rows: Vec<String>| -> HashMap<i32, i64> {
            let one = |row: &String| {
                let (partition, at) = row.split_once(':').unwrap();
                (partition.parse().unwrap(), at.parse().unwrap())
            };
            rows.iter().map(one).collect()
        };
        while began.elapsed() < Duration::from_secs(20) {
            let head = parse(w.texts(DomainId::Resources, &heads).await);
            let applied = parse(w.texts(DomainId::Authz, &applied).await);
            let mut behind: Vec<(i64, i32)> = head
                .iter()
                .map(|(p, at)| (at - applied.get(p).copied().unwrap_or(0), *p))
                .collect();
            behind.sort_unstable();
            eprintln!("BEHIND {:.0} {behind:?}", ms(began.elapsed()));
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    };
    let writing = write_for(&w, &o.alice, &folders, writers, Duration::from_secs(20));
    let (mut revokes, mut writes, ()) = tokio::join!(changing, writing, watching);
    report(
        &format!("busy_folder writers={writers} creations"),
        &mut writes,
    );
    report(
        &format!("busy_folder writers={writers} revoke_share"),
        &mut revokes,
    );
    w.finish().await;
}

/// Number 6: a tenant takes back many shares while another one writes. The p99 of the other one
/// stays within the bound of row 26-3: five times its p99 alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the module documentation"]
async fn mass_revocation_beside_another_tenant() {
    let Some(w) = World::new(unlimited(Opts::timed(2))).await else {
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
    let [alone, beside] = [&mut alone, &mut beside].map(|times| ms(percentile(times, 0.99)));
    let refused = refused.load(Ordering::SeqCst);
    assert_eq!(refused, 0, "not a mass revocation");
    let kept = judge(
        "mass revocation: the other tenant's p99 / its p99 alone",
        beside / alone,
        5.0,
    );
    w.finish().await;
    assert!(kept, "a budget was missed, see the lines above");
}

/// §2.5 (rev 25): a stuck tenant is refused alone. Many clients ask for it once a second and wait
/// for its first sample to be applied; another tenant on the same node must not notice. The same
/// clients ask before that, while nothing is stuck, so a host that is too slow shows itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the module documentation"]
async fn waiting_for_a_stuck_tenant_beside_another_one() {
    let Some(w) = World::new(Opts::timed(1)).await else {
        return;
    };
    let (a, b) = (scn::org(&w).await, scn::org(&w).await);
    let share = w.share(&a.alice, &a.file, &a.bob, "viewer").await;
    w.settle(a.tenant).await;
    w.settle(b.tenant).await;
    let clients = from_env("CS_QA_WAITING", 200);
    let lasts = Duration::from_secs(15);
    let ask = async |token: &str, id: &str, every: Duration| {
        let end = Instant::now() + lasts;
        let mut answers = Vec::new();
        while Instant::now() < end {
            let asked = Instant::now();
            let got = w.with_token(0, token, get(&format!("/resources/{id}")));
            let status = got.await.status;
            answers.push((status, asked.elapsed()));
            tokio::time::sleep(every.saturating_sub(asked.elapsed())).await;
        }
        answers
    };
    let run = async |what: &str| {
        let crowd = (0..clients).map(|_| ask(&a.bob.token, &a.file, Duration::from_secs(1)));
        let neighbour = ask(&b.alice.token, &b.file, Duration::from_millis(50));
        let (crowd, neighbour) = tokio::join!(join_all(crowd), neighbour);
        let crowd: Vec<_> = crowd.into_iter().flatten().collect();
        for (who, answers) in [("crowd", &crowd), ("neighbour", &neighbour)] {
            let mut times: Vec<_> = answers.iter().map(|answer| answer.1).collect();
            let ok = answers.iter().filter(|answer| answer.0 == 200).count();
            report(
                &format!("{what} clients={clients} {who} ok={ok}"),
                &mut times,
            );
        }
        (crowd, neighbour)
    };
    let refused = |answers: &[(u16, Duration)]| answers.iter().filter(|a| a.0 != 200).count();

    let (crowd, neighbour) = run("nothing_stuck").await;
    assert_eq!(
        (refused(&crowd), refused(&neighbour)),
        (0, 0),
        "the host is too slow for this measurement"
    );
    crate::stale::stick_a_revocation(&w, &a, &share).await;
    // Until the node has forgotten the tenant.
    tokio::time::sleep(Duration::from_secs(13)).await;
    let (crowd, neighbour) = run("stuck").await;
    let node = w.nodes[0].stale();
    w.finish().await;
    assert_eq!(refused(&crowd), crowd.len(), "a stuck tenant was served");
    assert_eq!(refused(&neighbour), 0, "the other tenant was refused");
    assert_eq!(node, None, "the whole node is stale");
}

/// The latencies of App. H.2 that M2 has as whole requests, on this host. The check alone is in
/// [`decisions`], the propagation of revocations in `revocation`. The targets are for the reference
/// cluster and belong to M8, so nothing is judged here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the module documentation"]
async fn latencies() {
    let Some(w) = World::new(unlimited(Opts::timed(1))).await else {
        return;
    };
    let o = scn::org(&w).await;
    let folder = own(&w.folder(&o.alice, &o.space, "Many").await);
    let other = own(&w.folder(&o.alice, &o.space, "Other").await);
    let (mut create, mut files, mut versions) = (vec![], vec![], vec![]);
    for n in 0..200 {
        let began = Instant::now();
        let file = w.file(&o.alice, &folder, &format!("f{n:03}")).await;
        create.push(began.elapsed());
        versions.push(fx::version(&file));
        files.push(own(&file));
    }
    w.share(&o.alice, &folder, &o.bob, "viewer").await;
    w.settle(o.tenant).await;
    let read = async |path: String| {
        let began = Instant::now();
        w.with_token(0, &o.bob.token, get(&path)).await.expect(200);
        began.elapsed()
    };
    let (mut cold, mut warm, mut pages) = (vec![], vec![], vec![]);
    for file in &files {
        cold.push(read(format!("/resources/{file}")).await);
    }
    for file in &files {
        warm.push(read(format!("/resources/{file}")).await);
    }
    for _ in 0..50 {
        pages.push(read(format!("/resources/{folder}/children?page_size=100")).await);
    }
    report("latency create", &mut create);
    report("latency read_first (H.2: 5 / 25)", &mut cold);
    report("latency read_again (H.2: 5 / 25)", &mut warm);
    report("latency page_of_100 (H.2: 15 / 80)", &mut pages);

    let mut all: HashMap<&str, Vec<Duration>> = HashMap::new();
    let mut timed = async |what: &'static str, request: Req| {
        let began = Instant::now();
        let done = w.by(&o.alice, request).await;
        all.entry(what).or_default().push(began.elapsed());
        assert!(done.is_ok(), "{what}: {}", done.text());
        done
    };
    for (file, version) in files.iter().zip(versions) {
        let path = format!("/resources/{file}");
        let rename = patch(&path, json!({ "name": "new" }));
        let done = timed("rename", if_match(rename, version)).await;
        let to = post(&format!("{path}/move"), json!({ "parent_id": other }));
        timed("move", if_match(to, done.version())).await;
        let body = json!({ "subject": o.admin.subject(), "role": "viewer" });
        let share = timed("share", post(&format!("{path}/shares"), body)).await;
        let path = format!("{path}/shares/{}", share.id());
        timed("role_change", patch(&path, json!({ "role": "editor" }))).await;
        timed("revoke", delete(&path)).await;
    }
    for what in ["rename", "move", "share", "role_change", "revoke"] {
        let times = all.get_mut(what).expect("measured");
        report(&format!("latency {what} (H.2: 15 / 60)"), times);
    }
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
    // The space is level 1, and level 256 is kept for what is no container.
    assert_eq!(chain.len(), 255);
    w.file(&o.alice, &chain[254], "leaf").await;
    let depth = format!(
        "WITH RECURSIVE walk(parent, depth) AS ( \
         SELECT parent_id, 1 FROM resources WHERE tenant_id = '{0}' AND state <> 'purged' \
         UNION ALL SELECT r.parent_id, depth + 1 FROM walk \
         JOIN resources r ON r.tenant_id = '{0}' AND r.resource_id = walk.parent \
         WHERE depth < 300) SELECT max(depth)::bigint FROM walk WHERE parent IS NULL",
        o.tenant
    );
    assert_eq!(w.count(DomainId::Resources, &depth).await, 256);
    for round in 0..8 {
        // Three levels that fit below level 252, and a fourth that does not.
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

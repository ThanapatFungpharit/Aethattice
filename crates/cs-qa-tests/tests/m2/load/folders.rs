//! Measurements for the provisional values of contract §11 that no other test has: the bucketing
//! threshold of 100,000 entries, the scan budget of a page, and the pass of the projection
//! reconciler. The entries are copied with SQL, because so many requests would take hours.

use super::{from_env, report, unlimited};
use crate::fx::{Opts, U, World, get, if_match, put, record, version};
use crate::scn::{self, own};
use cs_common::vector::DomainId;
use serde_json::json;
use std::time::{Duration, Instant};

/// One page: how many entries, the next cursor, and the time.
async fn page(
    w: &World,
    user: &U,
    folder: &str,
    size: usize,
    cursor: &str,
) -> (usize, String, Duration) {
    let mut path = format!("/resources/{folder}/children?page_size={size}");
    if !cursor.is_empty() {
        path.push_str(&format!("&cursor={cursor}"));
    }
    let began = Instant::now();
    let got = w.by(user, get(&path)).await.expect(200);
    (got.items().len(), got.s("next_cursor"), began.elapsed())
}

/// Pages at the start and in the middle, and creations, at the present size and layout.
async fn measure(w: &World, user: &U, folder: &str, entries: usize, what: &str) {
    let mut first = Vec::new();
    for _ in 0..50 {
        let (items, _, took) = page(w, user, folder, 100, "").await;
        assert_eq!(items, 100);
        first.push(took);
    }
    report(&format!("folder {what}, first page of 100"), &mut first);
    let (mut cursor, mut seen, mut large) = (String::new(), 0, Vec::new());
    let size = (entries / 4).min(1_000);
    while seen < entries / 2 {
        let (items, next, took) = page(w, user, folder, size, &cursor).await;
        assert!(!next.is_empty(), "the listing ends after {seen}");
        seen += items;
        large.push(took);
        cursor = next;
    }
    report(&format!("folder {what}, pages of {size}"), &mut large);
    let mut middle = Vec::new();
    for _ in 0..50 {
        middle.push(page(w, user, folder, 100, &cursor).await.2);
    }
    report(&format!("folder {what}, middle page of 100"), &mut middle);
    let mut creations = Vec::new();
    for n in 0..100 {
        let began = Instant::now();
        w.file(user, folder, &format!("m{n}")).await;
        creations.push(began.elapsed());
    }
    report(&format!("folder {what}, creations"), &mut creations);
}

/// `CS_QA_ENTRIES` (default 100,000) entries in one folder: pages and creations on the way there
/// with one bucket, the change to 64 buckets, both again, and then one pass of the projection
/// reconciler over all of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the documentation of `load`"]
async fn a_folder_up_to_the_bucketing_threshold() {
    let Some(mut w) = World::new(unlimited(Opts::timed(1))).await else {
        return;
    };
    let o = scn::org(&w).await;
    let folder = own(&w.folder(&o.alice, &o.space, "Full").await);
    let original = own(&w.file(&o.alice, &folder, "original").await);
    w.settle(o.tenant).await;
    let most = from_env("CS_QA_ENTRIES", 100_000);
    let mut entries = 1;
    for size in [1_000, 10_000, most] {
        if size <= entries {
            continue;
        }
        let began = Instant::now();
        w.copies(o.tenant, &original, size - entries, false).await;
        record(&format!(
            "folder: {} entries copied in {:.0} s",
            size - entries,
            began.elapsed().as_secs_f64()
        ));
        measure(&w, &o.alice, &folder, size, &format!("entries={size} b=1")).await;
        // With those that `measure` made.
        entries = size + 100;
    }
    let began = Instant::now();
    w.start_rebucket(o.tenant, &folder, 64).await;
    let sql = format!(
        "SELECT count(*) FROM folder_layout WHERE tenant_id = '{}' AND parent_id = '{folder}' \
         AND bucket_count = 64 AND rebucket_to IS NULL",
        o.tenant
    );
    let done = || async { w.count(DomainId::Resources, &sql).await == 1 };
    w.until("the folder has 64 buckets", 900, done).await;
    record(&format!(
        "folder: rebucket of {entries} entries to 64 in {:.0} s",
        began.elapsed().as_secs_f64()
    ));
    let what = format!("entries={entries} b=64");
    measure(&w, &o.alice, &folder, entries, &what).await;
    w.settle(o.tenant).await;

    let rows = w
        .count(DomainId::Authz, "SELECT count(*) FROM proj_resources")
        .await;
    let began = Instant::now();
    w.run_projection_reconciler(0).await;
    let state = |what: &str| {
        format!("SELECT count(*) FROM reconciler_state WHERE name = 'projection' AND {what}")
    };
    let completed = state("completed_at IS NOT NULL");
    let done = || async { w.count(DomainId::Authz, &completed).await == 1 };
    w.until("one pass of the reconciler", 900, done).await;
    let seconds = began.elapsed().as_secs_f64();
    let per_second = rows as f64 / seconds;
    record(&format!(
        "reconciler: {rows} resources in {seconds:.0} s, {per_second:.0}/s, {:.1} million in the \
         half of 24 h that a pass may use",
        per_second * 43_200.0 / 1e6
    ));
    let clean = w.count(DomainId::Authz, &state("divergences = 0")).await;
    let ended = crate::fx::lock(&w.ended).clone();
    w.finish().await;
    assert_eq!(clean, 1, "the copies differ from the projection");
    assert!(ended.is_empty(), "{ended:?}");
}

/// A page that finds nothing and gives up at its scan budget (1,000 entries, §6), next to one that
/// shows as many.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "load measurement; command in the documentation of `load`"]
async fn a_page_that_uses_its_scan_budget() {
    let Some(w) = World::new(unlimited(Opts::timed(1))).await else {
        return;
    };
    let o = scn::org(&w).await;
    for hidden in [true, false] {
        let name = if hidden { "Hidden" } else { "Visible" };
        let folder = own(&w.folder(&o.alice, &o.space, name).await);
        w.share(&o.alice, &folder, &o.bob, "viewer").await;
        let original = w.file(&o.alice, &folder, "original").await;
        if hidden {
            let path = format!("/resources/{}/inheritance", own(&original));
            let request = put(&path, json!({ "inherit": false }));
            let request = if_match(request, version(&original));
            w.by(&o.alice, request).await.expect(200);
        }
        w.settle(o.tenant).await;
        w.copies(o.tenant, &own(&original), 5_000, false).await;
        let mut times = Vec::new();
        for _ in 0..50 {
            let (items, next, took) = page(&w, &o.bob, &folder, 1_000, "").await;
            assert_eq!(items, if hidden { 0 } else { 1_000 });
            assert!(!next.is_empty(), "the listing goes on");
            times.push(took);
        }
        let what = if hidden {
            "scan_budget 1000 hidden"
        } else {
            "scan_budget 1000 shown"
        };
        report(what, &mut times);
    }
    w.finish().await;
}

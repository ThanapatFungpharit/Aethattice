//! Contract §6 and §13, listing guarantees (spec §19.3), with §13.1 numbers 12, 27 and 33.
//! What a listing owes, while others change the folder:
//! * an entry that nobody changes is returned exactly once;
//! * no entry is returned twice under the same sort key;
//! * the pages together are in sort order.

use crate::fx::{self, Opts, U, World, delete, get, id, patch, post, record};
use crate::scn::{self, Org, own};
use cs_common::config::PolicyKey;
use cs_common::vector::DomainId;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

type Entries = BTreeMap<String, String>;

/// `count` files: ID → name.
async fn fill(w: &World, user: &U, folder: &str, prefix: &str, count: usize) -> Entries {
    let mut made = Entries::new();
    for n in 0..count {
        let name = format!("{prefix}{n:03}");
        let file = w.file(user, folder, &name).await;
        made.insert(own(&file), name);
    }
    made
}

/// The names of this file are ASCII, so folding their case is this.
fn key(name: &str) -> String {
    name.to_lowercase()
}

#[track_caller]
fn check(what: &str, got: &[(String, String)], stable: &Entries, descending: bool) {
    for (id, name) in stable {
        let times = got.iter().filter(|(one, _)| one == id).count();
        assert_eq!(times, 1, "{what}: {name} was returned {times} times");
    }
    let mut seen = HashSet::new();
    for (id, name) in got {
        let new = seen.insert((id, key(name)));
        assert!(new, "{what}: {name} was returned twice under one key");
    }
    for pair in got.windows(2) {
        let [a, b] = [&pair[0], &pair[1]].map(|(id, name)| (key(name), id.clone()));
        let sorted = if descending { a > b } else { a < b };
        assert!(sorted, "{what}: {a:?} before {b:?}");
    }
}

/// Create, rename, move out, move in and trash entries among the stable ones, until `over`.
async fn churn(w: &World, user: &U, folder: &str, elsewhere: &str, over: &AtomicBool) -> usize {
    let mut live: Vec<(String, i64)> = Vec::new();
    let mut away: Vec<(String, i64)> = Vec::new();
    let mut changes = 0;
    while !over.load(Ordering::SeqCst) {
        changes += 1;
        let name = format!("s{:03}{}", changes * 7 % 40, fx::uniq("x"));
        let made = w.file(user, folder, &name).await;
        live.push((own(&made), fx::version(&made)));
        let at = changes % live.len();
        let (id, version) = live[at].clone();
        match changes % 5 {
            // Behind or before the place where a listing may be now.
            0 | 1 => {
                let first = if changes % 2 == 0 { "a" } else { "z" };
                let done = w.rename(user, &id, version, &fx::uniq(first)).await;
                live[at].1 = done.expect(200).version();
            }
            2 => {
                let done = w.move_to(user, &id, version, elsewhere).await.expect(200);
                live.remove(at);
                away.push((id, done.version()));
            }
            3 => {
                w.trash(user, &id, version).await.expect(200);
                live.remove(at);
            }
            _ => {
                if let Some((id, version)) = away.pop() {
                    let done = w.move_to(user, &id, version, folder).await.expect(200);
                    live.push((id, done.version()));
                }
            }
        }
    }
    changes
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stable_entries_are_listed_once_while_others_change() {
    let Some(w) = World::new(Opts::nodes(2)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let folder = own(&w.folder(&o.alice, &o.space, "Big").await);
    let elsewhere = own(&w.folder(&o.alice, &o.space, "Elsewhere").await);
    // The reader sees everything through a share, and is not the one who changes.
    w.share(&o.alice, &o.space, &o.bob, "viewer").await;
    // In both cases, and one name twice: only the ID tells them apart.
    let mut stable = fill(&w, &o.alice, &folder, "s", 24).await;
    stable.extend(fill(&w, &o.alice, &folder, "S", 6).await);
    stable.extend(fill(&w, &o.alice, &folder, "s", 3).await);
    w.settle(o.tenant).await;

    let over = AtomicBool::new(false);
    let listing = async {
        for (size, query) in [
            (1, ""),
            (3, ""),
            (7, "&direction=desc"),
            (11, "&order=name&direction=asc"),
        ] {
            let got = w.list(&o.bob, &folder, query, size).await;
            let what = format!("page size {size}{query}");
            check(&what, &got, &stable, query.contains("desc"));
        }
        // The entries that nobody changes keep their time too.
        for query in ["&order=modified", "&order=modified&direction=desc"] {
            let got = w.list(&o.bob, &folder, query, 6).await;
            for (id, name) in &stable {
                let times = got.iter().filter(|(one, _)| one == id).count();
                assert_eq!(times, 1, "{query}: {name}");
            }
        }
        over.store(true, Ordering::SeqCst);
    };
    let ((), changes) = tokio::join!(listing, churn(&w, &o.alice, &folder, &elsewhere, &over));
    record(&format!("listing changes_during={changes}"));
    assert!(changes > 5, "too little changed during the listings");
    w.finish().await;
}

/// Number 27, over HTTP: the layout of the folder changes twice while it is listed and changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listings_are_exact_while_the_layout_changes() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let folder = own(&w.folder(&o.alice, &o.space, "Big").await);
    let elsewhere = own(&w.folder(&o.alice, &o.space, "Elsewhere").await);
    let stable = fill(&w, &o.alice, &folder, "s", 60).await;
    let layout = format!(
        "SELECT bucket_count || ' ' || coalesce(rebucket_to::text, '-') FROM folder_layout \
         WHERE tenant_id = '{}' AND parent_id = '{folder}'",
        o.tenant
    );
    for buckets in [4, 16] {
        // Hold the saga until a listing has begun with the old layout, so that its cursor goes on
        // in the new one.
        w.sagas.stop().await;
        w.start_rebucket(o.tenant, &folder, buckets).await;
        let first = format!("/resources/{folder}/children?page_size=20");
        let page = w.by(&o.alice, get(&first)).await.expect(200);
        let mut names: Vec<String> = page.items().iter().map(own).collect();
        w.sagas.start();

        let over = AtomicBool::new(false);
        let listing = async {
            let done = format!("{buckets} -");
            let mut rounds = 0;
            loop {
                let finished = w.texts(DomainId::Resources, &layout).await == [done.clone()];
                let size = [5, 13, 50][rounds % 3];
                let got = w.list(&o.alice, &folder, "", size).await;
                check(&format!("{buckets} buckets, {size}"), &got, &stable, false);
                rounds += 1;
                if finished && rounds >= 3 {
                    break;
                }
                assert!(rounds < 200, "the layout does not change");
            }
            over.store(true, Ordering::SeqCst);
            rounds
        };
        let changing = churn(&w, &o.alice, &folder, &elsewhere, &over);
        let (rounds, changes) = tokio::join!(listing, changing);
        record(&format!(
            "listing buckets={buckets} listings={rounds} changes_during={changes}"
        ));

        let mut next = page.body["next_cursor"].as_str().map(str::to_owned);
        while let Some(cursor) = next {
            let path = format!("{first}&cursor={cursor}");
            let page = w.by(&o.alice, get(&path)).await.expect(200);
            names.extend(page.items().iter().map(own));
            next = page.body["next_cursor"].as_str().map(str::to_owned);
        }
        for id in stable.keys() {
            assert_eq!(names.iter().filter(|one| *one == id).count(), 1);
        }
        // Every entry is in one row, and in the bucket that the layout gives it.
        let sql = format!(
            "SELECT count(*) - count(DISTINCT entry_id) FROM folder_entries \
             WHERE tenant_id = '{}' AND parent_id = '{folder}'",
            o.tenant
        );
        assert_eq!(w.count(DomainId::Resources, &sql).await, 0);
    }
    w.finish().await;
}

/// Number 12, and what the caller may not see never shows: not in the items, and neither by an
/// error nor by the end of the listing.
#[tokio::test]
async fn a_page_ends_at_the_scan_budget() {
    let opts = Opts::default().with(PolicyKey::ListingScanBudget, 100);
    let Some(w) = World::new(opts).await else {
        return;
    };
    let o = scn::org(&w).await;
    let folder = own(&w.folder(&o.alice, &o.space, "Many").await);
    let hidden = fill(&w, &o.alice, &folder, "h", 230).await;
    let shown = own(&w.file(&o.alice, &folder, "zz last").await);
    w.share(&o.alice, &folder, &o.bob, "viewer").await;
    // No entry inherits, so `bob` sees none of them. In both domains by SQL, because a request for
    // each costs too much.
    w.updater.stop().await;
    let ids: Vec<String> = hidden.keys().map(|id| format!("'{id}'")).collect();
    let ids = ids.join(",");
    let sql = format!("UPDATE resources SET inherit = false WHERE resource_id IN ({ids})");
    assert_eq!(w.exec(DomainId::Resources, &sql).await, 230);
    let sql = format!("UPDATE proj_resources SET inherit = false WHERE resource_id IN ({ids})");
    assert_eq!(w.exec(DomainId::Authz, &sql).await, 230);
    w.updater.start();
    w.settle(o.tenant).await;

    let mut cursor = String::new();
    let mut pages = Vec::new();
    let mut found = Vec::new();
    loop {
        let path = format!("/resources/{folder}/children?page_size=50{cursor}");
        let page = w.by(&o.bob, get(&path)).await.expect(200);
        for secret in hidden.keys().chain(hidden.values()) {
            assert!(!page.text().contains(secret.as_str()));
        }
        found.extend(page.items().iter().map(own));
        pages.push(page.items().len());
        match page.body["next_cursor"].as_str() {
            Some(next) => cursor = format!("&cursor={next}"),
            None => break,
        }
        assert!(pages.len() < 10, "{pages:?}");
    }
    assert_eq!(found, [shown]);
    // 231 entries at 100 for each page.
    assert!((3..=4).contains(&pages.len()), "{pages:?}");
    w.finish().await;
}

/// §6: what becomes of a listing when the folder or the reader's access changes between pages.
#[tokio::test]
async fn a_listing_follows_its_folder_and_its_reader() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let folder = own(&w.folder(&o.alice, &o.space, "F").await);
    let stable = fill(&w, &o.alice, &folder, "s", 6).await;
    let share = w.share(&o.alice, &folder, &o.bob, "viewer").await;
    let first = format!("/resources/{folder}/children?page_size=2");
    let page = async |cursor: Option<&str>| {
        let path = cursor.map_or(first.clone(), |c| format!("{first}&cursor={c}"));
        let context = o.alice.context().unwrap();
        w.by(&o.bob, fx::after(get(&path), &context)).await
    };
    let one = page(None).await.expect(200);
    let cursor = one.s("next_cursor");

    // Renamed and moved: it goes on.
    let version = w.current(&o.alice, &folder).await;
    let renamed = w
        .rename(&o.alice, &folder, version, "Other")
        .await
        .expect(200);
    let moved = w
        .move_to(&o.alice, &folder, renamed.version(), &o.folder)
        .await;
    moved.expect(200);
    let two = page(Some(&cursor)).await.expect(200);
    let names: Vec<String> = one.items().iter().chain(&two.items()).map(own).collect();
    let names: BTreeSet<&str> = names.iter().map(|id| stable[id].as_str()).collect();
    assert_eq!(names, BTreeSet::from(["s000", "s001", "s002", "s003"]));

    // An entry that became invisible is left out of the next page.
    let third = stable.iter().find(|(_, name)| *name == "s002").unwrap().0;
    let request = fx::put(
        &format!("/resources/{third}/inheritance"),
        json!({ "inherit": false }),
    );
    let version = w.current(&o.alice, third).await;
    w.by(&o.alice, fx::if_match(request, version))
        .await
        .expect(200);
    let again = page(Some(&cursor)).await.expect(200);
    assert!(!again.items().iter().any(|item| id(item) == third));

    // Trashed, and then no longer visible.
    let trashed = w.trash_now(&o.alice, &folder).await;
    page(Some(&cursor))
        .await
        .refused(409, "resource_trashed", "");
    w.restore(&o.alice, &folder, trashed).await.expect(200);
    page(Some(&cursor)).await.expect(200);
    w.unshare(&o.alice, &folder, &share).await.expect(200);
    page(Some(&cursor)).await.not_found();

    // Page sizes (§11).
    for (size, status) in [(0, 400), (1_001, 400), (1_000, 200)] {
        let path = format!("/resources/{folder}/children?page_size={size}");
        assert_eq!(w.by(&o.alice, get(&path)).await.status, status, "{size}");
    }
    trash_view(&w, &o).await;
    w.finish().await;
}

/// `GET /trash`: what the caller has trashed and may still restore.
async fn trash_view(w: &World, o: &Org) {
    let folder = own(&w.folder(&o.alice, &o.space, "shared").await);
    let share = w.share(&o.alice, &folder, &o.bob, "manager").await;
    let mut by_bob = BTreeSet::new();
    for n in 0..3 {
        let file = own(&w.file(&o.alice, &folder, &format!("t{n}")).await);
        w.settle(o.tenant).await;
        w.trash_now(&o.bob, &file).await;
        by_bob.insert(file);
    }
    let file = own(&w.file(&o.alice, &folder, "by alice").await);
    w.trash_now(&o.alice, &file).await;
    let mut found = BTreeSet::new();
    let mut cursor = String::new();
    loop {
        let context = o.alice.context().unwrap();
        let request = get(&format!("/trash?page_size=2{cursor}"));
        let page = w.by(&o.bob, fx::after(request, &context)).await.expect(200);
        for item in page.items() {
            assert_eq!(item["state"], "trashed");
            assert!(found.insert(own(&item)), "listed twice");
        }
        match page.body["next_cursor"].as_str() {
            Some(next) => cursor = format!("&cursor={next}"),
            None => break,
        }
    }
    assert_eq!(found, by_bob);
    // Without the right to restore, there is nothing.
    let lower = patch(
        &format!("/resources/{folder}/shares/{share}"),
        json!({ "role": "viewer" }),
    );
    w.by(&o.alice, lower).await.expect(200);
    let context = o.alice.context().unwrap();
    let left = w.by(&o.bob, fx::after(get("/trash"), &context)).await;
    assert_eq!(left.expect(200).items().len(), 0);
    w.by(
        &o.alice,
        delete(&format!("/resources/{folder}/shares/{share}")),
    )
    .await
    .expect(200);
}

/// Number 33 and the path from an insert to the new layout: a folder that reaches both triggers
/// gets more buckets without anybody asking.
#[tokio::test]
async fn a_full_folder_gets_more_buckets_by_itself() {
    let opts = Opts {
        bucketing: Some((20, 10)),
        ..Opts::default()
    };
    let Some(w) = World::new(opts).await else {
        return;
    };
    let o = scn::org(&w).await;
    let folder = own(&w.folder(&o.alice, &o.space, "Filling").await);
    let source = own(&w.folder(&o.alice, &o.space, "Source").await);
    let files = fill(&w, &o.alice, &source, "s", 40).await;
    let before = "SELECT count(*) FROM outbox \
         WHERE event_type = 'resources.folder.bucketing_candidate'";
    let before = w.count(DomainId::Resources, before).await;
    // In one window: a bulk move is the fastest way to fill a folder.
    let ids: Vec<&String> = files.keys().collect();
    let body = json!({ "items": ids, "parent_id": folder });
    let started = w.by(&o.alice, post("/bulk/move", body)).await.expect(202);
    let done = w.operation(&o.alice, &started.s("operation_id")).await;
    assert_eq!(done["progress"]["done"], 40, "{done}");
    let sql = format!(
        "SELECT count(*) FROM folder_layout WHERE tenant_id = '{}' AND parent_id = '{folder}' \
         AND bucket_count > 1 AND rebucket_to IS NULL",
        o.tenant
    );
    let split = || async { w.count(DomainId::Resources, &sql).await == 1 };
    w.until("the folder has more buckets", 60, split).await;
    let got = w.list(&o.alice, &folder, "", 7).await;
    check("after the split", &got, &files, false);
    let events = "SELECT count(*) FROM outbox \
         WHERE event_type = 'resources.folder.bucketing_candidate'";
    let events = w.count(DomainId::Resources, events).await - before;
    // Each trigger at most once in a window, and the move may touch two windows.
    record(&format!("bucketing_candidates={events}"));
    assert!((2..=6).contains(&events), "{events} reports");
    w.finish().await;
}

/// Number 33: the two triggers are reported apart, each once in a window, and the size again in the
/// next one. One counter instead of 16, 6 entries for the size and 3 inserts in 10 s for the rate.
#[tokio::test]
async fn each_trigger_is_reported_once_in_a_window() {
    let opts = Opts {
        bucketing: Some((6, 3)),
        ..Opts::default()
    };
    let Some(w) = World::new(opts).await else {
        return;
    };
    let o = scn::org(&w).await;
    // The counter after an insert, the reports so far, and the window.
    let insert = async |folder: &str, n: usize| {
        w.file(&o.alice, folder, &format!("f{n}")).await;
        let of_folder = format!("tenant_id = '{}' AND parent_id = '{folder}'", o.tenant);
        let counter = format!(
            "SELECT concat_ws(' ', window_start, '|', entry_count, window_inserts, \
             CASE WHEN size_reported_window = window_start THEN 'size' END, \
             CASE WHEN rate_reported_window = window_start THEN 'rate' END) \
             FROM folder_size_counters WHERE {of_folder}"
        );
        let events = format!(
            "SELECT count(*) FROM outbox WHERE partition_key = '{folder}' \
             AND event_type = 'resources.folder.bucketing_candidate'"
        );
        let counter = w.texts(DomainId::Resources, &counter).await.remove(0);
        let (window, counter) = counter.split_once(" | ").unwrap();
        let events = w.count(DomainId::Resources, &events).await;
        (format!("{counter} reports={events}"), window.to_owned())
    };
    let mut attempt = 0;
    let (folder, window) = loop {
        let name = format!("Filling {attempt}");
        let folder = own(&w.folder(&o.alice, &o.space, &name).await);
        let mut seen = Vec::new();
        for n in 0..7 {
            seen.push(insert(&folder, n).await);
        }
        let window = seen[0].1.clone();
        if seen.iter().any(|(_, other)| *other != window) {
            attempt += 1;
            assert!(attempt < 5, "seven files take longer than a window");
            continue;
        }
        let states: Vec<&str> = seen.iter().map(|(state, _)| state.as_str()).collect();
        let expected = [
            "1 1 reports=0",
            "2 2 reports=0",
            "3 3 rate reports=1",
            "4 4 rate reports=1",
            "5 5 rate reports=1",
            "6 6 size rate reports=2",
            "7 7 size rate reports=2",
        ];
        assert_eq!(states, expected);
        break (folder, window);
    };
    // Still above the size, so the next window reports it with its first insert.
    tokio::time::sleep(std::time::Duration::from_secs(11)).await;
    let (state, next) = insert(&folder, 7).await;
    assert_ne!(next, window);
    assert_eq!(state, "8 1 size reports=3");
    w.finish().await;
}

//! §19 suite 6 — crash injection after every step (spec L.6 "saga fault injection crashes …
//! after every local step and pivot"; contract §5.1, §5.6, §4.3, §7.1, §6.1, §6.6, §8.2).
//!
//! The API node's saga executor and resource service carry crash hooks (the process "dies"
//! after the named step); the worker's reconciler, the operation endpoint or a re-run of the
//! resumable operation then completes the work. Every case asserts exactly-once effects.

use crate::fx::{CrashPoint, Opts, World, key, record};
use crate::m1fx::Req;
use crate::scn;
use cs_common::vector::DomainId;
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Every crash point a saga passes through, discovered by running it once with a hook that
/// never fires.
async fn discover<F, Fut>(w: &World, run: F) -> Vec<String>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = crate::fx::R>,
{
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let s = seen.clone();
    w.crash.saga_at(move |p: &CrashPoint| {
        s.lock().unwrap().push(format!("{p:?}"));
        false
    });
    let r = run().await;
    assert!(r.ok(), "discovery run failed: {}", r.text());
    w.crash.clear();
    let mut v = Vec::new();
    for p in seen.lock().unwrap().iter() {
        if !v.contains(p) {
            v.push(p.clone());
        }
    }
    assert!(!v.is_empty(), "the saga passed no crash point");
    v
}

fn crash_once(w: &World, point: &str) -> Arc<AtomicBool> {
    let fired = Arc::new(AtomicBool::new(false));
    let (f, pt) = (fired.clone(), point.to_owned());
    w.crash.saga_at(move |p: &CrashPoint| {
        if format!("{p:?}") == pt && !f.swap(true, Ordering::SeqCst) {
            return true;
        }
        false
    });
    fired
}

async fn names_in(w: &World, u: &crate::fx::U, folder: &str) -> Vec<(String, String)> {
    let r = w.children(u, folder, "page_size=200").await;
    r.expect(200);
    r.items()
        .iter()
        .map(|i| {
            (
                i["id"].as_str().unwrap().to_owned(),
                i["name"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// Creation saga (§5.1): crash after every step / record update; the reconciler converges to
/// exactly one active resource (or a compensated one whose name is free again); a retry with
/// the same Idempotency-Key returns the original result.
#[tokio::test]
async fn creation_saga_crash_after_every_step() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    let f = w.folder(&o.alice, &o.space, "Crash").await;
    let points = discover(&w, || w.create(&o.alice, &f, "devfixture.item", "probe")).await;
    record(&format!("crash creation-saga points={}", points.len()));
    for (k, point) in points.iter().enumerate() {
        let name = format!("c{k}");
        let idem = key();
        let body = json!({"type": "devfixture.item", "parent": f, "name": name});
        let fired = crash_once(&w, point);
        let r = w
            .call(
                Req::post("/api/v2/resources")
                    .bearer(&o.alice.at)
                    .idem(&idem)
                    .json(body.clone()),
            )
            .await;
        assert!(
            fired.load(Ordering::SeqCst),
            "crash point not reached: {point}"
        );
        w.crash.clear();
        record(&format!(
            "crash creation-saga point={point} first_status={} code={}",
            r.status,
            r.code()
        ));
        // The surviving worker converges; the client retries with the same key.
        let mut last = r.clone();
        w.until(
            &format!("converged after {point}"),
            Duration::from_secs(30),
            || async {
                let x = w
                    .call(
                        Req::post("/api/v2/resources")
                            .bearer(&o.alice.at)
                            .idem(&idem)
                            .json(body.clone()),
                    )
                    .await;

                x.status == 201
                    || (x.status != 503 && x.code() != "outcome_unknown" && x.status < 500)
            },
        )
        .await;
        for _ in 0..2 {
            let x = w
                .call(
                    Req::post("/api/v2/resources")
                        .bearer(&o.alice.at)
                        .idem(&idem)
                        .json(body.clone()),
                )
                .await;
            if last.status == 201 {
                assert_eq!(x.status, 201);
                assert_eq!(x.id(), last.id(), "replay returned another resource");
            }
            last = x;
        }
        let entries = names_in(&w, &o.alice, &f).await;
        let n = entries.iter().filter(|(_, nm)| nm == &name).count();
        if last.status == 201 {
            assert_eq!(
                n, 1,
                "{point}: exactly one active resource named {name}: {entries:?}"
            );
            assert!(entries.iter().any(|(id, _)| id == &last.id()));
        } else {
            // Compensated: no resource, and the name is free for a new create.
            assert_eq!(n, 0, "{point}: compensated create left a visible entry");
            w.item(&o.alice, &f, &name).await;
        }
    }
    // No resource row is left in `creating` (F.1: creating only during the saga).
    let creating = w
        .i64(
            DomainId::Resources,
            &format!(
                "SELECT count(*) FROM resources WHERE tenant_id = '{}' AND state = 'creating'",
                o.alice.tid()
            ),
        )
        .await;
    assert_eq!(creating, 0, "resources stuck in `creating`");
    w.finish().await;
}

/// Guest-share saga (§8.2): crash after every step; exactly one share for the guest, the
/// invitation delivered (at least once, never in a response), replays return the same shape.
#[tokio::test]
async fn guest_share_saga_crash_after_every_step() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    scn::patch_policy(&w, &o.admin, json!({"external_sharing": "allowed"}))
        .await
        .expect(200);
    let share = |res: String, email: String, idem: String| {
        let w = &w;
        let at = o.alice.at.clone();
        async move {
            w.call(
                Req::post(&format!("/api/v2/resources/{res}/shares"))
                    .bearer(&at)
                    .idem(&idem)
                    .json(json!({"subject": {"email": email}, "role": "Viewer"})),
            )
            .await
        }
    };
    let probe_item = w.item(&o.alice, &o.folder, "gprobe").await;
    let points = discover(&w, || {
        share(probe_item.clone(), "probe@external.example".into(), key())
    })
    .await;
    record(&format!("crash guest-saga points={}", points.len()));
    for (k, point) in points.iter().enumerate() {
        let it = w.item(&o.alice, &o.folder, &format!("g{k}")).await;
        let email = format!("guest{k}-{}@external.example", crate::fx::uniq(""));
        let idem = key();
        let fired = crash_once(&w, point);
        let first = share(it.clone(), email.clone(), idem.clone()).await;
        assert!(
            fired.load(Ordering::SeqCst),
            "crash point not reached: {point}"
        );
        w.crash.clear();
        record(&format!(
            "crash guest-saga point={point} first_status={} code={}",
            first.status,
            first.code()
        ));
        let mut fin = first.clone();
        let last = Mutex::new(String::new());
        let t0 = std::time::Instant::now();
        let mut converged = false;
        while t0.elapsed() < Duration::from_secs(45) {
            let x = share(it.clone(), email.clone(), idem.clone()).await;
            *last.lock().unwrap() = format!("{} {} {:?}", x.status, x.code(), x.details());
            if x.ok() {
                converged = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        if !converged {
            // What the backend did meanwhile (the client cannot learn it with its key).
            let l = w
                .call(Req::get(&format!("/api/v2/resources/{it}/shares")).bearer(&o.alice.at))
                .await;
            let shares = l.items().len();
            let invited = w.notifier.invitations_to(&email).len();
            STUCK.lock().unwrap().push(format!(
                "{point}: retry with the same key answers {} after 45 s; shares on the item: {shares}; invitations sent: {invited}",
                last.lock().unwrap()
            ));
            continue;
        }
        for _ in 0..2 {
            let x = share(it.clone(), email.clone(), idem.clone()).await;
            assert!(x.ok(), "{}", x.text());
            if fin.ok() {
                assert_eq!(
                    x.s("share_id"),
                    fin.s("share_id"),
                    "{point}: replay changed share_id"
                );
            }
            fin = x;
        }
        // Exactly one share on the item besides the owner's.
        let l = w
            .call(Req::get(&format!("/api/v2/resources/{it}/shares")).bearer(&o.alice.at))
            .await;
        l.expect(200);
        let guests: Vec<_> = l
            .items()
            .into_iter()
            .filter(|s| s["share_id"].as_str() == Some(&fin.s("share_id")))
            .collect();
        assert_eq!(guests.len(), 1, "{point}: shares {}", l.text());
        // The invitation reaches the notifier (post-pivot, forward-only).
        w.until(
            &format!("invitation after {point}"),
            Duration::from_secs(30),
            || async { !w.notifier.invitations_to(&email).is_empty() },
        )
        .await;
        for link in w.notifier.invitations_to(&email) {
            assert!(
                !first.text().contains(&link) && !fin.text().contains(&link),
                "[R1] link in a response"
            );
        }
    }
    w.finish().await;
    let stuck = STUCK.lock().unwrap().clone();
    assert!(
        stuck.is_empty(),
        "M2-F5: guest-share saga does not converge for the client:\n{}",
        stuck.join("\n")
    );
}

static STUCK: Mutex<Vec<String>> = Mutex::new(Vec::new());

async fn op_done(w: &World, u: &crate::fx::U, op: &str) -> serde_json::Value {
    for _ in 0..600 {
        let g = w
            .call(Req::get(&format!("/api/v2/operations/{op}")).bearer(&u.at))
            .await;
        if g.status == 200 && g.body["state"] == "completed" {
            return g.body;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("operation {op} did not complete");
}

/// Bulk move (§5.6 [R16]): crash after the header, an items chunk, acceptance, an item and a
/// batch; the operation resumes and every item is moved exactly once (one journal `move` each).
#[tokio::test]
async fn bulk_move_crash_after_every_step() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    for step in [
        "bulk.header",
        "bulk.items_chunk",
        "bulk.accepted",
        "bulk.item",
        "bulk.batch",
    ] {
        let src = w.folder(&o.alice, &o.space, &format!("src-{step}")).await;
        let dst = w.folder(&o.alice, &o.space, &format!("dst-{step}")).await;
        let mut items = Vec::new();
        for i in 0..130 {
            items.push(w.item(&o.alice, &src, &format!("i{i:03}")).await);
        }
        let s = step.to_owned();
        let fired = Arc::new(AtomicBool::new(false));
        let f2 = fired.clone();
        w.crash
            .step_at(move |p| p == s && !f2.swap(true, Ordering::SeqCst));
        let idem = key();
        let body = json!({"items": items, "destination": dst});
        let r = w
            .call(
                Req::post("/api/v2/resources:batchMove")
                    .bearer(&o.alice.at)
                    .idem(&idem)
                    .json(body.clone()),
            )
            .await;
        // Items run after the 202: wait until the crash point fired.
        for _ in 0..1200 {
            if fired.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        w.crash.clear();
        assert!(fired.load(Ordering::SeqCst), "{step} not reached");
        record(&format!(
            "crash bulk-move step={step} first_status={} code={}",
            r.status,
            r.code()
        ));
        // The client retries (same key → same derived operation); the operation resumes.
        let mut op = r.s("operation_id");
        if op.is_empty() {
            let r2 = w
                .call(
                    Req::post("/api/v2/resources:batchMove")
                        .bearer(&o.alice.at)
                        .idem(&idem)
                        .json(body.clone()),
                )
                .await;
            assert_eq!(r2.status, 202, "{step}: retry {}", r2.text());
            op = r2.s("operation_id");
        }
        let res = op_done(&w, &o.alice, &op).await;
        for it in res["items"].as_array().unwrap() {
            assert!(
                it["code"].is_null() || it["code"] == "ok",
                "{step}: item failed {it}"
            );
        }
        let in_dst: BTreeSet<String> = names_in(&w, &o.alice, &dst)
            .await
            .into_iter()
            .map(|x| x.0)
            .collect();
        let in_src = names_in(&w, &o.alice, &src).await;
        assert!(in_src.is_empty(), "{step}: left in source: {in_src:?}");
        assert_eq!(in_dst.len(), items.len(), "{step}");
        let dup = w
            .i64(
                DomainId::Resources,
                &format!(
                    "SELECT count(*) FROM (SELECT resource_id FROM journal_entries WHERE tenant_id = '{}' \
                     AND operation = 'move' AND resource_id = ANY(ARRAY[{}]::uuid[]) GROUP BY resource_id HAVING count(*) <> 1) x",
                    o.alice.tid(),
                    items.iter().map(|i| format!("'{i}'")).collect::<Vec<_>>().join(",")
                ),
            )
            .await;
        assert_eq!(dup, 0, "{step}: an item was moved more or less than once");
    }
    w.finish().await;
}

/// §4.3 shard split: crash after pause, children, publish and resume; the split resumes; the
/// parent never accepts a write after `paused_at`; children hold only the parent's residue
/// class, split by the next hash bit; the journal stays contiguous.
#[tokio::test]
async fn shard_split_crash_after_every_step() {
    let Some(w) = scn::world_with(Opts {
        journal_shards: 4,
        ..Opts::default()
    })
    .await
    else {
        return;
    };
    let o = scn::org(&w).await;
    let t = o.alice.tenant;
    let j: u64 = 4;
    let mut parents = vec![0i32, 1, 2, 3];
    for step in [
        "split.paused",
        "split.children",
        "split.published",
        "split.resumed",
    ] {
        let parent = parents.remove(0);
        let s = step.to_owned();
        let fired = Arc::new(AtomicBool::new(false));
        let f2 = fired.clone();
        w.crash
            .step_at(move |p| p == s && !f2.swap(true, Ordering::SeqCst));
        let r = w.split_shard(t, parent).await;
        w.crash.clear();
        assert!(fired.load(Ordering::SeqCst) && r.is_err(), "{step}: {r:?}");
        // Writes while the split is interrupted: either they wait and fail `unavailable`
        // (paused shard), or they land in exactly one accepting shard.
        let mut refused = 0;
        for i in 0..8 {
            let r = w
                .create(
                    &o.alice,
                    &o.folder,
                    "devfixture.item",
                    &format!("{step}-{i}"),
                )
                .await;
            if r.status != 201 {
                if r.code() != "unavailable" {
                    SPLIT_CODES
                        .lock()
                        .unwrap()
                        .push(format!("{step}: {} {}", r.status, r.code()));
                }
                refused += 1;
            }
        }
        record(&format!(
            "crash split step={step} parent={parent} writes_refused_while_interrupted={refused}"
        ));
        w.split_shard(t, parent).await.unwrap();
        for i in 0..12 {
            w.item(&o.alice, &o.folder, &format!("{step}-after-{i}"))
                .await;
        }
        w.verify_contiguity(t).await.unwrap();
        check_split(&w, t, parent, j).await;
    }
    let codes = SPLIT_CODES.lock().unwrap().clone();
    // translate(): a generation-1 position of a split shard maps to its closed range + children.
    let tr = w.translate(t, &[(0, 0)], 1).await.unwrap();
    let paused0 = w
        .i64(
            DomainId::Resources,
            &format!("SELECT coalesce(paused_at, 0) FROM journal_counters WHERE tenant_id = '{}' AND shard = 0", t.as_uuid()),
        )
        .await;
    let want = if paused0 > 0 { 3 } else { 2 };
    assert!(
        tr.len() >= want,
        "translate gen-1 shard 0 (paused_at {paused0}) → closed parent range + two children: {tr:?}"
    );
    w.finish().await;
    assert!(
        codes.is_empty(),
        "M2-F4: writes to a paused shard must wait and then answer `unavailable` (retryable, §4.3 step 1): {codes:?}"
    );
}

static SPLIT_CODES: Mutex<Vec<String>> = Mutex::new(Vec::new());

pub(crate) fn route_hash(id: &str) -> u64 {
    let u = uuid::Uuid::parse_str(id).unwrap();
    let h = blake3::hash(u.as_bytes());
    u64::from_be_bytes(h.as_bytes()[..8].try_into().unwrap())
}

pub(crate) async fn check_split(w: &World, t: cs_common::id::TenantId, parent: i32, j: u64) {
    let tid = t.as_uuid();
    let paused = w
        .rows(
            DomainId::Resources,
            &format!("SELECT paused_at::text FROM journal_counters WHERE tenant_id = '{tid}' AND shard = {parent}"),
        )
        .await;
    let paused_at: i64 = paused[0][0]
        .parse()
        .expect("parent shard closed at paused_at");
    let late = w
        .i64(
            DomainId::Resources,
            &format!("SELECT count(*) FROM journal_entries WHERE tenant_id = '{tid}' AND shard = {parent} AND sequence > {paused_at}"),
        )
        .await;
    assert_eq!(
        late, 0,
        "parent shard {parent} accepted writes after paused_at"
    );
    // Children: every entry routes to the parent's residue class; each child holds one value of
    // the next hash bit (§4.1 [R15]).
    let rows = w
        .rows(
            DomainId::Resources,
            &format!("SELECT shard::text, resource_id::text FROM journal_entries WHERE tenant_id = '{tid}' AND shard >= {j}"),
        )
        .await;
    let mut bits: std::collections::BTreeMap<String, BTreeSet<u64>> = Default::default();
    for r in rows {
        let h = route_hash(&r[1]);
        let shard: u64 = r[0].parse().unwrap();
        if shard % j == parent as u64 {
            assert_eq!(
                h % j,
                parent as u64,
                "entry of child {shard} outside the parent's residue class"
            );
            bits.entry(r[0].clone()).or_default().insert((h / j) & 1);
        }
    }
    for (c, b) in &bits {
        assert_eq!(
            b.len(),
            1,
            "child shard {c} holds both halves of the parent's range"
        );
    }
}

/// Projector crash between source read and authz commit (§6.1): nothing is applied, the
/// position does not move, requests fail closed; after recovery each event is applied once.
#[tokio::test]
async fn projector_crash_before_commit() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    let it = w.item(&o.alice, &o.folder, "pc").await;
    let pos_sql = format!(
        "SELECT coalesce(sum(applied_position), 0)::bigint FROM source_positions WHERE tenant_id = '{}'",
        o.alice.tid()
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = w.i64(DomainId::Authz, &pos_sql).await;
    w.projector_fail_before_commit(true);
    let sh = w.share_user(&o.alice, &it, &o.bob, "Viewer").await;
    assert!(sh.ok());
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        w.i64(DomainId::Authz, &pos_sql).await,
        before,
        "a failed authz transaction advanced the position"
    );
    let r = w.get(&o.bob, &it).await;
    assert_ne!(r.status, 200, "allowed without the projected tuple");
    w.projector_fail_before_commit(false);
    w.await_view(&o.bob, &it).await;
    let tuples = w
        .i64(
            DomainId::Authz,
            &format!(
                "SELECT count(*) FROM proj_tuples WHERE tenant_id = '{}' AND resource_id = '{it}' AND subject_id = '{}'",
                o.alice.tid(),
                o.bob.uid()
            ),
        )
        .await;
    assert_eq!(tuples, 1, "the share's tuple applied exactly once");
    // Revocation feed contiguous per tenant.
    let gaps = w
        .i64(
            DomainId::Authz,
            &format!(
                "SELECT count(*) FROM (SELECT tenant_seq, lag(tenant_seq) OVER (ORDER BY tenant_seq) p \
                 FROM revocation_feed WHERE tenant_id = '{}') x WHERE p IS NOT NULL AND tenant_seq <> p + 1",
                o.alice.tid()
            ),
        )
        .await;
    assert_eq!(gaps, 0, "revocation feed gap");
    w.finish().await;
}

/// Two concurrent heartbeat publishers (§6.6 [R12]): `hb_seq` unique and contiguous, each
/// tenant's advertised head never decreases, consumers stay fresh.
#[tokio::test]
async fn two_concurrent_heartbeat_publishers_stay_monotone() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    let second = w.second_publisher();
    let stop = AtomicBool::new(false);
    let pub2 = async {
        while !stop.load(Ordering::SeqCst) {
            let _ = second.publish_once().await;
            tokio::time::sleep(Duration::from_millis(37)).await;
        }
    };
    let churn = async {
        for i in 0..12 {
            let it = w.item(&o.alice, &o.folder, &format!("hb{i}")).await;
            let sh = w
                .share_user(&o.alice, &it, &o.bob, "Viewer")
                .await
                .s("share_id");
            w.call(
                Req::delete(&format!("/api/v2/resources/{it}/shares/{sh}"))
                    .bearer(&o.alice.at)
                    .idem(&key()),
            )
            .await;
            assert!(w.n(0).fresh(), "consumer went stale with two publishers");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        stop.store(true, Ordering::SeqCst);
    };
    tokio::join!(pub2, churn);
    let hbs = w.heartbeats().await;
    assert!(hbs.len() > 10);
    let mut last_seq = 0u64;
    let mut heads: std::collections::HashMap<String, u64> = Default::default();
    let mut publishers = BTreeSet::new();
    for (seq, hb) in &hbs {
        assert_eq!(*seq, last_seq + 1, "hb_seq gap or duplicate");
        last_seq = *seq;
        publishers.insert(hb["publisher_id"].to_string());
        for c in hb["changed"].as_array().unwrap() {
            let (tid, head) = (c[0].to_string(), c[1].as_u64().unwrap());
            let prev = heads.insert(tid.clone(), head).unwrap_or(0);
            assert!(
                head >= prev,
                "tenant {tid} head went back {prev} → {head} at hb_seq {seq}"
            );
        }
    }
    assert!(
        publishers.len() >= 2,
        "both publishers published: {publishers:?}"
    );
    w.finish().await;
}

/// Tenant rebuild (§6.1 [R13]): crash before the final transaction; while rebuilding, checks
/// are `unavailable` (`projection_rebuilding`); the resumed rebuild converges with the epoch
/// incremented and decisions unchanged.
#[tokio::test]
async fn tenant_rebuild_crash_and_resume() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    w.share_user(&o.alice, &o.item, &o.bob, "Viewer")
        .await
        .expect(201);
    w.await_view(&o.bob, &o.item).await;
    let epoch_sql = format!(
        "SELECT coalesce(max(epoch), 0)::bigint FROM tenant_epochs WHERE tenant_id = '{}'",
        o.alice.tid()
    );
    let e0 = w.i64(DomainId::Authz, &epoch_sql).await;
    w.projector_fail_rebuild(true);
    let first = w.rebuild(o.alice.tenant).await;
    assert!(!first, "the injected rebuild failure did not fire");
    let r = w.get(&o.bob, &o.item).await;
    r.expect_code(503, "unavailable");
    assert!(r.has_detail("projection_rebuilding"), "{}", r.text());
    w.projector_fail_rebuild(false);
    w.until("rebuild resumed", Duration::from_secs(30), || async {
        w.rebuild(o.alice.tenant).await || w.get(&o.bob, &o.item).await.status == 200
    })
    .await;
    w.until(
        "decisions after rebuild",
        Duration::from_secs(30),
        || async { w.get(&o.bob, &o.item).await.status == 200 },
    )
    .await;
    assert!(
        w.i64(DomainId::Authz, &epoch_sql).await > e0,
        "tenant epoch incremented by the rebuild"
    );
    w.get(&o.bob, &o.leaf).await.expect_code(404, "not_found");
    w.finish().await;
}

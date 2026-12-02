//! §19 suite 3 — revocation bound (spec §6.6, L.5-2, L.6-4; contract §6.2, §6.5–§6.8 [R2] [R3]
//! [OP-5]).
//!
//! Method. A prober repeatedly issues the victim's request on API node 1 while the revoking
//! request runs on node 0. `t_commit` is the instant the revoking response arrived (the commit
//! happened before it, so latencies are measured from an upper bound of the commit instant; the
//! in-process response delay is sub-millisecond). For each revocation:
//! * **denial latency** = end of the first denied probe that *started* after `t_commit`, minus
//!   `t_commit` — the time until the API actually refuses;
//! * **unauthorized after commit** = probes that started after `t_commit` and were allowed
//!   (gate criterion: zero, for reads and writes; [OP-5]);
//! * **overlap** = probes that started before `t_commit` and were allowed after it (concurrent
//!   with the revocation; recorded, bounded by the 2 s age fence for writes).
//!
//! Every sample goes to `target/qa-m2-logs/measurements.txt`; the gate asserts 99% ≤ 2 s and
//! 100% ≤ S (S = 2 s).

use crate::fx::{Opts, R, S, U, Valkey, World, key, ms, pct, record};
use crate::m1fx::Req;
use crate::scn;
use serde_json::{Value, json};
use std::future::Future;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
struct Sample {
    kind: String,
    latency: Duration,
    after_commit_allowed: usize,
    overlap_allowed: usize,
    probes: usize,
}

static SAMPLES: Mutex<Vec<Sample>> = Mutex::new(Vec::new());

/// Probe until denied (and stays denied for 300 ms) or S + 3 s passed, concurrently with
/// `revoke`. `allowed(r)` says whether a probe response grants access.
async fn measure<P, PF, V, VF>(
    kind: &str,
    probe: P,
    allowed: impl Fn(&R) -> bool,
    revoke: V,
) -> Sample
where
    P: Fn() -> PF,
    PF: Future<Output = R>,
    V: FnOnce() -> VF,
    VF: Future<Output = R>,
{
    // Precondition: access is granted before the revocation.
    let mut ok = false;
    for _ in 0..200 {
        if allowed(&probe().await) {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ok, "{kind}: access never granted before the revocation");
    let commit: Mutex<Option<Instant>> = Mutex::new(None);
    let log: Mutex<Vec<(Instant, Instant, bool)>> = Mutex::new(Vec::new());
    let prober = async {
        let mut denied_since: Option<Instant> = None;
        let started = Instant::now();
        loop {
            tokio::task::yield_now().await;
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "{kind}: prober ran 60 s"
            );
            let s = Instant::now();
            let r = probe().await;
            let e = Instant::now();
            let a = allowed(&r);
            log.lock().unwrap().push((s, e, a));
            let c = *commit.lock().unwrap();
            if let Some(c) = c {
                if !a && s >= c {
                    let d = *denied_since.get_or_insert(e);
                    if e.duration_since(d) > Duration::from_millis(300) {
                        break;
                    }
                } else if s >= c {
                    denied_since = None;
                }
                if e.duration_since(c) > S + Duration::from_secs(3) {
                    break;
                }
            }
        }
    };
    let revoker = async {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let r = revoke().await;
        assert!(r.ok(), "{kind}: revoking request failed: {}", r.text());
        *commit.lock().unwrap() = Some(Instant::now());
    };
    tokio::join!(prober, revoker);
    let c = commit.lock().unwrap().unwrap();
    let log = log.lock().unwrap();
    let latency = log
        .iter()
        .find(|(s, _, a)| *s >= c && !*a)
        .map(|(_, e, _)| e.duration_since(c))
        .unwrap_or(Duration::from_secs(999));
    let sample = Sample {
        kind: kind.to_owned(),
        latency,
        after_commit_allowed: log.iter().filter(|(s, _, a)| *s >= c && *a).count(),
        overlap_allowed: log
            .iter()
            .filter(|(s, e, a)| *s < c && *e > c && *a)
            .count(),
        probes: log.len(),
    };
    record(&format!(
        "revocation kind={} latency_ms={:.1} after_commit_allowed={} overlap_allowed={} probes={}",
        sample.kind,
        ms(sample.latency),
        sample.after_commit_allowed,
        sample.overlap_allowed,
        sample.probes
    ));
    SAMPLES.lock().unwrap().push(sample.clone());
    sample
}

#[track_caller]
fn bound(s: &Sample) {
    assert_eq!(
        s.after_commit_allowed, 0,
        "{}: {} request(s) started after the revocation commit were allowed (spec §6.6: zero)",
        s.kind, s.after_commit_allowed
    );
    assert!(
        s.latency <= S,
        "{}: commit → denial {:?} exceeds S = {:?}",
        s.kind,
        s.latency,
        S
    );
}

fn view(r: &R) -> bool {
    r.status == 200
}

async fn get1(w: &World, u: &U, id: &str) -> R {
    w.get_on(1, u, id).await
}

async fn get_link(w: &World, lt: &str, id: &str) -> R {
    w.n(1)
        .call(Req::get(&format!("/api/v2/resources/{id}")).bearer(lt))
        .await
}

fn two_nodes() -> Opts {
    Opts {
        nodes: vec![Valkey::None, Valkey::None],
        ..Opts::default()
    }
}

async fn resolve_lt(w: &World, tok: &str, u: &U) -> String {
    let r = scn::resolve(w, tok, None, Some(u)).await;
    r.expect(200);
    r.s("link_token")
}

fn later_us(d: Duration) -> i64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    (now + d).as_micros() as i64
}

/// Every resource-side and sharing revocation kind of §6.5: share revoked, share downgraded
/// (read and write), share expired, link revoked, link downgraded, link expired, move out of a
/// shared folder, inheritance break, trash, purge. Three samples each.
#[tokio::test]
async fn resource_side_revocations_within_bound() {
    let Some(wo) = scn::world_with(two_nodes()).await else {
        return;
    };
    let w = &wo;
    let o = scn::org(w).await;
    let (alice, bob) = (&o.alice, &o.bob);
    let other = w.folder(alice, &o.space, "Elsewhere").await;
    for i in 0..3 {
        // share.revoked
        let it = w.item(alice, &o.folder, &format!("sr{i}")).await;
        let sh = w.share_user(alice, &it, bob, "Viewer").await.s("share_id");
        let s = measure(
            "share.revoked",
            || get1(w, bob, &it),
            view,
            || {
                w.call(
                    Req::delete(&format!("/api/v2/resources/{it}/shares/{sh}"))
                        .bearer(&alice.at)
                        .idem(&key()),
                )
            },
        )
        .await;
        bound(&s);

        // share.updated (downgrade Editor → Viewer): writes stop.
        let it = w.item(alice, &o.folder, &format!("su{i}")).await;
        let sh = w.share_user(alice, &it, bob, "Editor").await.s("share_id");
        let n = std::sync::atomic::AtomicU32::new(0);
        let s = measure(
            "share.updated(write)",
            || {
                let k = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let it = it.clone();
                async move { w.rename_on(1, bob, &it, &format!("w{i}-{k}")).await }
            },
            |r| r.status == 200,
            || {
                w.call(
                    Req::new("PATCH", &format!("/api/v2/resources/{it}/shares/{sh}"))
                        .bearer(&alice.at)
                        .idem(&key())
                        .json(json!({"role": "Viewer"})),
                )
            },
        )
        .await;
        bound(&s);
        // Still a viewer.
        get1(w, bob, &it).await.expect(200);

        // share.expired: the commit instant is the expiry itself.
        let it = w.item(alice, &o.folder, &format!("se{i}")).await;
        let exp = later_us(Duration::from_millis(2_500));
        let r = w
            .call(
                Req::post(&format!("/api/v2/resources/{it}/shares"))
                    .bearer(&alice.at)
                    .idem(&key())
                    .json(json!({"subject": {"user": bob.uid()}, "role": "Viewer", "expires_at_us": exp})),
            )
            .await;
        assert!(r.ok(), "{}", r.text());
        let s = measure(
            "share.expired",
            || get1(w, bob, &it),
            view,
            || async {
                let now = later_us(Duration::ZERO);
                if exp > now {
                    tokio::time::sleep(Duration::from_micros((exp - now) as u64)).await;
                }
                // A synthetic "response" marking the expiry instant.
                R {
                    status: 200,
                    headers: Default::default(),
                    raw: vec![],
                    body: Value::Null,
                    elapsed: Duration::ZERO,
                }
            },
        )
        .await;
        bound(&s);

        // link_share.revoked
        let it = w.item(alice, &o.folder, &format!("lr{i}")).await;
        let (lid, tok) = scn::link(w, alice, &it, json!({"role": "Viewer"})).await;
        let lt = resolve_lt(w, &tok, bob).await;
        let s = measure(
            "link_share.revoked",
            || get_link(w, &lt, &it),
            view,
            || {
                w.call(
                    Req::delete(&format!("/api/v2/resources/{it}/links/{lid}"))
                        .bearer(&alice.at)
                        .idem(&key()),
                )
            },
        )
        .await;
        bound(&s);

        // link_share.updated (Editor → Viewer): link writes stop.
        let it = w.item(alice, &o.folder, &format!("lu{i}")).await;
        let (lid, tok) = scn::link(w, alice, &it, json!({"role": "Editor"})).await;
        let lt = resolve_lt(w, &tok, bob).await;
        let n = std::sync::atomic::AtomicU32::new(0);
        let s = measure(
            "link_share.updated(write)",
            || {
                let k = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let (it, lt) = (it.clone(), lt.clone());
                async move {
                    w.n(1)
                        .call(
                            Req::new("PATCH", &format!("/api/v2/resources/{it}"))
                                .bearer(&lt)
                                .idem(&key())
                                .json(json!({"name": format!("lw{i}-{k}")})),
                        )
                        .await
                }
            },
            |r| r.status == 200,
            || {
                w.call(
                    Req::new("PATCH", &format!("/api/v2/resources/{it}/links/{lid}"))
                        .bearer(&alice.at)
                        .idem(&key())
                        .json(json!({"role": "Viewer"})),
                )
            },
        )
        .await;
        bound(&s);

        // link_share.expired
        let it = w.item(alice, &o.folder, &format!("le{i}")).await;
        let exp = later_us(Duration::from_millis(3_000));
        let (_, tok) = scn::link(
            w,
            alice,
            &it,
            json!({"role": "Viewer", "expires_at_us": exp}),
        )
        .await;
        let lt = resolve_lt(w, &tok, bob).await;
        let s = measure(
            "link_share.expired",
            || get_link(w, &lt, &it),
            view,
            || async {
                let now = later_us(Duration::ZERO);
                if exp > now {
                    tokio::time::sleep(Duration::from_micros((exp - now) as u64)).await;
                }
                R {
                    status: 200,
                    headers: Default::default(),
                    raw: vec![],
                    body: Value::Null,
                    elapsed: Duration::ZERO,
                }
            },
        )
        .await;
        bound(&s);

        // resource.moved: out of the folder bob can view.
        let shared = w.folder(alice, &o.folder, &format!("mv{i}")).await;
        let it = w.item(alice, &shared, &format!("moved{i}")).await;
        w.share_user(alice, &shared, bob, "Viewer")
            .await
            .expect(201);
        let s = measure(
            "resource.moved",
            || get1(w, bob, &it),
            view,
            || w.verb(alice, &it, "move", json!({"parent": other})),
        )
        .await;
        bound(&s);

        // resource.inherit_changed
        let shared = w.folder(alice, &o.folder, &format!("ih{i}")).await;
        let it = w.item(alice, &shared, "inh").await;
        w.share_user(alice, &shared, bob, "Viewer")
            .await
            .expect(201);
        let s = measure(
            "resource.inherit_changed",
            || get1(w, bob, &it),
            view,
            || {
                w.call(
                    Req::new("PUT", &format!("/api/v2/resources/{it}/inheritance"))
                        .bearer(&alice.at)
                        .idem(&key())
                        .json(json!({"inherit": false})),
                )
            },
        )
        .await;
        bound(&s);

        // resource.trashed (bob keeps view; content access ends: resource_trashed).
        let it = w.item(alice, &o.folder, &format!("tr{i}")).await;
        w.share_user(alice, &it, bob, "Editor").await.expect(201);
        let s = measure(
            "resource.trashed",
            || get1(w, bob, &it),
            view,
            || w.verb(alice, &it, "trash", json!({})),
        )
        .await;
        bound(&s);

        // resource.purged (from trashed, viewers see resource_trashed; after purge not_found).
        let s = measure(
            "resource.purged",
            || get1(w, bob, &it),
            |r| r.code() == "resource_trashed",
            || w.verb(alice, &it, "purge", json!({})),
        )
        .await;
        bound(&s);
    }
    wo.finish().await;
}

/// Identity-side revocations: group membership removal (direct and nested, L.6-4), user
/// disable, session revocation, tenant role revocation, and policy tightening for links.
#[tokio::test]
async fn identity_side_revocations_within_bound() {
    let Some(w) = scn::world_with(two_nodes()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, admin) = (&o.alice, &o.admin);
    for i in 0..2 {
        // identity.group.membership_changed (direct).
        let victim = w.member(admin, &format!("gm{i}")).await;
        let g = scn::group(&w, admin, "g").await;
        scn::add_member(&w, admin, &g, json!({"user": victim.uid()})).await;
        let it = w.item(alice, &o.folder, &format!("g{i}")).await;
        w.call(
            Req::post(&format!("/api/v2/resources/{it}/shares"))
                .bearer(&alice.at)
                .idem(&key())
                .json(json!({"subject": {"group": g}, "role": "Viewer"})),
        )
        .await
        .expect(201);
        let s = measure(
            "group.member_removed",
            || get1(&w, &victim, &it),
            view,
            || {
                w.call(
                    Req::delete(&format!(
                        "/api/v2/admin/groups/{g}/members/{}?kind=user",
                        victim.uid()
                    ))
                    .bearer(&admin.at)
                    .idem(&key()),
                )
            },
        )
        .await;
        bound(&s);

        // Nested: outer has Viewer; inner ∈ outer; victim ∈ inner. Remove inner from outer.
        let victim = w.member(admin, &format!("ng{i}")).await;
        let outer = scn::group(&w, admin, "outer").await;
        let inner = scn::group(&w, admin, "inner").await;
        scn::add_member(&w, admin, &inner, json!({"user": victim.uid()})).await;
        let r = scn::add_member(&w, admin, &outer, json!({"group": inner})).await;
        assert!(r.ok(), "nest: {}", r.text());
        let it = w.item(alice, &o.folder, &format!("n{i}")).await;
        w.call(
            Req::post(&format!("/api/v2/resources/{it}/shares"))
                .bearer(&alice.at)
                .idem(&key())
                .json(json!({"subject": {"group": outer}, "role": "Viewer"})),
        )
        .await
        .expect(201);
        let s = measure(
            "group.nested_removed",
            || get1(&w, &victim, &it),
            view,
            || {
                w.call(
                    Req::delete(&format!(
                        "/api/v2/admin/groups/{outer}/members/{inner}?kind=group"
                    ))
                    .bearer(&admin.at)
                    .idem(&key()),
                )
            },
        )
        .await;
        bound(&s);

        // identity.user.disabled
        let victim = w.member(admin, &format!("ud{i}")).await;
        let it = w.item(alice, &o.folder, &format!("d{i}")).await;
        w.share_user(alice, &it, &victim, "Viewer")
            .await
            .expect(201);
        let s = measure(
            "user.disabled",
            || get1(&w, &victim, &it),
            view,
            || {
                w.call(
                    Req::post(&format!("/api/v2/admin/users/{}:disable", victim.uid()))
                        .bearer(&admin.at)
                        .idem(&key())
                        .json(json!({})),
                )
            },
        )
        .await;
        bound(&s);

        // identity.session.revoked: session 2 revokes session 1.
        let mut victim = w.member(admin, &format!("sr{i}")).await;
        let s1 = victim.clone();
        w.login(&mut victim).await;
        let it = w.item(alice, &o.folder, &format!("s{i}")).await;
        w.share_user(alice, &it, &victim, "Viewer")
            .await
            .expect(201);
        let s = measure(
            "session.revoked",
            || get1(&w, &s1, &it),
            view,
            || w.call(Req::delete(&format!("/api/v2/me/sessions/{}", s1.sid)).bearer(&victim.at)),
        )
        .await;
        bound(&s);

        // Tenant role revoked (acl_change on core.tenant): a second admin loses administer.
        let second = w.member(admin, &format!("ad{i}")).await;
        w.call(
            Req::post("/api/v2/admin/roles")
                .bearer(&admin.at)
                .idem(&key())
                .json(json!({"role": "admin", "subject": format!("user:{}", second.uid())})),
        )
        .await
        .expect(200);
        let s = measure(
            "tenant_role.revoked",
            || {
                w.n(1)
                    .call(Req::get("/api/v2/admin/policies").bearer(&second.at))
            },
            |r| r.status == 200,
            || {
                w.call(
                    Req::delete(&format!("/api/v2/admin/roles/admin/user:{}", second.uid()))
                        .bearer(&admin.at)
                        .idem(&key()),
                )
            },
        )
        .await;
        bound(&s);

        // Policy tightening [R4]: link_sharing → disabled suspends tenant links; loosening
        // restores them.
        let it = w.item(alice, &o.folder, &format!("p{i}")).await;
        let (_, tok) = scn::link(&w, alice, &it, json!({"role": "Viewer"})).await;
        let lt = resolve_lt(&w, &tok, &o.bob).await;
        let s = measure(
            "policy.link_sharing_disabled",
            || get_link(&w, &lt, &it),
            view,
            || scn::patch_policy(&w, admin, json!({"link_sharing": "disabled"})),
        )
        .await;
        bound(&s);
        let r = scn::resolve(&w, &tok, None, Some(&o.bob)).await;
        r.expect_code(404, "not_found");
        scn::patch_policy(&w, admin, json!({"link_sharing": "tenant"}))
            .await
            .expect(200);
        w.until(
            "link restored after loosening",
            Duration::from_secs(10),
            || async { get_link(&w, &lt, &it).await.status == 200 },
        )
        .await;
    }
    w.finish().await;
}

/// L.6-4 simultaneous read/revoke: eight concurrent readers on two nodes during a share
/// revocation. No read that started after the commit is allowed.
#[tokio::test]
async fn simultaneous_reads_and_revocation() {
    let Some(w) = scn::world_with(two_nodes()).await else {
        return;
    };
    let o = scn::org(&w).await;
    for round in 0..3 {
        let it = w.item(&o.alice, &o.folder, &format!("sim{round}")).await;
        let sh = w
            .share_user(&o.alice, &it, &o.bob, "Viewer")
            .await
            .s("share_id");
        w.await_view(&o.bob, &it).await;
        let commit: Mutex<Option<Instant>> = Mutex::new(None);
        let log: Mutex<Vec<(Instant, Instant, bool)>> = Mutex::new(Vec::new());
        let reader = |node: usize| {
            let (it, log, commit, w, bob) = (it.clone(), &log, &commit, &w, &o.bob);
            async move {
                loop {
                    let s = Instant::now();
                    let r = w.get_on(node, bob, &it).await;
                    let e = Instant::now();
                    log.lock().unwrap().push((s, e, r.status == 200));
                    if let Some(c) = *commit.lock().unwrap()
                        && e.duration_since(c) > Duration::from_millis(1500)
                    {
                        break;
                    }
                }
            }
        };
        let revoker = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let r = w
                .call(
                    Req::delete(&format!("/api/v2/resources/{it}/shares/{sh}"))
                        .bearer(&o.alice.at)
                        .idem(&key()),
                )
                .await;
            assert!(r.ok(), "{}", r.text());
            *commit.lock().unwrap() = Some(Instant::now());
        };
        tokio::join!(
            reader(0),
            reader(1),
            reader(0),
            reader(1),
            reader(0),
            reader(1),
            reader(0),
            reader(1),
            revoker
        );
        let c = commit.lock().unwrap().unwrap();
        let log = log.lock().unwrap().clone();
        let after = log.iter().filter(|(s, _, a)| *s >= c && *a).count();
        let overlap = log
            .iter()
            .filter(|(s, e, a)| *s < c && *e > c && *a)
            .count();
        let last_allowed_end = log
            .iter()
            .filter(|(_, _, a)| *a)
            .map(|(_, e, _)| *e)
            .max()
            .map(|e| if e > c { ms(e - c) } else { -ms(c - e) });
        record(&format!(
            "revocation simultaneous round={round} reads={} after_commit_allowed={after} overlap_allowed={overlap} last_allowed_end_rel_commit_ms={last_allowed_end:?}",
            log.len()
        ));
        assert_eq!(after, 0, "reads started after the commit were allowed");
    }
    w.finish().await;
}

/// [R2] With the projector paused, a revocation committed before a request makes that request
/// fail closed (`projection_behind`, 503, within the ADS wait budget), never allow.
#[tokio::test]
async fn paused_projector_fails_closed_after_revocation() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    let it = w.item(&o.alice, &o.folder, "pp").await;
    let sh = w
        .share_user(&o.alice, &it, &o.bob, "Editor")
        .await
        .s("share_id");
    w.await_view(&o.bob, &it).await;
    w.pause_projector(true);
    w.call(
        Req::delete(&format!("/api/v2/resources/{it}/shares/{sh}"))
            .bearer(&o.alice.at)
            .idem(&key()),
    )
    .await;
    for _ in 0..3 {
        let r = w.get(&o.bob, &it).await;
        assert_ne!(
            r.status,
            200,
            "allowed on the older projection: {}",
            r.text()
        );
        r.expect_code(503, "unavailable");
        assert!(r.has_detail("projection_behind"), "{}", r.text());
        assert!(r.body["consistency_token"].is_string(), "{}", r.text());
        assert!(
            r.elapsed < crate::fx::ADS_WAIT + Duration::from_millis(800),
            "{:?}",
            r.elapsed
        );
        let wr = w.rename_on(0, &o.bob, &it, "nope").await;
        assert_ne!(wr.status, 200, "write allowed on the older projection");
    }
    w.pause_projector(false);
    w.until("denied after catch-up", Duration::from_secs(10), || async {
        w.get(&o.bob, &it).await.status == 404
    })
    .await;
    w.finish().await;
}

/// [R2] [OP-5] Concurrent writes vs. an ACL downgrade: no write whose authorization started
/// after the downgrade commit lands; overlapping writes are counted (bounded by the age fence).
#[tokio::test]
async fn concurrent_writes_vs_acl_change_never_commit_after() {
    let Some(w) = scn::world_with(two_nodes()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let mut total_overlap = 0;
    for round in 0..3 {
        let it = w.item(&o.alice, &o.folder, &format!("cw{round}")).await;
        let sh = w
            .share_user(&o.alice, &it, &o.bob, "Editor")
            .await
            .s("share_id");
        w.await_view(&o.bob, &it).await;
        let commit: Mutex<Option<Instant>> = Mutex::new(None);
        let log: Mutex<Vec<(Instant, Instant, bool, String)>> = Mutex::new(Vec::new());
        let writer = |node: usize, tag: u32| {
            let (it, log, commit, w, bob) = (it.clone(), &log, &commit, &w, &o.bob);
            async move {
                let mut k = 0u32;
                loop {
                    k += 1;
                    let name = format!("cw{round}-{tag}-{k}");
                    let s = Instant::now();
                    let r = w.rename_on(node, bob, &it, &name).await;
                    let e = Instant::now();
                    log.lock().unwrap().push((s, e, r.status == 200, name));
                    if let Some(c) = *commit.lock().unwrap()
                        && e.duration_since(c) > Duration::from_millis(1500)
                    {
                        break;
                    }
                }
            }
        };
        let revoker = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let r = w
                .call(
                    Req::new("PATCH", &format!("/api/v2/resources/{it}/shares/{sh}"))
                        .bearer(&o.alice.at)
                        .idem(&key())
                        .json(json!({"role": "Viewer"})),
                )
                .await;
            assert!(r.ok(), "{}", r.text());
            *commit.lock().unwrap() = Some(Instant::now());
        };
        tokio::join!(writer(0, 0), writer(1, 1), writer(1, 2), revoker);
        let c = commit.lock().unwrap().unwrap();
        let log = log.lock().unwrap().clone();
        let after: Vec<_> = log.iter().filter(|(s, _, a, _)| *s >= c && *a).collect();
        let overlap = log
            .iter()
            .filter(|(s, e, a, _)| *s < c && *e > c && *a)
            .count();
        total_overlap += overlap;
        record(&format!(
            "revocation concurrent-write round={round} writes={} after_commit_committed={} overlap_committed={overlap}",
            log.len(),
            after.len()
        ));
        assert!(
            after.is_empty(),
            "writes started after the commit landed: {after:?}"
        );
        // The final name is one written by a write that was allowed.
        let g = w.get(&o.alice, &it).await;
        let final_name = g.s("name");
        let allowed_names: Vec<&String> = log.iter().filter(|x| x.2).map(|x| &x.3).collect();
        assert!(
            allowed_names.contains(&&final_name) || final_name == format!("cw{round}"),
            "final name {final_name} was written by a refused write"
        );
    }
    record(&format!(
        "revocation concurrent-write total_overlap={total_overlap}"
    ));
    w.finish().await;
}

/// [R3] Decision caches across nodes with Valkey: an entry written by node A is never used by
/// node B after B applied a later revocation; both nodes deny after the revocation.
#[tokio::test]
async fn valkey_cache_entry_never_used_after_revocation() {
    let Some(w) = scn::world_with(Opts {
        nodes: vec![Valkey::Real, Valkey::Real],
        ..Opts::default()
    })
    .await
    else {
        return;
    };
    let o = scn::org(&w).await;
    let it = w.item(&o.alice, &o.folder, "vk").await;
    let sh = w
        .share_user(&o.alice, &it, &o.bob, "Viewer")
        .await
        .s("share_id");
    w.await_view(&o.bob, &it).await;
    for _ in 0..5 {
        w.get_on(0, &o.bob, &it).await.expect(200);
        w.get_on(1, &o.bob, &it).await.expect(200);
    }
    let s = measure(
        "share.revoked(valkey)",
        || get1(&w, &o.bob, &it),
        view,
        || {
            w.call(
                Req::delete(&format!("/api/v2/resources/{it}/shares/{sh}"))
                    .bearer(&o.alice.at)
                    .idem(&key()),
            )
        },
    )
    .await;
    bound(&s);
    for n in 0..2 {
        for _ in 0..10 {
            let r = w.get_on(n, &o.bob, &it).await;
            assert_ne!(
                r.status, 200,
                "node {n} served a cached allow after the revocation"
            );
        }
    }
    w.finish().await;
}

/// Summary across the samples of this process (printed and recorded; the per-kind assertions
/// already enforce 100% ≤ S).
#[tokio::test]
async fn zz_revocation_summary() {
    // Runs last alphabetically within the module when tests are sequential; harmless otherwise.
    tokio::time::sleep(Duration::from_millis(10)).await;
    let mut v: Vec<Duration> = SAMPLES.lock().unwrap().iter().map(|s| s.latency).collect();
    if v.is_empty() {
        return;
    }
    let n = v.len();
    let p99 = pct(&mut v, 0.99);
    let max = *v.last().unwrap();
    record(&format!(
        "revocation summary samples={n} p50_ms={:.1} p99_ms={:.1} max_ms={:.1}",
        ms(pct(&mut v, 0.5)),
        ms(p99),
        ms(max)
    ));
    assert!(p99 <= Duration::from_secs(2));
}

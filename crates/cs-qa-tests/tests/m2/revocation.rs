//! Contract §13, revocation bound, with §4.5 and §13.1 numbers 1, 14, 15, 19 and 23.
//!
//! Definitions. The revocation is made on node 0 and the revoked caller asks node 1, one request
//! after another. T0 is when the revoking client has its answer (the commit is before that), or
//! for an expiry the instant `expires_at`. For each sample these times after T0 are recorded, each
//! polled every 5 ms:
//! * delivery: the signed record of the revocation is in the feed;
//! * application: the consumer of node 1 has applied it;
//! * denial: the first refused request that began at or after T0 has its answer.
//!
//! A smaller time than 0 is recorded as 0: delivery often happens before the answer arrives.

use crate::fx::{
    self, MEMBER, Opts, R, S, U, World, after, bare, delete, get, if_match, lock, ms, patch,
    percentile, post, put, record, rfc3339_in,
};
use crate::m1fx::Req;
use crate::scn::{self, Org, own};
use cs_common::vector::DomainId;
use serde_json::json;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Samples of each type: a few in every run, `CS_QA_REVOCATIONS=100` for the gate record.
fn samples() -> usize {
    let asked = std::env::var("CS_QA_REVOCATIONS").ok();
    asked.map_or(5, |n| n.parse().expect("CS_QA_REVOCATIONS is a number"))
}

#[derive(Debug, Clone, Copy)]
struct Sample {
    delivery: Duration,
    application: Duration,
    denial: Duration,
    /// Requests that began after T0 and were allowed.
    allowed_after: usize,
    /// The first refusal was `unavailable`: the node could not prove that it is current.
    stale: bool,
}

enum Revocation {
    /// What a client sends on node 0.
    Sent(U, Req),
    /// An expiry at this moment.
    At(Instant),
}

fn since(earlier: Instant, later: Instant) -> Duration {
    later.saturating_duration_since(earlier)
}

/// The number of revocation records of the tenant.
async fn records(w: &World, tenant: &str) -> i64 {
    let sql = format!("SELECT count(*) FROM revocation_records WHERE tenant_id = '{tenant}'");
    w.count(DomainId::Authz, &sql).await
}

/// Ask with `token` while `revocation` happens.
async fn measure(w: &World, who: &U, token: &str, ask: &Req, revocation: Revocation) -> Sample {
    let granted = || async { w.with_token(1, token, ask.clone()).await.status == 200 };
    w.until("access before the revocation", 20, granted).await;
    w.settle(who.tenant).await;
    let tenant = who.tenant.to_string();
    let before = records(w, &tenant).await;
    let applied_before = w.nodes[1].applied(who.tenant);

    let started: Mutex<Option<Instant>> = Mutex::new(None);
    let answers: Mutex<Vec<(Instant, Instant, u16)>> = Mutex::new(Vec::new());
    let limit = S + Duration::from_secs(8);
    let over = |t0: Option<Instant>| t0.is_some_and(|t0| t0.elapsed() > limit);
    let asking = async {
        loop {
            let began = Instant::now();
            let answer = w.with_token(1, token, ask.clone()).await;
            let known = [200, 401, 404, 409, 503].contains(&answer.status);
            assert!(known, "{}", answer.text());
            lock(&answers).push((began, Instant::now(), answer.status));
            let t0 = *lock(&started);
            let refused = answer.status != 200 && answer.status != 503;
            // A little longer than the refusal, to see an access that comes back.
            let done = t0.is_some_and(|t0| began > t0 + Duration::from_millis(300));
            if (refused && done) || over(t0) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let revoking = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let t0 = match revocation {
            Revocation::Sent(by, request) => {
                let done = w.on(0, &by, request).await;
                assert!(done.is_ok(), "{}", done.text());
                Instant::now()
            }
            Revocation::At(at) => {
                tokio::time::sleep_until(at.into()).await;
                at
            }
        };
        *lock(&started) = Some(t0);
    };
    let delivered = async {
        while records(w, &tenant).await == before && !over(*lock(&started)) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Instant::now()
    };
    let applied = async {
        loop {
            let now = w.nodes[1].applied(who.tenant);
            let new = now.is_some() && now > applied_before;
            if new || over(*lock(&started)) {
                return Instant::now();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let ((), (), delivered, applied) = tokio::join!(asking, revoking, delivered, applied);
    let t0 = lock(&started).expect("T0");
    let answers = answers.into_inner().unwrap();
    let after: Vec<_> = answers.iter().filter(|(began, ..)| *began >= t0).collect();
    let refused = after.iter().find(|(_, _, status)| *status != 200);
    let last_allowed = after.iter().rposition(|(_, _, status)| *status == 200);
    let first_refused = after.iter().position(|(_, _, status)| *status != 200);
    if let (Some(allowed), Some(refused)) = (last_allowed, first_refused) {
        assert!(allowed < refused, "access came back after it was refused");
    }
    let refused = refused.unwrap_or_else(|| panic!("never refused within {limit:?}"));
    Sample {
        delivery: since(t0, delivered),
        application: since(t0, applied),
        denial: since(t0, refused.1),
        allowed_after: after.iter().filter(|(_, _, s)| *s == 200).count(),
        stale: refused.2 == 503,
    }
}

/// Records and checks the samples of one type.
fn judge(what: &str, samples: &[Sample]) {
    let column = |of: fn(&Sample) -> Duration| {
        let mut times: Vec<Duration> = samples.iter().map(of).collect();
        [0.5, 0.99, 1.0].map(|part| ms(percentile(&mut times, part)))
    };
    record(&format!(
        "revocation type={what} n={} ms p50/p99/max: delivery={:.0?} application={:.0?} \
         denial={:.0?} allowed_after_answer={} stale={}",
        samples.len(),
        column(|s| s.delivery),
        column(|s| s.application),
        column(|s| s.denial),
        samples.iter().map(|s| s.allowed_after).sum::<usize>(),
        samples.iter().filter(|s| s.stale).count(),
    ));
    // S is the 2 s of the 99% too, so every sample has to be within it.
    for (n, sample) in samples.iter().enumerate() {
        assert!(sample.denial <= S, "{what}, sample {n}: {sample:?}");
    }
}

fn reading(id: &str) -> Req {
    get(&format!("/resources/{id}"))
}

/// A new file in `parent` that `bob` may view through a share of its own: (file, share).
async fn shared_file(w: &World, o: &Org, parent: &str) -> (String, String) {
    let file = own(&w.file(&o.alice, parent, &fx::uniq("f")).await);
    let share = w.share(&o.alice, &file, &o.bob, "viewer").await;
    (file, share)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocations_of_resources_reach_every_node_in_time() {
    let Some(w) = World::new(crate::load::unlimited(Opts::timed(2))).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, bob) = (&o.alice, &o.bob);
    let sent = |request| Revocation::Sent(alice.clone(), request);

    let mut found = Vec::new();
    for _ in 0..samples() {
        let (file, share) = shared_file(&w, &o, &o.folder).await;
        let revoke = sent(delete(&format!("/resources/{file}/shares/{share}")));
        found.push(measure(&w, bob, &bob.token, &reading(&file), revoke).await);
    }
    judge("share_revoke", &found);

    // The request that fails is one that the lower role does not allow.
    let mut found = Vec::new();
    for _ in 0..samples() {
        let file = own(&w.file(alice, &o.folder, &fx::uniq("f")).await);
        let share = w.share(alice, &file, bob, "manager").await;
        let lower = patch(
            &format!("/resources/{file}/shares/{share}"),
            json!({ "role": "viewer" }),
        );
        // Reading the links needs `share`; a refusal is `permission_denied`.
        let asks = get(&format!("/resources/{file}/link-shares"));
        found.push(measure_role(&w, bob, &asks, alice, lower).await);
    }
    judge("role_downgrade", &found);

    let mut found = Vec::new();
    for _ in 0..samples() {
        let folder = own(&w.folder(alice, &o.space, &fx::uniq("shared")).await);
        w.share(alice, &folder, bob, "viewer").await;
        let file = w.file(alice, &folder, &fx::uniq("f")).await;
        let path = format!("/resources/{}/inheritance", fx::id(&file));
        let request = put(&path, json!({ "inherit": false }));
        let alone = sent(if_match(request, fx::version(&file)));
        let ask = reading(fx::id(&file));
        found.push(measure(&w, bob, &bob.token, &ask, alone).await);
    }
    judge("inheritance_break", &found);

    let mut found = Vec::new();
    for _ in 0..samples() {
        let folder = own(&w.folder(alice, &o.space, &fx::uniq("shared")).await);
        w.share(alice, &folder, bob, "viewer").await;
        let file = w.file(alice, &folder, &fx::uniq("f")).await;
        let path = format!("/resources/{}/move", fx::id(&file));
        let request = post(&path, json!({ "parent_id": o.sub }));
        let out = sent(if_match(request, fx::version(&file)));
        let ask = reading(fx::id(&file));
        found.push(measure(&w, bob, &bob.token, &ask, out).await);
    }
    judge("move_out", &found);

    // Of a file below a folder: the revocation is on an ancestor.
    let mut found = Vec::new();
    for _ in 0..samples() {
        let folder = own(&w.folder(alice, &o.space, &fx::uniq("shared")).await);
        w.share(alice, &folder, bob, "viewer").await;
        let file = own(&w.file(alice, &folder, &fx::uniq("f")).await);
        let version = w.current(alice, &folder).await;
        let trash = bare("POST", &format!("/resources/{folder}/trash"));
        let trash = sent(if_match(trash, version));
        found.push(measure(&w, bob, &bob.token, &reading(&file), trash).await);
    }
    judge("trash", &found);

    let link = json!({ "role": "viewer", "audience": "tenant" });
    let mut found = Vec::new();
    for _ in 0..samples() {
        let file = own(&w.file(alice, &o.folder, &fx::uniq("f")).await);
        let (share, token) = w.link(alice, &file, link.clone()).await;
        let opened = w.open(0, Some(bob), &token, None).await.expect(200);
        let revoke = sent(delete(&format!("/resources/{file}/link-shares/{share}")));
        let token = opened.s("access_token");
        found.push(measure(&w, bob, &token, &reading(&file), revoke).await);
    }
    judge("link_revoke", &found);
    assert_eq!(*lock(&w.ended), Vec::<String>::new());
    w.finish().await;
}

/// As [`measure`], for a refusal that is `permission_denied`: the resource stays visible.
async fn measure_role(w: &World, who: &U, ask: &Req, by: &U, lower: Req) -> Sample {
    let granted = || async { w.with_token(1, &who.token, ask.clone()).await.status == 200 };
    w.until("access before the downgrade", 20, granted).await;
    w.settle(who.tenant).await;
    let tenant = who.tenant.to_string();
    let before = records(w, &tenant).await;
    let applied_before = w.nodes[1].applied(who.tenant);
    let done = w.on(0, by, lower).await;
    assert!(done.is_ok(), "{}", done.text());
    let t0 = Instant::now();
    let limit = S + Duration::from_secs(8);
    let delivered = async {
        while records(w, &tenant).await == before && t0.elapsed() < limit {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        t0.elapsed()
    };
    let applied = async {
        while w.nodes[1]
            .applied(who.tenant)
            .is_none_or(|now| Some(now) <= applied_before)
            && t0.elapsed() < limit
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        t0.elapsed()
    };
    let refused = async {
        let mut allowed = 0;
        loop {
            let answer = w.with_token(1, &who.token, ask.clone()).await;
            match answer.status {
                200 => allowed += 1,
                // Without a pause, these requests use up the limit of listings.
                403 | 503 => return (t0.elapsed(), allowed, answer.status == 503),
                _ => panic!("{}", answer.text()),
            }
            assert!(t0.elapsed() < limit, "never refused");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let (delivery, application, (denial, allowed_after, stale)) =
        tokio::join!(delivered, applied, refused);
    Sample {
        delivery,
        application,
        denial,
        allowed_after,
        stale,
    }
}

/// Shares and links that expire (number 15). T0 is `expires_at` itself, which is stricter than the
/// contract: it lets the reconciler take another period.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_expires_is_refused_in_time() {
    let Some(w) = World::new(Opts::timed(2)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, bob) = (&o.alice, &o.bob);
    let life = Duration::from_secs(6);
    for kind in ["share_expiry", "link_expiry"] {
        let mut found = Vec::new();
        let mut files = Vec::new();
        for _ in 0..samples() {
            let file = own(&w.file(alice, &o.folder, &fx::uniq("f")).await);
            w.settle(o.tenant).await;
            // The instant is a little later than the time that is sent, never earlier.
            let ends = rfc3339_in(life);
            let at = Instant::now() + life;
            let token = if kind == "share_expiry" {
                let body = json!({
                    "subject": bob.subject(), "role": "viewer", "expires_at": ends,
                });
                let request = post(&format!("/resources/{file}/shares"), body);
                w.by(alice, request).await.expect(201);
                bob.token.clone()
            } else {
                let body = json!({ "role": "viewer", "audience": "tenant", "expires_at": ends });
                let (_, token) = w.link(alice, &file, body).await;
                let opened = w.open(0, Some(bob), &token, None).await.expect(200);
                opened.s("access_token")
            };
            let expiry = Revocation::At(at);
            found.push(measure(&w, bob, &token, &reading(&file), expiry).await);
            files.push(file);
        }
        judge(kind, &found);
        // What a revoke does was done: the state, and a version for `If-Match` (§5.1).
        let table = if kind == "share_expiry" {
            "shares"
        } else {
            "link_shares"
        };
        let sql = format!(
            "SELECT count(*) FROM {table} WHERE tenant_id = '{}' AND state = 'expired'",
            o.tenant
        );
        let all = i64::try_from(files.len()).unwrap();
        let ended = || async { w.count(DomainId::Resources, &sql).await == all };
        w.until("the reconciler has ended them", 20, ended).await;
    }

    // With the reconciler stopped, the time still counts (§5.1).
    w.expiry.stop().await;
    let file = own(&w.file(alice, &o.folder, "late").await);
    let body = json!({
        "subject": bob.subject(), "role": "viewer",
        "expires_at": rfc3339_in(Duration::from_secs(4)),
    });
    let made = Instant::now();
    let request = post(&format!("/resources/{file}/shares"), body);
    w.by(alice, request).await.expect(201);
    let allowed = || async { w.with_token(1, &bob.token, reading(&file)).await.status == 200 };
    w.until("the share works", 4, allowed).await;
    let past = made + Duration::from_millis(4_100);
    tokio::time::sleep_until(past.into()).await;
    let late = w.with_token(1, &bob.token, reading(&file)).await;
    late.not_found();
    w.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocations_of_identities_reach_every_node_in_time() {
    let Some(w) = World::new(Opts::timed(2)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, admin) = (&o.alice, &o.admin);

    // Directly in the group, and through a group in the group.
    let mut found = Vec::new();
    for n in 0..samples() {
        let user = w.user(o.tenant, &fx::uniq("member"), MEMBER).await;
        let outer = scn::group(&w, admin, "outer").await;
        let inner = scn::group(&w, admin, "inner").await;
        let id = user.id.to_string();
        let member = if n % 2 == 0 {
            scn::join(&w, admin, &outer, "user", &id).await;
            &id
        } else {
            scn::join(&w, admin, &inner, "user", &id).await;
            scn::join(&w, admin, &outer, "group", &inner).await;
            &inner
        };
        let file = own(&w.file(alice, &o.folder, &fx::uniq("f")).await);
        scn::share_with_group(&w, alice, &file, &outer, "viewer").await;
        let leave = delete(&format!("/admin/groups/{outer}/members/{member}"));
        let leave = Revocation::Sent(admin.clone(), leave);
        found.push(measure(&w, &user, &user.token, &reading(&file), leave).await);
    }
    judge("group_membership_removal", &found);

    let mut found = Vec::new();
    for _ in 0..samples() {
        let user = w.user(o.tenant, &fx::uniq("disabled"), MEMBER).await;
        let file = own(&w.file(alice, &o.folder, &fx::uniq("f")).await);
        w.share(alice, &file, &user, "viewer").await;
        let path = format!("/admin/users/{}", user.id);
        let version = w.by(admin, get(&path)).await.expect(200).version();
        let disable = if_match(patch(&path, json!({ "state": "disabled" })), version);
        let disable = Revocation::Sent(admin.clone(), disable);
        found.push(measure(&w, &user, &user.token, &reading(&file), disable).await);
    }
    judge("user_disable", &found);

    // The session of the caller, and the session that opened a `tenant` link (number 19).
    for link in [false, true] {
        let mut found = Vec::new();
        for _ in 0..samples() {
            let user = w.user(o.tenant, &fx::uniq("session"), MEMBER).await;
            let other = w.session(o.tenant, user.id).await;
            let file = own(&w.file(alice, &o.folder, &fx::uniq("f")).await);
            let token = if link {
                let body = json!({ "role": "viewer", "audience": "tenant" });
                let (_, token) = w.link(alice, &file, body).await;
                let opened = w.open(0, Some(&user), &token, None).await.expect(200);
                opened.s("access_token")
            } else {
                w.share(alice, &file, &user, "viewer").await;
                user.token.clone()
            };
            let end = delete(&format!("/me/sessions/{}", user.session));
            let end = Revocation::Sent(other.clone(), end);
            found.push(measure(&w, &user, &token, &reading(&file), end).await);
            // The other session goes on.
            if !link {
                w.on(1, &other, reading(&file)).await.expect(200);
            }
        }
        let kind = if link {
            "session_revoke_of_a_link"
        } else {
            "session_revoke"
        };
        judge(kind, &found);
    }
    w.finish().await;
}

/// §4.5, numbers 1 and 14: writes on one node against a revocation on another. A share, a link and
/// a move out change the file or its folder, so the database gives an order: nothing is written
/// after the revocation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_write_commits_after_the_revocation() {
    let Some(w) = World::new(Opts::nodes(2)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, bob) = (&o.alice, &o.bob);
    for round in 0..4 {
        for by_link in [false, true] {
            let made = w.file(alice, &o.folder, &fx::uniq("f")).await;
            let file = own(&made);
            let (path, token) = if by_link {
                let body = json!({ "role": "editor", "audience": "tenant" });
                let (share, token) = w.link(alice, &file, body).await;
                let opened = w.open(0, Some(bob), &token, None).await.expect(200);
                (format!("link-shares/{share}"), opened.s("access_token"))
            } else {
                let share = w.share(alice, &file, bob, "editor").await;
                (format!("shares/{share}"), bob.token.clone())
            };
            w.settle(o.tenant).await;
            let first = w.current(alice, &file).await;
            let over = AtomicBool::new(false);
            let writing = async {
                let (mut version, mut n) = (first, 0);
                loop {
                    let ended = over.load(Ordering::SeqCst);
                    let body = json!({ "name": format!("name {n}") });
                    let rename = patch(&format!("/resources/{file}"), body).idem(&fx::new_id());
                    let done = w.with_token(1, &token, if_match(rename, version)).await;
                    n += 1;
                    match done.status {
                        200 => {
                            assert!(!ended, "a write began after the revocation and succeeded");
                            version = done.version();
                        }
                        404 => return version,
                        // The revocation has changed the version, or the node is not current yet.
                        412 | 503 if n < 500 => {}
                        _ => panic!("{}", done.text()),
                    }
                }
            };
            let revoking = async {
                tokio::time::sleep(Duration::from_millis(150 + 40 * round)).await;
                let request = delete(&format!("/resources/{file}/{path}"));
                w.on(0, alice, request).await.expect(200);
                over.store(true, Ordering::SeqCst);
            };
            let (last_written, ()) = tokio::join!(writing, revoking);
            assert!(last_written > first, "nothing was written before");
            // Every change is one version, so the revocation is the last change of all.
            assert_eq!(w.current(alice, &file).await, last_written + 1);
        }
    }
    w.finish().await;
}

/// Number 19, the part that no request shows: a request with the token of a link also looks at the
/// session of its opener in the identity domain, and is refused by that. The decision itself has to
/// refuse as well, on a node that only follows the feed.
#[tokio::test]
async fn a_link_ends_with_the_session_that_opened_it() {
    let Some(w) = World::new(Opts::timed(2)).await else {
        return;
    };
    let o = scn::org(&w).await;
    for round in 0..samples() {
        let user = w.user(o.tenant, &fx::uniq("opener"), MEMBER).await;
        let other = w.session(o.tenant, user.id).await;
        let body = json!({ "role": "viewer", "audience": "tenant" });
        let (link, token) = w.link(&o.alice, &o.file, body).await;
        for opener in [&user, &other] {
            w.open(1, Some(opener), &token, None).await.expect(200);
        }
        w.settle(o.tenant).await;
        let node = &w.nodes[1];
        let may = async |opener: &U| node.link_may_view(&link, opener, &o.file).await;
        for opener in [&user, &other] {
            // Twice, so that the second answer may come from the cache.
            for _ in 0..2 {
                w.until("access through the link", 20, || async {
                    may(opener).await == Ok(true)
                })
                .await;
            }
        }
        let end = delete(&format!("/me/sessions/{}", user.session));
        let ended = w.on(0, &other, end).await;
        assert!(ended.is_ok(), "{}", ended.text());
        let t0 = Instant::now();
        while may(&user).await == Ok(true) {
            assert!(t0.elapsed() <= S, "round {round}: still allowed after S");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        record(&format!(
            "link decision after the opener's session ended: refused after {:.0} ms",
            ms(t0.elapsed())
        ));
        // It stays so, and the other session of the same person is not touched.
        w.settle(o.tenant).await;
        w.until("a current node", 20, || async {
            may(&other).await == Ok(true)
        })
        .await;
        assert_eq!(may(&user).await, Ok(false));
    }
    w.finish().await;
}

/// §4.5 and §3.4, numbers 1 and 23, step by step: the projection does not know the revocation.
#[tokio::test]
async fn an_old_projection_lets_no_write_through() {
    let opts = Opts::nodes(2).with(cs_common::config::PolicyKey::ProjectionWaitBudgetMs, 1_000);
    let Some(w) = World::new(opts).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, bob) = (&o.alice, &o.bob);
    let file = own(&w.file(alice, &o.folder, "f").await);
    let share = w.share(alice, &file, bob, "editor").await;
    let (link, token) = {
        let body = json!({ "role": "editor", "audience": "tenant" });
        w.link(alice, &file, body).await
    };
    let opened = w.open(1, Some(bob), &token, None).await.expect(200);
    let link_token = opened.s("access_token");
    let group = scn::group(&w, &o.admin, "g").await;
    let carol = w.user(o.tenant, &fx::uniq("carol"), MEMBER).await;
    scn::join(&w, &o.admin, &group, "user", &carol.id.to_string()).await;
    let grouped = own(&w.file(alice, &o.folder, "grouped").await);
    scn::share_with_group(&w, alice, &grouped, &group, "editor").await;
    w.settle(o.tenant).await;
    for (id, token) in [
        (&file, &link_token),
        (&file, &bob.token),
        (&grouped, &carol.token),
    ] {
        w.with_token(1, token, reading(id)).await.expect(200);
    }

    w.updater.stop().await;
    // The answers of these writes are decided on what the projection already holds.
    w.unlink(alice, &file, &link).await.expect(200);
    let without_projection = delete(&format!("/resources/{file}/shares/{share}"));
    let second = w.with_token(0, &alice.token, without_projection.idem(&fx::new_id()));
    let second = second.await;
    // The fence refuses it: the first change of the file is not in the projection.
    second.refused(503, "unavailable", "projection_behind");
    let context = alice.context().unwrap();

    // Without a token, reads show the projection as it is.
    w.with_token(1, &link_token, reading(&file))
        .await
        .expect(200);
    // With the token of the revocation, they wait for it, and do not answer from before.
    let waited = Instant::now();
    let read = w.with_token(1, &link_token, after(reading(&file), &context));
    read.await.refused(503, "unavailable", "projection_behind");
    assert!(waited.elapsed() >= Duration::from_millis(900));
    // Writes are refused in any case, also through a grant that was not touched.
    let version_of = |id: &str| format!("SELECT version FROM resources WHERE resource_id = '{id}'");
    let version = w.count(DomainId::Resources, &version_of(&file)).await;
    for token in [&link_token, &bob.token] {
        for expected in [version, version - 1] {
            let rename = patch(&format!("/resources/{file}"), json!({ "name": "late" }));
            let rename = if_match(rename.idem(&fx::new_id()), expected);
            let got = w.with_token(1, token, rename).await;
            assert!([412, 503].contains(&got.status), "{}", got.text());
        }
    }

    // An identity change is waited for by every write of the tenant (head wait).
    let gone = w.admin.disable_user(o.tenant, carol.id, None).await;
    gone.unwrap();
    let old = w.count(DomainId::Resources, &version_of(&grouped)).await;
    let rename = patch(&format!("/resources/{grouped}"), json!({ "name": "late" }));
    let rename = if_match(rename.idem(&fx::new_id()), old);
    let got = w.with_token(1, &carol.token, rename).await;
    assert!([401, 503].contains(&got.status), "{}", got.text());
    let now = w.count(DomainId::Resources, &version_of(&grouped)).await;
    assert_eq!(now, old);

    w.updater.start();
    w.settle(o.tenant).await;
    let read = w.with_token(1, &link_token, after(reading(&file), &context));
    read.await.not_found();
    let name = w.read(alice, &file).await.expect(200).s("name");
    assert_eq!(name, "f");
    w.finish().await;
}

/// §4.5, second case: a revocation in the identity domain. No write that begins after it is
/// allowed; what overlaps is the window D_w, which is recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_write_begins_after_an_identity_revocation_and_succeeds() {
    let Some(w) = World::new(Opts::timed(2)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let mut windows = Vec::new();
    for kind in ["disable", "session", "group", "disable", "session", "group"] {
        let user = w.user(o.tenant, &fx::uniq("writer"), MEMBER).await;
        let other = w.session(o.tenant, user.id).await;
        let id = user.id.to_string();
        let group = scn::group(&w, &o.admin, "writers").await;
        scn::join(&w, &o.admin, &group, "user", &id).await;
        let file = own(&w.file(&o.alice, &o.folder, &fx::uniq("f")).await);
        scn::share_with_group(&w, &o.alice, &file, &group, "editor").await;
        w.settle(o.tenant).await;
        let first = w.current(&o.alice, &file).await;
        let account = format!("/admin/users/{id}");
        let (by, request) = match kind {
            "disable" => {
                let version = w.by(&o.admin, get(&account)).await.expect(200).version();
                let request = patch(&account, json!({ "state": "disabled" }));
                (&o.admin, if_match(request, version))
            }
            "session" => (&other, delete(&format!("/me/sessions/{}", user.session))),
            _ => {
                let request = delete(&format!("/admin/groups/{group}/members/{id}"));
                (&o.admin, request)
            }
        };
        let revoked: Mutex<Option<Instant>> = Mutex::new(None);
        let writing = async {
            let mut version = first;
            let mut last = None;
            for n in 0..1_000 {
                let began = Instant::now();
                let before = lock(&revoked).is_none();
                let body = json!({ "name": format!("name {n}") });
                let rename = patch(&format!("/resources/{file}"), body).idem(&fx::new_id());
                let done = w.with_token(1, &user.token, if_match(rename, version));
                let done: R = done.await;
                match done.status {
                    200 => {
                        assert!(
                            before,
                            "{kind}: a write began {began:?}, after the revocation"
                        );
                        version = done.version();
                        last = Some(Instant::now());
                    }
                    503 => {}
                    401 | 404 => return last,
                    _ => panic!("{kind}: {}", done.text()),
                }
            }
            panic!("{kind}: never refused");
        };
        let revoking = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let done = w.on(0, by, request).await;
            assert!(done.is_ok(), "{kind}: {}", done.text());
            *lock(&revoked) = Some(Instant::now());
        };
        let (last, ()) = tokio::join!(writing, revoking);
        let at = lock(&revoked).unwrap();
        windows.push(since(at, last.expect("a write before the revocation")));
    }
    // D_w is 1 s here; the answer has to travel too.
    record(&format!(
        "identity_write_window n={} max_ms={:.0} (last answer to an overlapping write, after the \
         answer to the revocation)",
        windows.len(),
        ms(percentile(&mut windows, 1.0))
    ));
    w.finish().await;
}

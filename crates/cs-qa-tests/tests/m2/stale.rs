//! Contract §13, stale fail-closed and sequencer takeover (§2.3, §2.5), with §13.1 numbers 2, 3
//! and 7. The deployments run with the default times: S = 2 s.

use crate::fx::{
    self, ControlSide, Opts, R, S, U, World, delete, get, lock, ms, percentile, post, record,
};
use crate::m1fx::Req;
use crate::scn::{self, Ids, Org, every_request, own};
use cs_common::config::PolicyKey;
use cs_common::vector::DomainId;
use serde_json::json;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// A request may take this long to be answered on the dev host.
const ANSWER: Duration = Duration::from_millis(500);

fn is_stale(answer: &R) -> bool {
    (answer.status, answer.code(), answer.detail()) == (503, "unavailable", "revocation_stale")
}

/// Ask node `node` until it refuses. Returns how long after `cause` that was.
async fn until_refused(w: &World, node: usize, user: &U, id: &str, cause: Instant) -> Duration {
    loop {
        let answer = w.with_token(node, &user.token, get(&format!("/resources/{id}")));
        let answer = answer.await;
        if is_stale(&answer) {
            return cause.elapsed();
        }
        assert_eq!(answer.status, 200, "{}", answer.text());
        assert!(cause.elapsed() < S * 5, "the node keeps on answering");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Wait until `node` answers again. Returns how long after `end` that was.
async fn until_answered(w: &World, node: usize, user: &U, id: &str, end: Instant) -> Duration {
    let answered = || async {
        let answer = w.with_token(node, &user.token, get(&format!("/resources/{id}")));
        answer.await.status == 200
    };
    w.until("the node has recovered", 30, answered).await;
    end.elapsed()
}

fn in_time(what: &str, refused: Duration) {
    record(&format!(
        "stale cause={what} refused_after_ms={:.0}",
        ms(refused)
    ));
    assert!(refused <= S + ANSWER, "{what}: refused after {refused:?}");
}

/// Every protected endpoint refuses, and `/readyz` says why.
/// Rev 24: every request with an access token to a route of M2, also those that this process does
/// not decide, and `replay`, a creation that was carried out before.
async fn everything_is_refused(
    w: &World,
    o: &Org,
    ids: &Ids,
    link: &str,
    replay: &Req,
) -> Vec<String> {
    let mut answered = Vec::new();
    let again = w.with_token(0, &o.alice.token, replay.clone()).await;
    if !is_stale(&again) {
        answered.push(format!("a repeated creation {}", again.status));
    }
    let bob = o.bob.id.to_string();
    for who in [&o.alice, &o.admin] {
        for ask in every_request(ids, &o.folder, &bob, &ids.group) {
            let request = ask.request.idem(&fx::new_id());
            let got = w.with_token(0, &who.token, request).await;
            if !is_stale(&got) {
                let what = format!("{} {} {}", ask.operation, got.status, got.detail());
                record(&format!("stale but answered: {what}"));
                answered.push(what);
            }
        }
    }
    let open = post("/link-shares/open", json!({ "token": link }));
    let opened = w.with_token(0, &o.bob.token, open).await;
    assert!(is_stale(&opened), "opening a link: {}", opened.text());
    assert!(w.nodes[0].unready_for_revocations().await);
    answered
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_cannot_prove_it_is_current_refuses() {
    let Some(w) = World::new(Opts::timed(2)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let ids = Ids::of(&w, &o).await;
    let body = json!({ "role": "viewer", "audience": "tenant" });
    let (_, link) = w.link(&o.alice, &o.folder, body).await;
    let body = json!({ "parent_id": o.folder, "type": "drive.file", "name": "once" });
    let replay = post("/resources", body).idem(&fx::new_id());
    let made = w.with_token(0, &o.alice.token, replay.clone()).await;
    let made = made.expect(201).id();
    // So that the trash has something to decide about.
    let gone = own(&w.file(&o.alice, &o.folder, "gone").await);
    w.trash_now(&o.alice, &gone).await;
    w.settle(o.tenant).await;
    let (alice, file) = (&o.alice, &o.file);
    let authz = DomainId::Authz;
    let current = async || {
        for node in 0..2 {
            until_answered(&w, node, alice, file, Instant::now()).await;
        }
    };
    current().await;
    let again = w.with_token(0, &alice.token, replay.clone()).await;
    assert_eq!(again.expect(201).id(), made);
    assert_eq!(w.nodes[0].ready().await.status, 200);

    // (a) No heartbeat.
    let cause = Instant::now();
    w.heartbeat.stop().await;
    for node in 0..2 {
        in_time(
            "no_heartbeat",
            until_refused(&w, node, alice, file, cause).await,
        );
    }
    let mut answered = everything_is_refused(&w, &o, &ids, &link, &replay).await;
    w.heartbeat.start();
    let recovered = until_answered(&w, 0, alice, file, Instant::now()).await;
    record(&format!(
        "stale cause=no_heartbeat recovered_after_ms={:.0}",
        ms(recovered)
    ));
    // The recovery time objective is S (B-12).
    assert!(recovered <= S + ANSWER, "recovered after {recovered:?}");
    assert_eq!(w.nodes[0].ready().await.status, 200);
    current().await;

    // (e) The updater is dead and the publisher lives (number 2).
    let cause = Instant::now();
    w.updater.stop().await;
    for node in 0..2 {
        in_time(
            "no_updater",
            until_refused(&w, node, alice, file, cause).await,
        );
    }
    answered.extend(everything_is_refused(&w, &o, &ids, &link, &replay).await);
    w.updater.start();
    current().await;

    // (c) Node 1 finds a gap, and then a record that was changed. Node 0 has read both before.
    let changes = [
        (
            "gap",
            "SET sequence = sequence + 1000000",
            "SET sequence = sequence - 1000000",
        ),
        (
            "changed_record",
            "SET envelope = set_byte(envelope, length(envelope) - 1, \
             get_byte(envelope, length(envelope) - 1) # 1)",
            "SET envelope = set_byte(envelope, length(envelope) - 1, \
             get_byte(envelope, length(envelope) - 1) # 1)",
        ),
    ];
    for (what, damage, repair) in changes {
        w.nodes[1].stop_polling().await;
        for _ in 0..3 {
            let share = w.share(alice, file, &o.bob, "viewer").await;
            w.unshare(alice, file, &share).await.expect(200);
        }
        w.settle(o.tenant).await;
        // Node 0 has to have read them before they are damaged.
        let newest = format!(
            "SELECT max(tenant_sequence) FROM revocation_records WHERE tenant_id = '{}'",
            o.tenant
        );
        let newest = w.count(authz.clone(), &newest).await;
        let read = || async { w.nodes[0].applied(o.tenant) >= Some(newest) };
        w.until("node 0 has read the records", 30, read).await;
        let of_tenant = format!("FROM revocation_records WHERE tenant_id = '{}'", o.tenant);
        let middle = w
            .count(
                authz.clone(),
                &format!("SELECT max(tenant_sequence) - 1 {of_tenant}"),
            )
            .await;
        let which = format!(
            "WHERE tenant_id = '{}' AND tenant_sequence = {middle}",
            o.tenant
        );
        let sql = format!("UPDATE revocation_records {damage} {which}");
        assert_eq!(w.exec(authz.clone(), &sql).await, 1);
        w.nodes[1].start_polling();
        let cause = Instant::now();
        in_time(what, until_refused(&w, 1, alice, file, cause).await);
        let end = Instant::now() + S * 2;
        while Instant::now() < end {
            let got = w.with_token(1, &alice.token, get(&format!("/resources/{file}")));
            let got = got.await;
            assert!(is_stale(&got), "{what}: {}", got.text());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(w.nodes[1].unready_for_revocations().await, "{what}");
        record(&format!(
            "stale cause={what} reason={:?}",
            w.nodes[1].stale()
        ));
        // The other node has applied the record as it was.
        w.on(0, alice, get(&format!("/resources/{file}")))
            .await
            .expect(200);
        let sql = format!("UPDATE revocation_records {repair} {which}");
        assert_eq!(w.exec(authz.clone(), &sql).await, 1);
        current().await;
    }

    // (c) An epoch that goes back.
    let nil = "00000000-0000-0000-0000-000000000000";
    let set = |epoch: i32| {
        format!(
            "INSERT INTO authz_epochs (scope, epoch, version) VALUES ('{nil}', {epoch}, 1) \
             ON CONFLICT (scope) DO UPDATE SET epoch = {epoch}, version = authz_epochs.version + 1"
        )
    };
    w.exec(authz.clone(), &set(5)).await;
    // Two heartbeats later every node knows it.
    tokio::time::sleep(Duration::from_secs(1)).await;
    current().await;
    let cause = Instant::now();
    w.exec(authz.clone(), &set(4)).await;
    in_time(
        "epoch_regression",
        until_refused(&w, 0, alice, file, cause).await,
    );
    w.exec(authz.clone(), &set(5)).await;
    current().await;

    // (c) A writer that has lost its claim: it can write nothing, and its last heartbeat is not
    // accepted after one of its successor (number 3).
    let read = "SELECT encode(envelope, 'hex') || ' ' || sequence FROM heartbeat";
    let old = w.texts(authz.clone(), read).await.remove(0);
    let (envelope, sequence) = old.split_once(' ').unwrap();
    let generation = w.usurp_writer().await;
    // Something to apply, for the updater of the old writer.
    let body = json!({ "subject": o.bob.subject(), "role": "viewer" });
    let share = post(&format!("/resources/{file}/shares"), body);
    let share = share.idem(&fx::new_id());
    w.with_token(0, &alice.token, share).await.expect(201);
    let both_ended = || async { fx::lock(&w.ended).len() == 2 };
    w.until("updater and publisher stop", 10, both_ended).await;
    let newest = "SELECT max(writer_generation) FROM heartbeat";
    assert_eq!(w.count(authz.clone(), newest).await, generation);
    let back = format!(
        "UPDATE heartbeat SET envelope = decode('{envelope}', 'hex'), sequence = {sequence}, \
         writer_generation = {}",
        generation - 1
    );
    let cause = Instant::now();
    assert_eq!(w.exec(authz.clone(), &back).await, 1);
    for node in 0..2 {
        in_time(
            "old_writer",
            until_refused(&w, node, alice, file, cause).await,
        );
        record(&format!(
            "stale cause=old_writer reason={:?}",
            w.nodes[node].stale()
        ));
    }
    answered.extend(everything_is_refused(&w, &o, &ids, &link, &replay).await);
    w.finish().await;
    answered.sort();
    answered.dedup();
    assert!(answered.is_empty(), "a stale node answered: {answered:#?}");
}

/// Alice takes `share` back, and the updater cannot apply that: the event has a version it does not
/// know, so only its source partition stands still (§2.1). Returns when it was taken back.
pub async fn stick_a_revocation(w: &World, o: &Org, share: &str) -> Instant {
    w.updater.stop().await;
    w.unshare(&o.alice, &o.file, share).await.expect(200);
    let revoked = Instant::now();
    let unknown = format!(
        "UPDATE outbox SET event_version = 99 WHERE tenant_id = '{0}' AND partition_key = '{1}' \
         AND sequence = (SELECT max(sequence) FROM outbox \
         WHERE tenant_id = '{0}' AND partition_key = '{1}')",
        o.tenant, o.file
    );
    assert_eq!(w.exec(DomainId::Resources, &unknown).await, 1);
    w.updater.start();
    revoked
}

/// §2.5 (rev 25): "zero stale allows beyond S", also for a tenant that nobody used for a while. One source
/// partition of the tenant stands still, because of an event that the updater does not know, and
/// the updater itself lives. The revocation in it is older than S when the first request comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_tenant_is_not_served_from_before_a_stuck_revocation() {
    let old = Duration::from_secs(10);
    let opts = Opts {
        staleness_ms: 10_000,
        ..Opts::timed(1)
    };
    let Some(w) = World::new(opts).await else {
        return;
    };
    let o = scn::org(&w).await;
    let share = w.share(&o.alice, &o.file, &o.bob, "viewer").await;
    w.settle(o.tenant).await;
    let read = || w.with_token(0, &o.bob.token, get(&format!("/resources/{}", o.file)));
    read().await.expect(200);

    // L_p is 5 s here, so the node does not notice that the updater stands still for a moment.
    let revoked = stick_a_revocation(&w, &o, &share).await;
    // Longer than S, and longer than a tenant without requests is sampled (10 s).
    tokio::time::sleep(old + Duration::from_secs(3)).await;
    assert_eq!(w.nodes[0].stale(), None, "the updater lives");
    let lag_bound = u64::try_from(w.policy.get(PolicyKey::ProjectionLagBoundMs)).unwrap();
    let lag_bound = Duration::from_millis(lag_bound);
    let (mut allowed, mut longest) = (Vec::new(), Duration::ZERO);
    let end = Instant::now() + old;
    while Instant::now() < end {
        let asked = Instant::now();
        let got = read().await;
        longest = longest.max(asked.elapsed());
        if got.status == 200 {
            allowed.push(revoked.elapsed());
        } else {
            assert!(is_stale(&got), "{}", got.text());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    record(&format!(
        "idle tenant, stuck revocation: allowed n={} from_ms={:.0} to_ms={:.0} after it, S=10000, \
         longest answer_ms={:.0}",
        allowed.len(),
        allowed.first().map_or(0.0, |at| ms(*at)),
        allowed.last().map_or(0.0, |at| ms(*at)),
        ms(longest)
    ));
    w.finish().await;
    assert!(allowed.is_empty(), "allowed after S: {allowed:?}");
    // "The request waits for that at most L_p, then it is `unavailable`."
    assert!(longest <= lag_bound + ANSWER, "answered after {longest:?}");
}

/// Rev 22: disabling a user returns a consistency token. A read that carries it never sees the
/// rights the user had before, and a refusal names what it waits for.
#[tokio::test]
async fn a_read_waits_for_the_disabling_it_names() {
    let opts = Opts::nodes(2).with(PolicyKey::ProjectionWaitBudgetMs, 1_000);
    let Some(w) = World::new(opts).await else {
        return;
    };
    let o = scn::org(&w).await;
    let bob = &o.bob;
    w.share(&o.alice, &o.file, bob, "viewer").await;
    // The token of a link that Bob opened ends with his session (§5.2, rev 28), and disabling him
    // ends all his sessions.
    let body = json!({ "role": "viewer", "audience": "tenant" });
    let (_, link) = w.link(&o.alice, &o.file, body).await;
    w.settle(o.tenant).await;
    let link = w.open(1, Some(bob), &link, None).await.expect(200);
    let link = link.s("access_token");
    let read = || get(&format!("/resources/{}", o.file));
    w.with_token(1, &bob.token, read()).await.expect(200);
    w.with_token(1, &link, read()).await.expect(200);

    let account = format!("/admin/users/{}", bob.id);
    let version = w.by(&o.admin, get(&account)).await.expect(200).version();
    w.updater.stop().await;
    let disable = fx::patch(&account, json!({ "state": "disabled" }));
    let done = w.by(&o.admin, fx::if_match(disable, version)).await;
    let done = done.expect(200);
    let token = done.context().expect("a token in the header");
    assert_eq!(done.s("consistency_token"), token);

    for (who, access) in [
        ("bob", &bob.token),
        ("link", &link),
        ("alice", &o.alice.token),
    ] {
        let without = w.with_token(1, access, read()).await;
        let with = w.with_token(1, access, fx::after(read(), &token)).await;
        record(&format!(
            "disabled, not projected: {who} without_token={} with_token={}",
            without.status, with.status
        ));
        assert_ne!(with.status, 200, "{who}: {}", with.text());
        if with.status == 503 {
            with.refused(503, "unavailable", "projection_behind");
            assert_eq!(with.s("consistency_token"), token, "{who}");
        } else {
            // Refused by the identity domain itself, before any permission is read.
            assert_eq!(with.status, 401, "{who}: {}", with.text());
            assert_ne!(who, "alice", "her session goes on");
        }
    }

    w.updater.start();
    for access in [&bob.token, &link] {
        let after = w.with_token(1, access, fx::after(read(), &token)).await;
        assert!([401, 404, 503].contains(&after.status), "{}", after.text());
    }
    w.settle(o.tenant).await;
    for access in [&bob.token, &link] {
        let after = w.with_token(1, access, fx::after(read(), &token)).await;
        assert!([401, 404].contains(&after.status), "{}", after.text());
    }
    let other = w.with_token(1, &o.alice.token, fx::after(read(), &token));
    other.await.expect(200);
    w.finish().await;
}

/// Kill the writer again and again while shares are revoked and both nodes serve requests. No node
/// becomes stale (§2.3). A tenant may: nobody projects its changes meanwhile, and one that has waited
/// for longer than L_p makes it stale until the next writer has applied it (§2.5 (e), rev 24).
async fn take_over(what: &str, opts: Opts) {
    let opts = Opts {
        control: ControlSide::Real(2),
        ..opts
    };
    let Some(mut w) = World::new(opts).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, bob) = (o.alice.clone(), o.bob.clone());
    let folder = own(&w.folder(&alice, &o.space, "shared").await);
    w.settle(o.tenant).await;
    for node in 0..2 {
        until_answered(&w, node, &alice, &o.file, Instant::now()).await;
    }

    let lag_bound = u64::try_from(w.policy.get(PolicyKey::ProjectionLagBoundMs)).unwrap();
    let lag_bound = Duration::from_millis(lag_bound);
    let refusals = Mutex::new(Vec::new());
    let mut gaps = Vec::new();
    for round in 0..3 {
        let over = AtomicBool::new(false);
        let generation = w.kill_writer().await;
        let killed = Instant::now();
        let world = &w;
        let serving = async |node: usize| {
            while !over.load(Ordering::SeqCst) {
                let request: Req = get(&format!("/resources/{}", o.file));
                let got = world.with_token(node, &alice.token, request).await;
                let stale = world.nodes[node].stale();
                let after = killed.elapsed();
                let at = format!(
                    "{what}, round {round}, node {node}, {} ms after the kill",
                    after.as_millis()
                );
                assert_eq!(stale, None, "{at}: {}", got.text());
                if is_stale(&got) && after > lag_bound {
                    lock(&refusals).push(after);
                } else {
                    assert_eq!(got.status, 200, "{at}: {}", got.text());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let revoking = async {
            for _ in 0..4 {
                // Written while there may be no writer at all.
                let body = json!({ "subject": bob.subject(), "role": "viewer" });
                let share = post(&format!("/resources/{folder}/shares"), body);
                let share = share.idem(&fx::new_id());
                let share = world.with_token(0, &alice.token, share).await;
                if share.status == 201 {
                    let path = format!("/resources/{folder}/shares/{}", share.id());
                    let end = delete(&path).idem(&fx::new_id());
                    let end = world.with_token(0, &alice.token, end).await;
                    assert!([200, 503].contains(&end.status), "{}", end.text());
                }
            }
            world.settle(o.tenant).await;
            over.store(true, Ordering::SeqCst);
        };
        let taking_over = async {
            let sql = "SELECT max(writer_generation) FROM heartbeat";
            let taken = || async { world.count(DomainId::Authz, sql).await > generation };
            world.until("the other process takes over", 10, taken).await;
            killed.elapsed()
        };
        let (gap, (), (), ()) = tokio::join!(taking_over, revoking, serving(0), serving(1));
        gaps.push(gap);
        // Everything is applied, so the tenant is served again.
        for node in 0..2 {
            until_answered(&w, node, &alice, &o.file, Instant::now()).await;
        }
        w.add_control();
        // The new one has to see the writer alive before it can replace it.
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    record(&format!(
        "takeover config={what} n={} max_ms={:.0} (kill to the first heartbeat of the next writer)",
        gaps.len(),
        ms(percentile(&mut gaps, 1.0))
    ));
    let refusals = std::mem::take(&mut *lock(&refusals));
    record(&format!(
        "takeover config={what}: the tenant with waiting changes was refused {} times, from {:.0} to \
         {:.0} ms after a kill",
        refusals.len(),
        refusals.iter().min().map_or(0.0, |at| ms(*at)),
        refusals.iter().max().map_or(0.0, |at| ms(*at)),
    ));

    // Nothing is missing, nothing is there twice, and no older writer wrote after a newer one.
    let authz = DomainId::Authz;
    let sql = "SELECT count(*) FROM (SELECT feed_partition FROM revocation_records \
         GROUP BY feed_partition HAVING count(*) <> max(sequence) OR min(sequence) <> 1) wrong";
    assert_eq!(w.count(authz.clone(), sql).await, 0, "a gap in the feed");
    let sql = "SELECT count(*) FROM revocation_partitions p WHERE next_sequence <> 1 + \
         (SELECT count(*) FROM revocation_records r WHERE r.feed_partition = p.feed_partition)";
    assert_eq!(
        w.count(authz.clone(), sql).await,
        0,
        "a head without its record"
    );
    let sql = "SELECT count(*) - count(DISTINCT (event_id, kind, affected_id)) \
         FROM revocation_records";
    assert_eq!(
        w.count(authz.clone(), sql).await,
        0,
        "a revocation was announced twice"
    );
    let sql = "SELECT count(*) FROM revocation_records a JOIN revocation_records b \
         ON a.feed_partition = b.feed_partition AND a.sequence < b.sequence \
         AND a.writer_generation > b.writer_generation";
    assert_eq!(w.count(authz.clone(), sql).await, 0, "an old writer wrote");
    let sql = "SELECT count(DISTINCT writer_generation) FROM revocation_records";
    assert!(
        w.count(authz, sql).await > 1,
        "only one writer had anything to write"
    );
    w.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_takeover_makes_no_node_stale_and_loses_nothing() {
    take_over("default", Opts::timed(2)).await;
}

/// Number 7: the shortest S, with times that `check-config` accepts for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_takeover_works_at_the_shortest_staleness() {
    let opts = Opts {
        staleness_ms: 1_000,
        ..Opts::timed(2)
    };
    let opts = opts
        .with(PolicyKey::HeartbeatIntervalMs, 100)
        .with(PolicyKey::HeartbeatPublishBudgetMs, 100);
    take_over("S=1s", opts).await;
}

/// Number 7: at the same S, the slowest heartbeat that `check-config` accepts. h + p may be 500 ms
/// and p is at least 50 ms, so h is 450 ms, and everything else has to be as short as it can be.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_takeover_works_with_the_slowest_heartbeat() {
    let opts = Opts {
        staleness_ms: 1_000,
        ..Opts::timed(2)
    };
    let opts = opts
        .with(PolicyKey::HeartbeatIntervalMs, 450)
        .with(PolicyKey::HeartbeatPublishBudgetMs, 50)
        .with(PolicyKey::ConsumerPollIntervalMs, 50)
        .with(PolicyKey::TakeoverJitterMarginMs, 50)
        .with(PolicyKey::TakeoverStartBudgetMs, 50)
        // At least h + p + 3q (§2.5); the default, S/2, is less.
        .with(PolicyKey::ProjectionLagBoundMs, 800);
    take_over("S=1s,h=450ms", opts).await;
}

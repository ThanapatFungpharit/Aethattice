//! 8.2-2 and 18.5-1 (spec §18.5, contract §4.4 and §8.10): Valkey is lost and comes back while the
//! nodes serve. That costs time only: nobody gets access or is refused because of it, and the rate
//! limits hold, over all nodes with Valkey and at limit/N on each node without it (M1 §5).
//!
//! The nodes reach the Valkey of the development host through a proxy in this process, so that it
//! can be taken away from them and from nobody else.

use crate::fx::{
    self, Attempts, MEMBER, Opts, U, World, delete, get, lock, ms, percentile, post, record,
};
use crate::m1fx::{self, Valkey};
use crate::scn::{self, own};
use cs_common::config::PolicyKey;
use futures::future::join_all;
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    Open,
    /// Every connection is closed at once, the present ones too.
    Cut,
    /// Connections are accepted and stay, and nothing is answered.
    Silent,
}

/// Commands that Valkey was sent, by what they are for.
#[derive(Default)]
struct Sent {
    permissions: AtomicUsize,
    limits: AtomicUsize,
}

struct Proxy {
    target: String,
    url: String,
    way: watch::Sender<Way>,
    sent: Arc<Sent>,
    task: JoinHandle<()>,
}

impl Proxy {
    async fn start(way: Way) -> Self {
        let url = m1fx::valkey_url();
        let parsed: http::Uri = url.parse().expect("the URL of Valkey");
        let host = parsed.host().expect("the host of Valkey");
        let target = format!("{host}:{}", parsed.port_u16().unwrap_or(6379));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let here = listener.local_addr().unwrap().to_string();
        let authority = parsed.authority().unwrap().as_str();
        let own = match authority.rsplit_once('@') {
            Some((login, _)) => format!("{login}@{here}"),
            None => here,
        };
        let (way, ways) = watch::channel(way);
        let sent = Arc::new(Sent::default());
        let (to, counted) = (target.clone(), sent.clone());
        let task = tokio::spawn(async move {
            // Dropped with this task, and all connections with it.
            let mut connections = tokio::task::JoinSet::new();
            while let Ok((client, _)) = listener.accept().await {
                connections.spawn(pass(client, to.clone(), ways.clone(), counted.clone()));
            }
        });
        Self {
            url: url.replacen(authority, &own, 1),
            target,
            way,
            sent,
            task,
        }
    }

    fn set(&self, way: Way) {
        self.way.send_replace(way);
    }

    fn permissions(&self) -> usize {
        self.sent.permissions.load(Ordering::SeqCst)
    }

    fn limits(&self) -> usize {
        self.sent.limits.load(Ordering::SeqCst)
    }

    /// Remove what the nodes have written about `tenant`, as if Valkey had lost it. Returns the
    /// number of entries. The Valkey is shared, so nothing else is touched.
    async fn empty(&self, tenant: &str) -> usize {
        let mut stream = TcpStream::connect(&self.target).await.unwrap();
        let (mut cursor, mut removed) = ("0".to_owned(), 0);
        loop {
            let scan = format!("SCAN {cursor} MATCH cs:authz:*:{tenant}:* COUNT 1000\r\n");
            let answer = command(&mut stream, &scan).await;
            // *2, $length, cursor, *count, and for each key $length and the key.
            let lines: Vec<&str> = answer.lines().collect();
            assert!(lines[0] == "*2", "{answer}");
            cursor = lines[2].to_owned();
            let keys = lines[3..]
                .iter()
                .filter(|line| line.starts_with("cs:authz:"));
            let keys: Vec<&str> = keys.copied().collect();
            for some in keys.chunks(100) {
                command(&mut stream, &format!("DEL {}\r\n", some.join(" "))).await;
            }
            removed += keys.len();
            if cursor == "0" {
                return removed;
            }
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One inline command. The PING after it marks the end of its answer.
async fn command(stream: &mut TcpStream, line: &str) -> String {
    stream.write_all(line.as_bytes()).await.unwrap();
    stream.write_all(b"PING\r\n").await.unwrap();
    let mut answer = Vec::new();
    while !answer.ends_with(b"+PONG\r\n") {
        let read = stream.read_buf(&mut answer).await.unwrap();
        assert!(read > 0, "Valkey closed the connection");
    }
    String::from_utf8(answer).unwrap()
}

/// One connection of a node.
async fn pass(client: TcpStream, to: String, mut ways: watch::Receiver<Way>, sent: Arc<Sent>) {
    let (mut from_client, mut to_client) = client.into_split();
    let first = *ways.borrow_and_update();
    if first == Way::Open {
        let Ok(server) = TcpStream::connect(to).await else {
            return;
        };
        let (mut from_server, mut to_server) = server.into_split();
        tokio::select! {
            _ = ways.wait_for(|way| *way != Way::Open) => {}
            () = pump(&mut from_client, &mut to_server, Some(&sent)) => return,
            () = pump(&mut from_server, &mut to_client, None) => return,
        }
    }
    // Not answered any more. When Valkey is there again, it knows nothing of this connection.
    tokio::select! {
        _ = ways.wait_for(|way| *way != Way::Silent) => {}
        () = async { while from_client.read_u8().await.is_ok() {} } => {}
    }
}

async fn pump(from: &mut OwnedReadHalf, to: &mut OwnedWriteHalf, sent: Option<&Sent>) {
    let mut buffer = vec![0; 64 * 1024];
    while let Ok(read @ 1..) = from.read(&mut buffer).await {
        let some = &buffer[..read];
        if let Some(sent) = sent {
            let has = |prefix: &[u8]| some.windows(prefix.len()).any(|part| part == prefix);
            if has(b"cs:authz:") {
                sent.permissions.fetch_add(1, Ordering::SeqCst);
            }
            if has(b"cs:rl:") {
                sent.limits.fetch_add(1, Ordering::SeqCst);
            }
        }
        if to.write_all(some).await.is_err() {
            return;
        }
    }
}

fn two_nodes(proxy: &Proxy) -> Opts {
    Opts {
        nodes: vec![Valkey::Real; 2],
        valkey: Some(proxy.url.clone()),
        ..Opts::nodes(2)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decisions_stay_right_while_valkey_goes_and_comes_back() {
    let proxy = Proxy::start(Way::Open).await;
    let Some(w) = World::new(two_nodes(&proxy)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, bob) = (&o.alice, &o.bob);
    let phases = [
        ("there", Way::Open),
        ("closed", Way::Cut),
        ("back", Way::Open),
        ("silent", Way::Silent),
        ("back again", Way::Open),
        ("back, but empty", Way::Open),
    ];
    // For the whole time: one file bob sees, one through a group, one not at all.
    w.share(alice, &o.file, bob, "viewer").await;
    let group = scn::group(&w, &o.admin, "g").await;
    scn::join(&w, &o.admin, &group, "user", &bob.id.to_string()).await;
    let grouped = own(&w.file(alice, &o.folder, "grouped").await);
    scn::share_with_group(&w, alice, &grouped, &group, "viewer").await;
    // For each phase: a share, and a membership, that end in it.
    let mut ending = Vec::new();
    for _ in &phases {
        let file = own(&w.file(alice, &o.folder, &fx::uniq("f")).await);
        let share = w.share(alice, &file, bob, "viewer").await;
        let user = w.user(o.tenant, &fx::uniq("member"), MEMBER).await;
        scn::join(&w, &o.admin, &group, "user", &user.id.to_string()).await;
        ending.push((file, share, user));
    }
    w.settle(o.tenant).await;

    let times: Mutex<Vec<Duration>> = Mutex::new(Vec::new());
    // `who` reads after what `by` has done last.
    let sees = async |node: usize, who: &U, by: &U, id: &str| {
        let began = Instant::now();
        let got = w.read_after(node, who, by, id).await;
        lock(&times).push(began.elapsed());
        assert!([200, 404].contains(&got.status), "{}", got.text());
        got.status == 200
    };
    for (n, (phase, way)) in phases.into_iter().enumerate() {
        if phase == "back, but empty" {
            let removed = proxy.empty(&o.tenant.to_string()).await;
            assert!(removed > 0, "the nodes had written nothing to Valkey");
        }
        proxy.set(way);
        let before = proxy.permissions();
        let (file, share, user) = &ending[n];
        for node in [0, 1] {
            assert!(sees(node, bob, alice, file).await, "{phase}: a share");
            assert!(
                sees(node, user, &o.admin, &grouped).await,
                "{phase}: a group"
            );
        }
        w.unshare(alice, file, share).await.expect(200);
        let member = format!("/admin/groups/{group}/members/{}", user.id);
        let left = w.by(&o.admin, delete(&member)).await;
        assert!(left.is_ok(), "{phase}: {}", left.text());
        for round in 0..3 {
            for node in [0, 1] {
                let at = format!("{phase}, round {round}, node {node}");
                assert!(sees(node, bob, alice, &o.file).await, "{at}: the share");
                assert!(sees(node, bob, alice, &grouped).await, "{at}: the group");
                assert!(!sees(node, bob, alice, &o.leaf).await, "{at}: no share");
                // What has ended, in this phase or before.
                for (file, _, user) in &ending[..=n] {
                    assert!(!sees(node, bob, alice, file).await, "{at}: an old share");
                    let still = sees(node, user, &o.admin, &grouped).await;
                    assert!(!still, "{at}: an old membership");
                }
            }
            // A share made and ended meanwhile, on a resource that nothing is cached of.
            let new = own(&w.file(alice, &o.folder, &fx::uniq("new")).await);
            let share = w.share(alice, &new, bob, "viewer").await;
            for node in [0, 1] {
                assert!(sees(node, bob, alice, &new).await, "{phase}: a new share");
            }
            w.unshare(alice, &new, &share).await.expect(200);
            for node in [0, 1] {
                let still = sees(node, bob, alice, &new).await;
                assert!(!still, "{phase}: a new share that ended");
            }
        }
        if way == Way::Open {
            w.until(&format!("{phase}: Valkey is asked"), 20, || async {
                let new = own(&w.file(alice, &o.folder, &fx::uniq("asked")).await);
                w.read_after(1, alice, alice, &new).await.expect(200);
                proxy.permissions() > before
            })
            .await;
        }
        let mut times = std::mem::take(&mut *lock(&times));
        record(&format!(
            "reads with Valkey {phase}: n={} p50={:.0} p99={:.0} max={:.0} ms",
            times.len(),
            ms(percentile(&mut times, 0.5)),
            ms(percentile(&mut times, 0.99)),
            ms(percentile(&mut times, 1.0)),
        ));
    }
    w.finish().await;
}

/// The limit of listings, at the lowest value it can have.
const LIMIT: usize = 120;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rate_limits_hold_without_valkey() {
    let proxy = Proxy::start(Way::Open).await;
    let limit = i64::try_from(LIMIT).unwrap();
    let opts = two_nodes(&proxy).with(PolicyKey::RateLimitListingsPerCallerPerMin, limit);
    let Some(w) = World::new(opts).await else {
        return;
    };
    let o = scn::org(&w).await;
    let listing = get(&format!("/resources/{}/children?page_size=1", o.folder));
    let minute = || m1fx::now().div_euclid(60);
    for (phase, way, per_node) in [
        ("there", Way::Open, None),
        ("closed", Way::Cut, Some(LIMIT / 2)),
        ("back", Way::Open, None),
    ] {
        proxy.set(way);
        let warm = w.user(o.tenant, &fx::uniq("warm"), MEMBER).await;
        w.share(&o.alice, &o.folder, &warm, "viewer").await;
        w.settle(o.tenant).await;
        if way == Way::Open {
            for node in [0, 1] {
                // The first ones may still find the connection from before.
                w.until("this node counts in Valkey", 20, || async {
                    let before = proxy.limits();
                    let got = w.with_token(node, &warm.token, listing.clone()).await;
                    got.expect(200);
                    proxy.limits() > before
                })
                .await;
            }
        }
        // All of it in one window. The host may be too slow for that now and then.
        let mut tries = 0;
        let allowed = loop {
            let caller = w.user(o.tenant, &fx::uniq("caller"), MEMBER).await;
            w.share(&o.alice, &o.folder, &caller, "viewer").await;
            w.settle(o.tenant).await;
            for node in [0, 1] {
                w.until("access", 20, || async {
                    let read = get(&format!("/resources/{}", o.folder));
                    w.with_token(node, &caller.token, read).await.status == 200
                })
                .await;
            }
            let left = 60 - m1fx::now().rem_euclid(60);
            if left < 40 {
                tokio::time::sleep(Duration::from_secs(left.unsigned_abs() + 1)).await;
            }
            let window = minute();
            let mut allowed = [0, 0];
            for n in 0..LIMIT + 20 {
                let got = w.with_token(n % 2, &caller.token, listing.clone()).await;
                if got.status == 200 {
                    allowed[n % 2] += 1;
                } else {
                    assert_eq!((got.status, got.code()), (429, "rate_limited"));
                    let after: u64 = got.headers["retry-after"]
                        .to_str()
                        .unwrap()
                        .parse()
                        .unwrap();
                    assert!((1..=60).contains(&after), "retry after {after} s");
                }
            }
            if minute() == window {
                break allowed;
            }
            tries += 1;
            assert!(
                tries < 4,
                "{} listings take longer than a window",
                LIMIT + 20
            );
        };
        match per_node {
            None => assert_eq!(allowed.iter().sum::<usize>(), LIMIT, "{phase}: {allowed:?}"),
            Some(each) => assert_eq!(allowed, [each, each], "{phase}"),
        }
    }
    w.finish().await;
}

/// Losing Valkey costs performance only (§18.5), also for many callers at once. Those that come
/// while a node connects wait together for that one try, at most 250 ms; after a failed one the node
/// counts locally for 1 s (M1 §5, rev 21). With a connection that goes silent, each waits up to
/// 250 ms for itself. One after another, 20 callers would wait 5 s; 2 s is QA's bound, with room for
/// the work itself on a slow host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn callers_do_not_queue_for_a_silent_valkey() {
    let proxy = Proxy::start(Way::Open).await;
    let Some(w) = World::new(two_nodes(&proxy)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let share = json!({ "subject": o.bob.subject(), "role": "viewer" });
    let path = format!("/resources/{}/shares", o.folder);
    w.by(&o.alice, post(&path, share)).await.expect(201);
    w.settle(o.tenant).await;
    let listing = get(&format!("/resources/{}/children?page_size=1", o.folder));
    let ask = async |node: usize| {
        let began = Instant::now();
        let got = w.with_token(node, &o.alice.token, listing.clone()).await;
        got.expect(200);
        began.elapsed()
    };
    let counts_in_valkey = async |node: usize| {
        w.until("this node counts in Valkey", 20, || async {
            let before = proxy.limits();
            ask(node).await;
            proxy.limits() > before
        })
        .await;
    };
    // The first node has a connection when Valkey falls silent, the second one has none.
    counts_in_valkey(0).await;
    proxy.set(Way::Silent);
    let mut late = Vec::new();
    for (what, node) in [
        ("that it had reached", 0),
        ("that it never reached", 1),
        ("that it tries to reach again", 1),
    ] {
        let mut together = join_all((0..20).map(|_| ask(node))).await;
        let alone = ask(node).await;
        let slowest = percentile(&mut together, 1.0);
        record(&format!(
            "listings with a silent Valkey {what}: slowest of 20 together {:.0} ms, then one alone \
             {:.0} ms",
            ms(slowest),
            ms(alone)
        ));
        if slowest >= Duration::from_secs(2) {
            late.push(format!("{what}: {slowest:?}"));
        }
        // Longer than a node waits before its next try.
        tokio::time::sleep(Duration::from_millis(1_200)).await;
    }
    proxy.set(Way::Open);
    for node in [0, 1] {
        counts_in_valkey(node).await;
    }
    w.finish().await;
    assert!(late.is_empty(), "{late:?}");
}

/// Contract §5.2, M1 rev 21: an attempt that is taken back is taken from the window that counted
/// it. Over HTTP this would take 15 minutes, so the limiter is asked itself, with a clock of its own.
#[tokio::test]
async fn an_attempt_goes_back_to_its_own_window() {
    if crate::support::db::admin_url().await.is_none() {
        // As every world: without a database, and if the run does not demand one, nothing runs.
        return;
    }
    let url = m1fx::valkey_url();
    for (what, valkey) in [("in Valkey", Some(url.as_str())), ("locally", None)] {
        let same = Attempts::new(2, valkey);
        let first = same.attempt().await.expect(what);
        assert_eq!(Attempts::is_in_valkey(first), valkey.is_some(), "{what}");
        same.attempt().await.expect(what);
        same.take_back(first).await;
        assert!(same.attempt().await.is_some(), "{what}: one was taken back");
        assert!(same.attempt().await.is_none(), "{what}: only one");

        let next = Attempts::new(2, valkey);
        let early = next.attempt().await.expect(what);
        next.next_window();
        for _ in 0..2 {
            next.attempt().await.expect(what);
        }
        next.take_back(early).await;
        let more = next.attempt().await;
        assert!(more.is_none(), "{what}: one attempt more in the new window");
        // Taken back before the first attempt of the new window, it leaves nothing there either.
        let next = Attempts::new(2, valkey);
        let early = next.attempt().await.expect(what);
        next.next_window();
        next.take_back(early).await;
        for _ in 0..2 {
            next.attempt().await.expect(what);
        }
        let more = next.attempt().await;
        assert!(more.is_none(), "{what}: a new window began below zero");
    }
}

/// The limits of writes, for a caller, at the lowest value it can have (§8.10). Each request counts once, also those that do more before the write, like a new link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_are_limited_and_count_once() {
    const EACH: usize = 60;
    let limit = i64::try_from(EACH).unwrap();
    let opts = Opts::default().with(PolicyKey::RateLimitWritesPerCallerPerMin, limit);
    let Some(w) = World::new(opts).await else {
        return;
    };
    let o = scn::org(&w).await;
    // The same request each time: a repeat counts too, and leaves one link.
    let link = json!({ "role": "viewer", "audience": "tenant" });
    let link = post(&format!("/resources/{}/link-shares", o.folder), link);
    let share = json!({ "subject": o.bob.subject(), "role": "viewer" });
    let share = post(&format!("/resources/{}/shares", o.folder), share);
    for (what, request) in [("links", link), ("shares", share)] {
        let mut tries = 0;
        let allowed = loop {
            let caller = w.user(o.tenant, &fx::uniq("caller"), MEMBER).await;
            w.share(&o.alice, &o.folder, &caller, "manager").await;
            w.settle(o.tenant).await;
            let request = request.clone().idem(&fx::new_id());
            let left = 60 - m1fx::now().rem_euclid(60);
            if left < 45 {
                tokio::time::sleep(Duration::from_secs(left.unsigned_abs() + 1)).await;
            }
            let window = m1fx::now().div_euclid(60);
            let mut allowed = 0;
            for _ in 0..EACH + 5 {
                let got = w.with_token(0, &caller.token, request.clone()).await;
                match got.status {
                    201 => allowed += 1,
                    _ => assert_eq!((got.status, got.code()), (429, "rate_limited")),
                }
            }
            if m1fx::now().div_euclid(60) == window {
                break allowed;
            }
            tries += 1;
            assert!(tries < 4, "{} {what} take longer than a window", EACH + 5);
        };
        assert_eq!(allowed, EACH, "{what}");
    }
    w.finish().await;
}

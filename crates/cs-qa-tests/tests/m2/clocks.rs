//! L.6-4, the part of M2: revocations with a bounded clock uncertainty at the api. A node whose wall
//! clock is wrong by 20 s refuses within S like any other, because the age of its data is measured
//! on its monotonic clock (contract §2.5) and because expiry is also a revocation, made on the time
//! of the database (§5.1). What nodes sign for each other holds as well.
//!
//! The node is the `cs` binary (`cargo build -p cs` first) with a wrong clock of its own: a small C
//! library, compiled here with the `cc` that also links this test, is preloaded into it. The
//! control side and the other node have the right time.

use crate::fx::{
    self, MEMBER, Opts, R, S, U, World, after, delete, get, id, if_match, ms, patch, post, record,
    rfc3339_in,
};
use crate::m1fx::{self, Req};
use crate::scn::{self, own};
use crate::support::server::{Server, http};
use base64::Engine as _;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

struct Far {
    server: Server,
    client: reqwest::Client,
    _library: tempfile::TempDir,
}

impl Far {
    /// A node of `w` whose wall clock is `skew` seconds ahead.
    async fn join(w: &World, skew: i64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let library = dir.path().join("clock.so");
        let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/clock.c");
        let compiled = std::process::Command::new("cc")
            .args(["-shared", "-fPIC", "-O2", "-o"])
            .arg(&library)
            .args([source, "-ldl"])
            .status();
        assert!(compiled.expect("a C compiler").success());
        let env = [
            ("LD_PRELOAD", library.display().to_string()),
            ("CS_QA_CLOCK_OFFSET_MS", (skew * 1_000).to_string()),
        ];
        Self {
            server: w.join_binary("", &env).await,
            client: http(),
            _library: dir,
        }
    }

    /// Sent again while the host is too slow for S, as [`World::on`] does.
    async fn call(&self, token: &str, request: Req) -> R {
        let mut answer = self.once(token, request.clone()).await;
        for _ in 0..50 {
            if (answer.status, answer.detail()) != (503, "revocation_stale") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            answer = self.once(token, request.clone()).await;
        }
        answer
    }

    async fn once(&self, token: &str, request: Req) -> R {
        let request = request.bearer(token);
        m1fx::register_req(&request);
        let method = request.method().parse().unwrap();
        let mut sent = self.client.request(method, self.server.url(request.path()));
        for (name, value) in request.header_list() {
            sent = sent.header(name, value);
        }
        if let Some(body) = request.body_bytes() {
            sent = sent.body(body.to_vec());
        }
        let answer = sent.send().await.unwrap();
        let (status, headers) = (answer.status().as_u16(), answer.headers().clone());
        let raw = answer.bytes().await.unwrap().to_vec();
        R {
            status,
            headers,
            body: serde_json::from_slice(&raw).unwrap_or(Value::Null),
            raw,
        }
    }
}

fn reading(id: &str) -> Req {
    get(&format!("/resources/{id}"))
}

/// When a JWT says that it was made.
fn made_at(token: &str) -> i64 {
    let claims = token.split('.').nth(1).expect("a JWT");
    let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(claims);
    let claims: Value = serde_json::from_slice(&claims.unwrap()).unwrap();
    claims["iat"].as_i64().unwrap()
}

/// The time from `t0` to the answer of the first refusal. That the node is not current is one, too;
/// then the answer that the access has ended has to follow. Access never comes back.
async fn refused_after(
    what: &str,
    t0: Instant,
    limit: Duration,
    ask: impl AsyncFn() -> R,
) -> Duration {
    let mut first = None;
    loop {
        let began = Instant::now();
        let got = ask().await;
        let answered = t0.elapsed();
        match got.status {
            200 => {
                assert!(first.is_none(), "{what}: allowed after it was refused");
                assert!(answered <= limit, "{what}: still allowed after the bound");
            }
            401 | 404 | 503 => {
                if began >= t0 {
                    first.get_or_insert(answered);
                }
                if got.status != 503 {
                    return first.unwrap_or(answered);
                }
            }
            _ => panic!("{what}: {}", got.text()),
        }
        assert!(answered < limit + Duration::from_secs(20), "{what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn with_a_wrong_clock(skew: i64) {
    let Some(w) = World::new(Opts::timed(1)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, bob) = (&o.alice, &o.bob);
    let far = Far::join(&w, skew).await;
    let far = &far;
    // The token of `alice` was made on the right time, and is good on the other node.
    w.until("the other node answers", 30, || async {
        far.call(&alice.token, reading(&o.file)).await.status == 200
    })
    .await;

    // What one node signs, the other one accepts: contexts, cursors and tokens of links.
    let name = |answer: &R| answer.s("name");
    let version = w.current(alice, &o.file).await;
    let body = json!({ "name": "by the other" });
    let rename = patch(&format!("/resources/{}", o.file), body);
    let rename = if_match(rename.idem(&fx::new_id()), version);
    let done = far.call(&alice.token, rename).await.expect(200);
    // A rename changes nobody's access and gives no context (contract §8.4). A share does.
    let version = done.version();
    let body = json!({ "subject": o.admin.subject(), "role": "viewer" });
    let share = post(&format!("/resources/{}/shares", o.file), body);
    let share = far.call(&alice.token, share.idem(&fx::new_id())).await;
    let context = share.expect(201).context().expect("the context of a write");
    let read = w.by(alice, after(reading(&o.file), &context)).await;
    assert_eq!(name(&read.expect(200)), "by the other");
    let version = w.current(alice, &o.file).await.max(version);
    w.rename(alice, &o.file, version, "by this one")
        .await
        .expect(200);
    w.share(alice, &o.folder, &o.admin, "viewer").await;
    let context = alice.context().unwrap();
    let read = far.call(&alice.token, after(reading(&o.file), &context));
    assert_eq!(name(&read.await.expect(200)), "by this one");
    let page = |cursor: &str| {
        let path = format!("/resources/{}/children?page_size=1", o.folder);
        match cursor {
            "" => get(&path),
            cursor => get(&format!("{path}&cursor={cursor}")),
        }
    };
    let first = far.call(&alice.token, page("")).await.expect(200);
    let second = w.by(alice, page(&first.s("next_cursor"))).await.expect(200);
    assert_ne!(id(&first.items()[0]), id(&second.items()[0]));
    let first = w.by(alice, page("")).await.expect(200);
    let second = far.call(&alice.token, page(&first.s("next_cursor")));
    let second = second.await.expect(200);
    assert_ne!(id(&first.items()[0]), id(&second.items()[0]));

    let mut times = Vec::new();
    let mut refused = async |what: &str, t0: Instant, limit: Duration, token: &str, id: &str| {
        let ask = async || far.once(token, reading(id)).await;
        times.push(format!(
            "{what} {:.0}",
            ms(refused_after(what, t0, limit, ask).await)
        ));
    };
    let sees = async |token: &str, id: &str| {
        w.until("access on the other node", 20, || async {
            far.call(token, reading(id)).await.status == 200
        })
        .await;
    };
    let new_file = async || own(&w.file(alice, &o.folder, &fx::uniq("f")).await);

    let file = new_file().await;
    let share = w.share(alice, &file, bob, "viewer").await;
    sees(&bob.token, &file).await;
    w.unshare(alice, &file, &share).await.expect(200);
    refused("share", Instant::now(), S, &bob.token, &file).await;

    // Links, opened on either node.
    for here in [true, false] {
        let file = new_file().await;
        let body = json!({ "role": "viewer", "audience": "tenant" });
        let (link, secret) = w.link(alice, &file, body).await;
        w.settle(o.tenant).await;
        let token = if here {
            w.open(0, Some(bob), &secret, None).await
        } else {
            let open = post("/link-shares/open", json!({ "token": secret }));
            far.call(&bob.token, open).await
        };
        let token = token.expect(200).s("access_token");
        m1fx::secret("access token of a link", &token);
        if !here {
            let ahead = made_at(&token) - m1fx::now();
            assert!((ahead - skew).abs() <= 3, "the clock is {ahead} s ahead");
            w.until("the token on this node", 20, || async {
                w.with_token(0, &token, reading(&file)).await.status == 200
            })
            .await;
        }
        sees(&token, &file).await;
        w.unlink(alice, &file, &link).await.expect(200);
        refused("link", Instant::now(), S, &token, &file).await;
    }

    let user = w.user(o.tenant, &fx::uniq("member"), MEMBER).await;
    let group = scn::group(&w, &o.admin, "g").await;
    scn::join(&w, &o.admin, &group, "user", &user.id.to_string()).await;
    let file = new_file().await;
    scn::share_with_group(&w, alice, &file, &group, "viewer").await;
    sees(&user.token, &file).await;
    let leave = delete(&format!("/admin/groups/{group}/members/{}", user.id));
    w.by(&o.admin, leave).await.expect(200);
    refused("membership", Instant::now(), S, &user.token, &file).await;

    let file = new_file().await;
    w.share(alice, &file, &user, "viewer").await;
    let other: U = w.session(o.tenant, user.id).await;
    sees(&user.token, &file).await;
    let end = delete(&format!("/me/sessions/{}", user.session));
    assert!(w.by(&other, end).await.is_ok());
    refused("session", Instant::now(), S, &user.token, &file).await;
    sees(&other.token, &file).await;

    // An expiry: one period of the reconciler (1 s) after its time it is revoked (§5.1). A node
    // that is ahead may refuse earlier.
    let file = new_file().await;
    let life = Duration::from_secs(if skew > 0 {
        skew.unsigned_abs() + 10
    } else {
        8
    });
    let ends = rfc3339_in(life);
    let at = Instant::now() + life;
    let body = json!({ "subject": bob.subject(), "role": "viewer", "expires_at": ends });
    let made = post(&format!("/resources/{file}/shares"), body);
    w.by(alice, made).await.expect(201);
    sees(&bob.token, &file).await;
    tokio::time::sleep_until(at.into()).await;
    let bound = Duration::from_secs(1) + S;
    refused("expiry", at, bound, &bob.token, &file).await;

    // A revocation that the node with the wrong clock makes, seen by this one.
    let file = new_file().await;
    let share = w.share(alice, &file, bob, "viewer").await;
    w.until("access on this node", 20, || async {
        w.with_token(0, &bob.token, reading(&file)).await.status == 200
    })
    .await;
    let end = delete(&format!("/resources/{file}/shares/{share}")).idem(&fx::new_id());
    let ended = far.call(&alice.token, end).await.expect(200);
    let t0 = Instant::now();
    let context = ended.context().expect("the context of a revocation");
    let read = w.by(bob, after(reading(&file), &context)).await;
    read.not_found();
    let ask = async || w.with_token(0, &bob.token, reading(&file)).await;
    let time = refused_after("made there", t0, S, ask).await;
    times.push(format!("made there {:.0}", ms(time)));

    // It counts as current all the same.
    w.until("the other node is ready", 10, || async {
        let ready = far.client.get(far.server.url("/readyz")).send().await;
        ready.unwrap().status().as_u16() == 200
    })
    .await;
    record(&format!(
        "revocations at a node with a clock {skew} s ahead, ms: {}",
        times.join(", ")
    ));
    w.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_whose_clock_is_behind_refuses_in_time() {
    with_a_wrong_clock(-20).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_whose_clock_is_ahead_refuses_in_time() {
    with_a_wrong_clock(20).await;
}

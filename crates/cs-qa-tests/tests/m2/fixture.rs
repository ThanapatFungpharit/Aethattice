//! Adapter between the existence-timing gate test and the M2 API (method §10).
//!
//! The deployment is a [`World`]: its in-process node makes the targets, its control side runs, and
//! the release binary (`CS_QA_BIN`) joins it as the API node that is measured, over one kept-alive
//! loopback connection. The test logic and expected values in `existence_timing.rs`,
//! `support/timing.rs` and `support/existence_probes.rs` are written from the contract and are
//! never changed to match an implementation.

use crate::existence_probes::{Answer, Mode, ProbeSpec};
use crate::fx::{self, Opts, U, World, id, lock, new_id, post, rfc3339_in};
use crate::m1fx::{self, Valkey};
use crate::scn::{self, Org};
use crate::support::server::Server;
use cs_common::vector::DomainId;
use futures::StreamExt as _;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Targets prepared for one probe and mode, `per_class[class][i]`, in the class order of
/// `timing::Classes` for the probe's class set: one per class in hot mode, `pool` per class in
/// cold mode. Each target is an ID or a token, as the probe's `under_test` names.
#[derive(Debug, Clone)]
pub struct Targets {
    pub per_class: Vec<Vec<String>>,
}

/// What the gate test needs from the M2 API.
#[async_trait::async_trait]
pub trait ExistenceApi: Send + Sync {
    /// Method §2 and §4. Creates the existing targets of every class (hidden, revoked,
    /// trashed_hidden, other_tenant, or the token and operation classes) and generates the
    /// missing IDs as UUIDv7 interleaved with the creates. Waits until every revocation is
    /// applied, using the consistency context, never by sending a probe (that would warm a
    /// cache). Raises rate limits for the measurement tenant only and reports the values in
    /// [`ExistenceApi::environment`].
    async fn prepare(&self, probe: &ProbeSpec, mode: Mode, pool: usize) -> Result<Targets, String>;

    /// Sends one request of `probe` with `target` in the position under test, as the measuring
    /// caller, sequentially on one kept-alive connection. Returns the answer and the wall time
    /// from just before the request is sent until the whole body is read (method §6 step 2).
    /// Writes carry a fresh `Idempotency-Key` and, where the endpoint takes one, a valid
    /// `If-Match`. An `Err` is a transport failure (the run is INVALID).
    async fn send(&self, probe: &ProbeSpec, target: &str) -> Result<(Answer, Duration), String>;

    /// Facts for the gate record (method §7): git SHA, rustc, build profile, CPU, kernel, image
    /// versions, rate-limit values used.
    fn environment(&self) -> Vec<(String, String)>;

    /// Stops the server and gives the databases back.
    async fn finish(self: Box<Self>);
}

/// The rate limits of the measured node: the highest that the policy ranges allow (§11).
const POLICY: &str = "\
rate_limit_writes_per_caller_per_min = 6000
rate_limit_writes_per_tenant_per_min = 60000
rate_limit_listings_per_caller_per_min = 12000
rate_limit_listings_per_tenant_per_min = 120000
rate_limit_link_open_per_source_per_min = 1000";

struct Bound {
    world: World,
    server: Server,
    client: reqwest::Client,
    /// The tenant of the classes, and the other one.
    org: Org,
    other: Org,
    caller: U,
    /// Two folders of the caller: what they move, and where to.
    mine: String,
    destination: String,
    /// A share of each target that has one (P12, P13).
    shares: Mutex<HashMap<String, String>>,
    /// A share ID for the others.
    no_share: String,
    /// When the last request was sent.
    sent: Mutex<Option<Instant>>,
}

/// Binds the adapter to the running M2 API. `None` without a database.
pub async fn bind() -> Option<Box<dyn ExistenceApi>> {
    let opts = Opts {
        nodes: vec![Valkey::Real],
        ..Opts::timed(1)
    };
    let world = World::new(opts).await?;
    let (org, other) = (scn::org(&world).await, scn::org(&world).await);
    let caller = org.bob.clone();
    let space = world.personal_space(&caller).await;
    let mine = id(&world.folder(&caller, &space, "mine").await).to_owned();
    let destination = id(&world.folder(&caller, &space, "destination").await).to_owned();
    let server = world.join_binary(POLICY, &[]).await;
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(1)
        .build()
        .unwrap();
    let bound = Bound {
        world,
        server,
        client,
        org,
        other,
        caller,
        mine,
        destination,
        shares: Mutex::default(),
        no_share: new_id(),
        sent: Mutex::default(),
    };
    Some(Box::new(bound))
}

const AT_ONCE: usize = 6;

impl Bound {
    /// A folder of `alice` that has a share with someone else, so that P12 and P13 can name one.
    async fn folder(&self, org: &Org) -> String {
        let w = &self.world;
        let made = w.folder(&org.alice, &org.space, &fx::uniq("t")).await;
        let folder = id(&made).to_owned();
        let share = w.share(&org.alice, &folder, &org.admin, "viewer").await;
        lock(&self.shares).insert(folder.clone(), share);
        folder
    }

    async fn resources(&self, pool: usize) -> Vec<Vec<String>> {
        let w = &self.world;
        let alice = &self.org.alice;
        let one = async |_: usize| {
            // The missing IDs are made in between, so that they are as old as the others.
            let missing_a = new_id();
            let hidden = self.folder(&self.org).await;
            let revoked = self.folder(&self.org).await;
            let share = w.share(alice, &revoked, &self.caller, "viewer").await;
            w.unshare(alice, &revoked, &share).await.expect(200);
            let missing_b = new_id();
            let trashed = self.folder(&self.org).await;
            w.trash_now(alice, &trashed).await;
            let other = self.folder(&self.other).await;
            vec![missing_a, missing_b, hidden, revoked, trashed, other]
        };
        let made = futures::stream::iter(0..pool).map(one).buffered(AT_ONCE);
        by_class(made.collect().await)
    }

    async fn tokens(&self, pool: usize) -> Vec<Vec<String>> {
        let w = &self.world;
        let alice = &self.org.alice;
        let folder = &self.org.folder;
        let unknown = |token: &str| {
            let random = m1fx::b64(&m1fx::rand_bytes::<16>());
            format!("{}{random}", &token[..token.len() - random.len()])
        };
        let one = async |_: usize| {
            let link = json!({ "role": "viewer", "audience": "tenant" });
            let (share, revoked) = w.link(alice, folder, link.clone()).await;
            w.unlink(alice, folder, &share).await.expect(200);
            let mut ending = link.clone();
            ending["expires_at"] = rfc3339_in(Duration::from_secs(2)).into();
            let (_, expired) = w.link(alice, folder, ending).await;
            let (_, good) = w.link(alice, folder, link).await;
            // The tenant segment of another tenant (§13.1 number 10).
            let tenant = m1fx::b64(self.other.tenant.into_uuid().as_bytes());
            let random = good.rsplit('.').next().unwrap();
            let altered = format!("ls1.{tenant}.{random}");
            vec![unknown(&good), unknown(&good), revoked, expired, altered]
        };
        let made = futures::stream::iter(0..pool).map(one).buffered(AT_ONCE);
        let made = by_class(made.collect().await);
        let ended =
            "SELECT count(*) FROM link_shares WHERE state = 'active' AND expires_at < now()";
        tokio::time::sleep(Duration::from_secs(3)).await;
        w.until("the links have expired", 60, || async {
            w.count(DomainId::Resources, ended).await == 0
        })
        .await;
        made
    }

    async fn operations(&self, pool: usize) -> Vec<Vec<String>> {
        let w = &self.world;
        let one = async |_: usize| {
            let missing_a = new_id();
            let body = json!({ "items": [self.org.leaf], "parent_id": self.org.sub });
            let started = w.by(&self.org.alice, post("/bulk/move", body)).await;
            let operation = started.expect(202).s("operation_id");
            w.operation(&self.org.alice, &operation).await;
            vec![missing_a, new_id(), operation]
        };
        let made = futures::stream::iter(0..pool).map(one).buffered(AT_ONCE);
        by_class(made.collect().await)
    }

    fn request(&self, probe: &ProbeSpec, target: &str) -> reqwest::RequestBuilder {
        let share = lock(&self.shares).get(target).cloned();
        let share = share.unwrap_or_else(|| self.no_share.clone());
        let in_path = if probe.under_test == "id" {
            target
        } else {
            &self.mine
        };
        let path = probe
            .path
            .replace("{share_id}", &share)
            .replace("{link_share_id}", &self.no_share)
            .replace("{id}", in_path);
        let role_for = |subject: Value| json!({ "subject": subject, "role": "viewer" });
        let body = match probe.id {
            "P3" => Some(json!({ "name": "n" })),
            "P4" => Some(json!({ "parent_id": self.destination })),
            "P5" => Some(json!({ "parent_id": target })),
            "P8" => Some(json!({ "parent_id": target, "type": "drive.file", "name": "n" })),
            "P9" => Some(json!({ "parent_id": target, "items": [self.mine] })),
            "P11" => Some(role_for(self.org.admin.subject())),
            "P12" => Some(json!({ "role": "editor" })),
            "P14" => Some(json!({ "inherit": false })),
            "P16" => Some(json!({ "role": "viewer", "audience": "tenant" })),
            "P19" => Some(json!({ "token": target })),
            "P20" => Some(json!({
                "checks": [{ "resource_id": target, "permission": "view" }],
            })),
            _ => None,
        };
        let method = probe.method.parse().unwrap();
        let mut request = self
            .client
            .request(method, self.server.url(&format!("/api/v2{path}")))
            .bearer_auth(&self.caller.token);
        if probe.method != "GET" {
            request = request.header("idempotency-key", new_id());
        }
        if ["P3", "P4", "P5", "P6", "P7", "P14"].contains(&probe.id) {
            request = request.header("if-match", "1");
        }
        match body {
            Some(body) => request.json(&body),
            None => request,
        }
    }
}

/// From one list for each round to one for each class.
fn by_class(rounds: Vec<Vec<String>>) -> Vec<Vec<String>> {
    let classes = rounds.first().map_or(0, Vec::len);
    let of = |class: usize| rounds.iter().map(|round| round[class].clone()).collect();
    (0..classes).map(of).collect()
}

/// The time between two requests that keeps a probe below its rate limit (1,000 opened links, or
/// 6,000 writes, per minute; 12,000 listings).
fn pace(probe: &ProbeSpec) -> Duration {
    Duration::from_millis(match (probe.id, probe.method) {
        ("P19", _) => 65,
        (_, "GET") => 6,
        _ => 11,
    })
}

#[async_trait::async_trait]
impl ExistenceApi for Bound {
    async fn prepare(&self, probe: &ProbeSpec, _: Mode, pool: usize) -> Result<Targets, String> {
        use crate::existence_probes::ClassSet;
        let per_class = match probe.classes {
            ClassSet::Resource => self.resources(pool).await,
            ClassSet::LinkToken => self.tokens(pool).await,
            ClassSet::Operation => self.operations(pool).await,
        };
        for org in [&self.org, &self.other] {
            self.world.settle(org.tenant).await;
        }
        // The measured node has seen the last revocation too: it answers a read of something else
        // after the last write of `alice`.
        let context = self.org.alice.context().ok_or("no write was made")?;
        let path = format!("/api/v2/resources/{}", self.mine);
        let read = self
            .client
            .get(self.server.url(&path))
            .bearer_auth(&self.caller.token)
            .header(fx::CONTEXT, context);
        let read = read.send().await.map_err(|error| error.to_string())?;
        if read.status().as_u16() != 200 {
            return Err(format!("the measured node is not ready: {}", read.status()));
        }
        read.bytes().await.map_err(|error| error.to_string())?;
        Ok(Targets { per_class })
    }

    async fn send(&self, probe: &ProbeSpec, target: &str) -> Result<(Answer, Duration), String> {
        let request = self.request(probe, target);
        let last = *lock(&self.sent);
        if let Some(last) = last {
            tokio::time::sleep(pace(probe).saturating_sub(last.elapsed())).await;
        }
        let began = Instant::now();
        *lock(&self.sent) = Some(began);
        let answer = request.send().await.map_err(|error| error.to_string())?;
        let status = answer.status().as_u16();
        let headers = answer.headers().keys().map(ToString::to_string).collect();
        let body = answer.bytes().await.map_err(|error| error.to_string())?;
        let took = began.elapsed();
        let answer = Answer {
            status,
            header_names: headers,
            body: serde_json::from_slice(&body).map_err(|error| error.to_string())?,
        };
        Ok((answer, took))
    }

    fn environment(&self) -> Vec<(String, String)> {
        let run = |program: &str, args: &[&str]| {
            let output = Command::new(program).args(args).output();
            output.map_or_else(
                |error| format!("unknown ({error})"),
                |output| String::from_utf8_lossy(&output.stdout).trim().to_owned(),
            )
        };
        let cpu = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let cpu = cpu.lines().find(|line| line.starts_with("model name"));
        let binary = std::env::var("CS_QA_BIN").unwrap_or_else(|_| "target/debug/cs".into());
        vec![
            ("git".into(), run("git", &["rev-parse", "HEAD"])),
            ("rustc".into(), run("rustc", &["--version"])),
            ("binary".into(), binary),
            ("cpu".into(), cpu.unwrap_or("unknown").to_owned()),
            ("kernel".into(), run("uname", &["-r"])),
            (
                "images".into(),
                run("docker", &["ps", "--format", "{{.Image}}"]).replace('\n', " "),
            ),
            ("rate_limits".into(), POLICY.replace('\n', "; ")),
        ]
    }

    async fn finish(self: Box<Self>) {
        self.server.stop().await;
        self.world.finish().await;
    }
}

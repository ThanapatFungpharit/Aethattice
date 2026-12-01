//! Worker-role task loops of the authz domain (M2 contract §16): projector, heartbeat
//! publisher (with retention pruning) and reconciler. Every task is safe with N concurrent
//! workers (CAS on positions and on the heartbeat singleton; rebuild leases).

use crate::heartbeat::Publisher;
use crate::projector::Projector;
use std::time::Duration;
use tokio::sync::watch;
use uuid::Uuid;

/// Cluster ID used for every domain of a single-cluster deployment (vector components,
/// M2 contract §6.1). Fixed so that every node and restart agrees on it (design; multi-cluster
/// deployments are out of M2 scope, see the slice B3 report).
pub const DEPLOYMENT_CLUSTER_ID: Uuid = Uuid::from_bytes([
    0x63, 0x73, 0x2d, 0x63, 0x6c, 0x75, 0x73, 0x74, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
]);

/// Intervals of the worker tasks.
#[derive(Debug, Clone, Copy)]
pub struct WorkerIntervals {
    pub projector: Duration,
    /// Heartbeat interval (policy `heartbeat_interval_ms`, default 250 ms).
    pub heartbeat: Duration,
    pub prune: Duration,
    pub reconcile: Duration,
}

impl Default for WorkerIntervals {
    fn default() -> Self {
        Self {
            projector: Duration::from_millis(50),
            heartbeat: Duration::from_millis(250),
            prune: Duration::from_secs(30),
            reconcile: Duration::from_secs(60),
        }
    }
}

async fn every<F, Fut>(
    period: Duration,
    mut shutdown: watch::Receiver<bool>,
    name: &'static str,
    f: F,
) where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<(), cs_common::Error>>,
{
    let mut tick = tokio::time::interval(period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {
                if let Err(e) = f().await {
                    tracing::warn!(target: "cs_authz::worker", task = name, error = %e, "authz worker task failed");
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() { return; }
            }
        }
    }
}

/// Run the projector, publisher and reconciler until `shutdown` turns true.
pub async fn run(
    projector: Projector,
    publisher: Publisher,
    intervals: WorkerIntervals,
    shutdown: watch::Receiver<bool>,
) {
    let p = projector.clone();
    let proj = every(
        intervals.projector,
        shutdown.clone(),
        "projector",
        move || {
            let p = p.clone();
            async move { p.run_once().await.map(|_| ()) }
        },
    );
    let hb = publisher.clone();
    let beat = every(
        intervals.heartbeat,
        shutdown.clone(),
        "heartbeat",
        move || {
            let hb = hb.clone();
            async move { hb.publish_once().await.map(|_| ()) }
        },
    );
    let pr = publisher.clone();
    let prune = every(
        intervals.prune,
        shutdown.clone(),
        "heartbeat_prune",
        move || {
            let pr = pr.clone();
            async move { pr.prune().await.map(|_| ()) }
        },
    );
    let rc = projector.clone();
    let reconcile = every(intervals.reconcile, shutdown, "reconciler", move || {
        let rc = rc.clone();
        async move { rc.reconcile_once().await.map(|_| ()) }
    });
    futures::join!(proj, beat, prune, reconcile);
}

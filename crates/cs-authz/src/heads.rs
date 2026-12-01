//! Source-head barrier reads (M2 contract §6.2 step 1 (b) `[R2]`).
//!
//! [`OutboxSourceHeads`] reads the tenant's current outbox heads in the resources and identity
//! domains: one single-partition-key read of `outbox_counters` per domain, **outside any
//! transaction** ([`cs_db::outbox::Outbox::heads`]).
//!
//! Single-flight: concurrent requests of one tenant on one node may share a read **only if
//! that read started after they arrived**. Each request takes a ticket from a monotonic
//! counter on arrival; a flight records the counter value at its start. A request joins the
//! tenant's current flight only if `flight.started > arrival`; otherwise it starts a new
//! flight (which later arrivals may join). A read that began before a request arrived can
//! therefore never answer it, so every revocation committed before the request arrived is
//! binding on it.

use crate::ads::SourceHeads;
use async_trait::async_trait;
use cs_common::error::Error;
use cs_common::id::TenantId;
use cs_common::vector::{ConsistencyVector, DomainId, VectorComponent};
use cs_db::DomainPool;
use cs_db::outbox::Outbox;
use futures::FutureExt;
use futures::future::{BoxFuture, Shared};
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use uuid::Uuid;

type Flight = Shared<BoxFuture<'static, Result<ConsistencyVector, Error>>>;

/// The production [`SourceHeads`].
pub struct OutboxSourceHeads {
    resources: DomainPool,
    identity: DomainPool,
    resources_cluster: Uuid,
    identity_cluster: Uuid,
    ticket: AtomicU64,
    flights: Mutex<HashMap<TenantId, (u64, Flight)>>,
    reads: AtomicU64,
}

impl std::fmt::Debug for OutboxSourceHeads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboxSourceHeads").finish_non_exhaustive()
    }
}

impl OutboxSourceHeads {
    pub fn new(
        resources: DomainPool,
        identity: DomainPool,
        resources_cluster: Uuid,
        identity_cluster: Uuid,
    ) -> Self {
        Self {
            resources,
            identity,
            resources_cluster,
            identity_cluster,
            ticket: AtomicU64::new(1),
            flights: Mutex::new(HashMap::new()),
            reads: AtomicU64::new(0),
        }
    }

    /// Number of physical barrier reads started (tests, metrics).
    pub fn reads(&self) -> u64 {
        self.reads.load(Ordering::SeqCst)
    }

    async fn read(
        resources: DomainPool,
        identity: DomainPool,
        rc: Uuid,
        ic: Uuid,
        tenant: TenantId,
    ) -> Result<ConsistencyVector, Error> {
        let t = *tenant.as_uuid();
        let (r, i) =
            futures::future::join(Outbox::heads(&resources, t), Outbox::heads(&identity, t)).await;
        let mut comps = Vec::new();
        for (d, c, rows) in [
            (DomainId::Resources, rc, r.map_err(Error::from)?),
            (DomainId::Identity, ic, i.map_err(Error::from)?),
        ] {
            for (p, h) in rows {
                comps.push(VectorComponent {
                    cluster_id: c,
                    domain_id: d.clone(),
                    partition: u32::try_from(p).unwrap_or(0),
                    position: u64::try_from(h).unwrap_or(0),
                });
            }
        }
        ConsistencyVector::from_components(comps).map_err(Error::internal)
    }
}

#[async_trait]
impl SourceHeads for OutboxSourceHeads {
    async fn heads(&self, tenant: TenantId) -> Result<ConsistencyVector, Error> {
        let arrival = self.ticket.fetch_add(1, Ordering::SeqCst);
        let flight = {
            let mut g = match self.flights.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            match g.get(&tenant) {
                Some((started, f)) if *started > arrival => f.clone(),
                _ => {
                    let started = self.ticket.fetch_add(1, Ordering::SeqCst);
                    self.reads.fetch_add(1, Ordering::SeqCst);
                    let f = Self::read(
                        self.resources.clone(),
                        self.identity.clone(),
                        self.resources_cluster,
                        self.identity_cluster,
                        tenant,
                    )
                    .boxed()
                    .shared();
                    g.insert(tenant, (started, f.clone()));
                    f
                }
            }
        };
        let out = flight.await;
        // Drop finished flights so the map stays bounded by in-flight tenants.
        let mut g = match self.flights.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if g.get(&tenant).is_some_and(|(_, f)| f.peek().is_some()) {
            g.remove(&tenant);
        }
        out
    }
}

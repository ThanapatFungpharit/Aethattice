//! Writes to the resources domain: once per `Idempotency-Key`, authorized, and answered with the
//! consistency context (M2 contract §3.4, §4.5; M0 §5.3).

use crate::request::{CONSISTENCY_HEADER, Caller, failed};
use crate::services::Services;
use crate::wire::{LinkShareBody, ShareBody};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use cs_api::ApiError;
use cs_authz::context::Affected;
use cs_authz::decision::Capabilities;
use cs_authz::write::Need;
use cs_common::error::{Error, ErrorCode};
use cs_common::id::ResourceId;
use cs_common::vector::{ConsistencyVector, DomainId, VectorComponent};
use cs_crypto::cbor;
use cs_db::idempotency::{Begin, IdempotencyRecords, StoredResponse};
use cs_db::outbox::OutboxPosition;
use cs_db::{DbError, DomainTx, TxFuture};
use cs_identity::idem::IdemRequest;
use cs_ops::saga::OutboxRef;
use cs_resources::fence::Fence;
use cs_resources::hierarchy::Written;
use cs_resources::model::Resource;
use cs_resources::space::SpacePolicy;
use cs_resources::tenant_policy::TenantPolicy;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

/// What a write did, as an answer is made of it. Kept for the idempotency window, so a field added
/// later needs a default.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Done {
    pub result: Outcome,
    /// `(partition, sequence)` of the resources events.
    positions: Vec<(i32, i64)>,
    /// `(resource, acl_version)`.
    affected: Vec<(Uuid, i64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Resource {
        resource: Box<Resource>,
        space_id: Uuid,
    },
    Share(ShareBody),
    /// `sealed`: the token, unreadable without a key of the KMS.
    Link {
        link: LinkShareBody,
        #[serde(with = "cbor::bstr")]
        sealed: Vec<u8>,
        key_version: i32,
    },
    SpacePolicy(SpacePolicy),
    TenantPolicy(TenantPolicy),
    Nothing,
}

impl Done {
    pub fn new(result: Outcome, written: &Written) -> Self {
        let resource = &written.resource;
        Self {
            result,
            positions: positions(&written.outbox),
            affected: vec![(resource.resource_id.into_uuid(), resource.acl_version)],
        }
    }

    pub fn resource(written: Written) -> Self {
        let result = Outcome::Resource {
            resource: Box::new(written.resource.clone()),
            space_id: written.space_id.into_uuid(),
        };
        Self::new(result, &written)
    }

    /// What a creation saga did.
    pub fn created(resource: Resource, space_id: ResourceId, events: &[OutboxRef]) -> Self {
        let events = events.iter();
        Self {
            affected: vec![(resource.resource_id.into_uuid(), resource.acl_version)],
            positions: events.map(|one| (one.partition, one.sequence)).collect(),
            result: Outcome::Resource {
                resource: Box::new(resource),
                space_id: space_id.into_uuid(),
            },
        }
    }

    pub fn policy(result: Outcome, event: Option<OutboxPosition>) -> Self {
        Self {
            result,
            positions: positions(event.as_slice()),
            affected: Vec::new(),
        }
    }
}

fn positions(events: &[OutboxPosition]) -> Vec<(i32, i64)> {
    let events = events.iter();
    events.map(|one| (one.partition, one.sequence)).collect()
}

/// Largest stored outcome.
const MAX_DONE: usize = cs_db::idempotency::MAX_RESPONSE_BYTES;

impl Services {
    /// What an earlier request with the same key did.
    pub async fn earlier(
        &self,
        caller: &Caller,
        idem: Option<&IdemRequest>,
    ) -> Result<Option<Done>, ApiError> {
        let Some(idem) = idem else { return Ok(None) };
        let claim = Arc::new(caller.claim(idem)?);
        let find = self.resources.pool.transaction(move |tx| {
            let claim = claim.clone();
            Box::pin(async move { IdempotencyRecords::find(tx, &claim.0, &claim.1).await })
        });
        let stored = find.await?;
        Ok(stored.map(|stored| decode(&stored)).transpose()?)
    }

    /// Run `effect` on a current decision that `caller` has every permission in `needs`. A request
    /// that was already carried out gets its first outcome, whatever has changed since: the look
    /// comes before the decision, because the write itself may have ended the permission.
    pub async fn write<F>(
        &self,
        caller: &Caller,
        idem: Option<IdemRequest>,
        needs: &[Need],
        effect: F,
    ) -> Result<Done, ApiError>
    where
        F: for<'c> Fn(&'c mut DomainTx, Arc<Fence>) -> TxFuture<'c, Done> + Send + Sync + 'static,
    {
        self.count_write(caller).await?;
        self.write_counted(caller, idem, needs, effect).await
    }

    /// Count a write of `caller` against the limits. Once for each request.
    pub async fn count_write(&self, caller: &Caller) -> Result<(), ApiError> {
        let (tenant, who) = (caller.tenant, caller.accountable());
        self.limits.write(tenant, who).await
    }

    /// [`Self::write`] for a request that [`Self::count_write`] has counted.
    pub async fn write_counted<F>(
        &self,
        caller: &Caller,
        idem: Option<IdemRequest>,
        needs: &[Need],
        effect: F,
    ) -> Result<Done, ApiError>
    where
        F: for<'c> Fn(&'c mut DomainTx, Arc<Fence>) -> TxFuture<'c, Done> + Send + Sync + 'static,
    {
        if let Some(done) = self.earlier(caller, idem.as_ref()).await? {
            return Ok(done);
        }
        let retention = self.idempotency_retention_hours;
        let claim = match &idem {
            Some(idem) => Some(Arc::new(caller.claim(idem)?)),
            None => None,
        };
        let effect = Arc::new(effect);
        let (tenant, principal) = (caller.tenant, caller.principal());
        let done = self.writes.run(
            tenant,
            principal,
            needs,
            &caller.context,
            move |tx, fence| {
                let (claim, effect) = (claim.clone(), effect.clone());
                Box::pin(run(tx, fence, claim, retention, effect))
            },
        );
        Ok(done.await?)
    }

    /// The token for reads that depend on `done`. The write has happened, so a failure here is an
    /// unknown outcome: a repeat with the same key answers in full.
    pub async fn token(&self, caller: &Caller, done: &Done) -> Result<String, ApiError> {
        let mut vector = caller.context.clone();
        for (partition, sequence) in &done.positions {
            let component = VectorComponent {
                cluster_id: self.resources.cluster_id,
                domain_id: DomainId::Resources,
                partition: u32::try_from(*partition).map_err(Error::internal)?,
                position: u64::try_from(*sequence).map_err(Error::internal)?,
            };
            vector.advance(component).map_err(Error::internal)?;
        }
        let affected = Affected {
            resources: done.affected.clone(),
            ..Affected::default()
        };
        self.sign(caller, vector, affected).await
    }

    pub async fn sign(
        &self,
        caller: &Caller,
        vector: ConsistencyVector,
        affected: Affected,
    ) -> Result<String, ApiError> {
        let unknown = |error: Error| {
            tracing::error!(%error, "a write was carried out, but its context could not be signed");
            failed(ErrorCode::OutcomeUnknown)
        };
        let epochs = self.decisions.epochs(caller.tenant).await;
        let epochs = epochs.map_err(|error| unknown(*error))?;
        let token = self
            .contexts
            .issue(caller.tenant, caller.id(), epochs, vector, affected);
        token.await.map_err(|error| unknown(error.into()))
    }

    /// What `caller` may do with a resource, for the answer of a write. The projection may not have
    /// the write yet; a read with the token of the answer does.
    pub async fn capabilities(&self, caller: &Caller, resource: &Resource) -> Capabilities {
        self.capabilities_on(caller, resource.resource_id).await
    }

    pub async fn capabilities_on(&self, caller: &Caller, resource: ResourceId) -> Capabilities {
        let none = ConsistencyVector::new();
        let (tenant, principal) = (caller.tenant, caller.principal());
        let decision = self
            .decisions
            .check(tenant, principal, resource, "view", &none)
            .await;
        decision.map_or_else(|_| Capabilities::default(), |found| found.capabilities)
    }
}

/// The transaction: the claim on the key, the effect, and the outcome under the key.
async fn run<F>(
    tx: &mut DomainTx,
    fence: Arc<Fence>,
    claim: Option<Arc<(cs_db::idempotency::IdempotencyScope, [u8; 32])>>,
    retention: i64,
    effect: Arc<F>,
) -> Result<Done, DbError>
where
    F: for<'c> Fn(&'c mut DomainTx, Arc<Fence>) -> TxFuture<'c, Done> + Send + Sync + 'static,
{
    let Some(claim) = claim else {
        return effect(tx, fence).await;
    };
    let (scope, digest) = claim.as_ref();
    match IdempotencyRecords::begin(tx, scope, digest, retention).await? {
        Begin::Replay(stored) => decode(&stored),
        Begin::Started => {
            let done = effect(tx, fence).await?;
            let body = cbor::to_canonical(&done).map_err(|e| DbError::Invalid(e.to_string()))?;
            let stored = StoredResponse { status: 200, body };
            IdempotencyRecords::complete(tx, scope, &stored).await?;
            Ok(done)
        }
    }
}

fn decode(stored: &StoredResponse) -> Result<Done, DbError> {
    cbor::from_canonical(&stored.body, MAX_DONE)
        .map_err(|error| DbError::Invalid(format!("stored outcome: {error}")))
}

/// A JSON answer, which no cache keeps.
pub fn json(status: StatusCode, body: &impl Serialize) -> Result<Response, ApiError> {
    let body = serde_json::to_vec(body).map_err(Error::internal)?;
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    let content_type = HeaderValue::from_static("application/json");
    headers.insert(header::CONTENT_TYPE, content_type);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

pub fn with_token(mut response: Response, token: &str) -> Result<Response, ApiError> {
    let token = HeaderValue::from_str(token).map_err(Error::internal)?;
    response.headers_mut().insert(CONSISTENCY_HEADER, token);
    Ok(response)
}

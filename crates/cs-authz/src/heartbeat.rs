//! Watermark heartbeat publisher (M2 contract §6.6 [R12]; spec §6.6).
//!
//! Any `worker` node runs the publisher every 250 ms (policy, ≤ 500 ms). One authz transaction
//! per heartbeat: lock the `heartbeat_state` singleton `FOR UPDATE`; read up to 1,000 dirty
//! `tenant_feed_heads` rows; write `hb_seq + 1`; clear `dirty` with a CAS on the head value read
//! (a head that moved meanwhile stays dirty); insert the signed `watermark-heartbeat/v1` into
//! `heartbeats`. Heads are read under the singleton lock, so a later `hb_seq` never carries an
//! older head for a tenant than an earlier one (monotone), and several publishers are safe.
//! Heartbeats are retained 10 minutes.

use crate::feed::{self, FeedRejection};
use crate::requirement::Epoch;
use crate::tokens::ArtifactSigner;
use cs_common::error::Error;
use cs_common::id::TenantId;
use cs_crypto::sig::{self, Context, KeyResolver};
use cs_db::{DbError, DomainPool};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Payload version of `watermark-heartbeat/v1`.
pub const HEARTBEAT_VERSION: u64 = 1;
/// Changed tenants per heartbeat (§15, fixed).
pub const MAX_CHANGED: i64 = 1_000;
/// Heartbeats per storage bucket (`hb_bucket = hb_seq / 4096`).
pub const HB_BUCKET: i64 = 4096;
/// Retention of heartbeats (§6.6).
pub const RETENTION_SECS: i64 = 600;
/// Maximum envelope size.
pub const HEARTBEAT_MAX_BYTES: usize = 128 * 1024;

/// One changed tenant: `[tenant_id, head, tenant_epoch]`.
pub type Changed = (TenantId, u64, u64);

/// `watermark-heartbeat/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub v: u64,
    pub iss: String,
    pub publisher_id: Uuid,
    pub hb_seq: u64,
    pub deployment_epoch: u64,
    pub changed: Vec<Changed>,
    /// Informational (publisher's DB time, unix ms). Never used for freshness.
    pub emitted_at: i64,
}

impl Heartbeat {
    /// Epoch pair of a changed tenant in this heartbeat.
    pub fn epoch_of(&self, tenant_epoch: u64) -> Epoch {
        Epoch::new(self.deployment_epoch, tenant_epoch)
    }
}

/// What one publish did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    pub hb_seq: u64,
    pub changed: usize,
    /// Dirty tenants left for the next heartbeat (lag, measured).
    pub more_dirty: bool,
}

/// The publisher.
#[derive(Clone)]
pub struct Publisher {
    pool: DomainPool,
    signer: ArtifactSigner,
    iss: String,
    publisher_id: Uuid,
}

impl std::fmt::Debug for Publisher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Publisher")
            .field("iss", &self.iss)
            .field("publisher_id", &self.publisher_id)
            .finish_non_exhaustive()
    }
}

impl Publisher {
    pub fn new(pool: DomainPool, signer: ArtifactSigner, iss: &str) -> Result<Self, Error> {
        Ok(Self {
            pool,
            signer,
            iss: iss.to_owned(),
            publisher_id: cs_common::id::HeartbeatPublisherId::generate()
                .map_err(Error::internal)?
                .into_uuid(),
        })
    }

    pub fn publisher_id(&self) -> Uuid {
        self.publisher_id
    }

    /// Publish one heartbeat.
    pub async fn publish_once(&self) -> Result<Published, Error> {
        let signer = self.signer.clone();
        let iss = self.iss.clone();
        let pid = self.publisher_id;
        let buckets: Vec<i16> = (0..64).collect();
        let out = self
            .pool
            .transaction(move |tx| {
                let signer = signer.clone();
                let iss = iss.clone();
                let buckets = buckets.clone();
                Box::pin(async move {
                    let (seq, _dep): (i64, i64) = sqlx::query_as(
                        "SELECT hb_seq, deployment_epoch FROM heartbeat_state WHERE singleton FOR UPDATE",
                    )
                    .fetch_one(tx.conn())
                    .await?;
                    let dep: i64 =
                        sqlx::query_scalar("SELECT epoch FROM deployment_epoch WHERE singleton")
                            .fetch_optional(tx.conn())
                            .await?
                            .unwrap_or(0);
                    let now_ms: i64 = sqlx::query_scalar(
                        "SELECT floor(extract(epoch FROM now()) * 1000)::bigint",
                    )
                    .fetch_one(tx.conn())
                    .await?;
                    let dirty: Vec<(Uuid, i64, Option<i64>)> = sqlx::query_as(
                        "SELECT h.tenant_id, h.head, (SELECT e.epoch FROM tenant_epochs e WHERE e.tenant_id = h.tenant_id) \
                         FROM tenant_feed_heads h WHERE h.dirty AND h.dirty_bucket = ANY($1) LIMIT $2",
                    )
                    .bind(&buckets)
                    .bind(MAX_CHANGED + 1)
                    .fetch_all(tx.conn())
                    .await?;
                    let more_dirty = dirty.len() as i64 > MAX_CHANGED;
                    let new_seq = seq + 1;
                    let mut changed = Vec::new();
                    for (t, head, ep) in dirty.into_iter().take(MAX_CHANGED as usize) {
                        sqlx::query(
                            "UPDATE tenant_feed_heads SET dirty = false WHERE tenant_id = $1 AND head = $2 AND dirty",
                        )
                        .bind(t)
                        .bind(head)
                        .execute(tx.conn())
                        .await?;
                        changed.push((
                            TenantId::from_uuid(t).map_err(|e| DbError::Invalid(e.to_string()))?,
                            u64::try_from(head).unwrap_or(0),
                            u64::try_from(ep.unwrap_or(0)).unwrap_or(0),
                        ));
                    }
                    let hb = Heartbeat {
                        v: HEARTBEAT_VERSION,
                        iss,
                        publisher_id: pid,
                        hb_seq: u64::try_from(new_seq).unwrap_or(0),
                        deployment_epoch: u64::try_from(dep).unwrap_or(0),
                        changed,
                        emitted_at: now_ms,
                    };
                    let payload = cs_crypto::cbor::to_canonical(&hb)
                        .map_err(|e| DbError::Invalid(e.to_string()))?;
                    let env = sig::sign_payload_bytes(
                        Context::WatermarkHeartbeat,
                        &signer.key_id,
                        &payload,
                        signer.signer.as_ref(),
                        HEARTBEAT_MAX_BYTES,
                    )
                    .map_err(|e| DbError::Invalid(format!("signing heartbeat: {e}")))?;
                    sqlx::query(
                        "UPDATE heartbeat_state SET hb_seq = $1, deployment_epoch = $2, updated_at = now() WHERE singleton",
                    )
                    .bind(new_seq)
                    .bind(dep)
                    .execute(tx.conn())
                    .await?;
                    sqlx::query("INSERT INTO heartbeats (hb_bucket, hb_seq, envelope) VALUES ($1, $2, $3)")
                        .bind(new_seq / HB_BUCKET)
                        .bind(new_seq)
                        .bind(&env)
                        .execute(tx.conn())
                        .await?;
                    Ok(Published {
                        hb_seq: hb.hb_seq,
                        changed: hb.changed.len(),
                        more_dirty,
                    })
                })
            })
            .await
            .map_err(Error::from)?;
        metrics::counter!("cs_authz_heartbeats_published_total").increment(1);
        if out.more_dirty {
            metrics::counter!("cs_authz_heartbeat_overflow_total").increment(1);
        }
        Ok(out)
    }

    /// Delete heartbeats older than the 10-minute retention (bounded to recent buckets).
    pub async fn prune(&self) -> Result<u64, Error> {
        self.pool
            .transaction(|tx| {
                Box::pin(async move {
                    let seq: i64 = sqlx::query_scalar("SELECT hb_seq FROM heartbeat_state WHERE singleton")
                        .fetch_one(tx.conn())
                        .await?;
                    let b = seq / HB_BUCKET;
                    let buckets: Vec<i64> = (b.saturating_sub(3).max(0)..=b).collect();
                    let n = sqlx::query(
                        "DELETE FROM heartbeats WHERE hb_bucket = ANY($1) AND created_at < now() - ($2::bigint * interval '1 second')",
                    )
                    .bind(&buckets)
                    .bind(RETENTION_SECS)
                    .execute(tx.conn())
                    .await?
                    .rows_affected();
                    Ok(n)
                })
            })
            .await
            .map_err(Error::from)
    }
}

/// Verify and decode a heartbeat envelope.
pub fn verify_heartbeat(
    env: &[u8],
    resolver: &dyn KeyResolver,
) -> Result<Heartbeat, FeedRejection> {
    let p = feed::open_versioned(
        env,
        Context::WatermarkHeartbeat,
        resolver,
        HEARTBEAT_MAX_BYTES,
        HEARTBEAT_VERSION,
    )?;
    cs_crypto::cbor::from_canonical(&p, HEARTBEAT_MAX_BYTES).map_err(|_| FeedRejection::Decode)
}

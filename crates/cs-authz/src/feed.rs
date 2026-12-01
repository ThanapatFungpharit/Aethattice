//! Revocation sequencer and feed (M2 contract §6.5; spec §6.6).
//!
//! The projector calls [`append`] in the **same authz transaction** that applies a revocation
//! source event. The next per-tenant `tenant_seq` comes from the tenant's `tenant_feed_heads`
//! row, incremented with an upsert that holds the row lock until commit: sequences are
//! contiguous per tenant (an abort rolls the increment back) and there is no counter shared
//! between tenants ([R12]). The head is marked `dirty` for the heartbeat publisher (§6.6).
//!
//! Records are signed `revocation-record/v1` envelopes made with the in-memory feed key
//! ([`crate::signing`]): a local CPU operation, never a KMS call inside the transaction.
//!
//! Every epoch increment ([`bump_tenant_epoch`]) also emits a record of kind `epoch`
//! (erratum C14 pair; §6.5 [R20]).

use crate::requirement::Epoch;
use crate::tokens::ArtifactSigner;
use cs_common::id::TenantId;
use cs_crypto::sig::{self, Context, KeyResolver};
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Payload version of `revocation-record/v1`.
pub const RECORD_VERSION: u64 = 1;
/// Maximum envelope size of a record.
pub const RECORD_MAX_BYTES: usize = 4096;

/// What kind of revocation a record carries (`revocation_feed.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    /// User disabled, credentials changed.
    Principal,
    /// Session revoked.
    Session,
    /// Group membership removal.
    Group,
    /// Resource subtree: ACL change, move, inheritance change, trash, purge, share changes.
    Resource,
    /// Link share changed, revoked or expired.
    Link,
    /// Tenant policy tightening ([R4]).
    TenantPolicy,
    /// Authorization epoch increment ([R20]).
    Epoch,
    /// A tenant projection rebuild started ([R13]): every decision cached for the tenant
    /// becomes unusable (the ADS answers `projection_rebuilding` until the rebuild ends).
    Rebuild,
}

impl RecordKind {
    pub const ALL: [RecordKind; 8] = [
        RecordKind::Principal,
        RecordKind::Session,
        RecordKind::Group,
        RecordKind::Resource,
        RecordKind::Link,
        RecordKind::TenantPolicy,
        RecordKind::Epoch,
        RecordKind::Rebuild,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            RecordKind::Principal => "principal",
            RecordKind::Session => "session",
            RecordKind::Group => "group",
            RecordKind::Resource => "resource",
            RecordKind::Link => "link",
            RecordKind::TenantPolicy => "tenant_policy",
            RecordKind::Epoch => "epoch",
            RecordKind::Rebuild => "rebuild",
        }
    }
}

/// The affected entity: `principal` (`user:<id>` or `link:<id>`), `session`, `group`,
/// `resource` (subtree root, 6.6-3) or `tenant` (policy / epoch).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Affected {
    pub kind: String,
    pub id: String,
}

impl Affected {
    pub fn user(id: Uuid) -> Self {
        Self {
            kind: "principal".into(),
            id: format!("user:{id}"),
        }
    }
    pub fn link(id: Uuid) -> Self {
        Self {
            kind: "principal".into(),
            id: format!("link:{id}"),
        }
    }
    pub fn session(id: Uuid) -> Self {
        Self {
            kind: "session".into(),
            id: id.to_string(),
        }
    }
    pub fn group(id: Uuid) -> Self {
        Self {
            kind: "group".into(),
            id: id.to_string(),
        }
    }
    pub fn resource(id: Uuid) -> Self {
        Self {
            kind: "resource".into(),
            id: id.to_string(),
        }
    }
    pub fn tenant(id: Uuid) -> Self {
        Self {
            kind: "tenant".into(),
            id: id.to_string(),
        }
    }
}

/// Source event of a record: `[cluster_id, domain, partition, position]`.
pub type RecordSource = (Uuid, String, u32, u64);

/// `revocation-record/v1` payload (§6.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationRecord {
    pub v: u64,
    pub tid: TenantId,
    pub tenant_seq: u64,
    /// `[deployment, tenant]` at sequencing (erratum C14).
    pub epoch: [u64; 2],
    /// Outbox event ID of the source event; `None` for epoch records without one (rebuild).
    pub event_id: Option<Uuid>,
    pub source: Option<RecordSource>,
    pub kind: RecordKind,
    pub affected: Affected,
    pub new_generation_or_version: Option<i64>,
}

/// What the projector asks to append.
#[derive(Debug, Clone)]
pub struct RecordSpec {
    pub kind: RecordKind,
    pub affected: Affected,
    pub new_generation_or_version: Option<i64>,
    pub event_id: Option<Uuid>,
    pub source: Option<RecordSource>,
    /// Authoritative commit time of the source event (unix µs), for latency metrics.
    pub source_created_at_us: Option<i64>,
}

/// 64-way bucket of a tenant for the dirty-head index (§6.6).
pub fn dirty_bucket(tenant: Uuid) -> i16 {
    let h = blake3::hash(tenant.as_bytes());
    i16::from(h.as_bytes()[0] % 64)
}

/// The current epoch pair of a tenant, read in `tx`.
pub async fn current_epoch(tx: &mut DomainTx, tenant: Uuid) -> Result<Epoch, DbError> {
    let te: Option<i64> =
        sqlx::query_scalar("SELECT epoch FROM tenant_epochs WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_optional(tx.conn())
            .await?;
    let de: Option<i64> = sqlx::query_scalar("SELECT epoch FROM deployment_epoch WHERE singleton")
        .fetch_optional(tx.conn())
        .await?;
    Ok(Epoch::new(
        de.and_then(|v| u64::try_from(v).ok()).unwrap_or(0),
        te.and_then(|v| u64::try_from(v).ok()).unwrap_or(0),
    ))
}

/// Append one record for `tenant` inside the caller's authz transaction. Returns its
/// `tenant_seq`.
pub async fn append(
    tx: &mut DomainTx,
    signer: &ArtifactSigner,
    tenant: TenantId,
    spec: &RecordSpec,
) -> Result<u64, DbError> {
    let tid = *tenant.as_uuid();
    let epoch = current_epoch(tx, tid).await?;
    let head: i64 = sqlx::query_scalar(
        "INSERT INTO tenant_feed_heads (tenant_id, head, dirty, dirty_bucket) VALUES ($1, 1, true, $2) \
         ON CONFLICT (tenant_id) DO UPDATE SET head = tenant_feed_heads.head + 1, dirty = true, updated_at = now() \
         RETURNING head",
    )
    .bind(tid)
    .bind(dirty_bucket(tid))
    .fetch_one(tx.conn())
    .await?;
    let tenant_seq = u64::try_from(head).map_err(|_| DbError::Invalid("bad feed head".into()))?;
    let rec = RevocationRecord {
        v: RECORD_VERSION,
        tid: tenant,
        tenant_seq,
        epoch: epoch.to_wire(),
        event_id: spec.event_id,
        source: spec.source.clone(),
        kind: spec.kind,
        affected: spec.affected.clone(),
        new_generation_or_version: spec.new_generation_or_version,
    };
    let payload =
        cs_crypto::cbor::to_canonical(&rec).map_err(|e| DbError::Invalid(e.to_string()))?;
    let env = sig::sign_payload_bytes(
        Context::RevocationRecord,
        &signer.key_id,
        &payload,
        signer.signer.as_ref(),
        RECORD_MAX_BYTES,
    )
    .map_err(|e| DbError::Invalid(format!("signing revocation record: {e}")))?;
    sqlx::query(
        "INSERT INTO revocation_feed (tenant_id, tenant_seq, kind, record, source_created_at) \
         VALUES ($1, $2, $3, $4, CASE WHEN $5::bigint IS NULL THEN NULL ELSE to_timestamp($5::bigint / 1000000.0) END)",
    )
    .bind(tid)
    .bind(head)
    .bind(spec.kind.as_str())
    .bind(&env)
    .bind(spec.source_created_at_us)
    .execute(tx.conn())
    .await?;
    Ok(tenant_seq)
}

/// Increment the tenant epoch (and ensure the row exists) and emit a record of kind `epoch`.
/// `state` sets `tenant_epochs.state` (`active` ends a rebuild). Returns the new pair.
pub async fn bump_tenant_epoch(
    tx: &mut DomainTx,
    signer: &ArtifactSigner,
    tenant: TenantId,
    mut spec_source: Option<RecordSpec>,
) -> Result<Epoch, DbError> {
    let tid = *tenant.as_uuid();
    let new: i64 = sqlx::query_scalar(
        "INSERT INTO tenant_epochs (tenant_id, epoch, state, version) VALUES ($1, 1, 'active', 1) \
         ON CONFLICT (tenant_id) DO UPDATE SET epoch = tenant_epochs.epoch + 1, \
           version = tenant_epochs.version + 1, updated_at = now() RETURNING epoch",
    )
    .bind(tid)
    .fetch_one(tx.conn())
    .await?;
    let mut spec = spec_source.take().unwrap_or(RecordSpec {
        kind: RecordKind::Epoch,
        affected: Affected::tenant(tid),
        new_generation_or_version: None,
        event_id: None,
        source: None,
        source_created_at_us: None,
    });
    spec.kind = RecordKind::Epoch;
    spec.affected = Affected::tenant(tid);
    spec.new_generation_or_version = Some(new);
    append(tx, signer, tenant, &spec).await?;
    current_epoch(tx, tid).await
}

/// Why a record or heartbeat was rejected by a consumer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FeedRejection {
    #[error("bad signature, unknown key or malformed envelope")]
    BadSignature,
    #[error("undecodable payload")]
    Decode,
    #[error("unknown payload version")]
    UnknownVersion,
}

impl FeedRejection {
    pub const fn reason(&self) -> &'static str {
        match self {
            FeedRejection::BadSignature => "bad_signature",
            FeedRejection::Decode => "decode",
            FeedRejection::UnknownVersion => "unknown_version",
        }
    }
}

/// Verify an envelope of `context` and return its canonical payload after checking `v`.
pub(crate) fn open_versioned(
    env: &[u8],
    context: Context,
    resolver: &dyn KeyResolver,
    max: usize,
    version: u64,
) -> Result<Vec<u8>, FeedRejection> {
    let v =
        sig::verify_bytes(env, context, resolver, max).map_err(|_| FeedRejection::BadSignature)?;
    let value =
        cs_crypto::cbor::decode_canonical(&v.payload, max).map_err(|_| FeedRejection::Decode)?;
    let cs_crypto::cbor::Value::Map(entries) = value else {
        return Err(FeedRejection::Decode);
    };
    let found = entries.iter().find_map(|(k, val)| match (k, val) {
        (cs_crypto::cbor::Value::Text(k), cs_crypto::cbor::Value::Unsigned(n)) if k == "v" => {
            Some(*n)
        }
        _ => None,
    });
    if found != Some(version) {
        return Err(FeedRejection::UnknownVersion);
    }
    Ok(v.payload)
}

/// Verify and decode a stored record envelope.
pub fn verify_record(
    env: &[u8],
    resolver: &dyn KeyResolver,
) -> Result<RevocationRecord, FeedRejection> {
    let p = open_versioned(
        env,
        Context::RevocationRecord,
        resolver,
        RECORD_MAX_BYTES,
        RECORD_VERSION,
    )?;
    cs_crypto::cbor::from_canonical(&p, RECORD_MAX_BYTES).map_err(|_| FeedRejection::Decode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cs_crypto::SigningKey;
    use cs_crypto::sig::{KeyId, LocalSigner, StaticKeyResolver};
    use std::sync::Arc;

    #[test]
    fn record_sign_verify_and_reject() {
        let kid = KeyId::new("authz-feed", 1).unwrap();
        let sk = SigningKey::from_bytes(&[5; 32]);
        let vk = sk.verifying_key();
        let signer = ArtifactSigner {
            key_id: kid.clone(),
            signer: Arc::new(LocalSigner::new(kid.clone(), sk)),
        };
        let mut res = StaticKeyResolver::new();
        res.insert(kid.clone(), vk, &[Context::RevocationRecord]);
        let rec = RevocationRecord {
            v: 1,
            tid: TenantId::generate().unwrap(),
            tenant_seq: 7,
            epoch: [0, 3],
            event_id: Some(Uuid::from_bytes([1; 16])),
            source: Some((Uuid::nil(), "resources".into(), 2, 9)),
            kind: RecordKind::Resource,
            affected: Affected::resource(Uuid::from_bytes([2; 16])),
            new_generation_or_version: Some(4),
        };
        let p = cs_crypto::cbor::to_canonical(&rec).unwrap();
        let env = sig::sign_payload_bytes(
            Context::RevocationRecord,
            &kid,
            &p,
            signer.signer.as_ref(),
            RECORD_MAX_BYTES,
        )
        .unwrap();
        assert_eq!(verify_record(&env, &res).unwrap(), rec);
        let mut bad = env.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert_eq!(verify_record(&bad, &res), Err(FeedRejection::BadSignature));
        // Wrong context never verifies as a record.
        let hb = sig::sign_payload_bytes(
            Context::WatermarkHeartbeat,
            &kid,
            &p,
            signer.signer.as_ref(),
            RECORD_MAX_BYTES,
        )
        .unwrap();
        assert_eq!(verify_record(&hb, &res), Err(FeedRejection::BadSignature));
        // Unknown version.
        let mut r2 = rec.clone();
        r2.v = 2;
        let p2 = cs_crypto::cbor::to_canonical(&r2).unwrap();
        let e2 = sig::sign_payload_bytes(
            Context::RevocationRecord,
            &kid,
            &p2,
            signer.signer.as_ref(),
            RECORD_MAX_BYTES,
        )
        .unwrap();
        assert_eq!(verify_record(&e2, &res), Err(FeedRejection::UnknownVersion));
        assert!(dirty_bucket(Uuid::from_bytes([3; 16])) < 64);
    }
}

//! Envelopes signed by the KMS, for revocation records and heartbeats.
//!
//! Signing is a KMS call, so it happens before the transaction that stores the envelope, never
//! inside it (spec §18.2).

use crate::error::AuthzError;
use cs_crypto::Signature;
use cs_crypto::sig::{self, Context, KeyId, KeyResolver, RawSigner, SigError, StaticKeyResolver};
use cs_kms::{KeyPurpose, Kms, KmsError};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// KMS key of revocation records.
pub const REVOCATION_KEY: &str = "authz-revocation";
/// KMS key of heartbeats.
pub const HEARTBEAT_KEY: &str = "authz-heartbeat";

/// Hands a signature the KMS already made to the envelope encoder.
struct Made(Signature);

impl RawSigner for Made {
    fn sign_raw(&self, _: &KeyId, _: &[u8]) -> Result<Signature, SigError> {
        Ok(self.0)
    }
}

/// The current version of a signing key, created on first use.
pub async fn signing_key(kms: &dyn Kms, name: &str) -> Result<KeyId, AuthzError> {
    match kms.current(name).await {
        Err(KmsError::UnknownKey(_)) => {}
        found => return Ok(found?),
    }
    match kms.generate_key(name, KeyPurpose::Signing).await {
        // Another process created it meanwhile.
        Err(KmsError::KeyExists(_)) => Ok(kms.current(name).await?),
        made => Ok(made?),
    }
}

pub(crate) async fn sign<T: Serialize>(
    kms: &dyn Kms,
    key: &KeyId,
    context: Context,
    payload: &T,
    max_bytes: usize,
) -> Result<Vec<u8>, AuthzError> {
    let payload = cs_crypto::cbor::to_canonical(payload).map_err(artifact)?;
    let signature = kms.sign(key, &sig::signed_bytes(context, &payload)).await?;
    sig::sign_payload_bytes(context, key, &payload, &Made(signature), max_bytes).map_err(artifact)
}

/// Verify an envelope and decode its payload.
pub(crate) fn open<T: DeserializeOwned>(
    envelope: &[u8],
    context: Context,
    keys: &dyn KeyResolver,
    max_bytes: usize,
) -> Result<T, AuthzError> {
    let verified = sig::verify::<T>(envelope, context, keys, max_bytes).map_err(artifact)?;
    Ok(verified.payload)
}

/// The public halves of every version of both keys, each valid for its own context only. A key that
/// the writer has not created yet is left out.
pub async fn feed_keys(kms: &dyn Kms) -> Result<StaticKeyResolver, AuthzError> {
    let mut keys = StaticKeyResolver::new();
    for (name, context) in [
        (REVOCATION_KEY, Context::RevocationRecord),
        (HEARTBEAT_KEY, Context::WatermarkHeartbeat),
    ] {
        let current = match kms.current(name).await {
            Err(KmsError::UnknownKey(_)) => continue,
            found => found?,
        };
        for version in 1..=current.version() {
            let key = KeyId::new(name, version).map_err(artifact)?;
            let public = kms.public_key(&key).await?;
            keys.insert(key, public, &[context]);
        }
    }
    Ok(keys)
}

pub(crate) fn artifact(error: impl std::fmt::Display) -> AuthzError {
    AuthzError::Artifact(error.to_string())
}

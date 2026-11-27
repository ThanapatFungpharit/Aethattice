//! In-memory signing key for artifacts signed inside authz transactions: revocation records
//! and watermark heartbeats (M2 contract §6.5 [R12], §6.6; M0 rev 7 §17 (a)).
//!
//! The Ed25519 seed is stored in `authz_signing_keys` wrapped under a KMS key-encryption key
//! (`authz-feed-kek`). A worker unwraps it **once** at start (a KMS call, outside any
//! transaction) into a zeroizing in-memory key; signing is then a local CPU operation, so no
//! KMS call ever happens inside a transaction (§18.2). The first worker to start creates
//! version 1 (insert-if-absent, so concurrent workers converge on one key). Verifiers on every
//! node read the public halves of every version from the same table.

use crate::tokens::ArtifactSigner;
use cs_common::error::Error;
use cs_crypto::sig::{Context, KeyId, LocalSigner, StaticKeyResolver};
use cs_crypto::{SigningKey, VerifyingKey};
use cs_db::{DbError, DomainPool};
use cs_kms::{KeyPurpose, Kms, KmsError, WrappedKey};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Key name of the feed / heartbeat signing key.
pub const FEED_KEY_NAME: &str = "authz-feed";
/// KMS key-encryption key that wraps the feed key's seed.
pub const FEED_KEK_NAME: &str = "authz-feed-kek";
/// Contexts the feed key signs.
pub const FEED_CONTEXTS: [Context; 2] = [Context::RevocationRecord, Context::WatermarkHeartbeat];

fn kms_err(e: KmsError) -> Error {
    Error::internal(e)
}

async fn latest(pool: &DomainPool) -> Result<Option<(i32, Vec<u8>, Vec<u8>)>, Error> {
    pool.transaction(|tx| {
        Box::pin(async move {
            let r: Option<(i32, Vec<u8>, Vec<u8>)> = sqlx::query_as(
                "SELECT version, public_key, wrapped_seed FROM authz_signing_keys \
                 WHERE key_name = $1 ORDER BY version DESC LIMIT 1",
            )
            .bind(FEED_KEY_NAME)
            .fetch_optional(tx.conn())
            .await?;
            Ok(r)
        })
    })
    .await
    .map_err(Error::from)
}

async fn kek(kms: &dyn Kms) -> Result<KeyId, Error> {
    match kms.current(FEED_KEK_NAME).await {
        Ok(k) => Ok(k),
        Err(KmsError::UnknownKey(_)) => match kms
            .generate_key(FEED_KEK_NAME, KeyPurpose::KeyEncryption)
            .await
        {
            Ok(k) => Ok(k),
            // Another node created it concurrently.
            Err(KmsError::KeyExists(_)) => kms.current(FEED_KEK_NAME).await.map_err(kms_err),
            Err(e) => Err(kms_err(e)),
        },
        Err(e) => Err(kms_err(e)),
    }
}

/// Load the current feed signing key into memory, creating version 1 on first use.
pub async fn load_feed_signer(pool: &DomainPool, kms: &dyn Kms) -> Result<ArtifactSigner, Error> {
    let row = match latest(pool).await? {
        Some(r) => r,
        None => {
            // Create outside any transaction: seed, KMS wrap, then insert-if-absent.
            let seed = Zeroizing::new(cs_crypto::rand::bytes::<32>().map_err(Error::internal)?);
            let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            let kek = kek(kms).await?;
            let wrapped = kms
                .wrap(&kek, seed.as_slice())
                .await
                .map_err(kms_err)?
                .to_bytes()
                .map_err(kms_err)?;
            pool.transaction(move |tx| {
                let wrapped = wrapped.clone();
                Box::pin(async move {
                    sqlx::query(
                        "INSERT INTO authz_signing_keys (key_name, version, public_key, wrapped_seed) \
                         VALUES ($1, 1, $2, $3) ON CONFLICT DO NOTHING",
                    )
                    .bind(FEED_KEY_NAME)
                    .bind(public.as_slice())
                    .bind(&wrapped)
                    .execute(tx.conn())
                    .await?;
                    Ok(())
                })
            })
            .await
            .map_err(Error::from)?;
            latest(pool)
                .await?
                .ok_or_else(|| Error::internal(DbError::Invalid("feed key missing".into())))?
        }
    };
    let (version, public, wrapped) = row;
    let wrapped = WrappedKey::from_bytes(&wrapped).map_err(kms_err)?;
    let seed = kms.unwrap(&wrapped).await.map_err(kms_err)?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
        seed.as_slice()
            .try_into()
            .map_err(|_| Error::internal(KmsError::InvalidKeyLength))?,
    );
    let sk = SigningKey::from_bytes(&seed);
    if sk.verifying_key().to_bytes().as_slice() != public.as_slice() {
        return Err(Error::internal(DbError::Invalid(
            "feed key public half does not match the wrapped seed".into(),
        )));
    }
    let key_id = KeyId::new(FEED_KEY_NAME, u32::try_from(version).unwrap_or(0))
        .map_err(Error::internal)?;
    Ok(ArtifactSigner {
        key_id: key_id.clone(),
        signer: Arc::new(LocalSigner::new(key_id, sk)),
    })
}

/// Verifying keys of every feed key version, for revocation records and heartbeats only.
pub async fn load_feed_resolver(pool: &DomainPool) -> Result<StaticKeyResolver, Error> {
    let rows: Vec<(i32, Vec<u8>)> = pool
        .transaction(|tx| {
            Box::pin(async move {
                let r: Vec<(i32, Vec<u8>)> = sqlx::query_as(
                    "SELECT version, public_key FROM authz_signing_keys WHERE key_name = $1",
                )
                .bind(FEED_KEY_NAME)
                .fetch_all(tx.conn())
                .await?;
                Ok(r)
            })
        })
        .await
        .map_err(Error::from)?;
    let mut res = StaticKeyResolver::new();
    for (v, pk) in rows {
        let pk: [u8; 32] = pk
            .as_slice()
            .try_into()
            .map_err(|_| Error::internal(DbError::Invalid("bad feed public key".into())))?;
        let vk = VerifyingKey::from_bytes(&pk).map_err(Error::internal)?;
        let kid =
            KeyId::new(FEED_KEY_NAME, u32::try_from(v).unwrap_or(0)).map_err(Error::internal)?;
        res.insert(kid, vk, &FEED_CONTEXTS);
    }
    Ok(res)
}

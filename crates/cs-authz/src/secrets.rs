//! Versioned HMAC keys held in process memory (M2 contract §7.2; slice B4a).
//!
//! The `listing-cursor` key signs listing cursors (`lc1.`, `cs-listing-cursor/v1`) and lookup
//! cursors (`lk1.`, `cs-lookup-cursor/v1`). Each version is 32 random bytes stored in
//! `authz_secret_keys` wrapped under a KMS key-encryption key (`authz-secret-kek`); a node
//! unwraps the current and the previous version once at start (KMS calls outside any
//! transaction) and keeps them in zeroizing memory. The first node creates version 1
//! (insert-if-absent, so concurrent nodes converge on one key); [`rotate`] adds the next
//! version, after which the previous one stays accepted (contract §7.2: one cursor lifetime).

use cs_common::error::Error;
use cs_crypto::sig::KeyId;
use cs_db::{DbError, DomainPool};
use cs_kms::{KeyPurpose, Kms, KmsError, WrappedKey};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Name of the listing / lookup cursor key (contract §7.2).
pub const LISTING_CURSOR_KEY: &str = "listing-cursor";
/// KMS key-encryption key wrapping the keys of this module.
pub const SECRET_KEK_NAME: &str = "authz-secret-kek";

/// One unwrapped key version.
#[derive(Clone)]
pub struct HmacKey {
    pub version: u32,
    pub key: Arc<[u8]>,
}

impl std::fmt::Debug for HmacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HmacKey")
            .field("version", &self.version)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

fn kms_err(e: KmsError) -> Error {
    Error::internal(e)
}

async fn kek(kms: &dyn Kms) -> Result<KeyId, Error> {
    match kms.current(SECRET_KEK_NAME).await {
        Ok(k) => Ok(k),
        Err(KmsError::UnknownKey(_)) => match kms
            .generate_key(SECRET_KEK_NAME, KeyPurpose::KeyEncryption)
            .await
        {
            Ok(k) => Ok(k),
            Err(KmsError::KeyExists(_)) => kms.current(SECRET_KEK_NAME).await.map_err(kms_err),
            Err(e) => Err(kms_err(e)),
        },
        Err(e) => Err(kms_err(e)),
    }
}

async fn newest(pool: &DomainPool, name: &str, n: i64) -> Result<Vec<(i32, Vec<u8>)>, Error> {
    let name = name.to_owned();
    pool.transaction(move |tx| {
        let name = name.clone();
        Box::pin(async move {
            let r: Vec<(i32, Vec<u8>)> = sqlx::query_as(
                "SELECT version, wrapped_key FROM authz_secret_keys WHERE key_name = $1 \
                 ORDER BY version DESC LIMIT $2",
            )
            .bind(&name)
            .bind(n)
            .fetch_all(tx.conn())
            .await?;
            Ok(r)
        })
    })
    .await
    .map_err(Error::from)
}

/// Create version `version` of `name` unless it exists (outside any transaction: random key,
/// KMS wrap, then insert-if-absent).
async fn create_version(
    pool: &DomainPool,
    kms: &dyn Kms,
    name: &str,
    version: i32,
) -> Result<(), Error> {
    let key = Zeroizing::new(cs_crypto::rand::bytes::<32>().map_err(Error::internal)?);
    let kek = kek(kms).await?;
    let wrapped = kms
        .wrap(&kek, key.as_slice())
        .await
        .map_err(kms_err)?
        .to_bytes()
        .map_err(kms_err)?;
    let name = name.to_owned();
    pool.transaction(move |tx| {
        let (wrapped, name) = (wrapped.clone(), name.clone());
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO authz_secret_keys (key_name, version, wrapped_key) VALUES ($1, $2, $3) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(&name)
            .bind(version)
            .bind(&wrapped)
            .execute(tx.conn())
            .await?;
            Ok(())
        })
    })
    .await
    .map_err(Error::from)
}

/// The current and (if any) previous version of `name`, newest first, creating version 1 on
/// first use.
pub async fn load(pool: &DomainPool, kms: &dyn Kms, name: &str) -> Result<Vec<HmacKey>, Error> {
    let mut rows = newest(pool, name, 2).await?;
    if rows.is_empty() {
        create_version(pool, kms, name, 1).await?;
        rows = newest(pool, name, 2).await?;
    }
    if rows.is_empty() {
        return Err(Error::internal(DbError::Invalid(format!(
            "secret key {name} missing"
        ))));
    }
    let mut out = Vec::with_capacity(rows.len());
    for (version, wrapped) in rows {
        let w = WrappedKey::from_bytes(&wrapped).map_err(kms_err)?;
        let k = kms.unwrap(&w).await.map_err(kms_err)?;
        if k.len() != 32 {
            return Err(Error::internal(KmsError::InvalidKeyLength));
        }
        out.push(HmacKey {
            version: u32::try_from(version).unwrap_or(0),
            key: Arc::from(k.as_slice()),
        });
    }
    Ok(out)
}

/// Add the next version of `name` (rotation). Nodes pick it up at their next [`load`].
pub async fn rotate(pool: &DomainPool, kms: &dyn Kms, name: &str) -> Result<u32, Error> {
    let cur = newest(pool, name, 1)
        .await?
        .first()
        .map(|(v, _)| *v)
        .unwrap_or(0);
    create_version(pool, kms, name, cur + 1).await?;
    Ok(u32::try_from(cur + 1).unwrap_or(0))
}

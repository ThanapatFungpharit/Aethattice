//! HMAC keys of the api processes (M2 contract §6 `[R25]`). The active writer makes each version from
//! the OS random generator and stores it only wrapped by the KMS; api processes unwrap it into memory
//! that is erased after use.

use crate::error::AuthzError;
use crate::writer::Writer;
use cs_common::error::{Error, ErrorCode};
use cs_crypto::sig::KeyId;
use cs_db::DomainPool;
use cs_kms::{KeyPurpose, Kms, KmsError, WrappedKey};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Protects listing cursors.
pub const LISTING_CURSOR: &str = "listing-cursor";
/// Protects the shared cache of permission data.
pub const AUTHZ_CACHE: &str = "authz-cache";
/// Every key the active writer maintains.
pub const ALL: [&str; 2] = [LISTING_CURSOR, AUTHZ_CACHE];
/// KMS key that wraps the others.
const WRAPPING_KEY: &str = "hmac-kek";
const KEY_BYTES: usize = 32;
/// How long an api process signs with a version before it looks for a newer one.
const REFRESH: Duration = Duration::from_secs(60);
/// Unknown versions in requests may make a process read the keys again only this often.
const UNKNOWN_REFRESH: Duration = Duration::from_secs(1);
/// How long a version still verifies after it stopped signing: the longest cursor lifetime a policy
/// allows (24 h, §11), and the time until every process has the new version.
const RETIRED_FOR_SECS: i64 = 86_400 + 2 * 60;

async fn wrapping_key(kms: &dyn Kms) -> Result<KeyId, AuthzError> {
    match kms.current(WRAPPING_KEY).await {
        Err(KmsError::UnknownKey(_)) => {}
        found => return Ok(found?),
    }
    let made = kms.generate_key(WRAPPING_KEY, KeyPurpose::KeyEncryption);
    match made.await {
        Err(KmsError::KeyExists(_)) => Ok(kms.current(WRAPPING_KEY).await?),
        made => Ok(made?),
    }
}

/// Make the first version of `name`, or the next one when the signing version is older than
/// `rotation`, and delete versions past their use. Only the active writer may do this. Returns
/// whether there is a new version.
pub async fn maintain(
    writer: Writer,
    authz: &DomainPool,
    kms: &dyn Kms,
    name: &'static str,
    rotation: Duration,
) -> Result<bool, AuthzError> {
    let rotation = i64::try_from(rotation.as_secs()).unwrap_or(i64::MAX);
    let (last, due): (Option<i32>, bool) = authz
        .transaction(move |tx| {
            Box::pin(async move {
                writer.fence(tx).await?;
                sqlx::query("DELETE FROM hmac_keys WHERE key_name = $1 AND retire_after < now()")
                    .bind(name)
                    .execute(tx.conn())
                    .await?;
                let sql = "SELECT max(key_version), NOT coalesce(bool_or(state = 'signing' \
                           AND created_at > now() - make_interval(secs => $2)), false) \
                           FROM hmac_keys WHERE key_name = $1";
                Ok(sqlx::query_as(sql)
                    .bind(name)
                    .bind(rotation as f64)
                    .fetch_one(tx.conn())
                    .await?)
            })
        })
        .await?;
    if !due {
        return Ok(false);
    }
    let key = cs_crypto::rand::bytes::<KEY_BYTES>().map_err(cs_db::DbError::from)?;
    let key = Zeroizing::new(key);
    let wrapped = kms.wrap(&wrapping_key(kms).await?, key.as_slice()).await?;
    let wrapped = Arc::new(wrapped.to_bytes()?);
    let version = last.unwrap_or(0) + 1;
    authz
        .transaction(move |tx| {
            let wrapped = wrapped.clone();
            Box::pin(async move {
                writer.fence(tx).await?;
                sqlx::query(
                    "UPDATE hmac_keys SET state = 'verifying', \
                     retire_after = now() + make_interval(secs => $2) \
                     WHERE key_name = $1 AND state = 'signing'",
                )
                .bind(name)
                .bind(RETIRED_FOR_SECS as f64)
                .execute(tx.conn())
                .await?;
                sqlx::query(
                    "INSERT INTO hmac_keys (key_name, key_version, wrapped_key, state) \
                     VALUES ($1, $2, $3, 'signing')",
                )
                .bind(name)
                .bind(version)
                .bind(wrapped.as_slice())
                .execute(tx.conn())
                .await?;
                Ok(())
            })
        })
        .await?;
    tracing::info!(key = name, version, "new HMAC key version");
    Ok(true)
}

type Key = Arc<Zeroizing<Vec<u8>>>;

#[derive(Default)]
struct Known {
    versions: BTreeMap<i32, Key>,
    signing: Option<i32>,
    read_at: Option<Instant>,
}

/// The versions of one key in an api process.
pub struct Keyring {
    authz: DomainPool,
    kms: Arc<dyn Kms>,
    name: &'static str,
    known: Mutex<Known>,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyring")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Keyring {
    pub fn new(authz: DomainPool, kms: Arc<dyn Kms>, name: &'static str) -> Self {
        Self {
            authz,
            kms,
            name,
            known: Mutex::default(),
        }
    }

    fn known<T>(&self, read: impl FnOnce(&mut Known) -> T) -> T {
        read(&mut self.known.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The version that signs now. `unavailable` until the writer has made the first one.
    pub async fn signing(&self) -> Result<(i32, Key), Box<Error>> {
        self.refresh(REFRESH).await?;
        let mut found = self.known(|known| known.current());
        if found.is_none() {
            self.refresh(UNKNOWN_REFRESH).await?;
            found = self.known(|known| known.current());
        }
        found.ok_or_else(|| Box::new(Error::new(ErrorCode::Unavailable)))
    }

    /// `None` for a version that never existed or was deleted.
    pub async fn version(&self, version: i32) -> Result<Option<Key>, Box<Error>> {
        self.refresh(REFRESH).await?;
        let get = || self.known(|known| known.versions.get(&version).cloned());
        if let Some(key) = get() {
            return Ok(Some(key));
        }
        self.refresh(UNKNOWN_REFRESH).await?;
        Ok(get())
    }

    /// Read the keys again when the last time is longer ago than `age`.
    async fn refresh(&self, age: Duration) -> Result<(), Box<Error>> {
        let fresh = |known: &mut Known| known.read_at.is_some_and(|at| at.elapsed() < age);
        if self.known(fresh) {
            return Ok(());
        }
        let started = Instant::now();
        let (versions, signing) = self
            .read()
            .await
            .map_err(|error| Box::new(Error::from(error)))?;
        self.known(|known| {
            *known = Known {
                versions,
                signing,
                read_at: Some(started),
            };
        });
        Ok(())
    }

    async fn read(&self) -> Result<(BTreeMap<i32, Key>, Option<i32>), AuthzError> {
        let name = self.name;
        let rows: Vec<(i32, Vec<u8>, bool)> = self
            .authz
            .transaction(move |tx| {
                Box::pin(async move {
                    let sql = "SELECT key_version, wrapped_key, state = 'signing' FROM hmac_keys \
                               WHERE key_name = $1 AND (retire_after IS NULL OR retire_after > now())";
                    Ok(sqlx::query_as(sql).bind(name).fetch_all(tx.conn()).await?)
                })
            })
            .await?;
        let mut versions = BTreeMap::new();
        let mut signing = None;
        for (version, wrapped, signs) in rows {
            let known = self.known(|known| known.versions.get(&version).cloned());
            let key = match known {
                Some(key) => key,
                None => {
                    let key = self.kms.unwrap(&WrappedKey::from_bytes(&wrapped)?).await?;
                    Arc::new(key)
                }
            };
            versions.insert(version, key);
            if signs {
                signing = Some(version);
            }
        }
        Ok((versions, signing))
    }
}

impl Known {
    fn current(&self) -> Option<(i32, Key)> {
        let version = self.signing?;
        Some((version, self.versions.get(&version)?.clone()))
    }
}

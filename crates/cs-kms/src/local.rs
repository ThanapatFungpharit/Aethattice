//! Local software KMS (J.4): acceptable only for single-node deployments.
//!
//! - Root key: 32 random bytes in a file created with mode 0600. Opening refuses a file that
//!   is readable or writable by group/others, or that has the wrong length.
//! - Key store: every generated key version, encrypted under the root key with
//!   XChaCha20-Poly1305 (random 192-bit nonce, associated data binds name, version and
//!   purpose), written atomically (temp file 0600, fsync, rename, fsync dir).
//! - Several processes of the node may share one key store. A new key version is made under a lock
//!   file and added to what the file holds then; readers reload the file once it was replaced.
//! - In memory, key material lives in `Zeroizing` buffers.

use crate::{KeyPurpose, Kms, KmsError, WrappedKey};
use async_trait::async_trait;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use cs_crypto::cbor;
use cs_crypto::rand;
use cs_crypto::sig::{Context, KeyId, KeyResolver, RawSigner, SigError};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use zeroize::Zeroizing;

/// Logged whenever a local software KMS is opened.
pub const SINGLE_NODE_WARNING: &str = "local software KMS in use: the root key is a local file (0600). This is acceptable ONLY for single-node deployments (spec J.4); use an external KMS or HSM for clusters";

const ROOT_KEY_LEN: usize = 32;
const STORE_FORMAT: u64 = 1;
const WRAP_AD: &[u8] = b"cs-kms/wrap/v1";
const STORE_AD: &[u8] = b"cs-kms/keystore/v1";

struct Entry {
    purpose: KeyPurpose,
    material: Zeroizing<[u8; 32]>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredKey {
    name: String,
    version: u32,
    purpose: KeyPurpose,
    #[serde(with = "cbor::bstr")]
    nonce: Vec<u8>,
    #[serde(with = "cbor::bstr")]
    ciphertext: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreFile {
    format: u64,
    keys: Vec<StoredKey>,
}

type Keys = BTreeMap<KeyId, Entry>;

/// Tells one key store file from the one that replaced it: inode, size, modification time.
type FileStamp = (u64, u64, i64, i64);

#[derive(Default)]
struct Loaded {
    keys: Keys,
    /// `None` when there was no file.
    stamp: Option<FileStamp>,
}

/// Local software KMS. See module docs.
pub struct LocalSoftwareKms {
    root: Zeroizing<[u8; ROOT_KEY_LEN]>,
    store_path: PathBuf,
    loaded: RwLock<Loaded>,
}

fn stamp(store_path: &Path) -> Result<Option<FileStamp>, KmsError> {
    match fs::metadata(store_path) {
        Ok(file) => Ok(Some((
            file.ino(),
            file.size(),
            file.mtime(),
            file.mtime_nsec(),
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(store_err(e)),
    }
}

impl fmt::Debug for LocalSoftwareKms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSoftwareKms")
            .field("store_path", &self.store_path)
            .field("root", &"[REDACTED]")
            .finish()
    }
}

fn store_err(e: impl fmt::Display) -> KmsError {
    KmsError::Store(e.to_string())
}

fn check_mode(path: &Path) -> Result<(), KmsError> {
    let meta = fs::metadata(path).map_err(store_err)?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(KmsError::InsecureFile {
            path: path.display().to_string(),
            reason: format!("mode {mode:o}; must not be accessible by group or others (0600)"),
        });
    }
    Ok(())
}

fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), KmsError> {
    let dir = path
        .parent()
        .ok_or_else(|| store_err("key store path has no parent directory"))?;
    let suffix = rand::u64()?;
    let tmp = dir.join(format!(
        ".{}.tmp-{suffix:016x}",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    ));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(store_err)?;
        f.write_all(bytes).map_err(store_err)?;
        f.sync_all().map_err(store_err)?;
    }
    fs::rename(&tmp, path).map_err(store_err)?;
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(store_err)?;
    Ok(())
}

fn store_ad(name: &str, version: u32, purpose: KeyPurpose) -> Vec<u8> {
    let p = match purpose {
        KeyPurpose::Signing => "signing",
        KeyPurpose::KeyEncryption => "key_encryption",
    };
    let mut ad = STORE_AD.to_vec();
    ad.push(0);
    ad.extend_from_slice(format!("{name}/v{version}").as_bytes());
    ad.push(0);
    ad.extend_from_slice(p.as_bytes());
    ad
}

fn wrap_ad(kek_id: &KeyId) -> Vec<u8> {
    let mut ad = WRAP_AD.to_vec();
    ad.push(0);
    ad.extend_from_slice(kek_id.to_string().as_bytes());
    ad
}

fn seal(key: &[u8; 32], plaintext: &[u8], ad: &[u8]) -> Result<(Vec<u8>, Vec<u8>), KmsError> {
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    let nonce_bytes = rand::bytes::<24>()?;
    let nonce = XNonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: ad,
            },
        )
        .map_err(|_| store_err("encryption failed"))?;
    Ok((nonce_bytes.to_vec(), ct))
}

fn open(
    key: &[u8; 32],
    nonce: &[u8],
    ct: &[u8],
    ad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KmsError> {
    let nonce: [u8; 24] = nonce.try_into().map_err(|_| KmsError::UnwrapFailed)?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    cipher
        .decrypt(&XNonce::from(nonce), Payload { msg: ct, aad: ad })
        .map(Zeroizing::new)
        .map_err(|_| KmsError::UnwrapFailed)
}

/// Read and decrypt the key store; no file means no keys.
fn load(root: &[u8; ROOT_KEY_LEN], store_path: &Path) -> Result<Loaded, KmsError> {
    // Before the content: if the file is replaced in between, the next look reloads it.
    let Some(stamp) = stamp(store_path)? else {
        return Ok(Loaded::default());
    };
    check_mode(store_path)?;
    let bytes = fs::read(store_path).map_err(store_err)?;
    let file: StoreFile = cbor::from_canonical(&bytes, 64 * 1024 * 1024).map_err(store_err)?;
    if file.format != STORE_FORMAT {
        return Err(store_err("unsupported key store format"));
    }
    let mut keys = Keys::new();
    for k in file.keys {
        let id = KeyId::new(&k.name, k.version).map_err(|_| KmsError::InvalidKeyId)?;
        let ad = store_ad(&k.name, k.version, k.purpose);
        let plaintext = open(root, &k.nonce, &k.ciphertext, &ad).map_err(|_| {
            store_err("key store entry failed authentication (wrong root key or tampering)")
        })?;
        let material: [u8; 32] = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| store_err("bad key length"))?;
        let entry = Entry {
            purpose: k.purpose,
            material: Zeroizing::new(material),
        };
        keys.insert(id, entry);
    }
    Ok(Loaded {
        keys,
        stamp: Some(stamp),
    })
}

/// Highest version of the named key.
fn newest(keys: &Keys, name: &str) -> Option<KeyId> {
    keys.keys()
        .filter(|k| k.name() == name)
        .max_by_key(|k| k.version())
        .cloned()
}

impl LocalSoftwareKms {
    /// Create a new root key file (mode 0600; fails if the file exists) and open the KMS.
    pub fn init(root_key_path: &Path, store_path: Option<&Path>) -> Result<Self, KmsError> {
        let root = Zeroizing::new(rand::bytes::<ROOT_KEY_LEN>()?);
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(root_key_path)
                .map_err(store_err)?;
            f.write_all(root.as_ref()).map_err(store_err)?;
            f.sync_all().map_err(store_err)?;
        }
        if let Some(dir) = root_key_path.parent() {
            File::open(dir)
                .and_then(|d| d.sync_all())
                .map_err(store_err)?;
        }
        Self::open(root_key_path, store_path)
    }

    /// Open an existing root key and key store. Logs the single-node warning.
    pub fn open(root_key_path: &Path, store_path: Option<&Path>) -> Result<Self, KmsError> {
        check_mode(root_key_path)?;
        let mut buf = Zeroizing::new(Vec::new());
        File::open(root_key_path)
            .and_then(|mut f| f.read_to_end(&mut buf))
            .map_err(store_err)?;
        let root: [u8; ROOT_KEY_LEN] =
            buf.as_slice()
                .try_into()
                .map_err(|_| KmsError::InsecureFile {
                    path: root_key_path.display().to_string(),
                    reason: format!("root key must be exactly {ROOT_KEY_LEN} bytes"),
                })?;
        let root = Zeroizing::new(root);
        let store_path = store_path.map(Path::to_path_buf).unwrap_or_else(|| {
            let mut p = root_key_path.as_os_str().to_owned();
            p.push(".keys");
            PathBuf::from(p)
        });
        let loaded = load(&root, &store_path)?;
        tracing::warn!(target: "cs_kms", "{SINGLE_NODE_WARNING}");
        Ok(Self {
            root,
            store_path,
            loaded: RwLock::new(loaded),
        })
    }

    fn persist(&self, keys: &Keys) -> Result<(), KmsError> {
        let mut out = Vec::with_capacity(keys.len());
        for (id, e) in keys {
            let (nonce, ciphertext) = seal(
                &self.root,
                e.material.as_ref(),
                &store_ad(id.name(), id.version(), e.purpose),
            )?;
            out.push(StoredKey {
                name: id.name().to_owned(),
                version: id.version(),
                purpose: e.purpose,
                nonce,
                ciphertext,
            });
        }
        let bytes = cbor::to_canonical(&StoreFile {
            format: STORE_FORMAT,
            keys: out,
        })
        .map_err(store_err)?;
        write_atomic_0600(&self.store_path, &bytes)
    }

    fn with_entry<T>(
        &self,
        id: &KeyId,
        purpose: KeyPurpose,
        operation: &'static str,
        f: impl FnOnce(&Entry) -> Result<T, KmsError>,
    ) -> Result<T, KmsError> {
        self.refresh()?;
        let loaded = self.loaded.read().map_err(|_| KmsError::Poisoned)?;
        let e = loaded
            .keys
            .get(id)
            .ok_or_else(|| KmsError::UnknownKey(id.to_string()))?;
        if e.purpose != purpose {
            return Err(KmsError::WrongPurpose {
                key: id.to_string(),
                operation,
            });
        }
        f(e)
    }

    /// Take over what another process wrote.
    fn refresh(&self) -> Result<(), KmsError> {
        let now = stamp(&self.store_path)?;
        let seen = self.loaded.read().map_err(|_| KmsError::Poisoned)?.stamp;
        if now.is_some() && now != seen {
            self.reload(&mut *self.loaded.write().map_err(|_| KmsError::Poisoned)?)?;
        }
        Ok(())
    }

    /// Bring `loaded` up to the file. It takes the locked value, so that a slow reader can never
    /// put an older store back over a newer one.
    fn reload(&self, loaded: &mut Loaded) -> Result<(), KmsError> {
        let now = stamp(&self.store_path)?;
        // A store that disappeared is no reason to forget keys that are in use.
        if now.is_some() && now != loaded.stamp {
            *loaded = load(&self.root, &self.store_path)?;
        }
        Ok(())
    }

    /// Create the version that `next` picks from the keys in the store, with no other process
    /// creating one meanwhile.
    fn create_version(
        &self,
        next: impl FnOnce(&Keys) -> Result<(KeyId, KeyPurpose), KmsError>,
    ) -> Result<KeyId, KmsError> {
        let material = Zeroizing::new(rand::bytes::<32>()?);
        let mut lock_path = self.store_path.as_os_str().to_owned();
        lock_path.push(".lock");
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(PathBuf::from(lock_path))
            .map_err(store_err)?;
        // Held until `lock` is dropped. Writers are brief: one small file.
        lock.lock().map_err(store_err)?;
        let mut loaded = self.loaded.write().map_err(|_| KmsError::Poisoned)?;
        self.reload(&mut loaded)?;
        let (id, purpose) = next(&loaded.keys)?;
        loaded.keys.insert(id.clone(), Entry { purpose, material });
        if let Err(e) = self.persist(&loaded.keys) {
            loaded.keys.remove(&id);
            return Err(e);
        }
        loaded.stamp = stamp(&self.store_path)?;
        Ok(id)
    }

    fn current_sync(&self, name: &str) -> Result<KeyId, KmsError> {
        self.refresh()?;
        let loaded = self.loaded.read().map_err(|_| KmsError::Poisoned)?;
        newest(&loaded.keys, name).ok_or_else(|| KmsError::UnknownKey(name.to_owned()))
    }

    fn sign_sync(&self, key_id: &KeyId, bytes: &[u8]) -> Result<Signature, KmsError> {
        self.with_entry(key_id, KeyPurpose::Signing, "signing", |e| {
            Ok(SigningKey::from_bytes(&e.material).sign(bytes))
        })
    }

    fn public_key_sync(&self, key_id: &KeyId) -> Result<VerifyingKey, KmsError> {
        self.with_entry(key_id, KeyPurpose::Signing, "public key", |e| {
            Ok(SigningKey::from_bytes(&e.material).verifying_key())
        })
    }
}

#[async_trait]
impl Kms for LocalSoftwareKms {
    async fn generate_key(&self, name: &str, purpose: KeyPurpose) -> Result<KeyId, KmsError> {
        let id = KeyId::new(name, 1).map_err(|_| KmsError::InvalidKeyId)?;
        self.create_version(|keys| match newest(keys, name) {
            Some(_) => Err(KmsError::KeyExists(name.to_owned())),
            None => Ok((id, purpose)),
        })
    }

    async fn wrap(&self, kek_id: &KeyId, plaintext_key: &[u8]) -> Result<WrappedKey, KmsError> {
        if !(16..=64).contains(&plaintext_key.len()) {
            return Err(KmsError::InvalidKeyLength);
        }
        self.with_entry(kek_id, KeyPurpose::KeyEncryption, "wrapping", |e| {
            let (nonce, ciphertext) = seal(&e.material, plaintext_key, &wrap_ad(kek_id))?;
            Ok(WrappedKey {
                kek_id: kek_id.to_string(),
                nonce,
                ciphertext,
            })
        })
    }

    async fn unwrap(&self, wrapped: &WrappedKey) -> Result<Zeroizing<Vec<u8>>, KmsError> {
        let kek_id = wrapped.kek_id()?;
        self.with_entry(&kek_id, KeyPurpose::KeyEncryption, "unwrapping", |e| {
            open(
                &e.material,
                &wrapped.nonce,
                &wrapped.ciphertext,
                &wrap_ad(&kek_id),
            )
        })
    }

    async fn sign(&self, key_id: &KeyId, bytes: &[u8]) -> Result<Signature, KmsError> {
        self.sign_sync(key_id, bytes)
    }

    async fn public_key(&self, key_id: &KeyId) -> Result<VerifyingKey, KmsError> {
        self.public_key_sync(key_id)
    }

    async fn rotate(&self, name: &str) -> Result<KeyId, KmsError> {
        self.create_version(|keys| {
            let current =
                newest(keys, name).ok_or_else(|| KmsError::UnknownKey(name.to_owned()))?;
            let next = current.next_version().map_err(|_| KmsError::InvalidKeyId)?;
            let purpose = keys
                .get(&current)
                .map(|e| e.purpose)
                .ok_or_else(|| KmsError::UnknownKey(current.to_string()))?;
            Ok((next, purpose))
        })
    }

    async fn current(&self, name: &str) -> Result<KeyId, KmsError> {
        self.current_sync(name)
    }
}

impl RawSigner for LocalSoftwareKms {
    fn sign_raw(&self, key_id: &KeyId, message: &[u8]) -> Result<Signature, SigError> {
        self.sign_sync(key_id, message).map_err(|e| match e {
            KmsError::UnknownKey(_) | KmsError::WrongPurpose { .. } => SigError::UnknownKey,
            other => SigError::Signing(other.to_string()),
        })
    }
}

impl KeyResolver for LocalSoftwareKms {
    /// Resolves any signing key version held by this KMS. Context binding of keys is the
    /// job of a policy-aware resolver layered on top (M1+); this resolver does not restrict
    /// contexts.
    fn resolve(&self, key_id: &KeyId, _context: Context) -> Result<VerifyingKey, SigError> {
        self.public_key_sync(key_id)
            .map_err(|_| SigError::UnknownKey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cs_crypto::sig;

    fn tmp() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[tokio::test]
    async fn root_key_file_is_0600_and_keys_persist() {
        let d = tmp();
        let root = d.path().join("root.key");
        let kms = LocalSoftwareKms::init(&root, None).unwrap();
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let kek = kms
            .generate_key("tenant-kek", KeyPurpose::KeyEncryption)
            .await
            .unwrap();
        let sk = kms
            .generate_key("token-signing", KeyPurpose::Signing)
            .await
            .unwrap();
        let store = d.path().join("root.key.keys");
        assert_eq!(
            fs::metadata(&store).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let w = kms.wrap(&kek, &[9u8; 32]).await.unwrap();
        let sig = kms.sign(&sk, b"msg").await.unwrap();
        drop(kms);

        let kms2 = LocalSoftwareKms::open(&root, None).unwrap();
        assert_eq!(kms2.unwrap(&w).await.unwrap().as_slice(), &[9u8; 32]);
        kms2.public_key(&sk)
            .await
            .unwrap()
            .verify_strict(b"msg", &sig)
            .unwrap();
        // init refuses to overwrite an existing root key
        assert!(LocalSoftwareKms::init(&root, None).is_err());
    }

    #[tokio::test]
    async fn insecure_permissions_refused() {
        let d = tmp();
        let root = d.path().join("root.key");
        drop(LocalSoftwareKms::init(&root, None).unwrap());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            LocalSoftwareKms::open(&root, None),
            Err(KmsError::InsecureFile { .. })
        ));
        fs::set_permissions(&root, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&root, [1u8; 31]).unwrap();
        assert!(matches!(
            LocalSoftwareKms::open(&root, None),
            Err(KmsError::InsecureFile { .. })
        ));
    }

    #[tokio::test]
    async fn wrong_root_key_cannot_open_store() {
        let d = tmp();
        let root = d.path().join("root.key");
        let kms = LocalSoftwareKms::init(&root, None).unwrap();
        kms.generate_key("k", KeyPurpose::Signing).await.unwrap();
        drop(kms);
        fs::write(&root, [5u8; 32]).unwrap();
        assert!(matches!(
            LocalSoftwareKms::open(&root, None),
            Err(KmsError::Store(_))
        ));
    }

    #[tokio::test]
    async fn rotation_keeps_old_versions_usable() {
        let d = tmp();
        let kms = LocalSoftwareKms::init(&d.path().join("r"), None).unwrap();
        let v1 = kms
            .generate_key("kek", KeyPurpose::KeyEncryption)
            .await
            .unwrap();
        let w1 = kms.wrap(&v1, &[1u8; 32]).await.unwrap();
        let v2 = kms.rotate("kek").await.unwrap();
        assert_eq!(v2.to_string(), "kek@v2");
        assert_eq!(kms.current("kek").await.unwrap(), v2);
        let w2 = kms.wrap(&v2, &[2u8; 32]).await.unwrap();
        assert_eq!(kms.unwrap(&w1).await.unwrap().as_slice(), &[1u8; 32]);
        assert_eq!(kms.unwrap(&w2).await.unwrap().as_slice(), &[2u8; 32]);
        assert!(matches!(
            kms.generate_key("kek", KeyPurpose::Signing).await,
            Err(KmsError::KeyExists(_))
        ));
        assert!(kms.rotate("missing").await.is_err());
    }

    #[tokio::test]
    async fn purposes_and_tampering_enforced() {
        let d = tmp();
        let kms = LocalSoftwareKms::init(&d.path().join("r"), None).unwrap();
        let kek = kms
            .generate_key("kek", KeyPurpose::KeyEncryption)
            .await
            .unwrap();
        let sk = kms.generate_key("sig", KeyPurpose::Signing).await.unwrap();
        assert!(matches!(
            kms.sign(&kek, b"x").await,
            Err(KmsError::WrongPurpose { .. })
        ));
        assert!(matches!(
            kms.wrap(&sk, &[0u8; 32]).await,
            Err(KmsError::WrongPurpose { .. })
        ));
        assert!(matches!(
            kms.wrap(&kek, &[0u8; 8]).await,
            Err(KmsError::InvalidKeyLength)
        ));
        let mut w = kms.wrap(&kek, &[3u8; 32]).await.unwrap();
        let w_bytes = w.to_bytes().unwrap();
        assert_eq!(WrappedKey::from_bytes(&w_bytes).unwrap(), w);
        // relabelling a wrapped key under another KEK version fails (AD binds the KEK id)
        let kek2 = kms.rotate("kek").await.unwrap();
        w.kek_id = kek2.to_string();
        assert!(matches!(kms.unwrap(&w).await, Err(KmsError::UnwrapFailed)));
        w.kek_id = kek.to_string();
        w.ciphertext[0] ^= 1;
        assert!(matches!(kms.unwrap(&w).await, Err(KmsError::UnwrapFailed)));
    }

    #[tokio::test]
    async fn envelope_signing_via_kms() {
        let d = tmp();
        let kms = LocalSoftwareKms::init(&d.path().join("r"), None).unwrap();
        let k = kms
            .generate_key("receipts", KeyPurpose::Signing)
            .await
            .unwrap();
        let env = sig::sign(Context::Test, &k, &"hello", &kms).unwrap();
        let v: sig::Verified<String> =
            sig::verify(&env, Context::Test, &kms, sig::DEFAULT_MAX_ENVELOPE_BYTES).unwrap();
        assert_eq!(v.payload, "hello");
        // after rotation, the old version still verifies; the new version is distinct
        let k2 = kms.rotate("receipts").await.unwrap();
        assert!(
            sig::verify::<String>(&env, Context::Test, &kms, sig::DEFAULT_MAX_ENVELOPE_BYTES)
                .is_ok()
        );
        assert_ne!(
            kms.public_key(&k).await.unwrap(),
            kms.public_key(&k2).await.unwrap()
        );
    }

    #[tokio::test]
    async fn csprng_failure_fails_key_generation() {
        let d = tmp();
        let kms = LocalSoftwareKms::init(&d.path().join("r"), None).unwrap();
        let kek = kms
            .generate_key("kek", KeyPurpose::KeyEncryption)
            .await
            .unwrap();
        let _g = cs_crypto::rand::inject_failure();
        assert!(matches!(
            kms.generate_key("other", KeyPurpose::Signing).await,
            Err(KmsError::Rand(_))
        ));
        assert!(matches!(
            kms.wrap(&kek, &[0u8; 32]).await,
            Err(KmsError::Rand(_))
        ));
    }

    /// `api` and `control` may be two processes with one key store (M2 contract §2.8).
    #[tokio::test]
    async fn two_processes_share_one_key_store() {
        let d = tmp();
        let root = d.path().join("root.key");
        let a = LocalSoftwareKms::init(&root, None).unwrap();
        let b = LocalSoftwareKms::open(&root, None).unwrap();
        let from_a = a.generate_key("a", KeyPurpose::Signing).await.unwrap();
        let from_b = b.generate_key("b", KeyPurpose::Signing).await.unwrap();
        // Each sees the other's key, and neither write lost one.
        assert_eq!(b.current("a").await.unwrap(), from_a);
        assert_eq!(
            a.public_key(&from_b).await.unwrap(),
            b.public_key(&from_b).await.unwrap()
        );
        assert!(matches!(
            b.generate_key("a", KeyPurpose::Signing).await,
            Err(KmsError::KeyExists(_))
        ));
        let rotated = b.rotate("a").await.unwrap();
        assert_eq!(a.current("a").await.unwrap(), rotated);
        let reopened = LocalSoftwareKms::open(&root, None).unwrap();
        for key in [&from_a, &from_b, &rotated] {
            reopened.public_key(key).await.unwrap();
        }

        // Many at once: one creates the key, the others find it.
        let created = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let kms = LocalSoftwareKms::open(&root, None).unwrap();
                        futures::executor::block_on(kms.generate_key("c", KeyPurpose::Signing))
                            .is_ok()
                    })
                })
                .collect();
            threads
                .into_iter()
                .filter_map(|thread| thread.join().unwrap().then_some(()))
                .count()
        });
        assert_eq!(created, 1);
    }

    /// A reader that loaded an older store must not make a creator write that one back.
    #[test]
    fn busy_readers_never_make_a_new_key_disappear() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let d = tmp();
        let root = d.path().join("root.key");
        let a = LocalSoftwareKms::init(&root, None).unwrap();
        let b = LocalSoftwareKms::open(&root, None).unwrap();
        let id = KeyId::new("signer", 1).unwrap();
        let signer = a.create_version(|_| Ok((id, KeyPurpose::Signing))).unwrap();
        let done = AtomicBool::new(false);
        let made: Vec<KeyId> = std::thread::scope(|scope| {
            for kms in [&a, &a, &a, &b, &b, &b] {
                let (signer, done) = (&signer, &done);
                scope.spawn(move || {
                    while !done.load(Ordering::Relaxed) {
                        kms.sign_sync(signer, b"x").unwrap();
                    }
                });
            }
            let creators = [(&a, "a"), (&b, "b")].map(|(kms, name)| {
                scope.spawn(move || {
                    (0..60)
                        .map(|i| {
                            let id = KeyId::new(&format!("{name}{i}"), 1).unwrap();
                            kms.create_version(|_| Ok((id, KeyPurpose::Signing)))
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
            });
            let made = creators.map(|creator| creator.join().unwrap());
            done.store(true, Ordering::Relaxed);
            made.into_iter().flat_map(Result::unwrap).collect()
        });
        let reopened = LocalSoftwareKms::open(&root, None).unwrap();
        assert_eq!(made.len(), 120);
        for key in &made {
            reopened.public_key_sync(key).unwrap();
        }
    }
}

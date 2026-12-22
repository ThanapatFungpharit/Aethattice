//! Listing cursors (spec §19.3; M2 contract §6): `<key version>.<payload>.<tag>`, the last two in
//! base64url. A cursor holds no bucket layout, so a rebucket never invalidates it.
//!
//! The payload is encrypted before the tag is made: a page that ends at the scan budget ends at an
//! entry the caller may not see, and its name and ID are in the payload.

use crate::decision::Principal;
use crate::keys::Keyring;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use cs_common::error::{Error, ErrorCode, FieldError};
use cs_common::vector::{ConsistencyVector, DomainId, VectorComponent};
use cs_crypto::hmac;
use cs_resources::listing::{Position, Sort};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const MAC_DOMAIN: &str = "listing-cursor/v1";
/// Derives the encryption key from the same key version.
const CIPHER_DOMAIN: &str = "listing-cursor-cipher/v1";
const NONCE_LEN: usize = 24;
/// Raised with any change of the payload or of what a listing means.
const SCHEMA_VERSION: u32 = 1;
/// Longest cursor text accepted: the largest sort key and the largest context, encoded.
const MAX_TEXT: usize = 12_288;

/// Which listing a cursor belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// The children of a folder.
    Folder(Uuid),
    /// The caller's trash.
    Trash,
    /// The spaces the caller can view.
    Spaces,
    /// The shares of a resource.
    Shares(Uuid),
    /// The direct members of a group.
    Members(Uuid),
    /// Users or groups, with a digest of what was asked for.
    Search([u8; 32]),
}

/// What the request asks for, which the cursor has to match.
#[derive(Debug, Clone, Copy)]
pub struct Listing {
    pub tenant: Uuid,
    pub principal: Principal,
    pub scope: Scope,
    pub sort: Sort,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    schema_version: u32,
    tenant: Uuid,
    /// A link and a user are never the same principal.
    link: bool,
    principal: Uuid,
    scope: Scope,
    sort: Sort,
    after: Position,
    /// None in M2.
    filters: Vec<String>,
    /// Snapshot listings come with M3.
    snapshot: Option<Uuid>,
    /// Cluster, domain, partition and position of everything the listing depends on.
    context: Vec<(Uuid, DomainId, u32, u64)>,
    /// Seconds since the Unix epoch.
    expires_at: u64,
}

fn identity(principal: Principal) -> (bool, Uuid) {
    match principal {
        Principal::User { id, .. } => (false, id),
        Principal::Link { share, .. } => (true, share),
    }
}

fn invalid() -> Box<Error> {
    let error = Error::new(ErrorCode::InvalidRequest).with_field_error(FieldError {
        pointer: "/cursor".to_owned(),
        code: "cursor_invalid".to_owned(),
        detail: "The cursor is not valid. Start the listing again.".to_owned(),
    });
    Box::new(error)
}

fn cipher(key: &[u8]) -> Result<XChaCha20Poly1305, Box<Error>> {
    let derived = hmac::tag(key, CIPHER_DOMAIN, &[]).map_err(|e| Box::new(Error::internal(e)))?;
    Ok(XChaCha20Poly1305::new(&Key::from(derived)))
}

/// `nonce || ciphertext`.
fn encrypt(key: &[u8], payload: &[u8]) -> Result<Vec<u8>, Box<Error>> {
    let mut nonce = [0; NONCE_LEN];
    cs_crypto::rand::fill(&mut nonce).map_err(|e| Box::new(Error::internal(e)))?;
    let encrypted = cipher(key)?
        .encrypt(&XNonce::from(nonce), payload)
        .map_err(|_| Box::new(Error::new(ErrorCode::Internal)))?;
    Ok([&nonce[..], &encrypted].concat())
}

fn decrypt(key: &[u8], sealed: &[u8]) -> Result<Vec<u8>, Box<Error>> {
    let (nonce, encrypted) = sealed
        .split_first_chunk::<NONCE_LEN>()
        .ok_or_else(invalid)?;
    let opened = cipher(key)?.decrypt(&XNonce::from(*nonce), encrypted);
    opened.map_err(|_| invalid())
}

fn unix_seconds() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap_or_default().as_secs()
}

/// The cursor of a page that ended at `after`.
pub async fn issue(
    keys: &Keyring,
    listing: &Listing,
    after: Position,
    context: &ConsistencyVector,
    lifetime: Duration,
) -> Result<String, Box<Error>> {
    let (link, principal) = identity(listing.principal);
    let components = context.components().iter();
    let payload = Payload {
        schema_version: SCHEMA_VERSION,
        tenant: listing.tenant,
        link,
        principal,
        scope: listing.scope,
        sort: listing.sort,
        after,
        filters: Vec::new(),
        snapshot: None,
        context: components
            .map(|c| (c.cluster_id, c.domain_id.clone(), c.partition, c.position))
            .collect(),
        expires_at: unix_seconds().saturating_add(lifetime.as_secs()),
    };
    let internal = |error| Box::new(Error::internal(error));
    let payload = cs_crypto::cbor::to_canonical(&payload)
        .map_err(|error| Box::new(Error::internal(error)))?;
    let (version, key) = keys.signing().await?;
    let payload = encrypt(&key, &payload)?;
    let tag = hmac::tag(&key, MAC_DOMAIN, &payload).map_err(internal)?;
    let [payload, tag] = [&payload[..], &tag[..]].map(|part| URL_SAFE_NO_PAD.encode(part));
    Ok(format!("{version}.{payload}.{tag}"))
}

/// Where the listing continues, and what it depends on. Rejections as in §6.
pub async fn open(
    keys: &Keyring,
    listing: &Listing,
    cursor: &str,
) -> Result<(Position, ConsistencyVector), Box<Error>> {
    if cursor.len() > MAX_TEXT {
        return Err(invalid());
    }
    let parts: Vec<&str> = cursor.split('.').collect();
    let [version, payload, tag] = parts[..] else {
        return Err(invalid());
    };
    let version: i32 = version.parse().map_err(|_| invalid())?;
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).map_err(|_| invalid());
    let (payload, tag) = (decode(payload)?, decode(tag)?);
    let key = keys.version(version).await?.ok_or_else(invalid)?;
    hmac::verify(&key, MAC_DOMAIN, &payload, &tag).map_err(|_| invalid())?;
    let payload = decrypt(&key, &payload)?;
    let payload: Payload =
        cs_crypto::cbor::from_canonical(&payload, MAX_TEXT).map_err(|_| invalid())?;
    let owner = (
        payload.tenant,
        (payload.link, payload.principal),
        payload.scope,
    );
    if owner != (listing.tenant, identity(listing.principal), listing.scope) {
        // As for a missing folder, so that nothing about another tenant shows.
        return Err(Box::new(Error::new(ErrorCode::NotFound)));
    }
    if payload.schema_version != SCHEMA_VERSION
        || payload.sort != listing.sort
        || !payload.filters.is_empty()
        || payload.snapshot.is_some()
        || unix_seconds() >= payload.expires_at
    {
        return Err(invalid());
    }
    let component = |(cluster_id, domain_id, partition, position)| VectorComponent {
        cluster_id,
        domain_id,
        partition,
        position,
    };
    let context = ConsistencyVector::from_components(payload.context.into_iter().map(component));
    Ok((payload.after, context.map_err(|_| invalid())?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_position_cannot_be_read() {
        let key = [7; 32];
        let name = b"a name nobody may see";
        let sealed = encrypt(&key, name).unwrap();
        assert!(
            !sealed
                .windows(6)
                .any(|part| name.windows(6).any(|n| n == part))
        );
        assert_eq!(decrypt(&key, &sealed).unwrap(), name);
        assert_ne!(sealed, encrypt(&key, name).unwrap());
        assert!(decrypt(&[8; 32], &sealed).is_err());
        assert!(decrypt(&key, &sealed[..10]).is_err());
    }
}

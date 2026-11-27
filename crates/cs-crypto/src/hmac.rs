//! HMAC-SHA256 with a domain-separation prefix (M0 rev 7 §17 (c); erratum C8: HMAC-protected
//! artifacts such as listing cursors remain HMAC).
//!
//! ```text
//! tag = HMAC-SHA256(key, domain 0x00 payload)
//! ```
//!
//! `domain` names the artifact and its version (for example `cs-listing-cursor/v1`, M2 contract
//! §7.2), so a tag computed for one artifact type never verifies for another even under the
//! same key. Built on the RustCrypto `hmac` and `sha2` crates; verification is constant-time.

use hmac::{KeyInit, Mac};
use sha2::Sha256;
use thiserror::Error;

/// Length of a tag in bytes.
pub const TAG_LEN: usize = 32;
/// Minimum key length in bytes (256 bits).
pub const MIN_KEY_LEN: usize = 32;

/// HMAC helper failures.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HmacError {
    #[error("HMAC key must be at least {MIN_KEY_LEN} bytes")]
    WeakKey,
    #[error("invalid domain-separation prefix")]
    InvalidDomain,
    #[error("HMAC tag mismatch")]
    Mismatch,
}

/// Domain prefix: non-empty printable ASCII without NUL, at most 64 bytes.
fn check_domain(domain: &str) -> Result<(), HmacError> {
    let ok = !domain.is_empty()
        && domain.len() <= 64
        && domain.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if ok {
        Ok(())
    } else {
        Err(HmacError::InvalidDomain)
    }
}

fn mac(key: &[u8], domain: &str, payload: &[u8]) -> Result<hmac::Hmac<Sha256>, HmacError> {
    if key.len() < MIN_KEY_LEN {
        return Err(HmacError::WeakKey);
    }
    check_domain(domain)?;
    let mut m =
        <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| HmacError::WeakKey)?;
    m.update(domain.as_bytes());
    m.update(&[0]);
    m.update(payload);
    Ok(m)
}

/// Compute the tag over `domain 0x00 payload`.
pub fn tag(key: &[u8], domain: &str, payload: &[u8]) -> Result<[u8; TAG_LEN], HmacError> {
    let out = mac(key, domain, payload)?.finalize().into_bytes();
    let mut t = [0u8; TAG_LEN];
    t.copy_from_slice(&out);
    Ok(t)
}

/// Verify a tag in constant time.
pub fn verify(key: &[u8], domain: &str, payload: &[u8], tag: &[u8]) -> Result<(), HmacError> {
    mac(key, domain, payload)?
        .verify_slice(tag)
        .map_err(|_| HmacError::Mismatch)
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: [u8; 32] = [0x0b; 32];

    #[test]
    fn roundtrip_and_tamper() {
        let t = tag(&K, "cs-listing-cursor/v1", b"payload").unwrap();
        verify(&K, "cs-listing-cursor/v1", b"payload", &t).unwrap();
        assert_eq!(
            verify(&K, "cs-listing-cursor/v1", b"payloaD", &t),
            Err(HmacError::Mismatch)
        );
        let mut bad = t;
        bad[0] ^= 1;
        assert_eq!(
            verify(&K, "cs-listing-cursor/v1", b"payload", &bad),
            Err(HmacError::Mismatch)
        );
        assert_eq!(
            verify(&K, "cs-listing-cursor/v1", b"payload", &t[..31]),
            Err(HmacError::Mismatch)
        );
        let other_key = [0x0c; 32];
        assert_eq!(
            verify(&other_key, "cs-listing-cursor/v1", b"payload", &t),
            Err(HmacError::Mismatch)
        );
    }

    #[test]
    fn domain_separation() {
        let a = tag(&K, "cs-listing-cursor/v1", b"x").unwrap();
        let b = tag(&K, "cs-lookup-cursor/v1", b"x").unwrap();
        assert_ne!(a, b);
        assert_eq!(
            verify(&K, "cs-lookup-cursor/v1", b"x", &a),
            Err(HmacError::Mismatch)
        );
        // The separator prevents shifting bytes between domain and payload.
        assert_ne!(tag(&K, "ab", b"c").unwrap(), tag(&K, "a", b"bc").unwrap());
    }

    #[test]
    fn matches_rfc_4231_construction() {
        // RFC 4231 test case 2 key/data, re-expressed through the prefix: HMAC(key, "d" 0x00 m)
        // must equal plain HMAC over the concatenation.
        let key = [0x4au8; 32];
        let mut plain = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap();
        plain.update(b"dom\0what do ya want for nothing?");
        let want = plain.finalize().into_bytes();
        assert_eq!(
            tag(&key, "dom", b"what do ya want for nothing?").unwrap()[..],
            want[..]
        );
    }

    #[test]
    fn rejects_weak_keys_and_bad_domains() {
        assert_eq!(tag(&[1u8; 31], "d", b""), Err(HmacError::WeakKey));
        for d in ["", "a b", "a\0", &"x".repeat(65)] {
            assert_eq!(tag(&K, d, b""), Err(HmacError::InvalidDomain), "{d:?}");
        }
    }
}

//! Resource names and name keys (M2 contract §3).
//!
//! - A name is 1–255 UTF-8 bytes **after** Unicode NFC normalization, contains no `/` and no
//!   control characters, and is not `.` or `..`. The stored display name is the NFC form.
//! - `name_key` (design) = NFC, then full Unicode case folding (CaseFolding.txt), as UTF-8
//!   bytes. Uniqueness among siblings and listing order use the key.

use crate::error::{InvalidKind, ResourceError};
use unicode_normalization::UnicodeNormalization;

/// Maximum name length in UTF-8 bytes after NFC.
pub const MAX_NAME_BYTES: usize = 255;

/// A validated resource name with its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceName {
    display: String,
    key: Vec<u8>,
}

impl ResourceName {
    /// Validate and normalize `raw`. Invalid names are `invalid_request` (`invalid_name`).
    pub fn parse(raw: &str) -> Result<Self, ResourceError> {
        let display: String = raw.nfc().collect();
        let bad = || ResourceError::Invalid(InvalidKind::InvalidName);
        if display.is_empty() || display.len() > MAX_NAME_BYTES {
            return Err(bad());
        }
        if display == "." || display == ".." {
            return Err(bad());
        }
        if display.chars().any(|c| c == '/' || c.is_control()) {
            return Err(bad());
        }
        let key = name_key_of_nfc(&display);
        Ok(Self { display, key })
    }

    /// The NFC display name.
    pub fn as_str(&self) -> &str {
        &self.display
    }

    /// The name key bytes.
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    pub fn into_parts(self) -> (String, Vec<u8>) {
        (self.display, self.key)
    }
}

fn name_key_of_nfc(nfc: &str) -> Vec<u8> {
    unicase::UniCase::unicode(nfc).to_folded_case().into_bytes()
}

/// The name key of an arbitrary string (NFC, then full case folding).
pub fn name_key(s: &str) -> Vec<u8> {
    let nfc: String = s.nfc().collect();
    name_key_of_nfc(&nfc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules() {
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\u{0}b",
            "tab\there",
            "nl\n",
            "\u{7f}",
            "x\u{85}",
        ] {
            assert!(ResourceName::parse(bad).is_err(), "{bad:?}");
        }
        assert!(ResourceName::parse(&"a".repeat(255)).is_ok());
        assert!(ResourceName::parse(&"a".repeat(256)).is_err());
        // 2-byte characters: 127 * 2 = 254 bytes ok, 128 * 2 = 256 bytes too long.
        assert!(ResourceName::parse(&"é".repeat(127)).is_ok());
        assert!(ResourceName::parse(&"é".repeat(128)).is_err());
        for ok in ["...", ".hidden", "a.b", "Ünïcødé", "名前", " spaced "] {
            assert!(ResourceName::parse(ok).is_ok(), "{ok:?}");
        }
    }

    #[test]
    fn length_is_measured_after_nfc() {
        // "e" + combining acute (3 bytes) composes to "é" (2 bytes).
        let decomposed = "e\u{301}".repeat(100); // 300 bytes before NFC, 200 after
        let n = ResourceName::parse(&decomposed).unwrap();
        assert_eq!(n.as_str(), "é".repeat(100));
    }

    #[test]
    fn key_is_nfc_then_full_case_fold() {
        let k = |s: &str| ResourceName::parse(s).unwrap().key().to_vec();
        assert_eq!(k("Report"), k("REPORT"));
        assert_eq!(k("Straße"), k("STRASSE")); // full folding: ß -> ss
        assert_eq!(k("e\u{301}"), k("É")); // NFC before folding
        assert_ne!(k("a"), k("b"));
        assert_eq!(name_key("ΣΑΣ"), name_key("σας"));
    }
}

//! Resource names and sort keys (M2 contract §8.2).
//!
//! A name is 1–255 Unicode scalar values after NFC normalization, with no control characters and
//! no leading or trailing white space. The NFC form is stored. The sort key is the NFC form under
//! full Unicode case folding, as UTF-8 bytes. Sibling names need not be unique (`N4`).

use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

/// Maximum name length in Unicode scalar values, after NFC.
pub const MAX_NAME_CHARS: usize = 255;

/// The name breaks a rule of M2 contract §8.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the name does not satisfy the naming rules")]
pub struct InvalidName;

/// A validated name with its sort key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceName {
    name: String,
    sort_key: Vec<u8>,
}

impl ResourceName {
    /// Normalize `raw` and check the rules.
    pub fn parse(raw: &str) -> Result<Self, InvalidName> {
        // One character past the limit is enough to refuse the name; the rest is never stored.
        let name: String = raw.nfc().take(MAX_NAME_CHARS + 1).collect();
        let length = name.chars().count();
        if length == 0
            || length > MAX_NAME_CHARS
            || name.chars().any(char::is_control)
            || name.trim().len() != name.len()
        {
            return Err(InvalidName);
        }
        let sort_key = unicase::UniCase::unicode(name.as_str())
            .to_folded_case()
            .into_bytes();
        Ok(Self { name, sort_key })
    }

    /// The NFC name, as stored and shown.
    pub fn as_str(&self) -> &str {
        &self.name
    }

    pub fn sort_key(&self) -> &[u8] {
        &self.sort_key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_counts_scalar_values_after_nfc() {
        assert!(ResourceName::parse("").is_err());
        for one_character in ["a", "é", "名", "🗂"] {
            assert!(ResourceName::parse(&one_character.repeat(255)).is_ok());
            assert!(ResourceName::parse(&one_character.repeat(256)).is_err());
        }
        // 510 scalar values that compose to 255.
        let decomposed = "e\u{301}".repeat(255);
        assert_eq!(
            ResourceName::parse(&decomposed).unwrap().as_str(),
            "é".repeat(255)
        );
    }

    #[test]
    fn control_characters_and_outer_white_space_are_refused() {
        for refused in [
            "a\u{0}b",
            "tab\there",
            "line\n",
            "\u{7f}",
            "x\u{85}y",
            " a",
            "a ",
            "\u{a0}a",
            "a\u{3000}",
            " ",
        ] {
            assert_eq!(
                ResourceName::parse(refused),
                Err(InvalidName),
                "{refused:?}"
            );
        }
        for accepted in ["a b", ".", "..", "a/b", ".hidden", "Ünïcødé"] {
            assert!(ResourceName::parse(accepted).is_ok(), "{accepted:?}");
        }
    }

    #[test]
    fn sort_key_is_nfc_then_full_case_folding() {
        let key = |name: &str| ResourceName::parse(name).unwrap().sort_key().to_vec();
        assert_eq!(key("Report"), key("REPORT"));
        assert_eq!(key("Straße"), key("STRASSE"));
        assert_eq!(key("e\u{301}"), key("É"));
        assert_eq!(key("ΣΑΣ"), key("σας"));
        assert_ne!(key("a"), key("b"));
    }

    /// The longest key must fit `resources.sort_key` (4096 bytes, migration 0100).
    #[test]
    fn longest_sort_key_fits_the_column() {
        let longest = (0..=u32::from(char::MAX))
            .filter_map(char::from_u32)
            .filter_map(|c| ResourceName::parse(&c.to_string()).ok())
            .map(|name| name.sort_key().len())
            .max()
            .unwrap();
        assert!(
            longest * MAX_NAME_CHARS <= 4096,
            "{longest} bytes per character"
        );
    }
}

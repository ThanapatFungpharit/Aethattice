//! Resources-domain policy values (M2 contract §15, erratum C13 additions, owner-approved).
//!
//! Each value carries its default and safe range from §15. Values outside the range are
//! rejected, never clamped. (Wiring these into the deployment `[policy]` table and the tenant
//! policy document is done where those configurations are loaded; this type is the contract.)

use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("policy {key} = {value} is outside its safe range {min}..={max}")]
pub struct PolicyRangeError {
    pub key: &'static str,
    pub value: i64,
    pub min: i64,
    pub max: i64,
}

/// Validated policy values used by the resources domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourcesPolicy {
    /// Journal shards per tenant J (default 64, range 1–4096). Pinned per tenant at journal
    /// initialisation (routing generation 1).
    pub journal_shards: u32,
    /// Paused-shard write wait (default 2 s, range 0.1–10 s).
    pub paused_shard_wait: Duration,
    /// Trash retention (default 30 d, range 1–3650 d).
    pub trash_retention_days: u32,
    /// Cross-space moves allowed (default on).
    pub allow_cross_space_moves: bool,
    /// Explicit purge allowed (default on).
    pub allow_explicit_purge: bool,
    /// `write_auth_max_age_ms` (default 2,000 ms, range 500–5,000 ms).
    pub write_auth_max_age: Duration,
}

impl Default for ResourcesPolicy {
    fn default() -> Self {
        Self {
            journal_shards: 64,
            paused_shard_wait: Duration::from_secs(2),
            trash_retention_days: 30,
            allow_cross_space_moves: true,
            allow_explicit_purge: true,
            write_auth_max_age: Duration::from_millis(2000),
        }
    }
}

fn check(key: &'static str, value: i64, min: i64, max: i64) -> Result<(), PolicyRangeError> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(PolicyRangeError {
            key,
            value,
            min,
            max,
        })
    }
}

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

impl ResourcesPolicy {
    /// Check every value against its §15 range.
    pub fn validate(&self) -> Result<(), PolicyRangeError> {
        check(
            "journal_shards",
            i64::from(self.journal_shards),
            1,
            4096,
        )?;
        check(
            "paused_shard_wait_ms",
            ms(self.paused_shard_wait),
            100,
            10_000,
        )?;
        check(
            "trash_retention_days",
            i64::from(self.trash_retention_days),
            1,
            3650,
        )?;
        check(
            "write_auth_max_age_ms",
            ms(self.write_auth_max_age),
            500,
            5000,
        )?;
        Ok(())
    }

    /// Validated constructor.
    pub fn new(p: ResourcesPolicy) -> Result<Self, PolicyRangeError> {
        p.validate()?;
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_in_range_and_bounds_enforced() {
        ResourcesPolicy::default().validate().unwrap();
        let bad = ResourcesPolicy {
            journal_shards: 0,
            ..Default::default()
        };
        assert_eq!(bad.validate().unwrap_err().key, "journal_shards");
        let bad = ResourcesPolicy {
            journal_shards: 4097,
            ..Default::default()
        };
        assert!(bad.validate().is_err());
        let bad = ResourcesPolicy {
            trash_retention_days: 0,
            ..Default::default()
        };
        assert!(bad.validate().is_err());
        let bad = ResourcesPolicy {
            paused_shard_wait: Duration::from_millis(50),
            ..Default::default()
        };
        assert!(bad.validate().is_err());
        let bad = ResourcesPolicy {
            write_auth_max_age: Duration::from_millis(6000),
            ..Default::default()
        };
        assert!(bad.validate().is_err());
        assert!(
            ResourcesPolicy::new(ResourcesPolicy {
                journal_shards: 4096,
                ..Default::default()
            })
            .is_ok()
        );
    }
}

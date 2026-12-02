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
    /// Listing bucketing threshold in entries (default 100,000, range 1,000–10,000,000).
    pub listing_bucket_threshold: u64,
    /// Listing buckets B above the threshold (default 64, range 2–1024).
    pub listing_buckets: u32,
    /// Listing cursor lifetime `listing_cursor_ttl_s` (default 1 h, range 5 min–24 h).
    pub listing_cursor_ttl: Duration,
    /// Shard mutation-rate budget, the split trigger (default 2,000 mutations/s per shard,
    /// range 100–100,000).
    pub shard_mutation_budget: u32,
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
            listing_bucket_threshold: 100_000,
            listing_buckets: 64,
            listing_cursor_ttl: Duration::from_secs(3600),
            shard_mutation_budget: 2000,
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
        check("journal_shards", i64::from(self.journal_shards), 1, 4096)?;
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
        check(
            "listing_bucket_threshold",
            i64::try_from(self.listing_bucket_threshold).unwrap_or(i64::MAX),
            1000,
            10_000_000,
        )?;
        check("listing_buckets", i64::from(self.listing_buckets), 2, 1024)?;
        check(
            "listing_cursor_ttl_s",
            i64::try_from(self.listing_cursor_ttl.as_secs()).unwrap_or(i64::MAX),
            300,
            86_400,
        )?;
        check(
            "shard_mutation_budget",
            i64::from(self.shard_mutation_budget),
            100,
            100_000,
        )?;
        Ok(())
    }

    /// Values from the deployment `[policy]` table (validated there against the same C13
    /// ranges, M2 contract §15).
    pub fn from_policy(p: &cs_common::config::Policy) -> Self {
        use cs_common::config::PolicyKey as K;
        let u32_ = |k: K, d: u32| u32::try_from(p.get(k)).unwrap_or(d);
        let ms = |k: K, d: u64| Duration::from_millis(u64::try_from(p.get(k)).unwrap_or(d));
        Self {
            journal_shards: u32_(K::JournalShards, 64),
            paused_shard_wait: ms(K::PausedShardWriteWaitMs, 2000),
            trash_retention_days: u32_(K::TrashRetentionDays, 30),
            allow_cross_space_moves: p.get(K::AllowCrossSpaceMoves) == 1,
            allow_explicit_purge: p.get(K::AllowExplicitPurge) == 1,
            write_auth_max_age: ms(K::WriteAuthMaxAgeMs, 2000),
            listing_bucket_threshold: u64::try_from(p.get(K::ListingBucketThreshold))
                .unwrap_or(100_000),
            listing_buckets: u32_(K::ListingBuckets, 64),
            listing_cursor_ttl: Duration::from_secs(
                u64::try_from(p.get(K::ListingCursorTtlSecs)).unwrap_or(3600),
            ),
            shard_mutation_budget: u32_(K::ShardMutationBudgetPerSec, 2000),
        }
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
    fn policy_table_defaults_match() {
        assert_eq!(
            ResourcesPolicy::from_policy(&cs_common::config::Policy::default()),
            ResourcesPolicy::default()
        );
    }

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
        for bad in [
            ResourcesPolicy {
                listing_bucket_threshold: 999,
                ..Default::default()
            },
            ResourcesPolicy {
                listing_buckets: 1,
                ..Default::default()
            },
            ResourcesPolicy {
                listing_buckets: 1025,
                ..Default::default()
            },
            ResourcesPolicy {
                listing_cursor_ttl: Duration::from_secs(299),
                ..Default::default()
            },
            ResourcesPolicy {
                shard_mutation_budget: 99,
                ..Default::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        assert!(
            ResourcesPolicy::new(ResourcesPolicy {
                journal_shards: 4096,
                ..Default::default()
            })
            .is_ok()
        );
    }
}

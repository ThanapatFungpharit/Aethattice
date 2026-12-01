//! Authz policies used by this crate, with their defaults and erratum C13 safe ranges
//! (M2 contract §15, owner-approved 2026-11-27).
//!
//! These are validated here; wiring them into the deployment `[policy]` section
//! (`cs_common::config`) happens where the ADS is constructed (API node integration).

use cs_common::error::{Error, ErrorCode};

/// Policy values for the ADS, consistency contexts and decision tickets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthzPolicy {
    /// `ads_wait_ms`: wait budget for an unsatisfied requirement. Default 1,000; 0–10,000.
    pub ads_wait_ms: u64,
    /// `ads_max_rows_per_check`: per-check row budget. Default 2,048; 256–65,536.
    pub ads_max_rows_per_check: u32,
    /// `consistency_context_ttl_s`. Default 600; 60–3,600.
    pub consistency_context_ttl_s: u64,
    /// `decision_ticket_ttl_s`. Default 60; 5–300.
    pub decision_ticket_ttl_s: u64,
    /// Decision cache TTL (bounds `Decision.expires_at`). Default 60; 1–300.
    pub decision_cache_ttl_s: u64,
}

impl Default for AuthzPolicy {
    fn default() -> Self {
        Self {
            ads_wait_ms: 1_000,
            ads_max_rows_per_check: 2_048,
            consistency_context_ttl_s: 600,
            decision_ticket_ttl_s: 60,
            decision_cache_ttl_s: 60,
        }
    }
}

/// Fixed limits (§15 "fixed").
pub mod limits {
    /// Consistency context maximum encoded size (binary envelope), bytes.
    pub const CONTEXT_MAX_BYTES: usize = 2_048;
    /// `affected` hint entries in a context.
    pub const CONTEXT_MAX_AFFECTED: usize = 32;
    /// Tokens per `CS-Consistency` header.
    pub const MAX_HEADER_TOKENS: usize = 4;
    /// `batch_check` items.
    pub const BATCH_CHECK_MAX_ITEMS: usize = 1_000;
    /// `lookup` results per page.
    pub const LOOKUP_MAX_RESULTS: usize = 200;
    /// `lookup` scanned rows per page.
    pub const LOOKUP_MAX_SCANNED: usize = 4_096;
    /// Resource hierarchy depth (§4.3).
    pub const MAX_DEPTH: usize = 256;
}

fn in_range(name: &str, v: u64, lo: u64, hi: u64) -> Result<(), Error> {
    if (lo..=hi).contains(&v) {
        Ok(())
    } else {
        Err(Error::new(ErrorCode::InvalidRequest).with_detail(format!(
            "policy {name} = {v} is outside its safe range {lo}..={hi}"
        )))
    }
}

impl AuthzPolicy {
    /// Values from the deployment `[policy]` table (validated there against the same C13
    /// ranges).
    pub fn from_policy(p: &cs_common::config::Policy) -> Self {
        use cs_common::config::PolicyKey as K;
        let u = |k: K, d: u64| u64::try_from(p.get(k)).unwrap_or(d);
        Self {
            ads_wait_ms: u(K::AdsWaitMs, 1_000),
            ads_max_rows_per_check: u32::try_from(p.get(K::AdsMaxRowsPerCheck)).unwrap_or(2_048),
            consistency_context_ttl_s: u(K::ConsistencyContextTtlSecs, 600),
            decision_ticket_ttl_s: u(K::DecisionTicketTtlSecs, 60),
            decision_cache_ttl_s: u(K::DecisionCacheTtlSecs, 60),
        }
    }

    /// Validate every value against its C13 range.
    pub fn validate(&self) -> Result<(), Error> {
        in_range("ads_wait_ms", self.ads_wait_ms, 0, 10_000)?;
        in_range(
            "ads_max_rows_per_check",
            u64::from(self.ads_max_rows_per_check),
            256,
            65_536,
        )?;
        in_range(
            "consistency_context_ttl_s",
            self.consistency_context_ttl_s,
            60,
            3_600,
        )?;
        in_range("decision_ticket_ttl_s", self.decision_ticket_ttl_s, 5, 300)?;
        in_range("decision_cache_ttl_s", self.decision_cache_ttl_s, 1, 300)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_ranges() {
        AuthzPolicy::default().validate().unwrap();
        let bad = [
            AuthzPolicy {
                ads_wait_ms: 10_001,
                ..Default::default()
            },
            AuthzPolicy {
                ads_max_rows_per_check: 255,
                ..Default::default()
            },
            AuthzPolicy {
                consistency_context_ttl_s: 59,
                ..Default::default()
            },
            AuthzPolicy {
                decision_ticket_ttl_s: 301,
                ..Default::default()
            },
            AuthzPolicy {
                decision_cache_ttl_s: 0,
                ..Default::default()
            },
        ];
        for b in bad {
            assert!(b.validate().is_err(), "{b:?}");
        }
        AuthzPolicy {
            ads_wait_ms: 0,
            ads_max_rows_per_check: 65_536,
            ..Default::default()
        }
        .validate()
        .unwrap();
    }
}

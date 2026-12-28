//! Declarative node configuration (contract §6, spec J.4).
//!
//! One TOML file, parsed and validated in full before anything is applied. Unknown keys
//! are errors at every level. Validation collects every problem it finds and reports them
//! together. Error messages never echo file contents (connection URLs may hold passwords).

use crate::id::NodeId;
use crate::secret::Secret;
use crate::vector::DomainId;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read configuration file {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("configuration syntax error: {0}")]
    Parse(String),
    #[error("invalid configuration:\n  - {}", .0.join("\n  - "))]
    Invalid(Vec<String>),
}

/// Server roles (spec §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Role {
    Edge,
    Api,
    Realtime,
    Worker,
    Search,
    Storage,
    Control,
}

impl Role {
    pub const ALL: [Role; 7] = [
        Role::Edge,
        Role::Api,
        Role::Realtime,
        Role::Worker,
        Role::Search,
        Role::Storage,
        Role::Control,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Edge => "edge",
            Role::Api => "api",
            Role::Realtime => "realtime",
            Role::Worker => "worker",
            Role::Search => "search",
            Role::Storage => "storage",
            Role::Control => "control",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Role {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        Role::ALL.into_iter().find(|r| r.as_str() == s).ok_or(())
    }
}

/// One policy value's contract: default and safe range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicySpec {
    pub key: &'static str,
    pub default: i64,
    pub min: i64,
    pub max: i64,
    pub unit: &'static str,
    /// Where the default comes from. Ranges marked "(design)" are not given by the spec.
    pub source: &'static str,
}

/// Every policy value known (M0, M1, and M2 from the M2 contract §11).
pub const POLICY_TABLE: &[PolicySpec] = &[
    PolicySpec {
        key: "idempotency_retention_hours",
        default: 24,
        min: 24,
        max: 720,
        unit: "hours",
        source: "spec D.3 default 24 h; range (design): never below the 24 h client contract",
    },
    PolicySpec {
        key: "db_retry_max_attempts",
        default: 10,
        min: 1,
        max: 50,
        unit: "attempts",
        source: "contract §5 default 10; range (design)",
    },
    PolicySpec {
        key: "db_retry_max_elapsed_ms",
        default: 5_000,
        min: 100,
        max: 60_000,
        unit: "milliseconds",
        source: "contract §5 default 5 s; range (design)",
    },
    PolicySpec {
        key: "revocation_staleness_ms",
        default: 2_000,
        min: 1_000,
        max: 30_000,
        unit: "milliseconds",
        source: "spec §6.6 S default 2 s, max 30 s; min 1 s (design, QA OQ-6: S below the 500 ms heartbeat would make every consumer stale). Enforced from M2",
    },
    PolicySpec {
        key: "db_migration_retry_max_attempts",
        default: 30,
        min: 1,
        max: 500,
        unit: "attempts",
        source: "contract §5 rev 4 default 30; range (design)",
    },
    PolicySpec {
        key: "db_migration_retry_max_elapsed_ms",
        default: 120_000,
        min: 1_000,
        max: 3_600_000,
        unit: "milliseconds",
        source: "contract §5 rev 4 default 120 s; range (design)",
    },
    PolicySpec {
        key: "saga_reconcile_interval_ms",
        default: 1_000,
        min: 100,
        max: 60_000,
        unit: "milliseconds",
        source: "(design) §18.4 reconcilers run continuously",
    },
    PolicySpec {
        key: "group_max_depth",
        default: 32,
        min: 4,
        max: 64,
        unit: "levels",
        source: "erratum C13 / M1 contract §1 rev 4 (design; owner 2026-11-24)",
    },
    PolicySpec {
        key: "group_max_closure",
        default: 10_000,
        min: 1_000,
        max: 100_000,
        unit: "principals",
        source: "erratum C13 / M1 contract §1 rev 4 (design; owner 2026-11-24)",
    },
    PolicySpec {
        key: "setup_link_lifetime_secs",
        default: 86_400,
        min: 900,
        max: 604_800,
        unit: "seconds",
        source: "erratum C13 / M1 contract rev 4 (design; owner 2026-11-24): 24 h, 15 min–7 d",
    },
    PolicySpec {
        key: "access_token_lifetime_secs",
        default: 600,
        min: 60,
        max: 3_600,
        unit: "seconds",
        source: "spec §5.5 / erratum C13 / M1 contract §8: 600 s, 60–3600 s",
    },
    PolicySpec {
        key: "session_idle_lifetime_secs",
        default: 1_209_600,
        min: 3_600,
        max: 7_776_000,
        unit: "seconds",
        source: "spec §5.5 / erratum C13 / M1 contract §8: 14 d, 1 h–90 d",
    },
    PolicySpec {
        key: "session_absolute_lifetime_secs",
        default: 7_776_000,
        min: 86_400,
        max: 31_536_000,
        unit: "seconds",
        source: "spec §5.5 / erratum C13 / M1 contract §8: 90 d, 1–365 d",
    },
    PolicySpec {
        key: "step_up_window_secs",
        default: 300,
        min: 60,
        max: 3_600,
        unit: "seconds",
        source: "spec §5.5 / erratum C13 / M1 contract §2.3, §8: 5 min, 1–60 min",
    },
    PolicySpec {
        key: "recovery_waiting_period_secs",
        default: 86_400,
        min: 3_600,
        max: 1_209_600,
        unit: "seconds",
        source: "spec §5.6 / erratum C13 / M1 contract §8: 24 h, 1 h–14 d",
    },
    PolicySpec {
        key: "mfa_required",
        default: 0,
        min: 0,
        max: 1,
        unit: "flag",
        source: "M1 contract rev 11 (provisional range, owner to record in C13); tenant-overridable",
    },
    PolicySpec {
        key: "dpop_first_party_required",
        default: 0,
        min: 0,
        max: 1,
        unit: "flag",
        source: "M1 contract rev 11 (`dpop_first_party` optional|required; provisional range, C13 pending)",
    },
    PolicySpec {
        key: "rate_limit_source_per_min",
        default: 30,
        min: 5,
        max: 1_000,
        unit: "requests/60 s",
        source: "M1 contract §5, rev 11 (provisional range, owner to record in C13)",
    },
    PolicySpec {
        key: "rate_limit_account_per_min",
        default: 10,
        min: 3,
        max: 100,
        unit: "requests/60 s",
        source: "M1 contract §5, rev 11 (provisional range, owner to record in C13)",
    },
    PolicySpec {
        key: "rate_limit_tenant_per_min",
        default: 600,
        min: 60,
        max: 100_000,
        unit: "requests/60 s",
        source: "M1 contract §5, rev 11 (provisional range, owner to record in C13)",
    }, // M2 policies (M2 contract §11; erratum C13 rows added at the M2 freeze, provisional N8).
    PolicySpec {
        key: "heartbeat_interval_ms",
        default: 250,
        min: 100,
        max: 500,
        unit: "milliseconds",
        source: "M2 contract §2.3, §11 h; erratum C13 provisional (N8): 250 ms, 100–500 ms, and h + p <= 500 ms",
    },
    PolicySpec {
        key: "consumer_poll_interval_ms",
        default: 100,
        min: 50,
        max: 500,
        unit: "milliseconds",
        source: "M2 contract §2.3, §11 q; erratum C13 provisional (N8): 100 ms, 50–500 ms",
    },
    PolicySpec {
        key: "heartbeat_publish_budget_ms",
        default: 200,
        min: 50,
        max: 500,
        unit: "milliseconds",
        source: "M2 contract §2.3, §11 p; erratum C13 provisional (N8): 200 ms, 50–500 ms, with the §2.3 inequalities",
    },
    PolicySpec {
        key: "takeover_jitter_margin_ms",
        default: 100,
        min: 50,
        max: 500,
        unit: "milliseconds",
        source: "M2 contract §2.3, §11 m; erratum C13 provisional (N8): 100 ms, 50–500 ms",
    },
    PolicySpec {
        key: "takeover_start_budget_ms",
        default: 100,
        min: 50,
        max: 500,
        unit: "milliseconds",
        source: "M2 contract §2.3, §11 c; erratum C13 provisional (N8): 100 ms, 50–500 ms, with the §2.3 inequalities",
    },
    PolicySpec {
        key: "write_deadline_ms",
        default: 1000,
        min: 100,
        max: 29_999,
        unit: "milliseconds",
        source: "M2 contract §4.5, §11 D_w; erratum C13 provisional (N8): default min(1 s, S/2) when unset, 100 ms to below S (check-config refuses D_w >= S)",
    },
    PolicySpec {
        key: "folder_size_sub_rows",
        default: 16,
        min: 4,
        max: 64,
        unit: "sub-rows",
        source: "M2 contract §6, §11 K; erratum C13 provisional (N8): 16, 4–64",
    },
    PolicySpec {
        key: "folder_bucketing_size_threshold",
        default: 100_000,
        min: 10_000,
        max: 1_000_000,
        unit: "entries",
        source: "spec §19.3 default; M2 contract §11, erratum C13 provisional (N8): 10,000–1,000,000",
    },
    PolicySpec {
        key: "write_rate_bucketing_threshold_per_sec",
        default: 1000,
        min: 100,
        max: 10_000,
        unit: "inserts/s",
        source: "M2 contract §6, §11; erratum C13 provisional (N8): 1,000 inserts/s, 100–10,000",
    },
    PolicySpec {
        key: "write_rate_bucketing_window_secs",
        default: 10,
        min: 5,
        max: 60,
        unit: "seconds",
        source: "M2 contract §6, §11; erratum C13 provisional (N8): 10 s, 5–60 s",
    },
    PolicySpec {
        key: "bucket_count_cap",
        default: 64,
        min: 2,
        max: 64,
        unit: "buckets",
        source: "M2 contract §1.3, §11 B_new cap (B_new = next power of two >= 4 x tablet count, capped here); erratum C13 provisional (N8): 64, 2–64",
    },
    PolicySpec {
        key: "listing_page_size",
        default: 100,
        min: 1,
        max: 1000,
        unit: "entries",
        source: "M2 contract §6, §11; erratum C13 provisional (N8): 100, 1–1000",
    },
    PolicySpec {
        key: "listing_scan_budget",
        default: 1000,
        min: 100,
        max: 10_000,
        unit: "entries per page",
        source: "M2 contract §6, §11; erratum C13 provisional (N8): 1,000, 100–10,000",
    },
    PolicySpec {
        key: "listing_cursor_lifetime_secs",
        default: 3600,
        min: 300,
        max: 86_400,
        unit: "seconds",
        source: "M2 contract §6, §11; erratum C13 provisional (N8): 1 h, 5 min–24 h",
    },
    PolicySpec {
        key: "listing_cursor_key_rotation_days",
        default: 30,
        min: 1,
        max: 365,
        unit: "days",
        source: "M2 contract §6, §11; erratum C13 provisional (N8): 30 d, 1–365 d",
    },
    PolicySpec {
        key: "rate_limit_writes_per_caller_per_min",
        default: 600,
        min: 60,
        max: 6000,
        unit: "requests/60 s",
        source: "M2 contract §11; erratum C13 provisional (N8): 600, 60–6,000",
    },
    PolicySpec {
        key: "rate_limit_writes_per_tenant_per_min",
        default: 6000,
        min: 600,
        max: 60_000,
        unit: "requests/60 s",
        source: "M2 contract §11; erratum C13 provisional (N8): 6,000, 600–60,000",
    },
    PolicySpec {
        key: "rate_limit_listings_per_caller_per_min",
        default: 1200,
        min: 120,
        max: 12_000,
        unit: "requests/60 s",
        source: "M2 contract §11; erratum C13 provisional (N8): 1,200, 120–12,000",
    },
    PolicySpec {
        key: "rate_limit_listings_per_tenant_per_min",
        default: 12_000,
        min: 1200,
        max: 120_000,
        unit: "requests/60 s",
        source: "M2 contract §11; erratum C13 provisional (N8): 12,000, 1,200–120,000",
    },
    PolicySpec {
        key: "rate_limit_link_open_per_source_per_min",
        default: 30,
        min: 5,
        max: 1000,
        unit: "requests/60 s",
        source: "M2 contract §5.2, §11; erratum C13 provisional (N8): 30, 5–1,000",
    },
    PolicySpec {
        key: "consistency_context_lifetime_secs",
        default: 600,
        min: 60,
        max: 3600,
        unit: "seconds",
        source: "M2 contract §3, §11 (contexts and snapshot handles); erratum C13 provisional (N8): 10 min, 1–60 min",
    },
    PolicySpec {
        key: "consistency_context_inline_limit_bytes",
        default: 2048,
        min: 512,
        max: 4096,
        unit: "bytes",
        source: "M2 contract §3.1, §11; erratum C13 provisional (N8): 2 KiB, 512 B–4 KiB",
    },
    PolicySpec {
        key: "projection_wait_budget_ms",
        default: 1000,
        min: 100,
        max: 30_000,
        unit: "milliseconds",
        source: "M2 contract §3, §11; erratum C13 provisional (N8): 1 s, 100 ms–S (check-config refuses a budget above S)",
    },
    PolicySpec {
        key: "link_access_token_lifetime_secs",
        default: 900,
        min: 60,
        max: 3600,
        unit: "seconds",
        source: "M2 contract §5.2, §11; erratum C13 provisional (N8): 15 min, 1–60 min",
    },
    PolicySpec {
        key: "link_password_attempts_per_15_min",
        default: 10,
        min: 3,
        max: 100,
        unit: "attempts/15 min",
        source: "M2 contract §5.2, §11 (per link and per source); erratum C13 provisional (N8): 10, 3–100",
    },
    PolicySpec {
        key: "share_expiry_reconciler_period_ms",
        default: 1000,
        min: 1000,
        max: 30_000,
        unit: "milliseconds",
        source: "M2 contract §5, §11; erratum C13 provisional (N8): 1 s, 1 s–S (check-config refuses a period above S)",
    },
    PolicySpec {
        key: "projection_reconciler_full_pass_hours",
        default: 24,
        min: 1,
        max: 168,
        unit: "hours",
        source: "M2 contract §2.7, §11; erratum C13 provisional (N8): 24 h, 1–168 h",
    },
    PolicySpec {
        key: "revocation_record_retention_hours",
        default: 24,
        min: 24,
        max: 720,
        unit: "hours",
        source: "M2 contract §11; erratum C13 provisional (N8): 24 h and at least the recovery window, 24 h–30 d (the recovery-window floor is checked once that policy exists, M8)",
    },
    PolicySpec {
        key: "trash_retention_days",
        default: 30,
        min: 1,
        max: 365,
        unit: "days",
        source: "spec §4.4 default; M2 contract §11, erratum C13 provisional (N8): 30 d, 1–365 d",
    },
    PolicySpec {
        key: "tenant_sampling_interval_ms",
        default: 500,
        min: 50,
        max: 1_000,
        unit: "milliseconds",
        source: "M2 contract §2.5, §11 H: default the smaller of 500 ms and S - q - L_p when unset (owner 2026-12-28, M2 contract rev 36); range 50 ms–1 s per owner decision D1 (2026-12-17, TL ruling), erratum C13 row (M2 contract rev 10); check-config also enforces H + L_p <= S - q",
    },
    PolicySpec {
        key: "projection_lag_bound_ms",
        default: 1_000,
        min: 200,
        max: 29_000,
        unit: "milliseconds",
        source: "M2 contract §2.5, §11 L_p: default S/2 when unset; range 200 ms–29 s per owner decision D1 (2026-12-17, TL ruling), erratum C13 row (M2 contract rev 10); check-config also enforces H + L_p <= S - q",
    },
    PolicySpec {
        key: "takeover_delay_ms",
        default: 650,
        min: 250,
        max: 29_000,
        unit: "milliseconds",
        source: "M2 contract §2.3, §11 T_t: default h + p + q + m when unset; range 250 ms–29 s per owner decision D1 (2026-12-17, TL ruling), erratum C13 row (M2 contract rev 10); check-config also enforces T_t >= h + p + q + m and 3q + T_t + c + p < S",
    },
];

/// Typed handle on a policy key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyKey {
    IdempotencyRetentionHours,
    DbRetryMaxAttempts,
    DbRetryMaxElapsedMs,
    SagaReconcileIntervalMs,
    RevocationStalenessMs,
    DbMigrationRetryMaxAttempts,
    DbMigrationRetryMaxElapsedMs,
    GroupMaxDepth,
    GroupMaxClosure,
    SetupLinkLifetimeSecs,
    AccessTokenLifetimeSecs,
    SessionIdleLifetimeSecs,
    SessionAbsoluteLifetimeSecs,
    StepUpWindowSecs,
    RecoveryWaitingPeriodSecs,
    MfaRequired,
    DpopFirstPartyRequired,
    RateLimitSourcePerMin,
    RateLimitAccountPerMin,
    RateLimitTenantPerMin,
    HeartbeatIntervalMs,
    ConsumerPollIntervalMs,
    HeartbeatPublishBudgetMs,
    TakeoverJitterMarginMs,
    TakeoverStartBudgetMs,
    WriteDeadlineMs,
    FolderSizeSubRows,
    FolderBucketingSizeThreshold,
    WriteRateBucketingThresholdPerSec,
    WriteRateBucketingWindowSecs,
    BucketCountCap,
    ListingPageSize,
    ListingScanBudget,
    ListingCursorLifetimeSecs,
    ListingCursorKeyRotationDays,
    RateLimitWritesPerCallerPerMin,
    RateLimitWritesPerTenantPerMin,
    RateLimitListingsPerCallerPerMin,
    RateLimitListingsPerTenantPerMin,
    RateLimitLinkOpenPerSourcePerMin,
    ConsistencyContextLifetimeSecs,
    ConsistencyContextInlineLimitBytes,
    ProjectionWaitBudgetMs,
    LinkAccessTokenLifetimeSecs,
    LinkPasswordAttemptsPer15Min,
    ShareExpiryReconcilerPeriodMs,
    ProjectionReconcilerFullPassHours,
    RevocationRecordRetentionHours,
    TrashRetentionDays,
    TenantSamplingIntervalMs,
    ProjectionLagBoundMs,
    TakeoverDelayMs,
}

impl PolicyKey {
    pub const fn as_str(self) -> &'static str {
        match self {
            PolicyKey::IdempotencyRetentionHours => "idempotency_retention_hours",
            PolicyKey::DbRetryMaxAttempts => "db_retry_max_attempts",
            PolicyKey::DbRetryMaxElapsedMs => "db_retry_max_elapsed_ms",
            PolicyKey::SagaReconcileIntervalMs => "saga_reconcile_interval_ms",
            PolicyKey::RevocationStalenessMs => "revocation_staleness_ms",
            PolicyKey::DbMigrationRetryMaxAttempts => "db_migration_retry_max_attempts",
            PolicyKey::DbMigrationRetryMaxElapsedMs => "db_migration_retry_max_elapsed_ms",
            PolicyKey::GroupMaxDepth => "group_max_depth",
            PolicyKey::GroupMaxClosure => "group_max_closure",
            PolicyKey::SetupLinkLifetimeSecs => "setup_link_lifetime_secs",
            PolicyKey::AccessTokenLifetimeSecs => "access_token_lifetime_secs",
            PolicyKey::SessionIdleLifetimeSecs => "session_idle_lifetime_secs",
            PolicyKey::SessionAbsoluteLifetimeSecs => "session_absolute_lifetime_secs",
            PolicyKey::StepUpWindowSecs => "step_up_window_secs",
            PolicyKey::RecoveryWaitingPeriodSecs => "recovery_waiting_period_secs",
            PolicyKey::MfaRequired => "mfa_required",
            PolicyKey::DpopFirstPartyRequired => "dpop_first_party_required",
            PolicyKey::RateLimitSourcePerMin => "rate_limit_source_per_min",
            PolicyKey::RateLimitAccountPerMin => "rate_limit_account_per_min",
            PolicyKey::RateLimitTenantPerMin => "rate_limit_tenant_per_min",
            PolicyKey::HeartbeatIntervalMs => "heartbeat_interval_ms",
            PolicyKey::ConsumerPollIntervalMs => "consumer_poll_interval_ms",
            PolicyKey::HeartbeatPublishBudgetMs => "heartbeat_publish_budget_ms",
            PolicyKey::TakeoverJitterMarginMs => "takeover_jitter_margin_ms",
            PolicyKey::TakeoverStartBudgetMs => "takeover_start_budget_ms",
            PolicyKey::WriteDeadlineMs => "write_deadline_ms",
            PolicyKey::FolderSizeSubRows => "folder_size_sub_rows",
            PolicyKey::FolderBucketingSizeThreshold => "folder_bucketing_size_threshold",
            PolicyKey::WriteRateBucketingThresholdPerSec => {
                "write_rate_bucketing_threshold_per_sec"
            }
            PolicyKey::WriteRateBucketingWindowSecs => "write_rate_bucketing_window_secs",
            PolicyKey::BucketCountCap => "bucket_count_cap",
            PolicyKey::ListingPageSize => "listing_page_size",
            PolicyKey::ListingScanBudget => "listing_scan_budget",
            PolicyKey::ListingCursorLifetimeSecs => "listing_cursor_lifetime_secs",
            PolicyKey::ListingCursorKeyRotationDays => "listing_cursor_key_rotation_days",
            PolicyKey::RateLimitWritesPerCallerPerMin => "rate_limit_writes_per_caller_per_min",
            PolicyKey::RateLimitWritesPerTenantPerMin => "rate_limit_writes_per_tenant_per_min",
            PolicyKey::RateLimitListingsPerCallerPerMin => "rate_limit_listings_per_caller_per_min",
            PolicyKey::RateLimitListingsPerTenantPerMin => "rate_limit_listings_per_tenant_per_min",
            PolicyKey::RateLimitLinkOpenPerSourcePerMin => {
                "rate_limit_link_open_per_source_per_min"
            }
            PolicyKey::ConsistencyContextLifetimeSecs => "consistency_context_lifetime_secs",
            PolicyKey::ConsistencyContextInlineLimitBytes => {
                "consistency_context_inline_limit_bytes"
            }
            PolicyKey::ProjectionWaitBudgetMs => "projection_wait_budget_ms",
            PolicyKey::LinkAccessTokenLifetimeSecs => "link_access_token_lifetime_secs",
            PolicyKey::LinkPasswordAttemptsPer15Min => "link_password_attempts_per_15_min",
            PolicyKey::ShareExpiryReconcilerPeriodMs => "share_expiry_reconciler_period_ms",
            PolicyKey::ProjectionReconcilerFullPassHours => "projection_reconciler_full_pass_hours",
            PolicyKey::RevocationRecordRetentionHours => "revocation_record_retention_hours",
            PolicyKey::TrashRetentionDays => "trash_retention_days",
            PolicyKey::TenantSamplingIntervalMs => "tenant_sampling_interval_ms",
            PolicyKey::ProjectionLagBoundMs => "projection_lag_bound_ms",
            PolicyKey::TakeoverDelayMs => "takeover_delay_ms",
        }
    }
}

/// Fixed format constants of M2 contract §11. They are not policies: changing one changes stored
/// layout, so configuration does not take them `[R46]`. Outbox activity shards A = 64 live with
/// the outbox (`cs_db::outbox::ACTIVITY_SHARDS`).
///
/// Feed partitions P (`OQ-M2-6`); changing it is an epoch-fenced operation.
pub const FEED_PARTITIONS: u32 = 64;
/// Journal shards J per tenant (§19.1, `OQ-M2-16`).
pub const JOURNAL_SHARDS: u32 = 64;
/// Tablets the M2 migration presplits `folder_entries` and each of its sort-order indexes into
/// (TL pick 2026-12-16, `N1`, §1.3); revisited at M8 (row 18.3-4).
pub const FOLDER_ENTRIES_PRESPLIT_TABLETS: u32 = 12;

/// Bucket count `B_new` for a folder that starts bucketing (M2 contract §1.3, §11): the next power
/// of two at or above 4 × the tablet count, capped by the `bucket_count_cap` policy. The cap is
/// itself a power of two (`check-config` refuses any other value, TL ruling 2026-12-17), so the
/// result is always a power of two.
pub fn new_bucket_count(tablet_count: u32, bucket_count_cap: i64) -> i64 {
    let four_per_tablet = i64::from(tablet_count.max(1)).saturating_mul(4);
    let mut power_of_two: i64 = 1;
    while power_of_two < four_per_tablet && power_of_two < bucket_count_cap {
        power_of_two = power_of_two.saturating_mul(2);
    }
    power_of_two.min(bucket_count_cap)
}

/// Checks on one policy value beyond its range: `bucket_count_cap` must be a power of two, so that
/// `B_new` stays the next power of two (M2 contract §1.3, §6; TL ruling 2026-12-17).
fn single_value_violation(key: &str, value: i64) -> Option<String> {
    let is_power_of_two = value > 0 && (value & (value - 1)) == 0;
    if key == PolicyKey::BucketCountCap.as_str() && !is_power_of_two {
        return Some(format!(
            "policy.{key}: {value} is not a power of two (2, 4, 8, 16, 32 or 64; M2 contract §1.3, §6)"
        ));
    }
    None
}

/// Validated policy values (every key present, every value in range).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    values: BTreeMap<&'static str, i64>,
    /// Keys set in the configuration (or with [`Policy::with_value`]); the others hold their
    /// default. Needed for defaults derived from other policies (D_w).
    explicitly_set_keys: BTreeSet<&'static str>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            values: POLICY_TABLE.iter().map(|p| (p.key, p.default)).collect(),
            explicitly_set_keys: BTreeSet::new(),
        }
    }
}

impl Policy {
    pub fn get(&self, key: PolicyKey) -> i64 {
        if !self.explicitly_set_keys.contains(key.as_str()) {
            match key {
                // D_w defaults to the smaller of 1 s and S/2 (M2 contract §4.5, §11 [R41]).
                PolicyKey::WriteDeadlineMs => {
                    let half_of_revocation_staleness =
                        self.get(PolicyKey::RevocationStalenessMs) / 2;
                    return half_of_revocation_staleness.min(1_000);
                }
                // L_p defaults to S/2 (M2 contract §2.5).
                PolicyKey::ProjectionLagBoundMs => {
                    return self.get(PolicyKey::RevocationStalenessMs) / 2;
                }
                // H defaults to 500 ms, or to what H + L_p <= S - q leaves (M2 contract §2.5), but
                // never below its range: `check-config` then names the inequality.
                PolicyKey::TenantSamplingIntervalMs => {
                    let room = self.get(PolicyKey::RevocationStalenessMs)
                        - self.get(PolicyKey::ConsumerPollIntervalMs)
                        - self.get(PolicyKey::ProjectionLagBoundMs);
                    return room.clamp(50, 500);
                }
                // T_t defaults to h + p + q + m (M2 contract §2.3).
                PolicyKey::TakeoverDelayMs => {
                    return self.get(PolicyKey::HeartbeatIntervalMs)
                        + self.get(PolicyKey::HeartbeatPublishBudgetMs)
                        + self.get(PolicyKey::ConsumerPollIntervalMs)
                        + self.get(PolicyKey::TakeoverJitterMarginMs);
                }
                _ => {}
            }
        }
        self.values
            .get(key.as_str())
            .copied()
            .or_else(|| {
                POLICY_TABLE
                    .iter()
                    .find(|p| p.key == key.as_str())
                    .map(|p| p.default)
            })
            .unwrap_or(0)
    }

    /// Set one value, enforcing the same safe range as `check-config`.
    pub fn with_value(mut self, key: PolicyKey, value: i64) -> Result<Self, ConfigError> {
        let spec = POLICY_TABLE
            .iter()
            .find(|s| s.key == key.as_str())
            .ok_or_else(|| {
                ConfigError::Invalid(vec![format!("policy.{}: unknown", key.as_str())])
            })?;
        if value < spec.min || value > spec.max {
            return Err(ConfigError::Invalid(vec![format!(
                "policy.{}: {value} is outside the safe range {}..={} {}",
                spec.key, spec.min, spec.max, spec.unit
            )]));
        }
        if let Some(message) = single_value_violation(spec.key, value) {
            return Err(ConfigError::Invalid(vec![message]));
        }
        self.values.insert(spec.key, value);
        self.explicitly_set_keys.insert(spec.key);
        Ok(self)
    }

    /// Sequencer takeover delay T_t (M2 contract §2.3): `takeover_delay_ms`, h + p + q + m when
    /// unset. `check-config` refuses T_t < h + p + q + m.
    pub fn takeover_delay_ms(&self) -> i64 {
        self.get(PolicyKey::TakeoverDelayMs)
    }

    /// Projection lag bound L_p (M2 contract §2.5): `projection_lag_bound_ms`, S/2 when unset.
    pub fn projection_lag_bound_ms(&self) -> i64 {
        self.get(PolicyKey::ProjectionLagBoundMs)
    }

    /// Tenant sampling interval H (M2 contract §2.5): `tenant_sampling_interval_ms`; when
    /// unset the smaller of 500 ms and S - q - L_p.
    pub fn tenant_sampling_interval_ms(&self) -> i64 {
        self.get(PolicyKey::TenantSamplingIntervalMs)
    }

    /// Cross-policy constraints `check-config` enforces (M2 contract §2.3, §2.5, §4.5, §11).
    /// Each message names the failing inequality with the values that break it. Empty when the
    /// policy is consistent.
    pub fn timing_constraint_violations(&self) -> Vec<String> {
        let revocation_staleness = self.get(PolicyKey::RevocationStalenessMs);
        let heartbeat_interval = self.get(PolicyKey::HeartbeatIntervalMs);
        let heartbeat_publish_budget = self.get(PolicyKey::HeartbeatPublishBudgetMs);
        let consumer_poll_interval = self.get(PolicyKey::ConsumerPollIntervalMs);
        let takeover_start_budget = self.get(PolicyKey::TakeoverStartBudgetMs);
        let takeover_delay = self.takeover_delay_ms();
        let jitter_margin = self.get(PolicyKey::TakeoverJitterMarginMs);
        let mut violations = Vec::new();
        // T_t >= h + p + q + m: always holds for the derived default; an explicit T_t can break it.
        let minimum_takeover_delay =
            heartbeat_interval + heartbeat_publish_budget + consumer_poll_interval + jitter_margin;
        if takeover_delay < minimum_takeover_delay {
            violations.push(format!(
                "policy: T_t >= h + p + q + m fails: {takeover_delay} ms < {minimum_takeover_delay} ms (M2 contract §2.3)"
            ));
        }
        let takeover_completion = 3 * consumer_poll_interval
            + takeover_delay
            + takeover_start_budget
            + heartbeat_publish_budget;
        if takeover_completion >= revocation_staleness {
            violations.push(format!(
                "policy: 3q + T_t + c + p < S fails: 3 x {consumer_poll_interval} + {takeover_delay} + {takeover_start_budget} + {heartbeat_publish_budget} = {takeover_completion} ms is not below S = {revocation_staleness} ms; lower heartbeat_interval_ms or heartbeat_publish_budget_ms, or raise revocation_staleness_ms (M2 contract §2.3)"
            ));
        }
        if heartbeat_interval + heartbeat_publish_budget > 500 {
            violations.push(format!(
                "policy: h + p <= 500 ms fails: {heartbeat_interval} + {heartbeat_publish_budget} = {} ms (M2 contract §2.3, spec 6.6-7)",
                heartbeat_interval + heartbeat_publish_budget
            ));
        }
        let tenant_sampling_interval = self.tenant_sampling_interval_ms();
        let projection_lag_bound = self.projection_lag_bound_ms();
        let sampling_and_lag = tenant_sampling_interval + projection_lag_bound;
        if sampling_and_lag > revocation_staleness - consumer_poll_interval {
            violations.push(format!(
                "policy: H + L_p <= S - q fails: {tenant_sampling_interval} + {projection_lag_bound} = {sampling_and_lag} ms > {revocation_staleness} - {consumer_poll_interval} ms (M2 contract §2.5)"
            ));
        }
        let slowest_tick =
            heartbeat_interval + heartbeat_publish_budget + 3 * consumer_poll_interval;
        if projection_lag_bound < slowest_tick {
            violations.push(format!(
                "policy: L_p >= h + p + 3q fails: {projection_lag_bound} ms < {slowest_tick} ms (M2 contract §2.5)"
            ));
        }
        let write_deadline = self.get(PolicyKey::WriteDeadlineMs);
        if write_deadline >= revocation_staleness {
            violations.push(format!(
                "policy: D_w < S fails: write_deadline_ms {write_deadline} >= S = {revocation_staleness} ms (M2 contract §4.5)"
            ));
        }
        let projection_wait_budget = self.get(PolicyKey::ProjectionWaitBudgetMs);
        if projection_wait_budget > revocation_staleness {
            violations.push(format!(
                "policy: projection wait budget <= S fails: projection_wait_budget_ms {projection_wait_budget} > S = {revocation_staleness} ms (M2 contract §11)"
            ));
        }
        let expiry_reconciler_period = self.get(PolicyKey::ShareExpiryReconcilerPeriodMs);
        if expiry_reconciler_period > revocation_staleness {
            violations.push(format!(
                "policy: share expiry reconciler period <= S fails: share_expiry_reconciler_period_ms {expiry_reconciler_period} > S = {revocation_staleness} ms (M2 contract §11)"
            ));
        }
        violations
    }

    fn from_raw(raw: BTreeMap<String, toml::Value>, errs: &mut Vec<String>) -> Self {
        let mut p = Policy::default();
        for (k, v) in raw {
            let Some(spec) = POLICY_TABLE.iter().find(|s| s.key == k) else {
                errs.push(format!("policy.{k}: unknown policy key"));
                continue;
            };
            let Some(n) = v.as_integer() else {
                errs.push(format!("policy.{k}: must be an integer ({})", spec.unit));
                continue;
            };
            if n < spec.min || n > spec.max {
                errs.push(format!(
                    "policy.{k}: {n} is outside the safe range {}..={} {}",
                    spec.min, spec.max, spec.unit
                ));
                continue;
            }
            if let Some(message) = single_value_violation(spec.key, n) {
                errs.push(message);
                continue;
            }
            p.values.insert(spec.key, n);
            p.explicitly_set_keys.insert(spec.key);
        }
        p
    }
}

/// Connection pool settings for one domain.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolConfig {
    #[serde(default = "d_max_conn")]
    pub max_connections: u32,
    #[serde(default)]
    pub min_connections: u32,
    #[serde(default = "d_acquire")]
    pub acquire_timeout_ms: u64,
    #[serde(default = "d_idle")]
    pub idle_timeout_ms: u64,
    #[serde(default = "d_stmt")]
    pub statement_timeout_ms: u64,
}

fn d_max_conn() -> u32 {
    10
}
fn d_acquire() -> u64 {
    5_000
}
fn d_idle() -> u64 {
    600_000
}
fn d_stmt() -> u64 {
    30_000
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_connections: d_max_conn(),
            min_connections: 0,
            acquire_timeout_ms: d_acquire(),
            idle_timeout_ms: d_idle(),
            statement_timeout_ms: d_stmt(),
        }
    }
}

/// Connection configuration for one domain. Domains never share a handle even when the
/// URLs point to the same cluster.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainConfig {
    /// `postgres://` URL. Treated as a secret (may contain a password).
    pub url: Secret<String>,
    #[serde(default)]
    pub pool: PoolConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum KmsBackend {
    LocalSoftware,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KmsConfig {
    pub backend: KmsBackend,
    /// Root key file (0600). Single-node only (J.4).
    pub root_key_path: PathBuf,
    /// Key store file; defaults to `<root_key_path>.keys`.
    #[serde(default)]
    pub keystore_path: Option<PathBuf>,
}

/// Valkey connection (M1 contract §5: rate-limit counters; rev 14 took it off the DPoP replay
/// path, which is `dpop_jti` only). Optional: without it rate limits use local buckets.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValkeyConfig {
    /// `redis://` or `rediss://` (TLS) URL; may carry credentials, so it is a secret.
    pub url: Secret<String>,
}

/// Which recovery-link notifier `cs serve` uses (M1 contract §4, rev 13). There is no default:
/// without a `[notifier]` section nothing is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifierKind {
    /// Outbound SMTP relay (`[notifier.smtp]`).
    Smtp,
    /// `[R7]` Development sink that writes bearer secrets; needs `--dev`.
    DevLog,
}

/// Transport security of the SMTP relay connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTls {
    /// Implicit TLS (SMTPS).
    Tls,
    /// Plaintext connect, then mandatory STARTTLS (no plaintext fallback).
    Starttls,
    /// Plaintext; only accepted for loopback hosts.
    None,
}

/// `[notifier.smtp]` (M1 contract §4, rev 13).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub tls: SmtpTls,
    #[serde(default)]
    pub username: Option<Secret<String>>,
    #[serde(default)]
    pub password: Option<Secret<String>>,
    /// Sender mailbox, e.g. `Cloud System <no-reply@example.com>`.
    pub from: String,
}

/// `[notifier]` (M1 contract §4, rev 13).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifierConfig {
    pub kind: NotifierKind,
    #[serde(default)]
    pub smtp: Option<SmtpConfig>,
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn validate_notifier(n: &NotifierConfig, has_api: bool, errs: &mut Vec<String>) {
    match (n.kind, &n.smtp) {
        (NotifierKind::Smtp, None) => {
            errs.push("notifier.smtp: section required when notifier.kind = \"smtp\"".to_owned())
        }
        (NotifierKind::DevLog, Some(_)) => {
            errs.push("notifier.smtp: not allowed when notifier.kind = \"dev_log\"".to_owned())
        }
        _ => {}
    }
    if !has_api {
        errs.push("notifier: needs the [api] section (links use api.deployment_domain)".to_owned());
    }
    let Some(s) = &n.smtp else { return };
    let host_ok = !s.host.is_empty()
        && s.host.len() <= 253
        && s.host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b':' | b'[' | b']'));
    if !host_ok {
        errs.push("notifier.smtp.host: must be a host name or IP address".to_owned());
    }
    if s.port == 0 {
        errs.push("notifier.smtp.port: must be 1..=65535".to_owned());
    }
    if s.tls == SmtpTls::None && !is_loopback_host(&s.host) {
        errs.push(
            "notifier.smtp.tls: \"none\" is only allowed for loopback hosts (recovery links are bearer secrets)"
                .to_owned(),
        );
    }
    match (&s.username, &s.password) {
        (Some(u), Some(_)) if u.expose_secret().is_empty() => {
            errs.push("notifier.smtp.username: must not be empty".to_owned())
        }
        (Some(_), None) | (None, Some(_)) => {
            errs.push("notifier.smtp: username and password must be given together".to_owned())
        }
        _ => {}
    }
    let f = &s.from;
    if f.is_empty() || f.len() > 320 || !f.contains('@') || f.chars().any(char::is_control) {
        errs.push(
            "notifier.smtp.from: must be a mailbox such as `Name <user@example.com>`".to_owned(),
        );
    }
}

/// Cluster facts known from configuration until cluster membership arrives (M8).
/// `node_count` (M1 contract §5, rev 11) divides the rate limits for the local-bucket fallback
/// when Valkey is unavailable (limit/N per node); `check-config` rejects N < 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    #[serde(default = "d_node_count")]
    pub node_count: i64,
    /// The cluster's ID, the same on every node and never changed: it is part of source positions,
    /// revocation records and heartbeats (M0 §4). Required by the control role.
    #[serde(default)]
    pub id: Option<Uuid>,
}

/// The control role (M2 contract §0.2). Functions of it that are not built have no key here.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConfig {
    /// The projection updater's user (M2 contract §0.4).
    pub sources: ControlSources,
    /// The reconcilers' user (M2 contract §2.7), who is another one.
    pub reconcilers: ControlSources,
}

/// Connections of one restricted database user.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlSources {
    pub identity: DomainConfig,
    pub resources: DomainConfig,
}

fn d_node_count() -> i64 {
    1
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            node_count: 1,
            id: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    pub listen: SocketAddr,
    pub admin_listen: SocketAddr,
    /// Used in problem `type` URIs: `https://errors.{deployment_domain}/v1/{code}`.
    pub deployment_domain: String,
    #[serde(default = "d_body")]
    pub max_body_bytes: u64,
    #[serde(default = "d_ready")]
    pub readiness_timeout_ms: u64,
}

fn d_body() -> u64 {
    1024 * 1024
}
fn d_ready() -> u64 {
    2_000
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    #[default]
    Json,
    Text,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    #[serde(default)]
    pub log_format: LogFormat,
    /// `tracing_subscriber::EnvFilter` directive, e.g. `info` or `info,cs_db=debug`.
    #[serde(default = "d_level")]
    pub log_level: String,
    #[serde(default = "d_service")]
    pub service_name: String,
}

fn d_level() -> String {
    "info".to_owned()
}
fn d_service() -> String {
    "cs".to_owned()
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            log_format: LogFormat::Json,
            log_level: d_level(),
            service_name: d_service(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub id: String,
    pub roles: Vec<String>,
}

/// Settings tenants cannot change.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LocksConfig {
    #[serde(default)]
    pub policy: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    node: NodeConfig,
    #[serde(default)]
    domains: BTreeMap<String, DomainConfig>,
    #[serde(default)]
    kms: Option<KmsConfig>,
    #[serde(default)]
    api: Option<ApiConfig>,
    #[serde(default)]
    valkey: Option<ValkeyConfig>,
    #[serde(default)]
    notifier: Option<NotifierConfig>,
    #[serde(default)]
    cluster: ClusterConfig,
    #[serde(default)]
    control: Option<ControlConfig>,
    #[serde(default)]
    telemetry: TelemetryConfig,
    #[serde(default)]
    policy: BTreeMap<String, toml::Value>,
    #[serde(default)]
    locks: LocksConfig,
}

/// A fully validated configuration.
#[derive(Debug, Clone)]
pub struct Config {
    pub node_id: NodeId,
    pub roles: BTreeSet<Role>,
    pub domains: BTreeMap<DomainId, DomainConfig>,
    pub kms: Option<KmsConfig>,
    pub api: Option<ApiConfig>,
    pub valkey: Option<ValkeyConfig>,
    /// Recovery-link notifier; `None` means nothing is sent (M1 contract §4, rev 13).
    pub notifier: Option<NotifierConfig>,
    pub cluster: ClusterConfig,
    pub control: Option<ControlConfig>,
    pub telemetry: TelemetryConfig,
    pub policy: Policy,
    pub locked_policy: BTreeSet<&'static str>,
}

/// Checks of one database connection; `at` is its place in the file.
fn validate_domain(at: &str, d: &DomainConfig, errs: &mut Vec<String>) {
    let url = d.url.expose_secret();
    if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) {
        errs.push(format!(
            "{at}.url: must be a postgres:// or postgresql:// URL"
        ));
    }
    let p = &d.pool;
    if !(1..=1000).contains(&p.max_connections) {
        errs.push(format!("{at}.pool.max_connections: must be 1..=1000"));
    }
    if p.min_connections > p.max_connections {
        errs.push(format!(
            "{at}.pool.min_connections: must not exceed max_connections"
        ));
    }
    for (k, v, max) in [
        ("acquire_timeout_ms", p.acquire_timeout_ms, 300_000),
        ("idle_timeout_ms", p.idle_timeout_ms, 86_400_000),
        ("statement_timeout_ms", p.statement_timeout_ms, 3_600_000),
    ] {
        if v == 0 || v > max {
            errs.push(format!("{at}.pool.{k}: must be 1..={max}"));
        }
    }
}

fn valid_dns_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            let b = l.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b[0] != b'-'
                && b[b.len() - 1] != b'-'
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        })
}

impl Config {
    /// Read and validate a configuration file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::from_toml_str(&text)
    }

    /// Parse and validate configuration text.
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(text).map_err(|e| {
            // Report message and location only; never echo the offending source line.
            let loc = e
                .span()
                .map(|s| {
                    let line = text[..s.start.min(text.len())].matches('\n').count() + 1;
                    format!(" (line {line})")
                })
                .unwrap_or_default();
            ConfigError::Parse(format!("{}{loc}", e.message().trim()))
        })?;
        Self::validate(raw)
    }

    fn validate(raw: RawConfig) -> Result<Self, ConfigError> {
        let mut errs = Vec::new();

        let node_id = match raw.node.id.parse::<NodeId>() {
            Ok(id) => Some(id),
            Err(e) => {
                errs.push(format!("node.id: {e}"));
                None
            }
        };
        let mut roles = BTreeSet::new();
        if raw.node.roles.is_empty() {
            errs.push("node.roles: at least one role is required".to_owned());
        }
        for r in &raw.node.roles {
            match r.parse::<Role>() {
                Ok(role) => {
                    if !roles.insert(role) {
                        errs.push(format!("node.roles: duplicate role {r:?}"));
                    }
                }
                Err(()) => errs.push(format!(
                    "node.roles: unknown role {r:?} (known: edge, api, realtime, worker, search, storage, control)"
                )),
            }
        }

        let mut domains = BTreeMap::new();
        for (name, d) in raw.domains {
            let id = match name.parse::<DomainId>() {
                Ok(DomainId::App(_)) => {
                    errs.push(format!(
                        "domains.{name}: application databases are not configured here (M5)"
                    ));
                    continue;
                }
                Ok(id) => id,
                Err(_) => {
                    errs.push(format!("domains.{name}: unknown domain"));
                    continue;
                }
            };
            validate_domain(&format!("domains.{name}"), &d, &mut errs);
            domains.insert(id, d);
        }

        if let Some(api) = &raw.api {
            if api.listen == api.admin_listen {
                errs.push("api.admin_listen: must differ from api.listen".to_owned());
            }
            if !valid_dns_name(&api.deployment_domain) {
                errs.push("api.deployment_domain: must be a lowercase DNS name".to_owned());
            }
            if api.max_body_bytes == 0 || api.max_body_bytes > 64 * 1024 * 1024 {
                errs.push("api.max_body_bytes: must be 1..=67108864".to_owned());
            }
            if api.readiness_timeout_ms == 0 || api.readiness_timeout_ms > 60_000 {
                errs.push("api.readiness_timeout_ms: must be 1..=60000".to_owned());
            }
        }
        if roles.contains(&Role::Api) && raw.api.is_none() {
            errs.push("api: section required when the api role is enabled".to_owned());
        }

        if let Some(k) = &raw.kms
            && k.root_key_path.as_os_str().is_empty()
        {
            errs.push("kms.root_key_path: must not be empty".to_owned());
        }

        if let Some(v) = &raw.valkey {
            let u = v.url.expose_secret();
            let rest = u
                .strip_prefix("redis://")
                .or_else(|| u.strip_prefix("rediss://"));
            if rest.is_none_or(|r| r.is_empty() || r.starts_with('/')) {
                errs.push("valkey.url: must be a redis:// or rediss:// URL with a host".to_owned());
            }
        }

        if let Some(n) = &raw.notifier {
            validate_notifier(n, raw.api.is_some(), &mut errs);
        }

        if let Some(control) = &raw.control {
            for (name, source) in [
                ("sources.identity", &control.sources.identity),
                ("sources.resources", &control.sources.resources),
                ("reconcilers.identity", &control.reconcilers.identity),
                ("reconcilers.resources", &control.reconcilers.resources),
            ] {
                validate_domain(&format!("control.{name}"), source, &mut errs);
            }
        }

        if raw.cluster.node_count < 1 {
            errs.push("cluster.node_count: must be at least 1 (rate-limit fallback limit/N, M1 contract §5)".to_owned());
        }

        if tracing_subscriber::EnvFilter::try_new(&raw.telemetry.log_level).is_err() {
            errs.push("telemetry.log_level: invalid filter directive".to_owned());
        }
        if raw.telemetry.service_name.is_empty() {
            errs.push("telemetry.service_name: must not be empty".to_owned());
        }

        let policy = Policy::from_raw(raw.policy, &mut errs);
        errs.extend(policy.timing_constraint_violations());
        let mut locked_policy = BTreeSet::new();
        for k in &raw.locks.policy {
            match POLICY_TABLE.iter().find(|s| s.key == k) {
                Some(s) => {
                    locked_policy.insert(s.key);
                }
                None => errs.push(format!("locks.policy: unknown policy key {k:?}")),
            }
        }

        match (node_id, errs.is_empty()) {
            (Some(node_id), true) => Ok(Config {
                node_id,
                roles,
                domains,
                kms: raw.kms,
                api: raw.api,
                valkey: raw.valkey,
                notifier: raw.notifier,
                cluster: raw.cluster,
                control: raw.control,
                telemetry: raw.telemetry,
                policy,
                locked_policy,
            }),
            _ => Err(ConfigError::Invalid(errs)),
        }
    }

    /// The roles to run: `--dev` starts `control` together with `api` (M2 contract §2.8).
    pub fn effective_roles(&self, dev: bool) -> BTreeSet<Role> {
        let mut roles = self.roles.clone();
        if dev && roles.contains(&Role::Api) {
            roles.insert(Role::Control);
        }
        roles
    }

    /// What the control role needs and this configuration lacks.
    fn missing_for_control(&self, dev: bool) -> Vec<String> {
        let mut missing: Vec<String> = [
            DomainId::Identity,
            DomainId::Operations,
            DomainId::Resources,
            DomainId::Authz,
        ]
        .into_iter()
        .filter(|domain| !self.domains.contains_key(domain))
        .map(|domain| format!("domains.{domain}: required by the control role"))
        .collect();
        if self.kms.is_none() {
            missing.push("kms: section required by the control role".to_owned());
        }
        if self.cluster.id.is_none() {
            missing.push(
                "cluster.id: required by the control role (a UUID, the same on every node)"
                    .to_owned(),
            );
        }
        if self.control.is_none() && !dev {
            missing.push(
                "control.sources and control.reconcilers: required by the control role; only --dev reads the source domains with their own users"
                    .to_owned(),
            );
        }
        missing
    }

    /// What an api process with an authz domain lacks for permission decisions, which need the
    /// revocation feed and the heads of the source domains (M2 contract §2.5).
    fn missing_for_decisions(&self) -> Vec<String> {
        if !self.domains.contains_key(&DomainId::Authz) {
            return Vec::new();
        }
        let mut missing: Vec<String> = [
            DomainId::Identity,
            DomainId::Resources,
            DomainId::Operations,
        ]
        .into_iter()
        .filter(|domain| !self.domains.contains_key(domain))
        .map(|domain| format!("domains.{domain}: required by the api role with domains.authz"))
        .collect();
        if self.kms.is_none() {
            missing.push("kms: section required by the api role with domains.authz".to_owned());
        }
        if self.cluster.id.is_none() {
            missing.push(
                "cluster.id: required by the api role with domains.authz (a UUID, the same on every node)"
                    .to_owned(),
            );
        }
        missing
    }

    /// Checks that depend on the run profile. `[R7]` the `dev_log` notifier writes bearer
    /// secrets, so it is refused unless `cs serve` / `cs check-config` run with `--dev`.
    pub fn check_profile(&self, dev: bool) -> Result<(), ConfigError> {
        let mut errs = Vec::new();
        if let Some(n) = &self.notifier
            && n.kind == NotifierKind::DevLog
            && !dev
        {
            errs.push(
                "notifier.kind: \"dev_log\" writes bearer secrets and is only allowed with --dev ([R7])"
                    .to_owned(),
            );
        }
        if self.effective_roles(dev).contains(&Role::Control) {
            errs.extend(self.missing_for_control(dev));
        } else if self.roles.contains(&Role::Api) {
            errs.extend(self.missing_for_decisions());
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Invalid(errs))
        }
    }

    /// Whether tenants are prevented from changing a policy value.
    pub fn is_locked(&self, key: PolicyKey) -> bool {
        self.locked_policy.contains(key.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node_id() -> String {
        NodeId::generate().unwrap().to_string()
    }

    fn good() -> String {
        format!(
            r#"
[node]
id = "{}"
roles = ["api"]

[domains.identity]
url = "postgres://yugabyte:hunter2@localhost:5433/cs_identity"

[domains.operations]
url = "postgres://yugabyte@localhost:5433/cs_operations"
pool = {{ max_connections = 4 }}

[kms]
backend = "local_software"
root_key_path = "/tmp/root.key"

[api]
listen = "127.0.0.1:8080"
admin_listen = "127.0.0.1:9090"
deployment_domain = "cs.example.test"

[telemetry]
log_format = "json"

[policy]
idempotency_retention_hours = 48

[locks]
policy = ["idempotency_retention_hours"]
"#,
            node_id()
        )
    }

    #[test]
    fn valid_config() {
        let c = Config::from_toml_str(&good()).unwrap();
        assert!(c.roles.contains(&Role::Api));
        assert_eq!(c.domains.len(), 2);
        assert_eq!(c.domains[&DomainId::Operations].pool.max_connections, 4);
        assert_eq!(c.policy.get(PolicyKey::IdempotencyRetentionHours), 48);
        assert_eq!(c.policy.get(PolicyKey::DbRetryMaxAttempts), 10);
        assert!(c.is_locked(PolicyKey::IdempotencyRetentionHours));
        assert!(!format!("{c:?}").contains("hunter2"));
    }

    fn invalid(text: &str) -> String {
        match Config::from_toml_str(text) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("accepted invalid config:\n{text}"),
        }
    }

    #[test]
    fn unknown_keys_rejected_everywhere() {
        let g = good();
        for (anchor, extra) in [
            ("[node]\n", "colour = 1\n"),
            ("[api]\n", "lisen = \"x\"\n"),
            ("[kms]\n", "foo = 1\n"),
            ("[telemetry]\n", "x = 1\n"),
            ("[locks]\n", "y = []\n"),
        ] {
            let t = g.replacen(anchor, &format!("{anchor}{extra}"), 1);
            assert!(invalid(&t).contains("unknown field"), "{anchor}");
        }
        assert!(invalid(&format!("{g}\n[extra]\na = 1\n")).contains("unknown field"));
        assert!(
            invalid(&g.replace("pool = { max_connections = 4 }", "pool = { max_conns = 4 }"))
                .contains("unknown field")
        );
        assert!(
            invalid(&g.replace("idempotency_retention_hours = 48", "made_up = 1"))
                .contains("unknown policy key")
        );
    }

    #[test]
    fn m1_policy_ranges_enforced() {
        // erratum C13 rows added by M1 (contract §8, rev 4): bounds inclusive, outside rejected.
        for (key, lo, hi) in [
            ("group_max_depth", 4, 64),
            ("group_max_closure", 1_000, 100_000),
            ("setup_link_lifetime_secs", 900, 604_800),
            ("access_token_lifetime_secs", 60, 3_600),
            ("session_idle_lifetime_secs", 3_600, 7_776_000),
            ("session_absolute_lifetime_secs", 86_400, 31_536_000),
            ("step_up_window_secs", 60, 3_600),
            // rev 11
            ("recovery_waiting_period_secs", 3_600, 1_209_600),
            ("mfa_required", 0, 1),
            ("dpop_first_party_required", 0, 1),
            ("rate_limit_source_per_min", 5, 1_000),
            ("rate_limit_account_per_min", 3, 100),
            ("rate_limit_tenant_per_min", 60, 100_000),
        ] {
            let g = good();
            for ok in [lo, hi] {
                let doc = g.replace(
                    "idempotency_retention_hours = 48",
                    &format!("idempotency_retention_hours = 48\n{key} = {ok}"),
                );
                let c = Config::from_toml_str(&doc).unwrap();
                assert!(c.policy.values.get(key) == Some(&ok), "{key}={ok}");
            }
            for bad in [lo - 1, hi + 1] {
                let doc = g.replace(
                    "idempotency_retention_hours = 48",
                    &format!("idempotency_retention_hours = 48\n{key} = {bad}"),
                );
                assert!(
                    invalid(&doc).contains("outside the safe range"),
                    "{key}={bad}"
                );
            }
        }
        let d = Policy::default();
        assert_eq!(d.get(PolicyKey::GroupMaxDepth), 32);
        assert_eq!(d.get(PolicyKey::GroupMaxClosure), 10_000);
        assert_eq!(d.get(PolicyKey::SetupLinkLifetimeSecs), 86_400);
        assert_eq!(d.get(PolicyKey::AccessTokenLifetimeSecs), 600);
        assert_eq!(d.get(PolicyKey::StepUpWindowSecs), 300);
        assert_eq!(d.get(PolicyKey::RecoveryWaitingPeriodSecs), 86_400);
        assert_eq!(d.get(PolicyKey::MfaRequired), 0);
        assert_eq!(d.get(PolicyKey::DpopFirstPartyRequired), 0);
        assert_eq!(d.get(PolicyKey::RateLimitSourcePerMin), 30);
        assert_eq!(d.get(PolicyKey::RateLimitAccountPerMin), 10);
        assert_eq!(d.get(PolicyKey::RateLimitTenantPerMin), 600);
    }

    /// `[valkey] url` (M1 contract §3 [R6]): optional, redis:// or rediss://, credentials
    /// allowed and never printed; anything else is refused by check-config.
    #[test]
    fn cluster_node_count() {
        let g = good();
        assert_eq!(Config::from_toml_str(&g).unwrap().cluster.node_count, 1);
        let c = Config::from_toml_str(&format!("{g}\n[cluster]\nnode_count = 3\n")).unwrap();
        assert_eq!(c.cluster.node_count, 3);
        for bad in ["0", "-1"] {
            let e = invalid(&format!("{g}\n[cluster]\nnode_count = {bad}\n"));
            assert!(e.contains("cluster.node_count"), "{bad}: {e}");
        }
    }

    #[test]
    fn valkey_section() {
        let g = good();
        assert!(Config::from_toml_str(&g).unwrap().valkey.is_none());
        for ok in [
            "redis://localhost:6379",
            "rediss://default:s3cr3t-pw@valkey.internal:6380/0",
        ] {
            let c = Config::from_toml_str(&format!("{g}\n[valkey]\nurl = \"{ok}\"\n")).unwrap();
            assert_eq!(c.valkey.as_ref().unwrap().url.expose_secret(), ok);
            assert!(!format!("{c:?}").contains("s3cr3t-pw"));
        }
        for bad in ["http://localhost:6379", "redis://", "localhost:6379", ""] {
            let e = invalid(&format!("{g}\n[valkey]\nurl = \"{bad}\"\n"));
            assert!(e.contains("valkey.url"), "{bad}: {e}");
        }
        assert!(
            invalid(&format!("{g}\n[valkey]\nurl = \"redis://h\"\nx = 1\n"))
                .contains("unknown field")
        );
    }

    /// `good()` with extra `[policy]` lines.
    fn with_policy_lines(extra_policy_lines: &str) -> String {
        good().replace(
            "idempotency_retention_hours = 48\n",
            &format!("idempotency_retention_hours = 48\n{extra_policy_lines}\n"),
        )
    }

    const M2_POLICY_DEFAULTS: &[(PolicyKey, i64)] = &[
        (PolicyKey::HeartbeatIntervalMs, 250),
        (PolicyKey::ConsumerPollIntervalMs, 100),
        (PolicyKey::HeartbeatPublishBudgetMs, 200),
        (PolicyKey::TakeoverJitterMarginMs, 100),
        (PolicyKey::TakeoverStartBudgetMs, 100),
        (PolicyKey::WriteDeadlineMs, 1_000),
        (PolicyKey::FolderSizeSubRows, 16),
        (PolicyKey::FolderBucketingSizeThreshold, 100_000),
        (PolicyKey::WriteRateBucketingThresholdPerSec, 1_000),
        (PolicyKey::WriteRateBucketingWindowSecs, 10),
        (PolicyKey::BucketCountCap, 64),
        (PolicyKey::ListingPageSize, 100),
        (PolicyKey::ListingScanBudget, 1_000),
        (PolicyKey::ListingCursorLifetimeSecs, 3_600),
        (PolicyKey::ListingCursorKeyRotationDays, 30),
        (PolicyKey::RateLimitWritesPerCallerPerMin, 600),
        (PolicyKey::RateLimitWritesPerTenantPerMin, 6_000),
        (PolicyKey::RateLimitListingsPerCallerPerMin, 1_200),
        (PolicyKey::RateLimitListingsPerTenantPerMin, 12_000),
        (PolicyKey::RateLimitLinkOpenPerSourcePerMin, 30),
        (PolicyKey::ConsistencyContextLifetimeSecs, 600),
        (PolicyKey::ConsistencyContextInlineLimitBytes, 2_048),
        (PolicyKey::ProjectionWaitBudgetMs, 1_000),
        (PolicyKey::LinkAccessTokenLifetimeSecs, 900),
        (PolicyKey::LinkPasswordAttemptsPer15Min, 10),
        (PolicyKey::ShareExpiryReconcilerPeriodMs, 1_000),
        (PolicyKey::ProjectionReconcilerFullPassHours, 24),
        (PolicyKey::RevocationRecordRetentionHours, 24),
        (PolicyKey::TrashRetentionDays, 30),
        (PolicyKey::TenantSamplingIntervalMs, 500),
        (PolicyKey::ProjectionLagBoundMs, 1_000),
        (PolicyKey::TakeoverDelayMs, 650),
    ];

    #[test]
    fn m2_policy_defaults_match_the_contract() {
        let default_policy = Policy::default();
        for (key, expected_default) in M2_POLICY_DEFAULTS {
            assert_eq!(
                default_policy.get(*key),
                *expected_default,
                "{}",
                key.as_str()
            );
        }
        // Derived values at the defaults (M2 contract §2.3, §2.5): T_t = 650 ms, L_p = S/2.
        assert_eq!(default_policy.takeover_delay_ms(), 650);
        assert_eq!(default_policy.projection_lag_bound_ms(), 1_000);
        assert!(default_policy.timing_constraint_violations().is_empty());
        // Every M2 key is in the table exactly once.
        for (key, _) in M2_POLICY_DEFAULTS {
            assert_eq!(
                POLICY_TABLE
                    .iter()
                    .filter(|spec| spec.key == key.as_str())
                    .count(),
                1,
                "{}",
                key.as_str()
            );
        }
    }

    #[test]
    fn m2_policies_accept_both_range_ends_and_refuse_outside() {
        let m2_ranges: &[(PolicyKey, i64, i64)] = &[
            (PolicyKey::HeartbeatIntervalMs, 100, 500),
            (PolicyKey::ConsumerPollIntervalMs, 50, 500),
            (PolicyKey::HeartbeatPublishBudgetMs, 50, 500),
            (PolicyKey::TakeoverJitterMarginMs, 50, 500),
            (PolicyKey::TakeoverStartBudgetMs, 50, 500),
            (PolicyKey::WriteDeadlineMs, 100, 29_999),
            (PolicyKey::FolderSizeSubRows, 4, 64),
            (PolicyKey::FolderBucketingSizeThreshold, 10_000, 1_000_000),
            (PolicyKey::WriteRateBucketingThresholdPerSec, 100, 10_000),
            (PolicyKey::WriteRateBucketingWindowSecs, 5, 60),
            (PolicyKey::BucketCountCap, 2, 64),
            (PolicyKey::ListingPageSize, 1, 1_000),
            (PolicyKey::ListingScanBudget, 100, 10_000),
            (PolicyKey::ListingCursorLifetimeSecs, 300, 86_400),
            (PolicyKey::ListingCursorKeyRotationDays, 1, 365),
            (PolicyKey::RateLimitWritesPerCallerPerMin, 60, 6_000),
            (PolicyKey::RateLimitWritesPerTenantPerMin, 600, 60_000),
            (PolicyKey::RateLimitListingsPerCallerPerMin, 120, 12_000),
            (PolicyKey::RateLimitListingsPerTenantPerMin, 1_200, 120_000),
            (PolicyKey::RateLimitLinkOpenPerSourcePerMin, 5, 1_000),
            (PolicyKey::ConsistencyContextLifetimeSecs, 60, 3_600),
            (PolicyKey::ConsistencyContextInlineLimitBytes, 512, 4_096),
            (PolicyKey::ProjectionWaitBudgetMs, 100, 30_000),
            (PolicyKey::LinkAccessTokenLifetimeSecs, 60, 3_600),
            (PolicyKey::LinkPasswordAttemptsPer15Min, 3, 100),
            (PolicyKey::ShareExpiryReconcilerPeriodMs, 1_000, 30_000),
            (PolicyKey::ProjectionReconcilerFullPassHours, 1, 168),
            (PolicyKey::RevocationRecordRetentionHours, 24, 720),
            (PolicyKey::TrashRetentionDays, 1, 365),
            (PolicyKey::TenantSamplingIntervalMs, 50, 1_000),
            (PolicyKey::ProjectionLagBoundMs, 200, 29_000),
            (PolicyKey::TakeoverDelayMs, 250, 29_000),
        ];
        assert_eq!(m2_ranges.len(), M2_POLICY_DEFAULTS.len());
        for (key, range_minimum, range_maximum) in m2_ranges {
            for accepted_value in [*range_minimum, *range_maximum] {
                let policy = Policy::default().with_value(*key, accepted_value).unwrap();
                assert_eq!(policy.get(*key), accepted_value, "{}", key.as_str());
            }
            for refused_value in [range_minimum - 1, range_maximum + 1] {
                assert!(
                    Policy::default().with_value(*key, refused_value).is_err(),
                    "{} = {refused_value}",
                    key.as_str()
                );
            }
            // The same through the configuration file.
            let refused_text =
                with_policy_lines(&format!("{} = {}", key.as_str(), range_maximum + 1));
            assert!(invalid(&refused_text).contains("outside the safe range"));
        }
        // Range ends that the cross-policy checks also accept go through check-config.
        let accepted_at_ends = with_policy_lines(
            "revocation_staleness_ms = 30000\nwrite_deadline_ms = 29999\nprojection_wait_budget_ms = 30000\nshare_expiry_reconciler_period_ms = 30000\nheartbeat_interval_ms = 100\nheartbeat_publish_budget_ms = 50",
        );
        let accepted = Config::from_toml_str(&accepted_at_ends).unwrap();
        assert_eq!(accepted.policy.get(PolicyKey::WriteDeadlineMs), 29_999);
    }

    #[test]
    fn m2_unknown_policy_keys_are_refused() {
        for unknown_key in [
            "feed_partitions",
            "journal_shards",
            "outbox_activity_shards",
        ] {
            assert!(
                invalid(&with_policy_lines(&format!("{unknown_key} = 1")))
                    .contains("unknown policy key"),
                "{unknown_key}"
            );
        }
    }

    /// M2 contract §13.1 test 16: at S = 1 s the §11 defaults are refused unless h or p is
    /// lowered, and a configuration that meets the inequalities is accepted.
    #[test]
    fn check_config_refuses_defaults_at_one_second_staleness_until_h_or_p_is_lowered() {
        let defaults_at_one_second = with_policy_lines("revocation_staleness_ms = 1000");
        let message = invalid(&defaults_at_one_second);
        assert!(message.contains("3q + T_t + c + p < S fails"), "{message}");
        assert!(message.contains("1250 ms"), "{message}");
        let lowered = with_policy_lines(
            "revocation_staleness_ms = 1000\nheartbeat_interval_ms = 100\nheartbeat_publish_budget_ms = 100",
        );
        let accepted = Config::from_toml_str(&lowered).unwrap();
        assert_eq!(accepted.policy.takeover_delay_ms(), 400);
        // D_w defaults to the smaller of 1 s and S/2.
        assert_eq!(accepted.policy.get(PolicyKey::WriteDeadlineMs), 500);
    }

    /// M2 contract §13.1 test 22: h + p > 500 ms, D_w >= S, and a configuration breaking
    /// 3q + T_t + c + p < S are refused, each naming its inequality.
    #[test]
    fn check_config_refuses_each_timing_inequality_by_name() {
        let heartbeat_too_slow = with_policy_lines(
            "revocation_staleness_ms = 30000\nheartbeat_interval_ms = 400\nheartbeat_publish_budget_ms = 200",
        );
        let message = invalid(&heartbeat_too_slow);
        assert!(message.contains("h + p <= 500 ms fails"), "{message}");
        assert!(!message.contains("3q + T_t"), "{message}");

        let deadline_at_staleness = with_policy_lines("write_deadline_ms = 2000");
        assert!(invalid(&deadline_at_staleness).contains("D_w < S fails"));
        let deadline_below_staleness = with_policy_lines("write_deadline_ms = 1999");
        assert_eq!(
            Config::from_toml_str(&deadline_below_staleness)
                .unwrap()
                .policy
                .get(PolicyKey::WriteDeadlineMs),
            1_999
        );

        let takeover_too_slow = with_policy_lines(
            "revocation_staleness_ms = 1500\nconsumer_poll_interval_ms = 200\ntakeover_start_budget_ms = 300",
        );
        assert!(invalid(&takeover_too_slow).contains("3q + T_t + c + p < S fails"));

        let sampling_too_slow = with_policy_lines(
            "revocation_staleness_ms = 1000\nheartbeat_interval_ms = 100\nheartbeat_publish_budget_ms = 50\nconsumer_poll_interval_ms = 450\ntakeover_jitter_margin_ms = 50\ntakeover_start_budget_ms = 50\ntenant_sampling_interval_ms = 100",
        );
        assert!(invalid(&sampling_too_slow).contains("H + L_p <= S - q fails"));

        let wait_above_staleness = with_policy_lines("projection_wait_budget_ms = 2001");
        assert!(invalid(&wait_above_staleness).contains("projection wait budget <= S fails"));
        let expiry_above_staleness = with_policy_lines("share_expiry_reconciler_period_ms = 2001");
        assert!(
            invalid(&expiry_above_staleness).contains("share expiry reconciler period <= S fails")
        );
    }

    #[test]
    fn fixed_constants_and_bucket_count_rule() {
        assert_eq!(
            (
                FEED_PARTITIONS,
                JOURNAL_SHARDS,
                FOLDER_ENTRIES_PRESPLIT_TABLETS
            ),
            (64, 64, 12)
        );
        let default_cap = Policy::default().get(PolicyKey::BucketCountCap);
        // 64 at 12 tablets (contract §11).
        assert_eq!(
            new_bucket_count(FOLDER_ENTRIES_PRESPLIT_TABLETS, default_cap),
            64
        );
        assert_eq!(new_bucket_count(1, default_cap), 4);
        assert_eq!(new_bucket_count(3, default_cap), 16);
        assert_eq!(new_bucket_count(100, default_cap), 64);
        assert_eq!(new_bucket_count(12, 2), 2);
        assert_eq!(new_bucket_count(12, 32), 32);
    }

    /// TL ruling 2026-12-17: `bucket_count_cap` must be a power of two, so B_new stays one.
    #[test]
    fn bucket_count_cap_must_be_a_power_of_two() {
        for accepted_cap in [2, 4, 8, 16, 32, 64] {
            let policy = Policy::default()
                .with_value(PolicyKey::BucketCountCap, accepted_cap)
                .unwrap();
            assert_eq!(policy.get(PolicyKey::BucketCountCap), accepted_cap);
            let accepted_text = with_policy_lines(&format!("bucket_count_cap = {accepted_cap}"));
            assert!(
                Config::from_toml_str(&accepted_text).is_ok(),
                "{accepted_cap}"
            );
        }
        for refused_cap in [3, 6, 24, 48, 63] {
            assert!(
                Policy::default()
                    .with_value(PolicyKey::BucketCountCap, refused_cap)
                    .is_err(),
                "{refused_cap}"
            );
            let message = invalid(&with_policy_lines(&format!(
                "bucket_count_cap = {refused_cap}"
            )));
            assert!(message.contains("is not a power of two"), "{message}");
        }
    }

    /// Owner decision D1 (2026-12-17): H, L_p and T_t are settings with derived defaults, and
    /// check-config enforces the §2.3 and §2.5 inequalities on explicit values.
    #[test]
    fn sampling_lag_and_takeover_settings_follow_their_defaults_and_inequalities() {
        // Derived defaults follow the policies they come from while unset.
        let faster_heartbeat = Policy::default()
            .with_value(PolicyKey::HeartbeatIntervalMs, 100)
            .unwrap()
            .with_value(PolicyKey::RevocationStalenessMs, 3_000)
            .unwrap();
        assert_eq!(faster_heartbeat.takeover_delay_ms(), 500);
        assert_eq!(faster_heartbeat.projection_lag_bound_ms(), 1_500);
        assert_eq!(faster_heartbeat.tenant_sampling_interval_ms(), 500);
        // H gives way when S or L_p leaves less room, so the defaults fit at every S.
        for (staleness, expected) in [(1_000, 400), (1_199, 500), (1_200, 500), (30_000, 500)] {
            let policy = Policy::default()
                .with_value(PolicyKey::RevocationStalenessMs, staleness)
                .unwrap();
            assert_eq!(
                policy.tenant_sampling_interval_ms(),
                expected,
                "{staleness}"
            );
        }
        let long_lag = Policy::default()
            .with_value(PolicyKey::ProjectionLagBoundMs, 1_500)
            .unwrap();
        assert_eq!(long_lag.tenant_sampling_interval_ms(), 400);
        // Explicit values win over the derived defaults.
        let explicit = Policy::default()
            .with_value(PolicyKey::TakeoverDelayMs, 700)
            .unwrap()
            .with_value(PolicyKey::ProjectionLagBoundMs, 750)
            .unwrap()
            .with_value(PolicyKey::TenantSamplingIntervalMs, 250)
            .unwrap();
        assert_eq!(explicit.takeover_delay_ms(), 700);
        assert_eq!(explicit.projection_lag_bound_ms(), 750);
        assert_eq!(explicit.tenant_sampling_interval_ms(), 250);
        assert!(explicit.timing_constraint_violations().is_empty());

        // T_t below h + p + q + m (650 ms at the defaults) is refused.
        let takeover_too_short = invalid(&with_policy_lines("takeover_delay_ms = 600"));
        assert!(
            takeover_too_short.contains("T_t >= h + p + q + m fails"),
            "{takeover_too_short}"
        );
        // A long T_t breaks 3q + T_t + c + p < S.
        let takeover_too_long = invalid(&with_policy_lines("takeover_delay_ms = 1500"));
        assert!(
            takeover_too_long.contains("3q + T_t + c + p < S fails"),
            "{takeover_too_long}"
        );
        // L_p >= h + p + 3q (750 ms at the defaults), or a live updater would look stopped.
        let lag_too_short = invalid(&with_policy_lines("projection_lag_bound_ms = 749"));
        assert!(
            lag_too_short.contains("L_p >= h + p + 3q fails: 749 ms < 750 ms"),
            "{lag_too_short}"
        );
        // H + L_p <= S - q: at S = 2000 and q = 100 the sum may reach 1900 ms.
        let lag_at_limit = with_policy_lines(
            "tenant_sampling_interval_ms = 400
projection_lag_bound_ms = 1500",
        );
        assert!(Config::from_toml_str(&lag_at_limit).is_ok());
        let lag_over_limit = invalid(&with_policy_lines(
            "tenant_sampling_interval_ms = 401
projection_lag_bound_ms = 1500",
        ));
        assert!(
            lag_over_limit.contains("H + L_p <= S - q fails: 401 + 1500"),
            "{lag_over_limit}"
        );
    }

    #[test]
    fn write_deadline_default_follows_staleness() {
        for (revocation_staleness, expected_write_deadline) in
            [(1_000, 500), (1_500, 750), (2_000, 1_000), (30_000, 1_000)]
        {
            let policy = Policy::default()
                .with_value(PolicyKey::RevocationStalenessMs, revocation_staleness)
                .unwrap();
            assert_eq!(
                policy.get(PolicyKey::WriteDeadlineMs),
                expected_write_deadline
            );
        }
        let explicit = Policy::default()
            .with_value(PolicyKey::WriteDeadlineMs, 300)
            .unwrap()
            .with_value(PolicyKey::RevocationStalenessMs, 1_000)
            .unwrap();
        assert_eq!(explicit.get(PolicyKey::WriteDeadlineMs), 300);
    }

    #[test]
    fn policy_ranges_enforced() {
        let g = good();
        assert!(invalid(&g.replace("= 48", "= 1")).contains("outside the safe range"));
        assert!(invalid(&g.replace("= 48", "= 100000")).contains("outside the safe range"));
        assert!(invalid(&g.replace("= 48", "= \"48\"")).contains("must be an integer"));
    }

    #[test]
    fn malformed_and_semantic_errors() {
        let g = good();
        assert!(matches!(
            Config::from_toml_str("[node"),
            Err(ConfigError::Parse(_))
        ));
        assert!(
            invalid(&g.replace("roles = [\"api\"]", "roles = [\"api\", \"cook\"]"))
                .contains("unknown role")
        );
        assert!(
            invalid(&g.replace("roles = [\"api\"]", "roles = []")).contains("at least one role")
        );
        assert!(
            invalid(&g.replace("roles = [\"api\"]", "roles = [\"api\", \"api\"]"))
                .contains("duplicate role")
        );
        assert!(
            invalid(&g.replace("[domains.identity]", "[domains.idenity]"))
                .contains("unknown domain")
        );
        assert!(
            invalid(&g.replace("postgres://yugabyte@", "mysql://yugabyte@"))
                .contains("postgres://")
        );
        assert!(invalid(&g.replace("127.0.0.1:9090", "127.0.0.1:8080")).contains("must differ"));
        assert!(invalid(&g.replace("cs.example.test", "Bad_Domain")).contains("deployment_domain"));
        assert!(
            invalid(&g.replace("max_connections = 4", "max_connections = 0"))
                .contains("max_connections")
        );
        // node id must be UUIDv7
        // a fixed UUIDv4; a random 128-bit value would be a valid v7 one time in 64
        let v4 = "1b4e28ba-2fa1-41d2-883f-0016d3cca427";
        let t = g.replacen("id = \"", &format!("id = \"{v4}\"\n#"), 1);
        assert!(invalid(&t).contains("node.id"));
        // multiple errors reported together
        let multi = g
            .replace("roles = [\"api\"]", "roles = [\"x\"]")
            .replace("[domains.identity]", "[domains.nope]");
        let m = invalid(&multi);
        assert!(
            m.contains("unknown role") && m.contains("unknown domain"),
            "{m}"
        );
    }

    #[test]
    fn parse_errors_do_not_echo_secrets() {
        // A type error on the url line must not print the url.
        let g = good().replace(
            "url = \"postgres://yugabyte:hunter2@localhost:5433/cs_identity\"",
            "url = \"postgres://yugabyte:hunter2@localhost:5433/cs_identity\"\nurl2 = 1",
        );
        let e = invalid(&g);
        assert!(!e.contains("hunter2"), "{e}");
    }

    /// `[notifier]` (M1 contract §4, rev 13; [R7]).
    #[test]
    fn notifier_section() {
        let g = good();
        assert!(Config::from_toml_str(&g).unwrap().notifier.is_none());
        let smtp = |extra: &str| {
            format!(
                "{g}\n[notifier]\nkind = \"smtp\"\n[notifier.smtp]\nhost = \"smtp.example.com\"\nport = 587\ntls = \"starttls\"\nfrom = \"Cloud System <no-reply@example.com>\"\n{extra}"
            )
        };
        let c = Config::from_toml_str(&smtp("username = \"relay\"\npassword = \"pw-s3cr3t\"\n"))
            .unwrap();
        let s = c.notifier.as_ref().unwrap().smtp.as_ref().unwrap();
        assert_eq!((s.port, s.tls), (587, SmtpTls::Starttls));
        assert!(!format!("{c:?}").contains("pw-s3cr3t"));
        assert!(c.check_profile(false).is_ok());
        // both-or-neither credentials
        assert!(invalid(&smtp("username = \"relay\"\n")).contains("together"));
        assert!(invalid(&smtp("password = \"pw\"\n")).contains("together"));
        // tls = none only for loopback hosts
        let none = smtp("").replace("tls = \"starttls\"", "tls = \"none\"");
        assert!(invalid(&none).contains("loopback"));
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            let doc = none.replace("smtp.example.com", host);
            assert!(Config::from_toml_str(&doc).is_ok(), "{host}");
        }
        assert!(invalid(&smtp("").replace("port = 587", "port = 0")).contains("port"));
        assert!(
            invalid(&smtp("").replace("Cloud System <no-reply@example.com>", "nobody"))
                .contains("from")
        );
        assert!(invalid(&smtp("").replace("smtp.example.com", "bad host")).contains("host"));
        assert!(invalid(&smtp("timeout = 1\n")).contains("unknown field"));
        assert!(invalid(&format!("{g}\n[notifier]\nkind = \"smtp\"\n")).contains("notifier.smtp"));
        assert!(
            invalid(&format!("{g}\n[notifier]\nkind = \"carrier_pigeon\"\n"))
                .contains("unknown variant")
        );
        // [R7] dev_log: accepted by the parser, refused by the profile check without --dev
        let dev = Config::from_toml_str(&format!("{g}\n[notifier]\nkind = \"dev_log\"\n")).unwrap();
        let e = dev.check_profile(false).unwrap_err().to_string();
        assert!(e.contains("--dev"), "{e}");
        // With --dev the notifier is fine; what is left is about the control role.
        let left = dev.check_profile(true).unwrap_err().to_string();
        assert!(
            !left.contains("dev_log") && left.contains("cluster.id"),
            "{left}"
        );
        assert!(invalid(&format!("{}\n[notifier]\nkind = \"dev_log\"\n[notifier.smtp]\nhost = \"h\"\nport = 25\ntls = \"tls\"\nfrom = \"a@b\"\n", g)).contains("not allowed"));
    }

    #[test]
    fn the_control_role_names_everything_it_lacks() {
        let control = good().replace("roles = [\"api\"]", "roles = [\"control\"]");
        let config = Config::from_toml_str(&control).unwrap();
        let message = config.check_profile(false).unwrap_err().to_string();
        for missing in [
            "domains.resources",
            "domains.authz",
            "cluster.id",
            "control.sources",
        ] {
            assert!(message.contains(missing), "{missing}: {message}");
        }
        assert!(!message.contains("domains.identity"), "{message}");

        let url = "url = \"postgres://u@localhost:5433/x\"";
        let complete = format!(
            "{control}\n[domains.resources]\n{url}\n[domains.authz]\n{url}\n\
             [cluster]\nid = \"0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b\"\n"
        );
        // The updater's own database users are optional in development only.
        let dev = Config::from_toml_str(&complete).unwrap();
        dev.check_profile(true).unwrap();
        assert!(dev.check_profile(false).is_err());
        let user = |name: &str| {
            format!("[control.{name}.identity]\n{url}\n[control.{name}.resources]\n{url}\n")
        };
        // One of the two users is not enough.
        let one = format!("{complete}{}", user("sources"));
        assert!(invalid(&one).contains("reconcilers"));
        let sources = user("sources") + &user("reconcilers");
        let config = Config::from_toml_str(&format!("{complete}{sources}")).unwrap();
        config.check_profile(false).unwrap();
        // Functions that are not built cannot be configured (M2 contract §0.2).
        let placement = format!("{complete}{sources}[control.placement]\n");
        assert!(invalid(&placement).contains("unknown field"));
    }

    #[test]
    fn an_api_process_with_an_authz_domain_names_everything_it_lacks() {
        // Without an authz domain it takes no decisions.
        let plain = Config::from_toml_str(&good()).unwrap();
        plain.check_profile(false).unwrap();
        let url = "url = \"postgres://u@localhost:5433/x\"";
        let operations =
            "[domains.operations]\nurl = \"postgres://yugabyte@localhost:5433/cs_operations\"\n";
        let without = good().replace(operations, "");
        let authz = format!("{without}\n[domains.authz]\n{url}\n");
        let config = Config::from_toml_str(&authz).unwrap();
        let message = config.check_profile(false).unwrap_err().to_string();
        for missing in ["domains.resources", "domains.operations", "cluster.id"] {
            assert!(message.contains(missing), "{missing}: {message}");
        }
        let complete = format!(
            "{authz}[domains.resources]\n{url}\n[domains.operations]\n{url}\n\
             [cluster]\nid = \"0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b\"\n"
        );
        let config = Config::from_toml_str(&complete).unwrap();
        config.check_profile(false).unwrap();
    }

    #[test]
    fn dev_runs_control_with_api() {
        let api = Config::from_toml_str(&good()).unwrap();
        assert!(!api.effective_roles(false).contains(&Role::Control));
        assert!(api.effective_roles(true).contains(&Role::Control));
    }
}

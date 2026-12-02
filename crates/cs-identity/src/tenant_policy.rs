//! Tenant policy storage (M2 contract §8.2, §8.3, §12, §15; TL ruling rev 10 (5)).
//!
//! **Format:** `tenants.policy` (identity domain, M1 §1) holds one deterministic CBOR map with
//! text keys, versioned by the key `v` (= [`POLICY_DOC_VERSION`]). Values are integers (0/1 for
//! booleans), text (enumerations, wire names) or arrays of text. Absent keys take the default
//! of the policy table (§15). M1 documents (`{}` or `{"mfa_required": 0|1}`) are version-0
//! documents with the same keys and stay readable unchanged ([`crate::mfa::tenant_override`]
//! decodes through [`TenantPolicy::from_doc`]). Unknown keys are ignored on read and dropped on
//! the next write.
//!
//! **Ranges:** every value is validated against its erratum C13 range on write; values outside
//! the range are refused (`invalid_request` with a field error), never clamped.
//!
//! **Writes** are one identity transaction: CAS on `tenants.version` (optional
//! `expected_version` → `precondition_failed`), the new document, and the outbox event
//! `identity.tenant.policy_changed` ([`crate::events::TenantPolicyChanged`], partition key =
//! tenant) carrying the authorization-relevant values after the change and the changed keys.
//! The authz projector decides whether the change tightens (§6.5 [R4]); a tenant projection
//! rebuild re-reads this document from the identity snapshot (rev 10 (5)).

// Errors are the platform error (App. D) on the cold path.
#![allow(clippy::result_large_err)]

use crate::admin::{AdminError, AdminResult};
use crate::events::{AuthzPolicyValues, EVENT_VERSION, TENANT_POLICY_CHANGED, TenantPolicyChanged};
use cs_common::error::{Error, ErrorCode, FieldError};
use cs_common::id::TenantId;
use cs_db::outbox::{NewEvent, Outbox, OutboxPosition};
use cs_db::{DbError, DomainPool, DomainTx};
use serde::{Deserialize, Serialize};

/// Version of the policy document written by this module.
pub const POLICY_DOC_VERSION: i64 = 1;
/// Maximum size of the document (`tenants.policy` CHECK).
pub const MAX_DOC_BYTES: usize = 65_536;
/// At most this many guest domains (§15 [R22]).
pub const MAX_GUEST_DOMAINS: usize = 100;

/// Link sharing: the maximum link audience (§8.3, §15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkSharing {
    Disabled,
    Tenant,
    Anyone,
}

impl LinkSharing {
    pub const fn as_str(self) -> &'static str {
        match self {
            LinkSharing::Disabled => "disabled",
            LinkSharing::Tenant => "tenant",
            LinkSharing::Anyone => "anyone",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Disabled, Self::Tenant, Self::Anyone]
            .into_iter()
            .find(|v| v.as_str() == s)
    }

    /// Whether a link of `audience` (`tenant` / `anyone`) is permitted.
    pub fn permits(self, audience: &str) -> bool {
        match self {
            LinkSharing::Disabled => false,
            LinkSharing::Tenant => audience == "tenant",
            LinkSharing::Anyone => matches!(audience, "tenant" | "anyone"),
        }
    }
}

/// External sharing (§8.2, [OP-3]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalSharing {
    Disabled,
    RequiresApproval,
    Allowed,
}

impl ExternalSharing {
    pub const fn as_str(self) -> &'static str {
        match self {
            ExternalSharing::Disabled => "disabled",
            ExternalSharing::RequiresApproval => "requires_approval",
            ExternalSharing::Allowed => "allowed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Disabled, Self::RequiresApproval, Self::Allowed]
            .into_iter()
            .find(|v| v.as_str() == s)
    }
}

/// The typed tenant policy (defaults per §15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantPolicy {
    pub link_sharing: LinkSharing,
    pub external_sharing: ExternalSharing,
    pub members_create_shared_spaces: bool,
    pub guest_personal_space: bool,
    /// Lower-case domains; empty = any domain.
    pub guest_domains_allowlist: Vec<String>,
    /// Days after which invited guests without shares are disabled (1–365, default 30).
    pub guest_invite_gc_days: u32,
    /// Link-resolve rate limit per link per minute (3–100, default 10).
    pub link_resolve_per_link_per_min: u32,
    /// Link-resolve rate limit per source per minute (10–1000, default 60).
    pub link_resolve_per_source_per_min: u32,
    /// M1 tenant override of `mfa_required`; `None` = deployment default.
    pub mfa_required: Option<bool>,
}

impl Default for TenantPolicy {
    fn default() -> Self {
        Self {
            link_sharing: LinkSharing::Tenant,
            external_sharing: ExternalSharing::Disabled,
            members_create_shared_spaces: true,
            guest_personal_space: false,
            guest_domains_allowlist: Vec::new(),
            guest_invite_gc_days: 30,
            link_resolve_per_link_per_min: 10,
            link_resolve_per_source_per_min: 60,
            mfa_required: None,
        }
    }
}

/// The stored document (every key optional; absent = default).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Doc {
    #[serde(skip_serializing_if = "Option::is_none")]
    v: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    link_sharing: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    external_sharing: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    members_create_shared_spaces: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    guest_personal_space: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    guest_domains_allowlist: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    guest_invite_gc_days: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    link_resolve_per_link_per_min: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    link_resolve_per_source_per_min: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mfa_required: Option<i64>,
}

fn field(pointer: &str, detail: impl Into<String>) -> Error {
    let detail = detail.into();
    Error::new(ErrorCode::InvalidRequest)
        .with_detail(detail.clone())
        .with_field_error(FieldError {
            pointer: pointer.to_owned(),
            code: "policy_out_of_range".to_owned(),
            detail,
        })
}

fn range(name: &str, v: i64, lo: i64, hi: i64) -> Result<u32, Error> {
    if (lo..=hi).contains(&v) {
        u32::try_from(v).map_err(|_| field(&format!("/{name}"), "out of range"))
    } else {
        Err(field(
            &format!("/{name}"),
            format!("{name} = {v} is outside its safe range {lo}..={hi}"),
        ))
    }
}

fn flag(name: &str, v: i64) -> Result<bool, Error> {
    match v {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(field(&format!("/{name}"), format!("{name} must be 0 or 1"))),
    }
}

/// Normalize and validate one allowlist domain (lower-case LDH labels, ≤ 253 bytes).
pub fn normalize_domain(d: &str) -> Option<String> {
    let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !d.is_empty()
        && d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    ok.then_some(d)
}

fn domains(v: &[String]) -> Result<Vec<String>, Error> {
    if v.len() > MAX_GUEST_DOMAINS {
        return Err(field(
            "/guest_domains_allowlist",
            format!("at most {MAX_GUEST_DOMAINS} domains"),
        ));
    }
    let mut out = Vec::with_capacity(v.len());
    for d in v {
        let n = normalize_domain(d)
            .ok_or_else(|| field("/guest_domains_allowlist", "invalid domain name"))?;
        if !out.contains(&n) {
            out.push(n);
        }
    }
    out.sort();
    Ok(out)
}

impl TenantPolicy {
    /// Decode a stored document (M1 documents included). A value outside its range in a
    /// stored document is an `internal` error (the write path never stores one).
    pub fn from_doc(bytes: &[u8]) -> Result<Self, Error> {
        let d: Doc =
            cs_crypto::cbor::from_canonical(bytes, MAX_DOC_BYTES).map_err(Error::internal)?;
        let bad =
            |e: Error| Error::internal(std::io::Error::other(format!("stored tenant policy: {e}")));
        let mut p = TenantPolicy::default();
        if let Some(s) = d.link_sharing {
            p.link_sharing = LinkSharing::parse(&s)
                .ok_or_else(|| bad(field("/link_sharing", "unknown value")))?;
        }
        if let Some(s) = d.external_sharing {
            p.external_sharing = ExternalSharing::parse(&s)
                .ok_or_else(|| bad(field("/external_sharing", "unknown value")))?;
        }
        if let Some(v) = d.members_create_shared_spaces {
            p.members_create_shared_spaces =
                flag("members_create_shared_spaces", v).map_err(bad)?;
        }
        if let Some(v) = d.guest_personal_space {
            p.guest_personal_space = flag("guest_personal_space", v).map_err(bad)?;
        }
        if let Some(v) = d.guest_domains_allowlist {
            p.guest_domains_allowlist = domains(&v).map_err(bad)?;
        }
        if let Some(v) = d.guest_invite_gc_days {
            p.guest_invite_gc_days = range("guest_invite_gc_days", v, 1, 365).map_err(bad)?;
        }
        if let Some(v) = d.link_resolve_per_link_per_min {
            p.link_resolve_per_link_per_min =
                range("link_resolve_per_link_per_min", v, 3, 100).map_err(bad)?;
        }
        if let Some(v) = d.link_resolve_per_source_per_min {
            p.link_resolve_per_source_per_min =
                range("link_resolve_per_source_per_min", v, 10, 1000).map_err(bad)?;
        }
        // M1 semantics: a value other than 0/1 means "no override".
        p.mfa_required = match d.mfa_required {
            Some(0) => Some(false),
            Some(1) => Some(true),
            _ => None,
        };
        Ok(p)
    }

    /// Encode as a version-[`POLICY_DOC_VERSION`] document (every key written).
    pub fn to_doc(&self) -> Result<Vec<u8>, Error> {
        let d = Doc {
            v: Some(POLICY_DOC_VERSION),
            link_sharing: Some(self.link_sharing.as_str().to_owned()),
            external_sharing: Some(self.external_sharing.as_str().to_owned()),
            members_create_shared_spaces: Some(i64::from(self.members_create_shared_spaces)),
            guest_personal_space: Some(i64::from(self.guest_personal_space)),
            guest_domains_allowlist: Some(self.guest_domains_allowlist.clone()),
            guest_invite_gc_days: Some(i64::from(self.guest_invite_gc_days)),
            link_resolve_per_link_per_min: Some(i64::from(self.link_resolve_per_link_per_min)),
            link_resolve_per_source_per_min: Some(i64::from(self.link_resolve_per_source_per_min)),
            mfa_required: self.mfa_required.map(i64::from),
        };
        let b = cs_crypto::cbor::to_canonical(&d).map_err(Error::internal)?;
        if b.len() > MAX_DOC_BYTES {
            return Err(Error::internal(std::io::Error::other(
                "policy document too large",
            )));
        }
        Ok(b)
    }

    /// The values the authz projection holds (§6.5).
    pub fn authz_values(&self) -> AuthzPolicyValues {
        AuthzPolicyValues {
            link_sharing: self.link_sharing.as_str().to_owned(),
            external_sharing: self.external_sharing.as_str().to_owned(),
            members_create_shared_spaces: self.members_create_shared_spaces,
            guest_personal_space: self.guest_personal_space,
        }
    }

    /// Whether `email`'s domain may receive guest invitations (§8.2 allowlist).
    pub fn guest_domain_allowed(&self, email: &str) -> bool {
        if self.guest_domains_allowlist.is_empty() {
            return true;
        }
        let Some((_, domain)) = email.rsplit_once('@') else {
            return false;
        };
        let d = domain.to_ascii_lowercase();
        self.guest_domains_allowlist.contains(&d)
    }

    /// The JSON view of the admin API.
    pub fn to_json(&self, version: i64) -> serde_json::Value {
        serde_json::json!({
            "version": version,
            "link_sharing": self.link_sharing.as_str(),
            "external_sharing": self.external_sharing.as_str(),
            "members_create_shared_spaces": self.members_create_shared_spaces,
            "guest_personal_space": self.guest_personal_space,
            "guest_domains_allowlist": self.guest_domains_allowlist,
            "guest_invite_gc_days": self.guest_invite_gc_days,
            "link_resolve_per_link_per_min": self.link_resolve_per_link_per_min,
            "link_resolve_per_source_per_min": self.link_resolve_per_source_per_min,
            "mfa_required": self.mfa_required,
        })
    }
}

/// A partial update from the admin API (`PATCH /api/v2/admin/policies`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPatch {
    #[serde(default)]
    pub link_sharing: Option<String>,
    #[serde(default)]
    pub external_sharing: Option<String>,
    #[serde(default)]
    pub members_create_shared_spaces: Option<bool>,
    #[serde(default)]
    pub guest_personal_space: Option<bool>,
    #[serde(default)]
    pub guest_domains_allowlist: Option<Vec<String>>,
    #[serde(default)]
    pub guest_invite_gc_days: Option<i64>,
    #[serde(default)]
    pub link_resolve_per_link_per_min: Option<i64>,
    #[serde(default)]
    pub link_resolve_per_source_per_min: Option<i64>,
    /// `Some(None)` clears the override (JSON `null`).
    #[serde(default, deserialize_with = "nullable")]
    pub mfa_required: Option<Option<bool>>,
}

fn nullable<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<bool>>, D::Error> {
    Option::<bool>::deserialize(d).map(Some)
}

impl PolicyPatch {
    /// Apply to `base` with range validation. Returns the new policy and the changed keys.
    pub fn apply(&self, base: &TenantPolicy) -> Result<(TenantPolicy, Vec<String>), Error> {
        let mut p = base.clone();
        if let Some(s) = &self.link_sharing {
            p.link_sharing = LinkSharing::parse(s)
                .ok_or_else(|| field("/link_sharing", "must be disabled, tenant or anyone"))?;
        }
        if let Some(s) = &self.external_sharing {
            p.external_sharing = ExternalSharing::parse(s).ok_or_else(|| {
                field(
                    "/external_sharing",
                    "must be disabled, requires_approval or allowed",
                )
            })?;
        }
        if let Some(v) = self.members_create_shared_spaces {
            p.members_create_shared_spaces = v;
        }
        if let Some(v) = self.guest_personal_space {
            p.guest_personal_space = v;
        }
        if let Some(v) = &self.guest_domains_allowlist {
            p.guest_domains_allowlist = domains(v)?;
        }
        if let Some(v) = self.guest_invite_gc_days {
            p.guest_invite_gc_days = range("guest_invite_gc_days", v, 1, 365)?;
        }
        if let Some(v) = self.link_resolve_per_link_per_min {
            p.link_resolve_per_link_per_min = range("link_resolve_per_link_per_min", v, 3, 100)?;
        }
        if let Some(v) = self.link_resolve_per_source_per_min {
            p.link_resolve_per_source_per_min =
                range("link_resolve_per_source_per_min", v, 10, 1000)?;
        }
        if let Some(v) = self.mfa_required {
            p.mfa_required = v;
        }
        let mut changed = Vec::new();
        let mut ch = |k: &str, c: bool| {
            if c {
                changed.push(k.to_owned());
            }
        };
        ch("link_sharing", p.link_sharing != base.link_sharing);
        ch(
            "external_sharing",
            p.external_sharing != base.external_sharing,
        );
        ch(
            "members_create_shared_spaces",
            p.members_create_shared_spaces != base.members_create_shared_spaces,
        );
        ch(
            "guest_personal_space",
            p.guest_personal_space != base.guest_personal_space,
        );
        ch(
            "guest_domains_allowlist",
            p.guest_domains_allowlist != base.guest_domains_allowlist,
        );
        ch(
            "guest_invite_gc_days",
            p.guest_invite_gc_days != base.guest_invite_gc_days,
        );
        ch(
            "link_resolve_per_link_per_min",
            p.link_resolve_per_link_per_min != base.link_resolve_per_link_per_min,
        );
        ch(
            "link_resolve_per_source_per_min",
            p.link_resolve_per_source_per_min != base.link_resolve_per_source_per_min,
        );
        ch("mfa_required", p.mfa_required != base.mfa_required);
        Ok((p, changed))
    }
}

/// A committed policy change.
#[derive(Debug, Clone)]
pub struct PolicyUpdated {
    pub policy: TenantPolicy,
    /// `tenants.version` after the change.
    pub version: i64,
    pub changed_keys: Vec<String>,
    /// `None` when nothing changed (no write, no event).
    pub event: Option<OutboxPosition>,
}

/// Read the tenant's policy and `tenants.version` inside `tx`.
pub async fn read_in_tx(
    tx: &mut DomainTx,
    tenant: TenantId,
    lock: bool,
) -> Result<Option<(TenantPolicy, i64)>, DbError> {
    let sql = if lock {
        "SELECT policy, version FROM tenants WHERE tenant_id = $1 FOR UPDATE"
    } else {
        "SELECT policy, version FROM tenants WHERE tenant_id = $1"
    };
    let row: Option<(Vec<u8>, i64)> = sqlx::query_as(sql)
        .bind(tenant.as_uuid())
        .fetch_optional(tx.conn())
        .await?;
    match row {
        None => Ok(None),
        Some((doc, v)) => Ok(Some((
            TenantPolicy::from_doc(&doc).map_err(DbError::app)?,
            v,
        ))),
    }
}

/// Tenant policy store over the identity pool.
#[derive(Debug, Clone)]
pub struct PolicyStore {
    pool: DomainPool,
}

impl PolicyStore {
    pub fn new(pool: DomainPool) -> Self {
        Self { pool }
    }

    /// The tenant's policy and version (`not_found` for an unknown tenant).
    pub async fn get(&self, tenant: TenantId) -> AdminResult<(TenantPolicy, i64)> {
        let r = self
            .pool
            .read_snapshot(move |tx| Box::pin(async move { read_in_tx(tx, tenant, false).await }))
            .await?;
        r.ok_or_else(|| AdminError::from(Error::new(ErrorCode::NotFound)))
    }

    /// Apply `patch` (one identity transaction; see the module docs). `via` names the caller
    /// (`admin_api`, `cli`).
    pub async fn update(
        &self,
        tenant: TenantId,
        patch: &PolicyPatch,
        expected_version: Option<i64>,
        via: &str,
    ) -> AdminResult<PolicyUpdated> {
        let patch = patch.clone();
        let via = via.to_owned();
        let r = self
            .pool
            .transaction(move |tx| {
                let (patch, via) = (patch.clone(), via.clone());
                Box::pin(async move {
                    let Some((base, version)) = read_in_tx(tx, tenant, true).await? else {
                        return Err(DbError::app(Error::new(ErrorCode::NotFound)));
                    };
                    if expected_version.is_some_and(|e| e != version) {
                        return Err(DbError::app(
                            Error::new(ErrorCode::PreconditionFailed)
                                .with_detail("The tenant policy changed; reload and retry."),
                        ));
                    }
                    let (p, changed) = patch.apply(&base).map_err(DbError::app)?;
                    if changed.is_empty() {
                        return Ok(PolicyUpdated {
                            policy: p,
                            version,
                            changed_keys: changed,
                            event: None,
                        });
                    }
                    let doc = p.to_doc().map_err(DbError::app)?;
                    let new_version: i64 = sqlx::query_scalar(
                        "UPDATE tenants SET policy = $2, version = version + 1, updated_at = now() \
                         WHERE tenant_id = $1 AND version = $3 RETURNING version",
                    )
                    .bind(tenant.as_uuid())
                    .bind(&doc)
                    .bind(version)
                    .fetch_one(tx.conn())
                    .await?;
                    let ev = Outbox::append(
                        tx,
                        NewEvent {
                            tenant_id: Some(tenant),
                            event_type: TENANT_POLICY_CHANGED,
                            event_version: EVENT_VERSION,
                            partition_key: tenant.into_uuid(),
                            payload: &TenantPolicyChanged {
                                tenant_id: tenant,
                                version: new_version,
                                values: p.authz_values(),
                                changed_keys: changed.clone(),
                                via,
                            },
                        },
                    )
                    .await?;
                    Ok(PolicyUpdated {
                        policy: p,
                        version: new_version,
                        changed_keys: changed,
                        event: Some(ev),
                    })
                })
            })
            .await?;
        Ok(r)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn m1_documents_read_with_defaults() {
        let empty = cs_crypto::cbor::to_canonical(&BTreeMap::<String, i64>::new()).unwrap();
        assert_eq!(
            TenantPolicy::from_doc(&empty).unwrap(),
            TenantPolicy::default()
        );
        let mut m = BTreeMap::new();
        m.insert("mfa_required".to_owned(), 1i64);
        let b = cs_crypto::cbor::to_canonical(&m).unwrap();
        let p = TenantPolicy::from_doc(&b).unwrap();
        assert_eq!(p.mfa_required, Some(true));
        assert_eq!(p.link_sharing, LinkSharing::Tenant);
    }

    #[test]
    fn roundtrip_and_ranges() {
        let base = TenantPolicy::default();
        let patch = PolicyPatch {
            link_sharing: Some("anyone".into()),
            guest_domains_allowlist: Some(vec!["Example.ORG".into(), "example.org".into()]),
            mfa_required: Some(Some(false)),
            ..Default::default()
        };
        let (p, changed) = patch.apply(&base).unwrap();
        assert_eq!(p.guest_domains_allowlist, vec!["example.org".to_owned()]);
        assert_eq!(
            changed,
            vec!["link_sharing", "guest_domains_allowlist", "mfa_required"]
        );
        let doc = p.to_doc().unwrap();
        assert_eq!(TenantPolicy::from_doc(&doc).unwrap(), p);
        assert_eq!(crate::mfa::tenant_override(&doc), Some(false));
        assert!(p.guest_domain_allowed("a@EXAMPLE.org"));
        assert!(!p.guest_domain_allowed("a@other.org"));
        for bad in [
            PolicyPatch {
                guest_invite_gc_days: Some(0),
                ..Default::default()
            },
            PolicyPatch {
                link_resolve_per_link_per_min: Some(101),
                ..Default::default()
            },
            PolicyPatch {
                link_resolve_per_source_per_min: Some(9),
                ..Default::default()
            },
            PolicyPatch {
                link_sharing: Some("everyone".into()),
                ..Default::default()
            },
            PolicyPatch {
                guest_domains_allowlist: Some(vec!["not a domain".into()]),
                ..Default::default()
            },
            PolicyPatch {
                guest_domains_allowlist: Some((0..101).map(|i| format!("d{i}.example")).collect()),
                ..Default::default()
            },
        ] {
            assert!(bad.apply(&base).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn link_audience_permission() {
        assert!(!LinkSharing::Disabled.permits("tenant"));
        assert!(LinkSharing::Tenant.permits("tenant"));
        assert!(!LinkSharing::Tenant.permits("anyone"));
        assert!(LinkSharing::Anyone.permits("anyone"));
    }
}

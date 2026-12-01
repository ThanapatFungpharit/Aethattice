//! Identity outbox payloads added for M2 (M1 contract rev 17 §17 (c); M2 contract §9, §11.1,
//! §12; TL ruling M2 rev 7 Q2). `identity.setup_link.completed` is emitted by `register/finish`
//! with a setup link (slice B4a); the others arrive with slice B4b (admin HTTP API).
//! Deterministic CBOR, event_version 1, partition key = the subject user (tenant for policy
//! changes). No secrets in any payload.
//!
//! M1 already emits `identity.tenant.created`, `identity.user.created|updated`,
//! `identity.group.created|membership_changed`, `identity.setup_link.issued`,
//! `identity.session.revoked`, `identity.credentials.changed` and `identity.recovery.*` with
//! private payload structs in their modules. M1 §1 lists `identity.user.disabled`, which no M1
//! code emits; its payload is defined here.

use cs_common::id::{TenantId, UserId};
use serde::{Deserialize, Serialize};

/// Version of every payload in this module.
pub const EVENT_VERSION: i32 = 1;
/// Maximum payload size accepted by [`decode`].
pub const MAX_EVENT_BYTES: usize = 64 * 1024;

pub const USER_DISABLED: &str = "identity.user.disabled";
pub const USER_ENABLED: &str = "identity.user.enabled";
pub const TENANT_POLICY_CHANGED: &str = "identity.tenant.policy_changed";
pub const SETUP_LINK_COMPLETED: &str = "identity.setup_link.completed";

/// `identity.user.disabled`: `status` is `disabled`; `version` is the user row version after
/// the change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDisabled {
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub status: String,
    pub version: i64,
    pub via: String,
}

/// `identity.user.enabled`: `status` is the status after the change (`active`, or `invited`
/// for a user that never completed setup).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserEnabled {
    pub tenant_id: TenantId,
    pub user_id: UserId,
    pub status: String,
    pub version: i64,
    pub via: String,
}

/// The authorization-relevant tenant policy values after a change (M2 contract §6.5, §8.2,
/// §8.3, §2.3). Values use the policy's wire names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthzPolicyValues {
    /// `disabled` | `tenant` | `anyone`.
    pub link_sharing: String,
    /// `disabled` | `requires_approval` | `allowed`.
    pub external_sharing: String,
    pub members_create_shared_spaces: bool,
    pub guest_personal_space: bool,
}

/// `identity.tenant.policy_changed` (M2 §12): the full authorization-relevant values after the
/// change plus the names of the keys that changed. The authz projector decides whether the
/// change tightens (§6.5 [R4]) by comparing with its projected values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantPolicyChanged {
    pub tenant_id: TenantId,
    /// `tenants.version` after the change.
    pub version: i64,
    pub values: AuthzPolicyValues,
    pub changed_keys: Vec<String>,
    pub via: String,
}

/// `identity.setup_link.completed` (M2 §11.1): the first-admin setup link was used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupLinkCompleted {
    pub tenant_id: TenantId,
    pub user_id: UserId,
    /// `first_admin`.
    pub purpose: String,
    pub via: String,
}

/// Decode a payload of this module (`event_version` must be [`EVENT_VERSION`]).
pub fn decode<T: serde::de::DeserializeOwned>(
    event_version: i32,
    payload: &[u8],
) -> Result<T, String> {
    if event_version != EVENT_VERSION {
        return Err(format!(
            "unsupported identity event version {event_version}"
        ));
    }
    cs_crypto::cbor::from_canonical(payload, MAX_EVENT_BYTES).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payloads_roundtrip() {
        let t = TenantId::generate().unwrap();
        let u = UserId::generate().unwrap();
        let d = UserDisabled {
            tenant_id: t,
            user_id: u,
            status: "disabled".into(),
            version: 3,
            via: "admin_api".into(),
        };
        let b = cs_crypto::cbor::to_canonical(&d).unwrap();
        assert_eq!(decode::<UserDisabled>(1, &b).unwrap(), d);
        assert!(decode::<UserDisabled>(2, &b).is_err());
        let p = TenantPolicyChanged {
            tenant_id: t,
            version: 2,
            values: AuthzPolicyValues {
                link_sharing: "disabled".into(),
                external_sharing: "disabled".into(),
                members_create_shared_spaces: true,
                guest_personal_space: false,
            },
            changed_keys: vec!["link_sharing".into()],
            via: "admin_api".into(),
        };
        let b = cs_crypto::cbor::to_canonical(&p).unwrap();
        assert_eq!(decode::<TenantPolicyChanged>(1, &b).unwrap(), p);
        let s = SetupLinkCompleted {
            tenant_id: t,
            user_id: u,
            purpose: "first_admin".into(),
            via: "setup_link".into(),
        };
        let b = cs_crypto::cbor::to_canonical(&s).unwrap();
        assert_eq!(decode::<SetupLinkCompleted>(1, &b).unwrap(), s);
        let e = UserEnabled {
            tenant_id: t,
            user_id: u,
            status: "active".into(),
            version: 4,
            via: "admin_api".into(),
        };
        let b = cs_crypto::cbor::to_canonical(&e).unwrap();
        assert_eq!(decode::<UserEnabled>(1, &b).unwrap(), e);
    }
}

//! Identity domain: tenants, principals, OPAQUE, sessions, tokens, recovery.
//!
//! Spec: §5. Contract: `docs/contracts/M1-identity.md` (rev 9).
//!
//! M1 slices 1–2 (this crate so far):
//! - [`migrations`]: the identity-domain schema of contract §1.
//! - [`token`]: the `rt1.<tenant>.<random>` bearer format shared by refresh tokens, setup
//!   links and recovery grants (contract §3 `[R8]`).
//! - [`login`]: login-name normalization (re-exported from `cs-identity-wire`, rev 5).
//! - [`admin`]: tenant, user and group administration and first-administrator setup links,
//!   used only by the `cs admin` CLI in M1 (contract §0). Every action is one identity-domain
//!   transaction that writes an outbox event.
//!
//! - [`keys`]: OPAQUE server key material, envelope-encrypted under the KMS (rev 6).
//! - [`auth`]: OPAQUE registration (setup-link grant), login with unknown-account
//!   indistinguishability `[R3]`, password reauth (rev 7), `/me`, refresh `[R1]`, logout `[R10]`.
//! - [`session`]: sessions and refresh-token rotation; [`jws`]: EdDSA access tokens and JWKS.
//! - [`http`]: the `/api/v2/auth/*` and `/api/v2/me` routes.
//! - [`dpop`]: DPoP proofs (rev 8: ES256/EdDSA, htm/htu/iat/ath/jkt), the shared replay store
//!   `[R6]` (Valkey, `dpop_jti` fallback, fail closed); binding of session, access tokens and
//!   refresh family in [`session`] / [`auth`].
//! - Step-up guard ([`auth::AuthService::require_step_up`], policy `step_up_window_secs`) and
//!   re-registration by a step-up session (rev 9: password change, KSF / key-version upgrade,
//!   `reregister` signal at login).
//!
//! - Slice 4 (rev 10/11): [`webauthn`] passkeys (webauthn-rs), [`mfa`] (second factor and
//!   the enrolment-only session), [`ceremony`] state, [`recovery`] (codes, request flows,
//!   [R5] completion in [`auth`]), [`ratelimit`] (Valkey, limit/N fallback), [`me`]
//!   (`/me/sessions`), [`notify`] (Notifier trait, SMTP relay, `[R7]` dev sink).
//!
//! Not yet: native (device-bound) refresh.

pub mod admin;
pub mod auth;
pub mod ceremony;
pub mod dpop;
pub mod events;
pub mod http;
pub mod idem;
pub mod invitations;
pub mod jws;
pub mod keys;
pub mod link_token;
pub mod manage;
pub mod me;
pub mod mfa;
pub mod notify;
pub mod ratelimit;
pub mod recovery;
pub use cs_identity_wire::login;
pub mod session;
pub mod tenant_policy;
pub mod token;
pub mod webauthn;
pub mod wire;

use cs_db::migrate::{MigrationError, MigrationSet};

/// Migrations of the identity domain owned by this crate (in addition to
/// `cs_db::migrate::common_migrations`).
pub fn migrations() -> Result<MigrationSet, MigrationError> {
    MigrationSet::from_files(&[
        (
            "0100_identity_core.expand.sql",
            include_str!("../migrations/identity/0100_identity_core.expand.sql"),
        ),
        (
            "0101_opaque_txns_keys.expand.sql",
            include_str!("../migrations/identity/0101_opaque_txns_keys.expand.sql"),
        ),
        (
            "0102_expiry_buckets.expand.sql",
            include_str!("../migrations/identity/0102_expiry_buckets.expand.sql"),
        ),
        (
            "0103_mfa_recovery_webauthn.expand.sql",
            include_str!("../migrations/identity/0103_mfa_recovery_webauthn.expand.sql"),
        ),
        (
            "0104_idempotency_secret_expiry.expand.sql",
            include_str!("../migrations/identity/0104_idempotency_secret_expiry.expand.sql"),
        ),
        (
            "0105_directory_invitations.expand.sql",
            include_str!("../migrations/identity/0105_directory_invitations.expand.sql"),
        ),
    ])
}

//! Link access tokens (M2 contract §8.3 [R6], M1 rev 17 (b)).
//!
//! JWS compact, `alg: EdDSA`, `typ: link+jwt`, signed with the separate KMS key `link-token`
//! (versioned), so a link token never verifies as an access token (`at+jwt`, key
//! `identity-access-token`) and vice versa: each verifier checks both its `typ` and its key
//! name. Claims: `iss`, `aud`, `tid`, `sub = link:<id>`, `lnk`, `scp = resource:<id>`, `iat`,
//! `exp` (≤ 600 s), `jti`, `cnf.jkt` when a DPoP proof was sent at resolve, and for
//! tenant-audience links `act = user:<id>`, `sid`, `sgen`. [`AuthService::authorize_link`]
//! checks that session exactly as M1 rev 14 checks access tokens, so sign-out or session
//! revocation ends link access too.

use crate::admin::{AdminError as AuthError, AdminResult as AuthResult};
use crate::auth::{AuthService, RequestCtx, unix_now};
use crate::jws::Confirmation;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cs_common::error::{Error, ErrorCode};
use cs_common::id::{TenantId, UserId};
use cs_crypto::sig::KeyId;
use cs_kms::{KeyPurpose, Kms, KmsError};
use ed25519_dalek::Signature;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

/// KMS key name of link tokens (separate from access tokens, [R6]).
pub const LINK_KEY_NAME: &str = "link-token";
/// JWS `typ` of link tokens.
pub const LINK_TYP: &str = "link+jwt";
/// Maximum lifetime (§8.3: `exp` ≤ 600 s).
pub const MAX_TTL_SECS: i64 = 600;
const MAX_TOKEN_BYTES: usize = 4096;

/// Link-token claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkClaims {
    pub iss: String,
    pub aud: String,
    pub tid: String,
    /// `link:<link_share_id>`.
    pub sub: String,
    /// The link share ID.
    pub lnk: String,
    /// `resource:<id>`.
    pub scp: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<Confirmation>,
    /// `user:<id>` for tenant-audience links.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sgen: Option<i64>,
}

impl LinkClaims {
    pub fn tenant(&self) -> Option<TenantId> {
        Uuid::parse_str(&self.tid)
            .ok()
            .and_then(|u| TenantId::from_uuid(u).ok())
    }

    pub fn link_id(&self) -> Option<Uuid> {
        Uuid::parse_str(&self.lnk).ok()
    }

    pub fn acting_user(&self) -> Option<UserId> {
        self.act
            .as_deref()
            .and_then(|a| a.strip_prefix("user:"))
            .and_then(|u| Uuid::parse_str(u).ok())
            .and_then(|u| UserId::from_uuid(u).ok())
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Header {
    alg: String,
    typ: String,
    kid: String,
}

/// Issues and verifies link tokens.
#[derive(Clone)]
pub struct LinkTokens {
    kms: Arc<dyn Kms>,
    iss: String,
    aud: String,
}

impl std::fmt::Debug for LinkTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkTokens")
            .field("iss", &self.iss)
            .finish()
    }
}

fn unauthenticated() -> AuthError {
    Error::new(ErrorCode::Unauthenticated)
        .with_detail("Invalid or expired access token.")
        .into()
}

fn kms_err(e: KmsError) -> AuthError {
    Error::new(ErrorCode::Unavailable)
        .with_detail("key management is unavailable")
        .with_cause(e)
        .into()
}

/// Whether a compact JWS names `typ: link+jwt` in its header (dispatch only; verification
/// is strict in each verifier).
pub fn is_link_token(token: &str) -> bool {
    let Some(h) = token.split('.').next() else {
        return false;
    };
    let Ok(b) = URL_SAFE_NO_PAD.decode(h) else {
        return false;
    };
    serde_json::from_slice::<serde_json::Value>(&b)
        .ok()
        .and_then(|v| v.get("typ").and_then(|t| t.as_str()).map(|t| t == LINK_TYP))
        .unwrap_or(false)
}

impl LinkTokens {
    /// Same `iss` / `aud` as access tokens (rev 6).
    pub fn new(kms: Arc<dyn Kms>, deployment_domain: &str) -> Self {
        Self {
            kms,
            iss: format!("https://{deployment_domain}"),
            aud: format!("https://{deployment_domain}/api/v2"),
        }
    }

    async fn current_key(&self) -> AuthResult<KeyId> {
        match self.kms.current(LINK_KEY_NAME).await {
            Ok(k) => Ok(k),
            Err(KmsError::UnknownKey(_)) => {
                match self
                    .kms
                    .generate_key(LINK_KEY_NAME, KeyPurpose::Signing)
                    .await
                {
                    Ok(k) => Ok(k),
                    Err(KmsError::KeyExists(_)) => {
                        self.kms.current(LINK_KEY_NAME).await.map_err(kms_err)
                    }
                    Err(e) => Err(kms_err(e)),
                }
            }
            Err(e) => Err(kms_err(e)),
        }
    }

    /// Sign `claims` (`iss` / `aud` set here; `exp` capped at `iat + 600`).
    pub async fn sign(&self, mut claims: LinkClaims) -> AuthResult<String> {
        claims.iss = self.iss.clone();
        claims.aud = self.aud.clone();
        claims.exp = claims.exp.min(claims.iat + MAX_TTL_SECS);
        let kid = self.current_key().await?;
        let header = Header {
            alg: "EdDSA".to_owned(),
            typ: LINK_TYP.to_owned(),
            kid: kid.to_string(),
        };
        let h = serde_json::to_vec(&header).map_err(Error::internal)?;
        let c = serde_json::to_vec(&claims).map_err(Error::internal)?;
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(h),
            URL_SAFE_NO_PAD.encode(c)
        );
        let sig = self
            .kms
            .sign(&kid, input.as_bytes())
            .await
            .map_err(kms_err)?;
        Ok(format!(
            "{input}.{}",
            URL_SAFE_NO_PAD.encode(sig.to_bytes())
        ))
    }

    /// Verify at `now`: only `EdDSA`, only `typ: link+jwt`, only versions of `link-token`,
    /// exact `iss` / `aud`, `exp` with 0 s leeway, `iat` ≤ now + 60 s. Everything else is
    /// `unauthenticated` (an unavailable KMS is `unavailable`).
    pub async fn verify(&self, token: &str, now: i64) -> AuthResult<LinkClaims> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(unauthenticated());
        }
        let mut parts = token.split('.');
        let (Some(h64), Some(c64), Some(s64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(unauthenticated());
        };
        let h = URL_SAFE_NO_PAD.decode(h64).map_err(|_| unauthenticated())?;
        let hv: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&h).map_err(|_| unauthenticated())?;
        if hv
            .keys()
            .any(|k| !matches!(k.as_str(), "alg" | "typ" | "kid"))
        {
            return Err(unauthenticated());
        }
        let header: Header = serde_json::from_slice(&h).map_err(|_| unauthenticated())?;
        if header.alg != "EdDSA" || header.typ != LINK_TYP {
            return Err(unauthenticated());
        }
        let kid: KeyId = header.kid.parse().map_err(|_| unauthenticated())?;
        if kid.name() != LINK_KEY_NAME {
            return Err(unauthenticated());
        }
        let vk = match self.kms.public_key(&kid).await {
            Ok(k) => k,
            Err(KmsError::UnknownKey(_)) | Err(KmsError::WrongPurpose { .. }) => {
                return Err(unauthenticated());
            }
            Err(e) => return Err(kms_err(e)),
        };
        let sig_b = URL_SAFE_NO_PAD.decode(s64).map_err(|_| unauthenticated())?;
        let sig_arr: [u8; 64] = sig_b.as_slice().try_into().map_err(|_| unauthenticated())?;
        let signing_input = &token[..h64.len() + 1 + c64.len()];
        vk.verify_strict(signing_input.as_bytes(), &Signature::from_bytes(&sig_arr))
            .map_err(|_| unauthenticated())?;
        let c = URL_SAFE_NO_PAD.decode(c64).map_err(|_| unauthenticated())?;
        let claims: LinkClaims = serde_json::from_slice(&c).map_err(|_| unauthenticated())?;
        if claims.iss != self.iss
            || claims.aud != self.aud
            || now >= claims.exp
            || claims.iat > now + crate::jws::MAX_IAT_SKEW_SECS
            || claims.exp - claims.iat > MAX_TTL_SECS
            || claims.sub != format!("link:{}", claims.lnk)
            || claims.tenant().is_none()
            || claims.link_id().is_none()
        {
            return Err(unauthenticated());
        }
        Ok(claims)
    }
}

impl AuthService {
    /// Authenticate a request carrying a link token (§8.3): signature and claims, then the
    /// acting user's session at `sgen` for tenant-audience links (M1 rev 14), then the DPoP
    /// binding when the token carries `cnf.jkt`.
    pub async fn authorize_link(
        &self,
        links: &LinkTokens,
        authorization: Option<&str>,
        ctx: &RequestCtx<'_>,
    ) -> AuthResult<LinkClaims> {
        let (scheme, token) = authorization
            .and_then(|v| v.split_once(' '))
            .map(|(s, t)| (s, t.trim()))
            .ok_or_else(unauthenticated)?;
        let claims = links.verify(token, unix_now()).await?;
        let tenant = claims.tenant().ok_or_else(unauthenticated)?;
        match (&claims.act, &claims.sid, claims.sgen) {
            (None, None, None) => {}
            (Some(_), Some(sid), Some(sgen)) => {
                let user = claims.acting_user().ok_or_else(unauthenticated)?;
                let sid = Uuid::parse_str(sid).map_err(|_| unauthenticated())?;
                let found: Option<i32> = self
                    .pool
                    .read_snapshot(move |tx| {
                        Box::pin(async move {
                            Ok(sqlx::query_scalar(
                                "SELECT 1 FROM sessions WHERE tenant_id = $1 AND session_id = $2 AND user_id = $3 \
                                   AND state = 'active' AND generation = $4",
                            )
                            .bind(tenant.as_uuid())
                            .bind(sid)
                            .bind(user.as_uuid())
                            .bind(sgen)
                            .fetch_optional(tx.conn())
                            .await?)
                        })
                    })
                    .await?;
                if found.is_none() {
                    return Err(unauthenticated());
                }
            }
            _ => return Err(unauthenticated()),
        }
        if scheme.eq_ignore_ascii_case("bearer") {
            return if claims.cnf.is_some() {
                Err(unauthenticated())
            } else {
                Ok(claims)
            };
        }
        if !scheme.eq_ignore_ascii_case("dpop") {
            return Err(unauthenticated());
        }
        let cnf = claims.cnf.as_ref().ok_or_else(unauthenticated)?;
        let proof = ctx.dpop.ok_or_else(unauthenticated)?;
        let v = crate::dpop::verify_proof(
            proof,
            ctx.method,
            &format!("{}{}", self.tokens.issuer(), ctx.path),
            Some(token),
            unix_now(),
        )?;
        if v.jkt_b64() != cnf.jkt {
            return Err(unauthenticated());
        }
        self.replay.require_fresh(tenant, &v).await?;
        Ok(claims)
    }

    /// The DPoP thumbprint of an optional proof on a request without a bound token (link
    /// resolve binds the link token to it, §8.3 `cnf.jkt`).
    pub async fn proof_jkt(
        &self,
        tenant: TenantId,
        ctx: &RequestCtx<'_>,
    ) -> AuthResult<Option<String>> {
        Ok(self
            .proof_without_token(tenant, ctx)
            .await?
            .map(|p| p.jkt_b64()))
    }
}

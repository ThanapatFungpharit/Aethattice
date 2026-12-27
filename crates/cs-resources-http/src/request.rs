//! What the handlers take from a request.

use crate::services::Services;
use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, OriginalUri, RawPathParams, Request};
use axum::http::header;
use axum::http::request::Parts;
use cs_api::{ApiError, body_bytes};
use cs_authz::decision::{LinkMember, Principal};
use cs_authz::listing::PageRequest;
use cs_common::error::{Error, ErrorCode, FieldError};
use cs_common::id::{PrincipalId, ResourceId, TenantId, UserId};
use cs_common::vector::ConsistencyVector;
use cs_db::idempotency::{IdempotencyScope, RequestDigest};
pub use cs_identity::http::Bearer;
use cs_identity::http::{IdemParts, bearer_of};
use cs_identity::idem::IdemRequest;
use cs_identity::jws::AccessClaims;
use cs_resources::fence::{Authority, Fence};
use cs_resources::folder::BucketingPolicy;
use cs_resources::hierarchy::WriteContext;
use serde::de::DeserializeOwned;
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const CONSISTENCY_HEADER: &str = "cs-consistency-token";

pub fn invalid(pointer: &str, code: &str, detail: &str) -> ApiError {
    let field = FieldError {
        pointer: pointer.to_owned(),
        code: code.to_owned(),
        detail: detail.to_owned(),
    };
    ApiError::new(
        Error::new(ErrorCode::InvalidRequest)
            .with_detail(detail.to_owned())
            .with_field_error(field),
    )
}

pub fn failed(code: ErrorCode) -> ApiError {
    ApiError::new(Error::new(code))
}

/// Who asks, and what the request says it depends on (§3.4).
#[derive(Debug, Clone)]
pub struct Caller {
    pub tenant: TenantId,
    principal: Principal,
    /// `None` for whoever opened a link share.
    claims: Option<AccessClaims>,
    pub context: ConsistencyVector,
}

/// A signed-in user.
#[derive(Debug, Clone, Copy)]
pub struct Member<'a> {
    pub user: UserId,
    pub session: Uuid,
    pub claims: &'a AccessClaims,
}

#[derive(Debug, Clone, Copy)]
pub struct Creator {
    pub user: PrincipalId,
    pub session: Uuid,
    /// The link share through which they act.
    pub link: Option<Uuid>,
}

impl Caller {
    pub fn principal(&self) -> Principal {
        self.principal
    }

    /// The user, or the link share.
    pub fn id(&self) -> Uuid {
        match self.principal {
            Principal::User { id, .. } | Principal::Link { share: id, .. } => id,
        }
    }

    /// Who is counted for limits and repeated requests: the member who opened a link, so that others
    /// with the same link do not matter to them. Those without an account are one per link (§5.2).
    pub fn accountable(&self) -> Uuid {
        match self.principal {
            Principal::Link {
                member: Some(member),
                ..
            } => member.user,
            _ => self.id(),
        }
    }

    /// Who becomes creator and owner of something new (owner decision N10): the user, also when they
    /// act through a link. Nobody without an account can.
    pub fn creator(&self) -> Result<Creator, ApiError> {
        let denied = || failed(ErrorCode::PermissionDenied);
        Ok(match self.principal {
            Principal::User { id, session } => Creator {
                user: PrincipalId::from_uuid(id).map_err(Error::internal)?,
                session: session.ok_or_else(denied)?,
                link: None,
            },
            Principal::Link { share, member } => {
                let member = member.ok_or_else(denied)?;
                Creator {
                    user: PrincipalId::from_uuid(member.user).map_err(Error::internal)?,
                    session: member.session,
                    link: Some(share),
                }
            }
        })
    }

    /// For what no link share allows, whatever its role.
    pub fn member(&self) -> Result<Member<'_>, ApiError> {
        let denied = || failed(ErrorCode::PermissionDenied);
        match (self.principal, &self.claims) {
            (Principal::User { id, session }, Some(claims)) => Ok(Member {
                user: UserId::from_uuid(id).map_err(Error::internal)?,
                session: session.ok_or_else(denied)?,
                claims,
            }),
            _ => Err(denied()),
        }
    }

    pub fn principal_id(&self) -> Result<PrincipalId, ApiError> {
        Ok(PrincipalId::from_uuid(self.id()).map_err(Error::internal)?)
    }

    /// What a repeated request must have in common with the first. A key counts for the member, but
    /// what they did themselves is not a repeat of the same request through a link, which has other
    /// rights, nor through another link (§5.3).
    pub fn digest(&self, idem: &IdemRequest) -> RequestDigest {
        let Principal::Link {
            share,
            member: Some(_),
        } = self.principal
        else {
            return idem.digest;
        };
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"cs/request-through-link/v1");
        hasher.update(share.as_bytes());
        hasher.update(&idem.digest);
        *hasher.finalize().as_bytes()
    }

    pub fn claim(&self, idem: &IdemRequest) -> Result<(IdempotencyScope, RequestDigest), ApiError> {
        Ok((self.scope(idem)?, self.digest(idem)))
    }

    fn scope(&self, idem: &IdemRequest) -> Result<IdempotencyScope, ApiError> {
        Ok(IdempotencyScope {
            tenant_id: self.tenant,
            principal_id: PrincipalId::from_uuid(self.accountable()).map_err(Error::internal)?,
            key: idem.key.clone(),
        })
    }

    pub fn page<'a>(&'a self, page_size: usize, cursor: Option<&'a str>) -> PageRequest<'a> {
        PageRequest {
            tenant: self.tenant,
            principal: self.principal(),
            page_size,
            cursor,
            context: &self.context,
        }
    }

    /// Who writes, for the transaction.
    pub fn writer(&self, services: &Services) -> Writer {
        Writer {
            tenant: self.tenant,
            actor: self.id(),
            member: match self.principal {
                Principal::Link { member, .. } => member.map(|member| member.user),
                Principal::User { .. } => None,
            },
            bucketing: services.bucketing,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Writer {
    pub tenant: TenantId,
    pub actor: Uuid,
    member: Option<Uuid>,
    bucketing: BucketingPolicy,
}

impl Writer {
    pub fn context(self, fence: &Fence) -> WriteContext<'_> {
        WriteContext {
            tenant: self.tenant,
            actor: Some(self.actor),
            member: self.member,
            bucketing: self.bucketing,
            authority: Authority::Decided(fence),
        }
    }
}

fn services_of(parts: &Parts) -> Result<Arc<Services>, ApiError> {
    let services = parts.extensions.get::<Arc<Services>>().cloned();
    services.ok_or_else(|| failed(ErrorCode::Internal))
}

impl<S: Send + Sync> FromRequestParts<S> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        let services = services_of(parts)?;
        let Ok(OriginalUri(uri)) = OriginalUri::from_request_parts(parts, state).await;
        let bearer = bearer_of(&services.auth, &parts.method, &uri, &parts.headers).await?;
        // A verified token holds valid IDs.
        let uuid = |text: &str| Uuid::parse_str(text).map_err(Error::internal);
        let (tid, principal, claims) = match bearer {
            Bearer::User(claims) => {
                let principal = Principal::User {
                    id: uuid(&claims.sub)?,
                    session: Some(uuid(&claims.sid)?),
                };
                (claims.tid.clone(), principal, Some(claims))
            }
            Bearer::Link(claims) => {
                let share = claims.sub.strip_prefix("link:").unwrap_or_default();
                let member = claims.member.as_ref().map(|member| {
                    Ok::<_, Error>(LinkMember {
                        user: uuid(&member.sub)?,
                        session: uuid(&member.sid)?,
                    })
                });
                let principal = Principal::Link {
                    share: uuid(share)?,
                    member: member.transpose()?,
                };
                (claims.tid, principal, None)
            }
        };
        let tenant: TenantId = tid.parse().map_err(Error::internal)?;
        // Here for all routes, also those that decide elsewhere or not at all (§2.5).
        services.decisions.admit(tenant).await?;
        let mut tokens = parts.headers.get_all(CONSISTENCY_HEADER).iter();
        let refused = || {
            invalid(
                "",
                "consistency_context_invalid",
                "Cs-Consistency-Token is not valid.",
            )
        };
        let context = match (tokens.next(), tokens.next()) {
            (None, _) => ConsistencyVector::new(),
            (Some(token), None) => {
                let token = token.to_str().map_err(|_| refused())?;
                let (Principal::User { id, .. } | Principal::Link { share: id, .. }) = principal;
                services.contexts.open(token, tenant, id).await?
            }
            _ => return Err(refused()),
        };
        Ok(Self {
            tenant,
            principal,
            claims,
            context,
        })
    }
}

/// The path parameters as resource IDs. Anything that is not an ID names nothing.
#[derive(Debug, Clone, Copy)]
pub struct Ids<const N: usize>(pub [Uuid; N]);

impl<const N: usize, S: Send + Sync> FromRequestParts<S> for Ids<N> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        let missing = || failed(ErrorCode::NotFound);
        let params = RawPathParams::from_request_parts(parts, state).await;
        let params = params.map_err(|_| missing())?;
        let ids = params.iter().map(|(_, value)| Uuid::parse_str(value));
        let ids: Vec<Uuid> = ids.collect::<Result<_, _>>().map_err(|_| missing())?;
        Ok(Self(ids.try_into().map_err(|_| missing())?))
    }
}

pub fn resource(id: Uuid) -> Result<ResourceId, ApiError> {
    ResourceId::from_uuid(id).map_err(|_| failed(ErrorCode::NotFound))
}

/// `If-Match: <version>`, in quotes or not.
#[derive(Debug, Clone, Copy)]
pub struct IfMatch(pub i64);

impl<S: Send + Sync> FromRequestParts<S> for IfMatch {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        let mut values = parts.headers.get_all(header::IF_MATCH).iter();
        let version = match (values.next(), values.next()) {
            (Some(value), None) => value.to_str().ok().and_then(version),
            _ => None,
        };
        version.map(Self).ok_or_else(|| {
            invalid(
                "",
                "if_match_required",
                "If-Match must hold the version of the resource.",
            )
        })
    }
}

fn version(text: &str) -> Option<i64> {
    let text = text.trim();
    let quoted = text.strip_prefix('"').and_then(|t| t.strip_suffix('"'));
    let digits = quoted.unwrap_or(text);
    let plain = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    plain.then(|| digits.parse().ok()).flatten()
}

/// The key of a saga write, which needs one (App. C rule C4).
pub fn require_key(idem: Option<IdemRequest>) -> Result<IdemRequest, ApiError> {
    idem.ok_or_else(|| {
        invalid(
            "",
            "idempotency_key_required",
            "This operation needs an Idempotency-Key header.",
        )
    })
}

/// A JSON body that may be missing.
#[derive(Debug)]
pub struct OptionalJson<T>(pub T, pub Option<IdemRequest>);

impl<T: DeserializeOwned + Default, S: Send + Sync> FromRequest<S> for OptionalJson<T> {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, ApiError> {
        let (bytes, idem) = body_of(request, state).await?;
        let Some(bytes) = bytes else {
            return Ok(Self(T::default(), idem.absent_body()?));
        };
        let value = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("", "invalid", "The body is not valid for this operation."))?;
        Ok(Self(value, idem.json_body(&bytes)?))
    }
}

/// A JSON body as it came, for a handler that makes its digest itself.
#[derive(Debug)]
pub struct RawJson(pub Zeroizing<Vec<u8>>, pub IdemParts);

impl<S: Send + Sync> FromRequest<S> for RawJson {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, ApiError> {
        let (bytes, idem) = body_of(request, state).await?;
        let bytes = bytes.ok_or_else(|| failed(ErrorCode::UnsupportedMediaType))?;
        Ok(Self(Zeroizing::new(bytes.to_vec()), idem))
    }
}

/// A JSON body, `None` when it is empty.
async fn body_of<S: Send + Sync>(
    request: Request,
    state: &S,
) -> Result<(Option<Bytes>, IdemParts), ApiError> {
    let (mut parts, body) = request.into_parts();
    let idem = IdemParts::from_request_parts(&mut parts, state).await?;
    let content_type = parts.headers.get(header::CONTENT_TYPE).cloned();
    let bytes = body_bytes(Request::from_parts(parts, body), state).await?;
    if bytes.is_empty() {
        return Ok((None, idem));
    }
    let content_type = content_type.as_ref().and_then(|v| v.to_str().ok());
    let media_type = content_type.and_then(|v| v.split(';').next());
    if !media_type.is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json")) {
        return Err(failed(ErrorCode::UnsupportedMediaType));
    }
    Ok((Some(bytes), idem))
}

#[cfg(test)]
mod tests {
    use super::version;

    #[test]
    fn if_match_takes_a_version_with_or_without_quotes() {
        assert_eq!(version("\"12\""), Some(12));
        assert_eq!(version(" 12 "), Some(12));
        for wrong in ["", "\"\"", "\"12", "W/\"12\"", "-1", "+1", "*", "1, 2"] {
            assert_eq!(version(wrong), None, "{wrong}");
        }
    }
}

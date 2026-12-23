//! Link shares (M2 contract §5.2, §8.4).

use crate::request::{Bearer, Caller, Ids, RawJson, failed, invalid, resource as resource_id};
use crate::resources::id_parameter;
use crate::services::Services;
use crate::sharing::{consistency_only, in_trash};
use crate::wire::{AudienceBody, LinkRole, LinkShareBody, ResourceBody, expiry, timestamp};
use crate::write::{Done, Outcome, json, with_token};
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use axum::extract::{Extension, OriginalUri};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cs_api::openapi::schemars::JsonSchema;
use cs_api::openapi::{
    Operation, Parameter, Response as RouteResponse, Route, Security, Timestamp, endpoint,
};
use cs_api::{ApiError, ApiState};
use cs_authz::decision::{LinkMember, Principal};
use cs_authz::listing::space_of;
use cs_authz::write::Need;
use cs_common::error::{Error, ErrorCode, FieldError};
use cs_common::id::{TenantId, UserId, new_v7};
use cs_common::secret::Secret;
use cs_identity::admin::{UserKind, UserStatus};
use cs_identity::http::{IdemParts, Source, bearer_of, key_of};
use cs_identity::idem::IdemRequest;
use cs_identity::jws::{Confirmation, LinkClaims, LinkMember as MemberClaim};
use cs_identity::token::TokenHash;
use cs_resources::model::{self, ResourceState};
use cs_resources::sharing::{self, Audience, Ending, Link, NewLink};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

type Shared = Extension<Arc<Services>>;

const TOKEN_PREFIX: &str = "ls1";
/// Longest token that is looked at; one of ours has 49 characters.
const MAX_TOKEN_BYTES: usize = 128;
const MAX_PASSWORD_BYTES: usize = 1_024;
/// Password hashes computed at the same time in this process. Each takes 19 MiB.
static HASHING: Semaphore = Semaphore::const_new(4);

const ANYONE_OR_MEMBER: &[&[&str]] = &[
    &[],
    &["dpopProof"],
    &["accessToken", "dpopProof"],
    &["accessToken"],
];

pub(crate) fn routes() -> Vec<Route<ApiState>> {
    let key = Parameter::IdempotencyKey;
    vec![
        endpoint(
            Operation::get("/resources/{id}/link-shares", "listLinkShares")
                .parameter(id_parameter("id"))
                .parameter(Parameter::ConsistencyToken)
                .response(RouteResponse::json::<Links>("200"))
                .permission("share")
                .consistency_in()
                .errors(&["not_found", "permission_denied"]),
            list_links,
        ),
        endpoint(
            Operation::post("/resources/{id}/link-shares", "createLinkShare")
                .parameter(id_parameter("id"))
                .parameter(key)
                .json_body::<LinkRequest>()
                .response(RouteResponse::json::<NewLinkBody>("201").carries_consistency_token())
                .permission("share")
                .step_up_when("when audience = anyone")
                .consistency_out()
                .errors(&[
                    "not_found",
                    "permission_denied",
                    "permission_denied/link_sharing_disabled",
                    "resource_trashed",
                    "quota_exceeded",
                ]),
            create_link,
        ),
        endpoint(
            Operation::delete(
                "/resources/{id}/link-shares/{link_share_id}",
                "revokeLinkShare",
            )
            .parameter(id_parameter("id"))
            .parameter(id_parameter("link_share_id"))
            .parameter(key)
            .response(consistency_only())
            .permission("share")
            .consistency_out()
            .errors(&["not_found", "permission_denied"]),
            revoke_link,
        ),
        endpoint(
            Operation::post("/link-shares/open", "openLinkShare")
                .security(Security::AnyOf(ANYONE_OR_MEMBER))
                .parameter(key)
                .json_body::<Open>()
                .response(RouteResponse::json::<Opened>("200"))
                .errors(&[
                    "not_found",
                    "unauthenticated/link_password_required",
                    "rate_limited",
                ]),
            open,
        ),
    ]
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
struct Links {
    items: Vec<LinkShareBody>,
}

async fn list_links(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
) -> Result<Response, ApiError> {
    let (tenant, id) = (caller.tenant, resource_id(id)?);
    services
        .limits
        .listing(tenant, caller.accountable())
        .await?;
    services.require(&caller, id, "share").await?;
    let read = services
        .resources
        .pool
        .transaction(move |tx| Box::pin(async move { sharing::links(tx, tenant, id).await }));
    let links = read.await?;
    let items = links.iter().map(LinkShareBody::new);
    let items = items.collect::<Result<Vec<_>, _>>()?;
    json(StatusCode::OK, &Links { items })
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct LinkRequest {
    role: LinkRole,
    audience: AudienceBody,
    #[serde(default, deserialize_with = "crate::wire::present")]
    #[schemars(with = "String")]
    password: Option<Secret<String>>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    #[schemars(with = "Timestamp")]
    expires_at: Option<String>,
}

#[derive(Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
struct NewLinkBody {
    link_share: LinkShareBody,
    token: String,
    url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    consistency_token: Option<String>,
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body)
        .map_err(|_| invalid("", "invalid", "The body is not valid for this operation."))
}

async fn create_link(
    Extension(services): Shared,
    caller: Caller,
    Ids([id]): Ids<1>,
    RawJson(body, idem): RawJson,
) -> Result<Response, ApiError> {
    let id = resource_id(id)?;
    let member = caller.member()?;
    let request: LinkRequest = parse(&body)?;
    let expires_at_us = expiry(request.expires_at.as_deref())?;
    let password = request.password.as_ref().map(password).transpose()?;
    let user = services.admin.user(caller.tenant, member.user).await?;
    if user.is_none_or(|user| user.kind == UserKind::Guest) {
        return Err(failed(ErrorCode::PermissionDenied));
    }
    if request.audience == AudienceBody::Anyone {
        services.auth.require_step_up(member.claims).await?;
    }
    services
        .limits
        .write(caller.tenant, caller.accountable())
        .await?;
    // Also for a repeat, which gives the token out again.
    services.require(&caller, id, "share").await?;
    let idem = digest(&caller, idem, &body, password.as_ref()).await?;
    let password_verifier = match password {
        Some(password) => Some(hash(password).await?),
        None => None,
    };
    let token = new_token(caller.tenant)?;
    let share_id = new_v7().map_err(Error::internal)?;
    let keys = services.auth.keys().await?;
    let bound = binding(caller.tenant, share_id);
    let sealer = keys.current();
    let key_version = sealer.version;
    let sealed = sealer.seal_idempotency(token.expose_secret().as_bytes(), &bound)?;
    let new = Arc::new((
        NewLink {
            share_id,
            token_hash: *TokenHash::of(token.expose_secret()).as_bytes(),
            role: request.role.into(),
            audience: request.audience.into(),
            password_verifier,
            expires_at_us,
        },
        sealed,
    ));
    let writer = caller.writer(&services);
    let done = services
        .write(
            &caller,
            idem,
            &[Need::new(id, "share")],
            move |tx, fence| {
                let new = new.clone();
                Box::pin(async move {
                    let ctx = writer.context(&fence);
                    let (link, written) = sharing::create_link(tx, &ctx, id, &new.0).await?;
                    let link =
                        LinkShareBody::new(&link).map_err(|error| cs_db::DbError::app(*error.0))?;
                    let sealed = new.1.clone();
                    let outcome = Outcome::Link {
                        link,
                        sealed,
                        key_version,
                    };
                    Ok(Done::new(outcome, &written))
                })
            },
        )
        .await?;
    let Outcome::Link {
        link,
        sealed,
        key_version,
    } = &done.result
    else {
        return Err(failed(ErrorCode::Internal));
    };
    // After a repeat this is the token of the first answer.
    let bound = binding(caller.tenant, link.id);
    let opener = keys.get(*key_version);
    let opened = opener.and_then(|key| key.open_idempotency(sealed, &bound));
    let token = opened.and_then(|token| String::from_utf8(token.to_vec()).ok());
    let token = token.ok_or_else(|| {
        ApiError::new(
            Error::new(ErrorCode::OutcomeUnknown)
                .with_detail("The link exists, but its token can no longer be shown."),
        )
    })?;
    let consistency_token = services.token(&caller, &done).await?;
    let body = NewLinkBody {
        link_share: link.clone(),
        url: format!("https://{}/s/{token}", services.deployment_domain),
        token,
        consistency_token: Some(consistency_token.clone()),
    };
    with_token(json(StatusCode::CREATED, &body)?, &consistency_token)
}

async fn revoke_link(
    Extension(services): Shared,
    caller: Caller,
    Ids([id, share]): Ids<2>,
    idem: IdemParts,
) -> Result<Response, ApiError> {
    let id = resource_id(id)?;
    let idem = idem.absent_body()?;
    let writer = caller.writer(&services);
    let needs = [in_trash(Need::new(id, "share"))];
    let done = services
        .write(&caller, idem, &needs, move |tx, fence| {
            Box::pin(async move {
                let ctx = writer.context(&fence);
                let written = sharing::end_link(tx, &ctx, id, share, Ending::Revoked).await?;
                Ok(Done::new(Outcome::Nothing, &written))
            })
        })
        .await?;
    services.context_only(&caller, &done).await
}

/// What the sealed token of a link belongs to.
fn binding(tenant: TenantId, share: Uuid) -> Vec<u8> {
    [
        b"link-share-token/v1".as_slice(),
        tenant.as_uuid().as_bytes(),
        share.as_bytes(),
    ]
    .concat()
}

fn new_token(tenant: TenantId) -> Result<Secret<String>, ApiError> {
    let random = cs_crypto::rand::bytes::<16>().map_err(Error::internal)?;
    let tenant = URL_SAFE_NO_PAD.encode(tenant.as_uuid().as_bytes());
    let random = URL_SAFE_NO_PAD.encode(random);
    Ok(Secret::from(format!("{TOKEN_PREFIX}.{tenant}.{random}")))
}

/// The tenant in which to look for a token.
fn tenant_of(token: &str) -> Option<TenantId> {
    if token.len() > MAX_TOKEN_BYTES {
        return None;
    }
    let (tenant, _) = token
        .strip_prefix(TOKEN_PREFIX)?
        .strip_prefix('.')?
        .split_once('.')?;
    let tenant: [u8; 16] = URL_SAFE_NO_PAD.decode(tenant).ok()?.try_into().ok()?;
    TenantId::from_uuid(Uuid::from_bytes(tenant)).ok()
}

/// A password as it is hashed: the same however the keyboard composed it (NFC).
fn password(text: &Secret<String>) -> Result<Arc<Secret<String>>, ApiError> {
    let text = text.expose_secret();
    if text.is_empty() || text.len() > MAX_PASSWORD_BYTES {
        let detail = "A password has 1 to 1024 bytes.";
        return Err(invalid("/password", "invalid", detail));
    }
    Ok(Arc::new(Secret::from(text.nfc().collect::<String>())))
}

fn argon2() -> Result<Argon2<'static>, Error> {
    let params = Params::new(19_456, 2, 1, None).map_err(Error::internal)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Run a password computation away from the threads that serve requests.
async fn hashing<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, ApiError> {
    let _permit = HASHING.acquire().await.map_err(Error::internal)?;
    let done = tokio::task::spawn_blocking(work).await;
    Ok(done.map_err(Error::internal)??)
}

async fn hash(password: Arc<Secret<String>>) -> Result<String, ApiError> {
    let salt = cs_crypto::rand::bytes::<16>().map_err(Error::internal)?;
    hashing(move || {
        let salt = argon2::password_hash::SaltString::encode_b64(&salt).map_err(Error::internal)?;
        let password = password.expose_secret().as_bytes();
        let hash = argon2()?.hash_password(password, &salt);
        Ok(hash.map_err(Error::internal)?.to_string())
    })
    .await
}

async fn matches(password: Arc<Secret<String>>, verifier: String) -> Result<bool, ApiError> {
    hashing(move || {
        let verifier = PasswordHash::new(&verifier).map_err(Error::internal)?;
        let password = password.expose_secret().as_bytes();
        Ok(argon2()?.verify_password(password, &verifier).is_ok())
    })
    .await
}

/// The digest of a request with a password is stored, so it holds the password only as a slow
/// hash. The salt comes from the key of the request: a repeat has the same digest.
async fn digest(
    caller: &Caller,
    idem: IdemParts,
    body: &[u8],
    password: Option<&Arc<Secret<String>>>,
) -> Result<Option<IdemRequest>, ApiError> {
    let (Some(password), Some(key)) = (password.cloned(), idem.key()) else {
        return idem.json_body(body);
    };
    let salt = [
        b"link-share-password/v1".as_slice(),
        caller.tenant.as_uuid().as_bytes(),
        caller.id().as_bytes(),
        key.as_str().as_bytes(),
    ]
    .concat();
    let hashed = hashing(move || {
        let mut out = [0; 32];
        let password = password.expose_secret().as_bytes();
        argon2()?
            .hash_password_into(password, &salt, &mut out)
            .map_err(Error::internal)?;
        Ok(URL_SAFE_NO_PAD.encode(out))
    });
    let hashed = hashed.await?;
    let mut body: serde_json::Value = parse(body)?;
    if let Some(field) = body.get_mut("password") {
        *field = hashed.into();
    }
    let body = serde_json::to_vec(&body).map_err(Error::internal)?;
    idem.json_body(&body)
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct Open {
    #[schemars(with = "String")]
    token: Secret<String>,
    #[serde(default, deserialize_with = "crate::wire::present")]
    #[schemars(with = "String")]
    password: Option<Secret<String>>,
}

#[derive(Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
struct Opened {
    resource: ResourceBody,
    access_token: String,
    #[schemars(with = "Timestamp")]
    expires_at: String,
}

fn password_required() -> ApiError {
    let field = FieldError {
        pointer: "/password".to_owned(),
        code: "link_password_required".to_owned(),
        detail: "This link needs its password.".to_owned(),
    };
    ApiError::new(Error::new(ErrorCode::Unauthenticated).with_field_error(field))
}

/// Whoever a link is not for learns only that there is nothing: the same answer for a token that is
/// unknown, altered, revoked or expired, and for a link they may not open. Opening writes nothing,
/// so a repeat simply opens the link again.
async fn open(
    Extension(services): Shared,
    Source(source): Source,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    _idem: IdemParts,
    cs_api::JsonBody(body): cs_api::JsonBody<Open>,
) -> Result<Response, ApiError> {
    services.limits.link_open(&source).await?;
    let missing = || failed(ErrorCode::NotFound);
    let token = body.token.expose_secret();
    let tenant = tenant_of(token).ok_or_else(missing)?;
    let hash = *TokenHash::of(token).as_bytes();
    let read = services
        .resources
        .pool
        .transaction(move |tx| Box::pin(async move { sharing::link_of(tx, tenant, hash).await }));
    let link = read.await?.ok_or_else(missing)?;
    let (member, cnf) = match link.audience {
        Audience::Tenant => {
            let request = (&method, &uri, &headers);
            let (member, cnf) = opened_by(&services, tenant, request)
                .await?
                .ok_or_else(missing)?;
            (Some(member), cnf)
        }
        // Whoever holds the link, signed in or not. A member stays known, since they own what they
        // create.
        Audience::Anyone if headers.contains_key(header::AUTHORIZATION) => {
            let request = (&method, &uri, &headers);
            let opened = opened_by(&services, tenant, request).await?;
            opened.map_or((None, None), |(member, cnf)| (Some(member), cnf))
        }
        Audience::Anyone => {
            let key = key_of(&services.auth, tenant, &method, &uri, &headers).await?;
            (None, key.map(|jkt| Confirmation { jkt }))
        }
    };
    check_password(&services, &link, &source, body.password.as_ref()).await?;

    let principal = Principal::Link {
        share: link.share_id,
        member,
    };
    // The link may be newer than the projection, and so may the account of the member.
    let writes = &services.writes;
    let context = match member {
        Some(_) => writes.source_heads(tenant).await?,
        None => writes.resources_head(tenant).await?,
    };
    let id = link.resource_id;
    let decision = services
        .decisions
        .check(tenant, principal, id, "view", &context)
        .await?;
    if decision.require().is_err() {
        return Err(missing());
    }
    let read = services.resources.pool.transaction(move |tx| {
        Box::pin(async move { model::load(tx, tenant, id, model::Lock::None).await })
    });
    let found = read.await?.filter(|one| one.state == ResourceState::Active);
    let found = found.ok_or_else(missing)?;
    let resource = services
        .body(&found, space_of(&decision), decision.capabilities)
        .await?;

    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = i64::try_from(now.map_err(Error::internal)?.as_secs()).map_err(Error::internal)?;
    let end = now + services.link_token_lifetime_secs;
    let ends = link.expires_at_us.map_or(end, |at| end.min(at / 1_000_000));
    let claims = LinkClaims {
        iss: String::new(),
        aud: String::new(),
        sub: format!("link:{}", link.share_id),
        tid: tenant.to_string(),
        member: member.map(|member| MemberClaim {
            sub: member.user.to_string(),
            sid: member.session.to_string(),
        }),
        iat: now,
        exp: ends,
        jti: new_v7().map_err(Error::internal)?.to_string(),
        cnf,
    };
    let access_token = services.auth.access_tokens().sign_link(claims).await?;
    tracing::info!(
        link = %link.share_id,
        member = member.map(|member| member.user.to_string()),
        "link share opened"
    );
    let body = Opened {
        resource,
        access_token,
        expires_at: timestamp(ends * 1_000_000)?,
    };
    json(StatusCode::OK, &body)
}

/// The signed-in member of `tenant` who sent the request, and the key their token is bound to: the
/// token of the link is bound to the same one.
async fn opened_by(
    services: &Services,
    tenant: TenantId,
    (method, uri, headers): (&Method, &axum::http::Uri, &HeaderMap),
) -> Result<Option<(LinkMember, Option<Confirmation>)>, ApiError> {
    let claims = match bearer_of(&services.auth, method, uri, headers).await {
        Ok(Bearer::User(claims)) => claims,
        Ok(Bearer::Link(_)) => return Ok(None),
        Err(error) if *error.0.code() == ErrorCode::Unauthenticated.into() => return Ok(None),
        Err(error) => return Err(error),
    };
    let user: UserId = claims.sub.parse().map_err(Error::internal)?;
    if claims.tid.parse::<TenantId>().ok() != Some(tenant) {
        return Ok(None);
    }
    let found = services.admin.user(tenant, user).await?;
    let member = |found: &cs_identity::admin::UserRecord| {
        found.kind == UserKind::Member && found.status == UserStatus::Active
    };
    if !found.as_ref().is_some_and(member) {
        return Ok(None);
    }
    let member = LinkMember {
        user: user.into_uuid(),
        session: Uuid::parse_str(&claims.sid).map_err(Error::internal)?,
    };
    Ok(Some((member, claims.cnf)))
}

async fn check_password(
    services: &Services,
    link: &Link,
    source: &str,
    given: Option<&Secret<String>>,
) -> Result<(), ApiError> {
    let Some(verifier) = link.password_verifier.clone() else {
        return Ok(());
    };
    let given = given.ok_or_else(password_required)?;
    // One of the wrong length is a wrong one.
    let given = password(given).map_err(|_| password_required())?;
    let attempt = services
        .limits
        .password_attempt(link.share_id, source)
        .await?;
    if !matches(given, verifier).await? {
        return Err(password_required());
    }
    services.limits.forgive(attempt).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_names_its_tenant_and_nothing_else_does() {
        let tenant = TenantId::generate().unwrap();
        let token = new_token(tenant).unwrap();
        let token = token.expose_secret();
        assert_eq!(token.len(), 3 + 1 + 22 + 1 + 22);
        assert_eq!(tenant_of(token), Some(tenant));
        let long = format!("{token}{}", "A".repeat(MAX_TOKEN_BYTES));
        for wrong in ["", "ls1", "ls1.", "ls1.AAAA.AAAA", "rt1.x.y", &long] {
            assert_eq!(tenant_of(wrong), None, "{wrong}");
        }
        assert_ne!(new_token(tenant).unwrap().expose_secret(), token);
    }

    #[tokio::test]
    async fn a_password_matches_however_it_was_composed() {
        let typed = |text: &str| password(&Secret::from(text.to_owned())).unwrap();
        let verifier = hash(typed("caf\u{e9}")).await.unwrap();
        assert!(verifier.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        let decomposed = matches(typed("cafe\u{301}"), verifier.clone());
        assert!(decomposed.await.unwrap());
        assert!(!matches(typed("cafe"), verifier).await.unwrap());
        assert!(password(&Secret::from(String::new())).is_err());
    }
}

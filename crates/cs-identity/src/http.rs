//! HTTP routes of the identity domain (contract §2.1, §2.4, §3).
//!
//! - `POST /api/v2/auth/opaque/login/start`, `…/login/finish`
//! - `POST /api/v2/auth/opaque/register/start`, `…/register/finish` (204): with a setup-link
//!   `grant`, or (rev 9) with the session's access token and `purpose` (step-up required)
//! - `POST /api/v2/auth/token/refresh` (cookie `__Secure-cs_rt`, `Idempotency-Key` required)
//! - `POST /api/v2/auth/logout` (bearer access token; clears the cookie)
//! - `GET /api/v2/auth/jwks`
//! - (rev 7) `POST /api/v2/auth/opaque/reauth/start`, `…/reauth/finish` (204; bearer access
//!   token; password step-up on the existing session)
//! - (rev 7) `GET /api/v2/me` (bearer access token)
//!
//! DPoP (rev 8): `login/finish` and `token/refresh` take an optional `DPoP` proof; requests with
//! an access token use `Authorization: DPoP <token>` plus a proof when the token is `cnf`-bound,
//! `Bearer` otherwise ([`AuthService::authorize`]).
//!
//! OPAQUE messages are base64url without padding (rev 5). Token responses carry
//! `Cache-Control: no-store`. Nothing here logs a token, txn id, grant or OPAQUE message.
//!
//! Rev 15/16: every write except `token/refresh` takes an optional `Idempotency-Key`; the
//! digest covers the method, the route template, the path parameters and the JCS body, and
//! the services record the result in the same transaction as the effect ([`crate::idem`]).
//! Fresh and replayed responses are rendered by [`crate::wire`], so they are byte-identical.

use crate::auth::{AuthService, LoginResult, RequestCtx, source_of};
use crate::idem::{IdemRequest, Out, Reply};
use crate::jws::{AccessClaims, AccessTokens, LinkClaims};
use crate::me::Revoked;
use crate::me::SessionItem;
use crate::recovery::RecoveryRequestItem;
use crate::recovery::StatusBy;
use crate::webauthn::AssertOutcome;
use crate::webauthn::PasskeyItem;
use crate::wire::{self, CeremonyField};
use axum::Json;
use axum::extract::{
    ConnectInfo, Extension, FromRequest, FromRequestParts, MatchedPath, OriginalUri, Path,
    RawPathParams, Request,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cs_api::openapi::schemars::generate::SchemaGenerator;
use cs_api::openapi::schemars::{JsonSchema, Schema, json_schema};
use cs_api::openapi::{self, Operation, Response as RouteResponse, Route, Security, endpoint};
use cs_api::{ApiError, ApiState, IdempotencyKeyHeader, body_bytes};
use cs_common::error::{Code, Error, ErrorCode};
use cs_common::id::TenantId;
use cs_db::DbError;
use cs_db::idempotency::{RequestBody, request_digest};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

pub use crate::wire::{REFRESH_COOKIE, REFRESH_COOKIE_PATH, clear_refresh_cookie, refresh_cookie};

/// The identity routes (built from [`route_table`]) with the service they share.
pub fn routes(auth: Arc<AuthService>) -> axum::Router<ApiState> {
    openapi::router(route_table()).layer(Extension(auth))
}

/// Alternatives of the frozen document's `security` lists (M2 §8.8 `m2.yaml`). A session is
/// either a DPoP-bound access token with its proof or, since rev 11, an unbound first-party
/// access token alone (M1 §3).
const ANONYMOUS_OR_DPOP: &[&[&str]] = &[&[], &["dpopProof"]];
const ANONYMOUS_OR_SESSION: &[&[&str]] = &[&[], &["accessToken", "dpopProof"], &["accessToken"]];
const ANONYMOUS_DPOP_OR_SESSION: &[&[&str]] = &[
    &[],
    &["dpopProof"],
    &["accessToken", "dpopProof"],
    &["accessToken"],
];
const REFRESH_COOKIE_WITH_OPTIONAL_DPOP: &[&[&str]] =
    &[&["refreshCookie"], &["refreshCookie", "dpopProof"]];

fn jwks_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "object",
        "required": ["keys"],
        "properties": { "keys": { "type": "array", "items": { "type": "object" } } }
    })
}

fn authenticated_response() -> RouteResponse {
    RouteResponse::json::<wire::AuthBody<'static>>("200").sets_refresh_cookie()
}

/// The identity route table (M1 contract §2–§4; the M1 part of the frozen OpenAPI document).
/// Every route is served from here, and the generated document describes exactly these.
pub fn route_table() -> Vec<Route<ApiState>> {
    use openapi::Parameter::IdempotencyKey;
    let uuid_path = |name| openapi::Parameter::Path {
        name,
        schema: openapi::schema_of::<openapi::Uuid>,
    };
    vec![
        endpoint(
            Operation::post("/auth/opaque/login/start", "opaqueLoginStart")
                .security(Security::Public)
                .parameter(IdempotencyKey)
                .json_body::<LoginStartReq>()
                .response(RouteResponse::json::<wire::LoginStartBody<'static>>("200"))
                .errors(&["unauthenticated", "rate_limited"]),
            login_start,
        ),
        endpoint(
            Operation::post("/auth/opaque/login/finish", "opaqueLoginFinish")
                .security(Security::AnyOf(ANONYMOUS_OR_DPOP))
                .parameter(IdempotencyKey)
                .json_body::<LoginFinishReq>()
                .response(
                    RouteResponse::json_one_of(
                        "200",
                        vec![
                            openapi::schema_of::<wire::AuthBody<'static>>,
                            openapi::schema_of::<wire::MfaRequiredBody<'static>>,
                        ],
                    )
                    .sets_refresh_cookie(),
                )
                .errors(&["unauthenticated", "rate_limited"]),
            login_finish,
        ),
        endpoint(
            Operation::post("/auth/opaque/register/start", "opaqueRegisterStart")
                .security(Security::AnyOf(ANONYMOUS_OR_SESSION))
                .parameter(IdempotencyKey)
                .json_body::<RegisterStartReq>()
                .response(RouteResponse::json::<wire::RegisterStartBody<'static>>(
                    "200",
                ))
                .step_up_when("with `purpose`")
                .errors(&[
                    "unauthenticated",
                    "unauthenticated/step_up_required",
                    "invalid_request",
                ]),
            register_start,
        ),
        endpoint(
            Operation::post("/auth/opaque/register/finish", "opaqueRegisterFinish")
                .security(Security::AnyOf(ANONYMOUS_OR_SESSION))
                .parameter(IdempotencyKey)
                .json_body::<RegisterFinishReq>()
                .response(RouteResponse::no_content("204"))
                .errors(&["unauthenticated"]),
            register_finish,
        ),
        endpoint(
            Operation::post("/auth/opaque/reauth/start", "opaqueReauthStart")
                .parameter(IdempotencyKey)
                .json_body::<ReauthStartReq>()
                .response(RouteResponse::json::<wire::ReauthStartBody<'static>>("200"))
                .errors(&["unauthenticated"]),
            reauth_start,
        ),
        endpoint(
            Operation::post("/auth/opaque/reauth/finish", "opaqueReauthFinish")
                .parameter(IdempotencyKey)
                .json_body::<ReauthFinishReq>()
                .response(RouteResponse::no_content("204"))
                .errors(&["unauthenticated"]),
            reauth_finish,
        ),
        endpoint(
            Operation::post("/auth/token/refresh", "tokenRefresh")
                .security(Security::AnyOf(REFRESH_COOKIE_WITH_OPTIONAL_DPOP))
                .parameter(openapi::Parameter::IdempotencyKeyRequired)
                .response(authenticated_response())
                .errors(&["unauthenticated", "invalid_request"]),
            refresh,
        ),
        endpoint(
            Operation::post("/auth/logout", "logout")
                .parameter(IdempotencyKey)
                .response(RouteResponse::no_content("204").sets_refresh_cookie())
                .errors(&["unauthenticated"]),
            logout,
        ),
        endpoint(
            Operation::get("/auth/jwks", "jwks")
                .security(Security::Public)
                .response(RouteResponse::with_schema("200", jwks_schema)),
            jwks,
        ),
        endpoint(
            Operation::post("/auth/webauthn/register/start", "webauthnRegisterStart")
                .parameter(IdempotencyKey)
                .json_body::<Empty>()
                .response(RouteResponse::json::<wire::RegistrationStartBody<'static>>(
                    "200",
                ))
                .step_up()
                .errors(&["unauthenticated/step_up_required"]),
            wa_register_start,
        ),
        endpoint(
            Operation::post("/auth/webauthn/register/finish", "webauthnRegisterFinish")
                .parameter(IdempotencyKey)
                .json_body::<WaRegisterFinishReq>()
                .response(RouteResponse::json::<PasskeyItem>("200"))
                .errors(&["unauthenticated", "invalid_request"]),
            wa_register_finish,
        ),
        endpoint(
            Operation::post("/auth/webauthn/login/start", "webauthnLoginStart")
                .security(Security::Public)
                .parameter(IdempotencyKey)
                .json_body::<WaLoginStartReq>()
                .response(RouteResponse::json::<wire::LoginCeremonyBody<'static>>(
                    "200",
                ))
                .errors(&["rate_limited"]),
            wa_login_start,
        ),
        endpoint(
            Operation::post("/auth/webauthn/login/finish", "webauthnLoginFinish")
                .security(Security::AnyOf(ANONYMOUS_OR_DPOP))
                .parameter(IdempotencyKey)
                .json_body::<WaLoginFinishReq>()
                .response(authenticated_response())
                .errors(&["unauthenticated"]),
            wa_login_finish,
        ),
        endpoint(
            Operation::post("/auth/webauthn/assert/start", "webauthnAssertStart")
                .security(Security::AnyOf(ANONYMOUS_OR_SESSION))
                .parameter(IdempotencyKey)
                .json_body::<WaAssertStartReq>()
                .response(RouteResponse::json::<wire::AssertStartBody<'static>>("200"))
                .errors(&["unauthenticated"]),
            wa_assert_start,
        ),
        endpoint(
            Operation::post("/auth/webauthn/assert/finish", "webauthnAssertFinish")
                .security(Security::AnyOf(ANONYMOUS_DPOP_OR_SESSION))
                .parameter(IdempotencyKey)
                .json_body::<WaAssertFinishReq>()
                .response(authenticated_response())
                .response(RouteResponse::no_content("204"))
                .errors(&["unauthenticated"]),
            wa_assert_finish,
        ),
        endpoint(
            Operation::post("/auth/mfa/recovery-code", "mfaRecoveryCode")
                .security(Security::AnyOf(ANONYMOUS_OR_DPOP))
                .parameter(IdempotencyKey)
                .json_body::<MfaRecoveryCodeReq>()
                .response(authenticated_response())
                .errors(&["unauthenticated", "rate_limited"]),
            mfa_recovery_code,
        ),
        endpoint(
            Operation::post("/auth/recovery/start", "recoveryStart")
                .security(Security::Public)
                .parameter(IdempotencyKey)
                .json_body::<RecoveryStartReq>()
                .response(RouteResponse::json::<wire::RecoveryBody<'static>>("200"))
                .response(RouteResponse::json::<wire::RecoveryBody<'static>>("202"))
                .errors(&["unauthenticated", "rate_limited"]),
            recovery_start,
        ),
        endpoint(
            Operation::post("/auth/recovery/status", "recoveryStatus")
                .security(Security::Public)
                .parameter(IdempotencyKey)
                .json_body::<RecoveryStatusReq>()
                .response(RouteResponse::json::<wire::RecoveryBody<'static>>("200"))
                .errors(&["unauthenticated", "invalid_request", "rate_limited"]),
            recovery_status,
        ),
        endpoint(
            Operation::get("/me", "getMe").response(RouteResponse::json::<crate::auth::Me>("200")),
            me,
        ),
        endpoint(
            Operation::get("/me/sessions", "listMySessions")
                .response(RouteResponse::json::<Items<SessionItem>>("200")),
            me_sessions,
        ),
        endpoint(
            Operation::delete("/me/sessions/{sid}", "revokeMySession")
                .parameter(uuid_path("sid"))
                .parameter(IdempotencyKey)
                .response(RouteResponse::no_content("204").sets_refresh_cookie())
                .step_up_when("for another session")
                .errors(&["not_found", "unauthenticated/step_up_required"]),
            me_session_delete,
        ),
        endpoint(
            Operation::get("/me/passkeys", "listMyPasskeys")
                .response(RouteResponse::json::<Items<PasskeyItem>>("200")),
            me_passkeys,
        ),
        endpoint(
            Operation::delete("/me/passkeys/{id}", "deleteMyPasskey")
                .parameter(openapi::Parameter::Path {
                    name: "id",
                    schema: openapi::schema_of::<String>,
                })
                .parameter(IdempotencyKey)
                .response(RouteResponse::no_content("204"))
                .step_up()
                .errors(&["not_found", "unauthenticated/step_up_required"]),
            me_passkey_delete,
        ),
        endpoint(
            Operation::get("/me/recovery-codes", "countMyRecoveryCodes")
                .response(RouteResponse::json::<Remaining>("200")),
            me_recovery_codes,
        ),
        endpoint(
            Operation::post("/me/recovery-codes", "newMyRecoveryCodes")
                .parameter(IdempotencyKey)
                .response(RouteResponse::json::<wire::CodesBody<'static>>("200"))
                .step_up()
                .errors(&["unauthenticated/step_up_required"]),
            me_recovery_codes_new,
        ),
        endpoint(
            Operation::get("/me/recovery-requests", "listMyRecoveryRequests")
                .response(RouteResponse::json::<Items<RecoveryRequestItem>>("200")),
            me_recovery_requests,
        ),
        endpoint(
            Operation::delete("/me/recovery-requests/{id}", "cancelMyRecoveryRequest")
                .parameter(uuid_path("id"))
                .parameter(IdempotencyKey)
                .response(RouteResponse::no_content("204"))
                .errors(&["not_found"]),
            me_recovery_request_cancel,
        ),
        endpoint(
            Operation::post(
                "/me/recovery-requests/{id}/approve",
                "approveMyRecoveryRequest",
            )
            .parameter(uuid_path("id"))
            .parameter(IdempotencyKey)
            .response(RouteResponse::no_content("204"))
            .step_up()
            .errors(&["not_found", "unauthenticated/step_up_required"]),
            me_recovery_request_approve,
        ),
    ]
}

/// The client source (`[R12]`: IPv4 /32, IPv6 /64) from the connection.
#[derive(Debug, Clone)]
pub struct Source(pub String);

impl<S: Send + Sync> FromRequestParts<S> for Source {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip());
        Ok(Source(source_of(ip)))
    }
}

// ----- rev 15: Idempotency-Key on identity writes -----

/// A write's JSON body plus, with an `Idempotency-Key`, its digest over
/// `[method, route template, path params, JCS(body)]` (M0 §5.3). Rejections as [`JsonBody`].
#[derive(Debug)]
pub struct IdemJson<T>(pub T, pub Option<IdemRequest>);

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for IdemJson<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, ApiError> {
        let (mut parts, body) = req.into_parts();
        let IdemParts(idem) = IdemParts::from_request_parts(&mut parts, state).await?;
        let req = Request::from_parts(parts, body);
        let is_json = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"));
        if !is_json {
            return Err(ApiError::new(Error::new(ErrorCode::UnsupportedMediaType)));
        }
        let bytes = body_bytes(req, state).await?;
        let v: T = serde_json::from_slice(&bytes).map_err(|_| {
            ApiError::new(
                Error::new(ErrorCode::InvalidRequest)
                    .with_detail("The request body is not valid JSON for this operation."),
            )
        })?;
        let idem = match idem {
            Some(p) => Some(p.digest(RequestBody::Json(&bytes))?),
            None => None,
        };
        Ok(IdemJson(v, idem))
    }
}

/// The idempotency parts of a request (key, method, route template, path params); a
/// body-less write digests the empty body.
#[derive(Debug)]
pub struct IdemParts(Option<Pending>);

#[derive(Debug)]
pub struct Pending {
    key: cs_common::idempotency::IdempotencyKey,
    method: String,
    route: String,
    params: BTreeMap<String, String>,
}

impl Pending {
    fn digest(self, body: RequestBody<'_>) -> Result<IdemRequest, ApiError> {
        let digest = request_digest(&self.method, &self.route, &self.params, body)
            .map_err(|e| ApiError::new(Error::internal(e)))?;
        Ok(IdemRequest {
            key: self.key,
            digest,
            route: self.route,
        })
    }
}

impl<S: Send + Sync> FromRequestParts<S> for IdemParts {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        let IdempotencyKeyHeader(key) =
            IdempotencyKeyHeader::from_request_parts(parts, state).await?;
        let Some(key) = key else {
            return Ok(IdemParts(None));
        };
        let route = parts
            .extensions
            .get::<MatchedPath>()
            .map(|m| m.as_str().to_owned())
            .ok_or_else(|| ApiError::new(Error::new(ErrorCode::Internal)))?;
        let params = match RawPathParams::from_request_parts(parts, state).await {
            Ok(p) => p
                .iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            Err(_) => BTreeMap::new(),
        };
        Ok(IdemParts(Some(Pending {
            key,
            method: parts.method.as_str().to_owned(),
            route,
            params,
        })))
    }
}

impl IdemParts {
    pub fn key(&self) -> Option<&cs_common::idempotency::IdempotencyKey> {
        self.0.as_ref().map(|pending| &pending.key)
    }

    /// The digest with a JSON body that the caller has read itself.
    pub fn json_body(self, body: &[u8]) -> Result<Option<IdemRequest>, ApiError> {
        let digest = |pending: Pending| pending.digest(RequestBody::Json(body));
        self.0.map(digest).transpose()
    }

    pub fn absent_body(self) -> Result<Option<IdemRequest>, ApiError> {
        self.0.map(|p| p.digest(RequestBody::Absent)).transpose()
    }
}

/// The response of a [`Reply`]: status, JSON body, `Set-Cookie`, `Cache-Control: no-store`.
fn respond(r: Reply) -> Result<Response, ApiError> {
    let status = StatusCode::from_u16(r.status).map_err(Error::internal)?;
    let mut resp = if r.body.is_empty() {
        status.into_response()
    } else {
        let mut x = (status, r.body).into_response();
        x.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        x
    };
    if let Some(c) = &r.cookie {
        resp.headers_mut().insert(
            header::SET_COOKIE,
            HeaderValue::from_str(c).map_err(Error::internal)?,
        );
    }
    Ok(no_store(resp))
}

/// Render a fresh value with the same function the idempotency store used, or the stored
/// reply: the bytes are identical either way.
fn out<T>(
    o: Out<T>,
    render: impl FnOnce(T) -> Result<Reply, DbError>,
) -> Result<Response, ApiError> {
    let r = match o {
        Out::Value(v) => render(v).map_err(Error::internal)?,
        Out::Reply(r) => r,
    };
    respond(r)
}

fn b64(field: &str, s: &str) -> Result<Vec<u8>, ApiError> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| {
        ApiError::new(
            Error::new(ErrorCode::InvalidRequest)
                .with_detail(format!("{field} must be base64url without padding")),
        )
    })
}

fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct LoginStartReq {
    tenant: String,
    login: String,
    #[schemars(with = "cs_api::openapi::Base64Url")]
    credential_request: String,
}

async fn login_start(
    Extension(auth): Extension<Arc<AuthService>>,
    Source(source): Source,
    IdemJson(req, idem): IdemJson<LoginStartReq>,
) -> Result<Response, ApiError> {
    let cr = b64("credential_request", &req.credential_request)?;
    let o = auth
        .login_start(&req.tenant, &req.login, &cr, &source, idem)
        .await?;
    out(o, |v| wire::login_start(&v))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct LoginFinishReq {
    login_txn: String,
    #[schemars(with = "cs_api::openapi::Base64Url")]
    credential_finalization: String,
}

fn unauthenticated(detail: &str) -> ApiError {
    ApiError::new(Error::new(ErrorCode::Unauthenticated).with_detail(detail.to_owned()))
}

/// The single `DPoP` header, if any (two headers are refused, RFC 9449 §4.3).
fn dpop_header(headers: &HeaderMap) -> Result<Option<&str>, ApiError> {
    let mut it = headers.get_all("dpop").iter();
    let first = it.next();
    if it.next().is_some() {
        return Err(unauthenticated("Invalid DPoP proof."));
    }
    first
        .map(|v| {
            v.to_str()
                .map_err(|_| unauthenticated("Invalid DPoP proof."))
        })
        .transpose()
}

fn ctx<'a>(
    method: &'a Method,
    uri: &'a axum::http::Uri,
    headers: &'a HeaderMap,
) -> Result<RequestCtx<'a>, ApiError> {
    Ok(RequestCtx {
        method: method.as_str(),
        path: uri.path(),
        dpop: dpop_header(headers)?,
    })
}

fn login_result(r: LoginResult) -> Result<Reply, DbError> {
    match r {
        LoginResult::Authenticated(a) => wire::authenticated(&a),
        LoginResult::MfaRequired(m) => wire::mfa_required(&m.auth_txn, &m.methods),
    }
}

async fn login_finish(
    Extension(auth): Extension<Arc<AuthService>>,
    Source(source): Source,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    IdemJson(req, idem): IdemJson<LoginFinishReq>,
) -> Result<Response, ApiError> {
    let fin = b64("credential_finalization", &req.credential_finalization)?;
    let c = ctx(&method, &uri, &headers)?;
    let ua = user_agent(&headers);
    let o = auth
        .login_finish(&req.login_txn, &fin, &source, ua.as_deref(), &c, idem)
        .await?;
    out(o, login_result)
}

/// The request's `User-Agent`, if it is valid text.
fn user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Either `{grant, login, registration_request}` (setup link) or, with the session's access
/// token, `{purpose, registration_request}` (rev 9; a `login` is refused).
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct RegisterStartReq {
    #[serde(default)]
    #[schemars(with = "String")]
    grant: Option<String>,
    #[serde(default)]
    #[schemars(with = "String")]
    login: Option<String>,
    #[serde(default)]
    #[schemars(with = "RegistrationPurpose")]
    purpose: Option<String>,
    #[schemars(with = "cs_api::openapi::Base64Url")]
    registration_request: String,
}

/// `purpose` values of a session re-registration (M1 rev 9). The service checks them; this
/// type only states them in the route table.
#[derive(JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars", rename_all = "snake_case")]
#[allow(dead_code)]
enum RegistrationPurpose {
    PasswordChange,
    KsfUpgrade,
}

fn field_invalid(pointer: &str, detail: &str) -> ApiError {
    ApiError::new(
        Error::new(ErrorCode::InvalidRequest)
            .with_detail(detail.to_owned())
            .with_field_error(cs_common::error::FieldError {
                pointer: pointer.to_owned(),
                code: ErrorCode::InvalidRequest.as_str().to_owned(),
                detail: detail.to_owned(),
            }),
    )
}

async fn register_start(
    Extension(auth): Extension<Arc<AuthService>>,
    Source(source): Source,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    IdemJson(req, idem): IdemJson<RegisterStartReq>,
) -> Result<Response, ApiError> {
    let rr = b64("registration_request", &req.registration_request)?;
    let o = match (req.purpose, req.grant, req.login) {
        (Some(purpose), None, None) => {
            let claims = claims_of(&auth, &method, &uri, &headers).await?;
            auth.register_start_session(&claims, &purpose, &rr, &source, idem)
                .await?
        }
        (Some(_), _, Some(_)) => {
            return Err(field_invalid(
                "/login",
                "login is taken from the session; it must not be sent with purpose",
            ));
        }
        (Some(_), Some(_), None) => {
            return Err(field_invalid(
                "/grant",
                "grant and purpose are mutually exclusive",
            ));
        }
        (None, Some(grant), Some(login)) => {
            auth.register_start(&grant, &login, &rr, &source, idem)
                .await?
        }
        (None, None, _) => {
            return Err(field_invalid("/grant", "grant or purpose is required"));
        }
        (None, Some(_), None) => return Err(field_invalid("/login", "login is required")),
    };
    out(o, |v| wire::register_start(&v))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct RegisterFinishReq {
    registration_txn: String,
    #[schemars(with = "cs_api::openapi::Base64Url")]
    registration_upload: String,
}

/// With an `Authorization` header the txn must be a session re-registration (rev 9);
/// without one, a setup-link registration.
async fn register_finish(
    Extension(auth): Extension<Arc<AuthService>>,
    Source(source): Source,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    IdemJson(req, idem): IdemJson<RegisterFinishReq>,
) -> Result<Response, ApiError> {
    let up = b64("registration_upload", &req.registration_upload)?;
    let o = if headers.contains_key(header::AUTHORIZATION) {
        let claims = claims_of(&auth, &method, &uri, &headers).await?;
        auth.register_finish_session(&claims, &req.registration_txn, &up, &source, idem)
            .await?
    } else {
        auth.register_finish(&req.registration_txn, &up, &source, idem)
            .await?
    };
    out(o, |()| Ok(wire::no_content(false)))
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found = None;
    for v in headers.get_all(header::COOKIE) {
        let Ok(s) = v.to_str() else { continue };
        for part in s.split(';') {
            if let Some((k, val)) = part.trim().split_once('=')
                && k == name
            {
                if found.is_some() {
                    // Two refresh cookies: ambiguous, refuse.
                    return None;
                }
                found = Some(val.to_owned());
            }
        }
    }
    found
}

/// `token/refresh` keeps its own `[R1]` mechanism (rev 15).
async fn refresh(
    Extension(auth): Extension<Arc<AuthService>>,
    IdempotencyKeyHeader(key): IdempotencyKeyHeader,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let key = key.ok_or_else(|| {
        ApiError::new(
            Error::new(ErrorCode::InvalidRequest)
                .with_detail("Idempotency-Key is required for token refresh."),
        )
    })?;
    let token = cookie_value(&headers, REFRESH_COOKIE).ok_or_else(|| {
        ApiError::new(Error::new(ErrorCode::Unauthenticated).with_detail("Authentication failed."))
    })?;
    let c = ctx(&method, &uri, &headers)?;
    let a = auth.refresh(&token, key.as_str(), &c).await?;
    respond(wire::authenticated(&a).map_err(Error::internal)?)
}

/// Rev 16 P4: when the session check fails with `unauthenticated` and the request carries an
/// `Idempotency-Key`, a stored logout reply may still be replayed.
async fn logout_or_replay(
    auth: &AuthService,
    e: ApiError,
    idem: Option<IdemRequest>,
    method: &Method,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    own_sid: Option<&str>,
) -> Result<Response, ApiError> {
    let Some(idem) = idem else { return Err(e) };
    if !matches!(e.0.code(), Code::Core(ErrorCode::Unauthenticated)) {
        return Err(e);
    }
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let c = ctx(method, uri, headers)?;
    let r = auth.logout_replay(authorization, &c, idem, own_sid).await?;
    respond(r)
}

async fn logout(
    Extension(auth): Extension<Arc<AuthService>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    idem: IdemParts,
) -> Result<Response, ApiError> {
    let idem = idem.absent_body()?;
    let claims = match claims_of(&auth, &method, &uri, &headers).await {
        Ok(c) => c,
        Err(e) => return logout_or_replay(&auth, e, idem, &method, &uri, &headers, None).await,
    };
    let o = auth.logout(&claims, idem).await?;
    out(o, |()| Ok(wire::no_content(true)))
}

async fn jwks(Extension(auth): Extension<Arc<AuthService>>) -> Result<Response, ApiError> {
    let doc = auth.access_tokens().jwks().await?;
    Ok(Json(doc).into_response())
}

/// Claims of the request's access token (`DPoP` or `Bearer`, rev 8).
pub async fn claims_of(
    auth: &AuthService,
    method: &Method,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
) -> Result<AccessClaims, ApiError> {
    let authorization = match headers.get(header::AUTHORIZATION) {
        Some(v) => Some(
            v.to_str()
                .map_err(|_| unauthenticated("Access token required."))?,
        ),
        None => None,
    };
    let c = ctx(method, uri, headers)?;
    Ok(auth.authorize(authorization, &c).await?)
}

/// Who a request comes from.
#[derive(Debug, Clone)]
pub enum Bearer {
    User(AccessClaims),
    /// Whoever opened a link share.
    Link(LinkClaims),
}

/// Like [`claims_of`], for routes that a link-share access token may also call.
pub async fn bearer_of(
    auth: &AuthService,
    method: &Method,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
) -> Result<Bearer, ApiError> {
    let value = headers.get(header::AUTHORIZATION);
    let value = value.and_then(|value| value.to_str().ok());
    let token = value.and_then(|value| value.split_once(' '));
    match (value, token) {
        (Some(value), Some((_, token))) if AccessTokens::is_link(token.trim()) => {
            let ctx = ctx(method, uri, headers)?;
            Ok(Bearer::Link(auth.authorize_link(value, &ctx).await?))
        }
        _ => Ok(Bearer::User(claims_of(auth, method, uri, headers).await?)),
    }
}

/// The key a request without an access token proves to hold, as its thumbprint.
pub async fn key_of(
    auth: &AuthService,
    tenant: TenantId,
    method: &Method,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
) -> Result<Option<String>, ApiError> {
    let ctx = ctx(method, uri, headers)?;
    let proof = auth.proof_without_token(tenant, &ctx).await?;
    Ok(proof.map(|proof| proof.jkt_b64()))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct ReauthStartReq {
    #[schemars(with = "cs_api::openapi::Base64Url")]
    credential_request: String,
}

async fn reauth_start(
    Extension(auth): Extension<Arc<AuthService>>,
    Source(source): Source,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    IdemJson(req, idem): IdemJson<ReauthStartReq>,
) -> Result<Response, ApiError> {
    let claims = claims_of(&auth, &method, &uri, &headers).await?;
    let cr = b64("credential_request", &req.credential_request)?;
    let o = auth.reauth_start(&claims, &cr, &source, idem).await?;
    out(o, |v| wire::reauth_start(&v))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct ReauthFinishReq {
    reauth_txn: String,
    #[schemars(with = "cs_api::openapi::Base64Url")]
    credential_finalization: String,
}

async fn reauth_finish(
    Extension(auth): Extension<Arc<AuthService>>,
    Source(source): Source,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    IdemJson(req, idem): IdemJson<ReauthFinishReq>,
) -> Result<Response, ApiError> {
    let claims = claims_of(&auth, &method, &uri, &headers).await?;
    let fin = b64("credential_finalization", &req.credential_finalization)?;
    let o = auth
        .reauth_finish(&claims, &req.reauth_txn, &fin, &source, idem)
        .await?;
    out(o, |()| Ok(wire::no_content(false)))
}

async fn me(
    Extension(auth): Extension<Arc<AuthService>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let claims = claims_of(&auth, &method, &uri, &headers).await?;
    let m = auth.me(&claims).await?;
    Ok(no_store(Json(m).into_response()))
}

// ----- rev 10/11: WebAuthn, MFA, sessions, passkeys, recovery -----

/// Optional access token: claims when an `Authorization` header is present.
async fn optional_claims(
    auth: &AuthService,
    method: &Method,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
) -> Result<Option<AccessClaims>, ApiError> {
    if headers.contains_key(header::AUTHORIZATION) {
        Ok(Some(claims_of(auth, method, uri, headers).await?))
    } else {
        Ok(None)
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct Empty {}

async fn wa_register_start(
    Extension(auth): Extension<Arc<AuthService>>,
    Source(source): Source,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    IdemJson(_, idem): IdemJson<Empty>,
) -> Result<Response, ApiError> {
    let claims = claims_of(&auth, &method, &uri, &headers).await?;
    let o = auth.webauthn_register_start(&claims, &source, idem).await?;
    out(o, |s| wire::ceremony_start(CeremonyField::Registration, &s))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct WaRegisterFinishReq {
    registration_txn: String,
    #[schemars(with = "cs_api::openapi::JsonObject")]
    credential: serde_json::Value,
    /// Required by the contract (M2 rev 11 `m2.yaml`, M1 §2), but kept optional in serde so that
    /// a missing, empty or > 100 characters (trimmed) label is `invalid_request` at `/label`, and
    /// the registration txn is not consumed. (serde reads a missing `Option` field as `None`.)
    #[schemars(with = "String", required, length(min = 1, max = 100))]
    label: Option<String>,
}

async fn wa_register_finish(
    Extension(auth): Extension<Arc<AuthService>>,
    Source(source): Source,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    IdemJson(req, idem): IdemJson<WaRegisterFinishReq>,
) -> Result<Response, ApiError> {
    let claims = claims_of(&auth, &method, &uri, &headers).await?;
    let o = auth
        .webauthn_register_finish(
            &claims,
            &req.registration_txn,
            &req.credential,
            req.label.as_deref().unwrap_or_default(),
            &source,
            idem,
        )
        .await?;
    out(o, |p| Reply::json(200, &p))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct WaLoginStartReq {
    tenant: String,
}

async fn wa_login_start(
    Extension(auth): Extension<Arc<AuthService>>,
    Source(source): Source,
    IdemJson(req, idem): IdemJson<WaLoginStartReq>,
) -> Result<Response, ApiError> {
    let o = auth
        .webauthn_login_start(&req.tenant, &source, idem)
        .await?;
    out(o, |s| wire::ceremony_start(CeremonyField::Login, &s))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct WaLoginFinishReq {
    login_txn: String,
    #[schemars(with = "cs_api::openapi::JsonObject")]
    credential: serde_json::Value,
}

async fn wa_login_finish(
    Extension(auth): Extension<Arc<AuthService>>,
    Source(source): Source,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    IdemJson(req, idem): IdemJson<WaLoginFinishReq>,
) -> Result<Response, ApiError> {
    let c = ctx(&method, &uri, &headers)?;
    let ua = user_agent(&headers);
    let o = auth
        .webauthn_login_finish(
            &req.login_txn,
            &req.credential,
            &source,
            ua.as_deref(),
            &c,
            idem,
        )
        .await?;
    out(o, |a| wire::authenticated(&a))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct WaAssertStartReq {
    #[serde(default)]
    #[schemars(with = "String")]
    auth_txn: Option<String>,
}

async fn wa_assert_start(
    Extension(auth): Extension<Arc<AuthService>>,
    Source(source): Source,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    IdemJson(req, idem): IdemJson<WaAssertStartReq>,
) -> Result<Response, ApiError> {
    let claims = optional_claims(&auth, &method, &uri, &headers).await?;
    let o = auth
        .webauthn_assert_start(req.auth_txn.as_deref(), claims.as_ref(), &source, idem)
        .await?;
    out(o, |s| wire::ceremony_start(CeremonyField::Assert, &s))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct WaAssertFinishReq {
    assert_txn: String,
    #[schemars(with = "cs_api::openapi::JsonObject")]
    credential: serde_json::Value,
}

async fn wa_assert_finish(
    Extension(auth): Extension<Arc<AuthService>>,
    Source(source): Source,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    IdemJson(req, idem): IdemJson<WaAssertFinishReq>,
) -> Result<Response, ApiError> {
    let claims = optional_claims(&auth, &method, &uri, &headers).await?;
    let c = ctx(&method, &uri, &headers)?;
    let ua = user_agent(&headers);
    let o = auth
        .webauthn_assert_finish(
            &req.assert_txn,
            &req.credential,
            claims.as_ref(),
            &source,
            ua.as_deref(),
            &c,
            idem,
        )
        .await?;
    out(o, |a| match a {
        AssertOutcome::Authenticated(a) => wire::authenticated(&a),
        AssertOutcome::SteppedUp => Ok(wire::no_content(false)),
    })
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct MfaRecoveryCodeReq {
    auth_txn: String,
    code: String,
}

async fn mfa_recovery_code(
    Extension(auth): Extension<Arc<AuthService>>,
    Source(source): Source,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    IdemJson(req, idem): IdemJson<MfaRecoveryCodeReq>,
) -> Result<Response, ApiError> {
    let c = ctx(&method, &uri, &headers)?;
    let ua = user_agent(&headers);
    let o = auth
        .mfa_recovery_code(&req.auth_txn, &req.code, &source, ua.as_deref(), &c, idem)
        .await?;
    out(o, |a| wire::authenticated(&a))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct RecoveryStartReq {
    tenant: String,
    login: String,
    #[schemars(extend("enum" = ["recovery_code", "email", "device_approval"]))]
    method: String,
    #[serde(default)]
    #[schemars(with = "String")]
    code: Option<String>,
}

async fn recovery_start(
    Extension(auth): Extension<Arc<AuthService>>,
    Source(source): Source,
    headers: HeaderMap,
    IdemJson(req, idem): IdemJson<RecoveryStartReq>,
) -> Result<Response, ApiError> {
    let ua = user_agent(&headers);
    let o = auth
        .recovery_start(
            &req.tenant,
            &req.login,
            &req.method,
            req.code.as_deref(),
            &source,
            ua.as_deref(),
            idem,
        )
        .await?;
    out(o, |r| wire::recovery_start(&r))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
#[serde(deny_unknown_fields)]
struct RecoveryStatusReq {
    #[serde(default)]
    #[schemars(with = "String")]
    token: Option<String>,
    #[serde(default)]
    #[schemars(with = "String")]
    code: Option<String>,
    #[serde(default)]
    #[schemars(with = "String")]
    recovery_txn: Option<String>,
}

async fn recovery_status(
    Extension(auth): Extension<Arc<AuthService>>,
    Source(source): Source,
    IdemJson(req, idem): IdemJson<RecoveryStatusReq>,
) -> Result<Response, ApiError> {
    let by = match (&req.token, &req.recovery_txn, &req.code) {
        (Some(t), None, c) => StatusBy::Link {
            token: t,
            code: c.as_deref(),
        },
        (None, Some(t), None) => StatusBy::Txn(t),
        (None, Some(_), Some(_)) => {
            return Err(field_invalid(
                "/code",
                "code is only sent with an email link token",
            ));
        }
        _ => {
            return Err(field_invalid(
                "/token",
                "exactly one of token and recovery_txn is required",
            ));
        }
    };
    let o = auth.recovery_status(by, &source, idem).await?;
    out(o, |s| wire::recovery_status(&s))
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars")]
struct Items<T> {
    items: Vec<T>,
}

async fn me_sessions(
    Extension(auth): Extension<Arc<AuthService>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let claims = claims_of(&auth, &method, &uri, &headers).await?;
    let items = auth.sessions(&claims).await?;
    Ok(no_store(Json(Items { items }).into_response()))
}

async fn me_session_delete(
    Extension(auth): Extension<Arc<AuthService>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(sid): Path<String>,
    idem: IdemParts,
) -> Result<Response, ApiError> {
    let idem = idem.absent_body()?;
    let claims = match claims_of(&auth, &method, &uri, &headers).await {
        Ok(c) => c,
        // rev 16 P4: only the caller's own session is replayable after revocation.
        Err(e) => {
            return logout_or_replay(&auth, e, idem, &method, &uri, &headers, Some(&sid)).await;
        }
    };
    let o = auth.session_revoke(&claims, &sid, idem).await?;
    out(o, |r| Ok(wire::no_content(r == Revoked::Current)))
}

async fn me_passkeys(
    Extension(auth): Extension<Arc<AuthService>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let claims = claims_of(&auth, &method, &uri, &headers).await?;
    let items = auth.passkeys(&claims).await?;
    Ok(no_store(Json(Items { items }).into_response()))
}

async fn me_passkey_delete(
    Extension(auth): Extension<Arc<AuthService>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(id): Path<String>,
    idem: IdemParts,
) -> Result<Response, ApiError> {
    let idem = idem.absent_body()?;
    let claims = claims_of(&auth, &method, &uri, &headers).await?;
    let o = auth.passkey_delete(&claims, &id, idem).await?;
    out(o, |()| Ok(wire::no_content(false)))
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "cs_api::openapi::schemars", deny_unknown_fields)]
struct Remaining {
    remaining: i64,
}

async fn me_recovery_codes(
    Extension(auth): Extension<Arc<AuthService>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let claims = claims_of(&auth, &method, &uri, &headers).await?;
    let remaining = auth.recovery_codes_remaining(&claims).await?;
    Ok(no_store(Json(Remaining { remaining }).into_response()))
}

async fn me_recovery_codes_new(
    Extension(auth): Extension<Arc<AuthService>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    idem: IdemParts,
) -> Result<Response, ApiError> {
    let idem = idem.absent_body()?;
    let claims = claims_of(&auth, &method, &uri, &headers).await?;
    let o = auth.recovery_codes_generate(&claims, idem).await?;
    out(o, |c| wire::codes(&c))
}

async fn me_recovery_requests(
    Extension(auth): Extension<Arc<AuthService>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let claims = claims_of(&auth, &method, &uri, &headers).await?;
    let items = auth.recovery_requests(&claims).await?;
    Ok(no_store(Json(Items { items }).into_response()))
}

fn request_id(id: &str) -> Result<uuid::Uuid, ApiError> {
    uuid::Uuid::parse_str(id).map_err(|_| {
        ApiError::new(Error::new(ErrorCode::NotFound).with_detail("No such recovery request."))
    })
}

async fn me_recovery_request_cancel(
    Extension(auth): Extension<Arc<AuthService>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(id): Path<String>,
    idem: IdemParts,
) -> Result<Response, ApiError> {
    let idem = idem.absent_body()?;
    let claims = claims_of(&auth, &method, &uri, &headers).await?;
    let o = auth
        .recovery_cancel(&claims, request_id(&id)?, idem)
        .await?;
    out(o, |()| Ok(wire::no_content(false)))
}

async fn me_recovery_request_approve(
    Extension(auth): Extension<Arc<AuthService>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Path(id): Path<String>,
    idem: IdemParts,
) -> Result<Response, ApiError> {
    let idem = idem.absent_body()?;
    let claims = claims_of(&auth, &method, &uri, &headers).await?;
    let o = auth
        .recovery_approve(&claims, request_id(&id)?, idem)
        .await?;
    out(o, |()| Ok(wire::no_content(false)))
}

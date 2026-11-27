//! Signed authorization artifacts (M2 contract §6.3, §6.4; M0 §3 envelope):
//!
//! - `consistency-context/v1` with server-side merge, the 2 KiB limit and the ≤ 32
//!   `affected` hint rule;
//! - `snapshot-handle/v1` (kinds `vector` and `ancestry`), resolved through `context_handles`;
//! - `decision-ticket/v1`.
//!
//! Every artifact is a signed envelope with its own signing context, so a context never
//! verifies as a ticket or a handle (and vice versa) even under the same key. Verification
//! order: size, envelope and signature (cs-crypto), version, then tenant, subject, audience and
//! expiry. Rejections of contexts and handles are `invalid_request` with
//! `consistency_token_invalid`; they are never truncated or ignored (6.4-9).

use crate::ads::Decision;
use crate::policy::limits::{CONTEXT_MAX_AFFECTED, CONTEXT_MAX_BYTES, MAX_HEADER_TOKENS};
use crate::requirement::{Epoch, Requirement, WireComponent, vector_from_wire, vector_to_wire};
use cs_common::error::{Error, ErrorCode, FieldError};
use cs_common::id::{HandleId, ResourceId, SessionId, TenantId, TicketId};
use cs_crypto::cbor::{self, Value};
use cs_crypto::sig::{self, Context, KeyId, KeyResolver, RawSigner, SigError, SnapshotHandleKind};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;
use uuid::Uuid;

/// `errors[].code` for every context / handle rejection (§18).
pub const CONSISTENCY_TOKEN_INVALID: &str = "consistency_token_invalid";
/// Payload version of every artifact in this module.
pub const ARTIFACT_VERSION: u64 = 1;
/// Maximum encoded size of a snapshot handle (design: same as a context, both travel in
/// `CS-Consistency`).
pub const HANDLE_MAX_BYTES: usize = CONTEXT_MAX_BYTES;
/// Maximum encoded size of a decision ticket (M0 §3 default).
pub const TICKET_MAX_BYTES: usize = sig::DEFAULT_MAX_ENVELOPE_BYTES;

/// Why an artifact was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenRejection {
    #[error("artifact exceeds its size limit")]
    Oversized,
    #[error("malformed artifact")]
    Malformed,
    #[error("wrong artifact type")]
    WrongArtifact,
    #[error("bad signature or unknown key")]
    BadSignature,
    #[error("unknown artifact version")]
    UnknownVersion,
    #[error("wrong tenant")]
    WrongTenant,
    #[error("wrong subject")]
    WrongSubject,
    #[error("wrong audience")]
    WrongAudience,
    #[error("expired")]
    Expired,
    #[error("unknown snapshot handle")]
    UnknownHandle,
    #[error("snapshot handle of the wrong kind")]
    WrongKind,
    #[error("too many consistency tokens")]
    TooMany,
}

impl TokenRejection {
    /// The API error for a rejected context or handle (§6.3): `invalid_request`,
    /// `consistency_token_invalid`. The reason is in the cause only.
    pub fn into_consistency_error(self) -> Error {
        Error::new(ErrorCode::InvalidRequest)
            .with_detail("A consistency token is invalid.")
            .with_field_error(FieldError {
                pointer: String::new(),
                code: CONSISTENCY_TOKEN_INVALID.to_owned(),
                detail: "The consistency token was rejected.".to_owned(),
            })
            .with_cause(self)
    }
}

fn map_sig(e: SigError) -> TokenRejection {
    match e {
        SigError::TooLarge { .. } => TokenRejection::Oversized,
        SigError::WrongContext | SigError::UnknownContext => TokenRejection::WrongArtifact,
        SigError::UnknownKey | SigError::BadSignature | SigError::InvalidKeyId => {
            TokenRejection::BadSignature
        }
        _ => TokenRejection::Malformed,
    }
}

/// A signing key for one artifact type.
#[derive(Clone)]
pub struct ArtifactSigner {
    pub key_id: KeyId,
    pub signer: Arc<dyn RawSigner>,
}

impl fmt::Debug for ArtifactSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArtifactSigner")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl ArtifactSigner {
    fn sign_bytes(&self, context: Context, payload: &[u8], max: usize) -> Result<Vec<u8>, Error> {
        sig::sign_payload_bytes(context, &self.key_id, payload, self.signer.as_ref(), max)
            .map_err(Error::internal)
    }
}

/// What a verifier expects of a context or handle.
#[derive(Debug, Clone, Copy)]
pub struct Expect<'a> {
    pub tid: TenantId,
    pub sub: &'a str,
    pub aud: &'a str,
    /// Current time, unix seconds.
    pub now_s: u64,
}

/// Verify the envelope, then return the payload bytes after checking `v`.
fn open(
    text: &str,
    context: Context,
    resolver: &dyn KeyResolver,
    max: usize,
) -> Result<Vec<u8>, TokenRejection> {
    let bytes = sig::from_text(text, max).map_err(map_sig)?;
    let v = sig::verify_bytes(&bytes, context, resolver, max).map_err(map_sig)?;
    // Version first, so an unknown version is reported as such and not as a schema mismatch.
    let value = cbor::decode_canonical(&v.payload, max).map_err(|_| TokenRejection::Malformed)?;
    let Value::Map(entries) = value else {
        return Err(TokenRejection::Malformed);
    };
    let version = entries.iter().find_map(|(k, val)| match (k, val) {
        (Value::Text(k), Value::Unsigned(n)) if k == "v" => Some(*n),
        _ => None,
    });
    match version {
        Some(ARTIFACT_VERSION) => Ok(v.payload),
        Some(_) => Err(TokenRejection::UnknownVersion),
        None => Err(TokenRejection::Malformed),
    }
}

fn decode<T: serde::de::DeserializeOwned>(payload: &[u8], max: usize) -> Result<T, TokenRejection> {
    cbor::from_canonical(payload, max).map_err(|_| TokenRejection::Malformed)
}

fn check_binding(
    tid: TenantId,
    sub: &str,
    aud: &str,
    exp: u64,
    e: &Expect<'_>,
) -> Result<(), TokenRejection> {
    if tid != e.tid {
        return Err(TokenRejection::WrongTenant);
    }
    if sub != e.sub {
        return Err(TokenRejection::WrongSubject);
    }
    if aud != e.aud {
        return Err(TokenRejection::WrongAudience);
    }
    if e.now_s >= exp {
        return Err(TokenRejection::Expired);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// consistency-context/v1
// ---------------------------------------------------------------------------------------------

/// An `affected` hint entry: `[kind, id, version]` (informational, §6.3).
pub type Affected = (String, Uuid, u64);

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextPayload {
    v: u64,
    tid: TenantId,
    iss: String,
    aud: String,
    sub: String,
    vec: Vec<WireComponent>,
    affected: Vec<Affected>,
    #[serde(default, skip_serializing_if = "is_false")]
    affected_truncated: bool,
    epoch: [u64; 2],
    iat: u64,
    exp: u64,
}

/// Input for issuing a consistency context.
#[derive(Debug, Clone)]
pub struct ContextSpec<'a> {
    pub tid: TenantId,
    pub sub: &'a str,
    pub aud: &'a str,
    /// The writer's committed positions and epoch.
    pub written: &'a Requirement,
    /// Everything the request carried (all its tokens, merged); merged in server-side [R11].
    pub carried: &'a Requirement,
    /// Hints, most specific first; more than 32 are cut to 32 with `affected_truncated`.
    pub affected: Vec<Affected>,
    pub now_s: u64,
    pub ttl_s: u64,
}

/// Issues consistency contexts.
#[derive(Debug, Clone)]
pub struct ContextIssuer {
    pub iss: String,
    pub signer: ArtifactSigner,
}

impl ContextIssuer {
    /// Issue a context (base64url text). The vector is the merge of `written` and `carried`
    /// [R11]; a context exceeding 2,048 bytes for any reason other than the hint list is an
    /// `internal` error, never truncated.
    pub fn issue(&self, spec: ContextSpec<'_>) -> Result<String, Error> {
        let req = spec.written.merge(spec.carried).map_err(Error::internal)?;
        let mut affected = spec.affected;
        let truncated = affected.len() > CONTEXT_MAX_AFFECTED;
        affected.truncate(CONTEXT_MAX_AFFECTED);
        let p = ContextPayload {
            v: ARTIFACT_VERSION,
            tid: spec.tid,
            iss: self.iss.clone(),
            aud: spec.aud.to_owned(),
            sub: spec.sub.to_owned(),
            vec: vector_to_wire(&req.vector),
            affected,
            affected_truncated: truncated,
            epoch: req.epoch.to_wire(),
            iat: spec.now_s,
            exp: spec.now_s.saturating_add(spec.ttl_s),
        };
        let payload = cbor::to_canonical(&p).map_err(Error::internal)?;
        let env =
            self.signer
                .sign_bytes(Context::ConsistencyContext, &payload, CONTEXT_MAX_BYTES)?;
        Ok(sig::to_text(&env))
    }
}

/// A verified context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedContext {
    pub requirement: Requirement,
    pub iss: String,
    pub affected: Vec<Affected>,
    pub affected_truncated: bool,
    pub iat: u64,
    pub exp: u64,
}

/// Verify a consistency context.
pub fn verify_context(
    text: &str,
    resolver: &dyn KeyResolver,
    expect: &Expect<'_>,
) -> Result<VerifiedContext, TokenRejection> {
    let payload = open(
        text,
        Context::ConsistencyContext,
        resolver,
        CONTEXT_MAX_BYTES,
    )?;
    let p: ContextPayload = decode(&payload, CONTEXT_MAX_BYTES)?;
    check_binding(p.tid, &p.sub, &p.aud, p.exp, expect)?;
    if p.affected.len() > CONTEXT_MAX_AFFECTED || p.iat > p.exp {
        return Err(TokenRejection::Malformed);
    }
    let vector = vector_from_wire(&p.vec).map_err(|_| TokenRejection::Malformed)?;
    Ok(VerifiedContext {
        requirement: Requirement::new(vector, Epoch::from_wire(p.epoch)),
        iss: p.iss,
        affected: p.affected,
        affected_truncated: p.affected_truncated,
        iat: p.iat,
        exp: p.exp,
    })
}

/// Split a `CS-Consistency` header value into at most 4 tokens.
pub fn split_header(value: &str) -> Result<Vec<&str>, TokenRejection> {
    let toks: Vec<&str> = value.split(',').map(str::trim).collect();
    if toks.len() > MAX_HEADER_TOKENS {
        return Err(TokenRejection::TooMany);
    }
    if toks.iter().any(|t| t.is_empty()) {
        return Err(TokenRejection::Malformed);
    }
    Ok(toks)
}

/// Peek at the signing context of an envelope (unverified), to route a token to the context
/// or handle verifier. The verifier still checks the context.
pub fn envelope_context(text: &str) -> Result<Context, TokenRejection> {
    let bytes = sig::from_text(text, CONTEXT_MAX_BYTES).map_err(map_sig)?;
    let v = cbor::decode_canonical(&bytes, CONTEXT_MAX_BYTES).map_err(|e| match e {
        cbor::CborError::TooLarge { .. } => TokenRejection::Oversized,
        _ => TokenRejection::Malformed,
    })?;
    match v {
        Value::Array(items) if items.len() == 5 => match &items[1] {
            Value::Text(c) => c.parse().map_err(|_| TokenRejection::WrongArtifact),
            _ => Err(TokenRejection::Malformed),
        },
        _ => Err(TokenRejection::Malformed),
    }
}

// ---------------------------------------------------------------------------------------------
// snapshot-handle/v1
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HandlePayload {
    pub v: u64,
    pub tid: TenantId,
    pub sub: String,
    pub aud: String,
    pub handle_id: HandleId,
    pub kind: SnapshotHandleKind,
    pub exp: u64,
}

/// Content of a `vector` handle (stored in `context_handles`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VectorHandleContent {
    pub vec: Vec<WireComponent>,
    pub epoch: [u64; 2],
}

/// Content of an `ancestry` handle [R18]: the signed ancestry snapshot M3 data-plane tokens
/// carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AncestryHandleContent {
    pub resource: ResourceId,
    pub generation: u64,
    /// `[[resource_id, generation]…]`, the resource first, root last; ≤ 256 entries.
    pub chain: Vec<(ResourceId, u64)>,
    /// BLAKE3 of the deterministic CBOR of `[[resource_id, acl_version]…]` in chain order.
    #[serde(with = "cs_crypto::cbor::bstr")]
    pub acl_versions: Vec<u8>,
    pub epoch: [u64; 2],
}

/// Sign a handle payload.
pub(crate) fn sign_handle(signer: &ArtifactSigner, p: &HandlePayload) -> Result<String, Error> {
    let payload = cbor::to_canonical(p).map_err(Error::internal)?;
    let env = signer.sign_bytes(Context::SnapshotHandle, &payload, HANDLE_MAX_BYTES)?;
    Ok(sig::to_text(&env))
}

/// Verify a handle envelope and its binding (the stored content is checked by the resolver).
pub(crate) fn verify_handle(
    text: &str,
    resolver: &dyn KeyResolver,
    expect: &Expect<'_>,
) -> Result<HandlePayload, TokenRejection> {
    let payload = open(text, Context::SnapshotHandle, resolver, HANDLE_MAX_BYTES)?;
    let p: HandlePayload = decode(&payload, HANDLE_MAX_BYTES)?;
    check_binding(p.tid, &p.sub, &p.aud, p.exp, expect)?;
    Ok(p)
}

// ---------------------------------------------------------------------------------------------
// decision-ticket/v1
// ---------------------------------------------------------------------------------------------

/// `decision-ticket/v1` claims (§6.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketClaims {
    pub v: u64,
    pub tid: TenantId,
    pub ticket_id: TicketId,
    pub sub: String,
    pub sid: Option<SessionId>,
    /// Node or channel class.
    pub aud: String,
    pub op: String,
    pub resource: ResourceId,
    pub version_or_channel: String,
    #[serde(with = "cs_crypto::cbor::bstr")]
    pub snapshot_id: Vec<u8>,
    pub epoch: [u64; 2],
    pub iat: u64,
    pub exp: u64,
}

/// Input for issuing a ticket.
#[derive(Debug, Clone)]
pub struct TicketSpec<'a> {
    pub tid: TenantId,
    pub sub: &'a str,
    pub sid: Option<SessionId>,
    pub aud: &'a str,
    pub op: &'a str,
    pub resource: ResourceId,
    pub version_or_channel: &'a str,
    pub now_s: u64,
    pub ttl_s: u64,
}

/// Issue a decision ticket for an allowing decision (M2: tests and internal API only). The
/// ticket never outlives the decision. A ticket never replaces revocation checks (6.4-10).
pub fn issue_ticket(
    signer: &ArtifactSigner,
    decision: &Decision,
    spec: TicketSpec<'_>,
) -> Result<(TicketId, String), Error> {
    if !decision.allow {
        return Err(Error::new(ErrorCode::PermissionDenied));
    }
    let ticket_id = TicketId::generate().map_err(Error::internal)?;
    let decision_exp_s = decision.expires_at_ms.div_euclid(1000);
    let exp = spec
        .now_s
        .saturating_add(spec.ttl_s)
        .min(u64::try_from(decision_exp_s).unwrap_or(0));
    if exp <= spec.now_s {
        return Err(Error::new(ErrorCode::PermissionDenied));
    }
    let c = TicketClaims {
        v: ARTIFACT_VERSION,
        tid: spec.tid,
        ticket_id,
        sub: spec.sub.to_owned(),
        sid: spec.sid,
        aud: spec.aud.to_owned(),
        op: spec.op.to_owned(),
        resource: spec.resource,
        version_or_channel: spec.version_or_channel.to_owned(),
        snapshot_id: decision.snapshot_id.to_vec(),
        epoch: decision.epoch.to_wire(),
        iat: spec.now_s,
        exp,
    };
    let payload = cbor::to_canonical(&c).map_err(Error::internal)?;
    let env = signer.sign_bytes(Context::DecisionTicket, &payload, TICKET_MAX_BYTES)?;
    Ok((ticket_id, sig::to_text(&env)))
}

/// What a ticket consumer expects.
#[derive(Debug, Clone, Copy)]
pub struct TicketExpect<'a> {
    pub tid: TenantId,
    pub aud: &'a str,
    pub now_s: u64,
}

/// Verify a decision ticket. Consumers (M3 storage, M6 realtime) additionally check `sub`,
/// `sid`, `op`, `resource` and their own revocation state.
pub fn verify_ticket(
    text: &str,
    resolver: &dyn KeyResolver,
    expect: &TicketExpect<'_>,
) -> Result<TicketClaims, TokenRejection> {
    let payload = open(text, Context::DecisionTicket, resolver, TICKET_MAX_BYTES)?;
    let c: TicketClaims = decode(&payload, TICKET_MAX_BYTES)?;
    if c.tid != expect.tid {
        return Err(TokenRejection::WrongTenant);
    }
    if c.aud != expect.aud {
        return Err(TokenRejection::WrongAudience);
    }
    if expect.now_s >= c.exp {
        return Err(TokenRejection::Expired);
    }
    if c.snapshot_id.len() != 32 || c.iat > c.exp {
        return Err(TokenRejection::Malformed);
    }
    Ok(c)
}

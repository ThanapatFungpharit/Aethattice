//! Consistency contexts and snapshot handles (spec §6.4; M2 contract §3): a signed statement of what
//! a write changed, which a later read sends along to be decided at or after it.

use crate::artifact::{self, signing_key};
use crate::decision::Epochs;
use crate::error::AuthzError;
use cs_common::error::{Error, ErrorCode, FieldError};
use cs_common::id::{TenantId, new_v7};
use cs_common::vector::ConsistencyVector;
use cs_crypto::sig::{self, Context, KeyId, SigError, StaticKeyResolver};
use cs_db::{DbError, DomainPool};
use cs_kms::{Kms, KmsError};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// KMS key of contexts and handles.
pub const CONTEXT_KEY: &str = "authz-context";
const VERSION: u32 = 1;
/// Longest envelope accepted, the top of the inline limit's range (§3.1).
const MAX_ENVELOPE_BYTES: usize = 4096;
/// Bound of the `content` column.
const MAX_CONTENT_BYTES: usize = 65_536;
/// Unknown key versions in requests may make a process read the keys again only this often.
const KEY_REFRESH: Duration = Duration::from_secs(1);

/// The versions a write produced.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Affected {
    /// `(resource, acl_version)`.
    pub resources: Vec<(Uuid, i64)>,
    /// `(group, membership_version)`.
    pub groups: Vec<(Uuid, i64)>,
    /// `(type, schema version)`.
    pub schemas: Vec<(String, i32)>,
}

/// Whom an artifact is for, and how long it is valid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    v: u32,
    tenant_id: TenantId,
    issuer: String,
    audience: String,
    principal: Uuid,
    global_epoch: i64,
    tenant_epoch: i64,
    /// Seconds since the Unix epoch.
    issued_at: u64,
    expires_at: u64,
}

/// What a context says, and what a handle's row holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Content {
    vector: ConsistencyVector,
    affected: Affected,
}

/// Payload of `consistency-context/v1`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InlineContext {
    binding: Binding,
    content: Content,
}

/// Payload of `snapshot-handle/v1`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Handle {
    binding: Binding,
    handle_id: Uuid,
}

fn count_rejection(reason: &'static str) {
    metrics::counter!("cs_authz_context_rejections_total", "reason" => reason).increment(1);
}

fn refused(code: &'static str, detail: &str) -> Box<Error> {
    count_rejection(code);
    let error = Error::new(ErrorCode::InvalidRequest).with_field_error(FieldError {
        pointer: String::new(),
        code: code.to_owned(),
        detail: detail.to_owned(),
    });
    Box::new(error)
}

fn invalid() -> Box<Error> {
    refused(
        "consistency_context_invalid",
        "The consistency token is not valid.",
    )
}

/// As for a missing resource, so that nothing about another tenant shows (§3.3).
fn not_found() -> Box<Error> {
    count_rejection("other_caller");
    Box::new(Error::new(ErrorCode::NotFound))
}

struct Keys {
    resolver: Arc<StaticKeyResolver>,
    read_at: Option<Instant>,
}

/// Issues and opens the consistency tokens of one API.
pub struct Contexts {
    authz: DomainPool,
    kms: Arc<dyn Kms>,
    /// The deployment: issuer and audience are the same API in M2.
    audience: String,
    lifetime: Duration,
    inline_limit: usize,
    keys: Mutex<Keys>,
}

impl std::fmt::Debug for Contexts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Contexts")
            .field("audience", &self.audience)
            .field("lifetime", &self.lifetime)
            .field("inline_limit", &self.inline_limit)
            .finish_non_exhaustive()
    }
}

impl Contexts {
    /// `inline_limit`: a larger context becomes a handle (§3.1).
    pub fn new(
        authz: DomainPool,
        kms: Arc<dyn Kms>,
        audience: &str,
        lifetime: Duration,
        inline_limit: usize,
    ) -> Self {
        Self {
            authz,
            kms,
            audience: audience.to_owned(),
            lifetime,
            inline_limit: inline_limit.min(MAX_ENVELOPE_BYTES),
            keys: Mutex::new(Keys {
                resolver: Arc::new(StaticKeyResolver::new()),
                read_at: None,
            }),
        }
    }

    /// The token of a write. `vector`: its outbox positions, merged with those the request itself
    /// depended on, so that a chain of writes keeps its order.
    pub async fn issue(
        &self,
        tenant: TenantId,
        principal: Uuid,
        epochs: Epochs,
        vector: ConsistencyVector,
        affected: Affected,
    ) -> Result<String, AuthzError> {
        let issued_at = unix_seconds();
        let binding = Binding {
            v: VERSION,
            tenant_id: tenant,
            issuer: self.audience.clone(),
            audience: self.audience.clone(),
            principal,
            global_epoch: epochs.global,
            tenant_epoch: epochs.tenant,
            issued_at,
            expires_at: issued_at.saturating_add(self.lifetime.as_secs()),
        };
        let content = Content { vector, affected };
        let key = signing_key(self.kms.as_ref(), CONTEXT_KEY).await?;
        let kms = self.kms.as_ref();
        let context = InlineContext { binding, content };
        // Measured before it is signed; the envelope around the payload adds a fixed part.
        let size = cs_crypto::cbor::to_canonical(&context)
            .map_err(artifact::artifact)?
            .len();
        if size + ENVELOPE_OVERHEAD <= self.inline_limit {
            let envelope = artifact::sign(
                kms,
                &key,
                Context::ConsistencyContext,
                &context,
                MAX_ENVELOPE_BYTES,
            )
            .await?;
            return Ok(sig::to_text(&envelope));
        }
        let InlineContext { binding, content } = context;
        let handle_id = new_v7().map_err(DbError::from)?;
        // Stored first: a signed handle always finds its row.
        self.store(&binding, handle_id, &content).await?;
        let handle = Handle { binding, handle_id };
        let envelope = artifact::sign(
            kms,
            &key,
            Context::SnapshotHandle,
            &handle,
            MAX_ENVELOPE_BYTES,
        )
        .await?;
        Ok(sig::to_text(&envelope))
    }

    /// The positions that a token of `principal` names, with the rejections of §3.3.
    pub async fn open(
        &self,
        token: &str,
        tenant: TenantId,
        principal: Uuid,
    ) -> Result<ConsistencyVector, Box<Error>> {
        let envelope = sig::from_text(token, MAX_ENVELOPE_BYTES).map_err(|_| invalid())?;
        let context = self
            .verify::<InlineContext>(&envelope, Context::ConsistencyContext)
            .await;
        match context {
            Ok(context) => {
                self.check(&context.binding, tenant)?;
                Ok(context.content.vector)
            }
            Err(Refusal::Signature(SigError::WrongContext)) => {
                let handle = self
                    .verify::<Handle>(&envelope, Context::SnapshotHandle)
                    .await
                    .map_err(Refusal::into_error)?;
                if handle.binding.principal != principal {
                    return Err(not_found());
                }
                self.check(&handle.binding, tenant)?;
                Ok(self.load(&handle).await?.vector)
            }
            Err(refusal) => Err(refusal.into_error()),
        }
    }

    /// A verified binding against the caller. Another tenant or audience is reported before the age.
    fn check(&self, binding: &Binding, tenant: TenantId) -> Result<(), Box<Error>> {
        if binding.v != VERSION {
            return Err(invalid());
        }
        if binding.tenant_id != tenant
            || binding.audience != self.audience
            || binding.issuer != self.audience
        {
            return Err(not_found());
        }
        if unix_seconds() >= binding.expires_at {
            return Err(refused(
                "consistency_context_expired",
                "The consistency token has expired. Read again without it.",
            ));
        }
        Ok(())
    }

    async fn verify<T: DeserializeOwned>(
        &self,
        envelope: &[u8],
        context: Context,
    ) -> Result<T, Refusal> {
        let verify = |keys: &StaticKeyResolver| {
            sig::verify::<T>(envelope, context, keys, MAX_ENVELOPE_BYTES)
                .map(|verified| verified.payload)
        };
        let keys = {
            let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            keys.resolver.clone()
        };
        match verify(&keys) {
            Err(SigError::UnknownKey) => {}
            result => return result.map_err(Refusal::Signature),
        }
        {
            let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            if keys.read_at.is_some_and(|at| at.elapsed() < KEY_REFRESH) {
                // Another request may have read them just now.
                return verify(&keys.resolver).map_err(Refusal::Signature);
            }
            keys.read_at = Some(Instant::now());
        }
        let read = Arc::new(self.read_keys().await.map_err(Refusal::Internal)?);
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        keys.resolver = read;
        verify(&keys.resolver).map_err(Refusal::Signature)
    }

    async fn read_keys(&self) -> Result<StaticKeyResolver, AuthzError> {
        let mut keys = StaticKeyResolver::new();
        let current = match self.kms.current(CONTEXT_KEY).await {
            // No context was ever issued.
            Err(KmsError::UnknownKey(_)) => return Ok(keys),
            found => found?,
        };
        for version in 1..=current.version() {
            let key = KeyId::new(CONTEXT_KEY, version).map_err(artifact::artifact)?;
            let public = self.kms.public_key(&key).await?;
            let contexts = [Context::ConsistencyContext, Context::SnapshotHandle];
            keys.insert(key, public, &contexts);
        }
        Ok(keys)
    }

    async fn store(
        &self,
        binding: &Binding,
        handle_id: Uuid,
        content: &Content,
    ) -> Result<(), AuthzError> {
        let content = cs_crypto::cbor::to_canonical(content).map_err(artifact::artifact)?;
        let row = Arc::new((binding.clone(), content));
        let expires_at = i64::try_from(binding.expires_at).unwrap_or(i64::MAX);
        self.authz
            .transaction(move |tx| {
                let row = row.clone();
                Box::pin(async move {
                    sqlx::query(
                        "INSERT INTO snapshot_handles \
                         (tenant_id, handle_id, principal, audience, content, expires_at) \
                         VALUES ($1, $2, $3, $4, $5, to_timestamp($6::bigint))",
                    )
                    .bind(row.0.tenant_id.as_uuid())
                    .bind(handle_id)
                    .bind(row.0.principal)
                    .bind(&row.0.audience)
                    .bind(&row.1)
                    .bind(expires_at)
                    .execute(tx.conn())
                    .await?;
                    Ok(())
                })
            })
            .await?;
        Ok(())
    }

    async fn load(&self, handle: &Handle) -> Result<Content, Box<Error>> {
        let (tenant, handle_id) = (handle.binding.tenant_id, handle.handle_id);
        let row: Option<(Uuid, String, Vec<u8>)> = self
            .authz
            .transaction(move |tx| {
                Box::pin(async move {
                    let sql = "SELECT principal, audience, content FROM snapshot_handles \
                               WHERE tenant_id = $1 AND handle_id = $2";
                    Ok(sqlx::query_as(sql)
                        .bind(tenant.as_uuid())
                        .bind(handle_id)
                        .fetch_optional(tx.conn())
                        .await?)
                })
            })
            .await
            .map_err(|error| Box::new(error.into()))?;
        let (principal, audience, content) = row.ok_or_else(not_found)?;
        if principal != handle.binding.principal || audience != handle.binding.audience {
            return Err(not_found());
        }
        cs_crypto::cbor::from_canonical(&content, MAX_CONTENT_BYTES)
            .map_err(|error| Box::new(Error::internal(error)))
    }
}

/// The envelope without its payload: version, context, key name and version, signature and the CBOR
/// headers.
const ENVELOPE_OVERHEAD: usize = 128;

enum Refusal {
    Signature(SigError),
    /// The KMS did not answer: not the client's fault.
    Internal(AuthzError),
}

impl Refusal {
    fn into_error(self) -> Box<Error> {
        match self {
            Refusal::Signature(_) => invalid(),
            Refusal::Internal(error) => Box::new(error.into()),
        }
    }
}

fn unix_seconds() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap_or_default().as_secs()
}

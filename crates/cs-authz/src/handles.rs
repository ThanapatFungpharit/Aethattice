//! Snapshot handles (`snapshot-handle/v1`, M2 contract §6.3) and `CS-Consistency` header
//! resolution.
//!
//! A handle is a signed reference `{v, tid, sub, aud, handle_id, kind, exp}` to immutable
//! content stored in authz `context_handles`, bound to tenant, subject, audience and expiry.
//! Kinds: `vector` (requirements larger than the context limit) and `ancestry` `[R18]` (the
//! signed ancestry snapshot that M3 data-plane tokens carry). Unknown handles, a stored row
//! that does not match the signed binding, and expired rows are rejected.

use crate::ads::read_state;
use crate::policy::limits::MAX_DEPTH;
use crate::requirement::{Epoch, Requirement, vector_from_wire, vector_to_wire};
use crate::tokens::{
    AncestryHandleContent, ArtifactSigner, Expect, HandlePayload, TokenRejection,
    VectorHandleContent, envelope_context, sign_handle, split_header, verify_context,
    verify_handle,
};
use cs_common::error::{Error, ErrorCode};
use cs_common::id::{HandleId, ResourceId, TenantId};
use cs_crypto::sig::{Context, KeyResolver, SnapshotHandleKind};
use cs_db::{DbError, DomainPool};
use uuid::Uuid;

/// Maximum stored content size (bytes).
const MAX_CONTENT: usize = 48 * 1024;

/// Resolved handle content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedHandle {
    Vector(Requirement),
    Ancestry(AncestryHandleContent),
}

/// Issues and resolves snapshot handles against the authz domain.
#[derive(Debug, Clone)]
pub struct HandleStore {
    pool: DomainPool,
    signer: ArtifactSigner,
}

fn reject(r: TokenRejection) -> Error {
    r.into_consistency_error()
}

impl HandleStore {
    pub fn new(pool: DomainPool, signer: ArtifactSigner) -> Self {
        Self { pool, signer }
    }

    async fn store(
        &self,
        tid: TenantId,
        kind: SnapshotHandleKind,
        sub: &str,
        aud: &str,
        content: Vec<u8>,
        exp_s: u64,
    ) -> Result<HandleId, Error> {
        if content.len() > MAX_CONTENT {
            return Err(Error::internal(DbError::Invalid(
                "snapshot handle content too large".into(),
            )));
        }
        let handle_id = HandleId::generate().map_err(Error::internal)?;
        let (sub, aud) = (sub.to_owned(), aud.to_owned());
        let exp = i64::try_from(exp_s).map_err(Error::internal)?;
        self.pool
            .transaction(move |tx| {
                let (sub, aud, content) = (sub.clone(), aud.clone(), content.clone());
                Box::pin(async move {
                    sqlx::query(
                        "INSERT INTO context_handles (tenant_id, handle_id, kind, subject, audience, content, expires_at) \
                         VALUES ($1, $2, $3, $4, $5, $6, to_timestamp($7::bigint))",
                    )
                    .bind(tid.as_uuid())
                    .bind(handle_id.as_uuid())
                    .bind(kind.as_str())
                    .bind(&sub)
                    .bind(&aud)
                    .bind(&content)
                    .bind(exp)
                    .execute(tx.conn())
                    .await?;
                    Ok(())
                })
            })
            .await
            .map_err(Error::from)?;
        Ok(handle_id)
    }

    fn sign(
        &self,
        tid: TenantId,
        sub: &str,
        aud: &str,
        handle_id: HandleId,
        kind: SnapshotHandleKind,
        exp: u64,
    ) -> Result<String, Error> {
        sign_handle(
            &self.signer,
            &HandlePayload {
                v: crate::tokens::ARTIFACT_VERSION,
                tid,
                sub: sub.to_owned(),
                aud: aud.to_owned(),
                handle_id,
                kind,
                exp,
            },
        )
    }

    /// Issue a `vector` handle for a requirement (stored, then signed after commit).
    pub async fn issue_vector(
        &self,
        tid: TenantId,
        sub: &str,
        aud: &str,
        req: &Requirement,
        now_s: u64,
        ttl_s: u64,
    ) -> Result<(HandleId, String), Error> {
        let content = cs_crypto::cbor::to_canonical(&VectorHandleContent {
            vec: vector_to_wire(&req.vector),
            epoch: req.epoch.to_wire(),
        })
        .map_err(Error::internal)?;
        let exp = now_s.saturating_add(ttl_s);
        let id = self
            .store(tid, SnapshotHandleKind::Vector, sub, aud, content, exp)
            .await?;
        Ok((
            id,
            self.sign(tid, sub, aud, id, SnapshotHandleKind::Vector, exp)?,
        ))
    }

    /// Build the ancestry snapshot of `resource` from one evaluation snapshot of the
    /// projection: the chain to the root (≤ 256, root last) with generations, the digest of
    /// the ACL versions and the epoch.
    pub async fn ancestry(
        &self,
        tid: TenantId,
        resource: ResourceId,
    ) -> Result<AncestryHandleContent, Error> {
        self.pool
            .evaluation_snapshot(move |tx| {
                Box::pin(async move {
                    let st = read_state(tx, tid).await?;
                    let mut chain: Vec<(ResourceId, u64)> = Vec::new();
                    let mut acls: Vec<(ResourceId, u64)> = Vec::new();
                    let mut cur = Some(*resource.as_uuid());
                    while let Some(id) = cur {
                        if chain.len() >= MAX_DEPTH {
                            return Err(DbError::app(Error::new(ErrorCode::InvalidRequest)));
                        }
                        let row: Option<(Option<Uuid>, i64, i64, String)> = sqlx::query_as(
                            "SELECT parent_id, generation, acl_version, state FROM proj_resources \
                             WHERE tenant_id = $1 AND resource_id = $2",
                        )
                        .bind(tid.as_uuid())
                        .bind(id)
                        .fetch_optional(tx.conn())
                        .await?;
                        let Some((parent, generation, acl, state)) = row else {
                            return Err(DbError::app(Error::new(ErrorCode::NotFound)));
                        };
                        if state != "active" {
                            return Err(DbError::app(Error::new(ErrorCode::NotFound)));
                        }
                        let rid = ResourceId::from_uuid(id)
                            .map_err(|e| DbError::Invalid(e.to_string()))?;
                        chain.push((rid, u64::try_from(generation).unwrap_or(0)));
                        acls.push((rid, u64::try_from(acl).unwrap_or(0)));
                        cur = parent;
                    }
                    let digest = cs_crypto::cbor::to_canonical(&acls)
                        .map_err(|e| DbError::Invalid(e.to_string()))?;
                    let generation = chain.first().map(|c| c.1).unwrap_or(0);
                    Ok(AncestryHandleContent {
                        resource,
                        generation,
                        chain,
                        acl_versions: blake3::hash(&digest).as_bytes().to_vec(),
                        epoch: st.epoch.to_wire(),
                    })
                })
            })
            .await
            .map_err(Error::from)
    }

    /// Issue an `ancestry` handle for `resource` [R18].
    pub async fn issue_ancestry(
        &self,
        tid: TenantId,
        sub: &str,
        aud: &str,
        resource: ResourceId,
        now_s: u64,
        ttl_s: u64,
    ) -> Result<(HandleId, String, AncestryHandleContent), Error> {
        let a = self.ancestry(tid, resource).await?;
        let content = cs_crypto::cbor::to_canonical(&a).map_err(Error::internal)?;
        let exp = now_s.saturating_add(ttl_s);
        let id = self
            .store(tid, SnapshotHandleKind::Ancestry, sub, aud, content, exp)
            .await?;
        let text = self.sign(tid, sub, aud, id, SnapshotHandleKind::Ancestry, exp)?;
        Ok((id, text, a))
    }

    /// Verify a handle and resolve its stored content. Rejections are
    /// `invalid_request`/`consistency_token_invalid` with the [`TokenRejection`] as cause.
    pub async fn resolve(
        &self,
        text: &str,
        resolver: &dyn KeyResolver,
        expect: &Expect<'_>,
    ) -> Result<ResolvedHandle, Error> {
        let p = verify_handle(text, resolver, expect).map_err(reject)?;
        let (tid, hid) = (p.tid, p.handle_id);
        let row: Option<(String, String, String, Vec<u8>, bool)> = self
            .pool
            .evaluation_snapshot(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_as(
                        "SELECT kind, subject, audience, content, expires_at > now() FROM context_handles \
                         WHERE tenant_id = $1 AND handle_id = $2",
                    )
                    .bind(tid.as_uuid())
                    .bind(hid.as_uuid())
                    .fetch_optional(tx.conn())
                    .await?)
                })
            })
            .await
            .map_err(Error::from)?;
        let Some((kind, subject, audience, content, live)) = row else {
            return Err(reject(TokenRejection::UnknownHandle));
        };
        if kind != p.kind.as_str() || subject != p.sub || audience != p.aud {
            return Err(reject(TokenRejection::UnknownHandle));
        }
        if !live {
            return Err(reject(TokenRejection::Expired));
        }
        match p.kind {
            SnapshotHandleKind::Vector => {
                let c: VectorHandleContent = cs_crypto::cbor::from_canonical(&content, MAX_CONTENT)
                    .map_err(|_| reject(TokenRejection::Malformed))?;
                let v = vector_from_wire(&c.vec).map_err(|_| reject(TokenRejection::Malformed))?;
                Ok(ResolvedHandle::Vector(Requirement::new(
                    v,
                    Epoch::from_wire(c.epoch),
                )))
            }
            SnapshotHandleKind::Ancestry => {
                let c: AncestryHandleContent =
                    cs_crypto::cbor::from_canonical(&content, MAX_CONTENT)
                        .map_err(|_| reject(TokenRejection::Malformed))?;
                Ok(ResolvedHandle::Ancestry(c))
            }
        }
    }

    /// Resolve a `CS-Consistency` header (≤ 4 comma-separated contexts or `vector` handles)
    /// into the requirements it carries. Any invalid token rejects the request (never ignored,
    /// 6.4-9).
    pub async fn resolve_header(
        &self,
        value: &str,
        resolver: &dyn KeyResolver,
        expect: &Expect<'_>,
    ) -> Result<Vec<Requirement>, Error> {
        let mut out = Vec::new();
        for t in split_header(value).map_err(reject)? {
            match envelope_context(t).map_err(reject)? {
                Context::ConsistencyContext => {
                    out.push(
                        verify_context(t, resolver, expect)
                            .map_err(reject)?
                            .requirement,
                    );
                }
                Context::SnapshotHandle => match self.resolve(t, resolver, expect).await? {
                    ResolvedHandle::Vector(r) => out.push(r),
                    ResolvedHandle::Ancestry(_) => return Err(reject(TokenRejection::WrongKind)),
                },
                _ => return Err(reject(TokenRejection::WrongArtifact)),
            }
        }
        Ok(out)
    }
}

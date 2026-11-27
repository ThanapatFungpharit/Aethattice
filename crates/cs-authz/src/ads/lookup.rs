//! `lookup(principal, permission, type, within)` (M2 contract §6.2; spec §6.3).
//!
//! Resources reachable from the principal's subjects through `proj_subject_index` ("roots"),
//! plus descendants under them, each candidate confirmed by a full check in the same
//! snapshot. One page = one read-only REPEATABLE READ transaction at a satisfied requirement;
//! ≤ 200 results and ≤ 4,096 scanned rows per page; continuation through an HMAC cursor that
//! carries the page's requirement, so later pages never go back in consistency `[R10]`.
//!
//! Exactly-once rules (design): a root is emitted only from the first subject (in canonical
//! (kind, id) order) holding a tuple on it; a descendant that itself has a tuple for any of
//! the principal's subjects is skipped by the descent (it is its own root). Roots are always
//! descended, even when they do not grant `permission` themselves. With `within`, only strict
//! descendants of `within` are returned: a root under `within` is used as is, and the first
//! root above `within` starts a descent at `within`.

use super::eval::{Budget, Eval, PrincipalState, check_in_tx, resolve_principal};
use super::{Ads, Consistency, StateSnapshot, Work};
use crate::policy::limits::{LOOKUP_MAX_RESULTS, LOOKUP_MAX_SCANNED, MAX_DEPTH};
use crate::principal::Principal;
use crate::requirement::{Epoch, Requirement, WireComponent, vector_from_wire, vector_to_wire};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cs_common::error::{Error, ErrorCode, FieldError};
use cs_common::id::{ResourceId, TenantId};
use cs_crypto::hmac;
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;
use uuid::Uuid;

/// HMAC domain of lookup cursors (design; the listing cursor of §7.2 uses
/// `cs-listing-cursor/v1`).
pub const LOOKUP_CURSOR_DOMAIN: &str = "cs-lookup-cursor/v1";
/// Text prefix of lookup cursors.
pub const LOOKUP_CURSOR_PREFIX: &str = "lk1.";
/// `errors[].code` for an invalid cursor (§18).
pub const CURSOR_INVALID: &str = "cursor_invalid";
/// Chunk of index / children rows fetched at a time.
const CHUNK: i64 = 32;
/// Maximum encoded cursor size accepted.
const MAX_CURSOR_TEXT: usize = 16 * 1024;

/// A versioned HMAC key (the KMS `listing-cursor` key, §7.2).
#[derive(Clone)]
pub struct CursorKey {
    pub version: u32,
    pub key: Arc<[u8]>,
}

impl fmt::Debug for CursorKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CursorKey")
            .field("version", &self.version)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// Lookup input.
#[derive(Debug, Clone)]
pub struct LookupRequest<'a> {
    pub tenant: TenantId,
    pub principal: Principal,
    pub permission: &'a str,
    pub type_name: Option<&'a str>,
    pub within: Option<ResourceId>,
    pub page_size: usize,
    pub cursor: Option<&'a str>,
    pub consistency: Consistency<'a>,
    /// Audience of a `projection_behind` consistency token.
    pub aud: &'a str,
    /// Current unix seconds (cursor expiry).
    pub now_s: u64,
    /// Cursor lifetime (`listing_cursor_ttl_s`).
    pub cursor_ttl_s: u64,
}

/// One page of lookup results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupPage {
    pub resources: Vec<ResourceId>,
    pub next_cursor: Option<String>,
    /// The requirement this page was evaluated at (carried by the cursor).
    pub requirement: Requirement,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
struct Position {
    /// Index into the canonical subject list, and the last resource read for it.
    subject: Option<(String, Uuid)>,
    last_root: Option<Uuid>,
    /// Descent stack: (container, last child read).
    stack: Vec<(Uuid, Option<Uuid>)>,
    within_expanded: bool,
    done_roots: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CursorPayload {
    v: u64,
    kv: u32,
    tid: TenantId,
    sub: String,
    perm: String,
    #[serde(rename = "type")]
    type_name: Option<String>,
    within: Option<Uuid>,
    pos: Position,
    vec: Vec<WireComponent>,
    epoch: [u64; 2],
    exp: u64,
}

fn cursor_invalid() -> Error {
    Error::new(ErrorCode::InvalidRequest)
        .with_detail("The cursor is invalid.")
        .with_field_error(FieldError {
            pointer: "/cursor".to_owned(),
            code: CURSOR_INVALID.to_owned(),
            detail: "invalid cursor".to_owned(),
        })
}

fn encode_cursor(key: &CursorKey, p: &CursorPayload) -> Result<String, Error> {
    let payload = cs_crypto::cbor::to_canonical(p).map_err(Error::internal)?;
    let tag = hmac::tag(&key.key, LOOKUP_CURSOR_DOMAIN, &payload).map_err(Error::internal)?;
    Ok(format!(
        "{LOOKUP_CURSOR_PREFIX}{}.{}",
        URL_SAFE_NO_PAD.encode(&payload),
        URL_SAFE_NO_PAD.encode(tag)
    ))
}

fn decode_cursor(keys: &[CursorKey], text: &str, now_s: u64) -> Result<CursorPayload, Error> {
    if text.len() > MAX_CURSOR_TEXT {
        return Err(cursor_invalid());
    }
    let rest = text
        .strip_prefix(LOOKUP_CURSOR_PREFIX)
        .ok_or_else(cursor_invalid)?;
    let (p, t) = rest.split_once('.').ok_or_else(cursor_invalid)?;
    let payload = URL_SAFE_NO_PAD.decode(p).map_err(|_| cursor_invalid())?;
    let tag = URL_SAFE_NO_PAD.decode(t).map_err(|_| cursor_invalid())?;
    // The key version is read from the (still unauthenticated) payload only to pick the key;
    // the tag is verified before any other field is used.
    let kv = match cs_crypto::cbor::decode_canonical(&payload, MAX_CURSOR_TEXT) {
        Ok(cs_crypto::cbor::Value::Map(m)) => m.iter().find_map(|(k, v)| match (k, v) {
            (cs_crypto::cbor::Value::Text(k), cs_crypto::cbor::Value::Unsigned(n)) if k == "kv" => {
                u32::try_from(*n).ok()
            }
            _ => None,
        }),
        _ => None,
    }
    .ok_or_else(cursor_invalid)?;
    let key = keys
        .iter()
        .find(|k| k.version == kv)
        .ok_or_else(cursor_invalid)?;
    hmac::verify(&key.key, LOOKUP_CURSOR_DOMAIN, &payload, &tag).map_err(|_| cursor_invalid())?;
    let c: CursorPayload =
        cs_crypto::cbor::from_canonical(&payload, MAX_CURSOR_TEXT).map_err(|_| cursor_invalid())?;
    if c.v != 1 {
        return Err(cursor_invalid());
    }
    if now_s >= c.exp {
        return Err(Error::new(ErrorCode::CursorExpired));
    }
    Ok(c)
}

struct PageCtx {
    principal: Principal,
    permission: String,
    type_name: Option<String>,
    within: Option<Uuid>,
    page_size: usize,
    max_rows: u32,
    ttl_ms: i64,
}

/// Walk the parents of `start` (excluding it) looking for `target`; bounded by depth 256.
async fn has_ancestor(ev: &mut Eval<'_>, start: Uuid, target: Uuid) -> Result<bool, DbError> {
    let mut cur = start;
    for _ in 0..MAX_DEPTH {
        let Some(row) = ev.resource(cur).await? else {
            return Ok(false);
        };
        match row.parent_id {
            Some(p) if p == target => return Ok(true),
            Some(p) => cur = p,
            None => return Ok(false),
        }
    }
    Ok(false)
}

async fn is_container(ev: &mut Eval<'_>, id: Uuid) -> Result<bool, DbError> {
    let Some(row) = ev.resource(id).await? else {
        return Ok(false);
    };
    let c: Option<bool> =
        sqlx::query_scalar("SELECT container FROM resource_types WHERE type_name = $1")
            .bind(&row.type_name)
            .fetch_optional(ev.tx.conn())
            .await?;
    ev.budget.charge(1)?;
    Ok(c.unwrap_or(false))
}

async fn page_in_tx(
    tx: &mut DomainTx,
    st: StateSnapshot,
    ctx: &PageCtx,
    mut pos: Position,
    schemas: &super::SchemaCache,
) -> Result<(Vec<ResourceId>, Option<Position>), DbError> {
    let tenant = *st.tenant.as_uuid();
    let mut budget = Budget::new(u32::try_from(LOOKUP_MAX_SCANNED).unwrap_or(4096));
    let subjects = match resolve_principal(tx, tenant, &ctx.principal, &mut budget).await? {
        PrincipalState::Denied => return Ok((Vec::new(), None)),
        PrincipalState::Active(s) => s,
    };
    let keys = subjects.keys();
    let mut out: Vec<Uuid> = Vec::new();
    // Candidates are confirmed after the scan (each check has its own row budget).
    let mut candidates: Vec<Uuid> = Vec::new();
    {
        let mut ev = Eval::new(
            tx,
            tenant,
            &subjects,
            st.members_create_shared_spaces,
            budget,
            schemas,
        );
        let scan_cap = LOOKUP_MAX_SCANNED as u32 - 64; // headroom for one chunk of probes
        while candidates.len() < ctx.page_size && ev.budget.used < scan_cap {
            if let Some(top) = pos.stack.last().cloned() {
                let (container, last) = top;
                let rows: Vec<Uuid> = sqlx::query_scalar(
                    "SELECT resource_id FROM proj_resources WHERE tenant_id = $1 AND parent_id = $2 \
                       AND ($3::uuid IS NULL OR resource_id > $3) ORDER BY resource_id LIMIT $4",
                )
                .bind(tenant)
                .bind(container)
                .bind(last)
                .bind(CHUNK)
                .fetch_all(ev.tx.conn())
                .await?;
                ev.budget.charge(rows.len())?;
                if rows.is_empty() {
                    pos.stack.pop();
                    continue;
                }
                for child in rows {
                    if let Some(t) = pos.stack.last_mut() {
                        t.1 = Some(child);
                    }
                    if ev.has_direct_tuple(child).await? {
                        continue; // its own root
                    }
                    candidates.push(child);
                    if pos.stack.len() < MAX_DEPTH && is_container(&mut ev, child).await? {
                        pos.stack.push((child, None));
                        break; // depth-first: descend now
                    }
                    if candidates.len() >= ctx.page_size || ev.budget.used >= scan_cap {
                        break;
                    }
                }
                continue;
            }
            if pos.done_roots {
                break;
            }
            // Next subject with rows.
            let start = match &pos.subject {
                None => 0,
                Some(k) => keys.iter().position(|x| x >= k).unwrap_or(keys.len()),
            };
            let Some((kind, sid)) = keys.get(start).cloned() else {
                pos.done_roots = true;
                continue;
            };
            if pos.subject.as_ref() != Some(&(kind.clone(), sid)) {
                pos.subject = Some((kind.clone(), sid));
                pos.last_root = None;
            }
            let rows: Vec<Uuid> = sqlx::query_scalar(
                "SELECT DISTINCT resource_id FROM proj_subject_index WHERE tenant_id = $1 \
                   AND subject_kind = $2 AND subject_id = $3 \
                   AND ($4::uuid IS NULL OR resource_id > $4) \
                   AND (expires_at IS NULL OR expires_at > now()) ORDER BY resource_id LIMIT $5",
            )
            .bind(tenant)
            .bind(&kind)
            .bind(sid)
            .bind(pos.last_root)
            .bind(CHUNK)
            .fetch_all(ev.tx.conn())
            .await?;
            ev.budget.charge(rows.len())?;
            if rows.is_empty() {
                // Advance to the subject after this one.
                match keys.get(start + 1) {
                    Some(k) => {
                        pos.subject = Some(k.clone());
                        pos.last_root = None;
                    }
                    None => pos.done_roots = true,
                }
                continue;
            }
            let my_idx = start;
            for r in rows {
                pos.last_root = Some(r);
                // Dedup: emitted only from the first subject holding a tuple on r.
                if my_idx > 0 && earlier_subject_has_tuple(&mut ev, r, &keys[..my_idx]).await? {
                    continue;
                }
                match ctx.within {
                    None => {
                        candidates.push(r);
                        if is_container(&mut ev, r).await? {
                            pos.stack.push((r, None));
                            break;
                        }
                    }
                    Some(w) => {
                        if r != w && has_ancestor(&mut ev, r, w).await? {
                            candidates.push(r);
                            if is_container(&mut ev, r).await? {
                                pos.stack.push((r, None));
                                break;
                            }
                        } else if !pos.within_expanded
                            && (r == w || has_ancestor(&mut ev, w, r).await?)
                        {
                            pos.within_expanded = true;
                            pos.stack.push((w, None));
                            break;
                        }
                    }
                }
                if candidates.len() >= ctx.page_size || ev.budget.used >= scan_cap {
                    break;
                }
            }
        }
    }
    let finished = pos.done_roots && pos.stack.is_empty();
    // Confirm each candidate with a full check (and the type filter).
    for c in candidates {
        let rid = ResourceId::from_uuid(c).map_err(|e| DbError::Invalid(e.to_string()))?;
        if let Some(t) = &ctx.type_name {
            let ty: Option<String> = sqlx::query_scalar(
                "SELECT type_name FROM proj_resources WHERE tenant_id = $1 AND resource_id = $2",
            )
            .bind(tenant)
            .bind(c)
            .fetch_optional(tx.conn())
            .await?;
            if ty.as_deref() != Some(t.as_str()) {
                continue;
            }
        }
        let d = check_in_tx(
            tx,
            &st,
            &ctx.principal,
            rid,
            &ctx.permission,
            schemas,
            ctx.max_rows,
            ctx.ttl_ms,
        )
        .await?;
        if d.allow {
            out.push(c);
        }
    }
    let mut ids = Vec::with_capacity(out.len());
    for c in out {
        ids.push(ResourceId::from_uuid(c).map_err(|e| DbError::Invalid(e.to_string()))?);
    }
    Ok((ids, if finished { None } else { Some(pos) }))
}

async fn earlier_subject_has_tuple(
    ev: &mut Eval<'_>,
    r: Uuid,
    earlier: &[(String, Uuid)],
) -> Result<bool, DbError> {
    for (kind, id) in earlier {
        let n: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM proj_subject_index WHERE tenant_id = $1 AND subject_kind = $2 \
               AND subject_id = $3 AND resource_id = $4 \
               AND (expires_at IS NULL OR expires_at > now()) LIMIT 1",
        )
        .bind(ev.tenant)
        .bind(kind)
        .bind(id)
        .bind(r)
        .fetch_optional(ev.tx.conn())
        .await?;
        ev.budget.charge(1)?;
        if n.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Ads {
    /// One page of `lookup`. `keys` holds the cursor HMAC keys; the first is used to sign.
    pub async fn lookup(
        &self,
        req: LookupRequest<'_>,
        keys: &[CursorKey],
    ) -> Result<LookupPage, Error> {
        let signing = keys.first().ok_or_else(|| {
            Error::internal(DbError::Invalid("no lookup cursor key configured".into()))
        })?;
        let page_size = req.page_size.clamp(1, LOOKUP_MAX_RESULTS);
        let sub = req.principal.subject();
        let within = req.within.map(|w| *w.as_uuid());
        let (pos, carried_cursor) = match req.cursor {
            None => (Position::default(), None),
            Some(t) => {
                let c = decode_cursor(keys, t, req.now_s)?;
                if c.tid != req.tenant
                    || c.sub != sub
                    || c.perm != req.permission
                    || c.type_name.as_deref() != req.type_name
                    || c.within != within
                {
                    return Err(cursor_invalid());
                }
                let vector = vector_from_wire(&c.vec).map_err(|_| cursor_invalid())?;
                (
                    c.pos,
                    Some(Requirement::new(vector, Epoch::from_wire(c.epoch))),
                )
            }
        };
        let mut carried: Vec<Requirement> = req.consistency.carried.to_vec();
        carried.extend(carried_cursor);
        let requirement = self
            .requirement(
                req.tenant,
                Consistency {
                    carried: &carried,
                    av: req.consistency.av,
                },
            )
            .await?;
        let ctx = Arc::new(PageCtx {
            principal: req.principal,
            permission: req.permission.to_owned(),
            type_name: req.type_name.map(str::to_owned),
            within,
            page_size,
            max_rows: self.policy().ads_max_rows_per_check,
            ttl_ms: i64::try_from(self.policy().decision_cache_ttl_s.saturating_mul(1000))
                .unwrap_or(i64::MAX),
        });
        let schemas = self.schemas.clone();
        let pos = Arc::new(pos);
        let work: Work<(Vec<ResourceId>, Option<Position>)> = Arc::new(move |tx, st| {
            let ctx = ctx.clone();
            let schemas = schemas.clone();
            let pos = (*pos).clone();
            Box::pin(async move { page_in_tx(tx, st, &ctx, pos, &schemas).await })
        });
        let (resources, next) = self
            .run_at(req.tenant, &requirement, &sub, req.aud, work)
            .await?;
        let next_cursor = match next {
            None => None,
            Some(pos) => Some(encode_cursor(
                signing,
                &CursorPayload {
                    v: 1,
                    kv: signing.version,
                    tid: req.tenant,
                    sub,
                    perm: req.permission.to_owned(),
                    type_name: req.type_name.map(str::to_owned),
                    within,
                    pos,
                    vec: vector_to_wire(&requirement.vector),
                    epoch: requirement.epoch.to_wire(),
                    exp: req.now_s.saturating_add(req.cursor_ttl_s),
                },
            )?),
        };
        Ok(LookupPage {
            resources,
            next_cursor,
            requirement,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(v: u32, b: u8) -> CursorKey {
        CursorKey {
            version: v,
            key: Arc::from(vec![b; 32]),
        }
    }

    fn payload(exp: u64) -> CursorPayload {
        CursorPayload {
            v: 1,
            kv: 2,
            tid: TenantId::generate().unwrap(),
            sub: "user:x".into(),
            perm: "view".into(),
            type_name: None,
            within: None,
            pos: Position::default(),
            vec: vec![],
            epoch: [0, 1],
            exp,
        }
    }

    #[test]
    fn cursor_roundtrip_tamper_expiry_and_rotation() {
        let k2 = key(2, 7);
        let p = payload(100);
        let c = encode_cursor(&k2, &p).unwrap();
        assert_eq!(decode_cursor(std::slice::from_ref(&k2), &c, 50).unwrap(), p);
        // previous key version still accepted when configured
        assert!(decode_cursor(&[key(3, 9), k2.clone()], &c, 50).is_ok());
        // unknown key version
        assert!(decode_cursor(&[key(3, 9)], &c, 50).is_err());
        // expired
        let e = decode_cursor(std::slice::from_ref(&k2), &c, 100).unwrap_err();
        assert_eq!(
            e.code(),
            &cs_common::error::Code::Core(ErrorCode::CursorExpired)
        );
        // tampered payload
        let mut bad = c.clone().into_bytes();
        let i = LOOKUP_CURSOR_PREFIX.len() + 3;
        bad[i] = if bad[i] == b'A' { b'B' } else { b'A' };
        let bad = String::from_utf8(bad).unwrap();
        let e = decode_cursor(std::slice::from_ref(&k2), &bad, 50).unwrap_err();
        assert_eq!(e.field_errors()[0].code, CURSOR_INVALID);
        // wrong key bytes under the same version
        assert!(decode_cursor(&[key(2, 8)], &c, 50).is_err());
        assert!(decode_cursor(&[k2], "lc1.x.y", 50).is_err());
    }
}

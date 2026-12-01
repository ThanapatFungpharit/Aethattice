//! Live listings with HMAC cursors (spec §19.3; M2 contract §7.2, §7.3, §5.4 trash listing,
//! §13).
//!
//! **Cursors** (§7.2): `lc1.<base64url(cbor payload)>.<base64url(tag)>`, tag =
//! HMAC-SHA256(key, `"cs-listing-cursor/v1" 0x00 payload`) through `cs_crypto::hmac`. The key is
//! versioned (KMS `listing-cursor`); the current and the previous version are accepted. The
//! payload carries exactly the §7.2 fields (no key version: both tags are computed and compared
//! in constant time, so timing does not reveal which version matched, TL ruling rev 8 (c)).
//! `authz` is the requirement each later page must satisfy `[R10]`, opaque to this crate
//! (vector + epoch, or a snapshot-handle ID) and produced by the caller's authorizer. No bucket
//! layout is carried, so re-bucketing never invalidates a cursor. Invalid, foreign tenant or
//! principal, other folder / order / filters, or tampered → `invalid_request`
//! (`cursor_invalid`); expired → `cursor_expired` `[R19]`.
//!
//! **Pages** (§7.3): each page reads at READ COMMITTED strictly after the cursor's
//! `(sort key, entry_id)`, k-way merging the B bucket streams of the layout readers use
//! (old while migrating, new once switched; rows of the other layout are skipped by
//! `bucket == hash mod B`). Streams are fetched lazily in chunks of 32 rows (smaller first
//! chunks when B > 128 so that a page always progresses, TL-accepted design note (b)); a page
//! reads at most 4,096 candidate rows and then returns what it found plus a cursor (possibly an
//! empty page). Each fetch round is its own short transaction that reads `folder_layout`
//! `FOR SHARE`; when the layout changed between rounds the streams restart after the last
//! consumed position. Authorization (the caller's batch check) runs between rounds, never
//! inside a transaction. The folder is re-checked on every page (§7.3, §13): absent or
//! invisible → `not_found`; trashed or hidden → `resource_trashed` when the caller can view it,
//! else `not_found`; lost view → `permission_denied` (first page: `not_found`).
//!
//! The merge keeps every stream's head fetched before choosing the next entry, so entries are
//! produced in strictly increasing `(key, entry_id)` order across streams, pages and layout
//! changes: a stable entry is returned exactly once, in order, and no entry twice under one key.
//!
//! The sort-key comparison in Rust matches the database order: `bytea` is memcmp order and
//! `type_name` uses the database's `C` collation (YugabyteDB default; type names are ASCII).

use crate::error::ResourceError;
use crate::layout::{self, bucket_of};
use crate::model::{Lock, ResourceState, load, stable_hash};
use crate::service::{ResourceService, ancestors, hides};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cs_common::error::{Error as CsError, ErrorCode, FieldError};
use cs_common::id::{ResourceId, TenantId};
use cs_crypto::hmac;
use cs_db::DbError;
use futures::future::BoxFuture;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::cmp::{Ordering, Reverse};
use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use uuid::Uuid;

/// HMAC domain of listing cursors (§7.2).
pub const CURSOR_DOMAIN: &str = "cs-listing-cursor/v1";
/// Text prefix of listing cursors.
pub const CURSOR_PREFIX: &str = "lc1.";
/// `errors[].code` of an invalid cursor (§18).
pub const CURSOR_INVALID: &str = "cursor_invalid";
/// Rows per lazy stream fetch.
pub const CHUNK: usize = 32;
/// Candidate rows a page may read (fixed, §15).
pub const SCAN_BUDGET: usize = 4096;
/// Maximum and default page size (§7.3).
pub const MAX_PAGE_SIZE: usize = 200;
pub const DEFAULT_PAGE_SIZE: usize = 100;
/// Cursor payload format version and listing schema version.
const CURSOR_V: u32 = 1;
pub const LISTING_SCHEMA_VERSION: u32 = 1;
const MAX_CURSOR_TEXT: usize = 8 * 1024;

/// A versioned HMAC key (KMS `listing-cursor`).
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

/// The accepted cursor keys: new cursors use `current`; `previous` stays accepted for one
/// cursor lifetime after a rotation.
#[derive(Debug, Clone)]
pub struct CursorKeys {
    pub current: CursorKey,
    pub previous: Option<CursorKey>,
}

/// Opaque bytes in CBOR (a byte string, not an array).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bytes(pub Vec<u8>);

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Bytes;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a byte string")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Bytes, E> {
                Ok(Bytes(v.to_vec()))
            }
            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Bytes, E> {
                Ok(Bytes(v))
            }
        }
        d.deserialize_bytes(V)
    }
}

/// The authorization requirement a cursor carries `[R10]`: the merged vector and epoch pair
/// (≤ 33 components, encoded by the authorizer), or a snapshot-handle ID when larger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CursorAuthz {
    Vector { vec: Bytes, epoch: [u64; 2] },
    Handle { handle_id: Uuid },
}

/// Result of one batch view check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewBatch {
    /// One flag per requested resource, in order.
    pub allowed: Vec<bool>,
    /// The requirement the check was evaluated at (merged with the one passed in and with the
    /// check's own barrier); carried by the next cursor.
    pub requirement: CursorAuthz,
}

/// The caller's permission filter (B4 plugs in the ADS `batch_check(view)`). Called outside
/// any transaction, with at most 1,000 resources.
pub trait ViewAuthorizer: Send + Sync {
    fn check_view<'a>(
        &'a self,
        requirement: Option<&'a CursorAuthz>,
        resources: &'a [ResourceId],
    ) -> BoxFuture<'a, Result<ViewBatch, ResourceError>>;
}

/// Listing sort orders (§7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ListOrder {
    #[default]
    Name,
    Modified,
    Type,
}

impl ListOrder {
    pub const fn as_str(self) -> &'static str {
        match self {
            ListOrder::Name => "name",
            ListOrder::Modified => "modified",
            ListOrder::Type => "type",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [ListOrder::Name, ListOrder::Modified, ListOrder::Type]
            .into_iter()
            .find(|o| o.as_str() == s)
    }
}

const TRASH_ORDER: &str = "trash";

/// Children listing input.
#[derive(Debug, Clone)]
pub struct ListRequest<'a> {
    pub tenant: TenantId,
    /// The authenticated principal (`user:<id>`, `link:<id>`), bound into the cursor.
    pub sub: &'a str,
    pub folder: ResourceId,
    pub order: ListOrder,
    pub page_size: Option<usize>,
    pub cursor: Option<&'a str>,
    /// Current unix seconds.
    pub now_s: u64,
}

/// Trash listing input (per space, §5.4).
#[derive(Debug, Clone)]
pub struct TrashRequest<'a> {
    pub tenant: TenantId,
    pub sub: &'a str,
    pub space: ResourceId,
    pub page_size: Option<usize>,
    pub cursor: Option<&'a str>,
    pub now_s: u64,
}

/// One listed child.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListEntry {
    pub resource_id: ResourceId,
    pub name: String,
    pub type_name: String,
    pub modified_at_us: i64,
}

/// One trashed resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashEntry {
    pub resource_id: ResourceId,
    pub name: String,
    pub type_name: String,
    pub parent_id: Option<ResourceId>,
    pub trashed_at_us: i64,
    pub trashed_by: Option<String>,
}

/// One page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
    /// The requirement this page satisfied (merged).
    pub requirement: Option<CursorAuthz>,
    /// Candidate rows read (≤ 4,096).
    pub scanned: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CursorPayload {
    v: u32,
    tid: TenantId,
    sub: String,
    folder: Uuid,
    order: String,
    last_key: Bytes,
    last_entry: Uuid,
    filters_digest: Bytes,
    snapshot_id: Option<Uuid>,
    authz: CursorAuthz,
    schema_version: u32,
    exp: u64,
}

fn cursor_invalid() -> ResourceError {
    ResourceError::platform(
        CsError::new(ErrorCode::InvalidRequest)
            .with_detail("The cursor is invalid.")
            .with_field_error(FieldError {
                pointer: "/cursor".to_owned(),
                code: CURSOR_INVALID.to_owned(),
                detail: "invalid cursor".to_owned(),
            }),
    )
}

fn invalid_page_size() -> ResourceError {
    ResourceError::platform(
        CsError::new(ErrorCode::InvalidRequest)
            .with_detail("page_size must be between 1 and 200.")
            .with_field_error(FieldError {
                pointer: "/page_size".to_owned(),
                code: "invalid_page_size".to_owned(),
                detail: "page_size out of range".to_owned(),
            }),
    )
}

/// Digest of the listing filters (none in M2: the empty filter set).
fn filters_digest() -> Bytes {
    let h = blake3::hash(b"cs-listing-filters/v1\0[]");
    Bytes(h.as_bytes()[..16].to_vec())
}

fn encode_cursor(key: &CursorKey, p: &CursorPayload) -> Result<String, ResourceError> {
    let payload = cs_crypto::cbor::to_canonical(p)
        .map_err(|e| ResourceError::platform(CsError::internal(e)))?;
    let tag = hmac::tag(&key.key, CURSOR_DOMAIN, &payload)
        .map_err(|e| ResourceError::platform(CsError::internal(e)))?;
    Ok(format!(
        "{CURSOR_PREFIX}{}.{}",
        URL_SAFE_NO_PAD.encode(&payload),
        URL_SAFE_NO_PAD.encode(tag)
    ))
}

/// What a cursor binds besides its position.
struct Binding<'a> {
    tenant: TenantId,
    sub: &'a str,
    folder: ResourceId,
    order: &'a str,
}

fn decode_cursor(
    keys: &CursorKeys,
    text: &str,
    b: &Binding<'_>,
    now_s: u64,
) -> Result<CursorPayload, ResourceError> {
    if text.len() > MAX_CURSOR_TEXT {
        return Err(cursor_invalid());
    }
    let rest = text
        .strip_prefix(CURSOR_PREFIX)
        .ok_or_else(cursor_invalid)?;
    let (p, t) = rest.split_once('.').ok_or_else(cursor_invalid)?;
    let payload = URL_SAFE_NO_PAD.decode(p).map_err(|_| cursor_invalid())?;
    let tag = URL_SAFE_NO_PAD.decode(t).map_err(|_| cursor_invalid())?;
    // Both tags are always computed (constant-time comparisons), whichever key matches.
    let ok_current = hmac::verify(&keys.current.key, CURSOR_DOMAIN, &payload, &tag).is_ok();
    let ok_previous = keys
        .previous
        .as_ref()
        .map(|k| hmac::verify(&k.key, CURSOR_DOMAIN, &payload, &tag).is_ok())
        .unwrap_or(false);
    if !(ok_current | ok_previous) {
        return Err(cursor_invalid());
    }
    let c: CursorPayload =
        cs_crypto::cbor::from_canonical(&payload, MAX_CURSOR_TEXT).map_err(|_| cursor_invalid())?;
    if c.v != CURSOR_V
        || c.schema_version != LISTING_SCHEMA_VERSION
        || c.tid != b.tenant
        || c.sub != b.sub
        || c.folder != b.folder.into_uuid()
        || c.order != b.order
        || c.filters_digest != filters_digest()
        || c.snapshot_id.is_some()
    {
        return Err(cursor_invalid());
    }
    if now_s >= c.exp {
        return Err(ResourceError::CursorExpired);
    }
    Ok(c)
}

// ---------------------------------------------------------------------------------------------
// Sort keys
// ---------------------------------------------------------------------------------------------

/// A sort key; within one order every key has the same variant, so the derived order is the
/// order of that listing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Name(Vec<u8>),
    Modified(Reverse<i64>),
    Type(String, Vec<u8>),
    Trash(i64),
}

impl Key {
    fn encode(&self) -> Vec<u8> {
        match self {
            Key::Name(k) => k.clone(),
            Key::Modified(Reverse(us)) | Key::Trash(us) => us.to_be_bytes().to_vec(),
            Key::Type(t, k) => {
                let mut v = Vec::with_capacity(2 + t.len() + k.len());
                let len = u16::try_from(t.len()).unwrap_or(u16::MAX);
                v.extend_from_slice(&len.to_be_bytes());
                v.extend_from_slice(t.as_bytes());
                v.extend_from_slice(k);
                v
            }
        }
    }

    fn decode(order: &str, b: &[u8]) -> Option<Key> {
        let micros = || -> Option<i64> { Some(i64::from_be_bytes(b.try_into().ok()?)) };
        match order {
            "name" => Some(Key::Name(b.to_vec())),
            "modified" => Some(Key::Modified(Reverse(micros()?))),
            TRASH_ORDER => Some(Key::Trash(micros()?)),
            "type" => {
                let len = usize::from(u16::from_be_bytes(b.get(..2)?.try_into().ok()?));
                let t = std::str::from_utf8(b.get(2..2 + len)?).ok()?.to_owned();
                Some(Key::Type(t, b.get(2 + len..)?.to_vec()))
            }
            _ => None,
        }
    }
}

type Pos = (Key, Uuid);

/// Exact microseconds since the epoch of a timestamptz column (no float rounding).
macro_rules! micros {
    ($c:literal) => {
        concat!(
            "(floor(extract(epoch FROM ",
            $c,
            "))::bigint * 1000000 + (extract(microseconds FROM ",
            $c,
            ")::bigint % 1000000))"
        )
    };
}
/// The timestamptz of an exact microsecond parameter.
macro_rules! ts {
    ($p:literal) => {
        concat!(
            "(timestamptz 'epoch' + (",
            $p,
            "::bigint / 1000000) * interval '1 second' + (",
            $p,
            "::bigint % 1000000) * interval '1 microsecond')"
        )
    };
}

/// One candidate row.
#[derive(Debug, Clone)]
struct Cand {
    key: Key,
    entry: Uuid,
    bucket: i32,
    name: String,
    type_name: String,
    visible: bool,
    trashed: bool,
    modified_us: i64,
}

type CandRow = (i32, Vec<u8>, Uuid, String, String, bool, bool, i64);

const SELECT_NAME: &str = concat!(
    "SELECT bucket, name_key, entry_id, name, type_name, state_visible, trashed, ",
    micros!("modified_at"),
    " FROM folder_entries WHERE tenant_id = $1 AND parent_id = $2 AND bucket = $3"
);
const SELECT_MODIFIED: &str = concat!(
    "SELECT bucket, name_key, entry_id, name, type_name, state_visible, trashed, ",
    micros!("modified_at"),
    " FROM folder_entries_modified WHERE tenant_id = $1 AND parent_id = $2 AND bucket = $3"
);
const SELECT_TYPE: &str = concat!(
    "SELECT bucket, name_key, entry_id, name, type_name, state_visible, trashed, ",
    micros!("modified_at"),
    " FROM folder_entries_type WHERE tenant_id = $1 AND parent_id = $2 AND bucket = $3"
);

/// Fetch up to `n` rows of one bucket stream strictly after `after`.
async fn fetch_stream(
    tx: &mut cs_db::DomainTx,
    tenant: TenantId,
    folder: ResourceId,
    order: ListOrder,
    bucket: i32,
    after: Option<&Pos>,
    n: usize,
) -> Result<Vec<Cand>, DbError> {
    let limit = i64::try_from(n).unwrap_or(32);
    let (t, f) = (tenant.as_uuid(), folder.as_uuid());
    let rows: Vec<CandRow> = match (order, after) {
        (ListOrder::Name, None) => {
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{SELECT_NAME} ORDER BY name_key ASC, entry_id ASC LIMIT $4"
            )))
            .bind(t)
            .bind(f)
            .bind(bucket)
            .bind(limit)
            .fetch_all(tx.conn())
            .await?
        }
        (ListOrder::Name, Some((Key::Name(k), e))) => {
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{SELECT_NAME} AND (name_key, entry_id) > ($4, $5) ORDER BY name_key ASC, entry_id ASC LIMIT $6"
            )))
            .bind(t)
            .bind(f)
            .bind(bucket)
            .bind(k)
            .bind(e)
            .bind(limit)
            .fetch_all(tx.conn())
            .await?
        }
        (ListOrder::Modified, None) => {
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{SELECT_MODIFIED} ORDER BY modified_at DESC, entry_id ASC LIMIT $4"
            )))
            .bind(t)
            .bind(f)
            .bind(bucket)
            .bind(limit)
            .fetch_all(tx.conn())
            .await?
        }
        (ListOrder::Modified, Some((Key::Modified(Reverse(us)), e))) => {
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{SELECT_MODIFIED} AND (modified_at < {ts} OR (modified_at = {ts} AND entry_id > $5)) \
                 ORDER BY modified_at DESC, entry_id ASC LIMIT $6",
                ts = ts!("$4")
            )))
            .bind(t)
            .bind(f)
            .bind(bucket)
            .bind(us)
            .bind(e)
            .bind(limit)
            .fetch_all(tx.conn())
            .await?
        }
        (ListOrder::Type, None) => {
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{SELECT_TYPE} ORDER BY type_name ASC, name_key ASC, entry_id ASC LIMIT $4"
            )))
            .bind(t)
            .bind(f)
            .bind(bucket)
            .bind(limit)
            .fetch_all(tx.conn())
            .await?
        }
        (ListOrder::Type, Some((Key::Type(ty, k), e))) => {
            sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "{SELECT_TYPE} AND (type_name, name_key, entry_id) > ($4, $5, $6) \
                 ORDER BY type_name ASC, name_key ASC, entry_id ASC LIMIT $7"
            )))
            .bind(t)
            .bind(f)
            .bind(bucket)
            .bind(ty)
            .bind(k)
            .bind(e)
            .bind(limit)
            .fetch_all(tx.conn())
            .await?
        }
        _ => return Err(DbError::Invalid("cursor key does not match the order".into())),
    };
    Ok(rows
        .into_iter()
        .map(
            |(bucket, name_key, entry, name, type_name, visible, trashed, modified_us)| {
                let key = match order {
                    ListOrder::Name => Key::Name(name_key),
                    ListOrder::Modified => Key::Modified(Reverse(modified_us)),
                    ListOrder::Type => Key::Type(type_name.clone(), name_key),
                };
                Cand {
                    key,
                    entry,
                    bucket,
                    name,
                    type_name,
                    visible,
                    trashed,
                    modified_us,
                }
            },
        )
        .collect())
}

struct Stream {
    bucket: i32,
    buf: VecDeque<Cand>,
    exhausted: bool,
}

/// Merge state of one page.
struct Merge {
    /// `(read buckets, layout generation, layout state)` the streams were built for.
    layout: Option<(u32, i64, layout::LayoutState)>,
    streams: Vec<Stream>,
}

impl Merge {
    fn rebuild(&mut self, buckets: u32, generation: i64, state: layout::LayoutState) {
        self.layout = Some((buckets, generation, state));
        self.streams = (0..buckets)
            .map(|b| Stream {
                bucket: i32::try_from(b).unwrap_or(0),
                buf: VecDeque::new(),
                exhausted: false,
            })
            .collect();
    }

    /// Index of the stream holding the smallest head, if every live stream has a head.
    fn next_min(&self) -> Result<Option<usize>, ()> {
        let mut best: Option<usize> = None;
        for (i, s) in self.streams.iter().enumerate() {
            match s.buf.front() {
                None if s.exhausted => {}
                None => return Err(()), // needs a refill before choosing
                Some(c) => {
                    let better = best.is_none_or(|b| {
                        let h = &self.streams[b].buf[0];
                        (&c.key, c.entry).cmp(&(&h.key, h.entry)) == Ordering::Less
                    });
                    if better {
                        best = Some(i);
                    }
                }
            }
        }
        Ok(best)
    }

    fn done(&self) -> bool {
        self.streams.iter().all(|s| s.exhausted && s.buf.is_empty())
    }
}

/// Folder (or space) re-check result.
async fn check_container(
    svc: &ResourceService,
    authz: &dyn ViewAuthorizer,
    tenant: TenantId,
    id: ResourceId,
    requirement: Option<&CursorAuthz>,
    later_page: bool,
    trash_listing: bool,
) -> Result<CursorAuthz, ResourceError> {
    let state = svc
        .pool()
        .transaction(move |tx| {
            Box::pin(async move {
                let Some(r) = load(tx, tenant, id, Lock::None).await? else {
                    return Ok(None);
                };
                let hidden = hides(&ancestors(tx, tenant, r.parent_id, Lock::None).await?);
                Ok(Some((r.state, hidden)))
            })
        })
        .await
        .map_err(ResourceError::from_db)?;
    // The ADS runs even for absent IDs (same check path, §13).
    let ids = [id];
    let v = authz.check_view(requirement, &ids).await?;
    let can_view = v.allowed.first().copied().unwrap_or(false);
    let Some((st, hidden)) = state else {
        return Err(ResourceError::NotFound);
    };
    if st.is_invisible() {
        return Err(ResourceError::NotFound);
    }
    let trashed = st == ResourceState::Trashed || hidden;
    if trashed && !trash_listing {
        return Err(if can_view {
            ResourceError::Trashed
        } else {
            ResourceError::NotFound
        });
    }
    if !can_view {
        return Err(if later_page {
            ResourceError::platform(CsError::new(ErrorCode::PermissionDenied))
        } else {
            ResourceError::NotFound
        });
    }
    Ok(v.requirement)
}

fn page_size(p: Option<usize>) -> Result<usize, ResourceError> {
    match p {
        None => Ok(DEFAULT_PAGE_SIZE),
        Some(n) if (1..=MAX_PAGE_SIZE).contains(&n) => Ok(n),
        Some(_) => Err(invalid_page_size()),
    }
}

impl ResourceService {
    fn cursor_exp(&self, now_s: u64) -> u64 {
        now_s.saturating_add(self.policy().listing_cursor_ttl.as_secs())
    }

    /// One page of a folder's children (`GET /api/v2/resources/{id}/children`).
    pub async fn list_children(
        &self,
        req: &ListRequest<'_>,
        keys: &CursorKeys,
        authz: &dyn ViewAuthorizer,
    ) -> Result<Page<ListEntry>, ResourceError> {
        let size = page_size(req.page_size)?;
        let (tenant, folder, order) = (req.tenant, req.folder, req.order);
        let binding = Binding {
            tenant,
            sub: req.sub,
            folder,
            order: order.as_str(),
        };
        let cursor = req
            .cursor
            .map(|c| decode_cursor(keys, c, &binding, req.now_s))
            .transpose()?;
        let mut pos: Option<Pos> = match &cursor {
            None => None,
            Some(c) => Some((
                Key::decode(order.as_str(), &c.last_key.0).ok_or_else(cursor_invalid)?,
                c.last_entry,
            )),
        };
        let mut requirement: Option<CursorAuthz> = cursor.map(|c| c.authz);
        requirement = Some(
            check_container(
                self,
                authz,
                tenant,
                folder,
                requirement.as_ref(),
                req.cursor.is_some(),
                false,
            )
            .await?,
        );

        let mut merge = Merge {
            layout: None,
            streams: Vec::new(),
        };
        let mut items: Vec<ListEntry> = Vec::new();
        let mut scanned = 0usize;
        let mut finished = false;
        'page: loop {
            // Fetch round: one short READ COMMITTED transaction with the layout FOR SHARE.
            let budget_left = SCAN_BUDGET - scanned;
            let first_round = merge.layout.is_none();
            let prev_layout = merge.layout;
            let needs: Vec<(usize, i32, bool)> = merge
                .streams
                .iter()
                .enumerate()
                .filter(|(_, s)| s.buf.is_empty() && !s.exhausted)
                .map(|(i, s)| (i, s.bucket, true))
                .collect();
            let pos_c = pos.clone();
            let fetched = self
                .pool()
                .transaction(move |tx| {
                    let (needs, pos) = (needs.clone(), pos_c.clone());
                    Box::pin(async move {
                        let l = layout::read(tx, tenant, folder, " FOR SHARE").await?;
                        let cur = (l.read_buckets(), l.generation, l.state);
                        let rebuild = prev_layout != Some(cur);
                        let buckets: Vec<(usize, i32)> = if rebuild {
                            (0..cur.0)
                                .map(|b| {
                                    (
                                        usize::try_from(b).unwrap_or(0),
                                        i32::try_from(b).unwrap_or(0),
                                    )
                                })
                                .collect()
                        } else {
                            needs.iter().map(|(i, b, _)| (*i, *b)).collect()
                        };
                        let n_streams = buckets.len().max(1);
                        let chunk = if rebuild {
                            CHUNK.min((budget_left / n_streams).max(1))
                        } else {
                            CHUNK
                        };
                        let mut left = budget_left;
                        let mut out: Vec<(usize, Vec<Cand>, bool)> = Vec::new();
                        for (i, b) in buckets {
                            if left == 0 {
                                break;
                            }
                            let n = chunk.min(left);
                            let rows =
                                fetch_stream(tx, tenant, folder, order, b, pos.as_ref(), n).await?;
                            left -= rows.len();
                            let exhausted = rows.len() < n;
                            out.push((i, rows, exhausted));
                        }
                        Ok((cur, rebuild, out))
                    })
                })
                .await
                .map_err(ResourceError::from_db)?;
            let (cur, rebuild, out) = fetched;
            if rebuild {
                merge.rebuild(cur.0, cur.1, cur.2);
                if !first_round {
                    tracing::debug!(%folder, "listing layout changed mid-page; streams restarted");
                }
            }
            let read_b = cur.0;
            for (i, rows, exhausted) in out {
                scanned += rows.len();
                let s = &mut merge.streams[i];
                // The stream's next fetch continues after its last row, whatever its validity.
                s.buf.extend(rows);
                s.exhausted = exhausted;
            }
            // Merge as far as every live stream has a head.
            let need = size - items.len();
            let mut pending: Vec<Cand> = Vec::new();
            let mut blocked = false;
            loop {
                if pending.len() >= need {
                    break;
                }
                match merge.next_min() {
                    Err(()) => {
                        blocked = true;
                        break;
                    }
                    Ok(None) => {
                        finished = merge.done();
                        break;
                    }
                    Ok(Some(i)) => {
                        let Some(c) = merge.streams[i].buf.pop_front() else {
                            break;
                        };
                        pos = Some((c.key.clone(), c.entry));
                        let valid = bucket_of(stable_hash(&c.entry), read_b) == c.bucket;
                        if valid && c.visible && !c.trashed {
                            pending.push(c);
                        }
                    }
                }
            }
            if !pending.is_empty() {
                let ids: Vec<ResourceId> = pending
                    .iter()
                    .filter_map(|c| ResourceId::from_uuid(c.entry).ok())
                    .collect();
                if ids.len() != pending.len() {
                    return Err(ResourceError::platform(CsError::internal(
                        std::io::Error::other("corrupt folder entry id"),
                    )));
                }
                let v = authz.check_view(requirement.as_ref(), &ids).await?;
                if v.allowed.len() != ids.len() {
                    return Err(ResourceError::platform(CsError::internal(
                        std::io::Error::other("authorizer returned a wrong number of decisions"),
                    )));
                }
                requirement = Some(v.requirement);
                for (c, ok) in pending.into_iter().zip(v.allowed) {
                    if ok {
                        items.push(ListEntry {
                            resource_id: ResourceId::from_uuid(c.entry).map_err(|_| {
                                ResourceError::platform(CsError::new(ErrorCode::Internal))
                            })?,
                            name: c.name,
                            type_name: c.type_name,
                            modified_at_us: c.modified_us,
                        });
                    }
                }
            }
            if finished || items.len() >= size {
                break 'page;
            }
            if blocked && scanned >= SCAN_BUDGET {
                break 'page; // budget hit: return what we have plus a cursor
            }
            if !blocked && !finished {
                // Nothing blocked but nothing finished: only possible when pending filled; loop.
                continue;
            }
        }
        if finished && merge.done() {
            return Ok(Page {
                items,
                next_cursor: None,
                requirement,
                scanned,
            });
        }
        let next_cursor = match (&pos, &requirement) {
            (Some((k, e)), Some(a)) => Some(encode_cursor(
                &keys.current,
                &CursorPayload {
                    v: CURSOR_V,
                    tid: tenant,
                    sub: req.sub.to_owned(),
                    folder: folder.into_uuid(),
                    order: order.as_str().to_owned(),
                    last_key: Bytes(k.encode()),
                    last_entry: *e,
                    filters_digest: filters_digest(),
                    snapshot_id: None,
                    authz: a.clone(),
                    schema_version: LISTING_SCHEMA_VERSION,
                    exp: self.cursor_exp(req.now_s),
                },
            )?),
            _ => req.cursor.map(str::to_owned),
        };
        Ok(Page {
            items,
            next_cursor,
            requirement,
            scanned,
        })
    }

    /// One page of a space's trash (`GET /api/v2/spaces/{id}/trash`, §5.4): resources with
    /// `state = trashed` in the space that the caller can view, by `(trashed_at, resource_id)`
    /// through `resources_trash_idx`. Same cursor, budget and authorization rules as listings.
    pub async fn list_trash(
        &self,
        req: &TrashRequest<'_>,
        keys: &CursorKeys,
        authz: &dyn ViewAuthorizer,
    ) -> Result<Page<TrashEntry>, ResourceError> {
        let size = page_size(req.page_size)?;
        let (tenant, space) = (req.tenant, req.space);
        let binding = Binding {
            tenant,
            sub: req.sub,
            folder: space,
            order: TRASH_ORDER,
        };
        let cursor = req
            .cursor
            .map(|c| decode_cursor(keys, c, &binding, req.now_s))
            .transpose()?;
        let mut pos: Option<(i64, Uuid)> = match &cursor {
            None => None,
            Some(c) => match Key::decode(TRASH_ORDER, &c.last_key.0) {
                Some(Key::Trash(us)) => Some((us, c.last_entry)),
                _ => return Err(cursor_invalid()),
            },
        };
        let mut requirement: Option<CursorAuthz> = cursor.map(|c| c.authz);
        requirement = Some(
            check_container(
                self,
                authz,
                tenant,
                space,
                requirement.as_ref(),
                req.cursor.is_some(),
                true,
            )
            .await?,
        );
        let mut items = Vec::new();
        let mut scanned = 0usize;
        let mut finished = false;
        while items.len() < size && scanned < SCAN_BUDGET {
            let n = i64::try_from(CHUNK.min(SCAN_BUDGET - scanned)).unwrap_or(32);
            let p = pos;
            type TrashRow = (Uuid, String, String, Option<Uuid>, Option<String>, i64);
            let rows: Vec<TrashRow> = self
                .pool()
                .transaction(move |tx| {
                    Box::pin(async move {
                        let base = concat!(
                            "SELECT resource_id, name, type_name, parent_id, trashed_by, ",
                            micros!("trashed_at"),
                            " FROM resources WHERE tenant_id = $1 AND space_id = $2 AND state = 'trashed'"
                        );
                        Ok(match p {
                            None => {
                                sqlx::query_as(sqlx::AssertSqlSafe(format!(
                                    "{base} ORDER BY trashed_at ASC, resource_id ASC LIMIT $3"
                                )))
                                .bind(tenant.as_uuid())
                                .bind(space.as_uuid())
                                .bind(n)
                                .fetch_all(tx.conn())
                                .await?
                            }
                            Some((us, e)) => {
                                sqlx::query_as(sqlx::AssertSqlSafe(format!(
                                    "{base} AND (trashed_at > {ts} OR (trashed_at = {ts} AND resource_id > $4)) \
                                     ORDER BY trashed_at ASC, resource_id ASC LIMIT $5",
                                    ts = ts!("$3")
                                )))
                                .bind(tenant.as_uuid())
                                .bind(space.as_uuid())
                                .bind(us)
                                .bind(e)
                                .bind(n)
                                .fetch_all(tx.conn())
                                .await?
                            }
                        })
                    })
                })
                .await
                .map_err(ResourceError::from_db)?;
            scanned += rows.len();
            let exhausted = i64::try_from(rows.len()).unwrap_or(0) < n;
            if rows.is_empty() {
                finished = true;
                break;
            }
            let ids: Vec<ResourceId> = rows
                .iter()
                .filter_map(|r| ResourceId::from_uuid(r.0).ok())
                .collect();
            if ids.len() != rows.len() {
                return Err(ResourceError::platform(CsError::new(ErrorCode::Internal)));
            }
            let v = authz.check_view(requirement.as_ref(), &ids).await?;
            if v.allowed.len() != ids.len() {
                return Err(ResourceError::platform(CsError::new(ErrorCode::Internal)));
            }
            requirement = Some(v.requirement);
            let total = rows.len();
            let mut consumed = 0usize;
            for ((id, name, type_name, parent, by, us), ok) in rows.into_iter().zip(v.allowed) {
                if items.len() >= size {
                    break; // the rest stays for the next page
                }
                consumed += 1;
                pos = Some((us, id));
                if ok {
                    items.push(TrashEntry {
                        resource_id: ResourceId::from_uuid(id).map_err(|_| {
                            ResourceError::platform(CsError::new(ErrorCode::Internal))
                        })?,
                        name,
                        type_name,
                        parent_id: parent.and_then(|p| ResourceId::from_uuid(p).ok()),
                        trashed_at_us: us,
                        trashed_by: by,
                    });
                }
            }
            if exhausted && consumed == total {
                finished = true;
                break;
            }
        }
        let next_cursor = if finished {
            None
        } else {
            match (&pos, &requirement) {
                (Some((us, e)), Some(a)) => Some(encode_cursor(
                    &keys.current,
                    &CursorPayload {
                        v: CURSOR_V,
                        tid: tenant,
                        sub: req.sub.to_owned(),
                        folder: space.into_uuid(),
                        order: TRASH_ORDER.to_owned(),
                        last_key: Bytes(Key::Trash(*us).encode()),
                        last_entry: *e,
                        filters_digest: filters_digest(),
                        snapshot_id: None,
                        authz: a.clone(),
                        schema_version: LISTING_SCHEMA_VERSION,
                        exp: self.cursor_exp(req.now_s),
                    },
                )?),
                _ => req.cursor.map(str::to_owned),
            }
        };
        Ok(Page {
            items,
            next_cursor,
            requirement,
            scanned,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(v: u32, b: u8) -> CursorKey {
        CursorKey {
            version: v,
            key: Arc::from(vec![b; 32]),
        }
    }

    fn payload(tenant: TenantId, folder: ResourceId, exp: u64) -> CursorPayload {
        CursorPayload {
            v: CURSOR_V,
            tid: tenant,
            sub: "user:a".into(),
            folder: folder.into_uuid(),
            order: "name".into(),
            last_key: Bytes(b"k".to_vec()),
            last_entry: Uuid::nil(),
            filters_digest: filters_digest(),
            snapshot_id: None,
            authz: CursorAuthz::Vector {
                vec: Bytes(vec![1, 2, 3]),
                epoch: [1, 7],
            },
            schema_version: LISTING_SCHEMA_VERSION,
            exp,
        }
    }

    #[test]
    fn cursor_roundtrip_tamper_binding_expiry_rotation() {
        let t = TenantId::generate().unwrap();
        let f = ResourceId::generate().unwrap();
        let k1 = keys(1, 1);
        let k2 = keys(2, 2);
        let ks = CursorKeys {
            current: k1.clone(),
            previous: None,
        };
        let b = Binding {
            tenant: t,
            sub: "user:a",
            folder: f,
            order: "name",
        };
        let c = encode_cursor(&k1, &payload(t, f, 100)).unwrap();
        assert!(c.starts_with("lc1."));
        assert_eq!(decode_cursor(&ks, &c, &b, 50).unwrap(), payload(t, f, 100));
        // Expired.
        assert!(matches!(
            decode_cursor(&ks, &c, &b, 100),
            Err(ResourceError::CursorExpired)
        ));
        // Tampered payload / tag.
        let (head, tag) = c.rsplit_once('.').unwrap();
        let mut bad_tag = URL_SAFE_NO_PAD.decode(tag).unwrap();
        bad_tag[0] ^= 1;
        let tampered = format!("{head}.{}", URL_SAFE_NO_PAD.encode(&bad_tag));
        let e = decode_cursor(&ks, &tampered, &b, 50).unwrap_err();
        assert_eq!(e.code(), ErrorCode::InvalidRequest);
        assert_eq!(CsError::from(e).field_errors()[0].code, CURSOR_INVALID);
        let other = encode_cursor(&k1, &payload(TenantId::generate().unwrap(), f, 100)).unwrap();
        assert!(decode_cursor(&ks, &other, &b, 50).is_err(), "wrong tenant");
        let wrong_sub = Binding { sub: "user:b", ..b };
        assert!(
            decode_cursor(&ks, &c, &wrong_sub, 50).is_err(),
            "wrong principal"
        );
        let wrong_order = Binding {
            order: "type",
            sub: "user:a",
            ..wrong_sub
        };
        assert!(decode_cursor(&ks, &c, &wrong_order, 50).is_err());
        assert!(decode_cursor(&ks, "lc2.x.y", &b, 50).is_err());
        // Rotation: a cursor of the previous key verifies while it is the previous key.
        let rotated = CursorKeys {
            current: k2.clone(),
            previous: Some(k1.clone()),
        };
        assert!(decode_cursor(&rotated, &c, &b, 50).is_ok());
        let twice = CursorKeys {
            current: keys(3, 3),
            previous: Some(k2),
        };
        assert!(decode_cursor(&twice, &c, &b, 50).is_err());
        // Handle form roundtrips.
        let mut p = payload(t, f, 100);
        p.authz = CursorAuthz::Handle {
            handle_id: Uuid::from_u128(5),
        };
        let c = encode_cursor(&k1, &p).unwrap();
        assert_eq!(decode_cursor(&ks, &c, &b, 1).unwrap().authz, p.authz);
    }

    #[test]
    fn keys_roundtrip_and_order() {
        for (o, k) in [
            ("name", Key::Name(b"abc".to_vec())),
            ("modified", Key::Modified(Reverse(1_700_000_000_123_456))),
            ("type", Key::Type("devfixture.item".into(), b"x".to_vec())),
            (TRASH_ORDER, Key::Trash(-5)),
        ] {
            assert_eq!(Key::decode(o, &k.encode()), Some(k));
        }
        assert!(Key::Modified(Reverse(5)) < Key::Modified(Reverse(4)));
    }
}

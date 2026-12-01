//! JSON views, the listing permission filter (B5 [`ViewAuthorizer`] over the ADS
//! `batch_check(view)`) and cursor requirement conversions (§7.2 [R10]).

use crate::{Caller, ResourcesApi};
use cs_authz::requirement::{Epoch, Requirement, WireComponent, vector_from_wire, vector_to_wire};
use cs_authz::secrets::HmacKey;
use cs_common::error::Error;
use cs_common::id::ResourceId;
use cs_resources::listing::{
    Bytes, CursorAuthz, CursorKey, CursorKeys, ListEntry, TrashEntry, ViewAuthorizer, ViewBatch,
};
use cs_resources::{Resource, ResourceError};
use futures::future::BoxFuture;
use serde_json::{Value, json};

/// The resource representation of every resource response.
pub(crate) fn resource_json(r: &Resource) -> Value {
    let metadata: Value = serde_json::from_str(&r.metadata).unwrap_or_else(|_| json!({}));
    json!({
        "id": r.resource_id.to_string(),
        "urn": format!("cs:{}:{}:{}", r.tenant_id, r.type_name, r.resource_id),
        "type": r.type_name,
        "name": r.name,
        "parent_id": r.parent_id.map(|p| p.to_string()),
        "space_id": r.space_id.to_string(),
        "space_kind": r.space_kind.map(|k| k.as_str()),
        "state": r.state.as_str(),
        "owner_id": r.owner_id.map(|o| o.to_string()),
        "inherit": r.inherit,
        "metadata": metadata,
        "created_at_us": r.created_at_us,
        "modified_at_us": r.modified_at_us,
        "trashed_at_us": r.trashed_at_us,
        "version": r.version,
    })
}

pub(crate) fn entry_json(e: &ListEntry) -> Value {
    json!({
        "id": e.resource_id.to_string(),
        "name": e.name,
        "type": e.type_name,
        "modified_at_us": e.modified_at_us,
    })
}

pub(crate) fn trash_json(e: &TrashEntry) -> Value {
    json!({
        "id": e.resource_id.to_string(),
        "name": e.name,
        "type": e.type_name,
        "parent_id": e.parent_id.map(|p| p.to_string()),
        "trashed_at_us": e.trashed_at_us,
        "trashed_by": e.trashed_by,
    })
}

/// Listing cursor keys from the in-memory `listing-cursor` versions (newest first).
pub(crate) fn listing_keys(keys: &[HmacKey]) -> Result<CursorKeys, Error> {
    let k = |h: &HmacKey| CursorKey {
        version: h.version,
        key: h.key.clone(),
    };
    let current = keys
        .first()
        .map(k)
        .ok_or_else(|| Error::internal(std::io::Error::other("no cursor key")))?;
    Ok(CursorKeys {
        current,
        previous: keys.get(1).map(k),
    })
}

/// Lookup cursor keys (same versions, `cs-lookup-cursor/v1` domain).
pub(crate) fn lookup_keys(keys: &[HmacKey]) -> Vec<cs_authz::ads::lookup::CursorKey> {
    keys.iter()
        .map(|h| cs_authz::ads::lookup::CursorKey {
            version: h.version,
            key: h.key.clone(),
        })
        .collect()
}

fn platform(e: Error) -> ResourceError {
    ResourceError::platform(e)
}

/// `CursorAuthz` → requirement. Handles are never issued by this API (≤ 33 components fit).
pub(crate) fn cursor_requirement(a: &CursorAuthz) -> Result<Requirement, ResourceError> {
    match a {
        CursorAuthz::Vector { vec, epoch } => {
            let wire: Vec<WireComponent> = cs_crypto::cbor::from_canonical(&vec.0, 8192)
                .map_err(|e| platform(Error::internal(e)))?;
            let v = vector_from_wire(&wire).map_err(|e| platform(Error::internal(e)))?;
            Ok(Requirement::new(v, Epoch::from_wire(*epoch)))
        }
        CursorAuthz::Handle { .. } => Err(platform(Error::internal(std::io::Error::other(
            "handle cursors are not issued in M2",
        )))),
    }
}

pub(crate) fn cursor_authz(r: &Requirement) -> Result<CursorAuthz, ResourceError> {
    let vec = cs_crypto::cbor::to_canonical(&vector_to_wire(&r.vector))
        .map_err(|e| platform(Error::internal(e)))?;
    Ok(CursorAuthz::Vector {
        vec: Bytes(vec),
        epoch: r.epoch.to_wire(),
    })
}

/// The listing filter: one ADS `batch_check(view)` at the merge of the request's tokens, the
/// cursor's requirement and a fresh barrier; the merged requirement goes into the next cursor.
pub(crate) struct ViewAuth<'a> {
    pub api: &'a ResourcesApi,
    pub caller: &'a Caller,
}

impl ViewAuthorizer for ViewAuth<'_> {
    fn check_view<'a>(
        &'a self,
        requirement: Option<&'a CursorAuthz>,
        resources: &'a [ResourceId],
    ) -> BoxFuture<'a, Result<ViewBatch, ResourceError>> {
        Box::pin(async move {
            let c = self.caller;
            let mut carried = c.carried.clone();
            if let Some(r) = requirement {
                carried.push(cursor_requirement(r)?);
            }
            let gate = &self.api.gate;
            gate.ensure_fresh().map_err(platform)?;
            let ads = gate.ads();
            let req = ads
                .requirement(
                    c.tenant,
                    cs_authz::ads::Consistency {
                        carried: &carried,
                        av: None,
                    },
                )
                .await
                .map_err(platform)?;
            let items: Vec<(ResourceId, String)> =
                resources.iter().map(|r| (*r, "view".to_owned())).collect();
            let res = ads
                .batch_check_at(c.tenant, c.principal, &items, &req, &self.api.aud)
                .await
                .map_err(platform)?;
            // A node that went stale meanwhile fails closed.
            gate.ensure_fresh().map_err(platform)?;
            // Items over the row budget are not shown (fail closed, never a partial allow).
            let allowed = res.iter().map(|r| matches!(r, Ok(d) if d.allow)).collect();
            Ok(ViewBatch {
                allowed,
                requirement: cursor_authz(&req)?,
            })
        })
    }
}

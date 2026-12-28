//! Ancestor walk, depth rule and container heights (M2 contract §7.2, §7.4).

use crate::error::ResourceError;
use crate::fence::{Authority, RowVersion};
use crate::model::ResourceState;
use cs_common::id::{ResourceId, TenantId};
use cs_db::{DbError, DomainTx};
use uuid::Uuid;

/// Maximum depth of the hierarchy (App. H.5).
pub const MAX_DEPTH: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ancestor {
    pub resource_id: ResourceId,
    pub type_name: String,
    pub state: ResourceState,
    pub container_height: i16,
}

type LockedRow = (Option<Uuid>, String, String, i16, i64, i64, bool);

/// A container and its ancestors up to the space root; never empty. Its length is the depth of
/// the container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain(Vec<Ancestor>);

impl Chain {
    /// Read `start` and its ancestors, one `SELECT … FOR SHARE` per hop, so each hop reads the
    /// latest committed row after locking it, and compare each with the decision behind the write
    /// (§4.5). `None` when `start` does not exist.
    pub async fn lock(
        tx: &mut DomainTx,
        tenant: TenantId,
        start: ResourceId,
        authority: Authority<'_>,
    ) -> Result<Option<Self>, DbError> {
        let corrupt = |what: &str| DbError::Invalid(format!("corrupt hierarchy: {what}"));
        let mut chain: Vec<Ancestor> = Vec::new();
        let mut next = Some(start);
        while let Some(resource_id) = next {
            if chain.len() == MAX_DEPTH {
                return Err(corrupt("deeper than 256"));
            }
            let row: Option<LockedRow> = sqlx::query_as(
                "SELECT parent_id, type_name, state, container_height, acl_version, generation, \
                 inherit FROM resources \
                 WHERE tenant_id = $1 AND resource_id = $2 FOR SHARE",
            )
            .bind(tenant.as_uuid())
            .bind(resource_id.as_uuid())
            .fetch_optional(tx.conn())
            .await?;
            let Some((
                parent_id,
                type_name,
                state,
                container_height,
                acl_version,
                generation,
                inherit,
            )) = row
            else {
                if chain.is_empty() {
                    return Ok(None);
                }
                return Err(corrupt("missing ancestor"));
            };
            let state = ResourceState::parse(&state).ok_or_else(|| corrupt("state"))?;
            let version = RowVersion {
                parent_id,
                acl_version,
                generation,
                inherit,
                state,
            };
            authority.check(resource_id, &version)?;
            chain.push(Ancestor {
                resource_id,
                type_name,
                state,
                container_height,
            });
            next = parent_id
                .map(ResourceId::from_uuid)
                .transpose()
                .map_err(|_| corrupt("parent_id"))?;
        }
        Ok(Some(Self(chain)))
    }

    /// The container the walk started from.
    pub fn container(&self) -> &Ancestor {
        &self.0[0]
    }

    /// The space root.
    pub fn space(&self) -> ResourceId {
        self.0[self.0.len() - 1].resource_id
    }

    pub fn contains(&self, resource: ResourceId) -> bool {
        self.0.iter().any(|a| a.resource_id == resource)
    }

    /// Whether the container is visible: `not_found` when it is not there for any caller,
    /// `resource_trashed` when it or an ancestor is trashed.
    pub fn check_visible(&self) -> Result<(), ResourceError> {
        if self.container().state.is_invisible() {
            return Err(ResourceError::NotFound);
        }
        if self.0.iter().any(|a| a.state != ResourceState::Active) {
            return Err(ResourceError::Trashed);
        }
        Ok(())
    }

    /// The depth rule for a child placed under the container (§7.2). `height` is the child's
    /// `container_height`, or `None` when it is not a container.
    pub fn check_depth(&self, height: Option<i16>) -> Result<(), ResourceError> {
        if self.0.len() + 1 + levels_below(height) > MAX_DEPTH {
            return Err(ResourceError::DepthLimit);
        }
        Ok(())
    }

    /// Raise `container_height` where a container of height `height`, placed under the container,
    /// makes the tree deeper. Stops at the first ancestor that is already high enough, since every
    /// ancestor above it is too. Changes no version, writes no journal entry and emits no event.
    pub async fn raise_heights(
        &self,
        tx: &mut DomainTx,
        tenant: TenantId,
        height: i16,
        authority: Authority<'_>,
    ) -> Result<(), DbError> {
        let (mut ids, mut heights) = (Vec::new(), Vec::new());
        let mut needed = height;
        for ancestor in &self.0 {
            needed += 1;
            if ancestor.container_height >= needed {
                break;
            }
            authority.changes(ancestor.resource_id);
            ids.push(ancestor.resource_id.into_uuid());
            heights.push(needed);
        }
        if ids.is_empty() {
            return Ok(());
        }
        sqlx::query(
            "/*+ Leading((n r)) YbBatchedNL(n r) IndexScan(r resources_pkey) */ \
             UPDATE resources r SET container_height = n.height \
             FROM unnest($2::uuid[], $3::smallint[]) AS n (resource_id, height) \
             WHERE r.tenant_id = $1 AND r.resource_id = n.resource_id \
             AND r.container_height < n.height",
        )
        .bind(tenant.as_uuid())
        .bind(ids)
        .bind(heights)
        .execute(tx.conn())
        .await?;
        Ok(())
    }
}

/// Levels to keep free below a resource: a container needs room for a leaf under its deepest
/// container.
fn levels_below(height: Option<i16>) -> usize {
    height.map_or(0, |h| usize::try_from(h).unwrap_or(0) + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(depth: usize) -> Chain {
        Chain(
            (0..depth)
                .map(|_| Ancestor {
                    resource_id: ResourceId::generate().unwrap(),
                    type_name: "drive.folder".into(),
                    state: ResourceState::Active,
                    container_height: 0,
                })
                .collect(),
        )
    }

    #[test]
    fn depth_rule_keeps_room_for_a_leaf_under_the_deepest_container() {
        assert!(chain(255).check_depth(None).is_ok());
        assert!(chain(256).check_depth(None).is_err());
        assert!(chain(254).check_depth(Some(0)).is_ok());
        assert!(chain(255).check_depth(Some(0)).is_err());
        assert!(chain(250).check_depth(Some(4)).is_ok());
        assert!(chain(250).check_depth(Some(5)).is_err());
    }
}

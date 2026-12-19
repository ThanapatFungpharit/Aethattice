//! The resource type registry (spec §4.2; M2 contract §0.6, §1.1).

use crate::error::ResourceError;
use cs_db::{DbError, DomainTx};

pub const SPACE: &str = "core.space";
pub const TENANT: &str = "core.tenant";

/// The registry fields the hierarchy rules need.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ResourceType {
    pub type_name: String,
    pub container: bool,
    pub accepted_child_types: Vec<String>,
    pub trashable: bool,
}

impl ResourceType {
    pub fn accepts(&self, child_type: &str) -> bool {
        self.container && self.accepted_child_types.iter().any(|t| t == child_type)
    }
}

/// Look up a type; an unregistered one is [`ResourceError::UnknownType`].
pub async fn require(tx: &mut DomainTx, type_name: &str) -> Result<ResourceType, DbError> {
    let found: Option<ResourceType> = sqlx::query_as(
        "SELECT type_name, container, accepted_child_types, trashable \
         FROM resource_types WHERE type_name = $1",
    )
    .bind(type_name)
    .fetch_optional(tx.conn())
    .await?;
    found.ok_or_else(|| ResourceError::UnknownType.into())
}

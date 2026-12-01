//! Read-only mirror of the authz type registry (M2 contract §2.1).
//!
//! Writes validate against the mirror; no transaction reads both domains. The mirror is
//! populated from `authz.type.registered` events by the resources worker through
//! [`TypeMirror::apply`]; `source_version` (the registry row version) makes the application
//! idempotent and order-insensitive.

use crate::error::{InvalidKind, ResourceError};
use cs_db::{DbError, DomainPool, DomainTx};
use serde::{Deserialize, Serialize};

/// Content binding of a type (§4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentBinding {
    Object,
    LiveDocument,
    AppRecords,
    None,
}

impl ContentBinding {
    pub const fn as_str(self) -> &'static str {
        match self {
            ContentBinding::Object => "object",
            ContentBinding::LiveDocument => "live_document",
            ContentBinding::AppRecords => "app_records",
            ContentBinding::None => "none",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [
            ContentBinding::Object,
            ContentBinding::LiveDocument,
            ContentBinding::AppRecords,
            ContentBinding::None,
        ]
        .into_iter()
        .find(|c| c.as_str() == s)
    }
}

/// The registry fields the resources domain needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeInfo {
    pub type_name: String,
    pub container: bool,
    pub accepts: Vec<String>,
    pub trashable: bool,
    pub content_binding: ContentBinding,
    /// Registry row version (`resource_types.version`).
    pub source_version: i64,
    /// Relation names of the type's schema (additive `authz.type.registered` field, slice B4a).
    /// The creation pivot writes the `owner` tuple only when `owner` is one of them.
    #[serde(default)]
    pub relations: Vec<String>,
}

impl TypeInfo {
    pub fn accepts(&self, child_type: &str) -> bool {
        self.container && self.accepts.iter().any(|t| t == child_type)
    }

    /// Whether the type's schema declares `relation`.
    pub fn has_relation(&self, relation: &str) -> bool {
        self.relations.iter().any(|r| r == relation)
    }
}

fn valid_type_name(s: &str) -> bool {
    s.len() <= 128
        && s.split('.').count() >= 2
        && s.split('.').all(|seg| {
            let b = seg.as_bytes();
            !b.is_empty()
                && b[0].is_ascii_lowercase()
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
        })
}

fn valid_relation(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

#[derive(sqlx::FromRow)]
struct Row {
    type_name: String,
    container: bool,
    accepts: Vec<String>,
    trashable: bool,
    content_binding: String,
    source_version: i64,
    relations: Vec<String>,
}

/// Access to the mirror.
#[derive(Debug, Clone, Copy, Default)]
pub struct TypeMirror;

impl TypeMirror {
    /// Apply a registration (insert, or update when `source_version` is newer).
    pub async fn apply(pool: &DomainPool, info: &TypeInfo) -> Result<(), ResourceError> {
        if !valid_type_name(&info.type_name)
            || info.accepts.iter().any(|a| !valid_type_name(a))
            || info.relations.iter().any(|r| !valid_relation(r))
            || info.source_version < 1
        {
            return Err(ResourceError::Invalid(InvalidKind::UnknownResourceType));
        }
        let info = std::sync::Arc::new(info.clone());
        pool.transaction(move |tx| {
            let info = info.clone();
            Box::pin(async move {
                sqlx::query(
                    "INSERT INTO type_mirror (type_name, container, accepts, trashable, content_binding, source_version, relations, version) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, 1) \
                     ON CONFLICT (type_name) DO UPDATE SET container = EXCLUDED.container, accepts = EXCLUDED.accepts, \
                       trashable = EXCLUDED.trashable, content_binding = EXCLUDED.content_binding, relations = EXCLUDED.relations, \
                       source_version = EXCLUDED.source_version, version = type_mirror.version + 1, updated_at = now() \
                     WHERE type_mirror.source_version < EXCLUDED.source_version",
                )
                .bind(&info.type_name)
                .bind(info.container)
                .bind(&info.accepts)
                .bind(info.trashable)
                .bind(info.content_binding.as_str())
                .bind(info.source_version)
                .bind(&info.relations)
                .execute(tx.conn())
                .await?;
                Ok(())
            })
        })
        .await
        .map_err(ResourceError::from_db)
    }

    /// Look a type up inside a transaction. Unknown → `None`.
    pub async fn get(tx: &mut DomainTx, type_name: &str) -> Result<Option<TypeInfo>, DbError> {
        let row: Option<Row> = sqlx::query_as(
            "SELECT type_name, container, accepts, trashable, content_binding, source_version, relations \
             FROM type_mirror WHERE type_name = $1",
        )
        .bind(type_name)
        .fetch_optional(tx.conn())
        .await?;
        row.map(|r| {
            Ok(TypeInfo {
                type_name: r.type_name,
                container: r.container,
                accepts: r.accepts,
                trashable: r.trashable,
                content_binding: ContentBinding::parse(&r.content_binding).ok_or_else(|| {
                    DbError::Invalid(format!("corrupt type mirror binding {}", r.content_binding))
                })?,
                source_version: r.source_version,
                relations: r.relations,
            })
        })
        .transpose()
    }

    /// Look a type up; unknown types are `invalid_request` (`unknown_resource_type`).
    pub async fn require(tx: &mut DomainTx, type_name: &str) -> Result<TypeInfo, DbError> {
        Self::get(tx, type_name)
            .await?
            .ok_or_else(|| ResourceError::Invalid(InvalidKind::UnknownResourceType).into_db())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_names() {
        assert!(valid_type_name("core.space"));
        assert!(valid_type_name("devfixture.folder"));
        for bad in ["core", "Core.space", "core.", "a..b", "a.b-c", ""] {
            assert!(!valid_type_name(bad), "{bad}");
        }
    }
}

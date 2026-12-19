//! Typed errors of the resources domain and their App. D mapping (M2 contract §13, §18).
//!
//! Business errors raised inside a transaction travel through `DbError::App` as a platform
//! error whose cause is the [`ResourceError`] itself, so [`ResourceError::from_db`] recovers the
//! typed value after the transaction (and after the saga framework) without string matching.

use cs_common::error::{Error as CsError, ErrorCode, FieldError};
use cs_common::id::ResourceId;
use cs_db::DbError;
use thiserror::Error;

/// Errors of resources-domain operations.
#[derive(Debug, Clone, Error)]
pub enum ResourceError {
    /// Missing, foreign tenant, `creating`, `purging` or `purged` (D.3-1 step 1).
    #[error("resource not found")]
    NotFound,
    /// The resource or an ancestor is trashed (D.3-1 step 2).
    #[error("resource is trashed or hidden by a trashed ancestor")]
    Trashed,
    /// `invalid_request` with a contract §18 detail code.
    #[error("invalid request: {}", .0.code())]
    Invalid(InvalidKind),
    /// `conflict` with `name_exists`.
    #[error("name already exists in the parent")]
    NameExists,
    /// `conflict` with `purge_requires_m3`.
    #[error("object-backed purge requires M3")]
    PurgeRequiresM3,
    /// Illegal lifecycle transition or other state conflict (F.1: rejected with conflict).
    #[error("conflict: {0}")]
    Conflict(&'static str),
    /// `If-Match` did not match the current version.
    #[error("precondition failed")]
    PreconditionFailed,
    /// Legal hold or retention.
    #[error("resource is locked by retention or legal hold")]
    Locked,
    /// The resource fence (contract §6.2) did not match: the caller re-authorizes once.
    #[error("authorization inputs changed for resource {0}")]
    FenceMismatch(ResourceId),
    /// The decision is older than `write_auth_max_age_ms` (contract §6.2 age fence).
    #[error("authorization decision too old for a write")]
    FenceExpired,
    /// The journal shard stayed paused beyond the wait budget ([R15]).
    #[error("journal shard paused")]
    ShardPaused,
    /// A journal reader asked for a position below the low watermark (contract §4.2).
    #[error("journal position below the low watermark")]
    CursorExpired,
    /// A journal shard is not contiguous: a detectable loss (C.3-7).
    #[error("journal gap in shard {shard}: expected sequence {expected}, found {found:?}")]
    JournalGap {
        shard: i32,
        expected: i64,
        found: Option<i64>,
    },
    /// The saga has not finished; the outcome is decided by the reconciler.
    #[error("operation outcome unknown")]
    OutcomeUnknown,
    /// Any other platform error (database, encoding, internal).
    #[error("{0}")]
    Platform(Box<CsError>),
}

/// `invalid_request` detail codes (contract §18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidKind {
    UnknownResourceType,
    InvalidName,
    DepthLimit,
    MoveIntoDescendant,
    TypeNotAccepted,
    /// Metadata is not a JSON object or exceeds 16 KiB (no §18 code; plain `invalid_request`).
    Metadata,
}

impl InvalidKind {
    pub const fn code(self) -> &'static str {
        match self {
            InvalidKind::UnknownResourceType => "unknown_resource_type",
            InvalidKind::InvalidName => "invalid_name",
            InvalidKind::DepthLimit => "depth_limit",
            InvalidKind::MoveIntoDescendant => "move_into_descendant",
            InvalidKind::TypeNotAccepted => "type_not_accepted",
            InvalidKind::Metadata => "invalid_metadata",
        }
    }

    const fn pointer(self) -> &'static str {
        match self {
            InvalidKind::UnknownResourceType => "/type",
            InvalidKind::InvalidName => "/name",
            InvalidKind::Metadata => "/metadata",
            InvalidKind::DepthLimit
            | InvalidKind::MoveIntoDescendant
            | InvalidKind::TypeNotAccepted => "/parent",
        }
    }

    const fn detail(self) -> &'static str {
        match self {
            InvalidKind::UnknownResourceType => "The resource type is not registered.",
            InvalidKind::InvalidName => "The name does not satisfy the naming rules.",
            InvalidKind::DepthLimit => "The hierarchy would exceed the maximum depth of 256.",
            InvalidKind::MoveIntoDescendant => "A resource cannot be moved into its own subtree.",
            InvalidKind::TypeNotAccepted => "The parent does not accept this resource type.",
            InvalidKind::Metadata => "Metadata must be a JSON object of at most 16 KiB.",
        }
    }
}

impl ResourceError {
    /// Recover the typed error from a transaction or saga error.
    pub fn from_db(e: DbError) -> Self {
        match e {
            DbError::App(cs) => Self::from_platform(*cs),
            other => ResourceError::platform(other.into()),
        }
    }

    /// Recover the typed error from a platform error whose cause is a [`ResourceError`].
    pub fn from_platform(cs: CsError) -> Self {
        let typed = std::error::Error::source(&cs)
            .and_then(|c| c.downcast_ref::<ResourceError>())
            .cloned();
        typed.unwrap_or_else(|| ResourceError::platform(cs))
    }

    /// Wrap a platform error.
    pub fn platform(e: CsError) -> Self {
        ResourceError::Platform(Box::new(e))
    }

    /// For saga steps: a paused journal shard is transient ([`DbError::Busy`]), so the step is
    /// retried after the split publishes the new routing instead of failing the saga
    /// (rev 16 (4)). Every other error is unchanged.
    pub fn paused_is_transient(e: DbError) -> DbError {
        match e {
            DbError::App(cs) => match Self::from_platform(*cs) {
                ResourceError::ShardPaused => DbError::Busy("journal shard paused".into()),
                other => other.into_db(),
            },
            other => other,
        }
    }

    /// Wrap into a `DbError` for returning from a transaction closure.
    pub fn into_db(self) -> DbError {
        DbError::app(CsError::from(self))
    }

    /// The App. D code this error maps to.
    pub fn code(&self) -> ErrorCode {
        match CsError::from(self.clone()).code() {
            cs_common::error::Code::Core(c) => *c,
            cs_common::error::Code::App(_) => ErrorCode::Internal,
        }
    }

    /// The `errors[].code` detail code, if any.
    pub fn detail_code(&self) -> Option<&'static str> {
        match self {
            ResourceError::Invalid(k) => Some(k.code()),
            ResourceError::NameExists => Some("name_exists"),
            ResourceError::PurgeRequiresM3 => Some("purge_requires_m3"),
            _ => None,
        }
    }
}

impl From<DbError> for ResourceError {
    fn from(e: DbError) -> Self {
        ResourceError::from_db(e)
    }
}

impl From<cs_ops::saga::OpsError> for ResourceError {
    fn from(e: cs_ops::saga::OpsError) -> Self {
        match e {
            cs_ops::saga::OpsError::Db(d) => ResourceError::from_db(d),
            other => ResourceError::platform(other.into()),
        }
    }
}

impl From<cs_crypto::rand::RandError> for ResourceError {
    fn from(e: cs_crypto::rand::RandError) -> Self {
        ResourceError::platform(CsError::internal(e))
    }
}

fn field(code: &str, pointer: &str, detail: &str) -> FieldError {
    FieldError {
        pointer: pointer.to_owned(),
        code: code.to_owned(),
        detail: detail.to_owned(),
    }
}

impl From<ResourceError> for CsError {
    fn from(e: ResourceError) -> CsError {
        let cause = e.clone();
        let base = match &e {
            ResourceError::Platform(cs) => return (**cs).clone(),
            ResourceError::NotFound => CsError::new(ErrorCode::NotFound),
            ResourceError::Trashed => CsError::new(ErrorCode::ResourceTrashed),
            ResourceError::Invalid(k) => CsError::new(ErrorCode::InvalidRequest)
                .with_field_error(field(k.code(), k.pointer(), k.detail())),
            ResourceError::NameExists => CsError::new(ErrorCode::Conflict).with_field_error(field(
                "name_exists",
                "/name",
                "A resource with this name already exists in the parent.",
            )),
            ResourceError::PurgeRequiresM3 => {
                CsError::new(ErrorCode::Conflict).with_field_error(field(
                    "purge_requires_m3",
                    "",
                    "Resources with object content cannot be purged yet.",
                ))
            }
            ResourceError::Conflict(d) => CsError::new(ErrorCode::Conflict).with_detail(*d),
            ResourceError::PreconditionFailed => CsError::new(ErrorCode::PreconditionFailed),
            ResourceError::Locked => CsError::new(ErrorCode::Locked),
            // The caller re-authorizes once (contract §6.2); if it surfaces, it is transient.
            ResourceError::FenceMismatch(_) | ResourceError::FenceExpired => {
                CsError::new(ErrorCode::Unavailable).with_retry_after_ms(100)
            }
            ResourceError::ShardPaused => {
                CsError::new(ErrorCode::Unavailable).with_retry_after_ms(1000)
            }
            ResourceError::CursorExpired => CsError::new(ErrorCode::CursorExpired),
            ResourceError::JournalGap { .. } => {
                return CsError::internal(e);
            }
            ResourceError::OutcomeUnknown => CsError::new(ErrorCode::OutcomeUnknown).with_detail(
                "The operation may still complete. Retry with the same Idempotency-Key.",
            ),
        };
        base.with_cause(cause)
    }
}

/// Shorthand for returning a business error from a transaction closure.
pub(crate) fn fail<T>(e: ResourceError) -> Result<T, DbError> {
    Err(e.into_db())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_error_survives_the_db_boundary() {
        let db = ResourceError::NameExists.into_db();
        match ResourceError::from_db(db) {
            ResourceError::NameExists => {}
            other => panic!("{other:?}"),
        }
        let r = ResourceError::FenceMismatch(ResourceId::generate().unwrap());
        assert!(matches!(
            ResourceError::from_db(r.into_db()),
            ResourceError::FenceMismatch(_)
        ));
    }

    #[test]
    fn codes_map_to_appendix_d() {
        assert_eq!(ResourceError::NotFound.code(), ErrorCode::NotFound);
        assert_eq!(ResourceError::Trashed.code(), ErrorCode::ResourceTrashed);
        assert_eq!(ResourceError::NameExists.code(), ErrorCode::Conflict);
        assert_eq!(ResourceError::NameExists.detail_code(), Some("name_exists"));
        assert_eq!(
            ResourceError::Invalid(InvalidKind::DepthLimit).code(),
            ErrorCode::InvalidRequest
        );
        assert_eq!(
            ResourceError::Invalid(InvalidKind::MoveIntoDescendant).detail_code(),
            Some("move_into_descendant")
        );
        assert_eq!(ResourceError::Locked.code(), ErrorCode::Locked);
        assert_eq!(
            ResourceError::PreconditionFailed.code(),
            ErrorCode::PreconditionFailed
        );
        assert_eq!(ResourceError::PurgeRequiresM3.code(), ErrorCode::Conflict);
        assert_eq!(
            ResourceError::CursorExpired.code(),
            ErrorCode::CursorExpired
        );
        let cs = CsError::from(ResourceError::Invalid(InvalidKind::TypeNotAccepted));
        assert_eq!(cs.field_errors()[0].code, "type_not_accepted");
    }
}

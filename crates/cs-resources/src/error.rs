//! Typed errors of the resources domain and their App. D codes (M2 contract §9.2).
//!
//! A business error raised inside a transaction travels through `DbError::App` as a platform error
//! whose cause is the [`ResourceError`], so [`ResourceError::from_db`] recovers the typed value.

use cs_common::error::{Error as PlatformError, ErrorCode, FieldError};
use cs_db::DbError;
use thiserror::Error;

#[derive(Debug, Clone, Error)]
pub enum ResourceError {
    /// Missing, of another tenant, or in a state no caller may see (`creating`, `purging`, `purged`).
    #[error("resource not found")]
    NotFound,
    /// The resource or one of its ancestors is trashed.
    #[error("the resource is trashed or hidden by a trashed ancestor")]
    Trashed,
    /// A lifecycle transition that App. F.1 does not list.
    #[error("lifecycle transition not allowed")]
    InvalidTransition,
    /// The expected version is not the current one.
    #[error("the resource has another version")]
    PreconditionFailed,
    /// Legal hold or retention.
    #[error("the resource is locked")]
    Locked,
    /// The destination is the resource itself or one of its descendants.
    #[error("the move would form a cycle")]
    MoveCycle,
    #[error("the hierarchy would be deeper than 256")]
    DepthLimit,
    #[error("the parent does not accept this resource type")]
    TypeNotAccepted,
    #[error("unknown resource type")]
    UnknownType,
    /// The policy of the source or the destination space forbids the move (§7.4).
    #[error("a space policy forbids this move")]
    CrossSpaceMoveDenied,
    #[error("spaces have no parent")]
    SpaceHasNoParent,
    /// The tenant policy forbids shares to guests.
    #[error("the tenant does not allow sharing with guests")]
    ExternalSharingDisabled,
    #[error("the tenant does not allow link shares")]
    LinkSharingDisabled,
    /// Giving or taking the owner role needs the permission `own`.
    #[error("only an owner may give or take the owner role")]
    OwnRequired,
    #[error("the resource has too many shares")]
    TooManyShares,
    #[error("the tenant would have no admin")]
    LastAdmin,
    #[error(transparent)]
    InvalidName(#[from] crate::name::InvalidName),
    /// The permission decision of this write is outdated (§4.5). Nothing was written; decide again.
    #[error("the permission decision is outdated")]
    StaleDecision,
    /// Any other error (database, encoding, random numbers).
    #[error("{0}")]
    Platform(Box<PlatformError>),
}

impl ResourceError {
    /// Whether a transaction failed with [`ResourceError::StaleDecision`].
    pub fn is_stale(error: &DbError) -> bool {
        let DbError::App(platform) = error else {
            return false;
        };
        std::error::Error::source(platform.as_ref())
            .and_then(|cause| cause.downcast_ref())
            .is_some_and(|cause| matches!(cause, ResourceError::StaleDecision))
    }

    pub fn from_db(error: DbError) -> Self {
        let platform = match error {
            DbError::App(platform) => *platform,
            other => other.into(),
        };
        let typed = std::error::Error::source(&platform)
            .and_then(|cause| cause.downcast_ref::<ResourceError>())
            .cloned();
        typed.unwrap_or_else(|| ResourceError::Platform(Box::new(platform)))
    }
}

impl From<ResourceError> for PlatformError {
    fn from(error: ResourceError) -> Self {
        let field = |pointer: &str, code: &str| FieldError {
            pointer: pointer.to_owned(),
            code: code.to_owned(),
            detail: error.to_string(),
        };
        let invalid = || PlatformError::new(ErrorCode::InvalidRequest);
        let platform = match &error {
            ResourceError::Platform(platform) => return (**platform).clone(),
            ResourceError::NotFound => PlatformError::new(ErrorCode::NotFound),
            ResourceError::Trashed => PlatformError::new(ErrorCode::ResourceTrashed),
            ResourceError::InvalidTransition => PlatformError::new(ErrorCode::Conflict)
                .with_field_error(field("", "invalid_transition")),
            ResourceError::PreconditionFailed => PlatformError::new(ErrorCode::PreconditionFailed),
            ResourceError::Locked => PlatformError::new(ErrorCode::Locked),
            ResourceError::MoveCycle => {
                invalid().with_field_error(field("/parent_id", "move_cycle"))
            }
            ResourceError::DepthLimit => {
                invalid().with_field_error(field("/parent_id", "depth_limit"))
            }
            ResourceError::TypeNotAccepted => {
                invalid().with_field_error(field("/parent_id", "type_not_accepted"))
            }
            ResourceError::UnknownType => {
                invalid().with_field_error(field("/type", "type_not_accepted"))
            }
            ResourceError::CrossSpaceMoveDenied => PlatformError::new(ErrorCode::PermissionDenied)
                .with_field_error(field("/parent_id", "cross_space_move_denied")),
            ResourceError::ExternalSharingDisabled => {
                PlatformError::new(ErrorCode::PermissionDenied)
                    .with_field_error(field("/subject", "external_sharing_disabled"))
            }
            ResourceError::LinkSharingDisabled => PlatformError::new(ErrorCode::PermissionDenied)
                .with_field_error(field("", "link_sharing_disabled")),
            ResourceError::OwnRequired => PlatformError::new(ErrorCode::PermissionDenied),
            ResourceError::TooManyShares => {
                PlatformError::new(ErrorCode::QuotaExceeded).with_detail(error.to_string())
            }
            ResourceError::LastAdmin => {
                PlatformError::new(ErrorCode::Conflict).with_detail(error.to_string())
            }
            ResourceError::StaleDecision => PlatformError::new(ErrorCode::Unavailable)
                .with_field_error(field("", "projection_behind")),
            // §9.2 has no errors[] code for these.
            ResourceError::SpaceHasNoParent | ResourceError::InvalidName(_) => {
                invalid().with_detail(error.to_string())
            }
        };
        platform.with_cause(error)
    }
}

impl From<ResourceError> for DbError {
    fn from(error: ResourceError) -> Self {
        DbError::app(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cs_common::error::Code;

    #[test]
    fn typed_errors_survive_the_transaction_and_map_to_the_catalogue() {
        for (error, code, detail_code) in [
            (ResourceError::NotFound, ErrorCode::NotFound, None),
            (ResourceError::Trashed, ErrorCode::ResourceTrashed, None),
            (
                ResourceError::InvalidTransition,
                ErrorCode::Conflict,
                Some("invalid_transition"),
            ),
            (
                ResourceError::PreconditionFailed,
                ErrorCode::PreconditionFailed,
                None,
            ),
            (ResourceError::Locked, ErrorCode::Locked, None),
            (
                ResourceError::MoveCycle,
                ErrorCode::InvalidRequest,
                Some("move_cycle"),
            ),
            (
                ResourceError::DepthLimit,
                ErrorCode::InvalidRequest,
                Some("depth_limit"),
            ),
            (
                ResourceError::TypeNotAccepted,
                ErrorCode::InvalidRequest,
                Some("type_not_accepted"),
            ),
            (
                ResourceError::UnknownType,
                ErrorCode::InvalidRequest,
                Some("type_not_accepted"),
            ),
            (
                ResourceError::CrossSpaceMoveDenied,
                ErrorCode::PermissionDenied,
                Some("cross_space_move_denied"),
            ),
            (
                ResourceError::SpaceHasNoParent,
                ErrorCode::InvalidRequest,
                None,
            ),
            (
                ResourceError::StaleDecision,
                ErrorCode::Unavailable,
                Some("projection_behind"),
            ),
        ] {
            let recovered = ResourceError::from_db(error.clone().into());
            assert_eq!(
                std::mem::discriminant(&recovered),
                std::mem::discriminant(&error)
            );
            let platform = PlatformError::from(recovered);
            assert_eq!(platform.code(), &Code::Core(code));
            assert_eq!(
                platform.field_errors().first().map(|e| e.code.as_str()),
                detail_code
            );
        }
    }
}

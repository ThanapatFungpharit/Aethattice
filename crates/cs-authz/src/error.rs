//! Errors of the control-side authz code.

use cs_common::error::{Error as PlatformError, ErrorCode};
use cs_db::DbError;
use cs_kms::KmsError;
use thiserror::Error;

/// Why a write of the revocation writer did not happen. Nothing was written in either case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WriterError {
    /// Another process took over (§2.3). The caller stops writing and becomes a standby.
    #[error("another process is the revocation writer")]
    Lost,
    /// The sequences or epoch that the records were signed for are no longer current.
    #[error("the records were signed for other sequences")]
    Superseded,
}

impl From<WriterError> for PlatformError {
    fn from(error: WriterError) -> Self {
        PlatformError::new(ErrorCode::Unavailable).with_cause(error)
    }
}

impl From<WriterError> for DbError {
    fn from(error: WriterError) -> Self {
        DbError::app(error)
    }
}

#[derive(Debug, Error)]
pub enum AuthzError {
    #[error(transparent)]
    Writer(#[from] WriterError),
    #[error(transparent)]
    Db(DbError),
    #[error(transparent)]
    Kms(#[from] KmsError),
    /// The authz domain belongs to one cluster (§2.3). Two would mean two writers.
    #[error("the authz domain already has a revocation writer of cluster {0}; check [cluster].id")]
    ForeignCluster(uuid::Uuid),
    #[error("{0} took longer than its budget")]
    TooSlow(&'static str),
    #[error(
        "the updater's database user has too many rights in {domain}: {tables} (grants: crates/cs-authz/sql/updater_source_grants.sql)"
    )]
    BroadSourceUser { domain: String, tables: String },
    #[error(
        "the updater's database user cannot use {tables} in {domain} (grants: crates/cs-authz/sql/updater_source_grants.sql; the domain must be migrated)"
    )]
    MissingSourceRights { domain: String, tables: String },
    /// An event the projection cannot apply. Its partition stops there.
    #[error("event not applicable: {0}")]
    Event(String),
    #[error("signed artifact: {0}")]
    Artifact(String),
}

impl From<DbError> for AuthzError {
    fn from(error: DbError) -> Self {
        if let DbError::App(platform) = &error
            && let Some(writer) = std::error::Error::source(platform.as_ref())
                .and_then(|cause| cause.downcast_ref::<WriterError>())
        {
            return AuthzError::Writer(*writer);
        }
        AuthzError::Db(error)
    }
}

//! Principals the ADS evaluates for (M2 contract §1, §8.3).

use cs_common::id::UserId;
use std::fmt;
use uuid::Uuid;

/// A principal of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Principal {
    /// A user (member or guest).
    User(UserId),
    /// A link principal `link:<link_share_id>` [R6]. For tenant-audience links the request
    /// also carries the acting user (`act`); the ADS evaluates the union of both subjects,
    /// under the link cap.
    Link {
        /// The link share ID (`LinkShareId` in `cs-common::id`; held as a UUID here).
        link_share_id: Uuid,
        acting_user: Option<UserId>,
    },
}

impl Principal {
    /// The `sub` value of artifacts issued to this principal: `user:<id>` or `link:<id>`.
    pub fn subject(&self) -> String {
        self.to_string()
    }

    pub fn is_link(&self) -> bool {
        matches!(self, Principal::Link { .. })
    }

    /// The user whose closure and status apply, if any.
    pub fn user(&self) -> Option<UserId> {
        match self {
            Principal::User(u) => Some(*u),
            Principal::Link { acting_user, .. } => *acting_user,
        }
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Principal::User(u) => write!(f, "user:{u}"),
            Principal::Link { link_share_id, .. } => {
                write!(f, "link:{}", link_share_id.hyphenated())
            }
        }
    }
}

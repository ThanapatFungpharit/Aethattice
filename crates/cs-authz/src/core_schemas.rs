//! Core schemas (M2 contract §2.3, exactly as specified) and the dev fixture manifest
//! (`devfixture.folder`, `devfixture.item`, [OP-1]).
//!
//! The fixture manifest goes through the same registration path plugins will use in M5; it is
//! registered only when the caller passes the dev flag, and the validator rejects
//! `devfixture.*` types in any non-dev registration.

use crate::schema::{ContentBinding, TypeDef, Visibility};

/// Owner application of core types.
pub const CORE_APP: &str = "core";
/// Owner application of the dev fixture types.
pub const DEVFIXTURE_APP: &str = "devfixture";

/// `core.tenant` (§2.3).
pub const CORE_TENANT_SCHEMA: &str = r"core.tenant {
  relation admin: user | group#member
  relation auditor: user | group#member
  relation support: user | group#member            -- tenant-defined support roles map onto this in M2
  computed member                                   -- [R5] no tuples: true iff proj_principals.kind = member AND status = active
  permission administer = admin
  permission audit = auditor + admin
  permission read_directory = member + admin + support + auditor
  permission create_shared_space = admin + member    -- tenant policy `members_create_shared_spaces` (default on) removes `member`
}";

/// `core.space` (§2.3).
pub const CORE_SPACE_SCHEMA: &str = r"core.space {
  relation owner: user | group#member
  relation manager: user | group#member
  relation editor | commenter | viewer: user | group#member | link   -- [R6] link subjects only up to editor
  relation tenant: core.tenant
  permission view    = viewer + commenter + editor + manager + owner
  permission comment = commenter + editor + manager + owner
  permission edit    = editor + manager + owner
  permission share   = manager + owner
  permission delete  = manager + owner
  permission move_out = edit
  permission create_child = edit
  permission administer = owner + tenant->administer
  roles { Viewer: viewer  Commenter: commenter  Editor: editor  Manager: manager  Owner: owner }
}";

/// `devfixture.folder`: "the same relation set with `+ parent->view` etc. on every
/// permission" (§2.3).
pub const DEVFIXTURE_FOLDER_SCHEMA: &str = r"devfixture.folder {
  relation owner: user | group#member
  relation manager: user | group#member
  relation editor | commenter | viewer: user | group#member | link
  permission view    = viewer + commenter + editor + manager + owner + parent->view
  permission comment = commenter + editor + manager + owner + parent->comment
  permission edit    = editor + manager + owner + parent->edit
  permission share   = manager + owner + parent->share
  permission delete  = manager + owner + parent->delete
  permission move_out = edit + parent->move_out
  permission create_child = edit + parent->create_child
  roles { Viewer: viewer  Commenter: commenter  Editor: editor  Manager: manager  Owner: owner }
}";

/// `devfixture.item` (leaf, content binding `none`).
pub const DEVFIXTURE_ITEM_SCHEMA: &str = r"devfixture.item {
  relation owner: user | group#member
  relation manager: user | group#member
  relation editor | commenter | viewer: user | group#member | link
  permission view    = viewer + commenter + editor + manager + owner + parent->view
  permission comment = commenter + editor + manager + owner + parent->comment
  permission edit    = editor + manager + owner + parent->edit
  permission share   = manager + owner + parent->share
  permission delete  = manager + owner + parent->delete
  permission move_out = edit + parent->move_out
  roles { Viewer: viewer  Commenter: commenter  Editor: editor  Manager: manager  Owner: owner }
}";

/// The production core types: `core.tenant` and `core.space`.
pub fn core_types() -> Vec<TypeDef> {
    vec![
        TypeDef {
            type_name: "core.tenant".into(),
            owner_app: CORE_APP.into(),
            container: false,
            accepts: vec![],
            in_spaces: false,
            content_binding: ContentBinding::None,
            versioned: false,
            trashable: false,
            default_retention_days: None,
            visibility: Visibility::Shared,
            schema: CORE_TENANT_SCHEMA.into(),
        },
        TypeDef {
            type_name: "core.space".into(),
            owner_app: CORE_APP.into(),
            container: true,
            accepts: vec![],
            in_spaces: false,
            content_binding: ContentBinding::None,
            versioned: false,
            // Shared spaces are trashable; personal spaces are refused per resource [OP-8].
            trashable: true,
            default_retention_days: None,
            visibility: Visibility::Shared,
            schema: CORE_SPACE_SCHEMA.into(),
        },
    ]
}

/// The dev fixture manifest [OP-1]: `devfixture.folder` (container accepting both fixture
/// types) and `devfixture.item` (leaf, content binding `none`). Both may be placed in spaces.
pub fn devfixture_types() -> Vec<TypeDef> {
    vec![
        TypeDef {
            type_name: "devfixture.folder".into(),
            owner_app: DEVFIXTURE_APP.into(),
            container: true,
            accepts: vec!["devfixture.folder".into(), "devfixture.item".into()],
            in_spaces: true,
            content_binding: ContentBinding::None,
            versioned: false,
            trashable: true,
            default_retention_days: None,
            visibility: Visibility::Shared,
            schema: DEVFIXTURE_FOLDER_SCHEMA.into(),
        },
        TypeDef {
            type_name: "devfixture.item".into(),
            owner_app: DEVFIXTURE_APP.into(),
            container: false,
            accepts: vec![],
            in_spaces: true,
            content_binding: ContentBinding::None,
            versioned: false,
            trashable: true,
            default_retention_days: None,
            visibility: Visibility::Shared,
            schema: DEVFIXTURE_ITEM_SCHEMA.into(),
        },
    ]
}

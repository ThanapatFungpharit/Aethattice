//! The schemas M2 seeds at version 1 (M2 contract §8.7): `core.tenant`, `core.space`, and the Drive
//! container types as `core-preview` (§0.6). Migration `0101_core_schemas` stores them as CBOR; a
//! test compares the two.

use crate::schema::{self, SchemaError, TypeView};
use std::collections::BTreeMap;

pub const SCHEMA_VERSION: i32 = 1;

const TENANT: &str = "core.tenant {
  relation admin | auditor: user | group#member
  computed member
  permission admin_read = admin + auditor
  permission admin_write = admin
  permission create_space = member
}";

/// A shareable container or item. `{inherited}` is replaced by each permission's `parent->` term.
fn shareable(type_name: &str, container: bool, inherits: bool) -> String {
    let permissions: [(&str, &str); 10] = [
        ("view", "viewer + commenter + editor + manager + owner"),
        (
            "view_shares",
            "viewer + commenter + editor + manager + owner",
        ),
        ("comment", "commenter + editor + manager + owner"),
        ("edit", "editor + manager + owner"),
        ("create_child", "editor + manager + owner"),
        ("move", "manager + owner"),
        ("trash", "manager + owner"),
        ("share", "manager + owner"),
        ("manage_inheritance", "manager + owner"),
        ("own", "owner"),
    ];
    let mut source = format!(
        "{type_name} {{
  relation owner | manager: user | group#member
  relation editor | commenter | viewer: user | group#member | link
"
    );
    for (name, relations) in permissions {
        if name == "create_child" && !container {
            continue;
        }
        source.push_str(&format!("  permission {name} = {relations}"));
        if inherits {
            source.push_str(&format!(" + parent->{name}"));
        }
        source.push('\n');
    }
    source.push_str(
        "  roles { Viewer: viewer Commenter: commenter Editor: editor Manager: manager Owner: owner }
}",
    );
    source
}

/// Every seeded type with the registry fields the validator needs.
pub fn types() -> Result<BTreeMap<String, TypeView>, SchemaError> {
    let children = ["drive.folder", "drive.file"];
    [
        ("core.tenant", TENANT.to_owned(), false),
        ("core.space", shareable("core.space", true, false), true),
        ("drive.folder", shareable("drive.folder", true, true), true),
        ("drive.file", shareable("drive.file", false, true), false),
    ]
    .into_iter()
    .map(|(name, source, container)| {
        let accepts = if container { &children[..] } else { &[] };
        let view = TypeView {
            container,
            accepts: accepts.iter().map(|child| (*child).to_owned()).collect(),
            schema: schema::parse(&source, &format!("/types/{name}"))?,
        };
        Ok((name.to_owned(), view))
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::Role;

    #[test]
    fn the_seeded_schemas_are_valid_and_grant_what_the_contract_lists() {
        let types = types().unwrap();
        schema::validate(&types).unwrap();
        // §8.7: what each role adds to the one below it.
        let steps: [(Role, &[&str]); 5] = [
            (Role::Viewer, &["view", "view_shares"]),
            (Role::Commenter, &["comment"]),
            (Role::Editor, &["edit", "create_child"]),
            (
                Role::Manager,
                &["move", "trash", "share", "manage_inheritance"],
            ),
            (Role::Owner, &["own"]),
        ];
        for name in ["core.space", "drive.folder", "drive.file"] {
            let view = &types[name];
            let mut expected = std::collections::BTreeSet::new();
            for (role, added) in steps {
                expected.extend(
                    added
                        .iter()
                        .filter(|p| view.container || **p != "create_child")
                        .map(|p| (*p).to_owned()),
                );
                let granted = schema::role_permissions(&view.schema, role);
                assert_eq!(granted, expected, "{name} {role:?}");
            }
        }
    }

    /// The seed file is generated from [`types`]; on a mismatch, store the printed text.
    #[test]
    fn the_migration_stores_these_schemas() {
        let rows: Vec<String> = types()
            .unwrap()
            .iter()
            .map(|(name, view)| {
                let cbor = cs_crypto::cbor::to_canonical(&view.schema).unwrap();
                let hex: String = cbor.iter().map(|byte| format!("{byte:02x}")).collect();
                let declared_by = if name.starts_with("core.") {
                    "core"
                } else {
                    "core-preview"
                };
                format!("  ('{name}', {SCHEMA_VERSION}, '\\x{hex}', '{declared_by}')")
            })
            .collect();
        let expected = format!(
            "-- The M2 permission schemas (contract §8.7) as CBOR, generated from core_schemas.rs; a test there\n\
             -- compares the two. A stored version never changes: a change needs a new schema version.\n\
             INSERT INTO schemas (type_name, schema_version, definition, declared_by)\nVALUES\n{}\n\
             ON CONFLICT (type_name, schema_version) DO NOTHING;\n",
            rows.join(",\n")
        );
        let stored = include_str!("../migrations/authz/0101_core_schemas.migrate.sql");
        assert!(stored == expected, "expected seed file:\n{expected}");
    }
}

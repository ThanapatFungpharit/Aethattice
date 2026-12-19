//! Resources domain schema (M2 contract §0.6, §1.1, §1.3). Each test leases its own database.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cs_common::id::ResourceId;
use cs_common::vector::DomainId;
use cs_db::migrate::{Migrator, common_migrations};
use cs_db::testing::TestDomains;
use cs_db::{DbError, DomainPool};
use uuid::Uuid;

const RESOURCES: DomainId = DomainId::Resources;

fn new_id() -> Uuid {
    ResourceId::generate().unwrap().into_uuid()
}

async fn setup() -> Option<TestDomains> {
    let domains = TestDomains::create(&[RESOURCES]).await?;
    let migrations = common_migrations()
        .unwrap()
        .merge(cs_resources::migrations().unwrap())
        .unwrap();
    Migrator::run(domains.pool(&RESOURCES), &migrations)
        .await
        .unwrap();
    // A second run applies nothing and does not fail.
    Migrator::run(domains.pool(&RESOURCES), &migrations)
        .await
        .unwrap();
    Some(domains)
}

async fn execute(pool: &DomainPool, sql: String) -> Result<u64, DbError> {
    pool.transaction(move |tx| {
        let sql = sql.clone();
        Box::pin(async move {
            Ok(sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(tx.conn())
                .await?
                .rows_affected())
        })
    })
    .await
}

async fn text(pool: &DomainPool, sql: &'static str) -> String {
    pool.transaction(move |tx| {
        Box::pin(async move { Ok(sqlx::query_scalar(sql).fetch_one(tx.conn()).await?) })
    })
    .await
    .unwrap()
}

/// The statement must fail on the named constraint or index, not for another reason.
async fn refused(pool: &DomainPool, sql: String, constraint: &str) {
    let error = execute(pool, sql.clone())
        .await
        .expect_err(&format!("accepted: {sql}"));
    let message = format!("{error:?}");
    assert!(message.contains(constraint), "{constraint}: {message}");
}

fn resource(tenant: Uuid, id: Uuid, type_name: &str, parent: Option<Uuid>, state: &str) -> String {
    let parent = parent.map_or("NULL".to_owned(), |p| format!("'{p}'"));
    let journal = if state == "creating" {
        "NULL, NULL"
    } else {
        "0, 1"
    };
    format!(
        "INSERT INTO resources (tenant_id, resource_id, type_name, parent_id, name, sort_key, state, \
         last_journal_shard, last_journal_seq) \
         VALUES ('{tenant}', '{id}', '{type_name}', {parent}, 'A', 'a', '{state}', {journal})"
    )
}

#[tokio::test]
async fn folder_entries_and_their_index_are_presplit_and_hash_the_bucket() {
    let Some(domains) = setup().await else { return };
    let pool = domains.pool(&RESOURCES);
    assert_eq!(
        text(
            pool,
            "SELECT string_agg(c.relname || ':' || p.num_tablets || ':' || p.num_hash_key_columns, ',' ORDER BY c.relname) \
             FROM pg_class c, yb_table_properties(c.oid) p \
             WHERE c.relname IN ('folder_entries', 'folder_entries_modified_idx')"
        )
        .await,
        "folder_entries:12:3,folder_entries_modified_idx:12:3"
    );
    domains.cleanup().await;
}

#[tokio::test]
async fn preview_and_core_types_are_seeded_once() {
    let Some(domains) = setup().await else { return };
    let pool = domains.pool(&RESOURCES);
    assert_eq!(
        text(
            pool,
            "SELECT string_agg(type_name || ':' || declared_by || ':' || container || ':' || content_binding, ',' \
             ORDER BY type_name) FROM resource_types"
        )
        .await,
        "core.space:core:true:none,core.tenant:core:false:none,\
         drive.file:core-preview:false:none,drive.folder:core-preview:true:none"
    );
    domains.cleanup().await;
}

#[tokio::test]
async fn resource_rows_keep_their_structural_rules() {
    let Some(domains) = setup().await else { return };
    let pool = domains.pool(&RESOURCES);
    let (tenant, space) = (new_id(), new_id());
    let insert = |id, type_name, parent, state| resource(tenant, id, type_name, parent, state);

    execute(pool, insert(space, "core.space", None, "active"))
        .await
        .unwrap();
    // Siblings may share a name (N4), and a creating row has no journal position yet.
    for state in ["active", "active", "creating"] {
        execute(pool, insert(new_id(), "drive.folder", Some(space), state))
            .await
            .unwrap();
    }
    // Only spaces and the tenant resource are roots.
    let orphan = insert(new_id(), "drive.folder", None, "active");
    refused(pool, orphan, "resources_check").await;
    let nested_space = insert(new_id(), "core.space", Some(space), "active");
    refused(pool, nested_space, "resources_check").await;
    let own_parent = new_id();
    let looped = insert(own_parent, "drive.folder", Some(own_parent), "active");
    refused(pool, looped, "resources_check").await;
    // A trashed row records when and by whom.
    let anonymous_trash = insert(new_id(), "drive.folder", Some(space), "trashed");
    refused(pool, anonymous_trash, "resources_check").await;
    // One tenant resource per tenant.
    execute(pool, insert(new_id(), "core.tenant", None, "active"))
        .await
        .unwrap();
    let second_root = insert(new_id(), "core.tenant", None, "active");
    refused(pool, second_root, "resources_tenant_root_idx").await;
    domains.cleanup().await;
}

#[tokio::test]
async fn one_personal_space_per_owner_and_links_stop_at_editor() {
    let Some(domains) = setup().await else { return };
    let pool = domains.pool(&RESOURCES);
    let (tenant, owner) = (new_id(), new_id());
    let space = |kind: &str| {
        format!(
            "INSERT INTO spaces (tenant_id, space_id, kind, owner, moves_in, moves_out) \
             VALUES ('{tenant}', '{}', '{kind}', '{owner}', 'allow', 'allow')",
            new_id()
        )
    };
    for kind in ["personal", "shared", "shared"] {
        execute(pool, space(kind)).await.unwrap();
    }
    refused(pool, space("personal"), "spaces_personal_idx").await;

    let link_tuple = |relation: &str| {
        format!(
            "INSERT INTO tuples (tenant_id, resource_id, relation, subject_kind, subject_id) \
             VALUES ('{tenant}', '{owner}', '{relation}', 'link', '{}')",
            new_id()
        )
    };
    execute(pool, link_tuple("editor")).await.unwrap();
    refused(pool, link_tuple("manager"), "tuples_check").await;
    refused(pool, link_tuple("owner"), "tuples_check").await;
    domains.cleanup().await;
}

#[tokio::test]
async fn bucket_counts_are_powers_of_two_and_only_grow() {
    let Some(domains) = setup().await else { return };
    let pool = domains.pool(&RESOURCES);
    let layout = |count: i32, to: &str, operation: &str| {
        format!(
            "INSERT INTO folder_layout (tenant_id, parent_id, bucket_count, rebucket_to, operation_id) \
             VALUES ('{}', '{}', {count}, {to}, {operation})",
            new_id(),
            new_id()
        )
    };
    let operation = format!("'{}'", new_id());
    execute(pool, layout(64, "NULL", "NULL")).await.unwrap();
    execute(pool, layout(1, "64", &operation)).await.unwrap();
    refused(
        pool,
        layout(3, "NULL", "NULL"),
        "folder_layout_bucket_count_check",
    )
    .await;
    refused(pool, layout(64, "32", &operation), "folder_layout_check").await;
    refused(pool, layout(1, "64", "NULL"), "folder_layout_check").await;
    domains.cleanup().await;
}

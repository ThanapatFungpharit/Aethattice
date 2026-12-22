//! The authz domain's tables on the database (M2 contract §1.2, §8.7).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cs_authz::core_schemas;
use cs_authz::schema::Schema;
use cs_common::vector::DomainId;
use cs_db::migrate::{Migrator, common_migrations};
use cs_db::testing::TestDomains;
use cs_db::{DbError, DomainPool};

const AUTHZ: DomainId = DomainId::Authz;
const ID: &str = "00000000-0000-7000-8000-000000000001";

async fn setup() -> Option<TestDomains> {
    let domains = TestDomains::create(&[AUTHZ]).await?;
    let migrations = common_migrations()
        .unwrap()
        .merge(cs_authz::migrations().unwrap())
        .unwrap();
    // The second run applies nothing and does not fail.
    for _ in 0..2 {
        Migrator::run(domains.pool(&AUTHZ), &migrations)
            .await
            .unwrap();
    }
    Some(domains)
}

async fn execute(pool: &DomainPool, sql: &str) -> Result<(), DbError> {
    let sql = sql.replace("$ID", &format!("'{ID}'"));
    pool.transaction(move |tx| {
        let sql = sql.clone();
        Box::pin(async move {
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(tx.conn())
                .await?;
            Ok(())
        })
    })
    .await
}

#[tokio::test]
async fn the_seeded_schemas_decode_to_the_compiled_ones() {
    let Some(domains) = setup().await else { return };
    let rows: Vec<(String, i32, Vec<u8>)> = domains
        .pool(&AUTHZ)
        .transaction(|tx| {
            Box::pin(async move {
                Ok(sqlx::query_as(
                    "SELECT type_name, schema_version, definition FROM schemas ORDER BY type_name",
                )
                .fetch_all(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap();
    let expected = core_schemas::types().unwrap();
    assert_eq!(rows.len(), expected.len());
    for ((name, version, definition), (type_name, view)) in rows.iter().zip(&expected) {
        assert_eq!((name, *version), (type_name, core_schemas::SCHEMA_VERSION));
        let stored: Schema = cs_crypto::cbor::from_canonical(definition, 64 * 1024).unwrap();
        assert_eq!(stored, view.schema);
    }
    domains.cleanup().await;
}

#[tokio::test]
async fn rows_that_would_widen_access_or_break_the_feed_are_refused() {
    let Some(domains) = setup().await else { return };
    let pool = domains.pool(&AUTHZ);
    let tuple = |relation: &str, kind: &str| {
        format!(
            "INSERT INTO proj_tuples (tenant_id, resource_id, relation, subject_kind, subject_id) \
             VALUES ($ID, $ID, '{relation}', '{kind}', $ID)"
        )
    };
    let resource = |state: &str| {
        format!(
            "INSERT INTO proj_resources (tenant_id, resource_id, type_name, schema_version, state, \
             inherit, acl_version, generation, source_version, source_cluster, source_partition, \
             source_sequence) VALUES ($ID, $ID, 'drive.file', 1, '{state}', true, 1, 1, 1, $ID, 0, 1)"
        )
    };
    let consumer = |stale: bool| {
        format!(
            "INSERT INTO consumers (node_id, role, writer_generation, heartbeat_sequence, \
             applied_positions, global_epoch, stale) VALUES ($ID, 'api', 1, 1, '', 1, {stale})"
        )
    };
    for accepted in [
        tuple("editor", "link"),
        tuple("owner", "user"),
        resource("active"),
        consumer(false),
    ] {
        execute(pool, &accepted).await.expect(&accepted);
    }
    for (refused, constraint) in [
        (tuple("manager", "link"), "proj_tuples_check"),
        (tuple("viewer", "everyone"), "proj_tuples_subject_kind_check"),
        // A resource in `creating` is invisible, so the projection never holds one.
        (resource("creating"), "proj_resources_state_check"),
        // A stale consumer says why.
        (consumer(true), "consumers_check"),
        (
            "INSERT INTO revocation_partitions (feed_partition) VALUES (64)".to_owned(),
            "revocation_partitions_feed_partition_check",
        ),
        (
            "INSERT INTO applied_positions (tenant_id, source_domain, source_cluster, partition, sequence) \
             VALUES ($ID, 'objects', $ID, 0, 1)"
                .to_owned(),
            "applied_positions_source_domain_check",
        ),
    ] {
        let error = format!("{:?}", execute(pool, &refused).await.expect_err(&refused));
        assert!(error.contains(constraint), "{constraint}: {error}");
    }
    domains.cleanup().await;
}

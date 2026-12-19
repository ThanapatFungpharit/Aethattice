//! Journal and resource rows on the database (spec §19.1, App. C.3-7; M2 contract §1.1).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cs_common::id::{ResourceId, TenantId};
use cs_common::vector::DomainId;
use cs_db::migrate::{Migrator, common_migrations};
use cs_db::testing::TestDomains;
use cs_db::{DbError, DomainPool};
use cs_resources::journal::{self, JournalError, JournalPosition, Operation};
use cs_resources::model::{self, Lock, ResourceImage, ResourceState};

const RESOURCES: DomainId = DomainId::Resources;

async fn setup() -> Option<TestDomains> {
    let domains = TestDomains::create(&[RESOURCES]).await?;
    let migrations = common_migrations()
        .unwrap()
        .merge(cs_resources::migrations().unwrap())
        .unwrap();
    Migrator::run(domains.pool(&RESOURCES), &migrations)
        .await
        .unwrap();
    Some(domains)
}

fn image(resource: ResourceId, version: i64) -> ResourceImage {
    ResourceImage {
        resource_id: resource,
        type_name: "drive.folder".into(),
        parent_id: None,
        name: "Überblick".into(),
        owner_id: None,
        state: ResourceState::Active,
        acl_version: 1,
        inherit: true,
        generation: 1,
        metadata: "{}".into(),
        version,
    }
}

async fn append(
    pool: &DomainPool,
    tenant: TenantId,
    resource: ResourceId,
    version: i64,
    commit: bool,
) -> Result<JournalPosition, DbError> {
    pool.transaction(move |tx| {
        Box::pin(async move {
            let after = image(resource, version);
            let position =
                journal::append(tx, tenant, resource, Operation::Updated, None, Some(&after))
                    .await?;
            if commit {
                Ok(position)
            } else {
                Err(DbError::Invalid("rolled back on purpose".into()))
            }
        })
    })
    .await
}

async fn execute(pool: &DomainPool, sql: String) {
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
    .unwrap();
}

#[tokio::test]
async fn concurrent_appends_and_rollbacks_leave_a_contiguous_shard() {
    let Some(domains) = setup().await else { return };
    let pool = domains.pool(&RESOURCES);
    let tenant = TenantId::generate().unwrap();
    let resource = ResourceId::generate().unwrap();
    let shard = journal::shard_of(resource);
    let appends = (0..12).map(|i| {
        let pool = pool.clone();
        // Every third writer rolls back.
        tokio::spawn(async move {
            append(&pool, tenant, resource, i + 1, i % 3 != 0)
                .await
                .is_ok()
        })
    });
    let mut committed = 0;
    for task in appends.collect::<Vec<_>>() {
        committed += usize::from(task.await.unwrap());
    }
    assert_eq!(committed, 8);

    let entries = journal::read(pool, tenant, shard, 0, 100).await.unwrap();
    let sequences: Vec<i64> = entries.iter().map(|e| e.position.sequence).collect();
    assert_eq!(sequences, (1..=8).collect::<Vec<_>>());
    for entry in &entries {
        let after = entry.after.as_ref().unwrap();
        assert_eq!(after, &image(resource, after.version));
        assert_eq!(
            (entry.operation, &entry.before),
            (Operation::Updated, &None)
        );
    }
    // Pages continue after the given sequence; the end of the shard is empty, not a gap.
    let page = journal::read(pool, tenant, shard, 3, 2).await.unwrap();
    assert_eq!(page, entries[3..5]);
    assert!(
        journal::read(pool, tenant, shard, 8, 5)
            .await
            .unwrap()
            .is_empty()
    );
    // Another tenant has its own sequences.
    let other = append(pool, TenantId::generate().unwrap(), resource, 1, true)
        .await
        .unwrap();
    assert_eq!(other, JournalPosition { shard, sequence: 1 });
    domains.cleanup().await;
}

#[tokio::test]
async fn lost_entries_and_removed_positions_are_reported() {
    let Some(domains) = setup().await else { return };
    let pool = domains.pool(&RESOURCES);
    let resource = ResourceId::generate().unwrap();
    let shard = journal::shard_of(resource);
    // A lost entry in the middle, then a lost newest entry.
    for lost in [2, 4] {
        let tenant = TenantId::generate().unwrap();
        for version in 1..=4 {
            append(pool, tenant, resource, version, true).await.unwrap();
        }
        execute(
            pool,
            format!(
                "DELETE FROM journal_entries WHERE tenant_id = '{}' AND sequence = {lost}",
                tenant.as_uuid()
            ),
        )
        .await;
        let error = journal::read(pool, tenant, shard, 0, 100)
            .await
            .unwrap_err();
        assert!(
            matches!(error, JournalError::Gap { missing, .. } if missing == lost),
            "{error}"
        );
    }
    let tenant = TenantId::generate().unwrap();
    for version in 1..=3 {
        append(pool, tenant, resource, version, true).await.unwrap();
    }
    execute(
        pool,
        format!(
            "UPDATE journal_shard_counters SET low_watermark = 3 WHERE tenant_id = '{}'",
            tenant.as_uuid()
        ),
    )
    .await;
    let error = journal::read(pool, tenant, shard, 1, 100)
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            JournalError::BelowLowWatermark {
                low_watermark: 3,
                ..
            }
        ),
        "{error}"
    );
    assert_eq!(
        journal::read(pool, tenant, shard, 2, 100)
            .await
            .unwrap()
            .len(),
        1
    );
    domains.cleanup().await;
}

#[tokio::test]
async fn resource_rows_load_with_every_lock_and_only_for_their_tenant() {
    let Some(domains) = setup().await else { return };
    let pool = domains.pool(&RESOURCES);
    let (tenant, space) = (
        TenantId::generate().unwrap(),
        ResourceId::generate().unwrap(),
    );
    execute(
        pool,
        format!(
            "INSERT INTO resources (tenant_id, resource_id, type_name, name, sort_key, state, retention_until, \
             last_journal_shard, last_journal_seq) \
             VALUES ('{}', '{}', 'core.space', 'Team', 'team', 'active', now() + interval '1 hour', 0, 1)",
            tenant.as_uuid(),
            space.as_uuid()
        ),
    )
    .await;
    for lock in [Lock::None, Lock::Share, Lock::Update] {
        let resource = pool
            .transaction(move |tx| Box::pin(model::load(tx, tenant, space, lock)))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (resource.name.as_str(), resource.sort_key.as_slice()),
            ("Team", &b"team"[..])
        );
        assert_eq!(
            (resource.state, resource.parent_id),
            (ResourceState::Active, None)
        );
        assert!(resource.locked, "retention has not passed");
        assert!(resource.created_at_us > 0);
    }
    let foreign = TenantId::generate().unwrap();
    let missing = pool
        .transaction(move |tx| Box::pin(model::load(tx, foreign, space, Lock::None)))
        .await
        .unwrap();
    assert_eq!(missing, None);
    domains.cleanup().await;
}

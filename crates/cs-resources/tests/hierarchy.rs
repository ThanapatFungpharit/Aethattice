//! Create, rename, move, trash and restore on the database (spec §4.3, §4.4, App. F.1; M2 contract
//! §7.1–§7.4).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cs_common::config::Policy;
use cs_common::id::{ResourceId, TenantId};
use cs_common::vector::DomainId;
use cs_db::migrate::{Migrator, common_migrations};
use cs_db::outbox::Outbox;
use cs_db::testing::TestDomains;
use cs_db::{DbError, DomainPool, DomainTx, TxFuture};
use cs_resources::error::ResourceError;
use cs_resources::events::{self, ResourceEvent, SpaceCreated, SpacePolicyChanged};
use cs_resources::fence::Authority;
use cs_resources::folder::{BucketingPolicy, bucket_of};
use cs_resources::hierarchy::{self, NewResource, WriteContext, Written};
use cs_resources::journal::{self, Operation};
use cs_resources::model::{self, Lock, Resource, ResourceState, SpaceKind};
use cs_resources::name::ResourceName;
use cs_resources::space::{self, MoveRule, SpacePolicy};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use uuid::Uuid;

const RESOURCES: DomainId = DomainId::Resources;
const FOLDER: &str = "drive.folder";
const FILE: &str = "drive.file";

/// One tenant on a migrated database.
#[derive(Clone)]
struct Tree {
    pool: DomainPool,
    ctx: WriteContext<'static>,
}

async fn setup() -> Option<(TestDomains, Tree)> {
    let domains = TestDomains::create(&[RESOURCES]).await?;
    let migrations = common_migrations()
        .unwrap()
        .merge(cs_resources::migrations().unwrap())
        .unwrap();
    let pool = domains.pool(&RESOURCES).clone();
    Migrator::run(&pool, &migrations).await.unwrap();
    let tree = Tree {
        pool,
        ctx: WriteContext {
            tenant: TenantId::generate().unwrap(),
            actor: Some(id().into_uuid()),
            member: None,
            bucketing: BucketingPolicy::from_policy(&Policy::default()),
            authority: Authority::System,
        },
    };
    Some((domains, tree))
}

fn id() -> ResourceId {
    ResourceId::generate().unwrap()
}

fn name(text: &str) -> ResourceName {
    ResourceName::parse(text).unwrap()
}

impl Tree {
    async fn run<T, F>(&self, f: F) -> Result<T, ResourceError>
    where
        T: Send,
        F: for<'c> Fn(&'c mut DomainTx) -> TxFuture<'c, T> + Send + Sync,
    {
        self.pool
            .transaction(f)
            .await
            .map_err(ResourceError::from_db)
    }

    async fn reserve(
        &self,
        resource: ResourceId,
        type_name: &str,
        parent: Option<ResourceId>,
        text: &str,
    ) -> Result<(), ResourceError> {
        let ctx = self.ctx;
        let new = NewResource {
            resource_id: resource,
            type_name: type_name.into(),
            parent_id: parent,
            name: name(text),
            owner: ctx.actor,
        };
        self.run(move |tx| {
            let new = new.clone();
            Box::pin(async move { hierarchy::reserve(tx, &ctx, &new).await })
        })
        .await
    }

    async fn activate(
        &self,
        resource: ResourceId,
        kind: Option<SpaceKind>,
    ) -> Result<Written, ResourceError> {
        let ctx = self.ctx;
        self.run(move |tx| {
            Box::pin(async move { hierarchy::activate(tx, &ctx, resource, kind).await })
        })
        .await
    }

    async fn discard(&self, resource: ResourceId) -> Result<(), ResourceError> {
        let tenant = self.ctx.tenant;
        self.run(move |tx| Box::pin(hierarchy::discard(tx, tenant, resource)))
            .await
    }

    async fn space(&self, text: &str) -> ResourceId {
        self.space_of(SpaceKind::Shared, text).await
    }

    async fn space_of(&self, kind: SpaceKind, text: &str) -> ResourceId {
        let space = id();
        self.reserve(space, "core.space", None, text).await.unwrap();
        self.activate(space, Some(kind)).await.unwrap();
        space
    }

    async fn policy(&self, space: ResourceId) -> Result<SpacePolicy, ResourceError> {
        let tenant = self.ctx.tenant;
        self.run(move |tx| Box::pin(space::policy(tx, tenant, space)))
            .await
    }

    /// Returns the new policy and whether it was written.
    async fn set_policy(
        &self,
        space: ResourceId,
        moves_in: Option<MoveRule>,
        moves_out: Option<MoveRule>,
        version: Option<i64>,
    ) -> Result<(SpacePolicy, bool), ResourceError> {
        let ctx = self.ctx;
        self.run(move |tx| {
            Box::pin(async move {
                let (policy, event) =
                    space::change_policy(tx, &ctx, space, moves_in, moves_out, version).await?;
                Ok((policy, event.is_some()))
            })
        })
        .await
    }

    /// Whether another open transaction holds a lock on the row.
    async fn is_locked(&self, table: &str, key: &str, row: ResourceId) -> bool {
        let sql = format!(
            "SELECT 1 FROM {table} WHERE tenant_id = '{}' AND {key} = '{row}' FOR UPDATE NOWAIT",
            self.ctx.tenant.as_uuid()
        );
        let probe = self
            .pool
            .transaction(move |tx| {
                let sql = sql.clone();
                Box::pin(async move {
                    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
                        .execute(tx.conn())
                        .await?
                        .rows_affected();
                    assert_eq!(rows, 1);
                    Ok(())
                })
            })
            .await;
        match probe {
            Ok(()) => false,
            Err(error) => {
                assert_eq!(error.sqlstate().as_deref(), Some("55P03"), "{error:?}");
                true
            }
        }
    }

    async fn create(
        &self,
        type_name: &str,
        parent: ResourceId,
        text: &str,
    ) -> Result<ResourceId, ResourceError> {
        let resource = id();
        self.reserve(resource, type_name, Some(parent), text)
            .await?;
        self.activate(resource, None).await?;
        Ok(resource)
    }

    async fn folder(&self, parent: ResourceId, text: &str) -> ResourceId {
        self.create(FOLDER, parent, text).await.unwrap()
    }

    async fn rename(
        &self,
        resource: ResourceId,
        text: &str,
        version: Option<i64>,
    ) -> Result<Written, ResourceError> {
        let (ctx, new_name) = (self.ctx, name(text));
        self.run(move |tx| {
            let new_name = new_name.clone();
            Box::pin(async move { hierarchy::rename(tx, &ctx, resource, &new_name, version).await })
        })
        .await
    }

    async fn move_to(
        &self,
        resource: ResourceId,
        parent: ResourceId,
        version: Option<i64>,
    ) -> Result<Written, ResourceError> {
        let ctx = self.ctx;
        self.run(move |tx| {
            Box::pin(async move { hierarchy::move_to(tx, &ctx, resource, parent, version).await })
        })
        .await
    }

    async fn trash(&self, resource: ResourceId) -> Result<Written, ResourceError> {
        let ctx = self.ctx;
        self.run(move |tx| {
            Box::pin(async move { hierarchy::trash(tx, &ctx, resource, None).await })
        })
        .await
    }

    async fn restore(
        &self,
        resource: ResourceId,
        parent: Option<ResourceId>,
    ) -> Result<Written, ResourceError> {
        let ctx = self.ctx;
        self.run(move |tx| {
            Box::pin(async move { hierarchy::restore(tx, &ctx, resource, parent, None).await })
        })
        .await
    }

    async fn load(&self, resource: ResourceId) -> Resource {
        let tenant = self.ctx.tenant;
        self.run(move |tx| Box::pin(model::load(tx, tenant, resource, Lock::None)))
            .await
            .unwrap()
            .unwrap()
    }

    /// Run SQL in which `$T` stands for the tenant.
    async fn execute(&self, sql: &str) {
        let sql = sql.replace("$T", &format!("'{}'", self.ctx.tenant.as_uuid()));
        self.run(move |tx| {
            let sql = sql.clone();
            Box::pin(async move {
                sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                    .execute(tx.conn())
                    .await
                    .map(drop)
                    .map_err(DbError::from)
            })
        })
        .await
        .unwrap();
    }

    /// Query rows; `$T` stands for the tenant.
    async fn rows<T>(&self, sql: &str) -> Vec<T>
    where
        T: for<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> + Send + Unpin,
    {
        let sql = sql.replace("$T", &format!("'{}'", self.ctx.tenant.as_uuid()));
        self.run(move |tx| {
            let sql = sql.clone();
            Box::pin(async move {
                Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
                    .fetch_all(tx.conn())
                    .await?)
            })
        })
        .await
        .unwrap()
    }

    async fn events(&self, resource: ResourceId) -> Vec<cs_db::outbox::OutboxRecord> {
        let key = resource.into_uuid();
        let partition = Outbox::partition_for(&key);
        Outbox::read(
            &self.pool,
            self.ctx.tenant.into_uuid(),
            partition,
            0,
            10_000,
        )
        .await
        .unwrap()
        .into_iter()
        .filter(|event| event.partition_key == key)
        .collect()
    }

    /// What must hold after any sequence of writes: no cycle, every entry matches its resource,
    /// every folder count matches its entries, every height covers the containers below, and the
    /// journal is contiguous and ends at each resource's current state.
    async fn check_invariants(&self) {
        type ResourceRow = (
            Uuid,
            Option<Uuid>,
            Vec<u8>,
            String,
            String,
            i16,
            Option<i32>,
            Option<i64>,
            i64,
        );
        type EntryRow = (Uuid, Uuid, Vec<u8>, String, String, bool);
        let resources: Vec<ResourceRow> = self
            .rows(
                "SELECT resource_id, parent_id, sort_key, state, type_name, container_height, \
             last_journal_shard, last_journal_seq, version FROM resources \
             WHERE tenant_id = $T AND state IN ('active', 'trashed')",
            )
            .await;
        let mut entries: Vec<EntryRow> = self.rows(
            "SELECT e.entry_id, e.parent_id, e.sort_key, e.state, e.type_name, \
             e.modified_at = r.modified_at AND e.name = r.name AND e.container = (r.type_name <> 'drive.file') \
             FROM folder_entries e JOIN resources r ON r.tenant_id = e.tenant_id AND r.resource_id = e.entry_id \
             WHERE e.tenant_id = $T",
        )
        .await;
        let mut expected: Vec<EntryRow> = resources
            .iter()
            .filter_map(|r| Some((r.0, r.1?, r.2.clone(), r.3.clone(), r.4.clone(), true)))
            .collect();
        entries.sort();
        expected.sort();
        assert_eq!(entries, expected, "folder entries");

        let mut children: BTreeMap<Uuid, i64> = BTreeMap::new();
        for entry in &entries {
            *children.entry(entry.1).or_default() += 1;
        }
        let counts: Vec<(Uuid, i64)> = self
            .rows(
                "SELECT parent_id, sum(entry_count)::bigint FROM folder_size_counters \
             WHERE tenant_id = $T GROUP BY parent_id",
            )
            .await;
        let counts: BTreeMap<Uuid, i64> = counts.into_iter().filter(|(_, n)| *n != 0).collect();
        assert_eq!(counts, children, "folder counts");

        let rows: BTreeMap<Uuid, &ResourceRow> = resources.iter().map(|r| (r.0, r)).collect();
        for container in resources.iter().filter(|r| r.4 != FILE) {
            let (mut parent, mut distance) = (container.1, 1);
            while let Some(ancestor) = parent {
                assert!(distance <= 256, "cycle above {}", container.0);
                assert!(rows[&ancestor].5 >= distance, "height of {ancestor}");
                parent = rows[&ancestor].1;
                distance += 1;
            }
        }

        let mut shards = BTreeMap::new();
        for shard in 0..64 {
            let entries = journal::read(&self.pool, self.ctx.tenant, shard, 0, 100_000)
                .await
                .unwrap();
            shards.insert(shard, entries);
        }
        for resource in &resources {
            let entries = &shards[&resource.6.unwrap()];
            let last = entries
                .iter()
                .rfind(|e| e.resource_id == resource.0)
                .unwrap();
            assert_eq!(Some(last.position.sequence), resource.7);
            assert_eq!(last.after.as_ref().unwrap().version, resource.8);
        }
    }
}

macro_rules! assert_refused {
    ($result:expr, $error:pat) => {
        let error = $result.unwrap_err();
        assert!(matches!(error, $error), "{error:?}");
    };
}

fn decode(event: &cs_db::outbox::OutboxRecord) -> ResourceEvent {
    cs_crypto::cbor::from_canonical(&event.payload, 64 * 1024).unwrap()
}

#[tokio::test]
async fn creation_is_invisible_until_the_pivot_and_compensates_to_purged() {
    let Some((domains, tree)) = setup().await else {
        return;
    };
    let space = tree.space("Team").await;
    let created = tree.events(space).await;
    assert_eq!(
        created
            .iter()
            .map(|e| e.event_type.as_str())
            .collect::<Vec<_>>(),
        ["resources.resource.created", events::SPACE_CREATED]
    );
    let payload: SpaceCreated =
        cs_crypto::cbor::from_canonical(&created[1].payload, 64 * 1024).unwrap();
    assert_eq!(
        (payload.kind, payload.owner),
        (SpaceKind::Shared, tree.ctx.actor.unwrap())
    );

    // Reserved: nobody can use it, and it is in no folder, journal or outbox.
    let folder = id();
    tree.reserve(folder, FOLDER, Some(space), "Plans")
        .await
        .unwrap();
    assert_eq!(tree.load(folder).await.state, ResourceState::Creating);
    assert_refused!(
        tree.rename(folder, "x", None).await,
        ResourceError::NotFound
    );
    assert_refused!(tree.trash(folder).await, ResourceError::NotFound);
    assert_refused!(tree.restore(folder, None).await, ResourceError::NotFound);
    assert_refused!(
        tree.create(FILE, folder, "x").await,
        ResourceError::NotFound
    );
    assert!(tree.events(folder).await.is_empty());
    tree.check_invariants().await;

    let written = tree.activate(folder, None).await.unwrap();
    assert_eq!(
        (written.resource.state, written.space_id),
        (ResourceState::Active, space)
    );
    assert_eq!(
        written.resource,
        tree.load(folder).await,
        "returned as stored"
    );
    let event = decode(&tree.events(folder).await[0]);
    assert_eq!(
        (event.parent_id, event.state, event.version),
        (Some(space), ResourceState::Active, written.resource.version)
    );
    assert_eq!(event.tuples_added.len(), 1);
    assert_eq!(
        (
            event.tuples_added[0].relation.as_str(),
            event.tuples_added[0].subject_id
        ),
        ("owner", tree.ctx.actor.unwrap())
    );
    let entry = journal::read(
        &tree.pool,
        tree.ctx.tenant,
        event.journal.shard,
        event.journal.sequence - 1,
        1,
    )
    .await
    .unwrap();
    assert_eq!(
        (entry[0].operation, &entry[0].before),
        (Operation::Created, &None)
    );
    // Activating twice or discarding after the pivot is not an F.1 transition.
    assert_refused!(
        tree.activate(folder, None).await,
        ResourceError::InvalidTransition
    );
    assert_refused!(tree.discard(folder).await, ResourceError::InvalidTransition);

    // The parent is trashed between the two steps: the pivot refuses and the saga compensates.
    let late = id();
    tree.reserve(late, FILE, Some(folder), "late")
        .await
        .unwrap();
    tree.trash(folder).await.unwrap();
    assert_refused!(tree.activate(late, None).await, ResourceError::Trashed);
    tree.discard(late).await.unwrap();
    tree.discard(late).await.unwrap();
    assert_eq!(tree.load(late).await.state, ResourceState::Purged);
    assert!(tree.events(late).await.is_empty());

    // Types.
    assert_refused!(
        tree.create("core.space", space, "x").await,
        ResourceError::TypeNotAccepted
    );
    assert_refused!(
        tree.create("mail.box", space, "x").await,
        ResourceError::UnknownType
    );
    assert_refused!(
        tree.reserve(id(), FOLDER, None, "x").await,
        ResourceError::TypeNotAccepted
    );
    let file = tree.create(FILE, space, "file").await.unwrap();
    assert_refused!(
        tree.create(FILE, file, "x").await,
        ResourceError::TypeNotAccepted
    );
    tree.check_invariants().await;
    domains.cleanup().await;
}

#[tokio::test]
async fn rename_move_trash_and_restore_follow_f1() {
    let Some((domains, tree)) = setup().await else {
        return;
    };
    let (space, other_space) = (tree.space("Team").await, tree.space("Other").await);
    let a = tree.folder(space, "a").await;
    let b = tree.folder(a, "b").await;
    let file = tree.create(FILE, b, "file").await.unwrap();
    let loose = tree.create(FILE, space, "loose").await.unwrap();

    // Rename: sibling names may repeat; nothing but the name and version changes.
    tree.folder(space, "Same").await;
    let before = tree.load(a).await;
    let renamed = tree
        .rename(a, "Same", Some(before.version))
        .await
        .unwrap()
        .resource;
    assert_eq!(
        (renamed.name.as_str(), renamed.version),
        ("Same", before.version + 1)
    );
    assert_eq!(
        (renamed.state, renamed.generation, renamed.acl_version),
        (ResourceState::Active, before.generation, before.acl_version)
    );
    assert_refused!(
        tree.rename(a, "x", Some(before.version)).await,
        ResourceError::PreconditionFailed
    );
    let same = tree.rename(a, "Same", Some(renamed.version)).await.unwrap();
    assert!(
        same.outbox.is_empty() && same.resource == renamed,
        "nothing to change"
    );

    // A cross-space move rewrites one row; the descendants stay as they were.
    let (b_before, file_before) = (tree.load(b).await, tree.load(file).await);
    let moved = tree.move_to(a, other_space, None).await.unwrap();
    assert_eq!(moved.space_id, other_space);
    assert_eq!(
        (
            moved.resource.state,
            moved.resource.parent_id,
            moved.resource.generation
        ),
        (
            ResourceState::Active,
            Some(other_space),
            renamed.generation + 1
        )
    );
    assert_eq!(
        (tree.load(b).await, tree.load(file).await),
        (b_before.clone(), file_before.clone())
    );
    assert_eq!(
        tree.rename(file, "file2", None).await.unwrap().space_id,
        other_space
    );
    assert_refused!(tree.move_to(a, b, None).await, ResourceError::MoveCycle);
    assert_refused!(tree.move_to(a, a, None).await, ResourceError::MoveCycle);
    assert_refused!(
        tree.move_to(b, loose, None).await,
        ResourceError::TypeNotAccepted
    );
    assert_refused!(tree.move_to(b, id(), None).await, ResourceError::NotFound);
    assert_refused!(
        tree.move_to(space, other_space, None).await,
        ResourceError::SpaceHasNoParent
    );

    // Trash marks only the folder and hides what is below it.
    let trashed = tree.trash(a).await.unwrap().resource;
    assert_eq!(
        (trashed.state, trashed.trashed_by),
        (ResourceState::Trashed, tree.ctx.actor)
    );
    assert!(trashed.trashed_at_us.is_some());
    assert_eq!(trashed.generation, moved.resource.generation + 1);
    assert_eq!(tree.load(b).await, b_before);
    assert_refused!(tree.trash(a).await, ResourceError::InvalidTransition);
    assert_refused!(tree.rename(a, "x", None).await, ResourceError::Trashed);
    assert_refused!(tree.move_to(a, space, None).await, ResourceError::Trashed);
    assert_refused!(tree.rename(file, "x", None).await, ResourceError::Trashed);
    assert_refused!(tree.trash(file).await, ResourceError::Trashed);
    assert_refused!(tree.create(FILE, b, "x").await, ResourceError::Trashed);
    assert_refused!(tree.move_to(loose, b, None).await, ResourceError::Trashed);
    tree.check_invariants().await;

    // Restore in place.
    assert_refused!(tree.restore(a, Some(b)).await, ResourceError::MoveCycle);
    let restored = tree.restore(a, None).await.unwrap().resource;
    assert_eq!(
        (restored.state, restored.trashed_by, restored.trashed_at_us),
        (ResourceState::Active, None, None)
    );
    assert_eq!(restored.generation, trashed.generation);
    assert_refused!(
        tree.restore(a, None).await,
        ResourceError::InvalidTransition
    );
    tree.rename(file, "visible again", None).await.unwrap();

    // Restore with a trashed parent needs another parent.
    tree.trash(b).await.unwrap();
    tree.trash(a).await.unwrap();
    assert_refused!(tree.restore(b, None).await, ResourceError::Trashed);
    let rescued = tree.restore(b, Some(space)).await.unwrap();
    assert_eq!(
        (rescued.resource.parent_id, rescued.space_id),
        (Some(space), space)
    );

    // A lock refuses the trash; an expired retention does not.
    for lock in [
        "legal_hold = true",
        "retention_until = now() + interval '1 hour'",
    ] {
        tree.execute(&format!(
            "UPDATE resources SET {lock} WHERE tenant_id = $T AND resource_id = '{b}'"
        ))
        .await;
        assert_refused!(tree.trash(b).await, ResourceError::Locked);
        tree.execute(&format!(
            "UPDATE resources SET legal_hold = false, retention_until = now() - interval '1 hour' \
             WHERE tenant_id = $T AND resource_id = '{b}'"
        ))
        .await;
    }
    tree.trash(b).await.unwrap();

    // Another tenant sees nothing.
    let mut foreign = tree.clone();
    foreign.ctx.tenant = TenantId::generate().unwrap();
    assert_refused!(foreign.trash(space).await, ResourceError::NotFound);
    assert_refused!(
        foreign.create(FILE, space, "x").await,
        ResourceError::NotFound
    );

    let history: Vec<String> = tree
        .events(a)
        .await
        .into_iter()
        .map(|e| e.event_type)
        .collect();
    assert_eq!(
        history,
        [
            "created", "renamed", "moved", "trashed", "restored", "trashed"
        ]
        .map(|e| format!("resources.resource.{e}"))
    );
    tree.check_invariants().await;
    domains.cleanup().await;
}

/// Two errors apply to each request; the one §7.5 lists first is returned.
#[tokio::test]
async fn errors_are_reported_in_the_order_of_the_contract() {
    let Some((domains, tree)) = setup().await else {
        return;
    };
    let space = tree.space("Team").await;
    let folder = tree.folder(space, "folder").await;
    let file = tree.create(FILE, folder, "file").await.unwrap();
    let active = tree.create(FILE, folder, "active").await.unwrap();
    tree.trash(file).await.unwrap();
    let restore = async |resource: ResourceId, parent: Option<ResourceId>| {
        let ctx = tree.ctx;
        tree.run(move |tx| {
            Box::pin(async move { hierarchy::restore(tx, &ctx, resource, parent, Some(99)).await })
        })
        .await
    };
    // The version before the transition.
    assert_refused!(
        restore(active, None).await,
        ResourceError::PreconditionFailed
    );
    // A trashed ancestor before both, but only for a restore in place.
    tree.trash(folder).await.unwrap();
    for parent in [None, Some(folder)] {
        assert_refused!(restore(file, parent).await, ResourceError::Trashed);
    }
    assert_refused!(tree.restore(active, None).await, ResourceError::Trashed);
    assert_refused!(
        restore(file, Some(space)).await,
        ResourceError::PreconditionFailed
    );
    // The parent before the type.
    assert_refused!(
        tree.create("no.such", id(), "x").await,
        ResourceError::NotFound
    );
    assert_refused!(
        tree.create("no.such", folder, "x").await,
        ResourceError::Trashed
    );
    assert_refused!(
        tree.create("no.such", space, "x").await,
        ResourceError::UnknownType
    );
    // A space is refused before its destination is looked at.
    assert_refused!(
        tree.move_to(space, id(), None).await,
        ResourceError::SpaceHasNoParent
    );
    domains.cleanup().await;
}

#[tokio::test]
async fn depth_is_limited_the_same_way_for_create_move_and_restore() {
    let Some((domains, tree)) = setup().await else {
        return;
    };
    let space = tree.space("Deep").await;
    // Folders at depths 2 to 254, inserted directly: only the two deepest get real writes.
    let folders: Vec<ResourceId> = (0..253).map(|_| id()).collect();
    let mut sql = String::new();
    let mut parent = space;
    for (i, folder) in folders.iter().enumerate() {
        sql += &format!(
            "INSERT INTO resources (tenant_id, resource_id, type_name, parent_id, name, sort_key, state, \
             container_height, last_journal_shard, last_journal_seq) \
             VALUES ($T, '{folder}', 'drive.folder', '{parent}', 'f', 'f', 'active', {}, 0, 1);",
            252 - i
        );
        parent = *folder;
    }
    let deepest = folders[252];
    sql += &format!(
        "UPDATE resources SET container_height = 253 WHERE tenant_id = $T AND resource_id = '{space}';"
    );
    for folder in [folders[251], deepest] {
        sql += &format!(
            "INSERT INTO folder_layout (tenant_id, parent_id, bucket_count) VALUES ($T, '{folder}', 1);"
        );
    }
    tree.execute(&sql).await;

    // Depth 255 is the last level for a container, 256 the last for a leaf.
    let last = tree.folder(deepest, "255").await;
    assert_eq!(tree.load(space).await.container_height, 254);
    assert_refused!(
        tree.create(FOLDER, last, "256").await,
        ResourceError::DepthLimit
    );
    let leaf = tree.create(FILE, last, "256").await.unwrap();

    // A subtree moves with its height: two levels do not fit where one does.
    let top = tree.folder(space, "top").await;
    let inner = tree.folder(top, "inner").await;
    assert_refused!(
        tree.move_to(top, deepest, None).await,
        ResourceError::DepthLimit
    );
    tree.move_to(top, folders[251], None).await.unwrap();
    tree.move_to(top, space, None).await.unwrap();
    tree.trash(top).await.unwrap();
    assert_refused!(
        tree.restore(top, Some(deepest)).await,
        ResourceError::DepthLimit
    );
    tree.restore(top, None).await.unwrap();

    // The parent moves deeper between the two creation steps.
    let late = id();
    tree.reserve(late, FOLDER, Some(inner), "late")
        .await
        .unwrap();
    tree.move_to(inner, deepest, None).await.unwrap();
    assert_refused!(tree.activate(late, None).await, ResourceError::DepthLimit);

    // The height never decreases, so moving the leaf folder out leaves the bound as it was.
    tree.move_to(last, space, None).await.unwrap();
    assert_eq!(tree.load(deepest).await.container_height, 1);
    assert_eq!(tree.load(leaf).await.parent_id, Some(last));
    domains.cleanup().await;
}

/// A move holds shared locks on the whole destination chain until it commits, so a crossing move
/// cannot lock its own resource, waits, and then sees the cycle. The locks are probed directly: the
/// outcome alone can also come out right by way of an unrelated conflict and its retry.
#[tokio::test]
async fn a_move_waits_for_an_open_crossing_move_and_then_sees_the_cycle() {
    let Some((domains, tree)) = setup().await else {
        return;
    };
    let space = tree.space("Team").await;
    let (low, high) = (
        tree.folder(space, "low").await,
        tree.folder(space, "high").await,
    );
    // High enough already, so the first move raises no height and takes no exclusive lock there.
    tree.execute(&format!(
        "UPDATE resources SET container_height = 20 WHERE tenant_id = $T AND resource_id IN ('{space}', '{high}')"
    ))
    .await;
    let (moved, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let first = tokio::spawn({
        let (tree, moved, release) = (tree.clone(), moved.clone(), release.clone());
        async move {
            let ctx = tree.ctx;
            tree.run(move |tx| {
                let (moved, release) = (moved.clone(), release.clone());
                Box::pin(async move {
                    let written = hierarchy::move_to(tx, &ctx, low, high, None).await?;
                    moved.notify_one();
                    release.notified().await;
                    Ok(written)
                })
            })
            .await
        }
    });
    moved.notified().await;
    for ancestor in [high, space] {
        assert!(tree.is_locked("resources", "resource_id", ancestor).await);
    }
    let second = tokio::spawn({
        let tree = tree.clone();
        async move { tree.move_to(high, low, None).await }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    release.notify_one();
    assert_refused!(second.await.unwrap(), ResourceError::MoveCycle);
    first.await.unwrap().unwrap();
    assert_eq!(tree.load(high).await.parent_id, Some(space));
    tree.check_invariants().await;
    domains.cleanup().await;
}

#[tokio::test]
async fn concurrent_moves_never_form_a_cycle() {
    let Some((domains, tree)) = setup().await else {
        return;
    };
    let space = tree.space("Team").await;
    for round in 0..6 {
        // Each folder moves under the next one; all of them together would be a ring.
        let size = 2 + round % 3;
        let mut ring = Vec::new();
        for i in 0..size {
            ring.push(tree.folder(space, &format!("{round}-{i}")).await);
        }
        let moves: Vec<_> = (0..size)
            .map(|i| {
                let (tree, from, to) = (tree.clone(), ring[i], ring[(i + 1) % size]);
                tokio::spawn(async move { tree.move_to(from, to, None).await })
            })
            .collect();
        let mut refused = 0;
        for task in moves {
            if let Err(error) = task.await.unwrap() {
                assert!(matches!(error, ResourceError::MoveCycle), "{error:?}");
                refused += 1;
            }
        }
        assert_eq!(refused, 1, "exactly one move of a ring of {size} loses");
    }
    tree.check_invariants().await;
    domains.cleanup().await;
}

#[tokio::test]
async fn creating_below_a_folder_never_changes_its_version() {
    let Some((domains, tree)) = setup().await else {
        return;
    };
    let space = tree.space("Team").await;
    let folder = tree.folder(space, "folder").await;
    let before = tree.load(folder).await;
    let creates: Vec<_> = (0..8)
        .map(|i| {
            let tree = tree.clone();
            tokio::spawn(async move { tree.create(FOLDER, folder, &format!("child {i}")).await })
        })
        .collect();
    let edits = ["one", "two"].map(|text| {
        let (tree, version) = (tree.clone(), before.version);
        tokio::spawn(async move { tree.rename(folder, text, Some(version)).await })
    });
    for task in creates {
        task.await.unwrap().unwrap();
    }
    let mut renamed = 0;
    for task in edits {
        match task.await.unwrap() {
            Ok(_) => renamed += 1,
            Err(error) => assert!(
                matches!(error, ResourceError::PreconditionFailed),
                "{error:?}"
            ),
        }
    }
    // The second edit loses to the first one, never to a height raise.
    assert_eq!(renamed, 1);
    let after = tree.load(folder).await;
    assert_eq!(
        (after.version, after.container_height),
        (before.version + 1, 1)
    );
    assert_eq!(
        tree.events(folder).await.len(),
        2,
        "created and renamed, no event for the height"
    );
    tree.check_invariants().await;
    domains.cleanup().await;
}

#[tokio::test]
async fn entries_follow_the_bucket_layout_and_full_folders_are_reported_once_per_window() {
    let Some((domains, mut tree)) = setup().await else {
        return;
    };
    let space = tree.space("Team").await;
    let folder = tree.folder(space, "folder").await;
    let mut files = Vec::new();
    for i in 0..6 {
        files.push(tree.create(FILE, folder, &format!("{i}")).await.unwrap());
    }
    let bucket = async |file: ResourceId| -> i32 {
        let sql = format!(
            "SELECT bucket FROM folder_entries WHERE tenant_id = $T AND entry_id = '{file}'"
        );
        let rows: Vec<(i32,)> = tree.rows(&sql).await;
        rows[0].0
    };
    // During a rebucket new and rewritten entries go to the new layout; the rest stay for the saga.
    tree.execute(&format!(
        "UPDATE folder_layout SET rebucket_to = 64, operation_id = gen_random_uuid() \
         WHERE tenant_id = $T AND parent_id = '{folder}'"
    ))
    .await;
    tree.rename(files[0], "renamed", None).await.unwrap();
    tree.trash(files[1]).await.unwrap();
    tree.rename(files[0], "again", None).await.unwrap();
    for file in &files[..2] {
        assert_eq!(bucket(*file).await, bucket_of(*file, 64));
    }
    assert_eq!(bucket(files[2]).await, 0);
    tree.move_to(files[3], space, None).await.unwrap();
    tree.check_invariants().await;

    // Two entries per sub-row make a candidate, reported once although the count crosses again.
    let candidates = async |tree: &Tree, folder: ResourceId| {
        tree.events(folder)
            .await
            .iter()
            .filter(|e| e.event_type == events::BUCKETING_CANDIDATE)
            .count()
    };
    assert_eq!(candidates(&tree, folder).await, 0);
    tree.ctx.bucketing = BucketingPolicy::for_tests(1, 2, 1_000, 3_600);
    let small = tree.folder(space, "small").await;
    let first = tree.create(FILE, small, "1").await.unwrap();
    assert_eq!(candidates(&tree, small).await, 0);
    tree.create(FILE, small, "2").await.unwrap();
    assert_eq!(candidates(&tree, small).await, 1);
    tree.move_to(first, folder, None).await.unwrap();
    tree.create(FILE, small, "3").await.unwrap();
    assert_eq!(candidates(&tree, small).await, 1);

    // The write-rate trigger counts inserts of one window, also when entries leave again.
    tree.ctx.bucketing = BucketingPolicy::for_tests(1, 1_000, 3, 3_600);
    let busy = tree.folder(space, "busy").await;
    for i in 0..3 {
        assert_eq!(candidates(&tree, busy).await, 0);
        let file = tree.create(FILE, busy, &format!("{i}")).await.unwrap();
        tree.move_to(file, folder, None).await.unwrap();
    }
    assert_eq!(candidates(&tree, busy).await, 1);
    tree.execute(&format!(
        "UPDATE folder_size_counters SET window_start = now() - interval '2 hours' \
         WHERE tenant_id = $T AND parent_id = '{busy}'"
    ))
    .await;
    for i in 0..3 {
        assert_eq!(candidates(&tree, busy).await, 1);
        tree.create(FILE, busy, &format!("next window {i}"))
            .await
            .unwrap();
    }
    assert_eq!(candidates(&tree, busy).await, 2);

    // Both triggers in one window: the rate report does not swallow the size report, and a folder
    // above the size threshold reports again in the next window.
    tree.ctx.bucketing = BucketingPolicy::for_tests(1, 3, 2, 3_600);
    let both = tree.folder(space, "both").await;
    let mut reports = Vec::new();
    for i in 0..6 {
        if i == 4 {
            tree.execute(&format!(
                "UPDATE folder_size_counters SET window_start = now() - interval '2 hours' \
                 WHERE tenant_id = $T AND parent_id = '{both}'"
            ))
            .await;
        }
        tree.create(FILE, both, &format!("{i}")).await.unwrap();
        reports.push(candidates(&tree, both).await);
    }
    assert_eq!(reports, [0, 1, 2, 2, 3, 4]);
    tree.check_invariants().await;
    domains.cleanup().await;
}

#[tokio::test]
async fn cross_space_moves_need_both_space_policies() {
    use MoveRule::{Allow, Deny};
    let Some((domains, tree)) = setup().await else {
        return;
    };
    let (home, team) = (
        tree.space_of(SpaceKind::Personal, "Personal").await,
        tree.space("Team").await,
    );
    let folder = tree.folder(home, "folder").await;
    let file = tree.create(FILE, folder, "file").await.unwrap();
    assert_eq!(
        tree.policy(home).await.unwrap(),
        SpacePolicy {
            space_id: home,
            moves_in: Allow,
            moves_out: Allow,
            version: 1
        }
    );

    // Each side can refuse, and only in its own direction.
    let (closed, _) = tree
        .set_policy(home, None, Some(Deny), Some(1))
        .await
        .unwrap();
    assert_eq!(
        (closed.moves_in, closed.moves_out, closed.version),
        (Allow, Deny, 2)
    );
    let before = tree.load(file).await;
    assert_refused!(
        tree.move_to(file, team, None).await,
        ResourceError::CrossSpaceMoveDenied
    );
    assert_eq!(tree.load(file).await, before);
    let incoming = tree.create(FILE, team, "incoming").await.unwrap();
    tree.move_to(incoming, home, None).await.unwrap();
    tree.move_to(file, home, None).await.unwrap();
    tree.set_policy(home, None, Some(Allow), None)
        .await
        .unwrap();
    tree.set_policy(team, Some(Deny), None, None).await.unwrap();
    assert_refused!(
        tree.move_to(file, team, None).await,
        ResourceError::CrossSpaceMoveDenied
    );

    // A restore to another space is a move too, also out of a trashed folder.
    let buried = tree.create(FILE, folder, "buried").await.unwrap();
    tree.trash(buried).await.unwrap();
    tree.trash(folder).await.unwrap();
    assert_refused!(
        tree.restore(buried, Some(team)).await,
        ResourceError::CrossSpaceMoveDenied
    );
    tree.set_policy(team, Some(Allow), None, None)
        .await
        .unwrap();
    assert_eq!(
        tree.restore(buried, Some(team)).await.unwrap().space_id,
        team
    );

    // Application-private spaces start closed in both directions.
    let private = tree.space_of(SpaceKind::AppPrivate, "Mail").await;
    let policy = tree.policy(private).await.unwrap();
    assert_eq!((policy.moves_in, policy.moves_out), (Deny, Deny));

    // Versions, no-op changes and events.
    let before = tree.load(home).await;
    assert_refused!(
        tree.set_policy(home, Some(Deny), None, Some(1)).await,
        ResourceError::PreconditionFailed
    );
    let (same, written) = tree
        .set_policy(home, Some(Allow), None, Some(3))
        .await
        .unwrap();
    assert_eq!((same.version, written), (3, false));
    assert_eq!(
        tree.load(home).await,
        before,
        "the space resource is unchanged"
    );
    let changes: Vec<SpacePolicyChanged> = tree
        .events(home)
        .await
        .iter()
        .filter(|e| e.event_type == events::SPACE_POLICY_CHANGED)
        .map(|e| cs_crypto::cbor::from_canonical(&e.payload, 64 * 1024).unwrap())
        .collect();
    assert_eq!(
        changes
            .iter()
            .map(|c| (c.moves_in, c.moves_out, c.version))
            .collect::<Vec<_>>(),
        [(Allow, Deny, 2), (Allow, Allow, 3)]
    );

    // Only visible spaces have a policy.
    assert_refused!(tree.policy(file).await, ResourceError::NotFound);
    assert_refused!(tree.policy(id()).await, ResourceError::NotFound);
    tree.trash(team).await.unwrap();
    assert_refused!(
        tree.set_policy(team, Some(Deny), None, None).await,
        ResourceError::Trashed
    );
    tree.check_invariants().await;
    domains.cleanup().await;
}

#[tokio::test]
async fn a_move_and_a_policy_change_wait_for_each_other() {
    let Some((domains, tree)) = setup().await else {
        return;
    };
    let (from, to) = (tree.space("From").await, tree.space("To").await);
    let (first, second) = (
        tree.create(FILE, from, "first").await.unwrap(),
        tree.create(FILE, from, "second").await.unwrap(),
    );
    let ctx = tree.ctx;

    // An open move holds both policy rows.
    let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let open_move = tokio::spawn({
        let (tree, reached, release) = (tree.clone(), reached.clone(), release.clone());
        async move {
            tree.run(move |tx| {
                let (reached, release) = (reached.clone(), release.clone());
                Box::pin(async move {
                    hierarchy::move_to(tx, &ctx, first, to, None).await?;
                    reached.notify_one();
                    release.notified().await;
                    Ok(())
                })
            })
            .await
        }
    });
    reached.notified().await;
    for space in [from, to] {
        assert!(tree.is_locked("spaces", "space_id", space).await);
    }
    release.notify_one();
    open_move.await.unwrap().unwrap();

    // A move that starts during an open change waits for it and is refused.
    let open_change = tokio::spawn({
        let (tree, reached, release) = (tree.clone(), reached.clone(), release.clone());
        async move {
            tree.run(move |tx| {
                let (reached, release) = (reached.clone(), release.clone());
                Box::pin(async move {
                    space::change_policy(tx, &ctx, from, None, Some(MoveRule::Deny), None).await?;
                    reached.notify_one();
                    release.notified().await;
                    Ok(())
                })
            })
            .await
        }
    });
    reached.notified().await;
    let late_move = tokio::spawn({
        let tree = tree.clone();
        async move { tree.move_to(second, to, None).await }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!late_move.is_finished(), "the move did not wait");
    release.notify_one();
    open_change.await.unwrap().unwrap();
    assert_refused!(
        late_move.await.unwrap(),
        ResourceError::CrossSpaceMoveDenied
    );
    tree.check_invariants().await;
    domains.cleanup().await;
}

#[tokio::test]
async fn only_shared_spaces_can_be_trashed_and_a_restore_checks_the_version() {
    let Some((domains, tree)) = setup().await else {
        return;
    };
    for kind in [SpaceKind::Personal, SpaceKind::AppPrivate] {
        let space = tree.space_of(kind, "Kept").await;
        let file = tree.create(FILE, space, "file").await.unwrap();
        assert_refused!(tree.trash(space).await, ResourceError::InvalidTransition);
        assert_eq!(tree.load(space).await.state, ResourceState::Active);
        tree.trash(file).await.unwrap();
    }
    let shared = tree.space("Team").await;
    let trashed = tree.trash(shared).await.unwrap().resource;

    // Something changed the trashed resource since the caller read it, as a share change does.
    tree.execute(&format!(
        "UPDATE resources SET acl_version = acl_version + 1, version = version + 1 \
         WHERE tenant_id = $T AND resource_id = '{shared}'"
    ))
    .await;
    let ctx = tree.ctx;
    let restore = |version: i64| {
        tree.run(move |tx| {
            Box::pin(async move { hierarchy::restore(tx, &ctx, shared, None, Some(version)).await })
        })
    };
    assert_refused!(
        restore(trashed.version).await,
        ResourceError::PreconditionFailed
    );
    restore(trashed.version + 1).await.unwrap();
    domains.cleanup().await;
}

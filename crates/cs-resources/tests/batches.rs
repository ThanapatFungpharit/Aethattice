//! Operations that work in batches: bulk moves and rebuckets, with listings going on meanwhile
//! (spec §19.3; M2 contract §6, §7.6.4, §7.6.5).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cs_common::config::Policy;
use cs_common::error::Error as PlatformError;
use cs_common::id::{OperationId, PrincipalId, ResourceId, TenantId};
use cs_common::idempotency::IdempotencyKey;
use cs_common::vector::{ConsistencyVector, DomainId};
use cs_db::migrate::{Migrator, common_migrations};
use cs_db::testing::TestDomains;
use cs_db::{DomainPool, DomainTx, TxFuture};
use cs_ops::saga::{CrashHook, CrashPoint, ReconcileVerdict, SagaExecutor, SagaState};
use cs_resources::bulk_move::{self, BulkMoveSaga, MoveRequest};
use cs_resources::error::ResourceError;
use cs_resources::fence::{Authority, Authorizer, Fence, RowVersion, StepRequest};
use cs_resources::folder::{BucketingPolicy, bucket_of};
use cs_resources::hierarchy::{self, NewResource, WriteContext};
use cs_resources::listing::{self, Order, Sort};
use cs_resources::model::{self, Lock, SpaceKind};
use cs_resources::name::ResourceName;
use cs_resources::rebucket::{self, RebucketSaga};
use futures::future::BoxFuture;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Allows everything, on the rows as they are.
#[derive(Debug)]
struct Allow(DomainPool);

impl Authorizer for Allow {
    fn authorize(&self, request: StepRequest) -> BoxFuture<'_, Result<Fence, Box<PlatformError>>> {
        Box::pin(async move {
            let mut rows = HashMap::new();
            for (mut next, _) in request.needs {
                while let Some(resource) = next {
                    let tenant = request.tenant;
                    let found = self
                        .0
                        .transaction(move |tx| {
                            Box::pin(model::load(tx, tenant, resource, Lock::None))
                        })
                        .await
                        .unwrap();
                    let Some(found) = found else { break };
                    rows.insert(resource.into_uuid(), RowVersion::from(&found));
                    next = found.parent_id;
                }
            }
            Ok(Fence::new(rows, Instant::now() + Duration::from_secs(60)))
        })
    }
}

struct Env {
    domains: TestDomains,
    tenant: TenantId,
    actor: Uuid,
    bucketing: BucketingPolicy,
}

fn new_id() -> ResourceId {
    ResourceId::generate().unwrap()
}

impl Env {
    async fn new(bucketing: BucketingPolicy) -> Option<Self> {
        let domains = TestDomains::create(&[DomainId::Resources, DomainId::Operations]).await?;
        for (domain, own) in [
            (DomainId::Resources, cs_resources::migrations().unwrap()),
            (DomainId::Operations, cs_ops::migrations().unwrap()),
        ] {
            let all = common_migrations().unwrap().merge(own).unwrap();
            Migrator::run(domains.pool(&domain), &all).await.unwrap();
        }
        Some(Self {
            domains,
            tenant: TenantId::generate().unwrap(),
            actor: new_id().into_uuid(),
            bucketing,
        })
    }

    fn pool(&self) -> &DomainPool {
        self.domains.pool(&DomainId::Resources)
    }

    fn executor(&self, crash: Option<CrashHook>) -> SagaExecutor {
        let pools = BTreeMap::from([(DomainId::Resources, self.pool().clone())]);
        let operations = self.domains.pool(&DomainId::Operations).clone();
        let mut executor = SagaExecutor::new(operations, pools);
        let mover = BulkMoveSaga {
            bucketing: self.bucketing,
            authorizer: Arc::new(Allow(self.pool().clone())),
        };
        executor.register(Arc::new(mover)).unwrap();
        executor.register(Arc::new(RebucketSaga)).unwrap();
        match crash {
            Some(hook) => executor.with_crash_hook(hook),
            None => executor,
        }
    }

    async fn write<T, F>(&self, f: F) -> T
    where
        T: Send,
        F: for<'c> Fn(&'c mut DomainTx, WriteContext<'static>) -> TxFuture<'c, T> + Send + Sync,
    {
        let ctx = WriteContext {
            tenant: self.tenant,
            actor: Some(self.actor),
            member: None,
            bucketing: self.bucketing,
            authority: Authority::System,
        };
        self.pool().transaction(move |tx| f(tx, ctx)).await.unwrap()
    }

    async fn create(&self, type_name: &'static str, parent: Option<ResourceId>) -> ResourceId {
        let resource = new_id();
        let owner = Some(self.actor);
        self.write(move |tx, ctx| {
            Box::pin(async move {
                let new = NewResource {
                    resource_id: resource,
                    type_name: type_name.into(),
                    parent_id: parent,
                    name: ResourceName::parse("B").unwrap(),
                    owner,
                };
                let space = parent.is_none().then_some(SpaceKind::Shared);
                hierarchy::reserve(tx, &ctx, &new).await?;
                hierarchy::activate(tx, &ctx, resource, space).await
            })
        })
        .await;
        resource
    }

    /// Entries without a resource behind them: a listing of entries reads nothing else.
    async fn fill(&self, folder: ResourceId, count: i32) {
        let tenant = self.tenant;
        self.write(move |tx, _| {
            Box::pin(async move {
                sqlx::query(
                    "INSERT INTO folder_entries (tenant_id, parent_id, bucket, sort_key, entry_id, \
                     name, type_name, container, state, modified_at) \
                     SELECT $1, $2, 0, convert_to('k' || (n / 3), 'UTF8'), e.id, 'k', 'drive.file', \
                       false, 'active', timestamptz '2026-01-01' + (n / 5) * interval '1 second' \
                     FROM generate_series(1, $3) AS n \
                     CROSS JOIN LATERAL (SELECT overlay(overlay(md5('x' || n) PLACING '7' FROM 13) \
                       PLACING '8' FROM 17)::uuid AS id) e",
                )
                .bind(tenant.as_uuid())
                .bind(folder.as_uuid())
                .bind(count)
                .execute(tx.conn())
                .await?;
                Ok(())
            })
        })
        .await;
    }

    async fn rows(&self, folder: ResourceId) -> Vec<(i32, Uuid)> {
        let tenant = self.tenant;
        self.write(move |tx, _| {
            Box::pin(async move {
                let sql = "SELECT bucket, entry_id FROM folder_entries \
                           WHERE tenant_id = $1 AND parent_id = $2";
                Ok(sqlx::query_as(sql)
                    .bind(tenant.as_uuid())
                    .bind(folder.as_uuid())
                    .fetch_all(tx.conn())
                    .await?)
            })
        })
        .await
    }

    /// The whole folder in steps, each at its own read time.
    async fn list(&self, folder: ResourceId, sort: Sort, wanted: i64) -> Vec<Uuid> {
        let (mut all, mut after) = (Vec::new(), None);
        loop {
            let (tenant, from) = (self.tenant, after.clone());
            let step = self
                .write(move |tx, _| {
                    let from = from.clone();
                    Box::pin(async move {
                        listing::step(tx, tenant, folder, sort, from.as_ref(), wanted).await
                    })
                })
                .await;
            for entry in step.entries {
                if let Some(last) = &after {
                    assert!(sort.compare(last, &entry.position).is_lt(), "out of order");
                }
                all.push(entry.resource_id.into_uuid());
                after = Some(entry.position);
            }
            if step.end {
                return all;
            }
        }
    }

    async fn operation(&self) -> OperationId {
        let id: Uuid = self
            .domains
            .pool(&DomainId::Operations)
            .transaction(|tx| {
                Box::pin(async move {
                    let sql = "SELECT operation_id FROM sagas";
                    Ok(sqlx::query_scalar(sql).fetch_one(tx.conn()).await?)
                })
            })
            .await
            .unwrap();
        OperationId::from_uuid(id).unwrap()
    }
}

async fn finish(executor: &SagaExecutor, tenant: TenantId, operation: OperationId) {
    while executor.drive(tenant, operation).await.unwrap() != SagaState::Completed {}
    let verdict = executor.verify(tenant, operation).await.unwrap();
    assert_eq!(verdict, ReconcileVerdict::Consistent);
}

#[tokio::test]
async fn a_listing_is_exact_while_the_folder_is_rebucketed_and_changed() {
    // Two entries are enough to make a folder a candidate.
    let policy = BucketingPolicy::for_tests(1, 2, 1_000, 10);
    let Some(env) = Env::new(policy).await else {
        return;
    };
    let space = env.create("core.space", None).await;
    let folder = env.create("drive.folder", Some(space)).await;
    env.fill(folder, 2_500).await;
    let stable: HashSet<Uuid> = env
        .rows(folder)
        .await
        .into_iter()
        .map(|row| row.1)
        .collect();
    assert_eq!(stable.len(), 2_500);
    let mut changing = Vec::new();
    for _ in 0..3 {
        changing.push(env.create("drive.file", Some(folder)).await);
    }

    let crash: CrashHook =
        Arc::new(|point| matches!(point, CrashPoint::AfterStepTx { step, .. } if step == "switch"));
    let crashing = env.executor(Some(crash));
    rebucket::request(&crashing, env.tenant, folder, &policy, 8)
        .await
        .unwrap();
    let operation = env.operation().await;
    assert!(crashing.drive(env.tenant, operation).await.is_err());

    let sorts = [Order::Name, Order::Modified]
        .into_iter()
        .flat_map(|order| [false, true].map(|descending| Sort { order, descending }));
    let sorts: Vec<Sort> = sorts.collect();
    let check = async |sort: Sort| {
        let listed = env.list(folder, sort, 400).await;
        let found: Vec<Uuid> = listed
            .into_iter()
            .filter(|id| stable.contains(id))
            .collect();
        assert_eq!(found.len(), stable.len(), "{sort:?}");
        let distinct: HashSet<&Uuid> = found.iter().collect();
        assert_eq!(distinct.len(), found.len(), "{sort:?}");
    };
    // Between two batches, with both layouts in use.
    let executor = env.executor(None);
    check(sorts[0]).await;
    assert_eq!(
        executor.drive(env.tenant, operation).await.unwrap(),
        SagaState::Completing
    );
    let old = env
        .rows(folder)
        .await
        .iter()
        .filter(|row| row.0 == 0)
        .count();
    assert!(old > 1_000 && old < 2_503, "{old}");
    check(sorts[1]).await;
    // And at the same time: two drivers, listings, renames, moves out and in, new entries.
    let changes = async {
        for (n, file) in changing.iter().enumerate() {
            let (file, name) = (*file, format!("renamed {n}"));
            env.write(move |tx, ctx| {
                let name = ResourceName::parse(&name).unwrap();
                Box::pin(async move { hierarchy::rename(tx, &ctx, file, &name, None).await })
            })
            .await;
            for to in [space, folder] {
                env.write(move |tx, ctx| {
                    Box::pin(async move { hierarchy::move_to(tx, &ctx, file, to, None).await })
                })
                .await;
            }
            env.create("drive.file", Some(folder)).await;
        }
    };
    tokio::join!(
        finish(&executor, env.tenant, operation),
        async {
            for sort in &sorts {
                check(*sort).await;
            }
        },
        changes,
    );
    for sort in &sorts {
        check(*sort).await;
        assert_eq!(env.list(folder, *sort, 400).await.len(), 2_506);
    }
    for (bucket, entry) in env.rows(folder).await {
        assert_eq!(bucket, bucket_of(ResourceId::from_uuid(entry).unwrap(), 8));
    }
    // As large as it can get: asking again starts nothing.
    rebucket::request(&executor, env.tenant, folder, &policy, 8)
        .await
        .unwrap();
    env.operation().await;

    let mut statements = vec![(listing::TRASHED.to_owned(), "1")];
    for sort in &sorts {
        let after = match sort.order {
            Order::Name => "'\\x00'",
            Order::Modified => "1",
        };
        statements.extend([true, false].map(|first| (sort.statement(first), after)));
    }
    for (statement, after) in statements {
        let trash = statement == listing::TRASHED;
        let statement = if trash {
            statement
                .replace("$3", "1")
                .replace("$4", &format!("'{folder}'"))
        } else {
            statement.replace("$3", "100").replace("$4", after)
        };
        let statement = statement
            .replace("$1", &format!("'{}'", env.tenant))
            .replace("$2", &format!("'{folder}'"))
            .replace(
                "$5",
                &if trash {
                    "100".to_owned()
                } else {
                    format!("'{folder}'")
                },
            );
        let (hint, rest) = statement.split_once("*/").unwrap();
        let statement = format!("{hint}*/ EXPLAIN {rest}");
        let plan: Vec<String> = env
            .write(move |tx, _| {
                let statement = statement.clone();
                Box::pin(async move {
                    let statement = sqlx::AssertSqlSafe(statement);
                    Ok(sqlx::query_scalar(statement).fetch_all(tx.conn()).await?)
                })
            })
            .await;
        let plan = plan.join("\n");
        assert!(
            !plan.contains("Seq Scan") && !plan.contains("Sort"),
            "{plan}"
        );
        // Everything before the cursor is skipped by the index, not read and dropped.
        assert!(trash || !plan.contains("Filter"), "{plan}");
    }
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_bulk_move_goes_on_after_a_crash_and_reports_every_item() {
    let Some(env) = Env::new(BucketingPolicy::from_policy(&Policy::default())).await else {
        return;
    };
    let space = env.create("core.space", None).await;
    let outer = env.create("drive.folder", Some(space)).await;
    let target = env.create("drive.folder", Some(outer)).await;
    let mut files = Vec::new();
    for _ in 0..102 {
        files.push(env.create("drive.file", Some(space)).await);
    }
    let trashed = files[1];
    env.write(move |tx, ctx| {
        Box::pin(async move { hierarchy::trash(tx, &ctx, trashed, None).await })
    })
    .await;
    // Missing, an ancestor of the destination, and one item twice.
    let mut items = files.clone();
    items.extend([new_id(), outer, files[0]]);
    let request = |parent| MoveRequest {
        tenant: env.tenant,
        principal: PrincipalId::from_uuid(env.actor).unwrap(),
        session: None,
        context: ConsistencyVector::new(),
        key: IdempotencyKey::parse("move-1").unwrap(),
        digest: [7; 32],
        items: items.clone(),
        parent,
    };
    let crash: CrashHook =
        Arc::new(|point| matches!(point, CrashPoint::AfterStepTx { step, .. } if step == "plan"));
    let crashing = env.executor(Some(crash));
    let operation = bulk_move::start(&crashing, request(target)).await.unwrap();
    // The same request again is the same operation.
    assert_eq!(
        bulk_move::start(&crashing, request(target)).await.unwrap(),
        operation
    );
    let progress = async || {
        let progress = bulk_move::progress(env.pool(), env.tenant, operation).await;
        progress.unwrap()
    };
    assert!(progress().await.is_none());
    assert!(crashing.drive(env.tenant, operation).await.is_err());
    let planned = progress().await.unwrap();
    assert_eq!((planned.total, planned.items.len()), (105, 0));

    let executor = env.executor(None);
    let state = executor.drive(env.tenant, operation).await.unwrap();
    assert_eq!(state, SagaState::Completing);
    let part = progress().await.unwrap().items.len();
    assert!(part > 0 && part <= 100, "{part}");
    // Two processes at once: every item still moves once.
    tokio::join!(
        finish(&executor, env.tenant, operation),
        finish(&executor, env.tenant, operation),
    );
    let done = progress().await.unwrap();
    assert_eq!(done.items.len(), 105);
    for (index, (item, failure)) in done.items.iter().enumerate() {
        assert_eq!(*item, items[index]);
        let expected = match index {
            1 => matches!(failure, Some(ResourceError::Trashed)),
            102 => matches!(failure, Some(ResourceError::NotFound)),
            103 => matches!(failure, Some(ResourceError::MoveCycle)),
            _ => failure.is_none(),
        };
        assert!(expected, "{index}: {failure:?}");
    }
    assert_eq!(env.rows(target).await.len(), 101);
    let tenant = env.tenant;
    let moves: i64 = env
        .write(move |tx, _| {
            Box::pin(async move {
                let sql = "SELECT count(*) FROM outbox WHERE tenant_id = $1 \
                           AND event_type = 'resources.resource.moved'";
                Ok(sqlx::query_scalar(sql)
                    .bind(tenant.as_uuid())
                    .fetch_one(tx.conn())
                    .await?)
            })
        })
        .await;
    assert_eq!(moves, 101);

    // A destination that is gone fails the operation as a whole.
    let mut gone = request(new_id());
    gone.key = IdempotencyKey::parse("move-2").unwrap();
    let operation = bulk_move::start(&executor, gone).await.unwrap();
    let state = executor.drive(env.tenant, operation).await.unwrap();
    assert_eq!(state, SagaState::Compensated);
    let record = executor.load(env.tenant, operation).await.unwrap();
    assert_eq!(record.doc.problem.unwrap().code, "not_found");
    env.domains.cleanup().await;
}

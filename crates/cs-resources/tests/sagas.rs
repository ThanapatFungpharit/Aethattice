//! The creation and provisioning sagas with crashes, races and repeated requests (M2 contract §7.6).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cs_common::config::Policy;
use cs_common::error::{Code, Error as PlatformError, ErrorCode};
use cs_common::id::{OperationId, PrincipalId, ResourceId, TenantId, UserId};
use cs_common::idempotency::IdempotencyKey;
use cs_common::vector::{ConsistencyVector, DomainId};
use cs_db::DomainPool;
use cs_db::migrate::{Migrator, common_migrations};
use cs_db::outbox::{OUTBOX_PARTITIONS, Outbox, OutboxRecord};
use cs_db::testing::TestDomains;
use cs_ops::saga::{CrashHook, CrashPoint, ReconcileVerdict, SagaExecutor, SagaState};
use cs_resources::creation::{self, CreateRequest, Creation, CreationSaga, Target};
use cs_resources::error::ResourceError;
use cs_resources::events::{self, ResourceEvent, SpaceCreated};
use cs_resources::fence::{Authority, Authorizer, Fence, RowVersion, StepRequest};
use cs_resources::folder::BucketingPolicy;
use cs_resources::hierarchy::{self, WriteContext};
use cs_resources::model::{self, Lock, ResourceState, SpaceKind};
use cs_resources::name::ResourceName;
use cs_resources::provisioning::{self, ProvisioningSaga};
use cs_resources::sharing::{self, Subject, TenantRole};
use futures::future::BoxFuture;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use uuid::Uuid;

const RESOURCES: DomainId = DomainId::Resources;
const OPERATIONS: DomainId = DomainId::Operations;
const WAIT: Duration = Duration::from_secs(60);

struct Env {
    domains: TestDomains,
    bucketing: BucketingPolicy,
    authorizer: Arc<Allow>,
}

/// Allows everything, on the rows as they are: the permission checks have their own tests. The next
/// `outdated` decisions are taken on rows that nobody has seen.
#[derive(Debug)]
struct Allow {
    resources: DomainPool,
    outdated: Mutex<u32>,
    /// `again` of every request.
    asked: Mutex<Vec<bool>>,
}

impl Authorizer for Allow {
    fn authorize(&self, request: StepRequest) -> BoxFuture<'_, Result<Fence, Box<PlatformError>>> {
        Box::pin(async move {
            self.asked.lock().unwrap().push(request.again);
            let outdated = {
                let mut left = self.outdated.lock().unwrap();
                let outdated = *left > 0;
                *left = left.saturating_sub(1);
                outdated
            };
            let mut rows = Vec::new();
            let mut next = request.needs[0].0;
            while let Some(resource) = next {
                let tenant = request.tenant;
                let found = self
                    .resources
                    .transaction(move |tx| Box::pin(model::load(tx, tenant, resource, Lock::None)))
                    .await
                    .unwrap();
                let Some(found) = found else { break };
                let mut version = RowVersion::from(&found);
                version.acl_version -= i64::from(outdated);
                rows.push((resource.into_uuid(), version));
                next = found.parent_id;
            }
            Ok(Fence::new(rows, Instant::now() + WAIT))
        })
    }
}

type ResourceRow = (Uuid, String, String, Option<Uuid>, Option<Uuid>);

impl Env {
    async fn new() -> Option<Self> {
        let domains = TestDomains::create(&[RESOURCES, OPERATIONS]).await?;
        for (domain, own) in [
            (RESOURCES, cs_resources::migrations().unwrap()),
            (OPERATIONS, cs_ops::migrations().unwrap()),
        ] {
            let all = common_migrations().unwrap().merge(own).unwrap();
            Migrator::run(domains.pool(&domain), &all).await.unwrap();
        }
        let authorizer = Arc::new(Allow {
            resources: domains.pool(&RESOURCES).clone(),
            outdated: Mutex::new(0),
            asked: Mutex::default(),
        });
        Some(Self {
            authorizer,
            domains,
            bucketing: BucketingPolicy::from_policy(&Policy::default()),
        })
    }

    fn executor(&self, crash: Option<CrashHook>) -> Arc<SagaExecutor> {
        let pools = BTreeMap::from([(RESOURCES, self.domains.pool(&RESOURCES).clone())]);
        let mut executor = SagaExecutor::new(self.domains.pool(&OPERATIONS).clone(), pools);
        let bucketing = self.bucketing;
        executor
            .register(Arc::new(CreationSaga {
                bucketing,
                authorizer: self.authorizer.clone(),
            }))
            .unwrap();
        executor
            .register(Arc::new(ProvisioningSaga::tenant_bootstrap(bucketing)))
            .unwrap();
        executor
            .register(Arc::new(ProvisioningSaga::personal_space(bucketing)))
            .unwrap();
        executor
            .register(Arc::new(ProvisioningSaga::first_admin(bucketing)))
            .unwrap();
        Arc::new(match crash {
            Some(hook) => executor.with_crash_hook(hook),
            None => executor,
        })
    }

    async fn resources(&self, tenant: TenantId) -> Vec<ResourceRow> {
        self.domains
            .pool(&RESOURCES)
            .transaction(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_as(
                        "SELECT resource_id, state, name, owner_id, creator_id FROM resources \
                         WHERE tenant_id = $1 ORDER BY created_at",
                    )
                    .bind(tenant.as_uuid())
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await
            .unwrap()
    }

    async fn events(&self, tenant: TenantId) -> Vec<OutboxRecord> {
        let mut all = Vec::new();
        for partition in 0..OUTBOX_PARTITIONS as i32 {
            let pool = self.domains.pool(&RESOURCES);
            all.extend(
                Outbox::read(pool, tenant.into_uuid(), partition, 0, 10_000)
                    .await
                    .unwrap(),
            );
        }
        all
    }

    /// Event types of one resource in order.
    async fn history(&self, tenant: TenantId, resource: ResourceId) -> Vec<String> {
        self.events(tenant)
            .await
            .into_iter()
            .filter(|event| event.partition_key == resource.into_uuid())
            .map(|event| event.event_type)
            .collect()
    }

    fn write_context(&self, tenant: TenantId, actor: ResourceId) -> WriteContext<'static> {
        WriteContext {
            tenant,
            actor: Some(actor.into_uuid()),
            member: None,
            bucketing: self.bucketing,
            authority: Authority::System,
        }
    }

    async fn trash(&self, tenant: TenantId, resource: ResourceId) {
        let ctx = self.write_context(tenant, resource);
        self.domains
            .pool(&RESOURCES)
            .transaction(move |tx| {
                Box::pin(async move { hierarchy::trash(tx, &ctx, resource, None).await })
            })
            .await
            .unwrap();
    }

    async fn rename(&self, tenant: TenantId, resource: ResourceId, name: &str) {
        let ctx = self.write_context(tenant, resource);
        let name = ResourceName::parse(name).unwrap();
        self.domains
            .pool(&RESOURCES)
            .transaction(move |tx| {
                let name = name.clone();
                Box::pin(async move { hierarchy::rename(tx, &ctx, resource, &name, None).await })
            })
            .await
            .unwrap();
    }

    async fn restore(&self, tenant: TenantId, resource: ResourceId) {
        let ctx = self.write_context(tenant, resource);
        self.domains
            .pool(&RESOURCES)
            .transaction(move |tx| {
                Box::pin(async move { hierarchy::restore(tx, &ctx, resource, None, None).await })
            })
            .await
            .unwrap();
    }

    async fn operations(&self, tenant: TenantId) -> Vec<OperationId> {
        let ids: Vec<Uuid> = self
            .domains
            .pool(&OPERATIONS)
            .transaction(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_scalar(
                        "SELECT operation_id FROM sagas WHERE tenant_id = $1 ORDER BY created_at",
                    )
                    .bind(tenant.as_uuid())
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await
            .unwrap();
        ids.into_iter()
            .map(|id| OperationId::from_uuid(id).unwrap())
            .collect()
    }

    /// What the saga reconciler does after a crash.
    async fn finish(&self, tenant: TenantId, operation: OperationId) -> SagaState {
        let executor = self.executor(None);
        let state = executor.drive(tenant, operation).await.unwrap();
        assert_eq!(
            executor.verify(tenant, operation).await.unwrap(),
            ReconcileVerdict::Consistent
        );
        state
    }
}

/// Crash at the `k`-th point; `reached` tells whether the run got that far.
fn crash_at(k: u32) -> (CrashHook, Arc<AtomicU32>) {
    let seen = Arc::new(AtomicU32::new(0));
    let counter = seen.clone();
    (
        Arc::new(move |_| counter.fetch_add(1, Ordering::SeqCst) == k),
        seen,
    )
}

fn crash_after_step(name: &'static str) -> CrashHook {
    Arc::new(
        move |point| matches!(point, CrashPoint::AfterStepTx { step, kind: "apply" } if step == name),
    )
}

fn tenant() -> TenantId {
    TenantId::generate().unwrap()
}

fn principal() -> PrincipalId {
    PrincipalId::generate().unwrap()
}

fn request(tenant: TenantId, principal: PrincipalId, target: Target, key: &str) -> CreateRequest {
    CreateRequest {
        tenant,
        principal,
        session: None,
        link: None,
        context: ConsistencyVector::new(),
        key: IdempotencyKey::parse(key).unwrap(),
        digest: *blake3::hash(format!("{target:?}").as_bytes()).as_bytes(),
        target,
        name: ResourceName::parse("New").unwrap(),
    }
}

fn child(parent_id: ResourceId, type_name: &str) -> Target {
    Target::Child {
        parent_id,
        type_name: type_name.into(),
    }
}

fn created(creation: Creation) -> ResourceId {
    match creation {
        Creation::Created { resource, .. } => resource.resource_id,
        pending => panic!("{pending:?}"),
    }
}

fn pending(creation: Creation) -> (OperationId, bool) {
    match creation {
        Creation::Pending {
            operation_id,
            committed,
        } => (operation_id, committed),
        done => panic!("{done:?}"),
    }
}

fn problem(error: ResourceError) -> (ErrorCode, Option<String>) {
    let error = PlatformError::from(error);
    let Code::Core(code) = error.code() else {
        panic!("{error:?}")
    };
    (*code, error.field_errors().first().map(|e| e.code.clone()))
}

#[tokio::test]
async fn a_request_creates_once_and_repeats_its_answer() {
    let Some(env) = Env::new().await else { return };
    let executor = env.executor(None);
    let (tenant, alice, bob) = (tenant(), principal(), principal());
    let space_request = request(tenant, alice, Target::SharedSpace, "space");
    let Creation::Created {
        resource: space,
        space_id,
        outbox,
        ..
    } = creation::create(&executor, space_request.clone(), WAIT)
        .await
        .unwrap()
    else {
        panic!("the space is not ready")
    };
    assert_eq!(space.state, ResourceState::Active);
    assert_eq!(space_id, space.resource_id);
    assert_eq!(outbox.len(), 2, "created and space created");
    assert_eq!(
        (space.owner_id, space.creator_id),
        (Some(alice.into_uuid()), Some(alice.into_uuid()))
    );
    let space = space.resource_id;
    assert_eq!(
        env.history(tenant, space).await,
        [
            events::SAGA_STEP,
            "resources.resource.created",
            events::SPACE_CREATED
        ]
    );

    let folder_request = request(tenant, alice, child(space, "drive.folder"), "key");
    let first = creation::create(&executor, folder_request.clone(), WAIT)
        .await
        .unwrap();
    let folder = created(first.clone());
    // The original answer, also after the resource changed (App. D.3).
    env.rename(tenant, folder, "Renamed").await;
    env.trash(tenant, folder).await;
    let again = creation::create(&executor, folder_request.clone(), WAIT).await;
    assert_eq!(again.unwrap(), first);
    env.restore(tenant, folder).await;
    let mut changed = folder_request.clone();
    changed.digest = [7; 32];
    let error = creation::create(&executor, changed, WAIT)
        .await
        .unwrap_err();
    assert_eq!(problem(error).0, ErrorCode::IdempotencyMismatch);

    // The same key of another principal is another request.
    let mut other = folder_request;
    other.principal = bob;
    let other = created(creation::create(&executor, other, WAIT).await.unwrap());
    assert_ne!(other, folder);

    // Two identical requests at once.
    let twin = request(tenant, alice, child(folder, "drive.file"), "twin");
    let second = env.executor(None);
    let (one, two) = tokio::join!(
        creation::create(&executor, twin.clone(), WAIT),
        creation::create(&second, twin, WAIT)
    );
    assert_eq!(created(one.unwrap()), created(two.unwrap()));
    assert_eq!(env.resources(tenant).await.len(), 4);
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_refused_creation_keeps_its_problem_and_leaves_nothing() {
    let Some(env) = Env::new().await else { return };
    let executor = env.executor(None);
    let (tenant, user) = (tenant(), principal());
    let space = created(
        creation::create(
            &executor,
            request(tenant, user, Target::SharedSpace, "space"),
            WAIT,
        )
        .await
        .unwrap(),
    );
    let missing = ResourceId::generate().unwrap();
    for (key, target, expected) in [
        (
            "missing",
            child(missing, "drive.file"),
            (ErrorCode::NotFound, None),
        ),
        (
            "type",
            child(space, "core.space"),
            (
                ErrorCode::InvalidRequest,
                Some("type_not_accepted".to_owned()),
            ),
        ),
    ] {
        for _ in 0..2 {
            let error =
                creation::create(&executor, request(tenant, user, target.clone(), key), WAIT)
                    .await
                    .unwrap_err();
            assert_eq!(problem(error), expected, "{key}");
        }
    }
    assert_eq!(env.resources(tenant).await.len(), 1, "only the space");

    // Refused in the first step, with a crash at every point.
    let mut crashes = 0;
    loop {
        let (hook, seen) = crash_at(crashes);
        let key = format!("k{crashes}");
        let refused = request(tenant, user, child(missing, "drive.file"), &key);
        let _ = creation::create(&env.executor(Some(hook)), refused.clone(), WAIT).await;
        let operation = *env.operations(tenant).await.last().unwrap();
        assert_eq!(env.finish(tenant, operation).await, SagaState::Compensated);
        let error = creation::create(&executor, refused, WAIT)
            .await
            .unwrap_err();
        assert_eq!(problem(error), (ErrorCode::NotFound, None), "{key}");
        if seen.load(Ordering::SeqCst) <= crashes {
            break;
        }
        crashes += 1;
    }
    assert!(crashes >= 3, "only {crashes} crash points");
    assert_eq!(env.resources(tenant).await.len(), 1, "only the space");
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_creation_survives_a_crash_at_every_point() {
    let Some(env) = Env::new().await else { return };
    let (tenant, user) = (tenant(), principal());
    let space = created(
        creation::create(
            &env.executor(None),
            request(tenant, user, Target::SharedSpace, "space"),
            WAIT,
        )
        .await
        .unwrap(),
    );
    let mut crashes = 0;
    loop {
        let before = env.resources(tenant).await.len();
        let (hook, seen) = crash_at(crashes);
        let request = request(
            tenant,
            user,
            child(space, "drive.file"),
            &format!("k{crashes}"),
        );
        let outcome = creation::create(&env.executor(Some(hook)), request.clone(), WAIT)
            .await
            .unwrap();
        if seen.load(Ordering::SeqCst) <= crashes {
            created(outcome);
            break;
        }
        // The crash behind the last record update leaves a completed operation.
        let operation = match outcome {
            Creation::Pending { operation_id, .. } | Creation::Created { operation_id, .. } => {
                operation_id
            }
        };
        assert_eq!(env.finish(tenant, operation).await, SagaState::Completed);
        let executor = env.executor(None);
        let file = created(creation::create(&executor, request, WAIT).await.unwrap());
        let record = executor.load(tenant, operation).await.unwrap();
        for (step, state) in record.doc.steps.iter().enumerate() {
            let receipt = executor.redeliver_step(tenant, operation, step).await;
            assert_eq!(receipt.unwrap(), state.done);
        }
        assert_eq!(env.resources(tenant).await.len(), before + 1);
        assert_eq!(
            env.history(tenant, file).await,
            [events::SAGA_STEP, "resources.resource.created"]
        );
        crashes += 1;
    }
    assert!(crashes >= 5, "only {crashes} crash points");
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_parent_trashed_before_the_pivot_compensates_whatever_crashes() {
    let Some(env) = Env::new().await else { return };
    let (tenant, user) = (tenant(), principal());
    let clean = env.executor(None);
    let space = created(
        creation::create(
            &clean,
            request(tenant, user, Target::SharedSpace, "space"),
            WAIT,
        )
        .await
        .unwrap(),
    );
    let mut crashes = 0;
    loop {
        let folder_request = request(
            tenant,
            user,
            child(space, "drive.folder"),
            &format!("f{crashes}"),
        );
        let folder = created(
            creation::create(&clean, folder_request, WAIT)
                .await
                .unwrap(),
        );
        let file_request = request(
            tenant,
            user,
            child(folder, "drive.file"),
            &format!("k{crashes}"),
        );
        let reserved = env.executor(Some(crash_after_step("reserve")));
        let outcome = creation::create(&reserved, file_request.clone(), WAIT).await;
        let (operation, committed) = pending(outcome.unwrap());
        assert!(!committed);
        env.trash(tenant, folder).await;

        let (hook, seen) = crash_at(crashes);
        let _ = env.executor(Some(hook)).drive(tenant, operation).await;
        assert_eq!(env.finish(tenant, operation).await, SagaState::Compensated);
        // The first problem, also when the crash hit between the fence and the record.
        let error = creation::create(&clean, file_request, WAIT)
            .await
            .unwrap_err();
        assert_eq!(
            problem(error),
            (ErrorCode::ResourceTrashed, None),
            "crash {crashes}"
        );
        let (file, state, ..) = env.resources(tenant).await.pop().unwrap();
        assert_eq!(state, "purged");
        let file = ResourceId::from_uuid(file).unwrap();
        assert_eq!(
            env.history(tenant, file).await,
            [events::SAGA_STEP, events::SAGA_STEP],
            "a resource nobody saw has no resource event"
        );
        if seen.load(Ordering::SeqCst) <= crashes {
            break;
        }
        crashes += 1;
    }
    assert!(crashes >= 5, "only {crashes} crash points");
    env.domains.cleanup().await;
}

#[tokio::test]
async fn an_unfinished_creation_is_reported_as_accepted_or_committed() {
    let Some(env) = Env::new().await else { return };
    let (tenant, user) = (tenant(), principal());
    let committed_hook: CrashHook = Arc::new(|point| {
        matches!(
            point,
            CrashPoint::AfterRecordUpdate {
                to: SagaState::PivotCommitted
            }
        )
    });
    let mut spaces = Vec::new();
    for (key, hook, expected) in [
        ("accepted", crash_after_step("reserve"), false),
        ("committed", committed_hook, true),
    ] {
        let request = request(tenant, user, Target::SharedSpace, key);
        let outcome = creation::create(&env.executor(Some(hook)), request.clone(), WAIT).await;
        let (operation, committed) = pending(outcome.unwrap());
        assert_eq!(committed, expected, "{key}");
        // The client repeats the request and gets the resource.
        let outcome = creation::create(&env.executor(None), request, WAIT).await;
        spaces.push(created(outcome.unwrap()));
        assert_eq!(env.finish(tenant, operation).await, SagaState::Completed);
    }

    // The caller stops waiting; the saga goes on. The lock on the parent keeps it from finishing
    // before the caller has its answer.
    let parent = spaces[0];
    let request = request(tenant, user, child(parent, "drive.file"), "impatient");
    let executor = env.executor(None);
    let outcome = env
        .domains
        .pool(&RESOURCES)
        .transaction({
            let (executor, request) = (executor.clone(), request.clone());
            move |tx| {
                let (executor, request) = (executor.clone(), request.clone());
                Box::pin(async move {
                    model::load(tx, tenant, parent, Lock::Update).await?;
                    Ok(creation::create(&executor, request, Duration::ZERO).await)
                })
            }
        })
        .await
        .unwrap();
    let (operation, committed) = pending(outcome.unwrap());
    assert!(!committed);
    tokio::time::timeout(WAIT, async {
        while executor.load(tenant, operation).await.unwrap().state != SagaState::Completed {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the saga goes on without its caller");
    created(creation::create(&executor, request, WAIT).await.unwrap());
    assert_eq!(env.resources(tenant).await.len(), 3);
    env.domains.cleanup().await;
}

#[tokio::test]
async fn every_tenant_and_member_gets_exactly_one_root() {
    let Some(env) = Env::new().await else { return };
    let provision =
        async |executor: &SagaExecutor, tenant: TenantId, user: Option<UserId>| match user {
            Some(user) => provisioning::provision_personal_space(executor, tenant, user).await,
            None => provisioning::bootstrap_tenant(executor, tenant).await,
        };
    for personal in [false, true] {
        let mut crashes = 0;
        loop {
            let tenant = tenant();
            let user = personal.then(|| UserId::generate().unwrap());
            let (hook, seen) = crash_at(crashes);
            let first = provision(&env.executor(Some(hook)), tenant, user).await;
            let crashed = seen.load(Ordering::SeqCst) > crashes;
            assert_eq!(first.is_err(), crashed);

            // The event consumer, a duplicate event and the reconciler race.
            let (one, two) = (env.executor(None), env.executor(None));
            let (a, b, c) = tokio::join!(
                provision(&one, tenant, user),
                provision(&one, tenant, user),
                provision(&two, tenant, user)
            );
            let root = a.unwrap();
            assert_eq!((b.unwrap(), c.unwrap()), (root, root));
            let name = if personal { "Personal" } else { "Tenant" };
            let owner = user.map(UserId::into_uuid);
            let expected = (root.into_uuid(), "active".into(), name.into(), owner, None);
            assert_eq!(env.resources(tenant).await, [expected]);
            let operations = env.operations(tenant).await;
            assert_eq!(operations.len(), 1);
            assert_eq!(
                env.finish(tenant, operations[0]).await,
                SagaState::Completed
            );
            if !crashed {
                // The operation record is gone after its retention; the event comes once more.
                env.domains
                    .pool(&OPERATIONS)
                    .transaction(move |tx| {
                        Box::pin(async move {
                            sqlx::query("DELETE FROM sagas WHERE tenant_id = $1")
                                .bind(tenant.as_uuid())
                                .execute(tx.conn())
                                .await?;
                            Ok(())
                        })
                    })
                    .await
                    .unwrap();
                assert_eq!(provision(&one, tenant, user).await.unwrap(), root);
                assert_eq!(env.resources(tenant).await.len(), 1);

                let events = env.events(tenant).await;
                let created: ResourceEvent =
                    cs_crypto::cbor::from_canonical(&events[0].payload, 64 * 1024).unwrap();
                assert_eq!((created.resource_id, created.actor), (root, None));
                assert_eq!(created.tuples_added.len(), usize::from(personal));
                if let Some(user) = user {
                    let space: SpaceCreated =
                        cs_crypto::cbor::from_canonical(&events[1].payload, 64 * 1024).unwrap();
                    assert_eq!(
                        (space.kind, space.owner),
                        (SpaceKind::Personal, user.into_uuid())
                    );
                }
                assert_eq!(events.last().unwrap().event_type, events::SAGA_STEP);
                break;
            }
            crashes += 1;
        }
        assert!(crashes >= 4, "only {crashes} crash points");
    }
    env.domains.cleanup().await;
}

#[tokio::test]
async fn an_outdated_decision_is_taken_again_once_for_each_step() {
    let Some(env) = Env::new().await else { return };
    let executor = env.executor(None);
    let (tenant, alice) = (tenant(), principal());
    let space = request(tenant, alice, Target::SharedSpace, "space");
    let space = created(creation::create(&executor, space, WAIT).await.unwrap());
    let outdated = |count| {
        env.authorizer.asked.lock().unwrap().clear();
        *env.authorizer.outdated.lock().unwrap() = count;
    };

    outdated(1);
    let one = request(tenant, alice, child(space, "drive.folder"), "one");
    created(creation::create(&executor, one, WAIT).await.unwrap());
    assert_eq!(*env.authorizer.asked.lock().unwrap(), [false, true, false]);

    // Outdated twice: nothing is written and nothing has failed for good. The reconciler goes on.
    outdated(2);
    let two = request(tenant, alice, child(space, "drive.folder"), "two");
    let (operation, committed) = pending(creation::create(&executor, two, WAIT).await.unwrap());
    assert!(!committed);
    assert_eq!(env.resources(tenant).await.len(), 2);
    assert_eq!(env.finish(tenant, operation).await, SagaState::Completed);
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_first_administrator_gets_the_role_once() {
    let Some(env) = Env::new().await else { return };
    let resources = env.domains.pool(&RESOURCES);
    let roles = async |tenant: TenantId| {
        let root = provisioning::tenant_resource(resources, tenant).await;
        let root = root.unwrap().unwrap();
        let read =
            resources.transaction(move |tx| Box::pin(sharing::tenant_roles(tx, tenant, root)));
        read.await.unwrap()
    };
    let mut crashes = 0;
    loop {
        let (tenant, user) = (tenant(), UserId::generate().unwrap());
        let (hook, seen) = crash_at(crashes);
        let run = async |executor: &SagaExecutor| {
            provisioning::request_first_admin(executor, tenant, user)
                .await
                .map_err(|error| error.to_string())?;
            for operation in env.operations(tenant).await {
                executor
                    .drive(tenant, operation)
                    .await
                    .map_err(|error| error.to_string())?;
            }
            Ok::<_, String>(())
        };
        let first = run(&env.executor(Some(hook))).await;
        let crashed = seen.load(Ordering::SeqCst) > crashes;
        assert_eq!(first.is_err(), crashed);
        // The event comes again. The tenant had no resource yet, so the saga made it.
        let executor = env.executor(None);
        run(&executor).await.unwrap();
        let operation = env.operations(tenant).await[0];
        assert_eq!(env.finish(tenant, operation).await, SagaState::Completed);
        let admin = (TenantRole::Admin, Subject::User(user.into_uuid()));
        assert_eq!(roles(tenant).await, [admin]);
        assert_eq!(env.resources(tenant).await.len(), 1);
        // Whoever comes second does not get it as well.
        let late = UserId::generate().unwrap();
        let requested = provisioning::request_first_admin(&executor, tenant, late).await;
        requested.unwrap();
        for operation in env.operations(tenant).await {
            assert_eq!(env.finish(tenant, operation).await, SagaState::Completed);
        }
        assert_eq!(roles(tenant).await, [admin]);
        if !crashed {
            // Another administrator takes the role away; the event does not give it back, an
            // operator does.
            let other = UserId::generate().unwrap();
            let grant = async |user| {
                let granted = provisioning::grant_admin(resources, env.bucketing, tenant, user);
                granted.await.unwrap()
            };
            assert!(grant(other).await);
            assert!(!grant(other).await);
            let bucketing = env.bucketing;
            let root = provisioning::tenant_resource(resources, tenant).await;
            let root = root.unwrap().unwrap();
            let ended = resources.transaction(move |tx| {
                Box::pin(async move {
                    let ctx = WriteContext {
                        tenant,
                        actor: None,
                        member: None,
                        bucketing,
                        authority: Authority::System,
                    };
                    let role = TenantRole::Admin;
                    sharing::end_tenant_role(tx, &ctx, root, role, user.into_uuid()).await
                })
            });
            ended.await.unwrap();
            run(&executor).await.unwrap();
            let other = (TenantRole::Admin, Subject::User(other.into_uuid()));
            assert_eq!(roles(tenant).await, [other]);
            assert!(grant(user).await);
            assert_eq!(roles(tenant).await.len(), 2);
            break;
        }
        crashes += 1;
    }
    assert!(crashes >= 4, "only {crashes} crash points");
    env.domains.cleanup().await;
}

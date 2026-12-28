//! Authorized writes against real revocations (M2 contract §4.5, §13.1 test 1). The updater runs only
//! when a test says so, which keeps a decision outdated for as long as needed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use cs_authz::decision::{Currency, Decisions};
use cs_authz::write::{Need, Writes};
use cs_common::config::Policy;
use cs_common::error::{Code, Error, ErrorCode};
use cs_common::id::{PrincipalId, ResourceId};
use cs_common::idempotency::IdempotencyKey;
use cs_common::vector::{ConsistencyVector, DomainId};
use cs_ops::saga::{CrashPoint, SagaExecutor, SagaState};
use cs_resources::creation::{self, CreateRequest, Creation, CreationSaga, Target};
use cs_resources::error::ResourceError;
use cs_resources::fence::Authority;
use cs_resources::folder::BucketingPolicy;
use cs_resources::hierarchy::{self, NewResource, Written};
use cs_resources::model::SpaceKind;
use cs_resources::waiting;
use futures::future::join_all;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use uuid::Uuid;

use support::{Env, PLENTY, context, drain, name, source};

/// Code and `errors[]` code.
fn problem<T: std::fmt::Debug>(result: Result<T, Box<Error>>) -> (ErrorCode, Option<String>) {
    let error = result.unwrap_err();
    let field = error.field_errors().first().map(|field| field.code.clone());
    match error.code() {
        Code::Core(code) => (*code, field),
        other => panic!("{other:?}"),
    }
}

fn behind() -> (ErrorCode, Option<String>) {
    (ErrorCode::Unavailable, Some("projection_behind".into()))
}

trait Writing {
    fn writes(&self, wait: Duration, deadline: Duration) -> Writes;
    fn impatient(&self) -> Writes;
    async fn rename(
        &self,
        writes: &Writes,
        resource: ResourceId,
        to: &'static str,
    ) -> Result<Written, Box<Error>>;
    async fn name_of(&self, resource: ResourceId) -> String;
}

impl Writing for Env {
    /// Waits up to `wait` for the projection.
    fn writes(&self, wait: Duration, deadline: Duration) -> Writes {
        let source = |domain| source(&self.domains, self.cluster, domain);
        Writes::new(
            Decisions::new(
                self.domains.pool(&DomainId::Authz).clone(),
                Currency::WriteHeads,
                wait,
            ),
            source(DomainId::Identity),
            source(DomainId::Resources),
            deadline,
        )
    }

    fn impatient(&self) -> Writes {
        self.writes(Duration::from_millis(100), PLENTY)
    }

    async fn rename(
        &self,
        writes: &Writes,
        resource: ResourceId,
        to: &'static str,
    ) -> Result<Written, Box<Error>> {
        let (tenant, owner) = (self.tenant, self.owner);
        let needs = [Need::new(resource, "edit")];
        writes
            .run(
                tenant,
                self.owner(),
                &needs,
                &ConsistencyVector::new(),
                move |tx, fence| {
                    Box::pin(async move {
                        let ctx = context(tenant, owner, Authority::Decided(&fence));
                        hierarchy::rename(tx, &ctx, resource, &name(to), None).await
                    })
                },
            )
            .await
    }

    async fn name_of(&self, resource: ResourceId) -> String {
        self.system(move |tx, ctx| {
            Box::pin(async move {
                let sql = "SELECT name FROM resources WHERE tenant_id = $1 AND resource_id = $2";
                Ok(sqlx::query_scalar(sql)
                    .bind(ctx.tenant.as_uuid())
                    .bind(resource.as_uuid())
                    .fetch_one(tx.conn())
                    .await?)
            })
        })
        .await
    }
}

#[tokio::test]
async fn a_revocation_that_the_projection_lacks_still_stops_the_write() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let space = env.create("core.space", None).await;
    let folder = env.create("drive.folder", Some(space)).await;
    let nested = env.create("drive.folder", Some(folder)).await;
    let other = env.create("drive.folder", Some(space)).await;
    drain(&mut env.updater).await;
    let writes = env.impatient();
    env.rename(&writes, nested, "B").await.unwrap();
    drain(&mut env.updater).await;

    // The projection still allows it; the ancestor's row does not.
    env.trash(folder).await;
    assert_eq!(problem(env.rename(&writes, nested, "C").await), behind());
    assert_eq!(env.name_of(nested).await, "B");
    drain(&mut env.updater).await;
    assert_eq!(
        problem(env.rename(&writes, nested, "C").await).0,
        ErrorCode::ResourceTrashed
    );

    // A move checks the chain of the destination too.
    let (tenant, owner) = (env.tenant, env.owner);
    let target = env.create("drive.folder", Some(space)).await;
    drain(&mut env.updater).await;
    env.trash(target).await;
    let needs = [Need::new(other, "edit"), Need::new(target, "create_child")];
    let moved = writes
        .run(
            tenant,
            env.owner(),
            &needs,
            &ConsistencyVector::new(),
            move |tx, fence| {
                Box::pin(async move {
                    let ctx = context(tenant, owner, Authority::Decided(&fence));
                    hierarchy::move_to(tx, &ctx, other, target, None).await
                })
            },
        )
        .await;
    assert_eq!(problem(moved), behind());
    env.domains.cleanup().await;
}

#[tokio::test]
async fn an_outdated_decision_is_taken_again_once_the_projection_has_the_change() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let space = env.create("core.space", None).await;
    let folder = env.create("drive.folder", Some(space)).await;
    let nested = env.create("drive.folder", Some(folder)).await;
    let target = env.create("drive.folder", Some(space)).await;
    drain(&mut env.updater).await;

    // The user may still write after this move, so the write only takes a second decision.
    env.relocate(folder, target).await;
    let writes = env.writes(PLENTY, PLENTY);
    let runs = AtomicUsize::new(0);
    let (tenant, owner, principal) = (env.tenant, env.owner, env.owner());
    let needs = [Need::new(nested, "edit")];
    let none = ConsistencyVector::new();
    let write = writes.run(tenant, principal, &needs, &none, |tx, fence| {
        runs.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let ctx = context(tenant, owner, Authority::Decided(&fence));
            hierarchy::rename(tx, &ctx, nested, &name("B"), None).await
        })
    });
    let catch_up = async {
        // Only after the first decision was refused.
        let first = async {
            while runs.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(PLENTY, first).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        drain(&mut env.updater).await;
    };
    let (written, ()) = tokio::join!(write, catch_up);
    assert_eq!(written.unwrap().resource.name, "B");
    assert!(runs.load(Ordering::SeqCst) >= 2);
    env.domains.cleanup().await;
}

/// Writers below a folder lock it shared without a gap. A change of the folder does not wait for them
/// to end, and one that has died holds nobody up for long.
#[tokio::test]
async fn a_change_of_a_busy_folder_goes_first() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let space = env.create("core.space", None).await;
    let folder = env.create("drive.folder", Some(space)).await;
    let mut below = Vec::new();
    for _ in 0..6 {
        below.push(env.create("drive.folder", Some(folder)).await);
    }
    // Two levels, so the busy folder gets deeper when they are moved into it.
    let deep = env.create("drive.folder", Some(space)).await;
    env.create("drive.folder", Some(deep)).await;
    drain(&mut env.updater).await;
    let writes = env.writes(PLENTY, PLENTY);
    let (tenant, owner, principal) = (env.tenant, env.owner, env.owner());
    let none = ConsistencyVector::new();
    let over = AtomicBool::new(false);
    let written = AtomicUsize::new(0);
    let write = async |resource: ResourceId, holds: Duration| {
        let needs = [Need::new(resource, "edit")];
        let done = writes.run(tenant, principal, &needs, &none, |tx, fence| {
            Box::pin(async move {
                let ctx = context(tenant, owner, Authority::Decided(&fence));
                let done = hierarchy::rename(tx, &ctx, resource, &name("B"), None).await;
                tokio::time::sleep(holds).await;
                done
            })
        });
        done.await.unwrap();
    };
    let busy = async |resource: ResourceId| {
        while !over.load(Ordering::SeqCst) {
            write(resource, Duration::from_millis(300)).await;
            written.fetch_add(1, Ordering::SeqCst);
        }
    };
    let change = async {
        let mut worst = Duration::ZERO;
        for _ in 0..3 {
            // Everybody is at it, however slow the host is.
            let goal = written.load(Ordering::SeqCst) + below.len();
            let busy = async {
                while written.load(Ordering::SeqCst) < goal {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            let busy = tokio::time::timeout(3 * PLENTY, busy).await;
            busy.expect("nobody writes");
            let began = Instant::now();
            write(folder, Duration::ZERO).await;
            worst = worst.max(began.elapsed());
        }
        let needs = [Need::new(deep, "move"), Need::new(folder, "create_child")];
        let began = Instant::now();
        let moved = writes.run(tenant, principal, &needs, &none, |tx, fence| {
            Box::pin(async move {
                let ctx = context(tenant, owner, Authority::Decided(&fence));
                hierarchy::move_to(tx, &ctx, deep, folder, None).await
            })
        });
        moved.await.unwrap();
        worst = worst.max(began.elapsed());
        over.store(true, Ordering::SeqCst);
        worst
    };
    // Until the last writer is done: they wait for it.
    let updating = async {
        loop {
            drain(&mut env.updater).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let all = join_all(below.iter().map(|id| busy(*id)));
    let worst = tokio::select! {
        (worst, _) = async { tokio::join!(change, all) } => worst,
        () = updating => unreachable!(),
    };
    drain(&mut env.updater).await;
    assert!(worst < Duration::from_secs(3), "waited {worst:?}");

    let resources = env.domains.pool(&DomainId::Resources);
    let dead = space.into_uuid();
    let lasts = Duration::from_secs(60);
    let waits = async |me| {
        let folder = [folder.into_uuid()];
        let waits = waiting::others_wait(resources, tenant, &folder, me);
        waits.await.unwrap()
    };
    let nobody_waits = async || {
        let gone = async {
            while waits(Uuid::nil()).await {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        // Less than a note lasts by itself.
        let gone = tokio::time::timeout(Duration::from_millis(2_500), gone).await;
        gone.expect("a note outlives its change");
    };
    nobody_waits().await;
    waiting::announce(resources, tenant, &[folder.into_uuid()], dead, lasts)
        .await
        .unwrap();
    assert!(waits(Uuid::nil()).await && !waits(dead).await);
    let began = Instant::now();
    write(below[0], Duration::ZERO).await;
    let held_up = began.elapsed();
    assert!(held_up >= Duration::from_secs(1), "{held_up:?}");
    assert!(held_up < Duration::from_secs(4), "{held_up:?}");

    // What nobody takes back is swept later.
    env.system(move |tx, _| {
        Box::pin(async move {
            let sql = "UPDATE waiting_changes SET until = now() - interval '2 minutes'";
            Ok(sqlx::query(sql).execute(tx.conn()).await.map(|_| ())?)
        })
    })
    .await;
    assert_eq!(waiting::sweep(resources).await.unwrap(), 1);

    // A request that is given up while it waits takes its note back.
    let me = below[1].into_uuid();
    let changes = || vec![folder.into_uuid()];
    let never = std::future::pending::<()>();
    let given_up = waiting::go_first(resources, tenant, me, changes, never);
    let given_up = tokio::time::timeout(Duration::from_millis(1_500), async {
        tokio::join!(given_up, async {
            tokio::time::sleep(Duration::from_millis(1_200)).await;
            assert!(waits(Uuid::nil()).await, "the change is announced");
        })
    });
    assert!(given_up.await.is_err());
    nobody_waits().await;
    env.domains.cleanup().await;
}

#[tokio::test]
async fn an_identity_revocation_committed_before_the_decision_is_in_it() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let space = env.create("core.space", None).await;
    drain(&mut env.updater).await;
    let writes = env.impatient();
    env.rename(&writes, space, "B").await.unwrap();
    drain(&mut env.updater).await;
    env.admin
        .disable_user(env.tenant, env.owner, None)
        .await
        .unwrap();
    assert_eq!(problem(env.rename(&writes, space, "C").await), behind());
    drain(&mut env.updater).await;
    assert_eq!(
        problem(env.rename(&writes, space, "C").await).0,
        ErrorCode::NotFound
    );
    assert_eq!(env.name_of(space).await, "B");
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_write_that_misses_its_deadline_is_rolled_back() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let space = env.create("core.space", None).await;
    drain(&mut env.updater).await;
    let writes = env.writes(PLENTY, Duration::from_millis(1_000));
    let (tenant, owner) = (env.tenant, env.owner);
    let runs = AtomicUsize::new(0);
    let late = writes
        .run(
            tenant,
            env.owner(),
            &[Need::new(space, "edit")],
            &ConsistencyVector::new(),
            |tx, fence| {
                runs.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    let ctx = context(tenant, owner, Authority::Decided(&fence));
                    let written = hierarchy::rename(tx, &ctx, space, &name("B"), None).await;
                    tokio::time::sleep(Duration::from_millis(1_100)).await;
                    written
                })
            },
        )
        .await;
    assert_eq!(problem(late), behind());
    assert_eq!(runs.load(Ordering::SeqCst), 2);
    assert_eq!(env.name_of(space).await, "A");
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_new_space_is_fenced_by_the_tenant_resource() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let root = env.create("core.tenant", None).await;
    drain(&mut env.updater).await;
    let writes = env.impatient();
    let (tenant, owner) = (env.tenant, env.owner);
    let needs = [Need::new(root, "create_space")];
    let none = ConsistencyVector::new();
    let create = || {
        let space = ResourceId::generate().unwrap();
        writes.run(tenant, env.owner(), &needs, &none, move |tx, fence| {
            Box::pin(async move {
                let ctx = context(tenant, owner, Authority::Decided(&fence));
                let new = NewResource {
                    resource_id: space,
                    type_name: "core.space".into(),
                    parent_id: None,
                    name: name("Team"),
                    owner: Some(owner.into_uuid()),
                };
                hierarchy::reserve(tx, &ctx, &new).await?;
                hierarchy::activate(tx, &ctx, space, Some(SpaceKind::Shared)).await
            })
        })
    };
    create().await.unwrap();
    env.system(move |tx, ctx| {
        Box::pin(async move {
            sqlx::query(
                "UPDATE resources SET acl_version = acl_version + 1 \
                 WHERE tenant_id = $1 AND resource_id = $2",
            )
            .bind(ctx.tenant.as_uuid())
            .bind(root.as_uuid())
            .execute(tx.conn())
            .await?;
            Ok(())
        })
    })
    .await;
    assert_eq!(problem(create().await), behind());
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_revocation_waits_for_a_write_that_already_holds_its_rows() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let space = env.create("core.space", None).await;
    let folder = env.create("drive.folder", Some(space)).await;
    let nested = env.create("drive.folder", Some(folder)).await;
    drain(&mut env.updater).await;
    let writes = env.impatient();
    let (tenant, owner) = (env.tenant, env.owner);
    let (locked, mut is_locked) = tokio::sync::mpsc::unbounded_channel();
    let needs = [Need::new(nested, "edit")];
    let none = ConsistencyVector::new();
    let write = async {
        writes
            .run(tenant, env.owner(), &needs, &none, |tx, fence| {
                let locked = locked.clone();
                Box::pin(async move {
                    let ctx = context(tenant, owner, Authority::Decided(&fence));
                    let written = hierarchy::rename(tx, &ctx, nested, &name("B"), None).await?;
                    locked.send(()).unwrap();
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    Ok(written)
                })
            })
            .await
    };
    let revoke = async {
        let first = tokio::time::timeout(PLENTY, is_locked.recv());
        first.await.unwrap().unwrap();
        // Its transaction reads the row of the write once it has its own lock: what it sees there
        // was committed before it.
        env.system(move |tx, ctx| {
            Box::pin(async move {
                hierarchy::trash(tx, &ctx, folder, None).await?;
                let sql = "SELECT name FROM resources WHERE tenant_id = $1 AND resource_id = $2";
                let name: String = sqlx::query_scalar(sql)
                    .bind(ctx.tenant.as_uuid())
                    .bind(nested.as_uuid())
                    .fetch_one(tx.conn())
                    .await?;
                Ok(name)
            })
        })
        .await
    };
    // Either the write was first, or the database aborted it for the revocation and the fence
    // stopped its repetition. It never commits after the revocation.
    let (written, seen) = tokio::join!(write, revoke);
    match written {
        Ok(_) => assert_eq!(seen, "B", "the revocation did not wait"),
        Err(error) => assert_eq!(problem::<()>(Err(error)), behind()),
    }
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_revocation_between_the_steps_of_a_creation_stops_it() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let space = env.create("core.space", None).await;
    drain(&mut env.updater).await;
    let executor = |crash: bool| {
        let pools = BTreeMap::from([(DomainId::Resources, env.resources().clone())]);
        let operations = env.domains.pool(&DomainId::Operations).clone();
        let mut executor = SagaExecutor::new(operations, pools);
        let saga = CreationSaga {
            bucketing: BucketingPolicy::from_policy(&Policy::default()),
            authorizer: Arc::new(env.impatient()),
        };
        executor.register(Arc::new(saga)).unwrap();
        Arc::new(executor.with_crash_hook(Arc::new(move |point| {
            crash && matches!(point, CrashPoint::AfterStepTx { step, .. } if step == "reserve")
        })))
    };
    let request = CreateRequest {
        tenant: env.tenant,
        principal: PrincipalId::from_uuid(env.owner.into_uuid()).unwrap(),
        session: None,
        link: None,
        context: ConsistencyVector::new(),
        key: IdempotencyKey::parse("one").unwrap(),
        digest: [1; 32],
        target: Target::Child {
            parent_id: space,
            type_name: "drive.folder".into(),
        },
        name: name("New"),
    };
    let begun = creation::create(&executor(true), request.clone(), PLENTY).await;
    let Ok(Creation::Pending { operation_id, .. }) = begun else {
        panic!("{begun:?}")
    };
    env.admin
        .disable_user(env.tenant, env.owner, None)
        .await
        .unwrap();
    // As long as the projection lacks the change, nothing is decided.
    let restarted = executor(false);
    assert!(restarted.drive(env.tenant, operation_id).await.is_err());
    drain(&mut env.updater).await;
    let end = restarted.drive(env.tenant, operation_id).await.unwrap();
    assert_eq!(end, SagaState::Compensated);
    let again = creation::create(&restarted, request, PLENTY).await;
    let again = again.map_err(|error: ResourceError| Box::new(Error::from(error)));
    assert_eq!(problem(again).0, ErrorCode::NotFound);
    env.domains.cleanup().await;
}

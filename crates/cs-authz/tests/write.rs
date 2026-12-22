//! Authorized writes against real revocations (M2 contract §4.5, §13.1 test 1). The updater runs only
//! when a test says so, which keeps a decision outdated for as long as needed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cs_authz::decision::{Decisions, Principal};
use cs_authz::feed::Sequencer;
use cs_authz::updater::{Provision, Provisioner, SourceDomain, Updater};
use cs_authz::write::{Need, Writes};
use cs_authz::writer::Writer;
use cs_common::config::Policy;
use cs_common::error::{Code, Error, ErrorCode};
use cs_common::id::{PrincipalId, ResourceId, TenantId, UserId};
use cs_common::idempotency::IdempotencyKey;
use cs_common::vector::{ConsistencyVector, DomainId};
use cs_db::migrate::{Migrator, common_migrations};
use cs_db::testing::TestDomains;
use cs_db::{DomainPool, DomainTx, TxFuture};
use cs_identity::admin::{IdentityAdmin, NewUser, UserKind};
use cs_kms::LocalSoftwareKms;
use cs_ops::saga::{CrashPoint, SagaExecutor, SagaState};
use cs_resources::creation::{self, CreateRequest, Creation, CreationSaga, Target};
use cs_resources::error::ResourceError;
use cs_resources::fence::Authority;
use cs_resources::folder::BucketingPolicy;
use cs_resources::hierarchy::{self, NewResource, WriteContext, Written};
use cs_resources::model::SpaceKind;
use cs_resources::name::ResourceName;
use futures::future::BoxFuture;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use uuid::Uuid;

const PLENTY: Duration = Duration::from_secs(20);

struct Ignore;

impl Provisioner for Ignore {
    fn request(&self, _: Provision) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async { Ok(()) })
    }
}

struct Env {
    domains: TestDomains,
    cluster: Uuid,
    admin: IdentityAdmin,
    updater: Updater,
    tenant: TenantId,
    owner: UserId,
    _keys: tempfile::TempDir,
}

fn name(text: &str) -> ResourceName {
    ResourceName::parse(text).unwrap()
}

fn context<'a>(tenant: TenantId, actor: UserId, authority: Authority<'a>) -> WriteContext<'a> {
    WriteContext {
        tenant,
        actor: Some(actor.into_uuid()),
        bucketing: BucketingPolicy::from_policy(&Policy::default()),
        authority,
    }
}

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

impl Env {
    async fn new() -> Option<Self> {
        let all = [
            DomainId::Identity,
            DomainId::Resources,
            DomainId::Authz,
            DomainId::Operations,
        ];
        let domains = TestDomains::create(&all).await?;
        for (domain, own) in [
            (DomainId::Identity, cs_identity::migrations().unwrap()),
            (DomainId::Resources, cs_resources::migrations().unwrap()),
            (DomainId::Authz, cs_authz::migrations().unwrap()),
            (DomainId::Operations, cs_ops::migrations().unwrap()),
        ] {
            let set = common_migrations().unwrap().merge(own).unwrap();
            Migrator::run(domains.pool(&domain), &set).await.unwrap();
        }
        let keys = tempfile::tempdir().unwrap();
        let kms = LocalSoftwareKms::init(&keys.path().join("root.key"), None).unwrap();
        let admin = IdentityAdmin::new(domains.pool(&DomainId::Identity).clone()).unwrap();
        let cluster = ResourceId::generate().unwrap().into_uuid();
        let authz = domains.pool(&DomainId::Authz).clone();
        let writer = Writer::claim(&authz, cluster, cluster, None)
            .await
            .unwrap()
            .unwrap();
        let sequencer = Sequencer::new(writer, Arc::new(kms)).await.unwrap();
        let sources = [DomainId::Identity, DomainId::Resources]
            .map(|domain| source(&domains, cluster, domain));
        let mut updater = Updater::new(
            writer,
            authz,
            sources.into(),
            sequencer,
            Arc::new(Ignore),
            Duration::from_millis(100),
        );
        let tenant = admin.create_tenant("Acme").await.unwrap().tenant_id;
        let owner = NewUser {
            login: "owner@example.com".into(),
            kind: UserKind::Member,
            display_name: None,
        };
        let owner = admin.create_user(tenant, owner).await.unwrap().user_id;
        drain(&mut updater).await;
        // A new user is `invited` until the first sign-in, which this test does not need.
        domains
            .pool(&DomainId::Authz)
            .transaction(|tx| {
                Box::pin(async move {
                    sqlx::query("UPDATE proj_principals SET status = 'active'")
                        .execute(tx.conn())
                        .await?;
                    Ok(())
                })
            })
            .await
            .unwrap();
        Some(Self {
            domains,
            cluster,
            admin,
            updater,
            tenant,
            owner,
            _keys: keys,
        })
    }

    fn resources(&self) -> &DomainPool {
        self.domains.pool(&DomainId::Resources)
    }

    /// Waits up to `wait` for the projection.
    fn writes(&self, wait: Duration, deadline: Duration) -> Writes {
        let source = |domain| source(&self.domains, self.cluster, domain);
        Writes::new(
            Decisions::new(self.domains.pool(&DomainId::Authz).clone(), wait),
            source(DomainId::Identity),
            source(DomainId::Resources),
            deadline,
        )
    }

    fn impatient(&self) -> Writes {
        self.writes(Duration::from_millis(100), PLENTY)
    }

    fn owner(&self) -> Principal {
        Principal::User {
            id: self.owner.into_uuid(),
            session: None,
        }
    }

    /// A write by the system, which no fence stops.
    async fn system<T, F>(&self, f: F) -> T
    where
        T: Send,
        F: for<'c> Fn(&'c mut DomainTx, WriteContext<'static>) -> TxFuture<'c, T> + Send + Sync,
    {
        let ctx = context(self.tenant, self.owner, Authority::System);
        self.resources()
            .transaction(move |tx| f(tx, ctx))
            .await
            .unwrap()
    }

    async fn create(&self, type_name: &'static str, parent: Option<ResourceId>) -> ResourceId {
        let resource = ResourceId::generate().unwrap();
        let owner = (type_name != "core.tenant").then_some(self.owner.into_uuid());
        self.system(move |tx, ctx| {
            Box::pin(async move {
                let new = NewResource {
                    resource_id: resource,
                    type_name: type_name.into(),
                    parent_id: parent,
                    name: name("A"),
                    owner,
                };
                let space = (type_name == "core.space").then_some(SpaceKind::Shared);
                hierarchy::reserve(tx, &ctx, &new).await?;
                hierarchy::activate(tx, &ctx, resource, space).await
            })
        })
        .await;
        resource
    }

    async fn trash(&self, resource: ResourceId) {
        self.system(move |tx, ctx| {
            Box::pin(async move { hierarchy::trash(tx, &ctx, resource, None).await })
        })
        .await;
    }

    async fn relocate(&self, resource: ResourceId, to: ResourceId) {
        self.system(move |tx, ctx| {
            Box::pin(async move { hierarchy::move_to(tx, &ctx, resource, to, None).await })
        })
        .await;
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

fn source(domains: &TestDomains, cluster_id: Uuid, domain: DomainId) -> SourceDomain {
    SourceDomain {
        pool: domains.pool(&domain).clone(),
        cluster_id,
        domain,
    }
}

async fn drain(updater: &mut Updater) {
    loop {
        let cycle = updater.cycle(PLENTY).await.unwrap();
        if cycle.applied == 0 && !cycle.more {
            return;
        }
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
    let committed = AtomicUsize::new(0);
    let needs = [Need::new(nested, "edit")];
    let none = ConsistencyVector::new();
    let write = async {
        let result = writes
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
            .await;
        committed.fetch_add(1, Ordering::SeqCst);
        result
    };
    let revoke = async {
        let first = tokio::time::timeout(PLENTY, is_locked.recv());
        first.await.unwrap().unwrap();
        env.trash(folder).await;
        committed.load(Ordering::SeqCst)
    };
    // Either the write was first, or the database aborted it for the revocation and the fence
    // stopped its repetition. It never commits after the revocation.
    let (written, writes_before) = tokio::join!(write, revoke);
    match written {
        Ok(_) => assert_eq!(writes_before, 1, "the revocation did not wait"),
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

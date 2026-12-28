//! The projection updater against real identity and resources writes (spec §6.1; M2 contract §2.1,
//! §13.1 tests 3, 20, 21).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cs_authz::error::WriterError;
use cs_authz::feed::Sequencer;
use cs_authz::updater::{Provision, Provisioner, SourceDomain, Updater};
use cs_authz::writer::Writer;
use cs_common::config::Policy;
use cs_common::error::{Error, ErrorCode};
use cs_common::id::{GroupId, ResourceId, SessionId, TenantId, UserId};
use cs_common::vector::DomainId;
use cs_db::DomainPool;
use cs_db::migrate::{Migrator, common_migrations};
use cs_db::outbox::{NewEvent, Outbox, OutboxActivity};
use cs_db::testing::TestDomains;
use cs_identity::admin::{IdentityAdmin, Member, NewUser, UserKind};
use cs_kms::{Kms, LocalSoftwareKms};
use cs_resources::fence::Authority;
use cs_resources::folder::BucketingPolicy;
use cs_resources::hierarchy::{self, NewResource, WriteContext};
use cs_resources::model::SpaceKind;
use cs_resources::name::ResourceName;
use futures::future::BoxFuture;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

const PLENTY: Duration = Duration::from_secs(60);

/// Collects the requests, or refuses them.
#[derive(Default)]
struct Requests {
    seen: Mutex<Vec<Provision>>,
    refuse: AtomicBool,
    hang: AtomicBool,
}

impl Provisioner for Requests {
    fn request(&self, work: Provision) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async move {
            if self.hang.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if self.refuse.load(Ordering::SeqCst) {
                return Err(Error::new(ErrorCode::Unavailable));
            }
            self.seen.lock().unwrap().push(work);
            Ok(())
        })
    }
}

struct Env {
    domains: TestDomains,
    kms: Arc<dyn Kms>,
    cluster: Uuid,
    admin: IdentityAdmin,
    requests: Arc<Requests>,
    _keys: tempfile::TempDir,
}

fn id() -> Uuid {
    ResourceId::generate().unwrap().into_uuid()
}

impl Env {
    async fn new() -> Option<Self> {
        let domains =
            TestDomains::create(&[DomainId::Identity, DomainId::Resources, DomainId::Authz])
                .await?;
        for (domain, own) in [
            (DomainId::Identity, cs_identity::migrations().unwrap()),
            (DomainId::Resources, cs_resources::migrations().unwrap()),
            (DomainId::Authz, cs_authz::migrations().unwrap()),
        ] {
            let set = common_migrations().unwrap().merge(own).unwrap();
            Migrator::run(domains.pool(&domain), &set).await.unwrap();
        }
        let keys = tempfile::tempdir().unwrap();
        let kms = LocalSoftwareKms::init(&keys.path().join("root.key"), None).unwrap();
        let admin = IdentityAdmin::new(domains.pool(&DomainId::Identity).clone()).unwrap();
        Some(Self {
            domains,
            kms: Arc::new(kms),
            cluster: id(),
            admin,
            requests: Arc::default(),
            _keys: keys,
        })
    }

    fn identity(&self) -> &DomainPool {
        self.domains.pool(&DomainId::Identity)
    }

    fn resources(&self) -> &DomainPool {
        self.domains.pool(&DomainId::Resources)
    }

    fn authz(&self) -> &DomainPool {
        self.domains.pool(&DomainId::Authz)
    }

    async fn updater(&self, seen: Option<i64>) -> Updater {
        let writer = Writer::claim(self.authz(), self.cluster, id(), seen)
            .await
            .unwrap()
            .unwrap();
        let sources = [DomainId::Identity, DomainId::Resources].map(|domain| SourceDomain {
            pool: self.domains.pool(&domain).clone(),
            cluster_id: self.cluster,
            domain,
        });
        let sequencer = Sequencer::new(writer, self.kms.clone()).await.unwrap();
        Updater::new(
            writer,
            self.authz().clone(),
            sources.into(),
            sequencer,
            self.requests.clone(),
            Duration::from_millis(100),
        )
    }

    async fn tenant(&self) -> TenantId {
        self.admin.create_tenant("Acme").await.unwrap().tenant_id
    }

    async fn user(&self, tenant: TenantId, login: &str, kind: UserKind) -> UserId {
        let user = NewUser {
            login: login.into(),
            kind,
            display_name: None,
        };
        self.admin.create_user(tenant, user).await.unwrap().user_id
    }

    async fn group(&self, tenant: TenantId) -> GroupId {
        self.admin
            .create_group(tenant, "Group")
            .await
            .unwrap()
            .group_id
    }

    /// `(kind, affected, generation)` of every record, in the tenant's order.
    async fn records(&self, tenant: TenantId) -> Vec<(String, Uuid, i64)> {
        rows(
            self.authz(),
            format!(
                "SELECT kind, affected_id, new_generation FROM revocation_records \
                 WHERE tenant_id = '{tenant}' ORDER BY tenant_sequence"
            ),
        )
        .await
    }

    async fn write<T, F>(&self, f: F) -> T
    where
        T: Send,
        F: for<'c> Fn(&'c mut cs_db::DomainTx) -> cs_db::TxFuture<'c, T> + Send + Sync,
    {
        self.resources().transaction(f).await.unwrap()
    }

    async fn create(
        &self,
        ctx: WriteContext<'static>,
        type_name: &'static str,
        parent: Option<ResourceId>,
    ) -> ResourceId {
        let resource = ResourceId::generate().unwrap();
        self.write(move |tx| {
            Box::pin(async move {
                let new = NewResource {
                    resource_id: resource,
                    type_name: type_name.into(),
                    parent_id: parent,
                    name: ResourceName::parse("A").unwrap(),
                    owner: ctx.actor,
                };
                let space = parent.is_none().then_some(SpaceKind::Shared);
                hierarchy::reserve(tx, &ctx, &new).await?;
                hierarchy::activate(tx, &ctx, resource, space).await
            })
        })
        .await;
        resource
    }
}

async fn rows<R>(pool: &DomainPool, sql: String) -> Vec<R>
where
    R: for<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> + Send + Unpin + 'static,
{
    pool.transaction(move |tx| {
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

async fn execute(pool: &DomainPool, sql: String) -> u64 {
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
    .unwrap()
}

async fn activity_rows(pool: &DomainPool) -> i64 {
    rows::<(i64,)>(pool, "SELECT count(*) FROM outbox_activity".into()).await[0].0
}

async fn drain(updater: &mut Updater) -> u64 {
    let mut applied = 0;
    loop {
        let cycle = updater.cycle(PLENTY).await.unwrap();
        applied += cycle.applied;
        if cycle.applied == 0 && !cycle.more {
            return applied;
        }
    }
}

#[tokio::test]
async fn users_and_sessions_are_projected_and_revoked() {
    let Some(env) = Env::new().await else { return };
    let tenant = env.tenant().await;
    let member = env.user(tenant, "member", UserKind::Member).await;
    let guest = env.user(tenant, "guest", UserKind::Guest).await;
    let session = SessionId::generate().unwrap();
    execute(
        env.identity(),
        format!(
            "INSERT INTO sessions (tenant_id, session_id, user_id, state, amr, auth_time, \
             idle_expires_at, absolute_expires_at, generation, version) \
             VALUES ('{tenant}', '{session}', '{member}', 'active', '{{}}', now(), now(), now(), 1, 1)"
        ),
    )
    .await;
    execute(
        env.identity(),
        format!("UPDATE users SET status = 'active' WHERE user_id = '{member}'"),
    )
    .await;
    // Carries the status and nothing that revokes.
    env.admin
        .set_email(tenant, member, "a@example.org", true)
        .await
        .unwrap();
    let mut updater = env.updater(None).await;
    assert_eq!(drain(&mut updater).await, 4);
    assert!(env.records(tenant).await.is_empty());
    // In no fixed order: they are in different partitions. A guest gets no personal space.
    let requested = env.requests.seen.lock().unwrap().clone();
    assert_eq!(requested.len(), 2, "{requested:?}");
    assert!(requested.contains(&Provision::TenantResource(tenant)));
    assert!(requested.contains(&Provision::PersonalSpace(tenant, member)));

    env.admin.disable_user(tenant, member, None).await.unwrap();
    assert_eq!(drain(&mut updater).await, 2);
    assert_eq!(
        env.records(tenant).await,
        [
            ("principal".into(), member.into_uuid(), 2),
            ("session".into(), session.into_uuid(), 2)
        ]
    );
    let mut principals: Vec<(Uuid, String, String, i64)> = rows(
        env.authz(),
        "SELECT principal_id, kind, status, generation FROM proj_principals".into(),
    )
    .await;
    principals.sort();
    let mut expected = vec![
        (member.into_uuid(), "member".into(), "disabled".into(), 2),
        (guest.into_uuid(), "guest".into(), "invited".into(), 1),
    ];
    expected.sort();
    assert_eq!(principals, expected);
    assert_eq!(
        rows::<(Uuid, Uuid)>(
            env.authz(),
            "SELECT session_id, principal_id FROM proj_revoked_sessions".into()
        )
        .await,
        [(session.into_uuid(), member.into_uuid())]
    );
    env.domains.cleanup().await;
}

/// Random membership changes: the closure always equals what identity's direct members give, and a
/// group that lost someone is revoked.
#[tokio::test]
async fn the_group_closure_follows_every_change() {
    let Some(env) = Env::new().await else { return };
    let tenant = env.tenant().await;
    let mut groups = Vec::new();
    for _ in 0..6 {
        groups.push(env.group(tenant).await);
    }
    let mut users = Vec::new();
    for n in 0..4 {
        users.push(env.user(tenant, &format!("u{n}"), UserKind::Member).await);
    }
    let mut updater = env.updater(None).await;
    drain(&mut updater).await;

    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut pick = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        usize::try_from(seed % n as u64).unwrap()
    };
    let mut before: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
    let (mut lost_in_total, mut generations) = (0, BTreeMap::new());
    for round in 0..40 {
        // Several changes per round, so that partitions interleave.
        for _ in 0..3 {
            let group = groups[pick(groups.len())];
            let member = if pick(2) == 0 {
                Member::User(users[pick(users.len())])
            } else {
                Member::Group(groups[pick(groups.len())])
            };
            // Cycles and repeated changes are refused; that is identity's business.
            let _ = if pick(5) < 3 {
                env.admin.add_member(tenant, group, member, None).await
            } else {
                env.admin.remove_member(tenant, group, member, None).await
            };
        }
        let records_before = env.records(tenant).await.len();
        drain(&mut updater).await;
        let mut direct = BTreeMap::new();
        for group in &groups {
            direct.insert(*group, env.admin.members(tenant, *group).await.unwrap());
        }
        let expected: BTreeMap<Uuid, BTreeSet<Uuid>> = groups
            .iter()
            .map(|group| (group.into_uuid(), users_of(*group, &direct)))
            .filter(|(_, users)| !users.is_empty())
            .collect();
        let mut projected: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
        for (group, user) in rows::<(Uuid, Uuid)>(
            env.authz(),
            "SELECT group_id, member_id FROM proj_group_closure".into(),
        )
        .await
        {
            projected.entry(group).or_default().insert(user);
        }
        assert_eq!(projected, expected, "round {round}");
        let revoked: BTreeSet<Uuid> = env.records(tenant).await[records_before..]
            .iter()
            .map(|(kind, group, generation)| {
                assert_eq!(kind, "group");
                let last = generations.insert(*group, *generation);
                assert!(last < Some(*generation), "generations only rise");
                *group
            })
            .collect();
        for (group, users) in &before {
            let now = expected.get(group).cloned().unwrap_or_default();
            if !users.is_subset(&now) {
                lost_in_total += 1;
                assert!(
                    revoked.contains(group),
                    "round {round}: {group} lost a user"
                );
            }
        }
        before = expected;
    }
    assert!(lost_in_total >= 10, "the test removes too little");
    env.domains.cleanup().await;
}

fn users_of(group: GroupId, direct: &BTreeMap<GroupId, Vec<Member>>) -> BTreeSet<Uuid> {
    direct[&group]
        .iter()
        .flat_map(|member| match member {
            Member::User(user) => BTreeSet::from([user.into_uuid()]),
            Member::Group(nested) => users_of(*nested, direct),
        })
        .collect()
}

#[tokio::test]
async fn resources_are_projected_and_a_subtree_is_revoked_by_one_record() {
    let Some(env) = Env::new().await else { return };
    let owner = id();
    let ctx = WriteContext {
        tenant: TenantId::generate().unwrap(),
        actor: Some(owner),
        member: None,
        bucketing: BucketingPolicy::from_policy(&Policy::default()),
        authority: Authority::System,
    };
    let space = env.create(ctx, "core.space", None).await;
    let folder = env.create(ctx, "drive.folder", Some(space)).await;
    let nested = env.create(ctx, "drive.folder", Some(folder)).await;
    let target = env.create(ctx, "drive.folder", Some(space)).await;
    let mut updater = env.updater(None).await;
    drain(&mut updater).await;
    assert!(
        env.records(ctx.tenant).await.is_empty(),
        "nothing revoked yet"
    );
    assert_eq!(
        rows::<(Uuid, String, String, Uuid)>(
            env.authz(),
            format!(
                "SELECT resource_id, relation, subject_kind, subject_id FROM proj_tuples \
                 WHERE resource_id = '{space}'"
            )
        )
        .await,
        [(space.into_uuid(), "owner".into(), "user".into(), owner)]
    );

    env.write(move |tx| {
        Box::pin(async move {
            hierarchy::rename(tx, &ctx, folder, &ResourceName::parse("B").unwrap(), None).await
        })
    })
    .await;
    drain(&mut updater).await;
    assert!(
        env.records(ctx.tenant).await.is_empty(),
        "a rename revokes nothing"
    );
    env.write(move |tx| {
        Box::pin(async move { hierarchy::move_to(tx, &ctx, folder, target, None).await })
    })
    .await;
    env.write(move |tx| Box::pin(async move { hierarchy::trash(tx, &ctx, folder, None).await }))
        .await;
    drain(&mut updater).await;
    // One record per change, whatever lies below the folder.
    let records = env.records(ctx.tenant).await;
    assert_eq!(
        records,
        [
            ("resource".into(), folder.into_uuid(), 2),
            ("resource".into(), folder.into_uuid(), 3)
        ]
    );

    // The projection equals the source, row by row.
    let columns = "resource_id, parent_id, type_name, state, inherit, acl_version, generation";
    type Row = (Uuid, Option<Uuid>, String, String, bool, i64, i64, i64);
    let mut projected: Vec<Row> = rows(
        env.authz(),
        format!("SELECT {columns}, source_version FROM proj_resources"),
    )
    .await;
    let mut source: Vec<Row> = rows(
        env.resources(),
        format!("SELECT {columns}, version FROM resources"),
    )
    .await;
    projected.sort();
    source.sort();
    assert_eq!(projected, source);
    assert!(projected.iter().any(|row| row.0 == nested.into_uuid()));
    env.domains.cleanup().await;
}

/// Waiting events are applied together, and still one after another: revocations in between get
/// their records, and an event that fails does not hold back those before it.
#[tokio::test]
async fn waiting_events_are_applied_together_in_their_order() {
    let Some(env) = Env::new().await else { return };
    let ctx = WriteContext {
        tenant: TenantId::generate().unwrap(),
        actor: Some(id()),
        member: None,
        bucketing: BucketingPolicy::from_policy(&Policy::default()),
        authority: Authority::System,
    };
    let space = env.create(ctx, "core.space", None).await;
    let folder = env.create(ctx, "drive.folder", Some(space)).await;
    for n in 0..30 {
        let to = if n % 2 == 0 { "B" } else { "C" };
        env.write(move |tx| {
            Box::pin(async move {
                let name = ResourceName::parse(to).unwrap();
                hierarchy::rename(tx, &ctx, folder, &name, None).await
            })
        })
        .await;
    }
    env.write(move |tx| Box::pin(async move { hierarchy::trash(tx, &ctx, folder, None).await }))
        .await;
    let bad = env.create(ctx, "drive.folder", Some(space)).await;
    env.create(ctx, "drive.folder", Some(space)).await;
    let refuse =
        format!("ALTER TABLE proj_resources ADD CONSTRAINT refused CHECK (resource_id <> '{bad}')");
    execute(env.authz(), refuse).await;

    let state = async |pool, table: &str, version: &str| {
        let sql = format!("SELECT resource_id, state, generation, {version} FROM {table}");
        let mut found: Vec<(Uuid, String, i64, i64)> = rows(pool, sql).await;
        found.sort();
        found
    };
    let source = state(env.resources(), "resources", "version").await;
    let mut updater = env.updater(None).await;
    for _ in 0..5 {
        updater.cycle(PLENTY).await.unwrap();
    }
    let projected = state(env.authz(), "proj_resources", "source_version").await;
    let of_folder = |rows: &[(Uuid, String, i64, i64)]| {
        let mut rows = rows.iter();
        rows.find(|row| row.0 == folder.into_uuid()).cloned()
    };
    assert_eq!(of_folder(&projected), of_folder(&source));
    let revoked = [("resource".to_owned(), folder.into_uuid(), 2)];
    assert_eq!(env.records(ctx.tenant).await, revoked);
    assert!(
        activity_rows(env.resources()).await > 0,
        "the bad one waits"
    );

    let accept = "ALTER TABLE proj_resources DROP CONSTRAINT refused";
    execute(env.authz(), accept.into()).await;
    drain(&mut updater).await;
    let projected = state(env.authz(), "proj_resources", "source_version").await;
    assert_eq!(projected, source);
    assert_eq!(env.records(ctx.tenant).await, revoked);
    assert_eq!(activity_rows(env.resources()).await, 0);
    env.domains.cleanup().await;
}

#[tokio::test]
async fn old_events_are_found_and_a_late_delete_loses_nothing() {
    let Some(env) = Env::new().await else { return };
    // Events from before the activity table existed: only the seeding migration knows them (test 21).
    let tenant = env.tenant().await;
    for n in 0..5 {
        env.user(tenant, &format!("u{n}"), UserKind::Member).await;
    }
    execute(env.identity(), "DELETE FROM outbox_activity".into()).await;
    let mut updater = env.updater(None).await;
    assert_eq!(drain(&mut updater).await, 0);
    let seeding =
        include_str!("../../cs-db/migrations/common/0005_outbox_activity_seed.migrate.sql");
    execute(env.identity(), seeding.into()).await;
    assert_eq!(drain(&mut updater).await, 6);
    assert_eq!(activity_rows(env.identity()).await, 0);

    // A writer that lost a takeover deletes late, after a new append (test 20).
    let group = env.group(tenant).await;
    let partition = Outbox::partition_for(&group.into_uuid());
    let head = OutboxActivity::partition_head(env.identity(), tenant.into_uuid(), partition)
        .await
        .unwrap();
    let deleted =
        OutboxActivity::delete_taken(env.identity(), tenant.into_uuid(), partition, head - 1)
            .await
            .unwrap();
    assert!(!deleted);
    assert_eq!(drain(&mut updater).await, 1);
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_gap_or_an_unknown_event_stops_only_its_partition() {
    let Some(env) = Env::new().await else { return };
    let tenant = env.tenant().await;
    let group = env.group(tenant).await;
    let users = [
        env.user(tenant, "a", UserKind::Member).await,
        env.user(tenant, "b", UserKind::Member).await,
        env.user(tenant, "c", UserKind::Member).await,
    ];
    for user in users {
        env.admin
            .add_member(tenant, group, Member::User(user), None)
            .await
            .unwrap();
    }
    // Lose the event that added `b`.
    let partition = Outbox::partition_for(&group.into_uuid());
    let events: Vec<(i64,)> = rows(
        env.identity(),
        format!(
            "SELECT sequence FROM outbox WHERE partition = {partition} \
             AND event_type = 'identity.group.membership_changed' ORDER BY sequence"
        ),
    )
    .await;
    let lost = events[1].0;
    execute(
        env.identity(),
        format!("DELETE FROM outbox WHERE partition = {partition} AND sequence = {lost}"),
    )
    .await;
    // And another tenant has an event of a type this build does not know.
    let other = env.tenant().await;
    env.identity()
        .transaction(move |tx| {
            Box::pin(async move {
                let event = NewEvent {
                    tenant_id: Some(other),
                    event_type: "identity.user.merged",
                    event_version: 1,
                    partition_key: other.into_uuid(),
                    payload: &(),
                };
                Outbox::append(tx, event).await
            })
        })
        .await
        .unwrap();

    let mut updater = env.updater(None).await;
    drain(&mut updater).await;
    let mut stopped: Vec<(Uuid, String)> = updater
        .stopped()
        .map(|(_, tenant, _, reason)| (tenant, reason.to_owned()))
        .collect();
    stopped.sort_by_key(|(stopped, _)| *stopped != tenant.into_uuid());
    assert_eq!(stopped.len(), 2, "{stopped:?}");
    assert!(stopped[0].1.contains("outbox gap"), "{stopped:?}");
    assert!(stopped[1].1.contains("identity.user.merged"), "{stopped:?}");
    // Everything before the gap is applied and nothing after it.
    assert_eq!(
        rows::<(i64,)>(
            env.authz(),
            format!(
                "SELECT sequence FROM applied_positions WHERE tenant_id = '{tenant}' \
                 AND partition = {partition}"
            )
        )
        .await,
        [(lost - 1,)]
    );
    assert_eq!(
        rows::<(Uuid,)>(
            env.authz(),
            "SELECT member_id FROM proj_group_closure".into()
        )
        .await,
        [(users[0].into_uuid(),)]
    );
    // Both rows stay, and other partitions go on.
    assert_eq!(activity_rows(env.identity()).await, 2);
    let third = env.tenant().await;
    drain(&mut updater).await;
    let seen = env.requests.seen.lock().unwrap().clone();
    assert!(seen.contains(&Provision::TenantResource(third)));
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_replaced_writer_applies_nothing_and_the_new_one_resumes() {
    let Some(env) = Env::new().await else { return };
    let tenant = env.tenant().await;
    let mut old = env.updater(None).await;
    assert_eq!(drain(&mut old).await, 1);
    env.user(tenant, "a", UserKind::Member).await;
    let mut new = env.updater(Some(1)).await;
    assert_eq!(old.cycle(PLENTY).await, Err(WriterError::Lost));
    assert_eq!(activity_rows(env.identity()).await, 1);
    // Provisioning that cannot be requested does not hold back the projection.
    env.requests.refuse.store(true, Ordering::SeqCst);
    assert_eq!(drain(&mut new).await, 1);
    assert_eq!(activity_rows(env.identity()).await, 0);
    // Nor does an operations domain that does not answer, and it costs one wait in a cycle.
    env.requests.hang.store(true, Ordering::SeqCst);
    for login in ["b", "c", "d"] {
        env.user(tenant, login, UserKind::Member).await;
    }
    assert_eq!(drain(&mut new).await, 3);
    // All of it is requested later.
    env.requests.hang.store(false, Ordering::SeqCst);
    env.requests.refuse.store(false, Ordering::SeqCst);
    // So far: the tenant, and "a" by the old writer, which asks before it finds out that it is not
    // the writer any more. Requests are repeated, so they have to be idempotent.
    assert_eq!(env.requests.seen.lock().unwrap().len(), 2);
    drain(&mut new).await;
    assert_eq!(env.requests.seen.lock().unwrap().len(), 6);
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_short_budget_gives_every_partition_its_turn() {
    let Some(env) = Env::new().await else { return };
    let mut tenants = BTreeSet::new();
    for _ in 0..4 {
        tenants.insert(env.tenant().await);
    }
    let mut updater = env.updater(None).await;
    // Without any time, each cycle still takes one partition, and never the same one again.
    for left in (0..4).rev() {
        let cycle = updater.cycle(Duration::ZERO).await.unwrap();
        assert_eq!((cycle.applied, cycle.more), (1, left > 0));
    }
    let seen = env.requests.seen.lock().unwrap().clone();
    let provisioned: BTreeSet<TenantId> = seen
        .into_iter()
        .filter_map(|work| match work {
            Provision::TenantResource(tenant) => Some(tenant),
            _ => None,
        })
        .collect();
    assert_eq!(provisioned, tenants);
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_source_that_cannot_be_read_gives_no_tick_and_leaves_the_other_one_alone() {
    let Some(env) = Env::new().await else { return };
    env.tenant().await;
    let mut updater = env.updater(None).await;
    let rename = async |pool, from: &str, to: &str| {
        execute(pool, format!("ALTER TABLE {from} RENAME TO {to}")).await;
    };
    rename(env.resources(), "outbox_activity", "hidden").await;
    let cycle = updater.cycle(PLENTY).await.unwrap();
    assert_eq!((cycle.applied, cycle.polled), (1, false));
    rename(env.resources(), "hidden", "outbox_activity").await;
    assert!(updater.cycle(PLENTY).await.unwrap().polled);

    // The poll finds the partition, but its events cannot be read.
    env.tenant().await;
    rename(env.identity(), "outbox", "hidden").await;
    let cycle = updater.cycle(PLENTY).await.unwrap();
    assert_eq!((cycle.applied, cycle.polled), (0, false));
    rename(env.identity(), "hidden", "outbox").await;
    // Everything can be read, but nothing can be applied.
    rename(env.authz(), "applied_positions", "hidden").await;
    let cycle = updater.cycle(PLENTY).await.unwrap();
    assert_eq!((cycle.applied, cycle.polled), (0, false));
    rename(env.authz(), "hidden", "applied_positions").await;
    let cycle = updater.cycle(PLENTY).await.unwrap();
    assert_eq!((cycle.applied, cycle.polled), (1, true));
    env.domains.cleanup().await;
}

/// A crash between applying the last event and deleting the activity row.
#[tokio::test]
async fn an_applied_event_that_is_found_again_changes_nothing() {
    let Some(env) = Env::new().await else { return };
    let tenant = env.tenant().await;
    let user = env.user(tenant, "a", UserKind::Member).await;
    let group = env.group(tenant).await;
    env.admin
        .add_member(tenant, group, Member::User(user), None)
        .await
        .unwrap();
    env.admin
        .remove_member(tenant, group, Member::User(user), None)
        .await
        .unwrap();
    let activity: Vec<(Uuid, i32, i32, i64)> = rows(
        env.identity(),
        "SELECT tenant_id, partition, activity_shard, last_sequence FROM outbox_activity".into(),
    )
    .await;
    let mut updater = env.updater(None).await;
    drain(&mut updater).await;
    let records = env.records(tenant).await;
    assert_eq!(records.len(), 1);
    for (tenant, partition, shard, last) in activity {
        execute(
            env.identity(),
            format!(
                "INSERT INTO outbox_activity VALUES ('{tenant}', {partition}, {shard}, {last})"
            ),
        )
        .await;
    }
    assert_eq!(drain(&mut env.updater(Some(1)).await).await, 0);
    assert_eq!(env.records(tenant).await, records);
    assert_eq!(activity_rows(env.identity()).await, 0);
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_folder_that_grew_asks_for_more_buckets() {
    let Some(env) = Env::new().await else { return };
    let ctx = WriteContext {
        tenant: TenantId::generate().unwrap(),
        actor: Some(id()),
        // Reported when a folder has two entries.
        member: None,
        bucketing: BucketingPolicy::for_tests(1, 2, 1_000, 10),
        authority: Authority::System,
    };
    let space = env.create(ctx, "core.space", None).await;
    let folder = env.create(ctx, "drive.folder", Some(space)).await;
    let mut updater = env.updater(None).await;
    drain(&mut updater).await;
    assert!(env.requests.seen.lock().unwrap().is_empty());
    for _ in 0..2 {
        env.create(ctx, "drive.file", Some(folder)).await;
    }
    drain(&mut updater).await;
    let seen = env.requests.seen.lock().unwrap().clone();
    assert_eq!(seen, [Provision::MoreBuckets(ctx.tenant, folder)]);
    env.domains.cleanup().await;
}

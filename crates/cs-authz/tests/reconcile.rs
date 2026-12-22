//! The reconcilers (spec App. C rule C9; M2 contract §2.7, §5.1, §13.1 tests 8 and 15), and the
//! database user they read with.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use cs_authz::control::{RECONCILER_IDENTITY, RECONCILER_RESOURCES, check_rights};
use cs_authz::decision::{Currency, Decisions, Principal};
use cs_authz::feed::Sequencer;
use cs_authz::reconcile::{Pass, ProjectionReconciler};
use cs_authz::sweep;
use cs_authz::updater::SourceDomain;
use cs_common::Secret;
use cs_common::config::{DomainConfig, Policy, PoolConfig};
use cs_common::id::{ResourceId, UserId};
use cs_common::vector::{ConsistencyVector, DomainId};
use cs_db::{DomainPool, RetryPolicy};
use cs_identity::admin::{Member, UserKind};
use cs_ops::saga::SagaExecutor;
use cs_resources::folder::BucketingPolicy;
use cs_resources::provisioning::ProvisioningSaga;
use cs_resources::sharing::{self, Audience, NewLink, NewShare, Role, Subject};
use cs_resources::{expiry, reconcile};
use std::sync::Arc;
use std::time::Duration;
use support::{Env, drain, source};
use uuid::Uuid;

const ALL: (i32, i32) = (0, 65_535);

fn id() -> Uuid {
    ResourceId::generate().unwrap().into_uuid()
}

async fn execute(pool: &DomainPool, sql: String) -> u64 {
    pool.transaction(move |tx| {
        let sql = sql.clone();
        Box::pin(async move {
            Ok(sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(tx.conn())
                .await?
                .rows_affected())
        })
    })
    .await
    .unwrap()
}

async fn count(pool: &DomainPool, sql: &'static str) -> i64 {
    pool.transaction(move |tx| {
        Box::pin(async move { Ok(sqlx::query_scalar(sql).fetch_one(tx.conn()).await?) })
    })
    .await
    .unwrap()
}

fn micros_from_now(seconds: i64) -> i64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    i64::try_from(now.unwrap().as_micros()).unwrap() + seconds * 1_000_000
}

fn share(subject: Uuid, group: bool, expires_at_us: Option<i64>) -> NewShare {
    NewShare {
        share_id: id(),
        subject: match group {
            true => Subject::Group(subject),
            false => Subject::User(subject),
        },
        to_guest: false,
        role: Role::Editor,
        message: None,
        expires_at_us,
    }
}

impl Env {
    fn authz(&self) -> &DomainPool {
        self.domains.pool(&DomainId::Authz)
    }

    fn identity(&self) -> &DomainPool {
        self.domains.pool(&DomainId::Identity)
    }

    async fn reconciler(&self, sources: [SourceDomain; 2]) -> ProjectionReconciler {
        let sequencer = Sequencer::new(self.writer, self.kms.clone()).await.unwrap();
        let [identity, resources] = sources;
        ProjectionReconciler::new(
            self.writer,
            self.authz().clone(),
            identity,
            resources,
            sequencer,
            self.updater.gate(),
        )
    }

    async fn give(&self, on: ResourceId, new: NewShare) {
        self.system(move |tx, ctx| {
            let new = new.clone();
            Box::pin(async move {
                sharing::create_share(tx, &ctx, on, &new).await?;
                Ok(())
            })
        })
        .await;
    }

    async fn may_edit(&self, user: UserId, on: ResourceId) -> bool {
        let pool = self.authz().clone();
        let decisions = Decisions::new(pool, Currency::WriteHeads, Duration::from_millis(300));
        let user = Principal::User {
            id: user.into_uuid(),
            session: None,
        };
        let none = ConsistencyVector::new();
        let decision = decisions.check(self.tenant, user, on, "edit", &none).await;
        decision.is_ok_and(|decision| decision.require().is_ok())
    }
}

#[tokio::test]
async fn a_wrong_projection_is_found_repaired_and_announced() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let ann = env.user("ann@example.com", UserKind::Member).await;
    let bob = env.user("bob@example.com", UserKind::Member).await;
    // The support module only changes the projection.
    execute(env.identity(), "UPDATE users SET status = 'active'".into()).await;
    let group = env.admin.create_group(env.tenant, "Team").await.unwrap();
    let outer = env.admin.create_group(env.tenant, "All").await.unwrap();
    for (group, member) in [
        (group.group_id, Member::User(ann)),
        (outer.group_id, Member::Group(group.group_id)),
    ] {
        let added = env.admin.add_member(env.tenant, group, member, None);
        added.await.unwrap();
    }
    let (group, outer) = (group.group_id.into_uuid(), outer.group_id.into_uuid());
    let space = env.create("core.space", None).await;
    let folder = env.create("drive.folder", Some(space)).await;
    env.give(folder, share(outer, true, None)).await;

    let sources = [DomainId::Identity, DomainId::Resources];
    let sources = sources.map(|domain| source(&env.domains, env.cluster, domain));
    let reconciler = env.reconciler(sources).await;
    let compare = async || reconciler.compare(ALL.0, ALL.1).await.unwrap();
    // Everything since the last drain is still on its way, which is no divergence.
    assert_eq!(compare().await.divergent, 0);
    drain(&mut env.updater).await;
    assert_eq!(compare().await.divergent, 0);
    assert!(env.may_edit(ann, folder).await);
    assert!(!env.may_edit(bob, folder).await);

    let tenant = env.tenant;
    let epoch = "SELECT COALESCE(max(epoch), 1) FROM authz_epochs WHERE scope <> \
                 '00000000-0000-0000-0000-000000000000'";
    let records = "SELECT count(*) FROM revocation_records";
    let row = format!("tenant_id = '{tenant}' AND resource_id = '{folder}'");
    for (what, damage) in [
        (
            "a lost tuple",
            format!("DELETE FROM proj_tuples WHERE {row}"),
        ),
        (
            "an invented tuple",
            format!(
                "INSERT INTO proj_tuples (tenant_id, resource_id, relation, subject_kind, \
                 subject_id, subject_relation, on_space) \
                 VALUES ('{tenant}', '{folder}', 'editor', 'user', '{bob}', '', false)"
            ),
        ),
        (
            "another state",
            format!("UPDATE proj_resources SET state = 'trashed' WHERE {row}"),
        ),
        (
            "a version from the future",
            format!("UPDATE proj_resources SET source_version = source_version + 5 WHERE {row}"),
        ),
        (
            "a lost resource",
            format!("DELETE FROM proj_resources WHERE {row}"),
        ),
        (
            "a disabled user",
            format!("UPDATE proj_principals SET status = 'disabled' WHERE principal_id = '{ann}'"),
        ),
        (
            "a lost membership",
            format!("DELETE FROM proj_group_members WHERE group_id = '{outer}'"),
        ),
        (
            "somebody else in a closure",
            format!(
                "INSERT INTO proj_group_closure (tenant_id, group_id, member_id) \
                 VALUES ('{tenant}', '{group}', '{bob}')"
            ),
        ),
        (
            "nobody in a closure",
            format!("DELETE FROM proj_group_closure WHERE group_id = '{outer}'"),
        ),
    ] {
        let before = (
            count(env.authz(), epoch).await,
            count(env.authz(), records).await,
        );
        assert!(execute(env.authz(), damage).await > 0, "{what}");
        let found = compare().await;
        assert_eq!((found.divergent, found.repaired), (1, 1), "{what}");
        let after = (
            count(env.authz(), epoch).await,
            count(env.authz(), records).await,
        );
        assert_eq!(after, (before.0 + 1, before.1 + 1), "{what}");
        assert_eq!(compare().await.divergent, 0, "{what}");
        assert!(env.may_edit(ann, folder).await, "{what}");
        assert!(!env.may_edit(bob, folder).await, "{what}");
    }

    // The same as the control role runs it, with its position in the database.
    let lost = format!("DELETE FROM proj_tuples WHERE {row}");
    assert!(execute(env.authz(), lost).await > 0);
    let passes = "SELECT count(*) FROM reconciler_state WHERE completed_at IS NOT NULL";
    let done = async {
        while count(env.authz(), passes).await == 0 {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    tokio::select! {
        error = reconciler.run(Duration::from_secs(5)) => panic!("{error}"),
        done = tokio::time::timeout(Duration::from_secs(180), done) => done.unwrap(),
    }
    assert_eq!(compare().await.divergent, 0);
    assert!(env.may_edit(ann, folder).await);

    // The projection goes on from a repaired row.
    let removed = env.admin.remove_member(
        env.tenant,
        cs_common::id::GroupId::from_uuid(group).unwrap(),
        Member::User(ann),
        None,
    );
    removed.await.unwrap();
    env.trash(folder).await;
    drain(&mut env.updater).await;
    assert_eq!(compare().await.divergent, 0);
    assert!(!env.may_edit(ann, folder).await);
    env.domains.cleanup().await;
}

#[tokio::test]
async fn shares_and_links_end_when_their_time_is_over() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let ann = env.user("ann@example.com", UserKind::Member).await;
    let space = env.create("core.space", None).await;
    let above = env.create("drive.folder", Some(space)).await;
    let folder = env.create("drive.folder", Some(above)).await;
    let user = ann.into_uuid();
    env.give(folder, share(user, false, Some(micros_from_now(2))))
        .await;
    env.give(space, share(user, false, Some(micros_from_now(3_600))))
        .await;
    env.system(move |tx, ctx| {
        Box::pin(async move {
            let link = NewLink {
                share_id: id(),
                token_hash: [1; 32],
                role: Role::Viewer,
                audience: Audience::Tenant,
                password_verifier: None,
                expires_at_us: Some(micros_from_now(2)),
            };
            sharing::create_link(tx, &ctx, folder, &link).await?;
            Ok(())
        })
    })
    .await;
    // They end also below a folder in the trash.
    env.trash(above).await;
    let bucketing = BucketingPolicy::from_policy(&Policy::default());
    drain(&mut env.updater).await;
    let end = tokio::time::Instant::now() + Duration::from_secs(60);
    let mut ended = 0;
    while ended < 2 && tokio::time::Instant::now() < end {
        let pass = expiry::end_due(env.resources(), bucketing).await.unwrap();
        assert_eq!(pass.failed, 0);
        ended += pass.ended;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(ended, 2);
    let events = "SELECT count(*) FROM shares WHERE state = 'expired'";
    assert_eq!(count(env.resources(), events).await, 1);
    let left = "SELECT count(*) FROM tuples WHERE expires_at IS NOT NULL";
    assert_eq!(count(env.resources(), left).await, 1);
    let before = count(env.authz(), "SELECT count(*) FROM revocation_records").await;
    drain(&mut env.updater).await;
    let after = count(env.authz(), "SELECT count(*) FROM revocation_records").await;
    assert!(after >= before + 2, "{before} {after}");
    let indexes = "SELECT count(*) FROM pg_indexes WHERE schemaname = current_schema() \
                   AND indexname IN ('shares_expiry_idx', 'link_shares_expiry_idx')";
    assert_eq!(count(env.resources(), indexes).await, 2);
    let again = expiry::end_due(env.resources(), bucketing).await.unwrap();
    assert_eq!((again.ended, again.failed), (0, 0));
    env.domains.cleanup().await;
}

#[tokio::test]
async fn lost_provisioning_is_requested_again_and_journal_gaps_are_reported() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let bucketing = BucketingPolicy::from_policy(&Policy::default());
    let pools = [DomainId::Resources, DomainId::Operations];
    let pools = pools.map(|domain| (domain.clone(), env.domains.pool(&domain).clone()));
    let operations = env.domains.pool(&DomainId::Operations).clone();
    let mut executor = SagaExecutor::new(operations, pools.into_iter().collect());
    for saga in [
        ProvisioningSaga::tenant_bootstrap(bucketing),
        ProvisioningSaga::personal_space(bucketing),
        ProvisioningSaga::first_admin(bucketing),
    ] {
        executor.register(Arc::new(saga)).unwrap();
    }
    let executor = Arc::new(executor);
    // The owner got their account by the link for the first administrator, a colleague by one of the
    // first version, which had the same purpose for everybody. All events were lost.
    let colleague = env.user("cy@example.com", UserKind::Member).await;
    let (tenant, owner) = (env.tenant, env.owner);
    execute(
        env.identity(),
        format!(
            "UPDATE users SET status = 'active'; INSERT INTO setup_links (tenant_id, token_hash, \
             user_id, purpose, state, used_at, expires_at, version, grants_admin) VALUES \
             ('{tenant}', decode(repeat('ab', 32), 'hex'), '{owner}', 'first_admin', 'used', now(), \
              now(), 2, true), \
             ('{tenant}', decode(repeat('cd', 32), 'hex'), '{colleague}', 'first_admin', 'used', \
              now(), now(), 2, false)"
        ),
    )
    .await;
    let reconciler = reconcile::ProvisioningReconciler {
        executor: executor.clone(),
        identity: env.identity().clone(),
        resources: env.resources().clone(),
    };
    assert_eq!(reconciler.pass(ALL.0, ALL.1).await.unwrap(), 4);
    let driver = cs_ops::saga::Reconciler::new(executor);
    for _ in 0..5 {
        driver.run_once().await.unwrap();
    }
    assert_eq!(reconciler.pass(ALL.0, ALL.1).await.unwrap(), 0);
    // Only the owner has the role.
    let root = cs_resources::provisioning::tenant_resource(env.resources(), tenant).await;
    let root = root.unwrap().unwrap();
    let roles = env.resources().transaction(move |tx| {
        Box::pin(async move { sharing::tenant_roles(tx, tenant, root).await })
    });
    let owner = sharing::Subject::User(owner.into_uuid());
    assert_eq!(roles.await.unwrap(), [(sharing::TenantRole::Admin, owner)]);
    let personal = "SELECT count(*) FROM spaces WHERE kind = 'personal'";
    assert_eq!(count(env.resources(), personal).await, 2);

    let check = async || {
        let gaps = reconcile::check_journal(env.resources(), ALL.0, ALL.1);
        gaps.await.unwrap()
    };
    assert_eq!(check().await, []);
    let space = env.create("core.space", None).await;
    for _ in 0..3 {
        env.create("drive.folder", Some(space)).await;
    }
    assert_eq!(check().await, []);
    execute(
        env.resources(),
        "DELETE FROM journal_entries WHERE (tenant_id, shard, sequence) IN (SELECT tenant_id, \
         shard, min(sequence) FROM journal_entries GROUP BY tenant_id, shard \
         ORDER BY tenant_id, shard LIMIT 1)"
            .into(),
    )
    .await;
    let gaps = check().await;
    assert_eq!(gaps.len(), 1);
    assert_eq!((gaps[0].tenant, gaps[0].missing), (tenant.into_uuid(), 1));
    env.domains.cleanup().await;
}

#[tokio::test]
async fn expired_handles_and_old_records_are_removed() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let ann = env.user("ann@example.com", UserKind::Member).await;
    let space = env.create("core.space", None).await;
    for _ in 0..3 {
        let folder = env.create("drive.folder", Some(space)).await;
        env.give(folder, share(ann.into_uuid(), false, None)).await;
        env.trash(folder).await;
    }
    drain(&mut env.updater).await;
    let tenant = env.tenant;
    execute(
        env.authz(),
        format!(
            "INSERT INTO snapshot_handles (tenant_id, handle_id, principal, audience, content, \
             expires_at) SELECT '{tenant}', gen_random_uuid(), '{ann}', 'test', '\\x00', \
             now() + make_interval(mins => n) FROM generate_series(-3, 2) AS n"
        ),
    )
    .await;
    let records = "SELECT count(*) FROM revocation_records";
    let all = count(env.authz(), records).await;
    assert!(all >= 3, "{all}");
    sweep::sweep(env.authz(), env.writer, 24).await.unwrap();
    assert_eq!(count(env.authz(), records).await, all);
    let handles = "SELECT count(*) FROM snapshot_handles";
    assert_eq!(count(env.authz(), handles).await, 2);

    // The newest record of a partition stays, however old it is.
    let age = "UPDATE revocation_records SET created_at = now() - interval '25 hours'";
    execute(env.authz(), age.into()).await;
    sweep::sweep(env.authz(), env.writer, 24).await.unwrap();
    let newest = "SELECT count(*) FROM revocation_records r JOIN revocation_partitions p \
                  ON p.feed_partition = r.feed_partition AND r.sequence = p.next_sequence - 1";
    let partitions = "SELECT count(*) FROM revocation_partitions";
    let kept = count(env.authz(), records).await;
    assert_eq!(kept, count(env.authz(), partitions).await);
    assert_eq!(kept, count(env.authz(), newest).await);
    env.domains.cleanup().await;
}

#[tokio::test]
async fn the_reconcilers_read_only_what_they_compare() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    execute(env.identity(), "UPDATE users SET status = 'active'".into()).await;
    env.create("core.space", None).await;
    drain(&mut env.updater).await;
    let user = format!("cs_test_reconciler_{}", id().simple());
    execute(env.authz(), format!("CREATE ROLE {user} LOGIN")).await;
    let server = env.domains.admin_url().rsplit_once('/').unwrap().0;
    let host = server.rsplit_once('@').unwrap().1.to_owned();
    let restricted = async |domain: DomainId, grants: &str| {
        let owner = env.domains.pool(&domain);
        execute(owner, grants.replace("cs_authz_reconciler", &user)).await;
        let name = env.domains.database_name(&domain);
        let connection = DomainConfig {
            url: Secret::new(format!("postgres://{user}@{host}/{name}")),
            pool: PoolConfig::default(),
        };
        let retry = RetryPolicy::default();
        let pool = DomainPool::connect_lazy(domain.clone(), &connection, retry).unwrap();
        SourceDomain {
            domain,
            cluster_id: env.cluster,
            pool,
        }
    };
    let identity = include_str!("../sql/reconciler_grants.identity.sql");
    let identity = restricted(DomainId::Identity, identity).await;
    let resources = include_str!("../sql/reconciler_grants.resources.sql");
    let resources = restricted(DomainId::Resources, resources).await;
    check_rights(&identity, &RECONCILER_IDENTITY).await.unwrap();
    check_rights(&resources, &RECONCILER_RESOURCES)
        .await
        .unwrap();
    // The rights of one domain are not those of the other.
    assert!(
        check_rights(&identity, &RECONCILER_RESOURCES)
            .await
            .is_err()
    );

    for (source, refused) in [
        (&identity, "SELECT count(*) FROM sessions"),
        (&identity, "SELECT count(*) FROM opaque_registrations"),
        (&identity, "SELECT count(*) FROM outbox"),
        (&identity, "UPDATE users SET status = 'active'"),
        (&resources, "SELECT count(*) FROM shares"),
        (&resources, "SELECT count(*) FROM link_shares"),
        (&resources, "DELETE FROM tuples"),
        (&resources, "UPDATE resources SET state = 'active'"),
    ] {
        let tried = source.pool.transaction(move |tx| {
            Box::pin(async move { Ok(sqlx::query(refused).execute(tx.conn()).await?) })
        });
        let error = tried.await.expect_err(refused);
        assert!(error.to_string().contains("permission denied"), "{error}");
    }
    let pools = [identity.pool.clone(), resources.pool.clone()];
    let reconciler = env.reconciler([identity, resources]).await;
    let pass = reconciler.compare(ALL.0, ALL.1).await.unwrap();
    assert!(pass.compared > 0);
    assert_eq!(
        Pass {
            compared: 0,
            ..pass
        },
        Pass::default()
    );
    let gaps = reconcile::check_journal(&pools[1], ALL.0, ALL.1).await;
    assert_eq!(gaps.unwrap(), []);

    for pool in &pools {
        pool.close().await;
    }
    for domain in [DomainId::Identity, DomainId::Resources] {
        let owned = format!("DROP OWNED BY {user}");
        execute(env.domains.pool(&domain), owned).await;
    }
    execute(env.authz(), format!("DROP ROLE {user}")).await;
    env.domains.cleanup().await;
}

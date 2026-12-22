//! Permission checks on a hand-made projection (spec §6.3, §6.4; M2 contract §4.2, §9.1).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cs_authz::decision::{CHAIN, Currency, Decision, Decisions, ENTRIES, Principal};
use cs_common::error::{Code, Error, ErrorCode};
use cs_common::id::{ResourceId, TenantId};
use cs_common::vector::{ConsistencyVector, DomainId, VectorComponent};
use cs_db::DomainPool;
use cs_db::migrate::{Migrator, common_migrations};
use cs_db::testing::TestDomains;
use std::time::Duration;
use uuid::Uuid;

struct Env {
    domains: TestDomains,
    decisions: Decisions,
    tenant: TenantId,
    cluster: Uuid,
}

fn id() -> Uuid {
    ResourceId::generate().unwrap().into_uuid()
}

fn code(error: &Error) -> ErrorCode {
    match error.code() {
        Code::Core(code) => *code,
        other => panic!("{other:?}"),
    }
}

fn user(id: Uuid) -> Principal {
    Principal::User { id, session: None }
}

async fn execute(pool: &DomainPool, sql: String) {
    pool.transaction(move |tx| {
        let sql = sql.clone();
        Box::pin(async move {
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(tx.conn())
                .await?;
            Ok(())
        })
    })
    .await
    .unwrap();
}

impl Env {
    async fn new() -> Option<Self> {
        let domains = TestDomains::create(&[DomainId::Authz]).await?;
        let pool = domains.pool(&DomainId::Authz).clone();
        let own = cs_authz::migrations().unwrap();
        let set = common_migrations().unwrap().merge(own).unwrap();
        Migrator::run(&pool, &set).await.unwrap();
        Some(Self {
            decisions: Decisions::new(pool, Currency::WriteHeads, Duration::from_millis(300)),
            domains,
            tenant: TenantId::generate().unwrap(),
            cluster: id(),
        })
    }

    async fn sql(&self, sql: String) {
        execute(self.domains.pool(&DomainId::Authz), sql).await;
    }

    async fn resource(&self, type_name: &str, parent: Option<Uuid>) -> Uuid {
        let (resource, tenant, cluster) = (id(), self.tenant, self.cluster);
        let parent = parent.map_or("NULL".to_owned(), |parent| format!("'{parent}'"));
        self.sql(format!(
            "INSERT INTO proj_resources VALUES ('{tenant}', '{resource}', {parent}, '{type_name}', \
             1, 'active', true, 1, 1, 1, '{cluster}', 0, 1)"
        ))
        .await;
        resource
    }

    async fn principal(&self, kind: &str) -> Uuid {
        let (user, tenant, cluster) = (id(), self.tenant, self.cluster);
        self.sql(format!(
            "INSERT INTO proj_principals VALUES \
             ('{tenant}', '{user}', '{kind}', 'active', 1, '{cluster}', 0, 1)"
        ))
        .await;
        user
    }

    /// `expires` is SQL.
    async fn share(&self, on: Uuid, relation: &str, kind: &str, subject: Uuid, expires: &str) {
        self.sql(format!(
            "INSERT INTO proj_tuples VALUES \
             ('{}', '{on}', '{relation}', '{kind}', '{subject}', '', {expires})",
            self.tenant
        ))
        .await;
    }

    async fn set(&self, resource: Uuid, change: &str) {
        self.sql(format!(
            "UPDATE proj_resources SET {change} WHERE resource_id = '{resource}'"
        ))
        .await;
    }

    async fn try_check(
        &self,
        principal: Principal,
        resource: Uuid,
        permission: &str,
    ) -> Result<Decision, Box<Error>> {
        let resource = ResourceId::from_uuid(resource).unwrap();
        let context = ConsistencyVector::new();
        self.decisions
            .check(self.tenant, principal, resource, permission, &context)
            .await
    }

    async fn check(&self, principal: Principal, resource: Uuid, permission: &str) -> Decision {
        self.try_check(principal, resource, permission)
            .await
            .unwrap()
    }

    /// The error of a check, `None` when it is allowed.
    async fn refusal(&self, principal: Principal, on: Uuid, permission: &str) -> Option<ErrorCode> {
        let decision = self.check(principal, on, permission).await;
        decision.require().err().map(|error| code(&error))
    }
}

#[tokio::test]
async fn permissions_come_from_tuples_groups_and_ancestors_up_to_an_inheritance_break() {
    let Some(env) = Env::new().await else { return };
    let space = env.resource("core.space", None).await;
    let folder = env.resource("drive.folder", Some(space)).await;
    let file = env.resource("drive.file", Some(folder)).await;
    let (editor, member, stranger) = (
        env.principal("member").await,
        env.principal("member").await,
        env.principal("member").await,
    );
    let group = id();
    env.sql(format!(
        "INSERT INTO proj_groups VALUES ('{0}', '{group}', 3, 5); \
         INSERT INTO proj_group_closure VALUES ('{0}', '{group}', '{member}')",
        env.tenant
    ))
    .await;
    env.share(folder, "editor", "user", editor, "NULL").await;
    env.share(space, "viewer", "group", group, "NULL").await;

    let decision = env.check(user(editor), file, "edit").await;
    decision.require().unwrap();
    let chain: Vec<Uuid> = decision
        .dependencies
        .iter()
        .map(|d| d.resource_id)
        .collect();
    assert_eq!(chain, [file, folder, space]);
    assert_eq!(
        env.refusal(user(editor), file, "share").await,
        Some(ErrorCode::PermissionDenied)
    );
    // A share on a folder says nothing about the space above it.
    assert_eq!(
        env.refusal(user(editor), space, "view").await,
        Some(ErrorCode::NotFound)
    );
    let decision = env.check(user(member), file, "view").await;
    decision.require().unwrap();
    let used: Vec<_> = decision
        .groups
        .iter()
        .map(|g| (g.group_id, g.membership_version, g.closure_generation))
        .collect();
    assert_eq!(used, [(group, 3, 5)]);
    // Hidden and missing look the same.
    for on in [file, id()] {
        assert_eq!(
            env.refusal(user(stranger), on, "view").await,
            Some(ErrorCode::NotFound)
        );
    }

    env.set(folder, "inherit = false").await;
    assert_eq!(
        env.refusal(user(member), file, "view").await,
        Some(ErrorCode::NotFound)
    );
    assert_eq!(env.refusal(user(editor), file, "edit").await, None);
    // Still a dependency: trashing the space hides the file, whatever is inherited.
    env.set(space, "state = 'trashed'").await;
    let decision = env.check(user(editor), file, "edit").await;
    assert_eq!(decision.dependencies.len(), 3);
    assert_eq!(
        code(&decision.require().unwrap_err()),
        ErrorCode::ResourceTrashed
    );
    decision.require_ignoring_trash().unwrap();
    // Not allowed comes before in the trash, and hidden before both.
    assert_eq!(
        env.refusal(user(editor), file, "own").await,
        Some(ErrorCode::PermissionDenied)
    );
    assert_eq!(
        env.refusal(user(stranger), file, "view").await,
        Some(ErrorCode::NotFound)
    );
    env.set(space, "state = 'purging'").await;
    assert_eq!(
        env.refusal(user(editor), file, "edit").await,
        Some(ErrorCode::NotFound)
    );
    env.domains.cleanup().await;
}

#[tokio::test]
async fn expired_tuples_disabled_users_revoked_sessions_and_other_tenants_get_nothing() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let space = env.resource("core.space", None).await;
    let a = env.principal("member").await;
    env.share(space, "manager", "user", a, "now() - interval '1 second'")
        .await;
    let hidden = Some(ErrorCode::NotFound);
    assert_eq!(env.refusal(user(a), space, "view").await, hidden);
    // The decision lasts as long as the longest tuple that allows it.
    env.share(space, "viewer", "user", a, "now() + interval '1 hour'")
        .await;
    env.share(space, "editor", "user", a, "now() + interval '2 hours'")
        .await;
    let view = env.check(user(a), space, "view").await;
    let edit = env.check(user(a), space, "edit").await;
    assert!(view.allowed && edit.allowed);
    assert!(view.expires_at_us.is_some() && view.expires_at_us == edit.expires_at_us);
    env.share(space, "commenter", "user", a, "NULL").await;
    assert_eq!(env.check(user(a), space, "view").await.expires_at_us, None);
    assert_eq!(
        env.check(user(a), space, "edit").await.expires_at_us,
        edit.expires_at_us
    );

    let session = id();
    let with_session = Principal::User {
        id: a,
        session: Some(session),
    };
    assert_eq!(env.refusal(with_session, space, "view").await, None);
    env.sql(format!(
        "INSERT INTO proj_revoked_sessions VALUES ('{}', '{session}', '{a}', 2)",
        env.tenant
    ))
    .await;
    assert_eq!(env.refusal(with_session, space, "view").await, hidden);
    assert_eq!(env.refusal(user(a), space, "view").await, None);
    env.sql(format!(
        "UPDATE proj_principals SET status = 'disabled' WHERE principal_id = '{a}'"
    ))
    .await;
    assert_eq!(env.refusal(user(a), space, "view").await, hidden);
    env.sql(format!(
        "UPDATE proj_principals SET status = 'active' WHERE principal_id = '{a}'"
    ))
    .await;
    let own = std::mem::replace(&mut env.tenant, TenantId::generate().unwrap());
    assert_eq!(env.refusal(user(a), space, "view").await, hidden);
    env.tenant = own;
    assert_eq!(env.refusal(user(a), space, "view").await, None);
    env.domains.cleanup().await;
}

#[tokio::test]
async fn links_hold_only_their_role_and_only_members_create_spaces() {
    let Some(env) = Env::new().await else { return };
    let tenant = env.resource("core.tenant", None).await;
    let folder = env.resource("core.space", None).await;
    let file = env.resource("drive.file", Some(folder)).await;
    let link = id();
    env.share(folder, "editor", "link", link, "NULL").await;
    assert_eq!(
        env.refusal(
            Principal::Link {
                share: link,
                member: None
            },
            file,
            "edit"
        )
        .await,
        None
    );
    assert_eq!(
        env.refusal(
            Principal::Link {
                share: link,
                member: None
            },
            file,
            "share"
        )
        .await,
        Some(ErrorCode::PermissionDenied)
    );
    // The same ID as a user is somebody else.
    assert_eq!(
        env.refusal(user(link), file, "view").await,
        Some(ErrorCode::NotFound)
    );
    assert_eq!(
        env.refusal(
            Principal::Link {
                share: link,
                member: None
            },
            tenant,
            "create_space"
        )
        .await,
        Some(ErrorCode::NotFound)
    );
    let member = env.principal("member").await;
    let guest = env.principal("guest").await;
    let denied = Some(ErrorCode::PermissionDenied);
    assert_eq!(
        env.refusal(user(member), tenant, "create_space").await,
        None
    );
    assert_eq!(
        env.refusal(user(guest), tenant, "create_space").await,
        denied
    );
    assert_eq!(
        env.refusal(user(member), tenant, "admin_read").await,
        denied
    );
    env.share(tenant, "auditor", "user", member, "NULL").await;
    assert_eq!(env.refusal(user(member), tenant, "admin_read").await, None);
    assert_eq!(
        env.refusal(user(member), tenant, "admin_write").await,
        denied
    );
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_projection_that_is_behind_is_waited_for_and_never_guessed_from() {
    let Some(env) = Env::new().await else { return };
    let space = env.resource("core.space", None).await;
    let folder = env.resource("drive.folder", Some(space)).await;
    let a = env.principal("member").await;
    env.share(folder, "viewer", "user", a, "NULL").await;
    let behind = |result: Result<Decision, Box<Error>>| {
        let error = result.unwrap_err();
        assert_eq!(code(&error), ErrorCode::Unavailable);
        assert_eq!(error.field_errors()[0].code, "projection_behind");
    };
    // An ancestor that has not arrived could be in the trash.
    env.set(space, &format!("resource_id = '{}'", id())).await;
    behind(env.try_check(user(a), folder, "view").await);
    // A circle of two moves that arrived in the wrong order.
    let other = env.resource("drive.folder", Some(folder)).await;
    env.set(folder, &format!("parent_id = '{other}'")).await;
    behind(env.try_check(user(a), folder, "view").await);
    env.set(folder, "parent_id = NULL").await;

    let context = ConsistencyVector::from_components([VectorComponent {
        cluster_id: env.cluster,
        domain_id: DomainId::Resources,
        partition: 3,
        position: 7,
    }])
    .unwrap();
    let on = ResourceId::from_uuid(folder).unwrap();
    let check = || {
        env.decisions
            .check(env.tenant, user(a), on, "view", &context)
    };
    behind(check().await);
    let position = |sequence| {
        format!(
            "INSERT INTO applied_positions VALUES ('{}', 'resources', '{}', 3, {sequence}) \
             ON CONFLICT (tenant_id, source_domain, source_cluster, partition) \
             DO UPDATE SET sequence = EXCLUDED.sequence",
            env.tenant, env.cluster
        )
    };
    env.sql(position(6)).await;
    behind(check().await);
    // The position arrives while the check waits.
    let (decision, ()) = tokio::join!(check(), async {
        tokio::time::sleep(Duration::from_millis(60)).await;
        env.sql(position(8)).await;
    });
    let decision = decision.unwrap();
    assert!(decision.allowed && decision.vector.dominates(&context));
    env.domains.cleanup().await;
}

/// H.5 allows 256 levels; the walk has to be point reads whatever the statistics say.
#[tokio::test]
async fn the_longest_chain_is_walked_by_point_reads() {
    let Some(env) = Env::new().await else { return };
    let ids: Vec<Uuid> = (0..256).map(|_| id()).collect();
    let rows: Vec<String> = ids
        .iter()
        .enumerate()
        .map(|(level, resource)| {
            let parent = level.checked_sub(1).map(|up| format!("'{}'", ids[up]));
            let kind = if level == 0 {
                "core.space"
            } else {
                "drive.folder"
            };
            format!(
                "('{}', '{resource}', {}, '{kind}', 1, 'active', true, 1, 1, 1, '{}', 0, 1)",
                env.tenant,
                parent.unwrap_or("NULL".into()),
                env.cluster
            )
        })
        .collect();
    env.sql(format!(
        "INSERT INTO proj_resources VALUES {}",
        rows.join(",")
    ))
    .await;
    env.sql("ANALYZE proj_resources".into()).await;
    let a = env.principal("member").await;
    env.share(ids[0], "viewer", "user", a, "NULL").await;
    let decision = env.check(user(a), ids[255], "view").await;
    assert!(decision.allowed);
    assert_eq!(decision.dependencies.len(), 256);

    for statement in [CHAIN, ENTRIES] {
        let statement = format!("EXPLAIN {statement}")
            .replace("$1", &format!("'{}'", env.tenant))
            .replace("ANY($2)", &format!("ANY('{{{},{}}}')", ids[255], ids[254]))
            .replace("$2", &format!("'{}'", ids[255]))
            .replace("$3", &format!("'{}'", ids[254]));
        let plan: Vec<String> = env
            .domains
            .pool(&DomainId::Authz)
            .transaction(move |tx| {
                let statement = statement.clone();
                Box::pin(async move {
                    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(statement))
                        .fetch_all(tx.conn())
                        .await?)
                })
            })
            .await
            .unwrap();
        let plan = plan.join("\n");
        assert!(!plan.contains("Seq Scan"), "{plan}");
    }
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_folder_page_gives_the_same_answers_as_single_checks() {
    let Some(env) = Env::new().await else { return };
    let space = env.resource("core.space", None).await;
    let folder = env.resource("drive.folder", Some(space)).await;
    let (a, b) = (env.principal("member").await, env.principal("member").await);
    env.share(space, "viewer", "user", a, "NULL").await;
    let mut entries = Vec::new();
    for _ in 0..6 {
        entries.push(env.resource("drive.file", Some(folder)).await);
    }
    let [plain, own, shared, trashed, soon, link_only] = entries[..] else {
        panic!("six entries")
    };
    // Its own access only, for one of them with an entry shared again.
    env.set(own, "inherit = false").await;
    env.set(shared, "inherit = false").await;
    env.share(shared, "editor", "user", a, "NULL").await;
    env.set(trashed, "state = 'trashed'").await;
    env.share(soon, "viewer", "user", b, "now() + interval '1 hour'")
        .await;
    let link = id();
    env.share(link_only, "viewer", "link", link, "NULL").await;
    // In another folder, and nowhere.
    let elsewhere = env.resource("drive.file", Some(space)).await;
    entries.extend([elsewhere, id()]);

    let page: Vec<ResourceId> = entries
        .iter()
        .map(|entry| ResourceId::from_uuid(*entry).unwrap())
        .collect();
    let within = ResourceId::from_uuid(folder).unwrap();
    let none = ConsistencyVector::new();
    for (principal, permission, expected) in [
        (user(a), "view", vec![plain, shared, soon, link_only]),
        (user(a), "edit", vec![shared]),
        (user(b), "view", vec![soon]),
        (user(id()), "view", vec![]),
        (
            Principal::Link {
                share: link,
                member: None,
            },
            "view",
            vec![link_only],
        ),
    ] {
        let found = env
            .decisions
            .lookup(env.tenant, principal, permission, within, &page, &none)
            .await
            .unwrap();
        for entry in &entries {
            let allowed = found.allowed.get(entry);
            assert_eq!(allowed.is_some(), expected.contains(entry), "{permission}");
            if *entry == elsewhere {
                continue;
            }
            let single = env.check(principal, *entry, permission).await;
            assert_eq!(allowed.is_some(), single.require().is_ok());
            if let Some(expires) = allowed {
                assert_eq!(*expires, single.expires_at_us);
            }
        }
        let single = env.check(principal, folder, permission).await;
        assert_eq!(found.folder.allowed, single.allowed);
        assert_eq!(found.folder.dependencies, single.dependencies);
    }
    // The whole page is in the trash with the space.
    env.set(space, "state = 'trashed'").await;
    let found = env
        .decisions
        .lookup(env.tenant, user(a), "view", within, &page, &none)
        .await
        .unwrap();
    assert!(found.folder.trashed && found.allowed.is_empty());
    env.domains.cleanup().await;
}

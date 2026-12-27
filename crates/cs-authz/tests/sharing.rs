//! Shares, links, inheritance and tenant roles from the write to the decision (spec §6.5; M2
//! contract §5, §8.6).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use cs_authz::decision::{Currency, Decisions, Principal};
use cs_common::error::{Code, Error, ErrorCode};
use cs_common::id::ResourceId;
use cs_common::vector::{ConsistencyVector, DomainId};
use cs_db::{DomainTx, TxFuture};
use cs_identity::admin::{Member, UserKind};
use cs_resources::error::ResourceError;
use cs_resources::hierarchy::WriteContext;
use cs_resources::sharing::{self, Audience, Ending, NewLink, NewShare, Role, Subject, TenantRole};
use cs_resources::{hierarchy, tenant_policy};
use std::time::Duration;
use support::{Env, context, drain, name};
use uuid::Uuid;

fn id() -> Uuid {
    ResourceId::generate().unwrap().into_uuid()
}

fn share(subject: Subject, role: Role) -> NewShare {
    NewShare {
        share_id: id(),
        subject,
        to_guest: false,
        role,
        message: None,
        expires_at_us: None,
    }
}

fn micros_from_now(seconds: i64) -> i64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    i64::try_from(now.unwrap().as_micros()).unwrap() + seconds * 1_000_000
}

impl Env {
    async fn try_system<T, F>(&self, f: F) -> Result<T, ResourceError>
    where
        T: Send,
        F: for<'c> Fn(&'c mut DomainTx, WriteContext<'static>) -> TxFuture<'c, T> + Send + Sync,
    {
        let ctx = context(
            self.tenant,
            self.owner,
            cs_resources::fence::Authority::System,
        );
        let done = self.resources().transaction(move |tx| f(tx, ctx)).await;
        done.map_err(ResourceError::from_db)
    }

    async fn share(&self, on: ResourceId, new: &NewShare) -> Result<Uuid, ResourceError> {
        let share = new.clone();
        self.try_system(move |tx, ctx| {
            let share = share.clone();
            Box::pin(async move {
                let (share, _) = sharing::create_share(tx, &ctx, on, &share).await?;
                Ok(share.share_id)
            })
        })
        .await
    }

    async fn unshare(&self, on: ResourceId, share: Uuid) -> Result<(), ResourceError> {
        self.try_system(move |tx, ctx| {
            Box::pin(async move {
                sharing::end_share(tx, &ctx, on, share, Ending::Revoked, true).await?;
                Ok(())
            })
        })
        .await
    }

    /// The highest of the listed permissions that `principal` has.
    async fn access(&mut self, principal: Principal, on: ResourceId) -> &'static str {
        drain(&mut self.updater).await;
        let pool = self.domains.pool(&DomainId::Authz).clone();
        let decisions = Decisions::new(pool, Currency::WriteHeads, Duration::from_millis(300));
        let none = ConsistencyVector::new();
        for permission in ["own", "share", "edit", "comment", "view"] {
            let decision = decisions.check(self.tenant, principal, on, permission, &none);
            if decision.await.unwrap().require().is_ok() {
                return permission;
            }
        }
        "nothing"
    }
}

fn user(id: Uuid) -> Principal {
    Principal::User { id, session: None }
}

fn code(error: ResourceError) -> (ErrorCode, Option<String>) {
    let error = Error::from(error);
    let Code::Core(code) = error.code() else {
        panic!("{error:?}")
    };
    let field = error.field_errors().first().map(|field| field.code.clone());
    (*code, field)
}

#[tokio::test]
async fn a_share_gives_its_role_until_the_last_one_ends() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let ann = env.user("ann@example.com", UserKind::Member).await;
    let bob = env.user("bob@example.com", UserKind::Member).await;
    let group = env.admin.create_group(env.tenant, "Team").await.unwrap();
    let group = group.group_id;
    let member = Member::User(bob);
    env.admin
        .add_member(env.tenant, group, member, None)
        .await
        .unwrap();
    let (ann, bob) = (ann.into_uuid(), bob.into_uuid());
    let space = env.create("core.space", None).await;
    let folder = env.create("drive.folder", Some(space)).await;
    let file = env.create("drive.file", Some(folder)).await;
    assert_eq!(env.access(user(ann), file).await, "nothing");

    // On the folder, so for everything in it.
    let viewer = env
        .share(folder, &share(Subject::User(ann), Role::Viewer))
        .await
        .unwrap();
    let to_group = share(Subject::Group(group.into_uuid()), Role::Editor);
    env.share(folder, &to_group).await.unwrap();
    assert_eq!(env.access(user(ann), file).await, "view");
    assert_eq!(env.access(user(bob), file).await, "edit");
    assert_eq!(env.access(user(ann), space).await, "nothing");

    let change = async |env: &Env, share, role, may_own| {
        {
            env.try_system(move |tx, ctx| {
                Box::pin(async move {
                    let now = sharing::share(tx, ctx.tenant, folder, share).await?;
                    let seen = now.map(|now| now.role);
                    let changed = sharing::change_role(
                        tx,
                        &ctx,
                        folder,
                        share,
                        sharing::NewRole {
                            role,
                            seen,
                            may_own,
                            to_guest: false,
                        },
                    );
                    Ok(changed.await?.0.role)
                })
            })
            .await
        }
    };
    assert_eq!(
        change(&env, viewer, Role::Manager, false).await.unwrap(),
        Role::Manager
    );
    let refused = change(&env, viewer, Role::Owner, false).await.unwrap_err();
    assert_eq!(code(refused).0, ErrorCode::PermissionDenied);
    assert_eq!(env.access(user(ann), file).await, "share");

    // The same role twice, once for a short time: it ends with the longer one.
    let mut brief = share(Subject::User(ann), Role::Manager);
    brief.expires_at_us = Some(micros_from_now(3_600));
    let brief = env.share(folder, &brief).await.unwrap();
    env.unshare(folder, viewer).await.unwrap();
    assert_eq!(env.access(user(ann), file).await, "share");
    env.unshare(folder, brief).await.unwrap();
    assert_eq!(env.access(user(ann), file).await, "nothing");
    let again = env.unshare(folder, brief).await.unwrap_err();
    assert_eq!(code(again).0, ErrorCode::NotFound);

    // An expired share gives nothing, even before anything has ended it.
    let mut expired = share(Subject::User(ann), Role::Viewer);
    expired.expires_at_us = Some(micros_from_now(-1));
    env.share(folder, &expired).await.unwrap();
    assert_eq!(env.access(user(ann), file).await, "nothing");

    // The ownership a resource was created with is no share, and no share can end it.
    let owner = env.owner.into_uuid();
    let own = env
        .share(folder, &share(Subject::User(owner), Role::Owner))
        .await
        .unwrap();
    env.unshare(folder, own).await.unwrap();
    assert_eq!(env.access(user(owner), folder).await, "own");

    // A break cuts off what comes from above, and nothing given here.
    let inherit = async |env: &Env, inherit| {
        env.try_system(move |tx, ctx| {
            Box::pin(async move {
                sharing::set_inheritance(tx, &ctx, file, inherit, None).await?;
                Ok(())
            })
        })
        .await
        .unwrap();
    };
    inherit(&env, false).await;
    assert_eq!(env.access(user(bob), file).await, "nothing");
    env.share(file, &share(Subject::User(bob), Role::Commenter))
        .await
        .unwrap();
    assert_eq!(env.access(user(bob), file).await, "comment");
    inherit(&env, true).await;
    assert_eq!(env.access(user(bob), file).await, "edit");

    env.trash(folder).await;
    let trashed = env
        .share(folder, &share(Subject::User(ann), Role::Viewer))
        .await;
    assert_eq!(code(trashed.unwrap_err()).0, ErrorCode::ResourceTrashed);
    // What is in the trash can still be taken away.
    env.unshare(folder, to_group.share_id).await.unwrap();
    env.domains.cleanup().await;
}

#[tokio::test]
async fn the_tenant_policy_limits_guests_and_links() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let guest = env.user("guest@example.org", UserKind::Guest).await;
    let guest = guest.into_uuid();
    let space = env.create("core.space", None).await;
    let folder = env.create("drive.folder", Some(space)).await;
    let mut to_guest = share(Subject::User(guest), Role::Viewer);
    to_guest.to_guest = true;
    env.share(folder, &to_guest).await.unwrap();
    assert_eq!(env.access(user(guest), folder).await, "view");

    let link = |token: u8, role| NewLink {
        share_id: id(),
        token_hash: [token; 32],
        role,
        audience: Audience::Anyone,
        password_verifier: None,
        expires_at_us: None,
    };
    let create = async |env: &Env, new: NewLink| {
        {
            env.try_system(move |tx, ctx| {
                let new = new.clone();
                Box::pin(async move {
                    Ok(sharing::create_link(tx, &ctx, folder, &new)
                        .await?
                        .0
                        .share_id)
                })
            })
            .await
        }
    };
    let editor = create(&env, link(1, Role::Editor)).await.unwrap();
    assert!(create(&env, link(2, Role::Manager)).await.is_err());
    let tenant = env.tenant;
    let found = env.try_system(move |tx, _| Box::pin(sharing::link_of(tx, tenant, [1; 32])));
    assert_eq!(found.await.unwrap().unwrap().share_id, editor);
    let policy = env
        .try_system(move |tx, ctx| {
            Box::pin(async move {
                tenant_policy::change(tx, ctx.tenant, Some(false), Some(false), Some(1)).await
            })
        })
        .await
        .unwrap();
    assert_eq!(
        (policy.external_sharing, policy.link_sharing, policy.version),
        (false, false, 2)
    );
    let disabled = create(&env, link(3, Role::Viewer)).await.unwrap_err();
    let link_disabled = Some("link_sharing_disabled".to_owned());
    assert_eq!(code(disabled), (ErrorCode::PermissionDenied, link_disabled));
    // A guest gets no higher role either, but a lower one.
    let given = to_guest.share_id;
    for (role, refused) in [(Role::Editor, true), (Role::Viewer, false)] {
        let changed = env.try_system(move |tx, ctx| {
            Box::pin(async move {
                let new = sharing::NewRole {
                    role,
                    seen: Some(Role::Viewer),
                    may_own: false,
                    to_guest: true,
                };
                sharing::change_role(tx, &ctx, folder, given, new).await?;
                Ok(())
            })
        });
        let changed = changed.await;
        assert_eq!(changed.is_err(), refused, "{changed:?}");
        if let Err(error) = changed {
            let external = Some("external_sharing_disabled".to_owned());
            assert_eq!(code(error), (ErrorCode::PermissionDenied, external));
        }
    }
    to_guest.share_id = id();
    let disabled = env.share(folder, &to_guest).await.unwrap_err();
    let external_disabled = Some("external_sharing_disabled".to_owned());
    assert_eq!(
        code(disabled),
        (ErrorCode::PermissionDenied, external_disabled)
    );
    let outdated = env
        .try_system(move |tx, ctx| {
            Box::pin(tenant_policy::change(
                tx,
                ctx.tenant,
                Some(true),
                None,
                Some(1),
            ))
        })
        .await;
    assert_eq!(code(outdated.unwrap_err()).0, ErrorCode::PreconditionFailed);

    // A link that exists goes on until someone ends it. It holds nothing but its own role.
    assert_eq!(
        env.access(
            Principal::Link {
                share: editor,
                member: None
            },
            folder
        )
        .await,
        "edit"
    );
    assert_eq!(
        env.access(
            Principal::Link {
                share: editor,
                member: None
            },
            space
        )
        .await,
        "nothing"
    );
    env.try_system(move |tx, ctx| {
        Box::pin(async move {
            sharing::end_link(tx, &ctx, folder, editor, Ending::Revoked).await?;
            Ok(())
        })
    })
    .await
    .unwrap();
    assert_eq!(
        env.access(
            Principal::Link {
                share: editor,
                member: None
            },
            folder
        )
        .await,
        "nothing"
    );
    let found = env.try_system(move |tx, _| Box::pin(sharing::link_of(tx, tenant, [1; 32])));
    assert!(found.await.unwrap().is_none());
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_tenant_keeps_an_admin() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let root = id();
    let root = ResourceId::from_uuid(root).unwrap();
    env.try_system(move |tx, ctx| {
        Box::pin(async move {
            let new = hierarchy::NewResource {
                resource_id: root,
                type_name: "core.tenant".into(),
                parent_id: None,
                name: name("Acme"),
                owner: None,
            };
            hierarchy::reserve(tx, &ctx, &new).await?;
            hierarchy::activate(tx, &ctx, root, None).await?;
            Ok(())
        })
    })
    .await
    .unwrap();
    let (ann, owner) = (id(), env.owner.into_uuid());
    let set = async |env: &Env, role, subject, holds| {
        env.try_system(move |tx, ctx| {
            Box::pin(async move {
                sharing::set_tenant_role(tx, &ctx, root, role, subject, holds).await?;
                Ok(())
            })
        })
        .await
    };
    set(&env, TenantRole::Admin, Subject::User(owner), true)
        .await
        .unwrap();
    set(&env, TenantRole::Admin, Subject::User(owner), true)
        .await
        .unwrap();
    set(&env, TenantRole::Auditor, Subject::User(ann), true)
        .await
        .unwrap();
    // A group may have no members, so it does not replace the last user.
    let group = Subject::Group(id());
    set(&env, TenantRole::Admin, group, true).await.unwrap();
    let last = set(&env, TenantRole::Admin, Subject::User(owner), false).await;
    assert_eq!(code(last.unwrap_err()).0, ErrorCode::Conflict);
    drain(&mut env.updater).await;
    let pool = env.domains.pool(&DomainId::Authz).clone();
    let decisions = Decisions::new(pool, Currency::WriteHeads, Duration::from_millis(300));
    let none = ConsistencyVector::new();
    let write = decisions.check(env.tenant, user(owner), root, "admin_write", &none);
    assert!(write.await.unwrap().allowed);
    set(&env, TenantRole::Admin, Subject::User(ann), true)
        .await
        .unwrap();
    set(&env, TenantRole::Admin, Subject::User(owner), false)
        .await
        .unwrap();
    set(&env, TenantRole::Admin, group, false).await.unwrap();
    // The tenant itself cannot be shared.
    let shared = env
        .share(root, &share(Subject::User(ann), Role::Viewer))
        .await;
    assert_eq!(code(shared.unwrap_err()).0, ErrorCode::NotFound);
    env.domains.cleanup().await;
}

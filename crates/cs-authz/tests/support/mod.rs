//! A tenant with real identity and resources domains, the writer and its updater. The updater runs
//! only when a test calls [`drain`].

#![allow(dead_code)]

use cs_authz::decision::Principal;
use cs_authz::feed::Sequencer;
use cs_authz::updater::{Provision, Provisioner, SourceDomain, Updater};
use cs_authz::writer::Writer;
use cs_common::config::Policy;
use cs_common::error::Error;
use cs_common::id::{ResourceId, TenantId, UserId};
use cs_common::vector::DomainId;
use cs_db::migrate::{Migrator, common_migrations};
use cs_db::testing::TestDomains;
use cs_db::{DomainPool, DomainTx, TxFuture};
use cs_identity::admin::{IdentityAdmin, NewUser, UserKind};
use cs_kms::{Kms, LocalSoftwareKms};
use cs_resources::fence::Authority;
use cs_resources::folder::BucketingPolicy;
use cs_resources::hierarchy::{self, NewResource, WriteContext};
use cs_resources::model::SpaceKind;
use cs_resources::name::ResourceName;
use futures::future::BoxFuture;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

pub const PLENTY: Duration = Duration::from_secs(20);

struct Ignore;

impl Provisioner for Ignore {
    fn request(&self, _: Provision) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async { Ok(()) })
    }
}

pub struct Env {
    pub domains: TestDomains,
    pub cluster: Uuid,
    pub kms: Arc<dyn Kms>,
    pub writer: Writer,
    pub admin: IdentityAdmin,
    pub updater: Updater,
    pub tenant: TenantId,
    pub owner: UserId,
    _keys: tempfile::TempDir,
}

pub fn name(text: &str) -> ResourceName {
    ResourceName::parse(text).unwrap()
}

pub fn context<'a>(tenant: TenantId, actor: UserId, authority: Authority<'a>) -> WriteContext<'a> {
    WriteContext {
        tenant,
        actor: Some(actor.into_uuid()),
        member: None,
        bucketing: BucketingPolicy::from_policy(&Policy::default()),
        authority,
    }
}

impl Env {
    pub async fn new() -> Option<Self> {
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
        let kms: Arc<dyn Kms> = Arc::new(kms);
        let admin = IdentityAdmin::new(domains.pool(&DomainId::Identity).clone()).unwrap();
        let cluster = ResourceId::generate().unwrap().into_uuid();
        let authz = domains.pool(&DomainId::Authz).clone();
        let writer = Writer::claim(&authz, cluster, cluster, None)
            .await
            .unwrap()
            .unwrap();
        let sequencer = Sequencer::new(writer, kms.clone()).await.unwrap();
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
            kms,
            writer,
            admin,
            updater,
            tenant,
            owner,
            _keys: keys,
        })
    }

    pub fn resources(&self) -> &DomainPool {
        self.domains.pool(&DomainId::Resources)
    }

    pub fn owner(&self) -> Principal {
        Principal::User {
            id: self.owner.into_uuid(),
            session: None,
        }
    }

    /// A write by the system, which no fence stops.
    pub async fn system<T, F>(&self, f: F) -> T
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

    pub async fn create(&self, type_name: &'static str, parent: Option<ResourceId>) -> ResourceId {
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

    /// Another user, past the first sign-in.
    pub async fn user(&mut self, login: &str, kind: UserKind) -> UserId {
        let user = NewUser {
            login: login.into(),
            kind,
            display_name: None,
        };
        let user = self.admin.create_user(self.tenant, user).await.unwrap();
        drain(&mut self.updater).await;
        let activate = self.domains.pool(&DomainId::Authz).transaction(|tx| {
            Box::pin(async move {
                sqlx::query("UPDATE proj_principals SET status = 'active'")
                    .execute(tx.conn())
                    .await?;
                Ok(())
            })
        });
        activate.await.unwrap();
        user.user_id
    }

    pub async fn trash(&self, resource: ResourceId) {
        self.system(move |tx, ctx| {
            Box::pin(async move { hierarchy::trash(tx, &ctx, resource, None).await })
        })
        .await;
    }

    pub async fn relocate(&self, resource: ResourceId, to: ResourceId) {
        self.system(move |tx, ctx| {
            Box::pin(async move { hierarchy::move_to(tx, &ctx, resource, to, None).await })
        })
        .await;
    }
}

pub fn source(domains: &TestDomains, cluster_id: Uuid, domain: DomainId) -> SourceDomain {
    SourceDomain {
        pool: domains.pool(&domain).clone(),
        cluster_id,
        domain,
    }
}

pub async fn drain(updater: &mut Updater) {
    loop {
        let cycle = updater.cycle(PLENTY).await.unwrap();
        if cycle.applied == 0 && !cycle.more {
            return;
        }
    }
}

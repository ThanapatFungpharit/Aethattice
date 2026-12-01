//! Shared harness for resources-domain DB tests: leased pool databases (operations + resources),
//! migrations, the fixture type mirror (contract OP-1) and small helpers.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]

use cs_common::id::{PrincipalId, ResourceId, TenantId};
use cs_common::idempotency::IdempotencyKey;
use cs_common::vector::DomainId;
use cs_db::DomainPool;
use cs_db::migrate::{Migrator, common_migrations};
use cs_db::testing::TestDomains;
use cs_ops::saga::{CrashHook, SagaExecutor};
use cs_resources::fence::{FenceEntry, ResourceFence};
use cs_resources::routing::Router;
use cs_resources::types::{ContentBinding, TypeInfo, TypeMirror};
use cs_resources::{
    CreateRequest, Created, CreationSaga, Resource, ResourceError, ResourceService,
    ResourcesPolicy, SpaceKind, WriteCtx,
};
use std::collections::BTreeMap;
use std::sync::Arc;

pub const OPS: DomainId = DomainId::Operations;
pub const RES: DomainId = DomainId::Resources;
pub const FOLDER: &str = "devfixture.folder";
pub const ITEM: &str = "devfixture.item";
pub const BLOB: &str = "devfixture.blob";

pub struct Env {
    pub t: TestDomains,
    pub svc: ResourceService,
    pub exec: SagaExecutor,
    pub tenant: TenantId,
    pub actor: PrincipalId,
    pub policy: ResourcesPolicy,
    pub router: Router,
}

pub fn ty(
    name: &str,
    container: bool,
    accepts: &[&str],
    trashable: bool,
    b: ContentBinding,
) -> TypeInfo {
    TypeInfo {
        type_name: name.to_owned(),
        container,
        accepts: accepts.iter().map(|s| (*s).to_owned()).collect(),
        trashable,
        content_binding: b,
        source_version: 1,
        relations: if name == "core.tenant" {
            vec!["admin".into(), "auditor".into(), "support".into()]
        } else {
            [
                "owner",
                "manager",
                "editor",
                "commenter",
                "viewer",
                "tenant",
                "parent",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
        },
    }
}

impl Env {
    pub async fn new() -> Option<Self> {
        Self::with_policy(ResourcesPolicy::default()).await
    }

    pub async fn with_policy(policy: ResourcesPolicy) -> Option<Self> {
        let t = TestDomains::create(&[OPS, RES]).await?;
        let common = common_migrations().unwrap();
        Migrator::run(
            t.pool(&OPS),
            &common.clone().merge(cs_ops::migrations().unwrap()).unwrap(),
        )
        .await
        .unwrap();
        Migrator::run(
            t.pool(&RES),
            &common.merge(cs_resources::migrations().unwrap()).unwrap(),
        )
        .await
        .unwrap();
        let pool = t.pool(&RES).clone();
        for info in [
            ty("core.tenant", false, &[], false, ContentBinding::None),
            ty(
                "core.space",
                true,
                &[FOLDER, ITEM, BLOB],
                true,
                ContentBinding::None,
            ),
            ty(
                FOLDER,
                true,
                &[FOLDER, ITEM, BLOB],
                true,
                ContentBinding::None,
            ),
            ty(ITEM, false, &[], true, ContentBinding::None),
            ty(BLOB, false, &[], true, ContentBinding::Object),
        ] {
            TypeMirror::apply(&pool, &info).await.unwrap();
        }
        let svc = ResourceService::new(pool, policy).unwrap();
        let router = Router::new();
        let exec = Self::make_exec(&t, policy, &router, None);
        Some(Self {
            t,
            svc,
            exec,
            tenant: TenantId::generate().unwrap(),
            actor: PrincipalId::generate().unwrap(),
            policy,
            router,
        })
    }

    /// Use `router` (routing verifier, split trigger) for the service and the creation saga.
    pub fn with_router(mut self, router: Router) -> Self {
        self.svc = self.svc.clone().with_router(router.clone());
        self.exec = Self::make_exec(&self.t, self.policy, &router, None);
        self.router = router;
        self
    }

    fn make_exec(
        t: &TestDomains,
        policy: ResourcesPolicy,
        router: &Router,
        crash: Option<CrashHook>,
    ) -> SagaExecutor {
        let mut pools = BTreeMap::new();
        pools.insert(RES, t.pool(&RES).clone());
        let mut e = SagaExecutor::new(t.pool(&OPS).clone(), pools).with_max_forward_attempts(3);
        e.register(Arc::new(CreationSaga::with_router(policy, router.clone())))
            .unwrap();
        match crash {
            Some(h) => e.with_crash_hook(h),
            None => e,
        }
    }

    pub fn exec_with(&self, crash: Option<CrashHook>) -> SagaExecutor {
        Self::make_exec(&self.t, self.policy, &self.router, crash)
    }

    pub fn pool(&self) -> &DomainPool {
        self.t.pool(&RES)
    }

    pub fn ctx(&self) -> WriteCtx {
        WriteCtx {
            tenant: self.tenant,
            actor: self.actor,
        }
    }

    pub async fn cleanup(self) {
        self.t.cleanup().await;
    }

    /// Fence over the current rows of `ids` and of all their ancestors (what an ADS decision
    /// walking `parent->` would have depended on).
    pub async fn fence(&self, ids: &[ResourceId]) -> ResourceFence {
        let mut entries = Vec::new();
        for id in ids {
            let mut cur = Some(*id);
            while let Some(c) = cur {
                let r = self.svc.get_raw(self.tenant, c).await.unwrap().unwrap();
                entries.push(FenceEntry::from(&r));
                cur = r.parent_id;
            }
        }
        ResourceFence::new(entries)
    }

    pub async fn create(
        &self,
        type_name: &str,
        parent: Option<ResourceId>,
        name: &str,
    ) -> Result<Created, ResourceError> {
        let fence = match parent {
            Some(p) => self.fence(&[p]).await,
            None => ResourceFence::system(),
        };
        self.create_with(&self.exec, type_name, parent, name, &key(), &fence)
            .await
    }

    pub async fn create_with(
        &self,
        exec: &SagaExecutor,
        type_name: &str,
        parent: Option<ResourceId>,
        name: &str,
        k: &IdempotencyKey,
        fence: &ResourceFence,
    ) -> Result<Created, ResourceError> {
        let req = CreateRequest {
            type_name: type_name.to_owned(),
            parent_id: parent,
            name: name.to_owned(),
            space_kind: (type_name == "core.space").then_some(SpaceKind::Shared),
            owner_id: None,
            metadata: None,
            resource_id: None,
        };
        let digest = *blake3::hash(format!("{type_name}/{parent:?}/{name}").as_bytes()).as_bytes();
        self.svc
            .create(exec, &self.ctx(), &req, k, digest, fence)
            .await
    }

    /// Explicit purge whose per-batch re-authorization returns a fresh fence over the root.
    pub async fn purge(&self, id: ResourceId) -> Result<cs_resources::PurgeReport, ResourceError> {
        let reauth = || -> futures::future::BoxFuture<'_, Result<ResourceFence, ResourceError>> {
            Box::pin(async move { Ok(self.fence(&[id]).await) })
        };
        self.svc.purge(&self.ctx(), id, &reauth).await
    }

    pub async fn space(&self, name: &str) -> Resource {
        self.create("core.space", None, name)
            .await
            .unwrap()
            .resource
    }

    pub async fn folder(&self, parent: ResourceId, name: &str) -> Resource {
        self.create(FOLDER, Some(parent), name)
            .await
            .unwrap()
            .resource
    }

    pub async fn item(&self, parent: ResourceId, name: &str) -> Resource {
        self.create(ITEM, Some(parent), name)
            .await
            .unwrap()
            .resource
    }

    pub async fn get(&self, id: ResourceId) -> Resource {
        self.svc.get_raw(self.tenant, id).await.unwrap().unwrap()
    }

    pub async fn scalar(&self, sql: &str) -> i64 {
        scalar(self.pool(), sql).await
    }

    pub async fn exec_sql(&self, sql: &str) {
        let sql = Arc::new(sql.to_owned());
        self.pool()
            .transaction(move |tx| {
                let sql = sql.clone();
                Box::pin(async move {
                    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.as_str().to_owned()))
                        .execute(tx.conn())
                        .await?;
                    Ok(())
                })
            })
            .await
            .unwrap();
    }

    /// Journal operations of `id`, in sequence order.
    pub async fn journal_ops(&self, id: ResourceId) -> Vec<String> {
        let (t, id) = (self.tenant, id);
        self.pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_scalar(
                        "SELECT operation FROM journal_entries WHERE tenant_id = $1 AND resource_id = $2 ORDER BY sequence",
                    )
                    .bind(t.as_uuid())
                    .bind(id.as_uuid())
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await
            .unwrap()
    }

    /// Outbox event types with `partition_key = id`, in (partition, sequence) order.
    pub async fn events(&self, id: ResourceId) -> Vec<String> {
        let (t, id) = (self.tenant, id);
        self.pool()
            .transaction(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_scalar(
                        "SELECT event_type FROM outbox WHERE tenant_id = $1 AND partition_key = $2 ORDER BY sequence",
                    )
                    .bind(t.as_uuid())
                    .bind(id.as_uuid())
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await
            .unwrap()
    }

    pub async fn journal_count(&self) -> i64 {
        self.scalar(&format!(
            "SELECT count(*) FROM journal_entries WHERE tenant_id = '{}'",
            self.tenant
        ))
        .await
    }

    pub async fn outbox_count(&self) -> i64 {
        self.scalar(&format!(
            "SELECT count(*) FROM outbox WHERE tenant_id = '{}'",
            self.tenant
        ))
        .await
    }

    /// Depth of `id` derived by walking parents.
    pub async fn walk_depth(&self, id: ResourceId) -> usize {
        let mut d = 0;
        let mut cur = self.get(id).await.parent_id;
        while let Some(p) = cur {
            d += 1;
            assert!(d <= 300, "cycle or runaway chain at {id}");
            cur = self.get(p).await.parent_id;
        }
        d
    }
}

pub async fn scalar(pool: &DomainPool, sql: &str) -> i64 {
    let sql = Arc::new(sql.to_owned());
    pool.transaction(move |tx| {
        let sql = sql.clone();
        Box::pin(async move {
            Ok(
                sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql.as_str().to_owned()))
                    .fetch_one(tx.conn())
                    .await?,
            )
        })
    })
    .await
    .unwrap()
}

pub fn key() -> IdempotencyKey {
    IdempotencyKey::parse(&cs_common::id::new_v7().unwrap().to_string()).unwrap()
}

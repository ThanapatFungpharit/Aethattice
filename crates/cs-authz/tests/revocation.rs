//! Slice B3 DB tests: projector, rebuild, reconciler, revocation feed, heartbeat, API-node
//! consumer, decision caches and the source-head barrier (M2 contract §6.1, §6.2, §6.5–§6.8).
//!
//! Each test leases one database per domain (authz, resources, identity). Source events are
//! written with the real payload types of `cs-resources` and `cs-identity` (TL ruling rev 7
//! Q2), and the authoritative rows they describe are written in the same source transaction,
//! so rebuilds and the reconciler see consistent data.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::result_large_err,
    clippy::too_many_arguments
)]

use cs_authz::ads::{Ads, Consistency, PROJECTION_BEHIND, PROJECTION_REBUILDING};
use cs_authz::cache::{CacheKey, DecisionCache, ValkeyTier};
use cs_authz::consumer::{
    ConsumerConfig, REVOCATION_STALE, RecordListener, RevocationConsumer, StaleReason,
};
use cs_authz::feed::{self, Affected, RecordKind, RecordSpec};
use cs_authz::gate::AuthzGate;
use cs_authz::heads::OutboxSourceHeads;
use cs_authz::heartbeat::{self, Publisher};
use cs_authz::policy::AuthzPolicy;
use cs_authz::principal::Principal;
use cs_authz::projector::{
    PartitionOutcome, Projector, ProjectorConfig, SourceClusters, SourceDomain,
};
use cs_authz::registry::Registry;
use cs_authz::tokens::{ArtifactSigner, ContextIssuer};
use cs_authz::worker::{self, WorkerIntervals};
use cs_common::error::{Error, ErrorCode};
use cs_common::id::{GroupId, ResourceId, TenantId, UserId};
use cs_common::vector::DomainId;
use cs_crypto::SigningKey;
use cs_crypto::sig::{KeyId, LocalSigner};
use cs_db::DomainPool;
use cs_db::migrate::{MigrationSet, Migrator, common_migrations};
use cs_db::outbox::{NewEvent, Outbox};
use cs_db::testing::TestDomains;
use cs_identity::admin::{IdentityAdmin, Member, NewUser, UserKind};
use cs_identity::events as idev;
use cs_kms::LocalSoftwareKms;
use cs_resources::events as rev;
use cs_resources::model::{JournalPosition, ResourceState};
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// Each domain on its own cluster (M2 contract rev 10, §18.1).
const AC: Uuid = Uuid::from_bytes([0xa1; 16]);
const RC: Uuid = Uuid::from_bytes([0xb2; 16]);
const IC: Uuid = Uuid::from_bytes([0xc3; 16]);
const AZ: DomainId = DomainId::Authz;
const RS: DomainId = DomainId::Resources;
const ID: DomainId = DomainId::Identity;
const AUD: &str = "https://api.example.test";
const S: Duration = Duration::from_millis(2_000);

fn set(d: &DomainId) -> MigrationSet {
    let c = common_migrations().unwrap();
    match d {
        DomainId::Authz => c.merge(cs_authz::migrations().unwrap()).unwrap(),
        DomainId::Resources => c.merge(cs_resources::migrations().unwrap()).unwrap(),
        _ => c.merge(cs_identity::migrations().unwrap()).unwrap(),
    }
}

/// One API node: consumer, cache and gate.
struct Node {
    consumer: Arc<RevocationConsumer>,
    cache: Arc<DecisionCache>,
    gate: AuthzGate,
    heads: Arc<OutboxSourceHeads>,
}

struct Env {
    t: TestDomains,
    az: DomainPool,
    rs: DomainPool,
    id: DomainPool,
    _kms_dir: tempfile::TempDir,
    signer: ArtifactSigner,
    projector: Projector,
    publisher: Publisher,
    admin: IdentityAdmin,
    tenant: TenantId,
    space: ResourceId,
}

fn ctx_signer() -> ArtifactSigner {
    let kid = KeyId::new("consistency", 1).unwrap();
    ArtifactSigner {
        key_id: kid.clone(),
        signer: Arc::new(LocalSigner::new(kid, SigningKey::from_bytes(&[9; 32]))),
    }
}

fn policy() -> AuthzPolicy {
    AuthzPolicy {
        ads_wait_ms: 300,
        ..AuthzPolicy::default()
    }
}

async fn setup() -> Option<Env> {
    let t = TestDomains::create(&[AZ, RS, ID]).await?;
    for d in [AZ, RS, ID] {
        Migrator::run(t.pool(&d), &set(&d)).await.unwrap();
    }
    let az = t.pool(&AZ).clone();
    let rs = t.pool(&RS).clone();
    let id = t.pool(&ID).clone();
    let reg = Registry::new(az.clone(), AC);
    reg.register_core().await.unwrap();
    reg.register_dev_fixtures(true).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let kms = LocalSoftwareKms::init(&dir.path().join("root.key"), None).unwrap();
    let signer = cs_authz::signing::load_feed_signer(&az, &kms)
        .await
        .unwrap();
    // A second load returns the same key (unwrapped from the stored wrapped seed).
    let again = cs_authz::signing::load_feed_signer(&az, &kms)
        .await
        .unwrap();
    assert_eq!(signer.key_id, again.key_id);
    let projector = Projector::new(
        az.clone(),
        rs.clone(),
        id.clone(),
        SourceClusters {
            resources: RC,
            identity: IC,
        },
        signer.clone(),
        ProjectorConfig::default(),
    )
    .unwrap();
    let publisher = Publisher::new(az.clone(), signer.clone(), "https://worker.test").unwrap();
    let admin = IdentityAdmin::new(id.clone()).unwrap();
    let tenant = admin.create_tenant("Acme").await.unwrap().tenant_id;
    let mut env = Env {
        t,
        az,
        rs,
        id,
        _kms_dir: dir,
        signer,
        projector,
        publisher,
        admin,
        tenant,
        space: ResourceId::generate().unwrap(),
    };
    env.space = env.create(None, "core.space", None).await;
    Some(env)
}

#[derive(Serialize, Clone)]
struct SessionRevoked {
    tenant_id: TenantId,
    session_id: Uuid,
    user_id: UserId,
    generation: i64,
    reason: &'static str,
}

#[derive(Serialize, Clone)]
struct CredentialsChanged {
    tenant_id: TenantId,
    user_id: UserId,
    method: &'static str,
    reason: &'static str,
}

fn user_tuple(rel: &str, u: UserId, exp_us: Option<i64>) -> rev::RelationTuple {
    rev::RelationTuple {
        relation: rel.into(),
        subject: rev::TupleSubject {
            kind: rev::SubjectKind::User,
            id: u.into_uuid(),
            relation: String::new(),
        },
        share_id: None,
        expires_at_us: exp_us,
    }
}

fn group_tuple(rel: &str, g: GroupId) -> rev::RelationTuple {
    rev::RelationTuple {
        relation: rel.into(),
        subject: rev::TupleSubject {
            kind: rev::SubjectKind::Group,
            id: g.into_uuid(),
            relation: "member".into(),
        },
        share_id: None,
        expires_at_us: None,
    }
}

impl Env {
    fn tid(&self) -> Uuid {
        *self.tenant.as_uuid()
    }

    fn node(&self, staleness: Duration, valkey: Option<&str>) -> Node {
        let consumer = Arc::new(RevocationConsumer::new(
            self.az.clone(),
            ConsumerConfig {
                staleness,
                poll: Duration::from_millis(50),
            },
        ));
        let cache = DecisionCache::new(
            consumer.clone(),
            valkey.map(|u| ValkeyTier::new(u).unwrap()),
            1000,
            60,
        );
        let heads = Arc::new(OutboxSourceHeads::new(
            self.rs.clone(),
            self.id.clone(),
            RC,
            IC,
        ));
        let ads = Ads::new(
            self.az.clone(),
            policy(),
            heads.clone(),
            ContextIssuer {
                iss: "https://issuer.test".into(),
                signer: ctx_signer(),
            },
        )
        .unwrap();
        let gate = AuthzGate::new(ads, consumer.clone(), cache.clone());
        Node {
            consumer,
            cache,
            gate,
            heads,
        }
    }

    /// Project everything, publish a heartbeat.
    async fn settle(&self) {
        self.projector.run_once().await.unwrap();
        self.projector.run_once().await.unwrap();
        self.publisher.publish_once().await.unwrap();
    }

    async fn rs_tx<F>(&self, f: F)
    where
        F: for<'c> Fn(&'c mut cs_db::DomainTx) -> cs_db::TxFuture<'c, ()> + Send + Sync,
    {
        self.rs.transaction(f).await.unwrap();
    }

    /// Create a resource (row + relation tuples + `resource.created` v2).
    async fn create(
        &self,
        parent: Option<ResourceId>,
        ty: &str,
        owner: Option<UserId>,
    ) -> ResourceId {
        let rid = ResourceId::generate().unwrap();
        let space = match parent {
            None => rid,
            Some(_) => self.space,
        };
        let tuples: Vec<rev::RelationTuple> = owner
            .map(|o| vec![user_tuple("owner", o, None)])
            .unwrap_or_default();
        let ev = rev::ResourceCreatedV2 {
            tenant_id: self.tenant,
            resource_id: rid,
            actor: None,
            journal: JournalPosition {
                routing_generation: 1,
                shard: 0,
                sequence: 1,
            },
            resource: summary(ty, space, parent, ResourceState::Active, 1, 1, true),
            initial_tuples: tuples.clone(),
        };
        let tid = self.tid();
        let ty = ty.to_owned();
        self.rs_tx(move |tx| {
            let ev = ev.clone();
            let ty = ty.clone();
            let tuples = tuples.clone();
            Box::pin(async move {
                sqlx::query(
                    "INSERT INTO resources (tenant_id, resource_id, type_name, space_id, parent_id, name, name_key, \
                       creator_id, space_kind, state, content_kind, depth, journal_shard, journal_seq, routing_generation, version) \
                     VALUES ($1, $2, $3, $4, $5, 'n', '\\x6e', $6, $7, 'active', 'none', $8, 0, 1, 1, 1)",
                )
                .bind(tid)
                .bind(rid.as_uuid())
                .bind(&ty)
                .bind(ev.resource.space_id.as_uuid())
                .bind(parent.map(|p| p.into_uuid()))
                .bind(Uuid::nil())
                .bind((ty == "core.space").then_some("shared"))
                .bind(i16::from(parent.is_some()))
                .execute(tx.conn())
                .await?;
                insert_tuples(tx, tid, rid.into_uuid(), &tuples).await?;
                Outbox::append(
                    tx,
                    NewEvent {
                        tenant_id: Some(ev.tenant_id),
                        event_type: rev::RESOURCE_CREATED,
                        event_version: rev::RESOURCE_CREATED_V2,
                        partition_key: rid.into_uuid(),
                        payload: &ev,
                    },
                )
                .await?;
                Ok(())
            })
        })
        .await;
        rid
    }

    /// Add or remove tuples with a share event (`share.created` / `share.revoked` / …).
    async fn share(
        &self,
        r: ResourceId,
        event: &'static str,
        added: Vec<rev::RelationTuple>,
        removed: Vec<rev::RelationTuple>,
    ) {
        let tid = self.tid();
        let tenant = self.tenant;
        self.rs_tx(move |tx| {
            let added = added.clone();
            let removed = removed.clone();
            Box::pin(async move {
                let acl: i64 = sqlx::query_scalar(
                    "UPDATE resources SET acl_version = acl_version + 1, version = version + 1 \
                     WHERE tenant_id = $1 AND resource_id = $2 RETURNING acl_version",
                )
                .bind(tid)
                .bind(r.as_uuid())
                .fetch_one(tx.conn())
                .await?;
                delete_tuples(tx, tid, r.into_uuid(), &removed).await?;
                insert_tuples(tx, tid, r.into_uuid(), &added).await?;
                let subject = added
                    .first()
                    .or(removed.first())
                    .map(|t| t.subject.clone())
                    .unwrap();
                let ev = rev::ShareEvent {
                    tenant_id: tenant,
                    resource_id: r,
                    share_id: Uuid::from_bytes([1; 16]),
                    actor: None,
                    journal: None,
                    role: "viewer".into(),
                    subject,
                    state: rev::ShareState::Active,
                    expires_at_us: None,
                    acl_version: acl,
                    added,
                    removed,
                };
                Outbox::append(
                    tx,
                    NewEvent {
                        tenant_id: Some(tenant),
                        event_type: event,
                        event_version: rev::SHARING_EVENT_VERSION,
                        partition_key: r.into_uuid(),
                        payload: &ev,
                    },
                )
                .await?;
                Ok(())
            })
        })
        .await;
    }

    /// A lifecycle event (moved, trashed, purged, inherit_changed, acl_changed) on `r`.
    async fn lifecycle(
        &self,
        r: ResourceId,
        ty: &str,
        parent: Option<ResourceId>,
        event: &'static str,
    ) {
        let tid = self.tid();
        let tenant = self.tenant;
        let space = self.space;
        let ty = ty.to_owned();
        self.rs_tx(move |tx| {
            let ty = ty.clone();
            Box::pin(async move {
                let (state, sql) = match event {
                    rev::RESOURCE_TRASHED => (
                        ResourceState::Trashed,
                        "UPDATE resources SET state = 'trashed', trashed_at = now(), trashed_by = 'system:purge', \
                           generation = generation + 1, version = version + 1 WHERE tenant_id = $1 AND resource_id = $2 \
                         RETURNING generation, acl_version, inherit",
                    ),
                    rev::RESOURCE_PURGED => (
                        ResourceState::Purged,
                        "UPDATE resources SET state = 'purged', generation = generation + 1, version = version + 1 \
                         WHERE tenant_id = $1 AND resource_id = $2 RETURNING generation, acl_version, inherit",
                    ),
                    rev::RESOURCE_INHERIT_CHANGED => (
                        ResourceState::Active,
                        "UPDATE resources SET inherit = NOT inherit, generation = generation + 1, acl_version = acl_version + 1, \
                           version = version + 1 WHERE tenant_id = $1 AND resource_id = $2 RETURNING generation, acl_version, inherit",
                    ),
                    rev::RESOURCE_ACL_CHANGED => (
                        ResourceState::Active,
                        "UPDATE resources SET acl_version = acl_version + 1, version = version + 1 \
                         WHERE tenant_id = $1 AND resource_id = $2 RETURNING generation, acl_version, inherit",
                    ),
                    _ => (
                        ResourceState::Active,
                        "UPDATE resources SET generation = generation + 1, version = version + 1 \
                         WHERE tenant_id = $1 AND resource_id = $2 RETURNING generation, acl_version, inherit",
                    ),
                };
                let (generation, acl, inherit): (i64, i64, bool) = sqlx::query_as(sql)
                    .bind(tid)
                    .bind(r.as_uuid())
                    .fetch_one(tx.conn())
                    .await?;
                if event == rev::RESOURCE_PURGED {
                    sqlx::query("DELETE FROM relation_tuples WHERE tenant_id = $1 AND resource_id = $2")
                        .bind(tid)
                        .bind(r.as_uuid())
                        .execute(tx.conn())
                        .await?;
                }
                let mut s = summary(&ty, space, parent, state, acl, generation, inherit);
                s.version = 2;
                let journal = JournalPosition {
                    routing_generation: 1,
                    shard: 0,
                    sequence: 2,
                };
                match event {
                    rev::RESOURCE_INHERIT_CHANGED => {
                        let ev = rev::InheritChanged {
                            tenant_id: tenant,
                            resource_id: r,
                            actor: None,
                            journal,
                            resource: s,
                            inherit,
                        };
                        append(tx, tenant, event, 1, r.into_uuid(), &ev).await
                    }
                    rev::RESOURCE_ACL_CHANGED => {
                        let ev = rev::AclChanged {
                            tenant_id: tenant,
                            resource_id: r,
                            actor: None,
                            journal,
                            resource: s,
                            added: vec![],
                            removed: vec![],
                        };
                        append(tx, tenant, event, 1, r.into_uuid(), &ev).await
                    }
                    _ => {
                        let change = match event {
                            rev::RESOURCE_TRASHED => rev::ResourceChange::Trashed { by_system: true },
                            rev::RESOURCE_PURGED => rev::ResourceChange::Purged,
                            _ => rev::ResourceChange::Moved {
                                old_parent: parent,
                                new_parent: parent.unwrap_or(space),
                                old_space: space,
                                new_space: space,
                                new_generation: generation,
                            },
                        };
                        let ev = rev::ResourceEvent {
                            tenant_id: tenant,
                            resource_id: r,
                            actor: None,
                            journal,
                            resource: s,
                            change,
                        };
                        append(tx, tenant, event, 1, r.into_uuid(), &ev).await
                    }
                }
            })
        })
        .await;
    }

    async fn id_event<T: Serialize + Clone + Send + Sync + 'static>(
        &self,
        event: &'static str,
        key: Uuid,
        payload: &T,
        status: Option<(UserId, &'static str)>,
    ) {
        let payload = payload.clone();
        let tenant = self.tenant;
        self.id
            .transaction(move |tx| {
                let payload = payload.clone();
                Box::pin(async move {
                    if let Some((u, s)) = status {
                        sqlx::query("UPDATE users SET status = $3, version = version + 1 WHERE tenant_id = $1 AND user_id = $2")
                            .bind(tenant.as_uuid())
                            .bind(u.as_uuid())
                            .bind(s)
                            .execute(tx.conn())
                            .await?;
                    }
                    append(tx, tenant, event, 1, key, &payload).await
                })
            })
            .await
            .unwrap();
    }

    /// Create an active member user.
    async fn user(&self, login: &str) -> UserId {
        let u = self
            .admin
            .create_user(
                self.tenant,
                NewUser {
                    login: login.into(),
                    kind: UserKind::Member,
                    display_name: None,
                },
            )
            .await
            .unwrap()
            .user_id;
        let p = idev::UserEnabled {
            tenant_id: self.tenant,
            user_id: u,
            status: "active".into(),
            version: 2,
            via: "test".into(),
        };
        self.id_event(idev::USER_ENABLED, u.into_uuid(), &p, Some((u, "active")))
            .await;
        u
    }

    async fn allowed(&self, n: &Node, u: UserId, r: ResourceId, perm: &str) -> Result<bool, Error> {
        n.gate
            .check(
                self.tenant,
                Principal::User(u),
                r,
                perm,
                Consistency::default(),
                AUD,
            )
            .await
            .map(|(d, _)| d.allow)
    }

    async fn scalar(&self, sql: &'static str) -> i64 {
        let tid = self.tid();
        self.az
            .transaction(move |tx| {
                Box::pin(async move {
                    let v: i64 = sqlx::query_scalar(sql)
                        .bind(tid)
                        .fetch_one(tx.conn())
                        .await?;
                    Ok(v)
                })
            })
            .await
            .unwrap()
    }

    async fn feed_kinds(&self) -> Vec<(i64, String)> {
        let tid = self.tid();
        self.az
            .transaction(move |tx| {
                Box::pin(async move {
                    let v: Vec<(i64, String)> = sqlx::query_as(
                        "SELECT tenant_seq, kind FROM revocation_feed WHERE tenant_id = $1 ORDER BY tenant_seq",
                    )
                    .bind(tid)
                    .fetch_all(tx.conn())
                    .await?;
                    Ok(v)
                })
            })
            .await
            .unwrap()
    }

    async fn az_exec(&self, sql: String) {
        self.az
            .transaction(move |tx| {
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
}

async fn append<T: Serialize + ?Sized + Sync>(
    tx: &mut cs_db::DomainTx,
    tenant: TenantId,
    event: &str,
    version: i32,
    key: Uuid,
    payload: &T,
) -> Result<(), cs_db::DbError> {
    Outbox::append(
        tx,
        NewEvent {
            tenant_id: Some(tenant),
            event_type: event,
            event_version: version,
            partition_key: key,
            payload,
        },
    )
    .await?;
    Ok(())
}

async fn insert_tuples(
    tx: &mut cs_db::DomainTx,
    tid: Uuid,
    rid: Uuid,
    tuples: &[rev::RelationTuple],
) -> Result<(), cs_db::DbError> {
    for t in tuples {
        sqlx::query(
            "INSERT INTO relation_tuples (tenant_id, resource_id, relation, subject_kind, subject_id, subject_relation, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $7::bigint IS NULL THEN NULL ELSE to_timestamp($7::bigint / 1000000.0) END)",
        )
        .bind(tid)
        .bind(rid)
        .bind(&t.relation)
        .bind(t.subject.kind.as_str())
        .bind(t.subject.id)
        .bind(&t.subject.relation)
        .bind(t.expires_at_us)
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}

async fn delete_tuples(
    tx: &mut cs_db::DomainTx,
    tid: Uuid,
    rid: Uuid,
    tuples: &[rev::RelationTuple],
) -> Result<(), cs_db::DbError> {
    for t in tuples {
        sqlx::query(
            "DELETE FROM relation_tuples WHERE tenant_id = $1 AND resource_id = $2 AND relation = $3 \
               AND subject_kind = $4 AND subject_id = $5 AND subject_relation = $6",
        )
        .bind(tid)
        .bind(rid)
        .bind(&t.relation)
        .bind(t.subject.kind.as_str())
        .bind(t.subject.id)
        .bind(&t.subject.relation)
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}

fn summary(
    ty: &str,
    space: ResourceId,
    parent: Option<ResourceId>,
    state: ResourceState,
    acl: i64,
    generation: i64,
    inherit: bool,
) -> rev::ResourceSummary {
    rev::ResourceSummary {
        type_name: ty.into(),
        space_id: space,
        parent_id: parent,
        name: "n".into(),
        owner_id: None,
        state,
        acl_version: acl,
        generation,
        inherit,
        version: 1,
    }
}

fn has_code(e: &Error, code: &str) -> bool {
    e.field_errors().iter().any(|f| f.code == code)
}

async fn wait_fresh(n: &Node, env: &Env) {
    let start = Instant::now();
    while !n.consumer.is_fresh() {
        env.publisher.publish_once().await.unwrap();
        n.consumer.poll_once().await.unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{:?}",
            n.consumer.staleness()
        );
    }
}

// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn projector_orders_is_idempotent_and_stalls_on_gap_and_unknown_events() {
    let Some(env) = setup().await else { return };
    let alice = env.user("alice").await;
    let folder = env
        .create(Some(env.space), "devfixture.folder", Some(alice))
        .await;
    // Two concurrent projectors: CAS on positions, nothing applied twice.
    // A second, independent worker.
    let p2 = Projector::new(
        env.az.clone(),
        env.rs.clone(),
        env.id.clone(),
        SourceClusters {
            resources: RC,
            identity: IC,
        },
        env.signer.clone(),
        ProjectorConfig::default(),
    )
    .unwrap();
    let (a, b) = tokio::join!(env.projector.run_once(), p2.run_once());
    a.unwrap();
    b.unwrap();
    env.projector.run_once().await.unwrap();
    let n = env.node(S, None);
    wait_fresh(&n, &env).await;
    assert!(env.allowed(&n, alice, folder, "edit").await.unwrap());
    // Idempotent: another pass applies nothing.
    let rep = env.projector.run_once().await.unwrap();
    assert_eq!(rep.applied, 0);
    // Positions equal the outbox heads.
    let heads = Outbox::heads(&env.rs, env.tid()).await.unwrap();
    for (p, h) in heads {
        let tid = env.tid();
        let applied: i64 = env
            .az
            .transaction(move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_scalar::<_, i64>(
                        "SELECT applied_position FROM source_positions WHERE tenant_id = $1 AND source_domain = 'resources' AND partition = $2",
                    )
                    .bind(tid)
                    .bind(p)
                    .fetch_one(tx.conn())
                    .await?)
                })
            })
            .await
            .unwrap();
        assert_eq!(applied, h);
    }
    // Gap: two events on one resource, the first one lost → stall, never skip.
    let bob = env.user("bob").await;
    env.projector.run_once().await.unwrap();
    env.share(
        folder,
        rev::SHARE_CREATED,
        vec![user_tuple("viewer", bob, None)],
        vec![],
    )
    .await;
    env.share(
        folder,
        rev::SHARE_REVOKED,
        vec![],
        vec![user_tuple("viewer", bob, None)],
    )
    .await;
    let p = Outbox::partition_for(&folder.into_uuid());
    let head = Outbox::heads(&env.rs, env.tid())
        .await
        .unwrap()
        .into_iter()
        .find(|(q, _)| *q == p)
        .unwrap()
        .1;
    let tid = env.tid();
    env.rs
        .transaction(move |tx| {
            Box::pin(async move {
                sqlx::query(
                    "DELETE FROM outbox WHERE tenant_id = $1 AND partition = $2 AND sequence = $3",
                )
                .bind(tid)
                .bind(p)
                .bind(head - 1)
                .execute(tx.conn())
                .await?;
                Ok(())
            })
        })
        .await
        .unwrap();
    let out = env
        .projector
        .project_partition(env.tenant, SourceDomain::Resources, p)
        .await
        .unwrap();
    assert!(
        matches!(&out, PartitionOutcome::Stalled { position, reason } if *position == head - 2 && reason.contains("gap")),
        "{out:?}"
    );
    assert_eq!(
        env.scalar("SELECT count(*) FROM projector_stalls WHERE tenant_id = $1")
            .await,
        1
    );
    // The share never reached the projection and the partition did not advance.
    let rep = env.projector.run_once().await.unwrap();
    assert_eq!(rep.stalled.len(), 1);
    // Unknown event type on another resource: stall too.
    let other = env.create(Some(env.space), "devfixture.item", None).await;
    env.projector.run_once().await.unwrap();
    let tenant = env.tenant;
    env.rs
        .transaction(move |tx| {
            Box::pin(async move {
                append(
                    tx,
                    tenant,
                    "resource.teleported",
                    1,
                    other.into_uuid(),
                    &1u8,
                )
                .await
            })
        })
        .await
        .unwrap();
    let q = Outbox::partition_for(&other.into_uuid());
    if q != p {
        let out = env
            .projector
            .project_partition(env.tenant, SourceDomain::Resources, q)
            .await
            .unwrap();
        assert!(
            matches!(&out, PartitionOutcome::Stalled { reason, .. } if reason.contains("unknown resources event type")),
            "{out:?}"
        );
    }
    env.t.cleanup().await;
}

#[tokio::test]
async fn crash_between_source_read_and_authz_commit_applies_exactly_once() {
    let Some(env) = setup().await else { return };
    let alice = env.user("alice").await;
    let folder = env
        .create(Some(env.space), "devfixture.folder", Some(alice))
        .await;
    env.projector.run_once().await.unwrap();
    let bob = env.user("bob").await;
    env.projector.run_once().await.unwrap();
    env.share(
        folder,
        rev::SHARE_CREATED,
        vec![user_tuple("viewer", bob, None)],
        vec![],
    )
    .await;
    env.share(
        folder,
        rev::SHARE_REVOKED,
        vec![],
        vec![user_tuple("viewer", bob, None)],
    )
    .await;
    let feed_before = env.feed_kinds().await.len();
    env.projector
        .hooks()
        .fail_before_commit
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(env.projector.run_once().await.is_err());
    // Nothing committed: no record, no tuple.
    assert_eq!(env.feed_kinds().await.len(), feed_before);
    assert_eq!(
        env.scalar("SELECT count(*) FROM proj_tuples WHERE tenant_id = $1 AND relation = 'viewer'")
            .await,
        0
    );
    env.projector
        .hooks()
        .fail_before_commit
        .store(false, std::sync::atomic::Ordering::SeqCst);
    env.projector.run_once().await.unwrap();
    env.projector.run_once().await.unwrap();
    let kinds = env.feed_kinds().await;
    // Exactly one record for the revocation (share.revoked), none for share.created.
    assert_eq!(kinds.len(), feed_before + 1, "{kinds:?}");
    assert_eq!(kinds.last().unwrap().1, "resource");
    assert_eq!(
        env.scalar("SELECT count(*) FROM proj_tuples WHERE tenant_id = $1 AND relation = 'viewer'")
            .await,
        0
    );
    env.t.cleanup().await;
}

#[tokio::test]
async fn rebuild_fails_closed_then_bumps_epoch_and_reconciler_triggers_it() {
    let Some(env) = setup().await else { return };
    let alice = env.user("alice").await;
    let folder = env
        .create(Some(env.space), "devfixture.folder", Some(alice))
        .await;
    env.settle().await;
    let epoch0 = env
        .scalar("SELECT epoch FROM tenant_epochs WHERE tenant_id = $1")
        .await;
    assert_eq!(
        epoch0, 1,
        "initial rebuild of a new tenant bumps the epoch to 1"
    );
    let n = env.node(S, None);
    wait_fresh(&n, &env).await;
    assert!(env.allowed(&n, alice, folder, "view").await.unwrap());
    // A rebuild that crashes before its final transaction leaves the tenant fail-closed.
    let hooks = env.projector.hooks().clone();
    hooks
        .fail_rebuild_before_final
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(env.projector.rebuild_tenant(env.tenant).await.is_err());
    // The rebuild record reaches the node; the cached allow is no longer usable.
    env.publisher.publish_once().await.unwrap();
    n.consumer.poll_once().await.unwrap();
    let e = env.allowed(&n, alice, folder, "view").await.unwrap_err();
    assert!(has_code(&e, PROJECTION_REBUILDING), "{e:?}");
    hooks
        .fail_rebuild_before_final
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(env.projector.rebuild_tenant(env.tenant).await.unwrap());
    assert_eq!(
        env.scalar("SELECT epoch FROM tenant_epochs WHERE tenant_id = $1")
            .await,
        2
    );
    assert_eq!(env.feed_kinds().await.last().unwrap().1, "epoch");
    env.publisher.publish_once().await.unwrap();
    n.consumer.poll_once().await.unwrap();
    assert!(env.allowed(&n, alice, folder, "view").await.unwrap());
    // Divergence: drop the owner tuple from the projection. The reconciler alerts and rebuilds.
    env.az_exec(format!(
        "DELETE FROM proj_tuples WHERE tenant_id = '{}' AND resource_id = '{}'",
        env.tid(),
        folder
    ))
    .await;
    let mut found = Vec::new();
    for _ in 0..20 {
        found = env.projector.reconcile_tenant(env.tenant).await.unwrap();
        if !found.is_empty() {
            break;
        }
    }
    assert!(
        !found.is_empty(),
        "reconciler did not detect the divergence"
    );
    assert_eq!(
        env.scalar("SELECT epoch FROM tenant_epochs WHERE tenant_id = $1")
            .await,
        3
    );
    assert_eq!(
        env.scalar("SELECT count(*) FROM proj_tuples WHERE tenant_id = $1 AND relation = 'owner'")
            .await,
        1
    );
    env.t.cleanup().await;
}

#[tokio::test]
async fn feed_is_contiguous_and_signed_under_concurrent_projectors() {
    let Some(env) = setup().await else { return };
    let alice = env.user("alice").await;
    let mut folders = Vec::new();
    for _ in 0..6 {
        folders.push(
            env.create(Some(env.space), "devfixture.folder", Some(alice))
                .await,
        );
    }
    env.projector.run_once().await.unwrap();
    let bob = env.user("bob").await;
    for f in &folders {
        env.share(
            *f,
            rev::SHARE_CREATED,
            vec![user_tuple("viewer", bob, None)],
            vec![],
        )
        .await;
        env.share(
            *f,
            rev::SHARE_REVOKED,
            vec![],
            vec![user_tuple("viewer", bob, None)],
        )
        .await;
        env.lifecycle(
            *f,
            "devfixture.folder",
            Some(env.space),
            rev::RESOURCE_ACL_CHANGED,
        )
        .await;
    }
    let p2 = env.projector.clone();
    let p3 = env.projector.clone();
    let (a, b, c) = tokio::join!(env.projector.run_once(), p2.run_once(), p3.run_once());
    a.unwrap();
    b.unwrap();
    c.unwrap();
    env.projector.run_once().await.unwrap();
    let kinds = env.feed_kinds().await;
    for (i, (seq, _)) in kinds.iter().enumerate() {
        assert_eq!(*seq, i as i64 + 1, "tenant_seq is contiguous");
    }
    // Initial rebuild (rebuild + epoch records) + 2 per folder.
    assert_eq!(kinds.len(), 2 + 2 * folders.len(), "{kinds:?}");
    assert_eq!(
        env.scalar("SELECT head FROM tenant_feed_heads WHERE tenant_id = $1")
            .await,
        kinds.len() as i64
    );
    let resolver = cs_authz::signing::load_feed_resolver(&env.az)
        .await
        .unwrap();
    let tid = env.tid();
    let recs: Vec<Vec<u8>> = env
        .az
        .transaction(move |tx| {
            Box::pin(async move {
                Ok(sqlx::query_scalar(
                    "SELECT record FROM revocation_feed WHERE tenant_id = $1 ORDER BY tenant_seq",
                )
                .bind(tid)
                .fetch_all(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap();
    for (i, r) in recs.iter().enumerate() {
        let rec = feed::verify_record(r, &resolver).unwrap();
        assert_eq!(rec.tenant_seq, i as u64 + 1);
        assert_eq!(rec.tid, env.tenant);
    }
    env.t.cleanup().await;
}

#[tokio::test]
async fn two_concurrent_heartbeat_publishers_keep_heads_monotone() {
    let Some(env) = setup().await else { return };
    let p2 = Publisher::new(env.az.clone(), env.signer.clone(), "https://worker-2.test").unwrap();
    let tenants: Vec<TenantId> = (0..4).map(|_| TenantId::generate().unwrap()).collect();
    let signer = env.signer.clone();
    let az = env.az.clone();
    let ts = tenants.clone();
    let writer = tokio::spawn(async move {
        for i in 0..60 {
            let t = ts[i % ts.len()];
            let s = signer.clone();
            az.transaction(move |tx| {
                let s = s.clone();
                Box::pin(async move {
                    feed::append(
                        tx,
                        &s,
                        t,
                        &RecordSpec {
                            kind: RecordKind::Session,
                            affected: Affected::session(Uuid::nil()),
                            new_generation_or_version: None,
                            event_id: None,
                            source: None,
                            source_created_at_us: None,
                        },
                    )
                    .await?;
                    Ok(())
                })
            })
            .await
            .unwrap();
        }
    });
    let a = env.publisher.clone();
    let b = p2.clone();
    let pa = tokio::spawn(async move {
        for _ in 0..40 {
            a.publish_once().await.unwrap();
        }
    });
    let pb = tokio::spawn(async move {
        for _ in 0..40 {
            b.publish_once().await.unwrap();
        }
    });
    writer.await.unwrap();
    pa.await.unwrap();
    pb.await.unwrap();
    env.publisher.publish_once().await.unwrap();
    let resolver = cs_authz::signing::load_feed_resolver(&env.az)
        .await
        .unwrap();
    let rows: Vec<(i64, Vec<u8>)> = env
        .az
        .transaction(|tx| {
            Box::pin(async move {
                Ok(
                    sqlx::query_as("SELECT hb_seq, envelope FROM heartbeats ORDER BY hb_seq")
                        .fetch_all(tx.conn())
                        .await?,
                )
            })
        })
        .await
        .unwrap();
    assert_eq!(rows.len(), 81);
    let mut last: std::collections::HashMap<TenantId, u64> = Default::default();
    let mut publishers = std::collections::HashSet::new();
    for (i, (seq, env_bytes)) in rows.iter().enumerate() {
        assert_eq!(*seq, i as i64 + 1, "hb_seq contiguous");
        let hb = heartbeat::verify_heartbeat(env_bytes, &resolver).unwrap();
        publishers.insert(hb.publisher_id);
        for (t, head, _) in hb.changed {
            let prev = last.insert(t, head).unwrap_or(0);
            assert!(head >= prev, "head regressed for {t}: {prev} -> {head}");
        }
    }
    assert_eq!(publishers.len(), 2);
    // Every tenant's final head was carried.
    for t in tenants {
        assert_eq!(last.get(&t).copied(), Some(15));
    }
    env.t.cleanup().await;
}

#[tokio::test]
async fn consumer_goes_stale_within_s_for_every_trigger_and_fails_closed() {
    let Some(env) = setup().await else { return };
    let alice = env.user("alice").await;
    let folder = env
        .create(Some(env.space), "devfixture.folder", Some(alice))
        .await;
    env.settle().await;
    let s = Duration::from_millis(1_000);
    // Starting node: stale until a newer heartbeat is observed.
    let n = env.node(s, None);
    let e = env.allowed(&n, alice, folder, "view").await.unwrap_err();
    assert!(has_code(&e, REVOCATION_STALE));
    assert_eq!(e.code(), &ErrorCode::Unavailable.into());
    wait_fresh(&n, &env).await;
    assert!(env.allowed(&n, alice, folder, "view").await.unwrap());

    // (1) Stopped publisher: stale within S of the last observed heartbeat.
    let t0 = Instant::now();
    loop {
        n.consumer.poll_once().await.unwrap();
        if n.consumer.staleness() == Some(StaleReason::HeartbeatAge) {
            break;
        }
        assert!(
            t0.elapsed() <= s + Duration::from_millis(300),
            "not stale within S"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let e = env.allowed(&n, alice, folder, "view").await.unwrap_err();
    assert!(has_code(&e, REVOCATION_STALE));
    wait_fresh(&n, &env).await;

    // (2) Injected feed gap: a head advertised with no record behind it.
    env.az_exec(format!(
        "UPDATE tenant_feed_heads SET head = head + 1, dirty = true WHERE tenant_id = '{}'",
        env.tid()
    ))
    .await;
    env.publisher.publish_once().await.unwrap();
    let t0 = Instant::now();
    n.consumer.poll_once().await.unwrap();
    assert_eq!(n.consumer.staleness(), Some(StaleReason::Gap));
    assert!(t0.elapsed() < s);
    assert!(has_code(
        &env.allowed(&n, alice, folder, "view").await.unwrap_err(),
        REVOCATION_STALE
    ));
    // Repair (a later record fills the position) and recover.
    env.az_exec(format!(
        "UPDATE tenant_feed_heads SET head = head - 1 WHERE tenant_id = '{}'",
        env.tid()
    ))
    .await;
    let fresh = env.node(s, None);
    wait_fresh(&fresh, &env).await;

    // (3) Corrupt heartbeat signature.
    let n = fresh;
    let seq = n.consumer.last_hb_seq() as i64 + 1;
    let good: Vec<u8> = {
        env.publisher.publish_once().await.unwrap();
        env.az
            .transaction(move |tx| {
                Box::pin(async move {
                    Ok(
                        sqlx::query_scalar("SELECT envelope FROM heartbeats WHERE hb_seq = $1")
                            .bind(seq)
                            .fetch_one(tx.conn())
                            .await?,
                    )
                })
            })
            .await
            .unwrap()
    };
    let mut bad = good.clone();
    let len = bad.len();
    bad[len - 3] ^= 0x55;
    let hex: String = bad.iter().map(|b| format!("{b:02x}")).collect();
    env.az_exec(format!(
        "UPDATE heartbeats SET envelope = '\\x{hex}' WHERE hb_seq = {seq}"
    ))
    .await;
    let t0 = Instant::now();
    n.consumer.poll_once().await.unwrap();
    assert_eq!(n.consumer.staleness(), Some(StaleReason::BadSignature));
    assert!(t0.elapsed() < s);
    assert!(has_code(
        &env.allowed(&n, alice, folder, "view").await.unwrap_err(),
        REVOCATION_STALE
    ));

    // (4) Epoch regression on a fresh node (the corrupted heartbeat repaired first).
    let hex: String = good.iter().map(|b| format!("{b:02x}")).collect();
    env.az_exec(format!(
        "UPDATE heartbeats SET envelope = '\\x{hex}' WHERE hb_seq = {seq}"
    ))
    .await;
    let n = env.node(s, None);
    wait_fresh(&n, &env).await;
    env.az_exec(format!(
        "UPDATE tenant_epochs SET epoch = 0 WHERE tenant_id = '{t}'; UPDATE tenant_feed_heads SET dirty = true WHERE tenant_id = '{t}'",
        t = env.tid()
    ))
    .await;
    env.publisher.publish_once().await.unwrap();
    let t0 = Instant::now();
    n.consumer.poll_once().await.unwrap();
    assert_eq!(n.consumer.staleness(), Some(StaleReason::EpochRegression));
    assert!(t0.elapsed() < s);
    assert!(has_code(
        &env.allowed(&n, alice, folder, "view").await.unwrap_err(),
        REVOCATION_STALE
    ));
    env.t.cleanup().await;
}

#[tokio::test]
async fn valkey_entry_from_node_a_is_not_used_by_node_b_after_a_later_record() {
    let Some(env) = setup().await else { return };
    let Ok(url) = std::env::var("CS_TEST_VALKEY_URL") else {
        env.t.cleanup().await;
        return;
    };
    let alice = env.user("alice").await;
    let folder = env
        .create(Some(env.space), "devfixture.folder", Some(alice))
        .await;
    env.settle().await;
    let a = env.node(S, Some(&url));
    let b = env.node(S, Some(&url));
    wait_fresh(&a, &env).await;
    wait_fresh(&b, &env).await;
    // A evaluates and writes the entry to Valkey.
    let (d, cached) = a
        .gate
        .check(
            env.tenant,
            Principal::User(alice),
            folder,
            "view",
            Consistency::default(),
            AUD,
        )
        .await
        .unwrap();
    assert!(d.allow && !cached);
    let key = CacheKey {
        tenant: env.tenant,
        resource: folder,
        principal: Principal::User(alice).subject(),
        permission: "view".into(),
    };
    let req = b
        .gate
        .ads()
        .requirement(env.tenant, Consistency::default())
        .await
        .unwrap();
    let hit = b.cache.get(&key, &req).await;
    assert!(
        matches!(hit, Some((_, cs_authz::cache::Tier::Valkey))),
        "B reads A's entry while it is current"
    );
    RecordListener::flush(b.cache.as_ref());
    // A later revocation record for the tenant (no source head moves), applied by B only.
    let s = env.signer.clone();
    let tenant = env.tenant;
    env.az
        .transaction(move |tx| {
            let s = s.clone();
            Box::pin(async move {
                feed::append(
                    tx,
                    &s,
                    tenant,
                    &RecordSpec {
                        kind: RecordKind::Session,
                        affected: Affected::session(Uuid::nil()),
                        new_generation_or_version: None,
                        event_id: None,
                        source: None,
                        source_created_at_us: None,
                    },
                )
                .await?;
                Ok(())
            })
        })
        .await
        .unwrap();
    env.publisher.publish_once().await.unwrap();
    b.consumer.poll_once().await.unwrap();
    assert!(b.consumer.is_fresh());
    let req = b
        .gate
        .ads()
        .requirement(env.tenant, Consistency::default())
        .await
        .unwrap();
    assert!(
        b.cache.get(&key, &req).await.is_none(),
        "B must not use A's older entry"
    );
    // B evaluates afresh (still allowed: the record revoked nothing of alice's).
    let (_, cached) = b
        .gate
        .check(
            env.tenant,
            Principal::User(alice),
            folder,
            "view",
            Consistency::default(),
            AUD,
        )
        .await
        .unwrap();
    assert!(!cached);
    env.t.cleanup().await;
}

#[tokio::test]
async fn valkey_unavailable_means_misses_only() {
    let Some(env) = setup().await else { return };
    let alice = env.user("alice").await;
    let folder = env
        .create(Some(env.space), "devfixture.folder", Some(alice))
        .await;
    env.settle().await;
    let n = env.node(S, Some("redis://127.0.0.1:1"));
    wait_fresh(&n, &env).await;
    assert!(env.allowed(&n, alice, folder, "view").await.unwrap());
    let bob = env.user("bob").await;
    env.settle().await;
    assert!(!env.allowed(&n, bob, folder, "view").await.unwrap());
    env.t.cleanup().await;
}

#[tokio::test]
async fn expired_tuple_stops_granting_mid_ttl() {
    let Some(env) = setup().await else { return };
    let alice = env.user("alice").await;
    let folder = env
        .create(Some(env.space), "devfixture.folder", Some(alice))
        .await;
    let bob = env.user("bob").await;
    env.settle().await;
    let exp_us = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64)
        + 4_000_000;
    env.share(
        folder,
        rev::SHARE_CREATED,
        vec![user_tuple("viewer", bob, Some(exp_us))],
        vec![],
    )
    .await;
    env.settle().await;
    let n = env.node(Duration::from_secs(10), None);
    wait_fresh(&n, &env).await;
    let (d, _) = n
        .gate
        .check(
            env.tenant,
            Principal::User(bob),
            folder,
            "view",
            Consistency::default(),
            AUD,
        )
        .await
        .unwrap();
    assert!(d.allow);
    assert!(
        d.expires_at_ms <= exp_us / 1000,
        "decision expiry bounded by the tuple"
    );
    let (_, cached) = n
        .gate
        .check(
            env.tenant,
            Principal::User(bob),
            folder,
            "view",
            Consistency::default(),
            AUD,
        )
        .await
        .unwrap();
    assert!(cached, "second check is a cache hit");
    // Keep the node fresh across the expiry (60 s cache TTL would otherwise still hold).
    while (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64)
        < exp_us + 200_000
    {
        env.publisher.publish_once().await.unwrap();
        n.consumer.poll_once().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    env.publisher.publish_once().await.unwrap();
    n.consumer.poll_once().await.unwrap();
    assert!(!env.allowed(&n, bob, folder, "view").await.unwrap());
    env.t.cleanup().await;
}

#[tokio::test]
async fn source_head_barrier_binds_a_committed_revocation_with_the_projector_paused() {
    let Some(env) = setup().await else { return };
    let alice = env.user("alice").await;
    let folder = env
        .create(Some(env.space), "devfixture.folder", Some(alice))
        .await;
    let bob = env.user("bob").await;
    env.settle().await;
    env.share(
        folder,
        rev::SHARE_CREATED,
        vec![user_tuple("viewer", bob, None)],
        vec![],
    )
    .await;
    env.settle().await;
    let n = env.node(Duration::from_secs(10), None);
    wait_fresh(&n, &env).await;
    assert!(env.allowed(&n, bob, folder, "view").await.unwrap());
    assert!(
        env.allowed(&n, bob, folder, "view").await.unwrap(),
        "cached allow"
    );
    // Pause the projector, commit the revocation, then ask: never the cached/old allow.
    env.projector
        .hooks()
        .paused
        .store(true, std::sync::atomic::Ordering::SeqCst);
    env.share(
        folder,
        rev::SHARE_REVOKED,
        vec![],
        vec![user_tuple("viewer", bob, None)],
    )
    .await;
    env.projector.run_once().await.unwrap();
    let e = env.allowed(&n, bob, folder, "view").await.unwrap_err();
    assert!(has_code(&e, PROJECTION_BEHIND), "{e:?}");
    assert_eq!(e.code(), &ErrorCode::Unavailable.into());
    env.projector
        .hooks()
        .paused
        .store(false, std::sync::atomic::Ordering::SeqCst);
    env.settle().await;
    n.consumer.poll_once().await.unwrap();
    assert!(!env.allowed(&n, bob, folder, "view").await.unwrap());
    // Single-flight: a read is never shared with a request that arrived after it started.
    let before = n.heads.reads();
    for _ in 0..3 {
        n.gate
            .ads()
            .requirement(env.tenant, Consistency::default())
            .await
            .unwrap();
    }
    assert_eq!(n.heads.reads() - before, 3);
    env.t.cleanup().await;
}

/// Commit → applied latency per revocation kind with the real worker and consumer loops.
#[tokio::test]
async fn revocation_latency_commit_to_applied_is_within_s_for_every_kind() {
    let Some(env) = setup().await else { return };
    let alice = env.user("alice").await;
    let bob = env.user("bob").await;
    let group = env
        .admin
        .create_group(env.tenant, "eng")
        .await
        .unwrap()
        .group_id;
    env.admin
        .add_member(env.tenant, group, Member::User(bob), None)
        .await
        .unwrap();
    let mut folders = Vec::new();
    for _ in 0..8 {
        folders.push(
            env.create(Some(env.space), "devfixture.folder", Some(alice))
                .await,
        );
    }
    for f in &folders[..2] {
        env.share(
            *f,
            rev::SHARE_CREATED,
            vec![
                group_tuple("viewer", group),
                user_tuple("viewer", bob, None),
            ],
            vec![],
        )
        .await;
    }
    env.settle().await;
    let (stx, srx) = tokio::sync::watch::channel(false);
    let wk = tokio::spawn(worker::run(
        env.projector.clone(),
        env.publisher.clone(),
        WorkerIntervals {
            projector: Duration::from_millis(50),
            heartbeat: Duration::from_millis(250),
            prune: Duration::from_secs(60),
            reconcile: Duration::from_secs(3600),
        },
        srx.clone(),
    ));
    let n = env.node(S, None);
    let cons = tokio::spawn(n.consumer.clone().run(srx));
    let t0 = Instant::now();
    while !n.consumer.is_fresh() {
        assert!(t0.elapsed() < Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut results: Vec<(&str, Duration)> = Vec::new();
    let link = Uuid::from_bytes([7; 16]);
    for kind in [
        "share.revoked",
        "resource.acl_changed",
        "resource.moved",
        "resource.inherit_changed",
        "resource.trashed",
        "resource.purged",
        "link_share.revoked",
        "identity.group.membership_changed",
        "identity.user.disabled",
        "identity.session.revoked",
        "identity.credentials.changed",
        "identity.tenant.policy_changed",
    ] {
        let target = n.consumer.applied_seq(env.tenant)
            + if kind == "identity.tenant.policy_changed" {
                2
            } else {
                1
            };
        let started = Instant::now();
        match kind {
            "share.revoked" => {
                env.share(
                    folders[0],
                    rev::SHARE_REVOKED,
                    vec![],
                    vec![user_tuple("viewer", bob, None)],
                )
                .await
            }
            "resource.acl_changed" => {
                env.lifecycle(
                    folders[1],
                    "devfixture.folder",
                    Some(env.space),
                    rev::RESOURCE_ACL_CHANGED,
                )
                .await
            }
            "resource.moved" => {
                env.lifecycle(
                    folders[2],
                    "devfixture.folder",
                    Some(env.space),
                    rev::RESOURCE_MOVED,
                )
                .await
            }
            "resource.inherit_changed" => {
                env.lifecycle(
                    folders[3],
                    "devfixture.folder",
                    Some(env.space),
                    rev::RESOURCE_INHERIT_CHANGED,
                )
                .await
            }
            "resource.trashed" => {
                env.lifecycle(
                    folders[4],
                    "devfixture.folder",
                    Some(env.space),
                    rev::RESOURCE_TRASHED,
                )
                .await
            }
            "resource.purged" => {
                env.lifecycle(
                    folders[4],
                    "devfixture.folder",
                    Some(env.space),
                    rev::RESOURCE_PURGED,
                )
                .await
            }
            "link_share.revoked" => {
                let tenant = env.tenant;
                let r = folders[5];
                let ev = rev::LinkShareEvent {
                    tenant_id: tenant,
                    resource_id: r,
                    link_share_id: link,
                    actor: None,
                    journal: None,
                    role: "viewer".into(),
                    audience: rev::LinkAudience::Tenant,
                    password_protected: false,
                    expires_at_us: None,
                    state: rev::LinkShareState::Revoked,
                    version: 2,
                    acl_version: 1,
                    added: vec![],
                    removed: vec![],
                };
                env.rs
                    .transaction(move |tx| {
                        let ev = ev.clone();
                        Box::pin(async move {
                            append(tx, tenant, rev::LINK_SHARE_REVOKED, 1, r.into_uuid(), &ev).await
                        })
                    })
                    .await
                    .unwrap();
            }
            "identity.group.membership_changed" => {
                env.admin
                    .remove_member(env.tenant, group, Member::User(bob), None)
                    .await
                    .unwrap();
            }
            "identity.user.disabled" => {
                let p = idev::UserDisabled {
                    tenant_id: env.tenant,
                    user_id: bob,
                    status: "disabled".into(),
                    version: 3,
                    via: "test".into(),
                };
                env.id_event(
                    idev::USER_DISABLED,
                    bob.into_uuid(),
                    &p,
                    Some((bob, "disabled")),
                )
                .await;
            }
            "identity.session.revoked" => {
                let p = SessionRevoked {
                    tenant_id: env.tenant,
                    session_id: Uuid::from_bytes([3; 16]),
                    user_id: alice,
                    generation: 2,
                    reason: "test",
                };
                env.id_event("identity.session.revoked", alice.into_uuid(), &p, None)
                    .await;
            }
            "identity.credentials.changed" => {
                let p = CredentialsChanged {
                    tenant_id: env.tenant,
                    user_id: alice,
                    method: "opaque",
                    reason: "test",
                };
                env.id_event("identity.credentials.changed", alice.into_uuid(), &p, None)
                    .await;
            }
            _ => {
                let p = idev::TenantPolicyChanged {
                    tenant_id: env.tenant,
                    version: 2,
                    values: idev::AuthzPolicyValues {
                        link_sharing: "disabled".into(),
                        external_sharing: "disabled".into(),
                        members_create_shared_spaces: true,
                        guest_personal_space: false,
                    },
                    changed_keys: vec!["link_sharing".into()],
                    via: "test".into(),
                };
                env.id_event(idev::TENANT_POLICY_CHANGED, env.tid(), &p, None)
                    .await;
            }
        }
        let committed = started.elapsed();
        while n.consumer.applied_seq(env.tenant) < target {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "{kind}: never applied"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let lat = started.elapsed().saturating_sub(committed);
        assert!(
            n.consumer.is_fresh(),
            "{kind}: consumer stale: {:?}",
            n.consumer.staleness()
        );
        results.push((kind, lat));
    }
    let _ = stx.send(true);
    wk.await.unwrap();
    cons.await.unwrap();
    for (k, l) in &results {
        println!(
            "revocation latency commit->applied {k}: {} ms",
            l.as_millis()
        );
    }
    for (k, l) in &results {
        assert!(*l <= S, "{k}: {l:?} > S");
    }
    let kinds = env.feed_kinds().await;
    assert!(kinds.iter().any(|(_, k)| k == "tenant_policy"));
    assert!(kinds.iter().any(|(_, k)| k == "group"));
    assert!(kinds.iter().any(|(_, k)| k == "link"));
    env.t.cleanup().await;
}

#[tokio::test]
async fn domains_on_different_clusters_and_a_changed_cluster_id_stalls() {
    let Some(env) = setup().await else { return };
    let alice = env.user("alice").await;
    let folder = env
        .create(Some(env.space), "devfixture.folder", Some(alice))
        .await;
    env.settle().await;
    // Positions carry each source domain's own cluster ID; the barrier uses the same IDs.
    let tid = env.tid();
    let rows: Vec<(String, Uuid)> = env
        .az
        .transaction(move |tx| {
            Box::pin(async move {
                Ok(sqlx::query_as(
                    "SELECT DISTINCT source_domain, cluster_id FROM source_positions WHERE tenant_id = $1",
                )
                .bind(tid)
                .fetch_all(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap();
    let mut rows = rows;
    rows.sort();
    assert_eq!(
        rows,
        vec![("identity".to_owned(), IC), ("resources".to_owned(), RC)]
    );
    let n = env.node(Duration::from_secs(10), None);
    wait_fresh(&n, &env).await;
    let (d, _) = n
        .gate
        .check(
            env.tenant,
            Principal::User(alice),
            folder,
            "view",
            Consistency::default(),
            AUD,
        )
        .await
        .unwrap();
    assert!(d.allow);
    assert!(d.vector.components().iter().any(|c| c.cluster_id == RC));
    assert!(d.vector.components().iter().any(|c| c.cluster_id == IC));
    assert!(d.vector.components().iter().any(|c| c.cluster_id == AC));
    // The resources domain is now configured with another cluster ID: never merged.
    let moved = Uuid::from_bytes([0xd4; 16]);
    let p2 = Projector::new(
        env.az.clone(),
        env.rs.clone(),
        env.id.clone(),
        SourceClusters {
            resources: moved,
            identity: IC,
        },
        env.signer.clone(),
        ProjectorConfig::default(),
    )
    .unwrap();
    let bob = env.user("bob").await;
    env.projector.run_once().await.unwrap();
    env.share(
        folder,
        rev::SHARE_CREATED,
        vec![user_tuple("viewer", bob, None)],
        vec![],
    )
    .await;
    let p = Outbox::partition_for(&folder.into_uuid());
    let out = p2
        .project_partition(env.tenant, SourceDomain::Resources, p)
        .await
        .unwrap();
    assert!(
        matches!(&out, PartitionOutcome::Stalled { reason, .. } if reason.contains("cluster_id changed")),
        "{out:?}"
    );
    // A node whose barrier names the new cluster can never be satisfied by the old positions.
    let heads = Arc::new(OutboxSourceHeads::new(
        env.rs.clone(),
        env.id.clone(),
        moved,
        IC,
    ));
    let ads = Ads::new(
        env.az.clone(),
        policy(),
        heads,
        ContextIssuer {
            iss: "https://issuer.test".into(),
            signer: ctx_signer(),
        },
    )
    .unwrap();
    let e = ads
        .check(
            env.tenant,
            Principal::User(alice),
            folder,
            "view",
            Consistency::default(),
            AUD,
        )
        .await
        .unwrap_err();
    assert!(has_code(&e, PROJECTION_BEHIND), "{e:?}");
    env.t.cleanup().await;
}

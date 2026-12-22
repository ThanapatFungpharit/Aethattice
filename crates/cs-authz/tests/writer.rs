//! The fenced writer, its records and its heartbeats (spec §6.6; M2 contract §2.2–§2.4).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cs_authz::artifact::feed_keys;
use cs_authz::error::{AuthzError, WriterError};
use cs_authz::feed::{
    self, Revocation, RevocationKind, RevocationRecord, Sequencer, SignedRecord, Source,
};
use cs_authz::heartbeat::{Publisher, open_heartbeat};
use cs_authz::writer::{Writer, WriterProgress};
use cs_common::id::TenantId;
use cs_common::vector::DomainId;
use cs_db::DomainPool;
use cs_db::migrate::{Migrator, common_migrations};
use cs_db::testing::TestDomains;
use cs_kms::{Kms, LocalSoftwareKms};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use uuid::Uuid;

const AUTHZ: DomainId = DomainId::Authz;

struct Env {
    domains: TestDomains,
    pool: DomainPool,
    kms: Arc<dyn Kms>,
    cluster: Uuid,
    _keys: tempfile::TempDir,
}

fn id() -> Uuid {
    TenantId::generate().unwrap().into_uuid()
}

impl Env {
    async fn new() -> Option<Self> {
        let domains = TestDomains::create(&[AUTHZ]).await?;
        let pool = domains.pool(&AUTHZ).clone();
        let migrations = common_migrations()
            .unwrap()
            .merge(cs_authz::migrations().unwrap())
            .unwrap();
        Migrator::run(&pool, &migrations).await.unwrap();
        let keys = tempfile::tempdir().unwrap();
        let kms = LocalSoftwareKms::init(&keys.path().join("root.key"), None).unwrap();
        Some(Self {
            domains,
            pool,
            kms: Arc::new(kms),
            cluster: id(),
            _keys: keys,
        })
    }

    async fn claim(&self, seen: Option<i64>) -> Option<Writer> {
        Writer::claim(&self.pool, self.cluster, id(), seen)
            .await
            .unwrap()
    }

    async fn sequencer(&self, writer: Writer) -> Sequencer {
        Sequencer::new(writer, self.kms.clone()).await.unwrap()
    }

    async fn store(&self, writer: Writer, records: Vec<SignedRecord>) -> Result<(), AuthzError> {
        let stored = self
            .pool
            .transaction(move |tx| {
                let records = records.clone();
                Box::pin(async move {
                    writer.fence(tx).await?;
                    feed::append(tx, &records).await
                })
            })
            .await;
        Ok(stored?)
    }

    /// Every stored record, verified, in `(partition, sequence)` order.
    async fn records(&self) -> Vec<RevocationRecord> {
        let rows: Vec<(i32, i64, Vec<u8>)> = self
            .pool
            .transaction(|tx| {
                Box::pin(async move {
                    Ok(sqlx::query_as(
                        "SELECT feed_partition, sequence, envelope FROM revocation_records \
                         ORDER BY feed_partition, sequence",
                    )
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await
            .unwrap();
        let keys = feed_keys(self.kms.as_ref()).await.unwrap();
        rows.into_iter()
            .map(|(partition, sequence, envelope)| {
                let record = feed::open_record(&envelope, &keys).unwrap();
                assert_eq!(
                    (record.feed_partition, record.sequence),
                    (partition, sequence)
                );
                record
            })
            .collect()
    }
}

fn source(position: i64) -> Source {
    Source {
        domain: "resources".into(),
        partition: 3,
        position,
        event_id: id(),
    }
}

fn revocations(count: i64) -> Vec<Revocation> {
    (1..=count)
        .map(|new_generation| Revocation {
            kind: RevocationKind::Resource,
            affected_id: id(),
            new_generation,
        })
        .collect()
}

#[track_caller]
fn assert_writer_error<T: std::fmt::Debug>(result: Result<T, AuthzError>, expected: WriterError) {
    match result.unwrap_err() {
        AuthzError::Writer(error) => assert_eq!(error, expected),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn one_claim_wins_and_the_old_writer_can_write_nothing_more() {
    let Some(env) = Env::new().await else { return };
    // Two processes start on a new cluster.
    let (a, b) = tokio::join!(env.claim(None), env.claim(None));
    let old = a.or(b).unwrap();
    assert!(a.is_none() || b.is_none());
    assert_eq!(old.generation, 1);
    let mut old_publisher = Publisher::new(old, env.kms.clone()).await.unwrap();
    old_publisher.publish(&env.pool, 1).await.unwrap();
    let tenant = TenantId::generate().unwrap();
    let late = env.sequencer(old).await;
    let late = late
        .prepare(&env.pool, tenant, &source(1), &revocations(1))
        .await
        .unwrap();

    // Two standbys race for the next generation.
    let (a, b) = tokio::join!(env.claim(Some(1)), env.claim(Some(1)));
    assert!(a.is_none() || b.is_none());
    let new = a.or(b).unwrap();
    assert_eq!(new.generation, 2);
    assert!(env.claim(Some(1)).await.is_none(), "a claim on an old view");

    assert_writer_error(env.store(old, late).await, WriterError::Lost);
    assert_writer_error(old_publisher.publish(&env.pool, 2).await, WriterError::Lost);
    assert!(env.records().await.is_empty());
    let progress = WriterProgress::read(&env.pool, env.cluster).await.unwrap();
    assert_eq!(
        (progress.generation, progress.heartbeat),
        (Some(2), Some((1, 1)))
    );
    // The new generation starts its own heartbeat sequence.
    let mut publisher = Publisher::new(new, env.kms.clone()).await.unwrap();
    publisher.publish(&env.pool, 1).await.unwrap();
    let progress = WriterProgress::read(&env.pool, env.cluster).await.unwrap();
    assert_eq!(progress.heartbeat, Some((2, 1)));
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_takeover_waits_for_a_write_in_flight() {
    let Some(env) = Env::new().await else { return };
    let old = env.claim(None).await.unwrap();
    let (fenced, finish) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let write = tokio::spawn({
        let (pool, fenced, finish) = (env.pool.clone(), fenced.clone(), finish.clone());
        async move {
            pool.transaction(move |tx| {
                let (fenced, finish) = (fenced.clone(), finish.clone());
                Box::pin(async move {
                    old.fence(tx).await?;
                    fenced.notify_one();
                    finish.notified().await;
                    Ok(())
                })
            })
            .await
        }
    });
    fenced.notified().await;
    let mut claim = Box::pin(env.claim(Some(1)));
    let early = tokio::time::timeout(Duration::from_millis(500), claim.as_mut()).await;
    assert!(early.is_err(), "the claim passed a fenced write: {early:?}");
    finish.notify_one();
    write.await.unwrap().unwrap();
    assert_eq!(claim.await.unwrap().generation, 2);
    env.domains.cleanup().await;
}

#[tokio::test]
async fn records_are_signed_and_contiguous_per_partition_and_tenant() {
    let Some(env) = Env::new().await else { return };
    let writer = env.claim(None).await.unwrap();
    let sequencer = env.sequencer(writer).await;
    // Two tenants of one feed partition share its sequence and keep their own.
    let one = TenantId::generate().unwrap();
    let two = loop {
        let tenant = TenantId::generate().unwrap();
        if feed::feed_partition(tenant) == feed::feed_partition(one) {
            break tenant;
        }
    };
    for (position, tenant, count) in [(1, one, 2), (2, two, 1), (3, one, 1), (4, two, 0)] {
        let records = sequencer
            .prepare(&env.pool, tenant, &source(position), &revocations(count))
            .await
            .unwrap();
        env.store(writer, records).await.unwrap();
    }
    let stored: Vec<_> = env
        .records()
        .await
        .iter()
        .map(|r| {
            (
                r.sequence,
                r.tenant_id,
                r.tenant_sequence,
                r.source.position,
            )
        })
        .collect();
    assert_eq!(
        stored,
        [
            (1, one, 1, 1),
            (2, one, 2, 1),
            (3, two, 1, 2),
            (4, one, 3, 3)
        ]
    );

    // Signed for sequences that another record took meanwhile: nothing is stored.
    let prepare = async |position| {
        sequencer
            .prepare(&env.pool, two, &source(position), &revocations(1))
            .await
            .unwrap()
    };
    let (first, second) = (prepare(5).await, prepare(6).await);
    env.store(writer, first).await.unwrap();
    assert_writer_error(env.store(writer, second).await, WriterError::Superseded);
    // The same after the tenant's epoch changed.
    let old_epoch = prepare(7).await;
    env.pool
        .transaction(move |tx| {
            Box::pin(async move {
                sqlx::query("INSERT INTO authz_epochs (scope, epoch) VALUES ($1, 2)")
                    .bind(two.as_uuid())
                    .execute(tx.conn())
                    .await?;
                Ok(())
            })
        })
        .await
        .unwrap();
    assert_writer_error(env.store(writer, old_epoch).await, WriterError::Superseded);
    env.store(writer, prepare(7).await).await.unwrap();
    let last = env.records().await.pop().unwrap();
    assert_eq!(
        (last.sequence, last.tenant_sequence, last.tenant_epoch),
        (6, 3, 2)
    );
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_heartbeat_carries_the_heads_and_cannot_be_forged() {
    let Some(env) = Env::new().await else { return };
    let writer = env.claim(None).await.unwrap();
    let mut publisher = Publisher::new(writer, env.kms.clone()).await.unwrap();
    let idle = publisher.publish(&env.pool, 1).await.unwrap();
    assert_eq!(idle.heads, vec![0; feed::FEED_PARTITIONS]);

    let tenant = TenantId::generate().unwrap();
    let records = env
        .sequencer(writer)
        .await
        .prepare(&env.pool, tenant, &source(1), &revocations(3))
        .await
        .unwrap();
    env.store(writer, records).await.unwrap();
    let published = publisher.publish(&env.pool, 9).await.unwrap();
    let envelope: Vec<u8> = env
        .pool
        .transaction(|tx| {
            Box::pin(async move {
                Ok(sqlx::query_scalar("SELECT envelope FROM heartbeat")
                    .fetch_one(tx.conn())
                    .await?)
            })
        })
        .await
        .unwrap();
    let keys = feed_keys(env.kms.as_ref()).await.unwrap();
    let read = open_heartbeat(&envelope, &keys).unwrap();
    assert_eq!(read, published);
    assert_eq!(
        (read.sequence, read.updater_tick, read.global_epoch),
        (2, 9, 1)
    );
    let partition = usize::try_from(feed::feed_partition(tenant)).unwrap();
    assert_eq!((read.heads[partition], read.heads.iter().sum()), (3, 3));

    for position in [envelope.len() - 1, envelope.len() / 2] {
        let mut forged = envelope.clone();
        forged[position] ^= 1;
        assert!(open_heartbeat(&forged, &keys).is_err());
    }
    assert!(
        feed::open_record(&envelope, &keys).is_err(),
        "other context"
    );
    env.domains.cleanup().await;
}

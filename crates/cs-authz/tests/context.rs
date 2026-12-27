//! Consistency tokens (spec §6.4; M2 contract §3, §13.1 tests 4 and 23).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use cs_authz::context::{Affected, CONTEXT_KEY, Contexts};
use cs_authz::decision::{Currency, Decisions, Epochs};
use cs_authz::heartbeat::Publisher;
use cs_common::error::{Code, Error, ErrorCode};
use cs_common::id::TenantId;
use cs_common::vector::{ConsistencyVector, DomainId, VectorComponent};
use cs_crypto::Signature;
use cs_crypto::sig::{self, Context, KeyId, RawSigner, SigError};
use cs_db::DomainPool;
use cs_db::outbox::Outbox;
use cs_kms::Kms;
use serde::Serialize;
use std::time::Duration;
use support::{Env, drain};
use uuid::Uuid;

const LIFETIME: Duration = Duration::from_secs(600);
const EPOCHS: Epochs = Epochs {
    global: 1,
    tenant: 1,
};

fn authz(env: &Env) -> DomainPool {
    env.domains.pool(&DomainId::Authz).clone()
}

fn contexts(env: &Env, audience: &str, lifetime: Duration, inline_limit: usize) -> Contexts {
    Contexts::new(
        authz(env),
        env.kms.clone(),
        audience,
        lifetime,
        inline_limit,
    )
}

fn vector(partitions: u32) -> ConsistencyVector {
    let component = |partition| VectorComponent {
        cluster_id: Uuid::nil(),
        domain_id: DomainId::Resources,
        partition,
        position: 1_000,
    };
    ConsistencyVector::from_components((0..partitions).map(component)).unwrap()
}

/// Code and `errors[]` code.
fn refusal(result: Result<ConsistencyVector, Box<Error>>) -> (ErrorCode, Option<String>) {
    let error = result.unwrap_err();
    let field = error.field_errors().first().map(|field| field.code.clone());
    match error.code() {
        Code::Core(code) => (*code, field),
        other => panic!("{other:?}"),
    }
}

fn invalid() -> (ErrorCode, Option<String>) {
    let code = "consistency_context_invalid".to_owned();
    (ErrorCode::InvalidRequest, Some(code))
}

struct Made(Signature);

impl RawSigner for Made {
    fn sign_raw(&self, _: &KeyId, _: &[u8]) -> Result<Signature, SigError> {
        Ok(self.0)
    }
}

/// A token with the right key and context, but another payload.
async fn signed(kms: &dyn Kms, payload: &impl Serialize) -> String {
    let key = kms.current(CONTEXT_KEY).await.unwrap();
    let payload = cs_crypto::cbor::to_canonical(payload).unwrap();
    let context = Context::ConsistencyContext;
    let bytes = sig::signed_bytes(context, &payload);
    let made = Made(kms.sign(&key, &bytes).await.unwrap());
    sig::to_text(&sig::sign_payload_bytes(context, &key, &payload, &made, 4096).unwrap())
}

#[tokio::test]
async fn a_token_is_honoured_only_for_whom_it_was_issued() {
    let Some(env) = Env::new().await else { return };
    let (alice, bob) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let (tenant, other) = (env.tenant, TenantId::generate().unwrap());
    let api = contexts(&env, "api.example", LIFETIME, 2_048);
    let issue = async |api: &Contexts, vector| {
        api.issue(tenant, alice, EPOCHS, vector, Affected::default())
            .await
            .unwrap()
    };
    let not_found = (ErrorCode::NotFound, None);
    let handles = async || {
        let pool = authz(&env);
        let count = pool.transaction(|tx| {
            Box::pin(async move {
                let sql = "SELECT count(*) FROM snapshot_handles";
                Ok(sqlx::query_scalar::<_, i64>(sql)
                    .fetch_one(tx.conn())
                    .await?)
            })
        });
        count.await.unwrap()
    };

    let small = issue(&api, vector(2)).await;
    assert_eq!(handles().await, 0);
    let large = issue(&api, vector(40)).await;
    assert_eq!(handles().await, 1);
    assert!(large.len() < small.len() * 2, "a handle does not grow");
    for (token, partitions) in [(&small, 2), (&large, 40)] {
        let opened = api.open(token, tenant, alice).await.unwrap();
        assert_eq!(opened, vector(partitions));
        assert_eq!(refusal(api.open(token, other, alice).await), not_found);
        let elsewhere = contexts(&env, "other.example", LIFETIME, 2_048);
        assert_eq!(
            refusal(elsewhere.open(token, tenant, alice).await),
            not_found
        );
        // Everything that is wrong before the signature is checked, and a wrong signature.
        let mut changed = sig::from_text(token, 4_096).unwrap();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        for bad in [
            sig::to_text(&changed),
            token[..token.len() - 4].to_owned(),
            format!("{token}="),
            String::new(),
            "A".repeat(6_000),
        ] {
            assert_eq!(refusal(api.open(&bad, tenant, alice).await), invalid());
        }
    }
    // A context may be passed on inside the tenant, a handle may not.
    api.open(&small, tenant, bob).await.unwrap();
    assert_eq!(refusal(api.open(&large, tenant, bob).await), not_found);

    let short = contexts(&env, "api.example", Duration::ZERO, 2_048);
    for partitions in [2, 40] {
        let expired = issue(&short, vector(partitions)).await;
        assert_eq!(
            refusal(api.open(&expired, tenant, alice).await).1.unwrap(),
            "consistency_context_expired"
        );
        // Another tenant does not learn that it has expired.
        assert_eq!(refusal(api.open(&expired, other, alice).await), not_found);
    }

    // The payload of a later version, and an artifact of another kind.
    let later = signed(env.kms.as_ref(), &serde_json::json!({ "v": 2 })).await;
    assert_eq!(refusal(api.open(&later, tenant, alice).await), invalid());
    let mut publisher = Publisher::new(env.writer, env.kms.clone()).await.unwrap();
    publisher.publish(&authz(&env), 1).await.unwrap();
    let heartbeat: Vec<u8> = authz(&env)
        .transaction(|tx| {
            Box::pin(async move {
                let sql = "SELECT envelope FROM heartbeat";
                Ok(sqlx::query_scalar(sql).fetch_one(tx.conn()).await?)
            })
        })
        .await
        .unwrap();
    let heartbeat = sig::to_text(&heartbeat);
    assert_eq!(
        refusal(api.open(&heartbeat, tenant, alice).await),
        invalid()
    );

    // Tokens of the old key stay valid after a rotation.
    env.kms.rotate(CONTEXT_KEY).await.unwrap();
    let rotated = issue(&api, vector(2)).await;
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    for token in [&small, &rotated] {
        api.open(token, tenant, alice).await.unwrap();
    }
    authz(&env)
        .transaction(|tx| {
            Box::pin(async move {
                sqlx::query("DELETE FROM snapshot_handles")
                    .execute(tx.conn())
                    .await?;
                Ok(())
            })
        })
        .await
        .unwrap();
    assert_eq!(refusal(api.open(&large, tenant, alice).await), not_found);
    env.domains.cleanup().await;
}

#[tokio::test]
async fn a_read_with_the_token_of_a_revocation_never_sees_the_time_before_it() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let space = env.create("core.space", None).await;
    let folder = env.create("drive.folder", Some(space)).await;
    drain(&mut env.updater).await;
    let api = contexts(&env, "api.example", LIFETIME, 2_048);
    let wait = Duration::from_millis(100);
    let decisions = Decisions::new(authz(&env), Currency::WriteHeads, wait);
    let (tenant, owner, user) = (env.tenant, env.owner(), env.owner.into_uuid());

    env.trash(folder).await;
    let heads = Outbox::heads(env.resources(), &[tenant.into_uuid()]).await;
    let position = |(_, partition, sequence): (Uuid, i32, i64)| VectorComponent {
        cluster_id: env.cluster,
        domain_id: DomainId::Resources,
        partition: partition.unsigned_abs(),
        position: sequence.unsigned_abs(),
    };
    let written = ConsistencyVector::from_components(heads.unwrap().into_iter().map(position));
    let token = api
        .issue(tenant, user, EPOCHS, written.unwrap(), Affected::default())
        .await
        .unwrap();
    let context = api.open(&token, tenant, user).await.unwrap();

    // Without the token the read is answered from the projection as it is.
    let none = ConsistencyVector::new();
    let old = decisions.check(tenant, owner, folder, "view", &none).await;
    assert!(old.unwrap().require().is_ok());
    let error = decisions
        .check(tenant, owner, folder, "view", &context)
        .await
        .unwrap_err();
    assert_eq!(error.field_errors()[0].code, "projection_behind");
    drain(&mut env.updater).await;
    let new = decisions
        .check(tenant, owner, folder, "view", &context)
        .await
        .unwrap();
    assert_eq!(
        new.require().unwrap_err().code(),
        &Code::Core(ErrorCode::ResourceTrashed)
    );
    env.domains.cleanup().await;
}

//! Resumable bulk operations (§5.6, rev 8) and online journal-shard split (§4.3): crash
//! injection after every step, per-item re-authorization, operation visibility, split
//! correctness. DB tests: skipped without `CS_TEST_DATABASE_URL`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use cs_common::error::ErrorCode;
use cs_common::id::{PrincipalId, ResourceId, TenantId};
use cs_crypto::sig::{Context, KeyId, LocalSigner, StaticKeyResolver};
use cs_resources::bulk::{OperationKind, OperationState};
use cs_resources::fence::ResourceFence;
use cs_resources::journal::JournalReader;
use cs_resources::routing::{Router, Routing};
use cs_resources::service::CrashHook;
use cs_resources::{ResourceError, ResourceService, ResourcesPolicy};
use futures::future::BoxFuture;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use uuid::Uuid;

fn new_op() -> Uuid {
    cs_common::id::OperationId::generate().unwrap().into_uuid()
}

fn is_crash(e: &ResourceError) -> bool {
    format!("{e}").contains("injected crash")
}

/// Crash at every occurrence of a step whose per-step ordinal has the given parity: parity 0
/// crashes after the first commit of every step, and every retry makes progress because the
/// next occurrence of the same step passes.
fn parity_hook(parity: usize, log: Arc<std::sync::Mutex<Vec<String>>>) -> CrashHook {
    let n = Arc::new(std::sync::Mutex::new(std::collections::HashMap::<
        String,
        usize,
    >::new()));
    Arc::new(move |step: &str| {
        let mut m = n.lock().unwrap();
        let c = m.entry(step.to_owned()).or_insert(0);
        let k = *c;
        *c += 1;
        let crash = k % 2 == parity;
        if crash {
            log.lock().unwrap().push(step.to_owned());
        }
        crash
    })
}

async fn items(env: &Env, parent: ResourceId, prefix: &str, n: usize) -> Vec<ResourceId> {
    let mut v = Vec::new();
    for i in 0..n {
        v.push(
            env.item(parent, &format!("{prefix}{i:03}"))
                .await
                .resource_id,
        );
    }
    v
}

async fn count_ops(env: &Env, id: ResourceId, op: &str) -> usize {
    env.journal_ops(id)
        .await
        .iter()
        .filter(|o| *o == op)
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_move_crash_after_every_step_resumes_exactly_once() {
    let Some(env) = Env::new().await else {
        return;
    };
    let space = env.space("s").await;
    for parity in [0usize, 1] {
        let src = env.folder(space.resource_id, &format!("src{parity}")).await;
        let dst = env.folder(space.resource_id, &format!("dst{parity}")).await;
        let ids = items(&env, src.resource_id, "m", 7).await;
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let svc: ResourceService = env
            .svc
            .clone()
            .with_crash_hook(parity_hook(parity, log.clone()));
        let op = new_op();
        let ctx = env.ctx();
        let mut tries = 0;
        loop {
            tries += 1;
            assert!(tries < 100);
            match svc.start_batch_move(&ctx, op, dst.resource_id, &ids).await {
                Ok(()) => break,
                Err(e) if is_crash(&e) => {}
                Err(e) => panic!("{e:?}"),
            }
        }
        let authorize = |id: ResourceId| -> BoxFuture<'_, Result<ResourceFence, ResourceError>> {
            let env = &env;
            let dst = dst.resource_id;
            Box::pin(async move { Ok(env.fence(&[id, dst]).await) })
        };
        loop {
            tries += 1;
            assert!(tries < 200);
            match svc.run_batch_move(&ctx, op, &authorize).await {
                Ok(r) if r.completed => break,
                Ok(r) => panic!("not completed: {r:?}"),
                Err(e) if is_crash(&e) => {}
                Err(e) => panic!("{e:?}"),
            }
        }
        let crashed: BTreeSet<String> = log.lock().unwrap().iter().cloned().collect();
        assert!(crashed.contains("bulk.item") || crashed.contains("bulk.batch"));
        for id in &ids {
            assert_eq!(env.get(*id).await.parent_id, Some(dst.resource_id));
            assert_eq!(
                count_ops(&env, *id, "move").await,
                1,
                "one move journal entry per item"
            );
        }
        let v = env
            .svc
            .get_operation(env.tenant, op, env.actor, false, 0, 1000)
            .await
            .unwrap();
        assert_eq!(v.kind, OperationKind::BatchMove);
        assert_eq!(v.state, OperationState::Completed);
        assert_eq!(v.item_count, 7);
        assert_eq!(v.progress, 7);
        assert_eq!(
            v.items.iter().map(|i| i.resource_id).collect::<Vec<_>>(),
            ids
        );
        assert!(v.items.iter().all(|i| i.code.as_deref() == Some("ok")));
        // Running a completed operation again changes nothing.
        let r = env.svc.run_batch_move(&ctx, op, &authorize).await.unwrap();
        assert!(r.completed && r.finished == 0);
    }
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_item_reauthorization_stops_remaining_items_and_visibility() {
    let Some(env) = Env::new().await else {
        return;
    };
    let space = env.space("s").await;
    let src = env.folder(space.resource_id, "src").await;
    let dst = env.folder(space.resource_id, "dst").await;
    let mut ids = items(&env, src.resource_id, "r", 6).await;
    ids.push(ResourceId::generate().unwrap()); // absent item → not_found
    let ctx = env.ctx();
    let op = new_op();
    env.svc
        .start_batch_move(&ctx, op, dst.resource_id, &ids)
        .await
        .unwrap();
    let calls = AtomicUsize::new(0);
    let revoked = AtomicBool::new(false);
    let authorize = |id: ResourceId| -> BoxFuture<'_, Result<ResourceFence, ResourceError>> {
        let (env, calls, revoked) = (&env, &calls, &revoked);
        let dst = dst.resource_id;
        Box::pin(async move {
            // The revocation commits after the third item.
            if calls.fetch_add(1, Ordering::SeqCst) == 3 {
                revoked.store(true, Ordering::SeqCst);
            }
            if revoked.load(Ordering::SeqCst) {
                return Err(ResourceError::platform(cs_common::error::Error::new(
                    ErrorCode::PermissionDenied,
                )));
            }
            match env.svc.get_raw(env.tenant, id).await? {
                Some(_) => Ok(env.fence(&[id, dst]).await),
                None => Err(ResourceError::NotFound),
            }
        })
    };
    let r = env.svc.run_batch_move(&ctx, op, &authorize).await.unwrap();
    assert!(r.completed);
    let v = env
        .svc
        .get_operation(env.tenant, op, env.actor, false, 0, 100)
        .await
        .unwrap();
    let codes: Vec<&str> = v.items.iter().map(|i| i.code.as_deref().unwrap()).collect();
    assert_eq!(
        codes,
        vec![
            "ok",
            "ok",
            "ok",
            "permission_denied",
            "permission_denied",
            "permission_denied",
            "permission_denied"
        ]
    );
    for (i, id) in ids[..6].iter().enumerate() {
        let parent = env.get(*id).await.parent_id;
        let want = if i < 3 {
            dst.resource_id
        } else {
            src.resource_id
        };
        assert_eq!(parent, Some(want), "item {i}");
    }
    // An item that does not exist reports not_found when authorization allows it.
    let op2 = new_op();
    let ghost = ResourceId::generate().unwrap();
    env.svc
        .start_batch_move(&ctx, op2, dst.resource_id, &[ids[4], ghost])
        .await
        .unwrap();
    let allow = |id: ResourceId| -> BoxFuture<'_, Result<ResourceFence, ResourceError>> {
        let env = &env;
        let dst = dst.resource_id;
        Box::pin(async move {
            match env.svc.get_raw(env.tenant, id).await? {
                Some(_) => Ok(env.fence(&[id, dst]).await),
                None => Ok(ResourceFence::new(Vec::new())),
            }
        })
    };
    env.svc.run_batch_move(&ctx, op2, &allow).await.unwrap();
    let v = env
        .svc
        .get_operation(env.tenant, op2, env.actor, false, 0, 100)
        .await
        .unwrap();
    assert_eq!(v.items[0].code.as_deref(), Some("ok"));
    assert_eq!(v.items[1].code.as_deref(), Some("not_found"));

    // Visibility: creator and auditors only; everyone else gets not_found.
    let stranger = PrincipalId::generate().unwrap();
    let e = env
        .svc
        .get_operation(env.tenant, op, stranger, false, 0, 10)
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::NotFound);
    assert!(
        env.svc
            .get_operation(env.tenant, op, stranger, true, 0, 10)
            .await
            .is_ok()
    );
    let e = env
        .svc
        .get_operation(TenantId::generate().unwrap(), op, env.actor, true, 0, 10)
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::NotFound);
    // Another caller cannot execute the operation.
    let mut other = env.ctx();
    other.actor = stranger;
    let e = env
        .svc
        .run_batch_move(&other, op, &allow)
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::NotFound);
    // Limits: empty, duplicates, > 10,000.
    for bad in [vec![], vec![ids[0], ids[0]]] {
        let e = env
            .svc
            .start_batch_move(&ctx, new_op(), dst.resource_id, &bad)
            .await
            .unwrap_err();
        assert_eq!(e.code(), ErrorCode::InvalidRequest);
    }
    let many: Vec<ResourceId> = (0..10_001)
        .map(|_| ResourceId::generate().unwrap())
        .collect();
    let e = env
        .svc
        .start_batch_move(&ctx, new_op(), dst.resource_id, &many)
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::InvalidRequest);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preparing_operation_executes_nothing() {
    let Some(env) = Env::new().await else {
        return;
    };
    let space = env.space("s").await;
    let src = env.folder(space.resource_id, "src").await;
    let dst = env.folder(space.resource_id, "dst").await;
    let ids = items(&env, src.resource_id, "p", 3).await;
    let svc = env
        .svc
        .clone()
        .with_crash_hook(Arc::new(|s: &str| s == "bulk.items_chunk") as CrashHook);
    let ctx = env.ctx();
    let op = new_op();
    assert!(is_crash(
        &svc.start_batch_move(&ctx, op, dst.resource_id, &ids)
            .await
            .unwrap_err()
    ));
    let v = env
        .svc
        .get_operation(env.tenant, op, env.actor, false, 0, 10)
        .await
        .unwrap();
    assert_eq!(v.state, OperationState::Preparing);
    let allow = |id: ResourceId| -> BoxFuture<'_, Result<ResourceFence, ResourceError>> {
        let env = &env;
        let dst = dst.resource_id;
        Box::pin(async move { Ok(env.fence(&[id, dst]).await) })
    };
    let e = env.svc.run_batch_move(&ctx, op, &allow).await.unwrap_err();
    assert_eq!(e.code(), ErrorCode::Conflict);
    for id in &ids {
        assert_eq!(env.get(*id).await.parent_id, Some(src.resource_id));
    }
    // The retried request resumes the preparation, then executes.
    env.svc
        .start_batch_move(&ctx, op, dst.resource_id, &ids)
        .await
        .unwrap();
    assert!(
        env.svc
            .run_batch_move(&ctx, op, &allow)
            .await
            .unwrap()
            .completed
    );
    // A different request under the same operation ID is refused.
    let e = env
        .svc
        .start_batch_move(&ctx, op, src.resource_id, &ids)
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::Conflict);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subtree_purge_runs_on_operation_record_with_crashes() {
    let Some(env) = Env::new().await else {
        return;
    };
    let space = env.space("s").await;
    for parity in [0usize, 1] {
        let root = env
            .folder(space.resource_id, &format!("root{parity}"))
            .await;
        let sub = env.folder(root.resource_id, "sub").await;
        let mut all = vec![root.resource_id, sub.resource_id];
        all.extend(items(&env, root.resource_id, "a", 3).await);
        all.extend(items(&env, sub.resource_id, "b", 2).await);
        let fence = env.fence(&[root.resource_id]).await;
        env.svc
            .trash(&env.ctx(), root.resource_id, None, &fence)
            .await
            .unwrap();
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let svc = env
            .svc
            .clone()
            .with_purge_batch(2)
            .with_crash_hook(parity_hook(parity, log));
        let rid = root.resource_id;
        let reauth = || -> BoxFuture<'_, Result<ResourceFence, ResourceError>> {
            let env = &env;
            Box::pin(async move { Ok(env.fence(&[rid]).await) })
        };
        let mut tries = 0;
        loop {
            tries += 1;
            assert!(tries < 200);
            match svc.purge(&env.ctx(), rid, &reauth).await {
                Ok(_) => break,
                Err(e) if is_crash(&e) => {}
                // A crash after the final commit: a repeated purge of the purged root.
                Err(ResourceError::NotFound) if tries > 1 => break,
                Err(e) => panic!("{e:?}"),
            }
        }
        for id in &all {
            let r = env.get(*id).await;
            assert_eq!(r.state, cs_resources::ResourceState::Purged, "{id}");
            assert_eq!(count_ops(&env, *id, "purge").await, 1);
        }
        let op = cs_resources::bulk::derived_operation_id(
            "subtree_purge",
            &[env.tenant.as_bytes().as_slice(), rid.as_bytes().as_slice()],
        );
        let v = env
            .svc
            .get_operation(env.tenant, op, env.actor, false, 0, 100)
            .await
            .unwrap();
        assert_eq!(v.state, OperationState::Completed);
        assert_eq!(v.item_count, 7);
        assert_eq!(v.items.last().unwrap().resource_id, rid, "root last");
        assert!(v.items.iter().all(|i| i.code.as_deref() == Some("ok")));
    }
    env.cleanup().await;
}

// ---------------------------------------------------------------------------------------------
// Shard split
// ---------------------------------------------------------------------------------------------

struct Keys {
    signer: LocalSigner,
    kid: KeyId,
}

fn routing_keys() -> (Keys, Router) {
    let kid = KeyId::new("journal-routing", 1).unwrap();
    let signer = LocalSigner::new(
        kid.clone(),
        ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]),
    );
    let mut res = StaticKeyResolver::new();
    res.insert(
        kid.clone(),
        signer.verifying_key(),
        &[Context::JournalRouting],
    );
    (
        Keys { signer, kid },
        Router::new().with_resolver(Arc::new(res)),
    )
}

async fn split_env() -> Option<(Env, Keys)> {
    let policy = ResourcesPolicy {
        journal_shards: 4,
        paused_shard_wait: Duration::from_millis(300),
        ..ResourcesPolicy::default()
    };
    let env = Env::with_policy(policy).await?;
    let (keys, router) = routing_keys();
    Some((env.with_router(router), keys))
}

async fn current_routing(env: &Env) -> Routing {
    let (r, t, j) = (env.router.clone(), env.tenant, env.policy.journal_shards);
    env.pool()
        .transaction(move |tx| {
            let r = r.clone();
            Box::pin(async move { r.current(tx, t, j).await })
        })
        .await
        .unwrap()
}

async fn counters(env: &Env) -> Vec<(i32, i64, Option<i64>)> {
    let t = env.tenant;
    env.pool()
        .transaction(move |tx| {
            Box::pin(async move {
                Ok(sqlx::query_as(
                    "SELECT shard, next_sequence, paused_at FROM journal_counters WHERE tenant_id = $1 ORDER BY shard",
                )
                .bind(t.as_uuid())
                .fetch_all(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap()
}

/// No two shards ever accept one hash range: under the latest routing every hash maps to
/// exactly one leaf; a shard accepts iff it is a leaf and not paused; paused shards are never
/// leaves after a publish, and split children are never leaves before it.
async fn assert_single_acceptor(env: &Env) {
    let routing = current_routing(env).await;
    let ctr = counters(env).await;
    let paused: BTreeSet<i32> = ctr
        .iter()
        .filter(|(_, _, p)| p.is_some())
        .map(|(s, _, _)| *s)
        .collect();
    let leaves = routing.accepting_shards();
    for h in (0u64..20_000).map(|i| i.wrapping_mul(0x9E37_79B9_7F4A_7C15)) {
        let accepting: Vec<i32> = leaves
            .iter()
            .copied()
            .filter(|s| routing.leaf_covers(&routing.leaf(*s).unwrap(), h) && !paused.contains(s))
            .collect();
        assert!(accepting.len() <= 1, "hash {h}: {accepting:?} accept");
        let leaf = routing.shard_for_hash(h);
        if accepting.is_empty() {
            assert!(
                paused.contains(&leaf),
                "hash {h} has no shard but is not paused"
            );
        }
    }
    // Counters of non-leaf, non-paused shards may exist (children before publish) but no
    // routing reaches them.
    for (s, _, p) in &ctr {
        if p.is_none() && !leaves.contains(s) {
            assert!((0u64..20_000).all(|h| routing.shard_for_hash(h.wrapping_mul(31)) != *s));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shard_split_crash_after_every_step_never_two_acceptors() {
    let Some((env, keys)) = split_env().await else {
        return;
    };
    let space = env.space("s").await;
    let f = env.folder(space.resource_id, "f").await;
    let ids = items(&env, f.resource_id, "j", 24).await;
    let rename_all = |round: usize| {
        let (env, ids) = (&env, &ids);
        async move {
            for id in ids {
                let fence = env.fence(&[*id]).await;
                let name = format!("{}x{round}", env.get(*id).await.name);
                env.svc
                    .rename(&env.ctx(), *id, &name, None, &fence)
                    .await
                    .unwrap();
            }
        }
    };
    let steps = [
        "split.paused",
        "split.children",
        "split.published",
        "split.resumed",
    ];
    for (shard, step) in steps.iter().enumerate() {
        let shard = i32::try_from(shard).unwrap();
        let st = (*step).to_owned();
        let svc = env
            .svc
            .clone()
            .with_crash_hook(Arc::new(move |s: &str| s == st) as CrashHook);
        let e = svc
            .split_shard(env.tenant, shard, &keys.signer, &keys.kid)
            .await
            .unwrap_err();
        assert!(is_crash(&e), "{e:?}");
        assert_single_acceptor(&env).await;
        if *step != "split.published" && *step != "split.resumed" {
            // Paused, not yet published: writers routed to the shard wait, then unavailable.
            let routing = current_routing(&env).await;
            if let Some(id) = ids.iter().find(|i| routing.shard_for(i) == shard) {
                let fence = env.fence(&[*id]).await;
                let e = env
                    .svc
                    .rename(&env.ctx(), *id, "blocked", None, &fence)
                    .await
                    .unwrap_err();
                assert_eq!(e.code(), ErrorCode::Unavailable);
            }
        }
        // Resume.
        let r = env
            .svc
            .split_shard(env.tenant, shard, &keys.signer, &keys.kid)
            .await
            .unwrap();
        assert_eq!(r.parent, shard);
        assert_single_acceptor(&env).await;
        rename_all(shard as usize).await;
    }
    let routing = current_routing(&env).await;
    assert_eq!(routing.generation, 5);
    assert_eq!(routing.accepting_shards().len(), 8);

    // Concurrent writers during a further split.
    let child = Routing::child_ids(4, 0).unwrap()[0];
    let stop = AtomicBool::new(false);
    let writers = async {
        let mut n = 0;
        while !stop.load(Ordering::SeqCst) {
            let id = ids[n % ids.len()];
            let fence = env.fence(&[id]).await;
            let name = format!("w{n:05}");
            match env.svc.rename(&env.ctx(), id, &name, None, &fence).await {
                Ok(_) => {}
                Err(e) if e.code() == ErrorCode::Unavailable => {}
                Err(e) => panic!("{e:?}"),
            }
            n += 1;
        }
        n
    };
    let splitter = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        env.svc
            .split_shard(env.tenant, child, &keys.signer, &keys.kid)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        stop.store(true, Ordering::SeqCst);
    };
    let (n, ()) = futures::join!(writers, splitter);
    assert!(n > 0);
    assert_single_acceptor(&env).await;

    // Journal: contiguous per shard; a closed parent ends at paused_at; every entry sits in
    // the shard its own routing generation assigns to its resource.
    JournalReader::verify_contiguity(env.pool(), env.tenant)
        .await
        .unwrap();
    for (s, next, paused) in counters(&env).await {
        if let Some(p) = paused {
            assert_eq!(next - 1, p, "closed shard {s} wrote after its pause");
        }
    }
    let t = env.tenant;
    let entries: Vec<(i32, Uuid, i64)> = env
        .pool()
        .transaction(move |tx| {
            Box::pin(async move {
                Ok(sqlx::query_as(
                    "SELECT shard, resource_id, routing_generation FROM journal_entries WHERE tenant_id = $1",
                )
                .bind(t.as_uuid())
                .fetch_all(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap();
    for (shard, rid, generation) in entries {
        let (r, j) = (env.router.clone(), env.tenant);
        let routing = env
            .pool()
            .transaction(move |tx| {
                let r = r.clone();
                Box::pin(async move { r.at(tx, j, generation).await })
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            routing.shard_for(&ResourceId::from_uuid(rid).unwrap()),
            shard
        );
    }

    // translate(): gen-1 positions of a split shard become its remaining range + children.
    let ctr = counters(&env).await;
    let paused0 = ctr.iter().find(|c| c.0 == 0).unwrap().2.unwrap();
    let out = env
        .svc
        .translate(env.tenant, &[(0, 0), (1, 10_000)], 1)
        .await;
    assert!(
        out.is_err(),
        "position beyond the head of a closed shard is still accepted?"
    );
    let out = env
        .svc
        .translate(
            env.tenant,
            &[
                (0, 0),
                (2, ctr.iter().find(|c| c.0 == 2).unwrap().2.unwrap()),
            ],
            1,
        )
        .await
        .unwrap();
    let kids0 = Routing::child_ids(4, 0).unwrap();
    let kids_child = Routing::child_ids(4, kids0[0]).unwrap();
    let shards: Vec<(i32, i64, Option<i64>)> = out
        .iter()
        .map(|p| (p.shard, p.after, p.closed_at))
        .collect();
    let mut want = vec![(0, 0, Some(paused0))];
    if paused0 == 0 {
        want.clear();
    }
    let paused_child = ctr.iter().find(|c| c.0 == kids0[0]).unwrap().2.unwrap();
    if paused_child > 0 {
        want.push((kids0[0], 0, Some(paused_child)));
    }
    want.push((kids_child[0], 0, None));
    want.push((kids_child[1], 0, None));
    want.push((kids0[1], 0, None));
    let kids2 = Routing::child_ids(4, 2).unwrap();
    want.push((kids2[0], 0, None));
    want.push((kids2[1], 0, None));
    assert_eq!(shards, want);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsigned_or_unverifiable_routing_generations_are_refused() {
    let Some((env, keys)) = split_env().await else {
        return;
    };
    let space = env.space("s").await;
    let id = env.item(space.resource_id, "x").await.resource_id;
    env.svc
        .split_shard(env.tenant, 3, &keys.signer, &keys.kid)
        .await
        .unwrap();
    let fence = env.fence(&[id]).await;
    env.svc
        .rename(&env.ctx(), id, "y", None, &fence)
        .await
        .unwrap();
    // A service without the routing key refuses generation 2.
    let blind = ResourceService::new(env.pool().clone(), env.policy).unwrap();
    let fence = env.fence(&[id]).await;
    let e = blind
        .rename(&env.ctx(), id, "z", None, &fence)
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::Internal);
    // An unsigned generation 3 is refused by everyone (fail closed).
    env.exec_sql(&format!(
        "INSERT INTO journal_routing (tenant_id, routing_generation, shard_count, shard_map, state) \
         SELECT tenant_id, 3, shard_count, shard_map, 'active' FROM journal_routing \
         WHERE tenant_id = '{}' AND routing_generation = 2",
        env.tenant
    ))
    .await;
    let fence = env.fence(&[id]).await;
    let e = env
        .svc
        .rename(&env.ctx(), id, "z", None, &fence)
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::Internal);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn measured_trigger_reports_hot_shards() {
    let Some((env, _keys)) = split_env().await else {
        return;
    };
    // Reduced thresholds: any wait counts, 1 s window, budget 1/s.
    let trigger = Arc::new(cs_resources::split::SplitTrigger::with_thresholds(
        Duration::ZERO,
        Duration::from_millis(500),
        1,
    ));
    let router = env.router.clone().with_trigger(trigger.clone());
    let env = env.with_router(router);
    let space = env.space("s").await;
    let id = env.item(space.resource_id, "x").await.resource_id;
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_millis(700) {
        let fence = env.fence(&[id]).await;
        let name = format!("n{}", start.elapsed().as_micros());
        env.svc
            .rename(&env.ctx(), id, &name, None, &fence)
            .await
            .unwrap();
    }
    let routing = current_routing(&env).await;
    let due = trigger.due(std::time::Instant::now());
    assert!(
        due.contains(&(env.tenant, routing.shard_for(&id))),
        "{due:?}"
    );
    env.cleanup().await;
}

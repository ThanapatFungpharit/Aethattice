//! Resources-domain DB tests (M2 slice B1): App. F.1 transitions, journal contiguity, hierarchy
//! races, name uniqueness, creation-saga crash injection, fences, exactly-once journal/outbox.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use cs_common::error::ErrorCode;
use cs_common::id::{ResourceId, TenantId};
use cs_ops::saga::{CrashHook, CrashPoint, SagaState};
use cs_resources::events::{self, ResourceChange};
use cs_resources::fence::ResourceFence;
use cs_resources::journal::JournalReader;
use cs_resources::{
    InvalidKind, ResourceError, ResourceState, ResourcesPolicy, RestoreTarget, SpaceKind,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn assert_err<T: std::fmt::Debug>(
    r: Result<T, ResourceError>,
    want: ErrorCode,
    detail: Option<&str>,
) {
    match r {
        Ok(v) => panic!("expected {want:?}, got Ok({v:?})"),
        Err(e) => {
            assert_eq!(e.code(), want, "{e:?}");
            if let Some(d) = detail {
                assert_eq!(e.detail_code(), Some(d), "{e:?}");
            }
        }
    }
}

/// F.1-1..8: every legal transition, and illegal ones rejected (conflict, or the D.3 code
/// that precedes it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f1_transitions_and_illegal_rejections() {
    let Some(env) = Env::new().await else { return };
    let ctx = env.ctx();
    let s = env.space("Team").await;
    assert_eq!(s.state, ResourceState::Active);
    assert_eq!(s.space_id, s.resource_id);
    let f = env.folder(s.resource_id, "Docs").await;
    let i = env.item(f.resource_id, "notes").await;
    assert_eq!(f.state, ResourceState::Active);
    assert_eq!(f.depth, 1);
    assert_eq!(i.depth, 2);
    assert_eq!(env.journal_ops(f.resource_id).await, ["create", "activate"]);

    // Structural tenant isolation: another tenant never sees the row.
    let other = TenantId::generate().unwrap();
    assert_err(
        env.svc.get(other, f.resource_id).await,
        ErrorCode::NotFound,
        None,
    );

    // Illegal: active -> active (restore), active -> purging (purge).
    let fence = env.fence(&[f.resource_id]).await;
    assert_err(
        env.svc
            .restore(&ctx, f.resource_id, &RestoreTarget::default(), None, &fence)
            .await,
        ErrorCode::Conflict,
        None,
    );
    assert_err(env.purge(f.resource_id).await, ErrorCode::Conflict, None);

    // F.1-8: rename and move keep the state.
    let r = env
        .svc
        .rename(
            &ctx,
            i.resource_id,
            "notes-2",
            None,
            &env.fence(&[i.resource_id]).await,
        )
        .await
        .unwrap();
    assert_eq!(r.resource.state, ResourceState::Active);
    let g = env.folder(s.resource_id, "Other").await;
    let m = env
        .svc
        .move_resource(
            &ctx,
            i.resource_id,
            g.resource_id,
            None,
            &env.fence(&[i.resource_id, g.resource_id]).await,
        )
        .await
        .unwrap();
    assert_eq!(m.resource.state, ResourceState::Active);
    assert_eq!(m.resource.generation, i.generation + 1);
    env.svc
        .move_resource(
            &ctx,
            i.resource_id,
            f.resource_id,
            None,
            &env.fence(&[i.resource_id, f.resource_id]).await,
        )
        .await
        .unwrap();

    // F.1-3 / F.1-7: trash marks only the target; the descendant is hidden.
    let t = env
        .svc
        .trash(
            &ctx,
            f.resource_id,
            None,
            &env.fence(&[f.resource_id]).await,
        )
        .await
        .unwrap();
    assert_eq!(t.resource.state, ResourceState::Trashed);
    assert!(t.resource.trashed_at_us.is_some());
    assert_eq!(
        t.resource.trashed_by.as_deref(),
        Some(format!("user:{}", env.actor).as_str())
    );
    assert_eq!(env.get(i.resource_id).await.state, ResourceState::Active);
    assert!(env.svc.is_hidden(env.tenant, i.resource_id).await.unwrap());
    // Trashed or hidden: resource_trashed before anything else (D.3-1 step 2).
    assert_err(
        env.svc
            .trash(
                &ctx,
                f.resource_id,
                None,
                &env.fence(&[f.resource_id]).await,
            )
            .await,
        ErrorCode::ResourceTrashed,
        None,
    );
    assert_err(
        env.svc
            .rename(
                &ctx,
                f.resource_id,
                "x",
                None,
                &env.fence(&[f.resource_id]).await,
            )
            .await,
        ErrorCode::ResourceTrashed,
        None,
    );
    assert_err(
        env.svc
            .rename(
                &ctx,
                i.resource_id,
                "x",
                None,
                &env.fence(&[i.resource_id]).await,
            )
            .await,
        ErrorCode::ResourceTrashed,
        None,
    );
    assert_err(
        env.svc
            .move_resource(
                &ctx,
                i.resource_id,
                g.resource_id,
                None,
                &env.fence(&[i.resource_id, g.resource_id]).await,
            )
            .await,
        ErrorCode::ResourceTrashed,
        None,
    );
    assert_err(
        env.create(ITEM, Some(f.resource_id), "new").await,
        ErrorCode::ResourceTrashed,
        None,
    );
    assert_err(
        env.svc
            .move_resource(
                &ctx,
                g.resource_id,
                f.resource_id,
                None,
                &env.fence(&[g.resource_id, f.resource_id]).await,
            )
            .await,
        ErrorCode::ResourceTrashed,
        None,
    );
    assert_eq!(
        env.scalar(&format!(
            "SELECT count(*) FROM purge_schedule WHERE tenant_id = '{}' AND resource_id = '{}'",
            env.tenant, f.resource_id
        ))
        .await,
        1
    );

    // F.1-4: restore makes the subtree visible again; the schedule entry goes away.
    let rr = env
        .svc
        .restore(
            &ctx,
            f.resource_id,
            &RestoreTarget::default(),
            None,
            &env.fence(&[f.resource_id]).await,
        )
        .await
        .unwrap();
    assert_eq!(rr.resource.state, ResourceState::Active);
    assert!(rr.resource.trashed_at_us.is_none() && rr.resource.trashed_by.is_none());
    assert!(!env.svc.is_hidden(env.tenant, i.resource_id).await.unwrap());
    assert_eq!(
        env.scalar(&format!(
            "SELECT count(*) FROM purge_schedule WHERE tenant_id = '{}'",
            env.tenant
        ))
        .await,
        0
    );

    // trashed -> purging -> purged; purged is terminal and invisible.
    env.svc
        .trash(
            &ctx,
            i.resource_id,
            None,
            &env.fence(&[i.resource_id]).await,
        )
        .await
        .unwrap();
    let p = env.purge(i.resource_id).await.unwrap();
    assert_eq!(p.purged, vec![i.resource_id]);
    assert_eq!(env.get(i.resource_id).await.state, ResourceState::Purged);
    let ops = env.journal_ops(i.resource_id).await;
    assert_eq!(&ops[ops.len() - 3..], ["trash", "purge_start", "purge"]);
    let fence_i = ResourceFence::new(vec![]);
    assert_err(
        env.svc.get(env.tenant, i.resource_id).await,
        ErrorCode::NotFound,
        None,
    );
    assert_err(
        env.svc.trash(&ctx, i.resource_id, None, &fence_i).await,
        ErrorCode::NotFound,
        None,
    );
    assert_err(
        env.svc
            .restore(
                &ctx,
                i.resource_id,
                &RestoreTarget::default(),
                None,
                &fence_i,
            )
            .await,
        ErrorCode::NotFound,
        None,
    );
    assert_err(
        env.svc
            .rename(&ctx, i.resource_id, "z", None, &fence_i)
            .await,
        ErrorCode::NotFound,
        None,
    );
    assert_err(env.purge(i.resource_id).await, ErrorCode::NotFound, None);

    // If-Match.
    let cur = env.get(f.resource_id).await;
    assert_err(
        env.svc
            .rename(
                &ctx,
                f.resource_id,
                "Docs2",
                Some(cur.version + 7),
                &env.fence(&[f.resource_id]).await,
            )
            .await,
        ErrorCode::PreconditionFailed,
        None,
    );
    env.svc
        .rename(
            &ctx,
            f.resource_id,
            "Docs2",
            Some(cur.version),
            &env.fence(&[f.resource_id]).await,
        )
        .await
        .unwrap();

    // Locks: legal hold and unexpired retention refuse trash with `locked`.
    let held = env.item(s.resource_id, "held").await;
    env.exec_sql(&format!(
        "UPDATE resources SET legal_hold = true WHERE resource_id = '{}'",
        held.resource_id
    ))
    .await;
    assert_err(
        env.svc
            .trash(
                &ctx,
                held.resource_id,
                None,
                &env.fence(&[held.resource_id]).await,
            )
            .await,
        ErrorCode::Locked,
        None,
    );
    let ret = env.item(s.resource_id, "retained").await;
    env.exec_sql(&format!(
        "UPDATE resources SET retention_until = now() + interval '1 day' WHERE resource_id = '{}'",
        ret.resource_id
    ))
    .await;
    assert_err(
        env.svc
            .trash(
                &ctx,
                ret.resource_id,
                None,
                &env.fence(&[ret.resource_id]).await,
            )
            .await,
        ErrorCode::Locked,
        None,
    );

    // OP-8: personal spaces are not trashable; one personal space per user.
    let k = key();
    let personal = env
        .svc
        .create_space(
            &env.exec,
            &ctx,
            SpaceKind::Personal,
            "Me",
            Some(env.actor),
            &k,
            [1; 32],
            &ResourceFence::system(),
        )
        .await
        .unwrap()
        .resource;
    assert_eq!(personal.space_kind, Some(SpaceKind::Personal));
    assert_err(
        env.svc
            .trash(
                &ctx,
                personal.resource_id,
                None,
                &env.fence(&[personal.resource_id]).await,
            )
            .await,
        ErrorCode::Conflict,
        None,
    );
    assert_err(
        env.svc
            .create_space(
                &env.exec,
                &ctx,
                SpaceKind::Personal,
                "Me2",
                Some(env.actor),
                &key(),
                [2; 32],
                &ResourceFence::system(),
            )
            .await,
        ErrorCode::Conflict,
        None,
    );

    // The tenant resource: ID = tenant ID, idempotent.
    let a = env
        .svc
        .create_tenant_resource(&env.exec, env.tenant, env.actor, "Acme")
        .await
        .unwrap();
    let b = env
        .svc
        .create_tenant_resource(&env.exec, env.tenant, env.actor, "Acme")
        .await
        .unwrap();
    assert_eq!(a.resource.resource_id.into_uuid(), env.tenant.into_uuid());
    assert_eq!(a.operation_id, b.operation_id);
    assert_eq!(a.resource.type_name, "core.tenant");

    // Validation codes.
    assert_err(
        env.create(ITEM, Some(g.resource_id), "a/b").await,
        ErrorCode::InvalidRequest,
        Some("invalid_name"),
    );
    assert_err(
        env.create("nope.type", Some(g.resource_id), "a").await,
        ErrorCode::InvalidRequest,
        Some("unknown_resource_type"),
    );
    let leaf = env.item(g.resource_id, "leaf").await;
    assert_err(
        env.create(ITEM, Some(leaf.resource_id), "a").await,
        ErrorCode::InvalidRequest,
        Some("type_not_accepted"),
    );
    assert_err(
        env.create_with(
            &env.exec,
            ITEM,
            Some(ResourceId::generate().unwrap()),
            "a",
            &key(),
            &ResourceFence::system(),
        )
        .await,
        ErrorCode::NotFound,
        None,
    );
    assert_err(
        env.svc
            .move_resource(
                &ctx,
                g.resource_id,
                g.resource_id,
                None,
                &env.fence(&[g.resource_id]).await,
            )
            .await,
        ErrorCode::InvalidRequest,
        Some("move_into_descendant"),
    );
    // A shared space is trashable; its contents are then hidden.
    env.svc
        .trash(
            &ctx,
            s.resource_id,
            None,
            &env.fence(&[s.resource_id]).await,
        )
        .await
        .unwrap();
    assert!(
        env.svc
            .is_hidden(env.tenant, leaf.resource_id)
            .await
            .unwrap()
    );
    env.cleanup().await;
}

/// 19.1-1/2/4/5, C.3-7: journal contiguity under concurrent writers, positions on rows, gap
/// detection and the low watermark.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn journal_contiguous_under_concurrent_writers() {
    let policy = ResourcesPolicy {
        journal_shards: 3,
        ..Default::default()
    };
    let Some(env) = Env::with_policy(policy).await else {
        return;
    };
    let env = Arc::new(env);
    let s = env.space("J").await;
    let mut folders = Vec::new();
    for n in 0..6 {
        folders.push(
            env.folder(s.resource_id, &format!("f{n}"))
                .await
                .resource_id,
        );
    }
    let before = env.journal_count().await;
    let ok = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for w in 0..8usize {
        let (env, folders, ok) = (env.clone(), folders.clone(), ok.clone());
        tasks.push(tokio::spawn(async move {
            for n in 0..8usize {
                let id = folders[(w + n) % folders.len()];
                let fence = env.fence(&[id]).await;
                let r = if n % 2 == 0 {
                    env.svc
                        .rename(&env.ctx(), id, &format!("w{w}-n{n}"), None, &fence)
                        .await
                        .map(|_| ())
                } else {
                    env.svc
                        .update_metadata(
                            &env.ctx(),
                            id,
                            &serde_json::json!({ "w": w, "n": n }),
                            None,
                            &fence,
                        )
                        .await
                        .map(|_| ())
                };
                match r {
                    Ok(()) => {
                        ok.fetch_add(1, Ordering::SeqCst);
                    }
                    // A concurrent writer changed nothing the fence covers, so the only
                    // acceptable failure is none at all.
                    Err(e) => panic!("{e:?}"),
                }
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let n_ok = i64::try_from(ok.load(Ordering::SeqCst)).unwrap();
    assert_eq!(
        env.journal_count().await - before,
        n_ok,
        "one journal entry per mutation"
    );
    let checked = JournalReader::verify_contiguity(env.pool(), env.tenant)
        .await
        .unwrap();
    assert_eq!(i64::try_from(checked).unwrap(), env.journal_count().await);
    let heads = JournalReader::heads(env.pool(), env.tenant).await.unwrap();
    assert!(heads.len() <= 3 && !heads.is_empty());
    assert!(
        heads
            .iter()
            .all(|h| h.low_watermark == 1 && (0..3).contains(&h.shard))
    );

    // Every row stores its last journal position (19.1-5).
    for id in folders.iter().chain([&s.resource_id]) {
        let r = env.get(*id).await;
        let last = env
            .scalar(&format!(
                "SELECT max(sequence) FROM journal_entries WHERE tenant_id = '{}' AND resource_id = '{}' AND shard = {}",
                env.tenant, id, r.journal.shard
            ))
            .await;
        assert_eq!(r.journal.sequence, last);
        let others = env
            .scalar(&format!(
                "SELECT count(*) FROM journal_entries WHERE tenant_id = '{}' AND resource_id = '{}' AND shard <> {}",
                env.tenant, id, r.journal.shard
            ))
            .await;
        assert_eq!(others, 0, "a resource always uses one shard (hash mod J)");
    }

    // Gap detection: remove one entry in the middle of a shard.
    let h = heads.iter().max_by_key(|h| h.head).unwrap();
    assert!(h.head >= 3);
    env.exec_sql(&format!(
        "DELETE FROM journal_entries WHERE tenant_id = '{}' AND shard = {} AND sequence = 2",
        env.tenant, h.shard
    ))
    .await;
    match JournalReader::read(env.pool(), env.tenant, h.shard, 0, 100).await {
        Err(ResourceError::JournalGap { expected: 2, .. }) => {}
        other => panic!("{other:?}"),
    }
    assert!(
        JournalReader::verify_contiguity(env.pool(), env.tenant)
            .await
            .is_err()
    );
    // Below the low watermark: cursor_expired.
    env.exec_sql(&format!(
        "UPDATE journal_counters SET low_watermark = 3 WHERE tenant_id = '{}' AND shard = {}",
        env.tenant, h.shard
    ))
    .await;
    assert_err(
        JournalReader::read(env.pool(), env.tenant, h.shard, 0, 10).await,
        ErrorCode::CursorExpired,
        None,
    );
    assert!(
        JournalReader::read(env.pool(), env.tenant, h.shard, 2, 10)
            .await
            .is_ok()
    );
    Arc::try_unwrap(env).ok().unwrap().cleanup().await;
}

/// §5.3: concurrent opposite moves never create a cycle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_opposite_moves_never_create_a_cycle() {
    let Some(env) = Env::new().await else { return };
    let env = Arc::new(env);
    let s = env.space("M").await;
    for round in 0..8 {
        let a = env
            .folder(s.resource_id, &format!("a{round}"))
            .await
            .resource_id;
        let b = env
            .folder(s.resource_id, &format!("b{round}"))
            .await
            .resource_id;
        let fa = env.fence(&[a, b]).await;
        let fb = fa.clone();
        let (e1, e2) = (env.clone(), env.clone());
        let t1 =
            tokio::spawn(async move { e1.svc.move_resource(&e1.ctx(), a, b, None, &fa).await });
        let t2 =
            tokio::spawn(async move { e2.svc.move_resource(&e2.ctx(), b, a, None, &fb).await });
        let (r1, r2) = (t1.await.unwrap(), t2.await.unwrap());
        let oks = [r1.is_ok(), r2.is_ok()].iter().filter(|x| **x).count();
        assert_eq!(oks, 1, "round {round}: {r1:?} / {r2:?}");
        for r in [r1, r2] {
            if let Err(e) = r {
                // The loser either re-reads and sees the cycle, or its fence (the winner bumped
                // the moved row's generation) sends it back to re-authorization.
                assert!(
                    matches!(
                        e,
                        ResourceError::Invalid(InvalidKind::MoveIntoDescendant)
                            | ResourceError::FenceMismatch(_)
                    ),
                    "{e:?}"
                );
            }
        }
        // No cycle: both reach the space root.
        assert!(env.walk_depth(a).await <= 2);
        assert!(env.walk_depth(b).await <= 2);
        // Retrying the loser with a fresh fence now always reports the cycle.
        let (x, y) = if env.get(a).await.parent_id == Some(b) {
            (b, a)
        } else {
            (a, b)
        };
        assert_err(
            env.svc
                .move_resource(&env.ctx(), x, y, None, &env.fence(&[x, y]).await)
                .await,
            ErrorCode::InvalidRequest,
            Some("move_into_descendant"),
        );
    }
    Arc::try_unwrap(env).ok().unwrap().cleanup().await;
}

/// [R8]: a create racing a deepening move never yields depth > 256.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_under_deepening_move_never_exceeds_depth_256() {
    let Some(env) = Env::new().await else { return };
    let env = Arc::new(env);
    let s = env.space("D").await;
    for round in 0..3 {
        // Chain P: depth 1..=200; chain Q: depth 1..=56. Moving q1 under p200 gives q56
        // depth 256 exactly. Heads are created through the API; the long tails are inserted
        // directly (setup only) to keep the test fast.
        let p1 = env
            .folder(s.resource_id, &format!("r{round}-p1"))
            .await
            .resource_id;
        let p = *insert_chain(&env, s.resource_id, p1, &format!("r{round}-p"), 2, 200)
            .await
            .last()
            .unwrap();
        let q1 = env
            .folder(s.resource_id, &format!("r{round}-q1"))
            .await
            .resource_id;
        let q56 = *insert_chain(&env, s.resource_id, q1, &format!("r{round}-q"), 2, 56)
            .await
            .last()
            .unwrap();
        assert_eq!(env.get(q1).await.height_bound, 55);
        assert_eq!(env.walk_depth(q56).await, 56);
        assert_eq!(env.walk_depth(p).await, 200);
        if round == 0 {
            // The depth limit itself: depth 256 is accepted, 257 is refused.
            let deep = *insert_chain(&env, s.resource_id, p, &format!("r{round}-p"), 201, 255)
                .await
                .last()
                .unwrap();
            let at256 = env.create(FOLDER, Some(deep), "at-256").await.unwrap();
            let at256 = at256.resource.resource_id;
            assert_eq!(env.walk_depth(at256).await, 256);
            assert_err(
                env.create(ITEM, Some(at256), "too-deep").await,
                ErrorCode::InvalidRequest,
                Some("depth_limit"),
            );
        }
        let fence_move = env.fence(&[q1, p]).await;
        let fence_create = env.fence(&[q56]).await;
        let (e1, e2) = (env.clone(), env.clone());
        let mv = tokio::spawn(async move {
            e1.svc
                .move_resource(&e1.ctx(), q1, p, None, &fence_move)
                .await
        });
        let cr = tokio::spawn(async move {
            e2.create_with(&e2.exec, ITEM, Some(q56), "leaf", &key(), &fence_create)
                .await
        });
        let (mv, cr) = (mv.await.unwrap(), cr.await.unwrap());
        assert!(
            !(mv.is_ok() && cr.is_ok()),
            "round {round}: both succeeded, depth would be 257"
        );
        assert!(mv.is_ok() || cr.is_ok(), "round {round}: {mv:?} / {cr:?}");
        if let Ok(c) = &cr {
            assert!(env.walk_depth(c.resource.resource_id).await <= 256);
            assert_err(mv, ErrorCode::InvalidRequest, Some("depth_limit"));
            // Deterministic follow-up: the move stays refused.
            assert_err(
                env.svc
                    .move_resource(&env.ctx(), q1, p, None, &env.fence(&[q1, p]).await)
                    .await,
                ErrorCode::InvalidRequest,
                Some("depth_limit"),
            );
        } else {
            assert_eq!(env.walk_depth(q56).await, 256);
            // The loser saw the deeper chain, or its fence (q1's generation was bumped by the
            // move) sent it back to re-authorization.
            match cr {
                Err(ResourceError::FenceMismatch(_)) => {}
                other => assert_err(other, ErrorCode::InvalidRequest, Some("depth_limit")),
            }
            assert_err(
                env.create(ITEM, Some(q56), "leaf2").await,
                ErrorCode::InvalidRequest,
                Some("depth_limit"),
            );
        }
    }
    Arc::try_unwrap(env).ok().unwrap().cleanup().await;
}

/// Test setup only: insert a chain of active folders `prefix{from}..=prefix{to}` below `head`
/// (which is at depth `from - 1`), with correct depths and height bounds on the new rows, on
/// `head` and on the space root. Returns the inserted IDs, top first.
async fn insert_chain(
    env: &Env,
    space: ResourceId,
    head: ResourceId,
    prefix: &str,
    from: i32,
    to: i32,
) -> Vec<ResourceId> {
    let mut ids = Vec::new();
    let mut parent = head;
    let mut sql = String::new();
    for d in from..=to {
        let id = ResourceId::generate().unwrap();
        let name = format!("{prefix}{d}");
        sql.push_str(&format!(
            "INSERT INTO resources (tenant_id, resource_id, type_name, space_id, parent_id, name, name_key, \
             creator_id, state, content_kind, depth, height_bound, journal_shard, journal_seq, routing_generation, \
             version) VALUES ('{t}', '{id}', '{FOLDER}', '{space}', '{parent}', '{name}', convert_to('{name}', 'UTF8'), \
             '{a}', 'active', 'none', {d}, {hb}, 0, 1, 1, 1);",
            t = env.tenant,
            a = env.actor,
            hb = to - d,
        ));
        ids.push(id);
        parent = id;
    }
    sql.push_str(&format!(
        "UPDATE resources SET height_bound = GREATEST(height_bound, {h}) WHERE resource_id = '{head}'; \
         UPDATE resources SET height_bound = GREATEST(height_bound, {to}) WHERE resource_id = '{space}';",
        h = to - from + 1,
    ));
    env.exec_sql(&sql).await;
    ids
}

/// Name uniqueness among non-trashed siblings under concurrent creates and renames,
/// case-folded; trash releases the name; restore conflicts with `name_exists`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn name_uniqueness_races() {
    let Some(env) = Env::new().await else { return };
    let env = Arc::new(env);
    let s = env.space("N").await;
    let f = env.folder(s.resource_id, "dir").await.resource_id;
    let names = ["Report", "REPORT", "report", "rEpOrT", "Report", "REPORT"];
    let mut tasks = Vec::new();
    for n in names {
        let e = env.clone();
        tasks.push(tokio::spawn(
            async move { e.create(ITEM, Some(f), n).await },
        ));
    }
    let mut winners = Vec::new();
    for t in tasks {
        match t.await.unwrap() {
            Ok(c) => winners.push(c.resource.resource_id),
            Err(e) => assert_eq!(e.detail_code(), Some("name_exists"), "{e:?}"),
        }
    }
    assert_eq!(winners.len(), 1);
    // Losers are either refused up front or compensated to purged: never active.
    let active = env
        .scalar(&format!(
            "SELECT count(*) FROM resources WHERE tenant_id = '{}' AND parent_id = '{f}' AND state = 'active'",
            env.tenant
        ))
        .await;
    assert_eq!(active, 1);
    let live = env
        .scalar(&format!(
            "SELECT count(*) FROM folder_names WHERE tenant_id = '{}' AND parent_id = '{f}'",
            env.tenant
        ))
        .await;
    assert_eq!(live, 1);

    // Concurrent renames of distinct items to one name.
    let mut items = Vec::new();
    for n in 0..6 {
        items.push(env.item(f, &format!("i{n}")).await.resource_id);
    }
    let mut tasks = Vec::new();
    for id in items.clone() {
        let e = env.clone();
        tasks.push(tokio::spawn(async move {
            let fence = e.fence(&[id]).await;
            e.svc.rename(&e.ctx(), id, "Same", None, &fence).await
        }));
    }
    let mut ok = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(e) => assert_eq!(e.detail_code(), Some("name_exists"), "{e:?}"),
        }
    }
    assert_eq!(ok, 1);

    // Trash releases the name; restore then conflicts; restore under a new name works.
    let holder = winners[0];
    env.svc
        .trash(&env.ctx(), holder, None, &env.fence(&[holder]).await)
        .await
        .unwrap();
    let again = env.item(f, "report").await.resource_id;
    assert_err(
        env.svc
            .restore(
                &env.ctx(),
                holder,
                &RestoreTarget::default(),
                None,
                &env.fence(&[holder]).await,
            )
            .await,
        ErrorCode::Conflict,
        Some("name_exists"),
    );
    let r = env
        .svc
        .restore(
            &env.ctx(),
            holder,
            &RestoreTarget {
                new_parent: None,
                new_name: Some("Report (1)".into()),
            },
            None,
            &env.fence(&[holder]).await,
        )
        .await
        .unwrap();
    assert_eq!(r.resource.name, "Report (1)");
    assert_ne!(again, holder);
    // Moving into a folder holding the name also conflicts.
    let g = env.folder(s.resource_id, "other").await.resource_id;
    let clash = env.item(g, "REPORT").await.resource_id;
    assert_err(
        env.svc
            .move_resource(&env.ctx(), clash, f, None, &env.fence(&[clash, f]).await)
            .await,
        ErrorCode::Conflict,
        Some("name_exists"),
    );
    Arc::try_unwrap(env).ok().unwrap().cleanup().await;
}

fn recording_hook(points: Arc<Mutex<Vec<CrashPoint>>>) -> CrashHook {
    Arc::new(move |p: &CrashPoint| {
        points.lock().unwrap().push(p.clone());
        false
    })
}

fn crash_at(n: usize) -> CrashHook {
    let seen = Arc::new(AtomicUsize::new(0));
    Arc::new(move |_p: &CrashPoint| seen.fetch_add(1, Ordering::SeqCst) == n)
}

async fn operation_of(
    env: &Env,
    k: &cs_common::idempotency::IdempotencyKey,
) -> cs_common::id::OperationId {
    let sql = format!(
        "SELECT operation_id FROM sagas WHERE tenant_id = '{}' AND idempotency_key = '{}'",
        env.tenant,
        k.as_str()
    );
    let sql = Arc::new(sql);
    let id: uuid::Uuid = env
        .t
        .pool(&OPS)
        .transaction(move |tx| {
            let sql = sql.clone();
            Box::pin(async move {
                Ok(
                    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.as_str().to_owned()))
                        .fetch_one(tx.conn())
                        .await?,
                )
            })
        })
        .await
        .unwrap();
    cs_common::id::OperationId::from_uuid(id).unwrap()
}

/// §5.1: crash injection after every step of the creation saga (forward path and the
/// deadline-abort compensation path). Every run converges to exactly one outcome with exactly
/// one journal entry and one outbox event per committed step.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creation_saga_crash_injection_after_every_step() {
    let Some(env) = Env::new().await else { return };
    let s = env.space("C").await;
    let parent = env.folder(s.resource_id, "p").await.resource_id;

    // Forward path: record the crash points of a clean run.
    let points = Arc::new(Mutex::new(Vec::new()));
    let rec_exec = env.exec_with(Some(recording_hook(points.clone())));
    env.create_with(
        &rec_exec,
        ITEM,
        Some(parent),
        "probe",
        &key(),
        &env.fence(&[parent]).await,
    )
    .await
    .unwrap();
    let n_points = points.lock().unwrap().len();
    assert!(n_points >= 6, "{:?}", points.lock().unwrap());

    for n in 0..n_points {
        let k = key();
        let name = format!("fwd-{n}");
        let crashing = env.exec_with(Some(crash_at(n)));
        let fence = env.fence(&[parent]).await;
        let first = env
            .create_with(&crashing, ITEM, Some(parent), &name, &k, &fence)
            .await;
        assert!(
            matches!(first, Err(ResourceError::OutcomeUnknown)),
            "point {n}: {first:?}"
        );
        // Recovery: a repeated request (same key) or the reconciler drives it to the end.
        let done = env
            .create_with(
                &env.exec,
                ITEM,
                Some(parent),
                &name,
                &k,
                &env.fence(&[parent]).await,
            )
            .await
            .unwrap();
        let id = done.resource.resource_id;
        assert_eq!(done.resource.state, ResourceState::Active, "point {n}");
        assert_eq!(
            env.journal_ops(id).await,
            ["create", "activate"],
            "point {n}"
        );
        assert_eq!(
            env.events(id).await,
            ["resource.creating", "resource.created"],
            "point {n}"
        );
        assert_eq!(done.outbox.len(), 2);
        // A third delivery changes nothing.
        let again = env
            .create_with(
                &env.exec,
                ITEM,
                Some(parent),
                &name,
                &k,
                &env.fence(&[parent]).await,
            )
            .await
            .unwrap();
        assert_eq!(again.operation_id, done.operation_id);
        assert_eq!(env.journal_ops(id).await.len(), 2);
    }

    // Compensation path: step 1 committed, then the pre-pivot deadline passes.
    let short = with_deadline(&env, Duration::from_millis(1500));
    let points = Arc::new(Mutex::new(Vec::new()));
    {
        // Probe: crash right after step 1, then record the abort run's points.
        let k = key();
        let after_insert: CrashHook = Arc::new(
            |p: &CrashPoint| matches!(p, CrashPoint::AfterStepTx { step, kind } if step == "insert" && *kind == "apply"),
        );
        let req_exec = env.exec_with(Some(after_insert));
        let _ = create_via(&env, &short, &req_exec, parent, "comp-probe", &k).await;
        tokio::time::sleep(Duration::from_millis(1600)).await;
        let op = operation_of(&env, &k).await;
        let st = env
            .exec_with(Some(recording_hook(points.clone())))
            .drive(env.tenant, op)
            .await
            .unwrap();
        assert_eq!(st, SagaState::Compensated);
    }
    let n_comp = points.lock().unwrap().len();
    assert!(n_comp >= 3, "{:?}", points.lock().unwrap());
    for n in 0..n_comp {
        let k = key();
        let name = format!("comp-{n}");
        let after_insert: CrashHook = Arc::new(
            |p: &CrashPoint| matches!(p, CrashPoint::AfterStepTx { step, kind } if step == "insert" && *kind == "apply"),
        );
        let _ = create_via(
            &env,
            &short,
            &env.exec_with(Some(after_insert)),
            parent,
            &name,
            &k,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(1600)).await;
        let op = operation_of(&env, &k).await;
        let crashed = env.exec_with(Some(crash_at(n))).drive(env.tenant, op).await;
        assert!(crashed.is_err(), "point {n}: {crashed:?}");
        assert_eq!(
            env.exec.drive(env.tenant, op).await.unwrap(),
            SagaState::Compensated,
            "point {n}"
        );
        let rec = env.exec.load(env.tenant, op).await.unwrap();
        let input_id = env
            .scalar(&format!(
                "SELECT count(*) FROM resources WHERE tenant_id = '{}' AND name = '{name}' AND state = 'purged'",
                env.tenant
            ))
            .await;
        assert_eq!(input_id, 1, "point {n}: {:?}", rec.state);
        // The name is free again and the journal shows create then purge, exactly once.
        let ops = env
            .scalar(&format!(
                "SELECT count(*) FROM journal_entries j JOIN resources r ON r.tenant_id = j.tenant_id AND r.resource_id = j.resource_id \
                 WHERE r.tenant_id = '{}' AND r.name = '{name}'",
                env.tenant
            ))
            .await;
        assert_eq!(ops, 2, "point {n}");
        env.item(parent, &name).await;
    }
    JournalReader::verify_contiguity(env.pool(), env.tenant)
        .await
        .unwrap();
    env.cleanup().await;
}

fn with_deadline(env: &Env, d: Duration) -> cs_resources::ResourceService {
    env.svc.clone().with_create_deadline(d)
}

async fn create_via(
    env: &Env,
    svc: &cs_resources::ResourceService,
    exec: &cs_ops::saga::SagaExecutor,
    parent: ResourceId,
    name: &str,
    k: &cs_common::idempotency::IdempotencyKey,
) -> Result<cs_resources::Created, ResourceError> {
    let req = cs_resources::CreateRequest {
        type_name: ITEM.into(),
        parent_id: Some(parent),
        name: name.into(),
        space_kind: None,
        owner_id: None,
        metadata: None,
        resource_id: None,
    };
    svc.create(
        exec,
        &env.ctx(),
        &req,
        k,
        [9; 32],
        &env.fence(&[parent]).await,
    )
    .await
}

/// §6.2: a stale fence (or a decision older than the age fence) rolls the write back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fence_mismatch_rolls_back() {
    let Some(env) = Env::new().await else { return };
    let ctx = env.ctx();
    let s = env.space("F").await;
    let f = env.folder(s.resource_id, "f").await;
    let g = env.folder(s.resource_id, "g").await;
    let i = env.item(f.resource_id, "i").await;

    let stale = env.fence(&[i.resource_id, g.resource_id]).await;
    // An ACL change on an ancestor (acl_change writes are slice B4; simulated here).
    env.exec_sql(&format!(
        "UPDATE resources SET acl_version = acl_version + 1 WHERE resource_id = '{}'",
        f.resource_id
    ))
    .await;
    let (j0, o0, v0) = (
        env.journal_count().await,
        env.outbox_count().await,
        env.get(i.resource_id).await.version,
    );
    let check_unchanged = || async {
        assert_eq!(env.journal_count().await, j0);
        assert_eq!(env.outbox_count().await, o0);
        let cur = env.get(i.resource_id).await;
        assert_eq!(cur.version, v0);
        assert_eq!(cur.name, "i");
        assert_eq!(cur.parent_id, Some(f.resource_id));
        assert_eq!(cur.state, ResourceState::Active);
    };
    for r in [
        env.svc
            .rename(&ctx, i.resource_id, "renamed", None, &stale)
            .await
            .map(|_| ()),
        env.svc
            .update_metadata(
                &ctx,
                i.resource_id,
                &serde_json::json!({"a": 1}),
                None,
                &stale,
            )
            .await
            .map(|_| ()),
        env.svc
            .move_resource(&ctx, i.resource_id, g.resource_id, None, &stale)
            .await
            .map(|_| ()),
        env.svc
            .trash(&ctx, i.resource_id, None, &stale)
            .await
            .map(|_| ()),
    ] {
        assert!(
            matches!(r, Err(ResourceError::FenceMismatch(id)) if id == f.resource_id),
            "{r:?}"
        );
        check_unchanged().await;
    }
    // Create under the changed parent: refused before any saga starts.
    let k = key();
    let r = env
        .create_with(
            &env.exec,
            ITEM,
            Some(f.resource_id),
            "new",
            &k,
            &env.fence(&[f.resource_id]).await,
        )
        .await;
    assert!(r.is_ok());
    let stale_parent = env.fence(&[f.resource_id]).await;
    env.exec_sql(&format!(
        "UPDATE resources SET generation = generation + 1 WHERE resource_id = '{}'",
        s.resource_id
    ))
    .await;
    let k2 = key();
    let r = env
        .create_with(
            &env.exec,
            ITEM,
            Some(f.resource_id),
            "new2",
            &k2,
            &stale_parent,
        )
        .await;
    assert!(matches!(r, Err(ResourceError::FenceMismatch(_))), "{r:?}");
    let sagas = cs_ops_count(&env, &k2).await;
    assert_eq!(
        sagas, 0,
        "a stale fence must not consume the idempotency key"
    );
    // With a fresh fence the same key now succeeds.
    env.create_with(
        &env.exec,
        ITEM,
        Some(f.resource_id),
        "new2",
        &k2,
        &env.fence(&[f.resource_id]).await,
    )
    .await
    .unwrap();

    // Age fence.
    let mut old = env.fence(&[i.resource_id]).await;
    old.authorized_at = Instant::now().checked_sub(Duration::from_secs(3));
    assert!(matches!(
        env.svc
            .rename(&ctx, i.resource_id, "late", None, &old)
            .await,
        Err(ResourceError::FenceExpired)
    ));
    // A fence over a resource that does not exist never validates.
    let ghost = ResourceFence::new(vec![cs_resources::FenceEntry {
        resource_id: ResourceId::generate().unwrap(),
        acl_version: 1,
        generation: 1,
        inherit: true,
        state: ResourceState::Active,
    }]);
    assert!(matches!(
        env.svc.rename(&ctx, i.resource_id, "x", None, &ghost).await,
        Err(ResourceError::FenceMismatch(_))
    ));
    env.cleanup().await;
}

async fn cs_ops_count(env: &Env, k: &cs_common::idempotency::IdempotencyKey) -> i64 {
    scalar(
        env.t.pool(&OPS),
        &format!(
            "SELECT count(*) FROM sagas WHERE tenant_id = '{}' AND idempotency_key = '{}'",
            env.tenant,
            k.as_str()
        ),
    )
    .await
}

/// §3 / §9: every mutation writes exactly one journal entry and one outbox event in its
/// transaction; the event carries the journal position stored on the row, and the journal entry
/// names the event.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbox_and_journal_written_exactly_once_per_mutation() {
    let Some(env) = Env::new().await else { return };
    let ctx = env.ctx();
    let s = env.space("O").await;
    let f = env.folder(s.resource_id, "f").await.resource_id;
    let g = env.folder(s.resource_id, "g").await.resource_id;
    let i = env.item(f, "i").await.resource_id;

    async fn check(
        env: &Env,
        receipt: &cs_resources::MutationReceipt,
        change: fn(&ResourceChange) -> bool,
        j0: i64,
        o0: i64,
    ) {
        assert_eq!(env.journal_count().await, j0 + 1);
        assert_eq!(env.outbox_count().await, o0 + 1);
        assert_eq!(receipt.outbox.len(), 1);
        let pos = &receipt.outbox[0];
        let recs = cs_db::outbox::Outbox::read(
            env.pool(),
            env.tenant.into_uuid(),
            pos.partition,
            pos.sequence - 1,
            1,
        )
        .await
        .unwrap();
        let ev = events::decode(recs[0].event_version, &recs[0].payload).unwrap();
        assert!(change(&ev.change), "{:?}", ev.change);
        assert_eq!(recs[0].event_type, ev.change.event_type());
        assert_eq!(
            recs[0].partition_key,
            receipt.resource.resource_id.into_uuid()
        );
        assert_eq!(ev.journal, receipt.resource.journal);
        assert_eq!(ev.resource.version, receipt.resource.version);
        let entries = JournalReader::read(
            env.pool(),
            env.tenant,
            ev.journal.shard,
            ev.journal.sequence - 1,
            1,
        )
        .await
        .unwrap();
        assert_eq!(entries[0].outbox_event_id, pos.event_id);
        assert_eq!(entries[0].operation, ev.change.journal_operation());
        assert_eq!(
            entries[0].after.as_ref().unwrap().version,
            receipt.resource.version
        );
    }

    macro_rules! step {
        ($call:expr, $pat:pat) => {{
            let (j0, o0) = (env.journal_count().await, env.outbox_count().await);
            let r = $call.await.unwrap();
            check(&env, &r, |c| matches!(c, $pat), j0, o0).await;
            r
        }};
    }
    step!(
        env.svc.rename(&ctx, i, "i2", None, &env.fence(&[i]).await),
        ResourceChange::Renamed { .. }
    );
    step!(
        env.svc.update_metadata(
            &ctx,
            i,
            &serde_json::json!({"k": "v"}),
            None,
            &env.fence(&[i]).await
        ),
        ResourceChange::Updated
    );
    let m = step!(
        env.svc
            .move_resource(&ctx, i, g, None, &env.fence(&[i, g]).await),
        ResourceChange::Moved { .. }
    );
    let md: serde_json::Value = serde_json::from_str(&m.resource.metadata).unwrap();
    assert_eq!(md, serde_json::json!({"k": "v"}));
    step!(
        env.svc.trash(&ctx, i, None, &env.fence(&[i]).await),
        ResourceChange::Trashed { by_system: false }
    );
    step!(
        env.svc.restore(
            &ctx,
            i,
            &RestoreTarget {
                new_parent: Some(f),
                new_name: None
            },
            None,
            &env.fence(&[i, f]).await
        ),
        ResourceChange::Restored {
            new_parent: Some(_)
        }
    );
    // Purge of a trashed leaf: purge_start + purge = 2 entries, 2 events.
    env.svc
        .trash(&ctx, i, None, &env.fence(&[i]).await)
        .await
        .unwrap();
    let (j0, o0) = (env.journal_count().await, env.outbox_count().await);
    let p = env.purge(i).await.unwrap();
    assert_eq!(p.outbox.len(), 2);
    assert_eq!(
        (env.journal_count().await, env.outbox_count().await),
        (j0 + 2, o0 + 2)
    );
    // Creation: two steps, two entries, two events.
    let (j0, o0) = (env.journal_count().await, env.outbox_count().await);
    let c = env.create(ITEM, Some(f), "c").await.unwrap();
    assert_eq!(c.outbox.len(), 2);
    assert_eq!(
        (env.journal_count().await, env.outbox_count().await),
        (j0 + 2, o0 + 2)
    );
    // Global: outbox partitions and journal shards contiguous; journal entries = outbox events.
    for part in 0..cs_db::outbox::OUTBOX_PARTITIONS as i32 {
        cs_db::outbox::Outbox::read(env.pool(), env.tenant.into_uuid(), part, 0, 10_000)
            .await
            .unwrap();
    }
    JournalReader::verify_contiguity(env.pool(), env.tenant)
        .await
        .unwrap();
    assert_eq!(env.journal_count().await, env.outbox_count().await);
    let unmatched = env
        .scalar(&format!(
            "SELECT count(*) FROM journal_entries j WHERE j.tenant_id = '{}' AND NOT EXISTS \
             (SELECT 1 FROM outbox o WHERE o.tenant_id = j.tenant_id AND o.event_id = j.outbox_event_id)",
            env.tenant
        ))
        .await;
    assert_eq!(unmatched, 0);
    env.cleanup().await;
}

/// §5.5 [R7]: subtree purge moves every descendant through legal F.1 transitions only;
/// holds block the whole purge; object-backed types are refused; the retention worker purges
/// due entries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn purge_cascade_holds_and_retention_worker() {
    let Some(env) = Env::new().await else { return };
    let ctx = env.ctx();
    let s = env.space("P").await;
    let f = env.folder(s.resource_id, "f").await.resource_id;
    let g = env.folder(f, "g").await.resource_id;
    let a = env.item(g, "a").await.resource_id;
    let b = env.item(f, "b").await.resource_id;
    // b was trashed by its user before the folder.
    env.svc
        .trash(&ctx, b, None, &env.fence(&[b]).await)
        .await
        .unwrap();
    env.svc
        .trash(&ctx, f, None, &env.fence(&[f]).await)
        .await
        .unwrap();
    let report = env.purge(f).await.unwrap();
    assert_eq!(*report.purged.last().unwrap(), f, "root last");
    for id in [a, b, g, f] {
        assert_eq!(env.get(id).await.state, ResourceState::Purged, "{id}");
        assert!(report.purged.contains(&id));
    }
    let pos = |id| report.purged.iter().position(|x| *x == id).unwrap();
    assert!(pos(a) < pos(g), "descendants first");
    // Active descendants: system trash, then purge_start, then purge (no active -> purging).
    assert_eq!(
        env.journal_ops(a).await,
        ["create", "activate", "trash", "purge_start", "purge"]
    );
    assert_eq!(
        env.journal_ops(g).await,
        ["create", "activate", "trash", "purge_start", "purge"]
    );
    assert_eq!(
        env.journal_ops(b).await,
        ["create", "activate", "trash", "purge_start", "purge"]
    );
    assert_eq!(env.get(a).await.trashed_by.as_deref(), Some("system:purge"));
    assert_eq!(
        env.get(b).await.trashed_by.as_deref(),
        Some(format!("user:{}", env.actor).as_str())
    );
    assert_eq!(
        env.scalar(&format!(
            "SELECT count(*) FROM purge_schedule WHERE tenant_id = '{}'",
            env.tenant
        ))
        .await,
        0
    );
    // Rev 6 (4): purge removes folder entries (all three orders), names and size shares; the
    // rows stay as purged tombstones.
    for table in [
        "folder_entries",
        "folder_entries_modified",
        "folder_entries_type",
    ] {
        assert_eq!(
            env.scalar(&format!(
                "SELECT count(*) FROM {table} WHERE tenant_id = '{}' AND parent_id IN ('{}', '{f}', '{g}')",
                env.tenant, s.resource_id
            ))
            .await,
            0,
            "{table}"
        );
    }
    for parent in [s.resource_id, f, g] {
        assert_eq!(
            env.scalar(&format!(
                "SELECT COALESCE(sum(entry_count), 0)::bigint FROM folder_size_shards WHERE tenant_id = '{}' AND parent_id = '{parent}'",
                env.tenant
            ))
            .await,
            0,
            "size of {parent}"
        );
    }
    assert_eq!(
        env.scalar(&format!(
            "SELECT count(*) FROM resources WHERE tenant_id = '{}' AND resource_id IN ('{a}', '{b}', '{f}', '{g}') AND state = 'purged'",
            env.tenant
        ))
        .await,
        4
    );
    assert_eq!(
        env.scalar(&format!("SELECT count(*) FROM folder_names WHERE tenant_id = '{}' AND parent_id IN ('{f}', '{g}')", env.tenant)).await,
        0
    );

    // A held descendant blocks the whole purge with `locked`; nothing moves.
    let h = env.folder(s.resource_id, "h").await.resource_id;
    let k = env.item(h, "k").await.resource_id;
    env.exec_sql(&format!(
        "UPDATE resources SET legal_hold = true WHERE resource_id = '{k}'"
    ))
    .await;
    env.svc
        .trash(&ctx, h, None, &env.fence(&[h]).await)
        .await
        .unwrap();
    assert_err(env.purge(h).await, ErrorCode::Locked, None);
    assert_eq!(env.get(h).await.state, ResourceState::Trashed);
    assert_eq!(env.get(k).await.state, ResourceState::Active);

    // Object-backed content: purge_requires_m3.
    let o = env.folder(s.resource_id, "o").await.resource_id;
    env.create(BLOB, Some(o), "blob").await.unwrap();
    env.svc
        .trash(&ctx, o, None, &env.fence(&[o]).await)
        .await
        .unwrap();
    assert_err(
        env.purge(o).await,
        ErrorCode::Conflict,
        Some("purge_requires_m3"),
    );

    // Retention worker: due entries are purged by the system; others are left alone.
    let m = env.folder(s.resource_id, "m").await.resource_id;
    let mc = env.item(m, "child").await.resource_id;
    env.svc
        .trash(&ctx, m, None, &env.fence(&[m]).await)
        .await
        .unwrap();
    env.exec_sql(&format!(
        "UPDATE purge_schedule SET purge_due_at = now() - interval '1 day' WHERE resource_id = '{m}'; \
         UPDATE resources SET purge_due_at = (SELECT purge_due_at FROM purge_schedule WHERE resource_id = '{m}') WHERE resource_id = '{m}'"
    ))
    .await;
    let done = env.svc.purge_due(100).await.unwrap();
    let mine: Vec<_> = done.iter().filter(|d| d.tenant_id == env.tenant).collect();
    assert_eq!(mine.len(), 1, "{done:?}");
    assert_eq!(mine[0].resource_id, m);
    assert!(mine[0].result.is_ok(), "{:?}", mine[0].result);
    assert_eq!(env.get(m).await.state, ResourceState::Purged);
    assert_eq!(env.get(mc).await.state, ResourceState::Purged);
    assert_eq!(env.get(h).await.state, ResourceState::Trashed, "not due");
    // Purge events carry no actor for system steps.
    let ev = env.events(mc).await;
    assert_eq!(
        &ev[ev.len() - 3..],
        [
            "resource.trashed",
            "resource.purge_started",
            "resource.purged"
        ]
    );
    JournalReader::verify_contiguity(env.pool(), env.tenant)
        .await
        .unwrap();

    // Cross-space move under policy, and restore to a new parent.
    let s2 = env.space("P2").await;
    let x = env.item(s.resource_id, "x").await.resource_id;
    let moved = env
        .svc
        .move_resource(
            &ctx,
            x,
            s2.resource_id,
            None,
            &env.fence(&[x, s2.resource_id]).await,
        )
        .await
        .unwrap();
    assert_eq!(moved.resource.space_id, s2.resource_id);
    env.cleanup().await;
}

/// Contract rev 6 (3): every row write recomputes `space_id` from the parent chain, so a
/// descendant trashed after its ancestor's cross-space move is listed in the new space's trash
/// (`resources_trash_idx`), not the old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_space_move_then_trash_lists_in_new_space() {
    let Some(env) = Env::new().await else { return };
    let ctx = env.ctx();
    let s1 = env.space("S1").await.resource_id;
    let s2 = env.space("S2").await.resource_id;
    let f = env.folder(s1, "f").await.resource_id;
    let c = env.item(f, "c").await.resource_id;
    env.svc
        .move_resource(&ctx, f, s2, None, &env.fence(&[f, s2]).await)
        .await
        .unwrap();
    // The descendant's stored hint is still the old space until the row is written.
    assert_eq!(env.get(c).await.space_id, s1);
    let t = env
        .svc
        .trash(&ctx, c, None, &env.fence(&[c]).await)
        .await
        .unwrap();
    assert_eq!(t.resource.space_id, s2);
    let trash_in = |space: ResourceId| {
        format!(
            "SELECT count(*) FROM resources WHERE tenant_id = '{}' AND space_id = '{space}' AND state = 'trashed'",
            env.tenant
        )
    };
    assert_eq!(env.scalar(&trash_in(s2)).await, 1);
    assert_eq!(env.scalar(&trash_in(s1)).await, 0);
    env.cleanup().await;
}

/// Contract rev 6 (7): an explicit subtree purge re-validates the caller's authorization on
/// the root before every batch; when the root fence changes mid-cascade the remaining batches
/// stop. A later purge with a fresh decision resumes and completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn purge_reauthorizes_root_per_batch_and_stops_on_change() {
    let Some(env) = Env::new().await else { return };
    let ctx = env.ctx();
    let svc = env.svc.clone().with_purge_batch(2);
    let s = env.space("B").await.resource_id;
    let root = env.folder(s, "root").await.resource_id;
    let mut items = Vec::new();
    for n in 0..5 {
        items.push(env.item(root, &format!("i{n}")).await.resource_id);
    }
    env.svc
        .trash(&ctx, root, None, &env.fence(&[root]).await)
        .await
        .unwrap();
    let calls = AtomicUsize::new(0);
    let reauth = || -> futures::future::BoxFuture<'_, Result<ResourceFence, ResourceError>> {
        Box::pin(async {
            let fence = env.fence(&[root]).await;
            if calls.fetch_add(1, Ordering::SeqCst) == 1 {
                // An ACL change on the root lands after this decision was taken.
                env.exec_sql(&format!(
                    "UPDATE resources SET acl_version = acl_version + 1 WHERE resource_id = '{root}'"
                ))
                .await;
            }
            Ok(fence)
        })
    };
    let r = svc.purge(&ctx, root, &reauth).await;
    assert!(
        matches!(r, Err(ResourceError::FenceMismatch(id)) if id == root),
        "{r:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(env.get(root).await.state, ResourceState::Purging);
    let mut purged = 0;
    for id in &items {
        match env.get(*id).await.state {
            ResourceState::Purged => purged += 1,
            ResourceState::Active => {}
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(purged, 2, "only the first batch ran");
    // Resume with fresh decisions.
    let done = env.purge(root).await.unwrap();
    assert_eq!(*done.purged.last().unwrap(), root);
    for id in items.iter().chain([&root]) {
        assert_eq!(env.get(*id).await.state, ResourceState::Purged);
    }
    JournalReader::verify_contiguity(env.pool(), env.tenant)
        .await
        .unwrap();
    env.cleanup().await;
}

//! Live listings, cursors, scan budget and online re-bucketing (M2 contract §7, §19 item 4,
//! §19 item 6 re-bucketing crash injection). DB tests: skipped without `CS_TEST_DATABASE_URL`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use cs_common::error::ErrorCode;
use cs_common::id::{ResourceId, TenantId};
use cs_resources::layout::LayoutPolicy;
use cs_resources::listing::{
    Bytes, CursorAuthz, CursorKey, CursorKeys, ListEntry, ListOrder, ListRequest, TrashRequest,
    ViewAuthorizer, ViewBatch,
};
use cs_resources::model::stable_hash;
use cs_resources::service::CrashHook;
use cs_resources::{ResourceError, ResourceService};
use futures::future::BoxFuture;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

/// Test authorizer: denies a set of resources; returns a monotone requirement and records
/// the requirement it was called with ([R10]).
#[derive(Default)]
struct TestAuthz {
    deny: Mutex<HashSet<ResourceId>>,
    seen: Mutex<Vec<Option<CursorAuthz>>>,
    counter: AtomicU64,
}

fn req_value(r: Option<&CursorAuthz>) -> u64 {
    match r {
        Some(CursorAuthz::Vector { vec, .. }) => {
            u64::from_be_bytes(vec.0.as_slice().try_into().unwrap())
        }
        _ => 0,
    }
}

impl ViewAuthorizer for TestAuthz {
    fn check_view<'a>(
        &'a self,
        requirement: Option<&'a CursorAuthz>,
        resources: &'a [ResourceId],
    ) -> BoxFuture<'a, Result<ViewBatch, ResourceError>> {
        Box::pin(async move {
            self.seen.lock().unwrap().push(requirement.cloned());
            let deny = self.deny.lock().unwrap().clone();
            let n = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
            let v = n.max(req_value(requirement));
            Ok(ViewBatch {
                allowed: resources.iter().map(|r| !deny.contains(r)).collect(),
                requirement: CursorAuthz::Vector {
                    vec: Bytes(v.to_be_bytes().to_vec()),
                    epoch: [1, 1],
                },
            })
        })
    }
}

fn ckey(v: u32, b: u8) -> CursorKey {
    CursorKey {
        version: v,
        key: Arc::from(vec![b; 32]),
    }
}

fn keys() -> CursorKeys {
    CursorKeys {
        current: ckey(1, 0x11),
        previous: None,
    }
}

const NOW: u64 = 2_000_000_000;

fn sub(env: &Env) -> String {
    format!("user:{}", env.actor)
}

fn req<'a>(
    env: &Env,
    sub: &'a str,
    folder: ResourceId,
    order: ListOrder,
    size: usize,
    cursor: Option<&'a str>,
) -> ListRequest<'a> {
    ListRequest {
        tenant: env.tenant,
        sub,
        folder,
        order,
        page_size: Some(size),
        cursor,
        now_s: NOW,
    }
}

/// List a folder to the end.
async fn list_all(
    env: &Env,
    authz: &TestAuthz,
    folder: ResourceId,
    order: ListOrder,
    size: usize,
) -> Vec<ListEntry> {
    let s = sub(env);
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10_000 {
        let p = env
            .svc
            .list_children(
                &req(env, &s, folder, order, size, cursor.as_deref()),
                &keys(),
                authz,
            )
            .await
            .unwrap();
        assert!(p.items.len() <= size);
        out.extend(p.items);
        match p.next_cursor {
            Some(c) => cursor = Some(c),
            None => return out,
        }
    }
    panic!("listing did not terminate");
}

/// The sort position of an entry in `order` (names are lowercase ASCII, so key = name).
fn sort_pos(order: ListOrder, e: &ListEntry) -> (String, i64, Uuid) {
    let id = e.resource_id.into_uuid();
    match order {
        ListOrder::Name => (e.name.clone(), 0, id),
        ListOrder::Modified => (String::new(), -e.modified_at_us, id),
        ListOrder::Type => (format!("{}\u{0}{}", e.type_name, e.name), 0, id),
    }
}

/// §19.3: strictly increasing sort positions (so never twice under one key) and every stable
/// entry exactly once.
fn assert_guarantees(order: ListOrder, got: &[ListEntry], stable: &BTreeSet<ResourceId>) {
    for w in got.windows(2) {
        assert!(
            sort_pos(order, &w[0]) < sort_pos(order, &w[1]),
            "not strictly increasing in {order:?}: {:?} then {:?}",
            w[0],
            w[1]
        );
    }
    let mut count: BTreeMap<ResourceId, usize> = BTreeMap::new();
    for e in got {
        *count.entry(e.resource_id).or_default() += 1;
    }
    for s in stable {
        assert_eq!(
            count.get(s).copied(),
            Some(1),
            "stable entry {s} not exactly once"
        );
    }
}

async fn names_in(env: &Env, parent: ResourceId, prefix: &str, n: usize) -> Vec<ResourceId> {
    let mut v = Vec::new();
    for i in 0..n {
        v.push(
            env.item(parent, &format!("{prefix}{i:04}"))
                .await
                .resource_id,
        );
    }
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listing_orders_pages_and_folder_recheck() {
    let Some(env) = Env::new().await else {
        return;
    };
    let space = env.space("s").await;
    let f = env.folder(space.resource_id, "f").await;
    let mut ids = names_in(&env, f.resource_id, "item", 9).await;
    for i in 0..4 {
        ids.push(
            env.folder(f.resource_id, &format!("sub{i}"))
                .await
                .resource_id,
        );
    }
    let all: BTreeSet<ResourceId> = ids.iter().copied().collect();
    let authz = TestAuthz::default();
    for order in [ListOrder::Name, ListOrder::Modified, ListOrder::Type] {
        for size in [1, 4, 100] {
            let got = list_all(&env, &authz, f.resource_id, order, size).await;
            assert_eq!(got.len(), all.len(), "{order:?}/{size}");
            assert_guarantees(order, &got, &all);
        }
    }
    // Type order groups folders before items (devfixture.folder < devfixture.item).
    let got = list_all(&env, &authz, f.resource_id, ListOrder::Type, 5).await;
    assert!(got[..4].iter().all(|e| e.type_name == FOLDER));

    // Filtering: denied and trashed children are not listed.
    authz.deny.lock().unwrap().insert(ids[0]);
    let fence = env.fence(&[ids[1]]).await;
    env.svc
        .trash(&env.ctx(), ids[1], None, &fence)
        .await
        .unwrap();
    let got = list_all(&env, &authz, f.resource_id, ListOrder::Name, 3).await;
    assert_eq!(got.len(), all.len() - 2);
    assert!(
        got.iter()
            .all(|e| e.resource_id != ids[0] && e.resource_id != ids[1])
    );
    authz.deny.lock().unwrap().clear();

    // [R10]: the second page is checked at (at least) the first page's requirement.
    let s = sub(&env);
    let p1 = env
        .svc
        .list_children(
            &req(&env, &s, f.resource_id, ListOrder::Name, 2, None),
            &keys(),
            &authz,
        )
        .await
        .unwrap();
    let r1 = req_value(p1.requirement.as_ref());
    authz.seen.lock().unwrap().clear();
    let c1 = p1.next_cursor.clone().unwrap();
    let p2 = env
        .svc
        .list_children(
            &req(&env, &s, f.resource_id, ListOrder::Name, 2, Some(&c1)),
            &keys(),
            &authz,
        )
        .await
        .unwrap();
    assert_eq!(req_value(authz.seen.lock().unwrap()[0].as_ref()), r1);
    assert!(req_value(p2.requirement.as_ref()) >= r1);

    // Lost view on the folder: next page permission_denied; first page not_found.
    authz.deny.lock().unwrap().insert(f.resource_id);
    let e = env
        .svc
        .list_children(
            &req(&env, &s, f.resource_id, ListOrder::Name, 2, Some(&c1)),
            &keys(),
            &authz,
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::PermissionDenied);
    let e = env
        .svc
        .list_children(
            &req(&env, &s, f.resource_id, ListOrder::Name, 2, None),
            &keys(),
            &authz,
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::NotFound);
    authz.deny.lock().unwrap().clear();

    // Folder trashed: resource_trashed with view, not_found without; hidden subfolder too.
    let sub_folder = ids[ids.len() - 1];
    let fence = env.fence(&[f.resource_id]).await;
    env.svc
        .trash(&env.ctx(), f.resource_id, None, &fence)
        .await
        .unwrap();
    let e = env
        .svc
        .list_children(
            &req(&env, &s, f.resource_id, ListOrder::Name, 2, Some(&c1)),
            &keys(),
            &authz,
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::ResourceTrashed);
    let e = env
        .svc
        .list_children(
            &req(&env, &s, sub_folder, ListOrder::Name, 2, None),
            &keys(),
            &authz,
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::ResourceTrashed);
    authz.deny.lock().unwrap().insert(f.resource_id);
    let e = env
        .svc
        .list_children(
            &req(&env, &s, f.resource_id, ListOrder::Name, 2, Some(&c1)),
            &keys(),
            &authz,
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::NotFound);
    // Absent folder: not_found.
    let ghost = ResourceId::generate().unwrap();
    let e = env
        .svc
        .list_children(
            &req(&env, &s, ghost, ListOrder::Name, 2, None),
            &keys(),
            &authz,
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::NotFound);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cursor_tamper_tenant_principal_expiry_and_rotation() {
    let Some(env) = Env::new().await else {
        return;
    };
    let space = env.space("s").await;
    let f = env.folder(space.resource_id, "f").await;
    names_in(&env, f.resource_id, "n", 5).await;
    let authz = TestAuthz::default();
    let s = sub(&env);
    let p1 = env
        .svc
        .list_children(
            &req(&env, &s, f.resource_id, ListOrder::Name, 2, None),
            &keys(),
            &authz,
        )
        .await
        .unwrap();
    let c = p1.next_cursor.unwrap();
    let invalid = |e: ResourceError| {
        assert_eq!(e.code(), ErrorCode::InvalidRequest);
        let cs = cs_common::error::Error::from(e);
        assert_eq!(cs.field_errors()[0].code, "cursor_invalid");
    };
    // Tampered payload byte.
    let (head, tag) = c.rsplit_once('.').unwrap();
    let mut chars: Vec<char> = head.chars().collect();
    let i = chars.len() - 3;
    chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
    let tampered = format!("{}.{tag}", chars.into_iter().collect::<String>());
    invalid(
        env.svc
            .list_children(
                &req(&env, &s, f.resource_id, ListOrder::Name, 2, Some(&tampered)),
                &keys(),
                &authz,
            )
            .await
            .unwrap_err(),
    );
    // Other tenant (same folder ID, tenant from the token), other principal, other order,
    // other folder.
    let mut other = req(&env, &s, f.resource_id, ListOrder::Name, 2, Some(&c));
    other.tenant = TenantId::generate().unwrap();
    invalid(
        env.svc
            .list_children(&other, &keys(), &authz)
            .await
            .unwrap_err(),
    );
    let s2 = "user:00000000-0000-7000-8000-000000000001".to_owned();
    invalid(
        env.svc
            .list_children(
                &req(&env, &s2, f.resource_id, ListOrder::Name, 2, Some(&c)),
                &keys(),
                &authz,
            )
            .await
            .unwrap_err(),
    );
    invalid(
        env.svc
            .list_children(
                &req(&env, &s, f.resource_id, ListOrder::Modified, 2, Some(&c)),
                &keys(),
                &authz,
            )
            .await
            .unwrap_err(),
    );
    invalid(
        env.svc
            .list_children(
                &req(&env, &s, space.resource_id, ListOrder::Name, 2, Some(&c)),
                &keys(),
                &authz,
            )
            .await
            .unwrap_err(),
    );
    // Expiry (policy listing_cursor_ttl).
    let mut late = req(&env, &s, f.resource_id, ListOrder::Name, 2, Some(&c));
    late.now_s = NOW + env.policy.listing_cursor_ttl.as_secs();
    let e = env
        .svc
        .list_children(&late, &keys(), &authz)
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::CursorExpired);
    // Rotation: the previous key stays accepted, the one before is not.
    let rotated = CursorKeys {
        current: ckey(2, 0x22),
        previous: Some(ckey(1, 0x11)),
    };
    let p2 = env
        .svc
        .list_children(
            &req(&env, &s, f.resource_id, ListOrder::Name, 2, Some(&c)),
            &rotated,
            &authz,
        )
        .await
        .unwrap();
    let twice = CursorKeys {
        current: ckey(3, 0x33),
        previous: Some(ckey(2, 0x22)),
    };
    invalid(
        env.svc
            .list_children(
                &req(&env, &s, f.resource_id, ListOrder::Name, 2, Some(&c)),
                &twice,
                &authz,
            )
            .await
            .unwrap_err(),
    );
    // A cursor issued under key 2 continues under the twice-rotated set.
    let c2 = p2.next_cursor.unwrap();
    env.svc
        .list_children(
            &req(&env, &s, f.resource_id, ListOrder::Name, 2, Some(&c2)),
            &twice,
            &authz,
        )
        .await
        .unwrap();
    // Page size bounds.
    let e = env
        .svc
        .list_children(
            &req(&env, &s, f.resource_id, ListOrder::Name, 201, None),
            &keys(),
            &authz,
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::InvalidRequest);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scan_budget_bounds_every_page() {
    let Some(env) = Env::new().await else {
        return;
    };
    let space = env.space("s").await;
    let f = env.folder(space.resource_id, "f").await;
    let visible = names_in(&env, f.resource_id, "v", 3).await;
    // 5,000 invisible rows sorting before the visible ones (entries of creating resources).
    env.exec_sql(&format!(
        "INSERT INTO folder_entries (tenant_id, parent_id, bucket, name_key, entry_id, name, type_name, \
         state_visible, trashed, modified_at) SELECT '{t}', '{f}', 0, '\\x00'::bytea || int4send(g), \
         md5('{f}' || g::text)::uuid, 'x' || g::text, 'devfixture.item', false, false, now() \
         FROM generate_series(1, 5000) g",
        t = env.tenant,
        f = f.resource_id
    ))
    .await;
    let authz = TestAuthz::default();
    let s = sub(&env);
    let p1 = env
        .svc
        .list_children(
            &req(&env, &s, f.resource_id, ListOrder::Name, 100, None),
            &keys(),
            &authz,
        )
        .await
        .unwrap();
    assert!(p1.items.is_empty(), "budget hit before any visible row");
    assert_eq!(p1.scanned, 4096);
    let c = p1
        .next_cursor
        .expect("an empty page still carries a cursor");
    let p2 = env
        .svc
        .list_children(
            &req(&env, &s, f.resource_id, ListOrder::Name, 100, Some(&c)),
            &keys(),
            &authz,
        )
        .await
        .unwrap();
    assert!(p2.scanned <= 4096);
    assert_eq!(
        p2.items.iter().map(|e| e.resource_id).collect::<Vec<_>>(),
        visible
    );
    assert!(p2.next_cursor.is_none());
    // All denied: pages stay bounded and terminate.
    for v in &visible {
        authz.deny.lock().unwrap().insert(*v);
    }
    let got = list_all(&env, &authz, f.resource_id, ListOrder::Name, 50).await;
    assert!(got.is_empty());
    env.cleanup().await;
}

/// One mutation of a volatile entry (create, rename, move out/in, trash, update).
async fn mutate(env: &Env, folder: ResourceId, other: ResourceId, vol: &[ResourceId], step: usize) {
    let id = vol[step % vol.len()];
    let ctx = env.ctx();
    let r = env.svc.get_raw(env.tenant, id).await.unwrap().unwrap();
    let res = match step % 5 {
        0 => env
            .create(ITEM, Some(folder), &format!("new{step:05}"))
            .await
            .map(|_| ()),
        1 if r.state == cs_resources::ResourceState::Active => {
            let fence = env.fence(&[id]).await;
            env.svc
                .rename(&ctx, id, &format!("{}r", r.name), None, &fence)
                .await
                .map(|_| ())
        }
        2 if r.state == cs_resources::ResourceState::Active => {
            let to = if r.parent_id == Some(folder) {
                other
            } else {
                folder
            };
            let fence = env.fence(&[id, to]).await;
            env.svc
                .move_resource(&ctx, id, to, None, &fence)
                .await
                .map(|_| ())
        }
        3 if r.state == cs_resources::ResourceState::Active => {
            let fence = env.fence(&[id]).await;
            env.svc.trash(&ctx, id, None, &fence).await.map(|_| ())
        }
        4 if r.state == cs_resources::ResourceState::Active => {
            let fence = env.fence(&[id]).await;
            env.svc
                .update_metadata(&ctx, id, &serde_json::json!({"s": step}), None, &fence)
                .await
                .map(|_| ())
        }
        _ => Ok(()),
    };
    match res {
        Ok(()) => {}
        Err(e) if matches!(e.code(), ErrorCode::Conflict | ErrorCode::Unavailable) => {}
        Err(e) => panic!("mutation {step} failed: {e:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_listing_guarantees_under_concurrent_mutation() {
    let Some(env) = Env::new().await else {
        return;
    };
    let space = env.space("s").await;
    let f = env.folder(space.resource_id, "f").await;
    let other = env.folder(space.resource_id, "other").await;
    let stable: BTreeSet<ResourceId> = names_in(&env, f.resource_id, "s", 40)
        .await
        .into_iter()
        .collect();
    let vol = names_in(&env, f.resource_id, "v", 20).await;
    let authz = TestAuthz::default();
    let stop = AtomicBool::new(false);
    let mutator = async {
        let mut step = 0;
        while !stop.load(Ordering::SeqCst) {
            mutate(&env, f.resource_id, other.resource_id, &vol, step).await;
            step += 1;
        }
        step
    };
    let lister = async {
        for order in [ListOrder::Name, ListOrder::Modified, ListOrder::Type] {
            for size in [3, 7] {
                let got = list_all(&env, &authz, f.resource_id, order, size).await;
                assert_guarantees(order, &got, &stable);
            }
        }
        stop.store(true, Ordering::SeqCst);
    };
    let (steps, ()) = futures::join!(mutator, lister);
    assert!(steps > 5, "the mutator ran concurrently ({steps} steps)");
    env.cleanup().await;
}

/// Every entry row of `folder` sits in bucket `hash mod b`, exactly once per table, and the
/// entries are exactly the folder's non-purged children (no loss, no duplicate).
async fn assert_entries_consistent(env: &Env, folder: ResourceId, b: u32) {
    let (t, f) = (env.tenant, folder);
    let children: BTreeSet<Uuid> = env
        .pool()
        .transaction(move |tx| {
            Box::pin(async move {
                Ok(sqlx::query_scalar::<_, Uuid>(
                    "SELECT resource_id FROM resources WHERE tenant_id = $1 AND parent_id = $2 AND state <> 'purged'",
                )
                .bind(t.as_uuid())
                .bind(f.as_uuid())
                .fetch_all(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap()
        .into_iter()
        .collect();
    for table in [
        "folder_entries",
        "folder_entries_modified",
        "folder_entries_type",
    ] {
        let sql =
            format!("SELECT bucket, entry_id FROM {table} WHERE tenant_id = $1 AND parent_id = $2");
        let rows: Vec<(i32, Uuid)> = env
            .pool()
            .transaction(move |tx| {
                let sql = sql.clone();
                Box::pin(async move {
                    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
                        .bind(t.as_uuid())
                        .bind(f.as_uuid())
                        .fetch_all(tx.conn())
                        .await?)
                })
            })
            .await
            .unwrap();
        let mut seen = BTreeSet::new();
        for (bucket, e) in &rows {
            assert_eq!(
                i64::from(*bucket),
                i64::try_from(stable_hash(e) % u64::from(b)).unwrap(),
                "{table}: entry {e} in wrong bucket"
            );
            assert!(seen.insert(*e), "{table}: entry {e} duplicated");
        }
        assert_eq!(seen, children, "{table}: entries differ from children");
    }
}

async fn layout_of(env: &Env, folder: ResourceId) -> (i32, String) {
    let (t, f) = (env.tenant, folder);
    env.pool()
        .transaction(move |tx| {
            Box::pin(async move {
                Ok(sqlx::query_as(
                    "SELECT buckets, state FROM folder_layout WHERE tenant_id = $1 AND parent_id = $2",
                )
                .bind(t.as_uuid())
                .bind(f.as_uuid())
                .fetch_one(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap()
}

/// Drive a re-bucketing one committed step at a time (crash after every step), with a
/// writer mutation and one listing page between steps, plus a concurrent mutator throughout.
async fn rebucket_stepwise(
    env: &Env,
    f: ResourceId,
    other: ResourceId,
    vol: &[ResourceId],
    stable: &BTreeSet<ResourceId>,
    target: u32,
) -> usize {
    let stepper: ResourceService = env
        .svc
        .clone()
        .with_crash_hook(Arc::new(|_: &str| true) as CrashHook);
    let authz = TestAuthz::default();
    let s = sub(env);
    let stop = AtomicBool::new(false);
    let steps = std::sync::atomic::AtomicUsize::new(0);
    let background = async {
        let mut i = 1000;
        while !stop.load(Ordering::SeqCst) {
            mutate(env, f, other, vol, i).await;
            i += 1;
        }
    };
    let driver = async {
        assert!(
            stepper.start_rebucket(env.tenant, f, target).await.is_err(),
            "crash after start"
        );
        let mut cursor: Option<String> = None;
        let mut got: Vec<ListEntry> = Vec::new();
        let mut complete_listings = 0;
        let mut step = 0usize;
        loop {
            // A writer interleaved at this point of the protocol, then one listing page.
            mutate(env, f, other, vol, step).await;
            let p = env
                .svc
                .list_children(
                    &req(env, &s, f, ListOrder::Name, 4, cursor.as_deref()),
                    &keys(),
                    &authz,
                )
                .await
                .unwrap();
            got.extend(p.items);
            cursor = p.next_cursor;
            if cursor.is_none() {
                assert_guarantees(ListOrder::Name, &got, stable);
                got.clear();
                complete_listings += 1;
            }
            step += 1;
            match stepper.run_rebucket(env.tenant, f).await {
                Ok(r) => {
                    assert_eq!(r.buckets, Some(target));
                    assert_eq!(r.repairs, 0, "verification never fails");
                    break;
                }
                Err(e) => assert!(format!("{e}").contains("injected crash"), "{e:?}"),
            }
            assert!(step < 500, "re-bucketing did not finish");
        }
        // Finish the listing in progress across the switch.
        while cursor.is_some() {
            let p = env
                .svc
                .list_children(
                    &req(env, &s, f, ListOrder::Name, 4, cursor.as_deref()),
                    &keys(),
                    &authz,
                )
                .await
                .unwrap();
            got.extend(p.items);
            cursor = p.next_cursor;
        }
        assert_guarantees(ListOrder::Name, &got, stable);
        steps.store(step, Ordering::SeqCst);
        stop.store(true, Ordering::SeqCst);
        complete_listings
    };
    let ((), _listings) = futures::join!(background, driver);
    steps.load(Ordering::SeqCst)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rebucketing_grow_and_shrink_with_writers_at_every_step_and_crashes() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    env.svc = env.svc.clone().with_layout_policy_for_tests(LayoutPolicy {
        threshold: 30,
        buckets: 8,
    });
    let space = env.space("s").await;
    let f = env.folder(space.resource_id, "f").await;
    let other = env.folder(space.resource_id, "other").await;
    let stable: BTreeSet<ResourceId> = names_in(&env, f.resource_id, "s", 30)
        .await
        .into_iter()
        .collect();
    let vol = names_in(&env, f.resource_id, "v", 10).await;
    assert_entries_consistent(&env, f.resource_id, 1).await;

    // Grow 1 → 8, every step separated by a crash, a writer and a listing page.
    let steps = rebucket_stepwise(&env, f.resource_id, other.resource_id, &vol, &stable, 8).await;
    assert!(
        steps >= 4,
        "started, copy, switch, cleanup, finish ({steps})"
    );
    assert_eq!(
        layout_of(&env, f.resource_id).await,
        (8, "stable".to_owned())
    );
    assert_entries_consistent(&env, f.resource_id, 8).await;
    let authz = TestAuthz::default();
    for order in [ListOrder::Name, ListOrder::Modified, ListOrder::Type] {
        assert_guarantees(
            order,
            &list_all(&env, &authz, f.resource_id, order, 6).await,
            &stable,
        );
    }

    // Shrink 8 → 1 with the same protocol.
    rebucket_stepwise(&env, f.resource_id, other.resource_id, &vol, &stable, 1).await;
    assert_eq!(
        layout_of(&env, f.resource_id).await,
        (1, "stable".to_owned())
    );
    assert_entries_consistent(&env, f.resource_id, 1).await;
    assert_entries_consistent(&env, other.resource_id, 1).await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn size_trigger_grows_and_shrinks_with_hysteresis() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    env.svc = env.svc.clone().with_layout_policy_for_tests(LayoutPolicy {
        threshold: 12,
        buckets: 4,
    });
    let space = env.space("s").await;
    let f = env.folder(space.resource_id, "f").await;
    let ids = names_in(&env, f.resource_id, "n", 11).await;
    let r = env
        .svc
        .check_layout(env.tenant, f.resource_id)
        .await
        .unwrap();
    assert_eq!(r.operation_id, None, "below the threshold nothing happens");
    let mut ids = ids;
    ids.push(env.item(f.resource_id, "n0011").await.resource_id);
    let r = env
        .svc
        .check_layout(env.tenant, f.resource_id)
        .await
        .unwrap();
    assert_eq!(r.buckets, Some(4));
    assert_entries_consistent(&env, f.resource_id, 4).await;
    // Hysteresis: shrink only below threshold / 4 = 3 entries (purge reduces the size).
    for id in &ids[..9] {
        let fence = env.fence(&[*id]).await;
        env.svc.trash(&env.ctx(), *id, None, &fence).await.unwrap();
        env.purge(*id).await.unwrap();
    }
    let r = env
        .svc
        .check_layout(env.tenant, f.resource_id)
        .await
        .unwrap();
    assert_eq!(r.operation_id, None, "3 entries: not below threshold / 4");
    let fence = env.fence(&[ids[9]]).await;
    env.svc
        .trash(&env.ctx(), ids[9], None, &fence)
        .await
        .unwrap();
    env.purge(ids[9]).await.unwrap();
    let r = env
        .svc
        .check_layout(env.tenant, f.resource_id)
        .await
        .unwrap();
    assert_eq!(r.buckets, Some(1));
    assert_entries_consistent(&env, f.resource_id, 1).await;
    // The re-bucketing operations are recorded and completed.
    let n = env
        .scalar(&format!(
            "SELECT count(*) FROM bulk_operations WHERE tenant_id = '{}' AND kind = 'rebucket' AND state = 'completed'",
            env.tenant
        ))
        .await;
    assert_eq!(n, 2);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trash_listing_per_space() {
    let Some(env) = Env::new().await else {
        return;
    };
    let space = env.space("s").await;
    let f = env.folder(space.resource_id, "f").await;
    let ids = names_in(&env, f.resource_id, "t", 5).await;
    for id in &ids {
        let fence = env.fence(&[*id]).await;
        env.svc.trash(&env.ctx(), *id, None, &fence).await.unwrap();
    }
    let authz = TestAuthz::default();
    authz.deny.lock().unwrap().insert(ids[2]);
    let s = sub(&env);
    let mut cursor: Option<String> = None;
    let mut got = Vec::new();
    loop {
        let p = env
            .svc
            .list_trash(
                &TrashRequest {
                    tenant: env.tenant,
                    sub: &s,
                    space: space.resource_id,
                    page_size: Some(2),
                    cursor: cursor.as_deref(),
                    now_s: NOW,
                },
                &keys(),
                &authz,
            )
            .await
            .unwrap();
        assert!(p.items.len() <= 2);
        got.extend(p.items);
        cursor = p.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    let want: Vec<ResourceId> = ids.iter().copied().filter(|i| *i != ids[2]).collect();
    assert_eq!(got.iter().map(|e| e.resource_id).collect::<Vec<_>>(), want);
    assert!(
        got.windows(2)
            .all(|w| w[0].trashed_at_us <= w[1].trashed_at_us)
    );
    assert!(got.iter().all(|e| e.parent_id == Some(f.resource_id)));
    // No view on the space: not_found.
    authz.deny.lock().unwrap().insert(space.resource_id);
    let e = env
        .svc
        .list_trash(
            &TrashRequest {
                tenant: env.tenant,
                sub: &s,
                space: space.resource_id,
                page_size: None,
                cursor: None,
                now_s: NOW,
            },
            &keys(),
            &authz,
        )
        .await
        .unwrap_err();
    assert_eq!(e.code(), ErrorCode::NotFound);
    let _ = Duration::ZERO;
    env.cleanup().await;
}

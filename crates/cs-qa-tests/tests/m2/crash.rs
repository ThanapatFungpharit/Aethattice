//! Contract §13, saga fault injection (L.6-3) for every saga of §7.6, with §13.1 numbers 28 to 31.
//!
//! A saga is run once to learn at which points its process can die: after every transaction of a
//! step and of a batch, before the operation record knows it (a lost acknowledgement), and after
//! every change of the record. Then it is run once for each point and dies there. The saga driver of the control
//! role, which is held back until then, has to finish it with effects that happened exactly once.

use crate::fx::{self, MEMBER, Opts, R, U, World, delete, get, id, new_id, post, record};
use crate::scn::{self, Org, own};
use cs_common::config::PolicyKey;
use cs_common::id::TenantId;
use cs_common::vector::DomainId;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

/// (point, how often it was reached before) for every point of a run.
fn points(trace: &[String]) -> Vec<(String, usize)> {
    let mut before: BTreeMap<&str, usize> = BTreeMap::new();
    let mut all = Vec::new();
    for point in trace {
        let nth = before.entry(point).or_default();
        all.push((point.clone(), *nth));
        *nth += 1;
    }
    all
}

/// Whether the process can die between a batch and its record (rev 22).
fn has_batches(points: &[(String, usize)]) -> bool {
    points.iter().any(|(point, _)| point.contains("AfterBatch"))
}

/// The last operation of this type.
async fn operation(w: &World, tenant: TenantId, saga_type: &str) -> String {
    let sql = format!(
        "SELECT operation_id::text FROM sagas WHERE tenant_id = '{tenant}' \
         AND saga_type = '{saga_type}' ORDER BY created_at DESC LIMIT 1"
    );
    let there = || async { !w.texts(DomainId::Operations, &sql).await.is_empty() };
    w.until(saga_type, 30, there).await;
    w.texts(DomainId::Operations, &sql).await.remove(0)
}

async fn finished(w: &World, tenant: TenantId, operation: &str) {
    let sql = format!(
        "SELECT count(*) FROM sagas WHERE tenant_id = '{tenant}' \
         AND operation_id = '{operation}' AND state IN ('completed', 'compensated')"
    );
    let done = || async { w.count(DomainId::Operations, &sql).await == 1 };
    w.until("the driver finishes the operation", 60, done).await;
}

/// How many events of this type there are about a resource.
async fn events(w: &World, event_type: &str, resource: &str) -> i64 {
    let sql = format!(
        "SELECT count(*) FROM outbox WHERE event_type = '{event_type}' \
         AND partition_key = '{resource}'"
    );
    w.count(DomainId::Resources, &sql).await
}

fn creation(parent: &str, name: &str, key: &str) -> crate::m1fx::Req {
    let body = json!({ "parent_id": parent, "type": "drive.folder", "name": name });
    post("/resources", body).idem(key)
}

/// An answer without what is new in each.
fn lasting(answer: &R) -> Value {
    let mut body = answer.body.clone();
    if let Some(body) = body.as_object_mut() {
        for new in ["consistency_token", "request_id", "trace_id"] {
            body.remove(new);
        }
    }
    body
}

#[tokio::test]
async fn a_creation_survives_a_crash_after_every_step() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    w.sagas.stop().await;
    let trace = w.crash.trace();
    w.folder(&o.alice, &o.folder, "traced").await;
    let points = points(&fx::lock(&trace));
    record(&format!("crash_points saga=resources.create {points:?}"));
    // Two steps and their records at least.
    assert!(points.len() >= 4, "{points:?}");

    for (n, (point, nth)) in points.iter().enumerate() {
        let name = format!("made {n}");
        let key = new_id();
        let fired = w.crash.once(point, *nth);
        let first = w.by(&o.alice, creation(&o.folder, &name, &key)).await;
        assert!(fired.load(Ordering::SeqCst), "{point} was not reached");
        w.crash.clear();
        let made = match first.status {
            201 => first.id(),
            _ => {
                let first = first.expect(202);
                let path = format!("/operations/{}", first.s("operation_id"));
                let state = w.by(&o.alice, get(&path)).await.expect(200).s("state");
                assert_eq!(state, first.s("state"), "{point}");
                // Nothing half done can be seen (§7.2). The pivot makes it visible, also while the
                // record of the operation does not say so yet.
                let active = format!(
                    "SELECT count(*) FROM resources WHERE tenant_id = '{}' \
                     AND name = '{name}' AND state = 'active'",
                    o.tenant
                );
                if w.count(DomainId::Resources, &active).await == 0 {
                    let listed = w.list(&o.alice, &o.folder, "", 100).await;
                    assert!(!listed.iter().any(|(_, one)| *one == name), "{point}");
                }
                w.sagas.start();
                let done = w.operation(&o.alice, &first.s("operation_id")).await;
                assert_eq!(done["state"], "completed", "{point}: {done}");
                w.sagas.stop().await;
                own(&done["result"])
            }
        };
        // The client that lost the answer asks again; steps are delivered again.
        let again = w.by(&o.alice, creation(&o.folder, &name, &key)).await;
        assert_eq!(again.expect(201).id(), made, "{point}");
        let saga = operation(&w, o.tenant, "resources.create").await;
        for step in 0..2 {
            w.redeliver(o.tenant, &saga, step).await;
        }
        w.settle(o.tenant).await;
        let listed = w.list(&o.alice, &o.folder, "", 100).await;
        let times = listed.iter().filter(|(_, one)| *one == name).count();
        assert_eq!(times, 1, "{point}");
        assert_eq!(events(&w, "resources.resource.created", &made).await, 1);
    }
    assert_eq!(w.journal_gaps().await, 0);
    w.finish().await;
}

/// A saga that dies after `reserve` and finds the world changed is compensated, also when it dies
/// again while it is; the problem stays the same (number 29).
#[tokio::test]
async fn a_refused_creation_keeps_its_problem_through_crashes() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    w.sagas.stop().await;
    let trace = w.crash.trace();
    w.folder(&o.alice, &o.folder, "traced").await;
    let reserved = fx::lock(&trace).clone();
    let reserved = reserved.into_iter().find(|point| point.contains("reserve"));
    let reserved = reserved.expect("a point after the first step");

    // What ends the right to create between the first step and the pivot.
    for cause in ["parent trashed", "share revoked"] {
        let mut compensation: Vec<(String, usize)> = Vec::new();
        let mut round = 0;
        loop {
            let parent = own(&w.folder(&o.alice, &o.space, &fx::uniq("parent")).await);
            let share = w.share(&o.alice, &parent, &o.bob, "editor").await;
            w.settle(o.tenant).await;
            let key = new_id();
            w.crash.once(&reserved, 0);
            let first = w.by(&o.bob, creation(&parent, "never", &key)).await;
            let saga = first.expect(202).s("operation_id");
            w.crash.clear();
            if cause == "parent trashed" {
                w.trash_now(&o.alice, &parent).await;
            } else {
                w.unshare(&o.alice, &parent, &share).await.expect(200);
            }

            // The first round learns the points, each other one dies at one of them.
            if round == 0 {
                let trace = w.crash.trace();
                assert!(w.drive_mortal(o.tenant, &saga).await);
                compensation = points(&fx::lock(&trace));
                record(&format!(
                    "crash_points compensation of {cause}: {compensation:?}"
                ));
                assert!(compensation.len() >= 2);
            } else {
                let (point, nth) = &compensation[round - 1];
                let fired = w.crash.once(point, *nth);
                w.drive_mortal(o.tenant, &saga).await;
                assert!(fired.load(Ordering::SeqCst), "{point} was not reached");
            }
            w.crash.clear();
            w.sagas.start();
            finished(&w, o.tenant, &saga).await;
            w.sagas.stop().await;

            let ended = w.operation(&o.bob, &saga).await;
            assert_eq!(ended["state"], "failed", "{cause}, {round}: {ended}");
            let code = ended["result"]["code"].as_str().unwrap().to_owned();
            let expected: &[&str] = match cause {
                "parent trashed" => &["resource_trashed"],
                _ => &["not_found"],
            };
            assert!(
                expected.contains(&code.as_str()),
                "{cause}, {round}: {ended}"
            );
            let once = w.by(&o.bob, creation(&parent, "never", &key)).await;
            let twice = w.by(&o.bob, creation(&parent, "never", &key)).await;
            assert_eq!(once.code(), code, "{cause}, {round}");
            assert_eq!(lasting(&once), lasting(&twice), "{cause}, {round}");
            let left = format!(
                "SELECT count(*) FROM resources WHERE parent_id = '{parent}' AND state <> 'purged'"
            );
            assert_eq!(w.count(DomainId::Resources, &left).await, 0);
            let left = format!("SELECT count(*) FROM folder_entries WHERE parent_id = '{parent}'");
            assert_eq!(w.count(DomainId::Resources, &left).await, 0);
            round += 1;
            if round > compensation.len() {
                break;
            }
        }
    }
    w.finish().await;
}

/// Numbers 30 and 31: a repeated creation gets the first answer, whatever became of the resource,
/// and an error that passes is not kept.
#[tokio::test]
async fn a_repeated_creation_gets_the_first_answer() {
    let opts = Opts::default().with(PolicyKey::ProjectionWaitBudgetMs, 1_000);
    let Some(w) = World::new(opts).await else {
        return;
    };
    let o = scn::org(&w).await;
    let key = new_id();
    let ask = |name: &str| w.by(&o.alice, creation(&o.folder, name, &key));
    let first = ask("first").await.expect(201);
    let made = first.id();
    let renamed = w.rename(&o.alice, &made, first.version(), "second").await;
    let renamed = renamed.expect(200);
    assert_eq!(lasting(&ask("first").await.expect(201)), lasting(&first));
    let trash = w.trash(&o.alice, &first.id(), renamed.version()).await;
    trash.expect(200);
    assert_eq!(lasting(&ask("first").await.expect(201)), lasting(&first));
    ask("other").await.refused(422, "idempotency_mismatch", "");

    // Number 31. The projection stands still behind a change of the parent.
    w.settle(o.tenant).await;
    w.updater.stop().await;
    let body = json!({ "subject": o.bob.subject(), "role": "viewer" });
    let share = post(&format!("/resources/{}/shares", o.folder), body);
    w.by(&o.alice, share).await.expect(201);
    let key = new_id();
    let waiting = w.by(&o.alice, creation(&o.folder, "waits", &key)).await;
    match waiting.status {
        202 => assert_eq!(waiting.s("state"), "accepted"),
        _ => {
            waiting.refused(503, "unavailable", "projection_behind");
        }
    }
    w.updater.start();
    w.settle(o.tenant).await;
    let mut made = w.by(&o.alice, creation(&o.folder, "waits", &key)).await;
    if made.status == 202 {
        let done = w.operation(&o.alice, &made.s("operation_id")).await;
        assert_eq!(done["state"], "completed", "{done}");
        made = w.by(&o.alice, creation(&o.folder, "waits", &key)).await;
    }
    let made = made.expect(201);
    assert_eq!(
        events(&w, "resources.resource.created", &made.id()).await,
        1
    );
    let listed = w.list(&o.alice, &o.folder, "", 100).await;
    assert_eq!(listed.iter().filter(|(_, name)| name == "waits").count(), 1);
    w.finish().await;
}

/// More items than one batch holds, moved back and forth: once for each point of the saga.
#[tokio::test]
async fn a_bulk_move_survives_a_crash_after_every_batch() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let here = own(&w.folder(&o.alice, &o.space, "Here").await);
    let there = own(&w.folder(&o.alice, &o.space, "There").await);
    let mut items = Vec::new();
    for n in 0..105 {
        items.push(own(&w.file(&o.alice, &here, &format!("i{n:03}")).await));
    }
    w.sagas.stop().await;
    let start = async |to: &str| {
        let body = json!({ "items": items, "parent_id": to });
        let started = w.by(&o.alice, post("/bulk/move", body)).await.expect(202);
        started.s("operation_id")
    };
    let versions = format!(
        "SELECT sum(version)::bigint FROM resources WHERE resource_id IN ({})",
        items
            .iter()
            .map(|id| format!("'{id}'"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let trace = w.crash.trace();
    let saga = start(&there).await;
    assert!(w.drive_mortal(o.tenant, &saga).await);
    let points = points(&fx::lock(&trace));
    record(&format!("crash_points saga=resources.bulk_move {points:?}"));
    assert!(points.len() >= 5 && has_batches(&points), "{points:?}");

    let mut target = &here;
    for (point, nth) in &points {
        let before = w.count(DomainId::Resources, &versions).await;
        let saga = start(target).await;
        let fired = w.crash.once(point, *nth);
        w.drive_mortal(o.tenant, &saga).await;
        // A batch also ends after a second (§7.6.4), so their number is not the same every time;
        // the first two are there always.
        let reached = fired.load(Ordering::SeqCst);
        assert!(reached || *nth > 0, "{point} was not reached");
        if !reached {
            record(&format!(
                "crash_points not reached this time: {point} {nth}"
            ));
        }
        w.crash.clear();
        w.sagas.start();
        let done = w.operation(&o.alice, &saga).await;
        w.sagas.stop().await;
        assert_eq!(done["state"], "completed", "{point}: {done}");
        assert_eq!(done["progress"], json!({ "done": 105, "total": 105 }));
        let results = done["result"]["items"].as_array().unwrap();
        let order: Vec<&str> = results
            .iter()
            .map(|one| one["resource_id"].as_str().unwrap())
            .collect();
        assert_eq!(order, items, "{point}");
        assert!(results.iter().all(|one| one["problem"].is_null()), "{done}");
        // Each item moved once: one version each.
        let now = w.count(DomainId::Resources, &versions).await;
        assert_eq!(now, before + 105, "{point}");
        w.settle(o.tenant).await;
        assert_eq!(w.list(&o.alice, target, "", 200).await.len(), 105);
        target = if target == &here { &there } else { &here };
    }

    // Between the crash and the rest, someone trashes one item and moves another (§7.6.4).
    let (planned, _) = &points[0];
    let saga = start(target).await;
    w.crash.once(planned, 0);
    assert!(!w.drive_mortal(o.tenant, &saga).await);
    w.crash.clear();
    w.trash_now(&o.alice, &items[3]).await;
    let version = w.current(&o.alice, &items[104]).await;
    let away = w.move_to(&o.alice, &items[104], version, &o.sub).await;
    let away = away.expect(200).version();
    w.sagas.start();
    let done = w.operation(&o.alice, &saga).await;
    let results = done["result"]["items"].as_array().unwrap();
    for (n, one) in results.iter().enumerate() {
        let expected = if n == 3 {
            json!("resource_trashed")
        } else {
            Value::Null
        };
        assert_eq!(one["problem"]["code"], expected, "item {n}: {done}");
    }
    let last = w.read(&o.alice, &items[104]).await.expect(200);
    assert_eq!(
        (last.s("parent_id"), last.version()),
        (target.clone(), away + 1)
    );
    assert_eq!(w.journal_gaps().await, 0);
    w.finish().await;
}

/// The layout change dies at every point, and the folder is changed and listed before it goes on.
#[tokio::test]
async fn a_rebucket_survives_a_crash_after_every_step() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    w.sagas.stop().await;
    let filled = async |name: &str| {
        let folder = own(&w.folder(&o.alice, &o.space, name).await);
        let mut files = BTreeMap::new();
        for n in 0..8 {
            let file = w.file(&o.alice, &folder, &format!("f{n}")).await;
            files.insert(own(&file), format!("f{n}"));
        }
        (folder, files)
    };
    let (folder, _) = filled("traced").await;
    w.start_rebucket(o.tenant, &folder, 4).await;
    let saga = operation(&w, o.tenant, "resources.rebucket").await;
    let trace = w.crash.trace();
    assert!(w.drive_mortal(o.tenant, &saga).await);
    let points = points(&fx::lock(&trace));
    w.crash.clear();
    record(&format!("crash_points saga=resources.rebucket {points:?}"));
    assert!(points.len() >= 4 && has_batches(&points), "{points:?}");

    for (n, (point, nth)) in points.iter().enumerate() {
        let (folder, mut files) = filled(&format!("crash {n}")).await;
        w.start_rebucket(o.tenant, &folder, 4).await;
        let saga = operation(&w, o.tenant, "resources.rebucket").await;
        let fired = w.crash.once(point, *nth);
        w.drive_mortal(o.tenant, &saga).await;
        assert!(fired.load(Ordering::SeqCst), "{point} was not reached");
        w.crash.clear();
        let expected = async |files: &BTreeMap<String, String>, when: &str| {
            let listed = w.list(&o.alice, &folder, "", 3).await;
            assert_eq!(listed.len(), files.len(), "{point}, {when}");
            let listed: BTreeMap<_, _> = listed.into_iter().collect();
            assert_eq!(&listed, files, "{point}, {when}");
        };
        expected(&files, "after the crash").await;
        // A new entry, one with a new name, one that goes.
        let made = w.file(&o.alice, &folder, "new").await;
        files.insert(own(&made), "new".to_owned());
        let ids: Vec<String> = files.keys().take(2).cloned().collect();
        let version = w.current(&o.alice, &ids[0]).await;
        let renamed = w.rename(&o.alice, &ids[0], version, "a changed").await;
        renamed.expect(200);
        files.insert(ids[0].clone(), "a changed".to_owned());
        w.trash_now(&o.alice, &ids[1]).await;
        files.remove(&ids[1]);
        expected(&files, "after changes").await;
        w.sagas.start();
        finished(&w, o.tenant, &saga).await;
        w.sagas.stop().await;
        expected(&files, "at the end").await;
        let sql = format!(
            "SELECT count(*) FROM folder_layout WHERE parent_id = '{folder}' \
             AND bucket_count = 4 AND rebucket_to IS NULL"
        );
        assert_eq!(w.count(DomainId::Resources, &sql).await, 1, "{point}");
    }
    w.finish().await;
}

/// Tenant bootstrap, first administrator and personal space: started by events, asked for twice,
/// and each dies at every point.
#[tokio::test]
async fn provisioning_survives_a_crash_after_every_step() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    w.sagas.stop().await;
    // The points are the same for all three: one step and its records.
    let tenant = w.bare_tenant().await;
    let saga = operation(&w, tenant, "tenant.bootstrap").await;
    let trace = w.crash.trace();
    assert!(w.drive_mortal(tenant, &saga).await);
    let points = points(&fx::lock(&trace));
    w.crash.clear();
    record(&format!("crash_points saga=provisioning {points:?}"));
    assert!(points.len() >= 2, "{points:?}");

    let die = async |tenant: TenantId, saga: &str, (point, nth): (&str, usize)| {
        let fired = w.crash.once(point, nth);
        w.drive_mortal(tenant, saga).await;
        w.crash.clear();
        fired.load(Ordering::SeqCst)
    };
    for (n, (point, nth)) in points.iter().enumerate() {
        let tenant = w.bare_tenant().await;
        let bootstrap = operation(&w, tenant, "tenant.bootstrap").await;
        assert!(die(tenant, &bootstrap, (point, *nth)).await, "{point}");
        // The event comes twice, and the reconciler asks too.
        w.request_tenant_resource(tenant).await;
        w.request_tenant_resource(tenant).await;

        let user = w.user(tenant, &format!("user{n}"), MEMBER).await;
        let personal = operation(&w, tenant, "user.personal_space").await;
        // The step has the same name, so the same points.
        assert!(die(tenant, &personal, (point, *nth)).await, "{point}");
        w.request_personal_space(&user).await;

        w.request_first_admin(&user).await;
        let first_admin = operation(&w, tenant, "tenant.first_admin").await;
        assert!(die(tenant, &first_admin, (point, *nth)).await, "{point}");
        w.request_first_admin(&user).await;

        w.sagas.start();
        for saga in [&bootstrap, &personal, &first_admin] {
            finished(&w, tenant, saga).await;
        }
        w.sagas.stop().await;
        let sql = format!("SELECT count(*) FROM sagas WHERE tenant_id = '{tenant}'");
        assert_eq!(w.count(DomainId::Operations, &sql).await, 3, "{point}");
        let roots = format!(
            "SELECT type_name || ' ' || name FROM resources WHERE tenant_id = '{tenant}' \
             AND state = 'active' ORDER BY 1"
        );
        let roots = w.texts(DomainId::Resources, &roots).await;
        assert_eq!(
            roots,
            ["core.space Personal", "core.tenant Tenant"],
            "{point}"
        );
        works(&w, &user).await;
    }
    w.finish().await;
}

/// What provisioning is for: the user has a space to work in, and is the administrator.
async fn works(w: &World, user: &U) {
    let space = w.personal_space(user).await;
    let spaces = w.by(user, get("/spaces")).await.expect(200).items();
    assert_eq!(spaces.iter().map(id).collect::<Vec<_>>(), [&space]);
    assert_eq!(spaces[0]["kind"], "personal");
    let roles = w.by(user, get("/admin/roles")).await.expect(200).items();
    let me = json!({ "role": "admin", "subject": user.subject() });
    assert_eq!(roles, [me]);
}

/// The operation of someone whose access ended stays theirs, and nobody else's.
#[tokio::test]
async fn an_operation_outlives_the_access_of_its_actor() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o: Org = scn::org(&w).await;
    let share = w.share(&o.alice, &o.folder, &o.bob, "editor").await;
    w.settle(o.tenant).await;
    let key = new_id();
    let made = w
        .by(&o.bob, creation(&o.folder, "by bob", &key))
        .await
        .expect(201);
    let end = delete(&format!("/resources/{}/shares/{share}", o.folder));
    w.by(&o.alice, end).await.expect(200);
    w.settle(o.tenant).await;
    let read = w.read_after(0, &o.bob, &o.alice, &o.folder).await;
    read.not_found();
    // A repeated request is recognized before it is authorized (§8.1).
    let again = w.by(&o.bob, creation(&o.folder, "by bob", &key)).await;
    assert_eq!(again.expect(201).id(), made.id());
    // With a new key it is a new request.
    let new = w.by(&o.bob, creation(&o.folder, "by bob", &new_id())).await;
    new.not_found();
    w.finish().await;
}

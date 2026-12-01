//! HTTP-level DB tests of the `/api/v2` resource routes (M2 contract §5, §6.2, §6.3, §7, §11,
//! §13; slice B4a) against the real router, authorization gate, projector and workers.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use axum::http::{Method, StatusCode};
use common::{Env, setup};
use cs_authz::principal::Principal;
use cs_common::id::{ResourceId, TenantId, UserId};
use cs_db::outbox::{NewEvent, Outbox};
use cs_resources::acl::user_tuple;
use cs_resources::events::{AclChanged, ResourceSummary};
use cs_resources::fence::{FenceEntry, ResourceFence};
use cs_resources::model::{Lock, ResourceState, load};
use cs_resources::service::WriteCtx;
use cs_resources::{ResourceError, types::TypeMirror};
use serde_json::{Value, json};
use std::sync::atomic::Ordering;
use std::time::Duration;
use uuid::Uuid;

fn key() -> String {
    ResourceId::generate().unwrap().to_string()
}

fn rid(s: &str) -> ResourceId {
    ResourceId::from_uuid(Uuid::parse_str(s).unwrap()).unwrap()
}

/// Write a direct tuple `rel user:<u>` on `r` (the sharing routes are slice B4b): tuple,
/// `acl_version + 1` and `resource.acl_changed` in one resources transaction.
async fn grant(env: &Env, tenant: TenantId, r: ResourceId, u: UserId, rel: &'static str) {
    env.rs
        .transaction(move |tx| {
            Box::pin(async move {
                sqlx::query(
                    "INSERT INTO relation_tuples (tenant_id, resource_id, relation, subject_kind, subject_id, subject_relation) \
                     VALUES ($1, $2, $3, 'user', $4, '')",
                )
                .bind(tenant.as_uuid())
                .bind(r.as_uuid())
                .bind(rel)
                .bind(u.as_uuid())
                .execute(tx.conn())
                .await?;
                sqlx::query(
                    "UPDATE resources SET acl_version = acl_version + 1, version = version + 1 WHERE tenant_id = $1 AND resource_id = $2",
                )
                .bind(tenant.as_uuid())
                .bind(r.as_uuid())
                .execute(tx.conn())
                .await?;
                let row = load(tx, tenant, r, Lock::None).await?.unwrap();
                Outbox::append(
                    tx,
                    NewEvent {
                        tenant_id: Some(tenant),
                        event_type: "resource.acl_changed",
                        event_version: 1,
                        partition_key: r.into_uuid(),
                        payload: &AclChanged {
                            tenant_id: tenant,
                            resource_id: r,
                            actor: None,
                            journal: row.journal,
                            resource: ResourceSummary::from(&row),
                            added: vec![user_tuple(rel, u.into_uuid())],
                            removed: Vec::new(),
                        },
                    },
                )
                .await?;
                Ok(())
            })
        })
        .await
        .unwrap();
}

/// The problem body with `request_id` and `instance` values blanked.
fn normalized(r: &common::Resp) -> String {
    let mut s = String::from_utf8(r.raw.clone()).unwrap();
    for k in ["request_id", "instance"] {
        let v = r.json[k].as_str().unwrap().to_owned();
        s = s.replace(&format!("\"{v}\""), "\"X\"");
    }
    s
}

#[tokio::test]
async fn lifecycle_idempotency_listings_and_bulk() {
    let Some(env) = setup().await else { return };
    let alice = env.member(env.tenant, "alice").await;
    let tok = env.token(env.tenant, alice).await;
    // Personal space created by the resources worker after user creation (§11.2).
    let space = env.personal_space(&tok).await;

    // Create: 201 after the pivot, consistency context in header and body.
    let f = env.create(&tok, &space, "devfixture.folder", "Docs").await;
    assert_eq!(f.status, StatusCode::CREATED, "{}", f.json);
    let ctx = f.token().unwrap();
    assert_eq!(f.json["consistency_token"], ctx.as_str());
    assert_eq!(f.json["state"], "active");
    assert_eq!(f.json["owner_id"], alice.to_string());
    let fid = f.s("id");
    // The creator reads it immediately, carrying the context.
    let g = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{fid}"),
            &tok,
            None,
            &[("cs-consistency", &ctx)],
        )
        .await;
    assert_eq!(g.status, StatusCode::OK, "{}", g.json);
    assert_eq!(g.headers["etag"], "\"2\"");
    // And by URN.
    let urn = g.s("urn");
    let g2 = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{urn}"),
            &tok,
            None,
            &[],
        )
        .await;
    assert_eq!(g2.status, StatusCode::OK);

    // Every mutation requires an Idempotency-Key.
    let r = env
        .call(
            Method::PATCH,
            &format!("/api/v2/resources/{fid}"),
            &tok,
            Some(json!({"name": "Docs2"})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.detail_codes(), vec!["idempotency_key_required"]);
    // If-Match mismatch → precondition_failed.
    let r = env
        .call(
            Method::PATCH,
            &format!("/api/v2/resources/{fid}"),
            &tok,
            Some(json!({"name": "Docs2"})),
            &[("idempotency-key", &key()), ("if-match", "\"99\"")],
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "{}", r.json);
    // Rename with the ETag; a replay returns the same response; a different body under the
    // same key is idempotency_mismatch.
    let k = key();
    let r1 = env
        .call(
            Method::PATCH,
            &format!("/api/v2/resources/{fid}"),
            &tok,
            Some(json!({"name": "Docs2"})),
            &[("idempotency-key", &k), ("if-match", "\"2\"")],
        )
        .await;
    assert_eq!(r1.status, StatusCode::OK, "{}", r1.json);
    assert_eq!(r1.json["name"], "Docs2");
    assert!(r1.token().is_some());
    let r2 = env
        .call(
            Method::PATCH,
            &format!("/api/v2/resources/{fid}"),
            &tok,
            Some(json!({"name": "Docs2"})),
            &[("idempotency-key", &k), ("if-match", "\"2\"")],
        )
        .await;
    assert_eq!(r2.status, StatusCode::OK);
    assert_eq!(r2.json["version"], r1.json["version"]);
    let r3 = env
        .call(
            Method::PATCH,
            &format!("/api/v2/resources/{fid}"),
            &tok,
            Some(json!({"name": "Other"})),
            &[("idempotency-key", &k)],
        )
        .await;
    assert_eq!(r3.status.as_u16(), 422, "{}", r3.json);
    assert_eq!(r3.code(), "idempotency_mismatch");
    // Metadata update.
    let r = env
        .call(
            Method::PATCH,
            &format!("/api/v2/resources/{fid}"),
            &tok,
            Some(json!({"metadata": {"color": "blue"}})),
            &[("idempotency-key", &key())],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    assert_eq!(r.json["metadata"]["color"], "blue");

    // Children paging through HTTP, with a cursor tamper.
    let mut items = Vec::new();
    for n in ["a", "b", "c"] {
        let c = env.create(&tok, &fid, "devfixture.item", n).await;
        assert_eq!(c.status, StatusCode::CREATED, "{}", c.json);
        items.push(c.s("id"));
    }
    let p1 = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{fid}/children?page_size=2"),
            &tok,
            None,
            &[],
        )
        .await;
    assert_eq!(p1.status, StatusCode::OK, "{}", p1.json);
    let names: Vec<&str> = p1.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["a", "b"]);
    let cur = p1.s("next_cursor");
    assert!(cur.starts_with("lc1."));
    let p2 = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{fid}/children?page_size=2&cursor={cur}"),
            &tok,
            None,
            &[],
        )
        .await;
    assert_eq!(p2.status, StatusCode::OK, "{}", p2.json);
    assert_eq!(p2.json["items"][0]["name"], "c");
    assert!(p2.json["next_cursor"].is_null());
    let mut bad = cur.clone();
    let last = bad.pop().unwrap();
    bad.push(if last == 'A' { 'B' } else { 'A' });
    let p3 = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{fid}/children?page_size=2&cursor={bad}"),
            &tok,
            None,
            &[],
        )
        .await;
    assert_eq!(p3.status, StatusCode::BAD_REQUEST);
    assert_eq!(p3.detail_codes(), vec!["cursor_invalid"]);

    // Move c to the space root.
    let m = env
        .call(
            Method::POST,
            &format!("/api/v2/resources/{}:move", items[2]),
            &tok,
            Some(json!({"parent": space})),
            &[("idempotency-key", &key())],
        )
        .await;
    assert_eq!(m.status, StatusCode::OK, "{}", m.json);
    assert_eq!(m.json["parent_id"], space.as_str());

    // Trash a, read → resource_trashed, trash listing, restore.
    let t = env
        .call(
            Method::POST,
            &format!("/api/v2/resources/{}:trash", items[0]),
            &tok,
            None,
            &[("idempotency-key", &key())],
        )
        .await;
    assert_eq!(t.status, StatusCode::OK, "{}", t.json);
    assert_eq!(t.json["state"], "trashed");
    let g = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{}", items[0]),
            &tok,
            None,
            &[],
        )
        .await;
    assert_eq!(g.code(), "resource_trashed");
    let tl = env
        .call(
            Method::GET,
            &format!("/api/v2/spaces/{space}/trash"),
            &tok,
            None,
            &[],
        )
        .await;
    assert_eq!(tl.status, StatusCode::OK, "{}", tl.json);
    assert_eq!(tl.json["items"][0]["id"], items[0].as_str());
    let rs = env
        .call(
            Method::POST,
            &format!("/api/v2/resources/{}:restore", items[0]),
            &tok,
            None,
            &[("idempotency-key", &key())],
        )
        .await;
    assert_eq!(rs.status, StatusCode::OK, "{}", rs.json);
    assert_eq!(rs.json["state"], "active");

    // Batch move a and b into a new folder; the operation completes with per-item codes.
    let dst = env.create(&tok, &space, "devfixture.folder", "Dest").await;
    let did = dst.s("id");
    let b = env
        .call(
            Method::POST,
            "/api/v2/resources:batchMove",
            &tok,
            Some(json!({"items": [items[0], items[1]], "destination": did})),
            &[("idempotency-key", &key())],
        )
        .await;
    assert_eq!(b.status, StatusCode::ACCEPTED, "{}", b.json);
    let op = b.s("operation_id");
    env.until("batch move completed", || async {
        let o = env
            .call(
                Method::GET,
                &format!("/api/v2/operations/{op}"),
                &tok,
                None,
                &[],
            )
            .await;
        o.json["state"] == "completed"
    })
    .await;
    let o = env
        .call(
            Method::GET,
            &format!("/api/v2/operations/{op}"),
            &tok,
            None,
            &[],
        )
        .await;
    for it in o.json["items"].as_array().unwrap() {
        assert_eq!(it["code"], "ok", "{}", o.json);
    }
    let moved = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{}", items[1]),
            &tok,
            None,
            &[],
        )
        .await;
    assert_eq!(moved.json["parent_id"], did.as_str());
    // Another user cannot read the operation (same not_found as an absent one).
    let bob = env.member(env.tenant, "bob").await;
    let btok = env.token(env.tenant, bob).await;
    let o2 = env
        .call(
            Method::GET,
            &format!("/api/v2/operations/{op}"),
            &btok,
            None,
            &[],
        )
        .await;
    assert_eq!(o2.status, StatusCode::NOT_FOUND);

    // Shared space (create_shared_space on core.tenant; members may by default).
    let sp = env
        .call(
            Method::POST,
            "/api/v2/spaces",
            &tok,
            Some(json!({"name": "Team"})),
            &[("idempotency-key", &key())],
        )
        .await;
    assert_eq!(sp.status, StatusCode::CREATED, "{}", sp.json);
    assert_eq!(sp.json["space_kind"], "shared");

    // Personal spaces are not trashable (OP-8).
    let pt = env
        .call(
            Method::POST,
            &format!("/api/v2/resources/{space}:trash"),
            &tok,
            None,
            &[("idempotency-key", &key())],
        )
        .await;
    assert_eq!(pt.status, StatusCode::CONFLICT, "{}", pt.json);

    // Explicit purge of a trashed item: purged, then not_found.
    let id_b = &items[1];
    let t = env
        .call(
            Method::POST,
            &format!("/api/v2/resources/{id_b}:trash"),
            &tok,
            None,
            &[("idempotency-key", &key())],
        )
        .await;
    assert_eq!(t.status, StatusCode::OK);
    let pk = key();
    let p = env
        .call(
            Method::POST,
            &format!("/api/v2/resources/{id_b}:purge"),
            &tok,
            None,
            &[("idempotency-key", &pk)],
        )
        .await;
    assert_eq!(p.status, StatusCode::OK, "{}", p.json);
    assert_eq!(p.json["state"], "purged");
    let p2 = env
        .call(
            Method::POST,
            &format!("/api/v2/resources/{id_b}:purge"),
            &tok,
            None,
            &[("idempotency-key", &pk)],
        )
        .await;
    assert_eq!(p2.status, StatusCode::OK, "replay: {}", p2.json);
    let g = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{id_b}"),
            &tok,
            None,
            &[],
        )
        .await;
    assert_eq!(g.status, StatusCode::NOT_FOUND);
    env.cleanup().await;
}

#[tokio::test]
async fn error_order_and_existence_hiding() {
    let Some(env) = setup().await else { return };
    let alice = env.member(env.tenant, "alice").await;
    let tok = env.token(env.tenant, alice).await;
    let space = env.personal_space(&tok).await;
    let p = env.create(&tok, &space, "devfixture.folder", "P").await;
    let pid = p.s("id");
    let f = env.create(&tok, &pid, "devfixture.item", "F").await;
    let fid = f.s("id");
    let bob = env.member(env.tenant, "bob").await;
    let btok = env.token(env.tenant, bob).await;
    let other = env.admin.create_tenant("Other").await.unwrap().tenant_id;
    let carol = env.member(other, "carol").await;
    let ctok = env.token(other, carol).await;
    // Tenant B is bootstrapped (worker, projection) before it is used.
    env.personal_space(&ctok).await;

    // Absent / no view / foreign URN / other tenant's caller: one not_found body.
    let absent = ResourceId::generate().unwrap();
    let cases = [
        (btok.clone(), format!("/api/v2/resources/{absent}")),
        (btok.clone(), format!("/api/v2/resources/{fid}")),
        (
            tok.clone(),
            format!("/api/v2/resources/cs:{other}:devfixture.item:{fid}"),
        ),
        (ctok.clone(), format!("/api/v2/resources/{fid}")),
        (btok.clone(), "/api/v2/resources/not-an-id".to_owned()),
    ];
    let mut bodies = Vec::new();
    for (t, path) in &cases {
        let r = env.call(Method::GET, path, t, None, &[]).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}: {}", r.json);
        bodies.push(normalized(&r));
    }
    assert!(bodies.windows(2).all(|w| w[0] == w[1]), "{bodies:#?}");
    // Writes on a hidden resource: the same not_found (before permission_denied).
    let r = env
        .call(
            Method::PATCH,
            &format!("/api/v2/resources/{fid}"),
            &btok,
            Some(json!({"name": "x"})),
            &[("idempotency-key", &key())],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(normalized(&r), bodies[0]);
    // Listing a hidden folder: not_found too.
    let r = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{pid}/children"),
            &btok,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // View but not permitted → permission_denied.
    grant(&env, env.tenant, rid(&fid), bob, "viewer").await;
    let r = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{fid}"),
            &btok,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    for (m, path, body) in [
        (
            Method::PATCH,
            format!("/api/v2/resources/{fid}"),
            Some(json!({"name": "x"})),
        ),
        (Method::POST, format!("/api/v2/resources/{fid}:trash"), None),
        (
            Method::POST,
            format!("/api/v2/resources/{fid}:move"),
            Some(json!({"parent": space})),
        ),
    ] {
        let r = env
            .call(m, &path, &btok, body, &[("idempotency-key", &key())])
            .await;
        // The move destination (alice's space) is not visible to bob: not_found first.
        if path.ends_with(":move") {
            assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}: {}", r.json);
        } else {
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}: {}", r.json);
            assert_eq!(r.code(), "permission_denied");
        }
    }
    // Trashed ancestor: bob can view F → resource_trashed; P itself stays not_found for bob.
    let t = env
        .call(
            Method::POST,
            &format!("/api/v2/resources/{pid}:trash"),
            &tok,
            None,
            &[("idempotency-key", &key())],
        )
        .await;
    assert_eq!(t.status, StatusCode::OK, "{}", t.json);
    let r = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{fid}"),
            &btok,
            None,
            &[("cs-consistency", &t.token().unwrap_or_default())],
        )
        .await;
    // The context was issued to alice: bob cannot use it.
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.detail_codes(), vec!["consistency_token_invalid"]);
    let r = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{fid}"),
            &btok,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json);
    assert_eq!(r.code(), "resource_trashed");
    let r = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{pid}"),
            &btok,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(normalized(&r), bodies[0]);
    env.cleanup().await;
}

#[tokio::test]
async fn consistency_tokens_fences_and_stale_node() {
    let Some(env) = setup().await else { return };
    let alice = env.member(env.tenant, "alice").await;
    let tok = env.token(env.tenant, alice).await;
    let space = env.personal_space(&tok).await;

    // A write's context makes the next read wait (projection_behind), never not_found.
    env.projector.hooks().paused.store(true, Ordering::SeqCst);
    let f = env.create(&tok, &space, "devfixture.folder", "F").await;
    assert_eq!(f.status, StatusCode::CREATED, "{}", f.json);
    let fid = f.s("id");
    let ctx = f.token().unwrap();
    let r = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{fid}"),
            &tok,
            None,
            &[("cs-consistency", &ctx)],
        )
        .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.json);
    assert_eq!(r.detail_codes(), vec!["projection_behind"]);
    assert!(r.json["consistency_token"].is_string());
    env.projector.hooks().paused.store(false, Ordering::SeqCst);
    let r = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{fid}"),
            &tok,
            None,
            &[("cs-consistency", &ctx)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);
    // Up to 4 tokens are merged; a fifth is refused.
    let four = vec![ctx.as_str(); 4].join(",");
    let r = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{fid}"),
            &tok,
            None,
            &[("cs-consistency", &four)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let five = vec![ctx.as_str(); 5].join(",");
    let r = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{fid}"),
            &tok,
            None,
            &[("cs-consistency", &five)],
        )
        .await;
    assert_eq!(r.detail_codes(), vec!["consistency_token_invalid"]);

    // Concurrent write vs ACL change: the write authorized before the change rolls back.
    let f_id = rid(&fid);
    let principal = Principal::User(alice);
    let mut entries = Vec::new();
    for perm in ["view", "edit"] {
        let (d, _) = env
            .gate
            .check(
                env.tenant,
                principal,
                f_id,
                perm,
                cs_authz::ads::Consistency::default(),
                common::AUD,
            )
            .await
            .unwrap();
        assert!(d.allow);
        for i in d.inputs {
            entries.push(FenceEntry {
                resource_id: i.resource_id,
                acl_version: i64::try_from(i.acl_version).unwrap(),
                generation: i64::try_from(i.generation).unwrap(),
                inherit: i.inherit,
                state: ResourceState::parse(&i.state).unwrap(),
            });
        }
    }
    let fence = ResourceFence::new(entries);
    let bob = env.member(env.tenant, "bob").await;
    let ctx_w = WriteCtx {
        tenant: env.tenant,
        actor: cs_common::id::PrincipalId::from_uuid(alice.into_uuid()).unwrap(),
    };
    env.svc
        .transfer_owner(&ctx_w, f_id, bob, &ResourceFence::system())
        .await
        .unwrap();
    let w = env.svc.rename(&ctx_w, f_id, "Renamed", None, &fence).await;
    assert!(matches!(w, Err(ResourceError::FenceMismatch(_))), "{w:?}");
    assert_eq!(env.svc.get(env.tenant, f_id).await.unwrap().name, "F");
    // The transfer replaced the owner tuple (TL ruling rev 7 (1)).
    let owners: Vec<Uuid> = env
        .svc
        .tuples(env.tenant, f_id)
        .await
        .unwrap()
        .into_iter()
        .filter(|t| t.relation == "owner")
        .map(|t| t.subject.id)
        .collect();
    assert_eq!(owners, vec![bob.into_uuid()]);
    // Through HTTP a fresh authorization applies: alice still edits through `parent->edit` on
    // her personal space (the fence is re-derived from the new decision).
    let r = env
        .call(
            Method::PATCH,
            &format!("/api/v2/resources/{fid}"),
            &tok,
            Some(json!({"name": "x"})),
            &[("idempotency-key", &key())],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json);

    // A stale node fails closed: 503 revocation_stale on every protected route.
    env.heartbeats.store(false, Ordering::SeqCst);
    tokio::time::sleep(common::S + Duration::from_millis(500)).await;
    let r = env
        .call(
            Method::GET,
            &format!("/api/v2/resources/{fid}"),
            &tok,
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.json);
    assert_eq!(r.detail_codes(), vec!["revocation_stale"]);
    let r = env
        .call(Method::GET, "/api/v2/spaces", &tok, None, &[])
        .await;
    assert_eq!(r.detail_codes(), vec!["revocation_stale"]);
    env.heartbeats.store(true, Ordering::SeqCst);
    env.cleanup().await;
}

async fn positions(env: &Env, tenant: Uuid) -> Vec<(i32, i64)> {
    env.rs
        .transaction(move |tx| {
            Box::pin(async move {
                Ok(sqlx::query_as(
                    "SELECT partition, applied_position FROM consumer_positions \
                     WHERE source = 'identity' AND tenant_id = $1 ORDER BY partition",
                )
                .bind(tenant)
                .fetch_all(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn bootstrap_backfill_and_first_admin() {
    let Some(env) = setup().await else { return };
    // The type mirror is filled from the registry (owner relation on core.space only).
    let (cs, ct) = env
        .rs
        .transaction(|tx| {
            Box::pin(async move {
                Ok((
                    TypeMirror::get(tx, "core.space").await?,
                    TypeMirror::get(tx, "core.tenant").await?,
                ))
            })
        })
        .await
        .unwrap();
    assert!(cs.unwrap().has_relation("owner"));
    assert!(!ct.unwrap().has_relation("owner"));
    // The tenant resource exists.
    let tres = ResourceId::from_uuid(env.tenant.into_uuid()).unwrap();
    env.until("core.tenant", || async {
        env.svc.get(env.tenant, tres).await.is_ok()
    })
    .await;

    // Backfill [R13]: a tenant whose outbox was already pruned is bootstrapped from a
    // snapshot of identity rows at the outbox heads, never by replay.
    env.worker_paused.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let t3 = env.admin.create_tenant("Third").await.unwrap().tenant_id;
    let u3 = env.member(t3, "dora").await;
    let t3u = t3.into_uuid();
    let u3u = u3.into_uuid();
    env.id
        .transaction(move |tx| {
            Box::pin(async move {
                sqlx::query(
                    "INSERT INTO setup_links (tenant_id, token_hash, user_id, purpose, state, expires_at, used_at, version) \
                     VALUES ($1, $2, $3, 'first_admin', 'used', now() + interval '1 day', now(), 2)",
                )
                .bind(t3u)
                .bind(vec![7u8; 32])
                .bind(u3u)
                .execute(tx.conn())
                .await?;
                sqlx::query("DELETE FROM outbox WHERE tenant_id = $1")
                    .bind(t3u)
                    .execute(tx.conn())
                    .await?;
                Ok(())
            })
        })
        .await
        .unwrap();
    let heads = Outbox::heads(&env.id, t3u).await.unwrap();
    let rep = env.worker.run_once().await.unwrap();
    assert!(rep.backfilled.contains(&t3), "{rep:?}");
    assert!(rep.stalled.is_empty(), "{rep:?}");
    let pos = positions(&env, t3u).await;
    assert_eq!(pos.len(), 16);
    for (p, h) in heads {
        assert!(pos.contains(&(p, h)), "{pos:?}");
    }
    let t3res = ResourceId::from_uuid(t3u).unwrap();
    assert_eq!(
        env.svc.get(t3, t3res).await.unwrap().type_name,
        "core.tenant"
    );
    let admins = env.svc.tuples(t3, t3res).await.unwrap();
    assert!(
        admins
            .iter()
            .any(|t| t.relation == "admin" && t.subject.id == u3u)
    );
    let personal: i64 = env
        .rs
        .transaction(move |tx| {
            Box::pin(async move {
                Ok(sqlx::query_scalar(
                    "SELECT count(*) FROM resources WHERE tenant_id = $1 AND owner_id = $2 AND space_kind = 'personal' AND state = 'active'",
                )
                .bind(t3u)
                .bind(u3u)
                .fetch_one(tx.conn())
                .await?)
            })
        })
        .await
        .unwrap();
    assert_eq!(personal, 1);
    // A second pass (another worker) changes nothing and replays nothing.
    let rep = env.worker.run_once().await.unwrap();
    assert!(rep.backfilled.is_empty());

    // First-admin flow: identity.setup_link.completed → admin tuple; until it is projected,
    // admin checks are unavailable with the consistency token, never an allow.
    let alice = env.member(env.tenant, "alice").await;
    let a = env.worker.run_once().await.unwrap();
    assert!(a.stalled.is_empty());
    env.projector.hooks().paused.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;
    env.id_event(
        env.tenant,
        cs_identity::events::SETUP_LINK_COMPLETED,
        alice,
        &cs_identity::events::SetupLinkCompleted {
            tenant_id: env.tenant,
            user_id: alice,
            purpose: "first_admin".into(),
            via: "setup_link".into(),
        },
        false,
    )
    .await;
    let rep = env.worker.run_once().await.unwrap();
    assert!(rep.applied >= 1, "{rep:?}");
    assert!(
        env.svc
            .tuples(env.tenant, tres)
            .await
            .unwrap()
            .iter()
            .any(|t| t.relation == "admin" && t.subject.id == alice.into_uuid())
    );
    let e = env
        .gate
        .check(
            env.tenant,
            Principal::User(alice),
            tres,
            "administer",
            cs_authz::ads::Consistency::default(),
            common::AUD,
        )
        .await
        .unwrap_err();
    assert_eq!(e.code().to_string(), "unavailable");
    assert!(
        e.field_errors()
            .iter()
            .any(|f| f.code == "projection_behind")
    );
    let problem = e.to_problem("x", "/", &cs_common::id::RequestId::generate().unwrap());
    assert!(problem.consistency_token.is_some());
    env.projector.hooks().paused.store(false, Ordering::SeqCst);
    let mut allowed = false;
    for _ in 0..50 {
        if let Ok((d, _)) = env
            .gate
            .check(
                env.tenant,
                Principal::User(alice),
                tres,
                "administer",
                cs_authz::ads::Consistency::default(),
                common::AUD,
            )
            .await
        {
            allowed = d.allow;
            if allowed {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(allowed);
    env.worker_paused.store(false, Ordering::SeqCst);
    let _: Value = json!({});
    env.cleanup().await;
}

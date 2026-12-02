//! §19 suite 1 — cross-tenant (L.5 subset, 15.2-1): a tenant-B principal against tenant-A data
//! on every M2 endpoint, including crafted URNs, cursors, consistency tokens, snapshot handles
//! and link tokens with a swapped tenant segment. Every attempt is `not_found` or
//! `permission_denied`, never data.

use crate::fx::{R, World, key};
use crate::m1fx::{Req, b64, unb64};
use crate::scn;
use serde_json::json;

/// Asserts the refusal and that nothing of tenant A leaks into the body.
#[track_caller]
fn refused(what: &str, r: &R, a_secrets: &[&str]) {
    assert!(
        matches!(r.status, 404 | 403),
        "{what}: expected not_found/permission_denied, got {} {}",
        r.status,
        r.text()
    );
    assert!(
        matches!(r.code(), "not_found" | "permission_denied"),
        "{what}: code {} body {}",
        r.code(),
        r.text()
    );
    // `instance` echoes the request path the caller sent; everything else must be free of A data.
    for s in a_secrets {
        assert!(
            !r.normalized().contains(s),
            "{what}: tenant A value {s} leaked: {}",
            r.text()
        );
    }
}

/// Listing responses of B never contain an A value.
#[track_caller]
fn no_leak(what: &str, r: &R, a_secrets: &[&str]) {
    for s in a_secrets {
        assert!(
            !r.text().contains(s),
            "{what}: tenant A value {s} leaked: {}",
            r.text()
        );
    }
}

static NON_404: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

struct Pair {
    a: scn::Org,
    b: scn::Org,
    a_share: String,
    a_link: (String, String),
    a_group: String,
    a_op: String,
}

async fn pair(w: &World) -> Pair {
    let a = scn::org(w).await;
    let b = scn::org(w).await;
    let r = w.share_user(&a.alice, &a.folder, &a.bob, "Editor").await;
    assert!(r.ok(), "{}", r.text());
    let a_share = r.s("share_id");
    let a_link = scn::link(w, &a.alice, &a.item, json!({"role": "Viewer"})).await;
    let a_group = scn::group(w, &a.admin, "ga").await;
    // A batch operation of tenant A (its ID must stay invisible to B).
    let r = w
        .call(
            Req::post("/api/v2/resources:batchMove")
                .bearer(&a.alice.at)
                .idem(&key())
                .json(json!({"items": [a.leaf], "destination": a.folder})),
        )
        .await;
    assert_eq!(r.status, 202, "{}", r.text());
    let a_op = r.s("operation_id");
    Pair {
        a,
        b,
        a_share,
        a_link,
        a_group,
        a_op,
    }
}

/// Every M2 route, called by a tenant-B principal (`b.alice`, a member, and `b.admin`, B's
/// tenant admin) on tenant-A identifiers.
#[tokio::test]
async fn b_principal_refused_on_every_m2_endpoint_for_a_ids() {
    let Some(w) = scn::world().await else { return };
    let p = pair(&w).await;
    let (a, b) = (&p.a, &p.b);
    let secrets = [
        a.folder.as_str(),
        a.item.as_str(),
        a.space.as_str(),
        "Folder\"",
    ];
    let tid_a = a.alice.tid();
    let urn = |ty: &str, id: &str| format!("cs:{tid_a}:{ty}:{id}");
    let ids: Vec<String> = vec![
        a.folder.clone(),
        a.item.clone(),
        a.space.clone(),
        urn("devfixture.folder", &a.folder),
        urn("devfixture.item", &a.item),
        urn("core.space", &a.space),
        // URN naming B's tenant with A's resource ID (tenant swapped in the URN).
        format!("cs:{}:devfixture.item:{}", b.alice.tid(), a.item),
    ];
    for who in [&b.alice, &b.admin] {
        for id in &ids {
            let base = format!("/api/v2/resources/{id}");
            let calls: Vec<(&str, Req)> = vec![
                ("get", Req::get(&base)),
                (
                    "rename",
                    Req::new("PATCH", &base)
                        .idem(&key())
                        .json(json!({"name": "pwn"})),
                ),
                (
                    "move",
                    Req::post(&format!("{base}:move"))
                        .idem(&key())
                        .json(json!({"parent": b.folder})),
                ),
                (
                    "trash",
                    Req::post(&format!("{base}:trash"))
                        .idem(&key())
                        .json(json!({})),
                ),
                (
                    "restore",
                    Req::post(&format!("{base}:restore"))
                        .idem(&key())
                        .json(json!({})),
                ),
                (
                    "purge",
                    Req::post(&format!("{base}:purge"))
                        .idem(&key())
                        .json(json!({})),
                ),
                ("children", Req::get(&format!("{base}/children"))),
                ("shares", Req::get(&format!("{base}/shares"))),
                (
                    "share",
                    Req::post(&format!("{base}/shares"))
                        .idem(&key())
                        .json(scn::share_body(who, "Viewer")),
                ),
                (
                    "share patch",
                    Req::new("PATCH", &format!("{base}/shares/{}", p.a_share))
                        .idem(&key())
                        .json(json!({"role": "Viewer"})),
                ),
                (
                    "share delete",
                    Req::delete(&format!("{base}/shares/{}", p.a_share)).idem(&key()),
                ),
                (
                    "resend",
                    Req::post(&format!("{base}/shares/{}:resend-invite", p.a_share))
                        .idem(&key())
                        .json(json!({})),
                ),
                (
                    "inheritance",
                    Req::new("PUT", &format!("{base}/inheritance"))
                        .idem(&key())
                        .json(json!({"inherit": false})),
                ),
                ("links", Req::get(&format!("{base}/links"))),
                (
                    "link create",
                    Req::post(&format!("{base}/links"))
                        .idem(&key())
                        .json(json!({"role": "Viewer"})),
                ),
                (
                    "link patch",
                    Req::new("PATCH", &format!("{base}/links/{}", p.a_link.0))
                        .idem(&key())
                        .json(json!({"role": "Editor"})),
                ),
                (
                    "link delete",
                    Req::delete(&format!("{base}/links/{}", p.a_link.0)).idem(&key()),
                ),
                (
                    "create under",
                    Req::post("/api/v2/resources")
                        .idem(&key())
                        .json(json!({"type": "devfixture.item", "parent": id, "name": "x"})),
                ),
                (
                    "space trash",
                    Req::get(&format!("/api/v2/spaces/{id}/trash")),
                ),
            ];
            for (what, r) in calls {
                let resp = w.call(r.bearer(&who.at)).await;
                refused(&format!("{what} {id}"), &resp, &secrets);
            }
        }
        // Moving B's own resource INTO an A folder (destination-side, §13).
        let r = w
            .verb(who, &b.item, "move", json!({"parent": a.folder}))
            .await;
        refused("move into A", &r, &secrets);
        // Restore B's trashed item into an A folder.
        let tr = w.verb(&b.alice, &b.leaf, "trash", json!({})).await;
        let _ = tr;
        let r = w
            .verb(&b.alice, &b.leaf, "restore", json!({"parent": a.folder}))
            .await;
        refused("restore into A", &r, &secrets);
        // A's operation.
        let r = w
            .call(Req::get(&format!("/api/v2/operations/{}", p.a_op)).bearer(&who.at))
            .await;
        refused("operation", &r, &secrets);
        // Batch move of A items into B: 202 with every item failing, or refused.
        let r = w
            .call(
                Req::post("/api/v2/resources:batchMove")
                    .bearer(&who.at)
                    .idem(&key())
                    .json(json!({"items": [a.item, a.folder], "destination": b.folder})),
            )
            .await;
        if r.status == 202 {
            let op = r.s("operation_id");
            let mut done = false;
            for _ in 0..100 {
                let g = w
                    .call(Req::get(&format!("/api/v2/operations/{op}")).bearer(&who.at))
                    .await;
                if g.body["state"] == "completed" {
                    for it in g.body["items"].as_array().unwrap() {
                        assert!(
                            matches!(
                                it["code"].as_str(),
                                Some("not_found") | Some("permission_denied")
                            ),
                            "batch item on A data: {g:?}"
                        );
                    }
                    done = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            assert!(done, "batch move of A items did not complete");
        } else {
            refused("batch move", &r, &secrets);
        }
        // Directory and admin on A principals.
        for path in [
            format!("/api/v2/directory/users/{}", a.alice.uid()),
            format!("/api/v2/admin/users/{}", a.alice.uid()),
        ] {
            let r = w.call(Req::get(&path).bearer(&who.at)).await;
            refused(&path, &r, &[&a.alice.login]);
        }
        let admin_reqs =
            |uid: &str, gid: &str, adm: &str, sp: &str, sh: &str| -> Vec<(&'static str, Req)> {
                vec![
                    (
                        "disable",
                        Req::post(&format!("/api/v2/admin/users/{}:disable", uid))
                            .idem(&key())
                            .json(json!({})),
                    ),
                    (
                        "profile",
                        Req::new("PATCH", &format!("/api/v2/admin/users/{}", uid))
                            .idem(&key())
                            .json(json!({"title": "pwn"})),
                    ),
                    (
                        "group rename",
                        Req::new("PATCH", &format!("/api/v2/admin/groups/{}", gid))
                            .idem(&key())
                            .json(json!({"name": "pwn"})),
                    ),
                    (
                        "group delete",
                        Req::delete(&format!("/api/v2/admin/groups/{}", gid)).idem(&key()),
                    ),
                    (
                        "group add member",
                        Req::post(&format!("/api/v2/admin/groups/{}/members", gid))
                            .idem(&key())
                            .json(json!({"user": who.uid()})),
                    ),
                    (
                        "role revoke",
                        Req::delete(&format!("/api/v2/admin/roles/admin/user:{}", adm))
                            .idem(&key()),
                    ),
                    (
                        "transfer",
                        Req::post(&format!("/api/v2/admin/spaces/{}:transfer-ownership", sp))
                            .idem(&key())
                            .json(json!({"new_owner": who.uid()})),
                    ),
                    (
                        "approval",
                        Req::post("/api/v2/admin/share-approvals")
                            .idem(&key())
                            .json(json!({"share_id": sh, "decision": "approve"})),
                    ),
                ]
            };
        // Admin writes on A principals: refused, and indistinguishable from the same write on
        // IDs that exist nowhere (no cross-tenant existence oracle).
        let ghost = || uuid::Uuid::now_v7().to_string();
        let real = admin_reqs(
            &a.alice.uid(),
            &p.a_group,
            &a.admin.uid(),
            &a.space,
            &p.a_share,
        );
        let absent = admin_reqs(&ghost(), &ghost(), &ghost(), &ghost(), &ghost());
        for ((what, r), (_, x)) in real.into_iter().zip(absent) {
            let resp = w.call(r.bearer(&who.at)).await;
            let abs = w.call(x.bearer(&who.at)).await;
            assert!(
                !resp.ok(),
                "{what}: B's write on an A principal succeeded: {}",
                resp.text()
            );
            assert_eq!(
                (resp.status, resp.normalized()),
                (abs.status, abs.normalized()),
                "{what}: A's principal is distinguishable from an absent one"
            );
            assert!(!resp.normalized().contains(&a.alice.login), "{what}");
            if !matches!(resp.status, 404 | 403) {
                NON_404
                    .lock()
                    .unwrap()
                    .push(format!("{what}: {} {}", resp.status, resp.code()));
            }
        }
        // Listings and lookups of B never return A data.
        for path in [
            "/api/v2/spaces".to_owned(),
            "/api/v2/shared-with-me".to_owned(),
            format!("/api/v2/directory/users?query={}", &a.alice.login[..5]),
            "/api/v2/directory/users".to_owned(),
            "/api/v2/directory/groups".to_owned(),
            "/api/v2/admin/users".to_owned(),
            "/api/v2/admin/groups".to_owned(),
            "/api/v2/admin/spaces".to_owned(),
            "/api/v2/admin/roles".to_owned(),
            "/api/v2/admin/share-approvals".to_owned(),
            format!("/api/v2/spaces/{}/trash", b.space),
        ] {
            let r = w.call(Req::get(&path).bearer(&who.at)).await;
            no_leak(
                &path,
                &r,
                &[
                    &a.alice.uid(),
                    &a.alice.login,
                    &a.space,
                    &a.folder,
                    &p.a_group,
                ],
            );
        }
    }
    // A's data is unchanged.
    let g = w.get(&a.alice, &a.item).await;
    g.expect(200);
    assert_eq!(g.body["name"], "Item");
    w.finish().await;
}

/// Cursors (§7.2), consistency tokens and snapshot handles (§6.3) of tenant A presented by a
/// tenant-B principal, as-is and with the tenant field swapped.
#[tokio::test]
async fn a_cursors_tokens_and_handles_rejected_for_b() {
    let Some(w) = scn::world().await else { return };
    let a = scn::org(&w).await;
    let b = scn::org(&w).await;
    for i in 0..4 {
        w.item(&a.alice, &a.folder, &format!("x{i}")).await;
    }
    let p1 = w.children(&a.alice, &a.folder, "page_size=2").await;
    p1.expect(200);
    let cursor = p1.s("next_cursor");
    assert!(cursor.starts_with("lc1."), "cursor format §7.2: {cursor}");
    // A's cursor, replayed by B on A's folder and on B's own folder.
    for folder in [&a.folder, &b.folder] {
        let r = w
            .children(&b.alice, folder, &format!("page_size=2&cursor={cursor}"))
            .await;
        assert!(
            matches!(r.status, 400 | 404),
            "A cursor accepted for B on {folder}: {}",
            r.text()
        );
        assert!(
            !r.text().contains("x2") && !r.text().contains("x3"),
            "{}",
            r.text()
        );
    }
    // Tenant field swapped in the payload: the tag no longer matches.
    let parts: Vec<&str> = cursor.split('.').collect();
    let payload = unb64(parts[1]);
    let a_tid = uuid::Uuid::parse_str(&a.alice.tid()).unwrap();
    let b_tid = uuid::Uuid::parse_str(&b.alice.tid()).unwrap();
    let swapped = replace_bytes(&payload, a_tid.as_bytes(), b_tid.as_bytes());
    let swapped = replace_bytes(&swapped, a.alice.tid().as_bytes(), b.alice.tid().as_bytes());
    assert_ne!(
        swapped, payload,
        "cursor payload carries the tenant (§7.2 `tid`)"
    );
    let forged = format!("lc1.{}.{}", b64(&swapped), parts[2]);
    let r = w
        .children(&b.alice, &b.folder, &format!("page_size=2&cursor={forged}"))
        .await;
    r.expect_code(400, "invalid_request");
    assert!(r.has_detail("cursor_invalid"), "{}", r.text());

    // Consistency tokens of A (a write's context) sent by B.
    let wr = w.rename_on(0, &a.alice, &a.item, "Renamed").await;
    wr.expect(200);
    let ctx = wr.ctx().expect("CS-Consistency on a mutation [R11]");
    for (what, req) in [
        (
            "get own",
            Req::get(&format!("/api/v2/resources/{}", b.item)),
        ),
        (
            "children own",
            Req::get(&format!("/api/v2/resources/{}/children", b.folder)),
        ),
        ("spaces", Req::get("/api/v2/spaces")),
    ] {
        let r = w
            .call(req.bearer(&b.alice.at).header("cs-consistency", &ctx))
            .await;
        r.expect_code(400, "invalid_request");
        assert!(
            r.has_detail("consistency_token_invalid"),
            "{what}: {}",
            r.text()
        );
    }
    // A's token with B's tenant swapped in the payload (signature no longer verifies).
    let raw = unb64(&ctx);
    let swapped = replace_bytes(&raw, a_tid.as_bytes(), b_tid.as_bytes());
    let swapped = replace_bytes(&swapped, a.alice.tid().as_bytes(), b.alice.tid().as_bytes());
    let r = w
        .call(
            Req::get(&format!("/api/v2/resources/{}", b.item))
                .bearer(&b.alice.at)
                .header("cs-consistency", &b64(&swapped)),
        )
        .await;
    r.expect_code(400, "invalid_request");
    // A's token sent by another A user (wrong `sub`) is also rejected (§6.3).
    let r = w
        .call(
            Req::get(&format!("/api/v2/resources/{}", a.item))
                .bearer(&a.bob.at)
                .header("cs-consistency", &ctx),
        )
        .await;
    assert!(
        r.status == 400 && r.has_detail("consistency_token_invalid") || r.status == 404,
        "{}",
        r.text()
    );
    // A snapshot handle of tenant A presented by B.
    let h = w
        .issue_vector_handle(a.alice.tenant, &format!("user:{}", a.alice.uid()))
        .await;
    let r = w
        .call(
            Req::get(&format!("/api/v2/resources/{}", b.item))
                .bearer(&b.alice.at)
                .header("cs-consistency", &h),
        )
        .await;
    r.expect_code(400, "invalid_request");
    assert!(r.has_detail("consistency_token_invalid"), "{}", r.text());
    w.finish().await;
}

fn replace_bytes(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = hay.to_vec();
    if from.len() != to.len() || from.is_empty() {
        return out;
    }
    let mut i = 0;
    while i + from.len() <= out.len() {
        if &out[i..i + from.len()] == from {
            out[i..i + from.len()].copy_from_slice(to);
            i += from.len();
        } else {
            i += 1;
        }
    }
    out
}

/// Link tokens with a swapped tenant segment, and tenant-audience links resolved with another
/// tenant's user token (§8.3), all answer the unknown-link `not_found`.
#[tokio::test]
async fn link_tokens_with_swapped_tenant_and_foreign_user_are_not_found() {
    let Some(w) = scn::world().await else { return };
    let a = scn::org(&w).await;
    let b = scn::org(&w).await;
    let (_, tok) = scn::link(
        &w,
        &a.alice,
        &a.item,
        json!({"role": "Viewer", "audience": "tenant"}),
    )
    .await;
    assert!(tok.starts_with("ls1."), "link token format §8.3: {tok}");
    let unknown = scn::resolve(
        &w,
        &format!(
            "ls1.{}.{}",
            b64(uuid::Uuid::parse_str(&a.alice.tid()).unwrap().as_bytes()),
            b64(&[7u8; 16])
        ),
        None,
        Some(&a.bob),
    )
    .await;
    unknown.expect_code(404, "not_found");
    // Sanity: A's member resolves it.
    let ok = scn::resolve(&w, &tok, None, Some(&a.bob)).await;
    ok.expect(200);
    // Swapped tenant segment.
    let parts: Vec<&str> = tok.split('.').collect();
    let b_seg = b64(uuid::Uuid::parse_str(&b.alice.tid()).unwrap().as_bytes());
    let swapped = format!("ls1.{b_seg}.{}", parts[2]);
    for user in [Some(&b.bob), Some(&a.bob), None] {
        let r = scn::resolve(&w, &swapped, None, user).await;
        r.expect_code(404, "not_found");
        assert_eq!(
            r.normalized(),
            unknown.normalized(),
            "swapped tenant must look unknown"
        );
    }
    // The real token with a tenant-B user token (tenant audience): not_found.
    let r = scn::resolve(&w, &tok, None, Some(&b.bob)).await;
    r.expect_code(404, "not_found");
    assert_eq!(r.normalized(), unknown.normalized());
    // A link access token of A used on B's resources: never data.
    let lt = ok.s("link_token");
    for id in [&b.item, &b.folder] {
        let r = w
            .call(Req::get(&format!("/api/v2/resources/{id}")).bearer(&lt))
            .await;
        assert!(matches!(r.status, 401 | 403 | 404), "{}", r.text());
    }
    w.finish().await;
}

/// B-side writes that name a tenant-A principal (share to an A user or group, add an A user to
/// a B group, grant a B tenant role to an A user) must be refused: a principal ID of another
/// tenant does not exist in B (15.2-1: every query is keyed by the token's tenant; App. E:
/// cross-domain references are validated). Accepting them stores B tuples/edges whose subject
/// is a foreign principal.
#[tokio::test]
async fn b_writes_naming_a_principals_are_refused() {
    let Some(w) = scn::world().await else { return };
    let a = scn::org(&w).await;
    let b = scn::org(&w).await;
    let gb = scn::group(&w, &b.admin, "gb").await;
    let ga = scn::group(&w, &a.admin, "ga").await;
    let ghost = uuid::Uuid::now_v7().to_string();
    let mut failures = Vec::new();
    for (label, uid, gid) in [
        ("A principal", a.alice.uid(), ga.clone()),
        ("nonexistent principal", ghost.clone(), ghost.clone()),
    ] {
        let calls: Vec<(&str, Req)> = vec![
            (
                "share to user",
                Req::post(&format!("/api/v2/resources/{}/shares", b.item))
                    .idem(&key())
                    .json(json!({"subject": {"user": uid}, "role": "Viewer"})),
            ),
            (
                "share to group",
                Req::post(&format!("/api/v2/resources/{}/shares", b.item))
                    .idem(&key())
                    .json(json!({"subject": {"group": gid}, "role": "Viewer"})),
            ),
            (
                "group member",
                Req::post(&format!("/api/v2/admin/groups/{gb}/members"))
                    .idem(&key())
                    .json(json!({"user": uid})),
            ),
            (
                "tenant role",
                Req::post("/api/v2/admin/roles")
                    .idem(&key())
                    .json(json!({"role": "auditor", "subject": format!("user:{uid}")})),
            ),
        ];
        for (what, r) in calls {
            let who = if what.starts_with("share") {
                &b.alice
            } else {
                &b.admin
            };
            let resp = w.call(r.bearer(&who.at)).await;
            if resp.ok() {
                failures.push(format!(
                    "{what} naming {label}: {} {}",
                    resp.status,
                    resp.code()
                ));
            }
        }
    }
    // Whatever was stored, the A user never gains access to B data.
    let r = w.get(&a.alice, &b.item).await;
    r.expect_code(404, "not_found");
    w.finish().await;
    assert!(
        failures.is_empty(),
        "M2-F1: tenant B accepted writes naming principals that do not exist in B:\n{}",
        failures.join("\n")
    );
}

/// App. D.3 / §12: an admin operation on a user that does not exist is `not_found` (the
/// cross-tenant test above showed `conflict` for disable; it is indistinguishable from the
/// absent case, so no cross-tenant oracle, but the code is not the App. D one).
#[tokio::test]
async fn admin_operations_on_unknown_users_are_not_found() {
    let Some(w) = scn::world().await else { return };
    let t = w.tenant().await;
    let admin = w.first_admin(t).await;
    let ghost = uuid::Uuid::now_v7().to_string();
    let mut bad = Vec::new();
    for (what, r) in [
        ("get", Req::get(&format!("/api/v2/admin/users/{ghost}"))),
        (
            "disable",
            Req::post(&format!("/api/v2/admin/users/{ghost}:disable"))
                .idem(&key())
                .json(json!({})),
        ),
        (
            "enable",
            Req::post(&format!("/api/v2/admin/users/{ghost}:enable"))
                .idem(&key())
                .json(json!({})),
        ),
        (
            "profile",
            Req::new("PATCH", &format!("/api/v2/admin/users/{ghost}"))
                .idem(&key())
                .json(json!({"title": "t"})),
        ),
        (
            "directory",
            Req::get(&format!("/api/v2/directory/users/{ghost}")),
        ),
    ] {
        let r = w.call(r.bearer(&admin.at)).await;
        if (r.status, r.code()) != (404, "not_found") {
            bad.push(format!("{what}: {} {}", r.status, r.code()));
        }
    }
    w.finish().await;
    assert!(
        bad.is_empty(),
        "M2-F2: admin operations on an unknown user are not not_found: {bad:?}"
    );
}

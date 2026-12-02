//! §19 suite 10 — sharing security (contract §8 [R1] [R4] [R6] [R14] [OP-3]; spec §5.1, §6.5).

use crate::fx::{R, U, World, all_responses, key, ms, record, uniq};
use crate::m1fx::{Req, b64, unb64};
use crate::scn;
use cs_common::vector::DomainId;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// §8.3 "revoking, expiring or suspending the link revokes access within the bound": a link
/// access token of a link that expired is refused promptly (the request completes).
#[tokio::test]
async fn expired_link_is_refused_promptly() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    let exp = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        + Duration::from_secs(3))
    .as_micros() as i64;
    let (_, tok) = scn::link(
        &w,
        &o.alice,
        &o.item,
        json!({"role": "Viewer", "expires_at_us": exp}),
    )
    .await;
    let lt = scn::resolve(&w, &tok, None, Some(&o.bob))
        .await
        .s("link_token");
    let get = || w.call(Req::get(&format!("/api/v2/resources/{}", o.item)).bearer(&lt));
    get().await.expect(200);
    tokio::time::sleep(Duration::from_millis(3_200)).await;
    let t0 = Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(20), get()).await;
    let elapsed = t0.elapsed();
    record(&format!(
        "sharing expired-link request completed={} elapsed_ms={:.1}",
        r.is_ok(),
        ms(elapsed)
    ));
    let r = r.expect("M2-F3: a request with an expired link's token did not complete in 20 s");
    assert_ne!(r.status, 200, "expired link still grants: {}", r.text());
    scn::resolve(&w, &tok, None, Some(&o.bob))
        .await
        .expect_code(404, "not_found");
    w.finish().await;
}

async fn share_email(w: &World, owner: &U, res: &str, email: &str) -> R {
    w.call(
        Req::post(&format!("/api/v2/resources/{res}/shares"))
            .bearer(&owner.at)
            .idem(&key())
            .json(json!({"subject": {"email": email}, "role": "Viewer"})),
    )
    .await
}

/// The members of a share-to-email response other than per-call identifiers.
fn shape(r: &R) -> Value {
    let mut v = r.body.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("share_id");
        o.remove("consistency_token");
        o.remove("subject");
    }
    json!({"status": r.status, "body": v, "keys": r.body.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>())})
}

/// [R14] One response shape for member and non-member addresses; no user named.
#[tokio::test]
async fn share_to_email_is_uniform_for_members_and_non_members() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    let mut timings: Vec<String> = Vec::new();
    for policy in ["allowed", "requires_approval", "disabled"] {
        scn::patch_policy(&w, &o.admin, json!({"external_sharing": policy}))
            .await
            .expect(200);
        let mut mt = Vec::new();
        let mut nt = Vec::new();
        let mut shapes = Vec::new();
        for i in 0..4 {
            let it = w
                .item(&o.alice, &o.folder, &format!("e-{policy}-{i}"))
                .await;
            let m = share_email(&w, &o.alice, &it, &o.bob.login).await;
            mt.push(m.elapsed);
            let ext = format!("{}@external.example", uniq("x"));
            let n = share_email(&w, &o.alice, &it, &ext).await;
            nt.push(n.elapsed);
            for r in [&m, &n] {
                assert!(r.ok(), "{policy}: {}", r.text());
                assert!(
                    !r.text().contains(&o.bob.uid()),
                    "{policy}: the response names a user"
                );
                assert_eq!(
                    r.body["subject"]
                        .as_object()
                        .map(|s| s.keys().cloned().collect::<Vec<_>>()),
                    Some(vec!["email".to_owned()])
                );
            }
            shapes.push((shape(&m), shape(&n)));
        }
        let (m, n) = &shapes[0];
        record(&format!(
            "sharing share-to-email policy={policy} member={m} non_member={n} member_median_ms={:.1} non_member_median_ms={:.1}",
            ms(crate::fx::pct(&mut mt, 0.5)),
            ms(crate::fx::pct(&mut nt, 0.5))
        ));
        timings.push(policy.to_owned());
        // Same status and members in every case.
        assert_eq!(m["status"], n["status"], "{policy}");
        assert_eq!(m["keys"], n["keys"], "{policy}");
        if policy == "allowed" {
            // Indistinguishable (Q-1 covers the cases the contract makes distinguishable).
            assert_eq!(m, n, "{policy}: member and non-member responses differ");
        }
    }
    w.finish().await;
}

/// [R1] Invitation links never appear in an API response, an idempotency record, a saga
/// receipt or any stored row in plaintext, nor in the log (checked by `finish`).
#[tokio::test]
async fn invitation_links_absent_from_responses_records_and_logs() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    scn::patch_policy(&w, &o.admin, json!({"external_sharing": "allowed"}))
        .await
        .expect(200);
    let ext = format!("{}@external.example", uniq("inv"));
    let idem = key();
    let mk = || {
        w.call(
            Req::post(&format!("/api/v2/resources/{}/shares", o.item))
                .bearer(&o.alice.at)
                .idem(&idem)
                .json(json!({"subject": {"email": ext}, "role": "Viewer"})),
        )
    };
    let r = mk().await;
    assert!(r.ok(), "{}", r.text());
    let replay = mk().await;
    assert_eq!(replay.s("share_id"), r.s("share_id"));
    w.until("invitation sent", Duration::from_secs(20), || async {
        !w.notifier.invitations_to(&ext).is_empty()
    })
    .await;
    // Resend mints a new link and invalidates the previous one.
    let rs = w
        .call(
            Req::post(&format!(
                "/api/v2/resources/{}/shares/{}:resend-invite",
                o.item,
                r.s("share_id")
            ))
            .bearer(&o.alice.at)
            .idem(&key())
            .json(json!({})),
        )
        .await;
    assert!(rs.ok(), "{}", rs.text());
    w.until("second invitation", Duration::from_secs(20), || async {
        w.notifier.invitations_to(&ext).len() >= 2
    })
    .await;
    // An admin member invitation too.
    let mem = format!("{}@qa.example", uniq("adm"));
    w.call(
        Req::post("/api/v2/admin/users")
            .bearer(&o.admin.at)
            .idem(&key())
            .json(json!({"email": mem})),
    )
    .await;
    let links = w.notifier.all_links();
    assert!(links.len() >= 3);
    let responses = all_responses();
    let mut dumps = String::new();
    for d in [
        DomainId::Identity,
        DomainId::Resources,
        DomainId::Operations,
        DomainId::Authz,
    ] {
        dumps.push_str(&w.dump(d).await);
    }
    for l in &links {
        // The token and its random part (after the tenant segment).
        let secret_part = l.rsplit('.').next().unwrap_or(l);
        assert!(
            !responses.contains(l) && !responses.contains(secret_part),
            "[R1] invitation link in an API response"
        );
        assert!(
            !dumps.contains(l) && !dumps.contains(secret_part),
            "[R1] invitation link stored in plaintext"
        );
        assert!(
            !dumps.contains(&hex::encode(unb64_or_empty(secret_part))),
            "[R1] invitation link bytes stored (hex) in a row"
        );
    }
    // The first invitation was invalidated by the resend.
    let first = w.notifier.invitations_to(&ext)[0].clone();
    let st =
        crate::m1fx::Env::reg_start(w.n(0), json!({"grant": first, "login": ext}), crate::fx::PW)
            .await;
    assert_ne!(st.0.status, 200, "a superseded invitation link still works");
    w.finish().await;
}

fn unb64_or_empty(s: &str) -> Vec<u8> {
    base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, s).unwrap_or_default()
}

fn jws_header(t: &str) -> Value {
    serde_json::from_slice(&unb64(t.split('.').next().unwrap())).unwrap()
}
fn jws_claims(t: &str) -> Value {
    serde_json::from_slice(&unb64(t.split('.').nth(1).unwrap())).unwrap()
}
fn with_header(t: &str, f: impl FnOnce(&mut Value)) -> String {
    let mut h = jws_header(t);
    f(&mut h);
    let p: Vec<&str> = t.split('.').collect();
    format!("{}.{}.{}", b64(h.to_string().as_bytes()), p[1], p[2])
}

/// [R6] Link tokens never verify as access tokens and vice versa; claims per §8.3; tenant
/// audience link tokens die with the user's session; another tenant's user token gets
/// `not_found`.
#[tokio::test]
async fn link_and_access_tokens_are_not_interchangeable() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    let (lid, tok) = scn::link(&w, &o.alice, &o.item, json!({"role": "Viewer"})).await;
    let mut bob = o.bob.clone();
    w.login(&mut bob).await; // a second session for bob
    let res = scn::resolve(&w, &tok, None, Some(&bob)).await;
    res.expect(200);
    let lt = res.s("link_token");
    let (h, c) = (jws_header(&lt), jws_claims(&lt));
    assert_eq!(h["typ"], "link+jwt", "{h}");
    assert_ne!(
        h["kid"],
        jws_header(&o.bob.at)["kid"],
        "link tokens use their own key (`link-token`)"
    );
    assert_eq!(c["sub"], format!("link:{lid}"));
    assert_eq!(c["scp"], format!("resource:{}", o.item));
    assert_eq!(c["tid"], o.alice.tid());
    assert!(
        c["exp"].as_i64().unwrap() - c["iat"].as_i64().unwrap() <= 600,
        "{c}"
    );
    assert_eq!(
        c["act"],
        format!("user:{}", bob.uid()),
        "tenant audience carries the acting user"
    );
    assert!(c["sid"].is_string() && c["sgen"].is_number(), "{c}");
    // Link token on identity routes (access-token verifiers) → 401.
    for p in ["/api/v2/me", "/api/v2/me/sessions", "/api/v2/me/passkeys"] {
        let r = w.call(Req::get(p).bearer(&lt)).await;
        assert_eq!(r.status, 401, "{p}: {}", r.text());
    }
    // Header retyped: signatures no longer verify, in both directions.
    let as_at = with_header(&lt, |h| h["typ"] = json!("at+jwt"));
    let as_lt = with_header(&bob.at, |h| h["typ"] = json!("link+jwt"));
    for (what, t) in [("link→at", &as_at), ("at→link", &as_lt)] {
        for p in [
            format!("/api/v2/resources/{}", o.item),
            "/api/v2/me".to_owned(),
        ] {
            let r = w.call(Req::get(&p).bearer(t)).await;
            assert_eq!(r.status, 401, "{what} {p}: {}", r.text());
        }
    }
    // The link token works; it dies with bob's session (revoked from his other session).
    let use_lt = || w.call(Req::get(&format!("/api/v2/resources/{}", o.item)).bearer(&lt));
    use_lt().await.expect(200);
    let sid = c["sid"].as_str().unwrap().to_owned();
    let other = if sid == bob.sid { &o.bob } else { &bob };
    let r = w
        .call(Req::delete(&format!("/api/v2/me/sessions/{sid}")).bearer(&other.at))
        .await;
    assert!(r.ok(), "revoke session: {}", r.text());
    let t0 = Instant::now();
    loop {
        let r = use_lt().await;
        if r.status != 200 {
            break;
        }
        assert!(
            t0.elapsed() < crate::fx::S,
            "link token outlived its session beyond S"
        );
    }
    record(&format!(
        "sharing link-token session-revoked→denied_ms={:.1}",
        ms(t0.elapsed())
    ));
    // A user token of another tenant resolving this tenant-audience link: not_found.
    let other_org = scn::org(&w).await;
    scn::resolve(&w, &tok, None, Some(&other_org.bob))
        .await
        .expect_code(404, "not_found");
    w.finish().await;
}

/// [R6] Link principals: view, comment and (Editor) edit existing resources only.
#[tokio::test]
async fn link_principals_are_capped() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    let (_, tok) = scn::link(&w, &o.alice, &o.folder, json!({"role": "Editor"})).await;
    let lt = scn::resolve(&w, &tok, None, Some(&o.bob))
        .await
        .s("link_token");
    assert!(!lt.is_empty());
    let call = |r: Req| w.call(r.bearer(&lt));
    // Allowed: view the folder, list it, rename an existing child.
    call(Req::get(&format!("/api/v2/resources/{}", o.folder)))
        .await
        .expect(200);
    call(Req::get(&format!(
        "/api/v2/resources/{}/children",
        o.folder
    )))
    .await
    .expect(200);
    call(
        Req::new("PATCH", &format!("/api/v2/resources/{}", o.item))
            .idem(&key())
            .json(json!({"name": "byLink"})),
    )
    .await
    .expect(200);
    let refused: Vec<(&str, Req)> = vec![
        (
            "create",
            Req::post("/api/v2/resources")
                .idem(&key())
                .json(json!({"type": "devfixture.item", "parent": o.folder, "name": "n"})),
        ),
        (
            "move",
            Req::post(&format!("/api/v2/resources/{}:move", o.item))
                .idem(&key())
                .json(json!({"parent": o.sub})),
        ),
        (
            "trash",
            Req::post(&format!("/api/v2/resources/{}:trash", o.item))
                .idem(&key())
                .json(json!({})),
        ),
        (
            "purge",
            Req::post(&format!("/api/v2/resources/{}:purge", o.item))
                .idem(&key())
                .json(json!({})),
        ),
        (
            "share",
            Req::post(&format!("/api/v2/resources/{}/shares", o.item))
                .idem(&key())
                .json(json!({"subject": {"user": o.bob.uid()}, "role": "Viewer"})),
        ),
        (
            "link",
            Req::post(&format!("/api/v2/resources/{}/links", o.item))
                .idem(&key())
                .json(json!({"role": "Viewer"})),
        ),
        (
            "inheritance",
            Req::new("PUT", &format!("/api/v2/resources/{}/inheritance", o.item))
                .idem(&key())
                .json(json!({"inherit": false})),
        ),
        (
            "batch move",
            Req::post("/api/v2/resources:batchMove")
                .idem(&key())
                .json(json!({"items": [o.item], "destination": o.sub})),
        ),
        (
            "shared space",
            Req::post("/api/v2/spaces")
                .idem(&key())
                .json(json!({"name": "s"})),
        ),
        ("directory", Req::get("/api/v2/directory/users")),
        ("directory groups", Req::get("/api/v2/directory/groups")),
        ("admin", Req::get("/api/v2/admin/users")),
    ];
    for (what, r) in refused {
        let resp = call(r).await;
        if resp.status == 202 {
            // A batch is accepted then every item fails (§5.6 re-authorization per item).
            let op = resp.s("operation_id");
            let mut ok = false;
            for _ in 0..100 {
                let g = call(Req::get(&format!("/api/v2/operations/{op}"))).await;
                if g.body["state"] == "completed" {
                    assert!(
                        g.body["items"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .all(|i| !i["code"].is_null()),
                        "{what}: {}",
                        g.text()
                    );
                    ok = true;
                    break;
                }
                if g.status != 200 {
                    ok = true; // the link principal cannot read the operation either
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(ok);
            continue;
        }
        assert!(
            matches!(resp.status, 403 | 404),
            "{what}: link principal got {} {}",
            resp.status,
            resp.text()
        );
    }
    // Nothing moved or was created.
    let g = w.get(&o.alice, &o.item).await;
    assert_eq!(g.body["parent_id"], json!(o.folder));
    w.finish().await;
}

/// [R4] Link audience vs policy; password links: wrong password = unknown link (same body),
/// timing recorded.
#[tokio::test]
async fn link_audience_policy_and_passwords() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    // Default policy `tenant`: an `anyone` link is refused.
    let r = w
        .call(
            Req::post(&format!("/api/v2/resources/{}/links", o.item))
                .bearer(&o.alice.at)
                .idem(&key())
                .json(json!({"role": "Viewer", "audience": "anyone"})),
        )
        .await;
    r.expect_code(403, "permission_denied");
    assert!(r.has_detail("link_sharing_disabled"), "{}", r.text());
    // Manager/Owner links are refused.
    for role in ["Manager", "Owner"] {
        let r = w
            .call(
                Req::post(&format!("/api/v2/resources/{}/links", o.item))
                    .bearer(&o.alice.at)
                    .idem(&key())
                    .json(json!({"role": role})),
            )
            .await;
        r.expect_code(400, "invalid_request");
    }
    scn::patch_policy(&w, &o.admin, json!({"link_sharing": "anyone"}))
        .await
        .expect(200);
    let pw = format!("link-pass-{}", uniq(""));
    let (_, any_tok) = scn::link(
        &w,
        &o.alice,
        &o.item,
        json!({"role": "Viewer", "audience": "anyone", "password": pw}),
    )
    .await;
    let (_, ten_tok) = scn::link(&w, &o.alice, &o.item, json!({"role": "Viewer"})).await;
    let unknown = scn::resolve(
        &w,
        &format!(
            "ls1.{}.{}",
            b64(uuid::Uuid::parse_str(&o.alice.tid()).unwrap().as_bytes()),
            b64(&[1u8; 16])
        ),
        Some("whatever-password"),
        None,
    )
    .await;
    unknown.expect_code(404, "not_found");
    let mut t_wrong = Vec::new();
    let mut t_unknown = Vec::new();
    for _ in 0..4 {
        let r = scn::resolve(&w, &any_tok, Some("wrong-password-123"), None).await;
        r.expect_code(404, "not_found");
        assert_eq!(
            r.normalized(),
            unknown.normalized(),
            "wrong password ≠ unknown link"
        );
        t_wrong.push(r.elapsed);
        let r = scn::resolve(
            &w,
            &format!(
                "ls1.{}.{}",
                b64(uuid::Uuid::parse_str(&o.alice.tid()).unwrap().as_bytes()),
                b64(&crate::m1fx::rand_bytes::<16>())
            ),
            Some("wrong-password-123"),
            None,
        )
        .await;
        t_unknown.push(r.elapsed);
    }
    record(&format!(
        "sharing link-resolve wrong_password_median_ms={:.1} unknown_link_median_ms={:.1}",
        ms(crate::fx::pct(&mut t_wrong, 0.5)),
        ms(crate::fx::pct(&mut t_unknown, 0.5))
    ));
    let ok = scn::resolve(&w, &any_tok, Some(&pw), None).await;
    ok.expect(200);
    let any_lt = ok.s("link_token");
    let use_any = || w.call(Req::get(&format!("/api/v2/resources/{}", o.item)).bearer(&any_lt));
    use_any().await.expect(200);
    // Tightening to `tenant` suspends the `anyone` link (resolve and token use).
    scn::patch_policy(&w, &o.admin, json!({"link_sharing": "tenant"}))
        .await
        .expect(200);
    let t0 = Instant::now();
    while use_any().await.status == 200 {
        assert!(
            t0.elapsed() < crate::fx::S,
            "anyone-link still usable after tightening"
        );
    }
    record(&format!(
        "sharing policy-tightening anyone→tenant denied_ms={:.1}",
        ms(t0.elapsed())
    ));
    scn::resolve(&w, &any_tok, Some(&pw), None)
        .await
        .expect_code(404, "not_found");
    // The tenant link is unaffected.
    scn::resolve(&w, &ten_tok, None, Some(&o.bob))
        .await
        .expect(200);
    w.finish().await;
}

/// 5.1-1 guest restrictions (contract §8.2): a guest invited by email signs in and is refused
/// shared-space creation, link creation and external sharing; its directory is filtered.
#[tokio::test]
async fn guest_restrictions() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    scn::patch_policy(&w, &o.admin, json!({"external_sharing": "allowed"}))
        .await
        .expect(200);
    let email = format!("{}@external.example", uniq("guest"));
    let r = w
        .call(
            Req::post(&format!("/api/v2/resources/{}/shares", o.folder))
                .bearer(&o.alice.at)
                .idem(&key())
                .json(json!({"subject": {"email": email}, "role": "Editor"})),
        )
        .await;
    assert!(r.ok(), "{}", r.text());
    w.until("guest invitation", Duration::from_secs(20), || async {
        !w.notifier.invitations_to(&email).is_empty()
    })
    .await;
    let link = w.notifier.invitations_to(&email).pop().unwrap();
    let (st, c) = crate::m1fx::Env::reg_start(
        w.n(0),
        json!({"grant": link, "login": email}),
        crate::fx::PW,
    )
    .await;
    assert_eq!(st.status, 200, "guest register/start: {}", st.body);
    let f = crate::m1fx::Env::reg_finish(
        w.n(0),
        &st,
        c,
        &o.alice.tid(),
        &email.to_lowercase(),
        crate::fx::PW,
        None,
    )
    .await;
    assert_eq!(f.status, 204, "guest register/finish: {}", f.body);
    let mut g = U {
        tenant: o.alice.tenant,
        id: o.alice.id,
        login: email.clone(),
        at: String::new(),
        sid: String::new(),
    };
    w.login(&mut g).await;
    w.await_view(&g, &o.item).await;
    // Allowed: edit what was shared.
    w.rename_on(0, &g, &o.item, "byGuest").await.expect(200);
    // Refused.
    let r = w
        .call(
            Req::post("/api/v2/spaces")
                .bearer(&g.at)
                .idem(&key())
                .json(json!({"name": "gs"})),
        )
        .await;
    assert!(
        matches!(r.status, 403 | 404),
        "guest created a shared space: {}",
        r.text()
    );
    let r = w
        .call(
            Req::post(&format!("/api/v2/resources/{}/links", o.item))
                .bearer(&g.at)
                .idem(&key())
                .json(json!({"role": "Viewer"})),
        )
        .await;
    assert!(
        matches!(r.status, 403 | 404),
        "guest created a link: {}",
        r.text()
    );
    let r = share_email(&w, &g, &o.item, &format!("{}@elsewhere.example", uniq("y"))).await;
    assert!(
        !(r.ok() && r.body["state"] == "active"),
        "guest shared externally: {}",
        r.text()
    );
    // No personal space by default.
    let sp = w.call(Req::get("/api/v2/spaces").bearer(&g.at)).await;
    assert!(
        sp.items().iter().all(|s| s["space_kind"] != "personal"),
        "guest got a personal space: {}",
        sp.text()
    );
    // Directory filtered: the admin (who shares nothing with the guest) is not listed.
    let d = w
        .call(Req::get("/api/v2/directory/users").bearer(&g.at))
        .await;
    if d.status == 200 {
        assert!(
            !d.text().contains(&o.admin.uid()),
            "guest directory shows unrelated members: {}",
            d.text()
        );
    }
    w.finish().await;
}

#[allow(dead_code)]
fn _v(_: Value) {}

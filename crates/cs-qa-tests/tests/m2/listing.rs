//! §19 suite 4 — listing guarantees (spec §19.3, L.6 folder tests at reduced thresholds;
//! contract §7 [R9] [R10]).
//!
//! The §19.3 live-listing guarantees are checked with concurrent creates, renames, moves and
//! trashes during paginated listings, with and without re-bucketing (grow and shrink) in
//! progress, and with a writer interleaved at every step of the layout switch:
//! * every stable entry is returned exactly once, in sort order;
//! * no entry is returned twice under the same sort key;
//! * the concatenated listing is in sort order (each page continues strictly after the cursor).

use crate::fx::{Opts, U, World, key, uniq};
use crate::m1fx::{Req, b64, hmac_sha256, unb64};
use crate::scn;
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

/// Page through `folder` (order, page size); returns (id, name) in returned order, or the
/// first error response.
#[allow(clippy::result_large_err)]
async fn list_all(
    w: &World,
    u: &U,
    folder: &str,
    order: &str,
    size: usize,
) -> Result<Vec<(String, String, i64)>, crate::fx::R> {
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10_000 {
        let mut q = format!("order={order}&page_size={size}");
        if let Some(c) = &cursor {
            q.push_str(&format!("&cursor={c}"));
        }
        let r = w.children(u, folder, &q).await;
        if r.status != 200 {
            return Err(r);
        }
        for it in r.items() {
            out.push((
                it["id"].as_str().unwrap().to_owned(),
                it["name"].as_str().unwrap_or_default().to_owned(),
                it["modified_at_us"].as_i64().unwrap_or(0),
            ));
        }
        match r.body["next_cursor"].as_str() {
            Some(c) if !c.is_empty() => cursor = Some(c.to_owned()),
            _ => return Ok(out),
        }
    }
    panic!("listing did not terminate");
}

fn name_key(s: &str) -> String {
    // Names in these tests are ASCII: NFC + full case folding = lowercase.
    s.to_lowercase()
}

/// The §19.3 guarantees for one listing by name.
#[track_caller]
fn check_guarantees(what: &str, got: &[(String, String, i64)], stable: &BTreeMap<String, String>) {
    // Stable entries exactly once.
    for (id, name) in stable {
        let n = got.iter().filter(|(g, _, _)| g == id).count();
        assert_eq!(n, 1, "{what}: stable entry {name} returned {n} times");
    }
    // No (entry, key) twice.
    let mut seen = HashSet::new();
    for (id, name, _) in got {
        assert!(
            seen.insert((id.clone(), name_key(name))),
            "{what}: {name} ({id}) returned twice under the same key"
        );
    }
    // Sort order across pages: (name_key, id) non-decreasing.
    for p in got.windows(2) {
        let a = (name_key(&p[0].1), p[0].0.clone());
        let b = (name_key(&p[1].1), p[1].0.clone());
        assert!(a < b, "{what}: out of order: {a:?} then {b:?}");
    }
}

async fn fill(w: &World, u: &U, folder: &str, prefix: &str, n: usize) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for i in 0..n {
        let name = format!("{prefix}{i:04}");
        let id = w.item(u, folder, &name).await;
        m.insert(id, name);
    }
    m
}

/// Churn: creates, renames, moves out/in and trashes of non-stable entries, until `stop`.
async fn churn(w: &World, u: &U, folder: &str, elsewhere: &str, stop: &AtomicBool) -> usize {
    let mut live: Vec<String> = Vec::new();
    let mut n = 0usize;
    let mut i = 0usize;
    while !stop.load(Ordering::SeqCst) {
        i += 1;
        // Names interleave with the stable ones (s0000…): "s0003x", "c…", "t…".
        let name = format!("s{:04}x{}", (i * 7) % 40, uniq(""));
        let r = w.create(u, folder, "devfixture.item", &name).await;
        if r.status == 201 {
            live.push(r.id());
        }
        if let Some(id) = live.get(i % live.len().max(1)).cloned() {
            match i % 4 {
                0 => {
                    w.rename_on(0, u, &id, &format!("a{}", uniq(""))).await;
                }
                1 => {
                    if w.verb(u, &id, "move", json!({"parent": elsewhere}))
                        .await
                        .ok()
                    {
                        live.retain(|x| x != &id);
                    }
                }
                2 => {
                    if w.verb(u, &id, "trash", json!({})).await.ok() {
                        live.retain(|x| x != &id);
                    }
                }
                _ => {
                    w.rename_on(0, u, &id, &format!("z{}", uniq(""))).await;
                }
            }
        }
        n += 1;
    }
    n
}

#[tokio::test]
async fn stable_entries_exactly_once_under_concurrent_mutation() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    let f = w.folder(&o.alice, &o.space, "Big").await;
    let elsewhere = w.folder(&o.alice, &o.space, "Elsewhere").await;
    let stable = fill(&w, &o.alice, &f, "s", 40).await;
    let stop = AtomicBool::new(false);
    let lister = async {
        for (round, size) in [3usize, 7, 11, 1].iter().enumerate() {
            let got = list_all(&w, &o.alice, &f, "name", *size).await.unwrap();
            check_guarantees(&format!("round {round} page_size {size}"), &got, &stable);
        }
        // Other orders: stable entries are not modified, so they appear exactly once.
        for order in ["modified", "type"] {
            let got = list_all(&w, &o.alice, &f, order, 6).await.unwrap();
            for id in stable.keys() {
                assert_eq!(
                    got.iter().filter(|g| &g.0 == id).count(),
                    1,
                    "order {order}"
                );
            }
            let mut seen = HashSet::new();
            for g in &got {
                assert!(
                    seen.insert(g.0.clone()) || order != "type",
                    "order {order}: {g:?} twice"
                );
            }
        }
        stop.store(true, Ordering::SeqCst);
    };
    let (_, n) = tokio::join!(lister, churn(&w, &o.alice, &f, &elsewhere, &stop));
    crate::fx::record(&format!("listing concurrent-mutation churn_ops={n}"));
    assert!(n > 5, "the churn did not overlap the listing");
    w.finish().await;
}

/// Grow (B = 1 → 4) and shrink (4 → 1) re-bucketing running while pages are read and the folder
/// is mutated (§7.1 at reduced thresholds, L.6 "bucket split/merge").
#[tokio::test]
async fn guarantees_hold_during_rebucketing_grow_and_shrink() {
    let Some(w) = scn::world_with(Opts {
        layout: Some((1_000, 4)),
        ..Opts::default()
    })
    .await
    else {
        return;
    };
    let o = scn::org(&w).await;
    let t = o.alice.tenant;
    let f = w.folder(&o.alice, &o.space, "Big").await;
    let elsewhere = w.folder(&o.alice, &o.space, "Elsewhere").await;
    let stable = fill(&w, &o.alice, &f, "s", 130).await;
    for target in [4u32, 1, 4, 1] {
        let stop = AtomicBool::new(false);
        let rebucket = async {
            w.start_rebucket(t, &f, target).await.unwrap();
            w.run_rebucket(t, &f).await.unwrap();
        };
        let lister = async {
            let mut rounds = 0;
            // List during and after the re-bucketing.
            for size in [5usize, 13, 50] {
                let got = list_all(&w, &o.alice, &f, "name", size).await.unwrap();
                check_guarantees(&format!("target {target} size {size}"), &got, &stable);
                rounds += 1;
            }
            stop.store(true, Ordering::SeqCst);
            rounds
        };
        let (_, rounds, n) =
            tokio::join!(rebucket, lister, churn(&w, &o.alice, &f, &elsewhere, &stop));
        crate::fx::record(&format!(
            "listing rebucket target={target} listings={rounds} churn_ops={n}"
        ));
        let layout = w
            .rows(
                cs_common::vector::DomainId::Resources,
                &format!(
                    "SELECT buckets::text, state::text FROM folder_layout WHERE tenant_id = '{}' AND parent_id = '{f}'",
                    o.alice.tid()
                ),
            )
            .await;
        assert_eq!(
            layout[0][0],
            target.to_string(),
            "layout after re-bucketing: {layout:?}"
        );
    }
    w.finish().await;
}

/// [R9] A writer interleaved at every step of the layout switch never loses or duplicates an
/// entry: the re-bucketing is stopped (crash injection) after each step, writes happen, and the
/// operation resumes.
#[tokio::test]
async fn writer_interleaved_at_every_layout_switch_step() {
    let Some(w) = scn::world_with(Opts {
        layout: Some((1_000, 4)),
        ..Opts::default()
    })
    .await
    else {
        return;
    };
    let o = scn::org(&w).await;
    let t = o.alice.tenant;
    let f = w.folder(&o.alice, &o.space, "Switch").await;
    let mut expect = fill(&w, &o.alice, &f, "s", 110).await;
    let mut steps_hit = Vec::new();
    let mut target = 4u32;
    for step in [
        "rebucket.started",
        "rebucket.copy_batch",
        "rebucket.switched",
        "rebucket.cleanup_batch",
        "rebucket.finished",
    ] {
        let s = step.to_owned();
        w.crash.step_at(move |p| p == s);
        let r = match w.start_rebucket(t, &f, target).await {
            Err(e) => Err(e),
            Ok(()) => w.run_rebucket(t, &f).await,
        };
        assert!(r.is_err(), "crash at {step} did not fire");
        steps_hit.push(step);
        w.crash.clear();
        // Writes at this point of the protocol.
        for k in 0..3 {
            let name = format!("w{}{k}", step.replace('.', ""));
            let id = w.item(&o.alice, &f, &name).await;
            expect.insert(id, name);
        }
        let ids: Vec<String> = expect.keys().take(4).cloned().collect();
        for (k, id) in ids.iter().enumerate() {
            match k {
                0 | 1 => {
                    let name = format!("r{}{k}", uniq(""));
                    w.rename_on(0, &o.alice, id, &name).await.expect(200);
                    expect.insert(id.clone(), name);
                }
                _ => {
                    w.verb(&o.alice, id, "trash", json!({})).await.expect(200);
                    expect.remove(id);
                }
            }
        }
        // Listing in the interrupted state is complete.
        let got = list_all(&w, &o.alice, &f, "name", 37).await.unwrap();
        check_guarantees(&format!("after crash at {step}"), &got, &expect);
        assert_eq!(got.len(), expect.len(), "after crash at {step}");
        // Resume to completion.
        w.run_rebucket(t, &f).await.unwrap();
        let got = list_all(&w, &o.alice, &f, "name", 37).await.unwrap();
        check_guarantees(&format!("resumed after {step}"), &got, &expect);
        assert_eq!(got.len(), expect.len(), "resumed after {step}");
        target = if target == 4 { 1 } else { 4 };
    }
    let seen = w.crash.seen.lock().unwrap().clone();
    for s in &steps_hit {
        assert!(seen.iter().any(|x| x == s), "step {s} never reached");
    }
    w.finish().await;
}

/// Decode a cursor's CBOR payload, apply `f`, re-sign it with the listing-cursor key.
fn reforge(w: &World, cursor: &str, f: impl FnOnce(&mut ciborium::Value)) -> String {
    let parts: Vec<&str> = cursor.split('.').collect();
    assert_eq!(parts.len(), 3, "lc1.<payload>.<tag>");
    let payload = unb64(parts[1]);
    // The tag is HMAC-SHA256 over "cs-listing-cursor/v1" 0x00 payload (§7.2).
    let mut msg = b"cs-listing-cursor/v1\0".to_vec();
    msg.extend_from_slice(&payload);
    assert_eq!(
        b64(&hmac_sha256(&w.cursor_key(), &msg)),
        parts[2],
        "§7.2 cursor tag construction"
    );
    let mut v: ciborium::Value = ciborium::de::from_reader(&payload[..]).unwrap();
    f(&mut v);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&v, &mut out).unwrap();
    let mut msg = b"cs-listing-cursor/v1\0".to_vec();
    msg.extend_from_slice(&out);
    format!(
        "lc1.{}.{}",
        b64(&out),
        b64(&hmac_sha256(&w.cursor_key(), &msg))
    )
}

fn field<'a>(v: &'a mut ciborium::Value, k: &str) -> &'a mut ciborium::Value {
    let ciborium::Value::Map(m) = v else {
        panic!("cursor payload is not a map")
    };
    &mut m
        .iter_mut()
        .find(|(kk, _)| kk.as_text() == Some(k))
        .unwrap_or_else(|| panic!("cursor payload has no `{k}` (§7.2)"))
        .1
}

#[tokio::test]
async fn cursor_tamper_expiry_and_authz_requirement() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    for i in 0..6 {
        w.item(&o.alice, &o.folder, &format!("p{i}")).await;
    }
    let p1 = w.children(&o.alice, &o.folder, "page_size=2").await;
    p1.expect(200);
    let c = p1.s("next_cursor");
    let invalid = |r: &crate::fx::R| {
        r.status == 400 && r.code() == "invalid_request" && r.has_detail("cursor_invalid")
    };
    let parts: Vec<&str> = c.split('.').collect();
    // Bit flips in payload and tag, truncation, prefix, garbage.
    let mut payload = unb64(parts[1]);
    let last = payload.len() - 1;
    payload[last] ^= 1;
    let mut tag = unb64(parts[2]);
    tag[0] ^= 0x80;
    for bad in [
        format!("lc1.{}.{}", b64(&payload), parts[2]),
        format!("lc1.{}.{}", parts[1], b64(&tag)),
        format!("lc1.{}", parts[1]),
        format!("lc2.{}.{}", parts[1], parts[2]),
        format!("{}x", c),
        "garbage".to_owned(),
    ] {
        let r = w
            .children(&o.alice, &o.folder, &format!("page_size=2&cursor={bad}"))
            .await;
        assert!(invalid(&r), "tampered cursor {bad}: {}", r.text());
    }
    // Bound to its folder, principal and order.
    let r = w
        .children(&o.alice, &o.sub, &format!("page_size=2&cursor={c}"))
        .await;
    assert!(invalid(&r), "other folder: {}", r.text());
    w.share_user(&o.alice, &o.folder, &o.bob, "Viewer")
        .await
        .expect(201);
    w.await_view(&o.bob, &o.folder).await;
    let r = w
        .children(&o.bob, &o.folder, &format!("page_size=2&cursor={c}"))
        .await;
    assert!(invalid(&r), "other principal: {}", r.text());
    let r = w
        .children(
            &o.alice,
            &o.folder,
            &format!("order=modified&page_size=2&cursor={c}"),
        )
        .await;
    assert!(invalid(&r), "other order: {}", r.text());
    // A validly signed cursor that expired: cursor_expired (§7.2, [R19]).
    let expired = reforge(&w, &c, |v| {
        *field(v, "exp") = ciborium::Value::Integer(1_000_000u64.into());
    });
    let r = w
        .children(
            &o.alice,
            &o.folder,
            &format!("page_size=2&cursor={expired}"),
        )
        .await;
    r.expect_code(410, "cursor_expired");
    // [R10] The cursor's authz requirement binds later pages: a requirement ahead of every
    // projection position cannot be satisfied → unavailable (projection_behind), never a page.
    let ahead = reforge(&w, &c, |v| {
        let authz = field(v, "authz");
        assert!(
            bump_vec(authz),
            "the cursor carries the previous page's requirement (authz.vec)"
        );
    });
    let r = w
        .children(&o.alice, &o.folder, &format!("page_size=2&cursor={ahead}"))
        .await;
    r.expect_code(503, "unavailable");
    assert!(r.has_detail("projection_behind"), "{}", r.text());
    // The untouched cursor still works.
    w.children(&o.alice, &o.folder, &format!("page_size=2&cursor={c}"))
        .await
        .expect(200);
    w.finish().await;
}

/// §19.3 "the folder itself": renaming or moving it does not affect the listing; trashed →
/// resource_trashed; lost view → permission_denied (contract §7.3).
#[tokio::test]
async fn folder_changes_mid_listing() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    let f = w.folder(&o.alice, &o.space, "Mid").await;
    let other = w.folder(&o.alice, &o.space, "Other").await;
    let stable = fill(&w, &o.alice, &f, "s", 8).await;
    let sh = w
        .share_user(&o.alice, &f, &o.bob, "Viewer")
        .await
        .s("share_id");
    w.await_view(&o.bob, &f).await;
    // Rename and move the folder between pages.
    let p1 = w.children(&o.bob, &f, "page_size=3").await;
    p1.expect(200);
    w.rename_on(0, &o.alice, &f, "Mid2").await.expect(200);
    w.verb(&o.alice, &f, "move", json!({"parent": other}))
        .await
        .expect(200);
    let mut got: Vec<String> = p1.item_ids();
    let mut c = p1.s("next_cursor");
    while !c.is_empty() {
        let r = w
            .children(&o.bob, &f, &format!("page_size=3&cursor={c}"))
            .await;
        r.expect(200);
        got.extend(r.item_ids());
        c = r.s("next_cursor");
    }
    for id in stable.keys() {
        assert_eq!(got.iter().filter(|g| *g == id).count(), 1);
    }
    // Lost view between pages → permission_denied.
    let p1 = w.children(&o.bob, &f, "page_size=3").await;
    let c = p1.s("next_cursor");
    w.call(
        Req::delete(&format!("/api/v2/resources/{f}/shares/{sh}"))
            .bearer(&o.alice.at)
            .idem(&key()),
    )
    .await;
    let r = w
        .children(&o.bob, &f, &format!("page_size=3&cursor={c}"))
        .await;
    r.expect_code(403, "permission_denied");
    // Trashed between pages → resource_trashed for a viewer.
    let p1 = w.children(&o.alice, &f, "page_size=3").await;
    let c = p1.s("next_cursor");
    w.verb(&o.alice, &f, "trash", json!({})).await.expect(200);
    let r = w
        .children(&o.alice, &f, &format!("page_size=3&cursor={c}"))
        .await;
    r.expect_code(409, "resource_trashed");
    w.finish().await;
}

/// Find the `vec` of a cursor's authz requirement (a component list, possibly carried as
/// embedded CBOR bytes) and move every position 1,000,000 ahead.
fn bump_vec(v: &mut ciborium::Value) -> bool {
    fn bump_list(l: &mut ciborium::Value) -> bool {
        let ciborium::Value::Array(comps) = l else {
            return false;
        };
        if comps.is_empty() {
            return false;
        }
        for comp in comps.iter_mut() {
            let ciborium::Value::Array(xs) = comp else {
                return false;
            };
            let last = xs.len() - 1;
            let p: i128 = xs[last].as_integer().map(i128::from).unwrap_or(0);
            xs[last] = ciborium::Value::Integer(((p + 1_000_000) as u64).into());
        }
        true
    }
    match v {
        ciborium::Value::Map(m) => {
            for (k, x) in m.iter_mut() {
                if k.as_text() == Some("vec") {
                    if let ciborium::Value::Bytes(b) = x {
                        let mut inner: ciborium::Value = ciborium::de::from_reader(&b[..]).unwrap();
                        if !bump_list(&mut inner) {
                            return false;
                        }
                        let mut out = Vec::new();
                        ciborium::ser::into_writer(&inner, &mut out).unwrap();
                        *b = out;
                        return true;
                    }
                    return bump_list(x);
                }
                if bump_vec(x) {
                    return true;
                }
            }
            false
        }
        ciborium::Value::Array(a) => a.iter_mut().any(bump_vec),
        _ => false,
    }
}

//! Shared scenarios built only from HTTP calls (no implementation names).
#![allow(dead_code)]

use crate::fx::{Opts, U, World, key};
use crate::m1fx::Req;
use serde_json::{Value, json};

/// One tenant with its first admin, an owner (`alice`) and another member (`bob`), and a
/// small tree in alice's personal space: `space / folder / item`, `folder / sub / leaf`.
pub struct Org {
    pub admin: U,
    pub alice: U,
    pub bob: U,
    pub space: String,
    pub folder: String,
    pub item: String,
    pub sub: String,
    pub leaf: String,
}

pub async fn org(w: &World) -> Org {
    let t = w.tenant().await;
    let admin = w.first_admin(t).await;
    let alice = w.member(&admin, "alice").await;
    let bob = w.member(&admin, "bob").await;
    let space = w.personal_space(&alice).await;
    let folder = w.folder(&alice, &space, "Folder").await;
    let item = w.item(&alice, &folder, "Item").await;
    let sub = w.folder(&alice, &folder, "Sub").await;
    let leaf = w.item(&alice, &sub, "Leaf").await;
    Org {
        admin,
        alice,
        bob,
        space,
        folder,
        item,
        sub,
        leaf,
    }
}

pub async fn world() -> Option<World> {
    World::new(Opts::default()).await
}

pub async fn world_with(o: Opts) -> Option<World> {
    World::new(o).await
}

pub fn share_body(user: &U, role: &str) -> Value {
    json!({"subject": {"user": user.uid()}, "role": role})
}

/// Create a link; returns (link id, token).
pub async fn link(w: &World, owner: &U, res: &str, body: Value) -> (String, String) {
    let r = w
        .call(
            Req::post(&format!("/api/v2/resources/{res}/links"))
                .bearer(&owner.at)
                .idem(&key())
                .json(body),
        )
        .await;
    assert!(r.ok(), "create link: {}", r.text());
    (r.s("link_share_id"), r.s("token"))
}

/// Resolve a link; returns the response.
pub async fn resolve(
    w: &World,
    token: &str,
    password: Option<&str>,
    user: Option<&U>,
) -> crate::fx::R {
    let mut b = json!({"token": token});
    if let Some(p) = password {
        b["password"] = json!(p);
    }
    let mut r = Req::post("/api/v2/links/resolve").json(b);
    if let Some(u) = user {
        r = r.bearer(&u.at);
    }
    w.call(r).await
}

pub async fn patch_policy(w: &World, admin: &U, body: Value) -> crate::fx::R {
    w.call(
        Req::new("PATCH", "/api/v2/admin/policies")
            .bearer(&admin.at)
            .idem(&key())
            .json(body),
    )
    .await
}

pub async fn group(w: &World, admin: &U, name: &str) -> String {
    let r = w
        .call(
            Req::post("/api/v2/admin/groups")
                .bearer(&admin.at)
                .idem(&key())
                .json(json!({"name": crate::fx::uniq(name)})),
        )
        .await;
    assert!(r.ok(), "create group: {}", r.text());
    r.id()
}

pub async fn add_member(w: &World, admin: &U, group: &str, member: Value) -> crate::fx::R {
    w.call(
        Req::post(&format!("/api/v2/admin/groups/{group}/members"))
            .bearer(&admin.at)
            .idem(&key())
            .json(member),
    )
    .await
}

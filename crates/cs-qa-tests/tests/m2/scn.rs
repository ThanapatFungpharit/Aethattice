//! Scenarios made of HTTP calls: a tenant with people and a small tree, and one request for every
//! endpoint of M2.

use crate::fx::{
    self, MEMBER, U, World, bare, delete, get, id, if_match, new_id, patch, post, put,
};
use crate::m1fx::Req;
use cs_common::id::TenantId;
use serde_json::{Value, json};

/// A tenant with an administrator, `alice`, who owns everything below, and `bob`, a member without
/// any access: shared space → folder → file, and folder → sub → leaf.
pub struct Org {
    pub tenant: TenantId,
    pub admin: U,
    pub alice: U,
    pub bob: U,
    pub space: String,
    pub folder: String,
    pub file: String,
    pub sub: String,
    pub leaf: String,
}

pub async fn org(w: &World) -> Org {
    let tenant = w.tenant("org").await;
    let admin = w.user(tenant, &fx::uniq("admin"), MEMBER).await;
    w.grant_admin(&admin).await;
    let alice = w.user(tenant, &fx::uniq("alice"), MEMBER).await;
    let bob = w.user(tenant, &fx::uniq("bob"), MEMBER).await;
    w.settle(tenant).await;
    let space = own(&w.space(&alice, &fx::uniq("Space")).await);
    let folder = own(&w.folder(&alice, &space, &fx::uniq("Folder")).await);
    let file = own(&w.file(&alice, &folder, &fx::uniq("File")).await);
    let sub = own(&w.folder(&alice, &folder, &fx::uniq("Sub")).await);
    let leaf = own(&w.file(&alice, &sub, &fx::uniq("Leaf")).await);
    Org {
        tenant,
        admin,
        alice,
        bob,
        space,
        folder,
        file,
        sub,
        leaf,
    }
}

pub fn own(resource: &Value) -> String {
    id(resource).to_owned()
}

/// Returns the ID of a new group.
pub async fn group(w: &World, admin: &U, name: &str) -> String {
    let made = w.by(
        admin,
        post("/admin/groups", json!({ "name": fx::uniq(name) })),
    );
    made.await.expect(201).id()
}

pub async fn join(w: &World, admin: &U, group: &str, kind: &str, member: &str) {
    let path = format!("/admin/groups/{group}/members/{member}");
    let request = put(&path, json!({ "kind": kind }));
    w.by(admin, request).await.expect(204);
}

pub async fn share_with_group(w: &World, by: &U, id: &str, group: &str, role: &str) -> String {
    let body = json!({ "subject": { "kind": "group", "id": group }, "role": role });
    let made = w.by(by, post(&format!("/resources/{id}/shares"), body));
    made.await.expect(201).id()
}

/// What the requests of [`every_request`] name.
#[derive(Debug, Clone)]
pub struct Ids {
    pub resource: String,
    pub space: String,
    pub share: String,
    pub link: String,
    pub operation: String,
    pub user: String,
    pub group: String,
    pub session: String,
}

impl Ids {
    /// Names of nothing.
    pub fn missing() -> Self {
        Self {
            resource: new_id(),
            space: new_id(),
            share: new_id(),
            link: new_id(),
            operation: new_id(),
            user: new_id(),
            group: new_id(),
            session: new_id(),
        }
    }

    /// Everything that `org` has: a share with `bob`, a link, a group with `alice` in it, and an
    /// operation of `alice`.
    pub async fn of(w: &World, org: &Org) -> Self {
        let share = w.share(&org.alice, &org.sub, &org.bob, "viewer").await;
        let body = json!({ "role": "viewer", "audience": "tenant" });
        let (link, _) = w.link(&org.alice, &org.sub, body).await;
        let group = group(w, &org.admin, "group").await;
        join(w, &org.admin, &group, "user", &org.alice.id.to_string()).await;
        let body = json!({ "items": [org.leaf], "parent_id": org.sub });
        let moved = w.by(&org.alice, post("/bulk/move", body)).await.expect(202);
        let operation = moved.s("operation_id");
        w.operation(&org.alice, &operation).await;
        Self {
            resource: org.sub.clone(),
            space: org.space.clone(),
            share,
            link,
            operation,
            user: org.alice.id.to_string(),
            group,
            session: org.alice.session.to_string(),
        }
    }

    pub fn all(&self) -> Vec<String> {
        let Self {
            resource,
            space,
            share,
            link,
            operation,
            user,
            group,
            session,
        } = self.clone();
        vec![
            resource, space, share, link, operation, user, group, session,
        ]
    }
}

/// A request and the operation of the OpenAPI document that it calls.
pub struct Ask {
    pub operation: &'static str,
    pub request: Req,
    /// It names something in the path or the body that must exist for the caller.
    pub names: bool,
}

/// One request at least for every endpoint of M2. `mine` is a folder of the caller, and `my_user`
/// and `my_group` are in the caller's tenant: where a request names two things, only one of them is
/// from `ids`.
pub fn every_request(ids: &Ids, mine: &str, my_user: &str, my_group: &str) -> Vec<Ask> {
    let (r, s) = (&ids.resource, &ids.space);
    let at = |rest: &str| format!("/resources/{r}{rest}");
    let named = |operation, request| Ask {
        operation,
        request,
        names: true,
    };
    let open = |operation, request| Ask {
        operation,
        request,
        names: false,
    };
    let to_user = |id: &str| json!({ "subject": { "kind": "user", "id": id }, "role": "viewer" });
    let kind = |kind: &str| json!({ "kind": kind });
    let group = |g: &str, rest: &str| format!("/admin/groups/{g}/members{rest}");
    let role = |id: &str| format!("/admin/roles/auditor/members/{id}");
    vec![
        // Spaces, resources and listings (§8.3).
        open("GET /spaces", get("/spaces")),
        open("POST /spaces", post("/spaces", json!({ "name": "S" }))),
        named(
            "GET /spaces/{id}/policy",
            get(&format!("/spaces/{s}/policy")),
        ),
        named(
            "PATCH /spaces/{id}/policy",
            if_match(
                patch(&format!("/spaces/{s}/policy"), json!({"moves_out": "deny"})),
                1,
            ),
        ),
        named("GET /resources/{id}", get(&at(""))),
        named(
            "POST /resources",
            post(
                "/resources",
                json!({ "parent_id": r, "type": "drive.file", "name": "n" }),
            ),
        ),
        named(
            "PATCH /resources/{id}",
            if_match(patch(&at(""), json!({ "name": "n" })), 1),
        ),
        named(
            "POST /resources/{id}/move",
            if_match(post(&at("/move"), json!({ "parent_id": mine })), 1),
        ),
        named(
            "POST /resources/{id}/trash",
            if_match(bare("POST", &at("/trash")), 1),
        ),
        named(
            "POST /resources/{id}/restore",
            if_match(bare("POST", &at("/restore")), 1),
        ),
        named("GET /resources/{id}/children", get(&at("/children"))),
        open("GET /trash", get("/trash")),
        named(
            "POST /bulk/move",
            post("/bulk/move", json!({ "items": [mine], "parent_id": r })),
        ),
        named(
            "GET /operations/{id}",
            get(&format!("/operations/{}", ids.operation)),
        ),
        // Sharing and check (§8.4).
        named("GET /resources/{id}/shares", get(&at("/shares"))),
        named(
            "POST /resources/{id}/shares",
            post(&at("/shares"), to_user(my_user)),
        ),
        named(
            "POST /resources/{id}/shares",
            post(&format!("/resources/{mine}/shares"), to_user(&ids.user)),
        ),
        named(
            "PATCH /resources/{id}/shares/{share_id}",
            patch(
                &at(&format!("/shares/{}", ids.share)),
                json!({ "role": "editor" }),
            ),
        ),
        named(
            "PATCH /resources/{id}/shares/{share_id}",
            patch(
                &format!("/resources/{mine}/shares/{}", ids.share),
                json!({ "role": "editor" }),
            ),
        ),
        named(
            "DELETE /resources/{id}/shares/{share_id}",
            delete(&at(&format!("/shares/{}", ids.share))),
        ),
        named(
            "DELETE /resources/{id}/shares/{share_id}",
            delete(&format!("/resources/{mine}/shares/{}", ids.share)),
        ),
        named(
            "PUT /resources/{id}/inheritance",
            if_match(put(&at("/inheritance"), json!({ "inherit": false })), 1),
        ),
        named("GET /resources/{id}/link-shares", get(&at("/link-shares"))),
        named(
            "POST /resources/{id}/link-shares",
            post(
                &at("/link-shares"),
                json!({ "role": "viewer", "audience": "tenant" }),
            ),
        ),
        named(
            "DELETE /resources/{id}/link-shares/{link_share_id}",
            delete(&at(&format!("/link-shares/{}", ids.link))),
        ),
        named(
            "DELETE /resources/{id}/link-shares/{link_share_id}",
            delete(&format!("/resources/{mine}/link-shares/{}", ids.link)),
        ),
        open(
            "POST /authz/check",
            post(
                "/authz/check",
                json!({ "checks": [{ "resource_id": r, "permission": "view" }] }),
            ),
        ),
        // Directory (§8.5).
        open("GET /directory/users", get("/directory/users")),
        open("GET /directory/groups", get("/directory/groups")),
        // Administration (§8.6).
        open("GET /admin/users", get("/admin/users")),
        open(
            "POST /admin/users",
            post(
                "/admin/users",
                json!({ "login": fx::uniq("made"), "kind": "member" }),
            ),
        ),
        named(
            "GET /admin/users/{id}",
            get(&format!("/admin/users/{}", ids.user)),
        ),
        named(
            "PATCH /admin/users/{id}",
            if_match(
                patch(
                    &format!("/admin/users/{}", ids.user),
                    json!({ "display_name": "n" }),
                ),
                1,
            ),
        ),
        named(
            "POST /admin/users/{id}/setup-link",
            bare("POST", &format!("/admin/users/{}/setup-link", ids.user)),
        ),
        named(
            "POST /admin/users/{id}/recovery",
            bare("POST", &format!("/admin/users/{}/recovery", ids.user)),
        ),
        open("GET /admin/groups", get("/admin/groups")),
        open(
            "POST /admin/groups",
            post("/admin/groups", json!({ "name": fx::uniq("made") })),
        ),
        named(
            "GET /admin/groups/{id}/members",
            get(&group(&ids.group, "")),
        ),
        named(
            "PUT /admin/groups/{id}/members/{member_id}",
            put(&group(&ids.group, &format!("/{my_user}")), kind("user")),
        ),
        named(
            "PUT /admin/groups/{id}/members/{member_id}",
            put(&group(my_group, &format!("/{}", ids.user)), kind("user")),
        ),
        named(
            "PUT /admin/groups/{id}/members/{member_id}",
            put(&group(my_group, &format!("/{}", ids.group)), kind("group")),
        ),
        named(
            "DELETE /admin/groups/{id}/members/{member_id}",
            delete(&group(&ids.group, &format!("/{}", ids.user))),
        ),
        open("GET /admin/roles", get("/admin/roles")),
        named(
            "PUT /admin/roles/{role}/members/{subject_id}",
            put(&role(&ids.user), kind("user")),
        ),
        named(
            "PUT /admin/roles/{role}/members/{subject_id}",
            put(&role(&ids.group), kind("group")),
        ),
        named(
            "DELETE /admin/roles/{role}/members/{subject_id}",
            delete(&role(&ids.user)),
        ),
        open("GET /admin/policy", get("/admin/policy")),
        // Not the version of any policy, so that it changes nothing.
        open(
            "PATCH /admin/policy",
            if_match(
                patch("/admin/policy", json!({"link_sharing": "allow"})),
                999,
            ),
        ),
    ]
}

/// Opening a link names it by its token, not by an ID; `links.rs` and `cross_tenant.rs` do that.
pub const BY_TOKEN: &str = "POST /link-shares/open";

/// The operations of M2 in the frozen OpenAPI document: those that M1 does not have.
pub fn contract_operations() -> Vec<String> {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/contracts/openapi/m2.yaml"
    );
    let text = std::fs::read_to_string(file).unwrap();
    let mut path = String::new();
    let mut found = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("  /") {
            path = format!("/{}", rest.trim_end_matches(':'));
        }
        let method = line.strip_prefix("    ").and_then(|l| l.strip_suffix(':'));
        if let Some(method @ ("get" | "post" | "put" | "patch" | "delete")) = method {
            found.push(format!("{} {path}", method.to_uppercase()));
        }
    }
    found.retain(|one| {
        let path = one.split_once(' ').unwrap().1;
        !["/auth/", "/me", "/openapi.json"]
            .iter()
            .any(|of_m1| path.starts_with(of_m1))
    });
    assert!(
        found.len() > 35,
        "the document was not understood: {found:?}"
    );
    found
}

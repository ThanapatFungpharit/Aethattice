//! Spec §4.6 (row 4.6-1), contract §1.1: what a change of a resource, or of who may do what on it,
//! tells the consumers of the outbox. `updated` and `purged` events come with M3.

use crate::fx::{
    Opts, Told, World, delete, get, if_match, patch, post, put, rfc3339_in, uniq, version,
};
use crate::scn::{self, own};
use cs_common::vector::DomainId;
use serde_json::json;
use std::time::Duration;

const CHANGED: &str = "resources.resource.permissions_changed";

/// The events of one resource, of which each step adds exactly one.
struct Story<'a> {
    w: &'a World,
    id: String,
    told: Vec<Told>,
}

impl<'a> Story<'a> {
    async fn of(w: &'a World, id: &str) -> Self {
        let told = w.told(id).await;
        let id = id.to_owned();
        Self { w, id, told }
    }

    /// Since the last step there is one more event, of this kind, and it says what the row and the
    /// journal say. `access` and `subtree`: whether the step raises `acl_version` and `generation`.
    async fn goes_on(&mut self, kind: &str, access: bool, subtree: bool) -> &Told {
        let before = self.told.len();
        self.told = self.w.told(&self.id).await;
        let kinds: Vec<&str> = self.told.iter().map(|one| one.kind.as_str()).collect();
        assert_eq!(kinds[before..], [kind], "{kinds:?}");
        let [.., old, new] = &self.told[..] else {
            panic!("no event before {kind}");
        };
        let (old, about) = (&old.about, &new.about);
        assert_eq!(about.resource_id.to_string(), self.id);
        let raised = |now: i64, then: i64| now - then;
        assert_eq!(
            raised(about.acl_version, old.acl_version),
            i64::from(access),
            "acl_version after {kind}"
        );
        assert_eq!(
            raised(about.generation, old.generation),
            i64::from(subtree),
            "generation after {kind}"
        );
        // Committed together with the row and the journal entry.
        let row = format!(
            "SELECT concat_ws(' ', r.type_name, r.acl_version, r.generation, r.version, \
             j.shard, j.sequence, j.operation) FROM resources r JOIN journal_entries j \
             ON j.tenant_id = r.tenant_id AND j.shard = r.last_journal_shard \
             AND j.sequence = r.last_journal_seq WHERE r.resource_id = '{}'",
            self.id
        );
        let operation = if access {
            "permissions_changed"
        } else {
            kind.rsplit('.').next().unwrap()
        };
        let expected = format!(
            "{} {} {} {} {} {} {operation}",
            about.type_name,
            about.acl_version,
            about.generation,
            about.version,
            about.journal.shard,
            about.journal.sequence
        );
        assert_eq!(self.w.texts(DomainId::Resources, &row).await, [expected]);
        self.told.last().unwrap()
    }

    async fn stays(&self, what: &str) {
        let now = self.w.told(&self.id).await.len();
        assert_eq!(now, self.told.len(), "{what} has told something");
    }
}

/// Every share, revoke, change of a role and change of the inheritance.
#[tokio::test]
async fn every_change_of_access_tells_its_event() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, bob) = (&o.alice, &o.bob);
    let group = scn::group(&w, &o.admin, "group").await;
    let path = format!("/resources/{}", o.folder);
    let mut story = Story::of(&w, &o.folder).await;

    // A share: made, another role, and taken back; for a user and for a group.
    for subject in [bob.subject(), json!({ "kind": "group", "id": group })] {
        let body = json!({ "subject": subject, "role": "viewer" });
        let made = w.by(alice, post(&format!("{path}/shares"), body)).await;
        let share = format!("{path}/shares/{}", made.expect(201).id());
        let told = story.goes_on("resources.share.created", true, false).await;
        assert_eq!(told.about.actor, Some(alice.id.into_uuid()));
        for role in ["editor", "commenter"] {
            let change = patch(&share, json!({ "role": role }));
            w.by(alice, change).await.expect(200);
            let told = story.goes_on(CHANGED, true, false).await;
            // The consumers learn which right comes and which goes.
            assert_eq!(told.about.tuples_added.len(), 1, "{told:?}");
            assert_eq!(told.about.tuples_removed.len(), 1, "{told:?}");
        }
        w.by(alice, delete(&share)).await.expect(200);
        let told = story.goes_on("resources.share.revoked", true, false).await;
        assert_eq!(told.ending, Some("revoked"));
    }

    // A link.
    let for_members = json!({ "role": "viewer", "audience": "tenant" });
    let (link, _) = w.link(alice, &o.folder, for_members.clone()).await;
    let created = "resources.link_share.created";
    story.goes_on(created, true, false).await;
    w.unlink(alice, &o.folder, &link).await.expect(200);
    let revoked = "resources.link_share.revoked";
    let told = story.goes_on(revoked, true, false).await;
    assert_eq!(told.ending, Some("revoked"));

    // The inheritance, both ways.
    for inherit in [false, true] {
        let change = put(
            &format!("{path}/inheritance"),
            json!({ "inherit": inherit }),
        );
        let version = w.current(alice, &o.folder).await;
        w.by(alice, if_match(change, version)).await.expect(200);
        let told = story.goes_on(CHANGED, true, false).await;
        assert_eq!(told.about.inherit, inherit);
    }

    // What ends by itself tells the same, and why. Nobody did it.
    let soon = || rfc3339_in(Duration::from_secs(5));
    let share = json!({ "subject": bob.subject(), "role": "viewer", "expires_at": soon() });
    let share = post(&format!("{path}/shares"), share);
    w.by(alice, share).await.expect(201);
    story.goes_on("resources.share.created", true, false).await;
    let count = story.told.len();
    let ended = || async { w.told(&o.folder).await.len() > count };
    w.until("the share has expired", 30, ended).await;
    let told = story.goes_on("resources.share.revoked", true, false).await;
    assert_eq!((told.ending, told.about.actor), (Some("expired"), None));
    let link = json!({ "role": "viewer", "audience": "tenant", "expires_at": soon() });
    w.link(alice, &o.folder, link).await;
    story.goes_on(created, true, false).await;
    let count = story.told.len();
    let ended = || async { w.told(&o.folder).await.len() > count };
    w.until("the link has expired", 30, ended).await;
    let told = story.goes_on(revoked, true, false).await;
    assert_eq!((told.ending, told.about.actor), (Some("expired"), None));

    // What is refused tells nothing.
    let share = w.share(alice, &o.folder, bob, "viewer").await;
    story.goes_on("resources.share.created", true, false).await;
    w.settle(o.tenant).await;
    let share = format!("{path}/shares/{share}");
    let more = json!({ "subject": o.admin.subject(), "role": "viewer" });
    let version = w.current(bob, &o.folder).await;
    let alone = put(&format!("{path}/inheritance"), json!({ "inherit": false }));
    for request in [
        post(&format!("{path}/shares"), more),
        patch(&share, json!({ "role": "editor" })),
        delete(&share),
        post(&format!("{path}/link-shares"), for_members),
        if_match(alone, version),
    ] {
        let refused = w.by(bob, request.clone()).await;
        assert_eq!(refused.status, 403, "{request:?}: {}", refused.text());
    }
    story.stays("a refused request").await;

    // The roles of the tenant are tuples on the resource of the tenant.
    let sql = format!(
        "SELECT resource_id::text FROM resources WHERE tenant_id = '{}' \
         AND type_name = 'core.tenant'",
        o.tenant
    );
    let tenant = w.texts(DomainId::Resources, &sql).await.remove(0);
    let mut story = Story::of(&w, &tenant).await;
    let role = format!("/admin/roles/auditor/members/{}", bob.id);
    let give = put(&role, json!({ "kind": "user" }));
    w.by(&o.admin, give).await.expect(204);
    story.goes_on(CHANGED, true, false).await;
    w.by(&o.admin, delete(&role)).await.expect(200);
    story.goes_on(CHANGED, true, false).await;
    w.finish().await;
}

/// The other events of M2: one for each change, and none for a write that changes nothing (§7.5).
#[tokio::test]
async fn every_change_of_a_resource_tells_its_event() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    let alice = &o.alice;
    let made = w.folder(alice, &o.space, &uniq("changing")).await;
    let (id, mut now) = (own(&made), version(&made));
    let mut story = Story::of(&w, &id).await;
    let kinds: Vec<&str> = story.told.iter().map(|one| one.kind.as_str()).collect();
    assert_eq!(kinds, ["resources.resource.created"]);

    now = w
        .rename(alice, &id, now, "Another")
        .await
        .expect(200)
        .version();
    let renamed = "resources.resource.renamed";
    story.goes_on(renamed, false, false).await;
    w.rename(alice, &id, now, "Another").await.expect(200);
    story.stays("a rename to the same name").await;

    now = w
        .move_to(alice, &id, now, &o.folder)
        .await
        .expect(200)
        .version();
    let told = story.goes_on("resources.resource.moved", false, true).await;
    let parent = told.about.parent_id.map(|parent| parent.to_string());
    assert_eq!(parent.as_ref(), Some(&o.folder));
    w.move_to(alice, &id, now, &o.folder).await.expect(200);
    story.stays("a move to the same folder").await;

    now = w.trash(alice, &id, now).await.expect(200).version();
    let trashed = "resources.resource.trashed";
    story.goes_on(trashed, false, true).await;
    now = w.restore(alice, &id, now).await.expect(200).version();
    let restored = "resources.resource.restored";
    story.goes_on(restored, false, false).await;

    // To another place it is a move as well (§7.5).
    now = w.trash(alice, &id, now).await.expect(200).version();
    story.goes_on(trashed, false, true).await;
    let elsewhere = post(
        &format!("/resources/{id}/restore"),
        json!({ "parent_id": o.space }),
    );
    w.by(alice, if_match(elsewhere, now)).await.expect(200);
    story.goes_on(restored, false, true).await;
    w.by(alice, get(&format!("/resources/{id}")))
        .await
        .expect(200);
    story.stays("reading").await;
    w.finish().await;
}

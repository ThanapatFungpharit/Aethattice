//! Contract §2.7 and §13.1 number 8, as users notice it: a projection that lies gives or takes
//! access until the reconciler has compared it, and then no longer, on every node.

use crate::fx::{Opts, World, get, if_match, put};
use crate::scn;
use cs_common::vector::DomainId;
use serde_json::json;

#[tokio::test]
async fn a_wrong_projection_ends_with_the_next_pass() {
    let Some(w) = World::new(Opts::nodes(2)).await else {
        return;
    };
    let o = scn::org(&w).await;
    let (alice, bob) = (&o.alice, &o.bob);
    w.share(alice, &o.folder, bob, "viewer").await;
    // Not for `bob`: the file no longer inherits.
    let version = w.current(alice, &o.file).await;
    let alone = put(
        &format!("/resources/{}/inheritance", o.file),
        json!({ "inherit": false }),
    );
    w.by(alice, if_match(alone, version)).await.expect(200);
    w.settle(o.tenant).await;
    let reads = async |id: &str| {
        let mut seen = Vec::new();
        for node in 0..2 {
            let request = get(&format!("/resources/{id}"));
            seen.push(w.with_token(node, &bob.token, request).await.status);
        }
        seen
    };
    assert_eq!(reads(&o.file).await, [404, 404]);
    assert_eq!(reads(&o.leaf).await, [200, 200]);
    assert_eq!(
        w.reconcile_projection().await,
        (0, 0),
        "a correct projection"
    );

    // One row gives access, a missing one takes it.
    let gives = format!(
        "UPDATE proj_resources SET inherit = true WHERE resource_id = '{}'",
        o.file
    );
    let takes = format!(
        "DELETE FROM proj_tuples WHERE resource_id = '{}' AND subject_id = '{}'",
        o.folder, bob.id
    );
    for (sql, id, wrong, right) in [(&gives, &o.file, 200, 404), (&takes, &o.leaf, 404, 200)] {
        assert_eq!(w.exec(DomainId::Authz, sql).await, 1, "{sql}");
        // A cached decision may hide the damage; the next request without one does not.
        let fresh = w.session(o.tenant, bob.id).await;
        let seen = w.on(0, &fresh, get(&format!("/resources/{id}"))).await;
        assert_eq!(seen.status, wrong, "{sql}");
        let (divergent, repaired) = w.reconcile_projection().await;
        assert!(
            divergent >= 1 && repaired == divergent,
            "{divergent}, {repaired}"
        );
        w.settle(o.tenant).await;
        let repaired = || async { reads(id).await == [right, right] };
        w.until("both nodes answer from the repaired rows", 10, repaired)
            .await;
        assert_eq!(w.reconcile_projection().await, (0, 0));
    }
    assert_eq!(reads(&o.file).await, [404, 404]);

    // A lost journal entry is found and never filled (§2.7).
    assert_eq!(w.journal_gaps().await, 0);
    let entry = format!(
        "DELETE FROM journal_entries WHERE tenant_id = '{0}' AND resource_id = '{1}' \
         AND sequence = (SELECT min(sequence) FROM journal_entries \
         WHERE tenant_id = '{0}' AND resource_id = '{1}')",
        o.tenant, o.folder
    );
    assert!(w.exec(DomainId::Resources, &entry).await >= 1);
    for _ in 0..2 {
        assert!(w.journal_gaps().await >= 1);
    }
    w.finish().await;
}

/// Number 8, the other half (§2.7, App. C.3-7): a consumer of the journal gets nothing from a
/// range in which an entry is missing, and what is after the loss as before. Row 19.1-6: M2 has a
/// low watermark, and removes nothing.
#[tokio::test]
async fn a_range_of_the_journal_with_a_loss_is_not_served() {
    let Some(w) = World::new(Opts::default()).await else {
        return;
    };
    let o = scn::org(&w).await;
    // What is still being made for them would add entries.
    for user in [&o.admin, &o.alice, &o.bob] {
        w.personal_space(user).await;
    }
    let mut version = w.current(&o.alice, &o.file).await;
    for n in 0..5 {
        let name = format!("name {n}");
        let renamed = w.rename(&o.alice, &o.file, version, &name).await;
        version = renamed.expect(200).version();
    }
    w.trash(&o.alice, &o.file, version).await.expect(200);
    let removed = format!(
        "SELECT count(*) FROM journal_shard_counters c WHERE tenant_id = '{}' \
         AND (low_watermark <> 1 OR next_sequence - 1 <> (SELECT count(*) FROM journal_entries e \
         WHERE e.tenant_id = c.tenant_id AND e.shard = c.shard))",
        o.tenant
    );
    assert_eq!(w.count(DomainId::Resources, &removed).await, 0);

    let of_file = format!("tenant_id = '{}' AND resource_id = '{}'", o.tenant, o.file);
    let shard = format!("SELECT min(shard)::bigint FROM journal_entries WHERE {of_file}");
    let shard = w.count(DomainId::Resources, &shard).await;
    let shard = i32::try_from(shard).unwrap();
    let all = w.read_journal(o.tenant, shard, 0).await.unwrap();
    let of_the_file = all.iter().filter(|(_, resource)| *resource == o.file);
    let of_the_file: Vec<i64> = of_the_file.map(|(sequence, _)| *sequence).collect();
    assert_eq!(of_the_file.len(), 7, "created, 5 × renamed, trashed");
    let lost = of_the_file[3];
    let lose = format!(
        "DELETE FROM journal_entries WHERE tenant_id = '{}' AND shard = {shard} \
         AND sequence = {lost}",
        o.tenant
    );
    assert_eq!(w.exec(DomainId::Resources, &lose).await, 1);
    for after in [0, lost - 1] {
        let refused = w.read_journal(o.tenant, shard, after).await;
        let refused = refused.expect_err("the range with the loss is served");
        assert!(refused.contains(&format!("sequence {lost} ")), "{refused}");
    }
    let rest = w.read_journal(o.tenant, shard, lost).await.unwrap();
    assert_eq!(rest, all[usize::try_from(lost).unwrap()..]);
    assert_eq!(w.journal_gaps().await, 1);

    // Below the low watermark there may be nothing left, so a reader must not go on there.
    let raise = format!(
        "UPDATE journal_shard_counters SET low_watermark = {lost} + 2 \
         WHERE tenant_id = '{}' AND shard = {shard}",
        o.tenant
    );
    assert_eq!(w.exec(DomainId::Resources, &raise).await, 1);
    let below = w.read_journal(o.tenant, shard, lost).await;
    assert!(below.unwrap_err().contains("low watermark"));
    let above = w.read_journal(o.tenant, shard, lost + 1).await.unwrap();
    assert_eq!(above, rest[1..]);
    w.finish().await;
}

//! Contract §2.7 and §13.1 number 8, as users notice it: a projection that lies gives or takes
//! access until the reconciler has compared it, and then no longer, on every node.

use crate::fx::{Opts, World, get, if_match, put};
use crate::scn::{self, own};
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

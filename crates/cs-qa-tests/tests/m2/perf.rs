//! §19 suite 8 — performance smoke on the dev host (contract §19.8, App. H.2 is M8 evidence on
//! the reference cluster). Numbers are recorded, not asserted: debug build, one host, one NVMe,
//! YugabyteDB single node, tests running in parallel.

use crate::fx::{ms, pct, record};
use crate::scn;
use std::time::{Duration, Instant};

#[tokio::test]
async fn perf_smoke_records_latencies() {
    let Some(w) = scn::world().await else { return };
    let o = scn::org(&w).await;
    let f = w.folder(&o.alice, &o.space, "Perf").await;
    let mut items = Vec::new();
    let mut create = Vec::new();
    for i in 0..120 {
        let s = Instant::now();
        items.push(w.item(&o.alice, &f, &format!("p{i:04}")).await);
        create.push(s.elapsed());
    }
    w.share_user(&o.alice, &f, &o.bob, "Viewer")
        .await
        .expect(201);
    w.await_view(&o.bob, &items[0]).await;
    let mut cached = Vec::new();
    for _ in 0..60 {
        let s = Instant::now();
        w.get(&o.bob, &items[0]).await.expect(200);
        cached.push(s.elapsed());
    }
    let mut uncached = Vec::new();
    for it in items.iter().skip(1).take(60) {
        let s = Instant::now();
        w.get(&o.bob, it).await.expect(200);
        uncached.push(s.elapsed());
    }
    let mut write = Vec::new();
    for (i, it) in items.iter().enumerate().take(60) {
        let s = Instant::now();
        w.rename_on(0, &o.alice, it, &format!("q{i:04}"))
            .await
            .expect(200);
        write.push(s.elapsed());
    }
    let mut page = Vec::new();
    for _ in 0..20 {
        let s = Instant::now();
        let r = w.children(&o.bob, &f, "page_size=100").await;
        r.expect(200);
        assert_eq!(r.items().len(), 100);
        page.push(s.elapsed());
    }
    for (what, v) in [
        ("get (repeated, cache-eligible)", &mut cached),
        ("get (distinct items)", &mut uncached),
        ("rename", &mut write),
        ("create (saga)", &mut create),
        ("children page 100 (batch_check)", &mut page),
    ] {
        record(&format!(
            "perf {what}: n={} p50_ms={:.1} p95_ms={:.1} max_ms={:.1}",
            v.len(),
            ms(pct(v, 0.5)),
            ms(pct(v, 0.95)),
            ms(*v.iter().max().unwrap_or(&Duration::ZERO))
        ));
    }
    w.finish().await;
}

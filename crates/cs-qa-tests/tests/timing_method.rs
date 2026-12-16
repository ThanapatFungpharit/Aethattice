//! Self-tests of the existence-hiding timing method (docs/qa/M2-existence-timing.md §10).
//!
//! Not feature-gated: `support/timing.rs` is pure statistics with no dependency on engineer
//! crates, so these run in every CI. They use fixed synthetic samples (no wall clock), so they
//! are deterministic. The gate measurement itself is `tests/m2/existence_timing.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/timing.rs"]
mod timing;

#[path = "support/existence_probes.rs"]
mod existence_probes;

use existence_probes::*;
use serde_json::json;
use std::collections::BTreeSet;
use std::future::ready;
use std::time::Duration;
use timing::*;

/// Synthetic server: base latency plus uniform noise of ±`noise_us`, plus a per-class shift
/// applied to every `every`-th request of that class.
struct Synthetic {
    rng: SplitMix64,
    base_us: i64,
    noise_us: i64,
    /// (class index, shift in us, applies to one request in `every`)
    shifts: Vec<(usize, i64, u64)>,
    counts: Vec<u64>,
}

impl Synthetic {
    fn new(seed: u64, noise_us: i64, shifts: Vec<(usize, i64, u64)>) -> Self {
        Self {
            rng: SplitMix64::new(seed),
            base_us: 80_000,
            noise_us,
            shifts,
            counts: vec![0; 8],
        }
    }

    fn next(&mut self, class: usize) -> Duration {
        let span = u64::try_from(2 * self.noise_us + 1).unwrap();
        let noise = i64::try_from(self.rng.below(span)).unwrap() - self.noise_us;
        let n = self.counts[class];
        self.counts[class] += 1;
        let shift: i64 = self
            .shifts
            .iter()
            .filter(|(c, _, every)| *c == class && n.is_multiple_of(*every))
            .map(|(_, s, _)| s)
            .sum();
        Duration::from_micros(u64::try_from(self.base_us + noise + shift).unwrap())
    }
}

async fn run_synthetic(noise_us: i64, shifts: Vec<(usize, i64, u64)>) -> Report {
    let classes = Classes::resource();
    let mut server = Synthetic::new(42, noise_us, shifts);
    run("synthetic", &classes, 7, |class, _round| {
        ready(Ok(server.next(class)))
    })
    .await
}

#[test]
fn approved_numbers_are_pinned() {
    // Method §5, approved by the owner on 2026-12-16 (OQ-M2-20). A change here needs the owner's
    // approval again and the doc changed with it.
    assert_eq!(MEDIAN_BOUND_US, 2_000);
    assert_eq!(
        PERCENTILE_BOUNDS_US,
        [(0.10, 2_000), (0.25, 2_000), (0.75, 2_000), (0.90, 5_000)]
    );
    assert_eq!(AA_BOUND_US, 1_000);
    assert_eq!(WARMUP_ROUNDS, 20);
    assert_eq!(LOOKS, [200, 400, 800]);
    assert!((INTERVAL_TAIL - 0.005).abs() < f64::EPSILON);
    assert_eq!(max_rounds(), 820);
}

#[test]
fn interval_ranks_match_exact_binomial() {
    // Exact Binomial(n, 1/2) ranks, computed independently with Python's math.comb.
    assert_eq!(median_interval_rank(5, 0.025), None);
    assert_eq!(median_interval_rank(10, 0.025), Some(2));
    assert_eq!(median_interval_rank(50, 0.025), Some(18)); // the textbook 18th and 33rd
    assert_eq!(median_interval_rank(200, 0.005), Some(82));
    assert_eq!(median_interval_rank(400, 0.005), Some(174));
    assert_eq!(median_interval_rank(800, 0.005), Some(364));
    // Large n stays finite (log-space accumulation).
    let k = median_interval_rank(10_000, 0.005).unwrap();
    assert!((4_860..=4_880).contains(&k), "rank {k}");
}

#[test]
fn median_percentile_and_interval_on_known_data() {
    let v: Vec<i64> = (1..=10).collect();
    assert_eq!(median(&v), Some(5)); // (5 + 6) / 2 floored
    assert_eq!(median(&v[..9]), Some(5));
    assert_eq!(median(&[]), None);
    assert_eq!(percentile(&v, 0.10), Some(1));
    assert_eq!(percentile(&v, 0.25), Some(3));
    assert_eq!(percentile(&v, 0.90), Some(9));
    assert_eq!(percentile(&v, 1.0), Some(10));
    assert_eq!(percentile(&v, 0.0), None);
    assert_eq!(median_interval(&v, 0.025), Some((2, 9)));
}

#[test]
fn schedule_is_reproducible_and_each_round_sends_every_class_once() {
    let a: Vec<Vec<usize>> = {
        let mut r = SplitMix64::new(99);
        (0..50).map(|_| r.permutation(6)).collect()
    };
    let b: Vec<Vec<usize>> = {
        let mut r = SplitMix64::new(99);
        (0..50).map(|_| r.permutation(6)).collect()
    };
    let c: Vec<Vec<usize>> = {
        let mut r = SplitMix64::new(100);
        (0..50).map(|_| r.permutation(6)).collect()
    };
    assert_eq!(a, b, "same seed, same schedule");
    assert_ne!(a, c, "another seed, another schedule");
    for round in &a {
        let mut s = round.clone();
        s.sort_unstable();
        assert_eq!(s, vec![0, 1, 2, 3, 4, 5]);
    }
    // Every class appears first in some round: the order really is shuffled.
    let firsts: std::collections::BTreeSet<usize> = a.iter().map(|r| r[0]).collect();
    assert_eq!(firsts.len(), 6);
}

#[tokio::test]
async fn equal_distributions_pass_at_the_first_look() {
    let r = run_synthetic(500, vec![]).await;
    assert_eq!(r.verdict, Verdict::Pass, "{}", r.summary());
    assert_eq!(r.rounds, 200);
    assert_eq!(r.tested.len(), 4);
    // 6 classes × (20 warm-up + 200) rounds, all recorded for the CSV.
    assert_eq!(r.rows.len(), 6 * 220);
    let csv = r.csv(&Classes::resource());
    assert!(csv.starts_with("round,warmup,position,class,micros\n"));
    assert_eq!(csv.lines().count(), 1 + 6 * 220);
}

#[tokio::test]
async fn a_5ms_shift_on_hidden_fails() {
    let r = run_synthetic(500, vec![(2, 5_000, 1)]).await;
    match &r.verdict {
        Verdict::Fail(why) => assert!(why.contains("hidden"), "{why}"),
        v => panic!("expected FAIL, got {v:?}\n{}", r.summary()),
    }
    assert_eq!(r.rounds, 200, "a clear shift is decided at the first look");
}

#[tokio::test]
async fn a_negative_shift_fails_too() {
    // Faster is a leak as well (contract §9.1: "slower or faster").
    let r = run_synthetic(500, vec![(4, -4_000, 1)]).await;
    assert!(matches!(r.verdict, Verdict::Fail(_)), "{}", r.summary());
}

#[tokio::test]
async fn a_shift_on_one_request_in_five_fails_the_percentile_check() {
    // The median barely moves; the 90th percentile shows the slow path.
    let r = run_synthetic(500, vec![(3, 10_000, 5)]).await;
    let revoked = r.tested.iter().find(|c| c.class == "revoked").unwrap();
    assert!(
        revoked.median_diff_us.abs() < MEDIAN_BOUND_US,
        "{}",
        r.summary()
    );
    match &r.verdict {
        Verdict::Fail(why) => assert!(why.contains("p90"), "{why}"),
        v => panic!("expected FAIL, got {v:?}\n{}", r.summary()),
    }
    assert_eq!(
        r.rounds, 800,
        "a percentile miss is undecided until the last look"
    );
}

#[tokio::test]
async fn noise_too_wide_stays_undecided_and_fails_at_the_last_look() {
    let r = run_synthetic(40_000, vec![]).await;
    match &r.verdict {
        Verdict::Fail(why) => assert!(why.contains("not shown"), "{why}"),
        v => panic!("expected FAIL (not shown), got {v:?}\n{}", r.summary()),
    }
    assert_eq!(r.rounds, 800);
}

#[tokio::test]
async fn moderate_noise_is_decided_by_more_samples() {
    // Wide enough that 200 rounds cannot decide, narrow enough that 800 can.
    let r = run_synthetic(6_000, vec![]).await;
    assert_eq!(r.verdict, Verdict::Pass, "{}", r.summary());
    assert!(r.rounds > 200, "decided at {} rounds", r.rounds);
}

#[tokio::test]
async fn a_biased_aa_control_is_invalid_not_a_pass() {
    let r = run_synthetic(500, vec![(1, 3_000, 1)]).await;
    assert!(matches!(r.verdict, Verdict::Invalid(_)), "{}", r.summary());
}

#[tokio::test]
async fn a_leak_fails_and_an_unusable_response_is_invalid() {
    let classes = Classes::resource();
    let leak = run("leak", &classes, 1, |class, round| {
        ready(if class == 2 && round == 30 {
            Err(SampleError::Leak("body differs: errors[] present".into()))
        } else {
            Ok(Duration::from_millis(80))
        })
    })
    .await;
    assert!(
        matches!(leak.verdict, Verdict::Fail(_)),
        "{:?}",
        leak.verdict
    );
    let limited = run("limited", &classes, 1, |_, round| {
        ready(if round == 5 {
            Err(SampleError::Unusable("429 rate_limited".into()))
        } else {
            Ok(Duration::from_millis(80))
        })
    })
    .await;
    assert!(
        matches!(limited.verdict, Verdict::Invalid(_)),
        "{:?}",
        limited.verdict
    );
}

#[test]
fn classes_have_baseline_and_control_first() {
    let r = Classes::resource();
    assert_eq!(r.len(), 6);
    assert_eq!(r.name(0), "missing_a");
    assert_eq!(r.name(1), "missing_b");
    let t = Classes::link_token();
    assert_eq!(t.name(0), "unknown_a");
    assert_eq!(t.name(4), "altered");
    assert!(Classes::new("a", "b", &[]).is_err());
}

/// The probe table in the harness is the table in the method doc (§3, §4), so they cannot drift.
#[test]
fn probe_catalogue_matches_the_method_doc() {
    let doc_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/qa/M2-existence-timing.md"
    );
    let doc = std::fs::read_to_string(doc_path).unwrap();
    let ticked = |cell: &str| -> String { cell.split('`').nth(1).unwrap_or_default().to_owned() };
    let rows: Vec<(String, String, String)> = doc
        .lines()
        .map(|l| l.split('|').map(str::trim).collect::<Vec<&str>>())
        .filter(|cells| {
            cells.len() > 3
                && cells[1].len() > 1
                && cells[1].starts_with('P')
                && cells[1][1..].bytes().all(|b| b.is_ascii_digit())
        })
        .map(|cells| (cells[1].to_owned(), ticked(cells[2]), ticked(cells[3])))
        .collect();
    assert_eq!(rows.len(), PROBES.len(), "doc §3 rows vs PROBES");
    for (p, (id, endpoint, under_test)) in PROBES.iter().zip(&rows) {
        assert_eq!(p.id, id);
        assert_eq!(format!("{} {}", p.method, p.path), *endpoint, "{id}");
        assert_eq!(p.under_test, under_test, "{id}");
    }
    let cold: Vec<&str> = PROBES.iter().filter(|p| p.cold).map(|p| p.id).collect();
    assert_eq!(cold, ["P1", "P2", "P3"]);
    assert!(doc.contains("**Cold mode, P1, P2 and P3.**"));
    assert_eq!(plan().len(), 23);
}

fn answer(status: u16, headers: &[&str], body: serde_json::Value) -> Answer {
    Answer {
        status,
        header_names: headers
            .iter()
            .map(|h| (*h).to_owned())
            .collect::<BTreeSet<_>>(),
        body,
    }
}

#[test]
fn response_check_flags_leaks_and_unusable_answers() {
    let h = ["content-type", "x-request-id", "date"];
    let nf = |instance: &str, rid: &str| {
        answer(
            404,
            &h,
            json!({"type": "about:blank", "title": "Not found", "status": 404, "code": "not_found",
                   "retryable": false, "instance": instance, "request_id": rid}),
        )
    };
    let base = nf("/api/v2/resources/a", "r1");
    // Per-request members and per-request headers do not count.
    assert_eq!(
        check(
            Expected::NotFound,
            &nf("/api/v2/resources/b", "r2"),
            Some(&base)
        ),
        Check::Ok
    );
    let mut other_date = nf("/x", "r3");
    other_date.header_names.remove("date");
    assert_eq!(
        check(Expected::NotFound, &other_date, Some(&base)),
        Check::Ok
    );
    // A different status, code, body member or header name is a leak.
    let denied = answer(403, &h, json!({"code": "permission_denied"}));
    assert!(matches!(
        check(Expected::NotFound, &denied, Some(&base)),
        Check::Leak(_)
    ));
    let mut extra = nf("/x", "r4");
    extra.body["errors"] = json!([{"code": "resource_trashed"}]);
    assert!(matches!(
        check(Expected::NotFound, &extra, Some(&base)),
        Check::Leak(_)
    ));
    let mut cache_hdr = nf("/x", "r5");
    cache_hdr.header_names.insert("etag".into());
    assert!(matches!(
        check(Expected::NotFound, &cache_hdr, Some(&base)),
        Check::Leak(_)
    ));
    let ok = answer(200, &h, json!({"id": "a"}));
    assert!(matches!(
        check(Expected::NotFound, &ok, None),
        Check::Leak(_)
    ));
    // Rate limits and server errors are not measurements.
    let limited = answer(429, &h, json!({"code": "rate_limited"}));
    assert!(matches!(
        check(Expected::NotFound, &limited, Some(&base)),
        Check::Unusable(_)
    ));
    let stale = answer(503, &h, json!({"code": "unavailable"}));
    assert!(matches!(
        check(Expected::NotFound, &stale, Some(&base)),
        Check::Unusable(_)
    ));
    // authz/check: allowed false for every item; the echoed resource_id does not count.
    let denied_a = answer(
        200,
        &h,
        json!({"results": [{"resource_id": "a", "permission": "view", "allowed": false}]}),
    );
    let denied_b = answer(
        200,
        &h,
        json!({"results": [{"resource_id": "b", "permission": "view", "allowed": false}]}),
    );
    let allowed = answer(
        200,
        &h,
        json!({"results": [{"resource_id": "c", "permission": "view", "allowed": true}]}),
    );
    assert_eq!(
        check(Expected::CheckDenied, &denied_b, Some(&denied_a)),
        Check::Ok
    );
    assert!(matches!(
        check(Expected::CheckDenied, &allowed, Some(&denied_a)),
        Check::Leak(_)
    ));
}

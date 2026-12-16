//! Existence-hiding timing method (docs/qa/M2-existence-timing.md, OQ-M2-20).
//!
//! Pure statistics and the sequential sampling runner. Nothing here depends on engineer crates,
//! so the method is self-tested on synthetic data in every CI run (`tests/timing_method.rs`) and
//! reused unchanged by the M2 gate test (`tests/m2/existence_timing.rs`).
//!
//! Every number below is the value of the method doc §5, approved by the owner on 2026-12-16
//! (OQ-M2-20). Changing one needs the owner's approval again; the self-tests pin them.

#![allow(dead_code)] // shared by several test binaries; each uses a different part

use std::fmt::Write as _;
use std::future::Future;
use std::time::Duration;

/// Bound B on the median of the paired differences, in microseconds (method §5).
pub const MEDIAN_BOUND_US: i64 = 2_000;
/// Bounds on the 10th, 25th, 75th and 90th percentile differences (method §5).
pub const PERCENTILE_BOUNDS_US: [(f64, i64); 4] =
    [(0.10, 2_000), (0.25, 2_000), (0.75, 2_000), (0.90, 5_000)];
/// Bound on the A/A control (`missing_b` vs `missing_a`).
pub const AA_BOUND_US: i64 = 1_000;
/// Rounds discarded before measuring.
pub const WARMUP_ROUNDS: usize = 20;
/// Measured rounds at each look; the last look is final.
pub const LOOKS: [usize; 3] = [200, 400, 800];
/// One-sided error of each interval: 0.005 per side = 99% two-sided.
pub const INTERVAL_TAIL: f64 = 0.005;

/// Total rounds the runner may send (warm-up + last look). Cold-mode pools need this many IDs
/// per class.
pub const fn max_rounds() -> usize {
    WARMUP_ROUNDS + LOOKS[LOOKS.len() - 1]
}

/// The request classes of one probe. Index 0 is the baseline (`missing_a`), index 1 the A/A
/// control (`missing_b`), every further index a tested class.
#[derive(Debug, Clone)]
pub struct Classes {
    names: Vec<String>,
}

impl Classes {
    /// `tested` must be non-empty; the baseline and control names come first.
    pub fn new(baseline: &str, control: &str, tested: &[&str]) -> Result<Self, String> {
        if tested.is_empty() {
            return Err("a probe needs at least one tested class".into());
        }
        let mut names = vec![baseline.to_owned(), control.to_owned()];
        names.extend(tested.iter().map(|s| (*s).to_owned()));
        Ok(Self { names })
    }

    /// The resource classes of method §2.
    pub fn resource() -> Self {
        Self {
            names: [
                "missing_a",
                "missing_b",
                "hidden",
                "revoked",
                "trashed_hidden",
                "other_tenant",
            ]
            .map(str::to_owned)
            .to_vec(),
        }
    }

    /// The link-share token classes of method §2.
    pub fn link_token() -> Self {
        Self {
            names: ["unknown_a", "unknown_b", "revoked", "expired", "altered"]
                .map(str::to_owned)
                .to_vec(),
        }
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    pub fn name(&self, index: usize) -> &str {
        self.names.get(index).map_or("?", String::as_str)
    }
}

/// SplitMix64: a small, fully specified generator, so a printed seed reproduces the schedule on
/// any platform and toolchain.
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..bound` by rejection (no modulo bias). `bound` must be > 0.
    pub fn below(&mut self, bound: u64) -> u64 {
        let zone = u64::MAX - (u64::MAX % bound);
        loop {
            let v = self.next_u64();
            if v < zone {
                return v % bound;
            }
        }
    }

    /// A fresh Fisher–Yates permutation of `0..len`: the class order of one round.
    pub fn permutation(&mut self, len: usize) -> Vec<usize> {
        let mut order: Vec<usize> = (0..len).collect();
        for i in (1..len).rev() {
            let j = usize::try_from(self.below(i as u64 + 1)).unwrap_or(0);
            order.swap(i, j);
        }
        order
    }
}

/// Median of a sorted slice (mean of the two middle values for an even length).
pub fn median(sorted: &[i64]) -> Option<i64> {
    let n = sorted.len();
    if n == 0 {
        return None;
    }
    let hi = sorted[n / 2];
    if n % 2 == 1 {
        Some(hi)
    } else {
        Some((sorted[n / 2 - 1] + hi).div_euclid(2))
    }
}

/// Nearest-rank percentile of a sorted slice, `p` in (0, 1].
pub fn percentile(sorted: &[i64], p: f64) -> Option<i64> {
    let n = sorted.len();
    if n == 0 || !(p > 0.0 && p <= 1.0) {
        return None;
    }
    let rank = (p * n as f64).ceil() as usize;
    sorted.get(rank.clamp(1, n) - 1).copied()
}

/// Order-statistic rank k (1-based) of the exact distribution-free interval for a median:
/// the largest k with P(X ≤ k − 1) ≤ `tail` for X ~ Binomial(n, ½). The interval is
/// [x(k), x(n − k + 1)]. `None` when n is too small for that confidence.
pub fn median_interval_rank(n: usize, tail: f64) -> Option<usize> {
    if n == 0 {
        return None;
    }
    // log P(X = 0) = n ln ½; P(X = j + 1) = P(X = j) · (n − j) / (j + 1). Log space, so n in the
    // thousands neither underflows nor loses the accumulating sum.
    let nf = n as f64;
    let mut log_pmf = nf * 0.5_f64.ln();
    let mut cdf = 0.0_f64;
    let mut k = 0usize;
    for j in 0..n {
        cdf += log_pmf.exp();
        if cdf > tail {
            break;
        }
        k = j + 1; // P(X ≤ j) ≤ tail, so rank j + 1 is allowed
        log_pmf += ((nf - j as f64) / (j as f64 + 1.0)).ln();
    }
    (k >= 1 && k <= n.div_ceil(2)).then_some(k)
}

/// Exact distribution-free interval for the median of `sorted` (method §6 step 4).
pub fn median_interval(sorted: &[i64], tail: f64) -> Option<(i64, i64)> {
    let n = sorted.len();
    let k = median_interval_rank(n, tail)?;
    Some((sorted[k - 1], sorted[n - k]))
}

/// The verdict for one tested class, or for the whole probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail(String),
    Undecided(String),
    Invalid(String),
}

impl Verdict {
    pub fn is_pass(&self) -> bool {
        matches!(self, Self::Pass)
    }
}

/// One tested class against the baseline at one look.
#[derive(Debug, Clone)]
pub struct Comparison {
    pub class: String,
    pub n: usize,
    pub median_diff_us: i64,
    pub interval_us: (i64, i64),
    /// (p, class percentile − baseline percentile, bound) for each percentile of method §5.
    pub percentile_diffs_us: Vec<(f64, i64, i64)>,
    pub verdict: Verdict,
}

fn sorted(mut v: Vec<i64>) -> Vec<i64> {
    v.sort_unstable();
    v
}

/// Compares `tested` with `baseline`, both indexed by measured round (method §6 steps 4–5).
/// With `check_percentiles` false only the median rule is applied (the A/A control).
pub fn compare(
    class: &str,
    baseline: &[i64],
    tested: &[i64],
    bound_us: i64,
    check_percentiles: bool,
) -> Comparison {
    let n = baseline.len().min(tested.len());
    let diffs = sorted(baseline.iter().zip(tested).map(|(b, t)| t - b).collect());
    let base_sorted = sorted(baseline[..n].to_vec());
    let test_sorted = sorted(tested[..n].to_vec());
    let median_diff_us = median(&diffs).unwrap_or(0);
    let mut percentile_diffs_us = Vec::new();
    if check_percentiles {
        for (p, bound) in PERCENTILE_BOUNDS_US {
            if let (Some(a), Some(b)) = (percentile(&test_sorted, p), percentile(&base_sorted, p)) {
                percentile_diffs_us.push((p, a - b, bound));
            }
        }
    }
    let Some(interval_us) = median_interval(&diffs, INTERVAL_TAIL) else {
        return Comparison {
            class: class.to_owned(),
            n,
            median_diff_us,
            interval_us: (i64::MIN, i64::MAX),
            percentile_diffs_us,
            verdict: Verdict::Undecided(format!("{n} rounds are too few for the interval")),
        };
    };
    let (lo, hi) = interval_us;
    let verdict = if lo > bound_us || hi < -bound_us {
        Verdict::Fail(format!(
            "{class}: median difference {median_diff_us} us, 99% interval [{lo}, {hi}] us lies outside ±{bound_us} us"
        ))
    } else if lo >= -bound_us && hi <= bound_us {
        match percentile_diffs_us.iter().find(|(_, d, b)| d.abs() > *b) {
            Some((p, d, b)) => Verdict::Undecided(format!(
                "{class}: p{} difference {d} us exceeds ±{b} us",
                (p * 100.0).round()
            )),
            None => Verdict::Pass,
        }
    } else {
        Verdict::Undecided(format!(
            "{class}: 99% interval [{lo}, {hi}] us straddles ±{bound_us} us"
        ))
    };
    Comparison {
        class: class.to_owned(),
        n,
        median_diff_us,
        interval_us,
        percentile_diffs_us,
        verdict,
    }
}

/// Probe verdict at one look (method §6 step 5). `samples[c][r]` is class c in measured round r.
pub fn evaluate(
    classes: &Classes,
    samples: &[Vec<i64>],
    final_look: bool,
) -> (Verdict, Comparison, Vec<Comparison>) {
    let baseline = &samples[0];
    let aa = compare(classes.name(1), baseline, &samples[1], AA_BOUND_US, false);
    let tested: Vec<Comparison> = (2..classes.len())
        .map(|c| {
            compare(
                classes.name(c),
                baseline,
                &samples[c],
                MEDIAN_BOUND_US,
                true,
            )
        })
        .collect();
    let verdict = if let Verdict::Fail(why) = &aa.verdict {
        Verdict::Invalid(format!("A/A control shifted (harness or host bias): {why}"))
    } else if let Some(Verdict::Fail(why)) = tested
        .iter()
        .map(|c| &c.verdict)
        .find(|v| matches!(v, Verdict::Fail(_)))
    {
        Verdict::Fail(why.clone())
    } else if aa.verdict.is_pass() && tested.iter().all(|c| c.verdict.is_pass()) {
        Verdict::Pass
    } else {
        let open: Vec<String> = tested
            .iter()
            .filter_map(|c| match &c.verdict {
                Verdict::Undecided(why) => Some(why.clone()),
                _ => None,
            })
            .collect();
        if !final_look {
            Verdict::Undecided(open.join("; "))
        } else if open.is_empty() {
            Verdict::Invalid(format!(
                "A/A control not within ±{AA_BOUND_US} us at the last look: host too noisy"
            ))
        } else {
            Verdict::Fail(format!(
                "not shown within the bound at the last look: {}",
                open.join("; ")
            ))
        }
    };
    (verdict, aa, tested)
}

/// Why a single sample could not be used.
#[derive(Debug, Clone)]
pub enum SampleError {
    /// The response differs from the baseline's (status, code, body shape or header names), or
    /// a write succeeded: a content leak or an authorization defect. The run is a FAIL.
    Leak(String),
    /// Not a leak, but not a measurement either (`429`, `503`, timeout, transport error). The
    /// run is INVALID.
    Unusable(String),
}

/// One request as sent: round (counting warm-up), whether it was warm-up, position in the
/// round, class, microseconds.
#[derive(Debug, Clone, Copy)]
pub struct Row {
    pub round: usize,
    pub warmup: bool,
    pub position: usize,
    pub class: usize,
    pub micros: i64,
}

/// The outcome of one probe in one mode.
#[derive(Debug, Clone)]
pub struct Report {
    pub probe: String,
    pub seed: u64,
    pub verdict: Verdict,
    /// Measured rounds at the deciding look.
    pub rounds: usize,
    pub aa: Option<Comparison>,
    pub tested: Vec<Comparison>,
    pub rows: Vec<Row>,
}

impl Report {
    /// Raw samples as CSV (method §7): round, warmup, position, class, micros.
    pub fn csv(&self, classes: &Classes) -> String {
        let mut out = String::from("round,warmup,position,class,micros\n");
        for r in &self.rows {
            let _ = writeln!(
                out,
                "{},{},{},{},{}",
                r.round,
                u8::from(r.warmup),
                r.position,
                classes.name(r.class),
                r.micros
            );
        }
        out
    }

    /// One human-readable block for the gate record.
    pub fn summary(&self) -> String {
        let mut out = format!(
            "QA timing {}: {:?} after {} rounds (seed {})\n",
            self.probe, self.verdict, self.rounds, self.seed
        );
        for c in self.aa.iter().chain(&self.tested) {
            let _ = writeln!(
                out,
                "  {:<15} median diff {:>6} us  99% [{}, {}] us  percentiles {:?}",
                c.class, c.median_diff_us, c.interval_us.0, c.interval_us.1, c.percentile_diffs_us
            );
        }
        out
    }
}

fn micros(d: Duration) -> i64 {
    i64::try_from(d.as_micros()).unwrap_or(i64::MAX)
}

/// Runs one probe in one mode (method §6). `sample(class, round)` sends one request of `class`
/// and returns its wall time; `round` counts from 0 including warm-up, so cold mode can take the
/// round's own ID from a pool of [`max_rounds`] IDs. Requests are strictly sequential.
pub async fn run<F, Fut>(probe: &str, classes: &Classes, seed: u64, mut sample: F) -> Report
where
    F: FnMut(usize, usize) -> Fut,
    Fut: Future<Output = Result<Duration, SampleError>>,
{
    let mut rng = SplitMix64::new(seed);
    let mut samples: Vec<Vec<i64>> = vec![Vec::new(); classes.len()];
    let mut rows = Vec::new();
    let report = |verdict: Verdict,
                  rounds: usize,
                  aa: Option<Comparison>,
                  tested: Vec<Comparison>,
                  rows: Vec<Row>| Report {
        probe: probe.to_owned(),
        seed,
        verdict,
        rounds,
        aa,
        tested,
        rows,
    };
    let mut round = 0usize;
    for (look, &target) in LOOKS.iter().enumerate() {
        while round < WARMUP_ROUNDS + target {
            let warmup = round < WARMUP_ROUNDS;
            for (position, class) in rng.permutation(classes.len()).into_iter().enumerate() {
                let t = match sample(class, round).await {
                    Ok(d) => micros(d),
                    Err(e) => {
                        let measured = round.saturating_sub(WARMUP_ROUNDS);
                        let v = match e {
                            SampleError::Leak(why) => Verdict::Fail(format!(
                                "response leak in round {round}, class {}: {why}",
                                classes.name(class)
                            )),
                            SampleError::Unusable(why) => Verdict::Invalid(format!(
                                "unusable response in round {round}, class {}: {why}",
                                classes.name(class)
                            )),
                        };
                        return report(v, measured, None, Vec::new(), rows);
                    }
                };
                rows.push(Row {
                    round,
                    warmup,
                    position,
                    class,
                    micros: t,
                });
                if !warmup {
                    samples[class].push(t);
                }
            }
            round += 1;
        }
        let (verdict, aa, tested) = evaluate(classes, &samples, look + 1 == LOOKS.len());
        if !matches!(verdict, Verdict::Undecided(_)) {
            return report(verdict, target, Some(aa), tested, rows);
        }
    }
    // Unreachable: the last look never returns Undecided.
    report(
        Verdict::Invalid("runner ended without a verdict".into()),
        LOOKS[LOOKS.len() - 1],
        None,
        Vec::new(),
        rows,
    )
}

/// The schedule seed: `CS_QA_TIMING_SEED` when set, otherwise derived from the clock. Always
/// printed by the caller so a run can be reproduced.
pub fn seed_from_env() -> u64 {
    std::env::var("CS_QA_TIMING_SEED")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or_else(|| {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            SplitMix64::new(u64::try_from(nanos & u128::from(u64::MAX)).unwrap_or(0)).next_u64()
        })
}

//! Existence-hiding timing gate test (docs/qa/M2-existence-timing.md; contract §9.1, §13).

use crate::existence_probes::{self as probes, Answer, Check, ClassSet, Mode, ProbeSpec};
use crate::fixture::{self, ExistenceApi, Targets};
use crate::timing::{self, Classes, Report, SampleError};

fn classes_for(set: ClassSet) -> Classes {
    match set {
        ClassSet::Resource => Classes::resource(),
        ClassSet::LinkToken => Classes::link_token(),
        ClassSet::Operation => {
            Classes::new("missing_a", "missing_b", &["other_user"]).expect("operation classes")
        }
    }
}

fn loadavg() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .map(|s| s.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
        .unwrap_or_else(|_| "unknown".into())
}

fn log_dir() -> std::path::PathBuf {
    std::env::var_os("CS_QA_TIMING_DIR").map_or_else(
        || {
            std::path::PathBuf::from(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../target/qa-m2-logs/existence-timing"
            ))
        },
        std::path::PathBuf::from,
    )
}

/// One probe in one mode (method §6). The baseline answer is taken first, from the first
/// baseline target, before the schedule starts; in cold mode that target is then used again
/// in warm-up round 0, which is discarded.
async fn measure(api: &dyn ExistenceApi, probe: &ProbeSpec, mode: Mode, seed: u64) -> Report {
    let classes = classes_for(probe.classes);
    let name = format!(
        "{}-{}",
        probe.id,
        if mode == Mode::Hot { "hot" } else { "cold" }
    );
    let pool = if mode == Mode::Hot {
        1
    } else {
        timing::max_rounds()
    };
    let invalid = |why: String| Report {
        probe: name.clone(),
        seed,
        verdict: timing::Verdict::Invalid(why),
        rounds: 0,
        aa: None,
        tested: Vec::new(),
        rows: Vec::new(),
    };
    let targets: Targets = match api.prepare(probe, mode, pool).await {
        Ok(t) => t,
        Err(e) => return invalid(format!("prepare failed: {e}")),
    };
    if targets.per_class.len() != classes.len() || targets.per_class.iter().any(|v| v.len() != pool)
    {
        return invalid(format!(
            "adapter returned the wrong target shape (want {} classes × {pool})",
            classes.len()
        ));
    }
    let baseline: Answer = match api.send(probe, &targets.per_class[0][0]).await {
        Ok((a, _)) => a,
        Err(e) => return invalid(format!("baseline request failed: {e}")),
    };
    match probes::check(probe.expected, &baseline, None) {
        Check::Ok => {}
        Check::Leak(why) => {
            return Report {
                verdict: timing::Verdict::Fail(format!("baseline answer: {why}")),
                ..invalid(String::new())
            };
        }
        Check::Unusable(why) => return invalid(format!("baseline answer: {why}")),
    }
    let (targets, baseline) = (&targets, &baseline);
    timing::run(&name, &classes, seed, |class, round| {
        let index = if mode == Mode::Hot { 0 } else { round };
        async move {
            let target = &targets.per_class[class][index];
            let (answer, elapsed) = api
                .send(probe, target)
                .await
                .map_err(SampleError::Unusable)?;
            match probes::check(probe.expected, &answer, Some(baseline)) {
                Check::Ok => Ok(elapsed),
                Check::Leak(why) => Err(SampleError::Leak(why)),
                Check::Unusable(why) => Err(SampleError::Unusable(why)),
            }
        }
    })
    .await
}

/// Method §6: every probe passes in hot mode, and P1 to P3 also in cold mode.
#[tokio::test]
#[ignore = "timing measurement: needs an idle host and the release binary (docs/qa/M2-existence-timing.md §10)"]
async fn existence_hiding_timing() {
    let api = fixture::bind()
        .await
        .expect("QA: the M2 existence-timing adapter is not bound (tests/m2/fixture.rs)");
    let seed = timing::seed_from_env();
    eprintln!("QA timing seed {seed} (reproduce with CS_QA_TIMING_SEED={seed})");
    for (k, v) in api.environment() {
        eprintln!("QA timing env {k}={v}");
    }
    let dir = log_dir();
    std::fs::create_dir_all(&dir).expect("create the timing log directory");
    let mut failed = Vec::new();
    for (probe, mode) in probes::plan() {
        let before = loadavg();
        let report = measure(api.as_ref(), &probe, mode, seed).await;
        let classes = classes_for(probe.classes);
        std::fs::write(
            dir.join(format!("{}.csv", report.probe)),
            report.csv(&classes),
        )
        .expect("write raw samples");
        eprintln!(
            "{}  load before {before}, after {}",
            report.summary().trim_end(),
            loadavg()
        );
        if !report.verdict.is_pass() {
            failed.push(format!("{}: {:?}", report.probe, report.verdict));
        }
    }
    api.finish().await;
    assert!(
        failed.is_empty(),
        "existence-hiding timing not shown for {} probe(s):\n{}",
        failed.len(),
        failed.join("\n")
    );
}

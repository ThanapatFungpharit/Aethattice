//! Probe catalogue and response check of the existence-hiding timing method
//! (docs/qa/M2-existence-timing.md §3, §4 and §6 step 3).
//!
//! Pure data and pure functions, shared by the self-tests (`tests/timing_method.rs`, which also
//! checks this table against the method doc) and the M2 gate test (`tests/m2/`).
#![allow(dead_code)] // each including binary uses a different part

use serde_json::Value;
use std::collections::BTreeSet;

/// Which request classes a probe uses (method §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassSet {
    /// Resource IDs: missing_a, missing_b, hidden, revoked, trashed_hidden, other_tenant.
    Resource,
    /// Link-share tokens: unknown_a, unknown_b, revoked, expired, altered.
    LinkToken,
    /// Operation IDs: missing_a, missing_b and another user's operation.
    Operation,
}

/// The answer every class of a probe must get.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expected {
    /// `404` problem with `code: not_found`.
    NotFound,
    /// `200` from `POST /authz/check` with every result `allowed: false`.
    CheckDenied,
}

/// One row of method §3.
#[derive(Debug, Clone, Copy)]
pub struct ProbeSpec {
    pub id: &'static str,
    pub method: &'static str,
    /// Contract §8 path, relative to `/api/v2`.
    pub path: &'static str,
    /// The ID or token under test, as named in method §3.
    pub under_test: &'static str,
    pub classes: ClassSet,
    pub expected: Expected,
    /// Also measured in cold mode (method §4).
    pub cold: bool,
}

const fn probe(
    id: &'static str,
    method: &'static str,
    path: &'static str,
    under_test: &'static str,
) -> ProbeSpec {
    ProbeSpec {
        id,
        method,
        path,
        under_test,
        classes: ClassSet::Resource,
        expected: Expected::NotFound,
        cold: false,
    }
}

/// Method §3, in order.
pub const PROBES: [ProbeSpec; 20] = [
    ProbeSpec {
        cold: true,
        ..probe("P1", "GET", "/resources/{id}", "id")
    },
    ProbeSpec {
        cold: true,
        ..probe("P2", "GET", "/resources/{id}/children", "id")
    },
    ProbeSpec {
        cold: true,
        ..probe("P3", "PATCH", "/resources/{id}", "id")
    },
    probe("P4", "POST", "/resources/{id}/move", "id"),
    probe("P5", "POST", "/resources/{id}/move", "parent_id"),
    probe("P6", "POST", "/resources/{id}/trash", "id"),
    probe("P7", "POST", "/resources/{id}/restore", "id"),
    probe("P8", "POST", "/resources", "parent_id"),
    probe("P9", "POST", "/bulk/move", "parent_id"),
    probe("P10", "GET", "/resources/{id}/shares", "id"),
    probe("P11", "POST", "/resources/{id}/shares", "id"),
    probe("P12", "PATCH", "/resources/{id}/shares/{share_id}", "id"),
    probe("P13", "DELETE", "/resources/{id}/shares/{share_id}", "id"),
    probe("P14", "PUT", "/resources/{id}/inheritance", "id"),
    probe("P15", "GET", "/resources/{id}/link-shares", "id"),
    probe("P16", "POST", "/resources/{id}/link-shares", "id"),
    probe(
        "P17",
        "DELETE",
        "/resources/{id}/link-shares/{link_share_id}",
        "id",
    ),
    ProbeSpec {
        classes: ClassSet::Operation,
        ..probe("P18", "GET", "/operations/{id}", "id")
    },
    ProbeSpec {
        classes: ClassSet::LinkToken,
        ..probe("P19", "POST", "/link-shares/open", "token")
    },
    ProbeSpec {
        expected: Expected::CheckDenied,
        ..probe("P20", "POST", "/authz/check", "resource_id")
    },
];

/// Measurement mode (method §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// One fixed target per class, repeated.
    Hot,
    /// A fresh target for every sample.
    Cold,
}

/// The (probe, mode) pairs the gate runs: every probe hot, the cold ones also cold.
pub fn plan() -> Vec<(ProbeSpec, Mode)> {
    let mut out: Vec<(ProbeSpec, Mode)> = PROBES.iter().map(|p| (*p, Mode::Hot)).collect();
    out.extend(PROBES.iter().filter(|p| p.cold).map(|p| (*p, Mode::Cold)));
    out
}

/// A response as the harness compares it.
#[derive(Debug, Clone)]
pub struct Answer {
    pub status: u16,
    /// Lower-case header names.
    pub header_names: BTreeSet<String>,
    pub body: Value,
}

/// Header names that differ per request by design and are not compared (method §6 step 3).
pub const PER_REQUEST_HEADERS: [&str; 4] = ["date", "x-request-id", "traceparent", "tracestate"];

/// Body members that differ per request by design (as in the M1 suite's `Resp::shape`).
pub const PER_REQUEST_MEMBERS: [&str; 3] = ["request_id", "instance", "trace_id"];

/// The body with per-request members removed. For `POST /authz/check` the echoed
/// `resource_id` of each result is removed too: it is the caller's own input.
pub fn body_shape(body: &Value) -> Value {
    let mut v = body.clone();
    if let Some(o) = v.as_object_mut() {
        for k in PER_REQUEST_MEMBERS {
            o.remove(k);
        }
        if let Some(Value::Array(items)) = o.get_mut("results") {
            for item in items.iter_mut().filter_map(Value::as_object_mut) {
                item.remove("resource_id");
            }
        }
    }
    v
}

fn compared_headers(a: &Answer) -> BTreeSet<&str> {
    a.header_names
        .iter()
        .map(String::as_str)
        .filter(|h| !PER_REQUEST_HEADERS.contains(h))
        .collect()
}

/// Outcome of checking one answer (method §6 step 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    Ok,
    /// Differs from the expected answer or from the baseline in a way a caller can see: a leak.
    Leak(String),
    /// Neither the expected answer nor a leak (`429`, `5xx`): the run is INVALID.
    Unusable(String),
}

/// Checks `answer` against the probe's expected answer and, when given, against the baseline
/// answer (the first `missing_a`/`unknown_a` answer of the run).
pub fn check(expected: Expected, answer: &Answer, baseline: Option<&Answer>) -> Check {
    if answer.status == 429 || answer.status >= 500 {
        return Check::Unusable(format!("status {}: {}", answer.status, answer.body));
    }
    let ok = match expected {
        Expected::NotFound => answer.status == 404 && answer.body["code"] == "not_found",
        Expected::CheckDenied => {
            answer.status == 200
                && answer.body["results"].as_array().is_some_and(|items| {
                    !items.is_empty() && items.iter().all(|i| i["allowed"] == Value::Bool(false))
                })
        }
    };
    if !ok {
        return Check::Leak(format!(
            "unexpected answer {}: {}",
            answer.status, answer.body
        ));
    }
    if let Some(b) = baseline {
        if body_shape(&answer.body) != body_shape(&b.body) {
            return Check::Leak(format!(
                "body differs from the baseline: {} vs {}",
                body_shape(&answer.body),
                body_shape(&b.body)
            ));
        }
        let (x, y) = (compared_headers(answer), compared_headers(b));
        if x != y {
            return Check::Leak(format!(
                "header names differ from the baseline: {x:?} vs {y:?}"
            ));
        }
    }
    Check::Ok
}

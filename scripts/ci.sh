#!/usr/bin/env bash
# Local CI, mirrored by .github/workflows/ci.yml.
#
# Usage:
#   scripts/ci.sh [--with-db] [--with-qa]
#                                       every stage; db and e2e only with --with-db, qa only with --with-qa
#   scripts/ci.sh --stage NAME [...]    only the named stages, in the order below (the CI jobs use this)
#
# Stages, in order: fmt clippy unit db e2e qa wasm web trace
#   db, e2e and qa need dev/docker-compose.yml up (YugabyteDB on localhost:5433, Valkey on localhost:6379).
set -euo pipefail
cd "$(dirname "$0")/.."

all_stages=(fmt clippy unit db e2e qa wasm web trace)

usage() {
  echo "usage: scripts/ci.sh [--with-db] [--with-qa] | --stage NAME [--stage NAME ...]" >&2
  echo "stages: ${all_stages[*]}" >&2
  exit 2
}

stage_fmt() { echo "== rust: fmt"; cargo fmt --all --check; }

stage_clippy() { echo "== rust: clippy"; cargo clippy --workspace --all-targets -- -D warnings; }

stage_unit() { echo "== rust: unit tests"; cargo test --workspace; }

stage_db() {
  echo "== rust: db integration tests (requires dev/docker-compose.yml up)"
  # DB tests read CS_TEST_DATABASE_URL; with CS_REQUIRE_DB=1 a missing/unreachable DB is a failure, not a skip.
  # CS_TEST_VALKEY_URL: dev Valkey for the DPoP replay-store tests (M1 contract §3 [R6]).
  CS_REQUIRE_DB=1 CS_TEST_DATABASE_URL="${CS_TEST_DATABASE_URL:-postgres://yugabyte@localhost:5433/yugabyte}" \
    CS_TEST_VALKEY_URL="${CS_TEST_VALKEY_URL:-redis://localhost:6379}" \
    cargo test --workspace -- --test-threads=4
  # Engineer tests lease reused pool databases (cs_db::testing, cs_test_pool_<domain>_<n>) instead
  # of CREATE/DROP DATABASE per test; the QA harness (cs-qa-tests) still creates and drops its own,
  # and every test still creates and drops tables. On YugabyteDB that catalog churn bloats the
  # master's sys catalog and slows every heartbeat and DDL (dev-host finding, 2026-11-25), so it is
  # compacted after the run. Best effort: skipped when the dev container is not running.
  local yb_container="${CS_DEV_YB_CONTAINER:-cs-dev-yugabyte-1}"
  if docker inspect -f '{{.State.Running}}' "$yb_container" 2>/dev/null | grep -q true; then
    echo "== db: compact YugabyteDB sys catalog ($yb_container)"
    docker exec "$yb_container" bin/yb-admin --master_addresses "$(docker exec "$yb_container" hostname):7100" \
      --timeout_ms 600000 compact_sys_catalog >/dev/null 2>&1 || echo "warning: sys catalog compaction failed (non-fatal)"
  fi
}

stage_e2e() {
  echo "== e2e: web SDK against cs serve --dev (scripts/e2e.sh)"
  (cd web && npm ci --no-audit --no-fund >/dev/null)
  scripts/e2e.sh
}

stage_qa() {
  # The independent QA suite (crates/cs-qa-tests). Its test files are gated behind contract
  # features, so `cargo test --workspace` compiles and runs none of them; this stage turns them on.
  # m2-contract implies m1-contract and m0-contract. M2 tests whose adapter is not bound yet stay
  # #[ignore] (docs/qa/M2-existence-timing.md), so they are compiled and linted but not run.
  echo "== qa: clippy (cs-qa-tests, m2-contract)"
  cargo clippy -p cs-qa-tests --features m2-contract --tests -- -D warnings
  echo "== qa: build cs (the binary tests spawn target/debug/cs)"
  cargo build -p cs --bin cs
  echo "== qa: independent QA suite (requires dev/docker-compose.yml up)"
  CS_REQUIRE_DB=1 CS_TEST_DATABASE_URL="${CS_TEST_DATABASE_URL:-postgres://yugabyte@localhost:5433/yugabyte}" \
    CS_TEST_VALKEY_URL="${CS_TEST_VALKEY_URL:-redis://localhost:6379}" \
    cargo test -p cs-qa-tests --features m2-contract --no-fail-fast -- --test-threads=2
}

stage_wasm() {
  echo "== opaque-wasm pkg freshness"
  # The committed wasm-bindgen output must match the crate (M1 rev 5 §2.1). Needs wasm-bindgen-cli 0.2.130.
  local wasm_bindgen_bin="${WASM_BINDGEN:-wasm-bindgen}"
  if [[ "$("$wasm_bindgen_bin" --version 2>/dev/null)" == "wasm-bindgen 0.2.130" ]]; then
    scripts/build-opaque-wasm.sh --check
  elif [[ "${CS_REQUIRE_WASM_BINDGEN:-0}" == "1" ]]; then
    echo "FAILED: wasm-bindgen 0.2.130 required (CS_REQUIRE_WASM_BINDGEN=1) but not installed" >&2
    exit 1
  else
    echo "SKIPPED: wasm-bindgen 0.2.130 not installed (set WASM_BINDGEN); pkg/ freshness not verified"
  fi
}

stage_web() {
  echo "== web"
  (cd web && npm ci --no-audit --no-fund >/dev/null && npm run typecheck && npm run lint \
    && npm test --if-present -- --passWithNoTests && npm run build)
}

stage_trace() { echo "== traceability lint"; scripts/trace-lint.sh; }

with_db=0
with_qa=0
selected_stages=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-db) with_db=1 ;;
    --with-qa) with_qa=1 ;;
    --stage)
      [[ $# -ge 2 ]] || usage
      [[ " ${all_stages[*]} " == *" $2 "* ]] || { echo "unknown stage: $2" >&2; usage; }
      selected_stages+=("$2")
      shift
      ;;
    *) usage ;;
  esac
  shift
done

stages_to_run=()
for stage in "${all_stages[@]}"; do
  if [[ ${#selected_stages[@]} -gt 0 ]]; then
    [[ " ${selected_stages[*]} " == *" $stage "* ]] && stages_to_run+=("$stage")
  else
    case "$stage" in
      db | e2e) [[ $with_db -eq 1 ]] && stages_to_run+=("$stage") ;;
      qa) [[ $with_qa -eq 1 ]] && stages_to_run+=("$stage") ;;
      *) stages_to_run+=("$stage") ;;
    esac
  fi
done

for stage in "${stages_to_run[@]}"; do
  "stage_$stage"
done
echo "CI OK (${stages_to_run[*]})"

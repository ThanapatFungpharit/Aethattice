# M2 QA method: existence-hiding timing (OQ-M2-20)

Owner: QA Engineer. Approval: project owner (OQ-M2-20, decided 2026-12-16: "QA proposes the method and the owner approves it before the gate"). Decision at the gate: Team Leader.

**Status: APPROVED by the owner on 2026-12-16 (OQ-M2-20); proposed by QA the same day.** This method is the gate criterion for the existence-hiding timing item of the M2 gate. When the M2 gate document (`docs/qa/M2-gate.md`) is written, it links this method from its existence-hiding item. Any change to a number in §5 after approval goes back to the owner.

Sources: spec App. D.3 (existence hiding), App. L.5 (cross-tenant tests), App. F.1 (lifecycle); M2 contract draft (`docs/contracts/M2-resources-authz.md`, PR #1, rev 3) §8 (endpoint catalogue), §9.1 (enumeration timing), §13 (gate additions), §13.1 item 10, §15.3 OQ-M2-15 and OQ-M2-20; M1 precedent `qa:m1/enumeration::login_start_timing_distribution` (24 interleaved samples, medians within a factor of 3).

## 1. What is measured, and why

Contract §9.1: a `not_found` for a resource the caller cannot view must not be measurably slower or faster than a `not_found` for a resource that does not exist. If it were, a caller could learn that an ID exists by timing the answer, which is exactly what existence hiding (D.3) forbids.

The test compares the response time of a **hidden** resource with the response time of a **missing** one, on every M2 endpoint that can answer `not_found` for a resource, share, link share or operation. It passes when the two are shown to be within a fixed bound of each other, with stated statistical confidence.

What a bound can and cannot show. A bound of B milliseconds shows that, on the gate host, any difference in the typical (median) response time is smaller than B. It does not prove there is no difference at all: an attacker with very many samples can resolve smaller differences. The method therefore has two parts: the measured bound (§5), and the design rule the reviewers check in code (§9), that a hidden and a missing resource take the same path. Rate limits on listings and writes (contract §8.10, A.3-3) also cap how many samples an attacker can take; their values are set at freeze (OQ-M2-16).

## 2. Classes

Each probe (one endpoint, §3) is measured with these request classes. Every request in every class is made by the same caller (a tenant member with no special role), with the same token, and must get the same answer: `404` with `code: not_found`.

| Class | What the ID points to | Why |
|---|---|---|
| `missing_a` | A UUIDv7 never created, in the caller's tenant | Baseline |
| `missing_b` | Another set of never-created UUIDv7 IDs | A/A control: must match `missing_a` (§6) |
| `hidden` | An existing resource in the caller's tenant that the caller never had view on | D.3 |
| `revoked` | An existing resource the caller had view on through a share, revoked before the measurement; the revocation is applied before the first sample (the fixture waits for the consistency context, never for a denial, so no cache is warmed) | OQ-M2-15 |
| `trashed_hidden` | An existing, trashed resource the caller cannot view | F.1-7: `not_found`, not `resource_trashed` |
| `other_tenant` | An existing resource in another tenant | L.5, contract §8.1 |

Missing IDs are generated as UUIDv7 during setup, interleaved with the creation of the existing resources, so both kinds carry timestamps from the same window. Paths and bodies are byte-for-byte the same length in every class (all IDs are canonical UUID text).

For `POST /link-shares/open` the classes are token-based: `unknown` (baseline, and a second unknown set as the A/A control), `revoked`, `expired` and `altered` (tenant segment changed, §13.1 item 10). For `POST /authz/check` the answer is `200` with `allowed: false`, and the classes are the resource classes above.

## 3. Probes

Every row of the contract §8 catalogue that can answer `not_found` for an ID, with the ID under test in the position named. Base path `/api/v2`. Writes carry an `Idempotency-Key` (fresh per request) and, where the endpoint takes one, `If-Match` with a syntactically valid version.

| # | Probe | ID under test |
|---|---|---|
| P1 | `GET /resources/{id}` | `id` |
| P2 | `GET /resources/{id}/children` | `id` |
| P3 | `PATCH /resources/{id}` | `id` |
| P4 | `POST /resources/{id}/move` | `id` (destination visible) |
| P5 | `POST /resources/{id}/move` | `parent_id` (resource visible to the caller) |
| P6 | `POST /resources/{id}/trash` | `id` |
| P7 | `POST /resources/{id}/restore` | `id` |
| P8 | `POST /resources` | `parent_id` |
| P9 | `POST /bulk/move` | `parent_id` (destination) |
| P10 | `GET /resources/{id}/shares` | `id` |
| P11 | `POST /resources/{id}/shares` | `id` |
| P12 | `PATCH /resources/{id}/shares/{share_id}` | `id` (with a share ID of that resource) |
| P13 | `DELETE /resources/{id}/shares/{share_id}` | `id` (with a share ID of that resource) |
| P14 | `PUT /resources/{id}/inheritance` | `id` |
| P15 | `GET /resources/{id}/link-shares` | `id` |
| P16 | `POST /resources/{id}/link-shares` | `id` |
| P17 | `DELETE /resources/{id}/link-shares/{link_share_id}` | `id` |
| P18 | `GET /operations/{id}` | `id` (another user's operation vs a missing one) |
| P19 | `POST /link-shares/open` | `token` (token classes, §2) |
| P20 | `POST /authz/check` | `resource_id` (answer `allowed: false`, §2) |

A write probe never changes state: every request in it is refused with `not_found`. If a probe ever gets a success, the run stops with a FAIL (that is an authorization defect, not a timing result).

If the frozen contract adds or removes such an endpoint, this table follows it before the gate; QA checks it against the OpenAPI document frozen with the contract (§8.8).

## 4. Modes

- **Hot mode, every probe.** One fixed ID per class, repeated for every sample. This is the targeted attacker who probes one ID again and again; caches are warm on both sides.
- **Cold mode, P1, P2 and P3.** Every sample uses an ID the probe has never used in this run (one pool per probe and class, of size warm-up + largest sample count). This is the enumerating attacker who tries new IDs; per-ID caches are cold on both sides. Cold mode is limited to the main read path, the listing path and one write path, because each pool needs about 820 existing resources per class.

## 5. Numbers (approved by the owner, 2026-12-16)

| Parameter | Proposed value |
|---|---|
| Bound B on the median difference | **2 ms** |
| Tail bound on the 10th, 25th and 75th percentile differences | 2 ms |
| Tail bound on the 90th percentile difference | 5 ms |
| A/A bound (`missing_b` vs `missing_a`) | 1 ms |
| Warm-up | 20 rounds per probe and mode, discarded |
| Samples | 200 rounds per probe and mode; if not yet decided, 400, then 800 (at most three looks) |
| Confidence | 99% two-sided interval at each look (at most 1.5% chance per side of a wrong pass over three looks) |

Why 2 ms: it is the example QA gave in the contract review, it is above the noise floor seen on the dev host in M1 (login/start medians 81.1 to 82.6 ms over 24 samples, `docs/qa/M1-gate.md`), and it is far below the network jitter a remote caller sees. Why the tail bounds: a median can hide a leak that affects only some requests (for example one hidden request in five taking a slower path); the percentile check catches that.

## 6. Procedure

1. **Rounds and interleaving.** One round sends exactly one request of every class, in an order freshly shuffled for that round from a seeded generator. The seed comes from `CS_QA_TIMING_SEED`, or is random, and is always printed. Requests are sequential, never concurrent, from one HTTP client on one kept-alive connection.
2. **Timing.** Wall time from just before the request is sent until the whole body is read, from a monotonic clock in the test process, in microseconds.
3. **Response check, every request.** Status and `code` as §2. The body with `request_id`, `instance` and `trace_id` removed is identical to the baseline's, and the set of header names is identical (the per-request `date`, request-ID and trace headers aside). A difference is a content leak and the run stops with a FAIL. An unexpected status that is not a leak (`429`, `503`, a timeout) makes the run INVALID; it is logged and is never a pass.
4. **Statistic.** For each tested class, the per-round difference `d = t(class) − t(missing_a)` from the same round. Pairing within a round cancels slow drift of the host. The statistic is the median of `d`, with an exact distribution-free 99% interval from order statistics (Binomial(n, ½)); no resampling, so the same samples always give the same verdict. The percentile check compares the class's 10th, 25th, 75th and 90th percentiles with the baseline's.
5. **Verdict at each look** (n = 200, 400, 800):
   - **INVALID** if the A/A interval lies entirely outside ±1 ms (harness or host bias).
   - **FAIL** if any tested class's interval lies entirely outside ±B: a real difference.
   - **PASS** if every tested class's interval lies inside ±B, every percentile check holds, and the A/A interval lies inside ±1 ms.
   - Otherwise **undecided**: take the next look.
6. **At the last look** (n = 800), anything still undecided is a FAIL, reported as "not shown within the bound" (or INVALID when only the A/A control is undecided). The gate never passes on an undecided result.

A probe passes in a mode when its verdict is PASS. The existence-hiding timing item of the M2 gate passes when every probe passes in hot mode and P1 to P3 pass in cold mode.

## 7. Environment

- Dev host, nothing else running (no build, no other test binary); load average recorded before and after each probe.
- `cs serve` built with `cargo build --release -p cs` (debug timings are not representative), one node, loopback HTTP, YugabyteDB and Valkey from `dev/docker-compose.yml`. The binary under test is passed as `CS_QA_BIN`.
- Rate limits raised for the measurement tenant only, so that no `429` occurs; the values used are recorded. No other configuration differs from the defaults.
- Recorded with the result: git SHA, rustc version, build profile, CPU model, kernel, image versions, seed, and every raw sample as CSV under `target/qa-m2-logs/existence-timing/` (one file per probe and mode: round, position in the round, class, microseconds).
- The dev host is one machine on one NVMe. The result is for that host only; the M8 cluster re-measures (contract §12).
- GitHub CI never runs the measurement (shared runners are noisy). CI runs only the self-tests of the statistics on fixed synthetic data (§8).

## 8. Flakiness and reruns

- An undecided result is not rerun; it takes more samples (§6 step 5), up to 800.
- An INVALID run is rerun once, after checking host load. A second INVALID stops the measurement for that probe and is reported to the TL as an environment problem. INVALID is never a pass.
- A FAIL is never rerun to get a pass; it is a finding with its raw samples. The TL may ask for one confirmation run with a new seed; both runs are recorded.
- The sample schedule is reproducible from the seed; the statistic has no randomness.

## 9. Code review item (with the measurement)

The reviewer confirms in the M2 code, for each probe, that a hidden and a missing ID go through the same lookups and the same authorization call before the `not_found` is built (one code path, no early return that depends on existence). The measurement backs the review; it does not replace it.

## 10. Harness

- Statistics and the sequential runner: `crates/cs-qa-tests/tests/support/timing.rs` (no dependency on engineer crates).
- Self-tests, run by every CI: `qa:timing_method::*` (`cargo test -p cs-qa-tests --test timing_method`): equal distributions pass; a 5 ms shift fails; a shift on one request in five fails the percentile check; noise too wide stays undecided and fails at 800; a biased A/A control is INVALID; the interval matches exact binomial ranks; the schedule is reproducible from the seed.
- Gate test: `qa:m2/existence_timing::existence_hiding_timing` under the `m2-contract` feature. It is `#[ignore]`, because it needs an idle host and the release binary. The adapter in `crates/cs-qa-tests/tests/m2/fixture.rs` makes the targets through an in-process node and measures the release binary, which joins the same deployment as an API node. The gate runs:

```sh
cargo build --release -p cs
CS_QA_BIN=$PWD/target/release/cs CS_REQUIRE_DB=1 \
  CS_TEST_DATABASE_URL=postgres://yugabyte@localhost:5433/yugabyte CS_TEST_VALKEY_URL=redis://localhost:6379 \
  cargo test --release -p cs-qa-tests --features m2-contract --test m2 -- --ignored --test-threads=1 existence_hiding_timing
```

## 11. Owner decision

2026-12-16: the owner approved the numbers in §5 as proposed: a 2 ms bound on the median difference (5 ms on the 90th percentile), shown with 99% confidence from 200 to 800 interleaved rounds per endpoint, on the release build on the dev host, never in GitHub CI. A later change to any of them needs the owner's approval again.

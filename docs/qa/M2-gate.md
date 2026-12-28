# M2 QA Gate — Resources, authorization and sharing

Owner: QA Engineer. Decision: Team Leader. Sources: spec §2.6, §4, §6, §7.6, §18.3, §19, App. C, D, F.1, H.2, L.5, L.6; docs/SPEC_ERRATA.md (C1–C19); docs/contracts/M2-resources-authz.md (FROZEN rev 36, in particular §13 and §13.1); docs/IMPLEMENTATION_PLAN.md §5 (M2); docs/qa/M2-test-plan.md; docs/qa/M2-existence-timing.md.

**State of this document: draft, 2026-12-27. The functional suites, CI and the browser test have passed on the slice branches. The gate itself has not been run: the measurements of §4, the repetitions of §6 and the decisions of §5 are open.** §9 holds what has a result. Everything else is marked "not run".

The gate passes only when every item marked **[blocking]** passes on the merged branch `milestone/m2-resources-authz`. Items are run in order, on a clean checkout, all on the same commit, and recorded in §9.

What does not count as evidence for this gate:
- a number from a debug build, or from a sample smaller than §4 asks for;
- a pass on an older commit than the one the gate runs on;
- a log that ends before its last test.

---

## 1. Preconditions

```sh
git checkout milestone/m2-resources-authz && git status --short   # empty
docker compose -f dev/docker-compose.yml up -d                    # YugabyteDB :5433, Valkey :6379
export CS_REQUIRE_DB=1 CS_TEST_DATABASE_URL=postgres://yugabyte@localhost:5433/yugabyte
export CS_TEST_VALKEY_URL=redis://localhost:6379
export CARGO_BUILD_JOBS=2                                          # memory-constrained dev host
cargo build --release -p cs                                        # for the timing run, §4.2
```

The dev host has one NVMe, which is one failure domain. No durability claim is made or tested. All processes run on this host, so no number contains a network between hosts (contract §12).

For §4 the host is on mains power and idle: on battery its CPU can drop to 399 MHz. Each measurement records the load average before and after.

## 2. CI [blocking]

`scripts/ci.sh --with-db --with-qa`, run by QA, must print `CI OK`. It covers fmt, clippy, the unit and database tests of the workspace, e2e, the QA suite, web and trace-lint. The wasm stage is skipped where `wasm-bindgen` 0.2.130 is missing, as on the dev host. GitHub Actions enforces it, so GitHub Actions must pass on the final commit too.

## 3. Independent QA suite [blocking]

### 3.1 Self-check

```sh
cargo clippy -p cs-qa-tests --features m2-contract --tests -- -D warnings
```

### 3.2 Run

```sh
cargo test -p cs-qa-tests --features m2-contract --no-fail-fast -- --test-threads=2
```

`m2-contract` implies `m1-contract` and `m0-contract`, so this also repeats the suites of the earlier gates. The M2 suite is one binary, `--test m2`, with 98 tests: 83 functional ones (two since G-18), and 15 that are ignored here and run in §4. 24 of them, and 5 in the suite of M0, were written on 2026-12-24 and first run on 2026-12-27. `clocks::*` starts the `cs` binary, so `cargo build -p cs` comes first.

### 3.3 Contract §13, point by point

"Last pass" is the newest commit on which every functional test of the row passed: `725523f` is contract rev 31. It was a debug build and is not the gate commit. Tests of the engineers are listed in docs/qa/M2-test-plan.md §1 and §2, and here only where QA has none.

| Point | Tests (`qa:m2/`) | Last pass |
|---|---|---|
| Cross-tenant suite | `cross_tenant::nothing_of_another_tenant_can_be_told_from_nothing`, `::tokens_work_only_where_they_were_issued_for`, `::an_idempotency_key_belongs_to_its_principal` | 725523f |
| Existence hiding, answers | `existence::a_hidden_resource_is_a_missing_one`, `::who_sees_a_resource_learns_what_is_wrong` | 725523f |
| Existence hiding, timing | `existence_timing::existence_hiding_timing` (§4.2) | not run |
| Revocation bound, 11 types | `revocation::revocations_of_resources_reach_every_node_in_time`, `::what_expires_is_refused_in_time`, `::revocations_of_identities_reach_every_node_in_time` | with 5 samples: 725523f; with 100 (§4.1): not run |
| Unauthorized writes, §4.5 | `revocation::no_write_commits_after_the_revocation`, `::no_write_begins_after_an_identity_revocation_and_succeeds`, `::an_old_projection_lets_no_write_through` | 725523f |
| Stale fail-closed | `stale::a_node_that_cannot_prove_it_is_current_refuses` (also `/readyz`), `::an_idle_tenant_is_not_served_from_before_a_stuck_revocation`, `::a_read_waits_for_the_disabling_it_names` | 725523f |
| Sequencer takeover | `stale::a_takeover_makes_no_node_stale_and_loses_nothing` | 725523f |
| Listing guarantees | `listing::stable_entries_are_listed_once_while_others_change`, `::listings_are_exact_while_the_layout_changes`, `::a_listing_follows_its_folder_and_its_reader` | 725523f |
| Freshness-sampling load | `load::sampling_and_activity_stay_within_their_budgets` (§4.3) | not run |
| Outbox activity churn | the same test (§4.3) | not run |
| Provisional policy values | §5 | not run |
| Hot spot, row 26-3 | `load::one_folder_against_many` (§4.4) | not run |
| Saga fault injection | `crash::*`; the sagas and points are in docs/qa/M2-test-plan.md §3 | 725523f |
| Log scan | `logscan::*`, and `World::finish` at the end of every test | 725523f |
| Carry-over from M1 | §6 | not run |

Not named in §13, but needed by rows of the matrix:

| Point | Tests (`qa:m2/`) | Last pass |
|---|---|---|
| Valkey lost and back (8.2-2, 18.5-1) | `valkey::decisions_stay_right_while_valkey_goes_and_comes_back`, `::rate_limits_hold_without_valkey`, `::callers_do_not_queue_for_a_silent_valkey` | 725523f |
| Clock uncertainty at the api (L.6-4) | `clocks::a_node_whose_clock_is_behind_refuses_in_time`, `::a_node_whose_clock_is_ahead_refuses_in_time` | 725523f |
| Metrics of §8.10, reasons of refused tokens (25.2-4) | `metering::every_metric_of_the_contract_is_emitted`, `::a_refused_access_token_counts_once_under_its_reason` | 725523f |
| A signal for each late revocation (I.3-2) | `metering::each_revocation_after_the_bound_is_an_incident` | 725523f |
| Attempts at a link password go back to their window (M1 rev 21) | `valkey::an_attempt_goes_back_to_its_own_window` | 725523f |
| Events of every change (4.6-1) | `events::every_change_of_access_tells_its_event`, `::every_change_of_a_resource_tells_its_event` | 725523f |

Rules added after the freeze (rev 23 to 28, including the owner decisions N10 and N12): `creators::*` (8 tests) and `rules::*` (14 tests), last pass 725523f. What each covers is in docs/qa/M2-test-plan.md §7 and §8.

### 3.4 Contract §13.1, number by number

| No. | Tests (`qa:m2/` unless `eng:`) | Last pass |
|---|---|---|
| 1, 14 | `revocation::no_write_commits_after_the_revocation`, `::an_old_projection_lets_no_write_through` | 725523f |
| 2 | `stale::a_node_that_cannot_prove_it_is_current_refuses` | 725523f |
| 3 | `stale::a_takeover_makes_no_node_stale_and_loses_nothing`, `::a_node_that_cannot_prove_it_is_current_refuses` (the old writer) | 725523f |
| 4 | `cross_tenant::tokens_work_only_where_they_were_issued_for` | 725523f |
| 5 | `hierarchy::crossing_moves_never_make_a_cycle`; depth 256 over HTTP: `load::nothing_gets_deeper_than_the_limit` (§4.6) | 725523f; depth: not run |
| 6 | `load::mass_revocation_beside_another_tenant` (§4.4) | not run |
| 7 | `stale::a_takeover_works_at_the_shortest_staleness` (h = 100 ms), `::a_takeover_works_with_the_slowest_heartbeat` (h = 450 ms) | 725523f |
| 8 | `reconcile::a_wrong_projection_ends_with_the_next_pass`, `::a_range_of_the_journal_with_a_loss_is_not_served` | 725523f |
| 9 | `sharing::administration_needs_a_fresh_authentication` | 725523f |
| 10 | `sharing::links_open_only_for_whom_they_are`, `::opening_links_is_limited_for_each_source`, `cross_tenant::tokens_work_only_where_they_were_issued_for` | 725523f |
| 11, 25, 26 | `hierarchy::what_the_trash_refuses` | 725523f |
| 12 | `listing::a_page_ends_at_the_scan_budget` | 725523f |
| 13 | `sharing::guests_and_policies` | 725523f |
| 15 | `revocation::what_expires_is_refused_in_time` | 725523f |
| 16, 22 | `qa:config::revocation_staleness_s_range_enforced`, `::timings_that_cannot_keep_the_bound_are_refused_by_name`; eng: `cli::check_config_names_the_failing_timing_inequality` | 725523f; eng: 0debc9e |
| 17 | `load::sampling_and_activity_stay_within_their_budgets` (§4.3) | not run |
| 18 | `hierarchy::edits_of_a_folder_do_not_notice_what_is_created_below` | 725523f |
| 19 | `sharing::links_open_only_for_whom_they_are`, `creators::a_link_token_ends_with_the_session_it_was_opened_in`, `revocation::a_link_ends_with_the_session_that_opened_it` (the decision alone) | 725523f |
| 20, 21 | `activity::a_late_delete_hides_no_new_event`, `::events_from_before_the_upgrade_are_found`; eng: `updater::old_events_are_found_and_a_late_delete_loses_nothing` | 725523f; eng: 0debc9e |
| 23 | `revocation::an_old_projection_lets_no_write_through`, `stale::a_read_waits_for_the_disabling_it_names` | 725523f |
| 24 | `hierarchy::no_move_commits_after_the_policy_forbids_it` | 725523f |
| 27 | `listing::listings_are_exact_while_the_layout_changes`, `crash::a_rebucket_survives_a_crash_after_every_step` | 725523f |
| 28 | `cross_tenant::an_idempotency_key_belongs_to_its_principal` | 725523f |
| 29 | `crash::a_refused_creation_keeps_its_problem_through_crashes` | 725523f |
| 30, 31 | `crash::a_repeated_creation_gets_the_first_answer` | 725523f |
| 32 | `order::of_two_errors_the_first_in_the_order_is_returned`, `existence::who_sees_a_resource_learns_what_is_wrong`; eng: `hierarchy::errors_are_reported_in_the_order_of_the_contract` | 725523f; eng: 0debc9e |
| 33 | `listing::each_trigger_is_reported_once_in_a_window`, `::a_full_folder_gets_more_buckets_by_itself`; eng: `hierarchy::entries_follow_the_bucket_layout_and_full_folders_are_reported_once_per_window` | 725523f; eng: 0debc9e |
| M0 additions | `qa:outbox::an_activity_row_commits_with_its_event_or_not_at_all`, `::an_append_beside_a_delete_never_leaves_an_event_without_a_row`, `::a_late_delete_removes_nothing_new`, `::the_activity_poll_reads_its_index`; eng: four tests in `crates/cs-db/tests/db.rs` | 725523f; eng: 0debc9e |

## 4. Measurements [blocking]

All with release builds, one test thread, and nothing else running. Numbers go to `target/qa-m2-logs/measurements.txt` and from there into §9. A missed bound is a finding. The test is not tuned to meet it, and an undecided result is not a pass.

### 4.1 Revocation bound

```sh
CS_QA_REVOCATIONS=100 cargo test --release -p cs-qa-tests --features m2-contract --test m2 -- \
  --test-threads=1 revocation::
```

100 samples of each of the 11 types. Delivery, application and denial are recorded separately. Pass: 99 % of the denials within 2 s, all within S = 2 s; no write decided on the old state after a revocation that comes from resources, and none decided after the commit of one that comes from identity. The window D_w of the latter is recorded.

### 4.2 Existence-hiding timing

docs/qa/M2-existence-timing.md §10, against `target/release/cs`. Pass, for hidden against missing and with 99 % confidence from 200 to 800 rounds: at most 2 ms between the medians and the 10th, 25th and 75th percentiles, at most 5 ms between the 90th (approved by the owner, 2026-12-16).

### 4.3 to 4.8 Load

```sh
cargo test --release -p cs-qa-tests --features m2-contract --test m2 -- --ignored --test-threads=1 load::
```

| No. | Test | Load | Budget (set by the TL, 2026-12-23) |
|---|---|---|---|
| 4.3 | `load::sampling_and_activity_stay_within_their_budgets`, sampling | 200 active tenants on one `api` process | query p99 ≤ 100 ms, **and** ≤ 5 % of a database core or ≤ 10 queries/s per process |
| 4.3 | the same test, activity poll | sustained writes together with the sampling load | shard poll p99 ≤ 100 ms |
| 4.4 | `load::one_folder_against_many` | 16 writers into one folder, then into 16, with renames and deeper folders beside them | insert p99 of one folder ≤ 5 × that of the spread load; no wait for a single row above half of the one-folder p99 |
| 4.4 | `load::changes_of_a_busy_folder` | 20 revocations of shares of a folder while 16 writers create files in it | none; the numbers go to G-22 |
| 4.4 | `load::the_projection_beside_many_writers` | 4, 8 and 16 writers in one tenant | none; the numbers go to G-19 |
| 4.4 | `load::mass_revocation_beside_another_tenant` | 400 shares revoked in one tenant while another one writes | write p99 of the other tenant ≤ 5 × its p99 alone (the bound of row 26-3, confirmed by the TL, 2026-12-24) |
| 4.5 | `load::latencies`, `load::decisions::a_cached_check_alone` | one client: creations, first and repeated reads, pages of 100, renames, moves, shares, role changes, revocations; 10,000 cached checks, one and eight at a time | none in M2: the App. H.2 rows ask for labelled numbers of the dev host. The targets belong to M8 |
| 4.6 | `load::waiting_for_a_stuck_tenant_beside_another_one`, `load::nothing_gets_deeper_than_the_limit` | 200 clients waiting for a stuck tenant; 256 levels | functional assertions in the tests |
| 4.7 | `load::decisions::size_and_cost_of_consistency_tokens`, `::cache_hits_with_and_without_revocations`, `::checks_through_large_nested_groups` | tokens after 1 to 100 writes, inline and as a handle; 0, 1 and 5 revocations a second; groups of up to 8,000 members and 16 levels | none: evidence for risk R2 (row 26-6), as numbers of the dev host |
| 4.8 | `load::folders::a_folder_up_to_the_bucketing_threshold`, `::a_page_that_uses_its_scan_budget` | up to 100,000 entries in one folder, before and after the change to 64 buckets, then one pass of the projection reconciler; pages that find nothing in 1,000 entries | none: evidence for §5 |

Limits of these measurements:
- 4.7 and 4.8 copy resources and group members with SQL, because so many requests would take hours. The projection reconciler then has to find no difference, or the test fails.
- 4.8 should take less than 15 minutes; this is an estimate. `CS_QA_ENTRIES` makes it smaller.
- Row waits are read from `pg_locks` every 50 ms. A wait can be up to 50 ms longer than recorded, and a shorter one can be missed.
- The share of a database core comes from the CPU of the whole database container, less that of the same requests from one tenant. If two idle phases differ by 0.025 cores or more, the test uses the rate of queries instead.

## 5. Provisional policy values, `N8` [blocking]

Contract §13: "each is confirmed or changed by erratum with the measurement behind it". The values and ranges are in docs/SPEC_ERRATA.md, C13. All are still provisional. The space move policy is not among them (approved by the owner, 2026-12-20).

| Values | Measurement behind them | Result | Confirmed |
|---|---|---|---|
| Heartbeat interval h 250 ms, publish budget p 200 ms, poll interval q 100 ms, sampling interval H 500 ms (owner, 2026-12-28; G-23), lag bound L_p S/2 | §4.1 (delivery, application), §4.3 (cost of the sampling) | not run | open |
| Takeover delay T_t (h + p + q + m), margin m 100 ms, start budget c 100 ms | `stale::a_takeover_*`: time from the kill to the next writer | no number that counts (debug build, 3 takeovers) | open |
| Write deadline D_w min(1 s, S/2) | §4.1 (window of the writes after an identity revocation), §4.5 (write latency) | not run | open |
| Folder size sub-rows K 16; write-rate threshold 1,000 inserts/s over 10 s; B_new cap 64 | §4.4 | not run | open |
| Bucketing threshold 100,000 entries | §4.8 | not run | proposal: keep, if pages and creations in one bucket are not more than twice as slow at 100,000 entries as at 1,000; else the largest measured size that is not |
| Page size 100, scan budget 1,000 | §4.5 (page of 100), §4.8 (page that uses its whole scan budget) | not run | proposal: keep both, if a page that finds nothing in 1,000 entries stays within 80 ms at p99, the target of App. H.2 for a page |
| Context inline limit 2 KiB | §4.7 | not run | proposal: keep, if the token of a long chain of writes fits. A tenant has 16 outbox partitions in each of two domains, so a vector has at most 32 components in M2 |
| Projection wait budget 1 s | §4.1 (application time) | not run | open |
| Share and link expiry period 1 s | §4.1 (share and link expiry) | not run | open |
| Projection reconciler pass 24 h | §4.8 | not run | proposal: keep. The test gives the number of resources that fit into the half of the period a pass may use; that number goes into the operations guide |

No measurement can confirm the values below: they are choices, not limits of the system. QA proposed to keep each of them, for the reason given. **The owner confirmed all of them on 2026-12-27.**

| Value | Reason to keep it |
|---|---|
| Writes: 600 per minute per caller, 6,000 per tenant | Ten a second is more than a person makes, and a script is slowed, not stopped. One caller cannot use up the limit of the tenant |
| Listings: 1,200 per minute per caller, 12,000 per tenant | 20 pages a second at 100 entries read a folder of 100,000 entries in under a minute |
| Link open: 30 per minute per source | The token has 128 random bits, so the limit is not what stops guessing. It limits load, and still lets an office behind one address open links |
| Link password: 10 attempts per 15 minutes, per link and per source | At most 960 guesses a day for a link. Only who has the token can use up the attempts of others |
| Cursor lifetime 1 h | Every page checks access again, so a longer life is no risk. A shorter one makes a person who comes back start the list again |
| `listing-cursor` key rotation 30 days | A leaked key shows positions in lists and gives no access. The period is far above the longest cursor lifetime of 24 h |
| Context and handle lifetime 10 min | After S the projection has everything that a context names, or the tenant is refused. The rest is reserve for slow clients |
| Link access token 15 min | A revocation ends access within S whatever the lifetime is. It only sets how often a client opens the link again |
| Revocation records 24 h | A consumer that is away for longer starts again as after a restart, and allows nothing until it is current (contract §2.5). The floor of the recovery window is checked from M8 |
| Trash 30 days | The spec's own default (§4.4). Nothing is removed before M3 |
| External sharing and link sharing: `allow` | A tenant that forbids them does so with one request, and it takes effect for the next share. The other default would make sharing fail until an administrator acts. This is a question of product, not of QA. `deny` would be the safer default |

## 6. Carry-over from the M1 gate [blocking]

- **Repeatability (M1-gate §4).** The whole suite of §3.2 passes three times in a row on the gate commit. Afterwards no `qa_pool_*` database is non-empty or leased, and `pg_database` has gained no database apart from the pool.
- **CI run by QA (M1-gate §2).** This is §2 above.

## 7. Traceability [blocking]

`scripts/trace-lint.sh` is clean, and no M2 row is `in-progress` or `deferred(M2)`. A row with a failing test is not `tested`. A row whose rest belongs to a later milestone is split, as the matrix convention asks. The open rows are in §9.2.

## 8. M3 contracts

**Not blocking, and nothing to review yet.** The scope of M3 is approved in docs/IMPLEMENTATION_PLAN.md. Starting M3 needs the owner's go-ahead after this gate, and no M3 contract exists. The gate line of the plan for M2 does not ask for one (TL, 2026-12-24, G-7). The M3 rows that came from splits of M2 rows are in docs/traceability.md, for whoever writes that contract.

---

## 9. Results

Dev host, one NVMe, one failure domain. "not run" means that there is no complete result, not that something failed.

| Item | Status | Evidence |
|---|---|---|
| 1 Preconditions | not run | — |
| 2 CI | passed on the pull request, not on the gate commit | **GitHub Actions, PR #15, 5be7289 (rev 33), 2026-12-27: all four jobs passed**, with rustc 1.99.1: fmt, clippy, unit, wasm, web, trace-lint; e2e; database tests; the QA suite with M2 83 passed, 0 failed, 13 ignored (51 min for the job). Also on 8aa1a33 (rev 32) |
| 3.1 Self-check | passed | 725523f, as part of the QA stage |
| 3.2 QA suite, M2 | passed, not on the gate commit | **725523f** (rev 31), debug build, 2 threads, 2026-12-27, run by the TL: **81 passed, 0 failed**, 13 ignored (§4), 4,451 s |
| 3.2 QA suite, M0 and M1 | passed, not on the gate commit | 725523f. `readiness` failed 2 of 5 because the database was full (G-14), and passed 5 of 5 on the same commit after old test databases were removed |
| 3.2 The 29 tests of 2026-12-24 | passed | In the two runs above. In their first run on 59d5b0a, 12 of 18 passed: one fault of the product (G-15), three mistakes in tests, two time limits missed under load |
| Browser, row 6.5-5 | passed | e4b1303, headless Firefox against the server: 26 of 26 |
| 4.1 Revocation bound, 100 samples | not run | Debug runs with 5 samples exist. They are not evidence |
| 4.2 Existence-hiding timing | not run | — |
| 4.3 Sampling and activity poll | not run | — |
| 4.4 Hot spot, mass revocation | not run | — |
| 4.5 Latencies | not run | — |
| 4.6 Stuck tenant, depth | not run | — |
| 4.7 Evidence for row 26-6 | not run | — |
| 4.8 Folder at the threshold, scan budget, reconciler pass | not run | — |
| 5 Provisional values | in part | The values that no measurement can confirm are confirmed by the owner (2026-12-27); the others wait for §4 |
| 6 Repeatability ×3 | not run | — |
| 6 CI run by QA | not run | — |
| 7 Traceability | not passed | trace-lint clean; open rows in §9.2 |
| 8 M3 contracts | not blocking | There is none yet |

### 9.1 Points of §13 and §13.1 without a complete test

| Point | What is missing |
|---|---|
| §13.1 no. 8, "stops serving that range" | The test reads the journal through the crate. M2 has no endpoint that does |
| §13.1 no. 11 | The locks are set with SQL. M2 has no endpoint for them |
| §13.1 no. 32 | The last pair of errors, moving a space with a wrong version, has its case since the ruling on G-10 (§9.3) and passed on 725523f |
| §13 log scan | Covers the nodes in the test process, not the logs of the `cs` binary for M2 |
| §13 saga fault injection | The crash test of the rebucket has one batch. More only in the engineers' `batches.rs` |
| §8.10 revocation lag, "denial" | No server can see it (contract §8.10). §4.1 measures it from outside |

### 9.2 Open M2 rows

130 rows. The splits of docs/qa/M2-row-splits.md are applied (contract §12, rev 30). On 2026-12-27, 59 rows became `tested`: every test that they name was looked up in the logs of §9 and had passed. That covers all of the former groups C and D, and 6.5-5, 8.2-2, 18.5-1, 25.2-4 and I.3-2.

**A. The test exists; its gate run is missing (18).**

| Row | Missing for `tested` |
|---|---|
| 26-3, 4.3-2 | §4.4 |
| 4.3-3 | §4.4, and the threshold confirmed in §5 |
| 26-6 | §4.7 |
| H.2-1, H.2-2, H.2-3, H.2-4 | §4.5 |
| H.2-10, I.2-5, I.2-6, 6.6-18 | §4.1 |
| 6.6-1, 2.6-12, L.5-2 | §4.1 |
| B-12 | The recovery time from §4.1 on a release build |
| D.3-1 | §4.2 |
| L.6-4 | §4.1 |

6.1-1 was split by the owner's decision N13 and is `tested`; the rest is 6.1-13 (M5).

### 9.3 Findings

| ID | Finding | Needed |
|---|---|---|
| G-1 | There was no complete CI run on the code with the HTTP API | Closed for the pull request: GitHub Actions passed on 8aa1a33 and 5be7289. The merged commit needs its own run (§2) |
| G-2 | **`folder#viewer` subjects are neither implemented nor excepted.** Spec §6.1 and row 6.1-1 include them; `tuples.subject_kind` allows only `user`, `group` and `link` (contract §1.1) | Closed: moved to M5 as row 6.1-13 (owner, N13, 2026-12-27) |
| G-3 | §13.1 no. 7 was tested only with the fastest heartbeat | Closed: passed on 725523f |
| G-4 | §13.1 no. 6 had no bound | Confirmed by the TL and asserted; §4.4 not run |
| G-5 | H.2-1, half of H.2-3, most of 26-6, 25.2-4, the loss of Valkey and the clock part of L.6-4 had no test | The functional ones passed on 725523f; those of §4 are not run |
| G-6 | Provisional values without a measurement | Closed for the values that no measurement can confirm (owner, 2026-12-27). The others wait for §4 |
| G-7 | There is no M3 contract to review (§8) | Closed: not blocking (TL, 2026-12-24) |
| G-8 | **Callers queued for a Valkey that accepts connections and does not answer.** `Valkey::conn` in `crates/cs-identity/src/ratelimit.rs` held its lock while it connected, for up to 250 ms, so each request waited for all those before it | Fixed in 0770696 (M1 rev 21 §5): requests share one try, then the node counts locally for 1 s. A connection that falls silent still costs each request up to 250 ms, as intended by the TL. `valkey::callers_do_not_queue_for_a_silent_valkey` covers both and passed on 725523f |
| G-9 | **A right link password at the end of a window left one attempt too many in the next one.** `RateLimiter::forgive` computed the window when it gave the attempt back | Fixed in 0770696. `valkey::an_attempt_goes_back_to_its_own_window` passed on 725523f |
| G-10 | **Moving a space with a wrong version: §7.5 can be read two ways.** (a) The sentence on spaces gives the place in the order: "before any check of the destination", so after the version, and the answer is `precondition_failed`. (b) Such a request can never succeed, whatever the version, so the answer is `invalid_request`. The code does (a), also for restoring a space to a new parent: `relocate` in `crates/cs-resources/src/hierarchy.rs` runs after the version check | Closed: (a), contract §7.5 rev 31 (TL, 2026-12-24) |
| G-11 | **The first late revocation of a process may raise no alert** (found by reading). `cs_authz_revocation_violations_total` does not exist until the first violation and then begins at 1. A Prometheus rule on `increase()` or `rate()` sees no increase in that, and in a healthy cluster the first violation is the one that matters. The error log has it (contract §8.10: "any increase is an incident") | Fixed in rev 31: the counter exists with 0 from the start of the consumer; `metering::each_revocation_after_the_bound_is_an_incident` checks it |
| G-12 | `stale::a_read_waits_for_the_disabling_it_names` failed on 1889fd4: the token of a link that a disabled member had opened is refused with 401, and the test expected 503 | The test was outdated. Disabling a user ends their sessions, and since rev 28 the token of a link ends with the session it was opened in (contract §5.2). Corrected |
| G-13 | `stale::a_takeover_works_at_the_shortest_staleness` failed on 1889fd4: S = 1 s, 911 ms after a kill, 503 `revocation_stale`, while the process itself was not stale. The load average was about 14 | The test was too strict. A change that waits for the next writer makes its tenant stale within H + L_p, 600 ms here (contract §2.5 (e), rev 24), and a takeover may take up to 900 ms. The test now accepts a refusal of the tenant later than L_p after the kill, records how long it lasts, and still fails if a process becomes stale. **For the operations guide:** near S = 1 s, and in part at the defaults (H + L_p = 1,100 ms, takeover up to 1,250 ms), a crash of the writer can refuse tenants with fresh changes for a moment |
| G-14 | **The development database holds at most 1,245 tablets, and one checkout's e2e databases take about 125.** On 2026-12-27 the database stage and two readiness tests failed because of it | 12 databases of finished slices were removed. Each worktree adds a set, so the sets of removed worktrees have to go too |
| G-15 | **A resource in the trash was reported before errors that come first in §7.5** (rename, move, trash, restore, deletion of a link): the decision refused it before the version, the state and the cycle were checked | Fixed in 5c94cd9; `order::of_two_errors_the_first_in_the_order_is_returned` passed on 725523f |
| G-16 | The engineers' test of the shared permission cache failed under load: it expected entries that the server does not keep when Valkey takes longer than 20 ms (§4.4) | The test waits longer; the server keeps the 20 ms. Passed on 0debc9e |
| G-17 | Two tests failed in the first run on GitHub (PR #15, 2026-12-27), and then here on a quieter host. `creators::a_link_token_ends_with_the_session_it_was_opened_in` read without a context right after a revocation and expected a refusal; measured, the refusal came within 235 ms, and S allows 2 s. `crash::a_creation_survives_a_crash_after_every_step` expected a resource to be hidden after its pivot had committed | Mistakes of the tests, not of the product. The reads carry the context of the revocation, also at two more places, and the crash test asks whether the pivot has committed. Each passed three times in a row |
| G-18 | QA review of the HTTP layer, the reconcilers and the TL's corrections of tests, by reading (2026-12-27, 8aa1a33). No fault was hidden by a corrected test; the order of errors (G-15) is clean. Found: (a) **whoever opened a link could list the shares of the resource**, with subjects and messages; (b) a repeated share was refused after the step-up window or when its subject was gone, and a caller without `share` could tell whether a user ID exists; (c) a new link counted twice against the write limit; (d) sharing `core.tenant` was `permission_denied`, not `not_found`; (e) no test for the limits of writes and of a tenant. Not read: `wire.rs`, the internals of listings, most of the bulk move saga, the provisioning reconcilers | Fixed with contract rev 33. `sharing::links_open_only_for_whom_they_are`, `sharing::a_repeated_share_gets_the_first_answer`, `valkey::writes_are_limited_and_count_once` and a unit test of the limits; all passed on 5be7289 |
| G-19 | **The projection could not keep up with 8 people who write at once** (first run of the measurements, 2026-12-28, 0c20d5c, release build). The updater used about 15 round trips for each of the 16 source partitions of a tenant, also for one event, and applied about 130 events a second for the whole cluster. More than L_p behind, the tenant is refused, as §2.5 demands: 664 of the requests of 8 writers in 20 s, 2,101 with 16 writers | Fixed with contract rev 34 (events applied together). The same measurement on the final form: 0 refused with 4, 8 and 16 writers, at most 204, 223 and 689 ms behind (allowed: 1 s), 72, 86 and 92 files created a second. With 32 writers there were refusals (1,560) while no more files were created than with 16; measured once, before the last changes to the updater, on this one host with other programs running. M8 measures the cluster. `load::the_projection_beside_many_writers`, `cs-authz:updater::waiting_events_are_applied_together_in_their_order` |
| G-20 | Some measurements had never run against the HTTP API and were wrong themselves: two took the version of a new file to be 1, one asked for a page as large as the folder, two ran into rate limits, one counted the levels from 0, one asked for tokens from a request that gives none, the setup of the timing test did not wait for the projection, the scan for leaked secrets built an expression too large for the database, and the hot-spot test did not time its own deeper folders | Corrected; the measurements are repeated |
| G-21 | Existence timing, P12 hot: FAIL in the first run (0c20d5c; `revoked` 3.5 ms slower than a missing resource, 99% interval 2.3 to 6.3 ms). A burst of another program (8 cores) ran at that time and the median answer took 28.6 ms instead of 6 | The one confirmation run that §8 of the method allows, with a new seed (14649209024822880053), on 6e8eee9: all 23 probes pass, P12 too. **Both runs count as recorded.** P12 is the probe with the least room: a hidden resource answers about 1.0 ms later than a missing one (allowed: 2 ms), twice as much as on the others. The run on the gate commit decides |
| G-22 | **Taking back a share of a busy folder could take 16 s** (2026-12-28, release build). Writes into a folder lock its row shared, and while they follow each other without a gap, a change of the folder never gets its exclusive lock. With 16 writers, 20 revocations: median 124 ms, 95 % within 1.9 s, longest 16.3 s. The access goes on for that long, although S counts only from the commit. Renaming took 2 to 10 s. Creating a deeper folder, which raises `container_height` above it, had the same fault: up to 9.3 s | Fixed with contract rev 35 (§4.5, "Changes go first"). Afterwards: 20 revocations, longest 637 ms; renames, longest 280 ms; deeper folders at 80 to 130 levels, longest 2.1 s, with no wait for a row above half of the p99. `load::changes_of_a_busy_folder`, `load::one_folder_against_many`, `cs-authz:write::a_change_of_a_busy_folder_goes_first` |
| G-23 | **The sampling interval H = 100 ms misses the budget of 4.3.** Each tick is 4 queries for all tenants together. Counted with 200 active tenants (2026-12-28, release build): 566 ticks in 60 s, so 38 queries a second (allowed: 10), and about 0.13 of a core (allowed: 0.05). With H = 500 ms: 118 ticks, 7.9 queries a second, about 0.02 of a core. The CPU numbers are only a hint: two idle phases differed by 0.08. The test printed "kept" for both, because the database had dropped the counts of the phase it judged and it compared 0 queries; it now takes the most complete phase and fails if there is none | Decided by the owner, 2026-12-28: 500 ms (contract rev 36). The measurement is repeated on the gate commit. 500 ms is in the range of C13 (50 ms to 1 s) and keeps H + L_p ≤ S − q (1.5 s ≤ 1.9 s). A projection that hangs is then noticed after at most 1.5 s instead of 1.1 s; S stays 2 s |
| G-24 | QA review of the code of G-19, G-22 and G-23, by reading (2026-12-28, d8e85b4). No way was found to commit on an outdated decision or after D_w, and no event is lost, skipped or reordered. Found: (a) a partition that cannot be read failed the common read of its group in every cycle; (b) an admin write to identity gave way inside its own deadline and could fail for that; (c) the note of a change could outlive it by up to 3 s when the request was given up or ended while the note was being written, and leftovers of crashes were never deleted; (d) a row of revocations in one partition was applied one per cycle while other partitions were active; (e) the end of an expired share of a busy folder left no note and could wait behind the writers | Fixed, with contract rev 36. (c) `cs-authz:write::a_change_of_a_busy_folder_goes_first`; (d) measured by `load::mass_revocation_beside_another_tenant`. (a), (b) and (e) have no test of their own |

### 9.4 Recommendation

**Do not pass the M2 gate yet.** Every functional test has passed. Still to do: the measurements of §4 on an idle host with a release build; the measured values of §5, which the owner decides; then, on the merged commit, §2 by QA and on GitHub Actions, and the suite three times (§6).

### 9.5 Team Leader closure

Open.

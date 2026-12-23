# M2 QA Gate — Resources, authorization and sharing

Owner: QA Engineer. Decision: Team Leader. Sources: spec §2.6, §4, §6, §7.6, §18.3, §19, App. C, D, F.1, H.2, L.5, L.6; docs/SPEC_ERRATA.md (C1–C19); docs/contracts/M2-resources-authz.md (FROZEN rev 31, in particular §13 and §13.1); docs/IMPLEMENTATION_PLAN.md §5 (M2); docs/qa/M2-test-plan.md; docs/qa/M2-existence-timing.md.

**State of this document: draft, 2026-12-24. The gate has not been run.** §9 holds what has a result. Everything else is marked "not run".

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

`m2-contract` implies `m1-contract` and `m0-contract`, so this also repeats the suites of the earlier gates. The M2 suite is one binary, `--test m2`, with 94 tests: 81 functional ones, and 13 that are ignored here and run in §4. 24 of them, and 5 in the suite of M0, were written on 2026-12-24. They have passed clippy and have never been built or run. `clocks::*` starts the `cs` binary, so `cargo build -p cs` comes first.

### 3.3 Contract §13, point by point

"Last pass" is the newest commit on which every functional test of the row passed: `1889fd4` is contract rev 28. It was a debug build and is not the gate commit. Tests of the engineers are listed in docs/qa/M2-test-plan.md §1 and §2, and here only where QA has none.

| Point | Tests (`qa:m2/`) | Last pass |
|---|---|---|
| Cross-tenant suite | `cross_tenant::nothing_of_another_tenant_can_be_told_from_nothing`, `::tokens_work_only_where_they_were_issued_for`, `::an_idempotency_key_belongs_to_its_principal` | 1889fd4 |
| Existence hiding, answers | `existence::a_hidden_resource_is_a_missing_one`, `::who_sees_a_resource_learns_what_is_wrong` | 1889fd4 |
| Existence hiding, timing | `existence_timing::existence_hiding_timing` (§4.2) | not run |
| Revocation bound, 11 types | `revocation::revocations_of_resources_reach_every_node_in_time`, `::what_expires_is_refused_in_time`, `::revocations_of_identities_reach_every_node_in_time` | with 5 samples: 1889fd4; with 100 (§4.1): not run |
| Unauthorized writes, §4.5 | `revocation::no_write_commits_after_the_revocation`, `::no_write_begins_after_an_identity_revocation_and_succeeds`, `::an_old_projection_lets_no_write_through` | 1889fd4 |
| Stale fail-closed | `stale::a_node_that_cannot_prove_it_is_current_refuses` (also `/readyz`), `::an_idle_tenant_is_not_served_from_before_a_stuck_revocation`, `::a_read_waits_for_the_disabling_it_names` | 1889fd4; the last one failed there and is corrected (G-12): not run |
| Sequencer takeover | `stale::a_takeover_makes_no_node_stale_and_loses_nothing` | 1889fd4 |
| Listing guarantees | `listing::stable_entries_are_listed_once_while_others_change`, `::listings_are_exact_while_the_layout_changes`, `::a_listing_follows_its_folder_and_its_reader` | 1889fd4 |
| Freshness-sampling load | `load::sampling_and_activity_stay_within_their_budgets` (§4.3) | not run |
| Outbox activity churn | the same test (§4.3) | not run |
| Provisional policy values | §5 | not run |
| Hot spot, row 26-3 | `load::one_folder_against_many` (§4.4) | not run |
| Saga fault injection | `crash::*`; the sagas and points are in docs/qa/M2-test-plan.md §3 | 1889fd4 |
| Log scan | `logscan::*`, and `World::finish` at the end of every test | 1889fd4 |
| Carry-over from M1 | §6 | not run |

Not named in §13, but needed by rows of the matrix:

| Point | Tests (`qa:m2/`) | Last pass |
|---|---|---|
| Valkey lost and back (8.2-2, 18.5-1) | `valkey::decisions_stay_right_while_valkey_goes_and_comes_back`, `::rate_limits_hold_without_valkey`, `::callers_do_not_queue_for_a_silent_valkey` | not run |
| Clock uncertainty at the api (L.6-4) | `clocks::a_node_whose_clock_is_behind_refuses_in_time`, `::a_node_whose_clock_is_ahead_refuses_in_time` | not run |
| Metrics of §8.10, reasons of refused tokens (25.2-4) | `metering::every_metric_of_the_contract_is_emitted`, `::a_refused_access_token_counts_once_under_its_reason` | not run |
| A signal for each late revocation (I.3-2) | `metering::each_revocation_after_the_bound_is_an_incident` | not run |
| Attempts at a link password go back to their window (M1 rev 21) | `valkey::an_attempt_goes_back_to_its_own_window` | not run |
| Events of every change (4.6-1) | `events::every_change_of_access_tells_its_event`, `::every_change_of_a_resource_tells_its_event` | not run |

Rules added after the freeze (rev 23 to 28, including the owner decisions N10 and N12): `creators::*` (8 tests) and `rules::*` (14 tests), last pass 1889fd4. What each covers is in docs/qa/M2-test-plan.md §7 and §8.

### 3.4 Contract §13.1, number by number

| No. | Tests (`qa:m2/` unless `eng:`) | Last pass |
|---|---|---|
| 1, 14 | `revocation::no_write_commits_after_the_revocation`, `::an_old_projection_lets_no_write_through` | 1889fd4 |
| 2 | `stale::a_node_that_cannot_prove_it_is_current_refuses` | 1889fd4 |
| 3 | `stale::a_takeover_makes_no_node_stale_and_loses_nothing`, `::a_node_that_cannot_prove_it_is_current_refuses` (the old writer) | 1889fd4 |
| 4 | `cross_tenant::tokens_work_only_where_they_were_issued_for` | 1889fd4 |
| 5 | `hierarchy::crossing_moves_never_make_a_cycle`; depth 256 over HTTP: `load::nothing_gets_deeper_than_the_limit` (§4.6) | 1889fd4; depth: not run |
| 6 | `load::mass_revocation_beside_another_tenant` (§4.4) | not run |
| 7 | `stale::a_takeover_works_at_the_shortest_staleness` (h = 100 ms), `::a_takeover_works_with_the_slowest_heartbeat` (h = 450 ms) | first: failed on 1889fd4, corrected (G-13), not run; second: not run |
| 8 | `reconcile::a_wrong_projection_ends_with_the_next_pass`, `::a_range_of_the_journal_with_a_loss_is_not_served` | 1889fd4; second: not run |
| 9 | `sharing::administration_needs_a_fresh_authentication` | 1889fd4 |
| 10 | `sharing::links_open_only_for_whom_they_are`, `::opening_links_is_limited_for_each_source`, `cross_tenant::tokens_work_only_where_they_were_issued_for` | 1889fd4 |
| 11, 25, 26 | `hierarchy::what_the_trash_refuses` | 1889fd4; the case of an expired retention was added later: not run |
| 12 | `listing::a_page_ends_at_the_scan_budget` | 1889fd4 |
| 13 | `sharing::guests_and_policies` | 1889fd4 |
| 15 | `revocation::what_expires_is_refused_in_time` | 1889fd4 |
| 16, 22 | `qa:config::revocation_staleness_s_range_enforced`, `::timings_that_cannot_keep_the_bound_are_refused_by_name`; eng: `cli::check_config_names_the_failing_timing_inequality` | not run on rev 28; eng: 6eaad49 |
| 17 | `load::sampling_and_activity_stay_within_their_budgets` (§4.3) | not run |
| 18 | `hierarchy::edits_of_a_folder_do_not_notice_what_is_created_below` | 1889fd4 |
| 19 | `sharing::links_open_only_for_whom_they_are`, `creators::a_link_token_ends_with_the_session_it_was_opened_in`, `revocation::a_link_ends_with_the_session_that_opened_it` (the decision alone) | 1889fd4; third: not run |
| 20, 21 | `activity::a_late_delete_hides_no_new_event`, `::events_from_before_the_upgrade_are_found`; eng: `updater::old_events_are_found_and_a_late_delete_loses_nothing` | not run; eng: 6eaad49 |
| 23 | `revocation::an_old_projection_lets_no_write_through`, `stale::a_read_waits_for_the_disabling_it_names` | first: 1889fd4; second: not run since it was corrected (G-12) |
| 24 | `hierarchy::no_move_commits_after_the_policy_forbids_it` | 1889fd4 |
| 27 | `listing::listings_are_exact_while_the_layout_changes`, `crash::a_rebucket_survives_a_crash_after_every_step` | 1889fd4 |
| 28 | `cross_tenant::an_idempotency_key_belongs_to_its_principal` | 1889fd4 |
| 29 | `crash::a_refused_creation_keeps_its_problem_through_crashes` | 1889fd4 |
| 30, 31 | `crash::a_repeated_creation_gets_the_first_answer` | 1889fd4 |
| 32 | `order::of_two_errors_the_first_in_the_order_is_returned`, `existence::who_sees_a_resource_learns_what_is_wrong`; eng: `hierarchy::errors_are_reported_in_the_order_of_the_contract` | first: not run; 1889fd4; eng: 6eaad49 |
| 33 | `listing::each_trigger_is_reported_once_in_a_window`, `::a_full_folder_gets_more_buckets_by_itself`; eng: `hierarchy::entries_follow_the_bucket_layout_and_full_folders_are_reported_once_per_window` | first: not run; 1889fd4; eng: 6eaad49 |
| M0 additions | `qa:outbox::an_activity_row_commits_with_its_event_or_not_at_all`, `::an_append_beside_a_delete_never_leaves_an_event_without_a_row`, `::a_late_delete_removes_nothing_new`, `::the_activity_poll_reads_its_index`; eng: four tests in `crates/cs-db/tests/db.rs` | not run; eng: 6eaad49 |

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
| Heartbeat interval h 250 ms, publish budget p 200 ms, poll interval q 100 ms, sampling interval H 100 ms, lag bound L_p S/2 | §4.1 (delivery, application), §4.3 (cost of the sampling) | not run | open |
| Takeover delay T_t (h + p + q + m), margin m 100 ms, start budget c 100 ms | `stale::a_takeover_*`: time from the kill to the next writer | no number that counts (debug build, 3 takeovers) | open |
| Write deadline D_w min(1 s, S/2) | §4.1 (window of the writes after an identity revocation), §4.5 (write latency) | not run | open |
| Folder size sub-rows K 16; write-rate threshold 1,000 inserts/s over 10 s; B_new cap 64 | §4.4 | not run | open |
| Bucketing threshold 100,000 entries | §4.8 | not run | proposal: keep, if pages and creations in one bucket are not more than twice as slow at 100,000 entries as at 1,000; else the largest measured size that is not |
| Page size 100, scan budget 1,000 | §4.5 (page of 100), §4.8 (page that uses its whole scan budget) | not run | proposal: keep both, if a page that finds nothing in 1,000 entries stays within 80 ms at p99, the target of App. H.2 for a page |
| Context inline limit 2 KiB | §4.7 | not run | proposal: keep, if the token of a long chain of writes fits. A tenant has 16 outbox partitions in each of two domains, so a vector has at most 32 components in M2 |
| Projection wait budget 1 s | §4.1 (application time) | not run | open |
| Share and link expiry period 1 s | §4.1 (share and link expiry) | not run | open |
| Projection reconciler pass 24 h | §4.8 | not run | proposal: keep. The test gives the number of resources that fit into the half of the period a pass may use; that number goes into the operations guide |

No measurement can confirm the values below: they are choices, not limits of the system. QA proposes to keep each of them, for the reason given. The owner decides them together with the gate (G-6).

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
| 2 CI | not run | No run by QA, no GitHub Actions run, and no complete run since the HTTP API was committed, see §9.3, G-1 |
| 3.1 Self-check | not run on the gate commit | Clean with the tests of 2026-12-24 |
| 3.2 QA suite, M2 | in part | **1889fd4** (rev 28), debug build, 2 threads, 2026-12-23 23:54 to 2026-12-24 00:41, run by the TL: **61 passed, 2 failed**, 7 ignored, 2,861 s. Failed: `stale::a_read_waits_for_the_disabling_it_names` and `stale::a_takeover_works_at_the_shortest_staleness`. For both the contract supports the answer of the product, and the tests are corrected (§9.3, G-12, G-13); they have not run since. Not the gate commit, and without the 29 tests of 2026-12-24 |
| 3.2 QA suite, M0 and M1 | not run on rev 28 or later | — |
| 3.2 The 29 tests of 2026-12-24 | not run | Passed clippy; never built or run |
| 4.1 Revocation bound, 100 samples | not run | Debug runs with 5 samples exist. They are not evidence |
| 4.2 Existence-hiding timing | not run | — |
| 4.3 Sampling and activity poll | not run | — |
| 4.4 Hot spot, mass revocation | not run | — |
| 4.5 Latencies | not run | — |
| 4.6 Stuck tenant, depth | not run | — |
| 4.7 Evidence for row 26-6 | not run | — |
| 4.8 Folder at the threshold, scan budget, reconciler pass | not run | — |
| 5 Provisional values | not run | 0 confirmed; a proposal for each value without a measurement so far |
| 6 Repeatability ×3 | not run | — |
| 6 CI run by QA | not run | — |
| 7 Traceability | not passed | trace-lint clean; 78 of 130 M2 rows are open (§9.2) |
| 8 M3 contracts | not blocking | There is none yet |

### 9.1 Points of §13 and §13.1 without a complete test

| Point | What is missing |
|---|---|
| §13 provisional values | Values that no measurement can confirm need a decision by the owner (§5) |
| §13.1 no. 8, "stops serving that range" | The test reads the journal through the crate. M2 has no endpoint that does |
| §13.1 no. 11 | The locks are set with SQL. M2 has no endpoint for them |
| §13.1 no. 32 | One pair of errors is not tested, because contract §7.5 can be read both ways: moving a space with a wrong version. It waits for a ruling (§9.3, G-10) |
| §13 log scan | Covers the nodes in the test process, not the logs of the `cs` binary for M2 |
| §13 saga fault injection | The crash test of the rebucket has one batch. More only in the engineers' `batches.rs` |
| §8.10 revocation lag, "denial" | No server can see it (contract §8.10). §4.1 measures it from outside |

### 9.2 Open M2 rows

130 rows: 52 `tested`, 69 `in-progress`, 9 `deferred(M2)`. The splits of docs/qa/M2-row-splits.md are applied (contract §12, rev 30).

**A. The test exists; its gate run is missing (22).**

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
| L.6-4 | A first run of `clocks::*`, and §4.1 |
| 8.2-2, 18.5-1 | A first run of `valkey::*` |
| 25.2-4, I.3-2 | A first run of `metering::*` |

**B. A test or a decision is missing (2).**

| Row | Missing for `tested` |
|---|---|
| 6.5-5 | The break of inheritance shown in a real browser against the server, by the TL. Tests of the components against fakes are not enough (TL, 2026-12-24) |
| 6.1-1 | The owner's decision N13 on subjects of the form `folder#viewer` (spec §6.1, §9.3, G-2) |

**C. Split at this gate (28).** The rest of each row has moved to a later milestone, and the M2 portion has tests. What is missing is a complete CI run on the current code, and for two rows also a first run of their new tests.

| Row | Missing for `tested` |
|---|---|
| 4.6-1 | CI, and a first run of `events::*` |
| 19.1-6 | CI, and a first run of `reconcile::a_range_of_the_journal_with_a_loss_is_not_served` |
| 14.1-1, WEB.14.1-1, 14.1-2, 14.3-2, 3.5-1 | CI |
| 3.4-1, 4.1-1, 4.1-3, 4.1-5, 4.3-1, 4.4-1, 5.7-1 | CI |
| 6.1-4, 6.2-1, 6.3-2, 6.5-1, 6.5-4, 6.6-2, 6.6-12, 6.6-16, 6.8-2 | CI |
| 15.2-1, 19.3-3, A.3-3, E-7, F.1-3 | CI |

**D. Named tests exist; a complete CI run on the current code is missing (26).** QA reviewed these rows on 2026-12-24 and corrected their notes. 6.8-1 was `tested` and is open again, because one of its tests has no recorded pass on the current code (§9.3, G-1). The status stays until a CI run is recorded. The engineers' tests passed in the TL's log of 6eaad49 (rev 26), except those in `api.rs` (§9.3, G-1).

| Rows | Corrected |
|---|---|
| 5.5-2 | `av` is issued and checked since M2; the row called it reserved |
| CT.M1-31, CT.M1-32 | The consumers and the route exist |
| 6.1-5, 6.1-6, 6.2-2, 6.3-3, 6.4-1, 6.4-3, 6.4-11, 6.4-16, 6.6-3 | "Follows with …" replaced by the code that has it |
| 19.3-1 | QA's tests of the bucket layout added |
| 6.1-2, 6.4-2, 6.4-4, 6.5-2, 18.3-3, 19.1-1, 19.1-2, 19.1-4, 19.1-5 | Nothing |
| C.3-5, C.3-6, C.3-7 | Nothing |
| 6.8-1 | Back to `in-progress` |

### 9.3 Findings

| ID | Finding | Needed |
|---|---|---|
| G-1 | **There is no complete CI run on the current code.** The newest log that ends is from before the HTTP API was committed (2026-12-22, 22:46). The run on 6eaad49 (rev 26) was cut off in `crates/cs-resources-http/tests/api.rs`, after `administrators_manage_users_groups_roles_and_policy` had failed there. The run on ec58f02 (rev 27) was cut off after 21 of 64 binaries. The TL reports that the test passed on ec58f02 and on 2422b63, each time alone. QA has seen no log of these two runs. Row 6.8-1, which names it, is open again | A complete run of §2 on the final commit. Until it is recorded, CI counts as not run |
| G-2 | **`folder#viewer` subjects are neither implemented nor excepted.** Spec §6.1 and row 6.1-1 include them; `tuples.subject_kind` allows only `user`, `group` and `link` (contract §1.1) | The owner's decision, N13. The TL recommends M5, where a type can first declare such a relation |
| G-3 | §13.1 no. 7 was tested only with the fastest heartbeat | Test written, not run |
| G-4 | §13.1 no. 6 had no bound | Confirmed by the TL and asserted; not run |
| G-5 | H.2-1, half of H.2-3, most of 26-6, 25.2-4, the loss of Valkey and the clock part of L.6-4 had no test | Tests written, not run |
| G-6 | Provisional values without a measurement | Proposals in §5. The owner decides with the gate |
| G-7 | There is no M3 contract to review (§8) | Closed: not blocking (TL, 2026-12-24) |
| G-8 | **Callers queued for a Valkey that accepts connections and does not answer.** `Valkey::conn` in `crates/cs-identity/src/ratelimit.rs` held its lock while it connected, for up to 250 ms, so each request waited for all those before it | Fixed in 0770696 (M1 rev 21 §5): requests share one try, then the node counts locally for 1 s. A connection that falls silent still costs each request up to 250 ms, as intended by the TL. `valkey::callers_do_not_queue_for_a_silent_valkey` covers both, not run |
| G-9 | **A right link password at the end of a window left one attempt too many in the next one.** `RateLimiter::forgive` computed the window when it gave the attempt back | Fixed in 0770696. `valkey::an_attempt_goes_back_to_its_own_window`, not run |
| G-10 | **Moving a space with a wrong version: §7.5 can be read two ways.** (a) The sentence on spaces gives the place in the order: "before any check of the destination", so after the version, and the answer is `precondition_failed`. (b) Such a request can never succeed, whatever the version, so the answer is `invalid_request`. The code does (a), also for restoring a space to a new parent: `relocate` in `crates/cs-resources/src/hierarchy.rs` runs after the version check | Closed: (a), contract §7.5 rev 31 (TL, 2026-12-24) |
| G-11 | **The first late revocation of a process may raise no alert** (found by reading). `cs_authz_revocation_violations_total` does not exist until the first violation and then begins at 1. A Prometheus rule on `increase()` or `rate()` sees no increase in that, and in a healthy cluster the first violation is the one that matters. The error log has it (contract §8.10: "any increase is an incident") | Fixed in rev 31: the counter exists with 0 from the start of the consumer; `metering::each_revocation_after_the_bound_is_an_incident` checks it |
| G-12 | `stale::a_read_waits_for_the_disabling_it_names` failed on 1889fd4: the token of a link that a disabled member had opened is refused with 401, and the test expected 503 | The test was outdated. Disabling a user ends their sessions, and since rev 28 the token of a link ends with the session it was opened in (contract §5.2). Corrected |
| G-13 | `stale::a_takeover_works_at_the_shortest_staleness` failed on 1889fd4: S = 1 s, 911 ms after a kill, 503 `revocation_stale`, while the process itself was not stale. The load average was about 14 | The test was too strict. A change that waits for the next writer makes its tenant stale within H + L_p, 600 ms here (contract §2.5 (e), rev 24), and a takeover may take up to 900 ms. The test now accepts a refusal of the tenant later than L_p after the kill, records how long it lasts, and still fails if a process becomes stale. **For the operations guide:** near S = 1 s, and in part at the defaults (H + L_p = 1,100 ms, takeover up to 1,250 ms), a crash of the writer can refuse tenants with fresh changes for a moment |

### 9.4 Recommendation

**Do not pass the M2 gate yet.** No blocking item is complete, and the tests of 2026-12-24 have never run. Still to do, in this order: a first run of the new tests; then, on one commit, §2, the suite three times (§6) and the measurements of §4; the values of §5; the owner's decision N13; and the browser test for 6.5-5.

### 9.5 Team Leader closure

Open.

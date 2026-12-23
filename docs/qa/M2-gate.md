# M2 QA Gate — Resources, authorization and sharing

Owner: QA Engineer. Decision: Team Leader. Sources: spec §2.6, §4, §6, §7.6, §18.3, §19, App. C, D, F.1, H.2, L.5, L.6; docs/SPEC_ERRATA.md (C1–C19); docs/contracts/M2-resources-authz.md (FROZEN rev 28, in particular §13 and §13.1); docs/IMPLEMENTATION_PLAN.md §5 (M2); docs/qa/M2-test-plan.md; docs/qa/M2-existence-timing.md.

**State of this document: draft, 2026-12-23. The gate has not been run.** §9 holds what has a result. Everything else is marked "not run".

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

`m2-contract` implies `m1-contract` and `m0-contract`, so this also repeats the suites of the earlier gates. The M2 suite is one binary, `--test m2`, with 70 tests: 63 functional ones, and 7 that are ignored here and run in §4.

### 3.3 Contract §13, point by point

"Last pass" is the newest commit on which every functional test of the row passed: `1889fd4` is contract rev 28, `8748845` is rev 26. Both were debug builds, and neither is the gate commit. Tests of the engineers are listed in docs/qa/M2-test-plan.md §1 and §2, and here only where QA has none.

| Point | Tests (`qa:m2/`) | Last pass |
|---|---|---|
| Cross-tenant suite | `cross_tenant::nothing_of_another_tenant_can_be_told_from_nothing`, `::tokens_work_only_where_they_were_issued_for`, `::an_idempotency_key_belongs_to_its_principal` | 8748845 |
| Existence hiding, answers | `existence::a_hidden_resource_is_a_missing_one`, `::who_sees_a_resource_learns_what_is_wrong` | 8748845 |
| Existence hiding, timing | `existence_timing::existence_hiding_timing` (§4.2) | not run |
| Revocation bound, 11 types | `revocation::revocations_of_resources_reach_every_node_in_time`, `::what_expires_is_refused_in_time`, `::revocations_of_identities_reach_every_node_in_time` | with 5 samples: 8748845; with 100 (§4.1): not run |
| Unauthorized writes, §4.5 | `revocation::no_write_commits_after_the_revocation`, `::no_write_begins_after_an_identity_revocation_and_succeeds`, `::an_old_projection_lets_no_write_through` | 8748845 |
| Stale fail-closed | `stale::a_node_that_cannot_prove_it_is_current_refuses` (also `/readyz`), `::an_idle_tenant_is_not_served_from_before_a_stuck_revocation`, `::a_read_waits_for_the_disabling_it_names` | 8748845 |
| Sequencer takeover | `stale::a_takeover_makes_no_node_stale_and_loses_nothing` | 8748845 |
| Listing guarantees | `listing::stable_entries_are_listed_once_while_others_change`, `::listings_are_exact_while_the_layout_changes`, `::a_listing_follows_its_folder_and_its_reader` | 8748845 |
| Freshness-sampling load | `load::sampling_and_activity_stay_within_their_budgets` (§4.3) | not run |
| Outbox activity churn | the same test (§4.3) | not run |
| Provisional policy values | §5 | not run |
| Hot spot, row 26-3 | `load::one_folder_against_many` (§4.4) | not run |
| Saga fault injection | `crash::*`; the sagas and points are in docs/qa/M2-test-plan.md §3 | 8748845 |
| Log scan | `logscan::*`, and `World::finish` at the end of every test | 8748845 |
| Carry-over from M1 | §6 | not run |

Rules added after the freeze (rev 23 to 28, including the owner decisions N10 and N12): `creators::*` (8 tests) and `rules::*` (14 tests), last pass 1889fd4. What each covers is in docs/qa/M2-test-plan.md §7 and §8.

### 3.4 Contract §13.1, number by number

| No. | Tests (`qa:m2/` unless `eng:`) | Last pass |
|---|---|---|
| 1, 14 | `revocation::no_write_commits_after_the_revocation`, `::an_old_projection_lets_no_write_through` | 8748845 |
| 2 | `stale::a_node_that_cannot_prove_it_is_current_refuses` | 8748845 |
| 3 | `stale::a_takeover_makes_no_node_stale_and_loses_nothing`, `::a_node_that_cannot_prove_it_is_current_refuses` (the old writer) | 8748845 |
| 4 | `cross_tenant::tokens_work_only_where_they_were_issued_for` | 8748845 |
| 5 | `hierarchy::crossing_moves_never_make_a_cycle`; depth 256 over HTTP: `load::nothing_gets_deeper_than_the_limit` (§4.6) | 8748845; depth: not run |
| 6 | `load::mass_revocation_beside_another_tenant` (§4.4) | not run |
| 7 | `stale::a_takeover_works_at_the_shortest_staleness` (in part, see §9.1) | 8748845 |
| 8 | `reconcile::a_wrong_projection_ends_with_the_next_pass`; journal: eng: `reconcile::lost_provisioning_is_requested_again_and_journal_gaps_are_reported`, `journal::lost_entries_and_removed_positions_are_reported` | 8748845; eng: 6eaad49 |
| 9 | `sharing::administration_needs_a_fresh_authentication` | 8748845 |
| 10 | `sharing::links_open_only_for_whom_they_are`, `::opening_links_is_limited_for_each_source`, `cross_tenant::tokens_work_only_where_they_were_issued_for` | 8748845 |
| 11, 25, 26 | `hierarchy::what_the_trash_refuses` | 8748845 |
| 12 | `listing::a_page_ends_at_the_scan_budget` | 8748845 |
| 13 | `sharing::guests_and_policies` | 8748845 |
| 15 | `revocation::what_expires_is_refused_in_time` | 8748845 |
| 16, 22 | eng: `cli::check_config_names_the_failing_timing_inequality` | eng: 6eaad49 |
| 17 | `load::sampling_and_activity_stay_within_their_budgets` (§4.3) | not run |
| 18 | `hierarchy::edits_of_a_folder_do_not_notice_what_is_created_below` | 8748845 |
| 19 | `sharing::links_open_only_for_whom_they_are`, `creators::a_link_token_ends_with_the_session_it_was_opened_in` | 8748845; 1889fd4 |
| 20, 21 | eng: `updater::old_events_are_found_and_a_late_delete_loses_nothing` | eng: 6eaad49 |
| 23 | `revocation::an_old_projection_lets_no_write_through`, `stale::a_read_waits_for_the_disabling_it_names` | 8748845 |
| 24 | `hierarchy::no_move_commits_after_the_policy_forbids_it` | 8748845 |
| 27 | `listing::listings_are_exact_while_the_layout_changes`, `crash::a_rebucket_survives_a_crash_after_every_step` | 8748845 |
| 28 | `cross_tenant::an_idempotency_key_belongs_to_its_principal` | 8748845 |
| 29 | `crash::a_refused_creation_keeps_its_problem_through_crashes` | 8748845 |
| 30, 31 | `crash::a_repeated_creation_gets_the_first_answer` | 8748845 |
| 32 | `existence::who_sees_a_resource_learns_what_is_wrong` (some pairs); all: eng: `hierarchy::errors_are_reported_in_the_order_of_the_contract` | 8748845; eng: 6eaad49 |
| 33 | `listing::a_full_folder_gets_more_buckets_by_itself` (number of reports); triggers and windows: eng: `hierarchy::entries_follow_the_bucket_layout_and_full_folders_are_reported_once_per_window` | 8748845; eng: 6eaad49 |
| M0 additions | eng: `db::activity_row_commits_with_its_event_or_not_at_all`, `::concurrent_append_and_delete_never_leave_an_event_without_a_row`, `::late_delete_with_lower_applied_position_removes_nothing_new`, `::activity_poll_reads_the_shard_index_never_a_sequential_scan` | eng: 6eaad49 |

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

### 4.3 to 4.6 Load

```sh
cargo test --release -p cs-qa-tests --features m2-contract --test m2 -- --ignored --test-threads=1 load::
```

| No. | Test | Load | Budget (set by the TL, 2026-12-23) |
|---|---|---|---|
| 4.3 | `load::sampling_and_activity_stay_within_their_budgets`, sampling | 200 active tenants on one `api` process | query p99 ≤ 100 ms, **and** ≤ 5 % of a database core or ≤ 10 queries/s per process |
| 4.3 | the same test, activity poll | sustained writes together with the sampling load | shard poll p99 ≤ 100 ms |
| 4.4 | `load::one_folder_against_many` | 16 writers into one folder, then into 16, with renames and deeper folders beside them | insert p99 of one folder ≤ 5 × that of the spread load; no wait for a single row above half of the one-folder p99 |
| 4.4 | `load::mass_revocation_beside_another_tenant` | 400 shares revoked in one tenant while another one writes | contract §13.1 no. 6 asks for "inside the 26-3 bound". The test records the numbers and asserts nothing. QA proposes: p99 of the other tenant ≤ 5 × its p99 alone |
| 4.5 | `load::latencies` | one client: creations, first and repeated reads, pages of 100, renames | none in M2: the App. H.2 rows ask for labelled numbers of the dev host. The targets belong to M8 |
| 4.6 | `load::waiting_for_a_stuck_tenant_beside_another_one`, `load::nothing_gets_deeper_than_the_limit` | 200 clients waiting for a stuck tenant; 256 levels | functional assertions in the tests |

Limits of these measurements:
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
| Bucketing threshold 100,000 entries | none: no test fills a folder that far | — | needs a test or a reasoned decision |
| Page size 100, scan budget 1,000 | §4.5 (page of 100). Nothing measures a page that uses its whole scan budget | not run | open; scan budget needs a test or a reasoned decision |
| Context inline limit 2 KiB | none: no test records the size of a context | — | needs a test or a reasoned decision |
| Projection wait budget 1 s | §4.1 (application time) | not run | open |
| Share and link expiry period 1 s | §4.1 (share and link expiry) | not run | open |
| Projection reconciler pass 24 h | none: no test times a pass over a large projection | — | needs a test or a reasoned decision |
| Rate limits: writes 600 and 6,000 per minute, listings 1,200 and 12,000, link open 30 per source; link password attempts 10 per 15 min | none | — | needs a reasoned decision |
| Lifetimes: cursor 1 h, cursor key 30 d, context and handle 10 min, link token 15 min | none | — | needs a reasoned decision |
| Retention: revocation records 24 h, trash 30 d | none; nothing is removed before M3 | — | needs a reasoned decision |
| External and link sharing, per tenant | none | — | needs a reasoned decision |

A measurement cannot confirm the last four rows. The contract asks for one behind each value, so either the owner decides them with a reason, or the contract point is changed.

## 6. Carry-over from the M1 gate [blocking]

- **Repeatability (M1-gate §4).** The whole suite of §3.2 passes three times in a row on the gate commit. Afterwards no `qa_pool_*` database is non-empty or leased, and `pg_database` has gained no database apart from the pool.
- **CI run by QA (M1-gate §2).** This is §2 above.

## 7. Traceability [blocking]

`scripts/trace-lint.sh` is clean, and no M2 row is `in-progress` or `deferred(M2)`. A row with a failing test is not `tested`. A row whose rest belongs to a later milestone is split, as the matrix convention asks. The open rows are in §9.2.

## 8. M3 contracts reviewed [blocking]

- [ ] `docs/contracts/M3-*.md` and its OpenAPI document exist and are frozen by the Team Leader.
- [ ] QA has reviewed them against the spec sections that docs/IMPLEMENTATION_PLAN.md §5 lists for M3, among them §6.7, §19.2 and the invariants of App. C.
- [ ] QA has derived the negative tests of M3 from the frozen contract. The plan names: no publication without R durable receipts in R distinct failure domains, crash and retry at every saga step, revocation in the middle of a transfer, negative crypto vectors, quota races.
- [ ] Open questions that affect M3 are resolved.
- [ ] The parts of M2 rows that moved to M3 (docs/traceability.md) are in the contract.

---

## 9. Results

Dev host, one NVMe, one failure domain. "not run" means that there is no complete result, not that something failed.

| Item | Status | Evidence |
|---|---|---|
| 1 Preconditions | not run | — |
| 2 CI | not run | No run by QA, no GitHub Actions run, and no complete run on rev 28. The two newest logs of the TL are cut off, and one of them has a failed test, see §9.3, G-1 |
| 3.1 Self-check | not run on the gate commit | Clean on c3fc37b (2026-12-23) |
| 3.2 QA suite, M2 | in part | **1889fd4** (rev 28), debug build, 2 threads, 2026-12-23: `creators::*` and `rules::*`, 22 passed, 0 failed, 908 s. The whole M2 suite was started on this commit at 23:54; no result yet. Before that, 8748845 (rev 26): 51 passed, 1 failed (`rules::a_slice_that_keeps_failing_is_left_out`, because two migrations were not registered; fixed in 6eaad49, and passed on 1889fd4) |
| 3.2 QA suite, M0 and M1 | not run on rev 28 | — |
| 4.1 Revocation bound, 100 samples | not run | Debug runs with 5 samples exist. They are not evidence |
| 4.2 Existence-hiding timing | not run | — |
| 4.3 Sampling and activity poll | not run | — |
| 4.4 Hot spot, mass revocation | not run | — |
| 4.5 Latencies | not run | — |
| 4.6 Stuck tenant, depth | not run | — |
| 5 Provisional values | not run | 0 confirmed |
| 6 Repeatability ×3 | not run | — |
| 6 CI run by QA | not run | — |
| 7 Traceability | not passed | trace-lint clean; 78 of 131 M2 rows are open (§9.2) |
| 8 M3 contracts reviewed | not run | There is no M3 contract to review yet |

### 9.1 Points of §13 and §13.1 without a complete test

| Point | What is missing |
|---|---|
| §13 provisional values | For seven rows of §5 there is no measurement at all, and for the scan budget only half of one |
| §13.1 no. 6 | The test asserts no bound. It needs the TL's reading of "inside the 26-3 bound" (proposal in §4.4) |
| §13.1 no. 7 | The test runs S = 1 s with h = 100 ms, the fastest heartbeat. The contract asks for the slowest allowed one. By the inequalities of §2.3 that is h = 450 ms, with q = p = m = c = 50 ms and L_p at 650 ms or more |
| §13.1 no. 8, "stops serving that range" | Engineers' test only: M2 has no endpoint that reads the journal |
| §13.1 no. 11 | Tested, but the locks are set with SQL: M2 has no endpoint for them |
| §13.1 no. 16, 20, 21, 22 | Engineers' tests only |
| §13.1 no. 19, second part | The end of the session is refused by the check of the session (401). The time until a decision refuses it is no longer measured since rev 28 |
| §13.1 no. 32 | Some pairs of errors by QA, all of them only by the engineers |
| §13.1 no. 33 | QA bounds the number of reports. Only the engineers' test tells the triggers and windows apart |
| §13.1, M0 additions | The contract puts them into `cs-qa-tests`. They exist only in `crates/cs-db/tests/db.rs` |
| §13 log scan | Covers the nodes in the test process, not the logs of the `cs` binary for M2 |
| §13 saga fault injection | The crash test of the rebucket has one batch. More only in the engineers' `batches.rs` |

### 9.2 Open M2 rows

131 rows: 53 `tested`, 68 `in-progress`, 10 `deferred(M2)`.

**A. The test exists; its gate run is missing (14).**

| Row | Missing for `tested` |
|---|---|
| 26-3, 4.3-2 | §4.4 |
| 4.3-3 | §4.4, and the threshold confirmed in §5 |
| H.2-2, H.2-4 | §4.5 |
| H.2-10, I.2-5, I.2-6, 6.6-18 | §4.1 |
| 6.6-1, 2.6-12, L.5-2 | §4.1; the rows do not name `revocation::*` and `stale::*` yet |
| B-12 | The recovery time from §4.1 on a release build; the row does not name `stale::a_node_that_cannot_prove_it_is_current_refuses` yet |
| D.3-1 | §4.2; the note "until the M2 endpoints exist" is outdated |

**B. A test or measurement is missing (10).**

| Row | Missing for `tested` |
|---|---|
| H.2-1 | Nothing measures the cached check alone. `load::latencies` measures whole HTTP requests |
| H.2-3 | `load::latencies` measures create and rename. Move and share are missing |
| 26-6 | Of the evidence contract §3 lists (token size, cache hit rate, p99 of the check, large nested groups, revocation churn) only the last has a measurement |
| 25.2-4 | No test reads any of the eleven metrics of contract §8.10 |
| L.6-4 | Bounded clock uncertainty has no test. Feed gaps, epochs, nested groups and simultaneous writes are covered by `stale::*` and `revocation::*`, which the row does not name |
| 8.2-2, 18.5-1 | "May be lost at any time": no test takes Valkey away from running nodes and then asks for decisions. Most worlds of the QA suite run without it from the start |
| 19.1-6 | Nothing records or tests the retention floor. Nothing is removed before M3, so the row could move there |
| 4.6-1 | No test names the "permissions changed" event, and nothing emits "updated". "Purged" by retention and "version published" are M3 |
| I.3-2 | No one has defined what proves "every violation is an incident" in M2 |

**C. A part belongs to a later milestone, or needs a decision (29).** The M2 part of these rows has tests. Each needs a split or a ruling by the TL.

| Row | Part that M2 does not have |
|---|---|
| 6.1-1 | Subjects of the form `folder#viewer` (spec §6.1). The schema allows only user, group and link, and no contract point or erratum says so (§9.3, G-2) |
| WEB.M2-18 | Blocked: no operation in contract §8 or `m2.yaml` lists what is shared with the caller |
| WEB.14.1-1, 14.1-1, 3.5-1 | Launcher, notifications, search, activity, settings; the platform's administration console is M8 |
| 14.3-2 | Comments, version history, activity, upload, preview, notifications |
| 14.1-2, 6.5-1, 6.5-5 | `/{app-id}/…` and other apps are M5. The dialog and the pages are tested only against fakes; the end-to-end test covers the SDK |
| 3.4-1 | gRPC-web for streaming |
| 4.1-1, 4.1-5, 6.1-4, 6.2-1 | Types and content of apps, validation when a plugin is installed (M5) |
| 4.1-3 | Setting retention and hold flags, content bindings (M3) |
| 4.3-1 | Application-private spaces (M5) |
| 4.4-1, F.1-3, E-7 | Purge after the retention, trash by an app or a policy, physical removal (M3, M5) |
| 5.7-1 | Presence (M6). Of its two tests in `api.rs`, one has no pass on the current code (§9.3, G-1) |
| 6.3-2 | A lookup over a whole tenant (M7) |
| 6.5-4 | "Can require approval" (`require_admin_approval`, M4) |
| 6.6-2 | Revocations that plugins commit (M5) |
| 6.8-2 | Administration on application resources (M5) |
| A.3-3 | Quotas: contract §8.10 leaves them to M3 |
| 6.6-12, 6.6-16 | Storage, realtime, search and sync (M3, M6, M7) |
| 15.2-1 | Objects, live documents and index entries (M3, M6, M7) |
| 19.3-3 | Imports (M3) |

**D. Named tests exist; a complete CI run on the current code and a review of the row are missing (25).** The engineers' tests passed in the TL's log of 6eaad49 (rev 26), except those in `api.rs` (§9.3, G-1).

| Rows | Note for the review |
|---|---|
| 5.5-2 | The row still calls `av` reserved. It does not name `auth::an_access_token_from_before_the_current_epochs_is_refused_until_it_is_refreshed`, which passed on 6eaad49 |
| CT.M1-31, CT.M1-32 | "Comes in a later M2 slice" is outdated: the consumers and the route exist |
| 6.1-2, 6.1-5, 6.1-6, 6.2-2, 6.3-3 | — |
| 6.4-1, 6.4-2, 6.4-3, 6.4-4, 6.4-11, 6.4-16 | 6.4-16 names a test in `api.rs` |
| 6.5-2, 6.6-3 | 6.5-2 names a test in `api.rs` |
| 18.3-3, 19.1-1, 19.1-2, 19.1-4, 19.1-5, 19.3-1 | — |
| C.3-5, C.3-6, C.3-7 | — |

### 9.3 Findings

| ID | Finding | Needed |
|---|---|---|
| G-1 | **The HTTP API of M2 has never been in a complete CI run.** The newest log that ends is from 2026-12-22, 22:46, before the API was committed (a421da6, 23:15). 6eaad49 (rev 26): 63 of 64 test binaries ended without a failure, wasm was skipped, and there is no result of doc, e2e and qa. (The QA binaries are among the 63, but without their features they run no test.) The 64th, `crates/cs-resources-http/tests/api.rs`, had failed one test (`administrators_manage_users_groups_roles_and_policy`) and was cut off in the 11th of 12. ec58f02 (rev 27) was cut off after 21 of 64 binaries. That test was changed in ec58f02, to wait until the member is projected. No log QA knows shows it run since. 4 rows name it, and one of them, 6.8-1, is `tested` | A complete run of §2. Until then 6.8-1 rests on its other tests |
| G-2 | **`folder#viewer` subjects are neither implemented nor excepted.** Spec §6.1 and row 6.1-1 include them; `tuples.subject_kind` allows only `user`, `group` and `link` (contract §1.1) | Ruling: an erratum, or a row for a later milestone |
| G-3 | §13.1 no. 7 is tested with the fastest heartbeat, not the slowest allowed one | QA adds the second configuration |
| G-4 | §13.1 no. 6 has no asserted bound | The TL confirms the bound, QA asserts it |
| G-5 | H.2-1, half of H.2-3, most of 26-6, 25.2-4, the loss of Valkey (8.2-2, 18.5-1) and the clock part of L.6-4 have no test | QA writes them, or the TL moves the rows |
| G-6 | Seven rows of §5 have no measurement behind them | A decision by the owner, or a change of the contract point |
| G-7 | There is no M3 contract to review (§8) | A draft of the M3 contract |

### 9.4 Recommendation

**Do not pass the M2 gate yet.** The functional tests that have run on rev 28 pass, but no blocking item is complete. Still to do, in this order: rulings on G-2, G-4 and G-6; the missing tests of G-3 and G-5; then, on one commit, §2, the suite three times (§6), the measurements of §4, the values of §5, and the review of §8.

### 9.5 Team Leader closure

Open.

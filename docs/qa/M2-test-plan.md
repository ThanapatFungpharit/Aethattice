# M2 gate: test plan

Maps every point of the M2 contract §13 and every number of §13.1 to the tests that cover it.
Contract: `docs/contracts/M2-resources-authz.md` rev 31.

**Status, 2026-12-23:** the suite compiles, clippy is clean, and every test that is not ignored has passed at least once on the dev host in a debug build (§6). The timing and load runs (§5, 2 to 4) have not been made. Nothing here is evidence for the gate until the runs of §5 are recorded in `docs/qa/M2-gate.md`, which also lists what has no complete test (§9.1).

- **written**: a QA test exists; its last result is in §6.
- **engineers**: covered by a test of the engineers, named here. QA read it.
- **open**: no test, with the reason.

QA tests are named `module::test`; run one with `cargo test -p cs-qa-tests --features m2-contract --test m2 -- module::test`.

## 1. Contract §13

| Point | QA tests | Engineers' tests | Status |
|---|---|---|---|
| Cross-tenant suite | `cross_tenant::nothing_of_another_tenant_can_be_told_from_nothing` (every operation of `m2.yaml`; fails when one is added and not asked), `::tokens_work_only_where_they_were_issued_for`, `::an_idempotency_key_belongs_to_its_principal` | `cs-authz/tests/context.rs` `a_token_is_honoured_only_for_whom_it_was_issued` | written |
| Existence hiding, answers | `existence::a_hidden_resource_is_a_missing_one`, `::who_sees_a_resource_learns_what_is_wrong` | `cs-resources-http/tests/api.rs` `nobody_else_learns_that_a_resource_exists` | written |
| Existence hiding, timing | `existence_timing::existence_hiding_timing` (ignored: idle host, release binary) | — | written |
| Revocation bound, 11 types | `revocation::revocations_of_resources_reach_every_node_in_time` (share and link revoke, role downgrade, inheritance break, move out, trash), `::what_expires_is_refused_in_time` (share and link expiry), `::revocations_of_identities_reach_every_node_in_time` (group membership, user disable, session revoke) | — | written |
| Unauthorized writes (§4.5) | `revocation::no_write_commits_after_the_revocation` (order taken from the versions), `::no_write_begins_after_an_identity_revocation_and_succeeds` (records the window D_w), `::an_old_projection_lets_no_write_through` | `cs-authz/tests/write.rs`, all tests | written |
| Stale fail-closed | `stale::a_node_that_cannot_prove_it_is_current_refuses` (no heartbeat, no updater, gap, changed record, epoch back, older writer; every endpoint; `/readyz`; recovery time) | `cs-authz/tests/consumer.rs` | written |
| Sequencer takeover | `stale::a_takeover_makes_no_node_stale_and_loses_nothing` | `cs-authz/tests/control.rs` `a_standby_takes_over_from_a_killed_writer_without_gaps`, `cs-authz/tests/writer.rs` `one_claim_wins_and_the_old_writer_can_write_nothing_more` | written |
| Listing guarantees | `listing::stable_entries_are_listed_once_while_others_change`, `::listings_are_exact_while_the_layout_changes`, `::a_listing_follows_its_folder_and_its_reader` | `cs-resources/tests/batches.rs` `a_listing_is_exact_while_the_folder_is_rebucketed_and_changed` | written |
| Freshness-sampling load | `load::sampling_and_activity_stay_within_their_budgets` (ignored) | — | written. Budget: 200 active tenants per `api` process; sampling query p99 ≤ 100 ms; ≤ 5 % of a database core, or ≤ 10 queries/s if the CPU cannot be measured |
| Outbox activity churn | `load::sampling_and_activity_stay_within_their_budgets` (ignored) | — | written. Budget: poll p99 ≤ 100 ms under sustained writes, next to the sampling load |
| Provisional policy values (`N8`) | the measurements above, `load::latencies`, and `load::folders::*` (ignored) for the bucketing threshold, the scan budget and the reconciler pass | — | open: proposals in `docs/qa/M2-gate.md` §5; the owner decides each with the numbers |
| Consistency tokens and decisions, row 26-6 (§3.1) | `load::decisions::size_and_cost_of_consistency_tokens`, `::cache_hits_with_and_without_revocations`, `::checks_through_large_nested_groups`, `::a_cached_check_alone` (ignored) | — | written, not run. No budget: M2 records numbers for the dev host |
| Metrics (§8.10) | `metering::every_metric_of_the_contract_is_emitted`, `::a_refused_access_token_counts_once_under_its_reason`, `::each_revocation_after_the_bound_is_an_incident` (row I.3-2) | — | written, not run |
| Loss of Valkey (§4.4, §8.10; rows 8.2-2, 18.5-1) | `valkey::decisions_stay_right_while_valkey_goes_and_comes_back`, `::rate_limits_hold_without_valkey`, `::callers_do_not_queue_for_a_silent_valkey`, `::an_attempt_goes_back_to_its_own_window` (M1 rev 21) | `ratelimit.rs`, `consumer.rs` `cached_permission_data_counts_only_at_its_version_and_only_when_genuine` | written, not run |
| Bounded clock uncertainty at the api (row L.6-4) | `clocks::a_node_whose_clock_is_behind_refuses_in_time`, `::a_node_whose_clock_is_ahead_refuses_in_time` (the `cs` binary with a wall clock 20 s off) | — | written, not run |
| Events of every change (row 4.6-1) | `events::every_change_of_access_tells_its_event`, `::every_change_of_a_resource_tells_its_event` | — | written, not run |
| Hot spot, row 26-3 | `load::one_folder_against_many` (ignored) | — | written. Budget: p99 of one folder ≤ 5 × that of many folders; no wait for a single row (from `pg_locks`, every 50 ms) above half of the p99 |
| Saga fault injection | `crash::*` (see §3) | `cs-resources/tests/sagas.rs`, `batches.rs` | written, with the limits in §3 |
| Log scan | every world, at its end (`World::finish`); `logscan::secrets_do_not_reach_the_log`, `::the_scan_finds_every_kind` | — | written. Covers the logs of the in-process nodes, not those of the binary |
| Carry-over from the M1 gate | — | — | open: §4 Repeatability ×3 and §2 CI run by QA have not been run |

## 2. Contract §13.1

| No. | QA tests | Engineers' tests | Status |
|---|---|---|---|
| 1 | `revocation::no_write_commits_after_the_revocation`, `::an_old_projection_lets_no_write_through` | `write.rs` `a_revocation_that_the_projection_lacks_still_stops_the_write` | written |
| 2 | `stale::a_node_that_cannot_prove_it_is_current_refuses` | `consumer.rs` `a_stopped_updater_makes_every_consumer_refuse_within_s` | written |
| 3 | `stale::a_takeover_makes_no_node_stale_and_loses_nothing`; the old writer in `::a_node_that_cannot_prove_it_is_current_refuses` | `writer.rs` `one_claim_wins_…`, `control.rs` | written |
| 4 | `cross_tenant::tokens_work_only_where_they_were_issued_for` | `context.rs`, `cs-authz/tests/listing.rs` | written |
| 5 | `hierarchy::crossing_moves_never_make_a_cycle`; depth over HTTP: `load::nothing_gets_deeper_than_the_limit` (ignored, takes minutes) | `cs-resources/tests/hierarchy.rs` `concurrent_moves_never_form_a_cycle`, `depth_is_limited_the_same_way_for_create_move_and_restore` | written |
| 6 | `load::mass_revocation_beside_another_tenant` (ignored) | — | written. Budget (TL, G-4): p99 of the other tenant ≤ 5 × its p99 alone; the assertion is new and has not run |
| 7 | `stale::a_takeover_works_at_the_shortest_staleness` (h = 100 ms), `::a_takeover_works_with_the_slowest_heartbeat` (h = 450 ms, q = p = m = c = 50 ms, L_p = 800 ms) | `cs/tests/cli.rs` `check_config_names_the_failing_timing_inequality` | written; not run in their present form |
| 8 | `reconcile::a_wrong_projection_ends_with_the_next_pass`, `::a_range_of_the_journal_with_a_loss_is_not_served` | `cs-authz/tests/reconcile.rs` `a_wrong_projection_is_found_repaired_and_announced`, `lost_provisioning_is_requested_again_and_journal_gaps_are_reported`; `cs-resources/tests/journal.rs` `lost_entries_and_removed_positions_are_reported` | written; `::a_range_of_the_journal_with_a_loss_is_not_served` not run. It reads the journal through the crate, because M2 has no endpoint that does |
| 9 | `sharing::administration_needs_a_fresh_authentication` | `api.rs` `administrators_manage_users_groups_roles_and_policy` | written |
| 10 | `sharing::links_open_only_for_whom_they_are`, `::opening_links_is_limited_for_each_source`; the altered tenant segment in `cross_tenant::tokens_work_only_where_they_were_issued_for` | `api.rs` `links_ask_for_what_they_were_made_with` | written |
| 11 | `hierarchy::what_the_trash_refuses` | — | written. The locks are set by SQL: M2 has no endpoint for them |
| 12 | `listing::a_page_ends_at_the_scan_budget` | `cs-authz/tests/listing.rs` | written |
| 13 | `sharing::guests_and_policies` | `api.rs` `guests_see_only_whom_they_work_with` | written |
| 14 | `revocation::no_write_commits_after_the_revocation`, `::an_old_projection_lets_no_write_through` | `api.rs` `a_write_through_a_link_that_is_revoked_meanwhile_is_refused` | written |
| 15 | `revocation::what_expires_is_refused_in_time` | `reconcile.rs` `shares_and_links_end_when_their_time_is_over` | written |
| 16 | `config.rs` `revocation_staleness_s_range_enforced` | `cli.rs` `check_config_names_the_failing_timing_inequality` | written (M0 suite) |
| 17 | `load::sampling_and_activity_stay_within_their_budgets` (ignored) | — | written; budget as in §1 |
| 18 | `hierarchy::edits_of_a_folder_do_not_notice_what_is_created_below` | `hierarchy.rs` `creating_below_a_folder_never_changes_its_version` | written |
| 19 | `sharing::links_open_only_for_whom_they_are`; session revoke in `revocation::revocations_of_identities_reach_every_node_in_time`; the decision alone, without the check of the session, in `::a_link_ends_with_the_session_that_opened_it` | `api.rs` `links_ask_for_what_they_were_made_with` (in part) | written; the last one not run |
| 20 | `activity::a_late_delete_hides_no_new_event` | `cs-authz/tests/updater.rs` `old_events_are_found_and_a_late_delete_loses_nothing` | written, not run |
| 21 | `activity::events_from_before_the_upgrade_are_found` | the same test | written, not run |
| 22 | `config.rs` `timings_that_cannot_keep_the_bound_are_refused_by_name` | `cli.rs` `check_config_names_the_failing_timing_inequality` | written, not run |
| 23 | `revocation::an_old_projection_lets_no_write_through` | `context.rs` `a_read_with_the_token_of_a_revocation_never_sees_the_time_before_it` | written |
| 24 | `hierarchy::no_move_commits_after_the_policy_forbids_it` | `hierarchy.rs` `a_move_and_a_policy_change_wait_for_each_other`, `cross_space_moves_need_both_space_policies` | written |
| 25 | `hierarchy::what_the_trash_refuses` | `hierarchy.rs` `only_shared_spaces_can_be_trashed_and_a_restore_checks_the_version` | written |
| 26 | `hierarchy::what_the_trash_refuses` | the same test | written |
| 27 | `listing::listings_are_exact_while_the_layout_changes`, `crash::a_rebucket_survives_a_crash_after_every_step` | `batches.rs` `a_listing_is_exact_while_the_folder_is_rebucketed_and_changed` | written |
| 28 | `cross_tenant::an_idempotency_key_belongs_to_its_principal` | `sagas.rs` | written |
| 29 | `crash::a_refused_creation_keeps_its_problem_through_crashes` (refused at P) | `sagas.rs` `a_refused_creation_keeps_its_problem_and_leaves_nothing` (S1) | written |
| 30 | `crash::a_repeated_creation_gets_the_first_answer` | `sagas.rs` `a_request_creates_once_and_repeats_its_answer` | written |
| 31 | `crash::a_repeated_creation_gets_the_first_answer` | `sagas.rs` `an_outdated_decision_is_taken_again_once_for_each_step` | written |
| 32 | `order::of_two_errors_the_first_in_the_order_is_returned` (each two neighbours that one request can meet, and some further apart), `existence::who_sees_a_resource_learns_what_is_wrong` | `hierarchy.rs` `errors_are_reported_in_the_order_of_the_contract` | written; `order::*` not run |
| 33 | `listing::a_full_folder_gets_more_buckets_by_itself` (bounds the number of reports), `::each_trigger_is_reported_once_in_a_window` | `hierarchy.rs` `entries_follow_the_bucket_layout_and_full_folders_are_reported_once_per_window` | written; the second one not run |

The M0 additions at the end of §13.1 are in `crates/cs-qa-tests/tests/outbox.rs`: `an_activity_row_commits_with_its_event_or_not_at_all`, `an_append_beside_a_delete_never_leaves_an_event_without_a_row`, `a_late_delete_removes_nothing_new`, `the_activity_poll_reads_its_index`. They are written and have not been run. The engineers' tests for the same points are in `cs-db/tests/db.rs`.

"Not run" in this table: written on 2026-12-24 while the functional suite was running on 1889fd4, and since then only checked by clippy, never built or run. One pair of errors has no test, because §7.5 can be read both ways: moving a space with a wrong version (`precondition_failed`, or `invalid_request` because a space has no parent).

## 3. Saga fault injection

A saga is run once to learn its crash points, then once for each point. The points are after each step's transaction (a lost acknowledgement) and after each update of the operation record.

| Saga | QA test | What it adds |
|---|---|---|
| `resources.create` | `crash::a_creation_survives_a_crash_after_every_step`, `::a_refused_creation_keeps_its_problem_through_crashes` | over HTTP; parent trashed, and share revoked, between S1 and P; crashes during compensation |
| `resources.bulk_move` | `crash::a_bulk_move_survives_a_crash_after_every_batch` | 105 items, two batches; an item trashed and one moved by someone else in between |
| `resources.rebucket` | `crash::a_rebucket_survives_a_crash_after_every_step` | changes and listings while the saga is interrupted; one batch only (more in the engineers' `batches.rs`) |
| `tenant.bootstrap`, `user.personal_space`, `tenant.first_admin` | `crash::provisioning_survives_a_crash_after_every_step` | started by the events; asked for twice |

The point after a batch and before its record update (`AfterBatch`, rev 22) is among them, for the bulk move and the rebucket; the tests fail if it is missing. A bulk move's batch also ends after a second, so the number of its batches differs between runs: a later point that a run does not reach is recorded, not failed.

## 4. How the numbers are taken

- **Deployment.** `tests/m2/fx.rs` builds N API nodes in one process, each with its own revocation consumer and caches, over four leased databases. The parts of the control side are separate tasks that a test can stop. Two tests run the product's `Control` instead. The network between hosts is not part of any number (contract §12).
- **Times.** Tests that measure S use the default policy (S = 2 s). All others use S = 30 s, so that a slow host does not fail them.
- **Revocation bound.** T0 is the moment the revoking client has its answer; for an expiry it is `expires_at` itself, which is stricter than §5.1. Delivery is when the signed record is in the feed, application when the consumer has applied it, denial when the first refused request that began after T0 is answered. Every sample must be denied within S.
- **Sample size.** Five of each type in every run, and 100 of each type for the gate (`CS_QA_REVOCATIONS=100`), the smallest number for which "99%" means something.

## 5. Runs for the gate

Dev host: one machine, one NVMe, one failure domain. On mains power, nothing else running.

```sh
export CS_REQUIRE_DB=1 CS_TEST_DATABASE_URL=postgres://yugabyte@localhost:5433/yugabyte \
  CS_TEST_VALKEY_URL=redis://localhost:6379
# 1. The suite, three times in a row. `clocks::*` starts the binary, so it has to be current.
cargo build -p cs
cargo test -p cs-qa-tests --features m2-contract --test m2 -- --test-threads=2
# 2. The revocation bound with the gate's sample size.
CS_QA_REVOCATIONS=100 cargo test --release -p cs-qa-tests --features m2-contract --test m2 -- \
  --test-threads=1 revocation::
# 3. Load measurements.
cargo test --release -p cs-qa-tests --features m2-contract --test m2 -- --ignored --test-threads=1 load::
# 4. Existence-hiding timing: docs/qa/M2-existence-timing.md §10.
```

Numbers go to `target/qa-m2-logs/measurements.txt`.

## 6. Results of the functional runs, 2026-12-23

Dev host, debug build, 1 or 2 test threads, load average 5 to 12 (other programs were running). Command: §5, 1, with module filters. After the merge of rev 23 (`m2/slice-8`): crash, stale, sharing, cross_tenant, existence, reconcile, `revocation::revocations_of_identities_…`, `revocation::what_expires_…` and `logscan::secrets_…`. Before it, on rev 22: listing, hierarchy, the rest of revocation and logscan.

Passed: all but these three. The TL ruled on each in rev 24, and the tests follow the ruling; they have **not been run since**.

| Test | Finding | Ruling (rev 24) |
|---|---|---|
| `stale::a_node_that_cannot_prove_it_is_current_refuses` | `POST /spaces` and `POST /resources` were answered and committed on a stale node | GATE-F1: every request with an access token is refused. The test has no exemptions any more, and repeats an earlier creation too |
| `stale::a_takeover_works_at_the_shortest_staleness` | rule (e) made nodes stale during a takeover | GATE-F2: the age of the tick counts between heartbeats |
| `existence::who_sees_a_resource_learns_what_is_wrong` | a move into a file is `permission_denied` | GATE-F3: as intended |

`stale::a_takeover_makes_no_node_stale_and_loses_nothing` (S = 2 s) passed three times and failed once, next to another test.

### Rev 26 (`m2/slice-8` at 8748845), the whole functional suite

Dev host, debug build, 2 test threads, load average 5 to 9. Each of the 52 tests ran on this revision, in two commands (`rules::`, `stale::` and `existence::who_sees` first): **51 passed, 1 failed**. The three tests above passed. Load and timing tests were not run.

`rules::a_slice_that_keeps_failing_is_left_out` failed twice: `relation "reconciler_state" does not exist`. The migrations `0103_reconcilers` (authz) and `0103_expiry_indexes` (resources) are files that no `migrations()` names, so no database gets them. With the table created by hand (diagnosis only, not in the suite) the test passed. This is GATE-N4, fixed in 6eaad49. The rows of `docs/traceability.md` name the tests that passed.

### Rev 28 (1889fd4)

Run by the TL on the dev host, debug build, 2 test threads: `creators::*` (8) and `rules::*` (14), **22 passed, 0 failed**, 908 s. `rules::a_slice_that_keeps_failing_is_left_out` is among them, so GATE-N4 is closed. The whole functional suite followed on the same commit, with 2 threads: **61 passed, 2 failed**, 7 ignored, 2,861 s.

| Failed | Why | Now |
|---|---|---|
| `stale::a_read_waits_for_the_disabling_it_names` | It expected 503 for the link token of a disabled member. Since rev 28 that token ends with the session (§5.2), so 401 is right | corrected, not run |
| `stale::a_takeover_works_at_the_shortest_staleness` | It accepted no refusal at all. A tenant with a waiting change may be stale after H + L_p (§2.5 (e), rev 24) | accepts that, later than L_p after the kill, and records it; not run |

## 7. Rules of rev 23, and the challenge to GATE-F2

Written on 2026-12-23. Results: §6, rev 26 and rev 28.

| Rule (§15.11) | QA test |
|---|---|
| S68-F1 who becomes the first administrator | `rules::only_a_link_that_says_so_makes_the_first_administrator` (links of M1, events without `grants_admin`, the reconciler, two requests at once) |
| S68-F2 guests in groups with a tenant role | `rules::a_guest_gets_nothing_from_a_group_that_administers` (`admin` and `auditor`, direct and nested; every admin endpoint) |
| S68-F3 giving a guest more | `rules::giving_a_guest_more_needs_policy_and_step_up` (guest, group, nested group; members need neither) |
| S68-F4 endings below the trash | `rules::what_was_shared_ends_below_a_trashed_folder`, `::stuck_shares_do_not_keep_others_from_ending` (450 stuck rows in each table) |
| S68-F5 a policy change is answered after its commit | `rules::a_policy_change_that_happened_is_never_refused` |
| S68-F6 setup links and disabling | `rules::a_setup_link_does_not_outlive_the_disabling_of_its_user` |
| S68-F7 repeated requests for a token | `rules::a_repeated_request_shows_a_token_only_to_an_administrator` |
| the last administrator | `rules::the_last_administrator_is_a_user` |
| S68-F9 a slice that keeps failing | `rules::a_slice_that_keeps_failing_is_left_out` (takes more than a minute) |
| S68-F10 keys of members on one link | `rules::members_on_one_link_have_their_own_keys`. Their rate limits are not tested |
| GATE-N1 (rev 25), revocations of an idle tenant | `stale::an_idle_tenant_is_not_served_from_before_a_stuck_revocation`; also that a request is answered within L_p. `load::waiting_for_a_stuck_tenant_beside_another_one` (load run): 200 waiting clients do not harm another tenant |
| GATE-N2 (rev 25), the position of the expiry pass | `rules::stuck_shares_do_not_keep_others_from_ending` |

S68-F8 and the referrer part of S68-F11 are rules of the shell and not covered here.

## 8. Owner decisions N10 and N12 (rev 27, rev 28)

Written on 2026-12-23 against `m2/slice-8` at ec58f02 and adjusted to 2422b63, which resolves what QA found by reading rev 27 (R27-1 to R27-6). All passed on rev 28 (§6).

| Rule | Tests |
|---|---|
| N10 who creates through a link owns it | `creators::who_creates_through_a_link_owns_it` (row, tuple, event; the link ends; no more than the link gives) |
| N10 the answer to a creation | `creators::the_answer_to_a_creation_lists_what_its_creator_may_do` (space, folder and file, directly and through a link, compared with a read; R27-4) |
| N10 no member, no creation | `creators::nobody_without_an_account_creates` (not signed in, guest, other tenant, ended session, link token; lower roles; spaces and bulk moves) |
| N10 operations | `creators::a_link_shows_only_its_own_operations` |
| N10 between the steps | `creators::a_creation_through_a_link_needs_the_link_and_its_member_until_the_end` (link revoked or expired, session ended, member disabled; the member's own share does not count) |
| N10 after the session | `creators::a_link_token_ends_with_the_session_it_was_opened_in` (session ended, member disabled: 401 for everything, at once; not after a refresh or the end of another session; link revoked: repeats are answered; R27-1) |
| N10 keys | `creators::a_key_is_the_members_with_and_without_the_link` (directly, through a link, through another link, in either order, also after a refusal; creations and renames; R27-2) |
| N10 `anyone` links that name a member | `creators::an_anyone_link_serves_its_members_like_everybody` (also a member who is not projected yet, for both audiences; R27-3) |
| N12 guests and groups | `rules::no_guest_joins_a_group_while_external_sharing_is_forbidden` |
| N12 with a change of the policy | `rules::a_guest_and_a_change_of_the_policy_have_an_order`. The bound D_w itself is not measured (R27-5 is checked by reading only) |
| N12 with a removal | `rules::a_repeated_request_brings_no_removed_guest_back` (looks for a race: a pass does not exclude it; R27-6) |

Since rev 28 a link token is refused by its session before a decision is taken. So `session_revoke_of_a_link` in `revocation::revocations_of_identities_reach_every_node_in_time` no longer measures how the end of a session reaches the decisions about a link. That a decision refuses it is still tested by `creators::a_creation_through_a_link_needs_the_link_and_its_member_until_the_end`, without a time.

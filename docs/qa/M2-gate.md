# M2 QA Gate — Resources and Authorization

Owner: QA Engineer. Decision: Team Leader. Sources: spec §4, §6, §19.1, §19.3, App. D, F.1, L.5, L.6; docs/SPEC_ERRATA.md (C1–C14); docs/contracts/M2-resources-authz.md (FROZEN rev 14, §19 gate suites, every changelog ruling); docs/contracts/openapi/m2.yaml.

The gate passes only when every item marked **[blocking]** passes on the merged branch `milestone/m2-resources-authz`. Items run in order on a clean checkout and are recorded in §7.

---

## 1. Preconditions

```sh
git checkout milestone/m2-resources-authz && git status --short   # empty
docker ps                                                          # cs-dev-yugabyte-1, cs-dev-valkey-1 up (never restart YugabyteDB)
export CS_TEST_DATABASE_URL=postgres://yugabyte@localhost:5433/yugabyte
export CS_TEST_VALKEY_URL=redis://localhost:6379 CS_REQUIRE_DB=1
export CARGO_BUILD_JOBS=2                                          # memory-constrained dev host
```

The dev host has one NVMe, which is one failure domain. No durability claim is made or tested. Nothing is `production-ready`.

## 2. CI [blocking]

`scripts/ci.sh --with-db` must print `CI OK` (fmt, clippy, workspace tests, web, opaque-wasm freshness, trace-lint, e2e).

## 3. Independent QA suite [blocking]

### 3.1 How the suite binds to the product

`crates/cs-qa-tests/tests/m2/` is one test binary behind the feature `m2-contract` (implies `m1-contract` and `m0-contract`). It is written from the spec and the frozen contract. Only two modules name implementation APIs:

- `m2/fx.rs` — the **M2 adapter**.
- `m1/fx.rs` — the M1 adapter, which M2 reuses for OPAQUE sign-in and log capture.

**`World` (`fx.rs`).** It assembles one deployment the way `cs serve --dev` assembles the `api` and `worker` roles (`crates/cs/src/main.rs`: `serve`, `start_authz_worker`, `start_authz_api`, `start_resources_worker`, `build_resources_api`):

- **Databases.** Four leased QA pool databases (`qa_pool_*`, lease-and-reset harness of M1-gate §3.1): authz, resources, identity, operations.
- **API nodes (N).** Each has its own revocation consumer, decision cache (no Valkey, the dev Valkey, or an unreachable Valkey), ADS, gate and `ResourcesApi`. The router is the `cs serve` router: `public_routes` + identity routes + resource routes behind the M0 middleware, with the `revocation` and `projection` readiness barriers.
- **Worker.** Projector (50 ms), heartbeat publisher (250 ms), resources worker (250 ms), saga reconciler, share expiry. Each loop can be stopped on its own (stopped publisher, paused projector through the projector's own hook).
- **Users are real.** The first admin registers with a setup link (the `cs admin` path) and gets `admin` from `identity.setup_link.completed` through the resources worker. Members are invited through `POST /api/v2/admin/users` and register from the emailed invitation. Guests register from the guest-share invitation. Everyone signs in with OPAQUE, so tokens carry `av`.

**Black-box first.** Everything goes over HTTP on a node router. The database is used only where §19 needs it:

- journal contiguity and split (`journal_*`, `journal_counters`);
- crash injection (the saga executor and resource-service crash hooks, the projector hooks);
- stale-feed injection (`heartbeats`, `tenant_feed_heads`, `deployment_epoch`);
- the stored-secret scan (every row of every table, as text).

### 3.2 Self-check

```sh
cargo clippy -p cs-qa-tests --features m2-contract --tests -- -D warnings
```

### 3.3 Run

```sh
cargo test -p cs-qa-tests --features m2-contract --test m2 --no-fail-fast -- --test-threads=2
cargo test -p cs-qa-tests --features m2-contract --no-fail-fast -- --test-threads=2   # + M0/M1 binaries
```

Measurements are appended to `target/qa-m2-logs/measurements.txt`; the captured in-process TRACE log goes to `target/qa-m2-logs/inproc-<pid>.jsonl` (not committed).

### 3.4 Suite coverage (contract §19)

| § 19 suite | Tests (`qa:m2/<file>::<test>`) |
|---|---|
| 1 Cross-tenant (L.5 subset) | `cross_tenant::b_principal_refused_on_every_m2_endpoint_for_a_ids` (every M2 route × {ID, URN, URN with B's tenant} × {member, tenant admin}; directory, admin, operations, batch move; B listings never contain A data), `cross_tenant::a_cursors_tokens_and_handles_rejected_for_b` (A's cursor replayed by B, tenant swapped in the payload; A's consistency context, swapped tenant, other `sub`; A's `vector` snapshot handle), `cross_tenant::link_tokens_with_swapped_tenant_and_foreign_user_are_not_found`, `cross_tenant::b_writes_naming_a_principals_are_refused` |
| 2 Existence hiding | `existence::not_found_byte_identical_for_absent_foreign_hidden_purged` (11 operations × absent / absent URN / foreign / foreign URN / hidden / purged / malformed, plus move destinations; raw bytes compared with `request_id`/`instance` blanked), `existence::permission_denied_and_resource_trashed_only_with_view` (the §13 order 1→4) |
| 3 Revocation bound | `revocation::resource_side_revocations_within_bound`, `revocation::identity_side_revocations_within_bound`, `revocation::simultaneous_reads_and_revocation` (L.6-4), `revocation::paused_projector_fails_closed_after_revocation` ([R2]), `revocation::concurrent_writes_vs_acl_change_never_commit_after` ([OP-5]), `revocation::valkey_cache_entry_never_used_after_revocation` ([R3]), `stale::stopped_heartbeat_publisher_makes_node_stale_within_s`, `stale::injected_feed_gap_makes_node_stale_within_s`, `stale::corrupt_heartbeat_signature_makes_node_stale`, `stale::epoch_regression_makes_node_stale` |
| 4 Listing guarantees | `listing::stable_entries_exactly_once_under_concurrent_mutation`, `listing::guarantees_hold_during_rebucketing_grow_and_shrink`, `listing::writer_interleaved_at_every_layout_switch_step` ([R9]), `listing::cursor_tamper_expiry_and_authz_requirement` ([R10], [R19]), `listing::folder_changes_mid_listing` (19.3-5) |
| 5 Stale projection | `stale::paused_projector_with_write_token_fails_closed_within_budget`, `stale::valkey_down_means_misses_only` |
| 6 Crash injection | `crash::creation_saga_crash_after_every_step`, `crash::guest_share_saga_crash_after_every_step`, `crash::bulk_move_crash_after_every_step`, `crash::shard_split_crash_after_every_step`, `listing::writer_interleaved_at_every_layout_switch_step` (re-bucketing), `crash::projector_crash_before_commit`, `crash::two_concurrent_heartbeat_publishers_stay_monotone`, `crash::tenant_rebuild_crash_and_resume` |
| 7 Journal | `journal::contiguity_under_concurrent_writers_and_gap_detection` (incl. [R15] hash mod J computed independently with BLAKE3), `journal::split_under_concurrent_writers_loses_nothing` |
| 8 Performance smoke | `perf::perf_smoke_records_latencies` (recorded only) |
| 9 Hierarchy races | `hierarchy::concurrent_opposite_moves_never_create_a_cycle`, `hierarchy::depth_256_and_create_racing_a_deepening_move` ([R8]), `hierarchy::subtree_purge_uses_only_f1_transitions` ([R7]) |
| 10 Sharing security | `sharing::share_to_email_is_uniform_for_members_and_non_members` ([R14]), `sharing::invitation_links_absent_from_responses_records_and_logs` ([R1]), `sharing::link_and_access_tokens_are_not_interchangeable` ([R6]), `sharing::link_principals_are_capped` ([R6]), `sharing::link_audience_policy_and_passwords` ([R4]), `sharing::guest_restrictions` (5.1-1) |
| Log scan | Every test ends with `World::finish`, which scans the captured TRACE log (all crates, JSON). It looks for every secret registered from requests, responses, the notifier and the KMS-loaded cursor keys (raw, hex, base64): link tokens, link access tokens, link passwords, invitation and setup links, refresh/access tokens, cursor HMAC keys. It also scans the M1 shapes and the `ls1` shape. `logscan::m2_secret_flows_leave_no_secret_in_the_log` runs every secret-bearing M2 flow; `logscan::scanner_detects_each_m2_secret_shape` checks that the scan cannot pass vacuously. |

Also updated for M2: `support/spec.rs` `SIG_CONTEXTS` adds `journal-routing/v1` (M0 rev 7); the QA signing vectors are regenerated by `vectors/gen/gen_sig_vectors.py` (17 valid, 65 invalid, all cross-checked with OpenSSL). `ROLES_NOT_IN_M0` drops `worker` (M2 §16).

## 4. Repeatability [blocking]

The full suite runs three times in a row. Afterwards no `qa_pool_*` database is non-empty or leased.

## 5. Traceability [blocking]

Rows verified by this gate list their `qa:m2/…` tests (`docs/traceability.md`). A row whose QA test fails is not `tested`.

---

## 7. Results

Recorded by QA on `m2/qa` (base `milestone/m2-resources-authz` fbeb057, rev 14) on 2026-12-02/03. The milestone branch has since moved to rev 15 (b0e6373: frontend F3 and the rev 15 gap list); the backend under test is unchanged by it. Raw evidence: `target/qa-m2-logs/measurements.txt` (not committed).

| Item | Status | Evidence |
|---|---|---|
| 1 Preconditions | PASS | YugabyteDB and Valkey up for the whole run; containers not restarted. |
| 2 CI | FAIL (1 known web test) | `scripts/ci.sh --with-db` on `m2/qa` a18f6a6: fmt, clippy, Rust unit and DB tests pass (0 failures), and e2e passes 16/16. Web vitest has 577/578 passing. The one failure is `resources.openapi.test.ts` ("covers every M2 resource … route"), which fails on the milestone branch for a known reason that the frontend engineer is fixing; QA did not touch it. Because the script stops there, web typecheck/lint/build and trace-lint did not run under it. QA ran `scripts/trace-lint.sh` separately: OK. The QA M0/M1 binaries touched by this change (`signing` 9/9, `config` 12/12 with `m1-contract`) pass. |
| 3.2 Self-check | PASS | `cargo clippy -p cs-qa-tests --features m2-contract --tests -- -D warnings` clean. |
| 3.3 QA suite | FAIL (product findings) | 43 of 47 tests pass; the 4 failures are M2-F1, F2, F4 and F5 (§7.1, §7.4). M2-F3 is a gate gap found by code review. |
| 3.4 Log scan | PASS | No registered secret or secret shape in any captured TRACE segment, for every M2 flow (`logscan::m2_secret_flows_leave_no_secret_in_the_log`). |
| 4 Repeatability ×3 | NOT RUN | Every test ran at least twice across the reruns; the formal ×3 run waits for the fixes. |
| 5 Traceability | PASS (rows updated) | §7.6. |

### 7.1 Suite results (latest run of each test)

| Suite | Pass / total | Failing tests (finding) |
|---|---|---|
| 1 Cross-tenant | 3 / 5 | `b_writes_naming_a_principals_are_refused` (M2-F1), `admin_operations_on_unknown_users_are_not_found` (M2-F2) |
| 2 Existence hiding | 2 / 2 | — |
| 3 Revocation (incl. stale node) | 11 / 11 | — |
| 4 Listing | 5 / 5 | — |
| 5 Stale projection | 2 / 2 | — |
| 6 Crash injection | 5 / 7 (re-bucketing is in suite 4) | `guest_share_saga_crash_after_every_step` (M2-F5), `shard_split_crash_after_every_step` (M2-F4) |
| 7 Journal | 2 / 2 | — |
| 8 Performance smoke | 1 / 1 | numbers only (§7.3) |
| 9 Hierarchy | 3 / 3 | — |
| 10 Sharing | 7 / 7 | — (M2-F6 is recorded, not asserted; §7.4) |
| Log scan | 2 / 2 | — |
| **Total** | **43 / 47** | No test is `#[ignore]`d: none blocks the suite. |

The M2 work changes nothing in the M0/M1 binaries except `support/spec.rs` (`SIG_CONTEXTS` + `journal-routing/v1`, `ROLES_NOT_IN_M0` − `worker`), the regenerated signing vectors, and accessors added to `m1/fx.rs`. Those binaries run in CI (§2).

**Harness defects found and fixed by QA during the run** (not product findings):
- **Log scan cost.** The first in-process scan copied and scanned the whole TRACE log once per registered secret. A 4-world run spun for over 20 min and grew to 2.7 GB. The scan is now one pass, with a single alternation of the distinct secrets, over the segment written during the world's lifetime; segments that no live world needs are discarded.
- **False secrets.** Problem bodies were registered as M1 "code" secrets (`resource_trashed` is 16 bytes long). Only successful bodies are registered now.

### 7.2 Measured revocation numbers (dev host, debug build, two API nodes, one NVMe)

Commit → denial at the API. The clock starts when the revoking response arrives (an upper bound of the commit instant) and stops at the end of the first refused request that started after it. 69 samples, 17 kinds:

| Kind (§6.5) | n | median ms | max ms |
|---|---|---|---|
| share.revoked | 7 | 104 | 175 |
| share.updated (Editor → Viewer, writes) | 7 | 118 | 204 |
| share.expired (from `expires_at`) | 7 | 74 | 81 |
| link_share.revoked | 7 | 104 | 144 |
| link_share.updated (Editor → Viewer, link writes) | 7 | 103 | 174 |
| link_share.expired (from `expires_at`) | 5 | 12 | 14 |
| resource.moved (out of the shared folder) | 4 | 137 | 154 |
| resource.inherit_changed | 4 | 80 | 141 |
| resource.trashed | 4 | 87 | 92 |
| resource.purged | 4 | 90 | 92 |
| identity.group.membership_changed (direct) | 2 | 182 | 182 |
| identity.group.membership_changed (nested group removed, L.6-4) | 2 | 182 | 182 |
| identity.user.disabled | 2 | 19 | 19 |
| identity.session.revoked | 2 | 107 | 107 |
| tenant role revoked (acl change on `core.tenant`) | 2 | 195 | 195 |
| identity.tenant.policy_changed (`link_sharing` → disabled) | 2 | 136 | 136 |
| share.revoked, two nodes with Valkey ([R3]) | 1 | 94 | 94 |
| **All** | **69** | **p50 98** | **p99 204, max 204** |

- **Bound.** 99% ≤ 2 s and 100% ≤ S = 2 s: met with a wide margin. **Requests that started after the commit and were allowed: 0** in every sample, for reads and for writes.
- **Simultaneous read/revoke** (L.6-4; 8 readers on 2 nodes, 6 rounds):
  - in each round, 3–5 reads that had started before the commit were allowed after it, the last one ending 31–73 ms after the commit;
  - no read that started after the commit was allowed.
- **Concurrent writes vs. an ACL downgrade** ([OP-5]; 6 rounds of 71–81 writes): 0 writes committed after the commit, and 0 overlapping writes committed.
- **Stale node:**
  - Stopped heartbeat publisher: stale after 1.83 s and 2.05 s (≤ S + one heartbeat interval).
  - Feed gap: stale after 265 ms and 397 ms (`gap`).
  - Corrupt heartbeat signature: stale after 128 ms and 133 ms (`bad_signature`).
  - Deployment-epoch regression: stale after 174 ms (`epoch_regression`).
  - In every case: each protected route answers 503 `revocation_stale` (retryable, with `retry_after_ms`) and `/readyz` fails, while `/healthz`, JWKS and link resolve stay public.
- **Paused projector** ([R2], suite 5): `projection_behind` with the unsatisfied `consistency_token` after 1.04–1.08 s (budget 1.0 s), with or without the write's token. Never an allow on the older projection.
- **Sharing:**
  - a link token after its session was revoked: refused after 13 ms;
  - an `anyone` link after tightening `link_sharing` to `tenant`: refused after 98 ms;
  - an expired link: refused in 15 ms.

### 7.3 Performance smoke (dev host, debug build, not H.2 evidence)

| Operation | p50 ms | p95 ms |
|---|---|---|
| GET, repeated (cache-eligible) | 18 | 29 |
| GET, 60 distinct items | 34 | 46 |
| rename | 99 | 119 |
| create (creation saga) | 142 | 174 |
| children page of 100 (batch_check) | 1,050 | 1,159 |

The page of 100 entries takes 1,050 ms, against an H.2-4 target of p50 15 ms. This run is a debug build with tests running in parallel, so it is not evidence. But the gap is two orders of magnitude, so `batch_check` on a listing page should be profiled early in M8.

### 7.4 Findings against the implementation (reported to the TL)

| ID | Severity | Finding | Test (reproduction) | Reference |
|---|---|---|---|---|
| M2-F1 | Medium | **Shares and tenant roles accept principals that do not exist in the tenant.** A tenant-B member shares B's item with the user ID of a tenant-A user, or with a random UUID, as `user` or `group`: 201, `state: active`. A tenant-B admin grants `auditor` to the same IDs: 200. Adding such a user to a B group is correctly refused. No data crosses tenants: the A user still gets `not_found` on the B item. But B stores tuples whose subject is a foreign or nonexistent principal, which breaks App. E ("references to other domains are … validated by sagas and reconcilers"). | `cross_tenant::b_writes_naming_a_principals_are_refused` | 15.2-1, L.5-1, App. E, contract §8.1, §12 |
| M2-F2 | Low | **Admin operations on an unknown user are not `not_found`.** `:disable` and `:enable` on a user ID that does not exist, or that belongs to another tenant, answer 409 `conflict` ("the user is unknown or already disabled"). GET, PATCH and the directory answer `not_found`. The body is identical in both cases, so there is no cross-tenant oracle; the cross-tenant test checks byte-identity with the absent case and passes. The failing test lists every admin route that answers something other than `not_found` for an unknown user. | `cross_tenant::admin_operations_on_unknown_users_are_not_found` | App. D.2/D.3, m2.yaml `x-cs-codes` |
| M2-F3 | Medium (gate gap) | **`cs serve` never splits shards or re-buckets folders, and cannot verify a split routing.** By code review of `crates/cs/src/main.rs`: the worker role runs the projector, publisher, reconciler, resources worker, saga reconciler, share expiry and trash purge, but nothing calls `check_layout`, `start_rebucket` or `split_shard`, and no `SplitTrigger` is attached. The services are built with `Router::new()`, which has no `journal-routing/v1` resolver or key, so a routing generation ≥ 2, if one existed, would refuse every write with `internal`. The mechanisms pass every QA test when driven directly. What is missing is the production triggers of §4.3 and §16 ("worker role: … shard split, re-bucketing"). Not testable black-box until wired (like M1 F-4). | Code review. The library is driven by `crash::shard_split_crash_after_every_step` and `listing::guarantees_hold_during_rebucketing_grow_and_shrink` | contract §4.3 (trigger), §7.1, §16; OP-2 |
| M2-F4 | Low | **A create routed to a paused shard answers `conflict`, not `unavailable`.** While a split is stopped after its pause or children step, creates that route to the paused shard answer 409 `conflict` "the creation was rolled back; retry with a new Idempotency-Key". That is non-retryable, and it happened to all 7 refused writes. §4.3 step 1 requires a wait of up to 2 s, then `unavailable` (retryable). The write itself is correctly not applied. | `crash::shard_split_crash_after_every_step` | contract §4.3 step 1, App. D.3 |
| M2-F5 | Medium | **After a crash, a guest share completes, but retries with the same key never return it.** The test crashes the node after each of the 7 guest-share saga points; the failure occurs at 6 of them (running-pre-pivot, guest step, share step, pivot committed, completing, invite step). In each case the worker's reconciler completes the saga: the share exists and the invitation was sent. Yet every retry with the same `Idempotency-Key` answers 504 `outcome_unknown` for more than 45 s, with the reconciler running every 0.5 s. The in-progress idempotency claim (rev 14 (2)) is never resolved, so D.3 ("retrying with the same key returns the original result") fails. The creation saga, crashed at the same points, converges. | `crash::guest_share_saga_crash_after_every_step` | App. D.3, M0 §5.3 (`outcome_unknown` only while the outcome is not known yet), contract §8.2, rev 14 (2) |
| M2-F6 | Low | **Share-to-email leaks membership through timing.** With `external_sharing = allowed`, the response shape is identical for member and non-member addresses, so the [R14] shape check passes. But non-member shares (the guest saga) are 100–150 ms slower: median 132–162 ms for members, 258–262 ms for non-members. A caller with `share` can therefore tell which addresses belong to members. Impact is low: members can already read the directory (`read_directory`), and guests cannot share externally. Recorded only. | `sharing::share_to_email_is_uniform_for_members_and_non_members` (measurement lines) | contract §8.2 [R14] |

### 7.5 Open questions for the TL (contract ambiguities, not findings)

- **Q-1 ([R14] vs §8.2).** The contract itself makes share-to-email distinguishable, and the implementation follows it:
  - with `disabled`, a non-member gets `state: rejected, invite: none`, while a member gets `active, sent`;
  - with `requires_approval`, a non-member gets `pending_approval`.

  The suite asserts equal shapes for all three policies and fully equal responses only for `allowed`. Is "a caller learns nothing about which addresses belong to tenant members" meant only for `allowed`? If not, this needs a ruling, for example answering `rejected` / `pending_approval` for members too, or putting no state in the response.
- **Q-2 (lookup cursor `kv`).** `lk1.` lookup cursors carry the key version (`kv`) in their payload. Rev 8 says listing cursors carry no key version, and rev 5 (10) gives lookup cursors "the same rules as §7.2". Is `kv` allowed in lookup cursors?
- **Q-3 (deployment epoch).** After the deployment epoch was raised (by SQL on `deployment_epoch`), a token issued afterwards, whose `av` carries the new epoch, got `projection_behind` on every request. Older tokens kept working. The injection is artificial, since restore is M8 and has no API yet. Should the ADS satisfy an `av` whose deployment component equals the current `deployment_epoch`? Worth checking before M8.
- **Q-4 (depth origin).** The suite reads "depth ≤ 256" with the space at depth 0; the deepest accepted resource is at depth 256. Please confirm the origin.
- **Known gap, not reported again:** `GET /api/v2/shared-with-me` is not implemented (rev 15 (1)). The cross-tenant test only checks that it never returns A data.

### 7.6 Traceability

Rows that now list `qa:m2/…` tests:
- **Status changed:**
  - L.5-2 and 6.6-18 → `tested`.
  - L.5-1 → `in-progress` (was `deferred(M2)`).
  - Set back to `implemented` until their QA test passes: 6.5-2 and 6.8-1 (F1), 6.8-2 (F2), 19.1-3, 19.3-1 and 4.3-3 (F3/F4), 6.5-4 (F5).
- **Tests added, status unchanged:** 15.2-1, D.3-1, L.6-4, 6.6-5, 6.6-7, 6.6-8, 6.6-12, 6.4-3/4/5/6/9/15, 8.2-2, 6.1-6, 19.1-2/4/5, 19.3-2/3/4/5/7, C.3-7, F.1-1/2/7, 4.3-4/5/6, 4.4-1, 6.5-3, 5.1-1, 5.5-2.
- **Numbers only, status unchanged:** H.2-1..4 and H.2-10.

`scripts/trace-lint.sh` passes.

### 7.7 Recommendation

**Do not pass the M2 gate yet.** The blockers are:
- **M2-F1:** data-model integrity.
- **M2-F5:** the D.3 idempotency contract fails on a security-relevant flow.
- **M2-F3:** the §16 worker tasks are missing, unless the TL rules that the mechanism alone is enough for M2.

M2-F2, M2-F4 and M2-F6 are low. They can be fixed in the same slice or ruled on.

Everything else in contract §19 passes:
- the full cross-tenant matrix;
- byte-identical existence hiding;
- every revocation kind well inside the bound, with zero unauthorized reads or writes after commit;
- every stale-node case;
- the listing guarantees under churn and during re-bucketing;
- journal contiguity and split;
- the hierarchy races;
- the separation of link and access tokens;
- the log scan.

After the fix slice: rerun §3.3 three times (§4), then §2.

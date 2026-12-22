# Team Leader handoff (state during M2 slice 5, 2026-12-22)

Read this first in a new session, then `CLAUDE.md`, `docs/IMPLEMENTATION_PLAN.md` §5 and `docs/SPEC_ERRATA.md`.

## Where things stand

| Milestone | State |
|---|---|
| M0 Foundations | Gate passed. Merged to `main`. `docs/qa/M0-gate.md` |
| M1 Identity | Gate passed 2026-11-26. Merged to `main` (5c34fea). `docs/qa/M1-gate.md` §7.5 |
| M2 Resources and authorization | Contract frozen 2026-12-17, now rev 19 (`docs/contracts/M2-resources-authz.md`). **In progress**: slices 1 to 3 are merged into `milestone/m2-resources-authz`; slice 4 (decisions, sampling, write fence, contexts, epochs) is on `m2/authz-decisions`; slice 5 (cursors, listings, bulk moves, rebuckets, shared permission cache) is on `m2/listings`, stacked on it. Both are local, not pushed, and wait for the QA review of revs 18 and 19. See "Next step" |
| M3 Object storage (single node) | Approved, not started |
| M4–M9 | Planned, **not approved**. The owner must approve the scope first |

- **Spec:** v2.4.4 (errata C1–C18; C14–C17 and the provisional C13 rows came with the M2 freeze, C18 with the hierarchy writes). C13 is the table of policy safe ranges. Add to it whenever a new policy without a spec range appears, and get owner approval for each addition.
- **Contracts:**
  - `docs/contracts/M0-foundations.md` is at rev 14 (M2 amendments: saga steps `prepare` and `advance`, partial `control` role, authz and listing-cursor keys, `outbox_activity`, saga rules, `[cluster].id`, `[control.sources]`).
  - `docs/contracts/M1-identity.md` is at rev 17 (`av` is the epoch pair, `disable_user`, `identity.setup_link.completed`).
  - `docs/contracts/M2-resources-authz.md` is at rev 19, frozen; QA reviewed up to rev 16, rev 17 resolves its findings, and revs 18 and 19 are not reviewed yet. Its HTTP surface, with M1's, is `docs/contracts/openapi/m2.yaml`.
  - Every ruling made during the milestone is in the contract's changelog and inline as "(rev N)".
- **Traceability:** `docs/traceability.md`. No M1 row is open. Rows outside the M1 scope were moved to the milestone that delivers them (commit 326e08b). The M2 freeze added 26-6 … 26-8 and split the rows that have an M2 portion and a later one (M2 contract §12, §15.4).

## How we work (owner's rules and preferences)

- **Roles:** the Team Leader (main session) writes contracts, reviews, merges and makes rulings. Engineers and QA are background agents, each on its own branch in a worktree:
  - backend: `mN/backend-K`;
  - frontend: `mN/frontend-K`;
  - QA: `mN/qa`;
  - milestone branch: `milestone/mN-<name>`.
- **Contract first:**
  1. Write `docs/contracts/MN-<name>.md`.
  2. QA reviews it.
  3. The owner decides the open points.
  4. Freeze it.
  5. Then implement.

  During implementation, agents ask the Team Leader instead of guessing. Each ruling becomes a contract revision with a changelog entry.
- **Gates:**
  - Merge to `main` only after the QA gate passes, the Team Leader has reviewed, and CI is green (local `ci.sh --with-db` and GitHub Actions).
  - Don't start the next milestone until the previous gate has passed and the owner says go.
- **The owner likes forms:** ask decisions with the AskUserQuestion tool, recommended option first.
- **Token economy:**
  - Give agents tight, scoped briefs with a short report limit (12–20 lines).
  - Split a milestone into slices.
  - Resume agents with SendMessage after usage limits.
  - Ask agents to commit work in progress early.
- **Security first:**
  - Use vetted crates only, no home-made crypto or protocol code.
  - Never store bearer secrets in plaintext.
  - Keep enumeration resistance.
  - Fail closed where the contract says so.
- **Durability honesty:** the dev host has one NVMe, so there is one failure domain. Never claim more. Nothing is `production-ready`.
- **Commits:** end with the trailer lines from `CLAUDE.md` / the session.

## Dev environment quirks (important)

- **Dev stack:** `docker compose -f dev/docker-compose.yml up -d --wait` starts YugabyteDB on 5433 and Valkey on 6379. Host reboots stop the containers, so check with `docker ps` first.
- **Never `docker compose restart` YugabyteDB with DDL in flight.** It corrupted the master catalog once (M0).
- **YugabyteDB slows down under CREATE/DROP DATABASE churn** (the sys catalog bloats, and DDL goes from about 2 s to over 300 s).
  - Both test harnesses now lease pooled databases (`cs_test_pool_*`, `qa_pool_*`).
  - `scripts/ci.sh --with-db` compacts the sys catalog afterwards.
  - Manual fix: `docker exec cs-dev-yugabyte-1 bin/yb-admin --master_addresses $(docker exec cs-dev-yugabyte-1 hostname):7100 --timeout_ms 600000 compact_sys_catalog`.
  - Probe: create and drop one database should take a few seconds.
- **Memory-constrained host:** use `CARGO_BUILD_JOBS=2` and `--test-threads=2`.
- **wasm-bindgen-cli 0.2.130** is needed locally for the opaque-wasm freshness check, which is otherwise skipped locally. GitHub Actions always runs it.
- **GitHub Actions** frees runner disk (unused SDKs) and uses line-tables-only debug info. Without that, the runner ran out of disk and YugabyteDB refused writes.

## Open follow-ups carried out of M1 (not blockers)

- **M4:**
  - Durable recovery-email delivery. The outbox would carry only `request_id`, and the sender would mint the token at send time.
  - Device notifications.
  - Audit.
- **Contract migrations, once a release is finalized:**
  - drop `auth_txns_expiry_idx` (replaced by the bucketed index);
  - drop the unused `recovery_codes` table;
  - widen the `auth_txns` CHECK constraints if the ceremony state should merge back into it.
- **Tests:** add dedicated replay tests for the identity write routes that share the code path but have none (see M1-gate.md §7.5). The QA engineer may also re-review the M1 fixes.
- **M8:** measure the cost of the per-request `dpop_jti` write (rev 14).
- **Browser-level e2e:** real tabs, real Web Locks, BroadcastChannel, IndexedDB and cookies, and a hardware authenticator. M1's e2e runs in Node.

## Next step: M2 implementation

**State (2026-12-20).** The slices and what each takes from the older local code are in `docs/design/M2-local-code-gap.md`.

- Left: 4 full CI and review; 5 listings, bulk move and the shared Valkey cache of chains, ACLs and closures (6.3-3, needs the HMAC keys of the cursors); 6 HTTP, sharing, links and admin; 7 reconcilers with their own read-only user (D3); 8 frontend; then QA and the gate.
- **For slice 6, from slice 5:** nothing serves the listings, the bulk move or the shared cache yet; the routes connect them (`Listings`, `bulk_move::start` and `progress`, `Decisions::with_shared`). `GET /spaces` needs a way to find the spaces a caller can see: `proj_tuples` has no index by subject. Whatever removes a tuple must raise the resource's `acl_version`, or the shared cache keeps it.
- **Open, easy to forget:** the projection updater treats `identity.setup_link.completed` as having no effect. Writing the first `admin` tuple on `core.tenant` (M2 contract §7.6.2) is still to be built, in slice 6 at the latest.
- API routes call the resources code only through `Writes::run` or a saga with an `Authorizer` (§4.5); `Authority::System` is for the system's own work.
- Running the `control` role outside `--dev` needs the updater's restricted database user: `crates/cs-authz/sql/updater_source_grants.sql`.

The original plan:

1. Start the slice agents on `milestone/m2-resources-authz` from it: spaces, resource registry, hierarchy and lifecycle, journal shards, tuples and the authz projection, ADS with signed consistency contexts, the revocation feed and heartbeat, sharing and link shares, trash and restore, HMAC cursors and listings, directory and admin API, frontend (shell, share dialog, pickers, listings, admin pages). During implementation, rulings become contract revisions as before.
2. M0 code changes that M0 rev 7 and rev 8 list come first, since M2 builds on them: migrations `0004_outbox_activity` (`expand`) and `0005_outbox_activity_seed` (`migrate`) (key `((tenant_id, partition) HASH)`, poll index, SQL seeding with `yb_hash_code(tenant_id, partition) % 64`), the `Outbox::append` upsert, the partial `control` role and the new KMS keys.
3. The first M2 backend change that adds a route also adds the CI check that generates the OpenAPI document from the routes and compares it with `docs/contracts/openapi/m2.yaml` (M2 §8.8).
4. The M2 gate (plan §5, M2 contract §13) covers:
   - a cross-tenant suite (L.5 subset);
   - existence hiding, with the timing method in `docs/qa/M2-existence-timing.md`;
   - measurement of the revocation bound;
   - listing guarantees;
   - stale-projection fail-closed;
   - confirming or changing the provisional C13 values by erratum (`N8`).
   QA writes `docs/qa/M2-gate.md` with an "M3 contracts reviewed" section.
5. Optional follow-up: the TL's four small fixes to `docs/design/M2-N1-tablet-placement.md` (review on PR #3) can land in their own change.
6. Follow-up before multi-node rolling upgrades (M4, M8): `cs migrate` applies `expand` and `migrate` steps in one run, which is safe on one server (stop, migrate, start). With several writers, `migrate`-class steps such as `0005_outbox_activity_seed` must run only after every writer runs the new binary (M2 rev 10, §2.1).
7. Owner point D3 is decided (2026-12-19, M2 rev 12): the reconcilers (M2-19) read the source domains as a second restricted user, `SELECT` only on the tables they compare.

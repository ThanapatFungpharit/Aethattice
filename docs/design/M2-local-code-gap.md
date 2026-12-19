# M2 gap list: local code against the frozen M2 contract

Status: TL working document, 2026-12-19. It changes no contract.

Two M2 contracts were written independently after M1. The owner decided on 2026-12-19 that the one on `main` (`docs/contracts/M2-resources-authz.md`, rev 11) is binding, and that the code built against the other one is adapted to it, not rewritten.

- **Local code:** branch `backup/m2-local-2026-12` (a24a173). Its last commit is an unfinished, untested fix slice. The last reviewed state is its parent, 2dc2867.
- **Its old contract** (same file name, "rev 16", on that branch) is superseded. Its errata number C14 and its C13 rows are void. Use it only to understand the code.
- **Method:** both contracts were read in full and compared with the local migrations, routes and module list. The code was not re-reviewed line by line, so each port slice must check its own area.
- "§" means the contract on `main` unless marked "old".

## 1. Keep, with small changes

| Area | Local code | Change needed |
|---|---|---|
| Schema language, compiler, registry | `cs-authz/src/schema.rs`, `registry.rs` | New seeded schemas and permission names (§8.7) |
| Resource service, journal, events | `cs-resources/src/service.rs`, `journal.rs`, `events.rs` | Event names (§1.1); remove routing generations |
| Move and cycle checks | `service.rs` (`FOR SHARE` chain walk) | Same locking idea. `height_bound` becomes `container_height` with the §7.2 depth rule |
| Creation saga | `cs-resources-http/src/saga.rs`, `create.rs` | §7.6.1 steps, `201`/`202` answers |
| Link token type and signing | `cs-identity/src/link_token.rs` | Lifetime and audience rules (§5.2) |
| HMAC helper, signing contexts | `cs-crypto/src/hmac.rs`, `sig.rs` | Key storage changes, see 2.6 |
| Frontend components and SDK | `web/` (about 8,800 lines) | New wire types, paths and errors; remove screens for dropped features |
| QA suites | `cs-qa-tests/tests/m2/` | Rebind to the new API; add the §13.1 tests |

## 2. Rework (the design differs)

| # | Topic | Local | Contract on `main` |
|---|---|---|---|
| 2.1 | Background role | `worker`, N concurrent instances, no leader | `control`, one active writer fenced by `revocation_writer`, with takeover (§2.3) |
| 2.2 | Finding new events | scans source heads | `outbox_activity` polling (§2.1, PR #4) |
| 2.3 | Revocation feed | one feed per tenant, singleton heartbeat row | P = 64 feed partitions plus a per-tenant sequence; heartbeat per cluster with `writer_generation` and `updater_tick` (§1.2, §2.2, §2.4) |
| 2.4 | Read freshness | every request reads the source heads and waits | reads use the current projection unless a context is sent; per-tenant sampling every H, stale after L_p (§2.5, §3.4) |
| 2.5 | Write fence | fence plus a 2 s decision age | re-check the whole ancestor chain `FOR SHARE`, identity head wait, deadline D_w = min(1 s, S/2) (§4.5) |
| 2.6 | Cursors | no key version; keys in `authz_secret_keys` | key version in the cursor, `hmac_keys` with rotation; foreign cursor is `not_found` (§6) |
| 2.7 | Folder entries key | `((tenant, parent) HASH, bucket, …)`: all buckets in one tablet | `((tenant, parent, bucket) HASH, …)`, 12 tablets presplit (§1.3, C14) |
| 2.8 | Re-bucketing | size trigger, grow and shrink | size and write-rate triggers, power-of-two B, saga §7.6.5, no shrink |
| 2.9 | Sibling names | unique (`folder_names`, `name_exists`) | duplicates allowed (`N4`) |
| 2.10 | Space of a resource | stored `space_id` and `depth` | computed by the ancestor walk; neither is stored (§1.1) |
| 2.11 | Epoch pair | deployment and tenant; a newer `av` waits | global and tenant; an older `av` is `unauthenticated` (§2.6, §8.9) |
| 2.12 | Consistency contexts | `CS-Consistency`, up to 4 tokens, server merge | one `Cs-Consistency-Token`; three rejection classes (§3.3, §3.4) |
| 2.13 | Tenant-audience links | user and link rights combined | the link principal only, bound to the member's session (§5.2) |
| 2.14 | Link password | uniform `not_found` | `unauthenticated` with `link_password_required` (§8.4) |
| 2.15 | Permissions | `delete`, `move_out`; `support` role | `trash`, `move` (Manager and up), `view_shares`, `manage_inheritance`, `own`; roles `admin` and `auditor` (§8.7) |
| 2.16 | Bulk move | up to 10,000 items, `resources:batchMove` | 1–1,000 items, `POST /bulk/move`, batches of 100 (§7.6.4) |
| 2.17 | Container types | dev fixture types | `drive.folder`, `drive.file` as `core-preview` (§0.6) |
| 2.18 | HTTP surface | `:verb` paths, own `m2.yaml` | the frozen `m2.yaml`, route table and drift check (§8, PR #11) |

2.1 to 2.5 change the security core, so they are the riskiest part. The old revocation measurements and QA passes do not carry over: they must be measured again.

## 3. Missing in the local code

- `hmac_keys` rotation, writer takeover, and the `check-config` timing inequalities (PR #5).
- Per-tenant freshness sampling (§2.5) and consumer reports (`consumers`).
- The projection reconciler comparing `source_version`, and the journal contiguity checker, as specified in §2.7. Compare with the local reconciler before writing new code.
- `POST /authz/check`, `GET /openapi.json`, `GET /trash`, `POST /admin/users/{id}/setup-link`, `POST /admin/users/{id}/recovery`.
- Admin pages in the frontend (§10).
- Existence-hiding timing measurement (`docs/qa/M2-existence-timing.md`).

## 4. Local code that M2 no longer wants

It stays on the backup branch and is not ported. The milestone is where the contract puts the feature.

| Feature | Milestone |
|---|---|
| Journal shard split and signed routing (`split.rs`, `routing.rs`) | later (M3/M8, §1.1) |
| Purge (`purge.rs`) | M3 (§7.3) |
| Share to an email address, invitations, resend (`invitations.rs`, guest-share saga) | M4 (`N7`) |
| Share approval queue | M4 (`OQ-M2-14`) |
| Decision tickets | M3 (§12) |
| Shared with me, space ownership transfer, guest personal spaces, sort by type | not in the contract |

## 5. Old QA findings under this contract

| Finding | Still applies? |
|---|---|
| F1 unknown or foreign share and role subjects | Yes: `not_found` (§8.4, §8.6). A draft fix is in a24a173 |
| F2 disabling an unknown user | Yes: `not_found` on `PATCH /admin/users/{id}`. A draft fix is in a24a173 |
| F3 shard split and re-bucketing never triggered | Only re-bucketing (§6 triggers) |
| F4 paused shard | No (shard split dropped) |
| F5, F6 guest share by email | No (moved to M4) |

## 6. Proposed order

1. **Foundations:** PRs #4, #9 and #11 were merged into the milestone branch on 2026-12-19. PR #5 follows once its outdated QA test is corrected and CI is green.
2. **Resources schema and service:** new migrations (2.7, 2.9, 2.10, 2.17), lifecycle, moves, creation saga.
3. **Authz core:** schemas, `control` role, updater, feed, heartbeat, takeover (2.1–2.3).
4. **Decisions:** ADS, sampling, write fence, contexts, epochs (2.4, 2.5, 2.11, 2.12).
5. **Listings and bulk:** cursors, re-bucketing, bulk move (2.6, 2.8, 2.16).
6. **HTTP, sharing, links, admin** (2.13–2.15, 2.18). Each slice shortens `m2-pending.txt`.
7. **Reconcilers**, with their own restricted database user (D3, decided 2026-12-19, contract rev 12).
8. **Frontend**, then **QA** rebinding and the gate (§13).

Slices 2 and 3 can run in parallel once slice 1 is in. No local database is migrated: M2 never shipped, so the local M2 migrations are replaced.

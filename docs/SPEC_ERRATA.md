# Specification Errata

Approved by the project owner on 2026-11-19. Applied to `Cloud_System_Workspace_Platform_Specification.md`, which is now v2.4.1. The original v2.4 text is in the initial commit (`8516e28`), and `git diff 8516e28 -- Cloud_System_Workspace_Platform_Specification.md` shows every change.

| ID | Issue | Resolution | Spec locations changed |
|---|---|---|---|
| C1 | Seal's final state was `superseded` in §17.4 but `retired` in F.4 | `retired` is canonical. `superseded` is only a compatibility synonym for seals. Version state `superseded` (F.2) is unrelated and unchanged. | §17.4 step 7 |
| C2 | §6.7 (signed ancestry handle, depth 256, no protected fallback) conflicted with H.5 ("64 ancestors, 1-minute tokens") | §6.7 wins. The H.5 note is replaced. No weaker token form exists for protected data at any supported depth. | §6.7, H.5 |
| C3 | "W" still appeared after W=R was made mandatory | W ≡ R is defined everywhere. | §17.3, §17.5 step 4, §25.2, H.3.1 |
| C4 | A "Warm" tier was referenced but never defined | Exactly four tiers: Hot, Standard, Cold, Archive. The Warm compression rule (Zstandard) applies to Standard. | §17.3, §17.3.2 |
| C5 | F.5 had no `installed → removing` and did not model failures, upgrades or rollbacks | Added `installed → removing`, plus explicit install, upgrade and rollback saga states. A plugin is usable only when `enabled` with a completed saga, so partially installed plugins can never be usable. The saga state names were designed by the Team Leader under this approval; they are open to owner review. | F.5 |
| C6 | F.3 did not say what happens when a session expires while finalizing | Expiry does not apply in `finalizing`. The session resolves only by pivot proof (§17.5 step 8). | F.3 |
| C7 | "UPSERT" is not PostgreSQL syntax | UPSERT = `INSERT … ON CONFLICT`. | §8.3 |
| C8 | No signature algorithm was given for several signed artifacts | Ed25519 for every signed artifact, with a separate domain-separation context per artifact type and canonical serialization. HMAC artifacts stay HMAC. | §6.4 |
| C9 | Part footers said "appendices A–L" | Normalized to A–M. | Part 2 and Part 3 footers |
| C10 | The custom crypto format had no explicit stability status | Explicitly non-production-stable until independent review. Test vectors and fuzzing are required. | §17.2 |
| C11 | App. C rule C4 said reusing an idempotency key with a different digest "is conflict", while D.2 defines `idempotency_mismatch` (422) for exactly this case (QA OQ-2) | `idempotency_mismatch` (422, not retryable) is canonical. "Conflict" in rule C4 was plain English, not the `conflict` code. | App. C rule C4 |
| C12 | §13.1.1 requires `cursor_expired` and `client_upgrade_required`, which were missing from D.2 (QA OQ-3) | Added to D.2: `cursor_expired` 410, not retryable (full resync); `client_upgrade_required` 426, not retryable (body carries the minimum compatible version). | D.2 |
| C13 | §1.4 requires every policy to have a safe range, but most policies give only a default (QA OQ-6) | The ranges below are normative. Policies added later without a spec range get their range recorded here when their milestone contract is frozen. | §1.4 |
| C14 | §18.3 and §19.3 key folder entries as (parent HASH, bucket ASC, sort key ASC, entry ID). In the YugabyteDB layout every row with the same hash columns lands in one tablet, so all buckets of a hot folder stay in one tablet and bucketing does not spread writes (R7, M2 contract `N1`) | Folder entries and their sort-order indexes are keyed ((tenant ID, parent, bucket) HASH, sort key ASC, entry ID ASC). Listing semantics are unchanged; a page reads up to min(B, tablet count) tablets. Placement checked on the dev cluster and a three-node test cluster (`docs/design/M2-N1-tablet-placement.md`, TL sign-off 2026-12-16) | §18.3, §19.3 (key, partitioning, secondary indexes) |
| C15 | App. E names journal shard counters as the only counters and §18.3 forbids tables keyed by tenant alone, but §6.6 requires a single authoritative revocation sequence per tenant and per-tenant epochs, and bounded folder sizes need a counter (M2 contract `N2`, `N6`) | Written exemption: the per-tenant revocation sequence counter and the revocation feed partition counters (written only by the revocation projection, never on a user write path), the folder size estimate split over sub-rows, and the per-tenant authorization epoch rows (written only on a tenant restore, read through caches). Only the revocation sequence counter and the epoch rows are keyed by tenant alone | §18.3, App. E |
| C16 | §19.3 says a listing whose caller loses view permission on the folder returns `permission_denied`, but App. D.3 (existence hiding) says a caller without view permission gets `not_found` (M2 contract `OQ-M2-15`) | `not_found` wins, as App. D.3 says. Cross-tenant cursors and contexts were already `not_found` | §19.3 |
| C17 | App. E says the only counters are the journal shard counters (and, by C15, the revocation and folder-size counters), but App. E's own outbox and §18.4 need a contiguous sequence per outbox partition, which M0 allocates from a counter row per (tenant, partition) under a row lock (`outbox_counters`); database sequences are forbidden and not gap-free (M2 TL freeze check) | The outbox partition sequence counters are on App. E's list of allowed counters. They are hashed on (tenant, partition), so not keyed by tenant alone, and §18.3 is unaffected | App. E |
| C18 | App. F.1 lets any resource be trashed when the caller is authorized and no lock applies. Every user has exactly one personal space (§4.3), so a trashed one leaves the user without it and could later be purged with all its content; application-private spaces are no user's to remove (M2 contract D5, QA finding S2-F2) | Users, applications and policies cannot trash a personal or application-private space; its contents can be trashed. The sagas that remove an application (§7.5) or a tenant (§8.6) take these spaces, and the tenant resource, to `purged` by a system path that their milestone contracts specify | App. F.1 |
| C19 | §18.4 asks every saga step for one transaction with a receipt and an outbox write, but a bulk move or a rebucket works through up to thousands of items, which cannot be one transaction, and a receipt and event per batch add writes that nobody reads (M2 contract N11, QA finding S45-F9) | A step may work in batches before it completes. Each batch is one local transaction that advances a locked progress row, so a repeated batch does nothing twice and needs no receipt. It writes events for everything visible that it changes, and none otherwise. The step itself keeps its receipt and outbox write | §18.4 |

## C11–C13 approval

Approved by the project owner on 2026-11-24 (M0 gate follow-up, owner form). C11–C13 are applied to the spec, which is now v2.4.2.

### C13 policy safe ranges

| Policy | Default | Safe range | Source of default |
|---|---|---|---|
| Idempotency retention | 24 h | 24–720 h | D.3 |
| Transaction retry (40001/40P01): attempts | 10 | 1–50 | M0 contract §5 |
| Transaction retry: time budget | 5 s | 0.1–60 s | M0 contract §5 |
| Migration retry: attempts | 30 | 1–500 | M0 contract §5 rev 4 |
| Migration retry: time budget | 120 s | 1 s–1 h | M0 contract §5 rev 4 |
| Saga reconcile interval | 1 s | 0.1–60 s | M0 contract (design) |
| Revocation staleness S | 2 s | 1–30 s (maximum from §6.6; the minimum stays above the 500 ms heartbeat) | §6.6 |
| Step-up window | 5 min | 1–60 min | §5 |
| Access-token lifetime | 600 s | 60–3600 s | §5 |
| Session idle lifetime | 14 d | 1 h–90 d | §5 |
| Session absolute lifetime | 90 d | 1–365 d | §5 |
| Account-recovery waiting period | 24 h | 1 h–14 d | §5 |
| Recovery grant validity | 15 min | fixed | M1 contract (design) |
| Refresh lost-response window | 30 s | fixed | M1 contract (design) |
| Group nesting depth (max) | 32 | 4–64 | M1 contract (design; owner 2026-11-24) |
| Group closure size (max members) | 10,000 | 1,000–100,000 | M1 contract (design; owner 2026-11-24) |
| Setup-link lifetime | 24 h | 15 min–7 d | M1 contract (design; owner 2026-11-24) |
| MFA required (`mfa_required`, tenant-overridable) | off (0) | 0–1 | M1 contract rev 11 (owner 2026-11-26) |
| DPoP required for first-party clients (`dpop_first_party_required`) | off (0) | 0–1 | M1 contract rev 11 (owner 2026-11-26) |
| Sign-in rate limit per source (IPv4 /32, IPv6 /64) | 30 / min | 5–1000 / min | M1 contract rev 11 (owner 2026-11-26) |
| Sign-in rate limit per account | 10 / min | 3–100 / min | M1 contract rev 11 (owner 2026-11-26) |
| Sign-in rate limit per tenant | 600 / min | 60–100,000 / min | M1 contract rev 11 (owner 2026-11-26) |

## C14–C17 approval

Approved by the project owner on 2026-12-16 (C14 `N1`, C15 `N2`, C16 `OQ-M2-15`) and 2026-12-17 (C15 extended by `N6`), as owner points of the M2 contract (`docs/contracts/M2-resources-authz.md` §15). C14–C16 are applied to the spec, which is now v2.4.3.

C17 was approved by the project owner on 2026-12-17, from the TL's check of the M2 freeze commit, and is applied to the spec in v2.4.3 before that version reaches `main`, so the version number does not change.

C18 and the C13 row for the space move policy were approved by the project owner on 2026-12-20, from the QA review of PR #13. C18 is applied to the spec, which is now v2.4.4.

C19 was approved by the project owner on 2026-12-23 (owner form, M2 contract N11). C19 is applied to the spec, which is now v2.4.5.

### C13 policy rows added at the M2 freeze (provisional)

Owner decision `N8` (2026-12-17): these M2 policies are frozen with provisional defaults and safe ranges. They are normative from the M2 freeze. The M2 gate confirms or changes each one by erratum after measurement on the dev host. Revocation staleness S and the group limits are already in the table above and are not repeated. Fixed format constants (feed partitions P, outbox activity shards A, journal shards J, `folder_entries` presplit tablet count) are not policies and are not listed (M2 contract §11).

| Policy | Default | Safe range | Source of default |
|---|---|---|---|
| Heartbeat interval h | 250 ms | 100–500 ms, and h + p ≤ 500 ms | M2 contract §2.3, §11 (provisional, N8) |
| Consumer poll interval q | 100 ms | 50–500 ms | M2 contract §11 (provisional, N8) |
| Tenant sampling interval H / projection lag bound L_p | the smaller of 500 ms and S − q − L_p / S/2 (when unset) | H 50 ms–1 s, L_p 200 ms–29 s, and H + L_p ≤ S − q | M2 contract §2.5, §11 (L_p provisional, N8); ranges M2 contract rev 10 (owner D1 2026-12-17); default H raised from 100 ms by the owner on 2026-12-28, with the measurement in docs/qa/M2-gate.md G-23 |
| Heartbeat publish budget p | 200 ms | 50–500 ms, with the §2.3 inequalities | M2 contract §2.3, §11 (provisional, N8) |
| Takeover jitter margin m | 100 ms | 50–500 ms | M2 contract §11 (provisional, N8) |
| Takeover start budget c | 100 ms | 50–500 ms, with the §2.3 inequalities | M2 contract §2.3, §11 (provisional, N8) |
| Sequencer takeover delay T_t | h + p + q + m (when unset) | 250 ms–29 s; `check-config` also enforces T_t ≥ h + p + q + m and 3q + T_t + c + p < S | M2 contract §2.3 (provisional, N8); range M2 contract rev 10 (owner D1 2026-12-17) |
| Write deadline D_w | min(1 s, S/2) | 100 ms to below S | M2 contract §4.5, §11 (provisional, N8) |
| Folder size sub-rows K | 16 | 4–64 | M2 contract §11 (provisional, N8) |
| Folder bucketing threshold (size) | 100,000 entries | 10,000–1,000,000 | §19.3 default; range M2 contract §11 (provisional, N8) |
| Write-rate bucketing threshold / window | 1,000 inserts/s / 10 s | 100–10,000 inserts/s / 5–60 s | M2 contract §11 (provisional, N8) |
| Bucket count B_new | next power of two ≥ 4 × tablet count, capped at the bucket cap (default 64) | cap: a power of two, 2–64 | M2 contract §1.3, §11 (TL pick 2026-12-16; provisional, N8); power of two M2 contract rev 10 |
| Listing page size | 100 | 1–1000 | M2 contract §11 (provisional, N8) |
| Listing scan budget per page | 1,000 entries | 100–10,000 | M2 contract §11 (provisional, N8) |
| Listing cursor lifetime | 1 h | 5 min–24 h | M2 contract §11 (confirmed by the owner 2026-12-27, N8) |
| Listing-cursor key rotation period | 30 d | 1–365 d | M2 contract §6, §11 (confirmed by the owner 2026-12-27, N8) |
| Rate limit: writes (per caller / per tenant) | 600 / min; 6,000 / min | 60–6,000 / min; 600–60,000 / min | M2 contract §11 (confirmed by the owner 2026-12-27, N8) |
| Rate limit: listings (per caller / per tenant) | 1,200 / min; 12,000 / min | 120–12,000 / min; 1,200–120,000 / min | M2 contract §11 (confirmed by the owner 2026-12-27, N8) |
| Rate limit: link open per source | 30 / min | 5–1,000 / min | M2 contract §11 (confirmed by the owner 2026-12-27, N8) |
| Consistency-context and snapshot-handle lifetime | 10 min | 1–60 min | M2 contract §3, §11 (confirmed by the owner 2026-12-27, N8) |
| Consistency-context inline limit | 2 KiB | 512 B–4 KiB | M2 contract §3.1, §11 (provisional, N8) |
| Projection wait budget | 1 s | 100 ms–S | M2 contract §11 (provisional, N8) |
| Link-share access-token lifetime | 15 min | 1–60 min | M2 contract §5.2, §11 (confirmed by the owner 2026-12-27, N8) |
| Link password attempts (per link and per source) | 10 per 15 min | 3–100 per 15 min | M2 contract §5.2, §11 (confirmed by the owner 2026-12-27, N8) |
| Share and link expiry reconciler period | 1 s | 1 s–S | M2 contract §11 (provisional, N8) |
| Projection reconciler full pass | 24 h | 1–168 h | M2 contract §2.7, §11 (provisional, N8) |
| Revocation record retention | 24 h and at least the recovery window | 24 h–30 d; the recovery-window floor is checked from M8, when that policy exists | M2 contract §11 (confirmed by the owner 2026-12-27, N8); floor timing M2 contract rev 10 |
| Trash retention | 30 d | 1–365 d | §4.4 default; range M2 contract §11 (confirmed by the owner 2026-12-27, N8) |
| External sharing / link sharing (tenant) | per tenant, `allow` for a new tenant | `allow`, `deny` (`require_admin_approval` in M4) | M2 contract §11 (confirmed by the owner 2026-12-27, N8) |
| Space move policy `moves_in` / `moves_out` (per space) | `allow`; `deny` for application-private spaces | `allow`, `deny` | §4.3; M2 contract rev 13 (D4), approved by the owner on 2026-12-20 |

## Process for future errata

1. A team member finds a conflict, ambiguity or necessary deviation and reports it to the Team Leader.
2. The Team Leader proposes a resolution to the project owner. **Nothing is applied before owner approval.**
3. Once approved, the change is applied to the spec in its own commit, recorded here, and linked from the affected rows of `docs/traceability.md`.

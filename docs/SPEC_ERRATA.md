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
| C14 | §6.4/§6.6 say "global authorization epoch" while revocation records carry a "tenant authorization epoch" (QA M2-R20) | The epoch is the pair (deployment epoch, tenant epoch), compared lexicographically. Restore/recovery increments the deployment epoch; schema changes, projection rebuilds and policy tightening increment the tenant epoch. Regression of either component makes a consumer stale. | §6.6 |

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
| Trash retention | 30 d | 1–3650 d | §4.4 default; M2 contract §15 (owner 2026-11-27) |
| Journal shards per tenant J | 64 | 1–4096 | §19.1 default; M2 contract §15 (owner 2026-11-27) |
| Journal shard split trigger: lock-wait p99 / window | 5 ms / 5 min | fixed | §19.1 |
| Journal shard mutation-rate budget (split trigger) | 2,000 /s per shard | 100–100,000 /s | M2 contract §15 (owner 2026-11-27) |
| Paused-shard write wait | 2 s | 0.1–10 s | M2 contract §15 (owner 2026-11-27) |
| Listing bucketing threshold | 100,000 entries | 1,000–10,000,000 | §19.3 default; M2 contract §15 (owner 2026-11-27) |
| Listing buckets B (above threshold) | 64 | 2–1024 | M2 contract §15 (owner 2026-11-27) |
| Listing cursor lifetime | 1 h | 5 min–24 h | M2 contract §15 (owner 2026-11-27) |
| Listing page size (max) / page scan budget | 200 / 4,096 rows | fixed | M2 contract §15 (owner 2026-11-27) |
| Consistency context lifetime | 600 s | 60–3600 s | M2 contract §15 (owner 2026-11-27) |
| Consistency context max encoded size | 2 KiB | fixed | M2 contract §15 (owner 2026-11-27) |
| Decision ticket lifetime | 60 s | 5–300 s | M2 contract §15 (owner 2026-11-27) |
| ADS wait budget for an unsatisfied vector | 1,000 ms | 0–10,000 ms | M2 contract §15 (owner 2026-11-27) |
| ADS rows per check | 2,048 | 256–65,536 | M2 contract §15 (owner 2026-11-27) |
| batch_check items / lookup page / lookup scanned rows | 1,000 / 200 / 4,096 | fixed | M2 contract §15 (owner 2026-11-27) |
| Write authorization max age | 2,000 ms | 500–5,000 ms | M2 contract §15 (owner 2026-11-27) |
| Watermark heartbeat interval | 250 ms | 50–500 ms | §6.4 (≤ 500 ms); M2 contract §15 (owner 2026-11-27) |
| Heartbeat changed tenants per heartbeat | 1,000 | fixed | M2 contract §15 (owner 2026-11-27) |
| Consumer feed poll interval | 100 ms | 10–250 ms | M2 contract §15 (owner 2026-11-27) |
| Decision cache TTL (Valkey) | 60 s | 1–300 s | M2 contract §15 (owner 2026-11-27) |
| External sharing | disabled | disabled / requires_approval / allowed | §6.5; M2 contract §15 (owner 2026-11-27) |
| Guest domains allowlist | empty (any) | ≤ 100 domains | M2 contract §15 (owner 2026-11-27) |
| Guest invitation GC | 30 d | 1–365 d | M2 contract §15 (owner 2026-11-27) |
| Guest personal space | off (0) | 0–1 | M2 contract §15 (owner 2026-11-27) |
| Link sharing (max audience) | tenant | disabled / tenant / anyone | §5.1; M2 contract §15 (owner 2026-11-27) |
| Link-resolve rate limit per link / per source | 10 / min, 60 / min | 3–100 / min, 10–1000 / min | M2 contract §15 (owner 2026-11-27) |
| Link password Argon2id | m = 64 MiB, t = 3, p = 1 | fixed | M2 contract §15 (owner 2026-11-27) |
| Concurrent link-password verifications per node | 4 | 1–64 | M2 contract §15 (owner 2026-11-27) |
| Members create shared spaces | on (1) | 0–1 | M2 contract §15 (owner 2026-11-27) |
| Cross-space moves allowed | on (1) | 0–1 | §4.3; M2 contract §15 (owner 2026-11-27) |
| Explicit purge allowed | on (1) | 0–1 | M2 contract §15 (owner 2026-11-27) |
| Batch move size (max) | 10,000 | fixed | M2 contract §15 (owner 2026-11-27) |

## C14 and M2 C13 additions approval

Approved by the project owner on 2026-11-27 (M2 contract owner form, OP-4 and OP-6). C14 is applied to the spec, which is now v2.4.3. The M2 rows above were added to the C13 table.

## Process for future errata

1. A team member finds a conflict, ambiguity or necessary deviation and reports it to the Team Leader.
2. The Team Leader proposes a resolution to the project owner. **Nothing is applied before owner approval.**
3. Once approved, the change is applied to the spec in its own commit, recorded here, and linked from the affected rows of `docs/traceability.md`.

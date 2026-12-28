# M2 Contracts: Resources and authorization (FROZEN, see the revision below)

- Status: **frozen**, revision 36 (2026-12-28). Changes now go through the TL as a new revision (CLAUDE.md). Rev 7 is the freeze commit: it carries the errata, the M0 and M1 revisions, the OpenAPI document and the traceability rows listed in §15.4, and changes no design. Rev 8 applies the TL's check of the freeze commit: the `outbox_activity` key leads with `tenant_id` (§1.1, §2.1), erratum C17 (§1.1), and two wording fixes (§8.3, §12). Rev 9 says how the seeding step fills `activity_shard` (§2.1, QA finding M2-R47). Rev 10 applies the TL's rulings on the first slice PRs and the owner's decisions D1 and D2 (2026-12-17, §15.5): the two `outbox_activity` migration files and the shard input bytes (§2.1), configurable H, L_p and T_t with C13 ranges (§2.3, §2.5, §11), the retention floor checked from M8 (§2.5, §11), a power-of-two bucket cap (§6, §11), how the cursor key bytes are made (§6), `disable_user` ending sessions (§8.6), and the OpenAPI pending list (§8.8). Rev 11 corrects two transcription errors in `openapi/m2.yaml` found by the drift check (TL ruling on PR #11, §8.8): the passkey `label` is required, and an unbound first-party token without a proof is allowed. Rev 12 records the owner's decision D3: the reconcilers read the source domains as their own restricted user (§0.4, §2.7, §15.5). Rev 13 settles what building the hierarchy writes showed to be open (D4–D8, §15.6): the space move policy, personal spaces that cannot be trashed, and the rules of §7.5. Rev 14 adds what the M2 sagas need from the framework (D9, §7.6, §15.6). Rev 15 answers the QA review of revs 13 and 14 (S2-F1 … S2-F9, §16). Rev 2 resolved the eight blocking findings of the QA review on PR #1 (M2-R1 … M2-R8); each resolution is tagged `[R<n>]`, as are the important and minor findings resolved along the way. The rest are listed in §16. Rev 3 records the owner's decisions on all 26 open points (§15). Rev 4 adds the two findings of the N1 placement check (§1.3). Rev 5 answers the QA re-review of revs 2–4 (M2-R29 … M2-R36, tagged the same way), writes up the open findings M2-R10, R11, R14, R15, R21, R23, R24 and R25, records owner points N6–N8 (2026-12-17), and applies the TL's wording note on the N1 check. Rev 6 answers the QA and TL check of rev 5 (M2-R37 … M2-R46) and records owner point N9 (2026-12-17).
- Owner points are marked `OQ-M2-n` (from rev 1) and `N1`–`N5` (new from the QA review). On 2026-12-16 the owner accepted the recommended option for all 26, and on 2026-12-17 the QA suggestion for N6–N8 and N9 (§15). The N1 placement check is done and the TL signed it off (§1.3); the OQ-M2-20 method is approved (§9.1). A value still marked "proposed" is a design proposal for TL and QA review, not an owner point.
- Spec: §4 (all), §5.1, §5.5, §5.7, §6 (all), §14.1, §14.3, §15.2, §18.3, §18.4, §18.5, §19.1, §19.3, §26 R2 and R7, App. C (C.1–C.3), D, E, F.1, H.5, I.2–I.3, L.5, L.6. Errata: C8, C13, C14–C19 (spec v2.4.5).
- Builds on `M0-foundations.md` (rev 17) and `M1-identity.md` (rev 22). HTTP surface: `openapi/m2.yaml` (§8.8).
- Picks up the rows moved to M2 by the M1 gate review: guests 5.1-1, directory 5.7-1, OpenAPI 3.4-1, the `av` claim 5.5-2, closure-generation invalidation 6.4-11, and the HTTP admin API (M1 §0).
- Contains no single-node assumption (CLAUDE.md). Where a guarantee can only be measured on several machines, §12 says so and names the milestone that closes it.

## 0. Ordering decisions

### 0.1 Product scope (owner decision 2026-12-15)

- v1 is one server running milestones M0–M5. v2 is several machines and arrives with the M8 cluster work.
- Every M2 choice keeps the several-machine path open: any number of `api` and `control` processes may run against the same domain databases, and correctness never depends on there being one of them.
- v1 needs the M4 and M5 milestones approved (the plan is approved for M0–M3 only) and a second disk for J.3 compliance. Neither blocks M2. The dev host keeps the `--dev` R=1 profile (plan §6, OQ-11).

### 0.2 Minimal control role (owner decision 2026-12-15)

Spec §6.6 makes revocation sequencing and the signed watermark heartbeat a control-plane function. The M1 contract said `control` stays refused until M8.

**Decision:** M2 ships a minimal `control` role that M8 grows. It is the same role name, so nothing is renamed later.
- In M2 the `control` role runs exactly these functions (§2): the authz projection updater, the revocation sequencer, the heartbeat publisher, and the M2 reconcilers and saga drivers (§2.7, §7.6).
- Every other control-plane function in the spec stays unimplemented and is not configurable: node membership and site epoch (§20.1), the cluster CA and mTLS identities (§15.5), scheduler commands, placement and repair. A config key for any of them is an unknown-key error (M0 §6). The startup log line lists the implemented control functions.
- This amends M0 §6 ("the binary refuses roles whose milestone is not implemented") as follows: a role may be **partially implemented** when its contract lists the implemented functions and the binary refuses configuration of the rest. The amendment is made as an M0 rev 7 changelog entry approved by the owner and TL (`OQ-M2-1`, decided 2026-12-16).
- `--dev` starts `api` and `control` together in one process (§2.8).

### 0.3 Leases arrive in M4

Spec §20.2 leases and epochs are planned for M4. M2 still needs exactly one active revocation writer. M2 gets that from compare-and-set on one writer row (§2.3), not from a time-based lease. CAS gives safety with any number of control processes; only takeover speed depends on timing. M4 replaces the takeover rule in §2.3 with a §20.2 lease. That is a contract change recorded then.

### 0.4 Outbox relay arrives in M4

The relay from domain outboxes to the events domain is M4 work. Until then the projection updater reads the identity and resources outboxes directly over a read-only connection to each source domain, and writes only to the authz domain. No transaction spans two domains (App. C rule C1). Each applied event is deduplicated by the M0 key `(cluster_id, domain_id, tenant_id, partition, sequence)`. When M4 lands, the updater switches to the events stream without changing the projection schema. The read-only connection uses a database user limited to `SELECT` on `outbox` and `outbox_counters`, plus `SELECT` and `DELETE` on `outbox_activity` (§2.1) and nothing else (`[R21]`, `OQ-M2-2`, decided 2026-12-16; the `DELETE` on that one table decided in `N9`, 2026-12-17). Each such delete is its own source-domain transaction, never part of an authz transaction (App. C rule C1). The reconcilers (§2.7) do not use this user: they read the authoritative tables as a second restricted user, with `SELECT` only on the tables they compare and on `outbox_counters` (owner decision D3, 2026-12-19, rev 12).

### 0.5 The HTTP admin API ships now

M1 §0 deferred tenant, user and group administration over HTTP to M2. M2 adds it (§8.6), authorized by tuples on a per-tenant `core.tenant` resource (§6.8). The `cs admin` CLI stays.

### 0.6 Container types before plugins exist

Row 4.3-7 (M5) says the core owns only spaces and containers are plugin types (Drive's `drive.folder`, `drive.file`). Plugins arrive in M5, but M2's listings, sharing, trash and gate tests need containers. `OQ-M2-3`, decided 2026-12-16: **option A**.
- **A (chosen):** a resources-domain migration seeds `drive.folder` and `drive.file` (no content binding yet) with the permission schema the Drive manifest will declare, marked `declared_by = 'core-preview'`. M5's Drive installation adopts these rows and their schema version. No spec change, because the type names and schemas are Drive's; the row records the temporary origin.
- **B (not chosen):** a core `core.folder` type. Needs an erratum against 4.3-7.
- **C (not chosen):** test-only types compiled in only under `--dev` and the test suites. The M2 frontend would then have nothing real to show.

## 1. Schemas

All tables follow App. E: `tenant_id` first, CAS `version` columns, database-set timestamps, CHECK-constrained states, foreign keys only within a domain, rows ≤ 64 KiB. Migrations follow M0 §2 (`crates/<crate>/migrations/<domain>/<NNNN>_<name>.<class>.sql`, applied only by `cs migrate`).

`[R17]` Every key below is written with its hash columns explicit. In YSQL a key written as `(tenant_id, resource_id)` hashes on `tenant_id` alone, which would key the table by tenant (§18.3). Separate tables are never colocated by sharing a hash prefix; the guarantee that matters for row 6.1-2 is only that the tuple write, the `acl_version` bump and the journal entry are one resources-domain transaction.

### 1.1 Resources domain (`cs_resources`)

| Table | Key | Purpose |
|---|---|---|
| `resource_types` | `(type_name) HASH` | registered type: container flag, accepted child types, content binding kind, trashable, visibility, schema reference `(type_name, schema_version)`, `declared_by`, version (§0.6). Global, not tenant-scoped |
| `resources` | `((tenant_id, resource_id) HASH)` | type, `parent_id` (null only for spaces and the tenant resource), name, `sort_key` (normalized name), owner, creator, state CHECK (`creating`,`active`,`trashed`,`purging`,`purged`), `trashed_at`, `trashed_by`, retention and legal-hold flags, `acl_version` bigint, `inherit` bool, `generation` bigint (resource generation, §6.6), `container_height` smallint (§7.4), `last_journal_shard`, `last_journal_seq`, core metadata JSONB (no authz or join fields), created_at, modified_at, version |
| `resources_trash_idx` | `((tenant_id, trashed_by) HASH, trashed_at DESC, resource_id)` WHERE state = `trashed` | the trash view (§8.3) without a scan |
| `spaces` | `((tenant_id, space_id) HASH)` | kind CHECK (`personal`,`shared`,`app_private`), owner principal, `moves_in` and `moves_out` CHECK (`allow`,`deny`) (§7.4, rev 13), version. Each space is also a `resources` row of type `core.space` with the same ID. `spaces_personal_idx` UNIQUE `((tenant_id, owner) HASH)` WHERE kind = `personal` makes personal-space provisioning idempotent (§7.6) |
| `tuples` | `((tenant_id, resource_id) HASH, relation, subject_kind, subject_id, subject_relation)` | relationship tuples on a resource (§6.1). `subject_kind` CHECK (`user`, `group`, `link`); a `link` subject is a link share (§5.2) `[R31]`. Tuples written by a share or link carry its `expires_at`. Written in the same resources-domain transaction as the `acl_version` bump and the journal entry |
| `shares` | `((tenant_id, resource_id) HASH, share_id)` | role, subject, shared_by, optional message, optional expiry, created_at, state CHECK (`active`,`revoked`,`expired`). Written with its tuples (§5) |
| `link_shares` | `((tenant_id, token_hash) HASH)` | SHA-256 of the whole link token (§5.2), resource_id, share_id, role, audience CHECK (`tenant`,`anyone`), optional password verifier (`OQ-M2-12`), optional expiry, state CHECK (`active`,`revoked`,`expired`), version. Written with its `link` tuple (§5.2) `[R31]`. `link_shares_resource_idx ((tenant_id, resource_id) HASH, share_id)` lists a resource's links |
| `folder_entries` | `((tenant_id, parent_id, bucket) HASH, sort_key ASC, entry_id ASC)` `[R8]` | one row per child, state copied for filtering, container flag. Key decided in `N1`, placement confirmed; presplit and bucket count per §1.3. Secondary indexes for other sort orders (19.3-7) use the same leading columns: `((tenant_id, parent_id, bucket) HASH, <order key> ASC, entry_id ASC)`. See §1.3 and `N1` |
| `folder_layout` | `((tenant_id, parent_id) HASH)` | bucket count B (1 below the threshold), migration state during a rebucket (`B_old`, `B_new`, operation reference), version. Every container gets its row, with B = 1, in the transaction that activates it; after that only the rebucket saga (§7.6) writes it. Read on every listing. Entry writes read it `FOR SHARE`, so the saga cannot switch or finish a layout while a write that used the old one is open (rev 13) |
| `folder_size_counters` | `((tenant_id, parent_id, sub_row) HASH)` | size estimate split over K sub-rows; an insert increments one sub-row chosen at random, which also counts inserts in the current rate window (`window_start`, `window_inserts`) for the write-rate trigger (§6) `[R23]`; `size_reported_window` and `rate_reported_window` are the windows in which each trigger last reported a candidate, so each sub-row reports at most once per trigger and window (rev 15) (`OQ-M2-4`, decided 2026-12-16; K provisional, §11) |
| `journal_shard_counters` | `((tenant_id, shard) HASH)` | next sequence, low watermark, routing generation, version (§19.1). J = 64 default (§11) |
| `journal_entries` | `((tenant_id, shard) HASH, sequence ASC)` | resource_id, operation, before image, after image (CBOR, bounded so the row stays ≤ 64 KiB), created_at |
| `bulk_operations` | `((tenant_id, operation_id) HASH)` | per-item plan and per-batch progress of a bulk move or a rebucket (§7.6). The saga record itself lives in the operations domain (M0 §5.4) |
| `outbox`, `outbox_counters`, `idempotency_records`, `saga_step_receipts` | per M0 | |
| `outbox_activity` | `((tenant_id, partition) HASH)`; index `outbox_activity_activity_shard_idx` on `((activity_shard) HASH, tenant_id ASC, partition ASC)` for the poll | one row per outbox source partition with events its consumer has not yet taken; `last_sequence` (the partition's latest appended outbox sequence). Written by `Outbox::append` in the same transaction as the outbox row (§2.1). It comes from a common migration, so every domain has it. Changes the M0 outbox write path, so it is part of the M0 rev 7 entry (§15.4) `[R21]` `[R38]` |

Rev 2 removes `space_id` from `resources` (`[R7]`). A cross-space move would otherwise have to rewrite every descendant's `space_id`, which §4.3 forbids ("descendant rows are not rewritten merely because an ancestor moves"). A resource's space is its root ancestor, found by the bounded ancestor walk every write already does (§4.5). Responses still return `space_id`, computed from that walk.

Outbox events (§4.6), each carrying the resource ID, type, new `acl_version` and `generation`, and the journal position: `resources.resource.created|updated|moved|renamed|trashed|restored|purged`, `resources.resource.permissions_changed`, `resources.space.created`, `resources.space.policy_changed` (§7.4, rev 13; it carries the space, both policy values and the policy version, and has no journal entry because no resource changes), `resources.share.created|revoked`, `resources.link_share.created|revoked` (an expiry is a `revoked` event with reason `expired`). `version_published` is reserved for M3. Every event that can narrow access (permissions_changed, moved, trashed, share revoked or expired, link revoked or expired) is a revocation source for §2. The outbox partition key is the resource ID (M0 §5.2), so all events of one resource are ordered.

Hot-spot rules (§4.3, R7, row 26-3):
- No tenant-wide counter and no exclusive parent-row lock on the write path. Folder entry inserts touch only the `(parent, bucket)` range, one size sub-row and the child's own rows.
- The authorization fence (§4.5) and the move check (§7.4) take **shared** locks on ancestor rows. Shared locks do not conflict with each other, so concurrent writers under one folder never wait on each other; they wait only for a concurrent revocation, move or height change of that ancestor, which is the serialization the guarantees need. The hot-spot test (§13) includes this path.
- `container_height` is written on an ancestor only when a new container makes the tree deeper below it (§7.4). This is rare and bounded by depth 256, and it is part of the hot-spot test.

Journal retention and removal (19.1-6, E-7):
- Entries are kept for at least max(recovery window, sync cursor lifetime, maximum snapshot build time). The per-shard low watermark is advanced in the same transaction that removes entries.
- Sealed journal segments in object storage (§19.1 archiving) need the objects domain. The approved scope of M3 does not have them, so they come with recovery in M8 (row 19.1-7; corrected in rev 30, which said M3 before). Until then nothing is removed below the retention floor, so no entry is lost.
- Shard splitting (§19.1, epoch-fenced) is not in M2; the routing generation column is there so M3/M8 can add it without a schema change.
- Resource rows and journal-referenced rows are tombstoned (`purged`) before any physical removal; physical removal waits for the recovery window and is M3 work.

### 1.2 Authz domain (`cs_authz`)

| Table | Key | Purpose |
|---|---|---|
| `schemas` | `((type_name, schema_version) HASH)` | relations, permission expressions (CBOR), share-role mapping (Viewer, Commenter, Editor, Manager, Owner), exported permissions, declaring owner. Global, not tenant-scoped |
| `proj_resources` | `((tenant_id, resource_id) HASH)` | parent_id, type, schema_version, state, `inherit`, `acl_version`, `generation`, `source_version` (the source `resources` row's `version` that was applied, §2.7) `[R45]`, applied source position |
| `proj_tuples` | `((tenant_id, resource_id) HASH, relation, subject_kind, subject_id, subject_relation)` | projected resource tuples, with `expires_at` from the share or link (§5.1) |
| `proj_group_members` | `((tenant_id, group_id) HASH, member_id)`, index `((tenant_id, member_id) HASH, group_id)` | direct members with their kind, as identity has them; the closure is derived from them (rev 16) |
| `proj_groups` | `((tenant_id, group_id) HASH)` | `membership_version`, `closure_generation` (6.4-11). One row per group, so an empty group has versions too and a change does not rewrite every member's row (rev 16) |
| `proj_group_closure` | `((tenant_id, group_id) HASH, member_id)` | expanded membership: every user in the group, directly or through nested groups |
| `proj_principals` | `((tenant_id, principal_id) HASH)` | user status and kind (member/guest), `generation` (rises with every event that revokes something from the user), applied source position |
| `proj_revoked_sessions` | `((tenant_id, session_id) HASH)` | revoked sessions with their user and generation: a row per user cannot say which session ended (rev 16) |
| `applied_positions` | `((tenant_id, source_domain) HASH, source_cluster, partition)` | last contiguous applied source sequence, updated in the same transaction as the projection change it covers. One range read returns a tenant's positions for one source domain (§2.5) |
| `revocation_writer` | `((cluster_id) HASH)`, one row per cluster | `writer_generation`, writer node ID, version. The single fence for every sequencer, updater and heartbeat write (§2.3) `[R3]` |
| `revocation_partitions` | `((feed_partition) HASH)` | next partition sequence, version. Shards sequences only; ownership is on `revocation_writer` `[R3]` |
| `revocation_records` | `((feed_partition) HASH, sequence ASC)` | tenant_id, per-tenant sequence, tenant epoch, source domain/partition/position, kind, affected subject or subtree root, new generation, event ID, writer generation, signed envelope (`revocation-record/v1`) |
| `revocation_tenant_counters` | `((tenant_id) HASH)` | next per-tenant sequence (§6.6 "single authoritative sequence per tenant"). Written only by the projection updater, never on a user write path (`N2`) |
| `authz_epochs` | `((scope) HASH)` | `scope` = the nil UUID for the global epoch, or a tenant ID for that tenant's epoch; epoch value, version (§2.6, `N5`) `[R20]` |
| `heartbeat` | `((cluster_id) HASH)`, one row per cluster | latest signed heartbeat envelope (`watermark-heartbeat/v1`), written only by the current writer (§2.4) `[R3]` |
| `snapshot_handles` | `((tenant_id, handle_id) HASH)` | bounded vector and dependency set behind a snapshot handle (§3), principal, audience, expiry |
| `hmac_keys` | `((key_name) HASH, key_version)` | versions of KMS-generated HMAC keys, stored only wrapped (§6) `[R25]`: wrapped key, created_at, retire_after, state. Cluster-scoped. Written only by the active writer |
| `consumers` | `((node_id, role) HASH)` | consumer reports (§2.5): last heartbeat `(writer_generation, sequence)`, applied feed positions, epochs, stale flag and reason, reported_at |
| `outbox`, `outbox_counters`, `idempotency_records` | per M0 | `outbox_counters` is on App. E's list of allowed counters by erratum C17 (rev 8) |

Tenant-scoped tables lead with `tenant_id`. `revocation_writer`, `revocation_partitions`, `revocation_records`, `heartbeat` and the global row of `authz_epochs` are cluster-scoped by design (§2.2). `revocation_tenant_counters`, `folder_size_counters` and `revocation_partitions` are counters besides the journal counters App. E names; they are covered by the written exemption decided in `N2` (App. E erratum C15). The tenant rows of `authz_epochs` are keyed by tenant alone too; they are written only on a tenant restore and read through caches, and the N2 exemption covers them as well (`N6`, decided 2026-12-17).

### 1.3 Folder-entry key and the spec layout `[R8]`

Spec §18.3 and §19.3 key folder entries as `(parent HASH, bucket ASC, sort key ASC, entry ID)`. In YugabyteDB every row with the same hash columns lands in the same tablet, so all B buckets of a hot folder stay in one tablet and bucketing does not spread writes (R7, row 26-3).

- **Decided (`N1`, 2026-12-16):** hash on `(tenant_id, parent_id, bucket)`. Each bucket is then its own hash value and can sit on its own tablet. Listing semantics do not change; a page now reads up to min(B, tablet count) tablets instead of one, which the M2 listing tests measure (§6). This changes spec text; the erratum is C14 (§15.4).
- **Placement check (2026-12-16):** done on the repo's one-node dev cluster and on a throwaway three-node cluster from the same image; report `docs/design/M2-N1-tablet-placement.md`, signed off by the TL on 2026-12-16 (review on PR #3) and merged into main through PR #3. With the N1 key, one folder of 1,000,000 entries was stored on all tablets of a presplit table and, on three nodes, led by all three nodes. With the spec key the folder stayed on one tablet, also after a split. With RF 3 on three nodes every node stores every tablet, so what spreads is leadership, and with it where writes are led; spreading the stored data itself needs more nodes than RF. Placement only: no throughput or latency was measured.
- **Presplit (from the check):** the M2 migration creates `folder_entries` and each of its sort-order indexes presplit into several tablets (`SPLIT INTO n TABLETS`), with automatic tablet splitting left on. Without a presplit a new table starts as one tablet, so the N1 key spreads nothing until the table has split several times. This also serves spec row 18.3-4 (presplit hot tables) for `folder_entries`; the row's milestone is unchanged. TL pick: `SPLIT INTO 12 TABLETS` for `folder_entries` and for each sort-order index, revisited at M8 with the balanced-leader load test (row 18.3-4). 12 divides evenly over 1, 2, 3, 4 and 6 nodes. `folder_entries` and its indexes are never colocated.
- **Bucket count (from the check):** when a folder is bucketed, B is chosen as a few times the tablet count of `folder_entries`, because buckets land on tablets by hash and a B close to the tablet count leaves some tablets with several buckets and some with none. Measured on 12 tablets (average over 1,000 folders): with B = 64 the busiest tablet of a folder got 1.8 times an even share (worst folder 3.0 times); with B = 256, 1.4 times (worst 1.9 times). Listing cost sets the upper bound, because every page merges B streams. TL pick: `B_new` = the next power of two at or above 4 × the `folder_entries` tablet count, capped at 64 until the M2 listing tests show a larger B is affordable; so B = 64 at 12 tablets (§6, §7.6.5, §11). A power of two lets a later rebucket from B to 2B move only half the entries, with the bucket function kept as hash(entry_id) mod B. The listing implementation bounds the rows it fetches per stream per page rather than relying on the planner to push the page limit into every stream, or the M2 listing tests record the plan on the pinned image.
- **Fallback (not needed):** had the check failed, the spec layout would have stayed and one folder would have been capped at one tablet.

## 2. Minimal control role: projection, sequencer, heartbeat

### 2.1 Projection updater (§6.1, §6.4, App. C.3)

- Runs only in the active writer process (§2.3), so there is one updater per cluster in M2. Several control processes may run; the standbys run no updater.
- Reads the identity and resources outboxes in `(tenant, partition, sequence)` order per source partition (§0.4). New work is found through `outbox_activity` `[R21]`:
  - Every `Outbox::append` also upserts the activity row of its `(tenant_id, partition)` in the same transaction: `INSERT … ON CONFLICT DO UPDATE SET last_sequence = GREATEST(last_sequence, <appended sequence>)`. `activity_shard` is computed like `Outbox::partition_for`: BLAKE3 over the 16 tenant ID bytes followed by the partition as a 4-byte big-endian signed integer, the first 8 bytes of the digest read big-endian, mod A, A = 64 (a fixed constant, §11; byte layout stated in rev 10). The shard value only spreads the poll index; nothing looks a row up by it, so rows created by seeding may use another 0–63 value (below). The upsert runs after `Outbox::append` has taken the partition's `outbox_counters` row lock, so it adds no new hot spot, and `last_sequence` only grows because that lock orders appends `[R38]`.
  - Each poll, the updater range-reads the A shards through the index `outbox_activity_activity_shard_idx` (A bounded reads, cheap when empty). The primary key leads with `tenant_id`, as App. E requires, so the upsert and the delete are primary-key point operations (rev 8). The index does not hold `last_sequence`, so an append that only raises `last_sequence` changes no indexed column; the index changes only when a row is created or deleted. If the §13 churn measurement shows an index write on every append, the fallback is to drop the index and poll by `yb_hash_code(tenant_id, partition)` ranges, A equal slices, which needs no extra write. For each row it reads the partition's head from `outbox_counters` and applies events up to that head. Only after the authz transactions that applied up to applied position a have committed does it delete the row, in its own source-domain transaction, with `DELETE … WHERE tenant_id = … AND partition = … AND last_sequence <= a`. An append that committed later raised `last_sequence` above a, so the delete removes nothing and the row is taken again next poll. `last_sequence` is thus the compare-and-set value of App. E's concurrency rule: the delete is conditional on it. A late delete from a writer that has since lost a takeover can likewise only remove a row whose events are already applied, so it is harmless although the §2.3 fence cannot reach the source domain `[R38]`. No event is left without an activity row.
  - A partition stopped by a gap (below) keeps its row.
  - Rows survive a writer takeover, so the new writer resumes from them and from `applied_positions`.
  - **Migration files** (rev 10). M0 §5.1 gives each migration file exactly one class, so the table arrives in two common migrations: `0004_outbox_activity` (`expand`) creates the table, its index and the `CHECK` below, and `0005_outbox_activity_seed` (`migrate`) is the seeding step. `cs migrate` applies both in one run. On one server an upgrade is stop, migrate, start, so no old binary appends after the seed. Before multi-node rolling upgrades (M4, M8), the runner must run `migrate`-class steps only after every writer runs the new binary (follow-up in `docs/HANDOFF.md`).
  - **Seeding** `[R39]`: the seeding migration (`0005_outbox_activity_seed`, `migrate` class) inserts one row for every existing `outbox_counters` row, with `last_sequence = next_sequence − 1`, `ON CONFLICT DO NOTHING`, so partitions holding M1 events are found at first start. Re-running it is harmless. The seeding step sets `activity_shard` with an expression SQL can compute, `yb_hash_code(tenant_id, partition) % 64`, because a migration is plain SQL and YSQL has no BLAKE3. This is allowed because the poll reads every shard: the shard only spreads the index and is never a lookup key, and the upsert never changes `activity_shard` on an existing row. Rows created by `Outbox::append` use the BLAKE3 shard. A `CHECK (activity_shard BETWEEN 0 AND 63)` keeps every row inside the A shards (rev 9) `[R47]`.
  - **One consumer per domain.** A row removed on take serves exactly one consumer. In M2 that is the projection updater; in M4 the outbox relay takes the rows over and the updater moves to the events stream (§0.4). No second consumer reads the same rows.
  - Spec §6.4 measures staleness against applied source positions, and §2.5's per-tenant sampling is the independent check: if the updater misses a partition, consumers fail closed for that tenant.
- Applies events in order, each in one authz transaction that checks the writer fence (§2.3), writes the projection rows, advances `applied_positions` for that source partition, and, when the event narrows access, inserts the revocation record (§2.2). Applying the same event twice is a no-op (dedup key from M0 §5).
- **Together** (rev 34). Events that only change projection rows are applied up to 25 in one transaction, across the partitions of one source domain, each partition in its order and with its position. An event that revokes something, asks for work (§7.6) or cannot be applied ends this for its partition, and has its turn alone. When such a transaction fails, its partitions get turns too, of up to 10 events, which find the event that is the reason. A partition whose turn fails stays out of these transactions, and of the read before them, until a turn of it succeeds. So one bad event holds back only its own partition, and slows the others down for one cycle at most. The limit keeps a transaction of the old writer short beside a takeover (c, §2.3).
- After each poll cycle, whether or not it applied anything, the updater advances `updater_tick` in its writer state; the heartbeat carries it (§2.4) `[R2]`. A cycle in which a source domain could not be read, or in which every turn failed for a reason other than a stopped partition, does not count: revocations may be waiting, so consumers turn stale by §2.5 (e) (rev 17).
- A gap in a source partition stops that partition and raises `authz.projection.gap` in telemetry; it is never skipped. Events before the gap are applied. An event of unknown type or version, or one that cannot be applied, stops its partition the same way and raises `authz.projection.event_not_applicable`: it could be a revocation this build does not understand (rev 16).
- **Turns** (rev 16). One poll reads all A shards through the index in one statement. Partitions with events then take turns of at most 100 events until one consumer poll interval q is used up (rev 17; the event being applied is finished), and the next cycle goes on after the last one served, so a backlog neither holds back `updater_tick` nor starves another tenant. Every cycle takes at least one event if there is one. Since rev 34 a cycle goes through the partitions in groups of 32: first what can be applied together, then the turns of the others, at least one. As long as nothing in the group needs a turn, that may use the whole time that is left, and half of it otherwise. A turn then goes on for up to 10 events as long as they need a turn, so a row of revocations is not spread over as many cycles; it takes up to 100 when its partition is the only one of the group. A cycle whose time is up leaves the remaining turns and groups to the next one, which begins there.
- **Group changes** (rev 16). Groups are on different source partitions, so a change of a nested group can arrive before or after that of the group around it. The projection therefore keeps the direct edges and derives the closure from them; edges may form a cycle for a moment. Each membership event raises `closure_generation` of its group and of every group that contains it.
- **Provisioning triggers** (§7.6.2, §7.6.3, rev 16). The updater records the saga before it commits the event's position, so a crash repeats it. If the operations domain refuses or does not answer within q, the projection goes on, because it carries revocations: the updater keeps the request in memory and makes it again, with at most one failure per cycle, and the reconcilers (§2.7) find what a crash loses (rev 17).
- The projection watermark advertised to the ADS is valid only for partitions that are contiguous through the advertised positions (§6.1). Cluster timestamps are never compared (App. C rule C10).
- Identity sources: `identity.user.updated|disabled`, `identity.group.membership_changed` (membership_version), `identity.session.revoked` (generation), `identity.credentials.changed`. Resources sources: every event in §1.1.

### 2.2 Revocation sequencer (§6.6)

- Feed partitions: tenants are hashed onto P feed partitions. Each record gets a per-tenant sequence (from `revocation_tenant_counters`, row lock, contiguous) and a partition sequence (from `revocation_partitions`, row lock, contiguous). P = 64 (`OQ-M2-6`, decided 2026-12-16); it keeps the heartbeat bounded however many tenants exist (H.5: 100,000 per cluster).
- Records identify the affected principal, session, group or subtree root, the source domain and position, the new ACL, membership or resource generation, the tenant epoch and the event ID. Subtree revocation is one record carrying the ancestor's new `generation`; descendants are never enumerated (6.6-3).
- Records are signed with the KMS key `authz-revocation` (Ed25519, context `revocation-record/v1`, already in the M0 registry). The key name is proposed; the context needs no registry change.
- **Kinds** (rev 16): `principal` (user disabled or credentials changed; the user's `generation`), `session` (the session's), `group` (one record for each group whose closure lost members, with its `closure_generation`), `acl` (tuples or inheritance of a resource; its `acl_version`), `resource` (move, trash, purge; its `generation`) and `link`. A grant also raises `acl_version` and gives an `acl` record; that costs a cache entry and never access.
- **New fields of events** (rev 17). A source event gets a new field that can take a right away only with a higher `event_version`, so an updater that does not know it stops the partition. The updater also refuses unknown fields of resource events.
- **Signing** (rev 16). Signing is a KMS call and stays outside transactions (spec §18.2), while a record's sequences and epoch are part of its signed bytes. The sequencer reads the next sequences, signs, and the fenced transaction commits only while they are still next; otherwise nothing is written and the event is taken again. Both feed keys have a verifier per context only.
- Plugin capability revocation (§6.6 third source) arrives with plugins in M5.

### 2.3 One writer per cluster, fenced by CAS `[R3]`

- `revocation_writer` holds the cluster's single `writer_generation`. The process that holds it is the **active writer**: it runs the projection updater, the sequencer and the heartbeat publisher. Every other control process is a standby.
- **Fence.** Every authz transaction the writer commits (projection change, revocation record, heartbeat) first reads `revocation_writer` with `SELECT … FOR SHARE` and checks that `writer_generation` is still its own. A takeover updates that row, so it conflicts with every in-flight writer transaction: either the old writer's transaction commits first, or it sees the new generation and aborts. A writer whose check fails stops all three functions at once and becomes a standby. Heartbeat writes are fenced exactly like record writes.
- Partitions only shard sequences. `revocation_partitions` rows have no owner; the fence above covers them.
- **One cluster per authz domain** (rev 16). The cluster ID is configured (`[cluster].id`, M0 rev 11). A process that finds the writer row of another cluster refuses to write: two IDs in one domain would mean two writers.
- **Takeover.** A standby polls the `heartbeat` row every consumer poll interval q. If the heartbeat's `(writer_generation, sequence)` has not advanced for the takeover delay T_t, measured on the standby's own monotonic clock, it bumps `writer_generation` by CAS on `revocation_writer`. Two standbys racing produce one winner. A standby whose CAS loses starts its T_t wait again from the generation it then reads, so losers do not take over from a slow winner `[R46]`. Because the heartbeat advances even when no revocation happens, an idle cluster never triggers a takeover, and there is no per-partition progress rule.
- **Unknown commits** (rev 17). A writer that does not learn whether a transaction committed gives up its generation: a late commit must not follow events that were planned without it.
- **New writer start.** The winner reads the partition heads, resumes the updater from `applied_positions`, and publishes its first heartbeat before applying anything else.
- **Timing constraint** `[R10]` `[R29]`: with heartbeat interval h, consumer poll interval q, takeover delay T_t, publish budget p (the longest a fenced heartbeat transaction may take before the writer treats itself as failed and stops), takeover start budget c (the longest the winning standby may take for the CAS and the start steps above before its first heartbeat commits, else it gives up the generation) and jitter margin m, `check-config` refuses any configuration that breaks any of:
  - T_t ≥ h + p + q + m. A publish starts every h and may take up to p, so committed heartbeats of a live writer can be h + p apart, and a standby sees them up to q late; with this bound a live writer is never taken over.
  - 3q + T_t + c + p < S `[R37]`. The last heartbeat of a failed writer commits at t0, and a consumer may read it at once (stale at t0 + S). The standby reads it up to q later, checks T_t only when it polls, so it notices up to q after t0 + q + T_t; the new writer needs up to c to start and p to publish, and the consumer reads the new heartbeat up to q later. With this bound a takeover finishes before any consumer turns stale under rule (a) of §2.5.
  - h + p ≤ 500 ms `[R40]`. Committed heartbeats of a live writer can be h + p apart, and spec 6.6-7 requires a heartbeat at least every 500 ms.
  The first two together also give h + p + q < S, so a live writer never makes a consumer stale. The takeover delay is derived (default T_t = h + p + q + m), not set to S/2 (`OQ-M2-7`, decided 2026-12-16). T_t is configurable (owner decision D1, 2026-12-17): when unset it takes the derived default; when set it must lie within 250 ms – 29 s (§11) and still meet the inequalities above, so a value below h + p + q + m is refused. Provisional defaults (§11): h = 250 ms, p = 200 ms, q = 100 ms, m = 100 ms, c = 100 ms, so T_t = 650 ms, 3q + T_t + c + p = 1,250 ms and h + p = 450 ms, which pass at the default S = 2 s; the first fails at S = 1 s. Near S = 1 s, h and p must be lowered: for example h = 100 ms and p = 100 ms give T_t = 400 ms and 900 ms < 1 s. `check-config` names the failing inequality.
- Consumers accept heartbeats and records only from a `writer_generation` at least as high as the last one they accepted, and within one generation only higher heartbeat sequences. A lower one is treated as an epoch regression (stale, 6.6-5).
- M8 may split the writer by partition group. The heartbeat payload carries `writer_scope` (M2 always `all`) so that change does not need a new payload version.
- M4 replaces the takeover delay with the §20.2 lease (§0.3).

### 2.4 Heartbeat (§6.4, §6.6, 6.6-7)

- Published at least every 500 ms, including when no record was written. Default interval 250 ms, range 100–500 ms (`OQ-M2-8`, decided 2026-12-16).
- Payload (deterministic CBOR): cluster_id, `writer_scope`, writer_generation, heartbeat sequence, global epoch, P partition heads, `updater_tick` (§2.1) `[R2]`, issued_at (informational only, never used for ordering). Signed with key `authz-heartbeat` and context `watermark-heartbeat/v1`.
- Transport in M2: the latest heartbeat is one row in the authz domain; consumers poll it and the record table over a read-only authz connection. This works unchanged when consumers run on other machines, because the authz database is the shared medium. A push channel over node mTLS can be added in M8 without changing the payload. The poll interval q (default 100 ms, range 50–500 ms) is a configuration value, not the freshness bound S (`OQ-M2-8`, decided 2026-12-16).

### 2.5 Consumers, staleness and projection freshness

- An enforcement consumer in M2 is every `api` process (the ADS and its caches live there, §4). Storage, realtime, search and sync consumers follow in M3, M6 and M7 with the same protocol.
- Startup (6.6-4): read and verify the latest heartbeat (the signed snapshot of partition heads and epoch), start applying records from those heads, and report ready only after one further heartbeat shows the consumer contiguous through its heads.
- **Feed staleness** (6.6-5, 6.6-7), measured on the consumer's own monotonic clock so no cross-node clock comparison is needed. The consumer is stale when:
  - (a) no heartbeat with a higher `(writer_generation, sequence)` has arrived within S;
  - (b) its applied partition positions trail the heads of a heartbeat received more than S ago;
  - (c) any partition has a gap, a checksum or signature failure, an unknown payload version, a `writer_generation` regression or an epoch mismatch;
  - (d) it lost its applied position;
  - (e) `[R2]` the heartbeat's `updater_tick` has not advanced for longer than L_p (the projection lag bound below), which means the updater has stopped even though the publisher is alive. The time counts between heartbeats, up to the last one received (rev 24): while none arrives, as during a takeover, rule (a) holds, so that L_p need not cover a takeover. A revocation that waits meanwhile makes its tenant stale within H + L_p, as below.
- **Projection freshness per tenant** `[R2]`. Spec §6.4 measures staleness against applied source positions, and a stalled updater leaves revocations unread in the source outboxes while the heartbeat still looks fresh. So each consumer also checks the projection for every tenant it serves:
  - At least every tenant sampling interval H, for every tenant it served a protected request for within the last window, it reads that tenant's source heads (`outbox_counters` of identity and resources: P_o point reads per domain, P_o being the domain's outbox partition count) and the tenant's `applied_positions` (one range read per source domain). The reads of one tick are batched across all sampled tenants, one batched read per table per domain `[R32]`.
  - If a source head observed at time t (consumer clock) is still not applied at t + L_p, the consumer is **stale for that tenant**: every protected request of that tenant fails closed until the projection catches up. It has caught up when every head observed more than L_p ago is applied (rev 18); newer heads of a busy tenant do not keep it stale.
  - A sample older than H + L_p proves nothing any more, so the tenant is stale then too (rev 18). It covers a source domain that cannot be read.
  - A tenant without a request for 10 s is no longer sampled, and is sampled again before its next decision (rev 18).
  - Before the first decision for a tenant it has not sampled, the consumer samples first. A head not yet applied at that sample can be of any age, so the tenant is stale until that head is applied (rev 25; before, it counted as observed at that moment, which let old rights live for another L_p after every idle time). Requests of the tenant wait for that together, with one sample at a time, until L_p after the first of them; then they are `unavailable` at once while the regular sampling goes on, so that a stuck tenant takes nothing from the others (rev 26).
  - Configuration constraint (rev 17): L_p ≥ h + p + 3q, enforced by `check-config`. Two ticks of a live updater can be 2q apart (a cycle's turns or wait, and one provisioning request), the heartbeat carries a tick up to h + p later, and the consumer reads it up to q after that; a smaller L_p would make consumers stale without a cause.
  - Configuration constraint: H + L_p ≤ S − q, enforced by `check-config`. Defaults L_p = S/2 (`OQ-M2-8`, decided 2026-12-16) and H = the smaller of 500 ms and S − q − L_p (rev 36, owner 2026-12-28; 100 ms before), so the defaults keep the constraint at every S: 500 ms at S = 2 s, 400 ms at S = 1 s. Both are configurable (owner decision D1, 2026-12-17): when unset they take these defaults; when set, H must lie within 50 ms – 1 s and L_p within 200 ms – 29 s (§11), and the constraint still applies.
  - The read load is bounded by the tenants a consumer actually serves times P_o, not by the cluster's tenant count. It is still a constant load on the identity and resources databases, so the gate measures it at a realistic number of active tenants per `api` process against a budget the TL sets (§13.1 test 17) `[R32]`.
- **Protected request** (rev 24): every request with an access token to a route of this contract, also one that takes no decision in this process (a creation, `GET /operations/{id}`, the directory) or that repeats an earlier request. The process checks this when it reads the token, and each decision checks it again. The sign-in and session routes of M1 are not protected requests: they read identity itself.
- A stale `api` process (or one stale for a tenant) fails closed for every protected request in scope with `unavailable` (retryable) and drops every cached allow in scope (6.6-8, 6.6-12, 6.6-16). `/readyz` reports the `revocation_current` barrier as failing when the process is feed-stale (M0 §7); tenant-scoped staleness shows in metrics, not in `/readyz`.
- **Recovery from staleness** (B-12, RTO S) `[R24]`. A stale consumer drops every cached allow in scope, re-reads and verifies the latest signed heartbeat, and applies records from the position it holds to that heartbeat's heads. An `api` consumer holds only caches and its applied feed positions, so when its position is below the record retention floor, or it lost it (rule (d)), it starts again as at startup from the heartbeat's heads, with empty caches, and decisions read the authz projection directly. It clears stale only after one further heartbeat shows it contiguous through its heads, and for a tenant only after a sample shows it caught up as defined above. A record is below the retention floor when the record at the held position is gone as well; a missing record whose predecessor is still stored is a gap, and the consumer stays stale until it is back (rev 18). A decision is checked for staleness before it starts and again when it is made. The saga driver of the control role is no consumer: each of its decisions waits for the source heads (§4.5) (rev 18). The gate measures the time from the cause ending to stale clearing against S. Record retention: at least the recovery window and never less than 24 h (provisional, §11). M2 checks the 24 h – 30 days range; the recovery-window floor is checked once a recovery-window policy exists (M8, cluster and recovery), not dropped (rev 10).
- Consumers write their report to `consumers` (heartbeat `(writer_generation, sequence)`, applied positions, epochs, stale flag and reason). Delivery, application and denial are measured separately (6.6-1) by the gate harness from these reports and request outcomes.

### 2.6 Epochs `[R20]`

- The spec names both a global authorization epoch (§6.6 "monotonically increasing global authorization epoch") and a tenant authorization epoch (carried in revocation records). M2 keeps both in `authz_epochs`.
- Cache keys, decisions, contexts and tokens carry the pair `(global epoch, tenant epoch)`. A cache entry is usable only when both match the current values.
- Epoch bumps (`OQ-M2-9`, `N5`, decided 2026-12-16): a permission-schema version change bumps the global epoch; a restore of one tenant bumps that tenant's epoch and rebuilds only that tenant's projection; a full restore bumps the global epoch (App. C rule C13). Writer takeover bumps neither. In M2 schema versions arrive only through migrations: one that adds a version bumps the global epoch in the same file, and a test refuses one that does not (rev 18). The restore bump comes with the first restore of a tenant (M8). Until then only a repair of the projection reconciler (§2.7) raises a tenant epoch (rev 20). A context from before a restore names positions that may be used again for other events, so M8 has to refuse contexts from before the epoch of a restore; a repair changes no position, and contexts from before it stay valid (rev 20).

### 2.7 Reconcilers (App. C rule C9, C.3-5, C.3-7)

The continuous reconcilers of M2 `[R11]`:
- Tenant resource reconciler: every active tenant has a `core.tenant` resource (§7.6 tenant bootstrap).
- Personal space reconciler: every active member user has a personal space (§7.6 personal-space provisioning).
- Saga reconciler: every M2 saga is completed, compensated or `blocked_for_operator` (M0 §5.4).
- **Projection reconciler** (App. C rule C9, C.3-5). In batches of about 1,000 rows (rev 21: over all tenants, see below) it reads the authoritative rows in the resources domain (resource state, parent, `inherit`, `acl_version`, `generation`, tuples) together with the resources heads, then reads the projected rows and `applied_positions` in the authz domain. For each resource it compares the source row's `version` with the projected `source_version` `[R45]`: equal versions must match field by field; a lower projected version is still in flight, unless the resource's outbox partition has an applied position at or past the head read after the source row, in which case it is divergence; a higher projected version is divergence. Tuples are compared at the resource's version, since every tuple change bumps `acl_version` and the row's `version`. It does the same for group membership and principals against the identity domain. A difference is divergence: it raises `authz.projection.divergence` with tenant, resource or group and the differing fields, and repairs by re-applying the authoritative state as a synthetic projection event in one fenced authz transaction, which always bumps the tenant epoch and adds a revocation record: the versions that caches go by may not have changed, and a repaired grant must not stay hidden behind a cached refusal (rev 20). It never repairs by deleting the source. A full pass over every tenant completes within the reconcile period (provisional 24 h, §11).
- **Journal contiguity checker** (C.3-7, 19.1). Per tenant and journal shard it reads `journal_shard_counters` and checks that sequences from the low watermark to the head are contiguous. A gap raises `resources.journal.gap` with tenant, shard and range, and stops sync and listing paths that need that range from serving it, as the outbox gap rule does in §2.1. Repair is an operator action (restore from backup, M9); the checker never fills a gap.

Each runs in the active writer process, is idempotent, records the source positions it has applied, and exposes age, attempts and unresolved divergence (18.4-9). Their reads of the source domains use a second restricted database user per source domain, separate from the updater's (owner decision D3, 2026-12-19, rev 12): `SELECT` only on the tables a reconciler above compares, plus `outbox_counters` for the heads, and no write privilege on any table. The slice that builds the reconcilers (M2-19) lists the exact tables and tests that a read of any other table, and any write, is refused. Repairs that write a source domain (tenant bootstrap, personal space, sagas) go through that domain's own service path, never through this user.

Rules from building the reconcilers (rev 21):
- **Order of the pass.** Rows of both sides have the same hash key `(tenant_id, id)`, so a pass goes through the 65,536 hash codes in slices over all tenants, not tenant by tenant. A walk per tenant would need an index that starts with the tenant alone, and a large tenant's writes would then meet on one tablet. The position is kept in `reconciler_state`, so a new writer goes on where the last one stopped. Slices adapt to about 1,000 rows, and the pace aims at half the period.
- **When a difference counts.** The source row is read, then the source's heads, the applied positions, the projected row and the source row again. It is divergence only if the source row did not change and the partition's head had been applied. This covers principals and groups, whose rows have no `source_version`.
- **Repair.** It confirms the difference once more while the updater stands still, and writes the state it has just confirmed. An event that commits later is applied as usual. The record names the source partition and position 0, because no event caused it. A group's repair also corrects its closure and those of the groups above it. A row that only one side has counts only if something can come of it: a purged resource, a disabled principal or an empty group does not.
- **Expiry** (§5.1) finds what is due through indexes with 16 buckets of the key's hash, since an index that starts with the time would be hot. One pass ends up to 200 shares and as many links, each in its own transaction, and the next pass follows at once while more is due. It reads on past rows it could not end, so that they do not hide later ones (rev 23).
- **Provisioning.** Each hour every active tenant and member is looked at once; the first pass after a takeover does not pause. A tenant without an administrator gets one from its used first-administrator link. Links of M1 do not count, whatever their purpose says (rev 23, §7.6.3a): such a tenant uses `cs admin tenant grant-admin` (`OQ-M2-18`).
- **A slice that keeps failing** (rev 23) is made smaller, and after 12 failures in a row a single hash code is left out until the next pass, with an error in the log and `cs_authz_reconciler_skipped_total`. One bad row does not keep the others from being compared.
- **Journal.** Every entry between the low watermark and the head is counted once a day. `journal::read` refuses to read across a gap.
- **Sweeps.** The writer removes expired snapshot handles (§3.3) and revocation records past their retention (§2.5). The newest record of each feed partition always stays, because by it a consumer sees that it has missed nothing.
- **Database user (D3).** Identity: `tenants`, `users`, `groups`, `group_members`, `setup_links`, `outbox_counters`. Resources: `resources`, `tuples`, `spaces`, `journal_shard_counters`, `journal_entries`, `outbox_counters`. `SELECT` only; the grants are in `crates/cs-authz/sql/reconciler_grants.*.sql`. The connections are `[control.reconcilers.identity]` and `[control.reconcilers.resources]`, required outside `--dev`. Like the updater's, this user is refused with more rights or fewer. Ending shares and provisioning use the domains' own users.

### 2.8 Running it

- `cs serve --config <path>` with `roles = ["control"]` runs §2.1–§2.7. With `["api","control"]` one process runs both. Several control processes may run; §2.3 keeps one active writer.
- `--dev` starts `api` and `control` together, with S from config as usual.
- **Configuration** (rev 16). The role needs the domains identity, operations, resources and authz, `[kms]`, `[cluster].id` and `[control.sources.identity]` and `[control.sources.resources]`, the connections of the updater's restricted user (§0.4). `crates/cs-authz/sql/updater_source_grants.sql` holds that user's grants. A process refuses to become the writer when the user has other rights, or lacks one of these. Other rights include role memberships, role attributes such as `CREATEROLE`, `CREATE` in the database or a schema, and `SECURITY DEFINER` functions (rev 17). A standby checks this while it waits, every 10 s, never during a takeover, which has to keep the times of §2.3. Only `--dev` may leave `[control.sources]` out, and then warns.
- A process with `control` alone serves the admin listener when `[api]` is configured, and no public routes.

## 3. Consistency contexts and snapshot handles (R2)

### 3.1 R2 choice

Research decision R2 asks for signed vectors, server-side handles, or a hybrid. Spec §6.4 already requires handles for large dependency sets, so a pure vector is not allowed. **Decided: hybrid** (`OQ-M2-10`, 2026-12-16):
- A write that affects authorization returns a signed consistency context (`consistency-context/v1`) carrying the vector inline when its encoded size is at most the inline limit.
- Above the limit it returns a snapshot handle (`snapshot-handle/v1`): a signed reference to a `snapshot_handles` row that stores the bounded vector and dependency set.
- Contexts and handles are signed through the KMS `sign` operation with the Ed25519 key `authz-context`, with signing context `consistency-context/v1` or `snapshot-handle/v1` (M0 §4) `[R25]`. The key name goes into the M0 rev 7 entry (§15.4).
- The inline limit and the maximum context size are provisional values (§11, `N8`), confirmed by erratum at the M2 gate (`OQ-M2-10`). The inline limit's range stops at 4 KiB, so a base64url context stays under the 8 KiB request-header limit of common proxies; anything larger is sent as a handle `[R43]`. They must stay within the M0 envelope cap (16 KiB) and the M0 vector cap (64 components).

R2 invariant (no stale allow, no comparison of independent cluster timestamps) holds in both forms: the ADS waits for or refuses any context it cannot satisfy (§4.2), and vectors hold only `(cluster, domain, partition, position)` components (M0 §4).

R2's required evidence that M2 can produce: token size, cache hit rate, p99 check latency (on the dev host, not the H.1 reference cluster), large nested groups, revocation churn. Evidence M2 cannot produce: cross-cluster placement (M8) and recovery (M9). So the choice is provisional until M8 and M9 add that evidence.

**New traceability rows (`OQ-M2-10` is decided; added to the matrix in the freeze commit, as M1's new rows were). The evidence M2 cannot produce is split off as 26-7 (cross-cluster placement, M8) and 26-8 (recovery, M9):**

| ID | Source | Requirement | Milestone | Status |
|---|---|---|---|---|
| 26-6 | §26 R2 | Authorization snapshot representation: hybrid signed vector context with server-side snapshot handles above a size limit; no stale allow; no comparison of independent cluster timestamps | M2 | deferred(M2) |
| 26-7 | §26 R2 | Evidence for the R2 choice under cross-cluster placement | M8 | deferred(M8) |
| 26-8 | §26 R2 | Evidence for the R2 choice under recovery | M9 | deferred(M9) |

### 3.2 Context payload

Deterministic CBOR map: protocol version, tenant_id, issuer, audience, principal, vector (M0 `VectorComponent` list), affected identifiers (resource `acl_version`s, group `membership_version`s, schema versions), epochs `(global, tenant)`, issued_at, expires_at. Expiry default and range are provisional (§11, `N8`) (`OQ-M2-11`, decided 2026-12-16).

A handle payload adds handle_id; the stored row holds the vector and identifier set and is bound to tenant, principal, audience and expiry.

Rules from building them (rev 18): issuer and audience are both the deployment domain in M2, because one API issues and reads them. The vector of a write's context is its own outbox positions merged with those of the context the request brought, so a chain of writes keeps its order. The row of a handle is stored before the handle is signed. The epochs are recorded for later consumers; a check compares the vector, and an epoch bump alone does not make a context unusable, because positions survive it. Rows of expired handles are removed by the control role (slice 7).

### 3.3 Rejection rules `[R4]`

Spec L.5 requires every cross-tenant attempt to fail with `not_found` or `permission_denied`. So the response depends on when the failure is found:

| Failure | Response |
|---|---|
| Malformed, oversized (checked before decoding), unknown envelope or payload version, non-canonical CBOR, bad signature | `invalid_request` with `consistency_context_invalid`. Nothing in the payload was trusted, so nothing about any tenant is revealed |
| Verified, but tenant ≠ the caller's tenant, audience ≠ this API, or (handles) principal ≠ the caller, or the handle row does not exist for this tenant | `not_found`, with no `errors[]` entry, exactly as for a missing resource |
| Verified, same tenant and principal, but expired | `invalid_request` with `consistency_context_expired`. The client drops the context and re-reads |

Only a handle is bound to its principal: a context may be passed on inside its tenant, and it grants nothing (rev 18). A token that names an unknown key version makes a process read the public keys again at most once per second (rev 18).

Contexts and handles are never truncated or partly honoured (§6.4).

### 3.4 Transport

- Write responses carry the context in the `Cs-Consistency-Token` response header and in the JSON body's `consistency_token` field; problem bodies carry it as App. D `consistency_token` (D.1-11).
- The `Cs-Consistency-Token` request header is optional on every read `[R42]`. A read without it is decided at the current projection, or by a decision kept under §4.4, so it can miss a revocation for up to S; a first page load needs no token. A client must send the context of a write its read depends on (6.4-16), and a read with a context is decided at or after that context (§4.2). The OpenAPI file marks the header optional (§8.8).

## 4. Authorization Decision Service

### 4.1 Placement

The ADS is a library in `cs-authz` used in-process by every `api` process. It is stateless apart from accelerator caches. It reads the authz domain for decisions and, for write decisions and projection freshness, the source heads in `outbox_counters` of identity and resources (§2.5, §4.5) over read-only connections. Adding api processes on other machines needs no change. "Single ADS" in §6.4 is the single interpretation point, which this satisfies.

### 4.2 check (§6.3, §6.4)

- `check(resource, permission, principal, context?)`: if the context names a source position the projection has not applied, wait up to the projection wait budget, then return `unavailable` (retryable, with `consistency_token`, `errors[].code = projection_behind`). Never fall back to an older projection. The wait budget is provisional (§11, `N8`) and never exceeds S (`OQ-M2-11`, decided 2026-12-16).
- Evaluation runs in one authz read transaction: direct tuples, group closure, and `parent->` inheritance up to the first inheritance break. A link principal `link:<share_id>` (§5.2) is evaluated the same way with only its own `link` tuples and no group closure `[R31]`. The decision records snapshot ID, source vector, epochs, expiry and its **dependency set**: for the target and every ancestor the evaluation read, `(resource_id, parent_id, acl_version, generation, inherit, state)`; and the membership versions of the groups that granted access (§4.5).
- **The whole chain is read** (rev 18), up to the space, although permissions are inherited only up to the first break: a trashed ancestor above a break hides the resource too. The dependency set therefore holds every ancestor.
- **An incomplete chain is `projection_behind`** (rev 18). Resources are on different source partitions, so a child can be projected before its parent, and two moves can form a circle for a moment. The check waits as for a context and never decides from a part of the chain, because the missing ancestor could be trashed.
- Lifecycle in evaluation (F.1-7): a resource with a trashed ancestor is reported as `resource_trashed` to a caller who can view it, otherwise `not_found` (D.3).
- Group closure limits (erratum C13): depth 32 (4–64), closure 10,000 members (1,000–100,000). A breach returns `invalid_request` with `group_complexity_limit`, never a partial allow (6.4-11). Membership mutations bump `closure_generation`; cached closures keyed by `(group_id, membership_version)` are then unusable.

### 4.3 lookup

- `lookup(principal, permission, within)` in M2 is limited to one container: it reads that container's `folder_entries` page by page and checks each entry, with a per-page scan budget (§6). Broad lookup across a tenant arrives with search and sync (M7). This is the bounded algorithm QA asked for in M2-R19; the scan budget value is with the other policy ranges (`OQ-M2-16`).
- The caller reads the page from the resources domain and hands the entries to the ADS, which decides on the folder and on all entries in one snapshot with the code of `check` (rev 18). An entry that the projection does not have in that folder is left out: it has just been created or moved, and a reader who must see it sends the context of that write.

### 4.4 Caches

- Check results are keyed by tenant, resource, principal, permission, `acl_version`, membership version, schema version and epochs. An entry is used only when every component is at least as fresh as the request context and the consumer is not stale for that tenant.
- In-process and Valkey caches are accelerators only. Losing Valkey slows checks; it never allows.
- Rules from building the in-process cache of check results (rev 18). Only allowed decisions are kept: everything that takes access away gives a revocation record (§2.2), while a new grant may give none, so a refusal is evaluated each time. The key also holds the session, which can be revoked alone. An entry is used only while the tenant's last applied record, both epochs and the freshness of the feed and of the tenant's projection are unchanged since before it was evaluated, its vector covers the request context, no grant in it has expired, and it is at most 60 s old. Write decisions never use it (§4.5).
- Shared cache of ancestor chains, ACLs and group closures (6.3-3) (rev 19), in the process and in Valkey:
  - A forged entry could grant access, so every entry in Valkey carries a MAC over its key and content, under the key `authz-cache` with the prefix `authz-cache/v1` (made, rotated and retired like the cursor key, §6). An entry that does not verify is ignored and counted.
  - An ACL is keyed by tenant, both epochs and `(resource, acl_version)`, a closure by tenant, both epochs and `(group, closure_generation)`. Entries are read before the database snapshot opens and used only at the versions that snapshot has. So whatever changes an ACL or a closure must raise its version, and a repair at an unchanged version (§2.7) must bump the tenant epoch.
  - A chain has no version of its own, because a move changes the chains of the whole subtree but only the moved resource's row. A cached chain therefore only says which entries to fetch; the snapshot reads the chain itself.
  - Only checks of a single resource use it. Write decisions and pages of a listing read the database.
  - Existence hiding (§9.1): Valkey is asked as often for a missing resource as for an existing one, and a refusal that hides a resource is always evaluated from the database.
  - Valkey gets 20 ms, then the database answers; after a failure it is left alone for 1 s. More than 5,000 tuples on a chain, or members in its groups, are not cached.

### 4.5 Write path: zero unauthorized writes after commit `[R1]`

Spec §6.6 and I.2-6 require zero unauthorized writes after the revocation's authoritative commit. A share revoke commits in the resources domain, but an `api` process may keep allowing writes until the projection applies it. Rev 2 closes that window in two ways, depending on where the write lands and where the revocation was committed. What "after commit" means for writes that land in another domain than the revocation was decided by the owner (`N3`, 2026-12-16) as the measurement rule below.

**Same-domain fence (resource-sourced revocations).** Share revoke, role downgrade, inheritance break, move out and trash all commit in the resources domain, and every protected write to resources (create, rename, move, trash, restore, share, link share, inheritance change) is a resources-domain transaction. Inside that transaction, before its effect:
1. Read the target and its ancestor chain hop by hop with `SELECT … FOR SHARE`, one statement per hop so each hop reads the latest committed row after locking, up to the space (rev 18: past an inheritance break too, because a trashed ancestor above it hides the target) and never more than 256 hops (H.5). The target itself is locked `FOR UPDATE` when the write changes it. A new space has no ancestors: its write locks and compares the tenant resource, which its permission comes from (rev 18).
2. Compare each row's `(parent_id, acl_version, generation, inherit, state)` with the decision's dependency set (§4.2). For a move, do this for the source chain and the destination chain.
3. If anything differs, abort the transaction, read the tenant's resources heads, wait for the projection to reach them (up to the wait budget), decide again, and retry once. The heads are read after the abort (rev 18), so they include whatever changed the rows. A row that the decision did not read counts as a difference. If it still differs or the wait runs out, return `unavailable` with `projection_behind`.

Every resource-sourced revocation updates one of those rows (it bumps `acl_version`, changes `parent_id` or `inherit`, or changes `state`), so it takes an exclusive lock on a row the write holds shared. Either the revocation commits first and the write sees the new values and aborts, or the write commits first, before the revocation. No write can commit after a resource-sourced revocation on a stale decision.

**Changes go first** (rev 35). Writes below a resource hold its row shared. When they follow each other without a gap, a change of that resource never gets its exclusive lock: with 16 people creating files in one folder, taking back a share of it took up to 16 s. So a transaction that has run for 100 ms and changes such rows (the target of a write; the ancestors whose `container_height` rises) leaves a note for each of them in `waiting_changes` of the resources domain, in a transaction of its own:

| Column | Meaning |
|---|---|
| `tenant_id`, `resource_id` | The row that will change; hash key, so a busy folder touches one tablet |
| `waiter` | Who waits: a random ID for a request, the operation for a saga step |
| `until` | When the note stops counting, by the database's clock: 3 s ahead, renewed while the wait goes on |

- Every write of a request or a saga looks, after its decision and before its transaction, for notes of others on the rows of its decision. If there is one, it holds no lock yet, looks again every 25 ms until they are gone, for at most 1 s, and then decides again at the current heads of the resources domain, because the change has probably outdated the decision. D_w counts from the new decision.
- The note is removed right after the transaction, in the background so that no answer waits for it, and also when the request is given up before that. After a crash it ends by itself, 3 s after it was last renewed; the expiry pass deletes such rows once a minute.
- Writes of the system (`Authority::System`) do not look for notes. The end of an expired share leaves one like any other change.
- A write to another domain (§8.6) does not look for notes either: it locks no resource.
- It is a courtesy and never a condition: correctness rests on the row locks and the comparison above. A note that cannot be written costs waiting time only. A write that cannot look for notes fails, as it does when it cannot read anything else in its own domain. It works between any number of nodes, because it is in the database.

**Decision-time head wait (identity-sourced revocations).** Membership removal, user disable and session revoke commit in the identity domain, and a resources transaction cannot lock identity rows (App. C rule C1). So every write decision:
1. reads the tenant's identity source heads (`outbox_counters`, one indexed read bounded by the identity outbox partition count);
2. waits until the projection has applied those heads (up to the wait budget), else returns `unavailable` with `projection_behind`;
3. then decides, and carries the heads it waited for in its dependency set.

Any identity revocation committed before step 1 is therefore in the decision. A revocation that commits after step 1 but before the write commits is the remaining cross-domain window. It is bounded because a write transaction must commit within the write deadline D_w of its decision, or abort and decide again. D_w defaults to the smaller of 1 s and S/2, so it passes at every allowed S, and `check-config` refuses D_w ≥ S (§11) `[R41]`.

D_w counts from before step 1, so it includes the wait (rev 18): a revocation the decision does not hold committed after that moment. The deadline is checked as the last thing before COMMIT, and a write that missed it is rolled back and decided again like one with changed rows. The COMMIT round trip itself comes on top of D_w; the gate's measurement of the window includes it.

**Saga steps** (rev 18). A step can run long after its request and in another process, so every step that needs a permission takes its own decision before its transaction (M0 §5.4 `prepare`), as the requesting user with the session of the request. An outdated decision is taken again once. If it is still outdated or the wait runs out, nothing is written or recorded as failed: the operation stays pending (`202`) and the saga driver goes on until the deadline of §7.6.1. A refusal is the step's permanent failure and the saga is compensated.

**Writes that land in identity** (the admin API, §8.6) are authorized by tuples on `core.tenant` in the resources domain, so they use the same head wait against the resources heads of the `core.tenant` resource's outbox partition, with the same D_w bound. They also do the identity head wait above for the actor's own membership, status and sessions `[R33]`. And because the write's transaction is in identity, it reads the actor's user row and current session row with `SELECT … FOR SHARE` and compares status and session generation with the decision, aborting on a difference; so a disable or session revoke of the actor cannot commit after the write on a stale decision, and the bound for those two is literal zero.

**Measurement.** The gate (§13) counts an unauthorized write as any write that commits after a revocation's commit and whose decision did not include that revocation. For same-domain cases the target is zero, with no exception. For cross-domain cases the target is zero writes whose decision started after the commit, plus the D_w window recorded separately (`N3`, decided 2026-12-16).

## 5. Sharing (§6.5)

### 5.1 Shares

- One sharing service, used by every type through the share-role mapping in its schema (§6.2).
- A share grants Viewer, Commenter, Editor, Manager or Owner on a resource to a user, group or existing guest user. It writes the `shares` row, the tuples and the `acl_version` bump in one resources-domain transaction with a journal entry and an outbox event, behind the §4.5 fence.
- Inheritance: sharing a container shares its subtree. Breaking inheritance sets `inherit = false` on the resource, bumps `acl_version` and is shown in the UI.
- Guests (5.1-1): users with `kind = guest` from M1. Guests cannot create spaces or link shares, get no personal space, and see in the directory only people they share resources with (`OQ-M2-13`, decided 2026-12-16). In M2 a guest is created by a tenant admin (`POST /admin/users` with `kind: guest`, then a setup link, §8.6), and the share endpoint accepts only existing principals. Sharing to an address that has no account, with an invitation sent to it, arrives in M4 with the notification service that delivers it; row 15.2-3 is split accordingly into 15.2-3 (M2 portion), 15.2-4 (chunks, M3) and 15.2-5 (invitation to an address with no account, M4) (`N7`, decided 2026-12-17) `[R15]`.
- Sharing outside the tenant obeys tenant policy and requires fresh authentication within the step-up window (§5.5, M1 §2.3). Policy values in M2 are `allow` and `deny`; `require_admin_approval` arrives in M4 with its approval queue and audit (`OQ-M2-14`, decided 2026-12-16).
- Share notifications (§9.7) are emitted as outbox events; delivery arrives with the notification service.
- Expiry of shares and links runs as a reconciler in the active writer process. Within one reconciler period (provisional 1 s, §11) after `expires_at` it does exactly what a manual revoke does, in one resources-domain transaction: sets state `expired`, deletes the tuples, bumps `acl_version`, writes the journal entry and the `revoked` event with reason `expired`. Expiry is therefore a resource-sourced revocation under the §4.5 fence, and the S bound counts from that commit. Until the reconciler commits, the ADS also refuses a share or link whose `expires_at` has passed on the projected row, so a late reconciler never extends access `[R31]`.

### 5.2 Link shares `[R16]`

- Token format: `ls1.<tenant_id base64url>.<128-bit random base64url>`, from the OS CSPRNG. The server stores SHA-256 of the whole string. As with M1's `rt1` tokens (M1 §3 `[R8]`), the tenant segment only selects the partition for the lookup `(tenant_id, token_hash)`; it is not trusted, because a changed tenant segment changes the hash and finds nothing.
- Opening at `/s/{token}` (§14.1) calls `POST /api/v2/link-shares/open` (§8.4), which yields a temporary principal `link:<share_id>` with the share's role. After the first open the server issues a short-lived access token for that principal, with no refresh token. Link passwords are checked against an Argon2id verifier kept server-side, and attempts are rate-limited (`OQ-M2-12`, decided 2026-12-16). Token lifetime and attempt limits are provisional (§11, `N8`).
- **Grant** `[R31]`: creating a link share writes the `link_shares` row and one tuple `(resource, relation = role, subject_kind = link, subject_id = share_id)`, bumps the resource's `acl_version`, and writes the journal entry and `resources.link_share.created`, in one resources-domain transaction behind the §4.5 fence. The projection carries the tuple to `proj_tuples` like any other. Roles are limited to viewer, commenter and editor, and the schemas let `link` subjects hold only those relations (§8.7), so a link principal never gets `share`, `view_shares` (rev 33, §8.7), `own`, `manage_inheritance`, `create_space` or admin permissions. A link on a container covers its subtree through `parent->` inheritance, as a share does.
- **Evaluation**: the ADS evaluates `link:<share_id>` like any principal: its `link` tuples on the target and on ancestors up to the first inheritance break, no group closure, no row in `proj_principals`. Cache entries carry `acl_version` as for any principal (§4.4).
- **Revoke and expiry**: `DELETE …/link-shares/{id}` sets state `revoked`, deletes the tuple, bumps `acl_version`, and writes the journal entry and `resources.link_share.revoked`, in one resources-domain transaction; expiry does the same through the reconciler (§5.1). Both are resource-sourced revocations: the event is a revocation source for §2, and a write through an editor link holds the resource's ancestor chain `FOR SHARE` (§4.5), so it either commits before the revoke or sees the bumped `acl_version` and aborts. The next check with that link's access token finds no tuple and denies.
- **Audience** `[R31]`: for `anyone`, opening needs no account. For `tenant`, `POST /link-shares/open` also requires a valid access token of a signed-in member of the link's tenant; without one, or for a guest or a user of another tenant, the response is `not_found`, the same as for an unknown token. The resulting principal is still `link:<share_id>`, not the member: the grant comes from the link, and the member's own grants are unchanged. The issued link token is bound to that member's user ID and session: the ADS refuses it once that session is revoked, the user is disabled, or the user stops being a member (identity-sourced revocations, through `proj_principals` and the decision-time head wait of §4.5). A request with it is also refused as `unauthenticated` when it arrives after the session has ended, like one with the member's own token, so nothing that takes no decision (`GET /operations/{id}`, a repeated request) answers it (rev 28). Audit records both the link principal and the member.

### 5.3 Rules from building sharing (rev 20)

Shares:
- The tenant policy is read `FOR SHARE` in the resources transaction of the grant, so a change of the policy and a grant have an order.
- Several active shares may give the same role to the same subject. The tuple exists as long as one of them does, and it expires with the last one. Each change bumps `acl_version` and writes one event, which names the tuples that were added and removed.
- A resource has at most 1,000 active shares and 100 active link shares; one more is `quota_exceeded`. A share message has at most 4,096 bytes.
- Giving or taking the Owner role needs `own` besides `share`. Removing a share or a link, and their expiry, also work while the resource or a folder above it is in the trash (rev 23); granting and changing inheritance do not.
- Guests cannot create link shares (`permission_denied`). A share with a guest needs step-up and `external_sharing = allow`. The same holds for a share with a group that has a guest among its members, also through other groups, and for raising the role of such a share (rev 23). Lowering a role and revoking do not need them. The group is looked at before the transaction, since its members are in another domain. A guest who joins a group later is let in by an administrator with step-up, and only while `external_sharing = allow` (§8.6, rev 27).
- Whoever uses a link that names a member counts as that member for idempotency keys and rate limits. Those who opened an `anyone` link without signing in have no identity, so they share both per link (rev 23, rev 27). What a member did directly is not the same request through a link, nor through another link: the link is part of the request digest, so using the key again in another way is `idempotency_mismatch` (rev 28). A repeat can thus not show through a link what the link does not reach.

- A repeated creation of a share gets its first answer before anything else is looked at, also after the step-up window or when the subject is gone (rev 33). For a new one the order is: the caller's permissions, the subject, step-up. So whoever may not share learns nothing about who a user ID belongs to.
- A request counts once against the write limits, a repeated one too (rev 33).

Link shares:
- A repeated creation (`Idempotency-Key`) returns the same token, but only to a caller who still has `share`: the token gives access by itself, unlike other stored answers (§8.1). For that, the token is kept sealed under identity's idempotency key for as long as the idempotency record. If the key version is gone, the answer is `outcome_unknown`, which says that the link exists and its token can no longer be shown.
- Passwords are NFC-normalized, 1–1,024 bytes, and stored as Argon2id (19 MiB, t = 2, p = 1). At most four are computed at once per process. The digest of the request holds the password only as a slow hash, so the idempotency record is no fast way to guess it.
- Wrong passwords count within 15 minutes, in one counter for the link and one for the source; right ones do not count. So someone who has the link can use up its attempts and keep others from opening it for up to 15 minutes. That is accepted: without a counter for the link alone, many sources could guess together. Whoever manages the link can replace it.
- The access token of a link is a JWT with `typ: cs-link+jwt`, `sub: link:<share_id>` and, if a member opened it signed in, `member: {sub, sid}`. It lives 15 minutes, or until the link expires. It is bound to the DPoP key of the member's token, or to that of a proof sent with an anonymous open.
- Opening writes nothing, so an `Idempotency-Key` is accepted and has no effect. An `anyone` link opens with or without an access token. That of a member of the tenant makes it name them, as for a `tenant` link and with the same binding to their session (rev 27); any other token is ignored. The opening waits for the projection to have the member's account, which may be new (rev 28). Opening a link to a resource in the trash is `not_found`.
- Events of a write through a link have the share ID as `actor` and the member, if there is one, as `member`.
- **Who creates something owns it** (owner decision `N10`, 2026-12-23, rev 27), in their own folder, in somebody else's, and through an editor link. Through a link the creator is the member who opened it: they become `owner_id` and `creator_id` and get the `owner` tuple, while the decision is taken for the link (`create_child` on the parent). So what they created stays theirs when the link ends. The answer lists the permissions of the link, not of the owner. Events have the share ID as `actor` and the member as `member`, as for every write through a link.
- Where no member is known, nobody could be the owner, so creating is `permission_denied`: for an `anyone` link that was opened without signing in, by a guest, or by a user of another tenant. No link creates spaces or starts a bulk move.
- `GET /operations/{id}` shows the user of a link only what they started through that link; the member themselves sees it too.

## 6. Listings and cursors (§19.3)

- Live listings only. Snapshot listings (19.3-6) are M3; the cursor keeps a snapshot-ID field that M2 always leaves empty.
- Each page reads at its own read time (READ COMMITTED) and continues strictly after the cursor's `(sort_key, entry_id)`. Guarantees are those of §19.3 exactly (19.3-4).
- Every entry is permission-filtered through the ADS before it is returned. Entries the caller cannot view are skipped silently; the page may then be short, and `next_cursor` is still returned. Each page stops at the scan budget even if it holds no entries, and returns a cursor (`[R19]`).
- The folder itself: renamed or moved, the listing continues; trashed or purged, the next page returns `resource_trashed` or `not_found`; lost view: §19.3 says `permission_denied`, but App. D.3 says a caller without view gets `not_found`. `not_found` wins (`OQ-M2-15`, decided 2026-12-16); the erratum to §19.3 is C16 (§15.4).
- Cursor (HMAC, 6.4-15): tenant_id, principal, folder ID, sort order, last sort key, last entry ID, filters, snapshot ID (empty), authorization snapshot handle or context, schema version, expiry. No bucket layout. Page size is 100 by default, range 1–1000; cursor lifetime, scan budget and the bucketing thresholds are provisional (§11, `N8`) (`OQ-M2-16`, decided 2026-12-16).
- Cursor key `[R25]`: HMAC-SHA-256 with the key `listing-cursor` over the cursor's canonical CBOR, with the domain prefix `listing-cursor/v1`. The M0 KMS trait has no HMAC operation, and `generate_key` keeps the key inside the KMS without returning its bytes, so the active writer makes each key version as 32 bytes from the OS CSPRNG (`cs-crypto::rand`, rev 10), holds them only in a zeroizing buffer, wraps them at once (`wrap`, under the KMS key-encryption key `hmac-kek`, named in the M0 rev 7 entry `[R46]`) and stores only the wrapped form in `hmac_keys`; `api` processes `unwrap` it into a zeroizing buffer; the plaintext key is never logged or written. Every cursor carries its key version. A new version is created every rotation period (provisional 30 days, §11) and used for new cursors at once; an old version still verifies until the longest cursor lifetime has passed since it stopped signing, then it is deleted. An unknown or deleted version is `cursor_invalid`. The key name goes into the M0 rev 7 entry (§15.4).
- Cursor confidentiality (rev 20, QA finding S45-F1): the payload is encrypted with XChaCha20-Poly1305 under a key derived from the same key version (HMAC-SHA-256 with the domain `listing-cursor-cipher/v1`), and the HMAC covers nonce and ciphertext. A page that ends at the scan budget ends at an entry the caller may not see, and the payload holds its name and ID.
- Cursor rejection `[R4]`: an HMAC failure or a malformed cursor is `invalid_request` with `cursor_invalid`. A cursor that verifies but names another tenant, another principal or another folder than the request is `not_found`. An expired cursor of the same tenant, principal and folder is `invalid_request` with `cursor_invalid`; the client starts the listing again.
- Bucketing (19.3-1, 4.3-3): B = 1 until either trigger fires, then the rebucket saga (§7.6.5) moves entries online in batches into `B_new` buckets, `B_new` = the next power of two at or above 4 × the `folder_entries` tablet count, capped at the configured bucket cap (default 64) until the M2 listing tests show more is affordable (§1.3, §11). The cap must itself be a power of two (2, 4, 8, 16, 32 or 64), so `B_new` is always one; `check-config` refuses any other value (rev 10). Listings merge B sorted streams, and during a rebucket they merge the streams of both layouts (each entry is in exactly one row at any time). The listing implementation bounds the rows fetched per stream per page, so a page reads at most B × (page size + 1) rows plus the scan budget.
- Rules from building the listings (rev 19):
  - A page reads the folder's layout and one step of every bucket in one statement, so one moment covers both layouts. If an entry's resource row has changed since, the entry is skipped: it is a changed entry, which §19.3 lets a listing show at most once.
  - The cursor holds the consistency context of the listing's request, not the positions the page was decided at, and the next page merges it with that request's own context.
  - A cursor for another sort order than the request's is `invalid_request` with `cursor_invalid`.
  - An old key version still verifies for the longest cursor lifetime plus 2 minutes, because processes notice a new version only after up to 1 minute.
- Triggers, both read from `folder_size_counters`:
  - **Size**: the summed estimate reaches the bucketing threshold (provisional 100,000 entries, §11).
  - **Write rate** `[R23]`: inserts into the folder over the rate window reach the write-rate threshold (provisional 1,000 inserts per second over a 10 s window, §11). Each insert's sub-row increment also counts `window_inserts` and restarts the count when `window_start` is older than the window, in the same statement; no extra row is written.
  - At the default tenant write limit (6,000 per minute, 100 per second, §11) only a bulk move or a tenant with a raised limit reaches the write-rate threshold. That is intended: one tablet takes 100 inserts per second easily.
  - Detection: when an insert finds its sub-row at or above 1/K of either threshold, that insert's transaction adds one `resources.folder.bucketing_candidate` outbox event, at most once per sub-row, trigger and window. The two triggers are counted apart, so neither report hides the other, and a folder that stays above the size threshold reports again in every window with inserts: no single event is the only chance, also after the threshold is lowered (rev 15). The control role's background task sums the K sub-rows and starts the saga if the folder's total crosses the threshold. The saga's idempotency scope makes duplicate starts harmless. A folder already at the B cap only raises a metric.

## 7. Lifecycle and moves (App. F.1)

### 7.1 States

- States: `creating`, `active`, `trashed`, `purging`, `purged`. Transitions not listed in F.1 are rejected with `conflict` and `invalid_transition`.

### 7.2 Creation (F.1-1, F.1-2)

- Every resource, spaces included, is created through the resource-creation saga (§7.6), even though its steps are all in the resources domain in M2, so M3's object-backed creation uses the same path. `creating` rows are invisible to listings, lookup and check. Compensation goes to `purged`.
- Depth `[R34]`: one rule for create, move and restore to a new parent. Placing x under parent p requires depth(p) + 1 + (x is a container ? `container_height`(x) + 1 : 0) ≤ 256, where depth(p) comes from the ancestor walk of §4.5 and a new container has height 0; the last +1 keeps room for a leaf under the deepest container. A breach is `invalid_request` with `depth_limit`.

### 7.3 Trash and restore

- Trash (F.1-3, F.1-7): `active → trashed` when the caller is authorized and no lock applies. Trashing a folder marks only the folder; descendants keep their state and are hidden through the trashed ancestor. Trash is a revocation source (narrows visibility). Trashing under a lock returns `locked` (423) `[R26]`. A personal or application-private space, and a resource whose type is not trashable, cannot be trashed: `conflict` with `invalid_transition` (D5, rev 13). D5 covers the trash operation that users, applications and policies call. It does not decide how such a space ends: the sagas that remove one (application removal, spec §7.5, M5; tenant deletion, §8.6, M8; offboarding a user, no milestone yet) must bring it to `purged` through the F.1 states with a system path of their own, which their milestone contracts specify. Until then a personal or application-private space, and the tenant resource, stay `active` (rev 15).
- Restore (F.1-4): `trashed → active` when the parent is active, or to a new parent given in the request. Restoring to a new parent runs the §7.4 move checks, the space policies included. Restore takes `If-Match` like every other change of a resource (§8.1): shares can change while a resource is trashed, and a restore must not bring it back under sharing the caller has not seen (D6, rev 13).
- Purge (F.1-5, F.1-6) is M3, with objects. M2 records trash retention (policy default 30 days) but runs no purge.

### 7.4 Moves `[R7]`

Moves and renames never change state (F.1-8). Move needs permission on source and destination (4.3-8); cross-space moves need both spaces' types and policies to allow it (the space policies below).

A move of resource x under destination d is one resources-domain transaction (READ COMMITTED):
1. Lock x with `SELECT … FOR UPDATE` and check its expected version and state.
2. Walk d's ancestor chain hop by hop with `SELECT … FOR SHARE`, one statement per hop, from d up to its space root, at most 256 hops. If x is d or appears on the chain, reject with `invalid_request` and `move_cycle`. This walk is also the §4.5 fence for the destination.
3. When the source and destination chains end in different space roots, lock both `spaces` rows `FOR SHARE`, one statement per row, and check the space policies (below). Then depth: the §7.2 rule with p = d and depth(d) the chain length. A breach is `invalid_request` with `depth_limit`.
4. Write x's new parent, the folder entries, the journal entry and the outbox event, and raise `container_height` on d's chain where step 3 shows it is now too low (see below).

Why concurrent moves cannot form a cycle: two moves that would together create a cycle (A under B and B under A, or longer chains through ancestors) each find the other's locked row on their own destination chain, because the moved resource of one is an ancestor of the other's destination before either commits. The shared lock in step 2 then conflicts with the exclusive lock in step 1, so one transaction gets a serialization or deadlock error and is retried by the M0 §5 retry, and the retry sees the committed move and rejects the cycle. The same argument holds for any number of concurrent moves, because each move's chain contains the next move's resource.

**How subtree height is known.** Each container row keeps `container_height`, an upper bound on the depth of containers below it (0 when it has no child containers).
- When a container is created at depth k under parent p, and when a container subtree is moved in, each ancestor whose `container_height` is lower than its distance to the new deepest container is raised, walking up from p and stopping at the first ancestor that is already high enough. This writes ancestors only when the tree gets deeper below them.
- It never decreases on move-out or trash, so it may overstate. That can only make a move be refused too early, never let the tree exceed 256. Recomputing exact heights is not needed for correctness and is left to a later milestone `[R35]`.
- A height raise changes only `container_height`: it does not change the row's `version` or `modified_at`, emits no event and is not a revocation, so concurrent `If-Match` edits of that folder never fail because of it `[R34]`. It does take the row's exclusive lock briefly, which the hot-spot test covers.
- QA found the mechanism sound as an upper bound (re-review of revs 2–4).

**Space policies** (D4, rev 13). Spec §4.3 allows a cross-space move only when the policies of both spaces permit it. Each space has two: `moves_out` (resources may leave the space) and `moves_in` (resources may arrive from another space), each `allow` or `deny`.
- A move, a restore to a new parent and each item of a bulk move need `moves_out = allow` on the source space and `moves_in = allow` on the destination space, when the two differ. Otherwise the result is `permission_denied` with `cross_space_move_denied`. A move inside one space reads no policy.
- Defaults: `allow` for personal and shared spaces, `deny` for application-private ones.
- The holder of `own` on the space reads and changes them (§8.3). The change locks the `spaces` row `FOR UPDATE`, checks and raises that row's `version`, and emits `resources.space.policy_changed`. It changes nobody's access, so it bumps no `acl_version` or `generation` and is not a revocation source.
- The locks conflict, so a move commits either before the change or under the new value: no move commits after a `deny` on the old one. Moves take only shared locks and do not wait on each other.

### 7.5 Rules common to these writes (rev 13)

- **Order of errors** of a change to an existing resource, after the authorization decision (§9.1): `not_found` (missing, another tenant, or in `creating`, `purging` or `purged`); `resource_trashed` (an ancestor is trashed; for rename and move also the resource itself); `precondition_failed`; `invalid_transition`; `locked`; then for the destination `not_found`, `move_cycle`, `resource_trashed`, `type_not_accepted`, `cross_space_move_denied`, `depth_limit`. A restore checks its own parent only when no new parent is given, or the present one, so a resource can be restored out of a trashed folder. A space has no parent: moving one, or restoring it to a new parent, is `invalid_request` with no `errors[]` code, before any check of the destination (rev 15). That is its place in the order: whatever comes before the checks of the destination is reported first, so with a wrong version the answer is `precondition_failed` (rev 31).
- **Order of errors of a creation** (rev 15): the parent's `not_found` and `resource_trashed`, then `type_not_accepted` (also for an unknown type), then `depth_limit`.
- **Trash and restore on the wrong state:** trashing a trashed resource and restoring an active one are `invalid_transition`.
- **No-op writes:** a rename to the current name, a move to the current parent and a policy change to the current values succeed and write nothing: no new version, journal entry or event. The version check still applies.
- **`generation`** rises with a move, a restore to a new parent and a trash, because these can narrow access to the whole subtree. A rename and a restore in place leave it.
- **System-created resources** (D7): the personal space is named `Personal` and the tenant resource `Tenant`. The names are not taken from the identity domain. The UI shows its own translated label for a personal space that still has this name; its owner can rename it. Their creator and the actor of their events are empty.

### 7.6 Sagas `[R6]`

Spec §18.4 requires each saga's trigger, idempotency scope, participating domains, pivot, compensations, forward recovery, unknown-result behaviour, retention, user-visible intermediate states and fault-injection tests before implementation. All M2 sagas use the M0 §5.4 framework: the operation record is in the operations domain, every step is one local transaction plus outbox, and step receipts make delivery idempotent. Saga records are kept for at least the idempotency window (24 h) and the recovery window, whichever is longer.

Rules common to them (D9, rev 14):
- **Step events.** The framework requires an outbox event from every step and every compensation. A step that changes nothing a consumer may see (S1 of a creation, its compensation, and a provisioning step that finds its resource already there) writes `resources.saga.step`, with only the operation ID, the saga type, the step and the resource ID. Consumers advance past it and do nothing else, so a resource in `creating` stays invisible. It is not one of the §4.6 resource events. S1 and its compensation also write no journal entry, and the tombstone has no journal position: the journal (§19.1) records the namespace, and this resource never was part of it. `resources.resource.created` is its first entry (rev 15).
- **Keys are per principal.** The stored key is derived from the principal and the `Idempotency-Key` (BLAKE3 over both), because the `sagas` table is unique per tenant, type and key only. Two principals using the same key never share an operation or see each other's result.
- **The original answer is kept** (App. D.3, rev 15). The pivot of a creation stores the resource and its space as it wrote them, in its step result. A repeated request returns that stored answer, not the resource as it is now, so a later rename, trash or purge changes nothing in it.
- **Only lasting errors fail a step** (rev 15). An error that App. D.2 marks retryable, for example `unavailable` with `projection_behind` from the write fence (§4.5), is an attempt that did not work, not a failure: it is not stored, the step runs again and the same key stays usable. Every other platform error fails the step.
- **Failures are kept.** When a step fails for good, its problem (code, detail and `errors[]`) is written to the operation record before the compensation starts, so a repeated request and `GET /operations/{id}` return that same problem, also after a crash. An operation rolled back without one, for example because its deadline passed before the pivot, is `conflict`, and the client retries with a new key.
- **Provisioning has no deadline.** `tenant.bootstrap` and `user.personal_space` must be retried until they commit, and their fixed keys could not be used again after a compensation. Their actor in the operation record is the tenant ID, so no user can read them through `GET /operations/{id}`.

#### 7.6.1 Resource creation (`resources.create`)

| Field | Specification |
|---|---|
| Trigger | `POST /resources` and `POST /spaces` |
| Idempotency scope | `(tenant, principal, Idempotency-Key)`; request digest per M0 §5.3 |
| Domains | operations (record), resources (both steps) |
| Steps | **S1 reserve** (resources): authorization fence (§4.5), depth check (§7.2), insert the resource row in `creating` with its owner tuples; not visible anywhere. **P activate** (resources, pivot): conditional `creating → active` with the parent still active, re-run the fence, insert the folder entry, bump the parent's size sub-row, write the journal entry and `resources.resource.created` (and `resources.space.created` for spaces) |
| Pivot | P: the conditional state change in the resources domain |
| Compensation | Before P: `creating → purged` (tombstone). Only after the saga record proves P did not commit |
| Forward recovery | After P: nothing remains in M2. M3 adds object steps before the pivot |
| Unknown result | Read the saga record and the resource row; never inferred from a timeout |
| Deadline | 60 s from the request to the pivot (fixed, not a policy). After that the saga is compensated once the pivot is proven uncommitted, and the answer is `conflict` (rev 15) |
| User-visible states | None while `creating`. `201` when completed in the request deadline, else `202` and `GET /operations/{id}` |
| Fault injection | Crash or lost ack after S1, after P, and duplicate delivery of each; parent trashed between S1 and P; revoke between S1 and P |

#### 7.6.2 Tenant bootstrap (`tenant.bootstrap`)

| Field | Specification |
|---|---|
| Trigger | The `identity.tenant.created` event, consumed by the control role, and the tenant resource reconciler (§2.7) for tenants with no `core.tenant` resource, which covers every M1 tenant (`[R12]`) |
| Idempotency scope | `tenant-resource:<tenant_id>` |
| Domains | operations (record), resources |
| Steps | **P create** (resources, pivot): conditional insert of the `core.tenant` resource, unique per tenant, with its journal entry and outbox event |
| Pivot | P. The tenant itself was committed earlier by the identity action that emitted the event, so nothing precedes the pivot |
| Compensation | None (nothing before the pivot) |
| Forward recovery | Retry P until it commits; the reconciler keeps driving it |
| Unknown result | Read the saga record and look up the tenant's `core.tenant` resource |
| User-visible states | Until P commits, admin endpoints of that tenant return `unavailable` (retryable) and `create_space` checks deny |
| Fault injection | Crash before and after P; duplicate event delivery; reconciler and event consumer racing |

First administrator: for new tenants, completing a first-admin setup link (M1, J.4 step 4) writes the `admin` tuple on `core.tenant` through the same pattern (trigger: the additive identity event `identity.setup_link.completed`, added in M1 rev 17; pivot: the resources tuple write). For M1 tenants, `cs admin tenant grant-admin <user>` writes the tuple (`OQ-M2-18`, decided 2026-12-16).

#### 7.6.3 Personal-space provisioning (`user.personal_space`)

| Field | Specification |
|---|---|
| Trigger | The `identity.user.created` event for a member user, consumed by the control role, and the personal space reconciler (§2.7) for active members with no personal space, which covers every M1 user (`[R12]`) |
| Idempotency scope | `personal-space:<tenant_id>:<user_id>`, backed by `spaces_personal_idx` |
| Domains | operations (record), resources |
| Steps | **P create** (resources, pivot): insert the `core.space` resource and `spaces` row (kind `personal`), the owner tuple, journal entry and `resources.space.created` |
| Pivot | P |
| Compensation | None |
| Forward recovery | Retry P; the reconciler keeps driving it |
| Unknown result | Read the saga record and look up the user's personal space through `spaces_personal_idx` |
| User-visible states | Until P commits, the user's personal space is missing from `GET /spaces`, and creating under it returns `unavailable` (retryable) |
| Fault injection | As for tenant bootstrap |

Guests get no personal space (`OQ-M2-13`, decided 2026-12-16).

#### 7.6.3a First administrator (`tenant.first_admin`) (rev 20)

| Field | Specification |
|---|---|
| Trigger | `identity.setup_link.completed` with `grants_admin` (rev 23, M1 rev 20); the reconciler (§2.7) requests it again for a tenant that has no administrator, if the user is an active member |
| Idempotency scope | `first-admin:<tenant_id>:<user_id>` |
| Domains | operations (record), resources |
| Steps | **P create** (resources, pivot): create the `core.tenant` resource if it is missing (§7.6.2), then the `admin` tuple with its journal entry and event, in one transaction. Under the lock of the tenant resource it first looks whether anybody holds the `admin` relation; then it writes nothing and completes (rev 23) |
| Pivot | P |
| Compensation | None |
| Forward recovery | Retry P. No deadline, like the other provisioning |
| Unknown result | Read the saga record and the tuple |
| Retention | As for tenant bootstrap |
| User-visible states | Until P commits, the user has no admin permission and the admin endpoints answer `permission_denied` or `unavailable` |
| Fault injection | As for tenant bootstrap |

Once per user: a repeated event does not give back a role that was taken since. A user who has completed a first-admin link is no longer `invited`, so there is no second link for the same user (M1 §1); an operator uses `cs admin tenant grant-admin` instead.

#### 7.6.4 Bulk move (`resources.bulk_move`)

| Field | Specification |
|---|---|
| Trigger | `POST /bulk/move` |
| Idempotency scope | `(tenant, principal, Idempotency-Key)` |
| Domains | operations (record), resources |
| Steps | **P plan** (resources, pivot): check `create_child` on the destination and write the item list and empty per-item results to `bulk_operations`. **B1…Bn** (resources): each batch of up to 100 items runs one §7.4 move transaction per item (with its own fence, cycle and depth check) and records each item's result in `bulk_operations` in the same transaction. A batch also ends after 1 s. Each item gets its own permission decision: `move` on the item and `create_child` on the destination. **F finish** (resources): once every item has a result. The batches are work before F (M0 §5.4, `advance`), not steps with receipts: the progress row, locked in each item's transaction, says which item is next, so a batch delivered twice moves nothing twice (rev 19) |
| Pivot | P. The business operation is "move each listed item"; items move independently, so partial success is the defined result |
| Compensation | None after P. Before P nothing is written |
| Forward recovery | Continue from the first batch without a result. Items whose move fails with any error that is not retryable (§7.5, for example `not_found`, `permission_denied` with or without `cross_space_move_denied`, `resource_trashed`, `locked`, `move_cycle`, `type_not_accepted`, `depth_limit`) are recorded as failed and skipped; a retryable error repeats the batch (rev 15) |
| Unknown result | Read the saga record and `bulk_operations` progress |
| User-visible states | Items appear in the destination batch by batch; `Operation.progress` shows `{done, total}`; `Operation.result` lists per-item outcomes |
| Fault injection | Crash or lost ack after P and after each batch; duplicate batch delivery; an item moved or trashed by someone else between batches |

Imports (§19.3) create object-backed resources and arrive in M3 with the same pattern.

#### 7.6.5 Rebucket (`resources.rebucket`)

| Field | Specification |
|---|---|
| Trigger | The size or write-rate trigger of §6, read from `folder_size_counters`; a background task in the control role starts it `[R23]` |
| Idempotency scope | `rebucket:<tenant_id>:<parent_id>:<B_new>` |
| Domains | operations (record), resources |
| Steps | **P switch** (resources, pivot): set `folder_layout` to dual layout (`B_old`, `B_new`), with `B_new` from the §6 rule (64 at 12 tablets). From then on, inserts go to the new layout, and a rename or move that rewrites an entry deletes its old row wherever it is and writes the new one in the new layout `[R34]`; listings merge both. **M1…Mn** (resources): each batch moves up to 1,000 entries from old buckets to new buckets, deleting and inserting each entry in one transaction, and in one statement, so that no listing sees it twice or not at all. The batches are work before F (M0 §5.4, `advance`); the progress row holds the old bucket and the last key reached. One pass over the old buckets is enough, because after P nothing is added to the old layout (rev 19). **F finish** (resources): when no entry is left in the old layout, set `B = B_new` and clear the dual state |
| Pivot | P |
| Compensation | None after P; before P nothing is written |
| Forward recovery | Continue moving batches from the old layout; F runs once it is empty |
| Unknown result | Read the saga record and `folder_layout` |
| User-visible states | None. Listings are exact throughout because each entry is in exactly one row; cursors contain no bucket layout |
| Fault injection | Crash after P, after each batch and after F; concurrent inserts, renames and moves in the folder during the rebucket, with the §19.3 listing property test running |

## 8. HTTP API `[R5]`

### 8.1 Conventions

- Base path `/api/v2` (M0 §7). The tenant always comes from the access token (M1 §3); no path carries a tenant ID. A resource ID of another tenant is simply not found.
- Every endpoint below is authorized by the ADS (6.1-7 for API calls), except the ones marked public. Every error is App. D problem+json.
- Every write accepts `Idempotency-Key` (M0 §5.3). Writes marked **saga** need it (App. C rule C4) and reject a request without one with `invalid_request`.
- Writes that change authorization return the consistency context (§3.4). Reads marked **ctx** accept an optional `Cs-Consistency-Token` and honour it when present (§3.4, §4.2); reads marked **eventual** would ignore it, and M2 has none.
- Writes that change a resource take `If-Match: <version>` and return `precondition_failed` (412) on a mismatch.
- **Step-up** marks endpoints that need authentication within the step-up window (§5.5, M1 §2.3). Without it they return `unauthenticated` with `step_up_required`.
- Saga responses follow §18.4: `201` when the saga completed within the request deadline, `202` with `{operation_id, state: "accepted" | "committed"}` otherwise. `GET /api/v2/operations/{id}` reports the outcome.
- **Common errors** on every authenticated endpoint, not repeated in the table: `unauthenticated`, `rate_limited`, `unavailable` (with `revocation_stale` or `projection_behind`), `internal`, `timeout`. On every write: `idempotency_mismatch`, `outcome_unknown`. On every endpoint taking a body or query: `invalid_request`.
- Existence hiding applies to every row (§9.1): where the table lists `permission_denied`, a caller who cannot view the resource gets `not_found` instead.

- A problem with `projection_behind` carries the `Cs-Consistency-Token` of the request, if it had one: that is the state to wait for (rev 22).

Rules from building the API (rev 20):
- `If-Match` accepts `5` and `"5"`; without it the answer is `invalid_request` with `if_match_required`. Responses carry `version` in the body and no `ETag`.
- A malformed ID in a path is `not_found`, as for a resource that does not exist.
- A repeated request is recognized before it is authorized, so a caller gets the answer to what they did even if they could not do it any more. The outcome is stored in the transaction of the write. The consistency token is signed anew for each answer; if that fails after the commit, the answer is `outcome_unknown`.
- The answer to a write shows the capabilities the caller has in the current projection; the answer to a creation shows those that the schema of the type gives the owner, or an editor if it was made through a link (§5.3; rev 28). If they cannot be read, the list is empty and the failure is logged: the resource exists, so the request has succeeded.
- A saga endpoint waits 5 s for the outcome before it answers `202`. `POST /bulk/move` always answers `202`.

### 8.2 Types

Field names are JSON. `id` fields are UUID text (M0 §1). Timestamps are RFC 3339 UTC strings set by the server.

| Type | Fields |
|---|---|
| `Resource` | `id`, `urn`, `type`, `name`, `parent_id` (null for spaces), `space_id`, `state`, `owner_id`, `created_at`, `modified_at`, `version`, `inherit`, `trashed_at` (null unless trashed), `capabilities` (list of permissions the caller holds, for action enablement; without those the resource can never use: `move` on a space, `trash` on a personal or application-private space, rev 13) |
| `Space` | `Resource` fields plus `kind` (`personal` \| `shared`) |
| `SpacePolicy` | `space_id`, `moves_in`, `moves_out` (`allow` \| `deny`), `version` (of the policy, not of the space resource) (rev 13) |
| `Page<T>` | `items: T[]`, `next_cursor: string \| null` |
| `Subject` | `{kind: "user" \| "group", id}`; a guest is a `user` whose directory entry has `kind: "guest"` |
| `Share` | `id`, `resource_id`, `subject: Subject`, `role` (`viewer` \| `commenter` \| `editor` \| `manager` \| `owner`), `shared_by`, `message` (nullable), `expires_at` (nullable), `created_at`, `state` |
| `LinkShare` | `id`, `resource_id`, `role`, `audience` (`tenant` \| `anyone`), `has_password`, `expires_at` (nullable), `created_at`, `state`. The token itself is returned only once, at creation |
| `Operation` | `id`, `type`, `state` (`accepted` \| `committed` \| `completed` \| `failed`), `result` (the endpoint's success body, or a problem; for a bulk move `{items: [{resource_id, problem}]}` in the order of the request, `problem` null for a moved item, rev 20), `progress` (`{done, total}` for bulk operations) |
| `DirectoryUser` | `id`, `login`, `display_name` (nullable), `kind` (`member` \| `guest`) |
| `DirectoryGroup` | `id`, `name` |
| `AdminUser` | `DirectoryUser` fields plus `state`, `email` (nullable), `email_verified`, `version` (for `If-Match`, rev 20) |
| `CheckItem` | request `{resource_id, permission}`; result adds `allowed: bool` |

Names: 1–255 Unicode scalar values after NFC normalization, no control characters, no leading or trailing white space. `sort_key` is the case-folded NFC name. Sibling names need not be unique: duplicates are allowed, as the spec permits (`N4`, decided 2026-12-16).

### 8.3 Spaces, resources and listings

| Method and path | Request | Success | Permission | Flags | Specific errors |
|---|---|---|---|---|---|
| `GET /spaces` | `?cursor&page_size` | `200 Page<Space>` (caller's personal space and shared spaces they can view) | view, per item | ctx | — |
| `POST /spaces` | `{name}` (kind `shared`) | `201 Space` or `202 {operation_id, state}`; ctx out | `create_space` on `core.tenant` | saga | `permission_denied` |
| `GET /spaces/{id}/policy` | — | `200 SpacePolicy` | `own` | ctx | `not_found`, `permission_denied`, `resource_trashed` |
| `PATCH /spaces/{id}/policy` | `{moves_in?, moves_out?}`, `If-Match` (the policy version) | `200 SpacePolicy` | `own` | — | `not_found` (also when the resource is not a space), `permission_denied`, `resource_trashed`, `precondition_failed` |
| `GET /resources/{id}` | — | `200 Resource` | `view` | ctx | `not_found`, `resource_trashed` |
| `POST /resources` | `{parent_id, type, name}` | `201 Resource` or `202 {operation_id, state}`; ctx out | `create_child` on parent | saga | `not_found`, `permission_denied`, `resource_trashed`, `depth_limit`, `type_not_accepted` |
| `PATCH /resources/{id}` | `{name}`, `If-Match` | `200 Resource` | `edit` | — | `not_found`, `permission_denied`, `resource_trashed`, `precondition_failed` |
| `POST /resources/{id}/move` | `{parent_id}`, `If-Match` | `200 Resource`; ctx out | `move` on the resource and `create_child` on the destination | — | `not_found`, `permission_denied`, `resource_trashed`, `precondition_failed`, `move_cycle`, `type_not_accepted`, `cross_space_move_denied`, `depth_limit` |
| `POST /resources/{id}/trash` | `If-Match` | `200 Resource`; ctx out | `trash` | — | `not_found`, `permission_denied`, `resource_trashed`, `precondition_failed`, `locked`, `invalid_transition` |
| `POST /resources/{id}/restore` | `{parent_id?}`, `If-Match` | `200 Resource`; ctx out | `trash` on the resource; `create_child` on a new parent | — | `not_found`, `permission_denied`, `invalid_transition`, `resource_trashed` (parent or destination trashed), `precondition_failed`, `move_cycle`, `type_not_accepted`, `cross_space_move_denied`, `depth_limit` |
| `GET /resources/{id}/children` | `?order=name\|modified&direction&cursor&page_size` | `200 Page<Resource>` | `view` on the folder; each item filtered by `view` | ctx | `not_found`, `resource_trashed`, `cursor_invalid` |
| `GET /trash` | `?cursor&page_size` | `200 Page<Resource>` (resources the caller trashed and can still restore) | `trash`, per item | ctx | `cursor_invalid` |
| `POST /bulk/move` | `{items: id[] (1–1000), parent_id}` | `202 {operation_id, state}` | per item as move | saga | `not_found` (destination), `permission_denied` (destination). Per-item failures are reported in `Operation.result`, not as the response |
| `GET /operations/{id}` | — | `200 Operation` | the operation's actor | ctx | `not_found` |

`GET /spaces` is ordered by space ID and leaves out application-private spaces (rev 20).

No M2 read is marked eventual: each of them decides on authorization or returns data the caller must be allowed to see, so each honours the context (§3.4, 6.4-16) `[R30]`.

### 8.4 Sharing and check

| Method and path | Request | Success | Permission | Flags | Specific errors |
|---|---|---|---|---|---|
| `GET /resources/{id}/shares` | `?cursor&page_size` | `200 Page<Share>` | `view_shares` | ctx | `not_found`, `permission_denied` |
| `POST /resources/{id}/shares` | `{subject, role, message?, expires_at?}` | `201 Share`; ctx out | `share` (Owner role also needs `own`) | step-up when the subject is a guest or a group with one | `not_found` (resource or subject), `permission_denied`, `resource_trashed`, `external_sharing_disabled`, `quota_exceeded` (rev 20) |
| `PATCH /resources/{id}/shares/{share_id}` | `{role}` | `200 Share`; ctx out | `share` (to or from the Owner role also `own`) | step-up when the role of a guest or of a group with one is raised (rev 23) | `not_found`, `permission_denied`, `external_sharing_disabled` |
| `DELETE /resources/{id}/shares/{share_id}` | — | `200 {consistency_token}` | `share` | — | `not_found`, `permission_denied` |
| `PUT /resources/{id}/inheritance` | `{inherit: bool}`, `If-Match` | `200 Resource`; ctx out | `manage_inheritance` | — | `not_found`, `permission_denied`, `precondition_failed` |
| `GET /resources/{id}/link-shares` | — (bounded per resource, not paginated) | `200 {items: LinkShare[]}` | `share` | ctx | `not_found`, `permission_denied` |
| `POST /resources/{id}/link-shares` | `{role (viewer\|commenter\|editor), audience, password?, expires_at?}` | `201 {link_share: LinkShare, token, url}`; ctx out | `share` | step-up when audience = `anyone` | `not_found`, `permission_denied`, `resource_trashed`, `link_sharing_disabled`, `quota_exceeded` (rev 20) |
| `DELETE /resources/{id}/link-shares/{link_share_id}` | — | `200 {consistency_token}` | `share` | — | `not_found`, `permission_denied` |
| `POST /link-shares/open` | `{token, password?}` | `200 {resource: Resource, access_token, expires_at}` (short-lived, no refresh token, §5.2) | **public** for `anyone` links; a member's access token for `tenant` links (§5.2); rate-limited per source | — | `not_found` (unknown, revoked, expired or altered token; the same response for all), `unauthenticated` with `link_password_required` or wrong password, `rate_limited` |
| `POST /authz/check` | `{checks: CheckItem[] (1–50)}` | `200 {results: CheckItem[]}` | none beyond authentication; a resource the caller cannot view is `allowed: false`, never an error | ctx | — |

### 8.5 Directory (5.7-1)

| Method and path | Request | Success | Permission | Flags |
|---|---|---|---|---|
| `GET /directory/users` | `?q&cursor&page_size` | `200 Page<DirectoryUser>` | tenant member; guests see only people they share resources with (`OQ-M2-13`) | ctx |
| `GET /directory/groups` | `?q&cursor&page_size` | `200 Page<DirectoryGroup>` | tenant member; guests get an empty page | ctx |

Profile fields come from M1. Presence is reserved for M6 realtime.

`q` matches the beginning of the login or display name (of the name, for groups), case-insensitively, and has at most 254 bytes. Users are ordered by login, groups by name. Disabled users are left out. "People a guest shares resources with" are the users who hold a tuple directly on a resource that is shared directly with the guest or one of the guest's groups, at most 1,000 of them (rev 20).

### 8.6 Admin API (M1 §0, §6.8) `[R13]`

All admin endpoints are authorized by tuples on the tenant's `core.tenant` resource. Reads need `admin_read` (granted to the `admin` and `auditor` relations); writes need `admin_write` (the `admin` relation) and **step-up**. A member without the needed permission gets `permission_denied` on every row below; a guest gets `not_found` `[R33]`. The user and group handlers call the same identity-domain functions as the `cs admin` CLI, one identity transaction each, with the same outbox events, behind the §4.5 head wait. The role endpoints (`/admin/roles`) instead write `admin` and `auditor` tuples on `core.tenant` in the resources domain, so they use the §4.5 same-domain fence like any other tuple write `[R46]`.

| Method and path | Request | Success | Specific errors |
|---|---|---|---|
| `GET /admin/users` | `?q&kind&cursor&page_size` | `200 Page<AdminUser>` | — |
| `POST /admin/users` | `{login, display_name?, kind (member \| guest)}` | `201 AdminUser` (state `invited`); a guest then gets a setup link (`N7`) | `conflict` (login exists) |
| `GET /admin/users/{id}` | — | `200 AdminUser` | `not_found` |
| `PATCH /admin/users/{id}` | `{display_name?, state? (active\|disabled), email?, email_verified?}`, `If-Match` | `200 AdminUser` with `consistency_token`; ctx out (rev 22) | `not_found`, `precondition_failed`, `invalid_transition` |
| `POST /admin/users/{id}/setup-link` | — | `201 {token, expires_at}` (shown once) | `not_found`, `invalid_transition` |
| `POST /admin/users/{id}/recovery` | — | `201 {token, available_at}` (shown once) | `not_found` |
| `GET /admin/groups` | `?q&cursor&page_size` | `200 Page<DirectoryGroup>` | — |
| `POST /admin/groups` | `{name}` | `201 DirectoryGroup` | `conflict` (name exists) |
| `GET /admin/groups/{id}/members` | `?cursor&page_size` | `200 Page<Subject>` | `not_found` |
| `PUT /admin/groups/{id}/members/{member_id}` | `{kind: user \| group}` | `204`; ctx out | `not_found`, `group_cycle`, `group_complexity_limit`, `external_sharing_disabled` (rev 27) |
| `DELETE /admin/groups/{id}/members/{member_id}` | — | `200 {consistency_token}` | `not_found` |
| `GET /admin/roles` | — | `200 {items: [{role: admin \| auditor, subject}]}` | — |
| `PUT /admin/roles/{role}/members/{subject_id}` | `{kind: user \| group}` | `204`; ctx out | `not_found` |
| `DELETE /admin/roles/{role}/members/{subject_id}` | — | `200 {consistency_token}` | `not_found`, `conflict` (would remove the last direct admin) |
| `GET /admin/policy` | — | `200 {external_sharing, link_sharing, …}` | — |
| `PATCH /admin/policy` | changed policy fields, `If-Match` | `200` policy | `invalid_request` (outside the C13 range), `precondition_failed` |

Rules from building it (rev 20):
- An identity change is decided at the heads of both source domains and has to commit before the deadline D_w. Its transaction also locks the administrator's session and user row `FOR SHARE`, so signing out or disabling the administrator has an order with it.
- A setup link from this API has the purpose `account`. Only a link that `cs admin setup-link` issues makes its user an administrator, and only the first one of the tenant (§7.6.3a).
- `state: active` on a disabled user who never set up credentials returns them to `invited`; on an invited user it is `invalid_transition`.
- Group names are unique without regard to case, for groups made through this API. Adding someone who is a member already is a `204` that changes nothing.
- Guests cannot hold a tenant role (`not_found`). A guest in a group that holds one gets nothing from it: on `core.tenant` the ADS gives permissions only to members (rev 23).
- A guest, or a group with a guest in it, joins no group while `external_sharing = deny`: `external_sharing_disabled` (owner decision `N12`, rev 27). Whoever is a member already stays, and repeating the request for them is still a `204`. The policy is read after the decision's deadline has started and before the identity transaction, since it is in another domain, so a change of the policy at the same moment can let one request through; the bound is D_w. Under `deny` the transaction itself looks for the membership and adds none, so a guest removed at the same moment does not come back (rev 28). `cs admin` is not affected: it reads only the identity domain (M1 §0).
- The last direct administrator is the last user with the `admin` relation. A group with it does not count, since it can be empty (rev 23).
- A repeated request returns the token of a setup link or a recovery only to someone who has `admin_write` and a fresh step-up now (rev 23).
- Disabling a user revokes their active setup links (rev 23).
- `TenantPolicy` carries `version` for `If-Match`. A `PATCH` with an unknown field is `invalid_request`.
- While the tenant resource does not exist yet (§7.6.2), these endpoints answer `unavailable`.

The last-admin check covers only direct removal of the last `admin` tuple in M2. Removing the last admin from a group that holds `admin`, or disabling that user, is not checked in M2; `cs admin tenant grant-admin` restores an admin (`[R46]`).

Disabling a user (`PATCH … state: disabled`) calls the identity function `disable_user`, added in M1 rev 17, which writes the `identity.user.disabled` event in the same identity transaction. From M1 rev 18 (owner decision D2, 2026-12-17) the same transaction also revokes every session and refresh family of the user and writes `identity.session.revoked` for each session, and refresh refuses a user or tenant that is not `active`, so access ends at once in the identity domain as well as in the projection.

### 8.7 Permissions used by the endpoints

The endpoints use these permission names. Each type's schema maps the standard roles onto them (§6.2). The mapping below is the default for `drive.folder`, `drive.file` and `core.space`.

| Permission | Viewer | Commenter | Editor | Manager | Owner |
|---|---|---|---|---|---|
| `view` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `view_shares` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `comment` | | ✓ | ✓ | ✓ | ✓ |
| `edit`, `create_child` | | | ✓ | ✓ | ✓ |
| `move`, `trash` | | | | ✓ | ✓ |
| `share`, `manage_inheritance` | | | | ✓ | ✓ |
| `own` | | | | | ✓ |

A link gives the permissions of its role except `view_shares` (rev 33): who else has access, who gave it and the message of a share are for people with access of their own. `core.tenant` has none of these permissions; `share` and `view_shares` on it are `not_found`, for administrators too.

**Schemas** `[R14]` (stored in `schemas`, §1.2, as CBOR; seeded by the M2 migration at schema version 1):
- `core.space`: relations `owner`, `manager`, `editor`, `commenter`, `viewer`. Subjects: `user` and `group` for all five; `link` only for `editor`, `commenter` and `viewer`. Each permission is the union of the relations the table above gives it (for example `edit = editor | manager | owner`). A space is a root, so it has no `parent->` term. Share-role mapping: Viewer → `viewer`, Commenter → `commenter`, Editor → `editor`, Manager → `manager`, Owner → `owner`. Personal spaces get one `owner` tuple for their user (§7.6.3); shared spaces get one for their creator.
- `drive.folder`, `drive.file` (`core-preview`, `OQ-M2-3`): the same relations, subjects and mapping, and each permission also includes `parent->` the same permission when `inherit` is true. `drive.file` is no container and has no `create_child` (rev 24): creating or moving something into a file is `permission_denied` for everybody who sees it.
- `core.tenant`: relations `admin` and `auditor` (subjects `user` and `group`), and `member`, which is computed, not stored: an active principal of the tenant with kind `member` in `proj_principals`. Permissions: `admin_read = admin | auditor`, `admin_write = admin`, `create_space = member`. No share-role mapping: the sharing API refuses `core.tenant` with `not_found`, and its tuples are written only by the admin roles endpoints (§8.6), first-admin setup (§7.6.2) and `cs admin tenant grant-admin`. Not trashable, never listed.
- Row 6.8-1 covers more roles than M2 builds (cluster admin, application admin, support roles); it is split into 6.8-1, the M2 part (tenant admin, auditor), and 6.8-4, the rest (`[R22]`).

### 8.8 OpenAPI (3.4-1) `[R5]`

- `docs/contracts/openapi/m2.yaml` (OpenAPI 3.1), written at freeze from §8.1–§8.7 together with the M1 surface (M1 had no frozen document). It is frozen with this contract (M0 §7, plan §1.2). Flags and per-endpoint errors are the `x-cs-*` extensions described in its header.
- CI generates the document from the route definitions and fails on any difference from the frozen file: routes, methods, schemas, flags and the per-endpoint error codes. The check arrives with the M2 route code; until then the frozen file is checked by review.
- How the check arrives (rev 10): on the milestone branch only, a list of frozen operations not yet implemented (`docs/contracts/openapi/m2-pending.txt`) may exempt those operations. The check still fails on a generated operation missing from the frozen file, on a frozen operation that is neither generated nor listed, and on a listed operation that is generated. M1 operations are never listed. It compares paths, methods, parameters, request and response bodies and status codes, schemas (after resolving `$ref`), security and every `x-cs-*` field; descriptions, summaries and examples are not compared. The list must be empty and the file deleted before the milestone branch merges into `main`, so exact equality holds whenever M2 code reaches `main`.
- Corrections (rev 11, TL ruling on PR #11, 2026-12-17). The frozen file disagreed with M1 in two places; M1 and the code are right, and the file now follows them. (a) `webauthn/register/finish` requires `label`, 1–100 characters after trimming (M1 §2, §4). (b) Security: every operation that takes the access token accepts either the token with its `DPoP` proof or the token alone, because M1 §3 leaves a first-party session unbound when it started without a proof (spec 5.5-3, C13 `dpop_first_party_required`, default 0). A bound token is still refused as `Bearer` or without its proof. Two other points from the same check need no contract change: an explicit `null` in an optional request field is not allowed (`type: string` excludes it) and the code will reject it, and `credential` stays `object`.
- The document is served at `GET /api/v2/openapi.json`, without authentication and with no tenant data (`OQ-M2-17`, decided 2026-12-16).

### 8.9 The `av` claim (5.5-2)

M1 reserved `av`. M2 defines it as the authorization epoch pair `(global, tenant)` at issuance (§2.6). An access token whose `av` is below the current epochs is refused with `unauthenticated`, so the client refreshes once (D.2) and receives a token at the new epochs. `av` carries only the epochs; per-group membership versions do not fit a bounded token and are enforced through the feed instead (`OQ-M2-19`, decided 2026-12-16). On the wire it is `"av": [global, tenant]`, the epochs that were in force at the least. When they cannot be read, the token carries `[1, 1]`, the lowest there are, so that sign-in does not depend on the authz domain; if they are higher, the token is refused as soon as this is known, and refreshed. A process without an authz domain, such as an M1 deployment, issues tokens without `av`. The check uses the newest epochs the process knows, without waiting (rev 20). A small M1 revision aligns M1's wording (§15.4).

### 8.10 Metrics and rate limits

- Authorization metrics (25.2-4): check latency, cache hit ratio, read-throughs to the authz database, revocation lag per consumer (delivery, application, denial separately), token and context rejections by reason, projection lag per source partition, heartbeat age, fence aborts and head waits on the write path.
- Their names (rev 20): `cs_authz_check_seconds`, `cs_authz_decision_cache_total{result}`, `cs_authz_read_throughs_total`, `cs_authz_revocation_lag_seconds{stage}`, `cs_access_token_refusals_total{reason}`, `cs_authz_context_rejections_total{reason}`, `cs_authz_projection_lag_seconds{domain}`, `cs_authz_heartbeat_age_seconds`, `cs_authz_stale_write_decisions_total`, `cs_authz_head_wait_seconds` and `cs_authz_write_decision_seconds`. Projection lag is labelled by source domain, because one label per tenant partition has no bound. The stages of the revocation lag are `delivered` and `applied`, counted from the time in the source event's ID, so clock differences between hosts are part of it. A server cannot see when a revoked caller is first denied; the gate measures that from outside (§13).
- `cs_access_token_refusals_total` counts by `reason`: `invalid` (form, signature or claims), `expired`, `epoch`, `session` (ended, or refreshed since) and `binding` (scheme or DPoP proof) (rev 29). An unreachable database or KMS is no refusal of a token.
- **Violations** (I.3-2, rev 29): revocations have no error budget, so each record that a consumer applies later than S after its source event adds one to `cs_authz_revocation_violations_total` and is logged as an error with tenant and event. The counter exists with the value 0 from the start of the consumer, so that an alert on its increase sees the first violation too (rev 31). Any increase is an incident, also when the process refused its requests meanwhile (`cs_authz_consumer_stale`).
- Rate limits (A.3-3) use the M1 limiter: per caller and per tenant on writes and listings, and per source on `POST /link-shares/open` so link tokens cannot be guessed at speed. Limit values are provisional (§11, `N8`) (`OQ-M2-16`).
- Quotas (A.3-3) have nothing to count until objects exist (M3).

## 9. Errors and existence hiding

### 9.1 Existence hiding (D.3-1)

- If the caller lacks view on a resource, every error about it is `not_found`, including errors about its descendants and its shares.
- `permission_denied` only when the caller can view but not perform the operation.
- Enumeration timing: `not_found` for a hidden resource must not be measurably slower or faster than for a missing one. The gate measures this with the method the owner approved on 2026-12-16 (`OQ-M2-20`): `docs/qa/M2-existence-timing.md`, merged into main through PR #2 `[R35]`.

### 9.2 Error catalogue

| errors[].code | Under | Meaning |
|---|---|---|
| `group_complexity_limit` | `invalid_request` | closure depth or size limit (from M1) |
| `group_cycle` | `invalid_request` | membership would create a cycle (from M1) |
| `consistency_context_invalid` | `invalid_request` | malformed, oversized, unknown-version, non-canonical or badly signed context or handle (§3.3) |
| `consistency_context_expired` | `invalid_request` | verified context or handle of the caller's tenant and principal, but expired (§3.3) |
| `cursor_invalid` | `invalid_request` | malformed cursor, HMAC failure, or expired cursor of the same tenant, principal and folder (§6) |
| `move_cycle` | `invalid_request` | the destination is the resource or one of its descendants (§7.4) |
| `depth_limit` | `invalid_request` | the result would be deeper than 256 (§7.2, §7.4) |
| `type_not_accepted` | `invalid_request` | the parent does not accept this resource type, or the type is not registered (§4.3, rev 13) |
| `cross_space_move_denied` | `permission_denied` | the policy of the source or the destination space forbids the move (§7.4, rev 13) |
| `invalid_transition` | `conflict` | lifecycle transition not in F.1, or not allowed for this type or kind of space (§7.3) |
| `external_sharing_disabled` | `permission_denied` | tenant policy forbids the share target |
| `link_sharing_disabled` | `permission_denied` | tenant policy forbids link shares |
| `link_password_required` | `unauthenticated` | the link needs a password, or the password was wrong |
| `revocation_stale` | `unavailable` | this node cannot prove revocation freshness, for the process or for this tenant (§2.5) |
| `projection_behind` | `unavailable` | the projection has not reached the request's context or the write decision's heads within the wait budget (§4.2, §4.5) |

Rev 1's `inheritance_break_required` is dropped: there is no API flag, and the UI warns before a move or share that breaks inheritance (`OQ-M2-21`, decided 2026-12-16). A context, handle or cursor that names another tenant, audience, principal or folder is `not_found` with no `errors[]` entry (§3.3, §6) `[R4]`.

`resource_trashed` (409) and `locked` (423) are top-level D.2 codes, not `errors[]` entries.

## 10. Frontend (M2)

Shell navigation (§14.1 `/r/{urn}` and `/s/{token}`), spaces and folder listings with infinite scroll on cursors, the shared share dialog (§14.3) with roles, people picker, link options and inheritance indicator, the resource picker, trash view and restore, and the admin pages for users, groups, guests, roles and policy. Every protected view handles `not_found`, `resource_trashed`, `unavailable` (with retry) and `permission_denied` as distinct states, and admin writes handle `step_up_required` with the M1 step-up flow. The SDK uses only the types in §8.2. WCAG 2.2 AA as in M1.

## 11. Policy ranges (erratum C13)

The owner accepted the decided values on 2026-12-16. On 2026-12-17 the owner decided `N8`: the contract freezes with the provisional defaults and safe ranges below, recorded in the erratum C13 table as provisional (rows added in the freeze commit), and the M2 gate confirms or changes each one by erratum after measurement on the dev host. Values marked "proposed" were proposed in rev 5; the QA and TL check of rev 5 found them fine as provisional defaults, with the fixes rev 6 makes `[R36]`. M0 config rejects any policy value without a range, so every row has one.

| Policy | Default | Range | Status |
|---|---|---|---|
| Revocation staleness S | 2 s | 1–30 s | approved earlier (C13) |
| Group nesting depth / closure size | 32 / 10,000 | 4–64 / 1,000–100,000 | approved earlier (C13) |
| Heartbeat interval h | 250 ms | 100–500 ms, and h + p ≤ 500 ms (§2.3) | `OQ-M2-8`, `[R40]` |
| Consumer poll interval q | 100 ms | 50–500 ms | `OQ-M2-8` |
| Tenant sampling interval H / projection lag bound L_p | the smaller of 500 ms and S − q − L_p / S/2 (when unset) | 50 ms – 1 s / 200 ms – 29 s, and H + L_p ≤ S − q (§2.5) | `OQ-M2-8`, ranges owner decision D1 (rev 10), default H owner 2026-12-28 (rev 36) |
| Heartbeat publish budget p | 200 ms | 50–500 ms, constrained by §2.3 | `OQ-M2-7` |
| Takeover jitter margin m | 100 ms | 50–500 ms | `OQ-M2-7`, proposed |
| Takeover start budget c | 100 ms | 50–500 ms, constrained by §2.3 | proposed (`[R29]`) |
| Sequencer takeover delay T_t | derived when unset: h + p + q + m (650 ms at the defaults) | 250 ms – 29 s, and constrained by §2.3 | `OQ-M2-7`, formula corrected (`[R29]`), range owner decision D1 (rev 10) |
| §2.3 at S near 1 s | the defaults fail at S = 1 s; lower h and p (for example h = 100 ms, p = 100 ms gives 900 ms) | `check-config` enforces all three inequalities | `[R29]`, `[R37]` |
| Write deadline D_w | the smaller of 1 s and S/2 | from 100 ms up to below S; `check-config` refuses D_w ≥ S | `N3`, `[R41]` |
| Folder size sub-rows K | 16 | 4–64 | `OQ-M2-4`, proposed for the TL's pick |
| Folder bucketing threshold (size) | 100,000 entries (§19.3) | 10,000–1,000,000 | `OQ-M2-16` |
| Write-rate bucketing threshold / window | 1,000 inserts/s / 10 s | 100–10,000 inserts/s / 5–60 s | proposed (`[R23]`) |
| Bucket count `B_new` | next power of two ≥ 4 × tablet count, capped at the bucket cap (default 64; 64 at 12 tablets) | cap: a power of two from 2 to 64 until M2 listing tests allow more | TL pick 2026-12-16 (`OQ-M2-16`, §1.3); power of two (rev 10) |
| Listing page size | 100 | 1–1000 | `OQ-M2-16` |
| Listing scan budget per page | 1,000 entries | 100–10,000 | `OQ-M2-16`, proposed |
| Cursor lifetime | 1 h | 5 min – 24 h | `OQ-M2-16`, proposed |
| `listing-cursor` key rotation period | 30 days | 1–365 days | proposed (`[R25]`) |
| Rate limit: writes | 600 per minute per caller; 6,000 per minute per tenant | 60–6,000; 600–60,000 | `OQ-M2-16`, proposed |
| Rate limit: listings | 1,200 per minute per caller; 12,000 per minute per tenant | 120–12,000; 1,200–120,000 | `OQ-M2-16`, proposed |
| Rate limit: link open | 30 per minute per source | 5–1,000 | `OQ-M2-16`, proposed |
| Consistency-context and handle lifetime | 10 min | 1–60 min | `OQ-M2-11`, proposed |
| Context inline limit | 2 KiB | 512 B – 4 KiB (§3.1), within the M0 16 KiB envelope and 64-component vector caps | `OQ-M2-10`, proposed, range top lowered (`[R43]`) |
| Projection wait budget | 1 s | 100 ms – S | `OQ-M2-11`, proposed |
| Link-share access-token lifetime | 15 min | 1–60 min | `OQ-M2-12`, proposed |
| Link password attempts | 10 per 15 min per link and per source | 3–100 | `OQ-M2-12`, proposed |
| Share and link expiry reconciler period | 1 s | 1 s – S | proposed (`[R31]`) |
| Projection reconciler full pass | 24 h | 1–168 h | proposed (`[R11]`) |
| Revocation record retention | 24 h and at least the recovery window | 24 h – 30 days; the recovery-window floor is checked from M8, when that policy exists | proposed (`[R24]`), floor timing rev 10 |
| Trash retention | 30 days (§4.4) | 1–365 days | `OQ-M2-16` |
| External sharing / link sharing (tenant) | per tenant | `allow`, `deny` (`require_admin_approval` in M4) | `OQ-M2-14` |
| Space move policy `moves_in` / `moves_out` (space) | `allow`; `deny` for application-private spaces | `allow`, `deny` | D4 (rev 13) |

**Fixed format constants.** These are not policies: changing one changes stored layout, so they are not configurable, M0 config does not take them, and they are not C13 policy rows `[R46]`. Each is recorded in the contract and in the M0 rev 7 entry where it touches M0.

| Constant | Value | Notes | Decision |
|---|---|---|---|
| Feed partitions P | 64 | changing it is an epoch-fenced operation | `OQ-M2-6` |
| Outbox activity shards A | 64 | shard function as in §2.1 | `[R21]` |
| Journal shards J | 64 (§19.1) | per tenant; shard splitting is later work (§1.1) | `OQ-M2-16` |
| `folder_entries` presplit tablet count (table and each sort-order index) | 12 | set by the M2 migration; revisited at M8 (row 18.3-4) | TL pick 2026-12-16 (`N1`, §1.3) |

## 12. What M2 cannot satisfy on one server or in M2

These rows stay open after M2, or close only partly. The gate report records each one; none is quietly marked done.

| Row(s) | Why | Closes in |
|---|---|---|
| H.2-1..4, H.2-10 | Latency targets are defined on the H.1 reference cluster at 70% load. M2 measures on the dev host and reports the numbers labelled per node | M8 benchmark on cluster hardware |
| L.5-1 | Cross-tenant tests for search, subscribe, data-plane tokens and app SQL need those features. M2 covers read, list, share, cursors and consistency tokens | M3, M5, M6, M7 |
| L.5-2 | Revocation tests "at every enforcement point": M2 has only API enforcement | M3 storage, M6 realtime, M7 search/sync |
| A.3-4 | RLS, SQL allowlist and per-tenant KEKs depend on app databases | M5 |
| 6.4-10 | Decision tickets have no consumer until storage and realtime | M3 / M6 |
| 6.1-7 | Checks for host calls, data-plane tokens, realtime joins, search and sync | M3–M7 |
| I.2-6 | Realtime SLO; the write part is measured in M2 under the `N3` definition | M6 |
| L.6-4 | Unbounded clock uncertainty, large transfers and realtime frames; M2 tests the API part only | M3, M6, M8 |
| 2.2-2 | All roles on one node; M2 adds only partial `control` (its own row 2.2-3) | M8 |
| 6.6-18 | The propagation SLO can be measured on one server; the multi-node bound (network between control and api) only on a cluster | M8 re-measure |
| 26-6 | R2 evidence for cross-cluster placement and recovery | M8 / M9 |

The freeze commit split these rows in the matrix, as the matrix convention asks (`[R22]`): each keeps its M2 portion and the rest gets new rows. H.2-1 … 4 and H.2-10 → H.2-11 … 15 (M8); L.5-1 → L.5-6 (M3), L.5-7 (M5), L.5-8 (M6), L.5-9 (M7); L.5-2 → L.5-10 (M3), L.5-11 (M6), L.5-12 (M7); A.3-4 → A.3-11 (M5); 6.4-10 (tickets have no M2 portion, so the row moves to M3) → 6.4-17 (M6); 6.1-7 → 6.1-8 (M3), 6.1-9 (M5), 6.1-10 (M6), 6.1-11 (M7); I.2-6 → I.2-12 (M6); L.6-4 → L.6-18 (M3), L.6-19 (M6, realtime frames), L.6-20 (M8); 2.2-2 stays M8 and gets the M2 row 2.2-3; 6.6-18 → 6.6-19 (M8); 26-6 → 26-7 (M8), 26-8 (M9).

The M2 gate split more rows, in the same way: each keeps its M2 portion and the rest gets new rows. 14.1-1 → 14.1-3 (M4), 14.1-4 (M5), 14.1-5 (M7), 14.1-6 (M8); 14.1-2 → 14.1-7 (M5); 14.3-2 → 14.3-4 (M3), 14.3-5 (M4), 14.3-6 (M5); 3.4-1 → 3.4-6 (M6); 3.5-1 → 3.5-5 (M8); 4.1-1 → 4.1-6 (M5); 4.1-3 → 4.1-7 (M3); 4.1-5 → 4.1-8 (M5); 4.3-1 → 4.3-10 (M5); 4.6-1 → 4.6-2 (M3); 5.7-1 → 5.7-3 (M6); 6.1-4 → 6.1-12 (M5); 6.2-1 → 6.2-5 (M5); 6.3-2 → 6.3-4 (M7); 6.5-1 → 6.5-8 (M5); 6.5-4 → 6.5-9 (M4); 6.6-2 → 6.6-20 (M5); 6.6-16 → 6.6-21 (M3); 6.8-2 → 6.8-5 (M5); 15.2-1 → 15.2-6 (M3), 15.2-7 (M5), 15.2-8 (M6), 15.2-9 (M7); 19.1-6 → 19.1-8 (M8, with archiving, 19.1-7); 19.3-3 → 19.3-8 (M3); A.3-3 → A.3-12 (M3); E-7 → E-16 (M3); F.1-3 → F.1-9 (M3), F.1-10 (M5). Three rows keep only their M2 portion, because rows for the rest exist: WEB.14.1-1 (14.1-3 to 14.1-5 and 14.1-7), 4.4-1 (F.1-5) and 6.6-12 (6.6-9 to 6.6-11). WEB.M2-18 is deferred to a later milestone (§15).

Single-server facts that do not change any requirement: the dev host runs R=1 under `--dev` (OQ-11), and `control` and `api` share a process there. Neither is assumed by the protocol. The single active writer (§2.3) is a throughput limit of M2, not a placement assumption: it can run on any control machine, and M8 may split it by partition group.

## 13. M2 gate additions

From plan §5, made concrete:
- Cross-tenant suite (L.5 subset): every M2 endpoint, cursor, consistency context and snapshot handle presented with another tenant's IDs returns `not_found` or `permission_denied`, never data and never `invalid_request` after verification (§3.3, §6).
- Existence hiding: every endpoint with a hidden resource returns `not_found`; timing difference within the `OQ-M2-20` bound.
- Revocation bound: for each revocation type (share revoke, share expiry, link revoke, link expiry, role downgrade, inheritance break, move out, trash, group membership removal, user disable, session revoke) `[R31]`, the time from authoritative commit to first denial is measured over at least the sample size QA sets, with delivery, application and denial recorded separately. Pass: 99% within 2 s, 100% within S, and unauthorized writes as defined in §4.5 (zero for resource-sourced revocations; for identity-sourced ones zero decided after the commit, with the D_w window recorded separately, `N3`).
- Stale fail-closed: stop the heartbeat, inject a feed gap, regress the epoch, lower `writer_generation`, and kill the projection updater while the heartbeat publisher keeps running; every affected protected request returns `unavailable` within S and `/readyz` fails for feed staleness.
- Sequencer takeover: run two `control` processes, kill the writer; no sequence gap or duplicate, the old writer's late writes are refused by the fence, and no consumer turns stale for any configuration `check-config` accepts.
- Listing guarantees: the §19.3 property test (concurrent creates, renames, moves, trashes during pagination) with every stable entry exactly once, including during a rebucket.
- Freshness-sampling load (§2.5) `[R32]`: at a realistic number of active tenants per `api` process (the TL sets it with the budget), the sampling reads stay within the TL's budget.
- Outbox activity churn (§2.1) `[R38]`: the A-shard poll latency under sustained writes, next to the sampling load, against a budget the TL sets.
- Provisional policy values (§11, `N8`): each is confirmed or changed by erratum with the measurement behind it.
- Hot-spot test for row 26-3: concurrent inserts into one folder and many folders, with fence and height writes active, show no single-row lock wait dominating p99.
- Saga fault injection (L.6-3) for every saga in §7.6: crash or lost acknowledgement after every step and the pivot.
- Log scan as in M1 §9, extended to link tokens, cursors' HMAC keys and signed contexts.
- Carry-over: before the M2 gate, QA runs the M1-gate §4 Repeatability ×3 step and the §2 CI run by QA, which were not recorded as run.

### 13.1 QA negative tests

From the QA review, each must fail closed:
1. A revoke commits, then an in-flight write from another `api` process using the old decision: rejected (§4.5).
2. Kill the projection updater while the heartbeat publisher keeps running: every consumer turns stale within S for the affected tenants and denies (§2.5).
3. Two sequencer instances race a takeover: only one writes records and heartbeats; the old one's writes are refused (§2.3).
4. A listing cursor, consistency context or snapshot handle from tenant A used in tenant B, for another audience, or for another folder: `not_found`, never `invalid_request` (§3.3, §6).
5. Move a folder into its own descendant, and two crossing moves at once: both rejected or one retried, never a cycle; a move that would exceed depth 256: rejected (§7.4).
6. Mass revocation in one tenant while another tenant writes: the other tenant's write latency stays inside the 26-3 bound.
7. At S = 1 s with the slowest allowed heartbeat, kill the sequencer: no consumer turns stale, or `check-config` refuses the configuration (§2.3).
8. Corrupt one projection row: the projection reconciler finds it, alerts and repairs it; delete one journal record: the contiguity checker alerts and stops serving that range (§2.7).
9. Admin write without step-up: refused (§8.6).
10. Link share token with its tenant segment changed: `not_found`; repeated wrong link passwords: rate-limited (§5.2).
11. Trash a resource under a lock: `locked` (§7.3).
12. A permission-filtered listing over a folder where the caller can see almost nothing: each page stops at the scan budget and returns a cursor (§6).
13. A guest tries to create a space, make a link share, or list directory users outside their collaborators: refused (`OQ-M2-13`).
14. Revoke an editor link share while a write through that link is in flight: the write is rejected (§5.2, §4.5) `[R31]`.
15. Let a share and a link expire through the reconciler: denial within S, as for a manual revoke (§5.1) `[R31]`.
16. At S = 1 s, `check-config` refuses the §11 defaults unless h or p is lowered, and accepts a configuration that meets the corrected inequalities (§2.3) `[R29]`.
17. With many active tenants per `api` process, the freshness-sampling read load stays within the stated budget (§2.5) `[R32]`.
18. Two concurrent `If-Match` edits on a folder while a child container is created below it: neither gets 412 from the height raise (§7.4) `[R34]`.
19. A `tenant` link opened without a member's token, by a guest, or by a user of another tenant: `not_found`; after the opener's session is revoked, the link token is refused within S (§5.2) `[R31]`.
20. A writer that has lost a takeover deletes an activity row late, after a new append to that partition: the row survives and the new event is applied (§2.1) `[R38]`.
21. Start the M2 control role against an identity domain that already holds M1 events: every partition is found and applied, and no tenant stays stale (§2.1) `[R39]`.
22. `check-config` refuses h + p > 500 ms, D_w ≥ S, and a configuration that breaks 3q + T_t + c + p < S (§2.3, §4.5) `[R37]` `[R40]` `[R41]`.
23. A read with no consistency token is answered at the current projection or from a decision kept under §4.4; the same read with the token of a just-committed revoke is denied (§3.4) `[R42]`.
24. Set `moves_out = deny` on a space, or `moves_in = deny` on another, while moves between them are in flight: no move commits after the change; a restore to a parent in the other space and a bulk-move item are refused the same way, and a move inside one space is not (§7.4, rev 13).
25. Trash a personal space, as its owner and as a manager: `invalid_transition`, and the space stays in `GET /spaces` (§7.3, rev 13).
26. Change a share on a trashed resource, then restore it with the version read before: `precondition_failed` (§7.3, rev 13).
27. Create, rename and move entries while a folder switches and finishes its layout: every entry is listed exactly once (§1.1, rev 13).
28. Two principals of one tenant create with the same `Idempotency-Key`: two resources, and neither sees the other's operation (§7.6, rev 14).
29. A creation refused at S1 or at P is repeated with its key, also after a crash during the compensation: the same problem each time (§7.6, rev 14).
30. A creation is repeated with its key after the resource was renamed and trashed: the original answer, unchanged (§7.6, rev 15).
31. A step meets a retryable error: nothing is stored as a failure, and the same key later completes the operation (§7.6, rev 15).
32. Requests to which two errors apply return the one §7.5 lists first (rev 15).
33. A folder reaches both bucketing triggers in one window: both are reported, and size again in the next window (§6, rev 15).

The M0 outbox tests in `cs-qa-tests` gain, with the M0 rev 7 entry: the activity row commits with its event or not at all; a concurrent append and delete never leave an event without a row; a late delete with a lower applied position removes nothing new `[R38]`; the poll's query plan reads `outbox_activity_activity_shard_idx`, never a sequential scan (rev 8).

## 14. Row coverage

Every M2 row in `docs/traceability.md` maps to a section here. QA checked this table against the matrix before freeze; the rows the freeze commit added or split are listed in §12 and §15.4.

| Rows | Section |
|---|---|
| 4.1-1, 4.1-3, 4.1-5, 4.3-1, 4.3-2, 4.3-3, 4.3-5, 18.3-3, 19.1-1, 19.1-2, 19.1-4, 19.1-5, 19.1-6, E-7, 26-3 | §1.1, §1.3 |
| 6.1-4, 6.1-5, 6.1-6, 6.4-2, C.3-5, C.3-7 | §1.2, §2.1, §2.7 |
| 6.6-1 … 6.6-5, 6.6-7, 6.6-8, 6.6-12, 6.6-16, 6.4-5, 6.4-6, C.3-6, B-12, I.2-5, I.3-2, 2.6-12 | §2 |
| 2.6-8, 6.4-3, 6.4-8, 6.4-9, 6.4-16, C.2-7, D.1-11, 26-6 | §3 |
| 2.4-2, 6.1-1, 6.1-2, 6.1-7, 6.2-1, 6.2-2, 6.3-1, 6.3-2, 6.3-3, 6.4-1, 6.4-4, 6.4-7, 6.4-11, 8.2-2, 18.5-1, I.2-6 | §4 |
| 6.5-1 … 6.5-5, 5.1-1, 15.2-3 | §5 |
| 4.3-4, 4.3-6, 6.4-15, 19.3-1 … 19.3-5, 19.3-7 | §6 |
| 4.3-8, 4.4-1, F.1-1 … F.1-4, F.1-7, F.1-8, 19.3-3, 18.4-14 | §7 |
| 3.4-1, 5.5-2, 5.7-1, 6.8-1, 6.8-2, 2.2-3, 15.2-1, 25.2-4, A.3-3 | §8 |
| D.3-1, A.3-3 | §9 |
| 3.5-1, 14.1-1, 14.1-2, 14.3-2, WEB.14.1-1 | §10 |
| 4.6-1 | §1.1 (outbox events) |
| H.2-1 … H.2-4, H.2-10, L.5-1, L.5-2, L.6-4, A.3-4, 2.2-2, 6.6-18, I.2-6 | §12, §13 |

6.4-10 (decision tickets) has no M2 portion and moved to M3 at freeze (§12). 6.6-6 (S range) is an M0 row already tested; M2 only enforces S (`[R22]`). The 6.6 rows not listed (6.6-9 … 6.6-11, 6.6-13 … 6.6-15, 6.6-17) are already assigned to M3, M6 and M7 in the matrix; they cover storage, realtime, search and sync enforcement, which reuse the §2 protocol. 18.4-14 is an M0 row (tested for the framework); §7.6 adds the per-saga specifications it requires for M2's sagas.

## 15. Owner decisions (2026-12-16 and 2026-12-17)

30 points: the 21 from rev 1, N1–N5 from the QA review, N6–N8 from the QA re-review and N9 from the QA and TL check of rev 5. The owner accepted the recommended option for the first 26 on 2026-12-16 (in the project conversation, in three batches) and the QA suggestion for N6–N8 and N9 on 2026-12-17. The column "Decision" is the accepted option. Both conditions are met: N1's placement check is done and the TL signed it off on PR #3 (2026-12-16), and the OQ-M2-20 method is approved (2026-12-16).

### 15.1 Freeze and first slices

| ID | Question | Decision |
|---|---|---|
| OQ-M2-1 | How M2 amends the frozen M0 contract (partial `control` role, new signing keys, KMS use) | An M0 rev 7 changelog entry approved by owner and TL |
| OQ-M2-2 | May the projection updater read the identity and resources outboxes directly before the M4 relay? | Yes, read-only, with a database user limited to `SELECT` on `outbox` and `outbox_counters`; extended by `N9` |
| OQ-M2-3 | Container types before plugins (§0.6) | A: seed Drive's types as `core-preview` |
| OQ-M2-4 | Folder size estimate without a hot counter | K sub-rows summed on read; TL picks K |
| OQ-M2-5 | Per-tenant revocation sequence (§6.6) | Allow, off the user write path, with the `N2` exemption |
| OQ-M2-6 | Number of feed partitions P | 64, matching journal shards J |
| OQ-M2-7 | Sequencer takeover delay | Derived from the §2.3 inequality, not S/2. Rev 5 corrects the inequality to T_t ≥ h + p + q + m (`[R29]`); the decision is unchanged |
| OQ-M2-8 | Heartbeat, poll and tenant-sampling intervals | Heartbeat 250 ms (100–500), poll 100 ms (50–500), sampling 100 ms (500 ms since rev 36) with L_p = S/2; all checked by `check-config` |
| OQ-M2-9 | What bumps the epochs; what happens to authz state on a restore | Schema change bumps the global epoch; a tenant restore bumps the tenant epoch and rebuilds that tenant's projection; decided together with `N5` |
| OQ-M2-10 | How consistency contexts travel (R2) | Hybrid, with a provisional inline limit confirmed by M2 measurements |
| OQ-M2-11 | Context lifetime and projection wait budget | Provisional values from measurement; wait budget ≤ S |
| N1 | Erratum for the folder-entry key (§1.3) | Key `((tenant_id, parent_id, bucket) HASH, …)`, after the TL confirms tablet placement on the dev cluster |
| N2 | Exemption for counters keyed by tenant alone or cluster-wide (§1.2) | A written exemption for the revocation tenant and partition counters and the folder-size sub-rows, added to App. E's counter list |
| N3 | What "zero unauthorized writes after commit" means (§4.5) | Literal zero for resource-sourced revocations (fence); for identity-sourced ones, zero writes decided after the commit, plus a D_w-bounded window recorded separately |
| N4 | Must sibling names be unique? | No: duplicates allowed, as the spec permits, so `name_exists` and an extra cross-bucket index are not needed |
| N5 | Per-tenant or global authz epoch | Both, as the spec names both (§2.6): restore of one tenant bumps only its epoch |
| N6 | Tenant rows of `authz_epochs` are keyed by tenant alone (§1.2) | Extend the N2 exemption to them (decided 2026-12-17) |
| N8 | Policy values that need measurement (§11) | Freeze with provisional defaults and safe ranges proposed now, recorded in C13 as provisional, confirmed or changed by erratum at the M2 gate (decided 2026-12-17) |
| N9 | May the projection updater delete its own `outbox_activity` rows in the source domains (§0.4, §2.1)? | Yes, `DELETE` on that one table only, each delete its own source-domain transaction, never part of an authz transaction (decided 2026-12-17) |

### 15.2 Sharing and guests

| ID | Question | Decision |
|---|---|---|
| OQ-M2-12 | Link-share access tokens and link passwords | Short-lived access token for `link:<share_id>` after the first open, no refresh token; Argon2id password verifier kept server-side; rate limits on password attempts |
| OQ-M2-13 | Guest limits | No space creation, no link shares, no personal space; directory shows only people they share resources with |
| OQ-M2-14 | External and link sharing policy values | `allow` and `deny` in M2; `require_admin_approval` in M4 with its approval queue and audit |
| OQ-M2-15 | §19.3 `permission_denied` vs D.3 `not_found` for a folder whose view was revoked mid-listing | `not_found`, recorded as an erratum. (Cross-tenant cursors and contexts are already `not_found` by L.5, §3.3 and §6.) |
| OQ-M2-16 | J, bucketing threshold, page size, scan budget, cursor lifetime, trash retention, rate-limit values | Page size 100 (1–1000), trash retention 30 days, the rest from measurement; ranges added to the C13 table by erratum (provisional per `N8`) |
| N7 | How much of the guest invitation flow M2 includes (§5.1) | Admin-created guests in M2; sharing to an address with no account, with its invitation, in M4 with the notification service; row 15.2-3 split (decided 2026-12-17) |

### 15.3 API and identity edges

| ID | Question | Decision |
|---|---|---|
| OQ-M2-17 | Where the OpenAPI document is served | `/api/v2/openapi.json`, unauthenticated, no tenant data, inside `/api/v2/` like every other route |
| OQ-M2-18 | Admin bootstrap for M1 tenants | Reconcilers create `core.tenant` and personal spaces for existing tenants and users (§7.6); `cs admin tenant grant-admin` writes the first admin tuple |
| OQ-M2-19 | `av` carries only the epochs | Yes, and a small M1 revision aligns M1's "authz epochs and membership versions" wording |
| OQ-M2-20 | Allowed timing difference for existence hiding | QA proposes the method and the owner approves it. Approved 2026-12-16: `docs/qa/M2-existence-timing.md` (PR #2) |
| OQ-M2-21 | An API flag for a move or share that breaks inheritance | No flag: the UI warns first, and `inheritance_break_required` is dropped |

### 15.4 Follow-up the decisions need before or at freeze

- **N1 condition (met 2026-12-16):** the placement check confirms that `((tenant_id, parent_id, bucket) HASH, …)` places a folder's buckets on separate tablets (§1.3, report merged through PR #3), and the TL signed off the report on PR #3, picking 12 tablets and B = 64.
- **OQ-M2-20 (approved 2026-12-16):** the method is `docs/qa/M2-existence-timing.md`, merged into main through PR #2 before the freeze commit, so §9.1 links it.
- **Before the freeze commit (done 2026-12-17):** QA checked rev 6 against the list of the rev 5 check (M2-R37 … R46) and found it ready for freeze. The owner merged PR #2 (approved timing method) and PR #3 (N1 placement report, which §1.3 cites; the TL's four optional small fixes to the report are not in it and can follow in their own change) `[R44]`.
- **The freeze commit carries (done 2026-12-17, rev 7):**
  - Errata in `docs/SPEC_ERRATA.md` (spec process step 3), applied to the spec as v2.4.3 in their own commit just before the freeze commit: C14 = N1 (§18.3, §19.3 folder-entry key), C15 = N2 extended by N6 (App. E counter and tenant-alone exemption), C16 = OQ-M2-15 (§19.3 lost view returns `not_found`), and the §11 rows added to the C13 table as provisional (`N8`). Rev 8 adds C17 (App. E lists the outbox partition sequence counters, approved by the owner 2026-12-17).
  - An M0 rev 7 changelog entry (OQ-M2-1): the partial `control` role; the keys `authz-revocation`, `authz-heartbeat`, `authz-context`, the `listing-cursor` HMAC key with the `hmac_keys` table and the key-encryption key `hmac-kek` that wraps it (§3.1, §6); and `outbox_activity` (§2.1), signed off by the TL in the rev 5 check, with the key leading with `tenant_id` and the poll index from the TL's freeze check (rev 8): a common migration `0004_outbox_activity` with its seeding step for every domain (two files since rev 10: `0004_outbox_activity` `expand` and `0005_outbox_activity_seed` `migrate`, §2.1), an unconditional upsert in `Outbox::append`, `last_sequence` and the shard function, one consumer per domain, and the outbox tests listed under §13.1. The entry also records QA's note from the rev 6 recheck: a domain with no consumer keeps at most one tracking row per tenant and outbox partition, which is bounded, not a leak.
  - An M1 revision: the `av` wording (OQ-M2-19), the `disable_user` function (§8.6) and the `identity.setup_link.completed` event (§7.6.2).
  - `docs/contracts/openapi/m2.yaml` with the M1 surface (§8.8).
  - Traceability: new rows 26-6, 26-7, 26-8 (§3.1); the row splits of §12 plus 6.8-1 → 6.8-4 (§8.7) and 15.2-3 → 15.2-4, 15.2-5 (`N7`) (`[R22]`); §14 without 6.6-6 and 6.4-10; errata links on 18.3-1, 18.3-3, 19.3-5, 19.3-7 and E-1.
  - The contract's status line and changelog marked frozen.
- **At the M2 gate:** QA writes `docs/qa/M2-gate.md` with an "M3 contracts reviewed" section and the approved timing method (`[R28]`); the provisional §11 values are confirmed or changed by erratum (`N8`).

### 15.5 Decisions from the slice review (2026-12-17)

From the TL's rulings on the first slice PRs (milestone branch PRs #4, #5 and #9); the owner accepted the TL's recommendation for both on 2026-12-17.

- **D1** (PR #5): H, L_p and T_t are configurable, with a derived default when unset, and get outer ranges in the C13 table: H 50 ms – 1 s, L_p 200 ms – 29 s, T_t 250 ms – 29 s. The §2.3 and §2.5 inequalities stay the real limits; the outer ranges only refuse nonsense (§2.3, §2.5, §11).
- **D2** (PR #9): `disable_user` revokes every session and refresh family of the user in the same identity transaction, writing `identity.session.revoked` for each, and refresh refuses a user or tenant that is not `active` with `unauthenticated` (M1 rev 18, §8.6).
- **D3** (decided 2026-12-19): the reconcilers read the source domains as a second restricted database user with `SELECT` only on the tables they compare, not as the updater's user, whose rights stay as in §0.4 (§0.4, §2.7).

### 15.6 Decisions from building the hierarchy writes (2026-12-19, rev 13)

On 2026-12-19 the owner told the TL to resolve the contract's open points by what is best, not by what is easiest to build. The options and reasons are in `docs/design/M2-ADR-spaces-and-moves.md`.

- **D4**: each space has the policies `moves_in` and `moves_out`, checked under lock inside the move and changed by the holder of `own` (§1.1, §7.4, §8.3, §11; C13 row).
- **D5**: personal and application-private spaces cannot be trashed (§7.3, §8.2; erratum C18, approved by the owner on 2026-12-20).
- **D6**: restore takes `If-Match` (§7.3, §8.3).
- **D7**: error order, no-op writes, `generation` and the names of system-created resources (§7.5); the codes `type_not_accepted` and `cross_space_move_denied` (§9.2).
- **D8**: every container has a `folder_layout` row from activation, which entry writes lock `FOR SHARE` (§1.1).
- **D9** (rev 14): saga step events, keys per principal, stored failures, and provisioning without a deadline (§7.6; M0 rev 9).

### 15.7 Decisions from building the projection (2026-12-20, rev 16)

Decided by the TL under the owner's instruction of 2026-12-19 (§15.6).

- **D10**: the projection keeps direct group members, a row per group and revoked sessions (§1.2, §2.1). The closure alone cannot follow removals, because the events of nested groups have no common order.
- **D11**: record kinds, one `group` record per group that lost members, and signing before the transaction (§2.2).
- **D12**: turns and the cycle budget of the updater, and what stops a partition (§2.1).
- **D13**: the cluster ID and the updater's connections are configuration, and a user with too many or too few rights is refused (§2.3, §2.8; M0 rev 11). An unreadable source stops `updater_tick` (§2.1).

### 15.8 QA review of slice 3 (2026-12-22, rev 17)

QA reviewed revs 16 and M0 rev 11 and the slice 3 code on PR #14: approved with changes. All findings are resolved:

| Finding | Resolution |
|---|---|
| S3-F1 the shared local key store could lose a new key | The store is read again under the same lock that changes it (M0 rev 12) |
| S3-F2 a tick without progress | What counts as a cycle (§2.1) |
| S3-F3 the check of the updater's user missed rights | Memberships, attributes, `CREATE`, triggers, functions (§2.8) |
| S3-F4 the check ran inside the takeover | It runs while standing by (§2.8) |
| S3-F5 an unreachable operations domain stalled revocations | Time limit and repeated requests (§2.1) |
| S3-F6 the poll could scan the table | Index hint, no pages (§2.1, M0 rev 12) |
| S3-F7 a commit with unknown outcome | The writer gives up its generation (§2.3) |
| S3-F8 unknown fields of events | New `event_version` (§2.2) |
| S3-F9 L_p below the updater's own rhythm | L_p ≥ h + p + 3q (§2.5) |

### 15.9 Decisions from building sharing and the HTTP API (2026-12-22, rev 20)

Decided by the TL under the owner's instruction of 2026-12-19 (§15.6), not yet reviewed by QA: the rules in §5.3, §8.1, §8.5, §8.6, §8.9 and §8.10 that are marked rev 20.

- **D14**: the first administrator comes from the saga `tenant.first_admin` (key `first-admin:<tenant>:<user>`), which `identity.setup_link.completed` starts for a link that grants it (`grants_admin`, rev 23). It creates the tenant resource if that is missing, then the tuple. `cs admin tenant grant-admin --tenant --user` writes the tuple directly for an active member.
- **D15**: an `api` process with `[domains.authz]` also needs `[domains.operations]`, for the sagas it starts.
- **D16**: the new indexes come in plain `expand` migrations without a separate backfill. No release has the M2 tables yet. Migration `0105` also indexes the M1 tables `users` and `groups`; no release has been finalized with them either, and creating those indexes on a filled table only takes time.
- **Rulings on the frontend's questions** (rev 20):
  - `TenantPolicy` in answers has `capabilities`, the caller's permissions on `core.tenant`, so that a client can show or hide the administration without probing.
  - A write takes the `Cs-Consistency-Token` of its request like a read does (§3.2), although `m2.yaml` lists the parameter only for reads.
  - `POST /link-shares/open` may carry a DPoP proof without an access token (§5.3); `m2.yaml` now says so.
  - There is no lookup of users and groups by ID in M2: a client that finds no name in the directory shows a part of the ID. A bulk move's result has no consistency token; the client reads again after it.
  - "Shared with me" is not in the spec and has no operation. It would need a listing by subject; it is a proposal for a later milestone, not a part of M2.
- **D18**: the payload of a listing cursor is encrypted (§6).
- **D17**: `m2.yaml` gains `version` on `AdminUser` and `TenantPolicy`. Without it no client could send the `If-Match` that §8.6 requires.
- **N10** (decided by the owner on 2026-12-23): the creator owns what they create, also through an editor link. The recommendation had been the owner of the parent folder. Rules in §5.3 (rev 27).

### 15.10 QA review of slices 4 and 5 (2026-12-22, rev 20)

QA reviewed M2 revs 18 to 20, M0 revs 13 and 14, M1 rev 19 and the code of slices 4 and 5 by reading: approved with changes.

| Finding | Resolution |
|---|---|
| S45-F1 a cursor showed the name of a hidden entry | Encrypted payload (§6) |
| S45-F2 a hidden resource answered faster than a missing one with Valkey | A missing resource is kept in the process cache too (§4.4) |
| S45-F3 observations were lost during a long delay | Neighbours are merged so that a delay is never dated too late (§2.5) |
| S45-F4 the trash could repeat entries | The position comes from the read that ordered the page (§6) |
| S45-F5 contradicting epoch rules | Every repair bumps the tenant epoch; §2.6 and §2.7 agree |
| S45-F6 `quota_exceeded` missing | Added to §8.4 and `m2.yaml` |
| S45-F7 no specification of the first-admin saga | §7.6.3a |
| S45-F8 tokens without `av` | `[1, 1]` instead (§8.9) |
| S45-F9 batches without receipts differ from spec §18.4 | Erratum C19 (`N11`) |
| S45-F10 keys and domains missing in M0 | M0 rev 15 |
| S45-F11 missing negative tests | Slice 6 adds them (§13.1) |

Notes: replaying a link token needs `share` again (§5.3); the password counter of a link is explained there. An entry whose projection is late is left out of a page (§4.3): App. C rule C8 wants that rather than an unchecked entry, and a reader who must see it sends the context of the write.

- **N11** (approved by the owner on 2026-12-23): erratum C19 to spec §18.4 (spec v2.4.5). The batches before the finish step of a saga (§7.6.4, §7.6.5) have no receipts and, where nothing visible changes, no outbox event; a locked progress row makes a repeated batch harmless.

### 15.11 QA review of slices 6 to 8 (2026-12-23, rev 23)

QA reviewed the code of slices 6 to 8 by reading: changes needed. All findings are resolved.

| Finding | Resolution |
|---|---|
| S68-F1 (blocker) every user set up in M1 would have become an administrator | `grants_admin` on links and events; only for a tenant without one, under its lock (§7.6.3a, M1 rev 20) |
| S68-F2 a guest in a group of administrators got the administration | The ADS gives permissions on `core.tenant` only to members (§8.6) |
| S68-F3 raising a guest's role and sharing with a guest's group needed neither policy nor step-up | They do now (§5.3); `N12` closes the rest (rev 27) |
| S68-F4 shares below a trashed folder could not end and held up others | They end anywhere, and a pass reads past failures (§2.7, §5.3) |
| S68-F5 `PATCH /admin/policy` could refuse after its commit | The answer no longer depends on a decision |
| S68-F6 a setup link outlived the disabling of its user | Revoked with it (§8.6) |
| S68-F7 a repeated request showed a token without a check | Needs `admin_write` and step-up (§8.6) |
| S68-F8 "Setup link" was offered for active users | Only for invited ones |
| S68-F9 one failing slice stopped the projection reconciler | It is left out until the next pass (§2.7) |
| S68-F10 users of one link shared keys and limits | Members count for themselves (§5.3) |
| S68-F11 a link token could reach a log or a `Referer` | `/s/…` is cut in logs; the shell sends no referrer |

The run of the QA suite on rev 23 found more:

| Finding | Resolution |
|---|---|
| GATE-F1 a stale node still created resources | Checked for every request with a token (§2.5) |
| GATE-F2 a takeover made consumers stale through rule (e), since L_p is shorter than a takeover may take | The age of the tick counts between heartbeats (§2.5); no policy changes |
| GATE-F3 moving something into a file is `permission_denied`, not `type_not_accepted` | As intended; the contract now says that a file has no `create_child` (§8.7) |
| GATE-N1 an idle tenant was served for another L_p although a revocation had been stuck for longer | Stale until the heads of its first sample are applied (§2.5) |
| GATE-N3 requests that wait for a stuck tenant could take all database connections | One sample at a time and one deadline per tenant (§2.5) |
| GATE-N4 (blocker) both `0103` migrations were never applied, so the projection reconciler could not run | Registered; a lint finds a migration file that no list names (`cs-db/tests/lint.rs`) |
| GATE-N2 the expiry pass skipped rows it had not read | The position is kept per bucket (§2.7) |
| Q2 a guest who makes a link on a hidden resource gets `permission_denied`, not `not_found` | Confirmed: the answer is the same for a missing resource (§5.3) |

- **N12** (decided by the owner on 2026-12-23): a guest joins no group while `external_sharing = deny` (§8.6, rev 27).

QA's reading of rev 27 found (all resolved in rev 28):

| Finding | Resolution |
|---|---|
| R27-1 after the member's session ended, a link token was still answered where no decision is taken | The session is checked with the token (§5.2) |
| R27-2 a key used directly and through a link was one request, so a repeat could show what the link does not reach | The link is part of the digest (§5.3) |
| R27-3 an `anyone` link did not open for a member whose account was not projected yet | The opening waits for it (§5.3) |
| R27-4 the answer to creating a file listed `create_child` | The permissions come from the schema of the type (§8.1) |
| R27-5 the time between reading the policy and adding a guest to a group had no bound | Read within D_w (§8.6) |
| R28-1 a creation answered without permissions, when they could not be read, left no trace | Logged; the empty list is stated (§8.1) |
| R27-6 repeating the request for a member could bring back a guest who was removed at that moment | Under `deny` nothing is added (§8.6) |

- **N13** (decided by the owner, 2026-12-27; found by QA for the gate, G-2): spec §6.1 allows another resource's relation as the subject of a tuple (`folder#viewer`). M2 has only users, groups (`group#member`) and links as subjects. No type of M2 declares such a relation and no operation could create one. The spec stays as it is, and these subjects move to M5 (row 6.1-13), where applications bring their own types.
- **N8, in part** (decided by the owner, 2026-12-27): the values of §11 that no measurement can confirm are kept and confirmed: the rate limits for writes, listings, opening links and link passwords, the lifetimes of cursors, contexts and link access tokens, the rotation of the cursor key, the retention of revocation records and of the trash, and `allow` as the default for external and link sharing. The others stay provisional until §13 is measured.

Rulings of the TL for the gate (rev 29): the bound of §13.1 no. 6 is a write p99 of the other tenant of at most five times its p99 alone. `resources.resource.updated` has no source in M2, since every change has a more specific event; it comes with M3. The retention floor (19.1-6) comes with archiving; until then nothing is removed.

## 16. QA findings not yet resolved

All blocking and must-fix findings (M2-R1 … R8, R29 … R31, R37 … R42) are addressed above, and so are the findings the re-review listed for rev 5 and the rest of the rev 5 check (R43 … R46). The freeze commit (rev 7) did the freeze items; what is left is at the gate or a TL review item:

| Finding | State in rev 9 |
|---|---|
| M2-R9 tenant-alone key and tenant-wide sequence | Resolved: exemption decided (`N2`, extended by `N6`); erratum C15 |
| M2-R10, R29 takeover timing | Resolved: corrected inequalities, `check-config`, §11 note for S near 1 s (§2.3); test 16 |
| M2-R11 projection and journal reconcilers | Resolved (§2.7); test 8 |
| M2-R14 core schemas | Resolved (§8.7); row 6.8-1 split (6.8-4) |
| M2-R15 guest invitation flow | Resolved by `N7` (§5.1, §8.6); row 15.2-3 split (15.2-4, 15.2-5) |
| M2-R21, R38, R39 partition discovery | Resolved: `outbox_activity` with `last_sequence` and seeding (§1.1, §2.1); TL signed off; key leads with `tenant_id` since rev 8; written into M0 rev 7; tests 20, 21 and the index test |
| M2-R22 row splits | Resolved in the freeze commit (§12, §15.4); 6.6-6 and 6.4-10 dropped from §14 |
| M2-R23 write-rate bucketing | Resolved (§6, §7.6.5) |
| M2-R24 stale-consumer recovery | Resolved (§2.5); RTO measured against S at the gate |
| M2-R25 HMAC and signing keys | Resolved (§3.1, §6); key names in the M0 rev 7 entry |
| M2-R28 gate document | At the gate (§15.4) |
| M2-R30 eventual reads | Resolved: all four marked `ctx` (§8.3, §8.5) |
| M2-R31 link-share principals | Resolved (§1.1, §4.2, §5.1, §5.2, §8.4, §13); tests 14, 15, 19 |
| M2-R32 sampling load | Wording corrected and reads batched (§2.5); the TL sets the gate budget; test 17 |
| M2-R33 catalogue gaps | Resolved (§4.5, §8.6), including the optional `FOR SHARE` lock on the actor's rows |
| M2-R34 lifecycle gaps | Resolved (§7.2, §7.4, §7.6.5); test 18 |
| M2-R35 stale wording | Resolved |
| M2-R36 values from measurement | Resolved by `N8` (§11) |
| M2-R37 standby poll step | Resolved: 3q in §2.3; test 22 |
| M2-R40 heartbeat every 500 ms | Resolved: h + p ≤ 500 ms (§2.3, §11); test 22 |
| M2-R41 D_w at S = 1 s | Resolved (§4.5, §11); test 22 |
| M2-R42 cold reads | Resolved: the token header is optional (§3.4, §8.1); test 23 |
| M2-R43 inline context in a header | Resolved: range top 4 KiB (§3.1, §11) |
| M2-R44 PR #3 before freeze | Resolved: PR #3 merged 2026-12-17 (§15.4) |
| M2-R45 reconciler in-flight rule | Resolved: `source_version` (§1.2, §2.7) |
| M2-R46 wording | Resolved (§2.3, §6, §8.6, §11) |
| M2-R47 seeding shard | Resolved in rev 9: the SQL seeding step uses `yb_hash_code(tenant_id, partition) % 64`, with a 0–63 check (§2.1); test 21 covers seeded rows |

Review items for the TL and QA:
- The per-tick batching of freshness sampling (§2.5) and the gate budgets for sampling load and activity churn (§13).
- Earlier items QA has already accepted: `container_height`, removing `space_id` from `resources`, one active writer per cluster, the ADS reading `outbox_counters`. `disable_user` and `identity.setup_link.completed` are in M1 rev 17; M1 rev 18 adds session revocation to `disable_user`, the refresh status check, and the event payload (tenant, user, purpose).
- Owner point D3 (the reconcilers' database user) is decided, see §15.5 (rev 12).
- QA reviewed revs 13 and 14 and the hierarchy and saga code on 2026-12-20 (PR #13): approved with changes. Rev 15 resolves them:

| Finding | Resolution |
|---|---|
| S2-F1 a repeated creation returned the present resource | The pivot stores the answer (§7.6); test 30 |
| S2-F2 no way to `purged` for spaces that cannot be trashed | D5 limited to the trash operation; the removal sagas own the system path (§7.3) |
| S2-F3 a retryable error would be kept as a failure | Only lasting errors fail a step (§7.6, M0 rev 10); test 31 |
| S2-F4 bulk-move failure list | Any error that is not retryable (§7.6.4) |
| S2-F5 error order | Code follows §7.5; order for creation and the space case added; test 32 |
| S2-F6 a size trigger could be lost | Triggers reported apart and repeated (§6, §1.1); test 33 |
| S2-F7 traceability | Rows 4.1-3, 18.4-5, 19.1-2, 19.1-4 and 19.1-5 updated |
| S2-F8 missing tests | Stored record bytes (`cs-ops`), and test 29 also at S1 with crashes |
| S2-F9 unstated details | Deadline (§7.6.1), journal (§7.6), type registration in its own `migrate` file |

- The owner approved D4 (the C13 row) and D5 (erratum C18) on 2026-12-20.

## Changelog
- 2026-12-15: draft rev 1, from the owner decisions of 2026-12-15 (v1 one server M0–M5, v2 cluster in M8, minimal `control` role in M2). Committed as PR #1 for QA review.
- 2026-12-16: draft rev 2, from the QA review of rev 1 on PR #1 (M2-R1 … M2-R28, 26 owner points). Resolves the eight blocking findings: write-path fencing and decision-time head wait (§4.5) `[R1]`; projection freshness per tenant and `updater_tick` in the heartbeat (§2.5) `[R2]`; one fenced writer per cluster (§2.3) `[R3]`; cross-tenant contexts, handles and cursors return `not_found` (§3.3, §6) `[R4]`; full endpoint catalogue and OpenAPI freeze step (§8) `[R5]`; saga specifications (§7.6) `[R6]`; move cycle and depth checks (§7.4) `[R7]`; folder-entry key proposal (§1.3, `N1`) `[R8]`. Also resolves R10, R12, R13, R16, R17, R20 (epoch pair), R21 (least privilege), R26, R27, and lists the rest in §16. Adds N1–N5 to the owner points.
- 2026-12-16: draft rev 3. Records the owner's decisions on all 26 points (recommended option accepted for each, §15): §11 policy table, §15 decisions and follow-up list (§15.4), and the knock-on edits in §0.2, §0.4, §0.6, §1.1–§1.3, §2.2–§2.6, §3, §4.2, §4.5, §5, §6, §7.6, §8 (no `name_exists`; link-open returns a short-lived token; OpenAPI path; `av`), §9 and §13. No QA finding is newly resolved; §16 is unchanged apart from the decided points.
- 2026-12-16: draft rev 4. Adds the two findings of the N1 placement check (report on draft PR #3), on the owner's request: presplit `folder_entries` and its sort-order indexes in the M2 migration, and choose the bucket count as a few times the tablet count (§1.3, §6, §7.6.5, §11). Marks N1's condition met (§15.4).
- 2026-12-17: draft rev 5, from the QA re-review of revs 2–4 (M2-R29 … R36), the TL's review of PR #3, and the owner's decisions on N6–N8. Fixes the three must-fix findings: corrected takeover timing (§2.3) `[R29]`; the four eventual reads now honour contexts (§8.3, §8.5) `[R30]`; link-share grant, evaluation, revoke, expiry and `tenant` audience (§5.2) `[R31]`. Writes up R11 (reconcilers, §2.7), R14 (core schemas, §8.7), R15 (`N7`), R21 (`outbox_activity`, §2.1), R23 (write-rate trigger, §6), R24 (recovery, §2.5), R25 (keys, §3.1, §6), and R32 … R36. Records N6–N8 (§15), provisional policy values (§11), TL picks of 12 tablets and B = 64 with the listing-cost wording (§1.3, §6), and new tests 14–19 (§13.1).
- 2026-12-17: draft rev 6, from the QA and TL check of rev 5 (M2-R37 … R46) and the owner's decision on N9. `outbox_activity` tracks `last_sequence` and is seeded from `outbox_counters` (§2.1) `[R38]` `[R39]`; takeover bound uses 3q and `check-config` also enforces h + p ≤ 500 ms (§2.3) `[R37]` `[R40]`; D_w defaults to the smaller of 1 s and S/2 (§4.5) `[R41]`; the consistency-token header is optional on reads (§3.4) `[R42]`; inline-limit range up to 4 KiB `[R43]`; reconciler compares `source_version` (§2.7) `[R45]`; wording items `[R46]`; fixed constants split from the C13 policy rows (§11); tests 20–23 (§13.1); N9 recorded (§0.4, §15).
- 2026-12-17: **frozen rev 7**, the freeze commit, after QA's recheck of rev 6 and the owner's merge of PR #2 and PR #3. Merges main into the branch so the contract cites the merged timing method (§9.1) and placement report (§1.3). Errata C14–C16 and the provisional C13 rows (spec v2.4.3, own commit); M0 rev 7 (partial `control`, keys, `outbox_activity`, QA's bounded-rows note); M1 rev 17 (`av` wording, `disable_user`, `identity.setup_link.completed`); `openapi/m2.yaml` with the M1 surface (§8.8); traceability rows 26-6 … 26-8 and the splits of §12, 6.8-1 and 15.2-3; N8 listed before N9 (§15.1); status frozen. No design change.
- 2026-12-17: **frozen rev 8**, from the TL's check of the freeze commit (2026-12-17, option 1A) and the owner's approval of erratum C17 (2026-12-17). `outbox_activity` is keyed `((tenant_id, partition) HASH)` as App. E requires, and the A-shard poll reads the new index `outbox_activity_activity_shard_idx` (§1.1, §2.1, §13.1); the M0 rev 7 entry is adjusted in place, since it is not merged yet. Erratum C17 lists `outbox_counters` among App. E's allowed counters (§1.1). The §8.3 saga cells say `202 {operation_id, state}`, as §8.1 and the OpenAPI document do. The §12 cell for L.6-4 says M3, M6, M8, as the matrix does. No behaviour or owner decision changes.
- 2026-12-17: **frozen rev 9**, from QA's look at rev 8 (M2-R47) and the owner's go-ahead (2026-12-17). Migrations are plain SQL and YSQL has no BLAKE3, so the seeding step sets `activity_shard` to `yb_hash_code(tenant_id, partition) % 64`; rows created by `Outbox::append` keep the BLAKE3 shard, and `CHECK (activity_shard BETWEEN 0 AND 63)` bounds both (§2.1, M0 rev 7 entry). The shard only spreads the poll index, so nothing works differently.
- 2026-12-17: **frozen rev 10**, from the TL's rulings on the first slice PRs and the owner's decisions D1 and D2 (2026-12-17, §15.5). `outbox_activity` arrives in two migration files, `0004_outbox_activity` (`expand`) and `0005_outbox_activity_seed` (`migrate`), and the BLAKE3 shard input is the 16 tenant ID bytes followed by the partition as 4 bytes big-endian (§2.1). H, L_p and T_t are configurable with C13 ranges (§2.3, §2.5, §11). The revocation retention floor of the recovery window is checked from M8 (§2.5, §11). The bucket cap must be a power of two (§6, §11). Cursor key versions are 32 CSPRNG bytes wrapped under `hmac-kek`, because `generate_key` returns no bytes (§6). `disable_user` also ends the user's sessions and refresh refuses an inactive user or tenant (§8.6, M1 rev 18). The OpenAPI check may use a pending list on the milestone branch only, empty before `main` (§8.8). Owner point D3 is listed for M2-19 (§16). M0 rev 8 and M1 rev 18 carry the matching entries.
- 2026-12-17: **frozen rev 11**, from the TL's ruling on the four contract-vs-code points listed by the M2-10 OpenAPI drift check (PR #11). `openapi/m2.yaml`: `webauthn/register/finish` requires `label` (1–100 characters, M1 §2, §4), and the top-level `security` and the five operations that override it also accept the access token without a `DPoP` proof, for an unbound first-party token (M1 §3); the `accessToken` scheme description says when each form applies (§8.8). No spec, erratum, M0 or M1 change: the code and M1 already agree.
- 2026-12-19: **frozen rev 12**, from the owner's decision D3. The reconcilers read the source domains as a second restricted user with `SELECT` only on the tables they compare and on `outbox_counters`; the updater's user is unchanged (§0.4, §2.7, §15.5, §16). No other change.
- 2026-12-19: **frozen rev 13**, D4–D8 (§15.6), decided by the TL under the owner's instruction of the same day. Space policies `moves_in` and `moves_out` with `GET` and `PATCH /spaces/{id}/policy` (§1.1, §7.4, §8.2, §8.3, §11); personal and application-private spaces cannot be trashed (§7.3, §8.2); restore takes `If-Match` (§7.3, §8.3); common write rules in the new §7.5; error codes `type_not_accepted` and `cross_space_move_denied`, the latter under `permission_denied` instead of `invalid_request` (§9.2); `folder_layout` rows from activation and `candidate_window` (§1.1); tests 24–27 (§13.1). `openapi/m2.yaml` and the C13 table carry the matching entries. Not yet reviewed by QA.
- 2026-12-19: **frozen rev 14**, D9 (§15.6), decided by the TL under the same instruction as rev 13: `resources.saga.step`, idempotency keys per principal, the failed step's problem kept in the operation record, and no deadline for provisioning (§7.6); tests 28 and 29 (§13.1). M0 rev 9 carries the framework part. Not yet reviewed by QA.
- 2026-12-20: **frozen rev 15**, from the QA review of revs 13 and 14 (S2-F1 … S2-F9, §16). A repeated creation returns the stored original answer, and retryable errors no longer fail a saga step (§7.6; M0 rev 10); D5 covers only the trash operation, and the removal sagas own the way to `purged` (§7.3); error order for creations and spaces (§7.5); bulk move skips every lasting error (§7.6.4); both bucketing triggers are reported apart and repeated while they hold (§6, §1.1); the creation deadline and the journal rule for resources in `creating` are written down (§7.6); tests 30–33 (§13.1). The owner approved D4 and D5 the same day; D5 is erratum C18 (spec v2.4.4).
- 2026-12-20: **frozen rev 16**, D10–D13 (§15.7), from building the projection, the feed and the control role. New tables `proj_group_members`, `proj_groups` and `proj_revoked_sessions` (§1.2); turns, stops and provisioning triggers of the updater (§2.1); record kinds and signing (§2.2); one cluster per authz domain (§2.3); the role's configuration (§2.8). M0 rev 11 carries the configuration keys and the shared local key store. Not yet reviewed by QA.
- 2026-12-22: **frozen rev 17**, from the QA review of rev 16 and slice 3 (S3-F1 … S3-F9, §15.8). New `check-config` inequality L_p ≥ h + p + 3q (§2.5); the policy ranges the owner approved do not change.
- 2026-12-22: **frozen rev 18** (TL), from building the check and the write fence: the check reads the whole ancestor chain, and an incomplete chain is `projection_behind` (§4.2). The fence compares the whole chain, a new space is fenced by the tenant resource, the heads for the second decision are read after the abort, D_w includes the wait, and saga steps decide for themselves (§4.5). The consumer's rules for a tenant that catches up, for old samples and for the retention floor are exact now (§2.5), and so are the rules for issuing contexts and handles (§3.2, §3.3). Not yet reviewed by QA.
- 2026-12-22: **frozen rev 19** (TL), from building the listings, cursors and the two batched sagas: the shared cache of permission data (§4.4); one statement per page step, the content of the cursor's context, and the overlap of key versions (§6); batches run before the finish step, continue from a locked progress row, and a bulk move decides every item for itself (§7.6.4, §7.6.5). M0 rev 14 carries the saga framework's part. Not yet reviewed by QA.
- 2026-12-22: **frozen rev 20** (TL), from building sharing, link shares, the directory, the admin API and the rest of the HTTP surface: §5.3, the rules marked rev 20 in §8, and D14–D17 (§15.9). `openapi/m2.yaml` gains `version` on `AdminUser` and `TenantPolicy`; the pending list is deleted. Open question N10. It also resolves the QA review of revs 18 and 19 and of slices 4 and 5 (§15.10).
- 2026-12-22: **frozen rev 21** (TL), from building the reconcilers: how a pass walks, when a difference counts, what a repair writes, the sweeps, and the tables of the reconcilers' user (§2.7). Migrations `0103_reconcilers` (authz) and `0103_expiry_indexes` (resources). Not yet reviewed by QA.
- 2026-12-23: **frozen rev 22** (TL), from the QA suite and the traceability check: `PATCH /admin/users/{id}` returns the consistency context, as §8.1 asks of every write that changes authorization; a `projection_behind` problem names the context to wait for (D.1-11). Not yet reviewed by QA.
- 2026-12-23: **frozen rev 23** (TL), from the QA review of slices 6 to 8 (S68-F1 … S68-F11, §15.11). New column `setup_links.grants_admin` in identity `0105` and field of `identity.setup_link.completed`. `openapi/m2.yaml`: step-up of `createShare` and `updateShare`. Open question N12.
- 2026-12-23: **frozen rev 24** (TL), from the first run of the QA suite (GATE-F1 … GATE-F3, §15.11): what a protected request is and how the age of `updater_tick` counts (§2.5); `drive.file` has no `create_child` (§8.7).
- 2026-12-23: **frozen rev 25** (TL), from QA's check of rev 24 (GATE-N1, GATE-N2, §15.11): the first sample of a tenant proves nothing until its heads are applied (§2.5).
- 2026-12-23: **frozen rev 26** (TL), from QA's check of rev 25 (GATE-N3, §15.11): requests of an unproven tenant wait together (§2.5).
- 2026-12-23: **frozen rev 27** (TL), owner decisions N10 to N12: the creator owns what is created, also through an editor link; an `anyone` link names the member who opens it, and without one nothing can be created (§5.3); erratum C19 for the batches of a saga step; no guest joins a group while external sharing is forbidden (§8.6). Not yet reviewed by QA.
- 2026-12-23: **frozen rev 28** (TL), from QA's reading of rev 27 (R27-1 to R27-6, §15.11): the token of a link ends with its session everywhere (§5.2); a key belongs to the link it was used through (§5.3); the policy for guests in groups is read within D_w (§8.6).
- 2026-12-24: **frozen rev 29** (TL), from QA's draft of the gate: reasons for refused tokens and a signal for each revocation applied too late (§8.10), rulings for the gate (§15.11), open question N13.
- 2026-12-24: **frozen rev 30** (TL): the rows that M2 closes only in part are split (§12, proposal of QA for the gate); archiving of the journal is M8 (§1.4). No change of behaviour.
- 2026-12-24: **frozen rev 31** (TL, QA findings G-10 and G-11): moving a space with a wrong version is `precondition_failed` (§7.5, no change of behaviour); the counter of late revocations starts at 0 (§8.10).
- 2026-12-27: **frozen rev 32** (TL), decisions of the owner before the gate: N13 (`folder#viewer` subjects move to M5) and the values of §11 that cannot be measured (N8, §15.11). No change of code.
- 2026-12-27: **frozen rev 33** (TL), from the QA review of the HTTP API: a link does not show who else has access (§5.2, §8.5, §8.7); order of the checks of a new share and its repeat, one count for each request (§5.3); `core.tenant` in the sharing API (§8.7); wording on reads without a context (§3.4, §13.1 no. 23).
- 2026-12-28: **frozen rev 34** (TL), from the measurements for the gate (finding G-19): the updater applies events that revoke nothing together (§2.1). One transaction for each event ended at about 130 events a second for the whole cluster, and tenants were refused as stale beyond that (§2.5).
- 2026-12-28: **frozen rev 35** (TL), from the measurements for the gate (finding G-22): a change of a busy resource goes first (§4.5), with the table `waiting_changes` (resources migration `0104`); heights rise in one statement (§7.4 unchanged in effect). Rev 34's time slot is stated as built (§2.1).
- 2026-12-28: **frozen rev 36** (TL), owner decision from the measurements for the gate (finding G-23): the tenant sampling interval H is 500 ms by default instead of 100 ms, and shorter where S − q − L_p leaves less (§2.5, §11, erratum C13). And from the QA review of revs 34 and 35 (gate G-24): what a turn takes, failing partitions stay out of the common read (§2.1); who looks for notes and when they go (§4.5).

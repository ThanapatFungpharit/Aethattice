# M2 Contracts: Resources and authorization (DRAFT rev 4)

- Status: **draft for QA re-review**, revision 4 (2026-12-16). Not frozen. Rev 2 resolved the eight blocking findings of the QA review on PR #1 (M2-R1 … M2-R8); each resolution is tagged `[R<n>]`, as are the important and minor findings resolved along the way. The rest are listed in §16. Rev 3 records the owner's decisions on all 26 open points (§15). Rev 4 adds the two findings of the N1 placement check (§1.3).
- Owner points are marked `OQ-M2-n` (from rev 1) and `N1`–`N5` (new from the QA review). On 2026-12-16 the owner accepted the recommended option for all 26 (§15). The N1 placement check is done and confirms N1 (§1.3); the OQ-M2-20 method still comes from QA (§15.4). A value still marked "proposed" is a design proposal for TL and QA review, not an owner point.
- Spec: §4 (all), §5.1, §5.5, §5.7, §6 (all), §14.1, §14.3, §15.2, §18.3, §18.4, §18.5, §19.1, §19.3, §26 R2 and R7, App. C (C.1–C.3), D, E, F.1, H.5, I.2–I.3, L.5, L.6. Errata: C8, C13 (spec v2.4.2).
- Builds on `M0-foundations.md` (rev 6) and `M1-identity.md` (rev 16).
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

The relay from domain outboxes to the events domain is M4 work. Until then the projection updater reads the identity and resources outboxes directly over a read-only connection to each source domain, and writes only to the authz domain. No transaction spans two domains (App. C rule C1). Each applied event is deduplicated by the M0 key `(cluster_id, domain_id, tenant_id, partition, sequence)`. When M4 lands, the updater switches to the events stream without changing the projection schema. The read-only connection uses a database user limited to `SELECT` on `outbox` and `outbox_counters` (`[R21]`, `OQ-M2-2`, decided 2026-12-16).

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
| `spaces` | `((tenant_id, space_id) HASH)` | kind CHECK (`personal`,`shared`,`app_private`), owner principal, version. Each space is also a `resources` row of type `core.space` with the same ID. `spaces_personal_idx` UNIQUE `((tenant_id, owner) HASH)` WHERE kind = `personal` makes personal-space provisioning idempotent (§7.6) |
| `tuples` | `((tenant_id, resource_id) HASH, relation, subject_kind, subject_id, subject_relation)` | relationship tuples on a resource (§6.1). Written in the same resources-domain transaction as the `acl_version` bump and the journal entry |
| `shares` | `((tenant_id, resource_id) HASH, share_id)` | role, subject, shared_by, optional message, optional expiry, created_at, state CHECK (`active`,`revoked`,`expired`). Written with its tuples (§5) |
| `link_shares` | `((tenant_id, token_hash) HASH)` | SHA-256 of the whole link token (§5.2), resource_id, share_id, role, audience CHECK (`tenant`,`anyone`), optional password verifier (`OQ-M2-12`), optional expiry, state, version. `link_shares_resource_idx ((tenant_id, resource_id) HASH, share_id)` lists a resource's links |
| `folder_entries` | `((tenant_id, parent_id, bucket) HASH, sort_key ASC, entry_id ASC)` `[R8]` | one row per child, state copied for filtering, container flag. Key decided in `N1`, placement confirmed; presplit and bucket count per §1.3. Secondary indexes for other sort orders (19.3-7) use the same leading columns: `((tenant_id, parent_id, bucket) HASH, <order key> ASC, entry_id ASC)`. See §1.3 and `N1` |
| `folder_layout` | `((tenant_id, parent_id) HASH)` | bucket count B (1 below the threshold), migration state during a rebucket (`B_old`, `B_new`, operation reference), version. Read on every listing; written only by the rebucket saga (§7.6), never by entry inserts |
| `folder_size_counters` | `((tenant_id, parent_id, sub_row) HASH)` | size estimate split over K sub-rows; an insert increments one sub-row chosen at random (`OQ-M2-4`, decided 2026-12-16; the TL picks K) |
| `journal_shard_counters` | `((tenant_id, shard) HASH)` | next sequence, low watermark, routing generation, version (§19.1). J = 64 default (§11) |
| `journal_entries` | `((tenant_id, shard) HASH, sequence ASC)` | resource_id, operation, before image, after image (CBOR, bounded so the row stays ≤ 64 KiB), created_at |
| `bulk_operations` | `((tenant_id, operation_id) HASH)` | per-item plan and per-batch progress of a bulk move or a rebucket (§7.6). The saga record itself lives in the operations domain (M0 §5.4) |
| `outbox`, `outbox_counters`, `idempotency_records`, `saga_step_receipts` | per M0 | |

Rev 2 removes `space_id` from `resources` (`[R7]`). A cross-space move would otherwise have to rewrite every descendant's `space_id`, which §4.3 forbids ("descendant rows are not rewritten merely because an ancestor moves"). A resource's space is its root ancestor, found by the bounded ancestor walk every write already does (§4.5). Responses still return `space_id`, computed from that walk.

Outbox events (§4.6), each carrying the resource ID, type, new `acl_version` and `generation`, and the journal position: `resources.resource.created|updated|moved|renamed|trashed|restored|purged`, `resources.resource.permissions_changed`, `resources.space.created`, `resources.share.created|revoked`, `resources.link_share.created|revoked`. `version_published` is reserved for M3. Every event that can narrow access (permissions_changed, moved, trashed, share revoked, link revoked) is a revocation source for §2. The outbox partition key is the resource ID (M0 §5.2), so all events of one resource are ordered.

Hot-spot rules (§4.3, R7, row 26-3):
- No tenant-wide counter and no exclusive parent-row lock on the write path. Folder entry inserts touch only the `(parent, bucket)` range, one size sub-row and the child's own rows.
- The authorization fence (§4.5) and the move check (§7.4) take **shared** locks on ancestor rows. Shared locks do not conflict with each other, so concurrent writers under one folder never wait on each other; they wait only for a concurrent revocation, move or height change of that ancestor, which is the serialization the guarantees need. The hot-spot test (§13) includes this path.
- `container_height` is written on an ancestor only when a new container makes the tree deeper below it (§7.4). This is rare and bounded by depth 256, and it is part of the hot-spot test.

Journal retention and removal (19.1-6, E-7):
- Entries are kept for at least max(recovery window, sync cursor lifetime, maximum snapshot build time). The per-shard low watermark is advanced in the same transaction that removes entries.
- Sealed journal segments in object storage (§19.1 archiving) need the objects domain and arrive in M3. Until then nothing is removed below the retention floor, so no entry is lost.
- Shard splitting (§19.1, epoch-fenced) is not in M2; the routing generation column is there so M3/M8 can add it without a schema change.
- Resource rows and journal-referenced rows are tombstoned (`purged`) before any physical removal; physical removal waits for the recovery window and is M3 work.

### 1.2 Authz domain (`cs_authz`)

| Table | Key | Purpose |
|---|---|---|
| `schemas` | `((type_name, schema_version) HASH)` | relations, permission expressions (CBOR), share-role mapping (Viewer, Commenter, Editor, Manager, Owner), exported permissions, declaring owner. Global, not tenant-scoped |
| `proj_resources` | `((tenant_id, resource_id) HASH)` | parent_id, type, schema_version, state, `inherit`, `acl_version`, `generation`, applied source position |
| `proj_tuples` | `((tenant_id, resource_id) HASH, relation, subject_kind, subject_id, subject_relation)` | projected resource tuples |
| `proj_group_closure` | `((tenant_id, group_id) HASH, member_id)` | expanded membership, `membership_version`, `closure_generation` (6.4-11) |
| `proj_principals` | `((tenant_id, principal_id) HASH)` | user status and kind (member/guest), session generations needed for revocation |
| `applied_positions` | `((tenant_id, source_domain) HASH, source_cluster, partition)` | last contiguous applied source sequence, updated in the same transaction as the projection change it covers. One range read returns a tenant's positions for one source domain (§2.5) |
| `revocation_writer` | `((cluster_id) HASH)`, one row per cluster | `writer_generation`, writer node ID, version. The single fence for every sequencer, updater and heartbeat write (§2.3) `[R3]` |
| `revocation_partitions` | `((feed_partition) HASH)` | next partition sequence, version. Shards sequences only; ownership is on `revocation_writer` `[R3]` |
| `revocation_records` | `((feed_partition) HASH, sequence ASC)` | tenant_id, per-tenant sequence, tenant epoch, source domain/partition/position, kind, affected subject or subtree root, new generation, event ID, writer generation, signed envelope (`revocation-record/v1`) |
| `revocation_tenant_counters` | `((tenant_id) HASH)` | next per-tenant sequence (§6.6 "single authoritative sequence per tenant"). Written only by the projection updater, never on a user write path (`N2`) |
| `authz_epochs` | `((scope) HASH)` | `scope` = the nil UUID for the global epoch, or a tenant ID for that tenant's epoch; epoch value, version (§2.6, `N5`) `[R20]` |
| `heartbeat` | `((cluster_id) HASH)`, one row per cluster | latest signed heartbeat envelope (`watermark-heartbeat/v1`), written only by the current writer (§2.4) `[R3]` |
| `snapshot_handles` | `((tenant_id, handle_id) HASH)` | bounded vector and dependency set behind a snapshot handle (§3), principal, audience, expiry |
| `consumers` | `((node_id, role) HASH)` | consumer reports (§2.5): last heartbeat `(writer_generation, sequence)`, applied feed positions, epochs, stale flag and reason, reported_at |
| `outbox`, `outbox_counters`, `idempotency_records` | per M0 | |

Tenant-scoped tables lead with `tenant_id`. `revocation_writer`, `revocation_partitions`, `revocation_records`, `heartbeat` and the global row of `authz_epochs` are cluster-scoped by design (§2.2). `revocation_tenant_counters`, `folder_size_counters` and `revocation_partitions` are counters besides the journal counters App. E names; they are covered by the written exemption decided in `N2` (App. E erratum, filed at freeze, §15.4).

### 1.3 Folder-entry key and the spec layout `[R8]`

Spec §18.3 and §19.3 key folder entries as `(parent HASH, bucket ASC, sort key ASC, entry ID)`. In YugabyteDB every row with the same hash columns lands in the same tablet, so all B buckets of a hot folder stay in one tablet and bucketing does not spread writes (R7, row 26-3).

- **Decided (`N1`, 2026-12-16):** hash on `(tenant_id, parent_id, bucket)`. Each bucket is then its own hash value and can sit on its own tablet. Listings already merge B sorted streams (§6), so they do not change. This changes spec text, so the TL files the erratum at freeze (§15.4).
- **Placement check (2026-12-16):** done on the repo's one-node dev cluster and on a throwaway three-node cluster from the same image; report `docs/design/M2-N1-tablet-placement.md` on draft PR #3, for the TL's review. With the N1 key, one folder of 1,000,000 entries was stored on all tablets of a presplit table and, on three nodes, led by all three nodes. With the spec key the folder stayed on one tablet, also after a split. Placement only: no throughput or latency was measured.
- **Presplit (from the check):** the M2 migration creates `folder_entries` and each of its sort-order indexes presplit into several tablets (`SPLIT INTO n TABLETS`), with automatic tablet splitting left on. Without a presplit a new table starts as one tablet, so the N1 key spreads nothing until the table has split several times. This also serves spec row 18.3-4 (presplit hot tables) for `folder_entries`; the row's milestone is unchanged. The TL picks the tablet count (§11). `folder_entries` and its indexes are never colocated.
- **Bucket count (from the check):** when a folder is bucketed, B is chosen as a few times the tablet count of `folder_entries`, because buckets land on tablets by hash and a B close to the tablet count leaves some tablets with several buckets and some with none. Measured on 12 tablets (average over 1,000 folders): with B = 64 the busiest tablet of a folder got 1.8 times an even share (worst folder 3.0 times); with B = 256, 1.4 times (worst 1.9 times). The value feeds the bucketing threshold and `B_new` (§6, §7.6.5, `OQ-M2-16`).
- **Fallback (not needed):** had the check failed, the spec layout would have stayed and one folder would have been capped at one tablet.

## 2. Minimal control role: projection, sequencer, heartbeat

### 2.1 Projection updater (§6.1, §6.4, App. C.3)

- Runs only in the active writer process (§2.3), so there is one updater per cluster in M2. Several control processes may run; the standbys run no updater.
- Reads the identity and resources outboxes in `(tenant, partition, sequence)` order per source partition (§0.4). New work is found from `outbox_counters` (heads) compared with `applied_positions`; how the updater finds active partitions without scanning every tenant on each poll is a rev 3 item (`[R21]`, §16). Correctness does not depend on it: §2.5 makes consumers fail closed when a partition they need is not being applied.
- Applies each event in one authz transaction that checks the writer fence (§2.3), writes the projection rows, advances `applied_positions` for that source partition, and, when the event narrows access, inserts the revocation record (§2.2). Applying the same event twice is a no-op (dedup key from M0 §5).
- After each poll cycle, whether or not it applied anything, the updater advances `updater_tick` in its writer state; the heartbeat carries it (§2.4) `[R2]`.
- A gap in a source partition stops that partition and raises `authz.projection.gap` in telemetry; it is never skipped.
- The projection watermark advertised to the ADS is valid only for partitions that are contiguous through the advertised positions (§6.1). Cluster timestamps are never compared (App. C rule C10).
- Identity sources: `identity.user.updated|disabled`, `identity.group.membership_changed` (membership_version), `identity.session.revoked` (generation), `identity.credentials.changed`. Resources sources: every event in §1.1.

### 2.2 Revocation sequencer (§6.6)

- Feed partitions: tenants are hashed onto P feed partitions. Each record gets a per-tenant sequence (from `revocation_tenant_counters`, row lock, contiguous) and a partition sequence (from `revocation_partitions`, row lock, contiguous). P = 64 (`OQ-M2-6`, decided 2026-12-16); it keeps the heartbeat bounded however many tenants exist (H.5: 100,000 per cluster).
- Records identify the affected principal, session, group or subtree root, the source domain and position, the new ACL, membership or resource generation, the tenant epoch and the event ID. Subtree revocation is one record carrying the ancestor's new `generation`; descendants are never enumerated (6.6-3).
- Records are signed with the KMS key `authz-revocation` (Ed25519, context `revocation-record/v1`, already in the M0 registry). The key name is proposed; the context needs no registry change.
- Plugin capability revocation (§6.6 third source) arrives with plugins in M5.

### 2.3 One writer per cluster, fenced by CAS `[R3]`

- `revocation_writer` holds the cluster's single `writer_generation`. The process that holds it is the **active writer**: it runs the projection updater, the sequencer and the heartbeat publisher. Every other control process is a standby.
- **Fence.** Every authz transaction the writer commits (projection change, revocation record, heartbeat) first reads `revocation_writer` with `SELECT … FOR SHARE` and checks that `writer_generation` is still its own. A takeover updates that row, so it conflicts with every in-flight writer transaction: either the old writer's transaction commits first, or it sees the new generation and aborts. A writer whose check fails stops all three functions at once and becomes a standby. Heartbeat writes are fenced exactly like record writes.
- Partitions only shard sequences. `revocation_partitions` rows have no owner; the fence above covers them.
- **Takeover.** A standby polls the `heartbeat` row every consumer poll interval q. If the heartbeat's `(writer_generation, sequence)` has not advanced for the takeover delay T_t, measured on the standby's own monotonic clock, it bumps `writer_generation` by CAS on `revocation_writer`. Two standbys racing produce one winner. Because the heartbeat advances even when no revocation happens, an idle cluster never triggers a takeover, and there is no per-partition progress rule.
- **New writer start.** The winner reads the partition heads, resumes the updater from `applied_positions`, and publishes its first heartbeat before applying anything else.
- **Timing constraint** `[R10]`: with heartbeat interval h, consumer poll interval q, takeover delay T_t and publish budget p (the longest a fenced heartbeat transaction may take before the writer treats itself as failed and stops), `check-config` refuses any configuration that breaks either of:
  - T_t ≥ h + q + m, where m is a jitter margin (proposed 100 ms), so a live writer is never taken over;
  - 2q + T_t + p < S, so a takeover finishes before any consumer turns stale.
  The takeover delay is derived from these (default T_t = h + q + m), not set to S/2 (`OQ-M2-7`, decided 2026-12-16). At S = 1 s, h = 250 ms, q = 100 ms, m = 100 ms: T_t = 450 ms and p must stay under 350 ms.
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
  - (e) `[R2]` the heartbeat's `updater_tick` has not advanced for longer than L_p (the projection lag bound below), which means the updater has stopped even though the publisher is alive.
- **Projection freshness per tenant** `[R2]`. Spec §6.4 measures staleness against applied source positions, and a stalled updater leaves revocations unread in the source outboxes while the heartbeat still looks fresh. So each consumer also checks the projection for every tenant it serves:
  - At least every tenant sampling interval H, for each tenant it served a protected request for within the last window, it reads that tenant's source heads (`outbox_counters` of identity and resources, one indexed read per domain, bounded by the domain's outbox partition count) and the tenant's `applied_positions` (one range read per source domain).
  - If a source head observed at time t (consumer clock) is still not applied at t + L_p, the consumer is **stale for that tenant**: every protected request of that tenant fails closed until the projection catches up.
  - Before the first decision for a tenant it has not sampled, the consumer samples first. A head not yet applied at that sample counts as observed at that moment, and a write decision waits for it (§4.5).
  - Configuration constraint: H + L_p ≤ S − q, enforced by `check-config`. Defaults H = 100 ms and L_p = S/2 (`OQ-M2-8`, decided 2026-12-16).
  - The read load is bounded by the tenants a consumer actually serves, not by the cluster's tenant count.
- A stale `api` process (or one stale for a tenant) fails closed for every protected request in scope with `unavailable` (retryable) and drops every cached allow in scope (6.6-8, 6.6-12, 6.6-16). `/readyz` reports the `revocation_current` barrier as failing when the process is feed-stale (M0 §7); tenant-scoped staleness shows in metrics, not in `/readyz`.
- Consumers write their report to `consumers` (heartbeat `(writer_generation, sequence)`, applied positions, epochs, stale flag and reason). Delivery, application and denial are measured separately (6.6-1) by the gate harness from these reports and request outcomes.

### 2.6 Epochs `[R20]`

- The spec names both a global authorization epoch (§6.6 "monotonically increasing global authorization epoch") and a tenant authorization epoch (carried in revocation records). M2 keeps both in `authz_epochs`.
- Cache keys, decisions, contexts and tokens carry the pair `(global epoch, tenant epoch)`. A cache entry is usable only when both match the current values.
- Epoch bumps (`OQ-M2-9`, `N5`, decided 2026-12-16): a permission-schema version change bumps the global epoch; a restore of one tenant bumps that tenant's epoch and rebuilds only that tenant's projection; a full restore bumps the global epoch (App. C rule C13). Writer takeover bumps neither.

### 2.7 Reconcilers (App. C rule C9, C.3-5, C.3-7)

Rev 2 names the continuous reconcilers the §7.6 sagas need. The projection and journal reconcilers QA asked for (M2-R11) are specified in rev 3 (§16).
- Tenant resource reconciler: every active tenant has a `core.tenant` resource (§7.6 tenant bootstrap).
- Personal space reconciler: every active member user has a personal space (§7.6 personal-space provisioning).
- Saga reconciler: every M2 saga is completed, compensated or `blocked_for_operator` (M0 §5.4).

Each runs in the active writer process, is idempotent, records the source positions it has applied, and exposes age, attempts and unresolved divergence (18.4-9).

### 2.8 Running it

- `cs serve --config <path>` with `roles = ["control"]` runs §2.1–§2.7. With `["api","control"]` one process runs both. Several control processes may run; §2.3 keeps one active writer.
- `--dev` starts `api` and `control` together, with S from config as usual.

## 3. Consistency contexts and snapshot handles (R2)

### 3.1 R2 choice

Research decision R2 asks for signed vectors, server-side handles, or a hybrid. Spec §6.4 already requires handles for large dependency sets, so a pure vector is not allowed. **Decided: hybrid** (`OQ-M2-10`, 2026-12-16):
- A write that affects authorization returns a signed consistency context (`consistency-context/v1`) carrying the vector inline when its encoded size is at most the inline limit.
- Above the limit it returns a snapshot handle (`snapshot-handle/v1`): a signed reference to a `snapshot_handles` row that stores the bounded vector and dependency set.
- The inline limit and the maximum context size are set provisionally from M2 measurements and recorded at freeze (`OQ-M2-10`). They must stay within the M0 envelope cap (16 KiB) and the M0 vector cap (64 components).

R2 invariant (no stale allow, no comparison of independent cluster timestamps) holds in both forms: the ADS waits for or refuses any context it cannot satisfy (§4.2), and vectors hold only `(cluster, domain, partition, position)` components (M0 §4).

R2's required evidence that M2 can produce: token size, cache hit rate, p99 check latency (on the dev host, not the H.1 reference cluster), large nested groups, revocation churn. Evidence M2 cannot produce: cross-cluster placement (M8) and recovery (M9). So the choice is provisional until M8 and M9 add that evidence.

**New traceability row (`OQ-M2-10` is decided; the row is added to the matrix in the freeze commit, as M1's new rows were):**

| ID | Source | Requirement | Milestone | Status |
|---|---|---|---|---|
| 26-6 | §26 R2 | Authorization snapshot representation: hybrid signed vector context with server-side snapshot handles above a size limit; no stale allow; no comparison of independent cluster timestamps; evidence for cross-cluster placement and recovery recorded in M8/M9 | M2 | deferred(M2) |

### 3.2 Context payload

Deterministic CBOR map: protocol version, tenant_id, issuer, audience, principal, vector (M0 `VectorComponent` list), affected identifiers (resource `acl_version`s, group `membership_version`s, schema versions), epochs `(global, tenant)`, issued_at, expires_at. Expiry default and range are set from M2 measurements and recorded at freeze (`OQ-M2-11`, decided 2026-12-16).

A handle payload adds handle_id; the stored row holds the vector and identifier set and is bound to tenant, principal, audience and expiry.

### 3.3 Rejection rules `[R4]`

Spec L.5 requires every cross-tenant attempt to fail with `not_found` or `permission_denied`. So the response depends on when the failure is found:

| Failure | Response |
|---|---|
| Malformed, oversized (checked before decoding), unknown envelope or payload version, non-canonical CBOR, bad signature | `invalid_request` with `consistency_context_invalid`. Nothing in the payload was trusted, so nothing about any tenant is revealed |
| Verified, but tenant ≠ the caller's tenant, audience ≠ this API, or (handles) principal ≠ the caller, or the handle row does not exist for this tenant | `not_found`, with no `errors[]` entry, exactly as for a missing resource |
| Verified, same tenant and principal, but expired | `invalid_request` with `consistency_context_expired`. The client drops the context and re-reads |

Contexts and handles are never truncated or partly honoured (§6.4).

### 3.4 Transport

- Write responses carry the context in the `Cs-Consistency-Token` response header and in the JSON body's `consistency_token` field; problem bodies carry it as App. D `consistency_token` (D.1-11).
- Dependent reads send it back in the same header. Clients may omit it only for reads marked eventual in §8, which make no authorization decision and expose no protected data (6.4-16).

## 4. Authorization Decision Service

### 4.1 Placement

The ADS is a library in `cs-authz` used in-process by every `api` process. It is stateless apart from accelerator caches. It reads the authz domain for decisions and, for write decisions and projection freshness, the source heads in `outbox_counters` of identity and resources (§2.5, §4.5) over read-only connections. Adding api processes on other machines needs no change. "Single ADS" in §6.4 is the single interpretation point, which this satisfies.

### 4.2 check (§6.3, §6.4)

- `check(resource, permission, principal, context?)`: if the context names a source position the projection has not applied, wait up to the projection wait budget, then return `unavailable` (retryable, with `consistency_token`, `errors[].code = projection_behind`). Never fall back to an older projection. The wait budget is set from measurement and never exceeds S (`OQ-M2-11`, decided 2026-12-16).
- Evaluation runs in one authz read transaction: direct tuples, group closure, and `parent->` inheritance up to the first inheritance break. The decision records snapshot ID, source vector, epochs, expiry and its **dependency set**: for the target and every ancestor the evaluation read, `(resource_id, parent_id, acl_version, generation, inherit, state)`; and the membership versions of the groups that granted access (§4.5).
- Lifecycle in evaluation (F.1-7): a resource with a trashed ancestor is reported as `resource_trashed` to a caller who can view it, otherwise `not_found` (D.3).
- Group closure limits (erratum C13): depth 32 (4–64), closure 10,000 members (1,000–100,000). A breach returns `invalid_request` with `group_complexity_limit`, never a partial allow (6.4-11). Membership mutations bump `closure_generation`; cached closures keyed by `(group_id, membership_version)` are then unusable.

### 4.3 lookup

- `lookup(principal, permission, within)` in M2 is limited to one container: it reads that container's `folder_entries` page by page and checks each entry, with a per-page scan budget (§6). Broad lookup across a tenant arrives with search and sync (M7). This is the bounded algorithm QA asked for in M2-R19; the scan budget value is with the other policy ranges (`OQ-M2-16`).

### 4.4 Caches

- Check results are keyed by tenant, resource, principal, permission, `acl_version`, membership version, schema version and epochs. An entry is used only when every component is at least as fresh as the request context and the consumer is not stale for that tenant.
- In-process and Valkey caches are accelerators only. Losing Valkey slows checks; it never allows.

### 4.5 Write path: zero unauthorized writes after commit `[R1]`

Spec §6.6 and I.2-6 require zero unauthorized writes after the revocation's authoritative commit. A share revoke commits in the resources domain, but an `api` process may keep allowing writes until the projection applies it. Rev 2 closes that window in two ways, depending on where the write lands and where the revocation was committed. What "after commit" means for writes that land in another domain than the revocation was decided by the owner (`N3`, 2026-12-16) as the measurement rule below.

**Same-domain fence (resource-sourced revocations).** Share revoke, role downgrade, inheritance break, move out and trash all commit in the resources domain, and every protected write to resources (create, rename, move, trash, restore, share, link share, inheritance change) is a resources-domain transaction. Inside that transaction, before its effect:
1. Read the target and its ancestor chain hop by hop with `SELECT … FOR SHARE`, one statement per hop so each hop reads the latest committed row after locking, up to the first inheritance break used by the decision and never more than 256 hops (H.5).
2. Compare each row's `(parent_id, acl_version, generation, inherit, state)` with the decision's dependency set (§4.2). For a move, do this for the source chain and the destination chain.
3. If anything differs, abort the transaction, wait for the projection to reach the resources heads read in step 1 (up to the wait budget), decide again, and retry once. If it still differs or the wait runs out, return `unavailable` with `projection_behind`.

Every resource-sourced revocation updates one of those rows (it bumps `acl_version`, changes `parent_id` or `inherit`, or changes `state`), so it takes an exclusive lock on a row the write holds shared. Either the revocation commits first and the write sees the new values and aborts, or the write commits first, before the revocation. No write can commit after a resource-sourced revocation on a stale decision.

**Decision-time head wait (identity-sourced revocations).** Membership removal, user disable and session revoke commit in the identity domain, and a resources transaction cannot lock identity rows (App. C rule C1). So every write decision:
1. reads the tenant's identity source heads (`outbox_counters`, one indexed read bounded by the identity outbox partition count);
2. waits until the projection has applied those heads (up to the wait budget), else returns `unavailable` with `projection_behind`;
3. then decides, and carries the heads it waited for in its dependency set.

Any identity revocation committed before step 1 is therefore in the decision. A revocation that commits after step 1 but before the write commits is the remaining cross-domain window. It is bounded because a write transaction must commit within the write deadline D_w of its decision, or abort and decide again. D_w defaults to 1 s and is always < S (§11).

**Writes that land in identity** (the admin API, §8.6) are authorized by tuples on `core.tenant` in the resources domain, so they use the same head wait against the resources heads of the `core.tenant` resource's outbox partition, with the same D_w bound.

**Measurement.** The gate (§13) counts an unauthorized write as any write that commits after a revocation's commit and whose decision did not include that revocation. For same-domain cases the target is zero, with no exception. For cross-domain cases the target is zero writes whose decision started after the commit, plus the D_w window recorded separately (`N3`, decided 2026-12-16).

## 5. Sharing (§6.5)

### 5.1 Shares

- One sharing service, used by every type through the share-role mapping in its schema (§6.2).
- A share grants Viewer, Commenter, Editor, Manager or Owner on a resource to a user, group or existing guest user. It writes the `shares` row, the tuples and the `acl_version` bump in one resources-domain transaction with a journal entry and an outbox event, behind the §4.5 fence.
- Inheritance: sharing a container shares its subtree. Breaking inheritance sets `inherit = false` on the resource, bumps `acl_version` and is shown in the UI.
- Guests (5.1-1): users with `kind = guest` from M1. Guests cannot create spaces or link shares, get no personal space, and see in the directory only people they share resources with (`OQ-M2-13`, decided 2026-12-16). How an external person who has no account becomes a guest (invitation flow) is a rev 3 item (`[R15]`, §16); until then the share endpoint accepts only existing principals.
- Sharing outside the tenant obeys tenant policy and requires fresh authentication within the step-up window (§5.5, M1 §2.3). Policy values in M2 are `allow` and `deny`; `require_admin_approval` arrives in M4 with its approval queue and audit (`OQ-M2-14`, decided 2026-12-16).
- Share notifications (§9.7) are emitted as outbox events; delivery arrives with the notification service.
- Expiry of shares and links runs as a reconciler that revokes and emits the same revocation event as a manual revoke.

### 5.2 Link shares `[R16]`

- Token format: `ls1.<tenant_id base64url>.<128-bit random base64url>`, from the OS CSPRNG. The server stores SHA-256 of the whole string. As with M1's `rt1` tokens (M1 §3 `[R8]`), the tenant segment only selects the partition for the lookup `(tenant_id, token_hash)`; it is not trusted, because a changed tenant segment changes the hash and finds nothing.
- Opening at `/s/{token}` (§14.1) calls `POST /api/v2/link-shares/open` (§8.4), which yields a temporary principal `link:<share_id>` with the share's role. After the first open the server issues a short-lived access token for that principal, with no refresh token. Link passwords are checked against an Argon2id verifier kept server-side, and attempts are rate-limited (`OQ-M2-12`, decided 2026-12-16). Token lifetime and attempt limits are recorded with the policy ranges at freeze.

## 6. Listings and cursors (§19.3)

- Live listings only. Snapshot listings (19.3-6) are M3; the cursor keeps a snapshot-ID field that M2 always leaves empty.
- Each page reads at its own read time (READ COMMITTED) and continues strictly after the cursor's `(sort_key, entry_id)`. Guarantees are those of §19.3 exactly (19.3-4).
- Every entry is permission-filtered through the ADS before it is returned. Entries the caller cannot view are skipped silently; the page may then be short, and `next_cursor` is still returned. Each page stops at the scan budget even if it holds no entries, and returns a cursor (`[R19]`).
- The folder itself: renamed or moved, the listing continues; trashed or purged, the next page returns `resource_trashed` or `not_found`; lost view: §19.3 says `permission_denied`, but App. D.3 says a caller without view gets `not_found`. `not_found` wins (`OQ-M2-15`, decided 2026-12-16); the erratum to §19.3 is filed at freeze (§15.4).
- Cursor (HMAC, 6.4-15): tenant_id, principal, folder ID, sort order, last sort key, last entry ID, filters, snapshot ID (empty), authorization snapshot handle or context, schema version, expiry. No bucket layout. HMAC key `listing-cursor` from the KMS, versioned; how it is generated and rotated with the M0 KMS trait is a rev 3 item (`[R25]`, §16). Page size is 100 by default, range 1–1000; cursor expiry and the bucketing threshold range are set from measurement (`OQ-M2-16`, decided 2026-12-16).
- Cursor rejection `[R4]`: an HMAC failure or a malformed cursor is `invalid_request` with `cursor_invalid`. A cursor that verifies but names another tenant, another principal or another folder than the request is `not_found`. An expired cursor of the same tenant, principal and folder is `invalid_request` with `cursor_invalid`; the client starts the listing again.
- Bucketing (19.3-1): B = 1 below the threshold (default 100,000 entries). Above it the rebucket saga (§7.6) moves entries online in batches into B_new buckets, a few times the tablet count of `folder_entries` (§1.3); listings merge B sorted streams, and during a rebucket they merge the streams of both layouts (each entry is in exactly one row at any time).

## 7. Lifecycle and moves (App. F.1)

### 7.1 States

- States: `creating`, `active`, `trashed`, `purging`, `purged`. Transitions not listed in F.1 are rejected with `conflict` and `invalid_transition`.

### 7.2 Creation (F.1-1, F.1-2)

- Every resource, spaces included, is created through the resource-creation saga (§7.6), even though its steps are all in the resources domain in M2, so M3's object-backed creation uses the same path. `creating` rows are invisible to listings, lookup and check. Compensation goes to `purged`.
- Depth: creating under parent p requires depth(p) + 1 ≤ 256, where depth(p) comes from the ancestor walk of §4.5. A breach is `invalid_request` with `depth_limit`.

### 7.3 Trash and restore

- Trash (F.1-3, F.1-7): `active → trashed` when the caller is authorized and no lock applies. Trashing a folder marks only the folder; descendants keep their state and are hidden through the trashed ancestor. Trash is a revocation source (narrows visibility). Trashing under a lock returns `locked` (423) `[R26]`.
- Restore (F.1-4): `trashed → active` when the parent is active, or to a new parent given in the request. Restoring to a new parent runs the §7.4 move checks.
- Purge (F.1-5, F.1-6) is M3, with objects. M2 records trash retention (policy default 30 days) but runs no purge.

### 7.4 Moves `[R7]`

Moves and renames never change state (F.1-8). Move needs permission on source and destination (4.3-8); cross-space moves need both spaces' types and policies to allow it.

A move of resource x under destination d is one resources-domain transaction (READ COMMITTED):
1. Lock x with `SELECT … FOR UPDATE` and check its expected version and state.
2. Walk d's ancestor chain hop by hop with `SELECT … FOR SHARE`, one statement per hop, from d up to its space root, at most 256 hops. If x is d or appears on the chain, reject with `invalid_request` and `move_cycle`. This walk is also the §4.5 fence for the destination.
3. Depth: let depth(d) be the chain length and h = x's `container_height`. Require depth(d) + 1 + h + 1 ≤ 256 for a container x (the last +1 allows a leaf under its deepest container) and depth(d) + 1 ≤ 256 for a leaf. A breach is `invalid_request` with `depth_limit`.
4. Write x's new parent, the folder entries, the journal entry and the outbox event, and raise `container_height` on d's chain where step 3 shows it is now too low (see below).

Why concurrent moves cannot form a cycle: two moves that would together create a cycle (A under B and B under A, or longer chains through ancestors) each find the other's locked row on their own destination chain, because the moved resource of one is an ancestor of the other's destination before either commits. The shared lock in step 2 then conflicts with the exclusive lock in step 1, so one transaction gets a serialization or deadlock error and is retried by the M0 §5 retry, and the retry sees the committed move and rejects the cycle. The same argument holds for any number of concurrent moves, because each move's chain contains the next move's resource.

**How subtree height is known.** Each container row keeps `container_height`, an upper bound on the depth of containers below it (0 when it has no child containers).
- When a container is created at depth k under parent p, and when a container subtree is moved in, each ancestor whose `container_height` is lower than its distance to the new deepest container is raised, walking up from p and stopping at the first ancestor that is already high enough. This writes ancestors only when the tree gets deeper below them.
- It never decreases on move-out or trash, so it may overstate. That can only make a move be refused too early, never let the tree exceed 256. A background job may recompute exact heights for a subtree in batches (rev 3, with the reconcilers).
- This mechanism is a proposal for TL and QA review (§16).

### 7.6 Sagas `[R6]`

Spec §18.4 requires each saga's trigger, idempotency scope, participating domains, pivot, compensations, forward recovery, unknown-result behaviour, retention, user-visible intermediate states and fault-injection tests before implementation. All M2 sagas use the M0 §5.4 framework: the operation record is in the operations domain, every step is one local transaction plus outbox, and step receipts make delivery idempotent. Saga records are kept for at least the idempotency window (24 h) and the recovery window, whichever is longer.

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

First administrator: for new tenants, completing a first-admin setup link (M1, J.4 step 4) writes the `admin` tuple on `core.tenant` through the same pattern (trigger: a new additive identity event, `identity.setup_link.completed`, review item for the TL, §16; pivot: the resources tuple write). For M1 tenants, `cs admin tenant grant-admin <user>` writes the tuple (`OQ-M2-18`, decided 2026-12-16).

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

#### 7.6.4 Bulk move (`resources.bulk_move`)

| Field | Specification |
|---|---|
| Trigger | `POST /bulk/move` |
| Idempotency scope | `(tenant, principal, Idempotency-Key)` |
| Domains | operations (record), resources |
| Steps | **P plan** (resources, pivot): check `create_child` on the destination and write the item list and empty per-item results to `bulk_operations`. **B1…Bn** (resources): each batch of up to 100 items runs one §7.4 move transaction per item (with its own fence, cycle and depth check) and records each item's result in `bulk_operations` in the same transaction |
| Pivot | P. The business operation is "move each listed item"; items move independently, so partial success is the defined result |
| Compensation | None after P. Before P nothing is written |
| Forward recovery | Continue from the first batch without a result. Items whose move fails (`not_found`, `permission_denied`, `move_cycle`, `depth_limit`, `resource_trashed`) are recorded as failed and skipped |
| Unknown result | Read the saga record and `bulk_operations` progress |
| User-visible states | Items appear in the destination batch by batch; `Operation.progress` shows `{done, total}`; `Operation.result` lists per-item outcomes |
| Fault injection | Crash or lost ack after P and after each batch; duplicate batch delivery; an item moved or trashed by someone else between batches |

Imports (§19.3) create object-backed resources and arrive in M3 with the same pattern.

#### 7.6.5 Rebucket (`resources.rebucket`)

| Field | Specification |
|---|---|
| Trigger | The folder size estimate (`folder_size_counters`) crosses the bucketing threshold; a background task in the control role starts it. Write-rate triggers (4.3-3) are a rev 3 item (`[R23]`, §16) |
| Idempotency scope | `rebucket:<tenant_id>:<parent_id>:<B_new>` |
| Domains | operations (record), resources |
| Steps | **P switch** (resources, pivot): set `folder_layout` to dual layout (`B_old`, `B_new`), with `B_new` a few times the tablet count of `folder_entries` (§1.3). From then on, inserts go to the new layout and listings merge both. **M1…Mn** (resources): each batch moves up to 1,000 entries from old buckets to new buckets, deleting and inserting each entry in one transaction. **F finish** (resources): when no entry is left in the old layout, set `B = B_new` and clear the dual state |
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
- Writes that change authorization return the consistency context (§3.4). Reads marked **ctx** accept `Cs-Consistency-Token` and honour it (§4.2); reads marked **eventual** ignore it.
- Writes that change a resource take `If-Match: <version>` and return `precondition_failed` (412) on a mismatch.
- **Step-up** marks endpoints that need authentication within the step-up window (§5.5, M1 §2.3). Without it they return `unauthenticated` with `step_up_required`.
- Saga responses follow §18.4: `201` when the saga completed within the request deadline, `202` with `{operation_id, state: "accepted" | "committed"}` otherwise. `GET /api/v2/operations/{id}` reports the outcome.
- **Common errors** on every authenticated endpoint, not repeated in the table: `unauthenticated`, `rate_limited`, `unavailable` (with `revocation_stale` or `projection_behind`), `internal`, `timeout`. On every write: `idempotency_mismatch`, `outcome_unknown`. On every endpoint taking a body or query: `invalid_request`.
- Existence hiding applies to every row (§9.1): where the table lists `permission_denied`, a caller who cannot view the resource gets `not_found` instead.

### 8.2 Types

Field names are JSON. `id` fields are UUID text (M0 §1). Timestamps are RFC 3339 UTC strings set by the server.

| Type | Fields |
|---|---|
| `Resource` | `id`, `urn`, `type`, `name`, `parent_id` (null for spaces), `space_id`, `state`, `owner_id`, `created_at`, `modified_at`, `version`, `inherit`, `trashed_at` (null unless trashed), `capabilities` (list of permissions the caller holds, for action enablement) |
| `Space` | `Resource` fields plus `kind` (`personal` \| `shared`) |
| `Page<T>` | `items: T[]`, `next_cursor: string \| null` |
| `Subject` | `{kind: "user" \| "group", id}`; a guest is a `user` whose directory entry has `kind: "guest"` |
| `Share` | `id`, `resource_id`, `subject: Subject`, `role` (`viewer` \| `commenter` \| `editor` \| `manager` \| `owner`), `shared_by`, `message` (nullable), `expires_at` (nullable), `created_at`, `state` |
| `LinkShare` | `id`, `resource_id`, `role`, `audience` (`tenant` \| `anyone`), `has_password`, `expires_at` (nullable), `created_at`, `state`. The token itself is returned only once, at creation |
| `Operation` | `id`, `type`, `state` (`accepted` \| `committed` \| `completed` \| `failed`), `result` (the endpoint's success body, or a problem), `progress` (`{done, total}` for bulk operations) |
| `DirectoryUser` | `id`, `login`, `display_name` (nullable), `kind` (`member` \| `guest`) |
| `DirectoryGroup` | `id`, `name` |
| `AdminUser` | `DirectoryUser` fields plus `state`, `email` (nullable), `email_verified` |
| `CheckItem` | request `{resource_id, permission}`; result adds `allowed: bool` |

Names: 1–255 Unicode scalar values after NFC normalization, no control characters, no leading or trailing white space. `sort_key` is the case-folded NFC name. Sibling names need not be unique: duplicates are allowed, as the spec permits (`N4`, decided 2026-12-16).

### 8.3 Spaces, resources and listings

| Method and path | Request | Success | Permission | Flags | Specific errors |
|---|---|---|---|---|---|
| `GET /spaces` | `?cursor&page_size` | `200 Page<Space>` (caller's personal space and shared spaces they can view) | view, per item | ctx | — |
| `POST /spaces` | `{name}` (kind `shared`) | `201 Space` or `202 Operation`; ctx out | `create_space` on `core.tenant` | saga | `permission_denied` |
| `GET /resources/{id}` | — | `200 Resource` | `view` | ctx | `not_found`, `resource_trashed` |
| `POST /resources` | `{parent_id, type, name}` | `201 Resource` or `202 Operation`; ctx out | `create_child` on parent | saga | `not_found`, `permission_denied`, `resource_trashed`, `depth_limit`, `invalid_request` (type not accepted by parent) |
| `PATCH /resources/{id}` | `{name}`, `If-Match` | `200 Resource` | `edit` | — | `not_found`, `permission_denied`, `resource_trashed`, `precondition_failed` |
| `POST /resources/{id}/move` | `{parent_id}`, `If-Match` | `200 Resource`; ctx out | `move` on the resource and `create_child` on the destination | — | `not_found`, `permission_denied`, `resource_trashed`, `precondition_failed`, `move_cycle`, `depth_limit`, `invalid_request` (type or cross-space policy) |
| `POST /resources/{id}/trash` | `If-Match` | `200 Resource`; ctx out | `trash` | — | `not_found`, `permission_denied`, `resource_trashed`, `precondition_failed`, `locked`, `invalid_transition` |
| `POST /resources/{id}/restore` | `{parent_id?}` | `200 Resource`; ctx out | `trash` on the resource; `create_child` on a new parent | — | `not_found`, `permission_denied`, `invalid_transition`, `resource_trashed` (parent trashed, no new parent given), `move_cycle`, `depth_limit` |
| `GET /resources/{id}/children` | `?order=name\|modified&direction&cursor&page_size` | `200 Page<Resource>` | `view` on the folder; each item filtered by `view` | ctx | `not_found`, `resource_trashed`, `cursor_invalid` |
| `GET /trash` | `?cursor&page_size` | `200 Page<Resource>` (resources the caller trashed and can still restore) | `trash`, per item | eventual | `cursor_invalid` |
| `POST /bulk/move` | `{items: id[] (1–1000), parent_id}` | `202 Operation` | per item as move | saga | `not_found` (destination), `permission_denied` (destination). Per-item failures are reported in `Operation.result`, not as the response |
| `GET /operations/{id}` | — | `200 Operation` | the operation's actor | eventual | `not_found` |

### 8.4 Sharing and check

| Method and path | Request | Success | Permission | Flags | Specific errors |
|---|---|---|---|---|---|
| `GET /resources/{id}/shares` | `?cursor&page_size` | `200 Page<Share>` | `view_shares` | ctx | `not_found` |
| `POST /resources/{id}/shares` | `{subject, role, message?, expires_at?}` | `201 Share`; ctx out | `share` (Owner role also needs `own`) | step-up when the subject is a guest | `not_found` (resource or subject), `permission_denied`, `resource_trashed`, `external_sharing_disabled` |
| `PATCH /resources/{id}/shares/{share_id}` | `{role}` | `200 Share`; ctx out | `share` | — | `not_found`, `permission_denied` |
| `DELETE /resources/{id}/shares/{share_id}` | — | `200 {consistency_token}` | `share` | — | `not_found`, `permission_denied` |
| `PUT /resources/{id}/inheritance` | `{inherit: bool}`, `If-Match` | `200 Resource`; ctx out | `manage_inheritance` | — | `not_found`, `permission_denied`, `precondition_failed` |
| `GET /resources/{id}/link-shares` | — (bounded per resource, not paginated) | `200 {items: LinkShare[]}` | `share` | ctx | `not_found`, `permission_denied` |
| `POST /resources/{id}/link-shares` | `{role (viewer\|commenter\|editor), audience, password?, expires_at?}` | `201 {link_share: LinkShare, token, url}`; ctx out | `share` | step-up when audience = `anyone` | `not_found`, `permission_denied`, `link_sharing_disabled` |
| `DELETE /resources/{id}/link-shares/{link_share_id}` | — | `200 {consistency_token}` | `share` | — | `not_found`, `permission_denied` |
| `POST /link-shares/open` | `{token, password?}` | `200 {resource: Resource, access_token, expires_at}` (short-lived, no refresh token, §5.2) | **public**; rate-limited per source | — | `not_found` (unknown, revoked, expired or altered token; the same response for all), `unauthenticated` with `link_password_required` or wrong password, `rate_limited` |
| `POST /authz/check` | `{checks: CheckItem[] (1–50)}` | `200 {results: CheckItem[]}` | none beyond authentication; a resource the caller cannot view is `allowed: false`, never an error | ctx | — |

### 8.5 Directory (5.7-1)

| Method and path | Request | Success | Permission | Flags |
|---|---|---|---|---|
| `GET /directory/users` | `?q&cursor&page_size` | `200 Page<DirectoryUser>` | tenant member; guests see only people they share resources with (`OQ-M2-13`) | eventual |
| `GET /directory/groups` | `?q&cursor&page_size` | `200 Page<DirectoryGroup>` | tenant member; guests get an empty page | eventual |

Profile fields come from M1. Presence is reserved for M6 realtime.

### 8.6 Admin API (M1 §0, §6.8) `[R13]`

All admin endpoints are authorized by tuples on the tenant's `core.tenant` resource. Reads need `admin_read` (granted to the `admin` and `auditor` relations); writes need `admin_write` (the `admin` relation) and **step-up**. The handlers call the same identity-domain functions as the `cs admin` CLI, one identity transaction each, with the same outbox events, behind the §4.5 head wait.

| Method and path | Request | Success | Specific errors |
|---|---|---|---|
| `GET /admin/users` | `?q&kind&cursor&page_size` | `200 Page<AdminUser>` | — |
| `POST /admin/users` | `{login, display_name?, kind}` | `201 AdminUser` (state `invited`) | `conflict` (login exists) |
| `GET /admin/users/{id}` | — | `200 AdminUser` | `not_found` |
| `PATCH /admin/users/{id}` | `{display_name?, state? (active\|disabled), email?, email_verified?}`, `If-Match` | `200 AdminUser` | `not_found`, `precondition_failed`, `invalid_transition` |
| `POST /admin/users/{id}/setup-link` | — | `201 {token, expires_at}` (shown once) | `not_found`, `invalid_transition` |
| `POST /admin/users/{id}/recovery` | — | `201 {token, available_at}` (shown once) | `not_found` |
| `GET /admin/groups` | `?q&cursor&page_size` | `200 Page<DirectoryGroup>` | — |
| `POST /admin/groups` | `{name}` | `201 DirectoryGroup` | `conflict` (name exists) |
| `GET /admin/groups/{id}/members` | `?cursor&page_size` | `200 Page<Subject>` | `not_found` |
| `PUT /admin/groups/{id}/members/{member_id}` | `{kind: user \| group}` | `204`; ctx out | `not_found`, `group_cycle`, `group_complexity_limit` |
| `DELETE /admin/groups/{id}/members/{member_id}` | — | `200 {consistency_token}` | `not_found` |
| `GET /admin/roles` | — | `200 {items: [{role: admin \| auditor, subject}]}` | — |
| `PUT /admin/roles/{role}/members/{subject_id}` | `{kind: user \| group}` | `204`; ctx out | `not_found` |
| `DELETE /admin/roles/{role}/members/{subject_id}` | — | `200 {consistency_token}` | `not_found`, `conflict` (would remove the last admin) |
| `GET /admin/policy` | — | `200 {external_sharing, link_sharing, …}` | — |
| `PATCH /admin/policy` | changed policy fields, `If-Match` | `200` policy | `invalid_request` (outside the C13 range), `precondition_failed` |

Disabling a user (`PATCH … state: disabled`) needs a new identity function, `disable_user`, which writes the `identity.user.disabled` event M1 already lists; M1 has no such function yet (review item for the TL, §16).

### 8.7 Permissions used by the endpoints

The endpoints use these permission names. Each type's schema maps the standard roles onto them (§6.2). The mapping below is the **proposed default** for `drive.folder`, `drive.file` and `core.space`; writing out the full `core.space` and `core.tenant` schemas is a rev 3 item (`[R14]`, §16).

| Permission | Viewer | Commenter | Editor | Manager | Owner |
|---|---|---|---|---|---|
| `view` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `view_shares` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `comment` | | ✓ | ✓ | ✓ | ✓ |
| `edit`, `create_child` | | | ✓ | ✓ | ✓ |
| `move`, `trash` | | | | ✓ | ✓ |
| `share`, `manage_inheritance` | | | | ✓ | ✓ |
| `own` | | | | | ✓ |

On `core.tenant`: `create_space` (tenant members, not guests, `OQ-M2-13`), `admin_read` (`admin`, `auditor`), `admin_write` (`admin`).

### 8.8 OpenAPI (3.4-1) `[R5]`

- At freeze the TL writes `docs/contracts/openapi/m2.yaml` (OpenAPI 3.1) from §8.2–§8.7, together with the M1 surface (M1 has no frozen document yet). It is frozen with this contract (M0 §7, plan §1.2).
- CI generates the document from the route definitions and fails on any difference from the frozen file: routes, methods, schemas, flags and the per-endpoint error codes.
- The document is served at `GET /api/v2/openapi.json`, without authentication and with no tenant data (`OQ-M2-17`, decided 2026-12-16).

### 8.9 The `av` claim (5.5-2)

M1 reserved `av`. M2 defines it as the authorization epoch pair `(global, tenant)` at issuance (§2.6). An access token whose `av` is below the current epochs is refused with `unauthenticated`, so the client refreshes once (D.2) and receives a token at the new epochs. `av` carries only the epochs; per-group membership versions do not fit a bounded token and are enforced through the feed instead (`OQ-M2-19`, decided 2026-12-16). A small M1 revision aligns M1's wording (§15.4).

### 8.10 Metrics and rate limits

- Authorization metrics (25.2-4): check latency, cache hit ratio, read-throughs to the authz database, revocation lag per consumer (delivery, application, denial separately), token and context rejections by reason, projection lag per source partition, heartbeat age, fence aborts and head waits on the write path.
- Rate limits (A.3-3) use the M1 limiter: per caller and per tenant on writes and listings, and per source on `POST /link-shares/open` so link tokens cannot be guessed at speed. Limit values are set from measurement and recorded with the other policy ranges at freeze (`OQ-M2-16`).
- Quotas (A.3-3) have nothing to count until objects exist (M3).

## 9. Errors and existence hiding

### 9.1 Existence hiding (D.3-1)

- If the caller lacks view on a resource, every error about it is `not_found`, including errors about its descendants and its shares.
- `permission_denied` only when the caller can view but not perform the operation.
- Enumeration timing: `not_found` for a hidden resource must not be measurably slower or faster than for a missing one. The gate measures this with a method QA proposes and the owner approves before the gate (`OQ-M2-20`, decided 2026-12-16).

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
| `invalid_transition` | `conflict` | lifecycle transition not in F.1 |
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

The owner accepted these on 2026-12-16 (§15). Values marked "from measurement" are set from M2 measurements on the dev host and recorded, with their ranges, in the erratum C13 table at freeze (§15.4). Nothing here is normative until that freeze.

| Policy | Default | Range | Decision |
|---|---|---|---|
| Revocation staleness S | 2 s | 1–30 s | approved earlier (C13) |
| Group nesting depth / closure size | 32 / 10,000 | 4–64 / 1,000–100,000 | approved earlier (C13) |
| Heartbeat interval h | 250 ms | 100–500 ms | `OQ-M2-8` |
| Consumer poll interval q | 100 ms | 50–500 ms | `OQ-M2-8` |
| Tenant sampling interval H / projection lag bound L_p | 100 ms / S/2 | H + L_p ≤ S − q (§2.5) | `OQ-M2-8` |
| Sequencer takeover delay T_t | derived: h + q + 100 ms | constrained by §2.3 | `OQ-M2-7` |
| Heartbeat publish budget p | 200 ms | constrained by §2.3 | `OQ-M2-7` |
| Write deadline D_w | 1 s | < S | `N3` |
| Feed partitions P | 64 | fixed in M2; changing it is an epoch-fenced operation | `OQ-M2-6` |
| Folder size sub-rows K | picked by the TL | picked by the TL | `OQ-M2-4` |
| Journal shards J | 64 (§19.1) | from measurement | `OQ-M2-16` |
| Folder bucketing threshold | 100,000 (§19.3) | from measurement | `OQ-M2-16` |
| Bucket count B for a bucketed folder | a few times the `folder_entries` tablet count (§1.3) | from measurement | `OQ-M2-16` |
| `folder_entries` presplit tablet count (table and each sort-order index) | picked by the TL | picked by the TL | `N1`, §1.3 |
| Listing page size | 100 | 1–1000 | `OQ-M2-16` |
| Listing scan budget per page | from measurement | from measurement | `OQ-M2-16` |
| Cursor lifetime | from measurement | from measurement | `OQ-M2-16` |
| Rate limits (writes, listings, link open) | from measurement | from measurement | `OQ-M2-16` |
| Consistency-context lifetime, inline limit | from measurement | within M0 caps | `OQ-M2-10`, `OQ-M2-11` |
| Projection wait budget | from measurement | ≤ S | `OQ-M2-11` |
| Link-share access-token lifetime, password attempt limit | from measurement | from measurement | `OQ-M2-12` |
| Trash retention | 30 days (§4.4) | from measurement | `OQ-M2-16` |
| External sharing / link sharing (tenant) | per tenant | `allow`, `deny` (`require_admin_approval` in M4) | `OQ-M2-14` |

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
| L.6-4 | Unbounded clock uncertainty and large transfers; M2 tests the API part only | M3, M8 |
| 2.2-2 | All roles on one node; M2 adds only partial `control` | M8 |
| 6.6-18 | The propagation SLO can be measured on one server; the multi-node bound (network between control and api) only on a cluster | M8 re-measure |
| 26-6 (new) | R2 evidence for cross-cluster placement and recovery | M8 / M9 |

Splitting these rows in the matrix, as the matrix convention asks, happens at freeze (`[R22]`, §16).

Single-server facts that do not change any requirement: the dev host runs R=1 under `--dev` (OQ-11), and `control` and `api` share a process there. Neither is assumed by the protocol. The single active writer (§2.3) is a throughput limit of M2, not a placement assumption: it can run on any control machine, and M8 may split it by partition group.

## 13. M2 gate additions

From plan §5, made concrete:
- Cross-tenant suite (L.5 subset): every M2 endpoint, cursor, consistency context and snapshot handle presented with another tenant's IDs returns `not_found` or `permission_denied`, never data and never `invalid_request` after verification (§3.3, §6).
- Existence hiding: every endpoint with a hidden resource returns `not_found`; timing difference within the `OQ-M2-20` bound.
- Revocation bound: for each revocation type (share revoke, role downgrade, inheritance break, move out, trash, group membership removal, user disable, session revoke), the time from authoritative commit to first denial is measured over at least the sample size QA sets, with delivery, application and denial recorded separately. Pass: 99% within 2 s, 100% within S, and unauthorized writes as defined in §4.5 (zero for resource-sourced revocations; for identity-sourced ones zero decided after the commit, with the D_w window recorded separately, `N3`).
- Stale fail-closed: stop the heartbeat, inject a feed gap, regress the epoch, lower `writer_generation`, and kill the projection updater while the heartbeat publisher keeps running; every affected protected request returns `unavailable` within S and `/readyz` fails for feed staleness.
- Sequencer takeover: run two `control` processes, kill the writer; no sequence gap or duplicate, the old writer's late writes are refused by the fence, and no consumer turns stale for any configuration `check-config` accepts.
- Listing guarantees: the §19.3 property test (concurrent creates, renames, moves, trashes during pagination) with every stable entry exactly once, including during a rebucket.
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
8. Corrupt one projection row: the reconciler finds it and alerts; delete one journal record: the contiguity checker alerts (reconcilers in rev 3).
9. Admin write without step-up: refused (§8.6).
10. Link share token with its tenant segment changed: `not_found`; repeated wrong link passwords: rate-limited (§5.2).
11. Trash a resource under a lock: `locked` (§7.3).
12. A permission-filtered listing over a folder where the caller can see almost nothing: each page stops at the scan budget and returns a cursor (§6).
13. A guest tries to create a space, make a link share, or list directory users outside their collaborators: refused (`OQ-M2-13`).

## 14. Row coverage

Every M2 row in `docs/traceability.md` maps to a section here. QA checks this table against the matrix before freeze.

| Rows | Section |
|---|---|
| 4.1-1, 4.1-3, 4.1-5, 4.3-1, 4.3-2, 4.3-3, 4.3-5, 18.3-3, 19.1-1, 19.1-2, 19.1-4, 19.1-5, 19.1-6, E-7, 26-3 | §1.1, §1.3 |
| 6.1-4, 6.1-5, 6.1-6, 6.4-2, C.3-5, C.3-7 | §1.2, §2.1, §2.7 |
| 6.6-1 … 6.6-8, 6.6-12, 6.6-16, 6.4-5, 6.4-6, C.3-6, B-12, I.2-5, I.3-2, 2.6-12 | §2 |
| 2.6-8, 6.4-3, 6.4-8, 6.4-9, 6.4-16, C.2-7, D.1-11, 26-6 (new) | §3 |
| 2.4-2, 6.1-1, 6.1-2, 6.1-7, 6.2-1, 6.2-2, 6.3-1, 6.3-2, 6.3-3, 6.4-1, 6.4-4, 6.4-7, 6.4-10, 6.4-11, 8.2-2, 18.5-1, I.2-6 | §4 |
| 6.5-1 … 6.5-5, 5.1-1, 15.2-3 | §5 |
| 4.3-4, 4.3-6, 6.4-15, 19.3-1 … 19.3-5, 19.3-7 | §6 |
| 4.3-8, 4.4-1, F.1-1 … F.1-4, F.1-7, F.1-8, 19.3-3, 18.4-14 | §7 |
| 3.4-1, 5.5-2, 5.7-1, 6.8-1, 6.8-2, 15.2-1, 25.2-4, A.3-3 | §8 |
| D.3-1, A.3-3 | §9 |
| 3.5-1, 14.1-1, 14.1-2, 14.3-2, WEB.14.1-1 | §10 |
| 4.6-1 | §1.1 (outbox events) |
| H.2-1 … H.2-4, H.2-10, L.5-1, L.5-2, L.6-4, A.3-4, 2.2-2, 6.6-18, I.2-6 | §12, §13 |

The 6.6 rows not listed (6.6-9 … 6.6-11, 6.6-13 … 6.6-15, 6.6-17) are already assigned to M3, M6 and M7 in the matrix; they cover storage, realtime, search and sync enforcement, which reuse the §2 protocol. 18.4-14 is an M0 row (tested for the framework); §7.6 adds the per-saga specifications it requires for M2's sagas.

## 15. Owner decisions (2026-12-16)

26 points: the 21 from rev 1 and N1–N5 from the QA review. The owner accepted the recommended option for all of them on 2026-12-16 (in the project conversation, in three batches). The column "Decision" is the accepted option. One decision keeps a condition (OQ-M2-20, §15.4); N1's condition is met.

### 15.1 Freeze and first slices

| ID | Question | Decision |
|---|---|---|
| OQ-M2-1 | How M2 amends the frozen M0 contract (partial `control` role, new signing keys, KMS use) | An M0 rev 7 changelog entry approved by owner and TL |
| OQ-M2-2 | May the projection updater read the identity and resources outboxes directly before the M4 relay? | Yes, read-only, with a database user limited to `SELECT` on `outbox` and `outbox_counters` |
| OQ-M2-3 | Container types before plugins (§0.6) | A: seed Drive's types as `core-preview` |
| OQ-M2-4 | Folder size estimate without a hot counter | K sub-rows summed on read; TL picks K |
| OQ-M2-5 | Per-tenant revocation sequence (§6.6) | Allow, off the user write path, with the `N2` exemption |
| OQ-M2-6 | Number of feed partitions P | 64, matching journal shards J |
| OQ-M2-7 | Sequencer takeover delay | Derived from the §2.3 inequality (default h + q + 100 ms), not S/2 |
| OQ-M2-8 | Heartbeat, poll and tenant-sampling intervals | Heartbeat 250 ms (100–500), poll 100 ms (50–500), sampling 100 ms with L_p = S/2; all checked by `check-config` |
| OQ-M2-9 | What bumps the epochs; what happens to authz state on a restore | Schema change bumps the global epoch; a tenant restore bumps the tenant epoch and rebuilds that tenant's projection; decided together with `N5` |
| OQ-M2-10 | How consistency contexts travel (R2) | Hybrid, with a provisional inline limit confirmed by M2 measurements |
| OQ-M2-11 | Context lifetime and projection wait budget | Provisional values from measurement; wait budget ≤ S |
| N1 | Erratum for the folder-entry key (§1.3) | Key `((tenant_id, parent_id, bucket) HASH, …)`, after the TL confirms tablet placement on the dev cluster |
| N2 | Exemption for counters keyed by tenant alone or cluster-wide (§1.2) | A written exemption for the revocation tenant and partition counters and the folder-size sub-rows, added to App. E's counter list |
| N3 | What "zero unauthorized writes after commit" means (§4.5) | Literal zero for resource-sourced revocations (fence); for identity-sourced ones, zero writes decided after the commit, plus a D_w-bounded window recorded separately |
| N4 | Must sibling names be unique? | No: duplicates allowed, as the spec permits, so `name_exists` and an extra cross-bucket index are not needed |
| N5 | Per-tenant or global authz epoch | Both, as the spec names both (§2.6): restore of one tenant bumps only its epoch |

### 15.2 Sharing and guests

| ID | Question | Decision |
|---|---|---|
| OQ-M2-12 | Link-share access tokens and link passwords | Short-lived access token for `link:<share_id>` after the first open, no refresh token; Argon2id password verifier kept server-side; rate limits on password attempts |
| OQ-M2-13 | Guest limits | No space creation, no link shares, no personal space; directory shows only people they share resources with |
| OQ-M2-14 | External and link sharing policy values | `allow` and `deny` in M2; `require_admin_approval` in M4 with its approval queue and audit |
| OQ-M2-15 | §19.3 `permission_denied` vs D.3 `not_found` for a folder whose view was revoked mid-listing | `not_found`, recorded as an erratum. (Cross-tenant cursors and contexts are already `not_found` by L.5, §3.3 and §6.) |
| OQ-M2-16 | J, bucketing threshold, page size, scan budget, cursor lifetime, trash retention, rate-limit values | Page size 100 (1–1000), trash retention 30 days, the rest from measurement; ranges added to the C13 table by erratum |

### 15.3 API and identity edges

| ID | Question | Decision |
|---|---|---|
| OQ-M2-17 | Where the OpenAPI document is served | `/api/v2/openapi.json`, unauthenticated, no tenant data, inside `/api/v2/` like every other route |
| OQ-M2-18 | Admin bootstrap for M1 tenants | Reconcilers create `core.tenant` and personal spaces for existing tenants and users (§7.6); `cs admin tenant grant-admin` writes the first admin tuple |
| OQ-M2-19 | `av` carries only the epochs | Yes, and a small M1 revision aligns M1's "authz epochs and membership versions" wording |
| OQ-M2-20 | Allowed timing difference for existence hiding | QA proposes the method (for example ≥ 200 interleaved samples, median difference about 2 ms or less) and the owner approves it |
| OQ-M2-21 | An API flag for a move or share that breaks inheritance | No flag: the UI warns first, and `inheritance_break_required` is dropped |

### 15.4 Follow-up the decisions need before or at freeze

- **N1 condition (met 2026-12-16):** the placement check confirms that `((tenant_id, parent_id, bucket) HASH, …)` places a folder's buckets on separate tablets (§1.3, draft PR #3). The TL reviews the report and picks the presplit tablet count.
- **OQ-M2-20 condition:** QA proposes the timing method for existence hiding; the owner approves it before the M2 gate.
- **Errata the TL files in `docs/SPEC_ERRATA.md` at freeze** (spec process step 3): N1 (§18.3, §19.3 folder-entry key), N2 (App. E counter exemption), OQ-M2-15 (§19.3 lost view returns `not_found`), and the §11 rows added to the C13 table.
- **Other contracts:** an M0 rev 7 changelog entry for the partial `control` role and new signing keys (OQ-M2-1); a small M1 revision aligning the `av` wording (OQ-M2-19).
- **Traceability:** row 26-6 (§3.1) is added in the freeze commit.
- **Values from measurement:** the §11 entries marked "from measurement" are filled in and recorded at freeze; the TL picks K (OQ-M2-4).

## 16. QA findings not yet resolved

Blocking findings M2-R1 … M2-R8 are addressed above. These QA findings are partly addressed or left for a later revision, so none is lost. Items marked "Rev 3" in this table were not taken up in rev 3, which only records the owner decisions; they stay open for the next revision:

| Finding | State in rev 2 |
|---|---|
| M2-R9 tenant-alone key and tenant-wide sequence | Counter stated as off the user write path (§1.2); exemption decided in `N2`; mass-revocation hot-spot test in §13.1 |
| M2-R10 takeover delay vs S | Resolved (§2.3) |
| M2-R11 projection and journal reconcilers | Rev 3. §2.7 names the saga reconcilers only |
| M2-R12 personal spaces and `core.tenant` for existing users | Resolved by reconcilers (§7.6.2, §7.6.3) |
| M2-R13 admin API without step-up | Resolved (§8.6) |
| M2-R14 core permission schemas | Partly: permission names and default role mapping (§8.7). Full `core.space` and `core.tenant` schemas, and splitting row 6.8-1, in rev 3 |
| M2-R15 guest invitation flow | Rev 3. Shares accept only existing principals until then (§5.1) |
| M2-R16 link-share lookup | Resolved (§5.2) |
| M2-R17 explicit HASH keys | Resolved (§1) |
| M2-R18 sibling-name uniqueness | Resolved: duplicates allowed (`N4`) |
| M2-R19 lookup and scan budget | Resolved in shape (§4.3, §6); the budget value is set from measurement (`OQ-M2-16`) |
| M2-R20 tenant or global epoch | Resolved as both (§2.6); bump rules decided in `OQ-M2-9` and `N5` |
| M2-R21 least privilege and partition discovery | Least privilege resolved (§0.4); partition discovery in rev 3 (§2.1) |
| M2-R22 row splits | At freeze |
| M2-R23 write-rate bucketing | Rev 3 |
| M2-R24 stale-consumer recovery from snapshots | Rev 3 |
| M2-R25 HMAC key handling | Rev 3 |
| M2-R26 trash under a lock | Resolved (§7.3) |
| M2-R27 wording | Resolved (erratum C13 naming, changelog, OpenAPI path) |
| M2-R28 gate document | Carry-over steps named (§13); the M2 gate document is written by QA |

Review items for the TL and QA that rev 2 introduces:
- `container_height` as the depth mechanism for moves (§7.4).
- Removing `space_id` from `resources` (§1.1).
- New identity function `disable_user` and new additive event `identity.setup_link.completed` (§8.6, §7.6.2).
- The single active writer per cluster as an M2 throughput limit (§2.3, §12).
- The ADS reading source heads in `outbox_counters` for write decisions and projection freshness (§4.1).

## Changelog
- 2026-12-15: draft rev 1, from the owner decisions of 2026-12-15 (v1 one server M0–M5, v2 cluster in M8, minimal `control` role in M2). Committed as PR #1 for QA review.
- 2026-12-16: draft rev 2, from the QA review of rev 1 on PR #1 (M2-R1 … M2-R28, 26 owner points). Resolves the eight blocking findings: write-path fencing and decision-time head wait (§4.5) `[R1]`; projection freshness per tenant and `updater_tick` in the heartbeat (§2.5) `[R2]`; one fenced writer per cluster (§2.3) `[R3]`; cross-tenant contexts, handles and cursors return `not_found` (§3.3, §6) `[R4]`; full endpoint catalogue and OpenAPI freeze step (§8) `[R5]`; saga specifications (§7.6) `[R6]`; move cycle and depth checks (§7.4) `[R7]`; folder-entry key proposal (§1.3, `N1`) `[R8]`. Also resolves R10, R12, R13, R16, R17, R20 (epoch pair), R21 (least privilege), R26, R27, and lists the rest in §16. Adds N1–N5 to the owner points.
- 2026-12-16: draft rev 3. Records the owner's decisions on all 26 points (recommended option accepted for each, §15): §11 policy table, §15 decisions and follow-up list (§15.4), and the knock-on edits in §0.2, §0.4, §0.6, §1.1–§1.3, §2.2–§2.6, §3, §4.2, §4.5, §5, §6, §7.6, §8 (no `name_exists`; link-open returns a short-lived token; OpenAPI path; `av`), §9 and §13. No QA finding is newly resolved; §16 is unchanged apart from the decided points.
- 2026-12-16: draft rev 4. Adds the two findings of the N1 placement check (report on draft PR #3), on the owner's request: presplit `folder_entries` and its sort-order indexes in the M2 migration, and choose the bucket count as a few times the tablet count (§1.3, §6, §7.6.5, §11). Marks N1's condition met (§15.4).

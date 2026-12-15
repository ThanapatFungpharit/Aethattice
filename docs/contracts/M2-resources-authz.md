# M2 Contracts: Resources and authorization (DRAFT rev 1)

- Status: **draft for QA review**, revision 1 (2026-12-15). Not frozen. Open points are marked `OQ-M2-n` and listed in §15; they go to the owner as a form after QA review, recommended option first. No value marked "proposed" is normative until the owner approves it.
- Spec: §4 (all), §5.1, §5.5, §5.7, §6 (all), §14.1, §14.3, §15.2, §18.3, §18.5, §19.1, §19.3, §26 R2 and R7, App. C (C.1–C.3), D, E, F.1, I.2–I.3, L.5. Errata: C8, C13 (spec v2.4.2).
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
- In M2 the `control` role runs exactly three functions (§2): the authz projection updater, the revocation sequencer, and the heartbeat publisher.
- Every other control-plane function in the spec stays unimplemented and is not configurable: node membership and site epoch (§20.1), the cluster CA and mTLS identities (§15.5), scheduler commands, placement and repair. A config key for any of them is an unknown-key error (M0 §6). The startup log line lists the implemented control functions.
- This amends M0 §6 ("the binary refuses roles whose milestone is not implemented") as follows: a role may be **partially implemented** when its contract lists the implemented functions and the binary refuses configuration of the rest. QA review item: confirm this wording, or ask the owner for an M0 contract revision instead (`OQ-M2-1`).
- `--dev` starts `api` and `control` together in one process (§2.6).

### 0.3 Leases arrive in M4

Spec §20.2 leases and epochs are planned for M4. M2 must still have a single revocation sequencer per feed partition. M2 gets that from compare-and-set on authz rows (§2.3), not from a time-based lease. CAS gives safety with any number of control processes; only takeover speed depends on timing. M4 replaces the takeover rule in §2.3 with a §20.2 lease. That is a contract change recorded then.

### 0.4 Outbox relay arrives in M4

The relay from domain outboxes to the events domain is M4 work. Until then the projection updater reads the identity and resources outboxes directly over a read-only connection to each source domain, and writes only to the authz domain. No transaction spans two domains (App. C rule C1). Each applied event is deduplicated by the M0 key `(cluster_id, domain_id, tenant_id, partition, sequence)`. When M4 lands, the updater switches to the events stream without changing the projection schema. QA review item: confirm that a read-only cross-domain connection for this consumer fits App. C rule C1 and §18 (`OQ-M2-2`).

### 0.5 The HTTP admin API ships now

M1 §0 deferred tenant, user and group administration over HTTP to M2. M2 adds it (§8.3), authorized by tuples on a per-tenant `core.tenant` resource (§6.8). The `cs admin` CLI stays.

### 0.6 Container types before plugins exist

Row 4.3-7 (M5) says the core owns only spaces and containers are plugin types (Drive's `drive.folder`, `drive.file`). Plugins arrive in M5, but M2's listings, sharing, trash and gate tests need containers. `OQ-M2-3`:
- **A (recommended):** a resources-domain migration seeds `drive.folder` and `drive.file` (no content binding yet) with the permission schema the Drive manifest will declare, marked `declared_by = 'core-preview'`. M5's Drive installation adopts these rows and their schema version. No spec change, because the type names and schemas are Drive's; the row records the temporary origin.
- **B:** a core `core.folder` type. Needs an erratum against 4.3-7.
- **C:** test-only types compiled in only under `--dev` and the test suites. The M2 frontend would then have nothing real to show.

## 1. Schemas

All tables follow App. E: `tenant_id` first, CAS `version` columns, database-set timestamps, CHECK-constrained states, foreign keys only within a domain, rows ≤ 64 KiB. Migrations follow M0 §2 (`crates/<crate>/migrations/<domain>/<NNNN>_<name>.<class>.sql`, applied only by `cs migrate`).

### 1.1 Resources domain (`cs_resources`)

| Table | Key | Purpose |
|---|---|---|
| `resource_types` | `type_name` | registered type: container flag, accepted child types, content binding kind, trashable, visibility, schema reference `(type_name, schema_version)`, `declared_by`, version (§0.6) |
| `resources` | `(tenant_id, resource_id)` | type, `space_id`, `parent_id` (null only for spaces and the tenant resource), name, `sort_key` (normalized name), owner, creator, state CHECK (`creating`,`active`,`trashed`,`purging`,`purged`), retention and legal-hold flags, `acl_version` bigint, `inherit` bool, `generation` bigint (resource generation, §6.6), `last_journal_shard`, `last_journal_seq`, core metadata JSONB (no authz or join fields), created_at, modified_at, version |
| `spaces` | `(tenant_id, space_id)` | kind CHECK (`personal`,`shared`,`app_private`), owner principal, version. Each space is also a `resources` row of type `core.space` with the same ID |
| `tuples` | `((tenant_id, resource_id) HASH, relation, subject_kind, subject_id, subject_relation)` | relationship tuples on a resource (§6.1). Colocated with the resource by the same hash prefix, so the tuple write, the `acl_version` bump and the journal entry are one local transaction |
| `shares` | `(tenant_id, resource_id, share_id)` | role, subject, shared_by, optional message, optional expiry, created_at, state CHECK (`active`,`revoked`,`expired`). Written with its tuples (§5) |
| `link_shares` | `(tenant_id, token_hash)` | SHA-256 of the 128-bit token, resource_id, role, audience CHECK (`tenant`,`anyone`), optional password verifier (`OQ-M2-12`), optional expiry, state, version |
| `folder_entries` | `((tenant_id, parent_id) HASH, bucket ASC, sort_key ASC, entry_id ASC)` | one row per child, state copied for filtering. Secondary indexes for other sort orders (19.3-7) use the same leading columns |
| `folder_layout` | `(tenant_id, parent_id)` | bucket count B (1 below the threshold), rebucket operation reference, version. Read on every listing; written only by the rebucket operation, never by entry inserts |
| `journal_shard_counters` | `(tenant_id, shard)` | next sequence, low watermark, routing generation, version (§19.1). J = 64 default (§11) |
| `journal_entries` | `((tenant_id, shard) HASH, sequence ASC)` | resource_id, operation, before image, after image (CBOR, bounded so the row stays ≤ 64 KiB), created_at |
| `bulk_operations` | `(tenant_id, operation_id)` | durable record for subtree moves, imports and rebucketing: pivot, per-batch progress, state (§4.3, 19.3-3). Uses the M0 saga tables for its steps |
| `outbox`, `outbox_counters`, `idempotency_records`, `sagas`, `saga_step_receipts` | per M0 | |

Outbox events (§4.6), each carrying the resource ID, type, space, new `acl_version` and `generation`, and the journal position: `resources.resource.created|updated|moved|renamed|trashed|restored|purged`, `resources.resource.permissions_changed`, `resources.space.created`, `resources.share.created|revoked`, `resources.link_share.created|revoked`. `version_published` is reserved for M3. Every event that can narrow access (permissions_changed, moved, trashed, share revoked, link revoked) is a revocation source for §2.

Hot-spot rules (§4.3, R7, row 26-3):
- No tenant-wide counter and no parent-row lock on the write path. Folder entry inserts touch only the `(parent, bucket)` range and the child's own rows.
- The bucketing threshold needs a size estimate without a hot counter. `OQ-M2-4`: a per-folder counter split over K sub-rows (recommended), or a periodic sampled count by a background task.

Journal retention and removal (19.1-6, E-7):
- Entries are kept for at least max(recovery window, sync cursor lifetime, maximum snapshot build time). The per-shard low watermark is advanced in the same transaction that removes entries.
- Sealed journal segments in object storage (§19.1 archiving) need the objects domain and arrive in M3. Until then nothing is removed below the retention floor, so no entry is lost.
- Shard splitting (§19.1, epoch-fenced) is not in M2; the routing generation column is there so M3/M8 can add it without a schema change.
- Resource rows and journal-referenced rows are tombstoned (`purged`) before any physical removal; physical removal waits for the recovery window and is M3 work.

### 1.2 Authz domain (`cs_authz`)

| Table | Key | Purpose |
|---|---|---|
| `schemas` | `(type_name, schema_version)` | relations, permission expressions (CBOR), share-role mapping (Viewer, Commenter, Editor, Manager, Owner), exported permissions, declaring owner. Global, not tenant-scoped |
| `proj_resources` | `(tenant_id, resource_id)` | parent_id, type, schema_version, state, `inherit`, `acl_version`, `generation`, applied source position |
| `proj_tuples` | `((tenant_id, resource_id) HASH, relation, subject_kind, subject_id, subject_relation)` | projected resource tuples |
| `proj_group_closure` | `((tenant_id, group_id) HASH, member_id)` | expanded membership, `membership_version`, `closure_generation` (6.4-11) |
| `proj_principals` | `(tenant_id, principal_id)` | user status and kind (member/guest), session generations needed for revocation |
| `applied_positions` | `(tenant_id, source_domain, source_cluster, partition)` | last contiguous applied source sequence, updated in the same transaction as the projection change it covers |
| `revocation_partitions` | `(feed_partition)` | next sequence, `writer_generation`, writer node ID, last heartbeat sequence, version (§2.3) |
| `revocation_records` | `((feed_partition) HASH, sequence ASC)` | tenant_id, per-tenant sequence, epoch, source domain/partition/position, kind, affected subject or subtree root, new generation, event ID, signed envelope (`revocation-record/v1`) |
| `revocation_tenant_counters` | `(tenant_id)` | next per-tenant sequence (§6.6 "single authoritative sequence per tenant") |
| `authz_epoch` | singleton | global authorization epoch, version (§2.5) |
| `heartbeats` | `(feed_partition_set)` singleton row per cluster | latest signed heartbeat envelope (`watermark-heartbeat/v1`) |
| `snapshot_handles` | `(tenant_id, handle_id)` | bounded vector and dependency set behind a snapshot handle (§3), principal, audience, expiry |
| `consumers` | `(node_id, role)` | consumer reports (§2.5): last heartbeat sequence, applied feed positions, epoch, stale flag, reported_at |
| `outbox`, `outbox_counters`, `idempotency_records` | per M0 | |

Tenant-scoped tables lead with `tenant_id`. `revocation_partitions`, `revocation_records`, `heartbeats` and `authz_epoch` are cluster-scoped by design (§2.2); QA review item on App. E fit (`OQ-M2-5`).

## 2. Minimal control role: projection, sequencer, heartbeat

### 2.1 Projection updater (§6.1, §6.4, App. C.3)

- Reads the identity and resources outboxes in `(tenant, partition, sequence)` order per source partition (§0.4).
- Applies each event in one authz transaction that writes the projection rows, advances `applied_positions` for that source partition, and, when the event narrows access, inserts the revocation record (§2.2). Applying the same event twice is a no-op (dedup key from M0 §5).
- A gap in a source partition stops that partition and raises `authz.projection.gap` in telemetry; it is never skipped.
- The projection watermark advertised to the ADS is valid only for partitions that are contiguous through the advertised positions (§6.1). Cluster timestamps are never compared (App. C rule C10).
- Identity sources: `identity.user.updated|disabled`, `identity.group.membership_changed` (membership_version), `identity.session.revoked` (generation), `identity.credentials.changed`. Resources sources: every event in §1.1.

### 2.2 Revocation sequencer (§6.6)

- Feed partitions: tenants are hashed onto P feed partitions. Each record gets a per-tenant sequence (from `revocation_tenant_counters`, row lock, contiguous) and a partition sequence (from `revocation_partitions`, CAS, contiguous). P is proposed at 64 (`OQ-M2-6`); it keeps the heartbeat bounded however many tenants exist (H.5: 100,000 per cluster).
- Records identify the affected principal, session, group or subtree root, the source domain and position, the new ACL, membership or resource generation, the tenant epoch and the event ID. Subtree revocation is one record carrying the ancestor's new `generation`; descendants are never enumerated (6.6-3).
- Records are signed with the new KMS key `authz-revocation` (Ed25519, context `revocation-record/v1`, already in the M0 registry). The key name is proposed; the context needs no registry change.
- Plugin capability revocation (§6.6 third source) arrives with plugins in M5.

### 2.3 Single writer without leases

- Each feed partition has one writer, identified by `writer_generation` on its `revocation_partitions` row. Every sequencer write is conditional on `(writer_generation, version)`; a writer whose CAS fails stops writing that partition at once and becomes standby.
- Takeover: a standby that sees no partition-sequence or heartbeat progress for the takeover delay bumps `writer_generation` by CAS. Two standbys racing produce one winner. The takeover delay is proposed as S/2 and must be below S so takeover cannot itself make every consumer stale (`OQ-M2-7`).
- Consumers accept heartbeats and records only from a `writer_generation` at least as high as the last one they accepted; a lower one is treated as an epoch regression (stale, 6.6-5).
- M4 replaces the takeover delay with the §20.2 lease (§0.3).

### 2.4 Heartbeat (§6.4, §6.6, 6.6-7)

- Published at least every 500 ms, including when no record was written. Proposed interval: 250 ms, policy range pending (`OQ-M2-8`).
- Payload (deterministic CBOR): cluster_id, writer_generation, heartbeat sequence, global epoch, P partition heads, issued_at (informational only, never used for ordering). Signed with key `authz-heartbeat` and context `watermark-heartbeat/v1`.
- Transport in M2: the latest heartbeat is one row in the authz domain; consumers poll it and the record table over a read-only authz connection. This works unchanged when consumers run on other machines, because the authz database is the shared medium. A push channel over node mTLS can be added in M8 without changing the payload. Poll interval is proposed at 100 ms and is a configuration value, not the freshness bound S (`OQ-M2-8`).

### 2.5 Consumers, staleness and epoch

- An enforcement consumer in M2 is every `api` process (the ADS and its caches live there, §4). Storage, realtime, search and sync consumers follow in M3, M6 and M7 with the same protocol.
- Startup (6.6-4): read and verify the latest heartbeat (the signed snapshot of partition heads and epoch), start applying records from those heads, and report ready only after one further heartbeat shows the consumer contiguous through its heads.
- Staleness (6.6-5, 6.6-7), measured on the consumer's own monotonic clock so no cross-node clock comparison is needed: the consumer is stale when (a) no heartbeat with a higher sequence has arrived within S, (b) its applied partition positions trail the heads of a heartbeat received more than S ago, (c) any partition has a gap, a checksum or signature failure, an unknown payload version, a `writer_generation` regression or an epoch mismatch, or (d) it lost its applied position.
- A stale `api` process fails closed for every protected request with `unavailable` (retryable) and drops every cached allow (6.6-8, 6.6-12, 6.6-16). `/readyz` reports the `revocation_current` barrier as failing (M0 §7).
- Consumers write their report to `consumers` (heartbeat sequence, applied positions, epoch, stale flag). Delivery, application and denial are measured separately (6.6-1) by the gate harness from these reports and request outcomes.
- Global authorization epoch (6.6-1): which events bump it is open (`OQ-M2-9`). Recommended: only events that invalidate every cache at once, which in M2 means a permission-schema version change and a restore from backup (App. C rule C13). Writer takeover does not bump it.

### 2.6 Running it

- `cs serve --config <path>` with `roles = ["control"]` runs §2.1–§2.4. With `["api","control"]` one process runs both. Several control processes may run; §2.3 keeps one writer per partition.
- `--dev` starts `api` and `control` together, with S from config as usual.

## 3. Consistency contexts and snapshot handles (R2)

### 3.1 R2 choice

Research decision R2 asks for signed vectors, server-side handles, or a hybrid. Spec §6.4 already requires handles for large dependency sets, so a pure vector is not allowed. **Proposed: hybrid**, owner confirmation needed (`OQ-M2-10`):
- A write that affects authorization returns a signed consistency context (`consistency-context/v1`) carrying the vector inline when its encoded size is at most the inline limit.
- Above the limit it returns a snapshot handle (`snapshot-handle/v1`): a signed reference to a `snapshot_handles` row that stores the bounded vector and dependency set.
- The inline limit and the maximum context size are open (`OQ-M2-10`). They must stay within the M0 envelope cap (16 KiB) and the M0 vector cap (64 components).

R2 invariant (no stale allow, no comparison of independent cluster timestamps) holds in both forms: the ADS waits for or refuses any context it cannot satisfy (§4.2), and vectors hold only `(cluster, domain, partition, position)` components (M0 §4).

R2's required evidence that M2 can produce: token size, cache hit rate, p99 check latency (on the dev host, not the H.1 reference cluster), large nested groups, revocation churn. Evidence M2 cannot produce: cross-cluster placement (M8) and recovery (M9). So the choice is provisional until M8 and M9 add that evidence.

**New traceability row (proposed):**

| ID | Source | Requirement | Milestone | Status |
|---|---|---|---|---|
| 26-6 | §26 R2 | Authorization snapshot representation: hybrid signed vector context with server-side snapshot handles above a size limit; no stale allow; no comparison of independent cluster timestamps; evidence for cross-cluster placement and recovery recorded in M8/M9 | M2 | deferred(M2) |

### 3.2 Context payload

Deterministic CBOR map: protocol version, tenant_id, issuer, audience, vector (M0 `VectorComponent` list), affected identifiers (resource `acl_version`s, group `membership_version`s, schema versions), global epoch, issued_at, expires_at. Expiry policy and range are open (`OQ-M2-11`).

A handle payload adds handle_id and principal binding; the stored row holds the vector and identifier set. Expired, malformed, unknown-version, oversized or wrong-audience contexts and handles are rejected with `invalid_request`, never truncated (§6.4).

### 3.3 Transport

- Write responses carry the context in a response header and in the JSON body's `consistency_token` field; problem bodies carry it as App. D `consistency_token` (D.1-11). Header name proposed: `Cs-Consistency-Token`.
- Dependent reads send it back in the same header. Clients may omit it only for reads marked eventual in the OpenAPI document, which make no authorization decision and expose no protected data (6.4-16).

## 4. Authorization Decision Service

### 4.1 Placement

The ADS is a library in `cs-authz` used in-process by every `api` process. It is stateless apart from accelerator caches and reads only the authz domain, so adding api processes on other machines needs no change. "Single ADS" in §6.4 is the single interpretation point, which this satisfies.

### 4.2 check and lookup (§6.3, §6.4)

- `check(resource, permission, principal, context?)`: if the context names a source position the projection has not applied, wait up to the projection wait budget, then return `unavailable` (retryable, with `consistency_token`). Never fall back to an older projection. Wait budget is open (`OQ-M2-11`).
- Evaluation runs in one authz read transaction: direct tuples, group closure, and `parent->` inheritance up to the first inheritance break. The decision records snapshot ID, source vector, epoch and expiry.
- Lifecycle in evaluation (F.1-7): a resource with a trashed ancestor is reported as `resource_trashed` to a caller who can view it, otherwise `not_found` (D.3).
- `lookup(principal, permission, type, within)`: paginated, bounded per page, never an unbounded scan. Used by listings (§6) and later by search and sync.
- Group closure limits (C13, already approved): depth 32 (4–64), closure 10,000 members (1,000–100,000). A breach returns `invalid_request` with `group_complexity_limit`, never a partial allow (6.4-11). Membership mutations bump `closure_generation`; cached closures keyed by `(group_id, membership_version)` are then unusable.

### 4.3 Caches

- Check results are keyed by tenant, resource, principal, permission, `acl_version`, membership version, schema version and epoch. An entry is used only when every component is at least as fresh as the request context and the consumer is not stale.
- In-process and Valkey caches are accelerators only. Losing Valkey slows checks; it never allows.

### 4.4 Decision tickets

Decision tickets (6.4-10) exist for storage and realtime enforcement. Their consumers arrive in M3 and M6. M2 fixes the payload (resource/version or channel, principal, session, operation, audience, snapshot ID, epoch, expiry) under context `decision-ticket/v1`, and tests issue and verify, but no M2 endpoint relies on one. Row 6.4-10 therefore reaches `implemented` in M2 and `tested` with its first consumer in M3 (§12).

## 5. Sharing (§6.5)

- One sharing service, used by every type through the share-role mapping in its schema (§6.2).
- A share grants Viewer, Commenter, Editor, Manager or Owner on a resource to a user, group, guest or link. It writes the `shares` row, the tuples and the `acl_version` bump in one resources-domain transaction with a journal entry and an outbox event.
- Inheritance: sharing a container shares its subtree. Breaking inheritance sets `inherit = false` on the resource, bumps `acl_version` and is shown in the UI.
- Guests (5.1-1): users with `kind = guest` from M1. Their capabilities are limited by tenant policy (directory visibility §8.4, no space creation). Which capabilities guests lose is open (`OQ-M2-13`).
- Sharing outside the tenant obeys tenant policy and requires fresh authentication within the step-up window (§5.5, M1 §2.3). The spec's "can require approval" for external sharing needs an approval workflow; M2 proposes policy values `allow`, `deny`, `require_admin_approval`, with the approval queue itself open (`OQ-M2-14`).
- Share notifications (§9.7) are emitted as outbox events; delivery arrives with the notification service.
- Link shares: 128-bit random token from the OS CSPRNG, stored as its SHA-256 hash, opened at `/s/{token}` (§14.1). Opening it yields a temporary principal `link:<share_id>` with the share's role. How that principal authenticates later requests is open (`OQ-M2-12`); recommended: a short-lived access token from the M1 token service with `sub = link:<share_id>` and no refresh token. Link password verification is part of the same open point.
- Expiry of shares and links runs as a reconciler that revokes and emits the same revocation event as a manual revoke.

## 6. Listings and cursors (§19.3)

- Live listings only. Snapshot listings (19.3-6) are M3; the cursor keeps a snapshot-ID field that M2 always leaves empty.
- Each page reads at its own read time (READ COMMITTED) and continues strictly after the cursor's `(sort_key, entry_id)`. Guarantees are those of §19.3 exactly (19.3-4).
- Every entry is permission-filtered through the ADS before it is returned. Entries the caller cannot view are skipped silently; the page may then be short, and `next_cursor` is still returned.
- The folder itself: renamed or moved, the listing continues; trashed or purged, the next page returns `resource_trashed` or `not_found`; lost view, `permission_denied` per §19.3 (19.3-5). QA item: §19.3 says `permission_denied` but App. D.3 says a caller without view gets `not_found`. `OQ-M2-15` asks which wins for a folder whose view was revoked mid-listing; recommended: `not_found` (D.3 is the general rule and hides existence), recorded as an erratum.
- Cursor (HMAC, 6.4-15): folder ID, sort order, last sort key, last entry ID, filters, snapshot ID (empty), authorization snapshot handle or context, schema version, expiry. No bucket layout. HMAC key `listing-cursor` from the KMS, versioned. Cursor expiry, page size limits and the bucketing threshold range are open (`OQ-M2-16`).
- Bucketing (19.3-1): B = 1 below the threshold (default 100,000 entries). Above it the rebucket operation (§1.1 `bulk_operations`) moves entries online in batches; listings merge B sorted streams.

## 7. Lifecycle (App. F.1)

- States: `creating`, `active`, `trashed`, `purging`, `purged`. Transitions not listed in F.1 are rejected with `conflict`.
- Creation (F.1-1, F.1-2): every resource is created through the M0 saga framework, even when the saga has one local step in M2, so M3's object-backed creation uses the same path. `creating` rows are invisible to listings, lookup and check. Compensation goes to `purged`.
- Trash (F.1-3, F.1-7): `active → trashed` when the caller is authorized and no lock applies. Trashing a folder marks only the folder; descendants keep their state and are hidden through the trashed ancestor. Trash is a revocation source (narrows visibility).
- Restore (F.1-4): `trashed → active` when the parent is active, or to a new parent given in the request.
- Moves and renames never change state (F.1-8). Move needs permission on source and destination (4.3-8); cross-space moves need both spaces' types and policies to allow it.
- Purge (F.1-5, F.1-6) is M3, with objects. M2 records trash retention (policy default 30 days) but runs no purge.

## 8. HTTP API

### 8.1 Conventions

- Every endpoint is authorized by the ADS (6.1-7 for API calls). Every error is App. D problem+json; every write accepts `Idempotency-Key` (M0 §5).
- Writes that change authorization return the consistency context (§3.3).
- OpenAPI (3.4-1): the M2 surface, plus the M1 surface, is published as an OpenAPI 3.1 document generated from the route definitions and checked in CI against the live router. Where the document is served is open (`OQ-M2-17`).

### 8.2 Resource and sharing endpoints

Spaces (list, create shared), resources (get, create, rename, move, trash, restore), listings, shares (list, create, change role, revoke), link shares (create, revoke, open at `/s/{token}`), and `check` for the frontend's action enablement. Exact paths are drafted by the API slice before QA review rev 2.

### 8.3 Admin API (M1 §0, §6.8)

- Each tenant gets a `core.tenant` resource. Tenant administration (users, groups, guests, setup links, recovery start) is authorized by tuples on it: `admin` and `auditor` relations.
- The handlers call the same identity-domain functions as the `cs admin` CLI, one identity transaction each, with the same outbox events.
- Bootstrap: new tenants get the `core.tenant` resource from the tenant-creation saga, and the first administrator who completes the setup link gets the `admin` tuple. Existing M1 tenants have no admin record (M1 keeps none), so `cs admin tenant grant-admin <user>` writes the tuple. Whether a migration backfills anything is open (`OQ-M2-18`); recommended: no backfill, the CLI command only.

### 8.4 Directory (5.7-1)

Lists users, groups and guests of the tenant with profile fields from M1. Guests see only people they share resources with (§5.7 example). Presence is reserved for M6 realtime.

### 8.5 The `av` claim (5.5-2)

M1 reserved `av`. M2 defines it as the global authorization epoch at issuance. An access token whose `av` is below the current epoch is refused with `unauthenticated`, so the client refreshes once (D.2) and receives a token at the new epoch. `OQ-M2-19`: confirm that `av` carries only the epoch; per-group membership versions do not fit a bounded token and are enforced through the feed instead.

### 8.6 Metrics and rate limits

- Authorization metrics (25.2-4): check latency, cache hit ratio, read-throughs to the authz database, revocation lag per consumer (delivery, application, denial separately), token and context rejections by reason, projection lag per source partition, heartbeat age.
- Rate limits (A.3-3) use the M1 limiter: per caller and per tenant on writes and listings, and per source on `/s/{token}` opens so link tokens cannot be guessed at speed. Limit values are open with the other policy ranges (`OQ-M2-16`).
- Quotas (A.3-3) have nothing to count until objects exist (M3).

## 9. Errors and existence hiding

### 9.1 Existence hiding (D.3-1)

- If the caller lacks view on a resource, every error about it is `not_found`, including errors about its descendants and its shares.
- `permission_denied` only when the caller can view but not perform the operation.
- Enumeration timing: `not_found` for a hidden resource must not be measurably slower or faster than for a missing one. The gate measures this (`OQ-M2-20` asks for the acceptable difference).

### 9.2 Error catalogue

| errors[].code | Under | Meaning |
|---|---|---|
| `group_complexity_limit` | `invalid_request` | closure depth or size limit (from M1) |
| `group_cycle` | `invalid_request` | membership would create a cycle (from M1) |
| `consistency_context_invalid` | `invalid_request` | expired, malformed, oversized, unknown-version or wrong-audience context or handle |
| `cursor_invalid` | `invalid_request` | HMAC failure, expired or wrong-folder cursor |
| `inheritance_break_required` | `conflict` | proposed; only if `OQ-M2-21` keeps it |
| `name_exists` | `conflict` | a sibling with the same normalized name exists |
| `invalid_transition` | `conflict` | lifecycle transition not in F.1 |
| `external_sharing_disabled` | `permission_denied` | tenant policy forbids the share target |
| `link_sharing_disabled` | `permission_denied` | tenant policy forbids link shares |
| `revocation_stale` | `unavailable` | this node cannot prove revocation freshness |
| `projection_behind` | `unavailable` | the projection has not reached the request's context within the wait budget |

`resource_trashed` (409) is a top-level D.2 code, not an `errors[]` entry.

## 10. Frontend (M2)

Shell navigation (§14.1 `/r/{urn}` and `/s/{token}`), spaces and folder listings with infinite scroll on cursors, the shared share dialog (§14.3) with roles, people picker, link options and inheritance indicator, the resource picker, trash view and restore, and the admin pages for users, groups and guests. Every protected view handles `not_found`, `resource_trashed`, `unavailable` (with retry) and `permission_denied` as distinct states. WCAG 2.2 AA as in M1.

## 11. Policy ranges (pending owner, erratum C13)

Ranges below go to the owner with this contract; nothing here is normative until approved. Already approved values are marked.

| Policy | Default | Range | Status |
|---|---|---|---|
| Revocation staleness S | 2 s | 1–30 s | approved (C13) |
| Group nesting depth / closure size | 32 / 10,000 | 4–64 / 1,000–100,000 | approved (C13) |
| Heartbeat interval | proposed 250 ms | ≤ 500 ms; lower bound open | `OQ-M2-8` |
| Consumer poll interval | proposed 100 ms | open | `OQ-M2-8` |
| Sequencer takeover delay | proposed S/2 | must stay below S | `OQ-M2-7` |
| Feed partitions P | proposed 64 | open; changing it is an epoch-fenced operation | `OQ-M2-6` |
| Journal shards J | 64 (§19.1) | open | `OQ-M2-16` |
| Folder bucketing threshold | 100,000 (§19.3) | open | `OQ-M2-16` |
| Listing page size | open | open | `OQ-M2-16` |
| Cursor lifetime | open | open | `OQ-M2-16` |
| Consistency-context lifetime, inline limit | open | within M0 caps | `OQ-M2-10`, `OQ-M2-11` |
| Projection wait budget | open | open | `OQ-M2-11` |
| Trash retention | 30 days (§4.4) | open | `OQ-M2-16` |
| External sharing / link sharing (tenant) | open | `allow`, `deny`, `require_admin_approval` | `OQ-M2-14` |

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
| I.2-6 | Realtime SLO | M6 |
| L.6-4 | Unbounded clock uncertainty and large transfers; M2 tests the API part only | M3, M8 |
| 2.2-2 | All roles on one node; M2 adds only partial `control` | M8 |
| 6.6-18 | The propagation SLO can be measured on one server; the multi-node bound (network between control and api) only on a cluster | M8 re-measure |
| 26-6 (new) | R2 evidence for cross-cluster placement and recovery | M8 / M9 |

Single-server facts that do not change any requirement: the dev host runs R=1 under `--dev` (OQ-11), and `control` and `api` share a process there. Neither is assumed by the protocol.

## 13. M2 gate additions

From plan §5, made concrete:
- Cross-tenant suite (L.5 subset): every M2 endpoint, cursor and consistency token presented with another tenant's IDs returns `not_found` or `permission_denied`, never data.
- Existence hiding: every endpoint with a hidden resource returns `not_found`; timing difference within the `OQ-M2-20` bound.
- Revocation bound: for each revocation type (share revoke, role downgrade, inheritance break, move out, trash, group membership removal, user disable, session revoke), the time from authoritative commit to first denial is measured over at least the sample size QA sets, with delivery, application and denial recorded separately. Pass: 99% within 2 s, 100% within S, zero unauthorized writes after commit.
- Stale fail-closed: stop the heartbeat, inject a feed gap, regress the epoch, lower `writer_generation`, kill the projection updater; every protected request returns `unavailable` within S and `/readyz` fails.
- Sequencer takeover: run two `control` processes, kill the writer, check no sequence gap or duplicate and no consumer turns stale when the takeover delay is below S.
- Listing guarantees: the §19.3 property test (concurrent creates, renames, moves, trashes during pagination) with every stable entry exactly once.
- Hot-spot test for row 26-3: concurrent inserts into one folder and many folders show no single-row lock wait dominating p99.
- Log scan as in M1 §9, extended to link tokens, cursors' HMAC keys and signed contexts.
- Before the gate: QA re-runs the M0 and M1 gate steps that were "NOT RUN" or done without QA (analysis of 2026-12-15).

## 14. Row coverage

Every M2 row in `docs/traceability.md` maps to a section here. QA checks this table against the matrix before freeze.

| Rows | Section |
|---|---|
| 4.1-1, 4.1-3, 4.1-5, 4.3-1, 4.3-2, 4.3-3, 4.3-5, 18.3-3, 19.1-1, 19.1-2, 19.1-4, 19.1-5, 19.1-6, E-7, 26-3 | §1.1 |
| 6.1-4, 6.1-5, 6.1-6, 6.4-2, C.3-5, C.3-7 | §1.2, §2.1 |
| 6.6-1 … 6.6-8, 6.6-12, 6.6-16, 6.4-5, 6.4-6, C.3-6, B-12, I.2-5, I.3-2, 2.6-12 | §2 |
| 2.6-8, 6.4-3, 6.4-8, 6.4-9, 6.4-16, C.2-7, D.1-11, 26-6 (new) | §3 |
| 2.4-2, 6.1-1, 6.1-2, 6.1-7, 6.2-1, 6.2-2, 6.3-1, 6.3-2, 6.3-3, 6.4-1, 6.4-4, 6.4-7, 6.4-10, 6.4-11, 8.2-2, 18.5-1 | §4 |
| 6.5-1 … 6.5-5, 5.1-1, 15.2-3 | §5 |
| 4.3-4, 4.3-6, 6.4-15, 19.3-1 … 19.3-5, 19.3-7 | §6 |
| 4.3-8, 4.4-1, F.1-1 … F.1-4, F.1-7, F.1-8 | §7 |
| 3.4-1, 5.5-2, 5.7-1, 6.8-1, 6.8-2, 15.2-1, 25.2-4, A.3-3 | §8 |
| D.3-1, A.3-3 | §9 |
| 3.5-1, 14.1-1, 14.1-2, 14.3-2, WEB.14.1-1 | §10 |
| 4.6-1 | §1.1 (outbox events) |
| H.2-1 … H.2-4, H.2-10, L.5-1, L.5-2, L.6-4, A.3-4, 2.2-2, 6.6-18, I.2-6 | §12, §13 |

The 6.6 rows not listed (6.6-9 … 6.6-11, 6.6-13 … 6.6-15, 6.6-17) are already assigned to M3, M6 and M7 in the matrix; they cover storage, realtime, search and sync enforcement, which reuse the §2 protocol.

## 15. Open points

| ID | Question | Recommended |
|---|---|---|
| OQ-M2-1 | "Partial role" wording for `control`, or an M0 contract revision | Accept the §0.2 wording as an M0 rev 7 changelog entry |
| OQ-M2-2 | Read-only cross-domain outbox reads before the M4 relay | Allow, write-only to authz, removed in M4 |
| OQ-M2-3 | Container types before plugins (§0.6) | A: seed Drive's types as `core-preview` |
| OQ-M2-4 | Folder size estimate without a hot counter | Per-folder counter split over K sub-rows; K open |
| OQ-M2-5 | Cluster-scoped authz tables against App. E | Allow, documented as cluster-scoped |
| OQ-M2-6 | Number of feed partitions P | 64 |
| OQ-M2-7 | Sequencer takeover delay | S/2 |
| OQ-M2-8 | Heartbeat interval and consumer poll interval, with ranges | 250 ms and 100 ms; ranges for the owner |
| OQ-M2-9 | Events that bump the global epoch | Schema-version change and restore only |
| OQ-M2-10 | R2 hybrid, inline limit, maximum context size | Hybrid; limits from M2 measurements, frozen before the gate |
| OQ-M2-11 | Context lifetime and projection wait budget | Owner sets after measurement |
| OQ-M2-12 | Link-share principal tokens and link passwords | Short-lived access token for `link:<share_id>`; password verifier scheme for the owner |
| OQ-M2-13 | Guest capability limits | Owner |
| OQ-M2-14 | External-sharing approval workflow in M2 or later | Policy values in M2; approval queue in M4 with audit |
| OQ-M2-15 | §19.3 `permission_denied` vs D.3 `not_found` for a folder whose view was revoked | `not_found`, recorded as an erratum |
| OQ-M2-16 | J, bucketing threshold, page size, cursor lifetime, trash retention ranges | Owner, with spec defaults where they exist |
| OQ-M2-17 | Where the OpenAPI document is served | `/api/openapi.json`, unauthenticated, no tenant data |
| OQ-M2-18 | Admin bootstrap for M1 tenants | CLI command only, no backfill |
| OQ-M2-19 | `av` = epoch only | Yes |
| OQ-M2-20 | Allowed timing difference for existence hiding | QA proposes from measurement |
| OQ-M2-21 | Whether a move that would change inherited access needs an explicit flag | Owner |

## Changelog
- 2026-12-15: draft rev 1, from the owner decisions of 2026-12-15 (v1 one server M0–M5, v2 cluster in M8, minimal `control` role in M2). Prepared outside the repo for QA review; not committed.

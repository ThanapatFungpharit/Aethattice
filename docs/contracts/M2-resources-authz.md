# M2 Contracts: Resources and Authorization (FROZEN rev 16)

- Status: **frozen for M2**, revision 4 (owner decisions 2026-11-27 after QA review of rev 1; rev 4 changes OP-5). Rev 2 resolved QA review M2-R1 … M2-R22, each tagged `[Rn]`; rev 3 records the owner decisions OP-1 … OP-8 (§0.2), tagged `[OP-n]`. Changes require Team Leader approval and a changelog entry at the bottom of this file.
- Spec: v2.4.3 (errata C1–C14). §2.6, §3.4, §4 (4.1–4.4, 4.6), §5.1 (guests), §5.5 (`av`), §5.7, §6 (6.1–6.6, 6.8; 6.7 only the ancestry-handle format), §13.1.1 (cursor fields reused), §14.1–14.3, §15.2, §18, §19.1, §19.3, App. B (B-12), C, D, E, F.1, H.2, H.5, I.2, L.5, L.6.
- Builds on `M0-foundations.md` (rev 6) and `M1-identity.md` (rev 16). Changes to those contracts that M2 needs are listed in §17 and become their next revisions when this contract is frozen.
- Multi-node rule: nothing here assumes one node, one process, one database cluster or one publisher. Every counter is per partition; every signed artifact names its issuer and key version; every worker task is safe with N concurrent instances.
- "(design)" marks detail the spec leaves open.

## 0. Scope

### 0.1 In and out

**In M2:** spaces; the resource registry and hierarchy; lifecycle per App. F.1 for content-less types; the namespace journal (§19.1) including online shard split; relationship tuples and ACL versions; resource generations; the authz projection with source positions; the ADS (check, batch check, lookup); signed consistency contexts and snapshot handles; decision tickets (format and issuance; consumers arrive with M3/M6); the revocation sequencer, feed and signed 500 ms heartbeat; API-node revocation consumers with S-staleness fail-closed; sharing (roles, users, groups, guests, links); inheritance breaks; trash, restore, trash-retention purge for content-less resources; live listings with HMAC cursors and online re-bucketing; resource events through the outbox; App. D existence hiding; the HTTP admin API under the relationship model (M1 §0); the directory (§5.7, without presence); the `av` claim; the OpenAPI document for `/api/v2` (3.4-1). Frontend: shell navigation and routes, share dialog, resource and people pickers, listing and trash views.

**Not in M2 (target milestone):**

| Item | Spec | Target | Why |
|---|---|---|---|
| Journal archiving to sealed segments in object storage | §19.1, §23.3 | M3 | needs object storage. M2 keeps all entries (no removal), so retention is trivially met |
| Snapshots and snapshot listings | §19.2, §19.3 | M3 | owner decision OQ-10. M2 cursors reserve the `snapshot_id` field |
| Purge of object-backed resources, read grace, versions | §4.4, §17.9 | M3 | needs the objects domain. M2 purges content-less resources only |
| Data-plane tokens; storage enforcement of revocation | §6.7, §17.6 | M3 | M2 defines the ancestry snapshot handle they carry |
| Notifications for shares, outbox relay to the events domain | §6.5, §11 | M4 | `[R1]` guest invitations go out through the M1 `Notifier` (SMTP relay / `--dev` log sink); the link is never returned to the sharer |
| Launcher, global search, notifications panel, settings, admin console in the shell | §14.1, §3.5 | M5 (launcher), M7 (search), M4 (notifications), M8 (admin console) | M2 ships navigation, routes, account menu; rows 3.5-1, 14.1-1, WEB.14.1-1 keep an M2 portion and move the rest |
| App-private spaces (creation) | §4.3 | M5 | M2 defines the space `kind` value `app_private`; only applications create them |
| Per-tenant KEKs, RLS for app databases | §15.2, A.3-4 | M3 (KEKs), M5 (RLS) | M2 covers tenant_id keying and the cross-tenant suite |
| Clock-uncertainty behaviour (no time sample < 60 s → stale) | §20.4, L.5-2 | M8 | M2 freshness uses only local monotonic clocks and DB time; the L.5-2 clock case is tested in M8 |
| H.2 latency evidence | App. H.2 | M8 | rows H.2-1..4 retarget to M8; M2 records smoke numbers only |
| Audit consumption of admin/share events | §25.3 | M4 | M2 writes the outbox events |
| Plugin-declared types and schemas, schema migrations at upgrade | §4.2, §6.2, §7.5 | M5 | M2 builds the registry and validator `[OP-1]` |
| Realtime consumers, presence | §6.6, §5.7 | M6 | directory omits presence until then |
| Search and sync consumers, sync feeds | §12.3, §13 | M7 | M2 builds the journal they read |
| Retention rules and legal-hold administration | §4.4 | per traceability rows 4.4-x | M2 stores the flags and honours them (`locked`) |
| Scale evidence (10 M entries, R7), admin console | App. H.5, §26 R7, §14.1 | M8 | M2 tests mechanisms at reduced thresholds `[OP-2]` |

### 0.2 Owner decisions (2026-11-27, owner form)

All open points are decided. Every one took the recommended option (OP-5 was first decided as strict in rev 3 and changed by the owner to the recommended option in rev 4).

| ID | Question | Decision |
|---|---|---|
| OP-1 | Plugins arrive in M5, but hierarchy, listings and sharing need container and leaf types now. | M2 builds the type registry and schema validator. The only production types are core (`core.tenant`, `core.space`). Tests and `--dev` load a **fixture manifest** (`devfixture.folder`, `devfixture.item`) through the same registration path M5 will use; `cs serve` refuses fixture types outside `--dev`. No Drive types before M5. |
| OP-2 | Online journal-shard split, folder re-bucketing and resumable bulk operations are mandatory (§19.1, §19.3, §4.3) but only matter at scale. | Implement all three mechanisms in M2 with tests at reduced thresholds (crash injection at every step). Scale evidence stays M8. |
| OP-3 | External sharing: guests, approval and link audience. | Sharing to an address outside the tenant creates a guest (saga, §8.2). `[R1]` The invitation is emailed through the M1 `Notifier`; the sharer never sees the link. Tenant policy `external_sharing` = `disabled` (default) / `requires_approval` / `allowed`; approvals by tenant admins through the M2 admin API. Link audience maximum defaults to `tenant`. |
| OP-4 | New policies without a spec range (erratum C13 additions, §15). | Approve the table in §15. |
| OP-5 `[R2]` | When is a write "after" a revocation commit (I.2: zero unauthorized writes after commit)? | A write is after the revocation when its authorization started (source-head barrier read, §6.2) after the revocation committed; those are always denied. Writes whose check overlaps the revocation commit may land, bounded by the 2 s decision age; resource-side inputs are re-validated in the write transaction (§6.2). |
| OP-6 `[R20]` | "Global authorization epoch" (§6.4, §6.6). | Erratum C14 (approved): the epoch is the pair (deployment epoch, tenant epoch), ordered lexicographically. A deployment restore bumps the deployment epoch, which outranks every tenant epoch. |
| OP-7 (QA) | Can tenant admins take ownership of a shared space (which gives content access without a share)? | Only when the space's owner is disabled or removed, with step-up, and the action emits an admin outbox event for M4 audit. |
| OP-8 (QA) | Are spaces trashable? What happens to a disabled user's personal space? | Shared spaces are trashable by their owner or a tenant admin; personal spaces are not trashable. A disabled user's personal space is kept unchanged; a tenant admin may transfer it (OP-7 rule). |

## 1. Identifiers and core types

- New typed IDs in `cs-common::id` (UUIDv7): `ShareId`, `LinkShareId`, `SchemaId`, `TicketId`, `HandleId`, `HeartbeatPublisherId`. `ResourceId`, `SpaceId` exist (M0). A space is a resource: `SpaceId` converts into `ResourceId` explicitly.
- Core resource types (URN type segment): `core.tenant` (one per tenant; `resource_id` = the tenant ID's resource, created by saga §11.1), `core.space`. `core.application` is reserved for M5.
- Fixture types `[OP-1]`: `devfixture.folder` (container, accepts both fixture types), `devfixture.item` (leaf, content binding `none`).
- Subjects (§6.1): `user:<id>`, `group:<id>#member`, `link:<link_share_id>`, `resource:<id>#<relation>` (subject sets). Guests are users with `kind = guest` (M1 schema). Service identities: reserved `service:<id>`, unused in M2.

## 2. Resource types and permission schemas (authz domain)

### 2.1 Registry

- `resource_types (type_name PK, owner_app, schema_id, schema_version, container bool, accepts text[], content_binding CHECK IN ('object','live_document','app_records','none'), versioned, trashable, default_retention_days, visibility CHECK IN ('shared','app_private'), state CHECK IN ('active','removing'), version)`. Deployment-level table (nil tenant).
- A type with existing resources cannot be removed (§4.2). Removal is M5; M2 enforces the rule in the registry API used by fixtures.
- The resources domain keeps a read-only **mirror** of the registry fields it needs for write validation (`container`, `accepts`, `trashable`, `content_binding`), populated from `authz.type.registered` outbox events by the resources worker. Writes validate against the mirror; an unknown type is `invalid_request` (`unknown_resource_type`). No transaction reads both domains.

### 2.2 Schema language (design)

```text
schema    := type_name "{" relation* permission* role_map "}"
relation  := "relation" name ":" subject_type ("|" subject_type)*      -- e.g. user | group#member | link
permission:= "permission" name "=" expr
expr      := term ("+" term)*                                           -- union only
term      := relation_name | permission_name | "parent->" permission_name | relation_name "->" permission_name
role_map  := "roles" "{" (Viewer|Commenter|Editor|Manager|Owner) ":" relation_name* "}"
```

- Union and arrow only (the operators §6.2 uses). Intersection and exclusion are not supported; a schema using them is rejected at validation.
- Validation at registration: every name resolves; permission references form a DAG; `parent->p` requires the type to be containable and `p` to be defined (or exported, M5) on every type that may be its parent; arrow chains ≤ 8 hops; every standard role maps to at least one relation; Owner ⊇ Manager ⊇ Editor ⊇ Commenter ⊇ Viewer in effective permissions (checked by evaluating the schema symbolically). Rejection is `invalid_request` with `schema_invalid` and a pointer.
- Required permission names on every type: `view`, `edit`, `share` (manage sharing), `delete` (trash/restore/purge), `move_out`, `create_child` (containers). The API maps operations to these names (§13).
- Schemas are immutable per `(schema_id, version)`; a new version requires a migration plan (M5). The schema version is part of every cache key and decision.

### 2.3 Core schemas

```text
core.tenant {
  relation admin: user | group#member
  relation auditor: user | group#member
  relation support: user | group#member            -- tenant-defined support roles map onto this in M2
  computed member                                   -- [R5] no tuples: true iff proj_principals.kind = member AND status = active
  permission administer = admin
  permission audit = auditor + admin
  permission read_directory = member + admin + support + auditor
  permission create_shared_space = admin + member    -- tenant policy `members_create_shared_spaces` (default on) removes `member`
}
core.space {
  relation owner: user | group#member
  relation manager: user | group#member
  relation editor | commenter | viewer: user | group#member | link   -- [R6] link subjects only up to editor
  relation tenant: core.tenant
  permission view    = viewer + commenter + editor + manager + owner
  permission comment = commenter + editor + manager + owner
  permission edit    = editor + manager + owner
  permission share   = manager + owner
  permission delete  = manager + owner
  permission move_out = edit
  permission create_child = edit
  permission administer = owner + tenant->administer
  roles { Viewer: viewer  Commenter: commenter  Editor: editor  Manager: manager  Owner: owner }
}
```

Tenant admins administer spaces (`administer`) but do **not** implicitly view their contents; content access needs a share (§6.8 "authorized by the same relationship model"). Fixture types use the same relation set with `+ parent->view` etc. on every permission.

- `[R5]` `computed` relations are a closed core-only extension of §2.2, evaluated from `proj_principals` (identity-authoritative state). Guests are never `member`. No per-user tuple is written on `core.tenant`, so sign-ups and disables never touch the tenant resource row.
- `[R6]` The schema validator rejects `link` subjects on `manager` and `owner` for every type. Link principals may only: `view`, `comment` (Commenter+), and for Editor links `edit` on existing resources (content and metadata, rename). They never get `create_child`, `move_out`, `delete` or `share`, whatever the schema says; the ADS enforces this cap for `link:` subjects.
- The M5 validator rejects any `devfixture.*` type in a real package (OP-1).

## 3. Resources domain schema (`cs_resources`)

All tables follow App. E: `tenant_id` first, CAS `version`, DB timestamps, CHECK states, FKs only within the domain.

| Table | Key | Purpose |
|---|---|---|
| `resources` | `((tenant_id, resource_id) HASH)` | type, `space_id`, `parent_id` (NULL for spaces), name, `name_key`, owner, creator, `state` CHECK IN (`creating`,`active`,`trashed`,`purging`,`purged`), `trashed_at`, `trashed_by`, `retention_until`, `legal_hold` bool, content binding kind + ref (M3), `acl_version` bigint, `inherit` bool, `generation` bigint, `depth` smallint, metadata JSONB (≤ 16 KiB, type-validated, never used for authz), `journal_shard`, `journal_seq`, `routing_generation`, created/modified times, version |
| `folder_entries` | `((tenant_id, parent_id) HASH, bucket ASC, name_key ASC, entry_id ASC)` | live listing by name; `state_visible` bool (false while `creating`/`purging`/`purged`), entry type, modified_at, trashed flag |
| `folder_entries_modified` | `((tenant_id, parent_id) HASH, bucket ASC, modified_at DESC, entry_id ASC)` | secondary order (§19.3 "Other") |
| `folder_entries_type` | `((tenant_id, parent_id) HASH, bucket ASC, type_name ASC, name_key ASC, entry_id ASC)` | secondary order |
| `folder_names` | `((tenant_id, parent_id, name_key) HASH)` | name uniqueness among non-trashed children, independent of buckets |
| `folder_layout` | `((tenant_id, parent_id) HASH)` | `buckets` B, `layout_generation`, re-bucketing state; **not** a child counter (size comes from `folder_size_shards`, §7.1) |
| `folder_size_shards` | `((tenant_id, parent_id, shard) HASH)` | `[R17]` 16 sub-counters per folder (entry count), shard = hash(entry_id) mod 16 |
| `resources` index `resources_trash_idx` | `((tenant_id, space_id) HASH, trashed_at ASC, resource_id ASC) WHERE state = 'trashed'` | `[R17]` per-space trash listing |
| `purge_schedule` | `((purge_bucket) HASH, purge_due_at ASC, tenant_id, resource_id)` | `[R17]` trash-retention scan; purge_bucket = hash(resource_id) mod 64; row written with the trash, removed on restore |
| `relation_tuples` | `((tenant_id, resource_id) HASH, relation ASC, subject_kind ASC, subject_id ASC, subject_relation ASC)` | §6.1; `share_id`, `expires_at` |
| `tuples_by_subject` | `((tenant_id, subject_kind, subject_id) HASH, resource_id ASC, relation ASC)` | index for lookup ("shared with me") |
| `shares` | `((tenant_id, resource_id) HASH, share_id ASC)` | role, subject, sharer, created_at, message (≤ 1 KiB), `expires_at`, state CHECK IN (`active`,`pending_approval`,`revoked`,`expired`) |
| `link_shares` | `((tenant_id, token_hash) HASH)` + index on `(tenant_id, resource_id)` | `link_share_id`, resource, role, audience CHECK IN (`tenant`,`anyone`), `password_hash` (Argon2id PHC string) or NULL, `expires_at`, state, version |
| `journal_routing` | `((tenant_id) HASH, routing_generation ASC)` | J, shard map (hash ranges → shard IDs), `signed` envelope (§4.3), state |
| `journal_counters` | `((tenant_id, shard) HASH)` | `next_sequence`, `paused_at` (split), `low_watermark` |
| `journal_entries` | `((tenant_id, shard) HASH, sequence ASC)` | resource_id, operation, before image, after image (CBOR ≤ 32 KiB), outbox event ID, created_at |
| `bulk_operations` | `((tenant_id, operation_id) HASH)` | resumable subtree/bulk jobs (§5.6): kind, cursor, batch progress, pivot state, version |
| `type_mirror` | `(type_name)` | §2.1 |
| `outbox`, `outbox_counters`, `idempotency_records`, `saga_step_receipts` | per M0 | |

- `name_key` (design): Unicode NFC, then full case folding, UTF-8 bytes. Names: 1–255 UTF-8 bytes after NFC, no `/`, no control characters, not `.` or `..`. Invalid names are `invalid_request` (`invalid_name`).
- Every mutation listed in §19.1 writes, in the same transaction: the resource row (CAS on `version`), its folder entries, one journal entry (§4) and one outbox event (§9). The resource row stores its journal position.
- Rows referenced by other domains or the journal are tombstoned (`state = purged`) before physical removal; physical removal is after the recovery window and is M3/M8 (E-7). M2 never physically deletes resource rows.

## 4. Namespace journal (§19.1)

### 4.1 Sequencing

- Each tenant has J shards (policy default 64). `[R15]` Routing generation 1 is exactly the spec's `hash(resource_id) mod J`. A split (§4.3) subdivides one shard's residue class by the next hash bit (`(hash / J) >> depth & 1`), so children still receive disjoint resource-hash ranges and unsplit shards keep `hash mod J`. Hash (design): first 8 bytes of BLAKE3(resource_id bytes) as big-endian u64.
- A mutation locks `journal_counters` for its shard (`SELECT … FOR UPDATE`), checks `paused_at` under that lock, increments it, and uses the new value. If the shard is paused, the transaction rolls back and the writer waits **outside** the transaction (up to the 2 s policy) for the new routing generation `[R15]`. Aborts roll back the increment, so sequences are contiguous; a gap is a detectable loss (C.3-7).
- Journal entry fields: (tenant, shard, sequence, resource_id, operation ∈ {`create`,`activate`,`update`,`rename`,`move`,`trash`,`restore`,`purge_start`,`purge`,`acl_change`,`inherit_change`,`head_change`}, before, after). `head_change` is reserved for M3.
- Tenant journals are initialised lazily by the first mutation (counter rows created with `INSERT … ON CONFLICT DO NOTHING` under routing generation 1).

### 4.2 Retention

- Entries are retained for at least max(recovery window, sync cursor lifetime 30 d, max snapshot build time). In M2 nothing is removed; `low_watermark` = 1. Removal arrives with archiving (M3).
- A reader asking for a position below the low watermark gets `cursor_expired`.

### 4.3 Online shard split `[OP-2]`

Split is an epoch-fenced, resumable operation recorded in `bulk_operations`:

1. **Pause:** set `paused_at = next_sequence - 1` on the parent shard counter (CAS). Mutations routed to a paused shard wait (bounded, policy 2 s) and then return `unavailable` (retryable) — never write to it.
2. **Children:** create two child counters (`next_sequence = 1`) covering disjoint halves of the parent's hash range.
3. **Publish:** write `journal_routing` generation g+1, signed with the `journal-routing/v1` context (§17), only after the parent's entries up to `paused_at` are retained (M2: always) — in M3, archived or replayable.
4. **Resume:** mutations re-read routing (cached by generation) and write to the children. The parent shard is closed at `paused_at`.

- Trigger: lock-wait p99 > 5 ms for 5 minutes, or mutation rate > shard budget (policy). Tests trigger manually and at reduced thresholds.
- Old cursors (sync, M7) translate through the routing generations for their lifetime; M2 provides `translate(cursor_positions, from_gen) → positions` with tests.
- Crash at any step resumes from the operation record; a split never leaves two shards accepting the same hash range (verified by test with crash injection after every step).

## 5. Hierarchy operations (§4.3, §4.4, App. F.1)

### 5.1 Create (creation saga)

Every create goes through the M0 saga framework, even for content-less types, so `creating` exists exactly as F.1 defines it.

- Steps: (1) resources: insert row `creating` with folder entry `state_visible = false`, name reserved in `folder_names`, journal `create`, outbox `resource.creating`; (2) [M3: content steps]; (3) **pivot**, resources: CAS `creating → active`, `state_visible = true`, journal `activate`, outbox `resource.created`.
- Compensation before the pivot: CAS `creating → purged`, release the name, journal `purge`, outbox `resource.purged`.
- The API returns `201` with the resource **after the pivot** for content-less types (accepted/committed/completed are the same instant). Idempotency key required (App. C rule C4).
- Authorization: `create_child` on the parent (or `create_shared_space` on `core.tenant` for spaces). Type must be in the parent's `accepts`; depth ≤ 256 (`invalid_request`, `depth_limit`).
- `[R8]` Step (1) reads the parent's ancestor chain `FOR SHARE` (it conflicts with a concurrent move's `FOR UPDATE` of any chain member), computes depth from it, and raises ancestors' `height_bound` (§5.3) where needed.
- `[R11]` Create, like every mutation in §5 and §8, returns a consistency context, so the creator's next read waits for its own write instead of seeing `not_found`.

### 5.2 Rename, update

One resources transaction: CAS on `version` (client may send `If-Match` = resource ETag `"<version>"`; mismatch is `precondition_failed`), name-uniqueness swap in `folder_names`, folder-entry key change, journal, outbox. Permission: `edit`.

### 5.3 Move

- One resources transaction. Permissions: `move_out` on the source parent (and `edit` on the resource), `create_child` on the destination. Cross-space moves require both spaces' policy `allow_cross_space_moves` (default on) and type acceptance.
- **Cycle and depth safety under READ COMMITTED:** lock the moved row `FOR UPDATE`; read the destination's ancestor chain to the root with `FOR SHARE`; reject if the moved resource appears (`invalid_request`, `move_into_descendant`) or depth would exceed 256. Two opposite concurrent moves conflict on these locks; the loser retries (40001/40P01) and then sees the cycle. Test: concurrent opposite moves never create a cycle.
- `depth` is stored on the moved row only; descendants are not rewritten (§4.3). Depth of a descendant is derived by walking parents (bounded by 256). Because a move can deepen a subtree beyond 256, the move checks `depth(dest) + 1 + height_bound(moved) ≤ 256`.
- `[R8]` `height_bound` (smallint, per container) is an upper bound on the subtree height below it. Create and move raise it on each ancestor with an atomic `UPDATE … SET height_bound = $h WHERE … AND height_bound < $h` — the row is written only when the bound actually grows, so the space root is not a hot row, and concurrent raises cannot lose an update. It is never lowered in M2 (a too-high bound can only refuse a legal move, never allow an illegal one).
- Bumps the moved resource's `generation` (a move changes inherited access for the subtree, §6.6). Emits `resource.moved`.

### 5.4 Trash and restore (F.1)

- Trash: `active → trashed` on the target only; descendants keep their state and are hidden through the trashed ancestor (F.1). Requires `delete`, the type `trashable`, and no lock (`legal_hold` or retention → `locked`). Releases the name in `folder_names`. Journal `trash`, outbox `resource.trashed`.
- Restore: `trashed → active` when the parent is `active` and not hidden by a trashed ancestor, or with an explicit new parent (needs `create_child` there). Name conflict → `conflict` with `name_exists`; the client may pass a new name. Journal `restore`, outbox `resource.restored`.
- A resource whose ancestor is trashed is "hidden": reads return `resource_trashed` to callers who can view it (D.2), `not_found` otherwise.
- Trash listing: per space, resources with `state = trashed` the caller can view (§7.5).

### 5.5 Purge (content-less, M2)

`trashed → purging → purged`. Trigger: trash retention expiry (policy 30 d) by the worker (scan of `purge_schedule`), or explicit purge (`delete` permission + policy `allow_explicit_purge`, default on). Condition: no retention or legal hold on the resource or any descendant (a held descendant blocks the whole purge with `locked`). The purge of a container walks its subtree in bounded batches (§5.6) and purges descendants first.
- `[R7]` Descendants of a trashed container are usually still `active` (F.1). The purge moves each one through legal F.1 transitions only: `active → trashed` (system trash, `trashed_by = system:purge`, journaled) and then `trashed → purging → purged`. No `active → purging` transition exists. Object-backed types are refused with `conflict` (`purge_requires_m3`) until M3. Outbox `resource.purged` per resource; the authz projection drops tuples.

### 5.6 Bulk and subtree operations `[OP-2]`

- Batch move (`POST /api/v2/resources:batchMove`, ≤ 10,000 items) and subtree purge are `bulk_operations` with a durable record.
- `[R16]` **Each item is its own resources transaction** (its pivot), with its own journal entry and outbox event; a single-shard lock per transaction, so no multi-shard lock ordering arises. A batch is ≤ 100 items processed in sequence; progress (last completed item) is CASed into the operation record after each batch. Every item is re-authorized at its own transaction (a revocation mid-operation stops the remaining items, which report `not_found`/`permission_denied`). Resumable and idempotent per item.
- Response `202` with an operation resource (`GET /api/v2/operations/{id}`: `accepted`/`running`/`completed`/`blocked_for_operator`, per-item results as resource IDs and error codes only, no names). Readable only by its creator and by tenant auditors.

## 6. Authorization (authz domain `cs_authz`)

### 6.1 Projection

| Table | Key | Purpose |
|---|---|---|
| `proj_resources` | `((tenant_id, resource_id) HASH)` | type, parent, space, inherit, acl_version, generation, state, source position |
| `proj_tuples` | `((tenant_id, resource_id) HASH, relation, subject…)` | expires_at |
| `proj_subject_index` | `((tenant_id, subject_kind, subject_id) HASH, resource_id)` | lookup |
| `proj_group_edges` | `((tenant_id, group_id) HASH, member_kind, member_id)` | from identity |
| `proj_group_closure` | `((tenant_id, principal_id) HASH, group_id)` | transitive memberships, `closure_generation` |
| `proj_principals` | `((tenant_id, principal_id) HASH)` | user status, kind (member/guest), membership versions |
| `source_positions` | `((tenant_id, source_domain, partition) HASH)` | `applied_position`, `cluster_id` |
| `schemas`, `role_mappings`, `resource_types` | | §2 |
| `tenant_epochs` | `((tenant_id) HASH)` | authorization epoch (§6.5), version |

- **Projector** (worker role): for each (tenant, source domain, outbox partition) it reads the source outbox strictly after `applied_position`, in order, and applies each event in **one authz transaction** that also CASes `applied_position` from p to p+1 (idempotent, ordered, contiguous; App. C rule C9). A missing next sequence is a gap: the partition stalls, an alert fires, the watermark does not advance. Nothing is skipped.
- The projector reads the source outbox with a plain read on the source domain's pool and then writes authz in a separate transaction: no transaction spans domains.
- Source vector of a tenant = `{(cluster_id, resources, p, applied) | p < 16} ∪ {(cluster_id, identity, p, applied) | p < 16} ∪ {(cluster_id, authz, 0, schema_seq)}` ≤ 33 components (< 64, M0 §4).
- Group closure is recomputed for affected principals inside the transaction that applies a membership event; `closure_generation` increments. Limits from M1 (depth 32, members 10,000). A limit breach in the projection marks the closure `over_limit`, and checks depending on it return `invalid_request` (`group_complexity_limit`) — never a partial allow (6.4-11).
- Projection invariant (C.3-5), checked by the reconciler (§6.8): every projected tuple, parent and membership equals the authoritative row at the recorded position.

- `[R13]` **Rebuild** (new tenant projection, or after the reconciler finds divergence): never replays outboxes from position 0, because outboxes are retained only for the recovery window plus lag (§18.4). For each source domain the rebuilder opens one read-only REPEATABLE READ transaction, reads that domain's `outbox_counters` heads for the tenant **and** the authoritative rows (resources, tuples, users, groups, members) in the same snapshot, writes them to the projection in bounded authz batches, sets `source_positions` to those heads, and then resumes normal projection from the heads. While a tenant is rebuilding, every check for it returns `unavailable` (`projection_rebuilding`). On completion the tenant epoch increments. The M1 backfill (§11.1) uses the same snapshot read of identity tables.

### 6.2 ADS evaluation

- The ADS is a library (`cs-authz::ads`) running in every API node against the authz domain; logically one service (6.4-1). Only it interprets consistency vectors.
- `check(tenant, principal, resource, permission, required: ConsistencyRequirement) → Decision`.
  1. **Requirement.** `[R2]` The requirement is the merge (component-wise maximum) of: (a) every consistency context or handle the request carries (§6.3); (b) the **source-head barrier**: the tenant's current outbox heads in the resources and identity domains, read when the request arrives (two single-partition-key reads of `outbox_counters`, outside any transaction); (c) the epoch floor from the token's `av` (§17). The barrier makes every revocation committed before the request arrived binding on it, independently of projector or feed health. Concurrent requests of one tenant on one node may share a barrier read only if that read **started after** they arrived (single-flight).
  2. In **one read-only REPEATABLE READ authz transaction** (§17, M0 rev 7): read `source_positions` and `tenant_epochs`. If any component of the requirement is not dominated, or the epoch is lower: leave the transaction, wait (poll the projection, ≤ policy `ads_wait_ms`, default 1,000 ms), then retry; after the budget, `unavailable` (`projection_behind`, retryable, `retry_after_ms`, `consistency_token` = the unsatisfied requirement). Never evaluate on the older projection (6.4-4). A stalled, lagging or gapped projector therefore fails every protected request closed within the wait budget.
  3. Evaluate the permission expression in the same transaction: direct tuples, subject sets, computed relations, group closure, `parent->` walk up to the first `inherit = false` or the space root, bounded by depth 256 and a per-check row budget (policy `ads_max_rows_per_check`, default 2,048). Budget exceeded → `unavailable` with `authz_complexity` (fail closed).
  4. Expired tuples (`expires_at <= now()` of the authz DB) never grant. Tenant policy from the projection applies (suspended link sharing, §6.5).
- `Decision = { allow, snapshot_id, vector, epoch, schema_version, inputs, evaluated_at, expires_at }`. `snapshot_id` = BLAKE3 of the deterministic CBOR of (tenant, applied vector read in step 2, epoch). `expires_at` = min(evaluation time + cache TTL, earliest `expires_at` of any tuple that contributed to the allow) `[R3]`. `inputs` = the resource-side versions the allow depended on: (resource ID, `acl_version`, `generation`) for the target and every ancestor walked.
- **Write re-validation `[R2]` `[OP-5]` (owner decision 2026-11-27, rev 4):** a resources-domain write authorized by a Decision goes through two fences.
  1. **Resource fence:** inside the write transaction, it locks the target and the walked ancestors (`FOR SHARE`; the target `FOR UPDATE` where modified) and compares their `acl_version`/`generation`/`inherit`/`state` with `Decision.inputs`. Any difference rolls back and re-authorizes once. Resource-side revocations can never be bypassed by a concurrent write.
  2. **Age fence:** a Decision used for a write is at most `write_auth_max_age_ms` old (default 2,000 ms) when the transaction opens; older → re-check.
- **When a write is "after" a revocation (I.2 "zero unauthorized writes after commit"):** exactly when its authorization started — the source-head barrier read of §6.2 step 1 — after the revocation committed. Every such write is denied, because the barrier makes the revocation binding on its decision; zero such writes is the gate criterion (§19 suite 3). An identity-side revocation (group removal, user disable, session revoke) that commits while a write's check is already running is concurrent with that write, which may still commit; the overlap is bounded by the age fence (2 s) and is measured by the gate. App. C rule C1 forbids reading the identity domain inside the resources transaction, so no design closes the overlap to zero without a spec change.
- `batch_check` (≤ 1,000 items, one transaction, one barrier) is used by listings. `lookup(principal, permission, type, within)` (§6.3 spec): resources reachable from the principal's subjects through `proj_subject_index` plus descendants under granted containers within `within`, paginated with an HMAC cursor (§7.2), each candidate confirmed by `check`; ≤ 200 results and ≤ 4,096 scanned rows per page.
- The ADS rejects principals whose `proj_principals.status` is not `active` (disabled users) with deny.

### 6.3 Consistency contexts and snapshot handles (§6.4)

- `[R11]` **Every** mutation in §5, §8, §11 and §12 (create, rename, update, move, trash, restore, purge, share/link/inheritance changes, membership and role changes, schema registration) returns a **consistency context**: signed envelope `consistency-context/v1` (M0 §3) with payload `{v: 1, tid, iss, aud, sub (principal), vec: [[cluster_id, domain, partition, position]…], affected: [[kind, id, version]…], epoch: [deployment_epoch, tenant_epoch], iat, exp}`.
  - Positions are the writer's committed outbox (tenant, partition) sequence — known in the write transaction because `Outbox::append` returns it.
  - `[R11]` The server **merges** the requirement the request carried (all its tokens) into the new context's `vec` (component-wise maximum), so a client that holds only the newest context still carries every earlier requirement. Clients never order contexts by `iat`.
  - `iat`/`exp` are expiry checks only, never causal ordering. Lifetime policy `consistency_context_ttl_s` (default 600 s).
- Maximum encoded size: 2,048 bytes (binary envelope) (design). A tenant's full vector is ≤ 33 components (§6.1), which fits. `affected` holds ≤ 32 entries and is informational (cache hints); correctness depends only on `vec` and `epoch`. (rev 5) If the hints would exceed 32 entries, or would push the context past the 2 KiB limit, the server keeps as many of the most specific hints as fit and sets `affected_truncated: true` — this is a hint list, explicitly not a requirement, so nothing required is ever truncated `[R11]`. Contexts that would exceed the size limit for any other reason are an `internal` error, never truncated.
- **Snapshot handles** (`snapshot-handle/v1`): `{v, tid, sub, aud, handle_id, kind, exp}`, resolved to immutable content in authz `context_handles ((tenant_id, handle_id) HASH)`. Kinds: `vector` (requirements larger than the context limit; reserved for multi-tenant/federated futures) and `ancestry` `[R18]`: `{resource, generation, chain: [[resource_id, generation]…] (≤ 256, root last), acl_versions digest, epoch}` — the "signed ancestry snapshot handle" that M3 data-plane tokens carry (§6.7). The storage node resolves it through its local authorization snapshot cache; unknown or stale → deny. M2 issues and verifies ancestry handles in tests.
- Wire: response header `CS-Consistency: <base64url>` and, in JSON bodies, `consistency_token`. Requests send `CS-Consistency` with up to 4 comma-separated tokens; the server merges them.
- Rejection: bad signature, wrong `tid`/`sub`/`aud`, expired, unknown `v`, oversized, unknown handle → `invalid_request` with `consistency_token_invalid`. Never truncated, never ignored (6.4-9).
- Requests without a token still get the source-head barrier (§6.2 step 1), so "no token" never means "any projection state".

### 6.4 Decision tickets

`decision-ticket/v1`: `{v, tid, ticket_id, sub, sid, aud (node or channel class), op, resource, version_or_channel, snapshot_id, epoch, iat, exp}`; lifetime policy `decision_ticket_ttl_s` default 60 s. M2 issues them only in tests (internal API); storage (M3) and realtime (M6) consume them. A ticket never replaces revocation checks (6.4-10).

### 6.5 Revocation sequencer and epoch

- `[R4]` Revocation sources (outbox events, §9): `resource.acl_changed`, `resource.moved`, `resource.inherit_changed`, `resource.trashed`, `resource.purged`, `share.updated` (any role change; downgrades revoke), `share.revoked`, `share.expired`, `link_share.updated` (role, password, expiry or audience change), `link_share.revoked`, `link_share.expired`, `identity.group.membership_changed` (removals), `identity.user.disabled`, `identity.session.revoked`, `identity.credentials.changed`, `identity.tenant.policy_changed` (tightening only, see below), and every epoch increment.
- **Policy tightening `[R4]`:** setting `link_sharing` below a link's audience (or to `disabled`) suspends those links immediately: the ADS reads the tenant policy from the projection and denies `link:` subjects that the policy no longer permits; re-loosening the policy restores them. Setting `external_sharing = disabled` does not remove existing guest shares (it governs new shares); admins revoke existing ones explicitly. Each tightening emits a revocation record and increments the tenant epoch.
- The projector, in the **same authz transaction** that applies such an event, appends a revocation record to `revocation_feed ((tenant_id) HASH, tenant_seq ASC)` with the next per-tenant sequence (per-tenant counter row under lock: contiguous) and updates `tenant_feed_heads ((tenant_id) HASH)` `{head, dirty = true}`. `[R12]` There is no counter shared between tenants. "Emitted" ≠ "propagated": propagation is measured at consumer application (§6.7).
- Record (signed `revocation-record/v1`): `{v, tid, tenant_seq, epoch: [deployment, tenant], event_id, source: [cluster_id, domain, partition, position], kind, affected: principal | session | group | resource subtree root | tenant (policy/epoch), new_generation_or_version}`. Subtree revocation names only the root and its new generation (6.6-3).
- `[R12]` Signing uses the authz signing key **held in process memory** (unwrapped once from the KMS at start and on rotation, zeroizing buffer); signing is a local CPU operation, never a KMS call inside a transaction (§18.2).
- **Authorization epoch `[R20]` `[OP-6]`:** the pair (deployment epoch, tenant epoch), ordered lexicographically, stored in `deployment_epoch` (singleton) and `tenant_epochs`. Tenant epoch increments on: schema-version changes for the tenant's types, projection rebuild, policy tightening. Deployment epoch increments on restore/recovery (§23, M8) and outranks every tenant epoch. Every increment emits a revocation record of kind `epoch`. Consumers seeing either component regress go stale.

### 6.6 Watermark heartbeat

- Publisher: any `worker` node with the authz publisher task, every 250 ms (≤ 500 ms required). `[R12]` In **one** authz transaction it: locks `heartbeat_state` (singleton: `hb_seq`, `deployment_epoch`) `FOR UPDATE`; reads up to 1,000 `tenant_feed_heads` rows with `dirty = true` (index `tenant_feed_heads_dirty_idx`, hash-sharded on a 64-way bucket of tenant_id); writes `hb_seq + 1`; clears `dirty` with a CAS on the head value it read (a head that moved meanwhile stays dirty); inserts the heartbeat into `heartbeats ((hb_bucket) HASH, hb_seq ASC)` with hb_bucket = hb_seq / 4096. Because heads are read under the singleton lock, a later `hb_seq` can never carry an older head for a tenant than an earlier one (monotone). More than 1,000 dirty tenants roll into the next heartbeat; the lag is measured.
- Heartbeat (signed `watermark-heartbeat/v1`, in-memory key as §6.5): `{v, iss, publisher_id, hb_seq, deployment_epoch, changed: [[tenant_id, head, tenant_epoch]…] (≤ 1,000), emitted_at}`. Multiple publishers are safe (CAS on the singleton). Heartbeats are retained 10 minutes.
- `emitted_at` is informational. Freshness is measured **on the consumer's monotonic clock** from the moment it first observed a new `hb_seq` (no cross-node clock comparison).
- Delivery (design): consumers read `heartbeats` beyond their last `hb_seq` every ≤ 100 ms, and then the `revocation_feed` of each changed tenant beyond their applied `tenant_seq`. Valkey is not on the path, so losing Valkey never stales consumers (§18.5). S is a bound, not a polling interval.

### 6.7 API-node consumer and fail-closed

- State (per node, in memory): last verified `hb_seq` and its local receipt instant; applied `tenant_seq` and epoch per tenant seen; deployment epoch.
- **Stale** if any: heartbeat age (local monotonic) > S; a tenant head advertised in a heartbeat observed more than S ago is not yet applied; an `hb_seq` or `tenant_seq` gap the node cannot fill from retained heartbeats/feed; signature or decode failure; epoch regression; unknown record version; loss of position.
- Stale API node: every protected request → `unavailable` (`revocation_stale`, 503, retryable, `retry_after_ms`), and `/readyz` fails the `revocation` barrier. Public, explicitly non-sensitive routes (health, JWKS, sign-in, link resolve's not-found path) are unaffected. No cached allow is used while stale (6.6-12).
- Note `[R2]`: the feed and heartbeat drive **cache invalidation and node staleness**. They are not what makes a decision fresh: every decision is already bound by the source-head barrier (§6.2). A stalled projector shows up as `projection_behind` on requests within the ADS wait budget, and as stale consumers once tenant heads stop advancing past S.
- Startup: read and verify the latest heartbeat, then load all `tenant_feed_heads` (bounded paged scan) as the starting positions, with an **empty** decision cache and no Valkey reads until the node is fresh (see §6.8). Ready when a newer heartbeat has been observed and applied contiguously. A gap older than the 10-minute heartbeat retention forces the same reload (and a cache flush).
- Applying a record: invalidate in-process cache entries keyed by the affected resource (and, for subtree roots, every entry whose `inputs` contain the root), principal, session, group or tenant; then advance the position.
- Measurement (gate): per record, `authoritative commit (source txn) → sequenced → in heartbeat → observed → applied` latencies as Prometheus histograms; the gate harness measures 99% ≤ 2 s and 100% ≤ S.

### 6.8 Caches, metrics and reconciler

- `[R3]` A cache entry stores the full Decision: its `vector`, `epoch`, `inputs` and `expires_at`. Key: (tenant, resource, principal, permission, schema version). An entry is usable only if **all** hold: the node is not stale; the entry's vector dominates the request requirement (including the barrier); its epoch equals the current epoch; `expires_at` is in the future; and the node has not applied any revocation record for the entry's tenant at a `tenant_seq` above the one current when the entry was stored (each entry records that `tenant_seq`). Otherwise it is a miss.
- In-process LRU (bounded, policy) plus Valkey (`cs:{tenant}:authz:…`, TTL ≤ 60 s). An entry read from Valkey is checked by the same rule; because it carries its own vector and `tenant_seq`, an entry written by another node is never usable on a node that has applied a later record or whose requirement is newer. A node that is stale or starting never reads Valkey. Valkey loss = misses only (6.3-3, 8.2-2, 18.5-1).
- Metrics (25.2-4): check latency (cached/uncached), cache hit ratio by tier, read-throughs, ADS waits and `projection_behind` count, projector lag per source partition, revocation lag per consumer and stage, heartbeat age, and data-plane/link token rejections by reason.
- Reconciler (worker): samples projected rows against authoritative rows at recorded positions; any divergence is an alert and triggers a tenant rebuild (§6.1, fail closed, epoch++). It never "fixes" by granting.
- Incident classification (I.3-2): any measured breach of the revocation bound, and any reconciler divergence that granted access, is logged as a security incident (structured event `security_incident`), never counted against an error budget.

## 7. Listings (§19.3)

### 7.1 Buckets and re-bucketing `[OP-2]`

- B = 1 (bucket 0) below the threshold (policy 100,000 entries), else B = 64 (policy `listing_buckets`), bucket = `hash(entry_id) mod B`.
- Re-bucketing (online, `bulk_operations`): `folder_layout` gets `target_buckets` and `layout_generation + 1`; writers dual-write (old and new layout) while state = `migrating`; a background copier moves rows in batches; when complete, readers switch to the new layout and old rows are removed. Listings during migration read the old layout (complete) until the switch. Cursors carry no bucket layout, so they stay valid.
- `[R9]` **Writer/switch fencing:** every folder-entry write reads `folder_layout` `FOR SHARE` inside its transaction and writes according to the state it read under that lock. State changes (`stable → migrating`, `migrating → switched`) take the row `FOR UPDATE`, so no writer can commit against a layout state that has already changed. The copier marks progress per batch; the switch happens only after a final verification pass under the `FOR UPDATE` lock (count per bucket in old = new). Test: a writer interleaved at every point of the protocol never loses or duplicates an entry.
- **Shrink (merge):** the same protocol with `target_buckets = 1` when the size falls below threshold / 4 (hysteresis avoids flapping) (L.6 "split/merge").
- Size estimate (design): each insert/delete updates one of 16 hashed sub-counters in `folder_size_shards` (not a single parent counter, 26-3); the trigger reads the sum.

### 7.2 Cursors

- HMAC-SHA256 with a versioned key from the KMS (`listing-cursor` key, rotated; previous version accepted for one cursor lifetime). Format: `lc1.<base64url(cbor payload)>.<base64url(tag)>`, tag over `"cs-listing-cursor/v1" 0x00 payload`.
- Payload: `{v, tid, sub, folder, order, last_key, last_entry, filters_digest, snapshot_id (null in M2), authz: {vec, epoch} | {handle_id}, schema_version, exp}`. `[R10]` `authz` is the **requirement** each later page must satisfy: the merged requirement of the previous page (vector and epoch, ≤ 33 components, or a snapshot-handle ID when larger). Each page merges it with its own barrier, so pages never go back in consistency. Lifetime policy `listing_cursor_ttl_s` (default 3,600 s). No bucket layout (19.3-2).
- Invalid, wrong tenant/principal, or tampered → `invalid_request` (`cursor_invalid`); expired → `cursor_expired`. `[R19]` `cursor_expired` is reused for listing cursors with the same D.2 meaning (the position is no longer valid; restart the listing); D.3 allows a core code to cover the same meaning in another context.

### 7.3 Pages

- Each page is a READ COMMITTED read strictly after `(last_key, last_entry)`, merging B bucket streams (k-way merge, each stream bounded by page size).
- Visible = `state_visible` and not trashed. Every candidate is filtered by `batch_check(view)`. Page size ≤ 200 (default 100). `[R17]` Bucket streams are fetched lazily in chunks of 32 rows; a page reads at most 4,096 candidate rows in total (fixed); if the budget is hit, it returns the entries found plus a cursor (possibly an empty page with `next_cursor`) — never an unbounded scan.
- The folder itself is re-checked on every page: trashed/hidden → `resource_trashed` (if the caller can view) else `not_found`; lost view → `permission_denied` per 19.3-5 (the spec chooses `permission_denied` here, App. D: the caller had view and learns only that it lost it).
- Sort orders: `name` (default), `modified`, `type`. Guarantees exactly as §19.3; QA tests them with concurrent mutation (stable entry exactly once, never twice under one key).

### 7.4 Endpoints

`GET /api/v2/resources/{id}/children?order=&page_size=&cursor=`, `GET /api/v2/spaces` (spaces the caller can view, via lookup), `GET /api/v2/spaces/{id}/trash`, `GET /api/v2/shared-with-me` (lookup over direct grants).

## 8. Sharing (§6.5)

### 8.1 Shares

- `POST /api/v2/resources/{id}/shares` `{subject: {user|group|email}, role, message?, expires_at?}`; requires `share`. Role → relations via the type's role mapping (authz `role_mappings`, mirrored to resources like types). Granting a role above the sharer's own effective role is `permission_denied` (`role_above_own`).
- One resources transaction: share row + tuples + `acl_version++` + journal `acl_change` + outbox `share.created` (+ `resource.acl_changed`). Returns a consistency context.
- `DELETE …/shares/{share_id}` and role change: same pattern, outbox `share.revoked` / `share.updated` (revocation sources, §6.5).
- Expiry: the ADS never honours expired tuples (§6.2); the worker additionally revokes expired shares (state `expired`, tuple removal, outbox `share.expired`).
- `GET …/shares` lists shares to callers with `share`; callers with only `view` see their own grant only.
- **Inheritance break:** `PUT /api/v2/resources/{id}/inheritance {inherit: bool}` (needs `share` on the resource **and** that the caller keeps `share` after the change, else `conflict`, `would_lock_out`). Bumps `generation` and `acl_version`; outbox `resource.inherit_changed`. Listings and the share dialog show `inherit = false` (6.5-5).

### 8.2 Guests and external sharing `[OP-3]`

- Policy `external_sharing` ∈ {`disabled` (default), `requires_approval`, `allowed`}, and `guest_domains_allowlist` (optional, ≤ 100 domains).
- **Share to an email `[R14]`:** the subject is the normalized address. The server resolves it: an active tenant member with that address → a normal user share; otherwise the external path. **The response has one shape in every case** — `{share_id, subject: {email}, role, state, invite: "sent" | "pending_approval" | "none"}` — and names no user, so a caller learns nothing about which addresses belong to tenant members. When `external_sharing = disabled`, an address that matches no member gets `state: "rejected"` in the same shape (not an error), and members still get the share.
- **Guest-share saga:** (1) identity: find or create guest user `kind = guest, status = invited`, idempotent on (tenant, normalized email); no secret is created here. (2) **pivot**, resources: share + tuples (`state = active`), or `pending_approval` with no tuple when approval is required. (3) post-pivot, forward-only: identity mints a setup link (M1 format, stored as SHA-256 only) in its own transaction and hands it to the M1 `Notifier` after commit, outside the transaction. `[R1]` The link is **never** returned in any API response, stored in an idempotency record or saga receipt, or logged; replays of the share request return the same response shape without secrets. A lost email is recovered by `POST …/shares/{share_id}:resend-invite` (needs `share`), which mints a new link and invalidates the previous one.
- **No compensation that disables users `[R14]`:** a pre-pivot failure leaves at most an `invited` guest with no shares. The reconciler disables invited guests that have no active or pending share after 30 days (policy `guest_invite_gc_days`); it re-checks under the identity row lock and the resources share index, so it never races a later saga for the same address into removing a live share.
- Approval: `GET/POST /api/v2/admin/share-approvals` (needs `administer` on `core.tenant`); approve = tuples written + `share.approved` + invitation sent; reject = `share.rejected`.
- Guest restrictions (5.1-1): guests cannot create shared spaces, cannot share externally, cannot create link shares, see the directory filtered (§10), and get no personal space unless policy `guest_personal_space` (default off). Guests are never `core.tenant#member` (§2.3).

### 8.3 Link shares

- Token: `ls1.<tenant_id base64url>.<128 random bits base64url>` (6.5-3; same partition-selector pattern as M1 `rt1`). Stored as SHA-256; never logged.
- Create: `POST /api/v2/resources/{id}/links {role ∈ Viewer|Commenter|Editor, audience, password?, expires_at?}`; Manager/Owner are refused (`invalid_request`). Needs `share` and tenant policy `link_sharing` (`disabled` / `tenant` (default) / `anyone`). Password: Argon2id server-side (parameters in §15), 8–256 chars. The link subject `link:<link_share_id>` gets the role's tuples. Changes (`PATCH …/links/{id}`: role, password, expiry, audience) emit `link_share.updated` `[R4]`.
- `[R6]` Link principals are capped as in §2.3: view, comment, and (Editor) edit existing resources. They can never create, move, trash, share, create links or see the directory. Content they edit records `modified_by = link:<id>` (and the user, for tenant-audience links).
- **Resolve:** `POST /api/v2/links/resolve {token, password?}` → a **link access token** `[R6]`: Ed25519 JWS with `typ: link+jwt`, signed with a separate KMS key (`link-token`, versioned) so it can never verify as an access token and vice versa. Claims: `iss`, `aud`, `tid`, `sub = link:<id>`, `lnk`, `scp = resource:<id>`, `iat`, `exp` (≤ 600 s), `jti`, `cnf.jkt` when a DPoP proof is sent.
  - Audience `anyone`: no user is involved.
  - Audience `tenant`: the request must also carry a valid user access token whose `tid` equals the link token's tenant (otherwise the same `not_found` as an unknown link). The link token then also carries `act = user:<id>`, `sid` and `sgen` from the user's token; every request using it checks that session exactly as M1 rev 14 checks access tokens, so sign-out or session revocation ends link access too. The ADS evaluates as the union of the user and the link subject, under the link cap.
  - Unknown, revoked, expired, suspended (policy) or wrong-password links all return the same `not_found` with equal timing (enumeration resistance). Rate limits per token hash and per source, and a global cap on concurrent Argon2 verifications per node (excess → `rate_limited`) `[R22]`.
- Link tokens are evaluated by the ADS on every request (tuple present, link `active`, unexpired, policy permits its audience); revoking, expiring or suspending the link revokes access within the bound.
- Shell route `/s/{share-token}` (§14.1) resolves the link client-side.

## 9. Resource events (§4.6)

Resources outbox events (deterministic CBOR, `partition_key` = subject resource ID): `resource.creating`, `resource.created`, `resource.updated`, `resource.renamed`, `resource.moved` (old/new parent, new generation), `resource.trashed`, `resource.restored`, `resource.purge_started`, `resource.purged`, `resource.acl_changed` (acl_version, tuple delta), `resource.inherit_changed`, `share.created|updated|revoked|expired|approved|rejected`, `link_share.created|updated|revoked|expired`, `journal.routing_changed`. `resource.version_published` is reserved for M3. Each carries the journal position. Authz outbox: `authz.type.registered`, `authz.schema.registered`. Identity outbox (M1 + M2): `identity.user.created` also triggers personal-space creation (§11.2).

## 10. Directory (§5.7)

- `GET /api/v2/directory/users?query=&cursor=`, `GET /api/v2/directory/groups?…`, `GET /api/v2/directory/users/{id}`. Fields: display name, photo (object ref, M3; null until then), title, department, manager. Presence: omitted until M6.
- Authorization: `read_directory` on `core.tenant`. Guests: only users and groups that appear as subjects on resources the guest can view, plus the users who shared with them (design), via `proj_subject_index`.
- Served by the identity domain (directory data) after an ADS check; the guest filter is evaluated in the authz projection, then the identity read fetches only allowed IDs (no cross-domain transaction).
- The people picker uses `?query=` prefix search on `users_login_idx` / a new `users_display_name_idx` (identity expand migration).

## 11. Cross-domain bootstrapping

### 11.1 Tenant resource and first admin

- Resources worker consumes `identity.tenant.created` → creates `core.tenant` resource (idempotent per tenant). `[R13]` Existing M1 tenants are backfilled from a REPEATABLE READ snapshot of the identity `tenants` table (and `users` for personal spaces), then consumption continues from the outbox heads read in that snapshot. Outbox replay from position 0 is never assumed.
- First-admin setup completion (M1 J.4 step 4) emits `identity.setup_link.completed` (new event, M1 additive change, §17) → resources worker writes `admin` tuple for that user on `core.tenant`. Until that tuple's position is projected, admin requests return `unavailable` with the consistency token — never an allow without the tuple.
- `cs admin` CLI keeps working (M1 §0) and gains `cs admin grant-tenant-admin` (resources-domain transaction, outbox) for recovery from lost admins.

### 11.2 Personal spaces and membership

- Resources worker consumes `identity.user.created` (members, and guests if policy) → personal space `core.space` with `owner` = user, idempotent on (tenant, user, kind=personal).
- `[R5]` There are no `core.tenant#member` tuples. `member` is computed from `proj_principals` (§2.3); `identity.user.disabled` is still a revocation source through the projection.
- `[OP-8]` Personal spaces are not trashable. When a user is disabled, their personal space stays unchanged (owned, inaccessible to them while disabled); a tenant admin may transfer its ownership under the §12 rule.

## 12. HTTP admin API (M1 §0, §6.8)

Under `/api/v2/admin/…`, each call checked with the ADS on the `core.tenant` resource (`administer`, or `audit` for reads where noted):

- Users: list/get (audit), create invitation, disable, enable, update profile — identity-domain transactions with outbox.
- Groups: create, rename, delete (empty only), add/remove member — M1 semantics (cycle rejection, limits).
- Tenant roles: grant/revoke `admin`, `auditor`, `support` (resources-domain tuples on `core.tenant`). `[R21]` Revoking the last admin → `conflict` (`last_admin`), where admins are counted as **direct** `admin` tuples whose subject is an active user (group grants and disabled users do not count). The check runs in the revoking transaction under a CAS on the `core.tenant` row's `acl_version`, which serializes concurrent revokes.
- Spaces: list all (audit, names only). `[OP-7]` Transfer ownership only when the current owner is disabled or removed; requires step-up; emits `admin.space.owner_transferred` for M4 audit. Shared spaces are trashable by their owner or a tenant admin (`administer`) `[OP-8]`.
- Share approvals (§8.2). Policies: read/update tenant policies in their C13 ranges (`identity.tenant.policy_changed`).
- Every admin write requires step-up (M1 §2.3, ≤ 5 min) and an `Idempotency-Key`.
- Cluster administrator: deployment-level, remains CLI-only until M8.

## 13. Operation → permission and existence hiding (App. D.3)

| Operation | Permission |
|---|---|
| get resource, list children, read metadata | `view` |
| rename, update metadata | `edit` |
| move | `edit` + `move_out` (source parent) + `create_child` (dest) |
| create | `create_child` (parent) |
| trash, restore, purge | `delete` |
| list/create/revoke shares, links, inheritance | `share` |

Error selection for an operation on resource R by caller C (D.3-1):

1. R missing, in another tenant, `creating`, `purging`/`purged`, or C lacks `view` → `not_found`.
2. R or an ancestor trashed and the operation is not restore/purge/trash-listing → `resource_trashed` (C can view).
3. C can view but lacks the operation's permission → `permission_denied`.
4. Then state/precondition checks (`conflict`, `precondition_failed`, `locked`).

- The cross-tenant check is structural: the tenant comes only from the authenticated token (`tid`); every query is keyed by it; a URN whose tenant differs from `tid` is `not_found` (15.2-1, L.5-1).
- Responses for `not_found` are byte-identical apart from `request_id`/`instance`, whether the resource is absent, foreign or hidden. Timing: the check path is the same (the ADS runs even for absent IDs against an empty projection row) (design).
- Destination-side errors in a move follow the same rule for the destination.

## 14. Frontend (M2)

- Shell (14.1-1/2): navigation rail (spaces, shared with me, trash), routes `/r/{urn}` (open resource: in M2 the shell's built-in browser for fixture types and spaces), `/s/{token}` (link resolve, password prompt), `/{app-id}/…` reserved (404 page until M5). Account menu from M1.
- Components in `@cs/components`: `cs-share-dialog` (roles, people picker, link creation with audience/password/expiry, inheritance-break indicator and toggle, pending approvals, invitation status `sent`/`pending_approval` and "resend invitation"; never an invitation link `[R1]`), `cs-people-picker` (directory search, groups, emails for external sharing per policy), `cs-resource-picker` (browse spaces/folders, filter by type, permission-aware), `cs-listing` (virtualized, cursor paging, sort, empty/error/forbidden/trashed states), `cs-trash-view`.
- SDK: typed clients generated from or checked against `docs/contracts/openapi/m2.yaml`; consistency-token store per tenant `[R11]` (in memory; holds the tokens returned by writes whose responses have not yet been superseded; sends up to 4 as `CS-Consistency`; when a response returns a merged context, every token that request sent is replaced by it; never orders tokens by `iat`; dropped on sign-out); handling of `unavailable` with `consistency_token` (retry with backoff, D.3). `[R19]` On `consistency_token_invalid` the SDK drops the offending tokens (expired or from a previous key), retries the read once without them, and reports the drop to telemetry; a write is never retried without its tokens.
- No backend implementation details in components (CLAUDE.md). WCAG 2.2 AA; all strings localized.

## 15. Policies and ranges (erratum C13 additions, owner-approved 2026-11-27) `[OP-4]`

| Policy | Default | Proposed range | Source |
|---|---|---|---|
| Trash retention | 30 d | 1–3650 d | §4.4 default |
| Journal shards per tenant J | 64 | 1–4096 | §19.1 default |
| Journal shard split: lock-wait p99 threshold / window | 5 ms / 5 min | fixed | §19.1 |
| Paused-shard write wait | 2 s | 0.1–10 s | design |
| Listing bucketing threshold | 100,000 | 1,000–10,000,000 | §19.3 default |
| Listing buckets B (above threshold) | 64 | 2–1024 | design |
| Listing cursor lifetime | 1 h | 5 min–24 h | design |
| Listing page size (max) | 200 | fixed | design |
| Consistency context lifetime | 600 s | 60–3600 s | design |
| Consistency context max encoded size | 2 KiB | fixed | design `[R11]` |
| Decision ticket lifetime | 60 s | 5–300 s | design (matches §6.7 read token) |
| ADS wait budget for an unsatisfied vector | 1,000 ms | 0–10,000 ms | design |
| ADS rows per check | 2,048 | 256–65,536 | design |
| Heartbeat interval | 250 ms | 50–500 ms | §6.4 (≤ 500 ms) |
| Consumer feed poll interval | 100 ms | 10–250 ms | design |
| Decision cache TTL (Valkey) | 60 s | 1–300 s | design |
| External sharing | disabled | disabled / requires_approval / allowed | §6.5, `[OP-3]` |
| Link sharing (max audience) | tenant | disabled / tenant / anyone | §5.1, `[OP-3]` |
| Link-resolve rate limit per link / per source | 10 / min, 60 / min | 3–100, 10–1000 / min | design |
| Members create shared spaces | on | 0–1 | design |
| Cross-space moves allowed | on | 0–1 | §4.3 |
| Explicit purge allowed | on | 0–1 | design |
| Guest personal space | off | 0–1 | design |
| Batch move size (max) | 10,000 | fixed | design |
| Write authorization max age (`write_auth_max_age_ms`) | 2,000 ms | 500–5,000 ms | design `[R2]` |
| Guest domains allowlist | empty (any domain) | ≤ 100 domains | design `[R22]` |
| Guest invitation GC | 30 d | 1–365 d | design `[R14]` |
| Shard mutation-rate budget (split trigger) | 2,000 mutations/s per shard | 100–100,000 /s | design `[R22]` |
| Heartbeat changed-tenants per heartbeat | 1,000 | fixed | design `[R12]` |
| batch_check items / lookup page / lookup scanned rows | 1,000 / 200 / 4,096 | fixed | design `[R22]` |
| Listing page scan budget | 4,096 rows | fixed | design `[R17]` |
| Link password Argon2id | m = 64 MiB, t = 3, p = 1 | fixed (matches M1 client KSF) | design `[R22]` |
| Concurrent link-password verifications per node | 4 | 1–64 | design `[R22]` |

## 16. Roles, processes and readiness

- `api` role: HTTP routes, ADS library, revocation consumer.
- `worker` role (enabled in M2): projector, revocation sequencer (inside the projector transaction), heartbeat publisher, reconciler, creation/guest-share saga reconcilers, resources workers (§11), trash-retention purge, share expiry, bulk operations, shard split, re-bucketing. Every task is safe with N concurrent workers (CAS on positions/records; no single-leader assumption). `control` stays refused until M8.
- `/readyz` (M0 §7) adds barriers: `revocation` (consumer not stale), `projection` (api: authz reachable and heartbeat observed), `listing_cursor_key` and `consistency_key` (KMS keys loadable).

## 17. Changes to earlier contracts (applied at freeze)

- **M0 rev 7:** (a) signing context registry adds `journal-routing/v1`; `snapshot-handle/v1` payloads gain a `kind` field (`vector`, `ancestry`) `[R18]`; signing keys for in-transaction signing (revocation records, heartbeats) are held unwrapped in process memory `[R12]`; (b) a read-only REPEATABLE READ helper is allowed for ADS evaluation (in addition to journal reads); (c) `cs-crypto` gains an HMAC-SHA256 cursor helper with domain-separation prefix; (d) `ShareId`, `LinkShareId`, `SchemaId`, `TicketId`, `HandleId`, `HeartbeatPublisherId`.
- **M1 rev 17:** (a) access-token claim `av` (§5.5, 5.5-2) = the authorization epoch at issuance, encoded as the erratum C14 pair `[deployment, tenant]` (rev 5; rev 4 said u64). The ADS treats it as a minimum epoch for requests carrying no consistency token; a token whose `av` is greater than the projection's epoch waits/fails `unavailable` (never evaluates on an older epoch); (b) link access tokens `[R6]` (§8.3): `typ: link+jwt`, separate KMS key `link-token`, claims `lnk`, `scp`, `act`, `sid`/`sgen` for tenant-audience links; verifiers of `at+jwt` reject `link+jwt` and vice versa; (c) new identity events `identity.setup_link.completed`, `identity.tenant.policy_changed`, `identity.user.enabled`; (d) `users_display_name_idx` expand migration; (e) admin HTTP API (§12) replaces "no HTTP admin API" in M1 §0.

## 18. New error detail codes (`errors[].code`)

| errors[].code | Under | Meaning |
|---|---|---|
| `unknown_resource_type` | `invalid_request` | type not registered |
| `schema_invalid` | `invalid_request` | schema validation failed (§2.2) |
| `invalid_name` | `invalid_request` | §3 name rules |
| `depth_limit` | `invalid_request` | depth > 256 |
| `move_into_descendant` | `invalid_request` | move would create a cycle |
| `type_not_accepted` | `invalid_request` | parent does not accept the child type |
| `name_exists` | `conflict` | name taken in the parent |
| `would_lock_out` | `conflict` | inheritance change removes the caller's own `share` |
| `last_admin` | `conflict` | revoking the tenant's last admin |
| `purge_requires_m3` | `conflict` | object-backed purge before M3 |
| `role_above_own` | `permission_denied` | granting a role above one's own |
| `external_sharing_disabled` | `permission_denied` | tenant policy |
| `link_sharing_disabled` | `permission_denied` | tenant policy |
| `guest_restricted` | `permission_denied` | a guest called share-to-email (rev 16) |
| `consistency_token_invalid` | `invalid_request` | §6.3 |
| `cursor_invalid` | `invalid_request` | §7.2 |
| `authz_complexity` | `unavailable` | ADS row budget exceeded (fail closed) |
| `revocation_stale` | `unavailable` | node stale (§6.7) |
| `projection_behind` | `unavailable` | vector not satisfied within the wait budget |
| `projection_rebuilding` | `unavailable` | tenant projection rebuild in progress (§6.1) `[R13]` |
| `group_complexity_limit` | `invalid_request` | (M1 code, reused) group depth or cardinality limit hit in the projection (§6.1) `[R19]` |

The OpenAPI document `docs/contracts/openapi/m2.yaml` (frozen with this contract) lists every M2 route with its possible codes; M1 routes are added to it retroactively (3.4-1).

## 19. M2 gate (plan §5) and test obligations

Blocking QA suites (independent, from the spec):

1. **Cross-tenant (L.5 subset):** for every M2 endpoint, a tenant-B principal attempts read, list, share, link resolve, lookup, directory and admin on tenant-A data, including crafted URNs, cursors (A's cursor replayed by B, tenant field swapped), consistency tokens and snapshot handles from A, link tokens with a swapped tenant segment. Every attempt: `not_found` or `permission_denied`, never data.
2. **Existence hiding:** byte-identical `not_found` for absent / foreign / hidden; `permission_denied` only with view; `resource_trashed` only with view.
3. **Revocation bound:** for each revocation kind (§6.5 list), measure commit → denial at the API; 99% ≤ 2 s, 100% ≤ S, zero unauthorized writes after commit. With a stopped heartbeat publisher, an injected feed gap, a corrupt signature and an epoch regression: the node is stale within S and fails closed. Nested-group removal and simultaneous read/revoke cases (L.6-4). `[R2]` With the projector paused, a revocation committed before a request makes that request fail closed (`projection_behind`), never allow; concurrent write vs. ACL change never commits a write the ACL change forbade (write re-validation). `[R3]` A Valkey entry written by node A is never used by node B after B applied a later revocation; a share expiring mid-TTL stops granting at its expiry.
4. **Listing guarantees:** concurrent creates/renames/moves/trashes during paginated listings, with and without re-bucketing (grow and shrink) in progress, including a writer interleaved at every step of the layout switch `[R9]`; assert §19.3 guarantees; cursor tamper/expiry; later pages enforce the cursor's authz requirement `[R10]`.
5. **Stale projection fail-closed:** paused projector + a write's consistency token → `unavailable` within the wait budget, never an allow on the older projection; Valkey down → correct decisions (misses only).
6. **Crash injection:** creation saga, guest-share saga, bulk move, shard split, re-bucketing, projector (crash between source read and authz commit), heartbeat publisher (two concurrent publishers, heads stay monotone `[R12]`), tenant rebuild `[R13]` — after every step.
7. **Journal:** contiguity per shard under concurrent writers, gap detection, positions on resource rows, split correctness.
8. **Performance smoke** on the dev host (not H.2 evidence): cached check, metadata read/write, listing page latencies recorded; H.2 targets are M8 on the reference cluster.

9. **Hierarchy races:** concurrent opposite moves never create a cycle; concurrent create-under-deepening-move never exceeds depth 256 `[R8]`; subtree purge uses only F.1 transitions `[R7]`.
10. **Sharing security:** share-to-email responses are identical for member and non-member addresses `[R14]`; no API response, idempotency record, saga receipt or log contains an invitation link `[R1]`; link tokens never verify as access tokens and vice versa, tenant-audience link tokens die with the user's session, a user token from another tenant gets `not_found`, link principals are refused create/move/trash/share `[R6]`; policy tightening suspends links within the bound `[R4]`.

Plus: log-scan for link tokens, link passwords, invitation links, cursors' HMAC keys (extends M1 §9).

## 20. Slices (implementation order after freeze)

1. **B1** cs-resources schema, journal, hierarchy CRUD, creation saga, trash/restore/purge, outbox events.
2. **B2** cs-authz: registry, schema validator, core schemas, projector, source positions, ADS check/batch/lookup, consistency contexts/handles, decision tickets.
3. **B3** revocation sequencer, heartbeat, API consumer, fail-closed, caches, readiness barriers, metrics.
4. **B4** sharing, guests saga, links, inheritance, directory, admin API, `av`, OpenAPI.
5. **B5** listings, cursors, buckets/re-bucketing, bulk operations, shard split.
6. **F1** SDK clients + consistency store; **F2** shell navigation, listing/trash views, pickers; **F3** share dialog and link flow.
7. **QA** suites §19 from the frozen contract, in parallel.

## Changelog

- 2026-11-26 rev 1: initial draft for QA review (Team Leader). Open points OP-1 … OP-4.
- 2026-11-27 rev 2: QA review M2-R1 … M2-R22 resolved (tags `[Rn]`): guest invitations only through the Notifier, never returned (R1, blocker); source-head barrier and write re-validation bind every decision to authoritative commits (R2, blocker); cache entries carry vector/epoch/expiry/feed position (R3); complete revocation sources, policy tightening, epoch records (R4); computed `core.tenant#member` (R5); separate link token type/key, session binding, link cap (R6); purge via legal F.1 transitions (R7); depth race and `height_bound` (R8); re-bucketing fencing and shrink (R9); cursor carries the requirement (R10); contexts on every mutation, server-side merge (R11); per-tenant feed heads, monotone heartbeats, in-memory signing keys (R12); rebuild from authoritative snapshots (R13); guest saga without disabling compensation, uniform share-to-email response (R14); routing gen 1 = hash mod J (R15); bulk items one transaction each (R16); indexes and scan budgets (R17); ancestry handle defined (R18); error and SDK details (R19); epoch pair (R20, OP-6); last-admin counting (R21); more policy ranges (R22). New open points OP-5 … OP-8. Out-of-scope table extended for uncovered rows.
- 2026-11-27 rev 3: owner decisions (form): OP-1 dev fixture types; OP-2 scale mechanisms in M2; OP-3 external sharing off and links tenant-only by default, invitations via the Notifier; OP-4 §15 ranges approved as erratum C13 additions; OP-5 strict write fencing (identity fence before every write transaction; residual window documented and measured); OP-6 erratum C14 epoch pair; OP-7 admin ownership transfer only for disabled/removed owners; OP-8 shared spaces trashable, personal spaces kept. Frozen. M0 rev 7 and M1 rev 17 apply §17.
- 2026-11-27 rev 4 (owner): OP-5 changed from strict to the recommended option. The identity fence before each write transaction is removed. A write counts as after a revocation when its source-head barrier read started after the revocation commit, and every such write is denied. Overlapping writes are bounded by the 2 s write-authorization age and measured. The resource fence inside the write transaction is unchanged.
- 2026-11-27 rev 5 (TL rulings on slice B2 questions):
  - **(1) Projection tables:** the projection also holds `proj_tenant_policies` (link/external sharing policy for the ADS, §6.5) and `proj_link_shares` (link state, audience, expiry). `tenant_epochs.state` takes `rebuilding` (§6.1 [R13]).
  - **(2) `av`:** the epoch pair, per C14 (§17 corrected).
  - **(3) Hints:** `affected` hints are trimmed to fit the 2 KiB context; correctness never depends on them.
  - **(4) Containment in spaces:** a type declares `in_spaces`; registration adds it to `core.space`'s `accepts`.
  - **(5) core.tenant:** exempt from the share-role and required-permission rules, because it is not shareable.
  - **(6) Arrow hops:** the 8-hop limit counts acyclic paths; recursion through `parent->` is bounded by depth 256.
  - **(7) Tenant-audience links:** the link cap applies to everything evaluated under a link token, including the acting user's own rights. The user's full rights stay available through their own access token.
  - **(8) Ticket rejections:** the verifier returns a typed reason; consumers (M3 storage, M6 realtime) map it to an App. D code in their contracts.
  - **(9) Handle size:** handles share the 2 KiB limit.
  - **(10) Lookup cursors:** format `lk1.` with domain prefix `cs-lookup-cursor/v1`, same rules as §7.2.
  - **(11) Decision inputs:** they also carry `inherit` and `state` (§6.2 resource fence).
- 2026-11-27 rev 6 (TL rulings on slice B1 questions):
  - **(1) Fence mismatch:** if the one re-authorization also hits a fence mismatch, the client gets `unavailable` (retryable, `retry_after_ms`). Retrying with the same idempotency key is safe.
  - **(2) Policy refusals:** a cross-space move or explicit purge refused by tenant policy is `permission_denied`, applied only after the caller is known to have `view` (§13 order).
  - **(3) `space_id`:** on a row it is a hint that may be stale after an ancestor's cross-space move. The authoritative space is derived from the parent chain (≤ 256). Trash, restore and every operation that writes a row recompute the space from the chain and store it, so `resources_trash_idx` stays correct for trashed rows.
  - **(4) Purge cleanup:** purge (`purging → purged`) deletes the resource's folder entries (all orders) and its `folder_names` row, and decrements `folder_size_shards`, in the same transaction. The resource row stays as a tombstone (E-7). Folder entries are internal to the domain and nothing else references them.
  - **(5) Routing generation 1:** the implicit `hash mod J` default and is not signed. Every generation ≥ 2 must be signed (`journal-routing/v1`), and readers refuse an unsigned generation ≥ 2.
  - **(6) Journal images:** the 32 KiB limit applies to each image separately (row ≤ 64 KiB, App. E).
  - **(7) Subtree purge authorization:** each purge batch re-validates the caller's authorization on the purge root (fresh decision plus root fence). Descendants are covered by the root's `delete`, because the root's authorization governs the whole cascade. System retention purges need no caller authorization.
  - **(8) Lost creation races:** a creation that lost a race keeps its idempotency record. A retry with the same key returns the original error (D.3).
  - **(9) Extra columns:** `height_bound`, `purge_due_at`, `space_kind` and `source_version` are part of the §3 schema.
- 2026-11-27 rev 7 (TL rulings on slice B3 questions):
  - **(1) Owner tuples:** authorization reads tuples only. `resources.owner_id` is a record attribute (§4.1), never an authorization source. The resources domain writes an `owner` tuple `user:<owner_id>` in the creation pivot transaction, and on ownership transfer, for every type with an `owner` relation (core.tenant has none). `resource.created` becomes event_version 2 and carries the initial tuples.
  - **(2) Projector events:** the projector stalls the partition and alerts on any unknown event type or version; it never skips. Known events without an authz effect advance and change nothing. Payloads for `resource.acl_changed`, `resource.inherit_changed`, `share.*`, `link_share.*`, `identity.user.enabled`, `identity.tenant.policy_changed` and `identity.setup_link.completed` are defined in slice B3, and the emitting side comes in B4.
  - **(3) Schema versions:** the tenant epoch increment for a new schema version of an existing type is deferred to M5 (plugin schema migrations). M2 refuses registering a new schema version for an already registered type, so the epoch rule cannot be bypassed.
  - **(4) Sessions and credentials:** `identity.session.revoked` and `identity.credentials.changed` produce revocation records (cache invalidation, measured propagation) with no projection state change. Session validity stays enforced per request by the identity session check (M1 rev 14).
- 2026-11-27 rev 8 (TL rulings on slice B5 questions):
  - **Operation items table:** `bulk_operation_items ((tenant_id, operation_id) HASH, item_index ASC)` holds resource_id, target, result_code and version. `bulk_operations` keeps only the header, ≤ 64 KiB (App. E).
  - **Creating an operation:** header in state `preparing`, items inserted in transactions of ≤ 1,000 rows, then a CAS to `accepted`. Only `accepted` operations execute.
  - **Item results:** each is written in the item's own pivot transaction.
  - **Re-bucketing:** readers and the copier keep only rows whose stored bucket equals hash(entry) mod B for the layout they read.
  - **Bucket streams:** chunk size min(32, 4096/B).
  - **Cursor keys:** the key version is found by verifying against the current and then the previous key. Both are always computed, with constant-time comparison. No key version appears in the payload.
  - **Split child shard IDs:** deterministic (residue + J × heap index), so concurrent splits of different shards never collide.
- 2026-12-01 rev 9 (TL rulings on slice B5 questions):
  - **(1) Batch move destination:** one destination for all items. The items table keeps a per-item `target` column for future operation kinds; the M2 API does not expose per-item targets.
  - **(2) Trash listing correctness:** each returned candidate's space is re-derived from its parent chain (≤ 256, bounded by the page) and kept only if it matches the listed space. A trashed resource whose ancestor later moved to another space may be missing from the new space's trash listing until it is restored, re-trashed or purged. It stays restorable by ID and is still purged by retention. This is a documented limitation, not a guarantee break: §19.3 guarantees apply to folder listings, not trash views.
  - **(3) Item failures:** a failed item records a plain App. D code. An `internal` or retryable failure leaves the item unfinished, so the next run retries it, and an item never records a retryable code as final.
- 2026-12-01 rev 10 (TL rulings on slice B3 questions):
  - **(1) Cluster IDs:** each `[domains.<name>]` config entry carries `cluster_id` (uuid). It is required outside `--dev`; `--dev` defaults to a labelled fixed dev UUID. Every vector component, source position, revocation record and context uses the configured cluster ID of its source domain. A change of a domain's cluster ID is a projection gap: it stalls, and is never merged.
  - **(2) Rebuild records:** `rebuild` is a revocation record kind, emitted when a tenant rebuild starts, so cached allows stop being usable within S.
  - **(3) Cache keys:** the decision-cache key omits the schema version, which is unknown before evaluation. The entry stores it, and the epoch check covers changes: schema-version changes are refused in M2 and bump the epoch from M5.
  - **(4) Policy tightening:** only `link_sharing` and `members_create_shared_spaces` count as tightening; `external_sharing` governs new shares only (§6.5).
  - **(5) Tenant policy storage:** slice B4 defines the storage format in the identity domain and makes the projection rebuild re-read it. Until then, a rebuild keeps `proj_tenant_policies` unchanged.
- 2026-12-01 rev 11 (TL, B3 merge): `cluster_id` is required outside `--dev` whenever the authz domain is configured, on the authz, resources and identity domains: the domains whose positions enter vectors. Deployments without the authz domain, such as the M1 identity-only configurations, produce no vectors and need none. This narrows rev 10 (1) without weakening it.
- 2026-12-01 rev 12 (TL rulings on slice B4a questions):
  - **(1) Purge re-authorization (bug in rev 6 (7)):** once the purge root is `purging`, the ADS no longer grants on it, so batches after the first stopped. The per-batch re-authorization now evaluates `delete` on the root with lifecycle visibility ignored. This is authorization only: lifecycle and lock checks stay in the purge transaction. It is a dedicated ADS entry point used only by the purge executor. Slice B4b fixes it, with a test for a subtree of more than 100 items.
  - **(2) Routes and JSON shapes:** as frozen in `docs/contracts/openapi/m2.yaml`, which is now part of this contract. Changes go through the TL like any contract change.
  - **(3) Owner relations:** `authz.type.registered` carries the type's relation names, and `type_mirror.relations` stores them, so the resources domain knows which types have an `owner` relation.
  - **(4) Idempotent replays:** a replayed mutation returns the original status and body. Its consistency token is re-signed from the stored positions, so the signature and `iat` differ while the vector, epoch and affected list are identical. D.3 "returns the original result" is read semantically for signed tokens, because signing cannot happen inside the transaction.
  - **(5) Idempotency of creation and batchMove:** it rests on the saga idempotency key and the derived operation ID.
- 2026-12-02 rev 13 (TL rulings on frontend F1+F2 questions):
  - **(1) Rejected tokens:** on `consistency_token_invalid` the SDK drops every token the request sent. This never weakens freshness, because the server applies the source-head barrier (§6.2) to every request anyway.
  - **(2) More than 4 tokens:** the SDK sends the 4 most recent; older ones are carried forward when a write's response merges them. For the same reason as (1), this costs no correctness.
  - **(3) `projection_behind`:** the problem's `consistency_token` (the unsatisfied requirement) is not adopted, and retries resend the original tokens. The requirement is the same.
  - **(4) Container types:** with no type-registry API in M2, the shell hard-codes which types are containers and creates folders as `devfixture.folder`, which exists only under `--dev`. It hides the action when the server answers `unknown_resource_type`. M5 replaces this with a registry API and Drive types.
  - **(5) Shell URLs:** shell pages live in the root hash (`/#/trash`, `/#/shared`); the path space `/{app-id}/…`, `/s/{token}` and `/r/{urn}` stays as §14.1 defines.
- 2026-12-02 rev 14 (TL rulings on slice B4b questions):
  - **(1) Share events:** a share mutation emits only its `share.*` event, which carries the tuple delta and the new `acl_version` (one event per mutation, §3). §8.1's "(+ `resource.acl_changed`)" is superseded. `share.*` events are revocation sources (§6.5).
  - **(2) Idempotency of identity admin writes:** single-domain identity admin writes store their idempotency record in the identity domain's `idempotency_records`, in the same transaction as the effect (M0 §5.3). Multi-step operations keep the M0 `in_progress` → `outcome_unknown` rule.
  - **(3) Invitations table:** guest invitation links live in their own identity table `invitations` (SHA-256 only), because the setup-link purpose CHECK cannot be widened in an expand migration.
  - **(4) Link-create replays:** a replayed link-create returns `token: null`, so the plaintext bearer token is never stored. A client that lost the response revokes and recreates the link. Documented in m2.yaml.
  - **(5) Share-to-email responses:** a share to a member's address also answers `invite: "sent"`, for uniformity. Member share notifications are M4.
  - **(6) Login prefix search:** `users_login_prefix_idx` supports it, because `users_login_idx` is a hash index.
  - **(7) Guest directory filter:** direct grants only, capped at 1,000 resources. This is a safe under-approximation of §10.
  - **(8) Effective role:** a role counts as held when its relation is held on the inherited chain, or when the caller holds a strictly larger permission set; `role_above_own` uses this.
  - **(9) Invitation delivery:** whichever node completes the guest-share saga's invitation step (reconciler included) sends the invitation through its Notifier.
  - **Policy settings:** resources, journal, listing, bucket, split and link-resolve deployment settings live in the shared `[policy]` table with their §15 ranges, enforced by check-config.
- 2026-12-02 rev 15 (TL rulings on frontend F3 questions; gaps go to the M2 fix slice):
  - **(1) Shared with me (gap):** `GET /api/v2/shared-with-me` (§7.4) was never implemented. It is a lookup over the caller's direct grants and their groups' grants, paginated with an `lk1.` cursor. The fix slice implements it and adds it to m2.yaml.
  - **(2) m2.yaml defects (gap):** the directory `query` is a query parameter, not a path parameter; every paginated list (directory, admin lists) declares `cursor`; group-member delete declares `kind`. The router↔yaml test is extended to check parameter locations.
  - **(3) Members and the `external_sharing` policy:** they cannot read it. The shell offers email entry and relies on the uniform `rejected` answer (§8.2).
  - **(4) Invite state (gap):** for callers with `share`, listed shares carry `invite_state` (`none` | `sent` | `pending_approval`) and `subject_kind` (`user` | `guest` | `group`), so resend can be offered. Callers with only `view` see neither field.
  - **(5) Token type (gap):** a link token bound to a DPoP key is issued with `token_type: "DPoP"` (RFC 9449 §5); unbound tokens are `Bearer`.
  - **(6) Signed-in resolve of an `anyone` link (gap):** add a test where a signed-in user's DPoP proof (with `ath`) accompanies the resolve; the request must succeed, or be refused consistently, as specified in §8.3.
  - **(7) Link password prompt:** the password is asked for only after a uniform `not_found`. This is intended: it keeps link resolve enumeration-safe.
- 2026-12-03 rev 16 (TL rulings on the QA gate report `docs/qa/M2-gate.md`; all fixes go to the M2 fix slice):
  - **(1) M2-F1, foreign or unknown principals:** a share or tenant-role grant naming a user or group that is not a live principal of the same tenant answers `not_found`, byte-identical to an unknown ID. The check reads the identity domain in its own transaction before the resources/authz write (App. C rule C1). A principal deleted after the check is handled by the existing deletion reconcilers, which remove its tuples.
  - **(2) M2-F2:** `:disable` and `:enable` on an unknown or foreign user answer `not_found`. `conflict` stays only for a known user already in the target state.
  - **(3) M2-F3, worker triggers (not "mechanism only"):** §16 lists shard split and re-bucketing as worker tasks. The worker runs the split trigger (§4.3: lock-wait p99 and mutation-rate budget, from policy) and the folder-layout check (§7.1 grow and shrink thresholds), safe with N workers. `cs serve` builds its journal router with the `journal-routing/v1` key and resolver, so generation ≥ 2 routes verify and writes succeed. Tests: a `cs serve`-shaped deployment splits a shard and re-buckets a folder at reduced thresholds, and writes keep succeeding.
  - **(4) M2-F4:** a create routed to a paused shard waits up to 2 s for the new routing generation and then answers `unavailable` (retryable), as §4.3 step 1 says. It never answers `conflict`.
  - **(5) M2-F5:** once the guest-share saga reaches a terminal state, whichever node completes it (reconciler included) resolves the in-progress idempotency claim with the response the original request would have returned (same shape, no secrets, [R1]). A retry with the same key then returns that response. `outcome_unknown` is allowed only while the saga is not terminal.
  - **(6) M2-F6 and Q-1, scope of [R14]:** the uniformity requirement means a caller learns nothing about tenant membership that it could not already read. Every non-guest caller holding `share` also holds `read_directory`, so the `rejected` / `pending_approval` states under `disabled` / `requires_approval`, and the timing difference under `allowed`, reveal nothing new to that caller. They are accepted. Guests have no `read_directory` (only the filtered directory, §10), so **share-to-email by a guest is refused** with `permission_denied` (`guest_restricted`) before any address lookup, whatever the address. Guests share only with principals they can see by ID.
  - **(7) Q-2, lookup cursors:** rev 8 applies to `lk1.` cursors as well. No key version in the payload; verify against the current key and then the previous one, both always computed, in constant time.
  - **(8) Q-3, deployment epoch:** deferred to M8, where restore defines raising the deployment epoch. The restore procedure must also advance the projection's epoch so that tokens carrying the new deployment epoch are satisfied. Recorded as an M8 obligation in traceability (6.6 / C14 row).
  - **(9) Q-4, depth origin:** a space has depth 0. The deepest accepted resource has depth 256.


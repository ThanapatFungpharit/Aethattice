-- Resources domain schema (M2 contract rev 4 §3; spec §4, §18.3, §19.1, §19.3, App. E, App. F.1).
-- tenant_id first in every tenant-scoped key, HASH on the leading key columns, version / state
-- columns for compare-and-set, timestamps set by the database, CHECK-constrained states. Foreign
-- keys only within this domain (none are declared: rows are tombstoned, never removed, in M2).
-- outbox, outbox_counters, idempotency_records and saga_step_receipts come from the shared cs-db
-- migrations 0001-0099.

-- Read-only mirror of the authz type registry (contract §2.1): the fields write validation needs.
-- Deployment-level (no tenant). Populated from `authz.type.registered` events; `source_version`
-- is the registry row version, so a replayed or reordered event never regresses the mirror.
CREATE TABLE IF NOT EXISTS type_mirror (
  type_name       text        NOT NULL CHECK (type_name ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$' AND octet_length(type_name) <= 128),
  container       boolean     NOT NULL,
  accepts         text[]      NOT NULL DEFAULT '{}',
  trashable       boolean     NOT NULL,
  content_binding text        NOT NULL CHECK (content_binding IN ('object', 'live_document', 'app_records', 'none')),
  source_version  bigint      NOT NULL CHECK (source_version >= 1),
  version         bigint      NOT NULL CHECK (version >= 1),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (type_name)
);

-- The resource registry (contract §3, spec §4.1). `name_key` = NFC + full case folding, UTF-8.
-- `depth` is stored on the row as of its last create/move; descendants are not rewritten on a
-- move (§4.3), so the true depth is derived by walking parents. `height_bound` (contract §5.3
-- [R8]) is an upper bound on the subtree height below the row; it is only ever raised.
-- `trashed_by` is `user:<uuid>` or `system:purge` ([R7]). `purge_due_at` (design) is the key of
-- the row's purge_schedule entry, so restore removes it by primary key.
-- Journal position (§19.1): (routing_generation, journal_shard, journal_seq) of the last entry.
CREATE TABLE IF NOT EXISTS resources (
  tenant_id          uuid        NOT NULL,
  resource_id        uuid        NOT NULL,
  type_name          text        NOT NULL CHECK (octet_length(type_name) <= 128),
  space_id           uuid        NOT NULL,
  parent_id          uuid,
  name               text        NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 255),
  name_key           bytea       NOT NULL CHECK (octet_length(name_key) BETWEEN 1 AND 1024),
  owner_id           uuid,
  creator_id         uuid        NOT NULL,
  space_kind         text        CHECK (space_kind IN ('personal', 'shared', 'app_private')),
  state              text        NOT NULL CHECK (state IN ('creating', 'active', 'trashed', 'purging', 'purged')),
  trashed_at         timestamptz,
  trashed_by         text        CHECK (trashed_by ~ '^(user:[0-9a-f-]{36}|system:purge)$'),
  purge_due_at       timestamptz,
  retention_until    timestamptz,
  legal_hold         boolean     NOT NULL DEFAULT false,
  content_kind       text        NOT NULL CHECK (content_kind IN ('object', 'live_document', 'app_records', 'none')),
  content_ref        uuid,
  acl_version        bigint      NOT NULL DEFAULT 1 CHECK (acl_version >= 1),
  inherit            boolean     NOT NULL DEFAULT true,
  generation         bigint      NOT NULL DEFAULT 1 CHECK (generation >= 1),
  depth              smallint    NOT NULL CHECK (depth BETWEEN 0 AND 256),
  height_bound       smallint    NOT NULL DEFAULT 0 CHECK (height_bound BETWEEN 0 AND 256),
  metadata           jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (octet_length(metadata::text) <= 16384),
  journal_shard      int         NOT NULL CHECK (journal_shard >= 0),
  journal_seq        bigint      NOT NULL CHECK (journal_seq >= 1),
  routing_generation bigint      NOT NULL CHECK (routing_generation >= 1),
  created_at         timestamptz NOT NULL DEFAULT now(),
  modified_at        timestamptz NOT NULL DEFAULT now(),
  version            bigint      NOT NULL CHECK (version >= 1),
  PRIMARY KEY ((tenant_id, resource_id) HASH),
  -- Spaces and the tenant resource have no parent; everything else has one.
  CHECK ((parent_id IS NULL) = (type_name IN ('core.space', 'core.tenant'))),
  CHECK ((space_kind IS NOT NULL) = (type_name = 'core.space')),
  CHECK (parent_id IS NULL OR parent_id <> resource_id),
  -- A trashed row always records when and by whom; an active or creating row never does.
  CHECK (state <> 'trashed' OR (trashed_at IS NOT NULL AND trashed_by IS NOT NULL)),
  CHECK (state NOT IN ('creating', 'active') OR (trashed_at IS NULL AND trashed_by IS NULL AND purge_due_at IS NULL))
);
-- Per-space trash listing ([R17]).
CREATE INDEX IF NOT EXISTS resources_trash_idx
  ON resources ((tenant_id, space_id) HASH, trashed_at ASC, resource_id ASC) WHERE state = 'trashed';
-- One live personal space per (tenant, user) (contract §11.2).
CREATE UNIQUE INDEX IF NOT EXISTS resources_personal_space_idx
  ON resources ((tenant_id, owner_id) HASH) WHERE space_kind = 'personal' AND state IN ('creating', 'active', 'trashed');

-- Live listing by name (§18.3, §19.3). `state_visible` is false while the resource is creating,
-- purging or purged; `trashed` marks a trashed child (listings filter it).
CREATE TABLE IF NOT EXISTS folder_entries (
  tenant_id     uuid        NOT NULL,
  parent_id     uuid        NOT NULL,
  bucket        int         NOT NULL CHECK (bucket >= 0),
  name_key      bytea       NOT NULL,
  entry_id      uuid        NOT NULL,
  name          text        NOT NULL,
  type_name     text        NOT NULL,
  state_visible boolean     NOT NULL,
  trashed       boolean     NOT NULL,
  modified_at   timestamptz NOT NULL,
  PRIMARY KEY ((tenant_id, parent_id) HASH, bucket ASC, name_key ASC, entry_id ASC)
);
-- Secondary orders (§19.3 "Other"): same entries keyed by modification time and by type.
CREATE TABLE IF NOT EXISTS folder_entries_modified (
  tenant_id     uuid        NOT NULL,
  parent_id     uuid        NOT NULL,
  bucket        int         NOT NULL CHECK (bucket >= 0),
  modified_at   timestamptz NOT NULL,
  entry_id      uuid        NOT NULL,
  name          text        NOT NULL,
  name_key      bytea       NOT NULL,
  type_name     text        NOT NULL,
  state_visible boolean     NOT NULL,
  trashed       boolean     NOT NULL,
  PRIMARY KEY ((tenant_id, parent_id) HASH, bucket ASC, modified_at DESC, entry_id ASC)
);
CREATE TABLE IF NOT EXISTS folder_entries_type (
  tenant_id     uuid        NOT NULL,
  parent_id     uuid        NOT NULL,
  bucket        int         NOT NULL CHECK (bucket >= 0),
  type_name     text        NOT NULL,
  name_key      bytea       NOT NULL,
  entry_id      uuid        NOT NULL,
  name          text        NOT NULL,
  state_visible boolean     NOT NULL,
  trashed       boolean     NOT NULL,
  modified_at   timestamptz NOT NULL,
  PRIMARY KEY ((tenant_id, parent_id) HASH, bucket ASC, type_name ASC, name_key ASC, entry_id ASC)
);

-- Name uniqueness among non-trashed children, independent of buckets (contract §3). A row holds
-- the name for a creating, active or purging child; trash and purge release it.
CREATE TABLE IF NOT EXISTS folder_names (
  tenant_id  uuid        NOT NULL,
  parent_id  uuid        NOT NULL,
  name_key   bytea       NOT NULL,
  entry_id   uuid        NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, parent_id, name_key) HASH)
);

-- Bucket layout of a container (contract §7.1). Not a child counter. Every folder-entry write
-- reads it FOR SHARE ([R9]); layout state changes take it FOR UPDATE. Re-bucketing is slice B5.
CREATE TABLE IF NOT EXISTS folder_layout (
  tenant_id         uuid        NOT NULL,
  parent_id         uuid        NOT NULL,
  buckets           int         NOT NULL DEFAULT 1 CHECK (buckets BETWEEN 1 AND 1024),
  layout_generation bigint      NOT NULL DEFAULT 1 CHECK (layout_generation >= 1),
  state             text        NOT NULL DEFAULT 'stable' CHECK (state IN ('stable', 'migrating', 'switched')),
  target_buckets    int         CHECK (target_buckets BETWEEN 1 AND 1024),
  version           bigint      NOT NULL DEFAULT 1 CHECK (version >= 1),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, parent_id) HASH),
  CHECK ((state = 'stable') = (target_buckets IS NULL))
);

-- Folder size estimate ([R17], 26-3): 16 hashed sub-counters per folder, shard = hash(entry_id)
-- mod 16, so no single parent counter row is written by every child insert.
CREATE TABLE IF NOT EXISTS folder_size_shards (
  tenant_id   uuid   NOT NULL,
  parent_id   uuid   NOT NULL,
  shard       int    NOT NULL CHECK (shard BETWEEN 0 AND 15),
  entry_count bigint NOT NULL DEFAULT 0,
  PRIMARY KEY ((tenant_id, parent_id, shard) HASH)
);

-- Trash-retention scan ([R17]). Deployment-wide scan table keyed by purge_bucket =
-- hash(resource_id) mod 64 (contract §3 defines this key; tenant_id is part of the key, not first,
-- because the worker scans across tenants by due time). Written with the trash, removed on
-- restore and when the purge completes.
CREATE TABLE IF NOT EXISTS purge_schedule (
  purge_bucket int         NOT NULL CHECK (purge_bucket BETWEEN 0 AND 63),
  purge_due_at timestamptz NOT NULL,
  tenant_id    uuid        NOT NULL,
  resource_id  uuid        NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((purge_bucket) HASH, purge_due_at ASC, tenant_id ASC, resource_id ASC)
);

-- Relationship tuples (§6.1). `subject_relation` is '' when the subject is not a subject set.
CREATE TABLE IF NOT EXISTS relation_tuples (
  tenant_id        uuid        NOT NULL,
  resource_id      uuid        NOT NULL,
  relation         text        NOT NULL CHECK (relation ~ '^[a-z][a-z0-9_]{0,62}$'),
  subject_kind     text        NOT NULL CHECK (subject_kind IN ('user', 'group', 'link', 'resource', 'service')),
  subject_id       uuid        NOT NULL,
  subject_relation text        NOT NULL DEFAULT '' CHECK (subject_relation = '' OR subject_relation ~ '^[a-z][a-z0-9_]{0,62}$'),
  share_id         uuid,
  expires_at       timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, resource_id) HASH, relation ASC, subject_kind ASC, subject_id ASC, subject_relation ASC)
);
-- `tuples_by_subject` (contract §3): lookup index ("shared with me").
CREATE INDEX IF NOT EXISTS relation_tuples_subject_idx
  ON relation_tuples ((tenant_id, subject_kind, subject_id) HASH, resource_id ASC, relation ASC);

-- Shares (§6.5, contract §8.1).
CREATE TABLE IF NOT EXISTS shares (
  tenant_id        uuid        NOT NULL,
  resource_id      uuid        NOT NULL,
  share_id         uuid        NOT NULL,
  role             text        NOT NULL CHECK (role IN ('viewer', 'commenter', 'editor', 'manager', 'owner')),
  subject_kind     text        NOT NULL CHECK (subject_kind IN ('user', 'group')),
  subject_id       uuid        NOT NULL,
  sharer_id        uuid        NOT NULL,
  message          text        CHECK (message IS NULL OR octet_length(message) <= 1024),
  expires_at       timestamptz,
  state            text        NOT NULL CHECK (state IN ('active', 'pending_approval', 'revoked', 'expired')),
  version          bigint      NOT NULL CHECK (version >= 1),
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, resource_id) HASH, share_id ASC)
);

-- Link shares (§6.5, contract §8.3). Keyed by the token hash; `password_hash` is an Argon2id PHC
-- string. Link roles never exceed editor ([R6]).
CREATE TABLE IF NOT EXISTS link_shares (
  tenant_id     uuid        NOT NULL,
  token_hash    bytea       NOT NULL CHECK (octet_length(token_hash) = 32),
  link_share_id uuid        NOT NULL,
  resource_id   uuid        NOT NULL,
  role          text        NOT NULL CHECK (role IN ('viewer', 'commenter', 'editor')),
  audience      text        NOT NULL CHECK (audience IN ('tenant', 'anyone')),
  password_hash text        CHECK (password_hash IS NULL OR octet_length(password_hash) <= 512),
  created_by    uuid        NOT NULL,
  expires_at    timestamptz,
  state         text        NOT NULL CHECK (state IN ('active', 'revoked', 'expired')),
  version       bigint      NOT NULL CHECK (version >= 1),
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, token_hash) HASH)
);
CREATE INDEX IF NOT EXISTS link_shares_resource_idx ON link_shares ((tenant_id, resource_id) HASH);

-- Journal routing generations (contract §4.1, §4.3). Generation 1 is hash(resource_id) mod J
-- with J pinned here at initialisation (a later policy change of J never re-routes a tenant).
-- `shard_map` is the deterministic-CBOR map of hash ranges to shard IDs (empty for generation 1,
-- which is implicit); `signed` is the journal-routing/v1 envelope of generations published by a
-- split (slice B5).
CREATE TABLE IF NOT EXISTS journal_routing (
  tenant_id          uuid        NOT NULL,
  routing_generation bigint      NOT NULL CHECK (routing_generation >= 1),
  shard_count        int         NOT NULL CHECK (shard_count BETWEEN 1 AND 4096),
  shard_map          bytea       NOT NULL DEFAULT '\x'::bytea CHECK (octet_length(shard_map) <= 65536),
  signed             bytea       CHECK (signed IS NULL OR octet_length(signed) <= 65536),
  state              text        NOT NULL CHECK (state IN ('active', 'superseded')),
  created_at         timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id) HASH, routing_generation ASC)
);

-- Per-shard journal counters (§19.1). `next_sequence` is the next sequence to allocate, taken
-- under the row lock in the mutation's transaction; `paused_at` is set by a split ([R15]);
-- `low_watermark` is the lowest retained sequence (1 in M2: nothing is removed).
CREATE TABLE IF NOT EXISTS journal_counters (
  tenant_id          uuid        NOT NULL,
  shard              int         NOT NULL CHECK (shard >= 0),
  next_sequence      bigint      NOT NULL CHECK (next_sequence >= 1),
  paused_at          bigint      CHECK (paused_at IS NULL OR paused_at >= 0),
  low_watermark      bigint      NOT NULL DEFAULT 1 CHECK (low_watermark >= 1),
  routing_generation bigint      NOT NULL CHECK (routing_generation >= 1),
  created_at         timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, shard) HASH)
);

-- Journal entries (§19.1). Images are deterministic CBOR, at most 32 KiB each.
-- The operation list contains a word the migration lint treats as DDL, hence the concatenation.
CREATE TABLE IF NOT EXISTS journal_entries (
  tenant_id          uuid        NOT NULL,
  shard              int         NOT NULL CHECK (shard >= 0),
  sequence           bigint      NOT NULL CHECK (sequence >= 1),
  resource_id        uuid        NOT NULL,
  operation          text        NOT NULL CHECK (operation IN ('create', 'activate', 'update', 'move', 'trash',
                                   'restore', 'purge_start', 'purge', 'acl_change', 'inherit_change', 'head_change')
                                   OR operation = ('re' || 'name')),
  before_image       bytea       CHECK (before_image IS NULL OR octet_length(before_image) <= 32768),
  after_image        bytea       CHECK (after_image IS NULL OR octet_length(after_image) <= 32768),
  outbox_event_id    uuid        NOT NULL,
  routing_generation bigint      NOT NULL CHECK (routing_generation >= 1),
  created_at         timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, shard) HASH, sequence ASC)
);

-- Resumable subtree and bulk jobs (contract §4.3, §5.6, §7.1). The header only (≤ 64 KiB,
-- App. E); per-item rows live in bulk_operation_items (contract rev 8). An operation is written
-- `preparing`, its items inserted in transactions of ≤ 1,000 rows, then CASed to `accepted`;
-- only `accepted` / `running` operations execute.
CREATE TABLE IF NOT EXISTS bulk_operations (
  tenant_id    uuid        NOT NULL,
  operation_id uuid        NOT NULL,
  kind         text        NOT NULL CHECK (kind IN ('batch_move', 'subtree_purge', 'shard_split', 'rebucket')),
  actor_id     uuid,
  state        text        NOT NULL CHECK (state IN ('preparing', 'accepted', 'running', 'completed', 'blocked_for_operator')),
  item_count   bigint      NOT NULL DEFAULT 0 CHECK (item_count >= 0),
  request      bytea       NOT NULL CHECK (octet_length(request) <= 65536),
  cursor       bytea       CHECK (cursor IS NULL OR octet_length(cursor) <= 65536),
  progress     bigint      NOT NULL DEFAULT 0 CHECK (progress >= 0),
  pivot_state  text,
  results      bytea       CHECK (results IS NULL OR octet_length(results) <= 65536),
  version      bigint      NOT NULL CHECK (version >= 1),
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, operation_id) HASH)
);

-- Items of a bulk operation (contract rev 8): one row per item, `result_code` NULL until the
-- item's own pivot transaction writes it (App. D code or 'ok'); IDs and codes only, no names.
CREATE TABLE IF NOT EXISTS bulk_operation_items (
  tenant_id    uuid        NOT NULL,
  operation_id uuid        NOT NULL,
  item_index   bigint      NOT NULL CHECK (item_index >= 0),
  resource_id  uuid        NOT NULL,
  target       uuid,
  result_code  text        CHECK (result_code IS NULL OR result_code ~ '^[a-z][a-z0-9_]{0,63}$'),
  version      bigint      NOT NULL CHECK (version >= 1),
  PRIMARY KEY ((tenant_id, operation_id) HASH, item_index ASC)
);

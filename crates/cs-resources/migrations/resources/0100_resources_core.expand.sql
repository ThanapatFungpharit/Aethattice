-- Resources domain schema (M2 contract §1.1, §1.3, §0.6; spec §4, §18.3, §19.1, §19.3, App. E, F.1).
-- Every key spells out its hash columns [R17]. No foreign keys are declared: rows are tombstoned,
-- never removed, in M2. outbox, outbox_counters, outbox_activity, idempotency_records and
-- saga_step_receipts come from the common migrations.

-- Registered types. Global, not tenant-scoped.
CREATE TABLE IF NOT EXISTS resource_types (
  type_name            text        NOT NULL CHECK (type_name ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$' AND octet_length(type_name) <= 128),
  schema_version       int         NOT NULL CHECK (schema_version >= 1),
  container            boolean     NOT NULL,
  accepted_child_types text[]      NOT NULL DEFAULT '{}',
  content_binding      text        NOT NULL CHECK (content_binding IN ('object', 'live_document', 'app_records', 'none')),
  trashable            boolean     NOT NULL,
  visibility           text        NOT NULL CHECK (visibility IN ('shared', 'app_private')),
  declared_by          text        NOT NULL CHECK (octet_length(declared_by) BETWEEN 1 AND 128),
  version              bigint      NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at           timestamptz NOT NULL DEFAULT now(),
  modified_at          timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((type_name) HASH),
  CHECK (container OR cardinality(accepted_child_types) = 0)
);

-- The resource registry. A resource's space is its root ancestor and its depth is the length of
-- its ancestor chain; neither is stored [R7]. `sort_key` is the case-folded NFC name as UTF-8
-- bytes, so it orders the same under every collation. `container_height` is an upper bound on the
-- depth of containers below the row (§7.4). The journal position is empty until activation writes
-- the first journal entry (§7.6.1).
CREATE TABLE IF NOT EXISTS resources (
  tenant_id          uuid        NOT NULL,
  resource_id        uuid        NOT NULL,
  type_name          text        NOT NULL CHECK (octet_length(type_name) <= 128),
  parent_id          uuid,
  name               text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 255),
  sort_key           bytea       NOT NULL CHECK (octet_length(sort_key) BETWEEN 1 AND 4096),
  owner_id           uuid,
  creator_id         uuid,
  state              text        NOT NULL CHECK (state IN ('creating', 'active', 'trashed', 'purging', 'purged')),
  trashed_at         timestamptz,
  trashed_by         uuid,
  retention_until    timestamptz,
  legal_hold         boolean     NOT NULL DEFAULT false,
  acl_version        bigint      NOT NULL DEFAULT 1 CHECK (acl_version >= 1),
  inherit            boolean     NOT NULL DEFAULT true,
  generation         bigint      NOT NULL DEFAULT 1 CHECK (generation >= 1),
  container_height   smallint    NOT NULL DEFAULT 0 CHECK (container_height BETWEEN 0 AND 256),
  last_journal_shard int         CHECK (last_journal_shard BETWEEN 0 AND 63),
  last_journal_seq   bigint      CHECK (last_journal_seq >= 1),
  metadata           jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (octet_length(metadata::text) <= 16384),
  created_at         timestamptz NOT NULL DEFAULT now(),
  modified_at        timestamptz NOT NULL DEFAULT now(),
  version            bigint      NOT NULL DEFAULT 1 CHECK (version >= 1),
  PRIMARY KEY ((tenant_id, resource_id) HASH),
  CHECK ((parent_id IS NULL) = (type_name IN ('core.space', 'core.tenant'))),
  CHECK (parent_id <> resource_id),
  CHECK ((last_journal_shard IS NULL) = (last_journal_seq IS NULL)),
  CHECK (state IN ('creating', 'purged') OR last_journal_seq IS NOT NULL),
  CHECK (state <> 'trashed' OR (trashed_at IS NOT NULL AND trashed_by IS NOT NULL)),
  CHECK (state NOT IN ('creating', 'active') OR (trashed_at IS NULL AND trashed_by IS NULL))
);
-- The trash view (§8.3).
CREATE INDEX IF NOT EXISTS resources_trash_idx
  ON resources ((tenant_id, trashed_by) HASH, trashed_at DESC, resource_id ASC) WHERE state = 'trashed';
-- One core.tenant resource per tenant: makes tenant bootstrap idempotent (§7.6.2).
CREATE UNIQUE INDEX IF NOT EXISTS resources_tenant_root_idx
  ON resources ((tenant_id) HASH) WHERE type_name = 'core.tenant';

-- Each space is also a `resources` row of type core.space with the same ID.
CREATE TABLE IF NOT EXISTS spaces (
  tenant_id  uuid        NOT NULL,
  space_id   uuid        NOT NULL,
  kind       text        NOT NULL CHECK (kind IN ('personal', 'shared', 'app_private')),
  owner      uuid        NOT NULL,
  -- Whether resources may move in from, and out to, another space (§7.4).
  moves_in   text        NOT NULL CHECK (moves_in IN ('allow', 'deny')),
  moves_out  text        NOT NULL CHECK (moves_out IN ('allow', 'deny')),
  created_at timestamptz NOT NULL DEFAULT now(),
  version    bigint      NOT NULL DEFAULT 1 CHECK (version >= 1),
  PRIMARY KEY ((tenant_id, space_id) HASH)
);
-- Makes personal-space provisioning idempotent (§7.6.3).
CREATE UNIQUE INDEX IF NOT EXISTS spaces_personal_idx
  ON spaces ((tenant_id, owner) HASH) WHERE kind = 'personal';

-- Relationship tuples on a resource (§6.1). `subject_relation` is '' when the subject is not a
-- subject set. A link subject is a link share (§5.2) and never holds more than editor.
CREATE TABLE IF NOT EXISTS tuples (
  tenant_id        uuid        NOT NULL,
  resource_id      uuid        NOT NULL,
  relation         text        NOT NULL CHECK (relation ~ '^[a-z][a-z0-9_]{0,62}$'),
  subject_kind     text        NOT NULL CHECK (subject_kind IN ('user', 'group', 'link')),
  subject_id       uuid        NOT NULL,
  subject_relation text        NOT NULL DEFAULT '' CHECK (subject_relation = '' OR subject_relation ~ '^[a-z][a-z0-9_]{0,62}$'),
  expires_at       timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, resource_id) HASH, relation ASC, subject_kind ASC, subject_id ASC, subject_relation ASC),
  CHECK (subject_kind <> 'link' OR relation IN ('viewer', 'commenter', 'editor'))
);

CREATE TABLE IF NOT EXISTS shares (
  tenant_id    uuid        NOT NULL,
  resource_id  uuid        NOT NULL,
  share_id     uuid        NOT NULL,
  role         text        NOT NULL CHECK (role IN ('viewer', 'commenter', 'editor', 'manager', 'owner')),
  subject_kind text        NOT NULL CHECK (subject_kind IN ('user', 'group')),
  subject_id   uuid        NOT NULL,
  shared_by    uuid        NOT NULL,
  message      text        CHECK (octet_length(message) <= 4096),
  expires_at   timestamptz,
  state        text        NOT NULL CHECK (state IN ('active', 'revoked', 'expired')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  modified_at  timestamptz NOT NULL DEFAULT now(),
  version      bigint      NOT NULL DEFAULT 1 CHECK (version >= 1),
  PRIMARY KEY ((tenant_id, resource_id) HASH, share_id ASC)
);

-- Keyed by the SHA-256 of the whole link token; the token itself is never stored (§5.2).
CREATE TABLE IF NOT EXISTS link_shares (
  tenant_id         uuid        NOT NULL,
  token_hash        bytea       NOT NULL CHECK (octet_length(token_hash) = 32),
  resource_id       uuid        NOT NULL,
  share_id          uuid        NOT NULL,
  role              text        NOT NULL CHECK (role IN ('viewer', 'commenter', 'editor')),
  audience          text        NOT NULL CHECK (audience IN ('tenant', 'anyone')),
  password_verifier text        CHECK (octet_length(password_verifier) BETWEEN 1 AND 512),
  shared_by         uuid        NOT NULL,
  expires_at        timestamptz,
  state             text        NOT NULL CHECK (state IN ('active', 'revoked', 'expired')),
  created_at        timestamptz NOT NULL DEFAULT now(),
  modified_at       timestamptz NOT NULL DEFAULT now(),
  version           bigint      NOT NULL DEFAULT 1 CHECK (version >= 1),
  PRIMARY KEY ((tenant_id, token_hash) HASH)
);
CREATE INDEX IF NOT EXISTS link_shares_resource_idx
  ON link_shares ((tenant_id, resource_id) HASH, share_id ASC);

-- One row per child. The bucket is part of the hash key, so each bucket of a hot folder can sit
-- on its own tablet (N1, erratum C14). Presplit into 12 tablets, here and in the index (§1.3).
-- Duplicate sibling names are allowed (N4).
CREATE TABLE IF NOT EXISTS folder_entries (
  tenant_id   uuid        NOT NULL,
  parent_id   uuid        NOT NULL,
  bucket      int         NOT NULL CHECK (bucket BETWEEN 0 AND 63),
  sort_key    bytea       NOT NULL,
  entry_id    uuid        NOT NULL,
  name        text        NOT NULL,
  type_name   text        NOT NULL,
  container   boolean     NOT NULL,
  state       text        NOT NULL CHECK (state IN ('active', 'trashed', 'purging')),
  modified_at timestamptz NOT NULL,
  PRIMARY KEY ((tenant_id, parent_id, bucket) HASH, sort_key ASC, entry_id ASC)
) SPLIT INTO 12 TABLETS;
CREATE INDEX IF NOT EXISTS folder_entries_modified_idx
  ON folder_entries ((tenant_id, parent_id, bucket) HASH, modified_at ASC, entry_id ASC)
  INCLUDE (name, type_name, container, state)
  SPLIT INTO 12 TABLETS;

-- Bucket layout. Every container gets its row on activation; after that only the rebucket saga
-- (§7.6.5) writes it. Entry writes lock the row FOR SHARE, so the saga cannot switch or finish a
-- layout while a write that used the old one is still open. During a rebucket `rebucket_to` and `operation_id` are set and listings merge both layouts.
CREATE TABLE IF NOT EXISTS folder_layout (
  tenant_id    uuid        NOT NULL,
  parent_id    uuid        NOT NULL,
  bucket_count int         NOT NULL CHECK (bucket_count IN (1, 2, 4, 8, 16, 32, 64)),
  rebucket_to  int         CHECK (rebucket_to IN (2, 4, 8, 16, 32, 64)),
  operation_id uuid,
  modified_at  timestamptz NOT NULL DEFAULT now(),
  version      bigint      NOT NULL DEFAULT 1 CHECK (version >= 1),
  PRIMARY KEY ((tenant_id, parent_id) HASH),
  CHECK ((rebucket_to IS NULL) = (operation_id IS NULL)),
  CHECK (rebucket_to > bucket_count)
);

-- Folder size estimate over K sub-rows, with the insert count of the current rate window [R23].
-- One sub-row may go below zero: an entry can be added through one and removed through another.
CREATE TABLE IF NOT EXISTS folder_size_counters (
  tenant_id      uuid        NOT NULL,
  parent_id      uuid        NOT NULL,
  sub_row        int         NOT NULL CHECK (sub_row BETWEEN 0 AND 63),
  entry_count    bigint      NOT NULL DEFAULT 0,
  window_start   timestamptz NOT NULL DEFAULT now(),
  window_inserts bigint      NOT NULL DEFAULT 0 CHECK (window_inserts >= 0),
  -- The window that already reported a bucketing candidate: at most one report per window (§6).
  candidate_window timestamptz,
  PRIMARY KEY ((tenant_id, parent_id, sub_row) HASH)
);

-- Journal (§19.1): J = 64 shards per tenant. The routing generation is there for the shard split
-- of a later milestone.
CREATE TABLE IF NOT EXISTS journal_shard_counters (
  tenant_id          uuid   NOT NULL,
  shard              int    NOT NULL CHECK (shard BETWEEN 0 AND 63),
  next_sequence      bigint NOT NULL DEFAULT 1 CHECK (next_sequence >= 1),
  low_watermark      bigint NOT NULL DEFAULT 1 CHECK (low_watermark >= 1),
  routing_generation bigint NOT NULL DEFAULT 1 CHECK (routing_generation >= 1),
  version            bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  PRIMARY KEY ((tenant_id, shard) HASH),
  CHECK (low_watermark <= next_sequence)
);
-- Images are canonical CBOR, at most 30 KiB each, so the row stays within 64 KiB.
CREATE TABLE IF NOT EXISTS journal_entries (
  tenant_id    uuid        NOT NULL,
  shard        int         NOT NULL CHECK (shard BETWEEN 0 AND 63),
  sequence     bigint      NOT NULL CHECK (sequence >= 1),
  resource_id  uuid        NOT NULL,
  operation    text        NOT NULL CHECK (operation IN ('created', 'updated', 'moved', 'renamed', 'trashed',
                                                         'restored', 'purged', 'permissions_changed')),
  before_image bytea       CHECK (octet_length(before_image) <= 30720),
  after_image  bytea       CHECK (octet_length(after_image) <= 30720),
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, shard) HASH, sequence ASC),
  CHECK (before_image IS NOT NULL OR after_image IS NOT NULL)
);

-- Plan and progress of a bulk move or a rebucket (§7.6.4, §7.6.5). The saga record is in the
-- operations domain.
CREATE TABLE IF NOT EXISTS bulk_operations (
  tenant_id    uuid        NOT NULL,
  operation_id uuid        NOT NULL,
  kind         text        NOT NULL CHECK (kind IN ('bulk_move', 'rebucket')),
  plan         bytea       NOT NULL CHECK (octet_length(plan) <= 30720),
  results      bytea       CHECK (octet_length(results) <= 30720),
  done         bigint      NOT NULL DEFAULT 0 CHECK (done >= 0),
  total        bigint      CHECK (total >= done),
  created_at   timestamptz NOT NULL DEFAULT now(),
  modified_at  timestamptz NOT NULL DEFAULT now(),
  version      bigint      NOT NULL DEFAULT 1 CHECK (version >= 1),
  PRIMARY KEY ((tenant_id, operation_id) HASH)
);

-- Core types, and the Drive container types that M5's Drive installation adopts (OQ-M2-3).
INSERT INTO resource_types
  (type_name, schema_version, container, accepted_child_types, content_binding, trashable, visibility, declared_by)
VALUES
  ('core.tenant',  1, false, '{}',                           'none', false, 'app_private', 'core'),
  ('core.space',   1, true,  '{drive.folder,drive.file}',    'none', true,  'shared',      'core'),
  ('drive.folder', 1, true,  '{drive.folder,drive.file}',    'none', true,  'shared',      'core-preview'),
  ('drive.file',   1, false, '{}',                           'none', true,  'shared',      'core-preview')
ON CONFLICT (type_name) DO NOTHING;

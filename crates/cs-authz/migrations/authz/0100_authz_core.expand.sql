-- M2 authz domain (M2 contract §1.2): permission schemas, the projection of identity and resources,
-- and the revocation feed with its single writer. outbox, outbox_counters, outbox_activity and
-- idempotency_records come from the common migrations.

-- Global, not tenant-scoped. `definition` is the compiled schema as deterministic CBOR.
CREATE TABLE IF NOT EXISTS schemas (
  type_name            text        NOT NULL CHECK (type_name ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$' AND octet_length(type_name) <= 128),
  schema_version       int         NOT NULL CHECK (schema_version >= 1),
  definition           bytea       NOT NULL CHECK (octet_length(definition) BETWEEN 1 AND 65536),
  exported_permissions text[]      NOT NULL DEFAULT '{}',
  declared_by          text        NOT NULL CHECK (octet_length(declared_by) BETWEEN 1 AND 128),
  created_at           timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((type_name, schema_version) HASH)
);

-- Projection. `source_version` is the version of the source row that was applied (§2.7); the source
-- position is that of the event that brought it.
CREATE TABLE IF NOT EXISTS proj_resources (
  tenant_id        uuid   NOT NULL,
  resource_id      uuid   NOT NULL,
  parent_id        uuid,
  type_name        text   NOT NULL,
  schema_version   int    NOT NULL CHECK (schema_version >= 1),
  state            text   NOT NULL CHECK (state IN ('active', 'trashed', 'purging', 'purged')),
  inherit          boolean NOT NULL,
  acl_version      bigint NOT NULL CHECK (acl_version >= 1),
  generation       bigint NOT NULL CHECK (generation >= 1),
  source_version   bigint NOT NULL CHECK (source_version >= 1),
  source_cluster   uuid   NOT NULL,
  source_partition int    NOT NULL,
  source_sequence  bigint NOT NULL CHECK (source_sequence >= 1),
  PRIMARY KEY ((tenant_id, resource_id) HASH)
);

CREATE TABLE IF NOT EXISTS proj_tuples (
  tenant_id        uuid NOT NULL,
  resource_id      uuid NOT NULL,
  relation         text NOT NULL CHECK (octet_length(relation) BETWEEN 1 AND 64),
  subject_kind     text NOT NULL CHECK (subject_kind IN ('user', 'group', 'link')),
  subject_id       uuid NOT NULL,
  subject_relation text NOT NULL DEFAULT '',
  expires_at       timestamptz,
  PRIMARY KEY ((tenant_id, resource_id) HASH, relation, subject_kind, subject_id, subject_relation),
  CHECK (subject_kind <> 'link' OR relation IN ('viewer', 'commenter', 'editor'))
);

-- Direct group members, as the identity domain has them. Groups change on different source
-- partitions, so the closure cannot be kept right without the edges it comes from.
CREATE TABLE IF NOT EXISTS proj_group_members (
  tenant_id   uuid NOT NULL,
  group_id    uuid NOT NULL,
  member_id   uuid NOT NULL,
  member_kind text NOT NULL CHECK (member_kind IN ('user', 'group')),
  PRIMARY KEY ((tenant_id, group_id) HASH, member_id)
);
CREATE INDEX IF NOT EXISTS proj_group_members_member_idx
  ON proj_group_members ((tenant_id, member_id) HASH, group_id);

-- `membership_version` is the identity domain's. `closure_generation` rises with every change of the
-- direct members of the group or of a group nested in it.
CREATE TABLE IF NOT EXISTS proj_groups (
  tenant_id          uuid   NOT NULL,
  group_id           uuid   NOT NULL,
  membership_version bigint NOT NULL CHECK (membership_version >= 1),
  closure_generation bigint NOT NULL CHECK (closure_generation >= 1),
  PRIMARY KEY ((tenant_id, group_id) HASH)
);

-- Every user who is in the group directly or through nested groups.
CREATE TABLE IF NOT EXISTS proj_group_closure (
  tenant_id uuid NOT NULL,
  group_id  uuid NOT NULL,
  member_id uuid NOT NULL,
  PRIMARY KEY ((tenant_id, group_id) HASH, member_id)
);

-- `generation` rises with every event that revokes something from the user.
CREATE TABLE IF NOT EXISTS proj_principals (
  tenant_id        uuid   NOT NULL,
  principal_id     uuid   NOT NULL,
  kind             text   NOT NULL CHECK (kind IN ('member', 'guest')),
  status           text   NOT NULL CHECK (status IN ('invited', 'active', 'disabled')),
  generation       bigint NOT NULL CHECK (generation >= 1),
  source_cluster   uuid   NOT NULL,
  source_partition int    NOT NULL,
  source_sequence  bigint NOT NULL CHECK (source_sequence >= 1),
  PRIMARY KEY ((tenant_id, principal_id) HASH)
);

CREATE TABLE IF NOT EXISTS proj_revoked_sessions (
  tenant_id    uuid        NOT NULL,
  session_id   uuid        NOT NULL,
  principal_id uuid        NOT NULL,
  generation   bigint      NOT NULL CHECK (generation >= 1),
  revoked_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, session_id) HASH)
);

-- Last contiguous source sequence, written in the transaction that applied it. The nil tenant holds
-- the domain-level events.
CREATE TABLE IF NOT EXISTS applied_positions (
  tenant_id      uuid   NOT NULL,
  source_domain  text   NOT NULL CHECK (source_domain IN ('identity', 'resources')),
  source_cluster uuid   NOT NULL,
  partition      int    NOT NULL CHECK (partition >= 0),
  sequence       bigint NOT NULL CHECK (sequence >= 0),
  PRIMARY KEY ((tenant_id, source_domain) HASH, source_cluster, partition)
);

-- Cluster-scoped: the one fence of every updater, sequencer and heartbeat write (§2.3).
CREATE TABLE IF NOT EXISTS revocation_writer (
  cluster_id        uuid        NOT NULL,
  writer_generation bigint      NOT NULL CHECK (writer_generation >= 1),
  writer_node_id    uuid        NOT NULL,
  version           bigint      NOT NULL DEFAULT 1 CHECK (version >= 1),
  taken_at          timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((cluster_id) HASH)
);

CREATE TABLE IF NOT EXISTS revocation_partitions (
  feed_partition int    NOT NULL CHECK (feed_partition BETWEEN 0 AND 63),
  next_sequence  bigint NOT NULL DEFAULT 1 CHECK (next_sequence >= 1),
  version        bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  PRIMARY KEY ((feed_partition) HASH)
);

-- `envelope` is the signed record; the other columns repeat what queries need.
CREATE TABLE IF NOT EXISTS revocation_records (
  feed_partition    int         NOT NULL CHECK (feed_partition BETWEEN 0 AND 63),
  sequence          bigint      NOT NULL CHECK (sequence >= 1),
  tenant_id         uuid        NOT NULL,
  tenant_sequence   bigint      NOT NULL CHECK (tenant_sequence >= 1),
  tenant_epoch      bigint      NOT NULL CHECK (tenant_epoch >= 1),
  source_domain     text        NOT NULL,
  source_partition  int         NOT NULL,
  source_position   bigint      NOT NULL,
  kind              text        NOT NULL CHECK (kind IN ('principal', 'session', 'group', 'acl', 'resource', 'link')),
  affected_id       uuid        NOT NULL,
  new_generation    bigint      NOT NULL,
  event_id          uuid        NOT NULL,
  writer_generation bigint      NOT NULL CHECK (writer_generation >= 1),
  envelope          bytea       NOT NULL CHECK (octet_length(envelope) BETWEEN 1 AND 4096),
  created_at        timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((feed_partition) HASH, sequence ASC)
);

CREATE TABLE IF NOT EXISTS revocation_tenant_counters (
  tenant_id     uuid   NOT NULL,
  next_sequence bigint NOT NULL DEFAULT 1 CHECK (next_sequence >= 1),
  PRIMARY KEY ((tenant_id) HASH)
);

-- `scope` is the nil UUID for the global epoch, else a tenant. A missing row means epoch 1.
CREATE TABLE IF NOT EXISTS authz_epochs (
  scope   uuid   NOT NULL,
  epoch   bigint NOT NULL CHECK (epoch >= 1),
  version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  PRIMARY KEY ((scope) HASH)
);

-- The latest signed heartbeat only. Standbys compare generation and sequence (§2.3).
CREATE TABLE IF NOT EXISTS heartbeat (
  cluster_id        uuid        NOT NULL,
  writer_generation bigint      NOT NULL CHECK (writer_generation >= 1),
  sequence          bigint      NOT NULL CHECK (sequence >= 1),
  envelope          bytea       NOT NULL CHECK (octet_length(envelope) BETWEEN 1 AND 16384),
  published_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((cluster_id) HASH)
);

CREATE TABLE IF NOT EXISTS snapshot_handles (
  tenant_id  uuid        NOT NULL,
  handle_id  uuid        NOT NULL,
  principal  uuid        NOT NULL,
  audience   text        NOT NULL CHECK (octet_length(audience) BETWEEN 1 AND 256),
  content    bytea       NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 65536),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY ((tenant_id, handle_id) HASH)
);

-- Versions of KMS-wrapped HMAC keys (§6). The plaintext key is never stored.
CREATE TABLE IF NOT EXISTS hmac_keys (
  key_name     text        NOT NULL CHECK (octet_length(key_name) BETWEEN 1 AND 64),
  key_version  int         NOT NULL CHECK (key_version >= 1),
  wrapped_key  bytea       NOT NULL CHECK (octet_length(wrapped_key) BETWEEN 1 AND 4096),
  state        text        NOT NULL CHECK (state IN ('signing', 'verifying')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  retire_after timestamptz,
  PRIMARY KEY ((key_name) HASH, key_version),
  CHECK (state = 'signing' OR retire_after IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS consumers (
  node_id            uuid        NOT NULL,
  role               text        NOT NULL CHECK (octet_length(role) BETWEEN 1 AND 32),
  writer_generation  bigint      NOT NULL,
  heartbeat_sequence bigint      NOT NULL,
  applied_positions  bytea       NOT NULL CHECK (octet_length(applied_positions) <= 4096),
  global_epoch       bigint      NOT NULL,
  stale              boolean     NOT NULL,
  stale_reason       text        CHECK (octet_length(stale_reason) <= 64),
  reported_at        timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((node_id, role) HASH),
  CHECK (stale = (stale_reason IS NOT NULL))
);

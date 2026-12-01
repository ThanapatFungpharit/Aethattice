-- Authz domain, slice B3: revocation feed, tenant feed heads, watermark heartbeats, the
-- in-memory signing key store, rebuild leases and the projector's stall records
-- (M2 contract rev 6 §6.1 [R13], §6.5 [R12], §6.6, §6.7, §6.8; spec §6.6, App. E).

-- Reverse edge index: which groups contain a principal (upward closure walk, §6.1).
CREATE INDEX IF NOT EXISTS proj_group_edges_member_idx
  ON proj_group_edges ((tenant_id, member_id) HASH, group_id ASC);

-- Rebuild lease (§6.1 [R13]): one rebuilder per tenant at a time; a crashed rebuilder's lease
-- expires and another worker resumes from scratch (the tenant stays fail-closed meanwhile).
ALTER TABLE tenant_epochs ADD COLUMN IF NOT EXISTS rebuild_owner uuid;
ALTER TABLE tenant_epochs ADD COLUMN IF NOT EXISTS rebuild_lease_until timestamptz;

-- Revocation feed (§6.5): per-tenant, contiguous tenant_seq (allocated from
-- tenant_feed_heads under its row lock in the projector transaction). `record` is the signed
-- revocation-record/v1 envelope. `source_created_at` is the authoritative commit time of the
-- source event (outbox created_at) and `created_at` the sequencing time, both DB time, for the
-- per-stage latency metrics (§6.7). No counter is shared between tenants ([R12]).
CREATE TABLE IF NOT EXISTS revocation_feed (
  tenant_id         uuid        NOT NULL,
  tenant_seq        bigint      NOT NULL CHECK (tenant_seq >= 1),
  kind              text        NOT NULL CHECK (kind IN ('principal', 'session', 'group', 'resource', 'link', 'tenant_policy', 'epoch', 'rebuild')),
  record            bytea       NOT NULL CHECK (octet_length(record) BETWEEN 1 AND 4096),
  source_created_at timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id) HASH, tenant_seq ASC)
);

-- Per-tenant feed heads (§6.5, §6.6): head = last tenant_seq; dirty = not yet carried by a
-- heartbeat. dirty_bucket = 64-way bucket of tenant_id, so the dirty index is hash-sharded.
CREATE TABLE IF NOT EXISTS tenant_feed_heads (
  tenant_id    uuid        NOT NULL,
  head         bigint      NOT NULL CHECK (head >= 0),
  dirty        boolean     NOT NULL,
  dirty_bucket smallint    NOT NULL CHECK (dirty_bucket BETWEEN 0 AND 63),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id) HASH)
);
CREATE INDEX IF NOT EXISTS tenant_feed_heads_dirty_idx
  ON tenant_feed_heads ((dirty_bucket) HASH, tenant_id ASC) WHERE dirty;

-- Heartbeat singleton (§6.6): CAS point of every publisher.
CREATE TABLE IF NOT EXISTS heartbeat_state (
  singleton        boolean     NOT NULL DEFAULT true CHECK (singleton),
  hb_seq           bigint      NOT NULL CHECK (hb_seq >= 0),
  deployment_epoch bigint      NOT NULL CHECK (deployment_epoch >= 0),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (singleton)
);
INSERT INTO heartbeat_state (singleton, hb_seq, deployment_epoch) VALUES (true, 0, 0) ON CONFLICT DO NOTHING;

-- Heartbeats (§6.6): signed watermark-heartbeat/v1 envelopes, retained 10 minutes.
-- hb_bucket = hb_seq / 4096.
CREATE TABLE IF NOT EXISTS heartbeats (
  hb_bucket  bigint      NOT NULL CHECK (hb_bucket >= 0),
  hb_seq     bigint      NOT NULL CHECK (hb_seq >= 1),
  envelope   bytea       NOT NULL CHECK (octet_length(envelope) BETWEEN 1 AND 131072),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((hb_bucket) HASH, hb_seq ASC)
);

-- Keys for in-transaction signing (§6.5 [R12], M0 rev 7): the Ed25519 seed wrapped under a
-- KMS key-encryption key, unwrapped once into process memory at start (and on rotation), plus
-- its public half for verifiers on every node. Deployment-level.
CREATE TABLE IF NOT EXISTS authz_signing_keys (
  key_name     text        NOT NULL CHECK (key_name ~ '^[a-z][a-z0-9-]{0,63}$'),
  version      int         NOT NULL CHECK (version >= 1),
  public_key   bytea       NOT NULL CHECK (octet_length(public_key) = 32),
  wrapped_seed bytea       NOT NULL CHECK (octet_length(wrapped_seed) BETWEEN 1 AND 4096),
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((key_name) HASH, version ASC)
);

-- Projector stalls (§6.1): a gap, an undecodable event or an unknown event type stalls the
-- partition (never skipped). One row per stalled partition while it is stalled, for alerting
-- and operators; cleared when the partition advances again.
CREATE TABLE IF NOT EXISTS projector_stalls (
  tenant_id     uuid        NOT NULL,
  source_domain text        NOT NULL CHECK (source_domain IN ('resources', 'identity')),
  partition     int         NOT NULL CHECK (partition >= 0),
  position      bigint      NOT NULL CHECK (position >= 0),
  reason        text        NOT NULL CHECK (octet_length(reason) BETWEEN 1 AND 1024),
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, source_domain, partition) HASH)
);

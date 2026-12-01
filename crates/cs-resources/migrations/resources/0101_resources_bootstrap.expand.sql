-- Resources domain, slice B4a (M2 contract rev 11 §2.1, §11, TL ruling rev 7 (1)).

-- The relation names of a mirrored type, from `authz.type.registered` (additive payload field).
-- The creation pivot writes the `owner` tuple only for types that declare an `owner` relation
-- (core.tenant has none); authorization itself never reads this column.
ALTER TABLE type_mirror ADD COLUMN IF NOT EXISTS relations text[] NOT NULL DEFAULT '{}';

-- Positions of the resources worker in other domains' outboxes (contract §11, §16): one row per
-- (source, tenant, partition). `source` is `identity` (per tenant, 16 partitions) or `authz`
-- (deployment-level registry events: nil tenant, partition 0). Every advance is a CAS on
-- `applied_position`, so N workers never apply an event twice and never skip one. A tenant's
-- identity rows are created by the backfill from a REPEATABLE READ snapshot ([R13]) at the
-- outbox heads read in that snapshot, never by replaying the outbox from position 0.
CREATE TABLE IF NOT EXISTS consumer_positions (
  source           text        NOT NULL CHECK (source IN ('identity', 'authz')),
  tenant_id        uuid        NOT NULL,
  partition        int         NOT NULL CHECK (partition >= 0),
  applied_position bigint      NOT NULL CHECK (applied_position >= 0),
  version          bigint      NOT NULL CHECK (version >= 1),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((source, tenant_id, partition) HASH)
);

-- Consumer stalls (same rule as the authz projector, contract §6.1): an outbox gap or an
-- undecodable event stops the partition with an alert; nothing is skipped.
CREATE TABLE IF NOT EXISTS consumer_stalls (
  source     text        NOT NULL CHECK (source IN ('identity', 'authz')),
  tenant_id  uuid        NOT NULL,
  partition  int         NOT NULL CHECK (partition >= 0),
  position   bigint      NOT NULL CHECK (position >= 0),
  reason     text        NOT NULL CHECK (octet_length(reason) BETWEEN 1 AND 1024),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((source, tenant_id, partition) HASH)
);

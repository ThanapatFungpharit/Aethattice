-- Outbox activity tracking (contract M0 rev 7 §5 "Outbox activity"; M2 contract §1.1, §2.1; spec App. E).
-- One row per outbox source partition (tenant_id, partition) whose events the domain's single
-- consumer has not yet taken. Outbox::append upserts the row in the same transaction as the
-- event, after it holds the partition's outbox_counters row lock, raising last_sequence with
-- GREATEST. The consumer polls the A = 64 activity shards through the index below and deletes a
-- row only with `last_sequence <= <applied position>`, so a later append always leaves a row.
-- Existing partitions are seeded by migration 0005 (migrate class).
CREATE TABLE IF NOT EXISTS outbox_activity (
  tenant_id      uuid   NOT NULL,
  partition      int    NOT NULL CHECK (partition >= 0),
  activity_shard int    NOT NULL CHECK (activity_shard BETWEEN 0 AND 63),
  last_sequence  bigint NOT NULL CHECK (last_sequence >= 0),
  PRIMARY KEY ((tenant_id, partition) HASH)
);

-- Poll index (M2 rev 8, TL freeze check). It leaves out last_sequence, so an append that only
-- raises last_sequence changes no indexed column; the index changes only when a row is created
-- or deleted.
CREATE INDEX IF NOT EXISTS outbox_activity_activity_shard_idx
  ON outbox_activity ((activity_shard) HASH, tenant_id ASC, partition ASC);

-- Seeding step of the outbox activity migration (contract M0 rev 7; M2 contract §2.1 [R39], rev 9).
-- One row per existing outbox_counters row, so partitions that already hold events (M1) are found
-- at first start. last_sequence = next_sequence - 1 (the partition's latest appended sequence).
-- A migration is plain SQL and YSQL has no BLAKE3, so seeded rows take an SQL-computable shard,
-- yb_hash_code(tenant_id, partition) % 64 (0..63). The shard only spreads the poll index and is
-- never a lookup key, and an upsert never changes the shard of an existing row.
-- ON CONFLICT DO NOTHING: re-running this step is harmless.
INSERT INTO outbox_activity (tenant_id, partition, activity_shard, last_sequence)
SELECT tenant_id, partition, yb_hash_code(tenant_id, partition) % 64, next_sequence - 1
FROM outbox_counters
ON CONFLICT (tenant_id, partition) DO NOTHING;

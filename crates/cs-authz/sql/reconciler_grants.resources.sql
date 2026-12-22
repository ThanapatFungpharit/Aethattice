-- Rights of the reconcilers' database user in the resources domain (M2 contract §2.7, owner decision
-- D3). See reconciler_grants.identity.sql.
GRANT USAGE ON SCHEMA public TO cs_authz_reconciler;
GRANT SELECT ON resources, tuples, spaces, journal_shard_counters, journal_entries, outbox_counters TO cs_authz_reconciler;

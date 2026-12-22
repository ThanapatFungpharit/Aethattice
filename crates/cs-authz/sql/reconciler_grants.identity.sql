-- Rights of the reconcilers' database user in the identity domain (M2 contract §2.7, owner decision
-- D3). Run by the operator as the owner of the tables, after `cs migrate`; replace
-- cs_authz_reconciler with the name of the user, which must not be the updater's. The control role
-- refuses a user with more rights, or with fewer.
GRANT USAGE ON SCHEMA public TO cs_authz_reconciler;
GRANT SELECT ON tenants, users, groups, group_members, setup_links, outbox_counters TO cs_authz_reconciler;

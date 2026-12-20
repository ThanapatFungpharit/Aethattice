-- Rights of the projection updater's database user in the identity and the resources domain
-- (M2 contract §0.4). Run by the operator as the owner of each domain's tables, after `cs migrate`;
-- replace cs_authz_updater with the name of the user. The control role refuses a user with
-- more rights, or with fewer.
GRANT USAGE ON SCHEMA public TO cs_authz_updater;
GRANT SELECT ON outbox, outbox_counters TO cs_authz_updater;
GRANT SELECT, DELETE ON outbox_activity TO cs_authz_updater;

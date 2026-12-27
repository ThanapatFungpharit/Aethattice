-- M2 contract §5.1, §2.7: finding what is due.
-- The expiry indexes start with 16 buckets of the key's hash (App. E): an index that started with
-- the time would write every new share to the same tablet. No release has these tables yet, so there
-- is nothing to backfill apart from them (rev 20, D16).

CREATE INDEX IF NOT EXISTS shares_expiry_idx
  ON shares (((yb_hash_code(tenant_id, resource_id) % 16)) HASH, expires_at ASC)
  INCLUDE (tenant_id, resource_id, share_id)
  WHERE state = 'active' AND expires_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS link_shares_expiry_idx
  ON link_shares (((yb_hash_code(tenant_id, token_hash) % 16)) HASH, expires_at ASC)
  INCLUDE (tenant_id, resource_id, share_id)
  WHERE state = 'active' AND expires_at IS NOT NULL;

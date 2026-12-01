-- Identity domain, M2 slice B4b (M2 contract §8.2, §10, §12; M1 rev 17 (d)).

-- Directory people picker (§10): prefix search on the display name, case-insensitive,
-- range-ordered within the tenant (`users_display_name_idx`, M1 rev 17 (d)). The M1
-- `users_login_idx` is hash-sharded on (tenant_id, login), which serves exact lookups only, so
-- login prefix search gets its own range index.
CREATE INDEX IF NOT EXISTS users_display_name_idx
  ON users ((tenant_id) HASH, lower(display_name) ASC, user_id ASC)
  WHERE display_name IS NOT NULL;
CREATE INDEX IF NOT EXISTS users_login_prefix_idx ON users ((tenant_id) HASH, login ASC);

-- Invitations (§8.2 guest invitations, §12 member invitations): one-time links in the M1 `rt1`
-- format, stored as SHA-256 only, used by `register/start` / `register/finish` exactly like the
-- first-admin setup links (which keep their own table; widening its purpose CHECK would need a
-- contract migration). At most one active link per user: minting revokes the earlier ones.
CREATE TABLE IF NOT EXISTS invitations (
  tenant_id  uuid        NOT NULL,
  token_hash bytea       NOT NULL CHECK (octet_length(token_hash) = 32),
  user_id    uuid        NOT NULL,
  purpose    text        NOT NULL CHECK (purpose IN ('guest_invite', 'member_invite')),
  state      text        NOT NULL CHECK (state IN ('active', 'used', 'expired', 'revoked')),
  expires_at timestamptz NOT NULL,
  used_at    timestamptz,
  version    bigint      NOT NULL CHECK (version >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, token_hash) HASH)
);
CREATE INDEX IF NOT EXISTS invitations_user_idx ON invitations ((tenant_id, user_id) HASH, state ASC);

-- Invited guests (§8.2 [R14]): the guest-share saga's identity step touches the row
-- (`invited_at`, version + 1) every time; the reconciler disables invited guests whose
-- `invited_at` is older than `guest_invite_gc_days` and that have no active or pending share.
-- 16 buckets avoid a hot range (App. E).
ALTER TABLE users ADD COLUMN IF NOT EXISTS invited_at timestamptz;
ALTER TABLE users ADD COLUMN IF NOT EXISTS invite_bucket smallint
  CHECK (invite_bucket IS NULL OR invite_bucket BETWEEN 0 AND 15);
CREATE INDEX IF NOT EXISTS users_invited_guests_idx
  ON users ((invite_bucket) HASH, invited_at ASC)
  WHERE invited_at IS NOT NULL AND status = 'invited' AND kind = 'guest';

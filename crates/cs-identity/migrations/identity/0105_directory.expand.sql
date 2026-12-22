-- M2 contract §8.5, §8.6: the directory, and setup links for users who are not administrators.

-- Links that an administrator issues for a user, who gets no role from it. They are not in
-- `setup_links`: a process of the version before knows only links that make an administrator, so it
-- has to find nothing here.
CREATE TABLE IF NOT EXISTS account_links (
  tenant_id  uuid        NOT NULL,
  token_hash bytea       NOT NULL CHECK (octet_length(token_hash) = 32),
  user_id    uuid        NOT NULL,
  state      text        NOT NULL CHECK (state IN ('active', 'used', 'expired', 'revoked')),
  expires_at timestamptz NOT NULL,
  used_at    timestamptz,
  version    bigint      NOT NULL CHECK (version >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, token_hash) HASH),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, user_id),
  CHECK ((state = 'used') = (used_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS account_links_user_idx ON account_links ((tenant_id, user_id) HASH);

-- Every setup link of the version before says 'first_admin', whoever it was for. Only a link that
-- was issued to make an administrator does so.
ALTER TABLE setup_links ADD COLUMN IF NOT EXISTS grants_admin boolean NOT NULL DEFAULT false;

-- Listings in the order of logins and names, and searches for how one starts.
CREATE INDEX IF NOT EXISTS users_directory_idx
  ON users (tenant_id HASH, login COLLATE "C" ASC);
CREATE INDEX IF NOT EXISTS users_display_name_idx
  ON users (tenant_id HASH, (lower(display_name) COLLATE "C") ASC) WHERE display_name IS NOT NULL;
CREATE INDEX IF NOT EXISTS groups_directory_idx
  ON groups (tenant_id HASH, (lower(name) COLLATE "C") ASC, group_id ASC);

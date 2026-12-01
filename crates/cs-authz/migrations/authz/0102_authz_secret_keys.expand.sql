-- Versioned symmetric keys (M2 contract §7.2, slice B4a): the `listing-cursor` HMAC key used by
-- listing (`lc1.`) and lookup (`lk1.`) cursors. The key is random, wrapped under a KMS
-- key-encryption key, and unwrapped once into process memory at node start (no KMS call in any
-- transaction, §18.2). Every node reads the same versions, so a cursor issued by one node
-- verifies on every other. Deployment-level.
CREATE TABLE IF NOT EXISTS authz_secret_keys (
  key_name    text        NOT NULL CHECK (key_name ~ '^[a-z][a-z0-9-]{0,63}$'),
  version     int         NOT NULL CHECK (version >= 1),
  wrapped_key bytea       NOT NULL CHECK (octet_length(wrapped_key) BETWEEN 1 AND 4096),
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((key_name) HASH, version ASC)
);

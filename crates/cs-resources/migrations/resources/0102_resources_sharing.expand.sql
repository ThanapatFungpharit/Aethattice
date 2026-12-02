-- Resources domain, slice B4b (M2 contract §8.1–§8.3, §12).

-- Role mappings mirrored from the authz registry (§8.1: "role → relations via the type's role
-- mapping (authz role_mappings, mirrored to resources like types)"), populated from
-- `authz.schema.registered` by the resources worker. Roles in lower case (`viewer` … `owner`).
-- Schemas are immutable per version, so a row never changes once written.
CREATE TABLE IF NOT EXISTS role_mirror (
  type_name      text        NOT NULL CHECK (octet_length(type_name) <= 128),
  role           text        NOT NULL CHECK (role IN ('viewer', 'commenter', 'editor', 'manager', 'owner')),
  relations      text[]      NOT NULL,
  schema_id      uuid        NOT NULL,
  schema_version int         NOT NULL CHECK (schema_version >= 1),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((type_name) HASH, role ASC)
);

-- Shares by subject (§8.2 guest-invitation GC re-check: "the resources share index"; the
-- caller's own grant in share listings). Pending shares have no tuple, so the tuple index does
-- not cover them.
CREATE INDEX IF NOT EXISTS shares_subject_idx
  ON shares ((tenant_id, subject_kind, subject_id) HASH, state ASC, resource_id ASC);
CREATE UNIQUE INDEX IF NOT EXISTS shares_id_idx ON shares ((tenant_id, share_id) HASH);

-- Link shares by ID (patch, revoke, expiry).
CREATE UNIQUE INDEX IF NOT EXISTS link_shares_id_idx ON link_shares ((tenant_id, link_share_id) HASH);

-- Expiry scan of shares and link shares (§8.1 "the worker additionally revokes expired
-- shares"; link expiry). Deployment-wide scan keyed like purge_schedule ([R17]): bucket =
-- hash(item_id) mod 64, range-ordered on the due time. Written with the item, removed when it
-- is revoked, re-dated on an expiry change, and removed by the expiring transaction.
CREATE TABLE IF NOT EXISTS expiry_schedule (
  bucket      int         NOT NULL CHECK (bucket BETWEEN 0 AND 63),
  due_at      timestamptz NOT NULL,
  tenant_id   uuid        NOT NULL,
  kind        text        NOT NULL CHECK (kind IN ('share', 'link')),
  item_id     uuid        NOT NULL,
  resource_id uuid        NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((bucket) HASH, due_at ASC, tenant_id ASC, kind ASC, item_id ASC)
);

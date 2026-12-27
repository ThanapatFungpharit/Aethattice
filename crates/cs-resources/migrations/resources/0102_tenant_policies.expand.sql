-- What a tenant allows for sharing (spec §6.5; M2 contract §1.1, rev 20). In the resources domain, so
-- that a share reads it in its own transaction. No row: everything has its default.
CREATE TABLE IF NOT EXISTS tenant_policies (
  tenant_id        uuid        NOT NULL,
  external_sharing text        NOT NULL DEFAULT 'allow' CHECK (external_sharing IN ('allow', 'deny')),
  link_sharing     text        NOT NULL DEFAULT 'allow' CHECK (link_sharing IN ('allow', 'deny')),
  created_at       timestamptz NOT NULL DEFAULT now(),
  modified_at      timestamptz NOT NULL DEFAULT now(),
  version          bigint      NOT NULL DEFAULT 1 CHECK (version >= 1),
  PRIMARY KEY ((tenant_id) HASH)
);

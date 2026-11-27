-- Authz domain: type registry, schemas, projection, epochs and snapshot handles
-- (M2 contract rev 4 §2.1, §6.1, §6.3, §6.5; spec §6, App. E).
-- tenant_id first in every tenant-scoped key, HASH on the leading key columns, version columns
-- for compare-and-set, timestamps set by the database, CHECK-constrained states. Foreign keys
-- stay within this domain. outbox, outbox_counters, idempotency_records and saga_step_receipts
-- come from the shared cs-db migrations 0001-0099. revocation_feed, tenant_feed_heads,
-- heartbeat_state and heartbeats (§6.5, §6.6) arrive with slice B3 in a later migration.

-- Resource type registry (§2.1). Deployment-level (no tenant).
CREATE TABLE IF NOT EXISTS resource_types (
  type_name              text        NOT NULL CHECK (type_name ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$' AND octet_length(type_name) <= 128),
  owner_app              text        NOT NULL CHECK (octet_length(owner_app) BETWEEN 1 AND 128),
  schema_id              uuid        NOT NULL,
  schema_version         int         NOT NULL CHECK (schema_version >= 1),
  container              boolean     NOT NULL,
  accepts                text[]      NOT NULL,
  content_binding        text        NOT NULL CHECK (content_binding IN ('object', 'live_document', 'app_records', 'none')),
  versioned              boolean     NOT NULL,
  trashable              boolean     NOT NULL,
  default_retention_days int         CHECK (default_retention_days IS NULL OR default_retention_days BETWEEN 1 AND 3650),
  visibility             text        NOT NULL CHECK (visibility IN ('shared', 'app_private')),
  state                  text        NOT NULL CHECK (state IN ('active', 'removing')),
  version                bigint      NOT NULL CHECK (version >= 1),
  created_at             timestamptz NOT NULL DEFAULT now(),
  updated_at             timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((type_name) HASH),
  CHECK (container OR cardinality(accepts) = 0)
);

-- Permission schemas (§2.2). Immutable per (schema_id, version). `source` is the schema text,
-- `compiled` the validated model as deterministic CBOR, `digest` BLAKE3 of `compiled`.
CREATE TABLE IF NOT EXISTS schemas (
  schema_id   uuid        NOT NULL,
  version     int         NOT NULL CHECK (version >= 1),
  type_name   text        NOT NULL,
  owner_app   text        NOT NULL CHECK (octet_length(owner_app) BETWEEN 1 AND 128),
  source      text        NOT NULL CHECK (octet_length(source) BETWEEN 1 AND 32768),
  compiled    bytea       NOT NULL CHECK (octet_length(compiled) BETWEEN 1 AND 65536),
  digest      bytea       NOT NULL CHECK (octet_length(digest) = 32),
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((schema_id) HASH, version ASC)
);
CREATE UNIQUE INDEX IF NOT EXISTS schemas_type_name_version_idx ON schemas ((type_name) HASH, version ASC);

-- Share-role mappings (§2.2 role_map, §8.1): role → relations, per schema version.
CREATE TABLE IF NOT EXISTS role_mappings (
  schema_id   uuid        NOT NULL,
  version     int         NOT NULL CHECK (version >= 1),
  role        text        NOT NULL CHECK (role IN ('Viewer', 'Commenter', 'Editor', 'Manager', 'Owner')),
  relations   text[]      NOT NULL CHECK (cardinality(relations) >= 1),
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((schema_id) HASH, version ASC, role ASC),
  FOREIGN KEY (schema_id, version) REFERENCES schemas (schema_id, version)
);

-- Projected resources (§6.1): one row per resource, with the source position it was applied at.
CREATE TABLE IF NOT EXISTS proj_resources (
  tenant_id        uuid        NOT NULL,
  resource_id      uuid        NOT NULL,
  type_name        text        NOT NULL,
  parent_id        uuid,
  space_id         uuid,
  inherit          boolean     NOT NULL DEFAULT true,
  acl_version      bigint      NOT NULL CHECK (acl_version >= 0),
  generation       bigint      NOT NULL CHECK (generation >= 0),
  state            text        NOT NULL CHECK (state IN ('creating', 'active', 'trashed', 'purging', 'purged')),
  source_partition int         NOT NULL CHECK (source_partition >= 0),
  source_position  bigint      NOT NULL CHECK (source_position >= 0),
  version          bigint      NOT NULL CHECK (version >= 1),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, resource_id) HASH),
  CHECK (parent_id IS NULL OR parent_id <> resource_id)
);
-- Children of a container (lookup descendants under granted containers, §6.2).
CREATE INDEX IF NOT EXISTS proj_resources_parent_idx ON proj_resources ((tenant_id, parent_id) HASH, resource_id ASC);

-- Projected relation tuples (§6.1). `subject_relation` is '' when the subject has none
-- (user, link, resource); it is the relation of a subject set otherwise (group#member,
-- resource#viewer). subject_kind 'resource' with subject_relation '' is a resource-typed
-- relation (e.g. core.space#tenant) used by arrows.
CREATE TABLE IF NOT EXISTS proj_tuples (
  tenant_id        uuid        NOT NULL,
  resource_id      uuid        NOT NULL,
  relation         text        NOT NULL CHECK (relation ~ '^[a-z][a-z0-9_]{0,63}$'),
  subject_kind     text        NOT NULL CHECK (subject_kind IN ('user', 'group', 'link', 'resource', 'service')),
  subject_id       uuid        NOT NULL,
  subject_relation text        NOT NULL DEFAULT '' CHECK (subject_relation = '' OR subject_relation ~ '^[a-z][a-z0-9_]{0,63}$'),
  share_id         uuid,
  expires_at       timestamptz,
  updated_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, resource_id) HASH, relation ASC, subject_kind ASC, subject_id ASC, subject_relation ASC),
  CHECK (subject_kind <> 'group' OR subject_relation = 'member')
);

-- Reverse index for lookup ("shared with me", §6.2): maintained with proj_tuples.
CREATE TABLE IF NOT EXISTS proj_subject_index (
  tenant_id        uuid        NOT NULL,
  subject_kind     text        NOT NULL CHECK (subject_kind IN ('user', 'group', 'link', 'resource', 'service')),
  subject_id       uuid        NOT NULL,
  resource_id      uuid        NOT NULL,
  relation         text        NOT NULL,
  subject_relation text        NOT NULL DEFAULT '',
  expires_at       timestamptz,
  PRIMARY KEY ((tenant_id, subject_kind, subject_id) HASH, resource_id ASC, relation ASC, subject_relation ASC)
);

-- Group edges projected from identity (§6.1).
CREATE TABLE IF NOT EXISTS proj_group_edges (
  tenant_id   uuid        NOT NULL,
  group_id    uuid        NOT NULL,
  member_kind text        NOT NULL CHECK (member_kind IN ('user', 'group')),
  member_id   uuid        NOT NULL,
  PRIMARY KEY ((tenant_id, group_id) HASH, member_kind ASC, member_id ASC)
);

-- Transitive memberships (§6.1): one row per (principal, group containing it).
CREATE TABLE IF NOT EXISTS proj_group_closure (
  tenant_id          uuid   NOT NULL,
  principal_id       uuid   NOT NULL,
  group_id           uuid   NOT NULL,
  closure_generation bigint NOT NULL CHECK (closure_generation >= 0),
  PRIMARY KEY ((tenant_id, principal_id) HASH, group_id ASC)
);

-- Projected principals (§6.1): user status and kind, membership version, closure state.
-- closure_state 'over_limit' (§6.1, 6.4-11): checks depending on the closure fail with
-- group_complexity_limit, never a partial allow.
CREATE TABLE IF NOT EXISTS proj_principals (
  tenant_id          uuid        NOT NULL,
  principal_id       uuid        NOT NULL,
  status             text        NOT NULL CHECK (status IN ('invited', 'active', 'disabled')),
  kind               text        NOT NULL CHECK (kind IN ('member', 'guest')),
  membership_version bigint      NOT NULL CHECK (membership_version >= 0),
  closure_generation bigint      NOT NULL DEFAULT 0 CHECK (closure_generation >= 0),
  closure_state      text        NOT NULL DEFAULT 'ok' CHECK (closure_state IN ('ok', 'over_limit')),
  version            bigint      NOT NULL CHECK (version >= 1),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, principal_id) HASH)
);

-- Projected link shares (§8.3: "tuple present, link active, unexpired, policy permits its
-- audience"; §6.5 policy suspension). Design addition to the §6.1 table list.
CREATE TABLE IF NOT EXISTS proj_link_shares (
  tenant_id     uuid        NOT NULL,
  link_share_id uuid        NOT NULL,
  resource_id   uuid        NOT NULL,
  audience      text        NOT NULL CHECK (audience IN ('tenant', 'anyone')),
  state         text        NOT NULL CHECK (state IN ('active', 'revoked', 'expired')),
  expires_at    timestamptz,
  version       bigint      NOT NULL CHECK (version >= 1),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, link_share_id) HASH)
);

-- Projected tenant policies the ADS applies (§2.3 members_create_shared_spaces, §6.5
-- link_sharing suspension). Design addition to the §6.1 table list. Missing row = defaults.
CREATE TABLE IF NOT EXISTS proj_tenant_policies (
  tenant_id                    uuid        NOT NULL,
  link_sharing                 text        NOT NULL DEFAULT 'tenant' CHECK (link_sharing IN ('disabled', 'tenant', 'anyone')),
  members_create_shared_spaces boolean     NOT NULL DEFAULT true,
  version                      bigint      NOT NULL CHECK (version >= 1),
  updated_at                   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id) HASH)
);

-- Applied source positions (§6.1): one row per (tenant, source domain, outbox partition).
-- The nil tenant with source_domain 'authz', partition 0 is the deployment schema registry
-- head (schema_seq), the authz component of every tenant vector.
CREATE TABLE IF NOT EXISTS source_positions (
  tenant_id        uuid        NOT NULL,
  source_domain    text        NOT NULL CHECK (source_domain IN ('resources', 'identity', 'authz')),
  partition        int         NOT NULL CHECK (partition >= 0),
  applied_position bigint      NOT NULL CHECK (applied_position >= 0),
  cluster_id       uuid        NOT NULL,
  updated_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, source_domain, partition) HASH)
);

-- Tenant authorization epoch (§6.5, erratum C14 tenant component). state 'rebuilding' makes
-- every check for the tenant return unavailable (projection_rebuilding, §6.1 [R13]).
CREATE TABLE IF NOT EXISTS tenant_epochs (
  tenant_id  uuid        NOT NULL,
  epoch      bigint      NOT NULL CHECK (epoch >= 0),
  state      text        NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'rebuilding')),
  version    bigint      NOT NULL CHECK (version >= 1),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id) HASH)
);

-- Deployment authorization epoch (§6.5, erratum C14 deployment component). Singleton.
CREATE TABLE IF NOT EXISTS deployment_epoch (
  singleton  boolean     NOT NULL DEFAULT true CHECK (singleton),
  epoch      bigint      NOT NULL CHECK (epoch >= 0),
  version    bigint      NOT NULL CHECK (version >= 1),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (singleton)
);
INSERT INTO deployment_epoch (singleton, epoch, version) VALUES (true, 0, 1) ON CONFLICT DO NOTHING;

-- Snapshot handle contents (§6.3): immutable, bound to tenant, subject, audience and expiry.
CREATE TABLE IF NOT EXISTS context_handles (
  tenant_id  uuid        NOT NULL,
  handle_id  uuid        NOT NULL,
  kind       text        NOT NULL CHECK (kind IN ('vector', 'ancestry')),
  subject    text        NOT NULL CHECK (octet_length(subject) BETWEEN 1 AND 128),
  audience   text        NOT NULL CHECK (octet_length(audience) BETWEEN 1 AND 256),
  content    bytea       NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 49152),
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY ((tenant_id, handle_id) HASH)
);

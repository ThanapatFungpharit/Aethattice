-- N1 placement check: schema + load. Parameters: :entries (rows in the big folder), :buckets (B), :split (tablets for the presplit table)
\set ON_ERROR_STOP on
DROP TABLE IF EXISTS fe_spec, fe_n1, fe_n1_split, params;
CREATE TABLE params (tenant_id uuid, parent_id uuid, buckets int, entries int);
INSERT INTO params VALUES ('11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222', :buckets, :entries);

-- Spec §18.3/§19.3 key as written: one hash value per folder.
CREATE TABLE fe_spec (tenant_id uuid NOT NULL, parent_id uuid NOT NULL, bucket smallint NOT NULL,
  sort_key text NOT NULL, entry_id uuid NOT NULL, is_container bool NOT NULL DEFAULT false,
  PRIMARY KEY ((tenant_id, parent_id) HASH, bucket ASC, sort_key ASC, entry_id ASC));
-- N1 key (contract rev 3 §1.2 folder_entries), default tablet count.
CREATE TABLE fe_n1 (LIKE fe_spec INCLUDING DEFAULTS,
  PRIMARY KEY ((tenant_id, parent_id, bucket) HASH, sort_key ASC, entry_id ASC));
-- N1 key, presplit.
CREATE TABLE fe_n1_split (LIKE fe_spec INCLUDING DEFAULTS,
  PRIMARY KEY ((tenant_id, parent_id, bucket) HASH, sort_key ASC, entry_id ASC)) SPLIT INTO :split TABLETS;

-- One large folder: bucket = hash(entry_id) mod B (spec §19.3).
CREATE TEMP TABLE src AS
  SELECT p.tenant_id, p.parent_id, e.entry_id,
         (abs(hashtextextended(e.entry_id::text, 0)) % p.buckets)::smallint AS bucket,
         lower(md5(e.entry_id::text)) AS sort_key
  FROM params p, LATERAL (SELECT gen_random_uuid() AS entry_id FROM generate_series(1, p.entries)) e;
\timing on
INSERT INTO fe_spec (tenant_id, parent_id, bucket, sort_key, entry_id) SELECT tenant_id, parent_id, bucket, sort_key, entry_id FROM src;
INSERT INTO fe_n1 (tenant_id, parent_id, bucket, sort_key, entry_id) SELECT tenant_id, parent_id, bucket, sort_key, entry_id FROM src;
INSERT INTO fe_n1_split (tenant_id, parent_id, bucket, sort_key, entry_id) SELECT tenant_id, parent_id, bucket, sort_key, entry_id FROM src;

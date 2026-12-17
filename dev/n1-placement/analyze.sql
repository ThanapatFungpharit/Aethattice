\set ON_ERROR_STOP on
\pset footer off
\echo '== cluster nodes'
SELECT host, cloud, region, zone FROM yb_servers() ORDER BY host;
\echo '== tablets per table, and tablet leaders per node'
SELECT relname, count(*) AS tablets, string_agg(DISTINCT leader, ', ') AS leader_nodes,
       min(cardinality(replicas)) AS replicas_per_tablet
FROM yb_tablet_metadata WHERE db_name = current_database() AND relname LIKE 'fe_%' AND tablet_state = 'RUNNING' GROUP BY relname ORDER BY relname;

-- Map each row of the big folder to its tablet via the hash code of the table's hash columns.
CREATE TEMP TABLE row_hash AS
  SELECT 'fe_spec'::text AS relname, yb_hash_code(tenant_id, parent_id) AS h, bucket FROM fe_spec
  UNION ALL SELECT 'fe_n1', yb_hash_code(tenant_id, parent_id, bucket), bucket FROM fe_n1
  UNION ALL SELECT 'fe_n1_split', yb_hash_code(tenant_id, parent_id, bucket), bucket FROM fe_n1_split;
CREATE TEMP TABLE row_tablet AS
  SELECT r.relname, r.bucket, t.tablet_id, t.leader
  FROM row_hash r JOIN yb_tablet_metadata t
    ON t.db_name = current_database() AND t.relname = r.relname AND t.tablet_state = 'RUNNING'
   AND r.h >= t.start_hash_code AND r.h < t.end_hash_code;

\echo '== big folder: rows, distinct hash values, tablets and leader nodes it touches'
SELECT relname, count(*) AS rows, count(DISTINCT bucket) AS buckets,
       count(DISTINCT tablet_id) AS tablets_touched, count(DISTINCT leader) AS leader_nodes_touched
FROM row_tablet GROUP BY relname ORDER BY relname;
\echo '== big folder: rows per leader node'
SELECT relname, leader, count(*) AS rows, round(100.0 * count(*) / sum(count(*)) OVER (PARTITION BY relname), 1) AS pct
FROM row_tablet GROUP BY relname, leader ORDER BY relname, leader;
\echo '== big folder: rows per tablet (max/min/mean over tablets touched)'
SELECT relname, count(*) AS tablets_touched, max(n) AS max_rows, min(n) AS min_rows, round(avg(n)) AS mean_rows
FROM (SELECT relname, tablet_id, count(*) AS n FROM row_tablet GROUP BY 1, 2) s GROUP BY relname ORDER BY relname;

\echo '== big folder: buckets per tablet (max/min over tablets touched)'
SELECT relname, max(nb) AS max_buckets_per_tablet, min(nb) AS min_buckets_per_tablet
FROM (SELECT relname, tablet_id, count(DISTINCT bucket) AS nb FROM row_tablet GROUP BY 1, 2) s GROUP BY relname ORDER BY relname;

\echo '== analytic: tablets and leader nodes spanned by one folder for other B, over 1000 random folders (same tablet map)'
CREATE TEMP TABLE folders AS SELECT gen_random_uuid() AS tenant_id, gen_random_uuid() AS parent_id FROM generate_series(1, 1000);
WITH b(buckets) AS (VALUES (1), (4), (16), (64), (256)),
rels(relname) AS (VALUES ('fe_n1'), ('fe_n1_split')),
hashes AS (
  SELECT r.relname, b.buckets, f.tenant_id, f.parent_id, yb_hash_code(f.tenant_id, f.parent_id, g.k::smallint) AS h
  FROM rels r, b, folders f, LATERAL generate_series(0, b.buckets - 1) g(k)),
per_folder AS (
  SELECT h.relname, h.buckets, h.tenant_id, h.parent_id, count(DISTINCT t.tablet_id) AS tablets, count(DISTINCT t.leader) AS nodes
  FROM hashes h JOIN yb_tablet_metadata t ON t.db_name = current_database() AND t.relname = h.relname AND t.tablet_state = 'RUNNING'
   AND h.h >= t.start_hash_code AND h.h < t.end_hash_code
  GROUP BY 1, 2, 3, 4)
SELECT relname, buckets AS b, min(tablets) AS min_tablets, round(avg(tablets), 2) AS avg_tablets, max(tablets) AS max_tablets,
       min(nodes) AS min_leader_nodes, round(avg(nodes), 2) AS avg_leader_nodes
FROM per_folder GROUP BY relname, buckets ORDER BY relname, buckets;

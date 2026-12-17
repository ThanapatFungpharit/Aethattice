\echo '== analytic: hottest tablet of one folder vs an even share, presplit table, 1000 random folders'
WITH folders AS MATERIALIZED (SELECT gen_random_uuid() AS tenant_id, gen_random_uuid() AS parent_id FROM generate_series(1, 1000)),
tabs AS MATERIALIZED (SELECT tablet_id, start_hash_code, end_hash_code FROM yb_tablet_metadata
  WHERE db_name = current_database() AND relname = 'fe_n1_split' AND tablet_state = 'RUNNING'),
b(buckets) AS (VALUES (16), (64), (256), (1024)),
hashes AS (SELECT b.buckets, f.tenant_id, f.parent_id, yb_hash_code(f.tenant_id, f.parent_id, g.k::smallint) AS h
  FROM b, folders f, LATERAL generate_series(0, b.buckets - 1) g(k)),
pt AS (SELECT h.buckets, h.tenant_id, h.parent_id, t.tablet_id, count(*) AS n
  FROM hashes h JOIN tabs t ON h.h >= t.start_hash_code AND h.h < t.end_hash_code GROUP BY 1, 2, 3, 4),
pf AS (SELECT buckets, tenant_id, parent_id, max(n)::numeric / (buckets::numeric / (SELECT count(*) FROM tabs)) AS ratio FROM pt GROUP BY 1, 2, 3)
SELECT buckets AS b, round(avg(ratio), 2) AS avg_hottest_vs_even, round(max(ratio), 2) AS worst_hottest_vs_even FROM pf GROUP BY 1 ORDER BY 1;

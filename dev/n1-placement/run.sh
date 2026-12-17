#!/usr/bin/env bash
# N1 tablet-placement check (M2 contract §1.3, owner point N1). Evidence only: no product code.
# Method and results: docs/design/M2-N1-tablet-placement.md.
#
# Usage: dev/n1-placement/run.sh single   # the repo's dev node (dev/docker-compose.yml must be up)
#        dev/n1-placement/run.sh three    # throwaway 3-node cluster (RF 3), removed at the end
# Env:   ENTRIES (default 1000000), BUCKETS (default 64), SPLIT (presplit tablets; default 8 single, 12 three),
#        KEEP=1 keeps the 3-node cluster running for inspection.
# All containers run on this one host: one failure domain. This checks placement only; it is not
# throughput or durability evidence.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
mode="${1:-}"
entries="${ENTRIES:-1000000}"
buckets="${BUCKETS:-64}"
image="yugabytedb/yugabyte:2026.1.2.0-b137" # same image as dev/docker-compose.yml

psql_in() { # container host db [args...]
  local container="$1" host="$2" db="$3"; shift 3
  docker exec "$container" bin/ysqlsh -h "$host" -U yugabyte -d "$db" "$@"
}

run_check() { # container host split
  local container="$1" host="$2" split="$3"
  for f in setup.sql analyze.sql skew.sql sst_sizes.py; do docker cp "$here/$f" "$container:/tmp/n1-$f"; done
  psql_in "$container" "$host" yugabyte -c "DROP DATABASE IF EXISTS n1_check WITH (FORCE)" -c "CREATE DATABASE n1_check"
  psql_in "$container" "$host" n1_check -v entries="$entries" -v buckets="$buckets" -v split="$split" -f /tmp/n1-setup.sql
  echo "== before any split"
  psql_in "$container" "$host" n1_check -f /tmp/n1-analyze.sql
  psql_in "$container" "$host" n1_check -f /tmp/n1-skew.sql
  local masters; masters="$(psql_in "$container" "$host" n1_check -Atc \
    "SELECT string_agg(host || ':7100', ',') FROM yb_servers()")"
  local tservers; tservers="$(psql_in "$container" "$host" n1_check -Atc "SELECT string_agg(host, ' ') FROM yb_servers()")"
  echo "== physical check: on-disk SST bytes per tablet after a flush (leader and follower replicas)"
  for t in fe_spec fe_n1 fe_n1_split; do
    docker exec "$container" bin/yb-admin --master_addresses "$masters" flush_table ysql.n1_check "$t" 600 >/dev/null
  done
  # shellcheck disable=SC2086 # one argument per tablet server
  docker exec "$container" python3 -I /tmp/n1-sst_sizes.py n1_check $tservers
  # Split the single default tablet of each unsplit table once, as automatic tablet splitting would.
  for t in fe_spec fe_n1; do
    docker exec "$container" bin/yb-admin --master_addresses "$masters" flush_table ysql.n1_check "$t" 600 >/dev/null
    local tablet; tablet="$(psql_in "$container" "$host" n1_check -Atc \
      "SELECT tablet_id FROM yb_tablet_metadata WHERE db_name = current_database() AND relname = '$t' AND tablet_state = 'RUNNING' LIMIT 1")"
    docker exec "$container" bin/yb-admin --master_addresses "$masters" split_tablet "$tablet"
  done
  for _ in $(seq 1 60); do
    n="$(psql_in "$container" "$host" n1_check -Atc \
      "SELECT count(*) || '/' || count(*) FILTER (WHERE start_hash_code = 0 AND end_hash_code = 65536) FROM yb_tablet_metadata
       WHERE db_name = current_database() AND relname IN ('fe_spec', 'fe_n1') AND tablet_state = 'RUNNING'")"
    # Done when both tables have two children and the parents are gone: 4 tablets, none covering the whole hash range.
    [[ "$n" == "4/0" ]] && break; sleep 5
  done
  echo "== after one split of fe_spec and fe_n1 (folder hash code of the spec key: $(psql_in "$container" "$host" n1_check -Atc \
    'SELECT yb_hash_code(tenant_id, parent_id) FROM params'))"
  psql_in "$container" "$host" n1_check -c "SELECT relname, start_hash_code, end_hash_code, leader FROM yb_tablet_metadata
    WHERE db_name = current_database() AND relname IN ('fe_spec', 'fe_n1') AND tablet_state = 'RUNNING' ORDER BY 1, 2"
  psql_in "$container" "$host" n1_check -f /tmp/n1-analyze.sql
  psql_in "$container" "$host" yugabyte -c "DROP DATABASE n1_check WITH (FORCE)"
}

case "$mode" in
  single)
    container="${CS_DEV_YB_CONTAINER:-cs-dev-yugabyte-1}"
    run_check "$container" yugabyte "${SPLIT:-8}"
    ;;
  three)
    net=n1-placement-net
    cleanup() {
      [[ "${KEEP:-0}" == 1 ]] && return
      docker rm -f n1p-yb1 n1p-yb2 n1p-yb3 >/dev/null 2>&1 || true
      docker network rm "$net" >/dev/null 2>&1 || true
    }
    trap cleanup EXIT
    docker network create "$net" >/dev/null
    docker run -d --name n1p-yb1 --hostname n1p-yb1 --net "$net" "$image" bin/yugabyted start --background=false \
      --advertise_address=n1p-yb1 --cloud_location=dev.dev.zone1 >/dev/null
    for _ in $(seq 1 60); do psql_in n1p-yb1 n1p-yb1 yugabyte -c 'SELECT 1' >/dev/null 2>&1 && break; sleep 3; done
    for n in 2 3; do
      docker run -d --name "n1p-yb$n" --hostname "n1p-yb$n" --net "$net" "$image" bin/yugabyted start --background=false \
        --advertise_address="n1p-yb$n" --join=n1p-yb1 --cloud_location="dev.dev.zone$n" >/dev/null
      sleep 20
    done
    for _ in $(seq 1 60); do
      [[ "$(psql_in n1p-yb1 n1p-yb1 yugabyte -Atc 'SELECT count(*) FROM yb_servers()' 2>/dev/null)" == 3 ]] && break; sleep 3
    done
    run_check n1p-yb1 n1p-yb1 "${SPLIT:-12}"
    ;;
  *) echo "usage: $0 single|three" >&2; exit 2 ;;
esac

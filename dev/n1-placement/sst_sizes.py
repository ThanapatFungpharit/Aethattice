"""Print on-disk SST bytes per tablet of the fe_* tables, read from each tablet server's /metrics.

Independent of yb_hash_code(): shows where the rows physically are after a flush.
Usage (inside a YugabyteDB container): python3 sst_sizes.py <db_name> <tserver_host> [<tserver_host> ...]
"""
import json
import sys
import urllib.request

db_name, hosts = sys.argv[1], sys.argv[2:]
rows = []
for host in hosts:
    url = f"http://{host}:9000/metrics?metrics=rocksdb_current_version_sst_files_size"
    with urllib.request.urlopen(url, timeout=30) as response:
        entities = json.load(response)
    for entity in entities:
        attrs = entity.get("attributes", {})
        table = attrs.get("table_name", "")
        if entity.get("type") != "tablet" or attrs.get("namespace_name") != db_name or not table.startswith("fe_"):
            continue
        sizes = [m["value"] for m in entity["metrics"] if m["name"] == "rocksdb_current_version_sst_files_size"]
        rows.append((table, host, entity["id"], sizes[0] if sizes else 0))
print(f"{'table':<12} {'node':<10} {'tablet':<34} {'sst_bytes':>12}")
for table, host, tablet, size in sorted(rows):
    print(f"{table:<12} {host:<10} {tablet:<34} {size:>12}")

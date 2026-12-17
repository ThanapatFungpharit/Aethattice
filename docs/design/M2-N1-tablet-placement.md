# M2 N1 tablet-placement check

Evidence for owner point `N1` in the M2 contract draft (`docs/contracts/M2-resources-authz.md` on PR #1, §1.3, §15.1 and the condition in §15.4). The owner accepted N1 on 2026-12-16 on condition that tablet placement is confirmed on the dev cluster. This note is that check, prepared for the TL. It is design evidence only: no product code, no migration and no contract text change. Nothing here is `production-ready`.

## Question

Spec §18.3 and §19.3 key folder entries as `(parent HASH, bucket ASC, sort key ASC, entry ID)`. N1 proposes `((tenant_id, parent_id, bucket) HASH, sort_key ASC, entry_id ASC)` instead, so that the B buckets of one large folder get B different hash values and can land on different tablets and nodes. The check: does the N1 key actually place one folder's buckets on separate tablets, and does the spec key really keep a folder on one tablet?

## Setup

- **Repo dev cluster:** `dev/docker-compose.yml` defines one YugabyteDB node (`yugabytedb/yugabyte:2026.1.2.0-b137`, `yugabyted`, RF 1). The repo defines no multi-node cluster.
- **Three-node cluster:** to see placement across nodes, `dev/n1-placement/run.sh three` starts a throwaway cluster of three `yugabyted` containers from the same image, one per placement zone (`dev.dev.zone1..3`). `yugabyted` set RF 3. The script removes the cluster at the end.
- **Host:** 4 vCPU, 15 GiB RAM, one disk. All containers share it, so this is one failure domain (plan §6). The runs check placement only. They are not throughput, latency or durability evidence.
- **Date:** 2026-12-16. Raw output: `dev/n1-placement/results/2026-12-16-single-node.txt` and `…-three-node.txt`.

## Method

`dev/n1-placement/setup.sql` creates three tables with the folder-entry columns that decide placement:

| Table | Primary key | Tablets |
|---|---|---|
| `fe_spec` | `((tenant_id, parent_id) HASH, bucket ASC, sort_key ASC, entry_id ASC)` (spec as written) | default |
| `fe_n1` | `((tenant_id, parent_id, bucket) HASH, sort_key ASC, entry_id ASC)` (N1) | default |
| `fe_n1_split` | N1 key, `SPLIT INTO n TABLETS` | 8 (one node), 12 (three nodes) |

It then loads one folder of 1,000,000 entries into each table, with `bucket = hash(entry_id) mod 64` as in §19.3 (B = 64).

Measurements:

1. **Rows per tablet and node** (`analyze.sql`): each row is mapped to its tablet with `yb_hash_code()` over the table's hash columns and the hash ranges, leaders and replicas in `yb_tablet_metadata`.
2. **Physical cross-check** (`sst_sizes.py`): after a flush, the on-disk SST bytes of every tablet replica, read from each tablet server's `/metrics`. This does not use `yb_hash_code()`.
3. **Split behaviour:** one manual `split_tablet` on the single default tablet of `fe_spec` and of `fe_n1`, standing in for automatic tablet splitting, then step 1 again.
4. **Other bucket counts** (`analyze.sql`, `skew.sql`): for 1,000 random folders and B = 1 to 1024, how many tablets and leader nodes one folder spans, and how much more than an even share its busiest tablet gets, using the same tablet map.

Reproduce with `dev/n1-placement/run.sh single` (needs the dev compose stack up) and `dev/n1-placement/run.sh three` (about 3 minutes each).

## Results

### One folder, 1,000,000 entries, B = 64

| Table | Cluster | Tablets the folder touches | Leader nodes it touches | Rows per tablet (min to max) |
|---|---|---|---|---|
| `fe_spec` | one node | 1 | 1 | 1,000,000 |
| `fe_n1` (default tablets) | one node | 1 | 1 | 1,000,000 |
| `fe_n1_split` (8 tablets) | one node | 8 | 1 | 47,257 to 203,082 |
| `fe_spec` | three nodes | 1 | 1 | 1,000,000 |
| `fe_n1` (default tablets) | three nodes | 1 | 1 | 1,000,000 |
| `fe_n1_split` (12 tablets) | three nodes | 12 | 3 | 30,870 to 140,336 |

On three nodes the folder's rows in `fe_n1_split` were led 29.6 %, 37.6 % and 32.8 % by the three nodes. In an earlier run the 12 tablet leaders were 4 per node. Leaders move with the load balancer, so the per-node share changes between runs (earlier runs on the same layout: 42/20/37 % and 52/31/17 %).

**Physical cross-check.** The on-disk bytes agree with the hash mapping. On one node `fe_spec` is one tablet of 72.1 MB, and `fe_n1_split` has data in all 8 tablets (3.4 MB to 14.6 MB, together 71.6 MB). The max/min ratio is 4.3 for both rows and bytes. On three nodes all 12 `fe_n1_split` tablets hold data (2.2 MB to 10.1 MB) with a replica on each node (RF 3).

### Splitting

With the default settings on this host, YugabyteDB created **one tablet** for each new table (`fe_spec`, `fe_n1`), on one node and on three. Automatic tablet splitting is on, but it splits by size, so a new table starts as one tablet.

After one split:

- `fe_spec` split at hash code 41,664, which is exactly the folder's hash code. All 1,000,000 rows stayed in one child tablet and the other child is empty. A hash-partitioned tablet can only split between hash codes, so one folder under the spec key stays on one tablet however often it splits.
- `fe_n1` split at 44,122 and the folder's rows spread 37.5 % / 62.5 % over the two children (24 and 40 buckets); on three nodes the two children had leaders on two different nodes.

### Other bucket counts (1,000 random folders)

Tablets one folder spans (average over folders):

| B | `fe_n1_split`, 8 tablets, one node | `fe_n1_split`, 12 tablets, three nodes (leader nodes) |
|---|---|---|
| 1 | 1 | 1 (1) |
| 4 | 3.3 | 3.5 (2.4) |
| 16 | 7.1 | 9.1 (3.0) |
| 64 | 8.0 | 12.0 (3.0) |
| 256 | 8.0 | 12.0 (3.0) |

The busiest tablet of one folder compared with an even share (average over folders, worst folder):

| B | 8 tablets | 12 tablets |
|---|---|---|
| 16 | 2.11×, 4.50× | 2.66×, 4.50× |
| 64 | 1.53×, 2.63× | 1.77×, 3.00× |
| 256 | 1.26×, 1.63× | 1.37×, 1.88× |
| 1024 | 1.13×, 1.34× | 1.18×, 1.41× |

Buckets land on tablets by hash, so with B close to the tablet count some tablets get several buckets and some none.

## Conclusion for the TL

**Placement confirms N1.** With the N1 key, one folder's buckets get separate hash values, are stored on separate tablets, and on three nodes are led by all three nodes. With the spec key, a folder is one hash value and stays on one tablet, even after a split. The fallback in §1.3 would therefore cap a hot folder at one tablet, as the contract says.

Two findings belong in the contract or the M2 migration, because N1 only spreads a folder once the table has several tablets:

1. **Presplit `folder_entries` and its sort-order indexes.** On this host a new table starts as one tablet, so without a presplit N1 gives no spread until automatic splitting has split the table several times. Spec row 18.3-4 already asks for hot tables to be presplit with automatic splitting on. The TL picks the tablet count.
2. **Choose B relative to the tablet count.** With B = 64 on 12 tablets the busiest tablet of a folder gets on average 1.8 times an even share (worst 3.0 times); with B = 256 it is 1.4 times (worst 1.9 times). B a few times the tablet count keeps a folder even. This feeds the bucketing threshold and `B_new` in the rebucket saga (`OQ-M2-16`, "from measurement").

## Caveats and what was not tested

- **Placement only.** No write throughput or latency was measured: all nodes share 4 vCPU and one disk, so such numbers would say nothing about a real cluster. The M2 hot-spot test for row 26-3 measures that.
- **RF 3 on three nodes** means every node stores every tablet; what spreads is leadership, and so where writes are led. Spreading the stored data itself needs more nodes than RF, which was not tested.
- **Listing cost.** A listing merges B sorted streams in both layouts. Under N1 those streams are on up to min(B, tablets) tablets, so one page needs more tablet reads than under the spec key. The M2 listing tests should measure this.
- **Secondary indexes** for other sort orders use the same leading hash columns (contract §1.2) and should place the same way. They were not created in this check.
- **Colocation.** A colocated database puts all its tables in one tablet; `folder_entries` must not be colocated. Not tested here.
- The tablet counts (8, 12) and B = 64 are test values, not proposals.

## Traceability and errata

No requirement is implemented or tested by this note, so rows 18.3-3, 18.3-4 and 19.3-1 keep their status (`deferred(M2)`, `deferred(M8)`, `deferred(M2)`). The N1 erratum for §18.3 and §19.3 is filed by the TL at contract freeze (contract §15.4), not here.

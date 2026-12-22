//! The entries of a folder in sort order (spec §19.3; M2 contract §6), before anyone is asked whether
//! the caller may see them.
//!
//! One statement reads the bucket layout and the next rows of every bucket, so both come from one
//! moment: an entry is in exactly one row at any time, also during a rebucket.

use crate::folder::MAX_BUCKETS;
use crate::model::ResourceState;
use cs_common::id::{ResourceId, TenantId};
use cs_db::{DbError, DomainTx};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashMap;
use uuid::Uuid;

/// Rows each bucket gives beyond its share, so that uneven buckets seldom need another round.
const SPARE_ROWS: i64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Order {
    Name,
    Modified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sort {
    pub order: Order,
    pub descending: bool,
}

/// A sort key. Every key of one listing has the same variant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Key {
    Name(#[serde(with = "cs_crypto::cbor::bstr")] Vec<u8>),
    /// Microseconds since the Unix epoch.
    Time(i64),
}

/// Where a listing continues: strictly after this entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    pub key: Key,
    pub entry: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub resource_id: ResourceId,
    pub state: ResourceState,
    pub position: Position,
}

/// The next entries in order. `end`: there are no others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub entries: Vec<Entry>,
    pub end: bool,
}

impl Sort {
    pub fn compare(self, a: &Position, b: &Position) -> Ordering {
        if self.descending { b.cmp(a) } else { a.cmp(b) }
    }

    /// The statement for one step. Everything in it is a constant of this function.
    #[doc(hidden)]
    pub fn statement(self, first: bool) -> String {
        let (column, after) = match self.order {
            Order::Name => ("sort_key", "$4"),
            Order::Modified => (
                "modified_at",
                "timestamptz 'epoch' + $4 * interval '1 microsecond'",
            ),
        };
        let (direction, comparison) = if self.descending {
            ("DESC", "<")
        } else {
            ("ASC", ">")
        };
        let after = if first {
            String::new()
        } else {
            format!("AND ({column}, entry_id) {comparison} ({after}, $5)")
        };
        let key = match self.order {
            Order::Name => "e.sort_key",
            Order::Modified => "(extract(epoch FROM e.modified_at) * 1000000)::bigint",
        };
        // Without statistics the planner would sort a whole bucket.
        let scan = match self.order {
            Order::Name => "IndexScan(folder_entries folder_entries_pkey)",
            Order::Modified => "IndexOnlyScan(folder_entries folder_entries_modified_idx)",
        };
        format!(
            "/*+ {scan} */ SELECT l.buckets, b.bucket, {key}, e.entry_id, e.state \
             FROM (SELECT greatest(bucket_count, rebucket_to) AS buckets FROM folder_layout \
               WHERE tenant_id = $1 AND parent_id = $2) l \
             CROSS JOIN LATERAL generate_series(0, l.buckets - 1) AS b (bucket) \
             CROSS JOIN LATERAL (SELECT {column}, entry_id, state FROM folder_entries \
               WHERE tenant_id = $1 AND parent_id = $2 AND bucket = b.bucket {after} \
               ORDER BY {column} {direction}, entry_id {direction} \
               LIMIT ($3 + l.buckets - 1) / l.buckets + {SPARE_ROWS}) e"
        )
    }
}

/// Rows the statement asks each of `buckets` for, to find `wanted` entries.
fn rows_per_bucket(wanted: i64, buckets: i32) -> i64 {
    let buckets = i64::from(buckets.clamp(1, MAX_BUCKETS));
    (wanted + buckets - 1) / buckets + SPARE_ROWS
}

/// About `wanted` entries after `after`, at least one unless the folder has no more.
pub async fn step(
    tx: &mut DomainTx,
    tenant: TenantId,
    folder: ResourceId,
    sort: Sort,
    after: Option<&Position>,
    wanted: i64,
) -> Result<Step, DbError> {
    let sql = sqlx::AssertSqlSafe(sort.statement(after.is_none()));
    let invalid = |what: &str| DbError::Invalid(format!("folder entry: {what}"));
    macro_rules! rows {
        ($key:ty, $after:expr, $make:expr) => {{
            let query = sqlx::query_as(sql)
                .bind(tenant.as_uuid())
                .bind(folder.as_uuid())
                .bind(wanted);
            let query = match after {
                None => query,
                Some(position) => query.bind($after(&position.key)?).bind(position.entry),
            };
            let rows: Vec<(i32, i32, $key, Uuid, String)> = query.fetch_all(tx.conn()).await?;
            rows.into_iter()
                .map(|(buckets, bucket, key, entry, state)| {
                    let position = Position {
                        key: $make(key),
                        entry,
                    };
                    (buckets, bucket, position, state)
                })
                .collect::<Vec<_>>()
        }};
    }
    let rows = match sort.order {
        Order::Name => rows!(
            Vec<u8>,
            |key: &Key| match key {
                Key::Name(name) => Ok(name.clone()),
                Key::Time(_) => Err(invalid("position of another order")),
            },
            Key::Name
        ),
        Order::Modified => rows!(
            i64,
            |key: &Key| match key {
                Key::Time(time) => Ok(*time),
                Key::Name(_) => Err(invalid("position of another order")),
            },
            Key::Time
        ),
    };
    let buckets = rows.first().map_or(1, |row| row.0);
    let mut entries = Vec::with_capacity(rows.len());
    let mut streams: Vec<(i32, Position)> = Vec::with_capacity(rows.len());
    for (_, bucket, position, state) in rows {
        streams.push((bucket, position.clone()));
        entries.push(Entry {
            resource_id: ResourceId::from_uuid(position.entry).map_err(|_| invalid("id"))?,
            state: ResourceState::parse(&state).ok_or_else(|| invalid("state"))?,
            position,
        });
    }
    entries.sort_by(|a, b| sort.compare(&a.position, &b.position));
    let limit = horizon(sort, &streams, rows_per_bucket(wanted, buckets));
    if let Some(limit) = &limit {
        entries.retain(|entry| sort.compare(&entry.position, limit).is_le());
    }
    Ok(Step {
        entries,
        end: limit.is_none(),
    })
}

/// The resources that `user` put in the trash and when, the last one first.
pub async fn trashed(
    tx: &mut DomainTx,
    tenant: TenantId,
    user: Uuid,
    after: Option<&Position>,
    limit: i64,
) -> Result<Vec<(ResourceId, i64)>, DbError> {
    let invalid = |what: &str| DbError::Invalid(format!("trash listing: {what}"));
    let (time, entry) = match after {
        None => (None, Uuid::nil()),
        Some(Position {
            key: Key::Time(time),
            entry,
        }) => (Some(*time), *entry),
        Some(_) => return Err(invalid("position of another order")),
    };
    let rows: Vec<(Uuid, i64)> = sqlx::query_as(TRASHED)
        .bind(tenant.as_uuid())
        .bind(user)
        .bind(time)
        .bind(entry)
        .bind(limit)
        .fetch_all(tx.conn())
        .await?;
    let row = |(id, time)| ResourceId::from_uuid(id).map(|id| (id, time));
    let rows = rows.into_iter().map(row);
    rows.collect::<Result<_, _>>().map_err(|_| invalid("id"))
}

/// In the order of `resources_trash_idx`: the time falls, the ID rises.
#[doc(hidden)]
pub const TRASHED: &str = "\
    /*+ IndexScan(resources resources_trash_idx) */ \
    SELECT resource_id, (extract(epoch FROM trashed_at) * 1000000)::bigint FROM resources \
    WHERE tenant_id = $1 AND trashed_by = $2 AND state = 'trashed' \
    AND trashed_at <= coalesce(timestamptz 'epoch' + $3 * interval '1 microsecond', 'infinity') \
    AND ($3 IS NULL OR trashed_at < timestamptz 'epoch' + $3 * interval '1 microsecond' \
      OR resource_id > $4) \
    ORDER BY trashed_at DESC, resource_id ASC LIMIT $5";

/// A bucket that gave as many rows as asked may hold more, all after its last one. So the order is
/// known only up to the earliest such last row. `None` when every bucket is read to its end.
fn horizon(sort: Sort, rows: &[(i32, Position)], per_bucket: i64) -> Option<Position> {
    let mut last: HashMap<i32, (i64, &Position)> = HashMap::new();
    for (bucket, position) in rows {
        let known = last.entry(*bucket).or_insert((0, position));
        known.0 += 1;
        if sort.compare(position, known.1).is_gt() {
            known.1 = position;
        }
    }
    let full = last.into_values().filter(|(count, _)| *count >= per_bucket);
    full.map(|(_, position)| position)
        .min_by(|a, b| sort.compare(a, b))
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_order_is_known_up_to_the_first_bucket_that_may_hold_more() {
        let at = |time: i64| Position {
            key: Key::Time(time),
            entry: Uuid::from_u128(1),
        };
        let rows: Vec<(i32, Position)> = [(0, 1), (0, 5), (1, 2), (1, 3), (2, 9)]
            .into_iter()
            .map(|(bucket, time)| (bucket, at(time)))
            .collect();
        let sort = |descending| Sort {
            order: Order::Modified,
            descending,
        };
        assert_eq!(horizon(sort(false), &rows, 2), Some(at(3)));
        assert_eq!(horizon(sort(true), &rows, 2), Some(at(2)));
        assert_eq!(horizon(sort(false), &rows, 3), None);
        assert_eq!(horizon(sort(false), &[], 1), None);
    }

    #[test]
    fn a_page_reads_little_more_than_it_needs() {
        assert_eq!(rows_per_bucket(100, 1), 104);
        assert_eq!(rows_per_bucket(100, 64), 6);
        assert_eq!(rows_per_bucket(1, 64), 5);
    }
}

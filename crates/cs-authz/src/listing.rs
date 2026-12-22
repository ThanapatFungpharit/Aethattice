//! Folder and trash listings that show only what the caller may see (spec §19.3; M2 contract §6).

use crate::cursor::{self, Listing, Scope};
use crate::decision::{Decisions, Principal};
use crate::keys::Keyring;
use cs_common::error::Error;
use cs_common::id::{ResourceId, TenantId};
use cs_common::vector::ConsistencyVector;
use cs_db::DomainPool;
use cs_resources::listing::{self, Entry, Key, Order, Position, Sort};
use cs_resources::model::{self, Resource, ResourceState};
use futures::{StreamExt, TryStreamExt};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Trash entries checked at the same time: each is in a folder of its own.
const PARALLEL_CHECKS: usize = 4;
/// Fewest entries read at a time, so that a page the caller can see little of needs few rounds.
const SMALLEST_STEP: usize = 100;

/// One page. Without a cursor the listing is complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub items: Vec<Resource>,
    pub next_cursor: Option<String>,
}

/// Who asks for which page.
#[derive(Debug, Clone, Copy)]
pub struct PageRequest<'a> {
    pub tenant: TenantId,
    pub principal: Principal,
    /// 1 to 1000, checked by the caller.
    pub page_size: usize,
    pub cursor: Option<&'a str>,
    pub context: &'a ConsistencyVector,
}

#[derive(Debug, Clone)]
pub struct Listings {
    decisions: Decisions,
    resources: DomainPool,
    keys: Arc<Keyring>,
    /// Entries one page may look at (§11).
    scan_budget: usize,
    cursor_lifetime: Duration,
}

impl Listings {
    pub fn new(
        decisions: Decisions,
        resources: DomainPool,
        keys: Arc<Keyring>,
        scan_budget: usize,
        cursor_lifetime: Duration,
    ) -> Self {
        Self {
            decisions,
            resources,
            keys,
            scan_budget,
            cursor_lifetime,
        }
    }

    /// The active children of `folder` that the caller can view.
    pub async fn children(
        &self,
        request: PageRequest<'_>,
        folder: ResourceId,
        sort: Sort,
    ) -> Result<Page, Box<Error>> {
        let scope = Scope::Folder(folder.into_uuid());
        let (listing, mut after, context) = self.start(&request, scope, sort).await?;
        let PageRequest {
            tenant, principal, ..
        } = request;
        // Before anything is read, so that a hidden folder answers like a missing one.
        let view = self
            .decisions
            .check(tenant, principal, folder, "view", &context)
            .await?;
        view.require()?;
        let mut items = Vec::new();
        let mut scanned = 0;
        loop {
            let step = self.step(&request, scanned, items.len());
            let from = after.clone();
            let found = self
                .resources
                .transaction(move |tx| {
                    let from = from.clone();
                    Box::pin(async move {
                        listing::step(tx, tenant, folder, sort, from.as_ref(), step).await
                    })
                })
                .await
                .map_err(boxed)?;
            let active = found
                .entries
                .iter()
                .filter(|e| e.state == ResourceState::Active);
            let ids: Vec<ResourceId> = active.map(|entry| entry.resource_id).collect();
            // Also for no entries: the folder may have gone since the last step.
            let seen = self
                .decisions
                .lookup(tenant, principal, "view", folder, &ids, &context)
                .await?;
            seen.folder.require()?;
            let ids: Vec<ResourceId> = ids
                .into_iter()
                .filter(|id| seen.allowed.contains_key(id.as_uuid()))
                .collect();
            let mut rows = self.load(tenant, &ids).await?;
            let mut end = found.end;
            for entry in found.entries {
                if items.len() == request.page_size || scanned == self.scan_budget {
                    end = false;
                    break;
                }
                scanned += 1;
                // An entry that changed since it was read is where its new sort key puts it.
                let row = rows.remove(entry.resource_id.as_uuid());
                items.extend(row.filter(|row| is_entry(row, folder, &entry)));
                after = Some(entry.position);
            }
            if end {
                return Ok(Page {
                    items,
                    next_cursor: None,
                });
            }
            if items.len() == request.page_size || scanned == self.scan_budget {
                return self.page(&listing, items, after, &context).await;
            }
        }
    }

    /// The resources that the caller put in the trash and may take out again, the last one first.
    pub async fn trash(&self, request: PageRequest<'_>) -> Result<Page, Box<Error>> {
        let sort = Sort {
            order: Order::Modified,
            descending: true,
        };
        let (listing, mut after, context) = self.start(&request, Scope::Trash, sort).await?;
        let PageRequest {
            tenant, principal, ..
        } = request;
        let Principal::User { id: user, .. } = principal else {
            return Ok(Page {
                items: Vec::new(),
                next_cursor: None,
            });
        };
        let mut items = Vec::new();
        let mut scanned = 0;
        loop {
            let step = self.step(&request, scanned, items.len());
            let from = after.clone();
            let ids = self
                .resources
                .transaction(move |tx| {
                    let from = from.clone();
                    Box::pin(async move {
                        listing::trashed(tx, tenant, user, from.as_ref(), step).await
                    })
                })
                .await
                .map_err(boxed)?;
            let mut end = ids.len() < usize::try_from(step).unwrap_or(usize::MAX);
            let context = &context;
            let allowed: Vec<bool> = futures::stream::iter(&ids)
                .map(|id| async move {
                    let decision = self
                        .decisions
                        .check(tenant, principal, *id, "trash", context)
                        .await?;
                    Ok::<_, Box<Error>>(decision.require_ignoring_trash().is_ok())
                })
                .buffered(PARALLEL_CHECKS)
                .try_collect()
                .await?;
            let mut rows = self.load(tenant, &ids).await?;
            for (id, allowed) in ids.into_iter().zip(allowed) {
                if items.len() == request.page_size || scanned == self.scan_budget {
                    end = false;
                    break;
                }
                scanned += 1;
                let Some(row) = rows.remove(id.as_uuid()) else {
                    continue;
                };
                // Taken out again since it was read.
                let Some(time) = row.trashed_at_us else {
                    continue;
                };
                after = Some(Position {
                    key: Key::Time(time),
                    entry: id.into_uuid(),
                });
                if allowed && row.state == ResourceState::Trashed {
                    items.push(row);
                }
            }
            if end {
                return Ok(Page {
                    items,
                    next_cursor: None,
                });
            }
            if items.len() == request.page_size || scanned == self.scan_budget {
                return self.page(&listing, items, after, context).await;
            }
        }
    }

    async fn start(
        &self,
        request: &PageRequest<'_>,
        scope: Scope,
        sort: Sort,
    ) -> Result<(Listing, Option<Position>, ConsistencyVector), Box<Error>> {
        let listing = Listing {
            tenant: request.tenant.into_uuid(),
            principal: request.principal,
            scope,
            sort,
        };
        let Some(cursor) = request.cursor else {
            return Ok((listing, None, request.context.clone()));
        };
        let (after, context) = cursor::open(&self.keys, &listing, cursor).await?;
        let context = context.merge(request.context).map_err(Error::internal)?;
        Ok((listing, Some(after), context))
    }

    /// How many entries to read next.
    fn step(&self, request: &PageRequest<'_>, scanned: usize, found: usize) -> i64 {
        let missing = (request.page_size - found + 1).max(SMALLEST_STEP);
        let step = missing.min(self.scan_budget - scanned).max(1);
        i64::try_from(step).unwrap_or(i64::MAX)
    }

    async fn page(
        &self,
        listing: &Listing,
        items: Vec<Resource>,
        after: Option<Position>,
        context: &ConsistencyVector,
    ) -> Result<Page, Box<Error>> {
        let next_cursor = match after {
            Some(after) => {
                let lifetime = self.cursor_lifetime;
                Some(cursor::issue(&self.keys, listing, after, context, lifetime).await?)
            }
            None => None,
        };
        Ok(Page { items, next_cursor })
    }

    async fn load(
        &self,
        tenant: TenantId,
        ids: &[ResourceId],
    ) -> Result<HashMap<Uuid, Resource>, Box<Error>> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let ids: Arc<[ResourceId]> = ids.into();
        let rows = self
            .resources
            .transaction(move |tx| {
                let ids = ids.clone();
                Box::pin(async move { model::load_many(tx, tenant, &ids).await })
            })
            .await
            .map_err(boxed)?;
        let by_id = rows
            .into_iter()
            .map(|row| (row.resource_id.into_uuid(), row));
        Ok(by_id.collect())
    }
}

fn boxed(error: cs_db::DbError) -> Box<Error> {
    Box::new(error.into())
}

fn is_entry(row: &Resource, folder: ResourceId, entry: &Entry) -> bool {
    let same_key = match &entry.position.key {
        Key::Name(name) => row.sort_key == *name,
        Key::Time(time) => row.modified_at_us == *time,
    };
    row.state == ResourceState::Active && row.parent_id == Some(folder) && same_key
}

//! Filtered listings and their cursors (spec §19.3; M2 contract §6, §13.1 tests 4 and 12).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use cs_authz::decision::{Currency, Decisions, Principal};
use cs_authz::keys::{self, Keyring, LISTING_CURSOR};
use cs_authz::listing::{Listings, Page, PageRequest};
use cs_common::error::{Code, Error, ErrorCode};
use cs_common::id::{ResourceId, TenantId};
use cs_common::vector::{ConsistencyVector, DomainId};
use cs_db::DomainPool;
use cs_identity::admin::{NewUser, UserKind};
use cs_resources::hierarchy;
use cs_resources::listing::{Order, Sort};
use std::sync::Arc;
use std::time::Duration;
use support::{Env, drain};

const BY_NAME: Sort = Sort {
    order: Order::Name,
    descending: false,
};
const DAY: Duration = Duration::from_secs(86_400);

fn authz(env: &Env) -> &DomainPool {
    env.domains.pool(&DomainId::Authz)
}

async fn execute(env: &Env, sql: String) {
    let run = authz(env).transaction(move |tx| {
        let sql = sql.clone();
        Box::pin(async move {
            let sql = sqlx::AssertSqlSafe(sql);
            sqlx::raw_sql(sql).execute(tx.conn()).await?;
            Ok(())
        })
    });
    run.await.unwrap();
}

fn listings(env: &Env, scan_budget: usize, lifetime: Duration) -> Listings {
    let pool = authz(env).clone();
    let keyring = Keyring::new(pool.clone(), env.kms.clone(), LISTING_CURSOR);
    let wait = Duration::from_millis(200);
    let decisions = Decisions::new(pool, Currency::WriteHeads, wait);
    let resources = env.resources().clone();
    Listings::new(
        decisions,
        resources,
        Arc::new(keyring),
        scan_budget,
        lifetime,
    )
}

async fn rotate(env: &Env, rotation: Duration) -> bool {
    let kms = env.kms.as_ref();
    keys::maintain(env.writer, authz(env), kms, LISTING_CURSOR, rotation)
        .await
        .unwrap()
}

fn refusal(error: &Error) -> (ErrorCode, Option<&str>) {
    let Code::Core(code) = error.code() else {
        panic!("{error:?}")
    };
    let field = error.field_errors().first();
    (*code, field.map(|field| field.code.as_str()))
}

struct Caller<'a> {
    listings: &'a Listings,
    tenant: TenantId,
    principal: Principal,
}

impl Caller<'_> {
    async fn page(
        &self,
        folder: ResourceId,
        sort: Sort,
        page_size: usize,
        cursor: Option<&str>,
    ) -> Result<Page, Box<Error>> {
        let request = PageRequest {
            tenant: self.tenant,
            principal: self.principal,
            page_size,
            cursor,
            context: &ConsistencyVector::new(),
        };
        self.listings.children(request, folder, sort).await
    }

    /// Every page; also how many there were.
    async fn all(&self, folder: ResourceId, sort: Sort, size: usize) -> (Vec<ResourceId>, usize) {
        let (mut all, mut pages, mut cursor) = (Vec::new(), 0, None::<String>);
        loop {
            let page = self.page(folder, sort, size, cursor.as_deref()).await;
            let page = page.unwrap();
            pages += 1;
            assert!(page.items.len() <= size);
            all.extend(page.items.iter().map(|item| item.resource.resource_id));
            cursor = page.next_cursor;
            if cursor.is_none() {
                return (all, pages);
            }
        }
    }
}

#[tokio::test]
async fn pages_show_what_the_caller_may_see_and_cursors_belong_to_one_listing() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let viewer = NewUser {
        login: "viewer@example.com".into(),
        kind: UserKind::Member,
        display_name: None,
    };
    let viewer = env.admin.create_user(env.tenant, viewer).await.unwrap();
    let space = env.create("core.space", None).await;
    let folder = env.create("drive.folder", Some(space)).await;
    let mut files = Vec::new();
    for name in ["e", "D", "c", "B", "a", "f"] {
        let file = env.create("drive.file", Some(folder)).await;
        env.system(move |tx, ctx| {
            Box::pin(async move {
                let name = support::name(name);
                hierarchy::rename(tx, &ctx, file, &name, None).await
            })
        })
        .await;
        files.push(file);
    }
    env.trash(files[5]).await;
    drain(&mut env.updater).await;
    let (tenant, viewer) = (env.tenant, viewer.user_id.into_uuid());
    execute(
        &env,
        format!(
            "UPDATE proj_principals SET status = 'active'; \
             INSERT INTO proj_tuples VALUES ('{tenant}', '{folder}', 'viewer', 'user', '{viewer}'); \
             UPDATE proj_resources SET inherit = false WHERE resource_id = '{}'",
            files[2]
        ),
    )
    .await;
    let viewer = Principal::User {
        id: viewer,
        session: None,
    };

    // Without a key there is no cursor, and a listing that needs none works.
    let plenty = listings(&env, 1_000, DAY);
    let owner = Caller {
        listings: &plenty,
        tenant,
        principal: env.owner(),
    };
    let by_name = [files[4], files[3], files[2], files[1], files[0]];
    assert_eq!(owner.all(folder, BY_NAME, 100).await.0.len(), 5);
    let error = owner.page(folder, BY_NAME, 2, None).await.unwrap_err();
    assert_eq!(refusal(&error).0, ErrorCode::Unavailable);
    assert!(rotate(&env, DAY).await);
    assert!(!rotate(&env, DAY).await);
    tokio::time::sleep(Duration::from_millis(1_100)).await;

    assert_eq!(owner.all(folder, BY_NAME, 2).await.0, by_name);
    let mut backwards = by_name;
    backwards.reverse();
    let descending = Sort {
        descending: true,
        ..BY_NAME
    };
    assert_eq!(owner.all(folder, descending, 2).await.0, backwards);
    let modified = Sort {
        order: Order::Modified,
        descending: false,
    };
    assert_eq!(owner.all(folder, modified, 2).await.0, files[..5]);
    let caller = Caller {
        principal: viewer,
        ..owner
    };
    let visible = [files[4], files[3], files[1], files[0]];
    assert_eq!(caller.all(folder, BY_NAME, 3).await.0, visible);
    let refused = async |caller: &Caller<'_>, folder, sort, cursor: Option<&str>| {
        let error = caller.page(folder, sort, 2, cursor).await.unwrap_err();
        let (code, field) = refusal(&error);
        (code, field.map(str::to_owned))
    };
    let not_found = (ErrorCode::NotFound, None);
    assert_eq!(refused(&caller, space, BY_NAME, None).await, not_found);

    // A cursor of another caller, folder or tenant is as good as none.
    let cursor = owner.page(folder, BY_NAME, 2, None).await.unwrap();
    let cursor = cursor.next_cursor.unwrap();
    let text = cursor.as_str();
    let cursor = Some(text);
    let invalid = (ErrorCode::InvalidRequest, Some("cursor_invalid".to_owned()));
    assert_eq!(refused(&caller, folder, BY_NAME, cursor).await, not_found);
    assert_eq!(refused(&owner, space, BY_NAME, cursor).await, not_found);
    let elsewhere = Caller {
        tenant: TenantId::generate().unwrap(),
        ..owner
    };
    assert_eq!(
        refused(&elsewhere, folder, BY_NAME, cursor).await,
        not_found
    );
    assert_eq!(refused(&owner, folder, descending, cursor).await, invalid);
    let flipped = text.replacen('.', ".A", 1);
    let other_version = text.replacen("1.", "7.", 1);
    let long = "1".repeat(20_000);
    for bad in [
        "",
        "1",
        "1.x",
        &flipped,
        &other_version,
        &text[..text.len() - 2],
        &long,
    ] {
        assert_eq!(
            refused(&owner, folder, BY_NAME, Some(bad)).await,
            invalid,
            "{bad}"
        );
    }
    let brief = listings(&env, 1_000, Duration::ZERO);
    let late = Caller {
        listings: &brief,
        ..owner
    };
    let expired = late
        .page(folder, BY_NAME, 2, None)
        .await
        .unwrap()
        .next_cursor;
    assert_eq!(
        refused(&late, folder, BY_NAME, expired.as_deref()).await,
        invalid
    );

    // A new key signs at once in a new process, and the old one still verifies until it is deleted.
    assert!(rotate(&env, Duration::ZERO).await);
    let restarted = listings(&env, 1_000, DAY);
    let owner = Caller {
        listings: &restarted,
        ..owner
    };
    let page = owner.page(folder, BY_NAME, 2, cursor).await.unwrap();
    let ids: Vec<_> = page
        .items
        .iter()
        .map(|item| item.resource.resource_id)
        .collect();
    assert_eq!(ids, by_name[2..4]);
    assert!(page.next_cursor.unwrap().starts_with("2."));
    execute(
        &env,
        "UPDATE hmac_keys SET retire_after = now() WHERE key_version = 1".into(),
    )
    .await;
    assert!(!rotate(&env, DAY).await);
    let restarted = listings(&env, 1_000, DAY);
    let owner = Caller {
        listings: &restarted,
        ..owner
    };
    assert_eq!(refused(&owner, folder, BY_NAME, cursor).await, invalid);

    // The caller can see almost nothing: pages stay short and end at the scan budget.
    let hide = format!(
        "UPDATE proj_resources SET inherit = false WHERE parent_id = '{folder}' \
         AND resource_id <> '{}'",
        files[0]
    );
    execute(&env, hide).await;
    let frugal = listings(&env, 2, DAY);
    let caller = Caller {
        listings: &frugal,
        tenant,
        principal: viewer,
    };
    let first = caller.page(folder, BY_NAME, 100, None).await.unwrap();
    assert!(first.items.is_empty() && first.next_cursor.is_some());
    let (seen, pages) = caller.all(folder, BY_NAME, 100).await;
    assert_eq!((seen, pages), (vec![files[0]], 3));

    // The folder itself goes away between two pages.
    let next = first.next_cursor;
    let sql = "UPDATE proj_tuples SET expires_at = now() WHERE relation = 'viewer'";
    execute(&env, sql.into()).await;
    assert_eq!(
        refused(&caller, folder, BY_NAME, next.as_deref()).await,
        not_found
    );
    let next = owner
        .page(folder, BY_NAME, 2, None)
        .await
        .unwrap()
        .next_cursor;
    env.trash(folder).await;
    drain(&mut env.updater).await;
    let trashed = (ErrorCode::ResourceTrashed, None);
    assert_eq!(
        refused(&owner, folder, BY_NAME, next.as_deref()).await,
        trashed
    );
    env.domains.cleanup().await;
}

#[tokio::test]
async fn the_trash_shows_the_callers_own_items_newest_first() {
    let Some(mut env) = Env::new().await else {
        return;
    };
    let space = env.create("core.space", None).await;
    let mut files = Vec::new();
    for _ in 0..4 {
        files.push(env.create("drive.file", Some(space)).await);
    }
    for file in &files {
        env.trash(*file).await;
    }
    drain(&mut env.updater).await;
    assert!(rotate(&env, DAY).await);
    // Someone else trashed the first; the second may no longer be restored by the caller.
    let other = ResourceId::generate().unwrap();
    let first = files[0];
    env.system(move |tx, _| {
        Box::pin(async move {
            sqlx::query("UPDATE resources SET trashed_by = $1 WHERE resource_id = $2")
                .bind(other.as_uuid())
                .bind(first.as_uuid())
                .execute(tx.conn())
                .await?;
            Ok(())
        })
    })
    .await;
    let sql = format!(
        "DELETE FROM proj_tuples WHERE resource_id = '{0}'; \
         UPDATE proj_resources SET inherit = false WHERE resource_id = '{0}'",
        files[1]
    );
    execute(&env, sql).await;
    let listings = listings(&env, 1_000, DAY);
    let page = async |cursor: Option<&str>| {
        let request = PageRequest {
            tenant: env.tenant,
            principal: env.owner(),
            page_size: 1,
            cursor,
            context: &ConsistencyVector::new(),
        };
        let page = listings.trash(request).await.unwrap();
        let ids: Vec<ResourceId> = page
            .items
            .iter()
            .map(|item| item.resource.resource_id)
            .collect();
        (ids, page.next_cursor)
    };
    let (newest, cursor) = page(None).await;
    assert_eq!(newest, [files[3]]);
    let (next, cursor) = page(cursor.as_deref()).await;
    assert_eq!(next, [files[2]]);
    let (last, cursor) = page(cursor.as_deref()).await;
    assert!(last.is_empty() && cursor.is_none());
    env.domains.cleanup().await;
}

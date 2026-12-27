//! The HTTP API of spaces, resources, sharing and permission checks (spec §3.4, §18.4; M2 contract
//! §8.3, §8.4). Nothing here decides on a permission: reads ask the decision service, and writes
//! happen behind its fence.

// `ApiError` is the answer of a handler. It is made once per failed request.
#![allow(clippy::result_large_err)]

mod admin;
mod links;
pub mod request;
mod resources;
pub mod services;
mod sharing;
mod wire;
mod write;

use axum::Extension;
use axum::extract::Request;
use axum::middleware::{self, Next};
use axum::response::Response;
use cs_api::ApiState;
use cs_api::openapi::{self, Route};
pub use services::Services;
use std::sync::Arc;

/// Every route of this crate. The OpenAPI document is generated from it.
pub fn route_table() -> Vec<Route<ApiState>> {
    let mut routes = resources::routes();
    routes.extend(sharing::routes());
    routes.extend(links::routes());
    routes.extend(admin::routes());
    routes
}

pub fn routes(services: Arc<Services>) -> axum::Router<ApiState> {
    openapi::router(route_table())
        .layer(Extension(services))
        .layer(middleware::from_fn(name_awaited_state))
}

/// A request whose context the projection has not reached is told what to wait for: that context
/// (M2 contract §3.4, §4.2). It was verified before anything could be behind it.
async fn name_awaited_state(request: Request, next: Next) -> Response {
    let token = request.headers().get(request::CONSISTENCY_HEADER);
    let token = token.and_then(|token| token.to_str().ok().map(str::to_owned));
    let mut response = next.run(request).await;
    if let Some(token) = token {
        cs_api::attach_consistency_token(&mut response, "projection_behind", &token);
    }
    response
}

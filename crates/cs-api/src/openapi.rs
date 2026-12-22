//! OpenAPI route table and document assembler (M2 contract §8.8, TL ruling R4).
//!
//! The route table is the one source of every `/api/v2` route: each [`Route`] pairs an
//! [`Operation`] (method, path, operation ID, security, parameters, request and response
//! bodies per status, and the `x-cs-*` fields) with its handler. [`router`] builds the axum
//! router from the table, so a route cannot exist without its entry, and [`api_document`]
//! assembles the OpenAPI 3.1 document from the same entries. `GET /api/v2/openapi.json`
//! serves that generated document ([`openapi_router`]), never the frozen file.
//!
//! Body schemas come from the serde wire types through `schemars` 1.x (JSON Schema 2020-12,
//! the dialect of OpenAPI 3.1): request bodies with the deserialize contract, responses with
//! the serialize contract, every subschema inline. Wire types derive
//! `cs_api::openapi::schemars::JsonSchema` with `#[schemars(crate = "cs_api::openapi::schemars")]`,
//! so `schemars` stays a dependency of this crate only. Strings that the contract types more
//! narrowly use the marker types here ([`Uuid`], [`Timestamp`], [`Base64Url`], [`JsonObject`])
//! through `#[schemars(with = "…")]`.
//!
//! [`drift`] compares the generated document with the frozen one (CI check, §8.8).

pub mod drift;

pub use schemars;

use axum::Router;
use axum::body::Bytes;
use axum::handler::Handler;
use axum::http::{HeaderValue, header};
use axum::response::IntoResponse;
use axum::routing::{MethodFilter, MethodRouter};
use schemars::generate::{SchemaGenerator, SchemaSettings};
use schemars::{JsonSchema, Schema, json_schema};
use serde_json::{Map, Value, json};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Every route of the table is served under this prefix (the document's `servers` entry).
pub const API_PREFIX: &str = "/api/v2";

/// A function producing a JSON Schema with the document's generator.
pub type SchemaFn = fn(&mut SchemaGenerator) -> Schema;

/// The schema of `T` (inline: the generator inlines every subschema).
pub fn schema_of<T: JsonSchema>(generator: &mut SchemaGenerator) -> Schema {
    generator.subschema_for::<T>()
}

// ----- marker types for strings the contract types more narrowly -----

/// `{type: string, format: uuid}` (the frozen document's `Uuid`).
#[derive(Debug)]
pub struct Uuid;

impl JsonSchema for Uuid {
    fn inline_schema() -> bool {
        true
    }
    fn schema_name() -> Cow<'static, str> {
        "Uuid".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "format": "uuid" })
    }
}

/// `{type: string, format: date-time}`: RFC 3339 UTC, set by the server (`Timestamp`).
#[derive(Debug)]
pub struct Timestamp;

impl JsonSchema for Timestamp {
    fn inline_schema() -> bool {
        true
    }
    fn schema_name() -> Cow<'static, str> {
        "Timestamp".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "format": "date-time" })
    }
}

/// Base64url without padding (`Base64Url`).
#[derive(Debug)]
pub struct Base64Url;

impl JsonSchema for Base64Url {
    fn inline_schema() -> bool {
        true
    }
    fn schema_name() -> Cow<'static, str> {
        "Base64Url".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "pattern": "^[A-Za-z0-9_-]*$" })
    }
}

/// `T` or `null`, in a field that is always there. (`required` on an `Option` takes the `null` away.)
#[derive(Debug)]
pub struct Nullable<T>(std::marker::PhantomData<T>);

impl<T: JsonSchema> JsonSchema for Nullable<T> {
    fn inline_schema() -> bool {
        true
    }
    fn schema_name() -> Cow<'static, str> {
        format!("Nullable_{}", T::schema_name()).into()
    }
    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        <Option<T>>::json_schema(generator)
    }
}

/// Any JSON object (`{type: object}`), e.g. a WebAuthn credential or options object.
#[derive(Debug)]
pub struct JsonObject;

impl JsonSchema for JsonObject {
    fn inline_schema() -> bool {
        true
    }
    fn schema_name() -> Cow<'static, str> {
        "JsonObject".into()
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "object" })
    }
}

/// The App. D problem document (`Problem`), as [`cs_common::error::ProblemDocument`]
/// serializes it: `detail`, `retry_after_ms`, `errors` and `consistency_token` may be absent
/// (`detail` is always sent today, which the schema allows). `cs-common` does not depend on
/// `schemars`, so this schema is written here; a test checks it against the serialized type.
pub fn problem_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "object",
        "required": ["type", "title", "status", "code", "instance", "request_id", "retryable"],
        "properties": {
            "type": { "type": "string" },
            "title": { "type": "string" },
            "status": { "type": "integer" },
            "code": { "type": "string" },
            "detail": { "type": "string" },
            "instance": { "type": "string" },
            "request_id": { "type": "string" },
            "retryable": { "type": "boolean" },
            "retry_after_ms": { "type": "integer", "minimum": 0 },
            "errors": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["pointer", "code"],
                    "properties": {
                        "pointer": { "type": "string" },
                        "code": { "type": "string" },
                        "detail": { "type": "string" }
                    }
                }
            },
            "consistency_token": { "type": "string" }
        }
    })
}

// ----- operations -----

/// HTTP method of an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    /// Lower-case, as OpenAPI path items key operations.
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "get",
            Method::Post => "post",
            Method::Put => "put",
            Method::Patch => "patch",
            Method::Delete => "delete",
        }
    }

    fn filter(self) -> MethodFilter {
        match self {
            Method::Get => MethodFilter::GET,
            Method::Post => MethodFilter::POST,
            Method::Put => MethodFilter::PUT,
            Method::Patch => MethodFilter::PATCH,
            Method::Delete => MethodFilter::DELETE,
        }
    }
}

/// Security requirement of an operation.
#[derive(Debug, Clone, Copy)]
pub enum Security {
    /// The document's default (a DPoP-bound `accessToken` with `dpopProof`, or an unbound
    /// `accessToken` alone); the operation states none.
    Document,
    /// `security: []`: no authentication.
    Public,
    /// Alternatives, each a set of scheme names; an empty set is `{}` (anonymous).
    AnyOf(&'static [&'static [&'static str]]),
}

/// A request parameter.
#[derive(Debug, Clone, Copy)]
pub enum Parameter {
    /// Optional `Idempotency-Key` header (M0 §5.3).
    IdempotencyKey,
    /// Required `Idempotency-Key` header (saga writes, token refresh).
    IdempotencyKeyRequired,
    /// Optional `Cs-Consistency-Token` request header (M2 §3.4).
    ConsistencyToken,
    /// Required `If-Match` header.
    IfMatch,
    /// Optional `cursor` query parameter.
    Cursor,
    /// Optional `page_size` query parameter (C13 provisional range 1–1000, default 100).
    PageSize,
    /// Optional `q` query parameter.
    Query,
    /// An optional query parameter with a fixed set of values.
    OptionalQuery {
        name: &'static str,
        values: &'static [&'static str],
        default: Option<&'static str>,
    },
    /// A required path parameter.
    Path {
        name: &'static str,
        schema: SchemaFn,
    },
}

impl Parameter {
    fn to_json(self, generator: &mut SchemaGenerator) -> Value {
        let string = json!({ "type": "string" });
        let (name, location, required, schema) = match self {
            Parameter::IdempotencyKey => ("Idempotency-Key", "header", false, string),
            Parameter::IdempotencyKeyRequired => ("Idempotency-Key", "header", true, string),
            Parameter::ConsistencyToken => ("Cs-Consistency-Token", "header", false, string),
            Parameter::IfMatch => ("If-Match", "header", true, string),
            Parameter::Cursor => ("cursor", "query", false, string),
            Parameter::PageSize => (
                "page_size",
                "query",
                false,
                json!({ "type": "integer", "minimum": 1, "maximum": 1000, "default": 100 }),
            ),
            Parameter::Query => ("q", "query", false, string),
            Parameter::OptionalQuery {
                name,
                values,
                default,
            } => {
                let mut schema = json!({ "enum": values });
                if let Some(default) = default {
                    schema["default"] = json!(default);
                }
                (name, "query", false, schema)
            }
            Parameter::Path { name, schema } => {
                (name, "path", true, schema_value(schema, generator))
            }
        };
        json!({ "name": name, "in": location, "required": required, "schema": schema })
    }
}

/// The schema of a JSON body.
#[derive(Debug, Clone)]
pub enum BodySchema {
    /// One schema.
    Single(SchemaFn),
    /// `oneOf` the schemas, in this order.
    OneOf(Vec<SchemaFn>),
}

impl BodySchema {
    fn to_json(&self, generator: &mut SchemaGenerator) -> Value {
        match self {
            BodySchema::Single(schema) => schema_value(*schema, generator),
            BodySchema::OneOf(schemas) => json!({
                "oneOf": schemas
                    .iter()
                    .map(|schema| schema_value(*schema, generator))
                    .collect::<Vec<_>>()
            }),
        }
    }
}

/// A response of an operation: status (`"200"` … or `"default"`), headers, body.
#[derive(Debug, Clone)]
pub struct Response {
    status: &'static str,
    media_type: &'static str,
    body: Option<BodySchema>,
    headers: Vec<(&'static str, SchemaFn)>,
    description: &'static str,
}

fn string_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({ "type": "string" })
}

impl Response {
    /// A JSON body of type `T` (serialize contract).
    pub fn json<T: JsonSchema>(status: &'static str) -> Self {
        Self::with_schema(status, schema_of::<T>)
    }

    /// A JSON body with an explicit schema.
    pub fn with_schema(status: &'static str, schema: SchemaFn) -> Self {
        Response {
            status,
            media_type: "application/json",
            body: Some(BodySchema::Single(schema)),
            headers: Vec::new(),
            description: "Success.",
        }
    }

    /// A JSON body that is one of the schemas.
    pub fn json_one_of(status: &'static str, schemas: Vec<SchemaFn>) -> Self {
        Response {
            status,
            media_type: "application/json",
            body: Some(BodySchema::OneOf(schemas)),
            headers: Vec::new(),
            description: "Success.",
        }
    }

    /// No body.
    pub fn no_content(status: &'static str) -> Self {
        Response {
            status,
            media_type: "application/json",
            body: None,
            headers: Vec::new(),
            description: "No content.",
        }
    }

    /// The App. D problem response (`default`).
    pub fn problem() -> Self {
        Response {
            status: "default",
            media_type: cs_common::error::PROBLEM_CONTENT_TYPE,
            body: Some(BodySchema::Single(problem_schema)),
            headers: Vec::new(),
            description: "App. D problem (M0 §2).",
        }
    }

    /// The response may set or clear the `__Secure-cs_rt` refresh cookie (`Set-Cookie`).
    pub fn sets_refresh_cookie(mut self) -> Self {
        self.headers.push(("Set-Cookie", string_schema));
        self
    }

    /// The response carries the consistency context in `Cs-Consistency-Token` (M2 §3.4).
    pub fn carries_consistency_token(mut self) -> Self {
        self.headers.push(("Cs-Consistency-Token", string_schema));
        self
    }

    fn to_json(&self, generator: &mut SchemaGenerator) -> Value {
        let mut response = Map::new();
        response.insert("description".into(), json!(self.description));
        if !self.headers.is_empty() {
            let headers: Map<String, Value> = self
                .headers
                .iter()
                .map(|(name, schema)| {
                    (
                        (*name).to_owned(),
                        json!({ "schema": schema_value(*schema, generator) }),
                    )
                })
                .collect();
            response.insert("headers".into(), Value::Object(headers));
        }
        if let Some(body) = &self.body {
            response.insert(
                "content".into(),
                json!({ self.media_type: { "schema": body.to_json(generator) } }),
            );
        }
        Value::Object(response)
    }
}

/// One operation of the route table.
#[derive(Debug, Clone)]
pub struct Operation {
    method: Method,
    path: &'static str,
    operation_id: &'static str,
    security: Security,
    parameters: Vec<Parameter>,
    /// Its schema, and whether a request must have one.
    request_body: Option<(SchemaFn, bool)>,
    responses: Vec<Response>,
    extensions: Vec<(&'static str, Value)>,
}

impl Operation {
    /// An operation on `path` (relative to [`API_PREFIX`], `{name}` path parameters), with the
    /// document's security and the `default` problem response.
    pub fn new(method: Method, path: &'static str, operation_id: &'static str) -> Self {
        Operation {
            method,
            path,
            operation_id,
            security: Security::Document,
            parameters: Vec::new(),
            request_body: None,
            responses: vec![Response::problem()],
            extensions: Vec::new(),
        }
    }

    pub fn get(path: &'static str, operation_id: &'static str) -> Self {
        Self::new(Method::Get, path, operation_id)
    }

    pub fn post(path: &'static str, operation_id: &'static str) -> Self {
        Self::new(Method::Post, path, operation_id)
    }

    pub fn put(path: &'static str, operation_id: &'static str) -> Self {
        Self::new(Method::Put, path, operation_id)
    }

    pub fn patch(path: &'static str, operation_id: &'static str) -> Self {
        Self::new(Method::Patch, path, operation_id)
    }

    pub fn delete(path: &'static str, operation_id: &'static str) -> Self {
        Self::new(Method::Delete, path, operation_id)
    }

    pub fn method(&self) -> Method {
        self.method
    }

    pub fn path(&self) -> &'static str {
        self.path
    }

    pub fn operation_id(&self) -> &'static str {
        self.operation_id
    }

    pub fn security(mut self, security: Security) -> Self {
        self.security = security;
        self
    }

    pub fn parameter(mut self, parameter: Parameter) -> Self {
        self.parameters.push(parameter);
        self
    }

    /// A required JSON request body of type `T` (deserialize contract).
    pub fn json_body<T: JsonSchema>(mut self) -> Self {
        self.request_body = Some((schema_of::<T>, true));
        self
    }

    /// A JSON request body that may be left out.
    pub fn optional_json_body<T: JsonSchema>(mut self) -> Self {
        self.request_body = Some((schema_of::<T>, false));
        self
    }

    /// A response (in addition to the `default` problem response).
    pub fn response(mut self, response: Response) -> Self {
        let problem_position = self
            .responses
            .iter()
            .position(|existing| existing.status == "default")
            .unwrap_or(self.responses.len());
        self.responses.insert(problem_position, response);
        self
    }

    /// Drops the `default` problem response (only `getOpenApi` has none).
    pub fn without_problem_response(mut self) -> Self {
        self.responses
            .retain(|response| response.status != "default");
        self
    }

    /// `x-cs-errors`: the operation-specific App. D codes (`code` or `code/errors[].code`).
    pub fn errors(self, codes: &[&str]) -> Self {
        self.extension("x-cs-errors", json!(codes))
    }

    /// `x-cs-step-up: true`.
    pub fn step_up(self) -> Self {
        self.extension("x-cs-step-up", json!(true))
    }

    /// `x-cs-step-up: <when>`: step-up needed only in the named case.
    pub fn step_up_when(self, when: &str) -> Self {
        self.extension("x-cs-step-up", json!(when))
    }

    /// `x-cs-permission`: the permission checked by the decision service (M2 §8.7).
    pub fn permission(self, permission: &str) -> Self {
        self.extension("x-cs-permission", json!(permission))
    }

    /// `x-cs-ctx: true`: accepts `Cs-Consistency-Token` (M2 §3.4, §4.2).
    pub fn consistency_in(self) -> Self {
        self.extension("x-cs-ctx", json!(true))
    }

    /// `x-cs-ctx-out: true`: returns the consistency context (M2 §3.4).
    pub fn consistency_out(self) -> Self {
        self.extension("x-cs-ctx-out", json!(true))
    }

    /// `x-cs-saga: true`: a saga write; `Idempotency-Key` is required (App. C rule C4).
    pub fn saga(self) -> Self {
        self.extension("x-cs-saga", json!(true))
    }

    fn extension(mut self, name: &'static str, value: Value) -> Self {
        self.extensions.retain(|(existing, _)| *existing != name);
        self.extensions.push((name, value));
        self
    }

    fn to_json(&self, generator: &mut Generators) -> Value {
        let mut operation = Map::new();
        operation.insert("operationId".into(), json!(self.operation_id));
        match self.security {
            Security::Document => {}
            Security::Public => {
                operation.insert("security".into(), json!([]));
            }
            Security::AnyOf(alternatives) => {
                let requirements: Vec<Value> = alternatives
                    .iter()
                    .map(|schemes| {
                        let requirement: Map<String, Value> = schemes
                            .iter()
                            .map(|scheme| ((*scheme).to_owned(), json!([])))
                            .collect();
                        Value::Object(requirement)
                    })
                    .collect();
                operation.insert("security".into(), Value::Array(requirements));
            }
        }
        if !self.parameters.is_empty() {
            let parameters: Vec<Value> = self
                .parameters
                .iter()
                .map(|parameter| parameter.to_json(&mut generator.request))
                .collect();
            operation.insert("parameters".into(), Value::Array(parameters));
        }
        if let Some((body, required)) = self.request_body {
            operation.insert(
                "requestBody".into(),
                json!({
                    "required": required,
                    "content": { "application/json": {
                        "schema": schema_value(body, &mut generator.request)
                    } }
                }),
            );
        }
        let responses: Map<String, Value> = self
            .responses
            .iter()
            .map(|response| {
                (
                    response.status.to_owned(),
                    response.to_json(&mut generator.response),
                )
            })
            .collect();
        operation.insert("responses".into(), Value::Object(responses));
        for (name, value) in &self.extensions {
            operation.insert((*name).to_owned(), value.clone());
        }
        Value::Object(operation)
    }
}

/// Request bodies use the deserialize contract, responses the serialize contract.
struct Generators {
    request: SchemaGenerator,
    response: SchemaGenerator,
}

impl Generators {
    fn new() -> Self {
        let settings = |settings: SchemaSettings| {
            let mut settings = settings;
            settings.inline_subschemas = true;
            settings.meta_schema = None;
            settings.into_generator()
        };
        Generators {
            request: settings(SchemaSettings::draft2020_12().for_deserialize()),
            response: settings(SchemaSettings::draft2020_12().for_serialize()),
        }
    }
}

fn schema_value(schema: SchemaFn, generator: &mut SchemaGenerator) -> Value {
    let mut value = schema(generator).to_value();
    wire_schema_cleanup(&mut value);
    value
}

/// Drops what `schemars` adds that is not part of the wire contract: `title` (the Rust type
/// name), `$schema`, a `null` default (an optional request field), and the Rust integer
/// width (`format: int64`, `uint32` …, with the `minimum: 0` an unsigned type implies). The
/// frozen document states integer bounds explicitly where the contract has them.
fn wire_schema_cleanup(value: &mut Value) {
    match value {
        Value::Object(schema) => {
            schema.remove("title");
            schema.remove("$schema");
            if schema.get("default") == Some(&Value::Null) {
                schema.remove("default");
            }
            let is_integer = match schema.get("type") {
                Some(Value::String(kind)) => kind == "integer",
                Some(Value::Array(kinds)) => kinds.iter().any(|kind| kind == "integer"),
                _ => false,
            };
            if is_integer && let Some(Value::String(format)) = schema.remove("format") {
                let unsigned_floor = schema.get("minimum").and_then(Value::as_u64) == Some(0);
                if format.starts_with("uint") && unsigned_floor {
                    schema.remove("minimum");
                }
            }
            for (keyword, nested) in schema.iter_mut() {
                let names_to_schemas = matches!(
                    keyword.as_str(),
                    "properties" | "patternProperties" | "$defs"
                );
                match nested {
                    // Property names are not keywords: a property called `title` stays.
                    Value::Object(named) if names_to_schemas => {
                        for property_schema in named.values_mut() {
                            wire_schema_cleanup(property_schema);
                        }
                    }
                    _ => wire_schema_cleanup(nested),
                }
            }
        }
        Value::Array(items) => {
            for nested in items {
                wire_schema_cleanup(nested);
            }
        }
        _ => {}
    }
}

// ----- routes and document -----

/// An operation and its handler.
#[derive(Debug)]
pub struct Route<S> {
    operation: Operation,
    method_router: MethodRouter<S>,
}

impl<S> Route<S> {
    pub fn operation(&self) -> &Operation {
        &self.operation
    }
}

/// Pairs an operation with its handler; the handler answers the operation's method only.
pub fn endpoint<H, T, S>(operation: Operation, handler: H) -> Route<S>
where
    H: Handler<T, S>,
    T: 'static,
    S: Clone + Send + Sync + 'static,
{
    let method_router = axum::routing::on(operation.method.filter(), handler);
    Route {
        operation,
        method_router,
    }
}

/// The axum router of a route table: every route under [`API_PREFIX`]. Two operations with
/// the same method and path panic here, as axum does for overlapping routes.
pub fn router<S: Clone + Send + Sync + 'static>(routes: Vec<Route<S>>) -> Router<S> {
    let mut by_path: BTreeMap<&'static str, MethodRouter<S>> = BTreeMap::new();
    for route in routes {
        let merged = match by_path.remove(route.operation.path) {
            Some(existing) => existing.merge(route.method_router),
            None => route.method_router,
        };
        by_path.insert(route.operation.path, merged);
    }
    by_path
        .into_iter()
        .fold(Router::new(), |router, (path, method_router)| {
            router.route(&format!("{API_PREFIX}{path}"), method_router)
        })
}

/// `GET /openapi.json` (`getOpenApi`, OQ-M2-17): public, no tenant data.
pub fn openapi_operation() -> Operation {
    Operation::get("/openapi.json", "getOpenApi")
        .security(Security::Public)
        .without_problem_response()
        .response(Response::json::<JsonObject>("200"))
}

/// Problems with a set of operations that would make the document ambiguous: duplicate
/// operation IDs or duplicate method and path.
pub fn table_problems<'a>(operations: impl IntoIterator<Item = &'a Operation>) -> Vec<String> {
    let mut problems = Vec::new();
    let mut operation_ids = BTreeMap::new();
    let mut methods_and_paths = BTreeMap::new();
    for operation in operations {
        if let Some(previous) = operation_ids.insert(operation.operation_id, operation.path) {
            problems.push(format!(
                "operationId {} is used twice ({previous} and {})",
                operation.operation_id, operation.path
            ));
        }
        let key = (operation.path, operation.method);
        if methods_and_paths
            .insert(key, operation.operation_id)
            .is_some()
        {
            problems.push(format!(
                "{} {} is in the route table twice",
                operation.method.as_str().to_uppercase(),
                operation.path
            ));
        }
    }
    problems
}

/// The OpenAPI 3.1 document of the API: `getOpenApi` and the given operations.
pub fn api_document<'a>(operations: impl IntoIterator<Item = &'a Operation>) -> Value {
    let openapi = openapi_operation();
    let mut generators = Generators::new();
    let mut paths: BTreeMap<&'static str, Map<String, Value>> = BTreeMap::new();
    let mut add_operation = |operation: &Operation| {
        let item = operation.to_json(&mut generators);
        paths
            .entry(operation.path)
            .or_default()
            .insert(operation.method.as_str().to_owned(), item);
    };
    add_operation(&openapi);
    for operation in operations {
        add_operation(operation);
    }
    let paths: Map<String, Value> = paths
        .into_iter()
        .map(|(path, item)| (path.to_owned(), Value::Object(item)))
        .collect();
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Cloud System API (/api/v2)",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Generated from the route table (M2 contract §8.8)."
        },
        "servers": [ { "url": API_PREFIX } ],
        "components": {
            "securitySchemes": {
                "accessToken": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWS (EdDSA, typ at+jwt)"
                },
                "dpopProof": { "type": "apiKey", "in": "header", "name": "DPoP" },
                "refreshCookie": { "type": "apiKey", "in": "cookie", "name": "__Secure-cs_rt" }
            }
        },
        // A DPoP-bound token with its proof, or an unbound first-party token alone (M2 rev 11).
        "security": [ { "accessToken": [], "dpopProof": [] }, { "accessToken": [] } ],
        "paths": paths
    })
}

/// The router of `GET /api/v2/openapi.json`, serving `document`.
pub fn openapi_router<S: Clone + Send + Sync + 'static>(document: &Value) -> Router<S> {
    let body = Bytes::from(document.to_string());
    let shared_body = Arc::new(body);
    let handler = move || {
        let shared_body = Arc::clone(&shared_body);
        async move {
            (
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                )],
                Bytes::clone(&shared_body),
            )
                .into_response()
        }
    };
    router(vec![endpoint(openapi_operation(), handler)])
}

#[cfg(test)]
mod tests {
    use super::*;
    use cs_common::error::{FieldError, ProblemDocument};

    fn problem_properties() -> (Vec<String>, Vec<String>) {
        let mut generator = SchemaSettings::draft2020_12().into_generator();
        let schema = problem_schema(&mut generator).to_value();
        let properties = schema["properties"]
            .as_object()
            .map(|properties| properties.keys().cloned().collect())
            .unwrap_or_default();
        let required = schema["required"]
            .as_array()
            .map(|names| {
                names
                    .iter()
                    .filter_map(|name| name.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        (properties, required)
    }

    fn problem(full: bool) -> ProblemDocument {
        ProblemDocument {
            r#type: "https://errors.example/v1/invalid_request".into(),
            title: "Invalid request".into(),
            status: 400,
            code: "invalid_request".into(),
            detail: "detail".into(),
            instance: "/api/v2/x".into(),
            request_id: "r".into(),
            retryable: false,
            retry_after_ms: full.then_some(5),
            errors: if full {
                vec![FieldError {
                    pointer: "/a".into(),
                    code: "c".into(),
                    detail: "d".into(),
                }]
            } else {
                Vec::new()
            },
            consistency_token: full.then(|| "t".to_owned()),
        }
    }

    #[test]
    fn problem_schema_matches_the_serialized_problem_document() {
        let (properties, required) = problem_properties();
        let full = serde_json::to_value(problem(true)).unwrap();
        for key in full.as_object().unwrap().keys() {
            assert!(properties.contains(key), "{key} is not in the schema");
        }
        let minimal = serde_json::to_value(problem(false)).unwrap();
        for key in &required {
            assert!(minimal.get(key).is_some(), "required {key} can be absent");
        }
        let error_item = &full["errors"][0];
        for key in ["pointer", "code", "detail"] {
            assert!(error_item.get(key).is_some());
        }
    }

    #[test]
    fn cleanup_drops_rust_integer_widths_titles_and_null_defaults() {
        let mut schema = json!({
            "title": "X", "$schema": "s", "type": "object",
            "properties": {
                "n": { "type": "integer", "format": "uint32", "minimum": 0 },
                "i": { "type": "integer", "format": "int64" },
                "kept": { "type": "integer", "minimum": 1 },
                "o": { "type": "string", "default": null },
                "d": { "type": "integer", "default": 100 },
                "u": { "type": "string", "format": "uuid" },
                "title": { "type": "string" }
            }
        });
        wire_schema_cleanup(&mut schema);
        assert_eq!(
            schema,
            json!({
                "type": "object",
                "properties": {
                    "n": { "type": "integer" },
                    "i": { "type": "integer" },
                    "kept": { "type": "integer", "minimum": 1 },
                    "o": { "type": "string" },
                    "d": { "type": "integer", "default": 100 },
                    "u": { "type": "string", "format": "uuid" },
                    "title": { "type": "string" }
                }
            })
        );
    }

    #[test]
    fn duplicate_operation_ids_and_routes_are_reported() {
        let first = Operation::get("/a", "same");
        let second = Operation::post("/b", "same");
        let third = Operation::get("/a", "other");
        let problems = table_problems([&first, &second, &third]);
        assert_eq!(problems.len(), 2, "{problems:?}");
    }

    #[tokio::test]
    async fn openapi_json_is_served_without_a_token() {
        use http_body_util::BodyExt as _;
        use tower::ServiceExt as _;
        let document = api_document([]);
        let app: Router = openapi_router(&document);
        let request = axum::http::Request::get("/api/v2/openapi.json")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let served: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(served, document);
        assert_eq!(
            served["paths"]["/openapi.json"]["get"]["security"],
            json!([])
        );
    }
}

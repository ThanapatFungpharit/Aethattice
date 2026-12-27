//! The OpenAPI drift check (M2 contract §8.8, TL ruling R4): the document generated from the
//! route tables must equal the frozen `docs/contracts/openapi/m2.yaml`, except for the M2
//! operations still on `docs/contracts/openapi/m2-pending.txt` (milestone branch only).
//! Composes the same tables as `cs serve` (`crates/cs/src/main.rs`); the served document is
//! checked against the frozen file too (`crates/cs/tests/cli.rs`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use cs_api::openapi::{self, drift};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::path::PathBuf;
use yaml_rust2::{Yaml, YamlLoader};

fn repository_file(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

fn yaml_to_json(yaml: &Yaml) -> Value {
    match yaml {
        Yaml::Real(text) => text
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map_or(Value::Null, Value::Number),
        Yaml::Integer(number) => json!(number),
        Yaml::String(text) => json!(text),
        Yaml::Boolean(flag) => json!(flag),
        Yaml::Array(items) => Value::Array(items.iter().map(yaml_to_json).collect()),
        Yaml::Hash(entries) => {
            let mut object = Map::new();
            for (key, value) in entries {
                let key = match key {
                    Yaml::String(text) => text.clone(),
                    Yaml::Integer(number) => number.to_string(),
                    Yaml::Boolean(flag) => flag.to_string(),
                    other => panic!("unsupported YAML key {other:?}"),
                };
                object.insert(key, yaml_to_json(value));
            }
            Value::Object(object)
        }
        Yaml::Null => Value::Null,
        other => panic!("unsupported YAML value {other:?}"),
    }
}

fn frozen_document() -> Value {
    let text = std::fs::read_to_string(repository_file("docs/contracts/openapi/m2.yaml"))
        .expect("frozen OpenAPI document");
    let documents = YamlLoader::load_from_str(&text).expect("frozen document is YAML");
    assert_eq!(documents.len(), 1);
    yaml_to_json(&documents[0])
}

fn pending_operations() -> BTreeSet<drift::OperationKey> {
    let path = repository_file("docs/contracts/openapi/m2-pending.txt");
    match std::fs::read_to_string(&path) {
        Ok(text) => drift::parse_pending_list(&text).expect("pending list"),
        // Deleted before the merge to main: nothing pending.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeSet::new(),
        Err(error) => panic!("cannot read {}: {error}", path.display()),
    }
}

fn route_table() -> Vec<openapi::Route<cs_api::ApiState>> {
    let mut routes = cs_identity::http::route_table();
    routes.extend(cs_resources_http::route_table());
    routes
}

/// The document `cs serve` serves.
fn generated_document() -> Value {
    openapi::api_document(route_table().iter().map(openapi::Route::operation))
}

#[test]
fn generated_document_matches_the_frozen_document() {
    let found = drift::differences(
        &generated_document(),
        &frozen_document(),
        &pending_operations(),
    );
    assert!(
        found.is_empty(),
        "the generated OpenAPI document differs from docs/contracts/openapi/m2.yaml:\n{}",
        found.join("\n")
    );
}

#[test]
fn route_table_is_consistent_and_builds_a_router() {
    let routes = route_table();
    let operations: Vec<&openapi::Operation> =
        routes.iter().map(openapi::Route::operation).collect();
    let openapi_operation = openapi::openapi_operation();
    let problems = openapi::table_problems(operations.iter().copied().chain([&openapi_operation]));
    assert!(problems.is_empty(), "{problems:#?}");
    // Building the router panics on overlapping routes.
    let _router = openapi::router(routes);
}

#[test]
fn every_m1_operation_is_generated_and_none_is_pending() {
    let frozen = frozen_document();
    let generated = generated_document();
    let pending = pending_operations();
    let frozen_paths = frozen["paths"].as_object().expect("paths");
    for (path, item) in frozen_paths {
        let is_m1 =
            path == "/openapi.json" || path.starts_with("/auth/") || path.starts_with("/me");
        if !is_m1 {
            continue;
        }
        for method in item.as_object().expect("path item").keys() {
            assert!(
                generated["paths"][path].get(method).is_some(),
                "{method} {path} is not generated"
            );
            assert!(
                !pending.contains(&(method.clone(), path.clone())),
                "{method} {path} is an M1 route on the pending list"
            );
        }
    }
}

/// A named change applied to a copy of the generated document.
type DocumentMutation = (&'static str, fn(&mut Value));

/// A deliberate mismatch in the generated document fails the check.
#[test]
fn deliberate_mismatches_fail_the_check() {
    let frozen = frozen_document();
    let pending = pending_operations();
    let mutations: Vec<DocumentMutation> = vec![
        ("an x-cs-errors entry", |document| {
            document["paths"]["/auth/opaque/login/start"]["post"]["x-cs-errors"] =
                json!(["unauthenticated"]);
        }),
        ("a response status", |document| {
            let responses = document["paths"]["/auth/logout"]["post"]["responses"]
                .as_object_mut()
                .expect("responses");
            let no_content = responses.remove("204").expect("204");
            responses.insert("200".into(), no_content);
        }),
        ("a response property type", |document| {
            document["paths"]["/me"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
                ["properties"]["auth_time"] = json!({ "type": "string" });
        }),
        ("a request property", |document| {
            document["paths"]["/auth/webauthn/login/start"]["post"]["requestBody"]["content"]["application/json"]
                ["schema"]["properties"]["extra"] = json!({ "type": "string" });
        }),
        ("security", |document| {
            document["paths"]["/me"]["get"]["security"] = json!([]);
        }),
        ("x-cs-step-up", |document| {
            let operation = document["paths"]["/me/passkeys/{id}"]["delete"]
                .as_object_mut()
                .expect("operation");
            operation.remove("x-cs-step-up");
        }),
        ("a parameter", |document| {
            document["paths"]["/auth/token/refresh"]["post"]["parameters"][0]["required"] =
                json!(false);
        }),
        ("an operation", |document| {
            let paths = document["paths"].as_object_mut().expect("paths");
            paths.remove("/auth/jwks");
        }),
    ];
    for (what, mutate) in mutations {
        let mut generated = generated_document();
        mutate(&mut generated);
        assert!(
            !drift::differences(&generated, &frozen, &pending).is_empty(),
            "changing {what} was not detected"
        );
    }
}

/// Listing an implemented operation as pending fails the check.
#[test]
fn a_generated_operation_on_the_pending_list_fails_the_check() {
    let mut pending = pending_operations();
    pending.insert(("get".into(), "/me".into()));
    assert!(!drift::differences(&generated_document(), &frozen_document(), &pending).is_empty());
}

//! The OpenAPI drift check (M2 contract §8.8, TL ruling R4): compares the document generated
//! from the route table with the frozen `docs/contracts/openapi/m2.yaml`.
//!
//! Compared for every implemented operation: path, method, operation ID, parameters, request
//! and response bodies and status codes, response headers, schemas (after resolving `$ref`),
//! security (an operation without its own uses the document's) and every `x-cs-*` field.
//! Descriptions, summaries and examples are not compared. Globally: the OpenAPI version,
//! `servers`, the document's security and the security schemes.
//!
//! The operation sets must match except for the pending list (milestone branch only, empty
//! before the merge to `main`): the check fails on a generated operation missing from the
//! frozen file, a frozen operation neither generated nor pending, a pending operation that is
//! generated, and a pending entry that names no frozen operation.
//!
//! Schemas are compared after a normalization that only rewrites equivalent forms: `type` lists
//! with `null` and `anyOf`/`oneOf` with `{type: null}` become one `oneOf` form; `allOf` of plain
//! object schemas is merged into one object schema; `required` and `enum` are sorted; empty
//! `properties`/`required`, `additionalProperties: true` and a `type` that a `const` or `enum`
//! already implies are dropped.

use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Keys never compared: documentation only.
const DOCUMENTATION_KEYS: [&str; 5] = [
    "description",
    "summary",
    "example",
    "examples",
    "externalDocs",
];

/// How deep `$ref` resolution may nest before it is treated as a cycle.
const MAX_REFERENCE_DEPTH: usize = 32;

/// An operation key: lower-case method and path relative to the server URL.
pub type OperationKey = (String, String);

/// Parses the pending list: one `METHOD /path` per line, `#` comments and blank lines skipped.
pub fn parse_pending_list(text: &str) -> Result<BTreeSet<OperationKey>, String> {
    let mut pending = BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.split_whitespace();
        match (words.next(), words.next(), words.next()) {
            (Some(method), Some(path), None) if path.starts_with('/') => {
                if !pending.insert((method.to_lowercase(), path.to_owned())) {
                    return Err(format!("pending list line {}: duplicate {line}", index + 1));
                }
            }
            _ => {
                return Err(format!(
                    "pending list line {}: expected `METHOD /path`, got {line:?}",
                    index + 1
                ));
            }
        }
    }
    Ok(pending)
}

/// Every difference between the generated and the frozen document; empty when they match.
pub fn differences(
    generated: &Value,
    frozen: &Value,
    pending: &BTreeSet<OperationKey>,
) -> Vec<String> {
    let mut found = Vec::new();
    let generated = resolve_references(generated, generated, 0, &mut found);
    let frozen = resolve_references(frozen, frozen, 0, &mut found);

    for key in ["openapi", "servers"] {
        compare(
            key,
            &strip_documentation(&generated[key]),
            &strip_documentation(&frozen[key]),
            &mut found,
        );
    }
    compare(
        "security",
        &normalize_security(&generated["security"]),
        &normalize_security(&frozen["security"]),
        &mut found,
    );
    compare(
        "components.securitySchemes",
        &strip_documentation(&generated["components"]["securitySchemes"]),
        &strip_documentation(&frozen["components"]["securitySchemes"]),
        &mut found,
    );

    let generated_operations = operations(&generated);
    let frozen_operations = operations(&frozen);
    for key in pending {
        if !frozen_operations.contains_key(key) {
            found.push(format!(
                "pending {} {} is not an operation of the frozen document",
                key.0.to_uppercase(),
                key.1
            ));
        }
        if generated_operations.contains_key(key) {
            found.push(format!(
                "{} {} is generated but still on the pending list",
                key.0.to_uppercase(),
                key.1
            ));
        }
    }
    for key in frozen_operations.keys() {
        if !generated_operations.contains_key(key) && !pending.contains(key) {
            found.push(format!(
                "{} {} is in the frozen document but neither generated nor pending",
                key.0.to_uppercase(),
                key.1
            ));
        }
    }
    for (key, generated_operation) in &generated_operations {
        let label = format!("{} {}", key.0.to_uppercase(), key.1);
        match frozen_operations.get(key) {
            None => found.push(format!(
                "{label} is generated but not in the frozen document"
            )),
            Some(frozen_operation) => compare(
                &label,
                &normalize_operation(generated_operation, &generated["security"]),
                &normalize_operation(frozen_operation, &frozen["security"]),
                &mut found,
            ),
        }
    }
    found
}

/// Operations by key, with path-level parameters merged into each operation.
fn operations(document: &Value) -> BTreeMap<OperationKey, Value> {
    let mut found = BTreeMap::new();
    let Some(paths) = document["paths"].as_object() else {
        return found;
    };
    for (path, item) in paths {
        let Some(item) = item.as_object() else {
            continue;
        };
        let path_parameters = item
            .get("parameters")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for method in [
            "get", "put", "post", "delete", "options", "head", "patch", "trace",
        ] {
            let Some(operation) = item.get(method) else {
                continue;
            };
            let mut operation = operation.clone();
            if !path_parameters.is_empty()
                && let Some(object) = operation.as_object_mut()
            {
                let mut parameters = path_parameters.clone();
                if let Some(own) = object.get("parameters").and_then(Value::as_array) {
                    for parameter in own {
                        parameters.retain(|existing| {
                            existing["name"] != parameter["name"]
                                || existing["in"] != parameter["in"]
                        });
                        parameters.push(parameter.clone());
                    }
                }
                object.insert("parameters".into(), Value::Array(parameters));
            }
            found.insert((method.to_owned(), path.clone()), operation);
        }
    }
    found
}

/// Replaces every local `$ref` with the referenced value (sibling keys are kept).
fn resolve_references(
    value: &Value,
    document: &Value,
    depth: usize,
    found: &mut Vec<String>,
) -> Value {
    match value {
        Value::Object(object) => {
            if let Some(Value::String(reference)) = object.get("$ref") {
                if depth >= MAX_REFERENCE_DEPTH {
                    found.push(format!("$ref {reference} nests too deep (cycle?)"));
                    return Value::Null;
                }
                let target = reference
                    .strip_prefix('#')
                    .and_then(|pointer| document.pointer(pointer));
                let Some(target) = target else {
                    found.push(format!("$ref {reference} does not resolve"));
                    return Value::Null;
                };
                let mut resolved = resolve_references(target, document, depth + 1, found);
                if let Value::Object(resolved_object) = &mut resolved {
                    for (key, sibling) in object {
                        if key != "$ref" {
                            resolved_object.insert(
                                key.clone(),
                                resolve_references(sibling, document, depth, found),
                            );
                        }
                    }
                }
                return resolved;
            }
            Value::Object(
                object
                    .iter()
                    .map(|(key, nested)| {
                        (
                            key.clone(),
                            resolve_references(nested, document, depth, found),
                        )
                    })
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|nested| resolve_references(nested, document, depth, found))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Drops documentation keys from an object (not recursively; not for schemas).
fn without_documentation(object: &Map<String, Value>) -> Map<String, Value> {
    object
        .iter()
        .filter(|(key, _)| !DOCUMENTATION_KEYS.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// Drops documentation keys at every level (for non-schema structures such as `servers`).
fn strip_documentation(value: &Value) -> Value {
    match value {
        Value::Object(object) => Value::Object(
            without_documentation(object)
                .iter()
                .map(|(key, nested)| (key.clone(), strip_documentation(nested)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(strip_documentation).collect()),
        other => other.clone(),
    }
}

/// Security requirements as a sorted list of sorted scheme lists (alternatives are unordered).
fn normalize_security(security: &Value) -> Value {
    let Some(alternatives) = security.as_array() else {
        return security.clone();
    };
    let mut normalized: Vec<Value> = alternatives
        .iter()
        .map(|requirement| match requirement.as_object() {
            Some(schemes) => {
                let sorted: BTreeMap<&String, &Value> = schemes.iter().collect();
                json!(sorted)
            }
            None => requirement.clone(),
        })
        .collect();
    normalized.sort_by_key(Value::to_string);
    Value::Array(normalized)
}

fn normalize_operation(operation: &Value, document_security: &Value) -> Value {
    let Some(operation) = operation.as_object() else {
        return operation.clone();
    };
    let mut normalized = Map::new();
    for (key, value) in without_documentation(operation) {
        let value = match key.as_str() {
            "parameters" => normalize_parameters(&value),
            "requestBody" => normalize_request_body(&value),
            "responses" => normalize_responses(&value),
            "security" => normalize_security(&value),
            "x-cs-errors" => sorted_array(&value),
            _ => value,
        };
        normalized.insert(key, value);
    }
    if !normalized.contains_key("security") {
        normalized.insert("security".into(), normalize_security(document_security));
    }
    Value::Object(normalized)
}

fn sorted_array(value: &Value) -> Value {
    match value.as_array() {
        Some(items) => {
            let mut items = items.clone();
            items.sort_by_key(Value::to_string);
            Value::Array(items)
        }
        None => value.clone(),
    }
}

/// Parameters keyed `in:name` (header names case-insensitive), `required` defaulting to false.
fn normalize_parameters(parameters: &Value) -> Value {
    let Some(parameters) = parameters.as_array() else {
        return parameters.clone();
    };
    let mut normalized = Map::new();
    for parameter in parameters {
        let Some(parameter) = parameter.as_object() else {
            continue;
        };
        let location = parameter.get("in").and_then(Value::as_str).unwrap_or("");
        let name = parameter.get("name").and_then(Value::as_str).unwrap_or("");
        let name = if location == "header" {
            name.to_lowercase()
        } else {
            name.to_owned()
        };
        let mut entry = Map::new();
        for (key, value) in without_documentation(parameter) {
            match key.as_str() {
                "name" | "in" => {}
                "schema" => {
                    entry.insert(key, normalize_schema(&value));
                }
                _ => {
                    entry.insert(key, value);
                }
            }
        }
        entry
            .entry("required")
            .or_insert(Value::Bool(location == "path"));
        normalized.insert(format!("{location}:{name}"), Value::Object(entry));
    }
    Value::Object(normalized)
}

fn normalize_content(content: &Value) -> Value {
    let Some(content) = content.as_object() else {
        return content.clone();
    };
    Value::Object(
        content
            .iter()
            .map(|(media_type, media)| {
                let mut entry = Map::new();
                if let Some(media) = media.as_object() {
                    for (key, value) in without_documentation(media) {
                        let value = if key == "schema" {
                            normalize_schema(&value)
                        } else {
                            value
                        };
                        entry.insert(key, value);
                    }
                }
                (media_type.clone(), Value::Object(entry))
            })
            .collect(),
    )
}

fn normalize_request_body(body: &Value) -> Value {
    let Some(body) = body.as_object() else {
        return body.clone();
    };
    let mut normalized = Map::new();
    for (key, value) in without_documentation(body) {
        let value = if key == "content" {
            normalize_content(&value)
        } else {
            value
        };
        normalized.insert(key, value);
    }
    normalized.entry("required").or_insert(Value::Bool(false));
    Value::Object(normalized)
}

fn normalize_responses(responses: &Value) -> Value {
    let Some(responses) = responses.as_object() else {
        return responses.clone();
    };
    Value::Object(
        responses
            .iter()
            .map(|(status, response)| {
                let mut entry = Map::new();
                if let Some(response) = response.as_object() {
                    for (key, value) in without_documentation(response) {
                        let value = match key.as_str() {
                            "content" => normalize_content(&value),
                            "headers" => normalize_headers(&value),
                            _ => value,
                        };
                        entry.insert(key, value);
                    }
                }
                (status.clone(), Value::Object(entry))
            })
            .collect(),
    )
}

fn normalize_headers(headers: &Value) -> Value {
    let Some(headers) = headers.as_object() else {
        return headers.clone();
    };
    Value::Object(
        headers
            .iter()
            .map(|(name, header)| {
                let mut entry = Map::new();
                if let Some(header) = header.as_object() {
                    for (key, value) in without_documentation(header) {
                        let value = if key == "schema" {
                            normalize_schema(&value)
                        } else {
                            value
                        };
                        entry.insert(key, value);
                    }
                }
                (name.to_lowercase(), Value::Object(entry))
            })
            .collect(),
    )
}

/// Keywords whose value is a schema.
const SCHEMA_VALUED: [&str; 7] = [
    "items",
    "additionalProperties",
    "not",
    "contains",
    "propertyNames",
    "if",
    "then",
];
/// Keywords whose value is a list of schemas.
const SCHEMA_LISTS: [&str; 4] = ["allOf", "anyOf", "oneOf", "prefixItems"];
/// Keywords whose value maps names to schemas.
const SCHEMA_MAPS: [&str; 3] = ["properties", "patternProperties", "$defs"];

/// Normalizes a schema (see the module comment). Only equivalent forms are rewritten.
pub fn normalize_schema(schema: &Value) -> Value {
    let Some(object) = schema.as_object() else {
        return schema.clone();
    };
    let mut normalized = Map::new();
    for (key, value) in object {
        if DOCUMENTATION_KEYS.contains(&key.as_str()) {
            continue;
        }
        let value = if SCHEMA_VALUED.contains(&key.as_str()) || key == "else" {
            normalize_schema(value)
        } else if SCHEMA_LISTS.contains(&key.as_str()) {
            match value.as_array() {
                Some(items) => Value::Array(items.iter().map(normalize_schema).collect()),
                None => value.clone(),
            }
        } else if SCHEMA_MAPS.contains(&key.as_str()) {
            match value.as_object() {
                Some(entries) => Value::Object(
                    entries
                        .iter()
                        .map(|(name, nested)| (name.clone(), normalize_schema(nested)))
                        .collect(),
                ),
                None => value.clone(),
            }
        } else if key == "required" || key == "enum" {
            sorted_array(value)
        } else {
            value.clone()
        };
        normalized.insert(key.clone(), value);
    }
    drop_empty_and_implied(&mut normalized);
    let normalized = merge_object_all_of(normalized);
    canonical_nullable(normalized)
}

fn drop_empty_and_implied(schema: &mut Map<String, Value>) {
    if schema
        .get("properties")
        .and_then(Value::as_object)
        .is_some_and(Map::is_empty)
    {
        schema.remove("properties");
    }
    if schema
        .get("required")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty)
    {
        schema.remove("required");
    }
    if schema.get("additionalProperties") == Some(&Value::Bool(true)) {
        schema.remove("additionalProperties");
    }
    let mut implied_values: Vec<Value> = Vec::new();
    if let Some(constant) = schema.get("const") {
        implied_values.push(constant.clone());
    }
    if let Some(Value::Array(values)) = schema.get("enum") {
        implied_values.extend(values.iter().cloned());
    }
    if let Some(Value::String(kind)) = schema.get("type")
        && !implied_values.is_empty()
        && implied_values
            .iter()
            .all(|value| json_type_of(value) == kind)
    {
        schema.remove("type");
    }
}

fn json_type_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) if number.is_i64() || number.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// `allOf` whose members are all plain object schemas (only `type: object`, `properties`,
/// `required`) with no conflicting property is the one object schema with the union.
fn merge_object_all_of(mut schema: Map<String, Value>) -> Value {
    let Some(Value::Array(members)) = schema.get("allOf") else {
        return Value::Object(schema);
    };
    let plain_object = |member: &Value| {
        member.as_object().is_some_and(|object| {
            object.iter().all(|(key, value)| match key.as_str() {
                "type" => value == "object",
                "properties" | "required" => true,
                _ => false,
            })
        })
    };
    if !members.iter().all(plain_object) {
        return Value::Object(schema);
    }
    let mut properties = Map::new();
    let mut required = BTreeSet::new();
    for member in members {
        if let Some(member_properties) = member.get("properties").and_then(Value::as_object) {
            for (name, property) in member_properties {
                if let Some(existing) = properties.get(name)
                    && existing != property
                {
                    return Value::Object(schema);
                }
                properties.insert(name.clone(), property.clone());
            }
        }
        if let Some(names) = member.get("required").and_then(Value::as_array) {
            required.extend(names.iter().map(Value::to_string));
        }
    }
    schema.remove("allOf");
    if let Some(kind) = schema.get("type")
        && kind != "object"
    {
        return Value::Object(schema);
    }
    schema.insert("type".into(), json!("object"));
    if !properties.is_empty() {
        schema.insert("properties".into(), Value::Object(properties));
    }
    if !required.is_empty() {
        let names: Vec<Value> = required
            .iter()
            .filter_map(|quoted| serde_json::from_str(quoted).ok())
            .collect();
        schema.insert("required".into(), Value::Array(names));
    }
    Value::Object(schema)
}

/// One form for "this schema or null": `{oneOf: [<schema>, {type: null}]}`.
fn canonical_nullable(schema: Value) -> Value {
    let Value::Object(mut object) = schema else {
        return schema;
    };
    let null_schema = json!({ "type": "null" });
    // `type: [T, "null"]` (exactly one other type).
    if let Some(Value::Array(kinds)) = object.get("type") {
        let others: Vec<&Value> = kinds.iter().filter(|kind| *kind != "null").collect();
        if others.len() == 1 && others.len() < kinds.len() {
            let only_other = others[0].clone();
            object.insert("type".into(), only_other);
            let inner = Value::Object(object);
            return json!({ "oneOf": sort_schemas(vec![inner, null_schema]) });
        }
    }
    // `anyOf`/`oneOf` with a `{type: null}` member and one other member.
    for combinator in ["anyOf", "oneOf"] {
        if let Some(Value::Array(members)) = object.get(combinator)
            && members.len() == 2
            && members.contains(&null_schema)
            && object.len() == 1
        {
            return json!({ "oneOf": sort_schemas(members.clone()) });
        }
    }
    if let Some(Value::Array(members)) = object.get("oneOf") {
        let sorted = sort_schemas(members.clone());
        object.insert("oneOf".into(), Value::Array(sorted));
    }
    Value::Object(object)
}

fn sort_schemas(mut members: Vec<Value>) -> Vec<Value> {
    members.sort_by_key(Value::to_string);
    members
}

/// Records every path at which `generated` and `frozen` differ, under `label`.
fn compare(label: &str, generated: &Value, frozen: &Value, found: &mut Vec<String>) {
    let mut paths = Vec::new();
    diff_paths("", generated, frozen, &mut paths);
    for (path, generated_value, frozen_value) in paths {
        found.push(format!(
            "{label}{path}: generated {generated_value}, frozen {frozen_value}"
        ));
    }
}

fn diff_paths(
    at: &str,
    generated: &Value,
    frozen: &Value,
    found: &mut Vec<(String, String, String)>,
) {
    match (generated, frozen) {
        (Value::Object(generated_object), Value::Object(frozen_object)) => {
            let keys: BTreeSet<&String> = generated_object
                .keys()
                .chain(frozen_object.keys())
                .collect();
            for key in keys {
                let nested_at = format!("{at}/{key}");
                match (generated_object.get(key), frozen_object.get(key)) {
                    (Some(generated_value), Some(frozen_value)) => {
                        diff_paths(&nested_at, generated_value, frozen_value, found);
                    }
                    (Some(generated_value), None) => {
                        found.push((nested_at, generated_value.to_string(), "(absent)".into()));
                    }
                    (None, Some(frozen_value)) => {
                        found.push((nested_at, "(absent)".into(), frozen_value.to_string()));
                    }
                    (None, None) => {}
                }
            }
        }
        (Value::Array(generated_items), Value::Array(frozen_items))
            if generated_items.len() == frozen_items.len() =>
        {
            for (index, (generated_item, frozen_item)) in
                generated_items.iter().zip(frozen_items).enumerate()
            {
                diff_paths(&format!("{at}/{index}"), generated_item, frozen_item, found);
            }
        }
        _ if generated == frozen => {}
        _ => found.push((at.to_owned(), generated.to_string(), frozen.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(paths: Value) -> Value {
        json!({
            "openapi": "3.1.0",
            "servers": [ { "url": "/api/v2" } ],
            "security": [ { "accessToken": [], "dpopProof": [] } ],
            "components": {
                "securitySchemes": { "accessToken": { "type": "http", "scheme": "bearer" } },
                "schemas": {
                    "Timestamp": { "type": "string", "format": "date-time", "description": "RFC 3339" },
                    "Item": { "type": "object", "required": ["id"], "properties": { "id": { "type": "string" } } }
                }
            },
            "paths": paths
        })
    }

    fn get_with_schema(schema: Value) -> Value {
        json!({ "/x": { "get": {
            "operationId": "getX",
            "responses": { "200": { "description": "d", "content": { "application/json": { "schema": schema } } } }
        } } })
    }

    #[test]
    fn equivalent_forms_compare_equal() {
        let frozen = document(get_with_schema(json!({
            "allOf": [
                { "$ref": "#/components/schemas/Item" },
                { "type": "object", "properties": {
                    "when": { "oneOf": [ { "$ref": "#/components/schemas/Timestamp" }, { "type": "null" } ] },
                    "label": { "type": ["string", "null"] },
                    "state": { "enum": ["b", "a"] },
                    "kind": { "const": "k" }
                } }
            ]
        })));
        let generated = document(get_with_schema(json!({
            "type": "object",
            "required": ["id"],
            "properties": {
                "id": { "type": "string" },
                "when": { "type": ["string", "null"], "format": "date-time" },
                "label": { "anyOf": [ { "type": "null" }, { "type": "string" } ] },
                "state": { "type": "string", "enum": ["a", "b"] },
                "kind": { "type": "string", "const": "k" }
            }
        })));
        let found = differences(&generated, &frozen, &BTreeSet::new());
        assert!(found.is_empty(), "{found:#?}");
    }

    #[test]
    fn real_differences_are_reported() {
        let frozen = document(get_with_schema(
            json!({ "$ref": "#/components/schemas/Item" }),
        ));
        for changed in [
            json!({ "type": "object", "required": [], "properties": { "id": { "type": "string" } } }),
            json!({ "type": "object", "required": ["id"], "properties": { "id": { "type": "integer" } } }),
            json!({ "type": "object", "required": ["id"], "additionalProperties": false, "properties": { "id": { "type": "string" } } }),
            json!({ "type": "object", "required": ["id"], "properties": { "id": { "type": ["string", "null"] } } }),
        ] {
            let generated = document(get_with_schema(changed.clone()));
            assert!(
                !differences(&generated, &frozen, &BTreeSet::new()).is_empty(),
                "not caught: {changed}"
            );
        }
    }

    #[test]
    fn operation_sets_and_the_pending_list_are_enforced() {
        let x = json!({ "operationId": "getX", "responses": {} });
        let y = json!({ "operationId": "getY", "responses": {} });
        let frozen = document(json!({ "/x": { "get": x }, "/y": { "get": y } }));
        let only_x = document(json!({ "/x": { "get": x } }));
        let pending_y = parse_pending_list("# comment\n\nGET /y\n").unwrap();
        assert!(differences(&only_x, &frozen, &pending_y).is_empty());
        // A frozen operation neither generated nor pending.
        assert_eq!(differences(&only_x, &frozen, &BTreeSet::new()).len(), 1);
        // A pending operation that is generated.
        assert_eq!(differences(&frozen, &frozen, &pending_y).len(), 1);
        // A pending entry naming nothing frozen.
        let stale = parse_pending_list("GET /y\nGET /z\n").unwrap();
        assert_eq!(differences(&only_x, &frozen, &stale).len(), 1);
        // A generated operation missing from the frozen document.
        assert_eq!(differences(&frozen, &only_x, &BTreeSet::new()).len(), 1);
    }

    #[test]
    fn security_x_cs_fields_and_statuses_are_compared() {
        let frozen = document(json!({ "/x": { "post": {
            "operationId": "postX",
            "responses": { "204": { "description": "d" } },
            "x-cs-errors": ["not_found", "conflict"],
            "x-cs-step-up": true
        } } }));
        let same = document(json!({ "/x": { "post": {
            "operationId": "postX",
            "security": [ { "dpopProof": [], "accessToken": [] } ],
            "responses": { "204": { "description": "other words" } },
            "x-cs-errors": ["conflict", "not_found"],
            "x-cs-step-up": true
        } } }));
        assert!(differences(&same, &frozen, &BTreeSet::new()).is_empty());
        for changed in [
            json!({ "operationId": "postX", "security": [], "responses": { "204": {} }, "x-cs-errors": ["conflict", "not_found"], "x-cs-step-up": true }),
            json!({ "operationId": "postX", "responses": { "200": {} }, "x-cs-errors": ["conflict", "not_found"], "x-cs-step-up": true }),
            json!({ "operationId": "postX", "responses": { "204": {} }, "x-cs-errors": ["conflict"], "x-cs-step-up": true }),
            json!({ "operationId": "postX", "responses": { "204": {} }, "x-cs-errors": ["conflict", "not_found"] }),
            json!({ "operationId": "postY", "responses": { "204": {} }, "x-cs-errors": ["conflict", "not_found"], "x-cs-step-up": true }),
        ] {
            let generated = document(json!({ "/x": { "post": changed.clone() } }));
            assert!(
                !differences(&generated, &frozen, &BTreeSet::new()).is_empty(),
                "not caught: {changed}"
            );
        }
    }

    #[test]
    fn malformed_pending_lines_are_refused() {
        assert!(parse_pending_list("GET\n").is_err());
        assert!(parse_pending_list("GET /a extra\n").is_err());
        assert!(parse_pending_list("GET /a\nget /a\n").is_err());
    }
}

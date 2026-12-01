//! Resource type registry (M2 contract §2.1) and schema registration.
//!
//! Registration is **one authz transaction**: it reads the registered types, validates the
//! manifest against them ([`crate::schema::validate_manifest`]), writes `schemas`,
//! `role_mappings` and `resource_types` (and the extended `accepts` of `core.space` for
//! `in_spaces` types), appends `authz.schema.registered` / `authz.type.registered` outbox
//! events (deployment-level, nil tenant) and advances the schema registry head
//! (`source_positions` nil tenant, `authz`, partition 0 = `schema_seq`), which is the authz
//! component of every tenant vector (§6.1). Validation is pure CPU; no network call happens
//! inside the transaction.
//!
//! Re-registering an identical manifest is a no-op; a changed schema for a registered type is
//! `schema_invalid` (schemas are immutable per version; new versions need an M5 migration plan).

use crate::core_schemas;
use crate::requirement::{Epoch, Requirement};
use crate::schema::{Schema, SchemaError, TypeDef, TypeView, validate_manifest};
use cs_common::error::Error;
use cs_common::id::SchemaId;
use cs_common::vector::{ConsistencyVector, DomainId, VectorComponent};
use cs_db::outbox::{NewEvent, Outbox};
use cs_db::{DbError, DomainPool, DomainTx};
use serde::Serialize;
use std::collections::BTreeMap;
use uuid::Uuid;

/// Payload of `authz.type.registered` (event_version 1). The resources worker keeps its
/// `type_mirror` from these (§2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TypeRegistered {
    pub type_name: String,
    pub owner_app: String,
    pub schema_id: SchemaId,
    pub schema_version: u32,
    pub container: bool,
    pub accepts: Vec<String>,
    pub content_binding: String,
    pub versioned: bool,
    pub trashable: bool,
    pub default_retention_days: Option<i32>,
    pub visibility: String,
    pub state: String,
    pub version: u64,
    /// Relation names of the type's schema (additive field, slice B4a): the resources domain
    /// writes the creation `owner` tuple only for types with an `owner` relation (TL ruling
    /// rev 7 (1)). Consumers decode it with a default of empty.
    pub relations: Vec<String>,
}

/// Payload of `authz.schema.registered` (event_version 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SchemaRegistered {
    pub schema_id: SchemaId,
    pub version: u32,
    pub type_name: String,
    #[serde(with = "cs_crypto::cbor::bstr")]
    pub digest: Vec<u8>,
    /// Role → relations.
    pub roles: BTreeMap<String, Vec<String>>,
}

/// Result of a registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    /// Types newly registered (empty for an idempotent replay).
    pub registered: Vec<String>,
    /// The schema registry head after the registration: requirement for dependent reads [R11].
    pub requirement: Requirement,
}

/// The type registry over the authz pool.
#[derive(Debug, Clone)]
pub struct Registry {
    pool: DomainPool,
    cluster_id: Uuid,
}

/// Registered rows read inside the registration transaction.
struct Existing {
    views: BTreeMap<String, TypeView>,
    rows: BTreeMap<String, (TypeRegistered, Vec<u8>)>,
}

async fn load_existing(tx: &mut DomainTx) -> Result<Existing, DbError> {
    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        String,
        String,
        Uuid,
        i32,
        bool,
        Vec<String>,
        String,
        bool,
        bool,
        Option<i32>,
        String,
        String,
        i64,
        Vec<u8>,
    )> = sqlx::query_as(
        "SELECT t.type_name, t.owner_app, t.schema_id, t.schema_version, t.container, t.accepts, \
                t.content_binding, t.versioned, t.trashable, t.default_retention_days, t.visibility, \
                t.state, t.version, s.compiled \
         FROM resource_types t JOIN schemas s ON s.schema_id = t.schema_id AND s.version = t.schema_version",
    )
    .fetch_all(tx.conn())
    .await?;
    let mut views = BTreeMap::new();
    let mut out = BTreeMap::new();
    for r in rows {
        let schema: Schema = cs_crypto::cbor::from_canonical(&r.13, 1 << 16)
            .map_err(|e| DbError::Invalid(format!("stored schema: {e}")))?;
        let relations: Vec<String> = schema.relations.keys().cloned().collect();
        views.insert(
            r.0.clone(),
            TypeView {
                container: r.4,
                accepts: r.5.clone(),
                schema,
            },
        );
        out.insert(
            r.0.clone(),
            (
                TypeRegistered {
                    type_name: r.0,
                    owner_app: r.1,
                    schema_id: SchemaId::from_uuid(r.2)
                        .map_err(|e| DbError::Invalid(e.to_string()))?,
                    schema_version: u32::try_from(r.3).unwrap_or(0),
                    container: r.4,
                    accepts: r.5,
                    content_binding: r.6,
                    versioned: r.7,
                    trashable: r.8,
                    default_retention_days: r.9,
                    visibility: r.10,
                    state: r.11,
                    version: u64::try_from(r.12).unwrap_or(0),
                    relations,
                },
                r.13,
            ),
        );
    }
    Ok(Existing { views, rows: out })
}

/// Whether `t` equals the registered row and schema (idempotent replay).
fn same_as_registered(t: &TypeDef, compiled: &[u8], reg: &(TypeRegistered, Vec<u8>)) -> bool {
    let (r, c) = reg;
    // core.space's accepts grow through in_spaces registrations; compare the declared part.
    let accepts_ok = t.accepts.iter().all(|a| r.accepts.contains(a));
    r.owner_app == t.owner_app
        && r.container == t.container
        && accepts_ok
        && r.content_binding == t.content_binding.as_str()
        && r.versioned == t.versioned
        && r.trashable == t.trashable
        && r.default_retention_days == t.default_retention_days
        && r.visibility == t.visibility.as_str()
        && c.as_slice() == compiled
}

impl Registry {
    /// `cluster_id` is the authz domain's cluster ID (vector component of `schema_seq`).
    pub fn new(pool: DomainPool, cluster_id: Uuid) -> Self {
        Self { pool, cluster_id }
    }

    /// Register the core types (`core.tenant`, `core.space`). Idempotent.
    pub async fn register_core(&self) -> Result<Registration, Error> {
        self.register(core_schemas::core_types(), false).await
    }

    /// Register the dev fixture manifest [OP-1]. Refused unless `dev` is set (the `cs serve
    /// --dev` flag); the validator also rejects `devfixture.*` in any non-dev registration.
    pub async fn register_dev_fixtures(&self, dev: bool) -> Result<Registration, Error> {
        self.register(core_schemas::devfixture_types(), dev).await
    }

    /// Register a manifest (the M5 plugin path uses the same function).
    pub async fn register(&self, manifest: Vec<TypeDef>, dev: bool) -> Result<Registration, Error> {
        let cluster = self.cluster_id;
        self.pool
            .transaction(move |tx| {
                let manifest = manifest.clone();
                Box::pin(async move { register_tx(tx, manifest, dev, cluster).await })
            })
            .await
            .map_err(Error::from)
    }
}

async fn register_tx(
    tx: &mut DomainTx,
    manifest: Vec<TypeDef>,
    dev: bool,
    cluster: Uuid,
) -> Result<Registration, DbError> {
    // Serialize registrations on the registry head row (created on first use).
    sqlx::query(
        "INSERT INTO source_positions (tenant_id, source_domain, partition, applied_position, cluster_id) \
         VALUES ($1, 'authz', 0, 0, $2) ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::nil())
    .bind(cluster)
    .execute(tx.conn())
    .await?;
    let head: i64 = sqlx::query_scalar(
        "SELECT applied_position FROM source_positions \
         WHERE tenant_id = $1 AND source_domain = 'authz' AND partition = 0 FOR UPDATE",
    )
    .bind(Uuid::nil())
    .fetch_one(tx.conn())
    .await?;
    let existing = load_existing(tx).await?;
    // Split the manifest into replays (identical) and new types.
    let mut fresh = Vec::new();
    for t in &manifest {
        match existing.rows.get(&t.type_name) {
            None => fresh.push(t.clone()),
            Some(reg) => {
                let sp = format!("/types/{}/schema", t.type_name);
                let s = crate::schema::parse(&t.schema, &sp).map_err(app)?;
                let compiled = cs_crypto::cbor::to_canonical(&s)
                    .map_err(|e| DbError::Invalid(e.to_string()))?;
                if !same_as_registered(t, &compiled, reg) {
                    return Err(app(SchemaError {
                        pointer: format!("/types/{}", t.type_name),
                        detail: "type already registered with a different definition; schemas are immutable per version and a new version needs a migration plan (M5)".into(),
                    }));
                }
                if t.type_name.starts_with(crate::schema::DEVFIXTURE_PREFIX) && !dev {
                    return Err(app(SchemaError {
                        pointer: format!("/types/{}", t.type_name),
                        detail: "devfixture.* types are registered only in dev mode (OP-1)".into(),
                    }));
                }
            }
        }
    }
    let requirement = |pos: i64| -> Result<Requirement, DbError> {
        let v = ConsistencyVector::from_components([VectorComponent {
            cluster_id: cluster,
            domain_id: DomainId::Authz,
            partition: 0,
            position: u64::try_from(pos).unwrap_or(0),
        }])
        .map_err(|e| DbError::Invalid(e.to_string()))?;
        Ok(Requirement::new(v, Epoch::ZERO))
    };
    if fresh.is_empty() {
        return Ok(Registration {
            registered: Vec::new(),
            requirement: requirement(head)?,
        });
    }
    let (schemas, accepts_updates) =
        validate_manifest(&fresh, &existing.views, dev).map_err(app)?;
    let mut names = Vec::new();
    for (t, s) in fresh.iter().zip(schemas) {
        let schema_id = SchemaId::generate()?;
        let compiled =
            cs_crypto::cbor::to_canonical(&s).map_err(|e| DbError::Invalid(e.to_string()))?;
        let digest = blake3::hash(&compiled).as_bytes().to_vec();
        sqlx::query(
            "INSERT INTO schemas (schema_id, version, type_name, owner_app, source, compiled, digest) \
             VALUES ($1, 1, $2, $3, $4, $5, $6)",
        )
        .bind(schema_id.as_uuid())
        .bind(&t.type_name)
        .bind(&t.owner_app)
        .bind(&t.schema)
        .bind(&compiled)
        .bind(&digest)
        .execute(tx.conn())
        .await?;
        let mut roles = BTreeMap::new();
        for (role, rels) in &s.roles {
            sqlx::query(
                "INSERT INTO role_mappings (schema_id, version, role, relations) VALUES ($1, 1, $2, $3)",
            )
            .bind(schema_id.as_uuid())
            .bind(role.as_str())
            .bind(rels)
            .execute(tx.conn())
            .await?;
            roles.insert(role.as_str().to_owned(), rels.clone());
        }
        sqlx::query(
            "INSERT INTO resource_types (type_name, owner_app, schema_id, schema_version, container, accepts, \
               content_binding, versioned, trashable, default_retention_days, visibility, state, version) \
             VALUES ($1, $2, $3, 1, $4, $5, $6, $7, $8, $9, $10, 'active', 1)",
        )
        .bind(&t.type_name)
        .bind(&t.owner_app)
        .bind(schema_id.as_uuid())
        .bind(t.container)
        .bind(&t.accepts)
        .bind(t.content_binding.as_str())
        .bind(t.versioned)
        .bind(t.trashable)
        .bind(t.default_retention_days)
        .bind(t.visibility.as_str())
        .execute(tx.conn())
        .await?;
        Outbox::append(
            tx,
            NewEvent {
                tenant_id: None,
                event_type: "authz.schema.registered",
                event_version: 1,
                partition_key: *schema_id.as_uuid(),
                payload: &SchemaRegistered {
                    schema_id,
                    version: 1,
                    type_name: t.type_name.clone(),
                    digest,
                    roles,
                },
            },
        )
        .await?;
        Outbox::append(
            tx,
            NewEvent {
                tenant_id: None,
                event_type: "authz.type.registered",
                event_version: 1,
                partition_key: *schema_id.as_uuid(),
                payload: &TypeRegistered {
                    type_name: t.type_name.clone(),
                    owner_app: t.owner_app.clone(),
                    schema_id,
                    schema_version: 1,
                    container: t.container,
                    accepts: t.accepts.clone(),
                    content_binding: t.content_binding.as_str().to_owned(),
                    versioned: t.versioned,
                    trashable: t.trashable,
                    default_retention_days: t.default_retention_days,
                    visibility: t.visibility.as_str().to_owned(),
                    state: "active".to_owned(),
                    version: 1,
                    relations: s.relations.keys().cloned().collect(),
                },
            },
        )
        .await?;
        names.push(t.type_name.clone());
    }
    // core.space (or another registered container) accepting new in_spaces types.
    for (type_name, accepts) in accepts_updates {
        let Some((reg, _)) = existing.rows.get(&type_name) else {
            continue;
        };
        let n = sqlx::query(
            "UPDATE resource_types SET accepts = $2, version = version + 1, updated_at = now() \
             WHERE type_name = $1 AND version = $3",
        )
        .bind(&type_name)
        .bind(&accepts)
        .bind(i64::try_from(reg.version).unwrap_or(0))
        .execute(tx.conn())
        .await?
        .rows_affected();
        if n != 1 {
            // Lost a CAS race despite the head lock: retry the whole transaction.
            return Err(DbError::Invalid(format!(
                "{type_name} changed concurrently"
            )));
        }
        let mut ev = reg.clone();
        ev.accepts = accepts;
        ev.version += 1;
        Outbox::append(
            tx,
            NewEvent {
                tenant_id: None,
                event_type: "authz.type.registered",
                event_version: 1,
                partition_key: *ev.schema_id.as_uuid(),
                payload: &ev,
            },
        )
        .await?;
    }
    let new_head = head + 1;
    sqlx::query(
        "UPDATE source_positions SET applied_position = $2, updated_at = now() \
         WHERE tenant_id = $1 AND source_domain = 'authz' AND partition = 0",
    )
    .bind(Uuid::nil())
    .bind(new_head)
    .execute(tx.conn())
    .await?;
    Ok(Registration {
        registered: names,
        requirement: requirement(new_head)?,
    })
}

fn app(e: SchemaError) -> DbError {
    DbError::app(Error::from(e))
}

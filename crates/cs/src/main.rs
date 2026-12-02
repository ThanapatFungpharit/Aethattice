//! `cs` — single binary hosting every server role (spec §2.2, J.2; contract §6, §7 rev 2).
//!
//! - `cs serve --config <file>`: validates the whole configuration, refuses roles that are not
//!   implemented yet, and serves the enabled roles. It never migrates; `/readyz` reports a
//!   migration version mismatch as a failing barrier.
//! - `cs migrate --config <file>`: applies the migrations of every configured domain (J.4
//!   step 3). The only path that runs DDL.
//! - `cs init-kms --config <file>`: creates the local software KMS root key (J.4 step 1,
//!   single-node only).
//! - `cs check-config --config <file>`: validates and exits.
//! - `cs admin --config <file> <action>`: M1 tenant, user and group administration and the
//!   first-administrator setup link (M1 contract §0 `[R4]`). A standalone subcommand, not a
//!   server role: no listener, no `control` role. It connects only to the identity domain and
//!   runs each action as one identity-domain transaction that writes an outbox event.

use clap::{Parser, Subcommand};
use cs_api::{ApiState, DomainReachable, MigrationsCurrent, ReadinessBarrier};
use cs_common::config::{Config, KmsBackend, PolicyKey, Role};
use cs_common::id::{GroupId, TenantId, UserId};
use cs_common::vector::DomainId;
use cs_db::migrate::{MigrationSet, Migrator, common_migrations};
use cs_db::{DomainPool, RetryPolicy};
use cs_identity::admin::{AdminError, IdentityAdmin, Member, NewUser, UserKind};
use cs_kms::LocalSoftwareKms;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Roles implemented by this build. Every other role is refused, never run as a no-op.
const IMPLEMENTED_ROLES: &[Role] = &[Role::Api, Role::Worker];

#[derive(Parser, Debug)]
#[command(name = "cs", about = "Cloud System workspace platform", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run the roles enabled in the configuration.
    Serve {
        #[arg(long)]
        config: PathBuf,
        /// Development profile. Required by `[notifier] kind = "dev_log"`, which writes bearer
        /// secrets to stderr ([R7]). Never use in production.
        #[arg(long)]
        dev: bool,
    },
    /// Apply database migrations for every configured domain.
    Migrate {
        #[arg(long)]
        config: PathBuf,
    },
    /// Create the local software KMS root key (single-node deployments only).
    InitKms {
        #[arg(long)]
        config: PathBuf,
    },
    /// Validate a configuration file.
    CheckConfig {
        #[arg(long)]
        config: PathBuf,
        /// Check for the `cs serve --dev` profile ([R7]).
        #[arg(long)]
        dev: bool,
    },
    /// Identity administration (M1: CLI only; no HTTP admin API until M2).
    Admin {
        #[arg(long)]
        config: PathBuf,
        #[command(subcommand)]
        action: AdminCmd,
    },
}

#[derive(Subcommand, Debug)]
enum AdminCmd {
    /// Tenant administration.
    #[command(subcommand)]
    Tenant(TenantCmd),
    /// User administration.
    #[command(subcommand)]
    User(UserCmd),
    /// Group administration.
    #[command(subcommand)]
    Group(GroupCmd),
    /// Issue the one-time first-administrator setup link for an invited user (J.4 step 4).
    /// Prints the link token once; only its SHA-256 is stored.
    SetupLink {
        #[arg(long)]
        tenant: TenantId,
        #[arg(long)]
        user: UserId,
    },
    /// Administrator-assisted account recovery (M1 contract §4, rev 10).
    #[command(subcommand)]
    Recovery(RecoveryCmd),
    /// Grant `admin` on the tenant's `core.tenant` resource to a user (M2 contract §11.1:
    /// recovery from lost admins). One resources-domain transaction with an outbox event; the
    /// tenant resource must exist (the worker creates it).
    GrantTenantAdmin {
        #[arg(long)]
        tenant: TenantId,
        #[arg(long)]
        user: UserId,
    },
}

#[derive(Subcommand, Debug)]
enum RecoveryCmd {
    /// Create an email-method recovery request under the waiting period. Prints the recovery
    /// link token once (only its SHA-256 is stored); hand it to the user over a verified
    /// channel. Recovery restores sign-in only, never vault keys.
    Start {
        #[arg(long)]
        tenant: TenantId,
        #[arg(long)]
        user: UserId,
    },
}

#[derive(Subcommand, Debug)]
enum TenantCmd {
    /// Create an active tenant.
    Create {
        #[arg(long)]
        name: String,
    },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum KindArg {
    Member,
    Guest,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum MemberKindArg {
    User,
    Group,
}

#[derive(Subcommand, Debug)]
enum UserCmd {
    /// Set the user's email address (rev 11); `--verified` marks it verified, which the email
    /// recovery method requires.
    SetEmail {
        #[arg(long)]
        tenant: TenantId,
        #[arg(long)]
        user: UserId,
        #[arg(long)]
        email: String,
        #[arg(long)]
        verified: bool,
    },
    /// Create an invited user.
    Create {
        #[arg(long)]
        tenant: TenantId,
        #[arg(long)]
        login: String,
        #[arg(long, value_enum, default_value = "member")]
        kind: KindArg,
        #[arg(long)]
        display_name: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum GroupCmd {
    /// Create an empty group.
    Create {
        #[arg(long)]
        tenant: TenantId,
        #[arg(long)]
        name: String,
    },
    /// Add a direct member (cycles and limit breaches are rejected).
    AddMember {
        #[arg(long)]
        tenant: TenantId,
        #[arg(long)]
        group: GroupId,
        #[arg(long)]
        member: Uuid,
        #[arg(long, value_enum)]
        kind: MemberKindArg,
        /// Expected current membership_version (compare-and-set).
        #[arg(long)]
        expected_version: Option<i64>,
    },
    /// Remove a direct member.
    RemoveMember {
        #[arg(long)]
        tenant: TenantId,
        #[arg(long)]
        group: GroupId,
        #[arg(long)]
        member: Uuid,
        #[arg(long, value_enum)]
        kind: MemberKindArg,
        /// Expected current membership_version (compare-and-set).
        #[arg(long)]
        expected_version: Option<i64>,
    },
}

/// The migration set this binary expects for a domain.
fn migration_set(domain: &DomainId) -> Result<MigrationSet, String> {
    let common = common_migrations().map_err(|e| e.to_string())?;
    match domain {
        DomainId::Operations => common
            .merge(cs_ops::migrations().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string()),
        DomainId::Identity => common
            .merge(cs_identity::migrations().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string()),
        DomainId::Resources => common
            .merge(cs_resources::migrations().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string()),
        DomainId::Authz => common
            .merge(cs_authz::migrations().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string()),
        _ => Ok(common),
    }
}

fn load(path: &Path) -> Result<Config, String> {
    Config::load(path).map_err(|e| format!("cs: {e}"))
}

fn check_roles(cfg: &Config) -> Result<(), String> {
    let refused: Vec<String> = cfg
        .roles
        .iter()
        .filter(|r| !IMPLEMENTED_ROLES.contains(r))
        .map(|r| r.to_string())
        .collect();
    if refused.is_empty() {
        return Ok(());
    }
    Err(format!(
        "cs: refusing to start: role(s) {} are not implemented in this build (implemented: {}). \
         Remove them from [node].roles; they are never started as no-ops.",
        refused.join(", "),
        IMPLEMENTED_ROLES
            .iter()
            .map(|r| r.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

fn pools(cfg: &Config) -> Result<Vec<DomainPool>, String> {
    let retry = RetryPolicy::from_policy(&cfg.policy);
    let migration_retry = RetryPolicy::migrations_from_policy(&cfg.policy);
    cfg.domains
        .iter()
        .map(|(d, dc)| {
            DomainPool::connect_lazy(d.clone(), dc, retry)
                .map(|p| p.with_migration_retry(migration_retry))
                .map_err(|e| format!("cs: {e}"))
        })
        .collect()
}

fn open_kms(cfg: &Config) -> Result<Option<LocalSoftwareKms>, String> {
    let Some(k) = &cfg.kms else { return Ok(None) };
    match k.backend {
        KmsBackend::LocalSoftware => {
            if !k.root_key_path.exists() {
                return Err(format!(
                    "cs: KMS root key {} does not exist; run `cs init-kms --config <file>` first",
                    k.root_key_path.display()
                ));
            }
            LocalSoftwareKms::open(&k.root_key_path, k.keystore_path.as_deref())
                .map(Some)
                .map_err(|e| format!("cs: KMS: {e}"))
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
}

/// Profile-dependent checks shared by `serve` and `check-config` (M1 contract §4 rev 13, [R7]).
fn check_profile(cfg: &Config, dev: bool) -> Result<(), String> {
    cfg.check_profile(dev).map_err(|e| format!("cs: {e}"))?;
    let domain = cfg
        .api
        .as_ref()
        .map(|a| a.deployment_domain.as_str())
        .unwrap_or("");
    cs_identity::notify::validate_config(cfg.notifier.as_ref(), domain, dev)
        .map_err(|e| format!("cs: invalid [notifier]: {}", admin_error(&e)))
}

async fn serve(path: &Path, dev: bool) -> Result<(), String> {
    let cfg = load(path)?;
    check_roles(&cfg)?;
    check_profile(&cfg, dev)?;
    let telemetry = cs_common::telemetry::init(&cfg.telemetry).map_err(|e| format!("cs: {e}"))?;
    let kms = open_kms(&cfg)?.map(Arc::new);
    let api = cfg.api.clone().ok_or(
        "cs: the api and worker roles need an [api] section (admin listener, deployment domain)",
    )?;
    let mut barriers: Vec<Arc<dyn ReadinessBarrier>> = Vec::new();
    let mut identity_pool = None;
    let mut by_domain = std::collections::BTreeMap::new();
    for pool in pools(&cfg)? {
        if pool.domain() == &DomainId::Identity {
            identity_pool = Some(pool.clone());
        }
        by_domain.insert(pool.domain().clone(), pool.clone());
        barriers.push(Arc::new(DomainReachable(pool.clone())));
        let set = migration_set(pool.domain())?;
        barriers.push(Arc::new(MigrationsCurrent { pool, set }));
    }
    let (tx, rx) = tokio::sync::watch::channel(false);
    let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let authz_pools = match (
        by_domain.get(&DomainId::Authz),
        by_domain.get(&DomainId::Resources),
        by_domain.get(&DomainId::Identity),
    ) {
        (Some(a), Some(r), Some(i)) => Some((a.clone(), r.clone(), i.clone())),
        _ => None,
    };
    let iss = format!("https://{}", api.deployment_domain);
    if cfg.roles.contains(&Role::Worker) {
        let (Some((az, rs, id)), Some(kms)) = (authz_pools.clone(), kms.clone()) else {
            return Err("cs: the worker role needs [domains.authz], [domains.resources], [domains.identity] and [kms]".into());
        };
        tasks.push(
            start_authz_worker(
                &cfg,
                az.clone(),
                rs.clone(),
                id.clone(),
                kms,
                &iss,
                dev,
                rx.clone(),
            )
            .await?,
        );
        let Some(ops) = by_domain.get(&DomainId::Operations).cloned() else {
            return Err("cs: the worker role needs [domains.operations] (creation sagas)".into());
        };
        tasks.extend(start_resources_worker(
            &cfg,
            &api.deployment_domain,
            dev,
            rs,
            id,
            az,
            ops,
            rx.clone(),
        )?);
    }
    let mut gate_ext = None;
    if cfg.roles.contains(&Role::Api)
        && let (Some((az, rs, id)), Some(kms)) = (authz_pools.clone(), kms.clone())
    {
        let (gate, task) = start_authz_api(
            &cfg,
            az.clone(),
            rs.clone(),
            id,
            kms.clone(),
            &iss,
            dev,
            rx.clone(),
        )
        .await?;
        let rg: Arc<dyn cs_api::RevocationGate> = Arc::new(ConsumerGate(gate.consumer().clone()));
        barriers.push(Arc::new(cs_api::RevocationBarrier(rg.clone())));
        barriers.push(Arc::new(cs_api::ProjectionBarrier {
            authz: az.clone(),
            gate: rg.clone(),
        }));
        tasks.push(task);
        gate_ext = Some((gate, rg, az, rs, kms));
    } else if cfg.roles.contains(&Role::Api) {
        tracing::warn!(
            "authorization disabled: it needs [domains.authz], [domains.resources], [domains.identity] and [kms]"
        );
    }
    let state = ApiState::new(
        &api.deployment_domain,
        barriers,
        Duration::from_millis(api.readiness_timeout_ms),
    );
    let max_body = usize::try_from(api.max_body_bytes).unwrap_or(usize::MAX);
    // Identity routes (M1 contract §2, §3) need the identity domain and a KMS.
    let mut routes = cs_api::public_routes();
    match (identity_pool, kms) {
        (Some(pool), Some(kms)) => {
            let pool_identity = pool.clone();
            let auth = cs_identity::auth::AuthService::new(
                pool,
                kms,
                &api.deployment_domain,
                cs_identity::session::SessionPolicy::from_policy(&cfg.policy),
            );
            // DPoP replay store (M1 contract §3 [R6], rev 14): dpop_jti only; Valkey serves
            // rate limits alone.
            // Rate limits (M1 contract §5, rev 11): Valkey counters, local buckets at limit/N
            // ([cluster] node_count) when Valkey is unavailable; never unlimited.
            let limits = cs_identity::ratelimit::RateLimits::from_policy(
                &cfg.policy,
                cfg.cluster.node_count,
            );
            let limiter = cs_identity::ratelimit::RateLimiter::new(
                limits,
                cfg.valkey.as_ref().map(|v| v.url.expose_secret().as_str()),
            )
            .map_err(|e| format!("cs: invalid valkey.url: {e}"))?;
            let auth = auth.with_rate_limiter(limiter);
            // Recovery-link delivery (M1 contract §4 rev 13): best effort, bounded queue.
            if dev {
                tracing::warn!("cs serve --dev: development profile, not for production");
            }
            if cfg.notifier.is_none() {
                tracing::warn!(
                    "[notifier] not configured: email recovery cannot deliver links (recovery/start still answers 202)"
                );
            }
            let notifier = cs_identity::notify::from_config(
                cfg.notifier.as_ref(),
                &api.deployment_domain,
                dev,
            )
            .map_err(|e| format!("cs: invalid [notifier]: {}", admin_error(&e)))?;
            let auth = auth.with_notifier(notifier.clone());
            // M1 rev 17: access tokens carry `av` when the authz domain is configured.
            let auth = Arc::new(match &gate_ext {
                Some((_, _, az, _, _)) => {
                    auth.with_epochs(Arc::new(cs_resources_http::AuthzEpochSource(az.clone())))
                }
                None => auth,
            });
            routes = routes.merge(cs_identity::http::routes(auth.clone()));
            // M2 resource routes (contract §5, §7.4): need the authz gate and the operations
            // domain (creation sagas).
            match (&gate_ext, by_domain.get(&DomainId::Operations)) {
                (Some((gate, rg, az, rs, kms)), Some(ops)) => {
                    let api = build_resources_api(
                        &cfg,
                        gate.clone(),
                        auth,
                        pool_identity.clone(),
                        notifier,
                        az.clone(),
                        rs.clone(),
                        ops.clone(),
                        kms.clone(),
                        &iss,
                        dev,
                    )
                    .await?;
                    routes = routes.merge(cs_resources_http::routes(Arc::new(api), rg.clone()));
                }
                _ => tracing::warn!(
                    "resource routes disabled: they need the authz gate and [domains.operations]"
                ),
            }
        }
        _ => tracing::warn!(
            "identity routes disabled: they need [domains.identity] and a [kms] section"
        ),
    }
    // The authz gate is available to every route as an axum extension; later slices wrap their
    // protected routers with `cs_api::protected` and call `AuthzGate::check`.
    if let Some((g, ..)) = gate_ext {
        routes = routes.layer(axum::Extension(g));
    }
    let roles: Vec<&str> = cfg.roles.iter().map(|r| r.as_str()).collect();
    let admin = tokio::net::TcpListener::bind(api.admin_listen)
        .await
        .map_err(|e| format!("cs: cannot bind api.admin_listen {}: {e}", api.admin_listen))?;
    tracing::info!(
        node_id = %cfg.node_id,
        listen = %api.listen,
        admin_listen = %api.admin_listen,
        revocation_staleness_ms = cfg.policy.get(PolicyKey::RevocationStalenessMs),
        "cs serving roles: {}",
        roles.join(", ")
    );
    let mut servers = Vec::new();
    if cfg.roles.contains(&Role::Api) {
        let public = tokio::net::TcpListener::bind(api.listen)
            .await
            .map_err(|e| format!("cs: cannot bind api.listen {}: {e}", api.listen))?;
        let mut rx1 = rx.clone();
        servers.push(tokio::spawn(cs_api::serve(
            public,
            cs_api::with_middleware(routes, state.clone(), max_body),
            async move {
                let _ = rx1.wait_for(|v| *v).await;
            },
        )));
    }
    let mut rx2 = rx.clone();
    servers.push(tokio::spawn(cs_api::serve(
        admin,
        cs_api::admin_router(state, telemetry.metrics_handle()),
        async move {
            let _ = rx2.wait_for(|v| *v).await;
        },
    )));
    shutdown_signal().await;
    tracing::info!("shutting down");
    let _ = tx.send(true);
    for t in servers {
        match t.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(format!("cs: server error: {e}")),
            Err(e) => return Err(format!("cs: server task failed: {e}")),
        }
    }
    for t in tasks {
        let _ = t.await;
    }
    Ok(())
}

/// The configured cluster ID of a domain (M2 contract rev 10); the labelled dev default only
/// under `--dev`.
fn cluster(cfg: &Config, d: &DomainId, dev: bool) -> Result<Uuid, String> {
    let (id, dev_default) = cfg.cluster_id(d, dev).map_err(|e| format!("cs: {e}"))?;
    if dev_default {
        tracing::warn!(domain = %d, cluster_id = %id, "using the development cluster ID (--dev only)");
    }
    Ok(id)
}

/// Adapter: the authz consumer as the `cs-api` revocation gate.
struct ConsumerGate(Arc<cs_authz::consumer::RevocationConsumer>);

impl cs_api::RevocationGate for ConsumerGate {
    fn ensure_fresh(&self) -> Result<(), cs_common::Error> {
        self.0.ensure_fresh()
    }
    fn heartbeat_observed(&self) -> bool {
        self.0.heartbeat_observed()
    }
}

fn ms(cfg: &Config, k: PolicyKey) -> Duration {
    Duration::from_millis(u64::try_from(cfg.policy.get(k)).unwrap_or(0))
}

/// Worker role, authz tasks (M2 contract §16): register the core types (and the dev fixtures
/// with `--dev`, [OP-1]), load the in-memory feed key, run projector, heartbeat publisher and
/// reconciler.
#[allow(clippy::too_many_arguments)]
async fn start_authz_worker(
    cfg: &Config,
    authz: DomainPool,
    resources: DomainPool,
    identity: DomainPool,
    kms: Arc<LocalSoftwareKms>,
    iss: &str,
    dev: bool,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let e = |e: cs_common::Error| format!("cs: authz worker: {}", admin_error(&e));
    let reg =
        cs_authz::registry::Registry::new(authz.clone(), cluster(cfg, &DomainId::Authz, dev)?);
    reg.register_core().await.map_err(e)?;
    if dev {
        reg.register_dev_fixtures(true).await.map_err(e)?;
    }
    let signer = cs_authz::signing::load_feed_signer(&authz, kms.as_ref())
        .await
        .map_err(e)?;
    let limits = cs_authz::projector::ClosureLimits {
        max_depth: usize::try_from(cfg.policy.get(PolicyKey::GroupMaxDepth)).unwrap_or(32),
        max_closure: usize::try_from(cfg.policy.get(PolicyKey::GroupMaxClosure)).unwrap_or(10_000),
    };
    let projector = cs_authz::projector::Projector::new(
        authz.clone(),
        resources,
        identity,
        cs_authz::projector::SourceClusters {
            resources: cluster(cfg, &DomainId::Resources, dev)?,
            identity: cluster(cfg, &DomainId::Identity, dev)?,
        },
        signer.clone(),
        cs_authz::projector::ProjectorConfig {
            limits,
            ..Default::default()
        },
    )
    .map_err(e)?;
    let publisher = cs_authz::heartbeat::Publisher::new(authz, signer, iss).map_err(e)?;
    let intervals = cs_authz::worker::WorkerIntervals {
        heartbeat: ms(cfg, PolicyKey::HeartbeatIntervalMs),
        ..Default::default()
    };
    Ok(tokio::spawn(cs_authz::worker::run(
        projector, publisher, intervals, shutdown,
    )))
}

/// API role, authz side: revocation consumer, decision caches, source heads and the ADS.
#[allow(clippy::too_many_arguments)]
async fn start_authz_api(
    cfg: &Config,
    authz: DomainPool,
    resources: DomainPool,
    identity: DomainPool,
    kms: Arc<LocalSoftwareKms>,
    iss: &str,
    dev: bool,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(cs_authz::gate::AuthzGate, tokio::task::JoinHandle<()>), String> {
    use cs_kms::Kms as _;
    let e = |e: cs_common::Error| format!("cs: authz: {}", admin_error(&e));
    let consumer = Arc::new(cs_authz::consumer::RevocationConsumer::new(
        authz.clone(),
        cs_authz::consumer::ConsumerConfig {
            staleness: ms(cfg, PolicyKey::RevocationStalenessMs),
            poll: ms(cfg, PolicyKey::RevocationPollIntervalMs),
        },
    ));
    let policy = cs_authz::policy::AuthzPolicy::from_policy(&cfg.policy);
    let valkey = match &cfg.valkey {
        Some(v) => Some(
            cs_authz::cache::ValkeyTier::new(v.url.expose_secret())
                .map_err(|_| "cs: invalid valkey.url".to_owned())?,
        ),
        None => None,
    };
    let cache = cs_authz::cache::DecisionCache::new(
        consumer.clone(),
        valkey,
        10_000,
        policy.decision_cache_ttl_s,
    );
    let heads = Arc::new(cs_authz::heads::OutboxSourceHeads::new(
        resources,
        identity,
        cluster(cfg, &DomainId::Resources, dev)?,
        cluster(cfg, &DomainId::Identity, dev)?,
    ));
    // Consistency-context signing key (KMS-held, signed outside transactions).
    let key = match kms.current("consistency-context").await {
        Ok(k) => k,
        Err(_) => kms
            .generate_key("consistency-context", cs_kms::KeyPurpose::Signing)
            .await
            .map_err(|err| format!("cs: KMS consistency-context key: {err}"))?,
    };
    let issuer = cs_authz::tokens::ContextIssuer {
        iss: iss.to_owned(),
        signer: cs_authz::tokens::ArtifactSigner {
            key_id: key,
            signer: kms,
        },
    };
    let ads = cs_authz::ads::Ads::new(authz, policy, heads, issuer).map_err(e)?;
    let gate = cs_authz::gate::AuthzGate::new(ads, consumer.clone(), cache);
    Ok((gate, tokio::spawn(consumer.run(shutdown))))
}

/// The creation-saga executor over the operations and resources domains.
fn resources_executor(
    ops: DomainPool,
    resources: DomainPool,
    identity: DomainPool,
    svc: &cs_resources::ResourceService,
    guest_saga: Arc<cs_resources_http::GuestShareSaga>,
) -> Result<cs_ops::saga::SagaExecutor, String> {
    let mut pools = std::collections::BTreeMap::new();
    pools.insert(DomainId::Resources, resources);
    pools.insert(DomainId::Identity, identity);
    let mut e = cs_ops::saga::SagaExecutor::new(ops, pools);
    e.register(Arc::new(cs_resources::CreationSaga::with_router(
        *svc.policy(),
        svc.router().clone(),
    )))
    .map_err(|e| format!("cs: creation saga: {e}"))?;
    // M2 §8.2: the guest-share saga (identity guest → resources share → invitation).
    e.register(guest_saga)
        .map_err(|e| format!("cs: guest-share saga: {e}"))?;
    Ok(e)
}

/// Worker role, resources tasks (M2 contract §11, §16): the resources worker (type mirror,
/// tenant resources, personal spaces, first-admin tuples, snapshot backfill), the saga
/// reconciler and the trash-retention purge. Each is safe with N concurrent workers.
#[allow(clippy::too_many_arguments)]
fn start_resources_worker(
    cfg: &Config,
    domain: &str,
    dev: bool,
    resources: DomainPool,
    identity: DomainPool,
    authz: DomainPool,
    ops: DomainPool,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<Vec<tokio::task::JoinHandle<()>>, String> {
    let svc = cs_resources::ResourceService::new(
        resources.clone(),
        cs_resources::ResourcesPolicy::from_policy(&cfg.policy),
    )
    .map_err(|e| format!("cs: resources policy: {e}"))?;
    // The worker's saga reconciler sends the invitations of the steps it completes through
    // its own notifier (same [notifier] configuration, TL ruling rev 14).
    let notifier = cs_identity::notify::from_config(cfg.notifier.as_ref(), domain, dev)
        .map_err(|e| format!("cs: invalid [notifier]: {}", admin_error(&e)))?;
    let guest_saga = Arc::new(cs_resources_http::GuestShareSaga::new(
        svc.router().clone(),
        svc.policy().journal_shards,
        cs_identity::invitations::Invitations::new(
            identity.clone(),
            cfg.policy.get(PolicyKey::SetupLinkLifetimeSecs),
        ),
        notifier,
    ));
    let exec = Arc::new(resources_executor(
        ops,
        resources,
        identity.clone(),
        &svc,
        guest_saga,
    )?);
    let worker = cs_resources::worker::ResourcesWorker::new(
        svc.clone(),
        exec.clone(),
        identity.clone(),
        authz,
    );
    let mut tasks = vec![tokio::spawn(
        worker.run(Duration::from_millis(250), shutdown.clone()),
    )];
    let rec = cs_ops::saga::Reconciler::new(exec);
    let mut s1 = shutdown.clone();
    tasks.push(tokio::spawn(async move {
        rec.run(Duration::from_secs(5), async move {
            let _ = s1.wait_for(|v| *v).await;
        })
        .await;
    }));
    // Share / link expiry (§8.1) and the invited-guest GC (§8.2 [R14]).
    let invitations = cs_identity::invitations::Invitations::new(
        identity.clone(),
        cfg.policy.get(PolicyKey::SetupLinkLifetimeSecs),
    );
    let policies = cs_identity::tenant_policy::PolicyStore::new(identity);
    let (svc3, mut s3) = (svc.clone(), shutdown.clone());
    tasks.push(tokio::spawn(async move {
        loop {
            if let Err(e) = svc3.expire_due(100).await {
                tracing::warn!(error = %e, "share expiry pass failed");
            }
            if let Err(e) =
                cs_resources_http::gc_invited_guests(&invitations, &policies, &svc3, 100).await
            {
                tracing::warn!(code = %e.code(), "invited-guest GC pass failed");
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                _ = s3.wait_for(|v| *v) => return,
            }
        }
    }));
    let mut s2 = shutdown;
    tasks.push(tokio::spawn(async move {
        loop {
            if let Err(e) = svc.purge_due(100).await {
                tracing::warn!(error = %e, "trash-retention purge pass failed");
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                _ = s2.wait_for(|v| *v) => return,
            }
        }
    }));
    Ok(tasks)
}

/// The `/api/v2` resource API (slice B4a): gate, services, consistency-context signing and
/// verification, the in-memory `listing-cursor` key.
#[allow(clippy::too_many_arguments)]
async fn build_resources_api(
    cfg: &Config,
    gate: cs_authz::gate::AuthzGate,
    auth: Arc<cs_identity::auth::AuthService>,
    identity: DomainPool,
    notifier: Arc<dyn cs_identity::notify::Notifier>,
    authz: DomainPool,
    resources: DomainPool,
    ops: DomainPool,
    kms: Arc<LocalSoftwareKms>,
    iss: &str,
    dev: bool,
) -> Result<cs_resources_http::ResourcesApi, String> {
    use cs_kms::Kms as _;
    let e = |e: cs_common::Error| format!("cs: resource API: {}", admin_error(&e));
    let svc = cs_resources::ResourceService::new(
        resources.clone(),
        cs_resources::ResourcesPolicy::from_policy(&cfg.policy),
    )
    .map_err(|e| format!("cs: resources policy: {e}"))?;
    let lifetime = cfg.policy.get(PolicyKey::SetupLinkLifetimeSecs);
    let guest_saga = Arc::new(cs_resources_http::GuestShareSaga::new(
        svc.router().clone(),
        svc.policy().journal_shards,
        cs_identity::invitations::Invitations::new(identity.clone(), lifetime),
        notifier.clone(),
    ));
    let exec = Arc::new(resources_executor(
        ops,
        resources,
        identity.clone(),
        &svc,
        guest_saga.clone(),
    )?);
    // Link-resolve rate limits (§8.3 [R22]): Valkey counters, local limit/N fallback.
    let link_limiter = cs_identity::ratelimit::RateLimiter::new(
        cs_identity::ratelimit::RateLimits::from_policy(&cfg.policy, cfg.cluster.node_count),
        cfg.valkey.as_ref().map(|v| v.url.expose_secret().as_str()),
    )
    .map_err(|e| format!("cs: invalid valkey.url: {}", admin_error(&e.into_inner())))?;
    let sharing = cs_resources_http::SharingParts {
        admin: cs_identity::admin::IdentityAdmin::with_policy(identity.clone(), &cfg.policy)
            .map_err(|e| admin_error(&e.into_inner()))?,
        policies: cs_identity::tenant_policy::PolicyStore::new(identity.clone()),
        invitations: cs_identity::invitations::Invitations::new(identity, lifetime),
        notifier,
        links: cs_identity::link_token::LinkTokens::new(kms.clone(), domain_of(iss)),
        link_limiter: Arc::new(link_limiter),
        identity_cluster: cluster(cfg, &DomainId::Identity, dev)?,
        argon2_concurrency: usize::try_from(
            cfg.policy.get(PolicyKey::LinkPasswordVerificationsPerNode),
        )
        .unwrap_or(4),
        link_resolve_per_link_per_min: cfg.policy.get(PolicyKey::LinkResolvePerLinkPerMin),
        link_resolve_per_source_per_min: cfg.policy.get(PolicyKey::LinkResolvePerSourcePerMin),
        argon2_params: cs_resources_http::LinkPasswordParams::default(),
        guest_saga,
    };
    let key = kms
        .current(cs_resources_http::CONTEXT_KEY_NAME)
        .await
        .map_err(|err| format!("cs: KMS consistency-context key: {err}"))?;
    let signer = cs_authz::tokens::ArtifactSigner {
        key_id: key,
        signer: kms.clone(),
    };
    let issuer = cs_authz::tokens::ContextIssuer {
        iss: iss.to_owned(),
        signer: signer.clone(),
    };
    let cursor_keys =
        cs_authz::secrets::load(&authz, kms.as_ref(), cs_authz::secrets::LISTING_CURSOR_KEY)
            .await
            .map_err(e)?;
    cs_resources_http::ResourcesApi::new(cs_resources_http::ResourcesApiParts {
        auth,
        gate,
        svc,
        exec,
        handles: cs_authz::handles::HandleStore::new(authz, signer),
        resolver: Arc::new(cs_resources_http::ContextKeyResolver {
            inner: kms,
            key_name: cs_resources_http::CONTEXT_KEY_NAME.to_owned(),
        }),
        issuer: Arc::new(issuer),
        cursor_keys,
        aud: iss.to_owned(),
        resources_cluster: cluster(cfg, &DomainId::Resources, dev)?,
        idempotency_retention_hours: cfg.policy.get(PolicyKey::IdempotencyRetentionHours),
        sharing,
    })
    .map_err(e)
}

/// `https://<domain>` → `<domain>`.
fn domain_of(iss: &str) -> &str {
    iss.strip_prefix("https://").unwrap_or(iss)
}

async fn migrate(path: &Path) -> Result<(), String> {
    let cfg = load(path)?;
    if cfg.domains.is_empty() {
        return Err("cs: no [domains.*] configured".into());
    }
    for pool in pools(&cfg)? {
        let set = migration_set(pool.domain())?;
        let r = Migrator::run(&pool, &set)
            .await
            .map_err(|e| format!("cs: migrating domain {}: {e}", pool.domain()))?;
        println!(
            "domain {}: applied {:?}, already applied {:?}, now at version {}",
            pool.domain(),
            r.applied,
            r.already_applied,
            set.expected_version()
        );
        pool.close().await;
    }
    Ok(())
}

/// Render an Appendix D error for the operator (code, detail, field errors; never the cause's
/// secrets: causes are driver errors, which carry no bearer material here).
fn admin_error(e: &cs_common::Error) -> String {
    let mut s = format!("cs admin: {}", e.code());
    if let Some(d) = e.detail() {
        s.push_str(&format!(": {d}"));
    }
    for f in e.field_errors() {
        s.push_str(&format!(" [{}]", f.code));
    }
    if let Some(c) = e.cause() {
        s.push_str(&format!(" (cause: {c})"));
    }
    s
}

fn member_of(member: Uuid, kind: MemberKindArg) -> Result<Member, String> {
    let bad = |e: cs_common::id::IdError| format!("cs admin: invalid --member: {e}");
    Ok(match kind {
        MemberKindArg::User => Member::User(UserId::from_uuid(member).map_err(bad)?),
        MemberKindArg::Group => Member::Group(GroupId::from_uuid(member).map_err(bad)?),
    })
}

/// `cs admin grant-tenant-admin`: resources domain only.
async fn grant_tenant_admin(cfg: &Config, tenant: TenantId, user: UserId) -> Result<(), String> {
    let dc = cfg
        .domains
        .get(&DomainId::Resources)
        .ok_or("cs admin: no [domains.resources] configured")?;
    let pool = DomainPool::connect_lazy(
        DomainId::Resources,
        dc,
        RetryPolicy::from_policy(&cfg.policy),
    )
    .map_err(|e| format!("cs admin: {e}"))?;
    let res = async {
        let set = migration_set(&DomainId::Resources)?;
        let status = Migrator::status(&pool, &set)
            .await
            .map_err(|e| format!("cs admin: resources domain: {e}"))?;
        if !status.is_current() {
            return Err(format!(
                "cs admin: resources domain migrations pending {:?}; run `cs migrate --config <file>` first",
                status.pending
            ));
        }
        let svc = cs_resources::ResourceService::new(
            pool.clone(),
            cs_resources::ResourcesPolicy::from_policy(&cfg.policy),
        )
        .map_err(|e| format!("cs admin: {e}"))?;
        let actor = cs_common::id::PrincipalId::from_uuid(user.into_uuid())
            .map_err(|e| format!("cs admin: {e}"))?;
        let r = svc
            .grant_tenant_admin(tenant, user, actor)
            .await
            .map_err(|e| admin_error(&cs_common::Error::from(e)))?;
        match r {
            Some(rc) => println!(
                "granted admin tenant_id={tenant} user_id={user} acl_version={}",
                rc.resource.acl_version
            ),
            None => println!("already admin tenant_id={tenant} user_id={user}"),
        }
        Ok(())
    }
    .await;
    pool.close().await;
    res
}

async fn admin(path: &Path, action: AdminCmd) -> Result<(), String> {
    let cfg = load(path)?;
    if let AdminCmd::GrantTenantAdmin { tenant, user } = action {
        return grant_tenant_admin(&cfg, tenant, user).await;
    }
    let dc = cfg
        .domains
        .get(&DomainId::Identity)
        .ok_or("cs admin: no [domains.identity] configured")?;
    let pool = DomainPool::connect_lazy(
        DomainId::Identity,
        dc,
        RetryPolicy::from_policy(&cfg.policy),
    )
    .map_err(|e| format!("cs admin: {e}"))?;
    let res = admin_run(&pool, &cfg.policy, action).await;
    pool.close().await;
    res
}

async fn admin_run(
    pool: &DomainPool,
    policy: &cs_common::config::Policy,
    action: AdminCmd,
) -> Result<(), String> {
    // Refuse to write into a schema this binary does not match (J.4 step 3 runs first).
    let set = migration_set(&DomainId::Identity)?;
    let status = Migrator::status(pool, &set)
        .await
        .map_err(|e| format!("cs admin: identity domain: {e}"))?;
    if !status.is_current() {
        return Err(format!(
            "cs admin: identity domain migrations pending {:?}; run `cs migrate --config <file>` first",
            status.pending
        ));
    }
    let a = IdentityAdmin::with_policy(pool.clone(), policy).map_err(|e| admin_error(&e))?;
    let err = |e: AdminError| admin_error(&e);
    match action {
        AdminCmd::Tenant(TenantCmd::Create { name }) => {
            let t = a.create_tenant(&name).await.map_err(err)?;
            println!("tenant_id={}", t.tenant_id);
        }
        AdminCmd::User(UserCmd::SetEmail {
            tenant,
            user,
            email,
            verified,
        }) => {
            a.set_email(tenant, user, &email, verified)
                .await
                .map_err(err)?;
            println!("user_id={user} email_verified={verified}");
        }
        AdminCmd::Recovery(RecoveryCmd::Start { tenant, user }) => {
            let link = a.start_recovery(tenant, user).await.map_err(err)?;
            println!("recovery_link_token={}", link.expose_secret());
        }
        AdminCmd::User(UserCmd::Create {
            tenant,
            login,
            kind,
            display_name,
        }) => {
            let kind = match kind {
                KindArg::Member => UserKind::Member,
                KindArg::Guest => UserKind::Guest,
            };
            let u = a
                .create_user(
                    tenant,
                    NewUser {
                        login,
                        kind,
                        display_name,
                    },
                )
                .await
                .map_err(err)?;
            println!(
                "user_id={}\nlogin={}\nstatus={}",
                u.user_id,
                u.login,
                u.status.as_str()
            );
        }
        AdminCmd::Group(GroupCmd::Create { tenant, name }) => {
            let g = a.create_group(tenant, &name).await.map_err(err)?;
            println!(
                "group_id={}\nmembership_version={}",
                g.group_id, g.membership_version
            );
        }
        AdminCmd::Group(GroupCmd::AddMember {
            tenant,
            group,
            member,
            kind,
            expected_version,
        }) => {
            let c = a
                .add_member(tenant, group, member_of(member, kind)?, expected_version)
                .await
                .map_err(err)?;
            println!("membership_version={}", c.membership_version);
        }
        AdminCmd::Group(GroupCmd::RemoveMember {
            tenant,
            group,
            member,
            kind,
            expected_version,
        }) => {
            let c = a
                .remove_member(tenant, group, member_of(member, kind)?, expected_version)
                .await
                .map_err(err)?;
            println!("membership_version={}", c.membership_version);
        }
        AdminCmd::GrantTenantAdmin { .. } => {
            return Err("cs admin: grant-tenant-admin runs against the resources domain".into());
        }
        AdminCmd::SetupLink { tenant, user } => {
            let l = a.issue_setup_link(tenant, user).await.map_err(err)?;
            // The token is a bearer secret: printed once to stdout for the operator, never
            // logged.
            println!(
                "setup_token={}\nexpires_at={}\nrevoked_previous={}",
                l.token.expose_secret(),
                l.expires_at,
                l.revoked_previous
            );
        }
    }
    Ok(())
}

fn init_kms(path: &Path) -> Result<(), String> {
    let cfg = load(path)?;
    let k = cfg.kms.ok_or("cs: no [kms] section configured")?;
    match k.backend {
        KmsBackend::LocalSoftware => {
            LocalSoftwareKms::init(&k.root_key_path, k.keystore_path.as_deref())
                .map_err(|e| format!("cs: KMS: {e}"))?;
            println!(
                "created local software KMS root key {} (0600; single-node deployments only)",
                k.root_key_path.display()
            );
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cs: cannot start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let res = match cli.cmd {
        Cmd::Serve { config, dev } => rt.block_on(serve(&config, dev)),
        Cmd::Migrate { config } => rt.block_on(migrate(&config)),
        Cmd::InitKms { config } => init_kms(&config),
        Cmd::Admin { config, action } => rt.block_on(admin(&config, action)),
        Cmd::CheckConfig { config, dev } => load(&config)
            .and_then(|c| check_profile(&c, dev).map(|()| c))
            .map(|c| {
                let roles: Vec<_> = c.roles.iter().map(|r| r.as_str()).collect();
                println!("configuration valid (roles: {})", roles.join(", "));
                for d in c.domains.keys() {
                    match c.cluster_ids.get(d) {
                        Some(id) => println!("domain {d}: cluster_id {id}"),
                        None if dev && cs_common::config::Config::needs_cluster_id(d) => println!(
                            "domain {d}: cluster_id {} (development default, --dev only)",
                            cs_common::config::DEV_CLUSTER_ID
                        ),
                        None => println!("domain {d}: cluster_id not set"),
                    }
                }
            }),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::from(2)
        }
    }
}

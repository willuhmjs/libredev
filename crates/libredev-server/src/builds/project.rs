//! Build-completion projection: writes `workspace_builds.provisioner_state`,
//! `workspace_resources`, `workspace_modules`, and `workspace_agents` from a
//! terminal provisioner job (spec 06 terminal payloads; spec 05 state machine
//! edges).
//!
//! Transport gap this seam exists for: `PgStore::complete_job`/`fail_job`
//! only write `provisioner_jobs.terminal_payload` + `completed_at` and emit a
//! `provisioner_job_log` end-of-logs notification. Nothing projects that
//! payload into the workspace tables today. The intended callers are:
//!
//! 1. the daemon-transport lane, synchronously after terminalizing a
//!    `workspace_build` job, via [`BuildProjector::project_job`]; or
//! 2. the sweeper, [`BuildProjector::project_pending`] (optionally via
//!    [`BuildProjector::spawn_sweeper`]), which is crash-safe because it
//!    works purely from durable rows.
//!
//! Idempotency: an advisory transaction lock on the job id serializes
//! concurrent projections, the build's `updated_at` is stamped with the job's
//! `completed_at` on success so replays no-op, and resources/modules are
//! rewritten delete-then-insert per job, keyed by the ids the provider chose
//! (deterministic across retries). Devcontainer children project into
//! `workspace_agents` (audience `devcontainer_child`, no stored token) and
//! `workspace_devcontainers` (spec 38); child bootstrap credentials belong to
//! the start path, never to projection.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use libredev_agent_token::AgentToken;
use libredev_proto::provisioner::v1 as pb;
use prost::Message as _;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::agents::KeyRing;

/// Maps storage failures into the crate error with a context string.
fn db_err(context: &'static str, error: sqlx::Error) -> libredev_common::Error {
    libredev_common::Error::from_source(context, Box::new(error))
}

/// RFC 9562 `UUIDv5` (SHA-1 name-based) over the RFC 4122 SHA-1 primitive,
/// matching Postgres `uuid_generate_v5` so ids computed here agree with any
/// re-derivation in SQL (spec 38, section 12). `ring` exposes SHA-1 as
/// `SHA1_FOR_LEGACY_USE_ONLY`; the use here is identifier generation, the one
/// place the hash choice is contractual rather than a security decision.
fn uuid_v5(namespace: Uuid, name: &str) -> Uuid {
    use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY as SHA1};

    let mut ctx = Context::new(&SHA1);
    ctx.update(namespace.as_bytes());
    ctx.update(name.as_bytes());
    let mut out = [0u8; 20];
    let digest = ctx.finish();
    out.copy_from_slice(&digest.as_ref()[..20]);
    out[6] = (out[6] & 0x0f) | 0x50; // version 5
    out[8] = (out[8] & 0x3f) | 0x80; // RFC 4122 variant
    Uuid::from_bytes(
        out[..16]
            .try_into()
            .expect("16-byte prefix of a 20-byte array"),
    )
}

/// The reserved `log_sources.id` of a devcontainer child's log stream:
/// `uuid_v5(child_agent_id, "devcontainer-log/v1")` (spec 38, section 12).
/// The namespace is the child's own agent id, so the source id is stable
/// across re-creation of the container and computable by any seam that knows
/// the child id (ingest, tailers, the router's stream lookups).
#[must_use]
pub fn devcontainer_log_source_id(child_agent_id: Uuid) -> Uuid {
    uuid_v5(child_agent_id, "devcontainer-log/v1")
}

/// Hashes plaintext agent tokens (`ldv_ag_...`) into the canonical
/// `workspace_agents.auth_token_hash` form (`seq(4BE) || HMAC(32)` from
/// [`crate::agents::KeyRing`]), shared with the agent auth path.
pub trait AgentTokenHasher: Send + Sync {
    /// Hash a canonical plaintext agent token.
    ///
    /// # Errors
    ///
    /// Returns a validation error for malformed tokens or key failures.
    fn hash_token(&self, plaintext: &str) -> Result<Vec<u8>, libredev_common::Error>;

    /// Mint a fresh token (for agents whose state carries none) and return
    /// its storage hash.
    ///
    /// # Errors
    ///
    /// Propagates entropy or key failures.
    fn mint_hash(&self) -> Result<Vec<u8>, libredev_common::Error>;

    /// Mint a fresh token and return `(plaintext, storage hash)`. For
    /// credentials whose plaintext must reach a delivery point that is not a
    /// build plan output (the spec 38 container-bootstrap mint, whose
    /// plaintext rides the injection exec), where returning them paired keeps
    /// the pairing invisible to callers.
    ///
    /// # Errors
    ///
    /// Propagates entropy or key failures.
    fn mint_pair(&self) -> Result<(String, Vec<u8>), libredev_common::Error>;
}

/// Production hasher: seq-prefixed canonical agent-token hashes from the
/// agent keyring, shared with [`crate::agents::AgentService`] so projected
/// rows verify through the same ring the agent auth path uses
/// (spec 35 section 3.2).
#[derive(Clone)]
pub struct PepperedAgentTokenHasher {
    keyring: Arc<dyn KeyRing>,
}

impl PepperedAgentTokenHasher {
    #[must_use]
    pub fn new(keyring: Arc<dyn KeyRing>) -> Self {
        Self { keyring }
    }
}

impl AgentTokenHasher for PepperedAgentTokenHasher {
    fn hash_token(&self, plaintext: &str) -> Result<Vec<u8>, libredev_common::Error> {
        let token = AgentToken::parse(plaintext).map_err(|error| {
            libredev_common::Error::validation(format!("invalid agent token: {error}"))
        })?;
        self.keyring
            .hash(&token)
            .map_err(|error| libredev_common::Error::internal(format!("token hash: {error}")))
    }

    fn mint_hash(&self) -> Result<Vec<u8>, libredev_common::Error> {
        Ok(self.mint_pair()?.1)
    }

    fn mint_pair(&self) -> Result<(String, Vec<u8>), libredev_common::Error> {
        let token = AgentToken::generate().map_err(|error| {
            libredev_common::Error::internal(format!("cannot mint agent token: {error}"))
        })?;
        let hash = self
            .keyring
            .hash(&token)
            .map_err(|error| libredev_common::Error::internal(format!("token hash: {error}")))?;
        Ok((token.to_string(), hash))
    }
}

/// Agent attributes lifted out of terraform state JSON.
#[derive(Debug, Default)]
struct StateAgent {
    token: Option<String>,
    name: Option<String>,
}

fn projected_agent_name(
    resource: &pb::Resource,
    agent: &pb::Agent,
    state: Option<&StateAgent>,
) -> String {
    state
        .and_then(|agent| agent.name.as_deref())
        .filter(|name| !name.is_empty())
        // Standalone agent resources carry the Terraform resource name (for
        // example `main`). Compute resources instead fall back to the plan's
        // instance id, preserving the existing attached-agent behavior.
        .or_else(|| {
            (resource.r#type == "libredev_agent" && !resource.name.is_empty())
                .then_some(resource.name.as_str())
        })
        .or_else(|| (!agent.instance_id.is_empty()).then_some(agent.instance_id.as_str()))
        .unwrap_or("agent")
        .to_owned()
}

/// Index `libredev_agent` instances from a terraform state document by their
/// `attributes.id`. The terraform provider mints the token at apply time and
/// persists it in state (`terraform-provider-libredev` `agent.rs`), so this
/// is the only server-visible source of the plaintext.
fn state_agents(state: &[u8]) -> HashMap<Uuid, StateAgent> {
    let mut found = HashMap::new();
    if state.is_empty() {
        return found;
    }
    let Ok(document) = serde_json::from_slice::<serde_json::Value>(state) else {
        return found;
    };
    let Some(resources) = document
        .get("resources")
        .and_then(serde_json::Value::as_array)
    else {
        return found;
    };
    for resource in resources {
        if resource.get("type").and_then(serde_json::Value::as_str) != Some("libredev_agent") {
            continue;
        }
        let Some(instances) = resource
            .get("instances")
            .and_then(serde_json::Value::as_array)
        else {
            continue;
        };
        for instance in instances {
            let attributes = instance.get("attributes");
            let id = attributes
                .and_then(|a| a.get("id"))
                .and_then(serde_json::Value::as_str)
                .and_then(|value| Uuid::parse_str(value).ok());
            let Some(id) = id else { continue };
            let agent = StateAgent {
                token: attributes
                    .and_then(|a| a.get("token"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                name: attributes
                    .and_then(|a| a.get("name"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
            };
            found.insert(id, agent);
        }
    }
    found
}

/// One `libredev_devcontainer` instance lifted out of terraform state JSON.
#[derive(Debug, Default)]
struct ProvisionedDevcontainer {
    agent_id: Uuid,
    name: String,
    workspace_folder: String,
    config_path: String,
    parent_id: Uuid,
    parent_token: String,
    cpu_limit_milli: i64,
    memory_limit_mb: i64,
    gpu_ids: Vec<String>,
}

/// List `libredev_devcontainer` instances from a terraform state document,
/// in document order (name-dedup suffixes must stay deterministic). The
/// provider mints `id`/`subagent_id` at apply, so both ids are present in
/// state; the proto Agent tree predates devcontainers and cannot carry them,
/// which is why projection reads the raw state (spec 38, section 2).
fn state_devcontainers(state: &[u8]) -> Vec<ProvisionedDevcontainer> {
    let mut found = Vec::new();
    if state.is_empty() {
        return found;
    }
    let Ok(document) = serde_json::from_slice::<serde_json::Value>(state) else {
        return found;
    };
    let Some(resources) = document
        .get("resources")
        .and_then(serde_json::Value::as_array)
    else {
        return found;
    };
    for resource in resources {
        if resource.get("type").and_then(serde_json::Value::as_str) != Some("libredev_devcontainer")
        {
            continue;
        }
        let Some(instances) = resource
            .get("instances")
            .and_then(serde_json::Value::as_array)
        else {
            continue;
        };
        for instance in instances {
            let attributes = instance.get("attributes");
            let text = |key: &str| {
                attributes
                    .and_then(|a| a.get(key))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_string()
            };
            let parse_id = |key: &str| {
                Uuid::parse_str(&text(key))
                    .ok()
                    .filter(|id| *id != Uuid::nil())
            };
            let (parent_id, parent_token) = match parse_id("agent_id") {
                Some(id) => (id, String::new()),
                // Templates wire `agent_id` with the parent's token; keep the
                // raw string so the parent lookup can match state tokens.
                None => (Uuid::nil(), text("agent_id")),
            };
            let Some(agent_id) = parse_id("subagent_id") else {
                tracing::warn!(
                    address = ?resource.get("address"),
                    "skipping devcontainer state entry without a valid child id",
                );
                continue;
            };
            found.push(ProvisionedDevcontainer {
                agent_id,
                // `subagent_name` is the provider-computed effective child
                // name (explicit `name`, else sanitized folder basename);
                // the `name` fallback covers hand-written or legacy state.
                name: {
                    let effective = text("subagent_name");
                    if effective.is_empty() {
                        let explicit = text("name");
                        if explicit.is_empty() {
                            "devcontainer".to_owned()
                        } else {
                            explicit
                        }
                    } else {
                        effective
                    }
                },
                workspace_folder: text("workspace_folder"),
                config_path: text("config_path"),
                parent_id,
                parent_token,
                cpu_limit_milli: attributes
                    .and_then(|a| a.get("cpu_limit_milli"))
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or_default(),
                memory_limit_mb: attributes
                    .and_then(|a| a.get("memory_limit_mb"))
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or_default(),
                gpu_ids: attributes
                    .and_then(|a| a.get("gpu_ids"))
                    .and_then(serde_json::Value::as_array)
                    .map_or_default(|items| {
                        items
                            .iter()
                            .filter_map(serde_json::Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    }),
            });
        }
    }
    found
}

/// Advisory-lock key: first eight bytes of the job UUID, big-endian.
fn advisory_key(job_id: Uuid) -> i64 {
    let bytes: [u8; 8] = job_id.as_bytes()[..8]
        .try_into()
        .expect("uuid prefix is eight bytes");
    i64::from_be_bytes(bytes)
}

/// Projects terminal workspace-build jobs into the workspace tables.
#[derive(Clone)]
pub struct BuildProjector {
    pool: PgPool,
    tokens: Arc<dyn AgentTokenHasher>,
}

impl BuildProjector {
    #[must_use]
    pub fn new(pool: PgPool, tokens: Arc<dyn AgentTokenHasher>) -> Self {
        Self { pool, tokens }
    }

    /// Periodic sweeper: projects every completed-but-unprojected build job.
    /// The returned handle runs until aborted; callers own its lifecycle.
    #[must_use]
    pub fn spawn_sweeper(
        self: Arc<Self>,
        interval: Duration,
        batch: i64,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                if let Err(error) = self.project_pending(batch).await {
                    tracing::warn!(%error, "workspace build projection sweep failed");
                }
                tokio::time::sleep(interval).await;
            }
        })
    }

    /// Project every terminal job whose build has not been projected yet.
    ///
    /// # Errors
    ///
    /// Propagates the first storage failure; individual jobs are independent,
    /// and successful predecessors keep their projections.
    pub async fn project_pending(&self, batch: i64) -> Result<u32, libredev_common::Error> {
        let rows = sqlx::query(
            "SELECT j.id FROM provisioner_jobs j
             JOIN workspace_builds b ON b.job_id = j.id
             WHERE j.job_type = 'workspace_build'
               AND j.completed_at IS NOT NULL
               AND b.updated_at < j.completed_at
             ORDER BY j.completed_at
             LIMIT $1",
        )
        .bind(batch)
        .fetch_all(&self.pool)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("find unprojected builds", Box::new(error))
        })?;
        let mut projected = 0_u32;
        for row in &rows {
            let job_id: Uuid = match row.try_get("id") {
                Ok(id) => id,
                Err(error) => {
                    return Err(libredev_common::Error::from_source(
                        "read projected job id",
                        Box::new(error),
                    ));
                }
            };
            if self.project_job(job_id).await? {
                projected += 1;
            }
        }
        Ok(projected)
    }

    /// Project one terminal job. Returns whether rows were written (false for
    /// unknown, non-build, still-running, or already-projected jobs).
    ///
    /// # Errors
    ///
    /// Propagates storage failures; the transaction rolls back so a retry
    /// sees no partial state.
    pub async fn project_job(&self, job_id: Uuid) -> Result<bool, libredev_common::Error> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| libredev_common::Error::from_source("begin", Box::new(error)))?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(advisory_key(job_id))
            .execute(&mut *tx)
            .await
            .map_err(|error| {
                libredev_common::Error::from_source("projection lock", Box::new(error))
            })?;

        let job = sqlx::query(
            "SELECT job_type::text AS job_type, completed_at, error, terminal_payload
             FROM provisioner_jobs WHERE id = $1",
        )
        .bind(job_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("load job for projection", Box::new(error))
        })?;
        let Some(job) = job else { return Ok(false) };
        let job_type: String = job
            .try_get("job_type")
            .map_err(|e| db_err("decode job", e))?;
        if job_type != "workspace_build" {
            return Ok(false);
        }
        let completed_at: Option<chrono::DateTime<chrono::Utc>> = job
            .try_get("completed_at")
            .map_err(|e| db_err("decode job", e))?;
        let Some(completed_at) = completed_at else {
            return Ok(false);
        };
        let error: String = job.try_get("error").map_err(|e| db_err("decode job", e))?;
        let terminal_payload: Vec<u8> = job
            .try_get("terminal_payload")
            .map_err(|e| db_err("decode job", e))?;

        let build = sqlx::query(
            "SELECT id, workspace_id, build_number, transition::text AS transition, updated_at
             FROM workspace_builds WHERE job_id = $1",
        )
        .bind(job_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|error| {
            libredev_common::Error::from_source("load build for projection", Box::new(error))
        })?;
        let Some(build) = build else { return Ok(false) };
        let build_id: Uuid = build.try_get("id").map_err(|e| db_err("decode build", e))?;
        let workspace_id: Uuid = build
            .try_get("workspace_id")
            .map_err(|e| db_err("decode build", e))?;
        let build_number: i32 = build
            .try_get("build_number")
            .map_err(|e| db_err("decode build", e))?;
        let transition: String = build
            .try_get("transition")
            .map_err(|e| db_err("decode build", e))?;
        let build_updated_at: chrono::DateTime<chrono::Utc> = build
            .try_get("updated_at")
            .map_err(|e| db_err("decode build", e))?;
        if build_updated_at >= completed_at {
            return Ok(false); // already projected
        }

        if !error.is_empty() {
            // Failed build: keep partial state when the daemon supplied it,
            // leave prior resources untouched (spec 06 `FailedJob`).
            let partial_state = pb::FailedJob::decode(terminal_payload.as_slice())
                .ok()
                .and_then(|failed| failed.r#type)
                .and_then(|kind| match kind {
                    pb::failed_job::Type::WorkspaceBuild(failed) => {
                        (!failed.state.is_empty()).then_some(failed.state)
                    }
                });
            if let Some(state) = partial_state {
                sqlx::query(
                    "UPDATE workspace_builds SET provisioner_state = $2, updated_at = $3
                     WHERE id = $1",
                )
                .bind(build_id)
                .bind(state)
                .bind(completed_at)
                .execute(&mut *tx)
                .await
                .map_err(|error| {
                    libredev_common::Error::from_source("store failed build state", Box::new(error))
                })?;
            } else {
                sqlx::query("UPDATE workspace_builds SET updated_at = $2 WHERE id = $1")
                    .bind(build_id)
                    .bind(completed_at)
                    .execute(&mut *tx)
                    .await
                    .map_err(|error| {
                        libredev_common::Error::from_source("stamp failed build", Box::new(error))
                    })?;
            }
            tx.commit()
                .await
                .map_err(|e| libredev_common::Error::from_source("commit", Box::new(e)))?;
            crate::notify::record(
                &self.pool,
                crate::notify::NotifyEvent::BuildFailed {
                    workspace_id,
                    build_id,
                },
            )
            .await;
            return Ok(true);
        }

        let completed = pb::CompletedJob::decode(terminal_payload.as_slice()).map_err(|error| {
            libredev_common::Error::internal(format!(
                "cannot decode terminal payload for job {job_id}: {error}"
            ))
        })?;
        let result = match completed.r#type {
            Some(pb::completed_job::Type::WorkspaceBuild(result)) => result,
            _ => pb::CompletedWorkspaceBuild {
                state: Vec::new(),
                resources: Vec::new(),
                timings: Vec::new(),
                modules: Vec::new(),
                resource_replacements: Vec::new(),
                daily_cost: 0.0,
            },
        };

        let agents = state_agents(&result.state);
        // Rewrite this build's rows (delete-then-insert makes retries and
        // repeated sweeper passes idempotent).
        sqlx::query(
            "DELETE FROM workspace_resource_metadata
             WHERE workspace_resource_id IN
                 (SELECT id FROM workspace_resources WHERE job_id = $1)",
        )
        .bind(job_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| libredev_common::Error::from_source("clear resource metadata", Box::new(e)))?;
        sqlx::query(
            "DELETE FROM workspace_agents
             WHERE resource_id IN (SELECT id FROM workspace_resources WHERE job_id = $1)",
        )
        .bind(job_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| libredev_common::Error::from_source("clear agents", Box::new(e)))?;
        sqlx::query("DELETE FROM workspace_resources WHERE job_id = $1")
            .bind(job_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| libredev_common::Error::from_source("clear resources", Box::new(e)))?;
        sqlx::query("DELETE FROM workspace_modules WHERE job_id = $1")
            .bind(job_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| libredev_common::Error::from_source("clear modules", Box::new(e)))?;

        if transition == "stop" {
            // A successful stop retires agents provisioned by earlier builds;
            // agents have no job id, so retirement is by workspace lineage.
            sqlx::query(
                "UPDATE workspace_agents
                 SET deleted_at = now(), updated_at = now()
                 WHERE deleted_at IS NULL
                   AND resource_id IN (
                       SELECT id FROM workspace_resources
                       WHERE job_id <> $1
                         AND job_id IN
                             (SELECT job_id FROM workspace_builds WHERE workspace_id = $2)
                   )",
            )
            .bind(job_id)
            .bind(workspace_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| libredev_common::Error::from_source("retire agents", Box::new(e)))?;
        }

        let mut seen_resources: HashSet<Uuid> = HashSet::new();
        let mut agent_count = 0_u32;
        for resource in &result.resources {
            let resource_id = Uuid::parse_str(&resource.id).unwrap_or_else(|_| Uuid::now_v7());
            if !seen_resources.insert(resource_id) {
                continue;
            }
            sqlx::query(
                "INSERT INTO workspace_resources
                     (id, job_id, transition, type, name, instance_type, daily_cost_ms)
                 VALUES ($1, $2, $3::workspace_transition, $4, $5, $6, $7)",
            )
            .bind(resource_id)
            .bind(job_id)
            .bind(&transition)
            .bind(&resource.r#type)
            .bind(&resource.name)
            .bind((!resource.instance_type.is_empty()).then_some(resource.instance_type.as_str()))
            .bind(libredev_common::numbers::f64_to_i32_saturating(
                resource.daily_cost,
            ))
            .execute(&mut *tx)
            .await
            .map_err(|e| libredev_common::Error::from_source("insert resource", Box::new(e)))?;

            for agent in &resource.agents {
                let agent_id = Uuid::parse_str(&agent.id).unwrap_or_else(|_| Uuid::now_v7());
                let agent_resource_id = Uuid::parse_str(&agent.resource_id).unwrap_or(resource_id);
                let state_agent = agents.get(&agent_id);
                let token_hash =
                    if let Some(plaintext) = state_agent.and_then(|a| a.token.as_deref()) {
                        self.tokens.hash_token(plaintext)?
                    } else {
                        tracing::warn!(
                            %agent_id,
                            %job_id,
                            "agent state carried no token; minted a replacement"
                        );
                        self.tokens.mint_hash()?
                    };
                let name = projected_agent_name(resource, agent, state_agent);
                sqlx::query(
                    "INSERT INTO workspace_agents
                         (id, resource_id, name, auth_token_hash, architecture,
                          operating_system, display_apps)
                     VALUES ($1, $2, $3, $4, $5, $6, $7::text[])",
                )
                .bind(agent_id)
                .bind(agent_resource_id)
                .bind(name)
                .bind(token_hash)
                .bind(if agent.arch.is_empty() {
                    "unknown"
                } else {
                    &agent.arch
                })
                .bind(if agent.operating_system.is_empty() {
                    "unknown"
                } else {
                    &agent.operating_system
                })
                .bind(&agent.display_apps)
                .execute(&mut *tx)
                .await
                .map_err(|e| libredev_common::Error::from_source("insert agent", Box::new(e)))?;

                // Apps: terraform-declared app config lands in
                // `workspace_apps` here (the provider's `libredev_app`
                // resources ride the proto Agent tree, spec 06 terminal
                // payloads). Build-scoped configuration like the
                // devcontainer handles: re-inserted per projection, with
                // slugs this build no longer declares soft-deleted so the
                // agent/slug unique index stays free. The fan-out reads
                // (`GET /builds/{id}` resources, the apps CRUD) join this
                // table; without this insert the wire shape always shows
                // an agent with no apps.
                let mut declared_slugs: Vec<String> = Vec::with_capacity(agent.apps.len());
                for app in &agent.apps {
                    if app.slug.is_empty() {
                        continue;
                    }
                    // The column CHECKs the four sharing levels; a template
                    // value outside the set degrades to the schema default
                    // rather than failing the whole projection.
                    let share = match app.share_level.as_str() {
                        "organization" | "authenticated" | "public" => app.share_level.as_str(),
                        _ => "owner",
                    };
                    let app_id = Uuid::parse_str(&app.id).ok();
                    sqlx::query(
                        "INSERT INTO workspace_apps
                             (id, agent_id, slug, display_name, icon, command, url,
                              external, subdomain, sharing_level)
                         VALUES (COALESCE($1, uuidv7()), $2, $3, $4, $5, $6, $7,
                                 $8, $9, $10)
                         ON CONFLICT (agent_id, slug) WHERE deleted_at IS NULL
                         DO UPDATE SET
                             display_name = EXCLUDED.display_name,
                             icon = EXCLUDED.icon,
                             command = EXCLUDED.command,
                             url = EXCLUDED.url,
                             external = EXCLUDED.external,
                             subdomain = EXCLUDED.subdomain,
                             sharing_level = EXCLUDED.sharing_level,
                             deleted_at = NULL,
                             updated_at = now()",
                    )
                    .bind(app_id)
                    .bind(agent_id)
                    .bind(&app.slug)
                    .bind(if app.display_name.is_empty() {
                        &app.slug
                    } else {
                        &app.display_name
                    })
                    .bind(&app.icon)
                    .bind(&app.command)
                    .bind(&app.url)
                    .bind(app.external)
                    .bind(app.subdomain)
                    .bind(share)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| {
                        libredev_common::Error::from_source("insert agent app", Box::new(e))
                    })?;
                    declared_slugs.push(app.slug.clone());
                }
                if transition != "stop" {
                    sqlx::query(
                        "UPDATE workspace_apps
                            SET deleted_at = now(), updated_at = now()
                          WHERE agent_id = $1 AND deleted_at IS NULL
                            AND NOT (slug = ANY($2::text[]))",
                    )
                    .bind(agent_id)
                    .bind(&declared_slugs)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| {
                        libredev_common::Error::from_source("retire agent app", Box::new(e))
                    })?;
                }
                agent_count += 1;
            }
        }

        // 3. Devcontainers: `libredev_devcontainer` resources become child
        //    agent rows (audience `devcontainer_child`, no stored token; the
        //    controller mints single-use bootstrap credentials per start)
        //    plus container-handle rows. Child ids come straight from the raw
        //    state because the proto Agent tree predates devcontainers and
        //    cannot carry them (spec 38, sections 2 and 5).
        let mut child_names: HashSet<String> = agents
            .values()
            .filter_map(|a| a.name.as_deref())
            .map(str::to_lowercase)
            .collect();
        let devcontainers = state_devcontainers(&result.state);
        // Container handles are build-scoped configuration. Purge rows that
        // this projection does not (re-)insert: rows from earlier builds
        // whose child agent was re-minted, and rows for devcontainers removed
        // from the template. Without this, a start after a template edit
        // would collide with the stale row's UNIQUE (parent_agent_id,
        // workspace_folder) or leak the row until the workspace is deleted
        // (spec 38, section 5; the migration ships no foreign keys, so
        // lineage deletes are control-plane work). Stop is skipped: its
        // containers are drained against the existing rows, and the next
        // start's projection purges them. A same-build re-projection is
        // covered by the ON CONFLICT upsert below, so controller-owned
        // columns (status, container_id, image, bootstrap pair) survive it.
        if transition != "stop" {
            let live_child_ids: Vec<Uuid> = devcontainers.iter().map(|d| d.agent_id).collect();
            sqlx::query(
                "DELETE FROM workspace_devcontainers
                 WHERE workspace_id = $1 AND NOT (agent_id = ANY($2::uuid[]))",
            )
            .bind(workspace_id)
            .bind(&live_child_ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| db_err("purge stale devcontainers", e))?;
        }
        let mut child_organization_id: Option<Uuid> = None;
        for devcontainer in &devcontainers {
            // The parent must be one of this build's agents: matched by its
            // state uuid first, then by the token string the template wired
            // into `agent_id` (state tokens only; proto carries none).
            let mut parent_state_id = devcontainer.parent_id;
            let mut state_hit =
                parent_state_id != Uuid::nil() && agents.contains_key(&parent_state_id);
            if !state_hit
                && let Some((id, _)) = agents.iter().find(|(_, agent)| {
                    agent.token.as_deref() == Some(devcontainer.parent_token.as_str())
                })
            {
                parent_state_id = *id;
                state_hit = true;
            }
            if !state_hit {
                return Err(libredev_common::Error::validation(format!(
                    "devcontainer {}: parent agent {} is not in this build's agents; the \
                     provider must attach the resource to a libredev_agent in the same template",
                    devcontainer.name, devcontainer.parent_id,
                )));
            }
            // The child's resource link must resolve to a real
            // `workspace_resources` row: the agent-context join
            // (agents/store.rs `AGENT_CONTEXT_SQL`) is what authorizes the
            // child's hello, and the proto's per-occurrence agent resource
            // ids can disagree with the ids actually inserted (observed
            // live: a dangling id made every child hello answer 401). The
            // parent's projected row, inserted above in this same
            // transaction, is the only consistent source.
            let parent_resource_id =
                sqlx::query_scalar::<_, Option<Uuid>>("SELECT resource_id FROM workspace_agents WHERE id = $1")
                    .bind(parent_state_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| db_err("load parent agent resource for devcontainer", e))?
                    .flatten()
                    .filter(|id| *id != Uuid::nil())
                    .ok_or_else(|| {
                        libredev_common::Error::validation(format!(
                            "devcontainer {}: parent agent {parent_state_id} has no agent row in this build",
                            devcontainer.name,
                        ))
                    })?;

            // Spec 38, section 2: children share the workspace agent name
            // namespace; deterministic -2/-3 suffixing resolves collisions
            // against the parent, the sibling agents, and earlier children.
            let base_name = devcontainer.name.clone();
            let mut name = base_name.clone();
            let mut suffix = 2u32;
            while !child_names.insert(name.clone()) {
                name = format!("{base_name}-{suffix}");
                suffix += 1;
            }

            let organization_id = if let Some(id) = child_organization_id {
                id
            } else {
                let id = sqlx::query_scalar("SELECT organization_id FROM workspaces WHERE id = $1")
                    .bind(workspace_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| db_err("load workspace organization for devcontainer", e))?
                    .ok_or_else(|| {
                        libredev_common::Error::validation(format!(
                            "devcontainer {}: workspace {workspace_id} has no organization",
                            devcontainer.name,
                        ))
                    })?;
                child_organization_id = Some(id);
                id
            };

            sqlx::query(
                "INSERT INTO workspace_agents (
                     id, resource_id, name, auth_token_hash, architecture,
                     operating_system, parent_id, audience
                 )
                 VALUES ($1, $2, $3, NULL, 'unknown', 'unknown', $4,
                         'devcontainer_child')",
            )
            .bind(devcontainer.agent_id)
            .bind(parent_resource_id)
            .bind(&name)
            .bind(parent_state_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| db_err("project devcontainer child agent", e))?;

            // The child's reserved log source (spec 38, section 12), inserted
            // here rather than by a migration because children are created by
            // projection. `workspace_agent_log_sources.id` is the reserved
            // UUIDv5, so the stream id is stable across rebuilds. Insert-only
            // upsert: a rebuild refreshes the display name without disturbing
            // agent-created script sources on the same agent.
            sqlx::query(
                "INSERT INTO workspace_agent_log_sources
                     (id, workspace_agent_id, display_name)
                 VALUES ($1, $2, 'devcontainer')
                 ON CONFLICT (id) DO NOTHING",
            )
            .bind(devcontainer_log_source_id(devcontainer.agent_id))
            .bind(devcontainer.agent_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| db_err("reserve devcontainer log source", e))?;

            // The container handle. image and config_hash are NOT NULL but
            // unknown until the controller parses devcontainer.json, so they
            // start empty and the controller owns them from here on;
            // status/container_id likewise belong to the controller, so a
            // re-projection of the same build (same ids through provider
            // state) refreshes only the config columns above.
            sqlx::query(
                "INSERT INTO workspace_devcontainers (
                     organization_id, workspace_id, parent_agent_id, agent_id,
                     name, workspace_folder, config_path, image, config_hash,
                     cpu_limit_milli, memory_limit_mb, gpu_ids
                 )
                 VALUES ($1, $2, $3, $4, $5, $6, $7, '', '', $8, $9, $10)
                 ON CONFLICT (agent_id) DO UPDATE SET
                     name = EXCLUDED.name,
                     workspace_folder = EXCLUDED.workspace_folder,
                     config_path = EXCLUDED.config_path,
                     cpu_limit_milli = EXCLUDED.cpu_limit_milli,
                     memory_limit_mb = EXCLUDED.memory_limit_mb,
                     gpu_ids = EXCLUDED.gpu_ids,
                     updated_at = now()",
            )
            .bind(organization_id)
            .bind(workspace_id)
            .bind(parent_state_id)
            .bind(devcontainer.agent_id)
            .bind(&name)
            .bind(&devcontainer.workspace_folder)
            .bind(&devcontainer.config_path)
            .bind(if devcontainer.cpu_limit_milli > 0 {
                Some(devcontainer.cpu_limit_milli)
            } else {
                None
            })
            .bind(if devcontainer.memory_limit_mb > 0 {
                Some(devcontainer.memory_limit_mb)
            } else {
                None
            })
            .bind(&devcontainer.gpu_ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| db_err("project devcontainer", e))?;
        }

        for module in &result.modules {
            sqlx::query(
                "INSERT INTO workspace_modules
                     (job_id, transition, source, version, key)
                 VALUES ($1, $2::workspace_transition, $3, $4, $5)",
            )
            .bind(job_id)
            .bind(&transition)
            .bind(&module.source)
            .bind(&module.version)
            .bind(&module.key)
            .execute(&mut *tx)
            .await
            .map_err(|e| libredev_common::Error::from_source("insert module", Box::new(e)))?;
        }

        sqlx::query(
            "UPDATE workspace_builds
             SET provisioner_state = $2, daily_cost_ms = $3, updated_at = $4
             WHERE id = $1",
        )
        .bind(build_id)
        .bind(&result.state)
        .bind(libredev_common::numbers::f64_to_i32_saturating(
            result.daily_cost,
        ))
        .bind(completed_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| libredev_common::Error::from_source("store build result", Box::new(e)))?;

        if transition == "delete" {
            // Container handles go before the workspace rows cascade: their
            // agent_id FK points at the child workspace_agents rows that the
            // workspace cascade would otherwise leave undeletable. A
            // successful delete build ends the workspace's life; orphan
            // deletes reach here through their synthetic completed job too.
            sqlx::query("DELETE FROM workspace_devcontainers WHERE workspace_id = $1")
                .bind(workspace_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    libredev_common::Error::from_source("delete devcontainers", Box::new(e))
                })?;
            crate::workspaces::store::soft_delete_workspace_tx(&mut tx, workspace_id).await?;
        }

        tx.commit()
            .await
            .map_err(|e| libredev_common::Error::from_source("commit", Box::new(e)))?;
        // Post-commit local re-wake: the in-tx wake's NOTIFY rides the
        // commit (pg transports), but memory transports deliver only
        // through the registry, so re-emit now that the projection is
        // visible. Delete already woke through
        // `soft_delete_workspace_tx`; the owner lookup rides the pool
        // because the transaction is closed.
        if transition == "delete" {
            crate::notify::record(
                &self.pool,
                crate::notify::NotifyEvent::WorkspaceDeleted { workspace_id },
            )
            .await;
        } else if let Ok(Some(owner_id)) =
            sqlx::query_scalar::<_, Uuid>("SELECT owner_id FROM workspaces WHERE id = $1")
                .bind(workspace_id)
                .fetch_optional(&self.pool)
                .await
        {
            crate::realtime::wake::workspace_local(
                owner_id,
                &crate::realtime::wake::workspace_build(workspace_id, build_id, build_number),
            )
            .await;
        }
        tracing::info!(
            %job_id,
            %build_id,
            resources = result.resources.len(),
            %agent_count,
            devcontainers = devcontainers.len(),
            modules = result.modules.len(),
            "projected workspace build completion"
        );
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_v5_matches_the_postgres_reference() {
        // uuid_generate_v5 in PostgreSQL implements RFC 9562 section 4.3;
        // python's uuid.uuid5 is the same construction.
        let child = Uuid::parse_str("11111111-2222-4333-8444-555555555555").expect("fixture");
        assert_eq!(
            devcontainer_log_source_id(child),
            Uuid::parse_str("b01d0aea-488e-5d12-a28f-23f44bcb3c60").expect("fixture"),
        );
        assert_eq!(
            devcontainer_log_source_id(Uuid::nil()),
            Uuid::parse_str("5c87aa54-6901-5e5a-b934-6207eb27b6bd").expect("fixture"),
        );
        assert_eq!(
            devcontainer_log_source_id(
                Uuid::parse_str("7c9e6679-7425-40de-944b-e07fc1f90ae7").expect("fixture")
            ),
            Uuid::parse_str("fba3ab11-7b36-5f5b-8d00-9b1a18dfd6c7").expect("fixture"),
        );
    }

    #[test]
    fn standalone_agent_name_comes_from_its_resource_not_the_instance_id() {
        let agent = pb::Agent {
            instance_id: "libredev-workspaces/libredev-alice-dev".into(),
            ..Default::default()
        };
        let standalone = pb::Resource {
            name: "main".into(),
            r#type: "libredev_agent".into(),
            ..Default::default()
        };
        assert_eq!(projected_agent_name(&standalone, &agent, None), "main");

        let compute = pb::Resource {
            name: "main".into(),
            r#type: "libredev_instance".into(),
            ..Default::default()
        };
        assert_eq!(
            projected_agent_name(&compute, &agent, None),
            "libredev-workspaces/libredev-alice-dev"
        );

        let state = StateAgent {
            token: None,
            name: Some("explicit".into()),
        };
        assert_eq!(
            projected_agent_name(&standalone, &agent, Some(&state)),
            "explicit"
        );
    }

    fn devcontainer_state() -> Vec<u8> {
        serde_json::json!({
            "version": 4,
            "resources": [{
                "address": "libredev_devcontainer.dev",
                "mode": "managed",
                "type": "libredev_devcontainer",
                "name": "dev",
                "instances": [{
                    "schema_version": 0,
                    "attributes": {
                        "id": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
                        "subagent_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
                        "name": "dev",
                        "workspace_folder": "/work/dev",
                        "config_path": "/work/dev/.devcontainer/devcontainer.json",
                        "agent_id": "11111111-2222-4333-8444-555555555555",
                        "cpu_limit_milli": 2000,
                        "memory_limit_mb": 1024,
                        "gpu_ids": ["gpu-0"]
                    }
                }]
            }, {
                "address": "libredev_devcontainer.api",
                "mode": "managed",
                "type": "libredev_devcontainer",
                "name": "api",
                "instances": [{
                    "schema_version": 0,
                    "attributes": {
                        "subagent_id": "2f2f2f2f-2f2f-4f2f-8f2f-2f2f2f2f2f2f",
                        "subagent_name": "api",
                        "name": "",
                        "workspace_folder": "/work/api",
                        "config_path": "/work/api/.devcontainer",
                        "agent_id": "ldv_ag_parenttoken"
                    }
                }]
            }]
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn state_devcontainers_lifts_child_rows() {
        let found = state_devcontainers(&devcontainer_state());
        assert_eq!(found.len(), 2);
        let child = &found[0];
        assert_eq!(
            child.agent_id,
            Uuid::parse_str("7c9e6679-7425-40de-944b-e07fc1f90ae7").expect("fixture")
        );
        assert_eq!(
            child.parent_id,
            Uuid::parse_str("11111111-2222-4333-8444-555555555555").expect("fixture")
        );
        assert_eq!(child.parent_token, "");
        assert_eq!(child.name, "dev");
        assert_eq!(child.workspace_folder, "/work/dev");
        assert_eq!(
            child.config_path,
            "/work/dev/.devcontainer/devcontainer.json"
        );
        assert_eq!(child.cpu_limit_milli, 2000);
        assert_eq!(child.memory_limit_mb, 1024);
        assert_eq!(child.gpu_ids, ["gpu-0"]);

        // A token string in `agent_id` is kept raw for the parent lookup, and
        // `subagent_name` (the provider-computed name) wins over `name`.
        let tokened = &found[1];
        assert_eq!(tokened.parent_id, Uuid::nil());
        assert_eq!(tokened.parent_token, "ldv_ag_parenttoken");
        assert_eq!(tokened.name, "api");
        assert_eq!(tokened.cpu_limit_milli, 0);
        assert_eq!(tokened.gpu_ids, Vec::<String>::new());
    }

    #[test]
    fn state_devcontainers_skips_unusable_entries() {
        // Empty state, a non-JSON blob, and entries without a child/parent
        // uuid all degrade to no rows rather than poisoning the projection.
        assert!(state_devcontainers(&[]).is_empty());
        assert!(state_devcontainers(b"not json").is_empty());
        let state = serde_json::json!({
            "resources": [{
                "type": "libredev_devcontainer",
                "instances": [{
                    "attributes": {
                        "subagent_id": "not-a-uuid",
                        "agent_id": "11111111-2222-4333-8444-555555555555",
                    }
                }]
            }]
        })
        .to_string()
        .into_bytes();
        assert!(state_devcontainers(&state).is_empty());
    }
}

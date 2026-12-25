//! `GET /manifest`: everything the agent learns about itself (spec 07
//! "Connection / handshake"), and `POST /secrets/ack`.
//!
//! The response is the shared `libredev-agent-api` DTO serialized directly,
//! so it cannot drift from what the agent's strict parser accepts. Template-
//! declared environment, collector, and script configuration is read from the
//! build projection. `disable_direct_connections` projects the browser-only
//! connection posture: the deployment-wide `browser_only` configuration OR
//! the template's `browser_only` column (see `crate::connection_policy`).
//! Mesh bootstrap is not a manifest field on this wire contract: the
//! DTO carries the mesh section on the `hello` response instead.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use libredev_agent_api::{
    Ack, AppHealthcheck, AppSpec, Manifest, MetadataCollector, ScriptDependency,
    ScriptDependencyRequirement, ScriptSpec, SecretsAckRequest,
};
use serde::Deserialize;
use serde_json::Value;

use crate::{ApiError, ApiResult, AppState, secrets::SecretAccess};

use super::auth::AuthenticatedAgent;
use super::store::{internal, pool};

/// Synthesized Terraform-style resource address for legacy script rows. New
/// projection rows store their full Terraform address; this fallback keeps
/// pre-migration rows and their dependency edges internally consistent.
fn script_resource_address(agent_name: &str, display_name: &str) -> String {
    format!("libredev_agent.{agent_name}.script[\"{display_name}\"]")
}

#[derive(Debug, Deserialize)]
struct ScriptDependencyRow {
    #[serde(alias = "prerequisite_resource_address")]
    resource_address: String,
    requirement: String,
}

#[derive(Debug, sqlx::FromRow)]
struct ScriptRow {
    id: uuid::Uuid,
    log_source_id: Option<uuid::Uuid>,
    script: String,
    run_on_start: bool,
    run_on_stop: bool,
    cron: String,
    start_blocks_login: bool,
    timeout_s: i32,
    display_name: String,
    dependencies: Value,
    log_path: String,
    resource_address: String,
}

#[derive(Debug, sqlx::FromRow)]
struct MetadataCollectorRow {
    display_name: String,
    key: String,
    script: String,
    interval_ms: i64,
    timeout_ms: i64,
}

#[derive(sqlx::FromRow)]
struct AppRow {
    id: uuid::Uuid,
    slug: String,
    display_name: String,
    external: bool,
    subdomain: bool,
    command: String,
    healthcheck_url: String,
    healthcheck_interval_ms: f64,
    healthcheck_threshold: i32,
    /// Declared probe headers (jsonb object). Values are credentials: the
    /// manual `Debug` below keeps them out of any log line.
    headers: Value,
}

impl std::fmt::Debug for AppRow {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AppRow")
            .field("id", &self.id)
            .field("slug", &self.slug)
            .field("display_name", &self.display_name)
            .field("external", &self.external)
            .field("subdomain", &self.subdomain)
            .field("command", &self.command)
            .field("healthcheck_url", &self.healthcheck_url)
            .field("healthcheck_interval_ms", &self.healthcheck_interval_ms)
            .field("healthcheck_threshold", &self.healthcheck_threshold)
            .field(
                "headers",
                &format_args!(
                    "[{} entries, values redacted]",
                    self.headers.as_object().map_or(0, serde_json::Map::len)
                ),
            )
            .finish()
    }
}

/// `GET /manifest`.
pub(super) async fn manifest_handler(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
) -> ApiResult<Json<Manifest>> {
    let db = pool(&state)?;
    let context = &agent.context;
    let agent_id = context.agent_id;

    let environment_json = sqlx::query_scalar::<_, Value>(
        "SELECT environment_variables FROM workspace_agents WHERE id = $1",
    )
    .bind(agent_id)
    .fetch_one(db)
    .await
    .map_err(internal)?;
    let environment_variables = serde_json::from_value(environment_json).map_err(internal)?;

    // Agent tokens authorize this exact agent/build/owner/org tuple. The
    // service verifies that tuple, decrypts envelope rows, and applies the
    // shared delivery policy. Never fall back to reading workspace_secrets
    // directly: its value column contains ciphertext, not plaintext.
    let access = SecretAccess::for_organizations(
        context.owner_id,
        [context.organization_id].into_iter().collect(),
    );
    let secrets = state
        .secrets
        .as_ref()
        .ok_or_else(|| {
            ApiError::from(libredev_common::Error::unavailable(
                "The secrets service is not configured; refusing to build an agent manifest.",
            ))
        })?
        .manifest_specs_for_agent(&access, agent_id, context.build_id)
        .await
        .map_err(|error| ApiError::from(error.to_api()))?;

    let app_rows = sqlx::query_as::<_, AppRow>(
        "SELECT id, slug, display_name, external, subdomain, command, healthcheck_url,
                (EXTRACT(EPOCH FROM healthcheck_interval) * 1000)::float8
                    AS healthcheck_interval_ms,
                healthcheck_threshold, headers
           FROM workspace_apps
          WHERE agent_id = $1 AND deleted_at IS NULL
          ORDER BY created_at, slug",
    )
    .bind(agent_id)
    .fetch_all(db)
    .await
    .map_err(internal)?;

    let script_rows = sqlx::query_as::<_, ScriptRow>(
        "SELECT id, log_source_id, script, run_on_start, run_on_stop, cron,
                start_blocks_login, timeout_s, display_name, dependencies,
                log_path, resource_address
           FROM workspace_agent_scripts
          WHERE workspace_agent_id = $1
          ORDER BY created_at",
    )
    .bind(agent_id)
    .fetch_all(db)
    .await
    .map_err(internal)?;

    let collector_rows = sqlx::query_as::<_, MetadataCollectorRow>(
        "SELECT display_name, key, script, interval_ms, timeout_ms
           FROM workspace_agent_metadata_collectors
          WHERE agent_id = $1
          ORDER BY display_order, key",
    )
    .bind(agent_id)
    .fetch_all(db)
    .await
    .map_err(internal)?;

    let apps = app_rows
        .into_iter()
        .map(|row| AppSpec {
            id: row.id.to_string(),
            slug: row.slug,
            display_name: row.display_name,
            external: row.external,
            subdomain: row.subdomain,
            command: row.command,
            healthcheck: (!row.healthcheck_url.is_empty()).then(|| AppHealthcheck {
                url: row.healthcheck_url,
                interval_ms: libredev_common::numbers::f64_to_i64_saturating(
                    row.healthcheck_interval_ms,
                ),
                failure_threshold: u32::try_from(row.healthcheck_threshold.max(0))
                    .unwrap_or(u32::MAX),
                // Clamp at the wire boundary: malformed, oversized, or
                // overflowing declared headers never reach any agent.
                headers: libredev_agent_api::clamp_healthcheck_headers(
                    row.headers
                        .as_object()
                        .into_iter()
                        .flatten()
                        .map(|(name, value)| (name.as_str(), value.as_str())),
                ),
            }),
        })
        .collect();

    let scripts = script_rows
        .into_iter()
        .map(|row| {
            let resource_address = if row.resource_address.is_empty() {
                script_resource_address(&context.agent_name, &row.display_name)
            } else {
                row.resource_address
            };
            ScriptSpec {
                id: row.id.to_string(),
                log_source_id: row
                    .log_source_id
                    .map_or_else(String::new, |id| id.to_string()),
                log_path: row.log_path,
                script: row.script,
                cron: row.cron,
                run_on_start: row.run_on_start,
                run_on_stop: row.run_on_stop,
                start_blocks_login: row.start_blocks_login,
                timeout_ms: i64::from(row.timeout_s).saturating_mul(1000),
                display_name: row.display_name,
                resource_address,
                dependencies: parse_dependencies(&row.dependencies),
            }
        })
        .collect();
    let metadata = collector_rows
        .into_iter()
        .map(|row| MetadataCollector {
            display_name: row.display_name,
            key: row.key,
            script: row.script,
            interval_ms: row.interval_ms,
            timeout_ms: row.timeout_ms,
        })
        .collect();

    Ok(Json(Manifest {
        agent_id: agent_id.to_string(),
        agent_name: context.agent_name.clone(),
        owner_username: context.owner_username.clone(),
        workspace_id: context.workspace_id.to_string(),
        workspace_name: context.workspace_name.clone(),
        workspace_build_id: context.build_id.to_string(),
        template_id: context.template_id.to_string(),
        template_name: context.template_name.clone(),
        parent_id: context
            .parent_id
            .map_or_else(String::new, |id| id.to_string()),
        environment_variables,
        directory: context.directory.clone(),
        motd_file: context.motd_file.clone(),
        connection_timeout_seconds: i64::from(context.connection_timeout_s),
        disable_direct_connections: state.config.browser_only || context.template_browser_only,
        apps,
        scripts,
        metadata,
        secrets,
    }))
}

fn parse_dependencies(value: &Value) -> Vec<ScriptDependency> {
    let rows: Vec<ScriptDependencyRow> = serde_json::from_value(value.clone()).unwrap_or_default();
    rows.into_iter()
        .map(|row| ScriptDependency {
            resource_address: row.resource_address,
            requirement: match row.requirement.as_str() {
                "completion" => ScriptDependencyRequirement::Completion,
                _ => ScriptDependencyRequirement::Success,
            },
        })
        .collect()
}

/// `POST /secrets/ack`: report which secret files/env entries landed. No
/// relational ack column exists (HANDOFFS.md), so failures are logged on the
/// server and the ack succeeds; the agent's own debug surface keeps the
/// authoritative state.
pub(super) async fn secrets_ack_handler(
    agent: AuthenticatedAgent,
    body: Result<Json<SecretsAckRequest>, JsonRejection>,
) -> ApiResult<Json<Ack>> {
    let req: SecretsAckRequest = super::handlers::json_body(body)?;
    if !req.failed.is_empty() {
        tracing::warn!(
            agent_id = %agent.agent_id(),
            failed = ?req.failed,
            "agent reported secret application failures"
        );
    }
    tracing::debug!(
        agent_id = %agent.agent_id(),
        wrote_files = req.wrote_files.len(),
        env_names = req.env_names.len(),
        "secrets acknowledged"
    );
    Ok(Json(Ack::ok()))
}

/// Route-visible aliases.
pub(super) use manifest_handler as manifest;
pub(super) use secrets_ack_handler as secrets_ack;

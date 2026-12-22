//! `GET /manifest`: everything the agent learns about itself (spec 07
//! "Connection / handshake"), and `POST /secrets/ack`.
//!
//! The response is the shared `libredev-agent-api` DTO serialized directly,
//! so it cannot drift from what the agent's strict parser accepts. Two
//! manifest sections have no relational home in the shipped schema and are
//! emitted empty: `environment_variables` and `metadata` collectors (see
//! HANDOFFS.md). `disable_direct_connections` has no column and reads false.
//! Mesh bootstrap is not a manifest field on this wire contract: the DTO
//! carries the mesh section on the `hello` response instead.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use libredev_agent_api::{
    Ack, AppHealthcheck, AppSpec, Manifest, MetadataCollector, ScriptDependency,
    ScriptDependencyRequirement, ScriptSpec, SecretSpec, SecretsAckRequest,
};
use serde::Deserialize;
use serde_json::Value;

use crate::{ApiResult, AppState};

use super::auth::AuthenticatedAgent;
use super::store::{internal, pool};

/// Synthesized Terraform-style resource address for scripts; the shipped
/// `workspace_agent_scripts` table has no `resource_address` column, and the
/// agent uses addresses only to match `dependencies` edges between scripts
/// of the same manifest, so the synthesis is internally consistent.
fn script_resource_address(agent_name: &str, display_name: &str) -> String {
    format!("libredev_agent.{agent_name}.script[\"{display_name}\"]")
}

#[derive(Debug, Deserialize)]
struct ScriptDependencyRow {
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
}

#[derive(Debug, sqlx::FromRow)]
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
}

#[derive(Debug, sqlx::FromRow)]
struct SecretRow {
    name: String,
    value: String,
    file_path: String,
}

/// `GET /manifest`.
pub(super) async fn manifest_handler(
    State(state): State<AppState>,
    agent: AuthenticatedAgent,
) -> ApiResult<Json<Manifest>> {
    let db = pool(&state)?;
    let context = &agent.context;
    let agent_id = context.agent_id;

    let app_rows = sqlx::query_as::<_, AppRow>(
        "SELECT id, slug, display_name, external, subdomain, command, healthcheck_url,
                (EXTRACT(EPOCH FROM healthcheck_interval) * 1000)::float8
                    AS healthcheck_interval_ms,
                healthcheck_threshold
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
                start_blocks_login, timeout_s, display_name, dependencies
           FROM workspace_agent_scripts
          WHERE workspace_agent_id = $1
          ORDER BY created_at",
    )
    .bind(agent_id)
    .fetch_all(db)
    .await
    .map_err(internal)?;

    let secret_rows = sqlx::query_as::<_, SecretRow>(
        "SELECT name, COALESCE(value, '') AS value, file_path
           FROM workspace_secrets
          WHERE workspace_build_id = $1 AND cleared_at IS NULL
          ORDER BY name",
    )
    .bind(context.build_id)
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
            }),
        })
        .collect();

    let scripts = script_rows
        .into_iter()
        .map(|row| ScriptSpec {
            id: row.id.to_string(),
            log_source_id: row
                .log_source_id
                .map_or_else(String::new, |id| id.to_string()),
            log_path: String::new(),
            script: row.script,
            cron: row.cron,
            run_on_start: row.run_on_start,
            run_on_stop: row.run_on_stop,
            start_blocks_login: row.start_blocks_login,
            timeout_ms: i64::from(row.timeout_s).saturating_mul(1000),
            display_name: row.display_name.clone(),
            resource_address: script_resource_address(&context.agent_name, &row.display_name),
            dependencies: parse_dependencies(&row.dependencies),
        })
        .collect();

    let secrets = secret_rows
        .into_iter()
        .map(|row| SecretSpec {
            name: row.name,
            value: row.value,
            file_path: row.file_path,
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
        // The provisioner bridge writes no relational env rows yet
        // (HANDOFFS.md); empty is the honest default, not a filtered set.
        environment_variables: std::collections::BTreeMap::new(),
        directory: context.directory.clone(),
        motd_file: context.motd_file.clone(),
        connection_timeout_seconds: i64::from(context.connection_timeout_s),
        disable_direct_connections: false,
        apps,
        scripts,
        // Manifest metadata collectors have no relational home yet
        // (HANDOFFS.md); the agent simply runs no collectors.
        metadata: Vec::<MetadataCollector>::new(),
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

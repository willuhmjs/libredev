//! External (physical-machine / VM) agent surface.
//!
//! Two halves live here, both fed by the `libredev_external_agent` provider
//! resource (see `terraform-provider-libredev::external_agent`):
//!
//! * `GET /workspaces/{workspaceId}/external-agent/{agentName}/credentials`
//!   hands out the copyable install command for one external agent of the
//!   workspace's *latest* build: a token for legacy agents or an exact cloud
//!   provider for instance-identity agents. The token lets the holder act as
//!   the workspace agent, so the route requires the workspace
//!   `connect` action (the same permission SSH/terminal use), not read
//!   alone — and a caller who can read the workspace but cannot connect
//!   receives the same 404 as a caller who cannot see it at all, so the
//!   presence of an external agent is not disclosed either.
//! * `GET /init-script/{os}/{arch}[.sh|/binary]` is the public install
//!   script/binary pair the command above fetches. It carries no secrets
//!   (the token or identity provider arrives through the piping environment) and is
//!   answered from `external_agent_binary_dir`; deployments without that
//!   directory answer an honest 404 while the credentials endpoint keeps
//!   working.
//!
//! The install token is never copied into its own column: the provider
//! mints it into terraform state and the state document is persisted on the
//! build (`workspace_builds.provisioner_state`), so this handler reads the
//! plaintext only for token-authenticated agents. Instance-identity agents
//! instead read `identity_provider` (or a provider auth alias) from that same
//! state and receive a token-free command. No token is minted, persisted, or
//! embedded on the identity path.

use axum::extract::{Path, State};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use sqlx::Row as _;
use uuid::Uuid;

use crate::ApiError;
use crate::AppState;
use crate::authn::AuthContext;
use crate::authorization::model::Action;
use crate::workspaces::{WorkspaceService, resolve_workspace_actor, workspace_resource};

/// Resource types that mark an external agent, ours and the `coder_*`
/// compatibility spelling the bridge also emits.
pub(crate) const EXTERNAL_AGENT_RESOURCE_TYPES: [&str; 2] =
    ["libredev_external_agent", "coder_external_agent"];

/// Operating systems the install-script surface renders for. Mirrors the
/// provider's accepted `os` values so every agent the provider admits has a
/// matching installer shape.
const SCRIPT_OS_VALUES: &[&str] = &["linux", "windows", "macos", "freebsd", "openbsd"];
/// Architectures the install-script surface serves, provider-matched.
const SCRIPT_ARCH_VALUES: &[&str] = &["amd64", "armv7", "arm64"];

/// Cloud providers accepted by the agent's instance-identity exchange.
const IDENTITY_PROVIDER_VALUES: &[&str] = &[
    "aws-instance-identity",
    "azure-instance-identity",
    "google-instance-identity",
];

/// `GET /workspaces/{workspaceId}/external-agent/{agentName}/credentials`
/// response. Token payloads are secret; identity payloads contain only the
/// install command and non-secret provider declaration.
#[derive(Debug, Serialize)]
pub struct ExternalAgentCredentialsView {
    /// Copy-paste install command for the agent's platform. Token-based
    /// commands embed a secret; identity commands do not.
    pub command: String,
    /// The agent bearer token (`ldv_ag_...`) for token authentication. It is
    /// absent for instance-identity commands; no token is minted on that path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_token: Option<String>,
    /// Exact cloud provider for instance-identity authentication. Absent for
    /// token authentication.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_provider: Option<String>,
}

/// Workspace install-credential routes, merged into [`super::routes`].
#[must_use]
pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/workspaces/{workspaceId}/external-agent/{agentName}/credentials",
        get(credentials),
    )
}

/// Public install-script surface, merged into `api_router_with_auth`. The
/// routes are mounted unconditionally (configuration is checked per
/// request) so the advertised surface never depends on deployment state.
#[must_use]
pub fn init_script_routes() -> Router<AppState> {
    Router::new()
        .route("/init-script/{os}/{arch}", get(init_script))
        .route("/init-script/{os}/{arch}/binary", get(init_script_binary))
}

/// One agent row of the latest build, shaped for the credential answer.
struct ExternalAgentRow {
    id: Uuid,
    name: String,
    architecture: String,
    operating_system: String,
    auth_kind: String,
}

#[allow(clippy::too_many_lines)] // One linear pipeline: RBAC gates, build/agent loads, state token, command render.
async fn credentials(
    State(state): State<AppState>,
    auth: AuthContext,
    Path((workspace_id, agent_name)): Path<(Uuid, String)>,
) -> Result<Response, ApiError> {
    // The token is a connect-equivalent secret, so two gates must pass and
    // *both* denials answer the existence-hiding 404: the credential must
    // carry a scope that covers workspace connect (`connection:use`, like
    // the SSH/terminal funnels), and the authorization engine must allow
    // `connect` on the row. A read-only caller must not learn whether the
    // workspace even has an external agent, so neither gate may 403.
    let scope_allowed = auth
        .token
        .scopes
        .iter()
        .any(|scope| scope == "libredev:all" || scope == "connection:use");
    let service = WorkspaceService::from_state(&state)?;
    // Missing and soft-deleted rows answer 404. Row visibility is decided
    // solely by the connect gate below: the route contract is `connect`, not
    // read (module docs). A read precheck would be fatal for exactly the
    // credential this route serves — under strict token-scope intersection a
    // plain `connection:use` PAT derives only `(workspace, connect)` and can
    // never answer an engine Read check, yet the connect-plane contract is
    // that `connection:use` alone takes install credentials.
    let row = crate::workspaces::store::fetch_workspace(&service.pool, workspace_id)
        .await?
        .ok_or_else(libredev_common::Error::not_found)?;
    // A denied connect decision — even for a caller who can read the row —
    // answers the same 404 as "no such agent": install credentials hide the
    // existence of external agents behind the connect permission.
    let resolved = resolve_workspace_actor(&service.pool, &auth).await?;
    let connect_allowed = scope_allowed
        && crate::authorization::evaluate(
            &resolved.actor,
            &resolved.grants,
            Action::Connect,
            &workspace_resource(&row),
        )
        .is_allow();
    if !connect_allowed {
        return Err(ApiError::from(libredev_common::Error::not_found()));
    }

    let latest = latest_build_for_credentials(&service.pool, workspace_id)
        .await?
        .ok_or_else(libredev_common::Error::not_found)?;
    // Every refusal below answers the fixed existence-hiding 404 (spec 17:
    // 404s carry no custom prose). The reasons — no external agent or no agent
    // of that name — are distinguished by logging, never by the body.
    if !latest.has_external_agent {
        tracing::debug!(%workspace_id, "external-agent credentials: build has no external agent");
        return Err(ApiError::from(libredev_common::Error::not_found()));
    }
    let agent = external_agent_by_name(
        &service.pool,
        workspace_id,
        latest.build_number,
        &agent_name,
    )
    .await?
    .ok_or_else(libredev_common::Error::not_found)?;
    let access_url = access_url(&state);
    let state = latest.provisioner_state.as_deref().unwrap_or_default();
    let (command, agent_token, identity_provider) = if agent.auth_kind == "instance_id" {
        // Identity bootstrap needs the exact provider declaration, not a
        // bearer token. Read only auth metadata here; never mint, persist, or
        // embed a token on this path.
        let provider = state_agent_identity_provider(state, agent.id)
            .filter(|provider| IDENTITY_PROVIDER_VALUES.contains(&provider.as_str()))
            .ok_or_else(|| {
                ApiError::from(libredev_common::Error::validation(
                    "The external agent's instance-identity provider is missing or unsupported; \
                     expected aws-instance-identity, azure-instance-identity, or google-instance-identity.",
                ))
            })?;
        (
            identity_install_command(
                &access_url,
                &agent.operating_system,
                &agent.architecture,
                &provider,
                &agent.name,
            ),
            None,
            Some(provider),
        )
    } else {
        let token = state_agent_token(state, agent.id).ok_or_else(|| {
            ApiError::from(libredev_common::Error::internal(format!(
                "the latest build's state carries no install token for external agent {}",
                agent.id
            )))
        })?;
        (
            install_command(
                &access_url,
                &agent.operating_system,
                &agent.architecture,
                &token,
            ),
            Some(token),
            None,
        )
    };
    let body = ExternalAgentCredentialsView {
        command,
        agent_token,
        identity_provider,
    };
    Ok((
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(body),
    )
        .into_response())
}

/// `(has_external_agent, build_number, provisioner_state)` of the highest
/// build number, including failed builds: an external agent that finished
/// applying before a later stop failed is still installed on its machine.
async fn latest_build_for_credentials(
    pool: &sqlx::PgPool,
    workspace_id: Uuid,
) -> Result<Option<LatestBuild>, ApiError> {
    let row = sqlx::query(
        "SELECT has_external_agent, build_number, provisioner_state
         FROM workspace_builds
         WHERE workspace_id = $1
         ORDER BY build_number DESC
         LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        ApiError::from(libredev_common::Error::from_source(
            "load latest build for external agent credentials",
            Box::new(error),
        ))
    })?;
    Ok(row.map(|row| LatestBuild {
        has_external_agent: row.try_get("has_external_agent").unwrap_or(false),
        build_number: row.try_get("build_number").unwrap_or(0),
        provisioner_state: row
            .try_get::<Option<Vec<u8>>, _>("provisioner_state")
            .unwrap_or_default(),
    }))
}

#[derive(Debug)]
struct LatestBuild {
    has_external_agent: bool,
    build_number: i32,
    provisioner_state: Option<Vec<u8>>,
}

/// One external-agent row of one build by (case-insensitively matched) name.
/// Agent names are validated unique per build at projection, so a match is
/// deterministic; regular agents are excluded on purpose — their token never
/// leaves the provisioner plan output.
async fn external_agent_by_name(
    pool: &sqlx::PgPool,
    workspace_id: Uuid,
    build_number: i32,
    name: &str,
) -> Result<Option<ExternalAgentRow>, ApiError> {
    let row = sqlx::query(
        "SELECT a.id, a.name, a.architecture, a.operating_system, a.auth_kind
         FROM workspace_agents a
         JOIN workspace_resources r ON r.id = a.resource_id
         JOIN workspace_builds b ON b.job_id = r.job_id
         WHERE b.workspace_id = $1 AND b.build_number = $2
           AND a.deleted_at IS NULL
           AND r.type = ANY($3)
           AND lower(a.name) = lower($4)",
    )
    .bind(workspace_id)
    .bind(build_number)
    .bind(&EXTERNAL_AGENT_RESOURCE_TYPES[..])
    .bind(name)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        ApiError::from(libredev_common::Error::from_source(
            "load external agent for credentials",
            Box::new(error),
        ))
    })?;
    let Some(row) = row else { return Ok(None) };
    Ok(Some(ExternalAgentRow {
        id: row.try_get("id").map_err(|error| {
            ApiError::from(libredev_common::Error::from_source(
                "read external agent id",
                Box::new(error),
            ))
        })?,
        name: row.try_get("name").unwrap_or_default(),
        architecture: row.try_get("architecture").unwrap_or_default(),
        operating_system: row.try_get("operating_system").unwrap_or_default(),
        auth_kind: row
            .try_get::<String, _>("auth_kind")
            .unwrap_or_else(|_| "token".to_owned()),
    }))
}

/// Plaintext install token of one agent from the build's terraform state:
/// the `attributes.token` of the external-agent instance whose
/// `attributes.id` matches. Empty strings read as absent (instance-id
/// agents mint exactly that).
fn state_agent_token(state: &[u8], agent_id: Uuid) -> Option<String> {
    let document = serde_json::from_slice::<serde_json::Value>(state).ok()?;
    let resources = document.get("resources")?.as_array()?;
    for resource in resources {
        let resource_type = resource.get("type")?.as_str()?;
        if !EXTERNAL_AGENT_RESOURCE_TYPES.contains(&resource_type) {
            continue;
        }
        for instance in resource.get("instances")?.as_array()? {
            let attributes = instance.get("attributes")?;
            let id = attributes.get("id")?.as_str()?;
            if Uuid::parse_str(id).ok()? != agent_id {
                continue;
            }
            return attributes
                .get("token")?
                .as_str()
                .filter(|token| !token.is_empty())
                .map(str::to_owned);
        }
    }
    None
}

/// Exact instance-identity provider declaration for one external agent. The
/// provider-specific auth aliases are accepted as a compatibility fallback;
/// an explicitly present but empty/invalid `identity_provider` is not allowed
/// to fall back to a different provider.
fn state_agent_identity_provider(state: &[u8], agent_id: Uuid) -> Option<String> {
    let document = serde_json::from_slice::<serde_json::Value>(state).ok()?;
    let resources = document.get("resources")?.as_array()?;
    for resource in resources {
        let resource_type = resource.get("type")?.as_str()?;
        if !EXTERNAL_AGENT_RESOURCE_TYPES.contains(&resource_type) {
            continue;
        }
        for instance in resource.get("instances")?.as_array()? {
            let attributes = instance.get("attributes")?;
            let id = attributes.get("id")?.as_str()?;
            if Uuid::parse_str(id).ok()? != agent_id {
                continue;
            }
            if let Some(declared) = attributes.get("identity_provider") {
                return declared
                    .as_str()
                    .filter(|provider| !provider.is_empty())
                    .map(str::to_owned);
            }
            return attributes
                .get("auth")?
                .as_str()
                .filter(|auth| IDENTITY_PROVIDER_VALUES.contains(auth))
                .map(str::to_owned);
        }
    }
    None
}

/// The deployment's reachable base URL: the configured access URL (without
/// its trailing slash — `Url`'s display keeps one), the listener address in
/// its place (the `/buildinfo` fallback).
fn access_url(state: &AppState) -> String {
    state.config.access_url.as_ref().map_or_else(
        || format!("http://{}", state.config.http_address),
        |url| url.as_str().trim_end_matches('/').to_owned(),
    )
}

/// Install-script URL the command pipes.
fn init_script_url(access_url: &str, os: &str, arch: &str) -> String {
    format!("{access_url}/api/v1/init-script/{os}/{arch}")
}

/// The copyable install command for one platform, in the reference
/// external-agent shape: POSIX shells pipe the script with the token in the
/// environment; Windows PowerShell sets the variable and pipes to `iex`.
/// Tokens are base62/base64url ASCII, so the quoted form is safe verbatim.
#[must_use]
pub fn install_command(access_url: &str, os: &str, arch: &str, token: &str) -> String {
    let url = init_script_url(access_url, os, arch);
    if os == "windows" {
        format!("$env:LIBREDEV_AGENT_TOKEN={token:?}; iwr -useb {url:?} | iex")
    } else {
        format!("curl -fsSL {url:?} | LIBREDEV_AGENT_TOKEN={token:?} sh")
    }
}

/// Token-free install command for an instance-identity agent. The agent name
/// is included so multiple agents on one cloud instance can be disambiguated
/// by the exchange route.
#[must_use]
pub fn identity_install_command(
    access_url: &str,
    os: &str,
    arch: &str,
    provider: &str,
    agent_name: &str,
) -> String {
    let url = init_script_url(access_url, os, arch);
    if os == "windows" {
        format!(
            "$env:LIBREDEV_AGENT_AUTH={provider:?}; $env:LIBREDEV_AGENT_NAME={agent_name:?}; \
             iwr -useb {url:?} | iex"
        )
    } else {
        format!(
            "curl -fsSL {url:?} | LIBREDEV_AGENT_AUTH={provider:?} \
             LIBREDEV_AGENT_NAME={agent_name:?} sh"
        )
    }
}

/// `GET /init-script/{os}/{arch}`: the platform installer script. Public by
/// design — the script contains no secret; the token or exact identity
/// provider is supplied by the command that pipes it.
async fn init_script(
    State(state): State<AppState>,
    Path((os, arch)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    validate_script_target(&os, &arch)?;
    let access_url = access_url(&state);
    let binary_url = format!("{access_url}/api/v1/init-script/{os}/{arch}/binary");
    let (content_type, body) = if os == "windows" {
        (
            "text/plain; charset=utf-8",
            powershell_script(&access_url, &binary_url),
        )
    } else {
        (
            "text/x-shellscript; charset=utf-8",
            posix_script(&access_url, &binary_url),
        )
    };
    Ok((
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::CONTENT_TYPE,
                HeaderValue::from_maybe_shared(content_type.to_owned())
                    .unwrap_or_else(|_| HeaderValue::from_static("text/plain")),
            ),
        ],
        body,
    )
        .into_response())
}

/// `GET /init-script/{os}/{arch}/binary`: the packaged agent binary for the
/// pair, streamed from `external_agent_binary_dir`.
async fn init_script_binary(
    State(state): State<AppState>,
    Path((os, arch)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    validate_script_target(&os, &arch)?;
    let configured = state
        .config
        .external_agent_binary_dir
        .as_deref()
        .ok_or_else(|| {
            tracing::debug!(
                "external-agent binary requested but external_agent_binary_dir is unset"
            );
            ApiError::from(libredev_common::Error::not_found())
        })?;
    let path = binary_path(configured, &os, &arch);
    let bytes = tokio::fs::read(&path).await.map_err(|error| {
        tracing::debug!(path = %path.display(), error = %error, "external agent binary unreadable");
        ApiError::from(libredev_common::Error::not_found())
    })?;
    Ok((
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_maybe_shared(
                    format!("attachment; filename=\"{}\"", binary_file_name(&os, &arch))
                        .into_bytes(),
                )
                .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
            ),
        ],
        bytes,
    )
        .into_response())
}

fn validate_script_target(os: &str, arch: &str) -> Result<(), ApiError> {
    if SCRIPT_OS_VALUES.contains(&os) && SCRIPT_ARCH_VALUES.contains(&arch) {
        return Ok(());
    }
    Err(ApiError::from(libredev_common::Error::validation(format!(
        "No install script is published for {os}/{arch}; supported operating systems are {} and \
         supported architectures are {}.",
        SCRIPT_OS_VALUES.join(", "),
        SCRIPT_ARCH_VALUES.join(", ")
    ))))
}

/// File name the binary routes serve from `external_agent_binary_dir`.
/// Windows pairs carry the `.exe` suffix; everything else is a bare ELF /
/// Mach-O file.
fn binary_file_name(os: &str, arch: &str) -> String {
    if os == "windows" {
        format!("libredev-agent-{os}-{arch}.exe")
    } else {
        format!("libredev-agent-{os}-{arch}")
    }
}

fn binary_path(dir: &str, os: &str, arch: &str) -> std::path::PathBuf {
    std::path::Path::new(dir).join(binary_file_name(os, arch))
}

/// POSIX installer: fetch, mark executable, and exec the agent with the
/// dial-home URL baked in. A token selects the legacy path; without one, a
/// supported identity provider is required and preserved for the agent.
fn posix_script(access_url: &str, binary_url: &str) -> String {
    format!(
        "#!/bin/sh\n\
         # libredev external agent installer ({binary_url})\n\
         set -eu\n\
         if [ -z \"${{LIBREDEV_AGENT_TOKEN:-}}\" ] && [ -z \"${{LIBREDEV_AGENT_TOKEN_FILE:-}}\" ]; then\n\
         \x20 if [ -z \"${{LIBREDEV_AGENT_AUTH:-}}\" ]; then\n\
         \x20 \x20 echo \"LIBREDEV_AGENT_TOKEN or LIBREDEV_AGENT_AUTH is required; set LIBREDEV_AGENT_AUTH to aws-instance-identity, azure-instance-identity, or google-instance-identity for instance identity\" >&2\n\
         \x20 \x20 exit 1\n\
         \x20 fi\n\
         \x20 case \"$LIBREDEV_AGENT_AUTH\" in\n\
         \x20 \x20 aws-instance-identity|azure-instance-identity|google-instance-identity) ;;\n\
         \x20 \x20 *) echo \"Unsupported LIBREDEV_AGENT_AUTH; expected aws-instance-identity, azure-instance-identity, or google-instance-identity\" >&2; exit 1 ;;\n\
         \x20 esac\n\
         \x20 export LIBREDEV_AGENT_AUTH\n\
         fi\n\
         tmp=$(mktemp \"${{TMPDIR:-/tmp}}/libredev-agent.XXXXXX\")\n\
         if command -v curl >/dev/null 2>&1; then\n\
         \x20 curl -fsSL '{binary_url}' -o \"$tmp\"\n\
         else\n\
         \x20 wget -qO \"$tmp\" '{binary_url}'\n\
         fi\n\
         chmod +x \"$tmp\"\n\
         LIBREDEV_AGENT_URL='{access_url}' exec \"$tmp\"\n"
    )
}

/// PowerShell installer equivalent of [`posix_script`].
fn powershell_script(access_url: &str, binary_url: &str) -> String {
    format!(
        "# libredev external agent installer ({binary_url})\n\
         if ([string]::IsNullOrWhiteSpace($env:LIBREDEV_AGENT_TOKEN) && [string]::IsNullOrWhiteSpace($env:LIBREDEV_AGENT_TOKEN_FILE)) {{\n\
         \x20 if ([string]::IsNullOrWhiteSpace($env:LIBREDEV_AGENT_AUTH)) {{\n\
         \x20 \x20 Write-Error \"LIBREDEV_AGENT_TOKEN or LIBREDEV_AGENT_AUTH is required; set LIBREDEV_AGENT_AUTH to aws-instance-identity, azure-instance-identity, or google-instance-identity for instance identity\"\n\
         \x20 \x20 exit 1\n\
         \x20 }}\n\
         \x20 $identityProviders = @('aws-instance-identity', 'azure-instance-identity', 'google-instance-identity')\n\
         \x20 if ($identityProviders -notcontains $env:LIBREDEV_AGENT_AUTH) {{\n\
         \x20 \x20 Write-Error \"Unsupported LIBREDEV_AGENT_AUTH; expected aws-instance-identity, azure-instance-identity, or google-instance-identity\"\n\
         \x20 \x20 exit 1\n\
         \x20 }}\n\
         \x20 $env:LIBREDEV_AGENT_AUTH = [string]$env:LIBREDEV_AGENT_AUTH\n\
         }}\n\
         $bin = Join-Path $env:TEMP \"{binary_name}\"\n\
         Invoke-WebRequest -UseBasicParsing \"{binary_url}\" -OutFile $bin\n\
         $env:LIBREDEV_AGENT_URL = \"{access_url}\"\n\
         & $bin\n",
        binary_name = binary_file_name("windows", "amd64")
    )
}

#[cfg(test)]
mod tests {
    use super::{
        binary_file_name, identity_install_command, init_script_url, install_command, posix_script,
        powershell_script, state_agent_identity_provider, state_agent_token,
        validate_script_target,
    };
    use uuid::Uuid;

    fn state_json(id: &str, token: &str, resource_type: &str, auth: Option<&str>) -> Vec<u8> {
        let auth = auth
            .map(|a| format!(",\"auth\":\"{a}\""))
            .unwrap_or_default();
        format!(
            "{{\"resources\":[{{\"type\":\"{resource_type}\",\"instances\":[{{\"attributes\":\
             {{\"id\":\"{id}\",\"token\":\"{token}\"{auth}}}}}]}}]}}"
        )
        .into_bytes()
    }

    fn identity_state_json(id: &str, auth: &str, provider: Option<&str>) -> Vec<u8> {
        let provider = provider
            .map(|provider| format!(",\"identity_provider\":\"{provider}\""))
            .unwrap_or_default();
        format!(
            "{{\"resources\":[{{\"type\":\"libredev_external_agent\",\"instances\":[{{\"attributes\":\
             {{\"id\":\"{id}\",\"token\":\"\",\"auth\":\"{auth}\"{provider}}}}}]}}]}}"
        )
        .into_bytes()
    }

    #[test]
    fn install_commands_match_the_reference_shapes() {
        let linux = install_command(
            "http://127.0.0.1:3001",
            "linux",
            "amd64",
            "ldv_ag_abc_secret",
        );
        assert_eq!(
            linux,
            "curl -fsSL \"http://127.0.0.1:3001/api/v1/init-script/linux/amd64\" | \
             LIBREDEV_AGENT_TOKEN=\"ldv_ag_abc_secret\" sh"
        );
        let windows = install_command(
            "http://127.0.0.1:3001",
            "windows",
            "amd64",
            "ldv_ag_abc_secret",
        );
        assert_eq!(
            windows,
            "$env:LIBREDEV_AGENT_TOKEN=\"ldv_ag_abc_secret\"; \
             iwr -useb \"http://127.0.0.1:3001/api/v1/init-script/windows/amd64\" | iex"
        );
        assert_eq!(
            init_script_url("https://ldv.example", "macos", "arm64"),
            "https://ldv.example/api/v1/init-script/macos/arm64"
        );
    }

    #[test]
    fn identity_commands_are_token_free_and_preserve_provider_and_agent_name() {
        for provider in [
            "aws-instance-identity",
            "azure-instance-identity",
            "google-instance-identity",
        ] {
            let linux = identity_install_command(
                "https://ldv.example",
                "linux",
                "amd64",
                provider,
                "metal",
            );
            assert_eq!(
                linux,
                format!(
                    "curl -fsSL \"https://ldv.example/api/v1/init-script/linux/amd64\" | \
                     LIBREDEV_AGENT_AUTH=\"{provider}\" LIBREDEV_AGENT_NAME=\"metal\" sh"
                )
            );
            assert!(!linux.contains("LIBREDEV_AGENT_TOKEN"));
            assert!(!linux.contains("ldv_ag_"));

            let windows = identity_install_command(
                "https://ldv.example",
                "windows",
                "amd64",
                provider,
                "metal",
            );
            assert_eq!(
                windows,
                format!(
                    "$env:LIBREDEV_AGENT_AUTH=\"{provider}\"; $env:LIBREDEV_AGENT_NAME=\"metal\"; \
                     iwr -useb \"https://ldv.example/api/v1/init-script/windows/amd64\" | iex"
                )
            );
            assert!(!windows.contains("LIBREDEV_AGENT_TOKEN"));
            assert!(!windows.contains("ldv_ag_"));
        }
    }

    #[test]
    fn state_identity_provider_extracts_exact_declaration_and_aliases() {
        let id = Uuid::now_v7();
        let state = identity_state_json(
            &id.to_string(),
            "instance-id",
            Some("azure-instance-identity"),
        );
        assert_eq!(
            state_agent_identity_provider(&state, id).as_deref(),
            Some("azure-instance-identity")
        );
        let alias = identity_state_json(&id.to_string(), "google-instance-identity", None);
        assert_eq!(
            state_agent_identity_provider(&alias, id).as_deref(),
            Some("google-instance-identity")
        );
        let missing = identity_state_json(&id.to_string(), "instance-id", None);
        assert_eq!(state_agent_identity_provider(&missing, id), None);
        let invalid = identity_state_json(&id.to_string(), "instance-id", Some("other"));
        assert_eq!(
            state_agent_identity_provider(&invalid, id).as_deref(),
            Some("other"),
            "the credentials handler validates the provider before using it"
        );
        let empty = identity_state_json(&id.to_string(), "aws-instance-identity", Some(""));
        assert_eq!(state_agent_identity_provider(&empty, id), None);
    }

    #[test]
    fn state_token_extracts_by_agent_id() {
        let id = Uuid::now_v7();
        let state = state_json(
            &id.to_string(),
            "ldv_ag_token",
            "libredev_external_agent",
            None,
        );
        assert_eq!(
            state_agent_token(&state, id).as_deref(),
            Some("ldv_ag_token")
        );
        // coder_* spelling also matches.
        let state = state_json(
            &id.to_string(),
            "ldv_ag_token",
            "coder_external_agent",
            None,
        );
        assert_eq!(
            state_agent_token(&state, id).as_deref(),
            Some("ldv_ag_token")
        );
        // A different agent id in the same document does not match.
        assert_eq!(state_agent_token(&state, Uuid::now_v7()), None);
        // Instance-id agents mint an empty token: reads as absent so the
        // credentials handler cannot leak it.
        let state = state_json(
            &id.to_string(),
            "",
            "libredev_external_agent",
            Some("instance-id"),
        );
        assert_eq!(state_agent_token(&state, id), None);
        // Regular-agent resources are ignored: only external agents answer.
        let state = state_json(&id.to_string(), "ldv_ag_token", "libredev_agent", None);
        assert_eq!(state_agent_token(&state, id), None);
        // Garbage state reads as "no token", never a panic.
        assert_eq!(state_agent_token(b"not json", id), None);
        assert_eq!(state_agent_token(&[], id), None);
    }

    #[test]
    fn scripts_gate_on_the_token_env_and_run_the_binary() {
        let sh = posix_script(
            "http://127.0.0.1:3001",
            "http://127.0.0.1:3001/api/v1/init-script/linux/amd64/binary",
        );
        assert!(sh.starts_with("#!/bin/sh"));
        assert!(sh.contains("LIBREDEV_AGENT_TOKEN"));
        assert!(sh.contains("LIBREDEV_AGENT_URL='http://127.0.0.1:3001'"));
        assert!(sh.contains("exec \"$tmp\""));
        let ps = powershell_script(
            "http://127.0.0.1:3001",
            "http://127.0.0.1:3001/api/v1/init-script/windows/amd64/binary",
        );
        assert!(ps.contains("$env:LIBREDEV_AGENT_TOKEN"));
        assert!(ps.contains("$env:LIBREDEV_AGENT_URL = \"http://127.0.0.1:3001\""));
        assert!(ps.contains("Invoke-WebRequest"));
        assert_eq!(
            binary_file_name("windows", "amd64"),
            "libredev-agent-windows-amd64.exe"
        );
        assert_eq!(
            binary_file_name("linux", "arm64"),
            "libredev-agent-linux-arm64"
        );
    }

    #[test]
    fn scripts_support_identity_and_legacy_token_paths() {
        let sh = posix_script(
            "http://127.0.0.1:3001",
            "http://127.0.0.1:3001/api/v1/init-script/linux/amd64/binary",
        );
        assert!(sh.contains("if [ -z \"${LIBREDEV_AGENT_TOKEN:-}\" ]"));
        assert!(sh.contains("LIBREDEV_AGENT_AUTH"));
        assert!(sh.contains("LIBREDEV_AGENT_TOKEN_FILE"));
        assert!(
            sh.contains("aws-instance-identity|azure-instance-identity|google-instance-identity")
        );
        assert!(sh.contains("export LIBREDEV_AGENT_AUTH"));
        assert!(sh.contains("LIBREDEV_AGENT_TOKEN or LIBREDEV_AGENT_AUTH is required"));
        assert!(sh.contains("Unsupported LIBREDEV_AGENT_AUTH"));
        // The rendered POSIX script is syntactically valid without contacting
        // the binary URL or executing the agent.
        let syntax = std::process::Command::new("sh")
            .arg("-n")
            .arg("-c")
            .arg(&sh)
            .output()
            .expect("run sh syntax check");
        assert!(
            syntax.status.success(),
            "{}",
            String::from_utf8_lossy(&syntax.stderr)
        );

        let ps = powershell_script(
            "http://127.0.0.1:3001",
            "http://127.0.0.1:3001/api/v1/init-script/windows/amd64/binary",
        );
        assert!(ps.contains("IsNullOrWhiteSpace($env:LIBREDEV_AGENT_TOKEN)"));
        assert!(ps.contains("IsNullOrWhiteSpace($env:LIBREDEV_AGENT_TOKEN_FILE)"));
        assert!(ps.contains("IsNullOrWhiteSpace($env:LIBREDEV_AGENT_AUTH)"));
        assert!(ps.contains("$identityProviders = @('aws-instance-identity', 'azure-instance-identity', 'google-instance-identity')"));
        assert!(ps.contains("$env:LIBREDEV_AGENT_AUTH = [string]$env:LIBREDEV_AGENT_AUTH"));
        assert!(ps.contains("LIBREDEV_AGENT_TOKEN or LIBREDEV_AGENT_AUTH is required"));
        assert!(ps.contains("Unsupported LIBREDEV_AGENT_AUTH"));
        assert!(ps.contains("Invoke-WebRequest"));
    }

    #[cfg(unix)]
    #[test]
    fn posix_script_preserves_identity_and_legacy_token_environments() {
        use std::os::unix::fs::PermissionsExt;

        fn executable(path: &std::path::Path, contents: &str) {
            std::fs::write(path, contents).expect("write executable");
            let mut permissions = std::fs::metadata(path).expect("metadata").permissions();
            permissions.set_mode(0o755);
            std::fs::set_permissions(path, permissions).expect("chmod");
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).expect("bin dir");
        let agent = dir.path().join("fake-agent");
        executable(
            &agent,
            "#!/bin/sh\n\
             printf '%s' \"$LIBREDEV_AGENT_AUTH\" > \"$RESULT_AUTH\"\n\
             printf '%s' \"${LIBREDEV_AGENT_TOKEN:-}\" > \"$RESULT_TOKEN\"\n\
             printf '%s' \"$LIBREDEV_AGENT_NAME\" > \"$RESULT_NAME\"\n\
             printf '%s' \"$LIBREDEV_AGENT_URL\" > \"$RESULT_URL\"\n",
        );
        executable(
            &bin.join("curl"),
            "#!/bin/sh\n\
             output=\n\
             while [ $# -gt 0 ]; do\n\
             \x20 if [ \"$1\" = '-o' ]; then output=$2; shift 2; else shift; fi\n\
             done\n\
             cp \"$FAKE_AGENT\" \"$output\"\n",
        );
        let script = dir.path().join("install.sh");
        std::fs::write(
            &script,
            posix_script("http://control.test", "http://binary.test/agent"),
        )
        .expect("write installer");

        let run = |token: Option<&str>, auth: Option<&str>, suffix: &str| {
            let result_auth = dir.path().join(format!("auth-{suffix}"));
            let result_token = dir.path().join(format!("token-{suffix}"));
            let result_name = dir.path().join(format!("name-{suffix}"));
            let result_url = dir.path().join(format!("url-{suffix}"));
            let mut command = std::process::Command::new("sh");
            command
                .arg(&script)
                .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
                .env("TMPDIR", dir.path())
                .env("FAKE_AGENT", &agent)
                .env("RESULT_AUTH", &result_auth)
                .env("RESULT_TOKEN", &result_token)
                .env("RESULT_NAME", &result_name)
                .env("RESULT_URL", &result_url)
                .env_remove("LIBREDEV_AGENT_TOKEN")
                .env_remove("LIBREDEV_AGENT_TOKEN_FILE")
                .env_remove("LIBREDEV_AGENT_AUTH")
                .env_remove("LIBREDEV_AGENT_NAME");
            if let Some(token) = token {
                command.env("LIBREDEV_AGENT_TOKEN", token);
            }
            if let Some(auth) = auth {
                command.env("LIBREDEV_AGENT_AUTH", auth);
            }
            command.env("LIBREDEV_AGENT_NAME", "metal");
            let output = command.output().expect("run installer");
            (
                output,
                std::fs::read_to_string(result_auth).ok(),
                std::fs::read_to_string(result_token).ok(),
                std::fs::read_to_string(result_name).ok(),
                std::fs::read_to_string(result_url).ok(),
            )
        };

        let (output, auth, token, name, url) = run(None, Some("aws-instance-identity"), "identity");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(auth.as_deref(), Some("aws-instance-identity"));
        assert_eq!(token.as_deref(), Some(""));
        assert_eq!(name.as_deref(), Some("metal"));
        assert_eq!(url.as_deref(), Some("http://control.test"));

        let (output, auth, token, _, url) = run(Some("ldv_ag_legacy"), None, "legacy");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(auth.as_deref(), Some(""));
        assert_eq!(token.as_deref(), Some("ldv_ag_legacy"));
        assert_eq!(url.as_deref(), Some("http://control.test"));

        let (output, _, _, _, _) = run(None, None, "missing");
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("LIBREDEV_AGENT_TOKEN or LIBREDEV_AGENT_AUTH is required")
        );
        let (output, _, _, _, _) = run(None, Some("instance-id"), "invalid");
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("Unsupported LIBREDEV_AGENT_AUTH")
        );
    }

    #[test]
    fn validate_script_target_accepts_the_provider_matrix() {
        for os in ["linux", "windows", "macos", "freebsd", "openbsd"] {
            for arch in ["amd64", "armv7", "arm64"] {
                assert!(validate_script_target(os, arch).is_ok(), "{os}/{arch}");
            }
        }
        assert!(validate_script_target("plan9", "amd64").is_err());
        assert!(validate_script_target("linux", "sparc").is_err());
        // Path parameters never reach the filesystem unvalidated.
        assert!(validate_script_target("..", "amd64").is_err());
    }

    #[test]
    fn routers_assemble_without_conflicts() {
        // Two registrations of the same path panic inside axum's router;
        // assembling both routers here keeps the mount contract honest.
        let _ = super::routes();
        let _ = super::init_script_routes();
    }
}

//! Operational read surfaces for the dashboard's region menu and System page.
//!
//! Regions are projected from the same relay map as `/mesh/relaymap`, but this
//! module deliberately exposes only browser-safe names, health, and public app
//! base URLs. Deployment configuration is an explicit allow-list: serializing
//! `ServerConfig` would be unsafe because it contains credentials, connection
//! strings, and key material even when individual fields redact themselves.

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
    routing::get,
};
use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Value, json};
use url::Url;

pub use libredev_types::deployment::{
    SshConfigResponse, filter_ssh_config_options, validate_hostname_prefix,
    validate_hostname_suffix, validate_ssh_config, validate_ssh_config_option,
};

use crate::{
    ApiError, ApiResult, AppState,
    authn::AuthContext,
    authorization::{Action, Authorizer, Resource},
    health::{SectionReport, Severity},
};

const DEPLOYMENT_CONFIG_RESOURCE: &str = "deployment_config";
const UNKNOWN_REGION_HEALTH: &str = "REGION_HEALTH_UNAVAILABLE";
const DEFAULT_SSH_HOSTNAME_PREFIX: &str = "libredev-";
const DEFAULT_SSH_HOSTNAME_SUFFIX: &str = "libredev.internal";

/// Mount the operational read routes relative to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/regions", get(regions))
        .route("/deployment/config", get(deployment_config))
        .route("/deployment/stats", get(deployment_stats))
        .route("/deployment/ssh", get(deployment_ssh))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RegionHealthStatus {
    Ok,
    Warning,
    Error,
    Unknown,
}

/// Browser-safe health for one region. Warning codes are stable identifiers;
/// arbitrary probe detail is never serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegionHealth {
    pub status: RegionHealthStatus,
    pub warnings: Vec<String>,
    pub connected_peers: Option<u64>,
    pub expected_peers: Option<u64>,
}

impl RegionHealth {
    fn from_report(report: &SectionReport) -> Self {
        let status = match report.severity {
            Severity::Ok => RegionHealthStatus::Ok,
            Severity::Warning => RegionHealthStatus::Warning,
            Severity::Error => RegionHealthStatus::Error,
        };
        Self {
            status,
            warnings: report
                .warnings
                .iter()
                .map(|warning| warning.code.to_owned())
                .collect(),
            connected_peers: report.detail.get("connected_peers").and_then(Value::as_u64),
            expected_peers: report.detail.get("expected_peers").and_then(Value::as_u64),
        }
    }

    fn unknown() -> Self {
        Self {
            status: RegionHealthStatus::Unknown,
            warnings: vec![UNKNOWN_REGION_HEALTH.to_owned()],
            connected_peers: None,
            expected_peers: None,
        }
    }
}

/// `GET /regions` response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegionsResponse {
    pub regions: Vec<Region>,
}

/// One configured relay region and its dashboard entry points. The app URL
/// fields are bases, not workspace- or app-specific URLs; callers supply the
/// app identity when opening one. Empty strings mean that form is unavailable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Region {
    pub id: String,
    pub name: String,
    pub display_name: String,
    pub icon_url: String,
    pub healthy: bool,
    pub path_app_url: String,
    pub wildcard_hostname: String,
    pub subdomain_app_url: Option<String>,
    /// Deployment-wide custom token handlers available to app launch. Remote
    /// regions deliberately carry an empty list.
    pub token_handler_allowlist: Vec<String>,
    pub code: String,
    pub health: RegionHealth,
}

/// Metadata for one resolved deployment option. A redacted option always has
/// a null value, regardless of whether a secret was configured.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DeploymentOption {
    pub name: &'static str,
    #[serde(rename = "type")]
    pub value_type: &'static str,
    pub value: Value,
    pub description: &'static str,
    pub redacted: bool,
}

/// Read-only deployment configuration response. `config` contains the same
/// allow-listed values keyed by option name; sensitive entries are null.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DeploymentConfig {
    pub read_only: bool,
    pub config: BTreeMap<String, Value>,
    pub options: Vec<DeploymentOption>,
}

fn no_store_json<T: Serialize>(value: T) -> Response {
    let mut response = Json(value).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// A URL is public only when it cannot carry userinfo, query credentials, or
/// fragment credentials. Unsafe values are omitted rather than sanitized into
/// a plausible but different configuration value.
fn public_url(url: Option<&Url>) -> Option<String> {
    let url = url?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    Some(url.to_string())
}

fn wildcard_hostname(state: &AppState) -> String {
    let configured = state.config.wildcard_domain.as_deref().or_else(|| {
        state
            .config
            .wildcard_access_url
            .as_ref()
            .and_then(Url::host_str)
    });
    let Some(domain) =
        configured.map(|domain| domain.trim_start_matches("*.").trim_end_matches('.'))
    else {
        return String::new();
    };
    if domain.is_empty() {
        String::new()
    } else {
        format!("*.{domain}")
    }
}

fn safe_option(
    name: &'static str,
    value_type: &'static str,
    description: &'static str,
    value: Value,
) -> DeploymentOption {
    DeploymentOption {
        name,
        value_type,
        value,
        description,
        redacted: false,
    }
}

fn redacted_option(
    name: &'static str,
    value_type: &'static str,
    description: &'static str,
) -> DeploymentOption {
    DeploymentOption {
        name,
        value_type,
        value: Value::Null,
        description,
        redacted: true,
    }
}

fn url_option(
    name: &'static str,
    description: &'static str,
    url: Option<&Url>,
) -> DeploymentOption {
    match url {
        Some(_) if public_url(url).is_none() => redacted_option(name, "string", description),
        _ => safe_option(
            name,
            "string",
            description,
            public_url(url).map_or(Value::Null, Value::String),
        ),
    }
}

fn duration_ms(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Build the explicit safe configuration view. Sensitive entries are metadata
/// only; their values are never read, revealed, masked, or included.
fn deployment_config_view(state: &AppState) -> DeploymentConfig {
    let config = state.config.as_ref();
    let mut options = vec![
        url_option(
            "access_url",
            "Public URL users and workspaces dial.",
            config.access_url.as_ref(),
        ),
        url_option(
            "wildcard_access_url",
            "Public wildcard URL used for workspace app hostnames.",
            config.wildcard_access_url.as_ref(),
        ),
        safe_option(
            "redirect_to_access_url",
            "boolean",
            "Redirect requests whose host does not match access_url.",
            json!(config.redirect_to_access_url),
        ),
        safe_option(
            "http_address",
            "string",
            "Control-plane listener address.",
            json!(config.http_address.to_string()),
        ),
        safe_option(
            "path_apps",
            "boolean",
            "Whether dashboard-hosted path-form app traffic is configured.",
            json!(config.path_apps),
        ),
        safe_option(
            "browser_only",
            "boolean",
            "Whether non-browser connections to workspaces (raw SSH tunnel, TCP port forward, non-session terminal tickets, desktop SSH transports) are refused deployment-wide.",
            json!(config.browser_only),
        ),
        safe_option(
            "disable_owner_role_workspace_execution",
            "boolean",
            "Whether the owner role's site-wide workspace connect privilege is removed (workspace owners and explicitly granted roles keep their own access).",
            json!(config.disable_owner_role_workspace_execution),
        ),
        safe_option(
            "experiments.fleet_build_updates",
            "boolean",
            "Whether the closed fleet build-updates experiment is enabled.",
            json!(config.experiments.fleet_build_updates),
        ),
        safe_option(
            "experiments.fleet_notifications",
            "boolean",
            "Whether the closed fleet-notifications experiment is enabled.",
            json!(config.experiments.fleet_notifications),
        ),
        safe_option(
            "token_handler_allowlist",
            "array",
            "Custom-protocol external app handlers allowed to receive click-time tokens.",
            json!(config.token_handler_allowlist.as_slice()),
        ),
        safe_option(
            "mesh.enable",
            "boolean",
            "Whether the mesh coordinator runs.",
            json!(config.mesh.enable),
        ),
        safe_option(
            "mesh.wireguard_port",
            "integer",
            "UDP port advertised for direct WireGuard connections.",
            json!(config.mesh.wireguard_port),
        ),
        safe_option(
            "relay.enable",
            "boolean",
            "Whether the embedded relay runs.",
            json!(config.relay.enable),
        ),
        safe_option(
            "relay.force_websockets",
            "boolean",
            "Whether relay sessions require WebSocket transport.",
            json!(config.relay.force_websockets),
        ),
        safe_option(
            "relay.stun_enabled",
            "boolean",
            "Whether endpoints may use STUN discovery.",
            json!(config.relay.stun_enabled),
        ),
        safe_option(
            "relay.region_id",
            "string",
            "Configured relay region identifier.",
            json!(config.relay.region_id),
        ),
        safe_option(
            "relay.region_code",
            "string",
            "Configured relay region code.",
            json!(config.relay.region_code),
        ),
        url_option(
            "relay.url",
            "Advertised relay URL.",
            config.relay.url.as_ref(),
        ),
        url_option(
            "relay.config_url",
            "Optional relay configuration URL.",
            config.relay.config_url.as_ref(),
        ),
        safe_option(
            "provisioner.healthcheck_address",
            "string",
            "Standalone provisioner health listener address.",
            json!(config.provisioner.healthcheck_address.to_string()),
        ),
        safe_option(
            "provisioner.daemon_address",
            "string",
            "Embedded provisioner daemon listener address.",
            json!(config.provisioner.daemon_address.to_string()),
        ),
        safe_option(
            "edge.healthcheck_address",
            "string",
            "Edge health and metrics listener address.",
            json!(config.edge.healthcheck_address.to_string()),
        ),
        safe_option(
            "health.address",
            "string",
            "Dedicated control-plane health listener address.",
            json!(config.health.address.to_string()),
        ),
        safe_option(
            "health.check_refresh_ms",
            "integer",
            "Full health report cache lifetime in milliseconds.",
            json!(duration_ms(config.health.check_refresh)),
        ),
        safe_option(
            "health.check_threshold_database_ms",
            "integer",
            "Database latency threshold in milliseconds.",
            json!(duration_ms(config.health.check_threshold_database)),
        ),
        safe_option(
            "metrics.enable",
            "boolean",
            "Whether the dedicated metrics listener is enabled.",
            json!(config.metrics.enable),
        ),
        safe_option(
            "metrics.address",
            "string",
            "Dedicated metrics listener address.",
            json!(config.metrics.address.to_string()),
        ),
        safe_option(
            "metrics.refresh_interval_ms",
            "integer",
            "Metrics refresh interval in milliseconds.",
            json!(duration_ms(config.metrics.refresh_interval)),
        ),
        safe_option(
            "session.token_ttl_ms",
            "integer",
            "Browser session idle lifetime in milliseconds.",
            json!(duration_ms(config.session.token_ttl)),
        ),
        safe_option(
            "session.absolute_ttl_ms",
            "integer",
            "Browser session absolute lifetime in milliseconds.",
            json!(duration_ms(config.session.absolute_ttl)),
        ),
        safe_option(
            "token.max_ttl_ms",
            "integer",
            "Maximum API token lifetime in milliseconds.",
            json!(duration_ms(config.token.max_ttl)),
        ),
        safe_option(
            "agent.disconnect_grace_ms",
            "integer",
            "Workspace agent disconnect grace period in milliseconds.",
            json!(duration_ms(config.agent.disconnect_grace)),
        ),
        safe_option(
            "agent.token_ttl_ms",
            "integer",
            "Workspace token lifetime in milliseconds.",
            json!(duration_ms(config.agent.token_ttl)),
        ),
        safe_option(
            "mfa.require_mfa",
            "string",
            "Deployment-wide second-factor policy.",
            json!(config.mfa.require_mfa.as_str()),
        ),
        safe_option(
            "mfa.passkey_only_when_enrolled",
            "boolean",
            "Whether passkeys replace passwords for enrolled users.",
            json!(config.mfa.passkey_only_when_enrolled),
        ),
        safe_option(
            "initial_setup.password_enabled",
            "boolean",
            "Whether the first-account password form is served.",
            json!(config.initial_setup.password_enabled),
        ),
        safe_option(
            "devcontainers_enabled",
            "boolean",
            "Master switch for devcontainer creation.",
            json!(config.devcontainers_enabled),
        ),
        safe_option(
            "template_builder_enabled",
            "boolean",
            "Master switch for the template builder catalog and compose routes.",
            json!(config.template_builder_enabled),
        ),
        safe_option(
            "devcontainers_max_containers_per_workspace",
            "integer",
            "Maximum child containers per workspace.",
            json!(config.devcontainers_max_containers_per_workspace),
        ),
        safe_option(
            "devcontainers_gpu_enabled",
            "boolean",
            "Whether child containers may request GPUs.",
            json!(config.devcontainers_gpu_enabled),
        ),
        safe_option(
            "devcontainers_child_cpu_default_milli",
            "integer",
            "Default child CPU allocation in milli-cores.",
            json!(config.devcontainers_child_cpu_default_milli),
        ),
        safe_option(
            "devcontainers_child_memory_default_mb",
            "integer",
            "Default child memory allocation in megabytes.",
            json!(config.devcontainers_child_memory_default_mb),
        ),
        safe_option(
            "dangerous_disable_rate_limits",
            "boolean",
            "Whether API rate limiting is disabled.",
            json!(config.dangerous_disable_rate_limits),
        ),
        safe_option(
            "dangerous_ephemeral_auth",
            "boolean",
            "Whether database-backed assemblies may use ephemeral auth.",
            json!(config.dangerous_ephemeral_auth),
        ),
        safe_option(
            "ephemeral",
            "boolean",
            "Whether state is discarded when the server exits.",
            json!(config.ephemeral),
        ),
        safe_option(
            "migrate_never",
            "boolean",
            "Whether startup migrations are disabled.",
            json!(config.migrate_never),
        ),
        // The following entries intentionally contain no value. They document
        // that sensitive configuration exists as a concept without exposing
        // root keys, credentials, PSKs, tokens, or connection strings.
        redacted_option(
            "secret_key",
            "string",
            "Deployment root key; never returned.",
        ),
        redacted_option(
            "postgres.url",
            "string",
            "PostgreSQL connection string; never returned.",
        ),
        redacted_option(
            "oidc.client_secret",
            "string",
            "OIDC client secret; never returned.",
        ),
        redacted_option(
            "oidc.flow_cookie_key",
            "string",
            "OIDC flow cookie key; never returned.",
        ),
        redacted_option(
            "provisioner.psk",
            "string",
            "Provisioner pre-shared key; never returned.",
        ),
        redacted_option(
            "initial_setup.setup_token",
            "string",
            "First-run setup token; never returned.",
        ),
        redacted_option(
            "external_auth",
            "array",
            "Structured external-auth credentials; never returned.",
        ),
        redacted_option(
            "smtp",
            "object",
            "SMTP credentials and connection settings; never returned.",
        ),
        redacted_option(
            "devcontainers_docker_host",
            "string",
            "Docker connection string; never returned.",
        ),
    ];
    // Runtime PostgreSQL authentication metadata (gate 100,
    // `reports/rds-production-metadata-integration.md`): installed by boot
    // from the actual connector composition, this is the reviewed additive
    // transport for the credential-free support projection. Only the closed
    // mode strings and the refresh-window seconds can ever appear here — an
    // unknown mode (a defensive branch; boot refuses one) projects nothing,
    // and the `postgres.url` entry above stays fully redacted.
    if let Some(metadata) = &state.postgres_authentication {
        if matches!(metadata.authentication_mode, "password" | "awsiamrds") {
            options.push(safe_option(
                "postgres.authentication_mode",
                "string",
                "Runtime PostgreSQL authentication mode adopted by boot (`password` or `awsiamrds`); credential-free.",
                json!(metadata.authentication_mode),
            ));
            options.push(safe_option(
                "postgres.refresh_before_seconds",
                "integer",
                "Seconds before expiry at which the runtime credential connector refreshes; credential-free.",
                json!(metadata.refresh_before_seconds),
            ));
        }
    }
    // Keep the response deterministic if another safe field is added above.
    options.sort_by(|left, right| left.name.cmp(right.name));
    let config = options
        .iter()
        .map(|option| {
            (
                option.name.to_owned(),
                if option.redacted {
                    Value::Null
                } else {
                    option.value.clone()
                },
            )
        })
        .collect();
    DeploymentConfig {
        read_only: true,
        config,
        options,
    }
}

/// `GET /api/v1/regions`: authenticated relay regions with real mesh health
/// for embedded regions and honest `unknown` health where no probe exists.
async fn regions(State(state): State<AppState>, auth: AuthContext) -> ApiResult<Response> {
    auth.require_scope("read")?;
    let map = crate::workspace_proxy::store::compose_relay_map(&state);
    let path_app_url = if state.options.path_apps_enable {
        public_url(state.config.access_url.as_ref()).unwrap_or_default()
    } else {
        String::new()
    };
    let subdomain_app_url = public_url(state.config.wildcard_access_url.as_ref());
    let wildcard_hostname = wildcard_hostname(&state);
    let embedded_report = if map.regions.iter().any(|region| region.embedded) {
        Some(state.mesh.probe().await)
    } else {
        None
    };
    // Live proxy facts carry the per-region app wildcard the wire relay map
    // cannot express; join by region id so app URLs resolve against the
    // proxy that serves the region.
    let proxy_facts = state.workspace_proxies.load();
    let regions = map
        .regions
        .into_iter()
        .map(|region| {
            let embedded = region.embedded;
            let proxy = if embedded {
                None
            } else {
                proxy_facts
                    .iter()
                    .find(|facts| facts.region_id == region.region_id)
            };
            let health = if embedded {
                embedded_report
                    .as_ref()
                    .map_or_else(RegionHealth::unknown, |report| {
                        RegionHealth::from_report(report)
                    })
            } else {
                RegionHealth::unknown()
            };
            let display_name = if region.name.is_empty() {
                region.code.clone()
            } else {
                region.name.clone()
            };
            Region {
                id: region.region_id.to_string(),
                name: if embedded {
                    "primary".to_owned()
                } else {
                    region.name
                },
                display_name,
                icon_url: if embedded {
                    String::new()
                } else {
                    proxy.map_or(String::new(), |facts| facts.icon.clone())
                },
                healthy: health.status == RegionHealthStatus::Ok,
                path_app_url: if embedded {
                    path_app_url.clone()
                } else {
                    String::new()
                },
                wildcard_hostname: if embedded {
                    wildcard_hostname.clone()
                } else {
                    proxy.map_or(String::new(), |facts| facts.wildcard_hostname.clone())
                },
                subdomain_app_url: if embedded {
                    subdomain_app_url.clone()
                } else {
                    None
                },
                token_handler_allowlist: if embedded {
                    state.config.token_handler_allowlist.as_slice().to_vec()
                } else {
                    Vec::new()
                },
                code: region.code,
                health,
            }
        })
        .collect();
    Ok(no_store_json(RegionsResponse { regions }))
}

/// `GET /api/v1/deployment/config`: deployment-config read RBAC plus an
/// explicit secret-safe option catalog for the System page.
async fn deployment_config(
    State(state): State<AppState>,
    auth: AuthContext,
    authz: Authorizer,
) -> ApiResult<Response> {
    auth.require_scope("read")?;
    authz.require(Action::Read, &Resource::new(DEPLOYMENT_CONFIG_RESOURCE))?;
    Ok(no_store_json(deployment_config_view(&state)))
}

/// `GET /api/v1/deployment/stats`: deployment-scoped aggregate telemetry.
async fn deployment_stats(
    State(state): State<AppState>,
    auth: AuthContext,
    authz: Authorizer,
) -> ApiResult<Response> {
    let stats = crate::backfill::insights::deployment::stats(&state, &auth, &authz).await?;
    Ok(no_store_json(stats))
}

/// Validate and construct the SSH discovery response. Keeping this separate
/// from the handler lets the configuration owner pass deployment-owned values
/// without weakening the client-side validation contract.
///
/// # Errors
/// Returns a non-sensitive validation message for an unsafe hostname or option.
pub fn validated_ssh_config(
    hostname_prefix: impl Into<String>,
    hostname_suffix: impl Into<String>,
    ssh_config_options: BTreeMap<String, String>,
) -> Result<SshConfigResponse, String> {
    let response = SshConfigResponse {
        hostname_prefix: hostname_prefix.into(),
        hostname_suffix: hostname_suffix.into(),
        ssh_config_options,
    };
    validate_ssh_config(&response)?;
    Ok(response)
}

/// `GET /api/v1/deployment/ssh`: authenticated SSH discovery with the safe
/// defaults used by this deployment. Deployment-owned suffix/option fields are
/// intentionally explicit at this boundary; no serialized `ServerConfig` or
/// credential-bearing value is exposed.
async fn deployment_ssh(State(_state): State<AppState>, auth: AuthContext) -> ApiResult<Response> {
    auth.require_scope("read")?;
    let response = validated_ssh_config(
        DEFAULT_SSH_HOSTNAME_PREFIX,
        DEFAULT_SSH_HOSTNAME_SUFFIX,
        BTreeMap::new(),
    )
    .map_err(|detail| {
        ApiError::from(
            libredev_common::Error::internal("The deployment SSH configuration is invalid.")
                .with_detail(detail),
        )
    })?;
    Ok(no_store_json(response))
}

#[cfg(test)]
mod static_experiment_tests {
    use super::*;

    #[test]
    fn deployment_config_projects_only_safe_effective_experiment_flags() {
        // Keep this state-only unit test on defaults so it cannot change the
        // process policy while the realtime unit tests are running. The
        // integration suite covers disabled and independent snapshots.
        let state = AppState::new(libredev_config::Deployment::default());
        let view = deployment_config_view(&state);
        let build = view
            .options
            .iter()
            .find(|option| option.name == "experiments.fleet_build_updates")
            .expect("build flag option");
        assert_eq!(build.value, json!(true));
        assert!(!build.redacted);
        let notifications = view
            .options
            .iter()
            .find(|option| option.name == "experiments.fleet_notifications")
            .expect("notification flag option");
        assert_eq!(notifications.value, json!(true));
        assert_eq!(view.config["experiments.fleet_build_updates"], json!(true));
        let postgres = view
            .options
            .iter()
            .find(|option| option.name == "postgres.url")
            .expect("redacted postgres option");
        assert!(postgres.redacted);
        assert!(postgres.value.is_null());

        // Connection-policy options ride the safe view on defaults: both
        // project false (today's behavior) and are never redacted.
        let browser_only = view
            .options
            .iter()
            .find(|option| option.name == "browser_only")
            .expect("browser_only option");
        assert_eq!(browser_only.value, json!(false));
        assert!(!browser_only.redacted);
        assert_eq!(view.config["browser_only"], json!(false));
        let owner_exec = view
            .options
            .iter()
            .find(|option| option.name == "disable_owner_role_workspace_execution")
            .expect("disable_owner_role_workspace_execution option");
        assert_eq!(owner_exec.value, json!(false));
        assert!(!owner_exec.redacted);
        assert_eq!(
            view.config["disable_owner_role_workspace_execution"],
            json!(false)
        );
    }
}

#[cfg(test)]
mod postgres_authentication_projection_tests {
    use super::*;

    fn state_with(metadata: Option<libredev_db::SupportBundleMetadata>) -> AppState {
        let mut state = AppState::new(libredev_config::Deployment::default());
        state.postgres_authentication = metadata;
        state
    }

    fn option<'a>(view: &'a DeploymentConfig, name: &str) -> &'a DeploymentOption {
        view.options
            .iter()
            .find(|option| option.name == name)
            .unwrap_or_else(|| panic!("missing option {name}"))
    }

    fn carries_postgres_authentication(view: &DeploymentConfig) -> bool {
        view.options.iter().any(|option| {
            matches!(
                option.name,
                "postgres.authentication_mode" | "postgres.refresh_before_seconds"
            )
        })
    }

    #[test]
    fn awsiamrds_metadata_projects_closed_mode_and_actual_window() {
        let view = deployment_config_view(&state_with(Some(libredev_db::SupportBundleMetadata {
            authentication_mode: "awsiamrds",
            refresh_before_seconds: 45,
        })));
        let mode = option(&view, "postgres.authentication_mode");
        assert_eq!(mode.value, json!("awsiamrds"));
        assert_eq!(mode.value_type, "string");
        assert!(!mode.redacted);
        let window = option(&view, "postgres.refresh_before_seconds");
        assert_eq!(window.value, json!(45));
        assert_eq!(window.value_type, "integer");
        assert!(!window.redacted);
        assert_eq!(view.config["postgres.authentication_mode"], json!("awsiamrds"));
        assert_eq!(view.config["postgres.refresh_before_seconds"], json!(45));
        // The connection string stays redacted next to the new safe entries.
        assert!(option(&view, "postgres.url").redacted);
        assert!(option(&view, "postgres.url").value.is_null());
    }

    #[test]
    fn password_metadata_projects_with_its_actual_window() {
        let view = deployment_config_view(&state_with(Some(libredev_db::SupportBundleMetadata {
            authentication_mode: "password",
            refresh_before_seconds: 12,
        })));
        assert_eq!(option(&view, "postgres.authentication_mode").value, json!("password"));
        assert_eq!(option(&view, "postgres.refresh_before_seconds").value, json!(12));
        assert_eq!(view.config["postgres.refresh_before_seconds"], json!(12));
    }

    #[test]
    fn absent_metadata_projects_no_authentication_options() {
        let view = deployment_config_view(&state_with(None));
        assert!(!carries_postgres_authentication(&view));
        assert!(view.config.get("postgres.authentication_mode").is_none());
        assert!(view.config.get("postgres.refresh_before_seconds").is_none());
        // Consumers must fall back to their honest `unavailable` state; the
        // redacted connection-string entry is the only postgres option.
        assert!(option(&view, "postgres.url").redacted);
    }

    #[test]
    fn unknown_mode_is_omitted_and_never_echoed() {
        // Defensive branch: boot refuses unknown modes, but even a hostile
        // metadata value must not surface its text (it could be
        // credential-shaped or token-bearing) or its window.
        let hostile = libredev_db::SupportBundleMetadata {
            authentication_mode: "postgresql://user:rds-secret@db.internal",
            refresh_before_seconds: 30,
        };
        let view = deployment_config_view(&state_with(Some(hostile)));
        assert!(!carries_postgres_authentication(&view));
        let serialized = serde_json::to_string(&view).expect("serializable");
        assert!(!serialized.contains("rds-secret"), "leaked mode text");
        assert!(!serialized.contains("postgresql://"), "leaked URL-shaped text");
        assert!(!serialized.contains("\"refresh_before_seconds\""), "leaked window");
    }
}

//! Template-version resource projection from the durable import-job payload.
//!
//! Template imports and workspace builds have different persistence lifecycles:
//! the build projector writes workspace rows, while an import only needs to
//! expose its declared graph before any workspace exists. This module therefore
//! decodes `CompletedTemplateImport` on the read path rather than inventing
//! workspace/build rows or touching the build-detail resource fan-out.

use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, Utc};
use libredev_proto::provisioner::v1 as pb;
use libredev_types::agents::{
    Agent, AgentConnectionStatus, AgentHealth, AgentLifecycle, DisplayApp, LogSource, Script,
    ScriptDependency, ScriptDependencyRequirement,
};
use libredev_types::apps::{App, AppHealth, AppHealthcheck, AppOpenIn, AppSharingLevel};
use libredev_types::builds::Transition;
use libredev_types::resources::{Resource, ResourceMetadata};
use prost::Message as _;
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use crate::{ApiError, ApiResult};

const REDACTED_METADATA: &str = "[redacted]";
const REDACTED_ENV: &str = "***REDACTED***";

/// Load and project the import job attached to one template version. The join
/// pins the job to the version and its import kind, so an id from another
/// template can never select a workspace-build or dry-run payload.
pub(crate) async fn load_import_resources(
    pool: &PgPool,
    version_id: Uuid,
) -> ApiResult<Vec<Resource>> {
    let row = sqlx::query(
        "SELECT j.id, j.completed_at, j.terminal_payload,
                j.organization_id AS job_organization_id,
                v.organization_id AS version_organization_id
           FROM template_versions v
           JOIN provisioner_jobs j ON j.id = v.import_job_id
          WHERE v.id = $1 AND j.job_type = 'template_version_import'",
    )
    .bind(version_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        ApiError::from(libredev_common::Error::from_source(
            "load template import resources",
            Box::new(error),
        ))
    })?
    .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;

    let job_id: Uuid = row
        .try_get("id")
        .map_err(|error| db_error("decode import job id", error))?;
    let job_organization_id: Uuid = row
        .try_get("job_organization_id")
        .map_err(|error| db_error("decode import job organization", error))?;
    let version_organization_id: Uuid = row
        .try_get("version_organization_id")
        .map_err(|error| db_error("decode version organization", error))?;
    if job_organization_id != version_organization_id {
        return Err(ApiError::from(libredev_common::Error::not_found()));
    }
    let completed_at: Option<DateTime<Utc>> = row
        .try_get("completed_at")
        .map_err(|error| db_error("decode import completion", error))?;
    let Some(completed_at) = completed_at else {
        return Err(ApiError::from(libredev_common::Error::validation(
            "The template version import has not completed.",
        )));
    };
    let payload: Vec<u8> = row
        .try_get("terminal_payload")
        .map_err(|error| db_error("decode import terminal payload", error))?;
    if payload.is_empty() {
        return Ok(Vec::new());
    }
    let completed = pb::CompletedJob::decode(payload.as_slice()).map_err(|error| {
        ApiError::from(libredev_common::Error::internal(format!(
            "cannot decode template import completion for job {job_id}: {error}"
        )))
    })?;
    let Some(pb::completed_job::Type::TemplateImport(import)) = completed.r#type else {
        // Failed imports use a different terminal message and have no declared
        // graph to inspect. An empty projection is honest; never fall back to
        // another job's resources.
        return Ok(Vec::new());
    };
    project_import(job_id, completed_at, &import).map_err(ApiError::from)
}

/// Load the terminal projection of one authorized template dry-run job. Dry
/// runs do not have workspace/build rows, so their resources are decoded from
/// the same `CompletedJob` envelope the provisionerd persists.
pub(crate) async fn load_dry_run_resources(
    pool: &PgPool,
    job_id: Uuid,
    organization_id: Uuid,
) -> ApiResult<Vec<Resource>> {
    let row = sqlx::query(
        "SELECT completed_at, terminal_payload FROM provisioner_jobs \
         WHERE id = $1 AND job_type = 'template_version_dry_run' AND organization_id = $2",
    )
    .bind(job_id)
    .bind(organization_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| db_error("load template dry-run resources", error))?
    .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;

    let completed_at: Option<DateTime<Utc>> = row
        .try_get("completed_at")
        .map_err(|error| db_error("decode dry-run completion", error))?;
    let Some(completed_at) = completed_at else {
        return Err(ApiError::from(libredev_common::Error::validation(
            "The template dry-run job has not completed.",
        )));
    };
    let payload: Vec<u8> = row
        .try_get("terminal_payload")
        .map_err(|error| db_error("decode dry-run terminal payload", error))?;
    if payload.is_empty() {
        return Ok(Vec::new());
    }
    let completed = pb::CompletedJob::decode(payload.as_slice()).map_err(|error| {
        ApiError::from(libredev_common::Error::internal(format!(
            "cannot decode template dry-run completion for job {job_id}: {error}"
        )))
    })?;
    let Some(pb::completed_job::Type::TemplateDryRun(dry_run)) = completed.r#type else {
        return Ok(Vec::new());
    };
    project_dry_run(job_id, completed_at, &dry_run).map_err(ApiError::from)
}

fn db_error(context: &'static str, error: sqlx::Error) -> ApiError {
    ApiError::from(libredev_common::Error::from_source(
        context,
        Box::new(error),
    ))
}

/// Project one completed import into the existing resource/agent/app wire
/// types. Provider UUIDs are preserved; Terraform addresses and missing ids get
/// deterministic `UUIDv5` values. They remain stable across reads without writing rows.
fn project_import(
    job_id: Uuid,
    completed_at: DateTime<Utc>,
    import: &pb::CompletedTemplateImport,
) -> Result<Vec<Resource>, libredev_common::Error> {
    project_declarations(
        job_id,
        completed_at,
        &[
            (Transition::Start, import.start_resources.as_slice()),
            (Transition::Stop, import.stop_resources.as_slice()),
        ],
    )
}

fn project_dry_run(
    job_id: Uuid,
    completed_at: DateTime<Utc>,
    dry_run: &pb::CompletedTemplateDryRun,
) -> Result<Vec<Resource>, libredev_common::Error> {
    project_declarations(
        job_id,
        completed_at,
        &[(Transition::Start, dry_run.resources.as_slice())],
    )
}

fn project_declarations(
    job_id: Uuid,
    completed_at: DateTime<Utc>,
    declarations: &[(Transition, &[pb::Resource])],
) -> Result<Vec<Resource>, libredev_common::Error> {
    let mut resources = Vec::new();
    let mut seen_resources = HashSet::new();
    for (transition, declarations) in declarations.iter().copied() {
        for (resource_index, declared) in declarations.iter().enumerate() {
            let identity = if declared.id.is_empty() {
                format!(
                    "{}:{}:{}:{resource_index}",
                    declared.name, declared.r#type, declared.module_path
                )
            } else {
                declared.id.clone()
            };
            let derived_id = projection_id(
                job_id,
                &format!("template-resource/v1:{transition}:{identity}"),
            );
            let mut id = Uuid::parse_str(&declared.id).unwrap_or(derived_id);
            if !seen_resources.insert(id) {
                // Start and stop declarations can reuse an address. Preserve a
                // provider UUID where possible, but keep the wire list keyed if
                // the same id occurs in both transitions.
                id = derived_id;
                if !seen_resources.insert(id) {
                    continue;
                }
            }
            let agents = project_agents(id, declared, completed_at)?;
            let mut metadata = project_metadata(&declared.metadata);
            for agent in &declared.agents {
                metadata.extend(project_metadata(&agent.resource_metadata));
            }
            resources.push(Resource {
                id,
                job_id,
                transition,
                kind: declared.r#type.clone(),
                name: declared.name.clone(),
                hidden: declared.hide,
                icon: declared.icon.clone(),
                agents,
                metadata,
                daily_cost_credits: whole_credits(declared.daily_cost),
                daily_cost_ms: None,
                created_at: completed_at,
            });
        }
    }
    resources.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(resources)
}

fn project_agents(
    resource_id: Uuid,
    resource: &pb::Resource,
    completed_at: DateTime<Utc>,
) -> Result<Vec<Agent>, libredev_common::Error> {
    let mut agents = Vec::new();
    let mut seen_agents = HashSet::new();
    for (agent_index, declared) in resource.agents.iter().enumerate() {
        let identity = if declared.id.is_empty() {
            if declared.instance_id.is_empty() {
                format!("{}:{agent_index}", declared.name)
            } else {
                declared.instance_id.clone()
            }
        } else {
            declared.id.clone()
        };
        let derived_id = projection_id(
            resource_id,
            &format!("template-agent/v1:{}:{identity}", resource.id),
        );
        let id = Uuid::parse_str(&declared.id).unwrap_or(derived_id);
        if !seen_agents.insert(id) {
            continue;
        }
        let name = if !declared.name.is_empty() {
            declared.name.clone()
        } else if matches!(
            resource.r#type.as_str(),
            "libredev_agent" | "coder_agent" | "libredev_external_agent" | "coder_external_agent"
        ) && !resource.name.is_empty()
        {
            resource.name.clone()
        } else if !declared.instance_id.is_empty() {
            declared.instance_id.clone()
        } else {
            "agent".to_owned()
        };
        let environment = merged_environment(declared)?
            .into_iter()
            .map(|(key, value)| {
                (
                    key,
                    if value.is_empty() {
                        value
                    } else {
                        REDACTED_ENV.to_owned()
                    },
                )
            })
            .collect();
        let (apps, scripts, log_sources) = project_agent_children(id, declared, completed_at);
        let display_apps = declared
            .display_apps
            .iter()
            .filter_map(|raw| wire_value::<DisplayApp>(raw))
            .filter(|app| *app != DisplayApp::Unknown)
            .collect();
        agents.push(Agent {
            id,
            parent_id: None,
            name,
            resource_id,
            instance_id: declared.instance_id.clone(),
            architecture: if declared.arch.is_empty() {
                "unknown".to_owned()
            } else {
                declared.arch.clone()
            },
            operating_system: if declared.operating_system.is_empty() {
                "unknown".to_owned()
            } else {
                declared.operating_system.clone()
            },
            directory: String::new(),
            expanded_directory: String::new(),
            version: String::new(),
            connection_timeout_seconds: 0,
            first_connected_at: None,
            last_connected_at: None,
            disconnected_at: None,
            started_at: None,
            ready_at: None,
            status: AgentConnectionStatus::Connecting,
            lifecycle_state: AgentLifecycle::Created,
            health: AgentHealth {
                healthy: false,
                reason: "template declaration; no live agent connection".to_owned(),
            },
            environment_variables: environment,
            apps,
            log_sources,
            scripts,
            // Collector declarations are not collected values. Resource-level
            // metadata (including agent-targeted metadata) is projected on the
            // parent resource instead of being mislabeled as live metadata.
            metadata: Vec::new(),
            // A template declaration has no live samples; resource stats are
            // projected only by the authorized agent-detail read.
            resource_stats: None,
            subsystems: Vec::new(),
            display_apps,
            troubleshooting_url: String::new(),
            logs_length: 0,
            logs_overflowed: false,
            created_at: completed_at,
            updated_at: completed_at,
        });
    }
    Ok(agents)
}

fn project_agent_children(
    agent_id: Uuid,
    declared: &pb::Agent,
    completed_at: DateTime<Utc>,
) -> (Vec<App>, Vec<Script>, Vec<LogSource>) {
    let mut apps = Vec::new();
    let mut seen_slugs = HashSet::new();
    for (app_index, app) in declared.apps.iter().enumerate() {
        if app.slug.is_empty() || !seen_slugs.insert(app.slug.clone()) {
            continue;
        }
        let identity = if app.id.is_empty() {
            format!("{}:{app_index}", app.slug)
        } else {
            app.id.clone()
        };
        let has_healthcheck = !app.healthcheck_url.is_empty();
        let app_id = Uuid::parse_str(&app.id)
            .unwrap_or_else(|_| projection_id(agent_id, &format!("template-app/v1:{identity}")));
        apps.push(App {
            id: app_id,
            slug: app.slug.clone(),
            url: (!app.url.is_empty()).then(|| app.url.clone()),
            external: app.external,
            display_name: if app.display_name.is_empty() {
                app.slug.clone()
            } else {
                app.display_name.clone()
            },
            command: (!app.command.is_empty()).then(|| app.command.clone()),
            icon: app.icon.clone(),
            subdomain: app.subdomain,
            // A template declaration has no workspace owner/name yet, so no
            // wildcard hostname can be composed honestly.
            subdomain_name: None,
            sharing_level: match app.share_level.as_str() {
                "authenticated" => AppSharingLevel::Authenticated,
                "organization" => AppSharingLevel::Organization,
                "public" => AppSharingLevel::Public,
                _ => AppSharingLevel::Owner,
            },
            healthcheck: has_healthcheck.then(|| AppHealthcheck {
                url: app.healthcheck_url.clone(),
                interval_ms: app.healthcheck_interval_ms.max(0),
                threshold: app.healthcheck_threshold.max(1),
            }),
            health: if has_healthcheck {
                AppHealth::Initializing
            } else {
                AppHealth::Disabled
            },
            group: (!app.group.is_empty()).then(|| app.group.clone()),
            hidden: app.hidden,
            open_in: match app.open_in.as_str() {
                "tab" => AppOpenIn::Tab,
                "window" => AppOpenIn::Window,
                _ => AppOpenIn::SlimWindow,
            },
            tooltip: app.tooltip.clone(),
            statuses: Vec::new(),
        });
    }

    let mut scripts = Vec::new();
    let mut log_sources = Vec::new();
    let mut script_ids = HashMap::new();
    let mut seen_scripts = HashSet::new();
    let mut projected_indices = Vec::new();
    for (script_index, script) in declared.scripts.iter().enumerate() {
        let identity = if !script.id.is_empty() {
            script.id.clone()
        } else if !script.resource_address.is_empty() {
            script.resource_address.clone()
        } else {
            format!("{}:{script_index}", script.display_name)
        };
        let id = Uuid::parse_str(&script.id)
            .unwrap_or_else(|_| projection_id(agent_id, &format!("template-script/v1:{identity}")));
        if !seen_scripts.insert(id) {
            continue;
        }
        if !script.id.is_empty() {
            script_ids.insert(script.id.clone(), id);
        }
        if !script.resource_address.is_empty() {
            script_ids.insert(script.resource_address.clone(), id);
        }
        let log_source_id = projection_id(id, "template-script-log/v1");
        log_sources.push(LogSource {
            id: log_source_id,
            workspace_agent_id: agent_id,
            display_name: script.display_name.clone(),
            icon: script.icon.clone(),
            created_at: completed_at,
        });
        projected_indices.push((script_index, scripts.len()));
        scripts.push(Script {
            id,
            log_source_id,
            log_path: if script.log_file_path.is_empty() {
                script.log_path.clone()
            } else {
                script.log_file_path.clone()
            },
            script: script.script.clone(),
            cron: script.cron.clone(),
            run_on_start: script.run_on_start,
            run_on_stop: script.run_on_stop,
            start_blocks_login: script.start_on_login || script.start_blocks_login,
            timeout_ms: script.timeout_seconds.max(0).saturating_mul(1000),
            display_name: script.display_name.clone(),
            resource_address: script.resource_address.clone(),
            dependencies: Vec::new(),
            exit_code: None,
            status: None,
        });
    }
    // Resolve after every script id is known so forward and backward references
    // behave identically, while preserving declaration order.
    for (declared_index, projected_index) in projected_indices {
        scripts[projected_index].dependencies = declared.scripts[declared_index]
            .dependencies
            .iter()
            .filter_map(|dependency| {
                let script_id = script_ids.get(&dependency.prerequisite_resource_address)?;
                Some(ScriptDependency {
                    script_id: *script_id,
                    requirement: if dependency.requirement
                        == pb::ScriptDependencyRequirement::Completion as i32
                    {
                        ScriptDependencyRequirement::Completion
                    } else {
                        ScriptDependencyRequirement::Success
                    },
                })
            })
            .collect();
    }
    (apps, scripts, log_sources)
}

fn merged_environment(
    declared: &pb::Agent,
) -> Result<BTreeMap<String, String>, libredev_common::Error> {
    let mut environment: BTreeMap<String, String> = BTreeMap::new();
    for extra in &declared.extra_envs {
        let strategy = if extra.merge_strategy.is_empty() {
            "replace"
        } else {
            extra.merge_strategy.as_str()
        };
        let existing = environment.get(&extra.name).cloned();
        match strategy {
            "error" if existing.is_some() => {
                return Err(libredev_common::Error::validation(format!(
                    "duplicate environment variable {:?}: merge_strategy is error",
                    extra.name
                )));
            }
            "append" => {
                let value = match existing {
                    Some(existing) if !existing.is_empty() => {
                        format!("{existing}:{}", extra.value)
                    }
                    _ => extra.value.clone(),
                };
                environment.insert(extra.name.clone(), value);
            }
            "prepend" => {
                let value = match existing {
                    Some(existing) if !existing.is_empty() => {
                        format!("{}:{}", extra.value, existing)
                    }
                    _ => extra.value.clone(),
                };
                environment.insert(extra.name.clone(), value);
            }
            _ => {
                environment.insert(extra.name.clone(), extra.value.clone());
            }
        }
    }
    for (name, value) in &declared.env {
        environment.insert(name.clone(), value.clone());
    }
    Ok(environment)
}

fn project_metadata(declared: &[pb::ResourceMetadata]) -> Vec<ResourceMetadata> {
    declared
        .iter()
        .filter(|metadata| !metadata.is_null)
        .map(|metadata| ResourceMetadata {
            key: metadata.key.clone(),
            value: if metadata.sensitive {
                REDACTED_METADATA.to_owned()
            } else {
                metadata.value.clone()
            },
            sensitive: metadata.sensitive,
        })
        .collect()
}

fn whole_credits(value: f64) -> Option<i64> {
    if value.is_finite() && value >= 0.0 && value.fract() == 0.0 && value <= f64::from(i32::MAX) {
        value.to_string().parse::<i64>().ok()
    } else {
        None
    }
}

fn wire_value<T: serde::de::DeserializeOwned>(raw: &str) -> Option<T> {
    serde_json::from_value(serde_json::Value::String(raw.to_owned())).ok()
}

/// `UUIDv5` over `SHA-1`, matching the identifier derivation already used by the
/// build projector for log-source ids. The namespace and name make ids stable
/// without requiring callers to supply `UUID`-shaped Terraform addresses.
fn projection_id(namespace: Uuid, name: &str) -> Uuid {
    use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY as SHA1};

    let mut context = Context::new(&SHA1);
    context.update(namespace.as_bytes());
    context.update(name.as_bytes());
    let digest = context.finish();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest.as_ref()[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn import() -> pb::CompletedTemplateImport {
        let resource_id = "libredev_instance.main";
        let agent_id = "agent-token";
        pb::CompletedTemplateImport {
            start_resources: vec![pb::Resource {
                id: resource_id.to_owned(),
                name: "main".to_owned(),
                r#type: "libredev_instance".to_owned(),
                daily_cost: 5.0,
                hide: true,
                icon: "/instance.svg".to_owned(),
                metadata: vec![
                    pb::ResourceMetadata {
                        key: "region".to_owned(),
                        value: "eu-west-1".to_owned(),
                        ..Default::default()
                    },
                    pb::ResourceMetadata {
                        key: "password".to_owned(),
                        value: "metadata-canary".to_owned(),
                        sensitive: true,
                        ..Default::default()
                    },
                    pb::ResourceMetadata {
                        key: "ignored-null".to_owned(),
                        is_null: true,
                        ..Default::default()
                    },
                ],
                agents: vec![pb::Agent {
                    id: agent_id.to_owned(),
                    instance_id: "i-123".to_owned(),
                    resource_id: resource_id.to_owned(),
                    name: "main".to_owned(),
                    arch: "amd64".to_owned(),
                    operating_system: "linux".to_owned(),
                    env: HashMap::from([("TOKEN".to_owned(), "env-canary".to_owned())]),
                    extra_envs: vec![pb::Env {
                        name: "PATH".to_owned(),
                        value: "/one".to_owned(),
                        ..Default::default()
                    }],
                    display_apps: vec!["vscode".to_owned(), "future_app".to_owned()],
                    resource_metadata: vec![pb::ResourceMetadata {
                        key: "agent_secret".to_owned(),
                        value: "agent-metadata-canary".to_owned(),
                        sensitive: true,
                        ..Default::default()
                    }],
                    apps: vec![pb::App {
                        slug: "code".to_owned(),
                        display_name: "Code Server".to_owned(),
                        url: "http://127.0.0.1:8080".to_owned(),
                        share_level: "authenticated".to_owned(),
                        healthcheck_url: "http://127.0.0.1:8080/healthz".to_owned(),
                        healthcheck_interval_ms: 30_000,
                        healthcheck_threshold: 3,
                        group: "editors".to_owned(),
                        open_in: "tab".to_owned(),
                        tooltip: "Open editor".to_owned(),
                        ..Default::default()
                    }],
                    scripts: vec![
                        pb::Script {
                            id: "clone-script".to_owned(),
                            display_name: "Clone".to_owned(),
                            resource_address: "libredev_script.clone".to_owned(),
                            script: "git clone example".to_owned(),
                            run_on_start: true,
                            ..Default::default()
                        },
                        pb::Script {
                            id: "build-script".to_owned(),
                            display_name: "Build".to_owned(),
                            resource_address: "libredev_script.build".to_owned(),
                            script: "make all".to_owned(),
                            timeout_seconds: 60,
                            dependencies: vec![pb::ScriptDependency {
                                prerequisite_resource_address: "libredev_script.clone".to_owned(),
                                requirement: pb::ScriptDependencyRequirement::Completion as i32,
                            }],
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            stop_resources: vec![pb::Resource {
                id: "libredev_instance.main".to_owned(),
                name: "main".to_owned(),
                r#type: "libredev_instance".to_owned(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn projects_declared_resources_agents_apps_and_stable_ids() {
        let job_id = Uuid::now_v7();
        let completed_at = Utc::now();
        let first = project_import(job_id, completed_at, &import()).expect("project import");
        let second = project_import(job_id, completed_at, &import()).expect("reproject import");
        assert_eq!(first, second, "ids and timestamps are deterministic");
        assert_eq!(first.len(), 2);

        let resource = first
            .iter()
            .find(|resource| resource.transition == Transition::Start)
            .expect("start resource");
        assert_eq!(resource.job_id, job_id);
        assert_eq!(resource.name, "main");
        assert_eq!(resource.kind, "libredev_instance");
        assert!(resource.hidden);
        assert_eq!(resource.icon, "/instance.svg");
        assert_eq!(resource.daily_cost_credits, Some(5));
        assert_eq!(resource.daily_cost_ms, None);
        assert_eq!(resource.agents.len(), 1);

        let agent = &resource.agents[0];
        assert_eq!(agent.resource_id, resource.id);
        assert_eq!(agent.name, "main");
        assert_eq!(agent.instance_id, "i-123");
        assert_eq!(agent.display_apps, vec![DisplayApp::Vscode]);
        assert_eq!(agent.apps.len(), 1);
        let app = &agent.apps[0];
        assert_eq!(app.slug, "code");
        assert_eq!(app.display_name, "Code Server");
        assert_eq!(app.sharing_level, AppSharingLevel::Authenticated);
        assert_eq!(app.open_in, AppOpenIn::Tab);
        assert_eq!(app.health, AppHealth::Initializing);
        assert_eq!(app.healthcheck.as_ref().expect("healthcheck").threshold, 3);
        assert_eq!(agent.scripts.len(), 2);
        assert_eq!(agent.log_sources.len(), 2);
        let build = agent
            .scripts
            .iter()
            .find(|script| script.display_name == "Build")
            .expect("build script");
        let clone = agent
            .scripts
            .iter()
            .find(|script| script.display_name == "Clone")
            .expect("clone script");
        assert_eq!(build.dependencies[0].script_id, clone.id);
        assert_eq!(
            build.dependencies[0].requirement,
            ScriptDependencyRequirement::Completion
        );
        assert_eq!(build.timeout_ms, 60_000);

        let stop = first
            .iter()
            .find(|resource| resource.transition == Transition::Stop)
            .expect("stop resource");
        assert_ne!(stop.id, resource.id, "transitions have distinct identities");
    }

    #[test]
    fn preserves_provider_uuids_and_derives_only_address_ids() {
        let job_id = Uuid::now_v7();
        let resource_id = Uuid::now_v7();
        let agent_id = Uuid::now_v7();
        let app_id = Uuid::now_v7();
        let script_id = Uuid::now_v7();
        let mut declared = import();
        declared.start_resources[0].id = resource_id.to_string();
        declared.start_resources[0].agents[0].id = agent_id.to_string();
        declared.start_resources[0].agents[0].apps[0].id = app_id.to_string();
        declared.start_resources[0].agents[0].scripts[0].id = script_id.to_string();
        let resources = project_import(job_id, Utc::now(), &declared).expect("project");
        let start = resources
            .iter()
            .find(|resource| resource.transition == Transition::Start)
            .expect("start resource");
        assert_eq!(start.id, resource_id);
        assert_eq!(start.agents[0].id, agent_id);
        assert_eq!(start.agents[0].resource_id, resource_id);
        assert_eq!(start.agents[0].apps[0].id, app_id);
        assert_eq!(start.agents[0].scripts[0].id, script_id);
    }

    #[test]
    fn masks_sensitive_metadata_and_all_nonempty_environment_values() {
        let resources = project_import(Uuid::now_v7(), Utc::now(), &import()).expect("project");
        let encoded = serde_json::to_string(&resources).expect("encode resources");
        assert!(!encoded.contains("metadata-canary"));
        assert!(!encoded.contains("agent-metadata-canary"));
        assert!(!encoded.contains("env-canary"));

        let resource = resources
            .iter()
            .find(|resource| resource.transition == Transition::Start)
            .expect("start resource");
        assert!(resource.metadata.iter().any(|metadata| {
            metadata.key == "password" && metadata.value == "[redacted]" && metadata.sensitive
        }));
        assert!(
            resource.metadata.iter().any(|metadata| {
                metadata.key == "agent_secret" && metadata.value == "[redacted]"
            })
        );
        assert!(
            !resource
                .metadata
                .iter()
                .any(|metadata| metadata.key == "ignored-null")
        );
        assert!(
            resource
                .metadata
                .iter()
                .any(|metadata| { metadata.key == "region" && metadata.value == "eu-west-1" })
        );
        let agent = &resource.agents[0];
        assert_eq!(agent.environment_variables["TOKEN"], "***REDACTED***");
        assert_eq!(agent.environment_variables["PATH"], "***REDACTED***");
    }

    #[test]
    fn invalid_cost_is_unknown_and_duplicate_error_env_is_rejected() {
        let mut declared = import();
        declared.start_resources[0].daily_cost = f64::NAN;
        let resources = project_import(Uuid::now_v7(), Utc::now(), &declared).expect("project");
        let start = resources
            .iter()
            .find(|resource| resource.transition == Transition::Start)
            .expect("start resource");
        assert_eq!(start.daily_cost_credits, None);

        declared.start_resources[0].agents[0].extra_envs = vec![
            pb::Env {
                name: "PATH".to_owned(),
                value: "/one".to_owned(),
                ..Default::default()
            },
            pb::Env {
                name: "PATH".to_owned(),
                value: "/two".to_owned(),
                merge_strategy: "error".to_owned(),
                ..Default::default()
            },
        ];
        assert!(
            project_import(Uuid::now_v7(), Utc::now(), &declared).is_err(),
            "ambiguous environment declarations fail honestly"
        );
    }
}

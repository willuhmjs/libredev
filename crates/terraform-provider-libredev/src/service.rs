//! The `tfplugin6.Provider` gRPC service.
//!
//! Every RPC declared in the vendored protocol file is answered
//! deliberately: the agent lifecycle is fully implemented (delegated to
//! [`agent`]), offline attachment and script/env declaration resources are
//! implemented in [`attachments`] and [`lifecycle`], the devcontainer child
//! link is implemented in [`devcontainer`] (spec 38 section 2), and the
//! env-driven/declaration data sources are implemented in [`datasources`].
//! External authentication remains the honest deferred diagnostic from
//! [`unsupported`].
//! Everything the provider does not advertise (actions, ephemeral resources,
//! list resources, state stores, functions, resource identity) returns
//! `Status::unimplemented` so a misbehaving client fails clearly instead of
//! silently. Responses are built through `Default::default()` so new proto
//! fields added by a future re-vendor decode as their defaults on old
//! clients.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard, PoisonError};

use futures::stream::Stream;
use tokio::sync::mpsc::UnboundedSender;
use tonic::{Request, Response, Status, Streaming};

use crate::msgpack::{self, Value};
use crate::proto as pb;
use crate::proto::provider_server::Provider;
use crate::{
    agent, attachments, datasources, devcontainer, error_diagnostic, external_agent, lifecycle,
    schemas, unsupported,
};

type ReplyStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

/// Settings captured by `ConfigureProvider` for later plan/apply calls.
#[derive(Debug, Default)]
struct Settings {
    /// Explicit `url` from the provider block, if any.
    url: Option<String>,
}

/// The bundled provider service (see crate-level documentation).
pub struct LibredevProvider {
    stop: Mutex<Option<UnboundedSender<()>>>,
    settings: Mutex<Settings>,
}

impl LibredevProvider {
    /// Build the service; `stop` fires once when the client calls
    /// `StopProvider` so the process can exit after the response lands.
    #[must_use]
    pub fn new(stop: UnboundedSender<()>) -> Self {
        Self {
            stop: Mutex::new(Some(stop)),
            settings: Mutex::new(Settings::default()),
        }
    }

    fn settings(&self) -> MutexGuard<'_, Settings> {
        self.settings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn configured_url(&self) -> Option<String> {
        self.settings().url.clone()
    }
}

/// Decode a `DynamicValue`; empty messages read as null. Prefers msgpack as
/// required by protocol 6, falls back to JSON for diagnostics-friendliness.
///
/// # Errors
///
/// Returns [`Status::invalid_argument`] when the payload is unreadable.
#[allow(clippy::ref_option)] // every caller holds the owned Option in a request struct
fn decode_dynamic(value: &Option<pb::DynamicValue>) -> Result<Value, Status> {
    let Some(value) = value else {
        return Ok(Value::Null);
    };
    if !value.msgpack.is_empty() {
        msgpack::decode(&value.msgpack)
            .map_err(|error| Status::invalid_argument(format!("unreadable msgpack value: {error}")))
    } else if !value.json.is_empty() {
        msgpack::decode_json(&value.json)
            .map_err(|error| Status::invalid_argument(format!("unreadable JSON value: {error}")))
    } else {
        Ok(Value::Null)
    }
}

fn encode_dynamic(value: &Value) -> pb::DynamicValue {
    let mut msgpack = Vec::new();
    msgpack::encode(value, &mut msgpack);
    pb::DynamicValue {
        msgpack,
        json: Vec::new(),
    }
}

fn replace_paths(names: &[&'static str]) -> Vec<pb::AttributePath> {
    names
        .iter()
        .map(|name| pb::AttributePath {
            steps: vec![pb::attribute_path::Step {
                selector: Some(pb::attribute_path::step::Selector::AttributeName(
                    (*name).to_owned(),
                )),
            }],
        })
        .collect()
}

fn unknown_resource_diagnostic(type_name: &str) -> pb::Diagnostic {
    let implemented = std::iter::once(schemas::AGENT_TYPE)
        .chain(attachments::TYPES.iter().copied())
        .chain(devcontainer::TYPES.iter().copied())
        .chain(std::iter::once(schemas::EXTERNAL_AGENT_TYPE))
        .chain(lifecycle::TYPES.iter().copied())
        .collect::<Vec<_>>()
        .join(", ");
    let deferred = if unsupported::UNSUPPORTED_RESOURCES.is_empty() {
        String::new()
    } else {
        format!(
            "; the types {} are declared but unsupported in this build",
            unsupported::UNSUPPORTED_RESOURCES.join(", ")
        )
    };
    error_diagnostic(
        format!("Unsupported resource type `{type_name}`"),
        format!("the libredev provider manages {implemented}{deferred}"),
    )
}

/// Which implementation handles a resource request's `type_name`.
enum ResourceTarget {
    /// The `libredev_agent` managed resource ([`agent`]).
    Agent,
    /// One of the offline attachment resources ([`attachments`]).
    Attached(attachments::Kind),
    /// The `libredev_devcontainer` resource ([`devcontainer`]).
    Devcontainer,
    /// The `libredev_external_agent` resource ([`external_agent`]).
    ExternalAgent,
    /// The offline script/env declaration resources ([`lifecycle`]).
    Lifecycle(lifecycle::Kind),
    /// Declared-but-deferred or unknown type; the payload is the honest
    /// diagnostics to return for every lifecycle call.
    Unsupported(Vec<pb::Diagnostic>),
}

fn resource_target(type_name: &str) -> ResourceTarget {
    if type_name == schemas::AGENT_TYPE {
        ResourceTarget::Agent
    } else if let Some(kind) = attachments::Kind::from_type(type_name) {
        ResourceTarget::Attached(kind)
    } else if type_name == schemas::DEVCONTAINER_TYPE {
        ResourceTarget::Devcontainer
    } else if type_name == schemas::EXTERNAL_AGENT_TYPE {
        ResourceTarget::ExternalAgent
    } else if let Some(kind) = lifecycle::Kind::from_type(type_name) {
        ResourceTarget::Lifecycle(kind)
    } else if unsupported::UNSUPPORTED_RESOURCES.contains(&type_name) {
        ResourceTarget::Unsupported(vec![unsupported::resource_diagnostic(type_name)])
    } else {
        ResourceTarget::Unsupported(vec![unknown_resource_diagnostic(type_name)])
    }
}

#[tonic::async_trait]
impl Provider for LibredevProvider {
    type ListResourceStream = ReplyStream<pb::list_resource::Event>;
    type ReadStateBytesStream = ReplyStream<pb::read_state_bytes::Response>;
    type InvokeActionStream = ReplyStream<pb::invoke_action::Event>;

    async fn get_metadata(
        &self,
        _request: Request<pb::get_metadata::Request>,
    ) -> Result<Response<pb::get_metadata::Response>, Status> {
        let resources = std::iter::once(schemas::AGENT_TYPE)
            .chain(attachments::TYPES.iter().copied())
            .chain(devcontainer::TYPES.iter().copied())
            .chain(std::iter::once(schemas::EXTERNAL_AGENT_TYPE))
            .chain(lifecycle::TYPES.iter().copied())
            .chain(unsupported::UNSUPPORTED_RESOURCES.iter().copied())
            .map(|type_name| pb::get_metadata::ResourceMetadata {
                type_name: type_name.to_owned(),
            })
            .collect();
        let data_sources = datasources::IMPLEMENTED_TYPES
            .iter()
            .chain(unsupported::UNSUPPORTED_DATA_SOURCES.iter())
            .map(|type_name| pb::get_metadata::DataSourceMetadata {
                type_name: (*type_name).to_owned(),
            })
            .collect();
        Ok(Response::new(pb::get_metadata::Response {
            server_capabilities: Some(server_capabilities()),
            data_sources,
            resources,
            ..Default::default()
        }))
    }

    async fn get_provider_schema(
        &self,
        _request: Request<pb::get_provider_schema::Request>,
    ) -> Result<Response<pb::get_provider_schema::Response>, Status> {
        let mut resource_schemas: HashMap<String, pb::Schema> = HashMap::new();
        resource_schemas.insert(schemas::AGENT_TYPE.to_owned(), schemas::agent_schema());
        resource_schemas.extend(attachments::resource_schemas_by_type());
        resource_schemas.insert(
            schemas::DEVCONTAINER_TYPE.to_owned(),
            schemas::devcontainer_schema(),
        );
        resource_schemas.insert(
            schemas::EXTERNAL_AGENT_TYPE.to_owned(),
            schemas::external_agent_schema(),
        );
        resource_schemas.insert(schemas::SCRIPT_TYPE.to_owned(), schemas::script_schema());
        resource_schemas.insert(schemas::ENV_TYPE.to_owned(), schemas::env_schema());
        resource_schemas.extend(unsupported::resource_schemas_by_type());
        let mut data_source_schemas: HashMap<String, pb::Schema> = HashMap::new();
        data_source_schemas.insert(
            schemas::WORKSPACE_TYPE.to_owned(),
            schemas::workspace_schema(),
        );
        data_source_schemas.insert(
            schemas::WORKSPACE_OWNER_TYPE.to_owned(),
            schemas::workspace_owner_schema(),
        );
        data_source_schemas.insert(
            schemas::PROVISIONER_TYPE.to_owned(),
            schemas::provisioner_schema(),
        );
        data_source_schemas.insert(
            schemas::PARAMETER_TYPE.to_owned(),
            schemas::parameter_schema(),
        );
        data_source_schemas.insert(
            schemas::WORKSPACE_PRESET_TYPE.to_owned(),
            schemas::preset_schema(),
        );
        data_source_schemas.insert(
            schemas::WORKSPACE_TAGS_TYPE.to_owned(),
            schemas::workspace_tags_schema(),
        );
        data_source_schemas.insert(
            schemas::SCRIPT_ORDER_TYPE.to_owned(),
            schemas::script_order_schema(),
        );
        data_source_schemas.extend(unsupported::data_source_schemas_by_type());
        Ok(Response::new(pb::get_provider_schema::Response {
            provider: Some(schemas::provider_schema()),
            resource_schemas,
            data_source_schemas,
            server_capabilities: Some(server_capabilities()),
            ..Default::default()
        }))
    }

    async fn validate_provider_config(
        &self,
        request: Request<pb::validate_provider_config::Request>,
    ) -> Result<Response<pb::validate_provider_config::Response>, Status> {
        let config = decode_dynamic(&request.into_inner().config)?;
        Ok(Response::new(pb::validate_provider_config::Response {
            diagnostics: check_provider_url(&config),
        }))
    }

    async fn configure_provider(
        &self,
        request: Request<pb::configure_provider::Request>,
    ) -> Result<Response<pb::configure_provider::Response>, Status> {
        let config = decode_dynamic(&request.into_inner().config)?;
        let diagnostics = check_provider_url(&config);
        let url = config
            .get("url")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        if diagnostics.is_empty() {
            self.settings().url = url;
        }
        Ok(Response::new(pb::configure_provider::Response {
            diagnostics,
        }))
    }

    async fn validate_resource_config(
        &self,
        request: Request<pb::validate_resource_config::Request>,
    ) -> Result<Response<pb::validate_resource_config::Response>, Status> {
        let request = request.into_inner();
        let config = decode_dynamic(&request.config)?;
        let diagnostics = match resource_target(&request.type_name) {
            ResourceTarget::Agent => agent::validate(&config),
            ResourceTarget::Attached(kind) => attachments::validate(kind, &config),
            ResourceTarget::Devcontainer => devcontainer::validate(&config),
            ResourceTarget::ExternalAgent => external_agent::validate(&config),
            ResourceTarget::Lifecycle(kind) => lifecycle::validate(kind, &config),
            ResourceTarget::Unsupported(diagnostics) => diagnostics,
        };
        Ok(Response::new(pb::validate_resource_config::Response {
            diagnostics,
        }))
    }

    async fn validate_data_resource_config(
        &self,
        request: Request<pb::validate_data_resource_config::Request>,
    ) -> Result<Response<pb::validate_data_resource_config::Response>, Status> {
        let request = request.into_inner();
        let config = decode_dynamic(&request.config)?;
        Ok(Response::new(pb::validate_data_resource_config::Response {
            diagnostics: datasources::validate(&request.type_name, &config),
        }))
    }

    async fn upgrade_resource_state(
        &self,
        request: Request<pb::upgrade_resource_state::Request>,
    ) -> Result<Response<pb::upgrade_resource_state::Response>, Status> {
        let request = request.into_inner();
        let response = match resource_target(&request.type_name) {
            ResourceTarget::Agent => upgrade_resource(request, agent::normalize),
            ResourceTarget::Attached(kind) => {
                upgrade_resource(request, move |state| attachments::normalize(kind, state))
            }
            ResourceTarget::Devcontainer => upgrade_resource(request, devcontainer::normalize),
            ResourceTarget::ExternalAgent => upgrade_resource(request, external_agent::normalize),
            ResourceTarget::Lifecycle(kind) => {
                upgrade_resource(request, move |state| lifecycle::normalize(kind, state))
            }
            ResourceTarget::Unsupported(diagnostics) => pb::upgrade_resource_state::Response {
                diagnostics,
                ..Default::default()
            },
        };
        Ok(Response::new(response))
    }

    async fn get_resource_identity_schemas(
        &self,
        _request: Request<pb::get_resource_identity_schemas::Request>,
    ) -> Result<Response<pb::get_resource_identity_schemas::Response>, Status> {
        Ok(Response::new(
            pb::get_resource_identity_schemas::Response::default(),
        ))
    }

    async fn upgrade_resource_identity(
        &self,
        request: Request<pb::upgrade_resource_identity::Request>,
    ) -> Result<Response<pb::upgrade_resource_identity::Response>, Status> {
        Ok(Response::new(pb::upgrade_resource_identity::Response {
            diagnostics: vec![error_diagnostic(
                "Resource identity is not supported".to_owned(),
                format!(
                    "`{}` declares no identity schemas.",
                    request.into_inner().type_name
                ),
            )],
            ..Default::default()
        }))
    }

    async fn read_resource(
        &self,
        request: Request<pb::read_resource::Request>,
    ) -> Result<Response<pb::read_resource::Response>, Status> {
        let request = request.into_inner();
        let current = decode_dynamic(&request.current_state)?;
        // Offline resources: state never drifts from what apply wrote, so
        // refresh echoes it back in canonical shape.
        let new_state = match resource_target(&request.type_name) {
            ResourceTarget::Agent if !current.is_null() => agent::normalize(&current),
            ResourceTarget::Attached(kind) if !current.is_null() => {
                attachments::normalize(kind, &current)
            }
            ResourceTarget::Devcontainer if !current.is_null() => devcontainer::normalize(&current),
            ResourceTarget::ExternalAgent if !current.is_null() => {
                external_agent::normalize(&current)
            }
            ResourceTarget::Lifecycle(kind) if !current.is_null() => {
                lifecycle::normalize(kind, &current)
            }
            ResourceTarget::Unsupported(diagnostics) => {
                return Ok(Response::new(pb::read_resource::Response {
                    diagnostics,
                    ..Default::default()
                }));
            }
            _ => current,
        };
        Ok(Response::new(pb::read_resource::Response {
            new_state: Some(encode_dynamic(&new_state)),
            private: request.private,
            ..Default::default()
        }))
    }

    async fn plan_resource_change(
        &self,
        request: Request<pb::plan_resource_change::Request>,
    ) -> Result<Response<pb::plan_resource_change::Response>, Status> {
        let request = request.into_inner();
        let prior = decode_dynamic(&request.prior_state)?;
        let proposed = decode_dynamic(&request.proposed_new_state)?;
        let config = decode_dynamic(&request.config)?;
        let (planned, requires_replace) = match resource_target(&request.type_name) {
            ResourceTarget::Agent => {
                let env = |name: &str| std::env::var(name).ok();
                let result = agent::plan(
                    &prior,
                    &proposed,
                    &config,
                    self.configured_url().as_deref(),
                    &env,
                );
                (result.planned, result.requires_replace)
            }
            ResourceTarget::Attached(kind) => {
                let result = attachments::plan(kind, &prior, &proposed, &config);
                (result.planned, result.requires_replace)
            }
            ResourceTarget::Devcontainer => {
                let result = devcontainer::plan(&prior, &proposed, &config);
                (result.planned, result.requires_replace)
            }
            ResourceTarget::ExternalAgent => {
                let env = |name: &str| std::env::var(name).ok();
                let result = external_agent::plan(
                    &prior,
                    &proposed,
                    &config,
                    self.configured_url().as_deref(),
                    &env,
                );
                (result.planned, result.requires_replace)
            }
            ResourceTarget::Lifecycle(kind) => {
                let result = lifecycle::plan(kind, &prior, &proposed);
                (result.planned, result.requires_replace)
            }
            ResourceTarget::Unsupported(diagnostics) => {
                return Ok(Response::new(pb::plan_resource_change::Response {
                    diagnostics,
                    ..Default::default()
                }));
            }
        };
        Ok(Response::new(pb::plan_resource_change::Response {
            planned_state: Some(encode_dynamic(&planned)),
            requires_replace: replace_paths(&requires_replace),
            planned_private: request.prior_private,
            ..Default::default()
        }))
    }

    async fn apply_resource_change(
        &self,
        request: Request<pb::apply_resource_change::Request>,
    ) -> Result<Response<pb::apply_resource_change::Response>, Status> {
        let request = request.into_inner();
        let mut diagnostics = Vec::new();
        let mut new_state = Value::Null;
        match resource_target(&request.type_name) {
            ResourceTarget::Agent => {
                let prior = decode_dynamic(&request.prior_state)?;
                let planned = decode_dynamic(&request.planned_state)?;
                let env = |name: &str| std::env::var(name).ok();
                match agent::apply(&prior, &planned, self.configured_url().as_deref(), &env) {
                    Ok(state) => new_state = state,
                    Err(diagnostic) => diagnostics.push(diagnostic),
                }
            }
            ResourceTarget::Attached(kind) => {
                let prior = decode_dynamic(&request.prior_state)?;
                let planned = decode_dynamic(&request.planned_state)?;
                new_state = attachments::apply(kind, &prior, &planned);
            }
            ResourceTarget::Devcontainer => {
                let prior = decode_dynamic(&request.prior_state)?;
                let planned = decode_dynamic(&request.planned_state)?;
                new_state = devcontainer::apply(&prior, &planned);
            }
            ResourceTarget::ExternalAgent => {
                let prior = decode_dynamic(&request.prior_state)?;
                let planned = decode_dynamic(&request.planned_state)?;
                let env = |name: &str| std::env::var(name).ok();
                match external_agent::apply(
                    &prior,
                    &planned,
                    self.configured_url().as_deref(),
                    &env,
                ) {
                    Ok(state) => new_state = state,
                    Err(diagnostic) => diagnostics.push(diagnostic),
                }
            }
            ResourceTarget::Lifecycle(kind) => {
                let prior = decode_dynamic(&request.prior_state)?;
                let planned = decode_dynamic(&request.planned_state)?;
                new_state = lifecycle::apply(kind, &prior, &planned);
            }
            ResourceTarget::Unsupported(diags) => diagnostics = diags,
        }
        Ok(Response::new(pb::apply_resource_change::Response {
            new_state: Some(encode_dynamic(&new_state)),
            private: request.planned_private,
            diagnostics,
            ..Default::default()
        }))
    }

    async fn import_resource_state(
        &self,
        request: Request<pb::import_resource_state::Request>,
    ) -> Result<Response<pb::import_resource_state::Response>, Status> {
        let request = request.into_inner();
        let diagnostics = match resource_target(&request.type_name) {
            ResourceTarget::Agent => vec![error_diagnostic(
                "Importing `libredev_agent` is not supported".to_owned(),
                "Agent identity (id and token) is minted at apply time and cannot be \
                 reconstructed from an import id; recreate the build instead."
                    .to_owned(),
            )],
            ResourceTarget::Attached(kind) => vec![error_diagnostic(
                format!("Importing `{}` is not supported", kind.type_name()),
                "The resource id is minted at apply time and cannot be reconstructed from an \
                 import id; recreate the build instead."
                    .to_owned(),
            )],
            ResourceTarget::Devcontainer => vec![error_diagnostic(
                format!(
                    "Importing `{}` is not supported",
                    schemas::DEVCONTAINER_TYPE
                ),
                "The resource id and child agent id are minted at apply time and cannot be \
                 reconstructed from an import id; recreate the build instead."
                    .to_owned(),
            )],
            ResourceTarget::ExternalAgent => vec![error_diagnostic(
                format!(
                    "Importing `{}` is not supported",
                    schemas::EXTERNAL_AGENT_TYPE
                ),
                "Agent identity (id and token) is minted at apply time and cannot be \
                 reconstructed from an import id; recreate the build instead."
                    .to_owned(),
            )],
            ResourceTarget::Lifecycle(kind) => vec![lifecycle::import_diagnostic(kind)],
            ResourceTarget::Unsupported(diags) => diags,
        };
        Ok(Response::new(pb::import_resource_state::Response {
            diagnostics,
            ..Default::default()
        }))
    }

    async fn move_resource_state(
        &self,
        request: Request<pb::move_resource_state::Request>,
    ) -> Result<Response<pb::move_resource_state::Response>, Status> {
        let request = request.into_inner();
        Ok(Response::new(pb::move_resource_state::Response {
            diagnostics: vec![error_diagnostic(
                "Moving resource state is not supported".to_owned(),
                format!(
                    "this build does not implement MoveResourceState ({} -> {}).",
                    request.source_type_name, request.target_type_name
                ),
            )],
            ..Default::default()
        }))
    }

    async fn read_data_source(
        &self,
        request: Request<pb::read_data_source::Request>,
    ) -> Result<Response<pb::read_data_source::Response>, Status> {
        let request = request.into_inner();
        let config = decode_dynamic(&request.config)?;
        let env = |name: &str| std::env::var(name).ok();
        let state = datasources::read(
            &request.type_name,
            &config,
            self.configured_url().as_deref(),
            &env,
            (std::env::consts::OS, std::env::consts::ARCH),
        );
        Ok(Response::new(match state {
            Ok(state) => pb::read_data_source::Response {
                state: Some(encode_dynamic(&state)),
                ..Default::default()
            },
            Err(diagnostics) => pb::read_data_source::Response {
                diagnostics,
                ..Default::default()
            },
        }))
    }

    async fn generate_resource_config(
        &self,
        request: Request<pb::generate_resource_config::Request>,
    ) -> Result<Response<pb::generate_resource_config::Response>, Status> {
        Ok(Response::new(pb::generate_resource_config::Response {
            diagnostics: vec![error_diagnostic(
                "GenerateResourceConfig is not supported".to_owned(),
                format!("`{}`.", request.into_inner().type_name),
            )],
            ..Default::default()
        }))
    }

    async fn validate_ephemeral_resource_config(
        &self,
        _request: Request<pb::validate_ephemeral_resource_config::Request>,
    ) -> Result<Response<pb::validate_ephemeral_resource_config::Response>, Status> {
        Err(unimplemented("ValidateEphemeralResourceConfig"))
    }

    async fn open_ephemeral_resource(
        &self,
        _request: Request<pb::open_ephemeral_resource::Request>,
    ) -> Result<Response<pb::open_ephemeral_resource::Response>, Status> {
        Err(unimplemented("OpenEphemeralResource"))
    }

    async fn renew_ephemeral_resource(
        &self,
        _request: Request<pb::renew_ephemeral_resource::Request>,
    ) -> Result<Response<pb::renew_ephemeral_resource::Response>, Status> {
        Err(unimplemented("RenewEphemeralResource"))
    }

    async fn close_ephemeral_resource(
        &self,
        _request: Request<pb::close_ephemeral_resource::Request>,
    ) -> Result<Response<pb::close_ephemeral_resource::Response>, Status> {
        Err(unimplemented("CloseEphemeralResource"))
    }

    async fn list_resource(
        &self,
        _request: Request<pb::list_resource::Request>,
    ) -> Result<Response<Self::ListResourceStream>, Status> {
        Err(unimplemented("ListResource"))
    }

    async fn validate_list_resource_config(
        &self,
        _request: Request<pb::validate_list_resource_config::Request>,
    ) -> Result<Response<pb::validate_list_resource_config::Response>, Status> {
        Err(unimplemented("ValidateListResourceConfig"))
    }

    async fn get_functions(
        &self,
        _request: Request<pb::get_functions::Request>,
    ) -> Result<Response<pb::get_functions::Response>, Status> {
        Ok(Response::new(pb::get_functions::Response::default()))
    }

    async fn call_function(
        &self,
        request: Request<pb::call_function::Request>,
    ) -> Result<Response<pb::call_function::Response>, Status> {
        let name = request.into_inner().name;
        Ok(Response::new(pb::call_function::Response {
            error: Some(pb::FunctionError {
                text: format!("the libredev provider declares no functions; `{name}` is unknown"),
                ..Default::default()
            }),
            ..Default::default()
        }))
    }

    async fn validate_state_store_config(
        &self,
        _request: Request<pb::validate_state_store::Request>,
    ) -> Result<Response<pb::validate_state_store::Response>, Status> {
        Err(unimplemented("ValidateStateStoreConfig"))
    }

    async fn configure_state_store(
        &self,
        _request: Request<pb::configure_state_store::Request>,
    ) -> Result<Response<pb::configure_state_store::Response>, Status> {
        Err(unimplemented("ConfigureStateStore"))
    }

    async fn read_state_bytes(
        &self,
        _request: Request<pb::read_state_bytes::Request>,
    ) -> Result<Response<Self::ReadStateBytesStream>, Status> {
        Err(unimplemented("ReadStateBytes"))
    }

    async fn write_state_bytes(
        &self,
        _request: Request<Streaming<pb::write_state_bytes::RequestChunk>>,
    ) -> Result<Response<pb::write_state_bytes::Response>, Status> {
        Err(unimplemented("WriteStateBytes"))
    }

    async fn lock_state(
        &self,
        _request: Request<pb::lock_state::Request>,
    ) -> Result<Response<pb::lock_state::Response>, Status> {
        Err(unimplemented("LockState"))
    }

    async fn unlock_state(
        &self,
        _request: Request<pb::unlock_state::Request>,
    ) -> Result<Response<pb::unlock_state::Response>, Status> {
        Err(unimplemented("UnlockState"))
    }

    async fn get_states(
        &self,
        _request: Request<pb::get_states::Request>,
    ) -> Result<Response<pb::get_states::Response>, Status> {
        Err(unimplemented("GetStates"))
    }

    async fn delete_state(
        &self,
        _request: Request<pb::delete_state::Request>,
    ) -> Result<Response<pb::delete_state::Response>, Status> {
        Err(unimplemented("DeleteState"))
    }

    async fn plan_action(
        &self,
        _request: Request<pb::plan_action::Request>,
    ) -> Result<Response<pb::plan_action::Response>, Status> {
        Err(unimplemented("PlanAction"))
    }

    async fn invoke_action(
        &self,
        _request: Request<pb::invoke_action::Request>,
    ) -> Result<Response<Self::InvokeActionStream>, Status> {
        Err(unimplemented("InvokeAction"))
    }

    async fn validate_action_config(
        &self,
        _request: Request<pb::validate_action_config::Request>,
    ) -> Result<Response<pb::validate_action_config::Response>, Status> {
        Err(unimplemented("ValidateActionConfig"))
    }

    async fn stop_provider(
        &self,
        _request: Request<pb::stop_provider::Request>,
    ) -> Result<Response<pb::stop_provider::Response>, Status> {
        if let Some(sender) = self
            .stop
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = sender.send(());
        }
        Ok(Response::new(pb::stop_provider::Response::default()))
    }
}

fn server_capabilities() -> pb::ServerCapabilities {
    pb::ServerCapabilities {
        // Schemas are static, so clients may cache them.
        get_provider_schema_optional: true,
        // Destroy skips planning and goes straight to ApplyResourceChange
        // with a null planned state, which agent::apply handles.
        plan_destroy: false,
        move_resource_state: false,
        generate_resource_config: false,
    }
}

fn unimplemented(rpc: &str) -> Status {
    Status::unimplemented(format!(
        "the libredev provider does not implement {rpc}; it is not advertised in \
         GetProviderSchema"
    ))
}

fn check_provider_url(config: &Value) -> Vec<pb::Diagnostic> {
    match config.get("url") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Str(raw)) if raw.is_empty() => Vec::new(),
        Some(Value::Str(raw)) if url::Url::parse(raw).is_ok() => Vec::new(),
        Some(Value::Str(raw)) => vec![crate::attribute_diagnostic(
            "Invalid provider `url`".to_owned(),
            format!("{raw:?} is not a valid URL."),
            "url",
        )],
        Some(other) => vec![error_diagnostic(
            "Invalid provider `url` type".to_owned(),
            format!("expected a string or null, got {other:?}"),
        )],
    }
}

/// Rebuild stored state for a managed type: version 0 JSON (or msgpack-only)
/// payloads normalize through `normalize`; anything else fails honestly.
fn upgrade_resource(
    request: pb::upgrade_resource_state::Request,
    normalize: impl Fn(&Value) -> Value,
) -> pb::upgrade_resource_state::Response {
    let Some(raw) = request.raw_state else {
        return pb::upgrade_resource_state::Response {
            diagnostics: vec![error_diagnostic(
                "Missing raw state".to_owned(),
                "UpgradeResourceState requires the stored raw state.".to_owned(),
            )],
            ..Default::default()
        };
    };
    if !raw.flatmap.is_empty() {
        return pb::upgrade_resource_state::Response {
            diagnostics: vec![error_diagnostic(
                "Legacy flatmap state is not supported".to_owned(),
                "this provider only ever wrote schema-version-0 JSON/msgpack state.".to_owned(),
            )],
            ..Default::default()
        };
    }
    if request.version != 0 || raw.json.is_empty() {
        return pb::upgrade_resource_state::Response {
            diagnostics: vec![error_diagnostic(
                "Unusable stored state".to_owned(),
                format!(
                    "no upgrade path exists from schema version {} and the JSON payload was {}.",
                    request.version,
                    if raw.json.is_empty() {
                        "empty"
                    } else {
                        "present"
                    }
                ),
            )],
            ..Default::default()
        };
    }
    match msgpack::decode_json(&raw.json) {
        Ok(parsed) => pb::upgrade_resource_state::Response {
            upgraded_state: Some(encode_dynamic(&normalize(&parsed))),
            ..Default::default()
        },
        Err(error) => pb::upgrade_resource_state::Response {
            diagnostics: vec![error_diagnostic(
                "Corrupt stored state".to_owned(),
                error.to_string(),
            )],
            ..Default::default()
        },
    }
}

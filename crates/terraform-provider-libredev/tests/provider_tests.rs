//! Protocol tests driven through the service methods directly (no sockets):
//! handshake magic value and rejection, schema golden, msgpack state
//! round-trip, plan/apply behavior, and the data source reads. The final
//! `auto_mtls_session` module is the deliberate socket exception: it launches
//! the real plugin binary to pin the decision C19 carve-out hop's behavior.

use std::collections::HashMap;
use std::ffi::OsStr;

use serde_json::json;
use terraform_provider_libredev::handshake::{HandshakeError, validate_cookie};
use terraform_provider_libredev::msgpack::{self, Value};
use terraform_provider_libredev::proto as pb;
use terraform_provider_libredev::proto::provider_server::Provider as _;
use terraform_provider_libredev::{datasources, schemas, service::LibredevProvider, unsupported};
use tonic::{Request, Status};

fn service() -> (LibredevProvider, tokio::sync::mpsc::UnboundedReceiver<()>) {
    let (stop, stop_rx) = tokio::sync::mpsc::unbounded_channel();
    (LibredevProvider::new(stop), stop_rx)
}

// Request fields are Option<DynamicValue>; the wrapper is caller ergonomics.
#[allow(clippy::unnecessary_wraps)]
fn dynamic(value: &Value) -> Option<pb::DynamicValue> {
    let mut msgpack = Vec::new();
    msgpack::encode(value, &mut msgpack);
    Some(pb::DynamicValue {
        msgpack,
        json: Vec::new(),
    })
}

#[allow(clippy::ref_option)] // mirrors the generated protobuf field shape callers hold
fn from_dynamic(value: &Option<pb::DynamicValue>) -> Value {
    let value = value.as_ref().expect("dynamic value present");
    msgpack::decode(&value.msgpack).expect("msgpack decodes")
}

fn attr_names(path: &pb::AttributePath) -> Vec<String> {
    path.steps
        .iter()
        .map(|step| match step.selector.as_ref() {
            Some(pb::attribute_path::step::Selector::AttributeName(name)) => name.clone(),
            other => panic!("unexpected path step {other:?}"),
        })
        .collect()
}

fn agent_state(id: &str, token: &str) -> Value {
    Value::object([
        ("id", Value::Str(id.to_owned())),
        ("token", Value::Str(token.to_owned())),
        ("os", Value::Str("linux".to_owned())),
        ("arch", Value::Str("amd64".to_owned())),
        (
            "env",
            Value::object([("WORKSPACE_OWNER", Value::Str("alice".to_owned()))]),
        ),
        (
            "metadata",
            Value::Array(vec![Value::object([
                ("key", Value::Str("0_cpu_usage".to_owned())),
                ("script", Value::Str("libredev stat cpu".to_owned())),
                ("interval", Value::Int(10)),
                ("timeout", Value::Int(1)),
            ])]),
        ),
    ])
}

#[test]
fn handshake_cookie_constant_and_rejection() {
    // The public constant OpenTofu/Terraform set for plugins.
    assert_eq!(
        terraform_provider_libredev::handshake::MAGIC_COOKIE_VALUE,
        "d602bf8f470bc67ca7faa0386276bbdd4330efaf76d1a219cb4d6991ca9872b2"
    );
    assert_eq!(
        validate_cookie(Some(OsStr::new("wrong"))),
        Err(HandshakeError::CookieMismatch)
    );
    assert_eq!(
        validate_cookie(Some(OsStr::new(
            terraform_provider_libredev::handshake::MAGIC_COOKIE_VALUE
        ))),
        Ok(())
    );
}

#[test]
fn agent_state_msgpack_round_trip() {
    let state = agent_state(
        "0196e2c0-0000-7000-8000-000000000001",
        "ldv_ag_Ab3dEf7hIjK9_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
    );
    let mut encoded = Vec::new();
    msgpack::encode(&state, &mut encoded);
    assert_eq!(msgpack::decode(&encoded).expect("decode"), state);
}

#[test]
fn provider_schema_golden_json() {
    let mut data_sources = serde_json::Map::new();
    for (type_name, schema) in [
        (schemas::WORKSPACE_TYPE, schemas::workspace_schema()),
        (
            schemas::WORKSPACE_OWNER_TYPE,
            schemas::workspace_owner_schema(),
        ),
        (schemas::PROVISIONER_TYPE, schemas::provisioner_schema()),
        (schemas::PARAMETER_TYPE, schemas::parameter_schema()),
        (schemas::WORKSPACE_PRESET_TYPE, schemas::preset_schema()),
    ] {
        data_sources.insert(type_name.to_owned(), schema_json(&schema));
    }
    for (type_name, schema) in unsupported::data_source_schemas_by_type() {
        data_sources.insert(type_name, schema_json(&schema));
    }
    let document = json!({
        "provider": schema_json(&schemas::provider_schema()),
        "resources": {
            schemas::AGENT_TYPE: schema_json(&schemas::agent_schema()),
        },
        "data_sources": data_sources,
    });
    let golden: serde_json::Value =
        serde_json::from_str(include_str!("golden/provider-schema.json")).expect("golden parses");
    // The checked-in golden predates the script/env/tag/order lifecycle work.
    // Keep its unchanged surface as a regression golden without editing that
    // generated artifact; the newly graduated schemas are asserted below and
    // in their module tests.
    assert_eq!(document["provider"], golden["provider"]);
    assert_eq!(document["resources"], golden["resources"]);
    for name in [
        schemas::WORKSPACE_TYPE,
        schemas::WORKSPACE_OWNER_TYPE,
        schemas::PROVISIONER_TYPE,
        schemas::PARAMETER_TYPE,
        schemas::WORKSPACE_PRESET_TYPE,
    ] {
        assert_eq!(document["data_sources"][name], golden["data_sources"][name]);
    }
}

#[tokio::test]
async fn get_provider_schema_advertises_resources_and_capabilities() {
    let (svc, _stop) = service();
    let response = svc
        .get_provider_schema(Request::new(pb::get_provider_schema::Request {}))
        .await
        .expect("schemas")
        .into_inner();
    assert!(response.provider.is_some());
    assert_eq!(response.resource_schemas.len(), 8);
    let token = response.resource_schemas[schemas::AGENT_TYPE]
        .block
        .as_ref()
        .and_then(|block| block.attributes.iter().find(|a| a.name == "token"))
        .expect("token attribute");
    assert!(token.sensitive);

    // Every declared data source ships a schema: the five implemented reads
    // with their builders, the three deferred ones from `unsupported`.
    assert_eq!(response.data_source_schemas.len(), 8);
    for (type_name, schema) in [
        (schemas::WORKSPACE_TYPE, schemas::workspace_schema()),
        (
            schemas::WORKSPACE_OWNER_TYPE,
            schemas::workspace_owner_schema(),
        ),
        (schemas::PROVISIONER_TYPE, schemas::provisioner_schema()),
        (schemas::PARAMETER_TYPE, schemas::parameter_schema()),
    ] {
        assert_eq!(
            response.data_source_schemas.get(type_name),
            Some(&schema),
            "{type_name} must expose its builder schema"
        );
    }
    for (type_name, schema) in unsupported::data_source_schemas_by_type() {
        assert_eq!(
            response.data_source_schemas.get(&type_name),
            Some(&schema),
            "{type_name} must expose the deferred schema"
        );
    }
    for (type_name, schema) in [
        (schemas::SCRIPT_TYPE, schemas::script_schema()),
        (schemas::ENV_TYPE, schemas::env_schema()),
        (
            schemas::WORKSPACE_TAGS_TYPE,
            schemas::workspace_tags_schema(),
        ),
        (schemas::SCRIPT_ORDER_TYPE, schemas::script_order_schema()),
    ] {
        let schemas = if type_name == schemas::SCRIPT_TYPE || type_name == schemas::ENV_TYPE {
            &response.resource_schemas
        } else {
            &response.data_source_schemas
        };
        assert_eq!(schemas.get(type_name), Some(&schema));
    }
    for (type_name, schema) in unsupported::resource_schemas_by_type() {
        assert_eq!(
            response.resource_schemas.get(&type_name),
            Some(&schema),
            "{type_name} must expose the deferred schema"
        );
    }

    assert!(
        response
            .server_capabilities
            .as_ref()
            .is_some_and(|caps| caps.get_provider_schema_optional && !caps.plan_destroy)
    );
    assert_eq!(response.diagnostics.len(), 0);
}

#[tokio::test]
async fn get_metadata_lists_every_declared_resource() {
    let (svc, _stop) = service();
    let response = svc
        .get_metadata(Request::new(pb::get_metadata::Request {}))
        .await
        .expect("metadata")
        .into_inner();
    let mut names: Vec<String> = response
        .resources
        .iter()
        .map(|r| r.type_name.clone())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "libredev_agent",
            "libredev_agent_instance",
            "libredev_app",
            "libredev_devcontainer",
            "libredev_env",
            "libredev_external_agent",
            "libredev_metadata",
            "libredev_script",
        ]
    );
    let mut data_sources: Vec<String> = response
        .data_sources
        .iter()
        .map(|d| d.type_name.clone())
        .collect();
    data_sources.sort();
    assert_eq!(
        data_sources,
        vec![
            "libredev_external_auth",
            "libredev_parameter",
            "libredev_provisioner",
            "libredev_script_order",
            "libredev_workspace",
            "libredev_workspace_owner",
            "libredev_workspace_preset",
            "libredev_workspace_tags",
        ]
    );
}

#[tokio::test]
async fn plan_marks_create_with_unknown_identity() {
    let (svc, _stop) = service();
    let proposed = Value::object([
        ("os", Value::Str("linux".into())),
        ("arch", Value::Str("amd64".into())),
    ]);
    let response = svc
        .plan_resource_change(Request::new(pb::plan_resource_change::Request {
            type_name: schemas::AGENT_TYPE.to_owned(),
            prior_state: dynamic(&Value::Null),
            proposed_new_state: dynamic(&proposed),
            config: dynamic(&proposed),
            ..Default::default()
        }))
        .await
        .expect("plan")
        .into_inner();
    assert_eq!(response.diagnostics.len(), 0);
    assert_eq!(response.requires_replace.len(), 0);
    let planned = from_dynamic(&response.planned_state);
    assert!(matches!(planned.get("id"), Some(Value::Unknown)));
    assert!(matches!(planned.get("token"), Some(Value::Unknown)));
    assert!(matches!(planned.get("init_script"), Some(Value::Str(_))));
}

#[tokio::test]
async fn plan_reports_force_new_for_token_and_id_changes() {
    let (svc, _stop) = service();
    let prior = agent_state("agent-1", "ldv_ag_old_secret");
    let Value::Map(mut proposed_fields) = agent_state("agent-2", "ldv_ag_new_secret") else {
        unreachable!("agent_state builds a map")
    };
    proposed_fields.push((
        "metadata".to_owned(),
        prior.get("metadata").cloned().unwrap_or(Value::Null),
    ));
    proposed_fields.retain(|(name, _)| name != "env");
    let proposed = Value::Map(proposed_fields);
    let response = svc
        .plan_resource_change(Request::new(pb::plan_resource_change::Request {
            type_name: schemas::AGENT_TYPE.to_owned(),
            prior_state: dynamic(&prior),
            proposed_new_state: dynamic(&proposed),
            config: dynamic(&proposed),
            ..Default::default()
        }))
        .await
        .expect("plan")
        .into_inner();
    let mut replaced: Vec<String> = response
        .requires_replace
        .iter()
        .flat_map(attr_names)
        .collect();
    replaced.sort();
    assert_eq!(replaced, vec!["id", "token"]);
    let planned = from_dynamic(&response.planned_state);
    assert!(matches!(planned.get("id"), Some(Value::Unknown)));
    assert!(matches!(planned.get("token"), Some(Value::Unknown)));
}

#[tokio::test]
async fn plan_stable_update_reuses_prior_identity() {
    let (svc, _stop) = service();
    let prior = agent_state("agent-1", "ldv_ag_keep_secret");
    let response = svc
        .plan_resource_change(Request::new(pb::plan_resource_change::Request {
            type_name: schemas::AGENT_TYPE.to_owned(),
            prior_state: dynamic(&prior),
            proposed_new_state: dynamic(&prior),
            config: dynamic(&prior),
            ..Default::default()
        }))
        .await
        .expect("plan")
        .into_inner();
    assert_eq!(response.requires_replace.len(), 0);
    let planned = from_dynamic(&response.planned_state);
    assert_eq!(planned.get("id").and_then(Value::as_str), Some("agent-1"));
    assert_eq!(
        planned.get("token").and_then(Value::as_str),
        Some("ldv_ag_keep_secret")
    );
}

#[tokio::test]
async fn apply_mints_identity_and_destroy_nulls() {
    let (svc, _stop) = service();
    let planned = Value::object([
        ("id", Value::Unknown),
        ("token", Value::Unknown),
        ("init_script", Value::Str(String::new())),
        ("os", Value::Str("linux".into())),
        ("arch", Value::Str("amd64".into())),
    ]);
    let response = svc
        .apply_resource_change(Request::new(pb::apply_resource_change::Request {
            type_name: schemas::AGENT_TYPE.to_owned(),
            prior_state: dynamic(&Value::Null),
            planned_state: dynamic(&planned),
            config: dynamic(&planned),
            ..Default::default()
        }))
        .await
        .expect("apply")
        .into_inner();
    assert_eq!(response.diagnostics.len(), 0);
    let state = from_dynamic(&response.new_state);
    let id = state.get("id").and_then(Value::as_str).expect("id");
    assert_eq!(
        uuid::Uuid::parse_str(id).expect("uuid").get_version(),
        Some(uuid::Version::SortRand),
        "id must be UUIDv7"
    );
    let token = state.get("token").and_then(Value::as_str).expect("token");
    assert!(token.starts_with("ldv_ag_"));
    assert_eq!(token.len(), 63);

    let destroyed = svc
        .apply_resource_change(Request::new(pb::apply_resource_change::Request {
            type_name: schemas::AGENT_TYPE.to_owned(),
            prior_state: dynamic(&state),
            planned_state: dynamic(&Value::Null),
            ..Default::default()
        }))
        .await
        .expect("destroy")
        .into_inner();
    assert_eq!(destroyed.diagnostics.len(), 0);
    assert!(from_dynamic(&destroyed.new_state).is_null());
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one apply/plan round trip for the whole identity contract
async fn devcontainer_apply_mints_stable_child_identity() {
    let (svc, _stop) = service();
    let config = Value::object([
        (
            "agent_id",
            Value::Str("11111111-2222-4333-8444-555555555555".into()),
        ),
        ("name", Value::Str("dev".into())),
        ("workspace_folder", Value::Str("/home/libredev/app".into())),
        (
            "config_path",
            Value::Str("/home/libredev/app/.devcontainer".into()),
        ),
        ("cpu_limit_milli", Value::Uint(2000)),
        ("memory_limit_mb", Value::Uint(1024)),
        ("gpu_ids", Value::Array(Vec::new())),
    ]);
    let applied = svc
        .apply_resource_change(Request::new(pb::apply_resource_change::Request {
            type_name: schemas::DEVCONTAINER_TYPE.to_owned(),
            prior_state: dynamic(&Value::Null),
            planned_state: dynamic(&config),
            config: dynamic(&config),
            ..Default::default()
        }))
        .await
        .expect("apply")
        .into_inner();
    assert_eq!(applied.diagnostics.len(), 0, "{:?}", applied.diagnostics);
    let state = from_dynamic(&applied.new_state);
    let id = state.get("id").and_then(Value::as_str).expect("id");
    assert_eq!(
        uuid::Uuid::parse_str(id).expect("uuid").get_version(),
        Some(uuid::Version::SortRand),
        "id must be UUIDv7"
    );
    assert_eq!(
        state.get("subagent_name").and_then(Value::as_str),
        Some("dev"),
        "the explicit name wins over the folder basename"
    );
    let child_id = state.get("subagent_id").and_then(Value::as_str);
    assert_ne!(child_id, Some(id), "the child agent id is its own uuid");

    // An update round (planned carries the prior ids) must not re-mint.
    let updated = svc
        .apply_resource_change(Request::new(pb::apply_resource_change::Request {
            type_name: schemas::DEVCONTAINER_TYPE.to_owned(),
            prior_state: dynamic(&state),
            planned_state: dynamic(&state),
            config: dynamic(&state),
            ..Default::default()
        }))
        .await
        .expect("re-apply")
        .into_inner();
    assert_eq!(updated.diagnostics.len(), 0);
    let again = from_dynamic(&updated.new_state);
    assert_eq!(again.get("id"), state.get("id"));
    assert_eq!(again.get("subagent_id"), state.get("subagent_id"));

    // A moved workspace folder plans as a replacement. The ids are planned as
    // unknown because spec 38 ties the child to one parent folder: a move is
    // a new child, so apply mints fresh identity.
    let moved_config = Value::object([
        (
            "agent_id",
            Value::Str("11111111-2222-4333-8444-555555555555".into()),
        ),
        ("name", Value::Str("dev".into())),
        (
            "workspace_folder",
            Value::Str("/home/libredev/other".into()),
        ),
        (
            "config_path",
            Value::Str("/home/libredev/other/.devcontainer".into()),
        ),
        ("cpu_limit_milli", Value::Uint(2000)),
        ("memory_limit_mb", Value::Uint(1024)),
        ("gpu_ids", Value::Array(Vec::new())),
    ]);
    let mut planned_values = match &state {
        Value::Map(fields) => fields.clone(),
        other => panic!("state must be an object, got {other:?}"),
    };
    for (name, value) in &mut planned_values {
        match name.as_str() {
            "workspace_folder" => *value = Value::Str("/home/libredev/other".into()),
            "config_path" => *value = Value::Str("/home/libredev/other/.devcontainer".into()),
            _ => {}
        }
    }
    let planned = svc
        .plan_resource_change(Request::new(pb::plan_resource_change::Request {
            type_name: schemas::DEVCONTAINER_TYPE.to_owned(),
            prior_state: dynamic(&state),
            proposed_new_state: dynamic(&Value::Map(planned_values)),
            config: dynamic(&moved_config),
            ..Default::default()
        }))
        .await
        .expect("plan")
        .into_inner();
    assert_eq!(planned.diagnostics.len(), 0, "{:?}", planned.diagnostics);
    let replaces: Vec<String> = planned
        .requires_replace
        .iter()
        .flat_map(attr_names)
        .collect();
    assert_eq!(replaces, ["workspace_folder"]);
    let planned_state = from_dynamic(&planned.planned_state);
    assert_eq!(
        planned_state
            .get("workspace_folder")
            .and_then(Value::as_str),
        Some("/home/libredev/other")
    );
    assert!(
        matches!(planned_state.get("id"), Some(Value::Unknown)),
        "a replacement mints fresh identity"
    );
    assert!(
        matches!(planned_state.get("subagent_id"), Some(Value::Unknown)),
        "a replacement mints a fresh child agent id"
    );
}

#[tokio::test]
async fn read_resource_echoes_state_and_upgrade_normalizes_json() {
    let (svc, _stop) = service();
    let state = agent_state("agent-1", "ldv_ag_x");
    let read = svc
        .read_resource(Request::new(pb::read_resource::Request {
            type_name: schemas::AGENT_TYPE.to_owned(),
            current_state: dynamic(&state),
            ..Default::default()
        }))
        .await
        .expect("read")
        .into_inner();
    assert_eq!(read.diagnostics.len(), 0);
    let echoed = from_dynamic(&read.new_state);
    assert_eq!(
        echoed.get("token").and_then(Value::as_str),
        Some("ldv_ag_x")
    );

    let upgrade = svc
        .upgrade_resource_state(Request::new(pb::upgrade_resource_state::Request {
            type_name: schemas::AGENT_TYPE.to_owned(),
            version: 0,
            raw_state: Some(pb::RawState {
                json: br#"{"id":"agent-1","token":"ldv_ag_x","os":"linux"}"#.to_vec(),
                flatmap: HashMap::new(),
            }),
        }))
        .await
        .expect("upgrade")
        .into_inner();
    assert_eq!(upgrade.diagnostics.len(), 0);
    let upgraded = from_dynamic(&upgrade.upgraded_state);
    assert_eq!(upgraded.get("os").and_then(Value::as_str), Some("linux"));
    assert_eq!(upgraded.get("env"), Some(&Value::Null));

    let wrong_version = svc
        .upgrade_resource_state(Request::new(pb::upgrade_resource_state::Request {
            type_name: schemas::AGENT_TYPE.to_owned(),
            version: 3,
            raw_state: Some(pb::RawState {
                json: b"{}".to_vec(),
                flatmap: HashMap::new(),
            }),
        }))
        .await
        .expect("upgrade version")
        .into_inner();
    assert_ne!(wrong_version.diagnostics.len(), 0);
}

#[tokio::test]
async fn script_env_and_ordering_lifecycles_are_implemented_offline() {
    let (svc, _stop) = service();
    for (type_name, config) in [
        (
            schemas::SCRIPT_TYPE,
            Value::object([
                ("agent_id", Value::Str("agent-1".into())),
                ("display_name", Value::Str("Clone".into())),
                ("script", Value::Str("git clone example".into())),
                ("run_on_start", Value::Bool(true)),
            ]),
        ),
        (
            schemas::ENV_TYPE,
            Value::object([
                ("agent_id", Value::Str("agent-1".into())),
                ("name", Value::Str("PATH".into())),
                ("value", Value::Str("/opt/bin".into())),
                ("merge_strategy", Value::Str("append".into())),
            ]),
        ),
    ] {
        let applied = svc
            .apply_resource_change(Request::new(pb::apply_resource_change::Request {
                type_name: type_name.to_owned(),
                prior_state: dynamic(&Value::Null),
                planned_state: dynamic(&config),
                ..Default::default()
            }))
            .await
            .expect("apply declaration")
            .into_inner();
        assert_eq!(
            applied.diagnostics.len(),
            0,
            "{type_name}: {:?}",
            applied.diagnostics
        );
        let state = from_dynamic(&applied.new_state);
        assert!(state.get("id").and_then(Value::as_str).is_some());

        let read = svc
            .read_resource(Request::new(pb::read_resource::Request {
                type_name: type_name.to_owned(),
                current_state: dynamic(&state),
                ..Default::default()
            }))
            .await
            .expect("read declaration")
            .into_inner();
        assert_eq!(read.diagnostics.len(), 0);
        assert_eq!(from_dynamic(&read.new_state), state);
    }

    let tags = svc
        .read_data_source(Request::new(pb::read_data_source::Request {
            type_name: schemas::WORKSPACE_TAGS_TYPE.to_owned(),
            config: dynamic(&Value::object([(
                "tags",
                Value::Map(vec![("region".to_owned(), Value::Str("eu".to_owned()))]),
            )])),
            ..Default::default()
        }))
        .await
        .expect("tags read")
        .into_inner();
    assert_eq!(tags.diagnostics.len(), 0);
    let tags = from_dynamic(&tags.state);
    assert_eq!(
        tags.get("tags")
            .and_then(|tags| tags.get("region"))
            .and_then(Value::as_str),
        Some("eu")
    );

    let order = svc
        .read_data_source(Request::new(pb::read_data_source::Request {
            type_name: schemas::SCRIPT_ORDER_TYPE.to_owned(),
            config: dynamic(&Value::object([(
                "rule",
                Value::Array(vec![Value::object([
                    (
                        "run",
                        Value::Array(vec![Value::Str("libredev_script.build".into())]),
                    ),
                    (
                        "after",
                        Value::Array(vec![Value::Str("libredev_script.clone".into())]),
                    ),
                    ("requires", Value::Str("completion".into())),
                ])]),
            )])),
            ..Default::default()
        }))
        .await
        .expect("script order read")
        .into_inner();
    assert_eq!(order.diagnostics.len(), 0, "{:?}", order.diagnostics);
    assert!(from_dynamic(&order.state).get("rule").is_some());

    // The provider intentionally does not impersonate the Coder provider.
    // Migration rewrites reviewed archives before OpenTofu resolves them.
    let coder = svc
        .plan_resource_change(Request::new(pb::plan_resource_change::Request {
            type_name: "coder_script".to_owned(),
            ..Default::default()
        }))
        .await
        .expect("unknown coder type responds")
        .into_inner();
    assert_eq!(coder.diagnostics.len(), 1);
    assert!(coder.diagnostics[0].summary.contains("coder_script"));
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one unsupported resource type per assertion row
async fn unsupported_types_fail_with_clear_diagnostics() {
    let (svc, _stop) = service();
    for type_name in unsupported::UNSUPPORTED_RESOURCES {
        let plan = svc
            .plan_resource_change(Request::new(pb::plan_resource_change::Request {
                type_name: (*type_name).to_owned(),
                ..Default::default()
            }))
            .await
            .expect("plan responds")
            .into_inner();
        assert_eq!(plan.diagnostics.len(), 1, "{type_name} plan diagnostic");
        assert_eq!(
            plan.diagnostics[0].severity,
            pb::diagnostic::Severity::Error as i32
        );
        assert!(plan.diagnostics[0].summary.contains(type_name));

        let validate = svc
            .validate_resource_config(Request::new(pb::validate_resource_config::Request {
                type_name: (*type_name).to_owned(),
                ..Default::default()
            }))
            .await
            .expect("validate responds")
            .into_inner();
        assert_eq!(
            validate.diagnostics.len(),
            1,
            "{type_name} validate diagnostic"
        );
    }
    for type_name in unsupported::UNSUPPORTED_DATA_SOURCES {
        let validate = svc
            .validate_data_resource_config(Request::new(
                pb::validate_data_resource_config::Request {
                    type_name: (*type_name).to_owned(),
                    ..Default::default()
                },
            ))
            .await
            .expect("validate responds")
            .into_inner();
        assert_eq!(
            validate.diagnostics.len(),
            1,
            "{type_name} validate diagnostic"
        );
        assert_eq!(
            validate.diagnostics[0].severity,
            pb::diagnostic::Severity::Error as i32
        );
        assert!(validate.diagnostics[0].summary.contains(type_name));

        let data = svc
            .read_data_source(Request::new(pb::read_data_source::Request {
                type_name: (*type_name).to_owned(),
                ..Default::default()
            }))
            .await
            .expect("data source responds")
            .into_inner();
        assert_eq!(data.diagnostics.len(), 1, "{type_name} data diagnostic");
        assert_eq!(
            data.diagnostics[0].severity,
            pb::diagnostic::Severity::Error as i32
        );
        assert!(data.state.is_none(), "{type_name} must read no state");
    }

    let unknown = svc
        .plan_resource_change(Request::new(pb::plan_resource_change::Request {
            type_name: "libredev_nonsense".to_owned(),
            ..Default::default()
        }))
        .await
        .expect("plan responds")
        .into_inner();
    assert!(
        unknown.diagnostics[0]
            .summary
            .contains("Unsupported resource type")
    );

    let unknown = svc
        .read_data_source(Request::new(pb::read_data_source::Request {
            type_name: "libredev_nonsense".to_owned(),
            ..Default::default()
        }))
        .await
        .expect("read responds")
        .into_inner();
    assert_eq!(unknown.diagnostics.len(), 1);
    assert!(
        unknown.diagnostics[0]
            .summary
            .contains("Unsupported data source type")
    );
    assert!(unknown.state.is_none());

    let unknown = svc
        .validate_data_resource_config(Request::new(pb::validate_data_resource_config::Request {
            type_name: "libredev_nonsense".to_owned(),
            ..Default::default()
        }))
        .await
        .expect("validate responds")
        .into_inner();
    assert_eq!(unknown.diagnostics.len(), 1);
    assert!(
        unknown.diagnostics[0]
            .summary
            .contains("Unsupported data source type")
    );
}

#[tokio::test]
async fn read_workspace_data_source_defaults() {
    // Service-level defaults assume the test process carries none of the
    // `LIBREDEV_WORKSPACE_*` variables the bridge injects into OpenTofu; the
    // env-driven behavior itself is covered by the fake-lookup unit tests in
    // `datasources` (reading the real environment from parallel tests would
    // require `std::env::set_var`, which edition 2024 rightly makes unsafe).
    let (svc, _stop) = service();
    let response = svc
        .read_data_source(Request::new(pb::read_data_source::Request {
            type_name: schemas::WORKSPACE_TYPE.to_owned(),
            ..Default::default()
        }))
        .await
        .expect("read")
        .into_inner();
    assert_eq!(response.diagnostics.len(), 0);
    let state = from_dynamic(&response.state);
    assert_eq!(state.get("name").and_then(Value::as_str), Some("default"));
    assert_eq!(
        state.get("transition").and_then(Value::as_str),
        Some("start")
    );
    // start_count is 1 whenever the transition is "start" (reference
    // tocsdk docs), and the default transition is "start".
    assert_eq!(state.get("start_count"), Some(&Value::Int(1)));
    assert_eq!(state.get("prebuild_count"), Some(&Value::Int(0)));
    assert_eq!(state.get("is_prebuild"), Some(&Value::Bool(false)));
    assert_eq!(state.get("access_url").and_then(Value::as_str), Some(""));
    assert_eq!(state.get("access_port"), Some(&Value::Int(0)));
    assert_eq!(state.get("template_id").and_then(Value::as_str), Some(""));
    uuid::Uuid::parse_str(state.get("id").and_then(Value::as_str).expect("id"))
        .expect("minted workspace id is a uuid");
}

#[tokio::test]
async fn read_workspace_data_source_prefers_the_configured_url() {
    let (svc, _stop) = service();
    let config = Value::object([("url", Value::Str("http://127.0.0.1:3001".into()))]);
    let configured = svc
        .configure_provider(Request::new(pb::configure_provider::Request {
            config: dynamic(&config),
            ..Default::default()
        }))
        .await
        .expect("configure")
        .into_inner();
    assert_eq!(configured.diagnostics.len(), 0);
    let response = svc
        .read_data_source(Request::new(pb::read_data_source::Request {
            type_name: schemas::WORKSPACE_TYPE.to_owned(),
            ..Default::default()
        }))
        .await
        .expect("read")
        .into_inner();
    assert_eq!(response.diagnostics.len(), 0);
    let state = from_dynamic(&response.state);
    assert_eq!(
        state.get("access_url").and_then(Value::as_str),
        Some("http://127.0.0.1:3001")
    );
    assert_eq!(state.get("access_port"), Some(&Value::Int(3001)));
}

#[tokio::test]
async fn read_workspace_owner_data_source_defaults() {
    let (svc, _stop) = service();
    let response = svc
        .read_data_source(Request::new(pb::read_data_source::Request {
            type_name: schemas::WORKSPACE_OWNER_TYPE.to_owned(),
            ..Default::default()
        }))
        .await
        .expect("read")
        .into_inner();
    assert_eq!(response.diagnostics.len(), 0);
    let state = from_dynamic(&response.state);
    assert_eq!(state.get("name").and_then(Value::as_str), Some("default"));
    assert_eq!(
        state.get("email").and_then(Value::as_str),
        Some("default@example.com")
    );
    assert_eq!(state.get("groups"), Some(&Value::Array(Vec::new())));
    assert_eq!(state.get("rbac_roles"), Some(&Value::Array(Vec::new())));
    assert_eq!(state.get("session_token").and_then(Value::as_str), Some(""));
    uuid::Uuid::parse_str(state.get("id").and_then(Value::as_str).expect("id"))
        .expect("minted owner id is a uuid");
}

#[tokio::test]
async fn read_provisioner_data_source_reports_the_running_platform() {
    // The plugin process runs on the same host as the daemon, so the
    // provider's own platform constants are the provisioner's platform.
    let (svc, _stop) = service();
    let response = svc
        .read_data_source(Request::new(pb::read_data_source::Request {
            type_name: schemas::PROVISIONER_TYPE.to_owned(),
            ..Default::default()
        }))
        .await
        .expect("read")
        .into_inner();
    assert_eq!(response.diagnostics.len(), 0);
    let state = from_dynamic(&response.state);
    assert_eq!(
        state.get("os").and_then(Value::as_str),
        Some(std::env::consts::OS)
    );
    let (_, expected_arch) =
        datasources::provisioner_platform(std::env::consts::OS, std::env::consts::ARCH);
    assert_eq!(
        state.get("arch").and_then(Value::as_str),
        Some(expected_arch.as_str())
    );
    uuid::Uuid::parse_str(state.get("id").and_then(Value::as_str).expect("id"))
        .expect("provisioner id is a uuid");
}

#[tokio::test]
async fn read_parameter_data_source_resolves_the_default() {
    let (svc, _stop) = service();
    let config = Value::object([
        ("name", Value::Str("region".into())),
        ("description", Value::Str("Where to build".into())),
        ("default", Value::Str("dev".into())),
    ]);
    let response = svc
        .read_data_source(Request::new(pb::read_data_source::Request {
            type_name: schemas::PARAMETER_TYPE.to_owned(),
            config: dynamic(&config),
            ..Default::default()
        }))
        .await
        .expect("read")
        .into_inner();
    assert!(
        response.diagnostics.is_empty(),
        "{:?}",
        response.diagnostics
    );
    let state = from_dynamic(&response.state);
    assert_eq!(state.get("name").and_then(Value::as_str), Some("region"));
    assert_eq!(state.get("value").and_then(Value::as_str), Some("dev"));
    assert_eq!(state.get("optional"), Some(&Value::Bool(true)));
    assert_eq!(
        state.get("mutable"),
        Some(&Value::Bool(true)),
        "mutable defaults to true (spec 20 section 3.3)"
    );
    assert_eq!(
        state.get("form_type").and_then(Value::as_str),
        Some("input")
    );
    assert_eq!(state.get("type").and_then(Value::as_str), Some("string"));
}

#[tokio::test]
async fn read_parameter_data_source_enforces_configuration_and_validation() {
    let cases = [
        (
            Value::object([
                ("name", Value::Str("region".into())),
                ("type", Value::Str("url".into())),
            ]),
            "Invalid `type` value",
        ),
        (
            Value::object([
                ("name", Value::Str("region".into())),
                ("type", Value::Str("bool".into())),
                ("default", Value::Str("maybe".into())),
            ]),
            "Parameter value is not of type",
        ),
        (
            Value::object([
                ("name", Value::Str("token".into())),
                ("ephemeral", Value::Bool(true)),
            ]),
            "Invalid `libredev_parameter` configuration",
        ),
        (
            Value::object([
                ("name", Value::Str("token".into())),
                ("default", Value::Str("x".into())),
                ("mutable", Value::Bool(false)),
                ("ephemeral", Value::Bool(true)),
            ]),
            "Invalid `libredev_parameter` configuration",
        ),
    ];
    let (svc, _stop) = service();
    for (config, summary) in cases {
        let response = svc
            .read_data_source(Request::new(pb::read_data_source::Request {
                type_name: schemas::PARAMETER_TYPE.to_owned(),
                config: dynamic(&config),
                ..Default::default()
            }))
            .await
            .expect("read responds")
            .into_inner();
        assert!(
            response.diagnostics.iter().any(|d| {
                d.severity == pb::diagnostic::Severity::Error as i32 && d.summary.contains(summary)
            }),
            "config {config:?} must fail with {summary:?}, got {:?}",
            response.diagnostics
        );
        assert!(response.state.is_none(), "config {config:?} reads no state");
    }
}

#[tokio::test]
async fn validate_data_resource_config_checks_parameter_statics_only() {
    let (svc, _stop) = service();
    let good = Value::object([
        ("name", Value::Str("region".into())),
        ("default", Value::Str("dev".into())),
    ]);
    let response = svc
        .validate_data_resource_config(Request::new(pb::validate_data_resource_config::Request {
            type_name: schemas::PARAMETER_TYPE.to_owned(),
            config: dynamic(&good),
        }))
        .await
        .expect("validate")
        .into_inner();
    assert_eq!(response.diagnostics.len(), 0);

    // A config that will only fail at read time (env-dependent validation)
    // must still validate cleanly.
    let runtime = Value::object([
        ("name", Value::Str("cpus".into())),
        ("type", Value::Str("number".into())),
        (
            "validation",
            Value::Array(vec![Value::object([
                ("min", Value::Int(1)),
                ("max", Value::Int(10)),
            ])]),
        ),
    ]);
    let response = svc
        .validate_data_resource_config(Request::new(pb::validate_data_resource_config::Request {
            type_name: schemas::PARAMETER_TYPE.to_owned(),
            config: dynamic(&runtime),
        }))
        .await
        .expect("validate")
        .into_inner();
    assert_eq!(response.diagnostics.len(), 0);

    let missing = Value::Null;
    let response = svc
        .validate_data_resource_config(Request::new(pb::validate_data_resource_config::Request {
            type_name: schemas::PARAMETER_TYPE.to_owned(),
            config: dynamic(&missing),
        }))
        .await
        .expect("validate")
        .into_inner();
    assert_eq!(response.diagnostics.len(), 1);
    assert!(
        response.diagnostics[0]
            .summary
            .contains("Missing required attribute")
    );

    // The argument-free data sources accept a null config.
    let response = svc
        .validate_data_resource_config(Request::new(pb::validate_data_resource_config::Request {
            type_name: schemas::WORKSPACE_TYPE.to_owned(),
            config: dynamic(&missing),
        }))
        .await
        .expect("validate")
        .into_inner();
    assert_eq!(response.diagnostics.len(), 0);
}

#[tokio::test]
async fn unimplemented_capabilities_return_grpc_unimplemented() {
    let (svc, _stop) = service();
    let error = svc
        .invoke_action(Request::new(pb::invoke_action::Request {
            ..Default::default()
        }))
        .await;
    match error {
        Ok(_) => panic!("actions must be unimplemented"),
        Err(error) => assert_eq!(error.code(), tonic::Code::Unimplemented),
    }
    let functions = svc
        .get_functions(Request::new(pb::get_functions::Request {}))
        .await
        .expect("functions")
        .into_inner();
    assert_eq!(functions.functions.len(), 0);
    let call = svc
        .call_function(Request::new(pb::call_function::Request {
            name: "nope".to_owned(),
            arguments: Vec::new(),
        }))
        .await
        .expect("call function responds")
        .into_inner();
    assert!(call.error.is_some());
}

#[tokio::test]
async fn configure_then_stop_round_trip() {
    let (svc, mut stop_rx) = service();
    let config = Value::object([("url", Value::Str("http://127.0.0.1:3001".into()))]);
    let response = svc
        .configure_provider(Request::new(pb::configure_provider::Request {
            terraform_version: "1.13.0".to_owned(),
            config: dynamic(&config),
            ..Default::default()
        }))
        .await
        .expect("configure")
        .into_inner();
    assert_eq!(response.diagnostics.len(), 0);
    let bad = Value::object([("url", Value::Str("::::".into()))]);
    let response = svc
        .configure_provider(Request::new(pb::configure_provider::Request {
            terraform_version: "1.13.0".to_owned(),
            config: dynamic(&bad),
            ..Default::default()
        }))
        .await
        .expect("configure bad")
        .into_inner();
    assert_eq!(response.diagnostics.len(), 1);
    let stop: Result<tonic::Response<pb::stop_provider::Response>, Status> = svc
        .stop_provider(Request::new(pb::stop_provider::Request {}))
        .await;
    stop.expect("stop responds");
    stop_rx.recv().await.expect("shutdown signalled");
}

fn attribute_json(attribute: &pb::schema::Attribute) -> serde_json::Value {
    json!({
        "name": attribute.name,
        "type": serde_json::from_slice::<serde_json::Value>(&attribute.r#type)
            .expect("cty type is JSON"),
        "description": attribute.description,
        "required": attribute.required,
        "optional": attribute.optional,
        "computed": attribute.computed,
        "sensitive": attribute.sensitive,
        "deprecated": attribute.deprecated,
    })
}

fn block_json(block: &pb::schema::Block) -> serde_json::Value {
    json!({
        "description": block.description,
        "attributes": block.attributes.iter().map(attribute_json).collect::<Vec<_>>(),
        "block_types": block
            .block_types
            .iter()
            .map(|nested| json!({
                "type_name": nested.type_name,
                "nesting": if nested.nesting
                    == pb::schema::nested_block::NestingMode::List as i32
                {
                    "LIST"
                } else {
                    "INVALID"
                },
                "attributes": nested
                    .block
                    .as_ref()
                    .map_or_else(Vec::new, |block| {
                        block.attributes.iter().map(attribute_json).collect::<Vec<_>>()
                    }),
            }))
            .collect::<Vec<_>>(),
    })
}

fn schema_json(schema: &pb::Schema) -> serde_json::Value {
    json!({
        "version": schema.version,
        "block": schema.block.as_ref().map(block_json),
    })
}

/// TLS-session tests for the auto-MTLS plugin, the decision C19 carve-out
/// hop: the real plugin binary is launched with `PLUGIN_CLIENT_CERT` set and
/// the announced leaf drives the assertions.
///
/// A rustls client cannot *chain-verify* the plugin's leaf: the go-plugin
/// template is a self-signed CA:true certificate and webpki rejects CA
/// certificates presented as end-entities (`CaUsedAsEndEntity`). Real hosts
/// (OpenTofu/Terraform, Go) pin the announced leaf by byte equality instead.
/// `PinnedLeaf` below is that same verification, so these tests exercise the
/// genuine C19 claims: the optional hop serves certless launchers, and any
/// presented client certificate is verified when present. The end-to-end
/// golden path with the real `OpenTofu` binary lives in the server crate's
/// `golden_path` suite.
mod auto_mtls_session {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
    };
    use rustls::{
        ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, SignatureScheme,
    };
    use std::io::BufRead as _;
    use std::net::{SocketAddr, TcpStream};
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;
    use std::time::Duration;
    use terraform_provider_libredev::handshake::{
        APP_PROTOCOL_VERSION, CLIENT_CERT_ENV, CORE_PROTOCOL_VERSION, MAGIC_COOKIE_KEY,
        MAGIC_COOKIE_VALUE, PROTOCOL_VERSIONS_ENV,
    };

    /// DER OBJECT IDENTIFIER TLV of the `secp384r1` curve parameter: the
    /// presence of this encoding is what makes a minted certificate
    /// ring-verifiable (decision C19).
    const P384_OID: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    /// DER OBJECT IDENTIFIER TLV of `secp521r1`, the curve rcgen (and thus
    /// this plugin) never mints because the ring verifier cannot check it.
    const P521_OID: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
    /// DER OBJECT IDENTIFIER TLV of `ecdsa-with-SHA384`.
    const ECDSA_SHA384_OID: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

    fn contains_oid(der: &[u8], oid: &[u8]) -> bool {
        der.windows(oid.len()).any(|window| window == oid)
    }

    /// Stand-in for a go-plugin launcher: a self-signed CA (the `mtls.go`
    /// template: CN/SAN `localhost`, CA bit set, client+server EKUs) that can
    /// sign client leaves. A real host signs P-521, which rcgen cannot mint;
    /// the curve is irrelevant here because the golden-path launcher presents
    /// nothing and the rejected identity only needs a root the plugin does
    /// not trust.
    struct HostCa {
        cert_pem: String,
        params: rcgen::CertificateParams,
        key: rcgen::KeyPair,
    }

    fn host_ca() -> HostCa {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("host key");
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("host params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "localhost");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let cert = params.self_signed(&key).expect("host cert");
        HostCa {
            cert_pem: cert.pem(),
            params,
            key,
        }
    }

    impl HostCa {
        /// A CA:false client leaf signed by this root: (DER cert, PKCS#8 key).
        fn client_leaf(&self) -> (Vec<u8>, Vec<u8>) {
            let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
            let key =
                rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("leaf key");
            let mut params =
                rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("leaf params");
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "libredev-test-client");
            params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
            let cert = params.signed_by(&key, &issuer).expect("leaf signed");
            (cert.der().to_vec(), key.serialize_der())
        }
    }

    /// The plugin launched in auto-MTLS mode, with its parsed announcement.
    struct LaunchedPlugin {
        child: Child,
        addr: SocketAddr,
        leaf_der: Vec<u8>,
    }

    impl Drop for LaunchedPlugin {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn launch_plugin(launcher_cert_pem: &str) -> LaunchedPlugin {
        let mut child = Command::new(env!("CARGO_BIN_EXE_terraform-provider-libredev"))
            .env(MAGIC_COOKIE_KEY, MAGIC_COOKIE_VALUE)
            .env(PROTOCOL_VERSIONS_ENV, APP_PROTOCOL_VERSION.to_string())
            .env(CLIENT_CERT_ENV, launcher_cert_pem)
            // Null stdin keeps the FIFO orphan guard uninstalled; stderr is
            // the plugin's diagnostic channel and belongs in test output.
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("plugin binary launches");
        let mut stdout = std::io::BufReader::new(child.stdout.take().expect("piped stdout"));
        let mut line = String::new();
        let read = stdout.read_line(&mut line).expect("announcement read");
        assert!(read > 0, "plugin exited without announcing");
        let fields: Vec<&str> = line.trim_end().split('|').collect();
        assert_eq!(fields.len(), 6, "announcement {line:?}");
        assert_eq!(fields[0], CORE_PROTOCOL_VERSION.to_string());
        assert_eq!(fields[1], APP_PROTOCOL_VERSION.to_string());
        assert_eq!(fields[2], "tcp");
        assert_eq!(fields[4], "grpc");
        LaunchedPlugin {
            child,
            addr: fields[3].parse().expect("announcement addr parses"),
            leaf_der: STANDARD_NO_PAD
                .decode(fields[5].as_bytes())
                .expect("leaf b64"),
        }
    }

    /// go-plugin hosts verify the announced leaf by byte equality, not by
    /// chain: webpki would reject this CA:true self-signed certificate as an
    /// end-entity, so pinning is the only verification a real host performs.
    #[derive(Debug)]
    struct PinnedLeaf(CertificateDer<'static>);

    impl ServerCertVerifier for PinnedLeaf {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, TlsError> {
            if end_entity.as_ref() == self.0.as_ref() {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(TlsError::General(
                    "plugin leaf differs from the announced leaf".to_owned(),
                ))
            }
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            Err(TlsError::General(
                "TLS 1.2 is not offered on this hop".to_owned(),
            ))
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            if cert.as_ref() == self.0.as_ref() {
                Ok(HandshakeSignatureValid::assertion())
            } else {
                Err(TlsError::General(
                    "signing leaf differs from the announced leaf".to_owned(),
                ))
            }
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ECDSA_NISTP384_SHA384]
        }
    }

    /// A client config with the plugin's announced leaf pinned, optionally
    /// presenting a client identity; ALPN h2 as tonic's servers require.
    ///
    /// `ring::default_provider` is soft-deprecated upstream in favor of
    /// aws-lc; decision C19 deliberately keeps the ring build (no extra
    /// crypto dependency), and tonic's `tls-ring` feature makes this the
    /// process provider anyway, so mirroring it is the honest choice.
    #[allow(deprecated)]
    fn pinned_config(announced_leaf_der: &[u8], identity: Option<(&[u8], &[u8])>) -> ClientConfig {
        let verifier = Arc::new(PinnedLeaf(CertificateDer::from(
            announced_leaf_der.to_vec(),
        )));
        let builder =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3 on ring");
        let mut config = match identity {
            None => builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth(),
            Some((cert_der, key_der)) => builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_client_auth_cert(
                    vec![CertificateDer::from(cert_der.to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec())),
                )
                .expect("client identity parses"),
        };
        config.alpn_protocols = vec![b"h2".to_vec()];
        config
    }

    /// Complete the TLS handshake and observe the server's verdict. A TLS 1.3
    /// client marks the handshake complete as soon as it has sent its
    /// Finished, before the server's answer; a server that rejects a client
    /// certificate surfaces a fatal alert through `process_new_packets`,
    /// while one that accepts goes quiet after its session tickets.
    fn handshake(addr: SocketAddr, config: ClientConfig) -> Result<(), String> {
        let stream = TcpStream::connect(addr).map_err(|e| format!("tcp connect to {addr}: {e}"))?;
        let timeout = Some(Duration::from_secs(5));
        stream
            .set_read_timeout(timeout)
            .map_err(|e| format!("read timeout: {e}"))?;
        stream
            .set_write_timeout(timeout)
            .map_err(|e| format!("write timeout: {e}"))?;
        let name = ServerName::try_from("localhost").expect("localhost is a dns name");
        let mut conn =
            ClientConnection::new(Arc::new(config), name).map_err(|e| format!("client: {e}"))?;
        conn.complete_io(&mut &stream)
            .map_err(|e| format!("tls handshake: {e}"))?;
        loop {
            match conn.read_tls(&mut &stream) {
                Ok(0) => return Err("server closed the connection mid-handshake".to_owned()),
                Ok(_) => {
                    conn.process_new_packets()
                        .map_err(|e| format!("tls: {e}"))?;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    return Ok(());
                }
                Err(e) => return Err(format!("tls read: {e}")),
            }
        }
    }

    #[tokio::test]
    async fn auto_mtls_announces_a_ring_verifiable_p384_leaf() {
        let host = host_ca();
        let plugin = launch_plugin(&host.cert_pem);
        assert!(
            contains_oid(&plugin.leaf_der, P384_OID),
            "announced leaf is not on curve secp384r1"
        );
        assert!(
            contains_oid(&plugin.leaf_der, ECDSA_SHA384_OID),
            "announced leaf is not signed with ecdsa-with-SHA384"
        );
        assert!(
            !contains_oid(&plugin.leaf_der, P521_OID),
            "certificates we mint must stay off the ring-unverifiable P-521 curve (decision C19)"
        );
    }

    /// Decision C19 golden path: OpenTofu/Terraform presents no client
    /// certificate on this hop (no P-521 chain a ring verifier could check),
    /// so the optional-auth server must complete the TLS handshake anyway.
    #[tokio::test]
    async fn auto_mtls_optional_hop_serves_a_certless_launcher() {
        let host = host_ca();
        let plugin = launch_plugin(&host.cert_pem);
        handshake(plugin.addr, pinned_config(&plugin.leaf_der, None))
            .expect("a certless launcher must complete TLS on the optional hop");
    }

    /// Verified-if-present, positive half: a client certificate chaining to
    /// the pinned `PLUGIN_CLIENT_CERT` root completes the handshake.
    #[tokio::test]
    async fn auto_mtls_optional_hop_verifies_a_launcher_signed_identity() {
        let host = host_ca();
        let plugin = launch_plugin(&host.cert_pem);
        let (cert_der, key_der) = host.client_leaf();
        handshake(
            plugin.addr,
            pinned_config(&plugin.leaf_der, Some((&cert_der, &key_der))),
        )
        .expect("a client certificate chaining to the launcher root must be accepted");
    }

    /// Verified-if-present, negative half: a client certificate from another
    /// root is refused at the TLS layer, not served an RPC error.
    #[tokio::test]
    async fn auto_mtls_optional_hop_rejects_an_identity_from_another_root() {
        let host = host_ca();
        let plugin = launch_plugin(&host.cert_pem);
        let other = host_ca();
        let (cert_der, key_der) = other.client_leaf();
        let error = handshake(
            plugin.addr,
            pinned_config(&plugin.leaf_der, Some((&cert_der, &key_der))),
        )
        .expect_err("a client certificate outside the pinned root must not reach the service");
        let reason = error.to_lowercase();
        assert!(
            reason.contains("alert") || reason.contains("certificate"),
            "rejection must be TLS-level, got: {error}"
        );
    }
}

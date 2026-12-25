//! Additional template-builder, dynamic-parameter, permission, and schedule
//! wire payloads. Kept separate from the core template catalog so schema-lane
//! changes to `templates.rs` do not collide with these mounted surfaces.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::templates::BuildParameter;

// ---- Template builder catalog and compose ----

/// One selectable value in a builder catalog variable declaration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateBuilderVariableOption {
    pub name: String,
    pub value: Value,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
}

/// A user-settable variable parsed from a builder base or module.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateBuilderVariable {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    pub description: String,
    #[serde(rename = "type")]
    pub variable_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<Value>,
    pub required: bool,
    pub sensitive: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<TemplateBuilderVariableOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum: Option<f64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub regex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// Base or module id that declares this variable.
    pub source: String,
}

/// A provisioner-host prerequisite declared by a builder base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateBuilderPrerequisite {
    pub id: String,
    pub name: String,
    pub description: String,
}

/// An agent declared by a builder base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateBuilderBaseAgent {
    pub name: String,
    pub os: String,
    pub description: String,
}

/// One builder base catalog row (`GET /templates/builder/bases`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateBuilderBase {
    pub id: String,
    pub name: String,
    pub description: String,
    pub icon: String,
    pub os: String,
    pub provisioner: String,
    pub starter_id: String,
    pub prerequisites: Vec<TemplateBuilderPrerequisite>,
    pub agents: Vec<TemplateBuilderBaseAgent>,
    pub included_modules: Vec<String>,
    pub variables: Vec<TemplateBuilderVariable>,
}

/// One builder module catalog row (`GET /templates/builder/modules`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateBuilderModule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub icon: String,
    pub category: String,
    pub version: String,
    pub compatible_os: Vec<String>,
    pub compatible_bases: Vec<String>,
    pub requires: Vec<String>,
    pub conflicts: Vec<String>,
    pub included_by: Vec<String>,
    pub attaches_to_agent: bool,
    pub variables: Vec<TemplateBuilderVariable>,
}

/// `GET /templates/builder/bases` envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateBuilderBasesResponse {
    pub bases: Vec<TemplateBuilderBase>,
    pub total: usize,
}

/// `GET /templates/builder/modules` envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateBuilderModulesResponse {
    pub modules: Vec<TemplateBuilderModule>,
    pub total: usize,
}

/// One selected module in a compose request.
#[derive(Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateBuilderComposeModule {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub variables: BTreeMap<String, Value>,
}

impl std::fmt::Debug for TemplateBuilderComposeModule {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TemplateBuilderComposeModule")
            .field("id", &self.id)
            .field("agent_name", &self.agent_name)
            .field("variables", &"<redacted>")
            .finish()
    }
}

/// `POST /templates/builder/compose` request. Values are JSON, not Coder's
/// string-only maps: the mounted validator accepts strings, numbers, and bools.
#[derive(Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateBuilderComposeRequest {
    pub base_id: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub base_variables: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modules: Vec<TemplateBuilderComposeModule>,
}

impl std::fmt::Debug for TemplateBuilderComposeRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TemplateBuilderComposeRequest")
            .field("base_id", &self.base_id)
            .field("base_variables", &"<redacted>")
            .field("modules", &self.modules)
            .finish()
    }
}

/// One text file in the compose preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateBuilderComposeFile {
    pub path: String,
    pub content: String,
}

/// `POST /templates/builder/compose` response. `archive` is standard base64;
/// `hash` is the sha256 hex digest of the decoded tar bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateBuilderComposeResponse {
    pub base_id: String,
    pub module_ids: Vec<String>,
    pub files: Vec<TemplateBuilderComposeFile>,
    pub readme: String,
    pub hash: String,
    pub archive: String,
    pub warnings: Vec<String>,
}

// ---- Dynamic parameter evaluation ----

/// One-shot `POST .../parameters/evaluate` request. Empty arrays may be omitted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EvaluateParametersRequest {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<BuildParameter>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous: Vec<BuildParameter>,
}

impl std::fmt::Debug for EvaluateParametersRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EvaluateParametersRequest")
            .field("parameters", &"<redacted>")
            .field("previous", &"<redacted>")
            .finish()
    }
}

/// One evaluated form parameter. Sensitive values are not echoed by the server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EvaluatedParameter {
    pub name: String,
    pub schema: Value,
    pub value: String,
}

/// A field-scoped evaluation diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ParameterDiagnostic {
    /// `error` or `warning` (kept as a string for forward compatibility).
    pub severity: String,
    pub field: String,
    pub code: String,
    pub message: String,
}

/// One-shot evaluation response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EvaluateParametersResponse {
    pub parameters: Vec<EvaluatedParameter>,
    pub diagnostics: Vec<ParameterDiagnostic>,
}

/// One request on the evaluation WebSocket. The server echoes `id` so callers
/// can correlate responses and discard stale frames.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EvaluateParametersWsRequest {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<BuildParameter>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous: Vec<BuildParameter>,
}

impl std::fmt::Debug for EvaluateParametersWsRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EvaluateParametersWsRequest")
            .field("id", &self.id)
            .field("parameters", &"<redacted>")
            .field("previous", &"<redacted>")
            .finish()
    }
}

/// Error payload carried by a WebSocket response. Evaluation failures use the
/// normal API envelope; malformed request frames use a plain string instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum EvaluateParametersWsError {
    Api(crate::ApiError),
    Malformed(String),
}

/// A WebSocket evaluation response. `id`/`ok` are absent on the server's
/// malformed-frame response; successful and structured-error frames carry them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EvaluateParametersWsResponse {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub ok: Option<bool>,
    #[serde(default)]
    pub parameters: Vec<EvaluatedParameter>,
    #[serde(default)]
    pub diagnostics: Vec<ParameterDiagnostic>,
    #[serde(default)]
    pub error: Option<EvaluateParametersWsError>,
}

// ---- Template permissions ----

/// `PUT`/`DELETE /templates/{id}/permissions` mutation. An absent `actions`
/// list means all grants on DELETE; PUT requires a non-empty list server-side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplatePermissionMutation {
    /// `user` or `group` (validated by the server).
    pub principal_type: String,
    /// Principal row id, kept as a string so malformed input reaches the
    /// server's field-scoped validation rather than being hidden client-side.
    pub principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actions: Option<Vec<String>>,
}

/// One resolved template ACL row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplatePermissionGrant {
    pub principal_type: String,
    pub principal_id: uuid::Uuid,
    pub principal_name: String,
    pub principal_display_name: String,
    pub actions: Vec<String>,
}

/// `GET`/`PUT`/`DELETE /templates/{id}/permissions` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplatePermissionsView {
    pub grants: Vec<TemplatePermissionGrant>,
    pub can_manage: bool,
    pub available_actions: Vec<String>,
}

// ---- Template schedule ----

/// `GET`/`PUT /templates/{id}/schedule` response. Day fields are bitmaps, not
/// Coder's weekday string arrays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TemplateScheduleView {
    pub autostop_requirement_days_of_week: u8,
    pub autostop_requirement_weeks: i64,
    pub autostart_block_days_of_week: u8,
    pub allow_user_autostart: bool,
    pub allow_user_autostop: bool,
    /// Failed-build cleanup grace in milliseconds (0 = never clean up failed
    /// builds; column `failure_ttl_ms`). Scheduler reads it live.
    pub failure_ttl_ms: i64,
    /// Inactivity window before dormancy in milliseconds (0 = never dormant;
    /// column `dormant_after_ms`). Scheduler reads it live.
    pub dormant_after_ms: i64,
    /// Delay after dormancy before auto-deletion in milliseconds
    /// (0 = never auto-delete; column `auto_delete_when_dormant_ms`). Live.
    pub auto_delete_when_dormant_ms: i64,
    /// Activity-bump window in milliseconds (0 = usage pings never extend the
    /// autostop deadline; column `activity_bump_ms`). The ordinary `now + bump`
    /// target becomes `autostart + effective TTL` only when it strictly crosses
    /// a future autostart allowed by the live template, workspace lock, and
    /// active-owner rules. Existing deadlines move forward only and remain
    /// max-deadline capped. Live on each ping.
    pub activity_bump_ms: i64,
    /// Whether workspace users may cancel running jobs of this template's
    /// workspaces (column `allow_user_cancel_jobs`). Enforcement reads it live.
    /// When false, ONLY the deployment owner role overrides a running-job denial
    /// after the normal authorization ceiling; workspace ownership alone does
    /// NOT override it. Pending-job cancellation remains exempt.
    pub allow_user_cancel_jobs: bool,
    pub can_update: bool,
}

/// `PUT /templates/{id}/schedule` merge document. Omitted fields are unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateTemplateScheduleRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autostop_requirement_days_of_week: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autostop_requirement_weeks: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autostart_block_days_of_week: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_user_autostart: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_user_autostop: Option<bool>,
    /// Failed-build cleanup grace in milliseconds (maximum 100 years); zero
    /// explicitly disables cleanup, absent keeps the stored value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_ttl_ms: Option<i64>,
    /// Dormancy inactivity window in milliseconds (maximum 100 years); zero
    /// explicitly disables dormancy, absent keeps the stored value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dormant_after_ms: Option<i64>,
    /// Dormant auto-delete delay in milliseconds (maximum 100 years); zero
    /// explicitly stops auto-deletion, absent keeps the stored value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_delete_when_dormant_ms: Option<i64>,
    /// Activity-bump window in milliseconds (maximum 100 years); zero explicitly
    /// disables the bump. Ordinary `now + bump` targets become
    /// `autostart + effective TTL` only on a strict crossing of a future allowed
    /// autostart; existing deadlines move forward only and remain max-capped.
    /// Absent keeps the stored value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_bump_ms: Option<i64>,
    /// With `false`, ONLY the deployment owner role overrides the running-job
    /// restriction after the normal authorization ceiling; workspace ownership
    /// alone does NOT override it. Pending-job cancellation remains exempt.
    /// `true` restores ordinary cancellation. Absent keeps the stored value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_user_cancel_jobs: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn builder_compose_request_preserves_json_values_and_redacts_them() {
        const SECRET: &str = "builder-secret-marker";

        let minimal = TemplateBuilderComposeRequest {
            base_id: "docker-local".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&minimal).expect("minimal"),
            json!({"base_id": "docker-local"})
        );

        let request = TemplateBuilderComposeRequest {
            base_id: "docker-local".to_owned(),
            base_variables: [
                ("image".to_owned(), json!("alpine:3.20")),
                ("cpus".to_owned(), json!(4)),
                ("token".to_owned(), json!(SECRET)),
            ]
            .into_iter()
            .collect(),
            modules: vec![TemplateBuilderComposeModule {
                id: "git-config".to_owned(),
                agent_name: Some("main".to_owned()),
                variables: [("enabled".to_owned(), json!(true))].into_iter().collect(),
            }],
        };
        let encoded = serde_json::to_value(&request).expect("serialize");
        assert_eq!(encoded["base_variables"]["cpus"], json!(4));
        assert_eq!(encoded["base_variables"]["token"], json!(SECRET));
        assert_eq!(encoded["modules"][0]["agent_name"], json!("main"));
        assert_eq!(encoded["modules"][0]["variables"]["enabled"], json!(true));
        assert_eq!(
            serde_json::from_value::<TemplateBuilderComposeRequest>(encoded).expect("round trip"),
            request
        );
        let debug = format!("{request:?}");
        assert!(
            !debug.contains(SECRET),
            "compose Debug leaked a value: {debug}"
        );
    }

    #[test]
    fn evaluation_requests_and_ws_error_variants_match_the_wire() {
        let request = EvaluateParametersRequest {
            parameters: vec![BuildParameter {
                name: "region".to_owned(),
                value: "eu".to_owned(),
            }],
            previous: vec![BuildParameter {
                name: "tier".to_owned(),
                value: "small".to_owned(),
            }],
        };
        assert_eq!(
            serde_json::to_value(&request).expect("request"),
            json!({
                "parameters": [{"name": "region", "value": "eu"}],
                "previous": [{"name": "tier", "value": "small"}]
            })
        );
        assert!(!format!("{request:?}").contains("eu"));

        let response: EvaluateParametersResponse = serde_json::from_value(json!({
            "parameters": [{"name": "region", "schema": {"type": "string"}, "value": "eu"}],
            "diagnostics": [{"severity": "warning", "field": "region", "code": "conditional", "message": "computed"}]
        }))
        .expect("response");
        assert_eq!(response.parameters[0].value, "eu");
        assert_eq!(response.diagnostics[0].severity, "warning");
        let empty: EvaluateParametersResponse =
            serde_json::from_value(json!({"parameters": [], "diagnostics": []})).expect("empty");
        assert!(empty.parameters.is_empty());
        assert!(empty.diagnostics.is_empty());

        let ws_request = EvaluateParametersWsRequest {
            id: "form-1".to_owned(),
            parameters: request.parameters.clone(),
            previous: request.previous.clone(),
        };
        assert_eq!(
            serde_json::to_value(&ws_request).expect("ws request")["id"],
            json!("form-1")
        );
        let structured: EvaluateParametersWsResponse = serde_json::from_value(json!({
            "id": "form-1", "ok": false,
            "error": {"message": "Invalid request.", "validations": [{"field": "ghost", "detail": "unknown"}], "code": "VALIDATION_FAILED", "request_id": "r-1"}
        }))
        .expect("structured error");
        assert_eq!(structured.id.as_deref(), Some("form-1"));
        assert_eq!(structured.ok, Some(false));
        assert!(matches!(
            structured.error,
            Some(EvaluateParametersWsError::Api(_))
        ));
        let malformed: EvaluateParametersWsResponse =
            serde_json::from_value(json!({"error": "malformed evaluation request"}))
                .expect("malformed error");
        assert_eq!(malformed.id, None);
        assert_eq!(malformed.ok, None);
        assert!(matches!(
            malformed.error,
            Some(EvaluateParametersWsError::Malformed(_))
        ));
    }

    #[test]
    fn permission_and_schedule_requests_keep_optional_fields_distinct() {
        let mutation = TemplatePermissionMutation {
            principal_type: "user".to_owned(),
            principal_id: "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55".to_owned(),
            actions: None,
        };
        assert_eq!(
            serde_json::to_value(&mutation).expect("mutation"),
            json!({"principal_type": "user", "principal_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55"})
        );
        let targeted = TemplatePermissionMutation {
            actions: Some(vec!["read".to_owned(), "update".to_owned()]),
            ..mutation
        };
        assert_eq!(
            serde_json::to_value(&targeted).expect("targeted")["actions"],
            json!(["read", "update"])
        );

        assert_eq!(
            serde_json::to_value(UpdateTemplateScheduleRequest::default()).expect("empty schedule"),
            json!({})
        );
        let schedule = UpdateTemplateScheduleRequest {
            autostop_requirement_days_of_week: Some(127),
            autostop_requirement_weeks: Some(2),
            autostart_block_days_of_week: Some(3),
            allow_user_autostart: Some(true),
            allow_user_autostop: Some(false),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&schedule).expect("schedule"),
            json!({
                "autostop_requirement_days_of_week": 127,
                "autostop_requirement_weeks": 2,
                "autostart_block_days_of_week": 3,
                "allow_user_autostart": true,
                "allow_user_autostop": false
            })
        );

        // Lifecycle-policy keys ride the same merge document: absent keys
        // never serialize, and zero serializes explicitly as the disabled
        // value — distinct from the omitted keys.
        let policies = UpdateTemplateScheduleRequest {
            dormant_after_ms: Some(0),
            activity_bump_ms: Some(3_600_000),
            allow_user_cancel_jobs: Some(false),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&policies).expect("policy merge"),
            json!({
                "dormant_after_ms": 0,
                "activity_bump_ms": 3_600_000,
                "allow_user_cancel_jobs": false,
            })
        );
        let decoded: UpdateTemplateScheduleRequest = serde_json::from_value(json!({
            "failure_ttl_ms": null,
            "dormant_after_ms": 60_000,
        }))
        .expect("policy decode");
        assert_eq!(decoded.failure_ttl_ms, None, "null means leave unchanged");
        assert_eq!(decoded.dormant_after_ms, Some(60_000));
    }
}

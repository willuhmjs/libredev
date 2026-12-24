//! Wire types for the build/workspace build-operations surface that lanes
//! mounted directly on the router, outside the generated OpenAPI snapshot.
//!
//! Server sources of truth (paths relative to `crates/libredev-server/src`):
//!
//! * `builds/mod.rs` — `GET`/`PUT /builds/{id}/state` ([`BuildStateView`],
//!   [`ReplaceBuildStateRequest`]).
//! * `builds/timings.rs` — `GET /builds/{id}/timings` and
//!   `GET /workspaces/{id}/timings` ([`BuildTimings`]).
//! * `workspaces/dormant.rs` — `PUT /workspaces/{id}/dormant`
//!   ([`UpdateWorkspaceDormancyRequest`]; the reply is the served
//!   [`crate::Workspace`] view, or `304` when unchanged).
//! * `workspaces/sharing.rs` + `acl.rs` — `GET`/`PUT`/`DELETE
//!   /workspaces/{id}/permissions` ([`WorkspacePermissionsView`],
//!   [`WorkspacePermissionMutation`]).
//! * `portforward.rs` + `ports_stream.rs` — `GET
//!   /agents/{agent_id}/listening-ports` and its SSE watch twin
//!   ([`ListeningPortsReport`]).
//! * `authorization/mod.rs` + `authorization/api.rs` — `GET`/`POST
//!   /authorization/check` ([`AuthorizationCheckRequest`],
//!   [`AuthorizationCheckResponse`]).
//!
//! Every shape here mirrors the *LibreDev* handler verbatim — these routes
//! predate or intentionally sit outside the frozen `openapi.json`, so the
//! field names below are pinned against the server structs, not against any
//! vendor SDK generation. Conventions follow the crate root: snake_case JSON,
//! lowercase UUID strings, RFC 3339 timestamps, tolerant enums with an
//! `unknown` fallback (the server never emits it).

use crate::wire_enum;
use serde::{Deserialize, Serialize};

// ---- Build provisioner state (`GET`/`PUT /builds/{id}/state`) ----
//
// The state blob embeds provider credentials and minted agent tokens, so
// the server gates both directions on the dedicated `workspace_build_state`
// permission (no built-in role holds it) and answers `Cache-Control:
// no-store`. Raw bytes ride standard base64 so corrupted (non-UTF-8)
// payloads survive the round trip; `state` carries the parsed document only
// when it is valid JSON, and `corrupted`/`parse_error` name the defect
// honestly instead of pretending an unreadable state is empty.

wire_enum! {
    /// Where the returned state bytes came from. `empty` means the job
    /// stored no state at all; `replaced` is the escape-hatch reply to a
    /// guarded `PUT` replacement.
    BuildStateSource { Projected, TerminalPayload, Empty, Replaced }
}

/// `GET /builds/{id}/state` and `PUT /builds/{id}/state` response envelope
/// (`builds::BuildStateView`). The bytes themselves are never logged
/// server-side; `sha256` is the fingerprint the audit trail compares.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct BuildStateView {
    pub build_id: uuid::Uuid,
    pub workspace_id: uuid::Uuid,
    /// Build number within the workspace (1-based, never reused).
    pub build_number: i32,
    /// Stored provisioner-job status vocabulary (`pending`/`running`/...).
    /// The tolerant fallback keeps states written by newer vocabularies
    /// decodable.
    pub job_status: crate::JobStatus,
    pub source: BuildStateSource,
    /// Size of the raw state bytes in bytes.
    pub size_bytes: u64,
    /// SHA-256 of the state bytes, lowercase hex.
    pub sha256: String,
    /// True when non-empty bytes are not a Terraform v4 JSON document.
    pub corrupted: bool,
    /// Parse defect name alongside `corrupted`; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
    /// Parsed state document; absent when the bytes are not valid JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<serde_json::Value>,
    /// Standard base64 of the raw state bytes (possibly empty).
    pub state_base64: String,
    /// Only on the `PUT` replacement reply: fingerprint of the state the
    /// replacement overwrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_sha256: Option<String>,
}

/// `PUT /builds/{id}/state` request — the guarded corrupted-state escape
/// hatch. The server decoder is `deny_unknown_fields`, so exactly these
/// keys. The replacement is never a bare write:
///
/// * `confirm` must echo the workspace name,
/// * `reason` is required, non-empty, and capped at 512 characters (it
///   lands in the audit event),
/// * `state` (standard base64) replaces the pin; omitted means *reset to
///   the canonical empty Terraform v4 document*, never "store empty bytes".
///
/// The server additionally refuses unless the workspace's latest build is
/// terminal, and every replacement records an audit event carrying only
/// non-secret fingerprints — never state bytes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ReplaceBuildStateRequest {
    /// Exact workspace-name confirmation echo.
    pub confirm: String,
    /// Non-empty, length-capped audit reason.
    pub reason: String,
    /// Standard base64 of the replacement document; omitted resets to the
    /// canonical empty state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

impl std::fmt::Debug for ReplaceBuildStateRequest {
    /// State bytes embed provider credentials and agent tokens; the
    /// server's request debug impl redacts them and this one mirrors that.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReplaceBuildStateRequest")
            .field("confirm", &self.confirm)
            .field("reason", &self.reason)
            .field("state", &self.state.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

// ---- Build/workspace timings (`GET /builds/{id}/timings`, `GET
//      /workspaces/{id}/timings`) ----
//
// The three arrays mirror the build timeline contract: raw provisioner
// stages, the latest recorded run of each agent script, and one connection
// interval per agent. All joins are constrained by the build's job id, so a
// timing from a later rebuild cannot leak into an older build response. The
// workspace route answers the same envelope for the workspace's *latest*
// build.

/// One raw provisioner stage row (`builds::timings::ProvisionerTiming`).
/// `stage`/`source`/`action`/`resource` are raw provisioner strings, kept
/// as `String` because the vocabulary belongs to the installed provisioner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ProvisionerTiming {
    pub job_id: uuid::Uuid,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub ended_at: chrono::DateTime<chrono::Utc>,
    pub stage: String,
    pub source: String,
    pub action: String,
    pub resource: String,
}

/// Latest recorded run of one agent script (`builds::timings::
/// AgentScriptTiming`). A script replayed after reconnect contributes only
/// its latest run. `exit_code` is absent while the run is still open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AgentScriptTiming {
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub ended_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    pub stage: String,
    pub status: String,
    pub display_name: String,
    pub workspace_agent_id: uuid::Uuid,
    pub workspace_agent_name: String,
}

/// One agent connection interval (`builds::timings::
/// AgentConnectionTiming`). `stage` is the constant `"connect"` today; it
/// stays a `String` so a future vocabulary does not break decoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AgentConnectionTiming {
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub ended_at: chrono::DateTime<chrono::Utc>,
    pub stage: String,
    pub workspace_agent_id: uuid::Uuid,
    pub workspace_agent_name: String,
}

/// Both timing routes' answer. Empty arrays serialize as `[]` — a build
/// without recorded timings is honestly empty, never absent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct BuildTimings {
    pub provisioner_timings: Vec<ProvisionerTiming>,
    pub agent_script_timings: Vec<AgentScriptTiming>,
    pub agent_connection_timings: Vec<AgentConnectionTiming>,
}

// ---- Manual dormancy (`PUT /workspaces/{id}/dormant`) ----

/// `PUT /workspaces/{id}/dormant` body
/// (`workspaces::dormant::UpdateWorkspaceDormancyRequest`,
/// `deny_unknown_fields`). Marking runs the scheduler's dormancy
/// transition (conditional stop build, auto-delete schedule); clearing is a
/// lifecycle update that does not start the workspace. A reply of `304 Not
/// Modified` with an empty body means the requested state was already in
/// place — no audit row, notification, or build was written. Prebuilt
/// workspaces answer `409 CONFLICT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UpdateWorkspaceDormancyRequest {
    pub dormant: bool,
}

// ---- Workspace row-level ACL (`GET`/`PUT`/`DELETE
//      /workspaces/{id}/permissions`) ----

/// Actions a workspace grant may carry (`acl::WORKSPACE_SHARE_ACTIONS`).
/// `share` is excluded by design (sharing authority comes only from
/// ownership, an explicit role grant, or the deployment owner), `create` is
/// meaningless on a row, and the stored `owner`/`*` aliases are readable
/// and removable through these routes but never writable.
pub const WORKSPACE_SHARE_ACTIONS: &[&str] =
    &["read", "connect", "start", "stop", "update", "delete"];

/// Request body for `PUT`/`DELETE /workspaces/{id}/permissions`
/// (`acl::PermissionMutation`; the server decoder is
/// `deny_unknown_fields`). The same document drives both verbs:
///
/// * `PUT` sets the principal's *full replacement* action set and requires
///   a non-empty `actions` list,
/// * `DELETE` with `actions` removes exactly those actions; `DELETE`
///   without them removes every grant to the principal.
///
/// Escalation guard: a PUT may only hand out actions the caller holds
/// themselves on this same row. Grant targets must be active members of
/// the workspace's organization (users) or live groups inside it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspacePermissionMutation {
    /// `"user"` or `"group"` (the stored column the grant lands in).
    pub principal_type: String,
    /// Principal row id, kept as a string so malformed input reaches the
    /// server's field-scoped validation rather than being hidden
    /// client-side.
    pub principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actions: Option<Vec<String>>,
}

/// One ACL row resolved to display data
/// (`acl::PermissionGrant`). Unknown principals (deleted users or groups)
/// stay listed with a `deleted-<id-prefix>` placeholder name so a stale
/// entry is always removable from the UI. `actions` carries the stored
/// strings verbatim and may include a legacy `owner`/`*` alias that this
/// client must never write back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspacePermissionGrant {
    /// `"user"` or `"group"`.
    pub principal_type: String,
    pub principal_id: uuid::Uuid,
    pub principal_name: String,
    /// Full name or group display name; empty when the row is gone.
    pub principal_display_name: String,
    pub actions: Vec<String>,
}

impl WorkspacePermissionGrant {
    /// Whether this stored row carries the whole-row alias (`*` or
    /// `owner`). Such rows are readable and removable through the sharing
    /// routes but are *not* writable: `PUT` would reject them.
    #[must_use]
    pub fn has_all_actions_alias(&self) -> bool {
        self.actions
            .iter()
            .any(|action| action == "*" || action == "owner")
    }
}

/// `GET`/`PUT`/`DELETE /workspaces/{id}/permissions` answer
/// (`acl::PermissionsView`). Every route returns the full updated view, so
/// a mutation response doubles as the refreshed list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct WorkspacePermissionsView {
    /// Every grant, users first then groups, each by principal id.
    pub grants: Vec<WorkspacePermissionGrant>,
    /// Whether the caller may `PUT`/`DELETE` right now (Share grant, held
    /// actions, and token scope combined).
    pub can_manage: bool,
    /// Grantable action spellings for workspaces — the vocabulary a UI may
    /// offer; today it equals [`WORKSPACE_SHARE_ACTIONS`].
    pub available_actions: Vec<String>,
}

// ---- Agent listening ports (`GET /agents/{agent_id}/listening-ports`
//      and its SSE watch) ----

/// The listening-port snapshot answer
/// (`portforward::ListeningPortsResponse`), sent both by the JSON read and
/// as every full-snapshot frame of
/// `GET /agents/{agent_id}/listening-ports/watch`.
///
/// The answer is honest by construction: an agent that never reported
/// reads as `ports: []` with `collected_at: null` and `stale: false` — that
/// is *no data*, not a claim that nothing is listening. `stale: true` means
/// the last report is older than the server's staleness window. The
/// scanner and the forward transport are TCP-only; nothing on this surface
/// speaks UDP. Reads require workspace `connect` (as strict as
/// forwarding), so a `403` here is the same denial the terminal and SSH
/// surfaces answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ListeningPortsReport {
    pub agent_id: uuid::Uuid,
    /// Pins the protocol so no client can read UDP support into this
    /// answer; the server currently always answers `"tcp"`.
    pub protocol: String,
    /// Deduplicated, sorted listener ports the agent's own scanner saw;
    /// every port is forwardable (`>= 9`), matching the forward-tunnel
    /// floor.
    pub ports: Vec<u16>,
    /// When the agent's scanner produced this snapshot; `null` = never
    /// reported.
    pub collected_at: Option<chrono::DateTime<chrono::Utc>>,
    /// True when the snapshot is older than the server's staleness window.
    pub stale: bool,
}

impl ListeningPortsReport {
    /// The floor below which ports are reserved for agent services and the
    /// forward tunnel refuses to dial (`portforward::parse_listen_port`).
    pub const MIN_FORWARDABLE_PORT: u16 = 9;

    /// True when the agent has reported at least once. `false` means *no
    /// data*: freshly started, scanner unsupported, or a server restart —
    /// never "nothing is listening".
    #[must_use]
    pub fn has_data(&self) -> bool {
        self.collected_at.is_some()
    }

    /// Whether this answer speaks the TCP protocol the forward tunnel
    /// requires.
    #[must_use]
    pub fn is_tcp(&self) -> bool {
        self.protocol == "tcp"
    }

    /// Whether every reported port is inside the forwardable range. The
    /// watch client drops frames failing this check rather than replacing
    /// its last honest snapshot with data it cannot act on.
    #[must_use]
    pub fn ports_are_forwardable(&self) -> bool {
        self.ports
            .iter()
            .all(|port| (Self::MIN_FORWARDABLE_PORT..=u16::MAX).contains(port))
    }
}

// ---- Authorization check (`GET`/`POST /authorization/check`) ----

wire_enum! {
    /// Coarse denial/allow reason from the check endpoint
    /// (`authorization::api`). Denials are `200 { "allow": false }`
    /// answers, not errors: the endpoint answers a question about the
    /// caller and is never itself an access path. `resource_unavailable`
    /// means the id could not be resolved to owner/org facts — which
    /// includes "row does not exist" — so existence never leaks either way.
    AuthorizationCheckReason {
        Granted,
        NotPermitted,
        ExplicitDeny,
        ScopeDenied,
        ResourceUnavailable
    }
}

/// `POST /authorization/check` body and `GET` query twin
/// (`authorization::api::{CheckRequest, CheckQuery}`). `action` must parse
/// as an engine action (`read`, `connect`, `start`, `stop`, `update`,
/// `delete`, `create`, `share`, ...) and `resource_type` is a lowercase
/// type string (`workspace`, `template`, ...). Without `resource_id` this
/// is a type-set "may I do this somewhere?" check; with an id it must be a
/// UUID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AuthorizationCheckRequest {
    pub action: String,
    pub resource_type: String,
    /// Optional resource row id; omit to ask about the type set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
}

impl AuthorizationCheckRequest {
    /// Type-set check: "may this caller do `action` on any `resource_type`
    /// somewhere?".
    #[must_use]
    pub fn new(action: impl Into<String>, resource_type: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            resource_type: resource_type.into(),
            resource_id: None,
        }
    }

    /// Id-scoped check; `resource_id` must be a UUID string or the server
    /// answers a field-scoped `400`.
    #[must_use]
    pub fn with_resource(mut self, resource_id: impl Into<String>) -> Self {
        self.resource_id = Some(resource_id.into());
        self
    }
}

/// Both check routes' shared answer: `{ "allow", "reason" }`
/// (`authorization::api::CheckResponse`). Detailed denial context stays in
/// server logs and never reaches this body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AuthorizationCheckResponse {
    pub allow: bool,
    pub reason: AuthorizationCheckReason,
}

impl AuthorizationCheckResponse {
    /// Whether the check granted the action.
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        self.allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, to_value};

    const BUILD: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a01";
    const WORKSPACE: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a02";
    const JOB: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a03";
    const AGENT: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a04";
    const TS: &str = "2026-01-01T00:00:00Z";

    // ---- Build state ----

    /// The exact GET answer `builds/mod.rs` serializes: `source`/`job_status`
    /// lowercase, `state` embedded only when parseable, no `previous_sha256`
    /// on reads.
    const PINNED_GET_STATE: &str = r#"{
        "build_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a01",
        "workspace_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a02",
        "build_number": 3,
        "job_status": "succeeded",
        "source": "projected",
        "size_bytes": 9,
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "corrupted": false,
        "state": {"version": 4, "terraform_version": "1.0.0", "resources": []},
        "state_base64": "eyJ2ZXJzaW9uIjo0fQ=="
    }"#;

    #[test]
    fn build_state_view_decodes_the_pinned_read_shape() {
        let view: BuildStateView = serde_json::from_str(PINNED_GET_STATE).expect("pinned shape");
        assert_eq!(view.build_id.to_string(), BUILD);
        assert_eq!(view.workspace_id.to_string(), WORKSPACE);
        assert_eq!(view.build_number, 3);
        assert_eq!(view.job_status, crate::JobStatus::Succeeded);
        assert_eq!(view.source, BuildStateSource::Projected);
        assert_eq!(view.size_bytes, 9);
        assert!(!view.corrupted);
        assert_eq!(view.parse_error, None);
        assert_eq!(view.state.as_ref().expect("parsed")["version"], json!(4));
        assert_eq!(view.previous_sha256, None);
    }

    #[test]
    fn build_state_view_round_trips_the_pinned_read_keys() {
        let value =
            to_value(serde_json::from_str::<BuildStateView>(PINNED_GET_STATE).expect("parse"))
                .expect("serialize");
        let parsed: serde_json::Value = serde_json::from_str(PINNED_GET_STATE).expect("literal");
        assert_eq!(
            value, parsed,
            "every present key round-trips and no absent key is re-emitted as null"
        );
    }

    #[test]
    fn build_state_view_honestly_decodes_corrupted_and_replaced_shapes() {
        let corrupted: BuildStateView = serde_json::from_str(
            r#"{
                "build_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a01",
                "workspace_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a02",
                "build_number": 1,
                "job_status": "failed",
                "source": "terminal_payload",
                "size_bytes": 4,
                "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
                "corrupted": true,
                "parse_error": "state is not valid JSON",
                "state_base64": "bm90Zw=="
            }"#,
        )
        .expect("corrupted shape");
        assert_eq!(corrupted.source, BuildStateSource::TerminalPayload);
        assert!(corrupted.corrupted);
        assert!(corrupted.state.is_none());

        let replaced: BuildStateView = serde_json::from_value({
            let mut value: serde_json::Value =
                serde_json::from_str(PINNED_GET_STATE).expect("literal");
            value["source"] = json!("replaced");
            value["previous_sha256"] = json!(BUILD);
            value
        })
        .expect("replacement reply");
        assert_eq!(replaced.source, BuildStateSource::Replaced);
        assert_eq!(replaced.previous_sha256.as_deref(), Some(BUILD));
        let empty: BuildStateView = serde_json::from_value({
            let mut value: serde_json::Value =
                serde_json::from_str(PINNED_GET_STATE).expect("literal");
            value["source"] = json!("empty");
            value.as_object_mut().expect("object").remove("state");
            value["state_base64"] = json!("");
            value["size_bytes"] = json!(0);
            value
        })
        .expect("empty-state reply");
        assert_eq!(empty.source, BuildStateSource::Empty);
        assert!(empty.state.is_none());
        assert!(empty.state_base64.is_empty());
    }

    #[test]
    fn build_state_vocabularies_fall_back_tolerantly() {
        let future: BuildStateView = serde_json::from_str(
            &PINNED_GET_STATE
                .replace("\"projected\"", "\"snapshot_store\"")
                .replace("\"succeeded\"", "\"paused\""),
        )
        .expect("unknown variants decode");
        assert_eq!(future.source, BuildStateSource::Unknown);
        assert_eq!(future.job_status, crate::JobStatus::Unknown);
    }

    #[test]
    fn replace_build_state_request_is_deny_unknown_keys_and_omits_absent_state() {
        let reset = ReplaceBuildStateRequest {
            confirm: "dev".to_owned(),
            reason: "state drifted after a provider crash".to_owned(),
            state: None,
        };
        assert_eq!(
            to_value(&reset).expect("serialize"),
            json!({ "confirm": "dev", "reason": "state drifted after a provider crash" }),
            "omitted state means reset-to-empty, never an explicit null key"
        );
        let with_state = ReplaceBuildStateRequest {
            state: Some("eyJ2ZXJzaW9uIjo0fQ==".to_owned()),
            ..reset.clone()
        };
        assert_eq!(
            to_value(&with_state).expect("serialize")["state"],
            json!("eyJ2ZXJzaW9uIjo0fQ==")
        );
        serde_json::from_value::<ReplaceBuildStateRequest>(json!({
            "confirm": "dev", "reason": "r", "build_number": 3,
        }))
        .expect_err("deny_unknown_fields mirrors the server decoder");
        assert!(
            format!("{with_state:?}").contains("<redacted>"),
            "state bytes must never leak through Debug"
        );
        assert!(!format!("{with_state:?}").contains("eyJ2ZXJzaW9uIjo0fQ=="));
    }

    // ---- Timings ----

    const PINNED_TIMINGS: &str = r#"{
        "provisioner_timings": [{
            "job_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a03",
            "started_at": "2026-01-01T00:00:00Z",
            "ended_at": "2026-01-01T00:00:05Z",
            "stage": "start",
            "source": "libredev_agent.main",
            "action": "create",
            "resource": "libredev_agent.main"
        }],
        "agent_script_timings": [{
            "started_at": "2026-01-01T00:00:06Z",
            "ended_at": "2026-01-01T00:00:07Z",
            "exit_code": 0,
            "stage": "start",
            "status": "completed",
            "display_name": "init script",
            "workspace_agent_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a04",
            "workspace_agent_name": "dev"
        }],
        "agent_connection_timings": [{
            "started_at": "2026-01-01T00:00:04Z",
            "ended_at": "2026-01-01T00:00:05Z",
            "stage": "connect",
            "workspace_agent_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a04",
            "workspace_agent_name": "dev"
        }]
    }"#;

    #[test]
    fn build_timings_decodes_the_pinned_three_array_envelope() {
        let timings: BuildTimings = serde_json::from_str(PINNED_TIMINGS).expect("pinned shape");
        assert_eq!(timings.provisioner_timings.len(), 1);
        assert_eq!(timings.provisioner_timings[0].job_id.to_string(), JOB);
        assert_eq!(timings.provisioner_timings[0].action, "create");
        assert_eq!(timings.agent_script_timings[0].exit_code, Some(0));
        assert_eq!(
            timings.agent_script_timings[0]
                .workspace_agent_id
                .to_string(),
            AGENT
        );
        assert_eq!(timings.agent_connection_timings[0].stage, "connect");
        assert_eq!(
            to_value(&timings).expect("serialize"),
            serde_json::from_str::<serde_json::Value>(PINNED_TIMINGS).expect("literal"),
            "the three-array timeline round-trips without renames"
        );
    }

    #[test]
    fn build_timings_empty_sections_stay_empty_arrays() {
        let empty: BuildTimings = serde_json::from_str(
            r#"{"provisioner_timings":[],"agent_script_timings":[],"agent_connection_timings":[]}"#,
        )
        .expect("empty arrays are the honest answer");
        assert!(empty.provisioner_timings.is_empty());
        assert_eq!(
            to_value(&empty).expect("serialize"),
            json!({
                "provisioner_timings": [],
                "agent_script_timings": [],
                "agent_connection_timings": [],
            })
        );
    }

    #[test]
    fn script_timing_exit_code_is_optional() {
        let open: AgentScriptTiming = serde_json::from_value(json!({
            "started_at": TS,
            "ended_at": TS,
            "exit_code": null,
            "stage": "start",
            "status": "running",
            "display_name": "init script",
            "workspace_agent_id": AGENT,
            "workspace_agent_name": "dev",
        }))
        .expect("open run decodes");
        assert_eq!(open.exit_code, None);
    }

    // ---- Dormancy ----

    #[test]
    fn dormancy_body_is_the_exact_single_key_document() {
        assert_eq!(
            to_value(UpdateWorkspaceDormancyRequest { dormant: true }).expect("serialize"),
            json!({ "dormant": true })
        );
        serde_json::from_value::<UpdateWorkspaceDormancyRequest>(
            json!({ "dormant": false, "reason": "nope" }),
        )
        .expect_err("deny_unknown_fields mirrors the server decoder");
    }

    // ---- Workspace ACL ----

    const PINNED_PERMISSIONS: &str = r#"{
        "grants": [{
            "principal_type": "user",
            "principal_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a04",
            "principal_name": "alice",
            "principal_display_name": "Alice Example",
            "actions": ["read", "connect"]
        }],
        "can_manage": true,
        "available_actions": ["read", "connect", "start", "stop", "update", "delete"]
    }"#;

    #[test]
    fn permissions_view_decodes_the_pinned_shape() {
        let view: WorkspacePermissionsView =
            serde_json::from_str(PINNED_PERMISSIONS).expect("pinned shape");
        assert_eq!(view.grants.len(), 1);
        assert_eq!(view.grants[0].principal_type, "user");
        assert_eq!(view.grants[0].principal_name, "alice");
        assert_eq!(view.grants[0].actions, ["read", "connect"]);
        assert!(!view.grants[0].has_all_actions_alias());
        assert!(view.can_manage);
        assert_eq!(view.available_actions, WORKSPACE_SHARE_ACTIONS);
        assert_eq!(
            to_value(&view).expect("serialize"),
            serde_json::from_str::<serde_json::Value>(PINNED_PERMISSIONS).expect("literal"),
        );
    }

    #[test]
    fn legacy_all_actions_alias_rows_decode_and_are_flagged() {
        let legacy: WorkspacePermissionsView = serde_json::from_value(json!({
            "grants": [{
                "principal_type": "group",
                "principal_id": AGENT,
                "principal_name": "deleted-018f6d7f",
                "principal_display_name": "",
                "actions": ["owner"],
            }],
            "can_manage": false,
            "available_actions": WORKSPACE_SHARE_ACTIONS,
        }))
        .expect("stored aliases stay decodable");
        assert!(legacy.grants[0].has_all_actions_alias());
    }

    #[test]
    fn permission_mutation_omits_absent_actions_and_rejects_extra_keys() {
        let whole_principal = WorkspacePermissionMutation {
            principal_type: "group".to_owned(),
            principal_id: WORKSPACE.to_owned(),
            actions: None,
        };
        assert_eq!(
            to_value(&whole_principal).expect("serialize"),
            json!({ "principal_type": "group", "principal_id": WORKSPACE }),
            "DELETE without actions removes every grant; an explicit null would fail the server"
        );
        let grant = WorkspacePermissionMutation {
            actions: Some(vec!["read".to_owned(), "connect".to_owned()]),
            ..whole_principal
        };
        assert_eq!(
            to_value(&grant).expect("serialize")["actions"],
            json!(["read", "connect"])
        );
        serde_json::from_value::<WorkspacePermissionMutation>(json!({
            "principal_type": "user", "principal_id": WORKSPACE, "role": "admin",
        }))
        .expect_err("deny_unknown_fields mirrors the server decoder");
    }

    // ---- Listening ports ----

    #[test]
    fn listening_ports_report_pins_the_honest_no_data_shape() {
        let no_data: ListeningPortsReport = serde_json::from_value(json!({
            "agent_id": AGENT,
            "protocol": "tcp",
            "ports": [],
            "collected_at": null,
            "stale": false,
        }))
        .expect("no-data answer");
        assert!(!no_data.has_data());
        assert!(no_data.is_tcp());
        assert!(no_data.ports_are_forwardable());

        let reported: ListeningPortsReport = serde_json::from_value(json!({
            "agent_id": AGENT,
            "protocol": "tcp",
            "ports": [9, 8080],
            "collected_at": TS,
            "stale": true,
        }))
        .expect("stale snapshot");
        assert!(reported.has_data());
        assert!(reported.stale);
        assert_eq!(reported.ports, vec![9, 8080]);
    }

    // ---- Authorization check ----

    #[test]
    fn check_request_serializes_the_mounted_document() {
        let scoped = AuthorizationCheckRequest::new("read", "workspace").with_resource(WORKSPACE);
        assert_eq!(
            to_value(&scoped).expect("serialize"),
            json!({ "action": "read", "resource_type": "workspace", "resource_id": WORKSPACE })
        );
        assert_eq!(
            to_value(AuthorizationCheckRequest::new("create", "workspace")).expect("serialize"),
            json!({ "action": "create", "resource_type": "workspace" }),
            "type-set checks must not send a null resource_id"
        );
    }

    #[test]
    fn check_response_decodes_allow_and_reason_codes() {
        let allowed: AuthorizationCheckResponse =
            serde_json::from_str(r#"{"allow":true,"reason":"granted"}"#).expect("allow");
        assert!(allowed.is_allowed());
        assert_eq!(allowed.reason, AuthorizationCheckReason::Granted);
        for (raw, expected) in [
            ("not_permitted", AuthorizationCheckReason::NotPermitted),
            ("explicit_deny", AuthorizationCheckReason::ExplicitDeny),
            ("scope_denied", AuthorizationCheckReason::ScopeDenied),
            (
                "resource_unavailable",
                AuthorizationCheckReason::ResourceUnavailable,
            ),
        ] {
            let denial: AuthorizationCheckResponse =
                serde_json::from_str(&format!(r#"{{"allow":false,"reason":"{raw}"}}"#))
                    .expect("denial codes decode");
            assert!(!denial.is_allowed());
            assert_eq!(denial.reason, expected, "{raw}");
        }
        let future: AuthorizationCheckResponse =
            serde_json::from_str(r#"{"allow":false,"reason":"policy_frozen"}"#)
                .expect("unknown reasons fall back");
        assert_eq!(future.reason, AuthorizationCheckReason::Unknown);
    }
}

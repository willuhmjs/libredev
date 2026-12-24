//! Typed client for the workspace build-operations surface that the lanes
//! mounted directly on the router, outside the generated OpenAPI snapshot.
//!
//! Mirrors the server routes mounted in `crates/libredev-server/src`:
//!
//! * `builds/mod.rs` — `GET`/`PUT /builds/{id}/state` ([`BuildStateView`],
//!   [`ReplaceBuildStateRequest`]): the raw provisioner-state debug read and
//!   the guarded escape-hatch replacement.
//! * `builds/timings.rs` — `GET /builds/{id}/timings` and
//!   `GET /workspaces/{id}/timings` ([`BuildTimings`]).
//! * `workspaces/dormant.rs` — `PUT /workspaces/{id}/dormant`
//!   ([`UpdateWorkspaceDormancyRequest`]).
//! * `workspaces/sharing.rs` — `GET`/`PUT`/`DELETE
//!   /workspaces/{id}/permissions` ([`WorkspacePermissionsView`],
//!   [`WorkspacePermissionMutation`]).
//! * `portforward.rs` + `ports_stream.rs` — `GET
//!   /agents/{agent_id}/listening-ports` and its SSE watch twin
//!   ([`ListeningPortsReport`]).
//! * `authorization/mod.rs` — `GET`/`POST /authorization/check`
//!   ([`AuthorizationCheckRequest`], [`AuthorizationCheckResponse`]).
//!
//! The DTOs live in `libredev-types` (single wire definition for every
//! consumer); this lane re-exports them beside its methods. These are the
//! *LibreDev* shapes verbatim — no Coder `buildstate`/`authcheck` envelope
//! substitutes, because these routes are not part of the frozen
//! `openapi.json` and no vendor generation describes them.
//!
//! Server gates worth knowing before calling:
//!
//! * Build state rides `Cache-Control: no-store` in both directions and is
//!   gated on the dedicated `workspace_build_state` permission (no built-in
//!   role holds it). The replacement is never a bare write: `confirm` must
//!   echo the workspace name, `reason` is required and audited (≤ 512
//!   characters), and the latest build must be terminal.
//! * Timings inherit the parent workspace's read authorization; a workspace
//!   without any build answers `404` rather than a fabricated empty
//!   timeline.
//! * Dormancy runs under the `workspace:update` token scope and answers
//!   `304 Not Modified` (surfaced as `Ok(None)`, never an error) when the
//!   requested state was already in place; prebuilt workspaces answer `409`.
//! * ACL reads need the `read` scope, mutations the `workspace:update`
//!   scope, and a `PUT` may only hand out actions the caller holds on the
//!   same row (escalation guard). `DELETE` accepts the same document as
//!   `PUT`: with `actions` it removes exactly those, without them every
//!   grant to the principal.
//! * Listening-port reads and the watch both require the `connection:use`
//!   scope — as strict as forwarding — and the answer is honest by
//!   construction: `collected_at: null` means *no data*, not "nothing is
//!   listening".
//! * Authorization checks answer denials as `200 { "allow": false }` with a
//!   coarse reason; the endpoint answers a question and is never itself an
//!   access path.

use base64::Engine as _;
use serde::de::Error as _;

use crate::types;
use crate::{Client, Error, EventStream, Result};

/// The shared DTOs live in `libredev-types` (single wire definition for
/// every consumer); this lane re-exports them beside its methods.
pub use crate::types::{
    AgentConnectionTiming, AgentScriptTiming, AuthorizationCheckReason, AuthorizationCheckRequest,
    AuthorizationCheckResponse, BuildStateSource, BuildStateView, BuildTimings,
    ListeningPortsReport, ProvisionerTiming, ReplaceBuildStateRequest,
    UpdateWorkspaceDormancyRequest, WorkspacePermissionGrant, WorkspacePermissionMutation,
    WorkspacePermissionsView, WORKSPACE_SHARE_ACTIONS,
};

/// SSE event name carrying a complete [`ListeningPortsReport`] snapshot on
/// `GET /agents/{agent_id}/listening-ports/watch`
/// (`ports_stream::LISTENING_PORTS_WATCH_EVENT`).
pub const LISTENING_PORTS_WATCH_EVENT: &str = "listening-ports";

/// The server's "already in the requested state" answer on the dormancy
/// route. `finalize` funnels every non-2xx through the error path, so the
/// client re-reads this status as the successful no-op the contract says it
/// is before any caller sees it.
const STATUS_NOT_MODIFIED: u16 = 304;

impl Client {
    // ---- Build provisioner state (`GET`/`PUT /builds/{id}/state`) ----

    /// Read the raw provisioner state of one build
    /// (`GET /builds/{id}/state`). Requires the dedicated
    /// `workspace_build_state` permission; invisible builds answer `404`.
    /// The reply never fabricates: corrupted bytes keep `corrupted: true`
    /// and the raw base64 instead of pretending the state is empty.
    pub async fn build_state(&self, build_id: types::Id) -> Result<BuildStateView> {
        self.get(
            &format!("/builds/{build_id}/state"),
            None::<serde_json::Value>,
        )
        .await
    }

    /// Read the build state and decode the raw bytes carried in
    /// `state_base64` (`state_base64` is standard base64 precisely so
    /// non-UTF-8 payloads survive; this is the byte-exact view, while
    /// [`Self::build_state`] additionally offers the parsed `state`
    /// document when it is valid JSON). A base64 defect surfaces as
    /// [`Error::Decode`], never as silently truncated bytes.
    pub async fn build_state_bytes(&self, build_id: types::Id) -> Result<Vec<u8>> {
        decode_build_state_bytes(&self.build_state(build_id).await?)
    }

    /// Replace one build's provisioner state
    /// (`PUT /builds/{id}/state`) — the guarded escape hatch for corrupted
    /// state. Pass the exact workspace name as `confirm` and a non-empty
    /// audit `reason` (≤ 512 characters); `state = None` resets to the
    /// canonical empty Terraform v4 document rather than storing empty
    /// bytes. The reply carries `source: "replaced"` and the
    /// `previous_sha256` fingerprint the replacement overwrote. The server
    /// refuses unless the workspace's latest build is terminal, and the
    /// audit row records fingerprints and the reason only — never bytes.
    pub async fn replace_build_state(
        &self,
        build_id: types::Id,
        request: &ReplaceBuildStateRequest,
    ) -> Result<BuildStateView> {
        self.put(&format!("/builds/{build_id}/state"), request)
            .await
    }

    /// Byte-oriented [`Self::replace_build_state`]: encodes `state` as
    /// standard base64 on the way out (`None` resets to the canonical empty
    /// document), so corrupted payloads round-trip without the caller
    /// touching the codec.
    pub async fn replace_build_state_bytes(
        &self,
        build_id: types::Id,
        confirm: &str,
        reason: &str,
        state: Option<&[u8]>,
    ) -> Result<BuildStateView> {
        let request = ReplaceBuildStateRequest {
            confirm: confirm.to_owned(),
            reason: reason.to_owned(),
            state: state.map(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes)),
        };
        self.replace_build_state(build_id, &request).await
    }

    // ---- Build/workspace timings ----

    /// Provisioner, agent-script, and agent-connection intervals for one
    /// exact build (`GET /builds/{id}/timings`). Authorization is inherited
    /// from the parent workspace. Builds without recorded timings answer
    /// with three empty arrays — never a fabricated timeline.
    pub async fn build_timings(&self, build_id: types::Id) -> Result<BuildTimings> {
        self.get(
            &format!("/builds/{build_id}/timings"),
            None::<serde_json::Value>,
        )
        .await
    }

    /// The same aggregate for the workspace's *latest* build
    /// (`GET /workspaces/{id}/timings`). A workspace without any build is
    /// `404`, not an empty timeline.
    pub async fn workspace_timings(&self, workspace_id: types::Id) -> Result<BuildTimings> {
        self.get(
            &format!("/workspaces/{workspace_id}/timings"),
            None::<serde_json::Value>,
        )
        .await
    }

    // ---- Manual dormancy (`PUT /workspaces/{id}/dormant`) ----

    /// Set or clear manual dormancy
    /// (`PUT /workspaces/{id}/dormant`). Marking runs the scheduler's
    /// dormancy transition (conditional stop build, auto-delete schedule);
    /// clearing is a lifecycle update that does not start the workspace.
    /// Returns the served workspace view on change, or `None` on the
    /// server's `304 Not Modified` no-op (requested state already in
    /// place — no audit row, notification, or build was written). Requires
    /// the `workspace:update` token scope; prebuilt pool members answer
    /// `409 CONFLICT` and must be claimed first.
    pub async fn set_workspace_dormancy(
        &self,
        workspace_id: types::Id,
        dormant: bool,
    ) -> Result<Option<types::Workspace>> {
        // The dormancy no-op is a status code, not an envelope: `send`
        // classifies every non-2xx as `Error::Status`, and this route's
        // 304 (empty body, per its contract) is translated back into the
        // successful `Ok(None)` the lane promises. Any other status keeps
        // its decoded error meaning untouched.
        match self
            .send(
                reqwest::Method::PUT,
                &format!("/workspaces/{workspace_id}/dormant"),
                None::<serde_json::Value>,
                Some(crate::to_value(&UpdateWorkspaceDormancyRequest { dormant })),
            )
            .await
        {
            Ok(response) => Ok(Some(response.json::<types::Workspace>().await?)),
            Err(Error::Status {
                status: STATUS_NOT_MODIFIED,
                ..
            }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    // ---- Workspace row-level ACL (`/workspaces/{id}/permissions`) ----

    /// Every ACL grant with resolved principals, the caller's `can_manage`
    /// flag, and the grantable action vocabulary
    /// (`GET /workspaces/{id}/permissions`). Requires the `read` scope;
    /// rows carrying the legacy `owner`/`*` alias stay decodable and are
    /// flagged by [`WorkspacePermissionGrant::has_all_actions_alias`] —
    /// they may be removed but never written back.
    pub async fn workspace_permissions(
        &self,
        workspace_id: types::Id,
    ) -> Result<WorkspacePermissionsView> {
        self.get(
            &format!("/workspaces/{workspace_id}/permissions"),
            None::<serde_json::Value>,
        )
        .await
    }

    /// Set a principal's *full replacement* action set
    /// (`PUT /workspaces/{id}/permissions`). Requires the
    /// `workspace:update` scope plus the escalation guard: every action in
    /// the set must be one the caller holds on this same row, and `actions`
    /// must be non-empty. Every mutation verb answers with the complete
    /// refreshed [`WorkspacePermissionsView`], so the reply doubles as the
    /// post-write listing.
    pub async fn set_workspace_permission(
        &self,
        workspace_id: types::Id,
        mutation: &WorkspacePermissionMutation,
    ) -> Result<WorkspacePermissionsView> {
        self.put(&format!("/workspaces/{workspace_id}/permissions"), mutation)
            .await
    }

    /// Remove exactly the listed actions from a principal
    /// (`DELETE /workspaces/{id}/permissions` with `actions`). Use
    /// [`Self::remove_workspace_principal`] to drop every grant to the
    /// principal at once.
    pub async fn delete_workspace_permission(
        &self,
        workspace_id: types::Id,
        mutation: &WorkspacePermissionMutation,
    ) -> Result<WorkspacePermissionsView> {
        self.json(
            reqwest::Method::DELETE,
            format!("/workspaces/{workspace_id}/permissions"),
            None::<serde_json::Value>,
            Some(crate::to_value(mutation)),
        )
        .await
    }

    /// Remove *every* grant to one principal
    /// (`DELETE /workspaces/{id}/permissions` without `actions`). Builds
    /// the whole-principal document from the parts, so an accidentally
    /// serialized `actions: []` (a server `400`) cannot happen.
    pub async fn remove_workspace_principal(
        &self,
        workspace_id: types::Id,
        mutation: &WorkspacePermissionMutation,
    ) -> Result<WorkspacePermissionsView> {
        let whole_principal = WorkspacePermissionMutation {
            principal_type: mutation.principal_type.clone(),
            principal_id: mutation.principal_id.clone(),
            actions: None,
        };
        self.delete_workspace_permission(workspace_id, &whole_principal)
            .await
    }

    // ---- Agent listening ports (snapshot + SSE watch) ----

    /// The last listening-port snapshot the agent's own scanner reported
    /// (`GET /agents/{agent_id}/listening-ports`). Requires the
    /// `connection:use` token scope — as strict as dialing a forward
    /// tunnel. The answer is honest by construction (see
    /// [`ListeningPortsReport::has_data`]): an agent that never reported
    /// reads as `ports: []` with `collected_at: null`, and `stale: true`
    /// marks a snapshot older than the server's staleness window. TCP only;
    /// nothing on this surface speaks UDP.
    pub async fn agent_listening_ports(&self, agent_id: types::Id) -> Result<ListeningPortsReport> {
        self.get(
            &format!("/agents/{agent_id}/listening-ports"),
            None::<serde_json::Value>,
        )
        .await
    }

    /// Live listening-port updates
    /// (`GET /agents/{agent_id}/listening-ports/watch`). Each frame is a
    /// complete [`ListeningPortsReport`] under event name
    /// [`LISTENING_PORTS_WATCH_EVENT`] — the store is latest-state only, so
    /// every connection replays the current full snapshot (including its
    /// honest no-data and stale flags) and later frames arrive when the
    /// projection changes; there is no gap to resume and no
    /// `last_event_id` to pass. Decode frames as `ListeningPortsReport`
    /// with [`crate::EventStream::next`]; handle
    /// [`crate::StreamItem::Resync`] (a workspace move, revocation, or
    /// backend reset closed the stream) by re-authorizing with
    /// [`Self::agent_listening_ports`] and reconnecting.
    pub async fn watch_agent_listening_ports(&self, agent_id: types::Id) -> Result<EventStream> {
        self.sse(&format!("/agents/{agent_id}/listening-ports/watch"), None)
            .await
    }

    // ---- Authorization check (`GET`/`POST /authorization/check`) ----

    /// Ask whether the authenticated caller may do `action` on
    /// `resource_type` (optionally one `resource_id`)
    /// (`POST /authorization/check`). Denials are `200 { "allow": false }`
    /// answers with a coarse [`AuthorizationCheckReason`], not errors; an
    /// unresolvable id reports `resource_unavailable`, so existence never
    /// leaks either way. A malformed action spelling is the only `400`.
    pub async fn check_authorization(
        &self,
        request: &AuthorizationCheckRequest,
    ) -> Result<AuthorizationCheckResponse> {
        self.post("/authorization/check", request).await
    }

    /// The query-string twin of [`Self::check_authorization`]
    /// (`GET /authorization/check?action=...&resource_type=...[&resource_id=...]`),
    /// identical answer. Absent `resource_id` asks the type-set question
    /// ("may I do this somewhere?") and is omitted from the query, never
    /// sent as an empty parameter.
    pub async fn check_authorization_via_get(
        &self,
        request: &AuthorizationCheckRequest,
    ) -> Result<AuthorizationCheckResponse> {
        self.get("/authorization/check", Some(request)).await
    }
}

/// Decode the raw provisioner-state bytes of a [`BuildStateView`] (standard
/// base64, byte-exact even for non-UTF-8 payloads). Exposed for callers that
/// already hold a view; [`Client::build_state_bytes`] wraps read + decode.
pub fn decode_build_state_bytes(view: &BuildStateView) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(&view.state_base64)
        .map_err(|error| {
            Error::Decode(serde_json::Error::custom(format!(
                "build state_base64 is not standard base64: {error}"
            )))
        })
}

/// Build a user grant document for the ACL routes: `principal_id` is the
/// user's row id, `actions` the full replacement set for a `PUT` or the
/// removal list for a targeted `DELETE`.
#[must_use]
pub fn user_permission(user_id: types::Id, actions: &[&str]) -> WorkspacePermissionMutation {
    WorkspacePermissionMutation {
        principal_type: "user".to_owned(),
        principal_id: user_id.to_string(),
        actions: (!actions.is_empty())
            .then(|| actions.iter().map(|action| (*action).to_owned()).collect()),
    }
}

/// Build a group grant document for the ACL routes; same semantics as
/// [`user_permission`]. Grant targets must be active members of the
/// workspace's organization (users) or live groups inside it.
#[must_use]
pub fn group_permission(group_id: types::Id, actions: &[&str]) -> WorkspacePermissionMutation {
    WorkspacePermissionMutation {
        principal_type: "group".to_owned(),
        principal_id: group_id.to_string(),
        actions: (!actions.is_empty())
            .then(|| actions.iter().map(|action| (*action).to_owned()).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::BuildStateView;
    use serde_json::json;

    fn view(state_base64: &str) -> BuildStateView {
        serde_json::from_value(json!({
            "build_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a01",
            "workspace_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a02",
            "build_number": 1,
            "job_status": "succeeded",
            "source": "projected",
            "size_bytes": state_base64.len(),
            "sha256": "0".repeat(64),
            "corrupted": false,
            "state_base64": state_base64,
        }))
        .expect("view")
    }

    #[test]
    fn state_bytes_round_trip_including_non_utf8() {
        // Non-UTF-8 bytes: exactly what the server base64-encodes so a
        // corrupted payload survives the transport verbatim.
        let raw: &[u8] = &[0x7b, 0x22, 0xff, 0xfe, 0x7d];
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
        let decoded = decode_build_state_bytes(&view(&encoded)).expect("decodes");
        assert_eq!(decoded, raw);
    }

    #[test]
    fn empty_state_base64_is_the_empty_byte_string() {
        assert_eq!(
            decode_build_state_bytes(&view("")).expect("empty"),
            Vec::new()
        );
    }

    #[test]
    fn corrupt_state_base64_is_a_decode_error_not_truncated_bytes() {
        let error = decode_build_state_bytes(&view("!!!not base64!!!")).expect_err("invalid");
        assert!(
            matches!(error, Error::Decode(_)),
            "a base64 defect reads as a payload decode failure: {error:?}"
        );
    }

    #[test]
    fn permission_documents_keep_the_server_spelling() {
        let id = types::Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a04").expect("id");
        let grant = user_permission(id, &["read", "connect"]);
        assert_eq!(grant.principal_type, "user");
        assert_eq!(grant.principal_id, id.to_string());
        assert_eq!(
            grant.actions.expect("actions"),
            vec!["read".to_owned(), "connect".to_owned()]
        );
        // Empty action lists serialize as *absent*, which the DELETE route
        // reads as "remove every grant" — a literal `[]` would be a 400.
        let whole_principal = group_permission(id, &[]);
        assert_eq!(
            serde_json::to_value(&whole_principal).expect("serialize"),
            json!({
                "principal_type": "group",
                "principal_id": id.to_string(),
            })
        );
    }
}

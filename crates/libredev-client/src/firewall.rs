//! Typed client for the agent-firewall management/audit surface.
//!
//! One lane-owned module so `endpoints.rs` stays untouched. The wire DTOs
//! live in `libredev-types::firewall`; this module owns the route wiring
//! and the query-parameter shapes, mirroring the server's `PageQuery` /
//! `SessionLogQuery` (`firewall/handlers.rs`) exactly:
//!
//! - policy reads/writes: `GET`/`PUT /organizations/{org}/firewall/policy`
//!   plus `GET .../firewall/policy/versions` (newest first, server caps
//!   the page at 100). `PUT` is a complete replacement and always
//!   publishes a new immutable version; a validation failure writes
//!   nothing and the previous version stays live.
//! - trail reads: `GET /organizations/{org}/network/sessions[/{id}
//!   [/logs]]` and `GET .../network/decisions`, plus the agent twin
//!   `GET /agents/{agent}/network-decisions`. All cursors are
//!   server-assigned decision sequences; `after`/`before` are exclusive
//!   and a log window with `after >= before` answers a validation
//!   envelope naming `after`.
//! - filters travel as text: `decision` accepts exactly `allow` or
//!   `deny` (anything else is the server's validation error, never a
//!   silent no-filter); `agent_id`/`session_id` are uuid text.
//! - RBAC: reads need the credential's `read` scope plus organization
//!   membership — plain members see only their own trail (the server
//!   narrows by owner), `audit_log/read` sees everything, non-members get
//!   the canonical `403`, so an empty page never doubles as a
//!   permission oracle.
//! - every decoded decision page additionally runs
//!   [`FirewallDecisionPage::apply_read_redaction`] as defense in depth:
//!   URL credentials are stripped from destinations and deny rows drop
//!   rule attribution even if a non-conforming server omitted its
//!   boundary pass.

use serde::Serialize;

use crate::types::firewall::{
    FirewallDecisionPage, FirewallPolicyPublishRequest, FirewallPolicyView, FirewallPolicyVersion,
    NetworkSession, NetworkSessionDetail,
};
use crate::{Client, Result};

pub use crate::types::firewall::{
    FirewallAction, FirewallDirection, FirewallProtocol, FirewallRuleInput,
    MAX_DESTINATION_BYTES, sanitize_destination,
};

/// Cursor/filter shape shared by the decision pages, the session list,
/// and the version history (server `PageQuery`). `after` is the
/// exclusive decision-sequence cursor — replay a page's
/// `next_sequence_number` to continue without gaps or rewinds.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FirewallPageQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<i64>,
    /// Decision pages default 200 / cap 1000; session lists 50 / 200;
    /// version history caps at 100. The server clamps silently.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// Exactly `allow` or `deny` (see [`with_decision`][Self::with_decision]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

impl FirewallPageQuery {
    /// Unfiltered default page.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Resume strictly after this decision sequence.
    #[must_use]
    pub fn after(mut self, after: i64) -> Self {
        self.after = Some(after);
        self
    }

    /// Requested page size (server-clamped).
    #[must_use]
    pub fn limit(mut self, limit: i64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Restrict to one agent.
    #[must_use]
    pub fn agent(mut self, agent_id: impl Into<String>) -> Self {
        self.agent_id = Some(agent_id.into());
        self
    }

    /// Restrict to one session.
    #[must_use]
    pub fn session(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    /// Restrict to allow or deny verdicts. `Any`/`Unknown` travel
    /// verbatim and answer the server's `decision` validation envelope —
    /// the filter is never silently dropped.
    #[must_use]
    pub fn with_decision(mut self, action: FirewallAction) -> Self {
        self.decision = Some(action.to_string());
        self
    }
}

/// Bounded window for `GET .../network/sessions/{id}/logs`: `after` and
/// `before` are both exclusive; `after` must be strictly below `before`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SessionLogPageQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
}

impl SessionLogPageQuery {
    /// Whole trail, default page.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Strictly after this sequence.
    #[must_use]
    pub fn after(mut self, after: i64) -> Self {
        self.after = Some(after);
        self
    }

    /// Strictly before this sequence (walk the trail backwards).
    #[must_use]
    pub fn before(mut self, before: i64) -> Self {
        self.before = Some(before);
        self
    }

    /// Requested page size.
    #[must_use]
    pub fn limit(mut self, limit: i64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Allow/deny filter (see [`FirewallPageQuery::with_decision`]).
    #[must_use]
    pub fn with_decision(mut self, action: FirewallAction) -> Self {
        self.decision = Some(action.to_string());
        self
    }
}

impl Client {
    /// The organization's live firewall policy
    /// (`GET /organizations/{org}/firewall/policy`). A never-published
    /// organization reads `version: 0`, disabled, deny, empty rules.
    pub async fn firewall_policy(&self, organization: &str) -> Result<FirewallPolicyView> {
        self.get(
            &format!("/organizations/{organization}/firewall/policy"),
            None::<serde_json::Value>,
        )
        .await
    }

    /// Replace and publish the firewall policy
    /// (`PUT /organizations/{org}/firewall/policy`). Every successful
    /// call mints a new immutable version; a validation failure writes
    /// nothing, so retrying after a fix is always safe.
    pub async fn publish_firewall_policy(
        &self,
        organization: &str,
        request: &FirewallPolicyPublishRequest,
    ) -> Result<FirewallPolicyView> {
        self.put(
            &format!("/organizations/{organization}/firewall/policy"),
            request,
        )
        .await
    }

    /// Immutable publish history, newest first
    /// (`GET .../firewall/policy/versions`; server caps the page at 100).
    pub async fn firewall_policy_versions(
        &self,
        organization: &str,
        query: &FirewallPageQuery,
    ) -> Result<Vec<FirewallPolicyVersion>> {
        self.get(
            &format!("/organizations/{organization}/firewall/policy/versions"),
            Some(query),
        )
        .await
    }

    /// Network sessions, newest first, owner/auditor scoped
    /// (`GET /organizations/{org}/network/sessions`).
    pub async fn network_sessions(
        &self,
        organization: &str,
        query: &FirewallPageQuery,
    ) -> Result<Vec<NetworkSession>> {
        self.get(
            &format!("/organizations/{organization}/network/sessions"),
            Some(query),
        )
        .await
    }

    /// One session with caller-authorized link metadata
    /// (`GET .../network/sessions/{session_id}`); auditor projections
    /// without workspace read arrive with the link names cleared.
    pub async fn network_session(
        &self,
        organization: &str,
        session_id: &str,
    ) -> Result<NetworkSessionDetail> {
        self.get(
            &format!(
                "/organizations/{organization}/network/sessions/{session_id}"
            ),
            None::<serde_json::Value>,
        )
        .await
    }

    /// One session's decision window
    /// (`GET .../network/sessions/{session_id}/logs`), redacted.
    pub async fn network_session_logs(
        &self,
        organization: &str,
        session_id: &str,
        query: &SessionLogPageQuery,
    ) -> Result<FirewallDecisionPage> {
        let mut page: FirewallDecisionPage = self
            .get(
                &format!(
                    "/organizations/{organization}/network/sessions/{session_id}/logs"
                ),
                Some(query),
            )
            .await?;
        page.apply_read_redaction();
        Ok(page)
    }

    /// Organization-wide decision timeline, owner/auditor scoped
    /// (`GET /organizations/{org}/network/decisions`), redacted.
    pub async fn network_decisions(
        &self,
        organization: &str,
        query: &FirewallPageQuery,
    ) -> Result<FirewallDecisionPage> {
        let mut page: FirewallDecisionPage = self
            .get(
                &format!("/organizations/{organization}/network/decisions"),
                Some(query),
            )
            .await?;
        page.apply_read_redaction();
        Ok(page)
    }

    /// One agent's decision timeline
    /// (`GET /agents/{agent_id}/network-decisions`), gated like
    /// workspace startup-log reads, redacted.
    pub async fn agent_network_decisions(
        &self,
        agent_id: &str,
        query: &FirewallPageQuery,
    ) -> Result<FirewallDecisionPage> {
        let mut page: FirewallDecisionPage = self
            .get(
                &format!("/agents/{agent_id}/network-decisions"),
                Some(query),
            )
            .await?;
        page.apply_read_redaction();
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::firewall::FirewallAction;
    use serde_json::{json, Value};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, method, path, query_param, query_param_is_missing},
    };

    const ORG: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const AGENT: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7";
    const SESSION: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f8";

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    fn respond_with(reply: Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(reply)
    }

    fn decision_json(sequence: i64, action: &str, destination: &str) -> Value {
        json!({
            "sequence_number": sequence,
            "id": SESSION,
            "session_id": SESSION,
            "agent_id": AGENT,
            "workspace_id": ORG,
            "organization_id": ORG,
            "owner_id": AGENT,
            "client_sequence_number": sequence,
            "action": action,
            "protocol": "tcp",
            "direction": "outbound",
            "destination": destination,
            "port": 443,
            "matched_rule": if action == "allow" { SESSION } else { "should-be-cleared" },
            "policy_version": 7,
            "captured_at": "2026-01-02T00:00:00Z",
        })
    }

    #[tokio::test]
    async fn never_published_policy_reads_as_version_zero_empty() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/organizations/{ORG}/firewall/policy")))
            .respond_with(respond_with(json!({
                "organization_id": ORG,
                "enabled": false,
                "default_action": "deny",
                "version": 0,
                "rules": [],
                "updated_at": null,
            })))
            .mount(&server)
            .await;
        let view = client(&server)
            .firewall_policy(ORG)
            .await
            .expect("version-zero policy");
        assert_eq!(view.version, 0);
        assert!(!view.enabled);
        assert!(view.rules.is_empty());
    }

    #[tokio::test]
    async fn publish_sends_the_complete_replacement_and_returns_the_new_version() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(format!("/api/v1/organizations/{ORG}/firewall/policy")))
            .and(body_json(json!({
                "enabled": true,
                "default_action": "deny",
                "rules": [
                    {"action": "allow"},
                    {
                        "priority": 10,
                        "action": "deny",
                        "direction": "outbound",
                        "protocol": "tcp",
                        "network": "10.0.0.0/8",
                        "port_min": 443,
                        "port_max": 443,
                    },
                ],
            })))
            .respond_with(respond_with(json!({
                "organization_id": ORG,
                "enabled": true,
                "default_action": "deny",
                "version": 4,
                "rules": [{
                    "id": SESSION, "priority": 100, "action": "allow",
                    "direction": "any", "protocol": "any",
                    "network": null, "port_min": null, "port_max": null,
                }, {
                    "id": AGENT, "priority": 10, "action": "deny",
                    "direction": "outbound", "protocol": "tcp",
                    "network": "10.0.0.0/8", "port_min": 443, "port_max": 443,
                }],
                "updated_at": "2026-01-02T00:00:00Z",
            })))
            .mount(&server)
            .await;
        let view = client(&server)
            .publish_firewall_policy(
                ORG,
                &FirewallPolicyPublishRequest {
                    enabled: true,
                    default_action: Some(FirewallAction::Deny),
                    rules: vec![
                        FirewallRuleInput::new(FirewallAction::Allow),
                        FirewallRuleInput::new(FirewallAction::Deny)
                            .with_priority(10)
                            .with_direction(FirewallDirection::Outbound)
                            .with_protocol(FirewallProtocol::Tcp)
                            .with_network("10.0.0.0/8")
                            .with_ports(443, 443),
                    ],
                },
            )
            .await
            .expect("published version");
        assert_eq!(view.version, 4, "publishing mints the next immutable version");
        assert_eq!(view.rules[0].id, SESSION, "ids are server-minted when omitted");
    }

    #[tokio::test]
    async fn validation_failure_writes_nothing_and_keeps_the_previous_version() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(format!("/api/v1/organizations/{ORG}/firewall/policy")))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "Invalid request.",
                "code": "VALIDATION_FAILED",
                "request_id": "req-1",
                "validations": [{
                    "field": "rules[1].network",
                    "detail": "network must be a valid CIDR prefix"
                }],
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .publish_firewall_policy(
                ORG,
                &FirewallPolicyPublishRequest::new(
                    true,
                    vec![
                        FirewallRuleInput::new(FirewallAction::Allow),
                        FirewallRuleInput::new(FirewallAction::Deny).with_network("not-a-cidr"),
                    ],
                ),
            )
            .await
            .expect_err("invalid rule is refused");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 400);
        assert_eq!(error.validations[0].field, "rules[1].network");
    }

    #[tokio::test]
    async fn versions_page_defaults_omit_every_query_key() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/organizations/{ORG}/firewall/policy/versions"
            )))
            .and(query_param_is_missing("limit"))
            .and(query_param_is_missing("after"))
            .respond_with(respond_with(json!([{
                "version": 3,
                "enabled": true,
                "default_action": "deny",
                "created_by": AGENT,
                "created_at": "2026-01-02T00:00:00Z",
            }])))
            .mount(&server)
            .await;
        let versions = client(&server)
            .firewall_policy_versions(ORG, &FirewallPageQuery::new())
            .await
            .expect("history");
        assert_eq!(versions[0].version, 3);
        assert_eq!(versions[0].default_action, "deny");
    }

    #[tokio::test]
    async fn sessions_list_encodes_the_agent_filter() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/organizations/{ORG}/network/sessions"
            )))
            .and(query_param("agent_id", AGENT))
            .and(query_param("limit", "1"))
            .respond_with(respond_with(json!([{
                "id": SESSION,
                "agent_id": AGENT,
                "workspace_id": ORG,
                "organization_id": ORG,
                "owner_id": AGENT,
                "confined_process_name": "/usr/bin/node",
                "last_sequence_number": 41,
                "started_at": "2026-01-02T00:00:00Z",
                "updated_at": null,
            }])))
            .mount(&server)
            .await;
        let sessions = client(&server)
            .network_sessions(
                ORG,
                &FirewallPageQuery::new().agent(AGENT).limit(1),
            )
            .await
            .expect("session page");
        assert_eq!(sessions[0].last_sequence_number, 41);
    }

    #[tokio::test]
    async fn session_detail_decodes_the_auditor_projection() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/organizations/{ORG}/network/sessions/{SESSION}"
            )))
            .respond_with(respond_with(json!({
                "id": SESSION, "agent_id": AGENT, "workspace_id": ORG,
                "organization_id": ORG, "owner_id": AGENT,
                "confined_process_name": "/usr/bin/node",
                "last_sequence_number": 41,
                "started_at": "2026-01-02T00:00:00Z", "updated_at": null,
                "agent_name": null, "workspace_name": null, "workspace_owner": null,
                "can_read_workspace": false,
            })))
            .mount(&server)
            .await;
        let detail = client(&server)
            .network_session(ORG, SESSION)
            .await
            .expect("session detail");
        assert!(!detail.can_read_workspace);
        assert_eq!(detail.workspace_name, None);
    }

    #[tokio::test]
    async fn decision_pages_encode_the_cursor_and_filters() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/organizations/{ORG}/network/decisions")))
            .and(query_param("after", "12"))
            .and(query_param("limit", "2"))
            .and(query_param("decision", "deny"))
            .and(query_param("session_id", SESSION))
            .respond_with(respond_with(json!({
                "decisions": [decision_json(13, "deny", "https://x.example/y")],
                "next_sequence_number": 13,
            })))
            .mount(&server)
            .await;
        let page = client(&server)
            .network_decisions(
                ORG,
                &FirewallPageQuery::new()
                    .after(12)
                    .limit(2)
                    .session(SESSION)
                    .with_decision(FirewallAction::Deny),
            )
            .await
            .expect("decision page");
        assert_eq!(page.next_sequence_number, 13);
        assert_eq!(page.decisions[0].action, "deny");
    }

    #[tokio::test]
    async fn decoded_decision_pages_enforce_read_redaction() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/agents/{AGENT}/network-decisions")))
            .respond_with(respond_with(json!({
                "decisions": [decision_json(1, "deny", "https://user:hunter2@x.example/y")],
                "next_sequence_number": 1,
            })))
            .mount(&server)
            .await;
        let page = client(&server)
            .agent_network_decisions(AGENT, &FirewallPageQuery::new())
            .await
            .expect("redacted page");
        let row = &page.decisions[0];
        assert_eq!(row.destination, "https://x.example/y");
        assert_eq!(row.matched_rule, None, "deny rows never carry attribution");
    }

    #[tokio::test]
    async fn session_logs_encode_the_bounded_window() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/organizations/{ORG}/network/sessions/{SESSION}/logs"
            )))
            .and(query_param("after", "3"))
            .and(query_param("before", "10"))
            .respond_with(respond_with(json!({
                "decisions": [],
                "next_sequence_number": 3,
            })))
            .mount(&server)
            .await;
        let page = client(&server)
            .network_session_logs(ORG, SESSION, &SessionLogPageQuery::new().after(3).before(10))
            .await
            .expect("empty window echoes the cursor");
        assert!(page.decisions.is_empty());
        assert_eq!(page.next_sequence_number, 3);
    }

    #[tokio::test]
    async fn inverted_log_window_surfaces_the_named_validation() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/organizations/{ORG}/network/sessions/{SESSION}/logs"
            )))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "Invalid request.",
                "code": "VALIDATION_FAILED",
                "request_id": "req-2",
                "validations": [{"field": "after", "detail": "must be less than before"}],
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .network_session_logs(ORG, SESSION, &SessionLogPageQuery::new().after(10).before(10))
            .await
            .expect_err("inverted window is refused");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 400);
        assert_eq!(error.validations[0].field, "after");
    }

    #[tokio::test]
    async fn non_members_get_the_canonical_forbidden_not_an_empty_page() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/organizations/{ORG}/network/sessions"
            )))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "message": "Forbidden.",
                "code": "FORBIDDEN",
                "request_id": "req-3",
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .network_sessions(ORG, &FirewallPageQuery::new())
            .await
            .expect_err("outsiders are refused");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 403);
        assert_eq!(error.code, crate::ErrorCode::Forbidden);
    }
}

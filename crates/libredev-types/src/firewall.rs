//! Agent Firewall payloads (spec 15 governed design, inventory 36 D15).
//!
//! Wire definitions for the management/audit plane mounted by
//! `crates/libredev-server/src/firewall/handlers.rs`:
//!
//! - `GET`/`PUT /organizations/{organization}/firewall/policy` and
//!   `GET .../policy/versions`: versioned organization policy. `PUT` is a
//!   complete replacement and ALWAYS publishes a new immutable version —
//!   the response is the freshly published view; a failed validation
//!   writes nothing and the previous version stays live.
//! - `GET /organizations/{organization}/network/sessions[/{session_id}
//!   [/logs]]` and `GET /organizations/{organization}/network/decisions`
//!   plus the agent twin `GET /agents/{agent_id}/network-decisions`:
//!   session/decision reads behind owner/auditor RBAC (plain organization
//!   members see only their own trail; `audit_log/read` sees everything;
//!   outsiders get the canonical 403, never an empty-list oracle).
//!
//! Vocabulary notes (deliberate, matching the server exactly):
//!
//! - Policy documents and rules carry the validated enums ([`FirewallAction`],
//!   [`FirewallDirection`], [`FirewallProtocol`]); history and decision rows
//!   ([`FirewallPolicyVersion::default_action`], [`NetworkDecision`] verdict
//!   fields) preserve the stored wire strings verbatim so the audit trail
//!   decodes exactly as written. Every enum keeps the crate-wide `unknown`
//!   fallback so newer server spellings never fail an old SDK decode.
//! - `version: 0` with `rules: []` means "never published" and is distinct
//!   from an explicit disabled policy.
//! - Read paths redact defensively: [`FirewallDecisionPage::apply_read_redaction`]
//!   mirrors the server's boundary redaction (destinations lose URL
//!   credentials; deny rows never carry rule attribution), so a non-
//!   conforming or legacy server body cannot smuggle either through the SDK.

use serde::{Deserialize, Serialize};

use crate::{Id, Timestamp, wire_enum};

wire_enum! {
    /// Allow/deny verdict shared by rules, default actions, and reported
    /// decisions (wire values `allow` / `deny`).
    FirewallAction { Allow, Deny }
}

wire_enum! {
    /// Traffic direction a rule matches or a decision was taken on.
    /// `any` is a rule vocabulary value and never appears on a decision.
    FirewallDirection { Inbound, Outbound, Any }
}

wire_enum! {
    /// Transport protocol a rule matches or a decision was taken on.
    /// `any` is a rule vocabulary value and never appears on a decision.
    FirewallProtocol { Tcp, Udp, Any }
}

/// One rule as submitted inside [`FirewallPolicyPublishRequest`]. `id` is
/// server-minted when omitted; supplying one is only meaningful as stable
/// `matched_rule` attribution. Omitted `priority` stores 100, omitted
/// direction/protocol store `any`; CIDRs must parse and priorities stay in
/// `-32768..=32767` (violations arrive as field-scoped
/// `rules[{index}].{field}` validations).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FirewallRuleInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    pub action: FirewallAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<FirewallDirection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<FirewallProtocol>,
    /// Destination CIDR (v4 or v6); omitted matches every address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_min: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_max: Option<u16>,
}

impl FirewallRuleInput {
    /// An allow/deny rule with server-defaulted scope; refine with the
    /// builders below.
    #[must_use]
    pub fn new(action: FirewallAction) -> Self {
        Self {
            id: None,
            priority: None,
            action,
            direction: None,
            protocol: None,
            network: None,
            port_min: None,
            port_max: None,
        }
    }

    /// Pin the rule identity (UUID text; must be unique within one policy).
    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Lower numbers match first.
    #[must_use]
    pub fn with_priority(mut self, priority: i32) -> Self {
        self.priority = Some(priority);
        self
    }

    /// Match direction (stored `any` when omitted).
    #[must_use]
    pub fn with_direction(mut self, direction: FirewallDirection) -> Self {
        self.direction = Some(direction);
        self
    }

    /// Match protocol (stored `any` when omitted).
    #[must_use]
    pub fn with_protocol(mut self, protocol: FirewallProtocol) -> Self {
        self.protocol = Some(protocol);
        self
    }

    /// Destination CIDR.
    #[must_use]
    pub fn with_network(mut self, network: impl Into<String>) -> Self {
        self.network = Some(network.into());
        self
    }

    /// Inclusive destination port range.
    #[must_use]
    pub fn with_ports(mut self, min: u16, max: u16) -> Self {
        self.port_min = Some(min);
        self.port_max = Some(max);
        self
    }
}

/// `PUT /organizations/{organization}/firewall/policy` body: the complete
/// replacement policy. `rules` always travels (an empty array is a legal
/// default-action-only policy); omitted `default_action` stores `deny`.
/// Publishing always mints a new immutable version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FirewallPolicyPublishRequest {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_action: Option<FirewallAction>,
    pub rules: Vec<FirewallRuleInput>,
}

impl FirewallPolicyPublishRequest {
    /// A replacement policy with the server-default deny action.
    #[must_use]
    pub fn new(enabled: bool, rules: Vec<FirewallRuleInput>) -> Self {
        Self {
            enabled,
            default_action: None,
            rules,
        }
    }
}

/// One normalized rule of a published version, exactly as agents evaluate
/// it: ids are always present (server-minted when omitted at publish),
/// priority/direction/protocol are always concrete, and CIDR text is
/// canonical (re-serialized through the server parser).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FirewallRuleView {
    pub id: String,
    pub priority: i32,
    pub action: FirewallAction,
    pub direction: FirewallDirection,
    pub protocol: FirewallProtocol,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub port_min: Option<u16>,
    #[serde(default)]
    pub port_max: Option<u16>,
}

/// `GET`/`PUT /organizations/{organization}/firewall/policy` response:
/// the live version, its rules, and its publish metadata. A never-
/// published organization reads `version: 0`, disabled, deny, empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FirewallPolicyView {
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub organization_id: Id,
    pub enabled: bool,
    pub default_action: FirewallAction,
    /// Immutable publish counter; `0` means never published.
    pub version: i32,
    pub rules: Vec<FirewallRuleView>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<DateTime<Utc>>))]
    pub updated_at: Option<Timestamp>,
}

/// One row of `GET .../firewall/policy/versions` (newest first; rules are
/// intentionally not carried). `default_action` preserves the stored wire
/// spelling; `created_by` is the publishing actor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FirewallPolicyVersion {
    pub version: i32,
    pub enabled: bool,
    /// Stored action text (`allow` / `deny`).
    pub default_action: String,
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub created_by: Id,
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub created_at: Timestamp,
}

/// One persisted network session (lazily created by the agent's first
/// decision batch).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NetworkSession {
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub id: Id,
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub agent_id: Id,
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub workspace_id: Id,
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub organization_id: Id,
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub owner_id: Id,
    pub confined_process_name: String,
    /// Highest agent sequence ingested (reconnect-replay dedup watermark).
    pub last_sequence_number: i64,
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub started_at: Timestamp,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<DateTime<Utc>>))]
    pub updated_at: Option<Timestamp>,
}

/// `GET .../network/sessions/{session_id}` response: the session
/// flattened together with caller-authorized link metadata. Link names
/// are cleared (`null`) for auditors without workspace read — reading the
/// trail never smuggles workspace navigation metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NetworkSessionDetail {
    #[serde(flatten)]
    pub session: NetworkSession,
    #[serde(default)]
    pub agent_name: Option<String>,
    #[serde(default)]
    pub workspace_name: Option<String>,
    #[serde(default)]
    pub workspace_owner: Option<String>,
    pub can_read_workspace: bool,
}

/// One decision row of the audit trail. Verdict fields preserve the
/// stored wire strings; `matched_rule` is attribution for allows only
/// (server clears it on denies at both write and read boundaries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct NetworkDecision {
    /// Server-assigned arrival cursor (the read cursor; not the agent's
    /// per-session `client_sequence_number`, which only dedups replays).
    pub sequence_number: i64,
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub id: Id,
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub session_id: Id,
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub agent_id: Id,
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub workspace_id: Id,
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub organization_id: Id,
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub owner_id: Id,
    pub client_sequence_number: i64,
    /// `allow` / `deny` (stored text).
    pub action: String,
    /// `tcp` / `udp` (stored text; `any` never appears on a decision).
    pub protocol: String,
    /// `inbound` / `outbound` (stored text).
    pub direction: String,
    /// Destination as recorded at the boundary, URL credentials stripped.
    pub destination: String,
    #[serde(default)]
    pub port: Option<i32>,
    #[serde(default)]
    pub matched_rule: Option<String>,
    /// Policy version in effect at capture, when attributed.
    #[serde(default)]
    pub policy_version: Option<i32>,
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub captured_at: Timestamp,
}

/// `GET .../network/decisions` (and the session-log and agent-twin
/// routes) response: one ascending cursor page. `next_sequence_number`
/// replays directly as the next request's `after`; an empty page echoes
/// the request cursor, so polling never rewinds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct FirewallDecisionPage {
    pub decisions: Vec<NetworkDecision>,
    pub next_sequence_number: i64,
}

impl FirewallDecisionPage {
    /// Mirror the server's read-boundary redaction on a decoded page:
    /// destinations lose URL credentials and deny rows drop rule
    /// attribution. Defense in depth — conforming servers already redact.
    pub fn apply_read_redaction(&mut self) {
        for decision in &mut self.decisions {
            decision.destination = sanitize_destination(&decision.destination);
            if decision.action == "deny" {
                decision.matched_rule = None;
            }
        }
    }
}

/// Byte cap mirrored from the server ingestion/read boundary: destinations
/// are clipped to this many bytes at the last character boundary.
pub const MAX_DESTINATION_BYTES: usize = 512;

/// Strip URL credentials (`scheme://user:pass@host` → `scheme://host`) and
/// clip to [`MAX_DESTINATION_BYTES`], mirroring the server's boundary
/// sanitizer: a value without a `scheme://` prefix is only clipped.
#[must_use]
pub fn sanitize_destination(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(scheme_end) = trimmed.find("://") else {
        return clip_bytes(trimmed, MAX_DESTINATION_BYTES);
    };
    let rest = &trimmed[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, remainder) = rest.split_at(authority_end);
    match authority.rfind('@') {
        Some(at) => {
            let mut redacted = String::with_capacity(trimmed.len());
            redacted.push_str(&trimmed[..scheme_end + 3]);
            redacted.push_str(&authority[at + 1..]);
            redacted.push_str(remainder);
            clip_bytes(&redacted, MAX_DESTINATION_BYTES)
        }
        None => clip_bytes(trimmed, MAX_DESTINATION_BYTES),
    }
}

/// Trim `body` to at most `max_bytes`, cutting at the last character
/// boundary at or below the cap.
fn clip_bytes(body: &str, max_bytes: usize) -> String {
    if body.len() <= max_bytes {
        return body.to_owned();
    }
    let mut end = max_bytes;
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    body[..end].to_owned()
}

#[cfg(test)]
mod wire_tests {
    use super::*;
    use serde_json::json;

    const ORG: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const AGENT: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7";
    const RULE: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f8";

    #[test]
    fn never_published_policy_decodes_as_version_zero_deny_empty() {
        let view: FirewallPolicyView = serde_json::from_value(json!({
            "organization_id": ORG,
            "enabled": false,
            "default_action": "deny",
            "version": 0,
            "rules": [],
            "updated_at": null,
        }))
        .expect("version-zero view");
        assert_eq!(view.version, 0);
        assert_eq!(view.default_action, FirewallAction::Deny);
        assert!(view.rules.is_empty());
        assert_eq!(view.updated_at, None);
    }

    #[test]
    fn policy_view_roundtrips_a_published_rule() {
        let body = json!({
            "organization_id": ORG,
            "enabled": true,
            "default_action": "allow",
            "version": 7,
            "rules": [{
                "id": RULE,
                "priority": 10,
                "action": "deny",
                "direction": "outbound",
                "protocol": "tcp",
                "network": "10.0.0.0/8",
                "port_min": 443,
                "port_max": 443,
            }],
            "updated_at": "2026-01-02T00:00:00Z",
        });
        let view: FirewallPolicyView = serde_json::from_value(body.clone()).expect("view");
        assert_eq!(view.version, 7);
        let rule = &view.rules[0];
        assert_eq!(rule.direction, FirewallDirection::Outbound);
        assert_eq!(rule.protocol, FirewallProtocol::Tcp);
        assert_eq!(rule.network.as_deref(), Some("10.0.0.0/8"));
        assert_eq!((rule.port_min, rule.port_max), (Some(443), Some(443)));
        // Rule view re-serializes every field, including null open bounds.
        let open_rule: FirewallRuleView =
            serde_json::from_value(json!({
                "id": RULE, "priority": 100, "action": "allow",
                "direction": "any", "protocol": "any",
                "network": null, "port_min": null, "port_max": null,
            }))
            .expect("open rule");
        assert_eq!(open_rule.direction, FirewallDirection::Any);
        assert_eq!(open_rule.port_min, None);
    }

    #[test]
    fn newer_verdict_spellings_decode_as_unknown_instead_of_failing() {
        let view: FirewallPolicyView = serde_json::from_value(json!({
            "organization_id": ORG, "enabled": false,
            "default_action": "quarantine", "version": 3, "rules": [], "updated_at": null,
        }))
        .expect("newer action spelling");
        assert_eq!(view.default_action, FirewallAction::Unknown);
    }

    #[test]
    fn publish_body_sends_exact_keys_and_omits_unset_rule_options() {
        let request = FirewallPolicyPublishRequest {
            enabled: true,
            default_action: Some(FirewallAction::Allow),
            rules: vec![
                FirewallRuleInput::new(FirewallAction::Deny),
                FirewallRuleInput::new(FirewallAction::Allow)
                    .with_id(RULE)
                    .with_priority(10)
                    .with_direction(FirewallDirection::Outbound)
                    .with_protocol(FirewallProtocol::Tcp)
                    .with_network("10.0.0.0/8")
                    .with_ports(443, 443),
            ],
        };
        assert_eq!(
            serde_json::to_value(&request).expect("publish body"),
            json!({
                "enabled": true,
                "default_action": "allow",
                "rules": [
                    {"action": "deny"},
                    {
                        "id": RULE,
                        "priority": 10,
                        "action": "allow",
                        "direction": "outbound",
                        "protocol": "tcp",
                        "network": "10.0.0.0/8",
                        "port_min": 443,
                        "port_max": 443,
                    },
                ],
            })
        );
        // Default action omitted until set; rules always travel.
        assert_eq!(
            serde_json::to_value(FirewallPolicyPublishRequest::new(false, Vec::new()))
                .expect("disabled clear"),
            json!({"enabled": false, "rules": []})
        );
    }

    #[test]
    fn version_rows_preserve_the_stored_action_text() {
        let rows: Vec<FirewallPolicyVersion> = serde_json::from_value(json!([{
            "version": 7,
            "enabled": true,
            "default_action": "deny",
            "created_by": AGENT,
            "created_at": "2026-01-02T00:00:00Z",
        }]))
        .expect("history page");
        assert_eq!(rows[0].version, 7);
        assert_eq!(rows[0].default_action, "deny");
    }

    #[test]
    fn session_rows_and_flattened_detail_decode() {
        let session: NetworkSession = serde_json::from_value(json!({
            "id": RULE,
            "agent_id": AGENT,
            "workspace_id": ORG,
            "organization_id": ORG,
            "owner_id": AGENT,
            "confined_process_name": "/usr/bin/node",
            "last_sequence_number": 41,
            "started_at": "2026-01-02T00:00:00Z",
            "updated_at": null,
        }))
        .expect("session row");
        assert_eq!(session.last_sequence_number, 41);
        assert_eq!(session.updated_at, None);

        // Auditor projection: flattened session with cleared link names.
        let detail: NetworkSessionDetail = serde_json::from_value(json!({
            "id": RULE,
            "agent_id": AGENT,
            "workspace_id": ORG,
            "organization_id": ORG,
            "owner_id": AGENT,
            "confined_process_name": "/usr/bin/node",
            "last_sequence_number": 41,
            "started_at": "2026-01-02T00:00:00Z",
            "updated_at": "2026-01-02T00:05:00Z",
            "agent_name": null,
            "workspace_name": null,
            "workspace_owner": null,
            "can_read_workspace": false,
        }))
        .expect("flattened detail");
        assert_eq!(detail.session.id, session.id);
        assert!(!detail.can_read_workspace);
        assert_eq!(detail.agent_name, None);
        // Workspace-read projection carries the names.
        let full: NetworkSessionDetail = serde_json::from_value(json!({
            "id": RULE, "agent_id": AGENT, "workspace_id": ORG, "organization_id": ORG,
            "owner_id": AGENT, "confined_process_name": "/usr/bin/node",
            "last_sequence_number": 41,
            "started_at": "2026-01-02T00:00:00Z", "updated_at": null,
            "agent_name": "main", "workspace_name": "dev", "workspace_owner": "ada",
            "can_read_workspace": true,
        }))
        .expect("authorized detail");
        assert_eq!(full.workspace_name.as_deref(), Some("dev"));
    }

    #[test]
    fn decision_page_carries_the_resume_cursor() {
        let page: FirewallDecisionPage = serde_json::from_value(json!({
            "decisions": [{
                "sequence_number": 12,
                "id": RULE,
                "session_id": ORG,
                "agent_id": AGENT,
                "workspace_id": ORG,
                "organization_id": ORG,
                "owner_id": AGENT,
                "client_sequence_number": 3,
                "action": "allow",
                "protocol": "tcp",
                "direction": "outbound",
                "destination": "api.example.com:443",
                "port": 443,
                "matched_rule": RULE,
                "policy_version": 7,
                "captured_at": "2026-01-02T00:00:00Z",
            }],
            "next_sequence_number": 12,
        }))
        .expect("decision page");
        assert_eq!(page.next_sequence_number, 12);
        let decision = &page.decisions[0];
        assert_eq!(decision.sequence_number, 12);
        assert_eq!(decision.client_sequence_number, 3);
        assert_eq!(decision.destination, "api.example.com:443");
        assert_eq!(decision.matched_rule.as_deref(), Some(RULE));
        // Empty pages echo the request cursor (never rewind).
        let empty: FirewallDecisionPage =
            serde_json::from_value(json!({"decisions": [], "next_sequence_number": 12}))
                .expect("empty page");
        assert!(empty.decisions.is_empty());
        assert_eq!(empty.next_sequence_number, 12);
    }

    #[test]
    fn read_redaction_strips_credentials_and_deny_attribution() {
        let mut page: FirewallDecisionPage = serde_json::from_value(json!({
            "decisions": [
                {
                    "sequence_number": 1, "id": RULE, "session_id": ORG, "agent_id": AGENT,
                    "workspace_id": ORG, "organization_id": ORG, "owner_id": AGENT,
                    "client_sequence_number": 1, "action": "deny", "protocol": "tcp",
                    "direction": "outbound",
                    "destination": "https://user:hunter2@download.example/file",
                    "port": 443, "matched_rule": "leaked-rule", "policy_version": null,
                    "captured_at": "2026-01-02T00:00:00Z",
                },
                {
                    "sequence_number": 2, "id": RULE, "session_id": ORG, "agent_id": AGENT,
                    "workspace_id": ORG, "organization_id": ORG, "owner_id": AGENT,
                    "client_sequence_number": 2, "action": "allow", "protocol": "udp",
                    "direction": "outbound", "destination": " 10.1.2.3:53 ",
                    "port": 53, "matched_rule": RULE, "policy_version": 3,
                    "captured_at": "2026-01-02T00:00:01Z",
                },
            ],
            "next_sequence_number": 2,
        }))
        .expect("rogue page");
        page.apply_read_redaction();
        let deny = &page.decisions[0];
        assert_eq!(deny.destination, "https://download.example/file");
        assert_eq!(deny.matched_rule, None);
        let allow = &page.decisions[1];
        assert_eq!(allow.destination, "10.1.2.3:53", "trims without redaction");
        assert_eq!(allow.matched_rule.as_deref(), Some(RULE));
    }

    #[test]
    fn destination_sanitizer_mirrors_the_server_boundary() {
        assert_eq!(sanitize_destination("host:8080"), "host:8080");
        assert_eq!(
            sanitize_destination("http://admin:pw@example.co.uk/x?q=1#f"),
            "http://example.co.uk/x?q=1#f"
        );
        // Authority scan stops at the path, so an `@` in a query survives.
        assert_eq!(
            sanitize_destination("http://example.com/mention?q=a@b"),
            "http://example.com/mention?q=a@b"
        );
        // Oversized destinations clip on a character boundary.
        let long = format!("https://{}", "é".repeat(MAX_DESTINATION_BYTES));
        let clipped = sanitize_destination(&long);
        assert!(clipped.len() <= MAX_DESTINATION_BYTES);
        assert!(clipped.is_char_boundary(clipped.len()));
    }
}

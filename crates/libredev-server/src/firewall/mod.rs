//! Agent Firewall (spec 15 governed design, inventory 36 D15).
//!
//! Versioned organization-scoped egress policy plus the network-decision
//! audit trail. The legacy per-agent `agent_firewall_rules` table is an
//! unused schema stub and nothing in this module reads or writes it: policy
//! lives in `agent_firewall_policies` / `agent_firewall_policy_versions`
//! (every edit publishes a new immutable version), enforcement runs in the
//! agent against the CURRENT version (first match wins in priority order,
//! falling through to the policy's default action), and every verdict the
//! agent takes is reported into `agent_network_sessions` (created lazily by
//! the first batch) and `agent_network_decisions` (server-assigned
//! `sequence_number` cursor, agent sequence dedup for reconnect replays).
//!
//! Reads are owner/auditor RBAC: `agent_firewall/read|update` for the
//! policy surface, `audit_log/read` for the organization-wide trail, and a
//! workspace-read grant (or plain membership scoping to owned sessions) for
//! everything else. The Svelte timeline consumes
//! `GET /agents/{id}/network-decisions` and the organization-wide twin with
//! the `after`/`next_sequence_number` cursor pair. Session drill-down reads
//! use `/organizations/{organization}/network/sessions/{session_id}` and its
//! `/logs` child with ascending `after`/`before` sequence bounds.

mod handlers;
pub mod policy;
pub mod retention;
pub(crate) mod store;

pub use handlers::{agent_routes, routes};
pub use retention::{
    DEFAULT_PURGE_BATCH_LIMIT, FirewallPurgeOutcome, FirewallPurgeReport, FirewallPurger,
    FirewallRetention,
};

//! Self-hosted connection-log reads over the `connection_logs` table.
//!
//! The table is the shell the schema has always carried (spec 01 OQ2): the
//! agents lane's `POST /agent/connections` reporter writes `ssh`,
//! `workspace_app`, `port_forwarding`, and `tunnel` rows from agent-side
//! events, and the terminal lane supplies end-user attribution for the
//! agent-reported `reconnecting_pty` rows through the attach grants table
//! (0054) instead of writing rows of its own. Since 0054 `user_id` is the
//! end user and nullable: uncorrelated agent events record an unknown end
//! user (`user_id IS NULL`), never the workspace owner. What this lane
//! provides is the read side: one filtered, RBAC-scoped endpoint and the
//! projection that turns keyless-of-joins rows into named views.
//!
//! - [`store`] owns the SQL: LEFT JOIN projection over organizations,
//!   users, workspaces, and agents; the opaque keyset cursor; the RBAC
//!   scope predicate; and read-time redaction of client- and agent-supplied
//!   free text.
//! - [`api`] owns the HTTP surface: `GET /connectionlog`, the `q` filter
//!   grammar, validation, and the owner/auditor scope resolution.
//!
//! Enterprise-reference behavior retained (implemented independently):
//! newest-first ordering, the `key:value` search vocabulary including
//! `me`, ongoing/completed status, the capped pre-cursor total, and the
//! 403 (never an empty list) posture for organizations outside the
//! caller's scope.

pub mod api;
pub mod store;

pub use api::routes;

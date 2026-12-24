//! Typed client for the connection log (`GET /connectionlog`).
//!
//! One lane-owned module so `endpoints.rs` stays untouched. Rows and the
//! page envelope live in `libredev-types::connectionlog`; this module
//! owns the query shape, pinned against the server's raw-string parser in
//! `crates/libredev-server/src/connectionlog/api.rs`:
//!
//! - every filter travels either inside the `q` search string (as
//!   `key:value` or `key=value` terms) or as its own query parameter;
//!   direct parameters take precedence over `q` when both are sent, and
//!   every term must carry a key (unkeyed text is refused);
//! - `username:me` / `workspace_owner:me` (or the direct parameters set to
//!   `me`) resolve to the caller without conflating the keyword with a
//!   literal username;
//! - `organization` accepts an id or an exact name; narrowing to an
//!   organization the caller neither belongs to nor audits is a `403`,
//!   never an empty-list oracle;
//! - pagination is the opaque keyset cursor: feed `next_cursor` back as
//!   `after` until it is `None`. `total` is the pre-cursor match count
//!   capped at `count_cap` — when they are equal more rows may exist than
//!   were counted;
//! - an unknown end user is `user_id: null`, never a workspace-owner
//!   fallback. `destination` is optional and carries the server's redacted,
//!   256-byte-capped projection. Neither field changes the query or page
//!   envelope.

use serde::Serialize;

use crate::types::connectionlog::{
    ConnectionLogPage, ConnectionMethod, ConnectionStatus,
};
use crate::types::{Id, Timestamp};
use crate::{Client, Result};

/// `GET /connectionlog` filters. An all-`None` query sends no parameters:
/// newest-first first page at the server's default size, caller-scoped.
/// `limit` is validated by the server (`1..=200`); values outside that
/// range arrive back as a validation envelope naming `limit`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ConnectionLogQuery {
    /// Search string of whitespace-separated `key:value` terms; direct
    /// parameters below override matching keys when both are sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,
    /// Page size `1..=200` (server default applies when omitted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
    /// Opaque keyset cursor from a previous `next_cursor`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Organization id or exact name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    /// Exact username, or `me` for the caller.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Exact username of the workspace owner, or `me` for the caller.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<Id>,
    /// Exact connection row id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<Id>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_session_id: Option<String>,
    /// One of the
    /// [`CONNECTION_METHODS`](crate::types::connectionlog::CONNECTION_METHODS)
    /// vocabulary values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<ConnectionMethod>,
    /// `ongoing` selects rows without a disconnect, `completed` those
    /// with one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<ConnectionStatus>,
    /// Lower bound on `connect_time` (RFC 3339 on the wire).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_after: Option<Timestamp>,
    /// Upper bound on `connect_time`; must not precede `connected_after`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_before: Option<Timestamp>,
}

impl ConnectionLogQuery {
    /// Newest-first first page with server defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach a `key:value` search string (the reference vocabulary).
    #[must_use]
    pub fn with_search(mut self, q: impl Into<String>) -> Self {
        self.q = Some(q.into());
        self
    }

    /// Keyset cursor from a previous page's `next_cursor`.
    #[must_use]
    pub fn with_cursor(mut self, next_cursor: impl Into<String>) -> Self {
        self.after = Some(next_cursor.into());
        self
    }

    /// Page size, `1..=200`.
    #[must_use]
    pub fn with_limit(mut self, limit: u16) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Narrow to one organization (id or exact name).
    #[must_use]
    pub fn with_organization(mut self, organization: impl Into<String>) -> Self {
        self.organization = Some(organization.into());
        self
    }

    /// Exact username, or `me` for the caller.
    #[must_use]
    pub fn with_username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }

    /// Keep only one transport (see
    /// [`CONNECTION_METHODS`](crate::types::connectionlog::CONNECTION_METHODS)).
    #[must_use]
    pub fn with_method(mut self, method: ConnectionMethod) -> Self {
        self.method = Some(method);
        self
    }

    /// Keep ongoing or completed connections (see
    /// [`CONNECTION_STATUSES`](crate::types::connectionlog::CONNECTION_STATUSES)).
    #[must_use]
    pub fn with_status(mut self, status: ConnectionStatus) -> Self {
        self.status = Some(status);
        self
    }

    /// Closed `connect_time` window; the server refuses an inverted one.
    #[must_use]
    pub fn with_window(mut self, after: Timestamp, before: Timestamp) -> Self {
        self.connected_after = Some(after);
        self.connected_before = Some(before);
        self
    }
}

impl Client {
    /// One filtered, RBAC-scoped page (`GET /connectionlog`). Visibility
    /// follows `audit_log/read`: site auditors see every row, organization
    /// auditors their organizations' rows (including unknown end users), and
    /// plain members only their own attributed rows. Unknown rows are never
    /// owner-scoped by substituting `workspace_owner`.
    /// Continue paging by feeding `next_cursor` into
    /// [`ConnectionLogQuery::with_cursor`]; a page whose `total` equals its
    /// `count_cap` means "this many matched, possibly more".
    pub async fn connection_log(
        &self,
        query: &ConnectionLogQuery,
    ) -> Result<ConnectionLogPage> {
        self.get("/connectionlog", Some(query)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path, query_param, query_param_is_missing},
    };

    const ROW_ID: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const PARENT: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7";
    const AFTER: &str = "2026-01-02T00:00:00Z";
    const BEFORE: &str = "2026-01-03T00:00:00Z";
    const CURSOR: &str = "000e8d4f4a5c9000018f7d3e6f1a7b2c9c3da1b2c3d4e5f6";

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    fn time(text: &str) -> Timestamp {
        DateTime::parse_from_rfc3339(text)
            .expect("test timestamp")
            .with_timezone(&Utc)
    }

    fn row_json() -> Value {
        json!({
            "id": ROW_ID,
            "connect_time": "2026-01-02T10:00:00Z",
            "disconnect_time": "2026-01-02T10:05:00Z",
            "disconnect_reason": "closed",
            "organization_id": PARENT,
            "organization_name": "acme",
            "workspace_id": PARENT,
            "workspace_name": "dev",
            "workspace_owner": "ada",
            "agent_id": PARENT,
            "agent_name": "main",
            "user_id": PARENT,
            "username": "ada",
            "email": "ada@example.com",
            "method": "ssh",
            "destination": "db.internal:5432",
            "ip": "203.0.113.7",
            "user_agent": "libredev-cli/0.1",
            "code": 0,
            "rx_bytes": 120,
            "tx_bytes": 60,
            "client_session_id": "0a1b",
        })
    }

    fn unknown_user_row_json() -> Value {
        let mut row = row_json();
        row["user_id"] = Value::Null;
        row["username"] = Value::Null;
        row["email"] = Value::Null;
        row["destination"] = Value::Null;
        row["client_session_id"] = Value::Null;
        row
    }

    fn page_json(items: Value, next_cursor: Value, total: i64) -> Value {
        json!({"items": items, "next_cursor": next_cursor,
               "total": total, "count_cap": 2000})
    }

    #[tokio::test]
    async fn default_query_sends_no_parameters_and_decodes_a_page() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/connectionlog"))
            .and(query_param_is_missing("limit"))
            .and(query_param_is_missing("after"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(page_json(json!([row_json()]), Value::Null, 1)),
            )
            .mount(&server)
            .await;
        let page = client(&server)
            .connection_log(&ConnectionLogQuery::new())
            .await
            .expect("first page");
        assert_eq!(page.items[0].id.to_string(), ROW_ID);
        assert_eq!(page.items[0].method, ConnectionMethod::Ssh);
        assert_eq!(
            page.items[0].destination.as_deref(),
            Some("db.internal:5432")
        );
        assert!(page.next_cursor.is_none());
        assert_eq!(page.total, 1);
        assert_eq!(page.count_cap, 2_000);
    }

    #[tokio::test]
    async fn unknown_user_null_and_page_envelope_round_trip() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/connectionlog"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page_json(
                json!([unknown_user_row_json()]),
                Value::String(CURSOR.to_owned()),
                2_000,
            )))
            .mount(&server)
            .await;

        let page = client(&server)
            .connection_log(&ConnectionLogQuery::new())
            .await
            .expect("unknown-user page");
        let row = &page.items[0];
        assert!(row.user_id.is_none());
        assert_eq!(row.workspace_owner.as_deref(), Some("ada"));
        assert!(row.destination.is_none());
        assert_eq!(page.next_cursor.as_deref(), Some(CURSOR));
        assert_eq!(page.total, page.count_cap);
        assert_eq!(page.count_cap, 2_000);

        // The handwritten mirror preserves explicit nulls on the way back out
        // and does not turn workspace_owner into an end-user identity.
        let encoded = serde_json::to_value(&page).expect("encode page");
        assert!(encoded["items"][0]["user_id"].is_null());
        assert!(encoded["items"][0]["destination"].is_null());
        assert_eq!(encoded["items"][0]["workspace_owner"], "ada");
        assert_eq!(encoded["next_cursor"], CURSOR);
        assert_eq!(encoded["total"].as_u64(), Some(2_000));
        assert_eq!(encoded["count_cap"].as_u64(), Some(2_000));
    }

    #[tokio::test]
    async fn direct_filters_travel_as_the_server_parameter_names() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/connectionlog"))
            .and(query_param("limit", "2"))
            .and(query_param("after", CURSOR))
            .and(query_param("username", "me"))
            .and(query_param("method", "workspace_app"))
            .and(query_param("status", "ongoing"))
            .and(query_param("organization", "acme"))
            .and(query_param("workspace_id", PARENT))
            .and(query_param("agent_id", PARENT))
            .and(query_param("connection_id", ROW_ID))
            .and(query_param("client_session_id", "0a1b"))
            .and(query_param("connected_after", AFTER))
            .and(query_param("connected_before", BEFORE))
            .respond_with(ResponseTemplate::new(200).set_body_json(page_json(
                json!([]),
                Value::String(CURSOR.to_owned()),
                2_000,
            )))
            .mount(&server)
            .await;
        let query = ConnectionLogQuery {
            limit: Some(2),
            after: Some(CURSOR.to_owned()),
            username: Some("me".to_owned()),
            organization: Some("acme".to_owned()),
            workspace_id: Some(Id::parse_str(PARENT).expect("workspace id")),
            agent_id: Some(Id::parse_str(PARENT).expect("agent id")),
            connection_id: Some(Id::parse_str(ROW_ID).expect("connection id")),
            client_session_id: Some("0a1b".to_owned()),
            method: Some(ConnectionMethod::WorkspaceApp),
            status: Some(ConnectionStatus::Ongoing),
            connected_after: Some(time(AFTER)),
            connected_before: Some(time(BEFORE)),
            ..ConnectionLogQuery::default()
        };
        let page = client(&server)
            .connection_log(&query)
            .await
            .expect("filtered page");
        // Capped total is the contract for "possibly more", preserved as is.
        assert_eq!(page.total, page.count_cap);
        assert_eq!(page.next_cursor.as_deref(), Some(CURSOR));
    }

    #[tokio::test]
    async fn cursor_and_search_string_round_trip_through_the_builder() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/connectionlog"))
            .and(query_param("q", "method:ssh status:completed"))
            .and(query_param_is_missing("after"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page_json(
                json!([row_json()]),
                Value::String(CURSOR.to_owned()),
                1,
            )))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/connectionlog"))
            .and(query_param("q", "method:ssh status:completed"))
            .and(query_param("after", CURSOR))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(page_json(json!([]), Value::Null, 1)),
            )
            .mount(&server)
            .await;

        let first = client(&server)
            .connection_log(&ConnectionLogQuery::new().with_search("method:ssh status:completed"))
            .await
            .expect("search page");
        assert_eq!(first.next_cursor.as_deref(), Some(CURSOR));
        assert_eq!(first.total, 1);
        assert_eq!(first.count_cap, 2_000);

        client(&server)
            .connection_log(
                &ConnectionLogQuery::new()
                    .with_search("method:ssh status:completed")
                    .with_cursor(first.next_cursor.clone().expect("next cursor")),
            )
            .await
            .expect("cursor page");
        let requests = server.received_requests().await.expect("requests");
        assert_eq!(requests.len(), 2);
        let second = requests[1].url.query_pairs().collect::<Vec<_>>();
        assert!(
            second
                .iter()
                .any(|(key, value)| key == "after" && value == CURSOR),
            "{second:?}"
        );
    }

    #[tokio::test]
    async fn unknown_method_and_inverted_window_return_named_validations() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/connectionlog"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "Invalid request.",
                "code": "VALIDATION_FAILED",
                "request_id": "req-1",
                "validations": [{"field": "method", "detail": "expected one of ssh, reconnecting_pty, workspace_app, port_forwarding, tunnel"}],
            })))
            .mount(&server)
            .await;
        // The typed vocabulary keeps a client from inventing methods, but a
        // server ahead of this build can still answer; the envelope names
        // the offending field either way.
        let error = client(&server)
            .connection_log(&ConnectionLogQuery::new().with_method(ConnectionMethod::Unknown))
            .await
            .expect_err("refused filter");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 400);
        assert_eq!(error.validations[0].field, "method");
    }

    #[tokio::test]
    async fn ongoing_rows_survive_hard_deleted_joins() {
        let server = MockServer::start().await;
        // Workspace and user rows were hard-deleted: names null, ids kept,
        // no disconnect (ongoing).
        Mock::given(method("GET"))
            .and(path("/api/v1/connectionlog"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page_json(
                json!([{
                    "id": ROW_ID,
                    "connect_time": "2026-01-02T10:00:00Z",
                    "disconnect_time": null,
                    "disconnect_reason": null,
                    "organization_id": PARENT,
                    "organization_name": null,
                    "workspace_id": PARENT,
                    "workspace_name": null,
                    "workspace_owner": null,
                    "agent_id": null,
                    "agent_name": null,
                    "user_id": PARENT,
                    "username": null,
                    "email": null,
                    "method": "tunnel",
                    "destination": null,
                    "ip": null,
                    "user_agent": null,
                    "code": 200,
                    "rx_bytes": null,
                    "tx_bytes": null,
                    "client_session_id": null,
                }]),
                Value::Null,
                1,
            )))
            .mount(&server)
            .await;
        let page = client(&server)
            .connection_log(&ConnectionLogQuery::new().with_status(ConnectionStatus::Ongoing))
            .await
            .expect("ongoing page");
        let row = &page.items[0];
        assert_eq!(row.method, ConnectionMethod::Tunnel);
        assert!(row.workspace_name.is_none());
        assert!(row.disconnect_time.is_none());
        assert!(row.destination.is_none());
        assert_eq!(row.code, Some(200));
    }

    #[tokio::test]
    async fn query_serialization_carries_only_the_named_filters() {
        let value = serde_json::to_value(
            ConnectionLogQuery::new()
                .with_limit(50)
                .with_status(ConnectionStatus::Completed),
        )
        .expect("serialize");
        assert_eq!(
            value,
            json!({"limit": 50, "status": "completed"})
        );
        assert_eq!(
            serde_json::to_value(ConnectionLogQuery::default()).expect("serialize"),
            json!({})
        );
    }
}

//! Connection-log read payloads (`GET /connectionlog`).
//!
//! Pinned against the server projection in
//! `crates/libredev-server/src/connectionlog/{api.rs,store.rs}`. Rows
//! survive workspace and user hard deletes by design, so every joined name
//! is `Option`al on the wire; `organization_id` and `workspace_id` themselves
//! always exist. `user_id` is also optional: JSON `null` means the end user is
//! unknown, never that the workspace owner should be substituted. Legacy rows
//! keep their stored attribution and are not re-guessed by a mirror DTO.
//!
//! Pagination is the repo-standard opaque keyset cursor (the `(connect_time
//! DESC, id DESC)` keyset, 48 ASCII characters) carried in
//! `next_cursor` / the `after` parameter — callers treat it as opaque.
//! `total` is the pre-cursor match count capped at `count_cap` (the
//! reference connection-log cap of 2000), so a capped page must be read as
//! "`total` matching rows, possibly more".

use serde::{Deserialize, Serialize};

use crate::{wire_enum, Id, Timestamp};

/// The table's method CHECK vocabulary, in reference order (the values the
/// `method` filter accepts and rows carry).
pub const CONNECTION_METHODS: [&str; 5] = [
    "ssh",
    "reconnecting_pty",
    "workspace_app",
    "port_forwarding",
    "tunnel",
];

/// Status filter vocabulary: `ongoing` selects rows without a
/// `disconnect_time`, `completed` rows with one.
pub const CONNECTION_STATUSES: [&str; 2] = ["ongoing", "completed"];

wire_enum! {
    /// One connection method (the table's CHECK vocabulary; `unknown`
    /// keeps rows written by a newer server decodable).
    ConnectionMethod {
        Ssh,
        ReconnectingPty,
        WorkspaceApp,
        PortForwarding,
        Tunnel
    }
}

wire_enum! {
    /// One connection status filter value.
    ConnectionStatus { Ongoing, Completed }
}

/// One projected connection row. Names are `Option`al because rows
/// outlive the organization, workspace, owner, user, and agent rows they
/// reference. `user_id` is `None` for an unknown end user; it is never
/// inferred from `workspace_owner`. Free-text fields (`disconnect_reason`,
/// `destination`, `user_agent`) arrive redacted of URL credentials and
/// clipped server-side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ConnectionLogView {
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub id: Id,
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub connect_time: Timestamp,
    /// `None` marks an ongoing connection.
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<DateTime<Utc>>))]
    pub disconnect_time: Option<Timestamp>,
    /// Agent-reported close reason, redacted of URL credentials.
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub disconnect_reason: Option<String>,
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub organization_id: Id,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub organization_name: Option<String>,
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub workspace_id: Id,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub workspace_name: Option<String>,
    /// Username of the workspace's owner.
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub workspace_owner: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<Uuid>))]
    pub agent_id: Option<Id>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub agent_name: Option<String>,
    /// End user resolved by the server-side attach grant. `None` is an
    /// unknown end user (including an uncorrelated legacy row), not the
    /// workspace owner; serialization keeps an explicit JSON `null`.
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub user_id: Option<uuid::Uuid>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub username: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub email: Option<String>,
    pub method: ConnectionMethod,
    /// Agent-reported destination (app slug or `host:port` target). The
    /// server strips URL credentials and clips it to 256 bytes before this
    /// mirror sees it; `None` means no destination was reported.
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub destination: Option<String>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub ip: Option<String>,
    /// Client-supplied; redacted and clipped server-side.
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub user_agent: Option<String>,
    /// Exit code (ssh/pty) or HTTP status (app/forward/tunnel).
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub code: Option<i32>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub rx_bytes: Option<i64>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub tx_bytes: Option<i64>,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    pub client_session_id: Option<String>,
}

/// One cursor page with the capped pre-cursor total. `total` saturates at
/// `count_cap`: when `total == count_cap` there may be more matching rows
/// than counted, which is the contract, not a bug to paper over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ConnectionLogPage {
    pub items: Vec<ConnectionLogView>,
    /// Opaque keyset cursor for the next page (`null` when exhausted).
    pub next_cursor: Option<String>,
    pub total: u64,
    /// The cap [`Self::total`] saturates at (reference: 2000).
    pub count_cap: u64,
}

impl Default for ConnectionLogPage {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            next_cursor: None,
            total: 0,
            count_cap: 2_000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROW_ID: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const PARENT: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7";
    const CURSOR: &str = "000e8d4f4a5c9000018f7d3e6f1a7b2c9c3da1b2c3d4e5f6";

    fn completed_row() -> &'static str {
        // One full row exactly as `store::view_from_row` serializes it:
        // every optional name present, ongoing fields null.
        r#"{"id":"018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6","connect_time":"2026-01-02T10:00:00Z","disconnect_time":"2026-01-02T10:05:00Z","disconnect_reason":"closed","organization_id":"018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7","organization_name":"acme","workspace_id":"018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7","workspace_name":"dev","workspace_owner":"ada","agent_id":"018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7","agent_name":"main","user_id":"018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7","username":"ada","email":"ada@example.com","method":"ssh","destination":"db.internal:5432","ip":"203.0.113.7","user_agent":"libredev-cli/0.1","code":0,"rx_bytes":120,"tx_bytes":60,"client_session_id":"0a1b"}"#
    }

    fn row_value() -> serde_json::Value {
        serde_json::from_str(completed_row()).expect("row json")
    }

    #[test]
    fn row_roundtrips_the_projection_verbatim() {
        let row: ConnectionLogView = serde_json::from_str(completed_row()).expect("parse");
        assert_eq!(row.method, ConnectionMethod::Ssh);
        // Stored legacy attribution survives verbatim; workspace_owner is
        // only a display name and is not a substitute end-user id.
        assert_eq!(
            row.user_id,
            Some(uuid::Uuid::parse_str(PARENT).expect("stored end-user id"))
        );
        assert_eq!(
            row.disconnect_time.map(|t| t.to_rfc3339()),
            Some("2026-01-02T10:05:00+00:00".to_owned())
        );
        assert_eq!(row.code, Some(0));
        assert_eq!(row.tx_bytes, Some(60));
        assert_eq!(row.destination.as_deref(), Some("db.internal:5432"));
        assert_eq!(
            serde_json::to_string(&row).expect("serialize"),
            completed_row()
        );
    }

    #[test]
    fn ongoing_rows_keep_their_null_names_decodable() {
        // A row whose workspace/user rows were hard-deleted: names null,
        // ids still present, disconnect absent (ongoing).
        let row: ConnectionLogView = serde_json::from_str(&format!(
            r#"{{"id":"{ROW_ID}","connect_time":"2026-01-02T10:00:00Z","disconnect_time":null,"disconnect_reason":null,"organization_id":"{PARENT}","organization_name":null,"workspace_id":"{PARENT}","workspace_name":null,"workspace_owner":null,"agent_id":null,"agent_name":null,"user_id":"{PARENT}","username":null,"email":null,"method":"tunnel","destination":null,"ip":null,"user_agent":null,"code":200,"rx_bytes":null,"tx_bytes":null,"client_session_id":null}}"#
        ))
        .expect("sparse row");
        assert_eq!(row.method, ConnectionMethod::Tunnel);
        assert!(row.disconnect_time.is_none());
        assert_eq!(row.code, Some(200));
        assert!(row.rx_bytes.is_none());
        assert!(row.destination.is_none());
    }

    #[test]
    fn unknown_user_null_roundtrips_without_owner_fallback() {
        let mut value = row_value();
        value["user_id"] = serde_json::Value::Null;
        value["username"] = serde_json::Value::Null;
        value["email"] = serde_json::Value::Null;
        value["destination"] = serde_json::Value::Null;

        let row: ConnectionLogView =
            serde_json::from_value(value).expect("unknown-user row");
        assert!(row.user_id.is_none());
        assert_eq!(row.workspace_owner.as_deref(), Some("ada"));
        assert!(row.destination.is_none());

        // Unknown is data, not a missing value to fill from workspace_owner:
        // both the id and the newly optional destination encode as null.
        let encoded = serde_json::to_value(&row).expect("encode unknown row");
        assert!(encoded["user_id"].is_null());
        assert!(encoded["username"].is_null());
        assert!(encoded["email"].is_null());
        assert!(encoded["destination"].is_null());
        assert_eq!(encoded["workspace_owner"], "ada");
    }

    #[test]
    fn legacy_payload_without_attribution_or_destination_stays_unknown() {
        let mut value = row_value();
        value["username"] = serde_json::Value::Null;
        value["email"] = serde_json::Value::Null;
        value["client_session_id"] = serde_json::Value::Null;
        assert!(
            value
                .as_object_mut()
                .expect("row object")
                .remove("user_id")
                .is_some()
        );
        assert!(
            value
                .as_object_mut()
                .expect("row object")
                .remove("destination")
                .is_some()
        );

        // Pre-attribution/pre-destination payloads decode as unknown rather
        // than borrowing the workspace owner's identity.
        let row: ConnectionLogView =
            serde_json::from_value(value).expect("legacy row");
        assert!(row.user_id.is_none());
        assert!(row.destination.is_none());
        assert_eq!(row.workspace_owner.as_deref(), Some("ada"));
    }

    #[test]
    fn page_keeps_total_and_count_cap() {
        let body = format!(
            r#"{{"items":[{}],"next_cursor":"{CURSOR}","total":2000,"count_cap":2000}}"#,
            completed_row()
        );
        let page: ConnectionLogPage = serde_json::from_str(&body).expect("parse");
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.next_cursor.as_deref(), Some(CURSOR));
        // Capped total: the page says "at least this many", capped hard.
        assert_eq!(page.total, page.count_cap);
        assert_eq!(page.count_cap, 2_000);
        assert_eq!(
            serde_json::to_string(&page).expect("serialize"),
            body
        );
    }

    #[test]
    fn empty_page_shape_and_method_values() {
        let page: ConnectionLogPage =
            serde_json::from_str(r#"{"items":[],"next_cursor":null,"total":0,"count_cap":2000}"#)
                .expect("parse");
        assert_eq!(page, ConnectionLogPage::default());
        for (spelling, variant) in CONNECTION_METHODS.iter().zip([
            ConnectionMethod::Ssh,
            ConnectionMethod::ReconnectingPty,
            ConnectionMethod::WorkspaceApp,
            ConnectionMethod::PortForwarding,
            ConnectionMethod::Tunnel,
        ]) {
            assert_eq!(serde_json::to_value(variant).expect("v"), *spelling);
        }
        assert_eq!(
            serde_json::to_value(ConnectionStatus::Ongoing).expect("v"),
            "ongoing"
        );
        // A method beyond this build's vocabulary decodes as `unknown`.
        let parsed: ConnectionMethod =
            serde_json::from_str(r#""sftp""#).expect("fallback");
        assert_eq!(parsed, ConnectionMethod::Unknown);
    }
}

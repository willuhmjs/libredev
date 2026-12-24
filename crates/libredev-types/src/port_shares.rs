//! Workspace port-share payloads (spec 09 "Port sharing").
//!
//! Server source of truth: `crates/libredev-server/src/apps/{mod,handlers,store}.rs`
//! (`GET|POST /workspaces/{workspace_id}/port-shares`,
//! `DELETE /workspaces/{workspace_id}/port-shares/{agent_name}/{port}`).
//!
//! Wire-shape warning, pinned deliberately: the server's view struct
//! (`store::PortShareView`) is `#[serde(rename_all = "camelCase")]`, and the
//! pg contract test `tests/apps_crud_pg.rs` (`port_share_crud_and_foreign_agent_guard`)
//! pins the camelCase keys (`shareLevel`, and by extension `workspaceId` and
//! `agentName`). This DTO mirrors that *current* wire contract verbatim; it is
//! a known deviation from the spec 16 snake_case rule. Renaming to snake_case
//! requires a separately reviewed atomic contract migration across server,
//! SDK, dashboard, and OpenAPI surface — never a silent client-side rename.
//!
//! The POST request body is the opposite spelling: the server decodes it with
//! `#[serde(deny_unknown_fields)]` snake_case (`handlers::PortShareBody`), so
//! [`PortShareRequest`] stays snake_case and emits only the four accepted
//! keys. Server-side gates the client cannot bypass: `port` must be
//! `9..=65_535` (0-8 are reserved service ports), `share_level` must be a
//! delegable level — `owner` and unknown values are rejected because a share
//! only delegates access the caller already holds — and the level must not
//! exceed the workspace template's `max_port_sharing_level` cap. `protocol`
//! is optional and currently validated as `http` or `https` (the default is
//! `http`); the listening-ports scanner surface is a different, TCP-only
//! contract and shares no DTO with this one.

use serde::{Deserialize, Serialize};

use crate::apps::AppSharingLevel;

/// One port share as the port-share routes answer it, in all three shapes:
/// the `GET` list element, the `POST` `201` body, and the `DELETE` body (the
/// revoked row). Field spelling is camelCase on the wire, mirroring
/// `store::PortShareView`; see the module doc for why that is intentional.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct PortShare {
    /// Workspace the port is shared from.
    pub workspace_id: uuid::Uuid,
    /// Agent within the workspace whose port is shared.
    pub agent_name: String,
    /// Shared TCP port (`9..=65_535`).
    pub port: i32,
    /// Who may open the port's app route. The tolerant `Unknown` fallback
    /// keeps old SDKs decoding levels newer than this build.
    pub share_level: AppSharingLevel,
    /// Share protocol as stored; the server currently only admits `http` and
    /// `https` through the POST route, so treat any other value as data from
    /// a newer or differently configured build rather than offering it.
    pub protocol: String,
}

impl PortShare {
    /// Whether this share delegates its level to an audience beyond the
    /// workspace owner (the levels the POST route admits). `owner` and
    /// unknown-valued rows are answers from storage, not writable choices.
    #[must_use]
    pub fn is_delegable(&self) -> bool {
        matches!(
            self.share_level,
            AppSharingLevel::Authenticated
                | AppSharingLevel::Organization
                | AppSharingLevel::Public
        )
    }
}

/// Body of `POST /workspaces/{workspace_id}/port-shares` — an insert-or-
/// replace over the `(workspace_id, agent_name, port)` triple, answered with
/// `201 Created` and the fresh [`PortShare`] view.
///
/// Snake_case with exactly these keys: the server decoder uses
/// `deny_unknown_fields`, so extra keys are a hard `400`, not an ignore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PortShareRequest {
    /// Agent of the shared port; the server rejects names that do not belong
    /// to the workspace with a field validation error.
    pub agent_name: String,
    /// Port to share; the server rejects `0..=8` and `> 65_535`.
    pub port: i32,
    /// Audience for the port route. The server rejects `owner` (a share only
    /// delegates access the caller already controls) and levels beyond the
    /// template's maximum port sharing level.
    pub share_level: AppSharingLevel,
    /// `http` or `https`; omitted means the server stores `http`. Omitted
    /// keys are skipped on serialization so the default path never sends an
    /// explicit null (which `deny_unknown_fields` + `Option` would reject).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, from_str, to_value};

    /// The exact creation answer `tests/apps_crud_pg.rs` pins (camelCase
    /// keys, default `http` protocol). If this literal stops parsing into
    /// `PortShare`, the dashboard and SDK views built on it are stale.
    const PINNED_VIEW: &str = r#"{
        "workspaceId": "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6",
        "agentName": "main",
        "port": 5500,
        "shareLevel": "authenticated",
        "protocol": "http"
    }"#;

    #[test]
    fn view_decodes_the_pinned_camel_case_wire_shape() {
        let workspace_id =
            uuid::Uuid::parse_str("018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6").expect("workspace id");
        let share: PortShare = from_str(PINNED_VIEW).expect("pinned wire shape parses");
        assert_eq!(share.workspace_id, workspace_id);
        assert_eq!(share.agent_name, "main");
        assert_eq!(share.port, 5500);
        assert_eq!(share.share_level, AppSharingLevel::Authenticated);
        assert_eq!(share.protocol, "http");
        assert!(share.is_delegable());
    }

    #[test]
    fn view_serializes_back_to_exactly_the_pinned_keys() {
        let value = to_value(from_str::<PortShare>(PINNED_VIEW).expect("parse")).expect("serialize");
        assert_eq!(
            value,
            json!({
                "workspaceId": "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6",
                "agentName": "main",
                "port": 5500,
                "shareLevel": "authenticated",
                "protocol": "http",
            }),
            "the camelCase contract is preserved verbatim, not normalized"
        );
    }

    #[test]
    fn unknown_levels_and_legacy_owner_rows_decode_instead_of_failing() {
        let unknown: PortShare =
            from_str(&PINNED_VIEW.replace("authenticated", "quantum"))
                .expect("tolerant fallback");
        assert_eq!(unknown.share_level, AppSharingLevel::Unknown);
        assert!(!unknown.is_delegable());
        let owner: PortShare = from_str(&PINNED_VIEW.replace("authenticated", "owner"))
            .expect("owner is decodable storage data");
        assert_eq!(owner.share_level, AppSharingLevel::Owner);
        assert!(
            !owner.is_delegable(),
            "owner is never a delegable POST choice"
        );
    }

    #[test]
    fn request_is_snake_case_and_omits_absent_protocol() {
        let body = PortShareRequest {
            agent_name: "main".to_owned(),
            port: 5500,
            share_level: AppSharingLevel::Public,
            protocol: None,
        };
        assert_eq!(
            to_value(&body).expect("serialize"),
            json!({ "agent_name": "main", "port": 5500, "share_level": "public" }),
            "deny_unknown_fields on the server forbids extra or camelCase keys"
        );
        let with_protocol = PortShareRequest {
            protocol: Some("https".to_owned()),
            ..body
        };
        assert_eq!(
            to_value(&with_protocol).expect("serialize")["protocol"],
            json!("https")
        );
    }
}

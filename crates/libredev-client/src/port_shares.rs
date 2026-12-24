//! Typed client for workspace port shares (spec 09 "Port sharing").
//!
//! Mirrors the server routes mounted in `crates/libredev-server/src/apps/mod.rs`:
//!
//! * `GET    /workspaces/{workspace_id}/port-shares` — the workspace's
//!   current shares (workspace `read`).
//! * `POST   /workspaces/{workspace_id}/port-shares` — insert-or-replace one
//!   share over `(agent_name, port)` (workspace `update`); answers `201`
//!   with the stored row. The mutation is POST, not PUT — do not "fix" it.
//! * `DELETE /workspaces/{workspace_id}/port-shares/{agent_name}/{port}` —
//!   revoke one share (workspace `update`); answers with the revoked row or
//!   `404` when no such share exists.
//!
//! The view wire shape is camelCase (`shareLevel`, `workspaceId`,
//! `agentName`) exactly as `store::PortShareView` emits and
//! `tests/apps_crud_pg.rs` pins; see [`crate::types::port_shares`] for why
//! this lane preserves rather than normalizes it. Server gates worth knowing
//! before calling: ports `0..=8` and `> 65_535` are rejected, `share_level`
//! `owner` is rejected (shares only delegate access the caller already
//! controls), levels beyond the template's maximum port sharing level are
//! rejected, `protocol` must be `http` or `https` (absent means `http`), and
//! an `agent_name` outside the workspace is a validation error.

use crate::types::Id;
use crate::{Client, Result};

/// The shared DTOs live in `libredev-types` (single wire definition for
/// every consumer); this lane re-exports them beside its methods.
pub use crate::types::{PortShare, PortShareRequest};

impl Client {
    /// List the workspace's port shares
    /// (`GET /workspaces/{workspace_id}/port-shares`), ordered by agent name
    /// and port. An unshared workspace is the empty list. Requires workspace
    /// `read`; unseen or unauthorized workspaces answer `404`/`403`.
    pub async fn list_port_shares(&self, workspace_id: Id) -> Result<Vec<PortShare>> {
        self.get(
            &format!("/workspaces/{workspace_id}/port-shares"),
            None::<serde_json::Value>,
        )
        .await
    }

    /// Create or replace one port share
    /// (`POST /workspaces/{workspace_id}/port-shares`) and return the stored
    /// row. Re-posting the same `(agent_name, port)` triple replaces its
    /// level/protocol, so this doubles as the "change level" call. The
    /// server validates port range, delegable level, template cap, agent
    /// membership, and `http`/`https` protocol before writing.
    pub async fn upsert_port_share(
        &self,
        workspace_id: Id,
        request: &PortShareRequest,
    ) -> Result<PortShare> {
        self.post(
            &format!("/workspaces/{workspace_id}/port-shares"),
            request,
        )
        .await
    }

    /// Revoke one port share
    /// (`DELETE /workspaces/{workspace_id}/port-shares/{agent_name}/{port}`)
    /// and return the revoked row. A share that does not exist (or was
    /// already revoked by a racing caller) answers `404` as an API error.
    pub async fn delete_port_share(
        &self,
        workspace_id: Id,
        agent_name: &str,
        port: i32,
    ) -> Result<PortShare> {
        self.json(
            reqwest::Method::DELETE,
            format!(
                "/workspaces/{workspace_id}/port-shares/{}/{}",
                encode_path_segment(agent_name),
                port
            ),
            None::<serde_json::Value>,
            None,
        )
        .await
    }
}

fn encode_path_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(char::from(*byte));
            }
            other => {
                let _ = std::fmt::Write::write_fmt(&mut encoded, format_args!("%{other:02X}"));
            }
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::AppSharingLevel;
    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    const WORKSPACE: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    fn workspace_id() -> Id {
        Id::parse_str(WORKSPACE).expect("workspace id parses")
    }

    /// The pinned camelCase creation answer from `tests/apps_crud_pg.rs`.
    fn pinned_view() -> Value {
        json!({
            "workspaceId": WORKSPACE,
            "agentName": "main",
            "port": 5500,
            "shareLevel": "authenticated",
            "protocol": "http",
        })
    }

    #[tokio::test]
    async fn list_hits_the_exact_route_and_decodes_camel_case_rows() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/workspaces/{WORKSPACE}/port-shares")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([pinned_view()])))
            .mount(&server)
            .await;

        let shares = client(&server)
            .list_port_shares(workspace_id())
            .await
            .expect("list succeeds");
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].share_level, AppSharingLevel::Authenticated);
        assert_eq!(shares[0].protocol, "http");
        assert_eq!(shares[0].agent_name, "main");
    }

    #[tokio::test]
    async fn upsert_posts_the_exact_route_and_snake_case_body_and_decodes_201() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/workspaces/{WORKSPACE}/port-shares")))
            .respond_with(move |request: &wiremock::Request| {
                let body: Value = serde_json::from_slice(&request.body).expect("json body");
                assert_eq!(
                    body,
                    json!({ "agent_name": "main", "port": 5500, "share_level": "authenticated" }),
                    "the server decoder is deny_unknown_fields snake_case"
                );
                ResponseTemplate::new(201).set_body_json(pinned_view())
            })
            .mount(&server)
            .await;

        let share = client(&server)
            .upsert_port_share(
                workspace_id(),
                &PortShareRequest {
                    agent_name: "main".to_owned(),
                    port: 5500,
                    share_level: AppSharingLevel::Authenticated,
                    protocol: None,
                },
            )
            .await
            .expect("201 answer decodes");
        assert_eq!(share.share_level, AppSharingLevel::Authenticated);
    }

    #[tokio::test]
    async fn upsert_sends_protocol_only_when_set() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/workspaces/{WORKSPACE}/port-shares")))
            .respond_with(move |request: &wiremock::Request| {
                let body: Value = serde_json::from_slice(&request.body).expect("json body");
                assert_eq!(body["protocol"], json!("https"));
                ResponseTemplate::new(201).set_body_json(json!({
                    "workspaceId": WORKSPACE,
                    "agentName": "main",
                    "port": 5500,
                    "shareLevel": "public",
                    "protocol": "https",
                }))
            })
            .mount(&server)
            .await;

        let share = client(&server)
            .upsert_port_share(
                workspace_id(),
                &PortShareRequest {
                    agent_name: "main".to_owned(),
                    port: 5500,
                    share_level: AppSharingLevel::Public,
                    protocol: Some("https".to_owned()),
                },
            )
            .await
            .expect("replaced share decodes");
        assert_eq!(share.protocol, "https");
    }

    #[tokio::test]
    async fn delete_hits_the_exact_route_and_decodes_the_revoked_row() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path(format!(
                "/api/v1/workspaces/{WORKSPACE}/port-shares/main/5500"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(pinned_view()))
            .mount(&server)
            .await;

        let revoked = client(&server)
            .delete_port_share(workspace_id(), "main", 5500)
            .await
            .expect("revoked row decodes");
        assert_eq!(revoked.port, 5500);
    }

    #[tokio::test]
    async fn delete_encodes_reserved_agent_name_characters() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path(format!(
                "/api/v1/workspaces/{WORKSPACE}/port-shares/main%2Fdev/9"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "workspaceId": WORKSPACE,
                "agentName": "main/dev",
                "port": 9,
                "shareLevel": "organization",
                "protocol": "http",
            })))
            .mount(&server)
            .await;

        let revoked = client(&server)
            .delete_port_share(workspace_id(), "main/dev", 9)
            .await
            .expect("boundary port decodes");
        assert_eq!(revoked.port, 9);
    }

    #[tokio::test]
    async fn missing_and_rejected_writes_surface_as_api_errors() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path(format!(
                "/api/v1/workspaces/{WORKSPACE}/port-shares/main/65535"
            )))
            .respond_with(
                ResponseTemplate::new(404).set_body_json(json!({
                    "message": "Resource not found or you do not have access to this resource",
                    "code": "NOT_FOUND",
                    "request_id": "req-1",
                })),
            )
            .mount(&server)
            .await;

        let error = client(&server)
            .delete_port_share(workspace_id(), "main", 65_535)
            .await
            .expect_err("404 is an API error");
        match error {
            crate::Error::Api { status, error } => {
                assert_eq!(status, 404);
                assert_eq!(error.code, crate::ErrorCode::NotFound);
            }
            other => panic!("expected a decoded API envelope, got {other:?}"),
        }

        let rejection = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/workspaces/{WORKSPACE}/port-shares")))
            .respond_with(
                ResponseTemplate::new(400).set_body_json(json!({
                    "message": "share_level must be one of authenticated, organization, or public.",
                    "code": "VALIDATION_FAILED",
                    "request_id": "req-2",
                    "validations": [{ "field": "share_level", "detail": "owner is not delegable" }],
                })),
            )
            .mount(&rejection)
            .await;

        let error = client(&rejection)
            .upsert_port_share(
                workspace_id(),
                &PortShareRequest {
                    agent_name: "main".to_owned(),
                    port: 5503,
                    share_level: AppSharingLevel::Owner,
                    protocol: None,
                },
            )
            .await
            .expect_err("the server rejects owner-level shares");
        match error {
            crate::Error::Api { status, error } => {
                assert_eq!(status, 400);
                assert_eq!(error.validations[0].field, "share_level");
            }
            other => panic!("expected a decoded API envelope, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn cross_org_and_unauthorized_reads_decode_as_api_errors() {
        // The server answers unseen or foreign-organization workspaces with
        // the existence-neutral 404 and unauthorized same-org callers with
        // 403; the client must surface both as decoded envelopes rather
        // than as empty lists or transport errors.
        for (status, code) in [(403u16, "FORBIDDEN"), (404u16, "NOT_FOUND")] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(format!("/api/v1/workspaces/{WORKSPACE}/port-shares")))
                .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                    "message": if status == 404 {
                        "Resource not found or you do not have access to this resource"
                    } else {
                        "You do not have permission to perform this action"
                    },
                    "code": code,
                    "request_id": "req-rbac",
                })))
                .mount(&server)
                .await;

            let error = client(&server)
                .list_port_shares(workspace_id())
                .await
                .expect_err("denials are API errors, never empty lists");
            match error {
                crate::Error::Api { status: got, error } => {
                    assert_eq!(got, status);
                    let expected = if status == 404 {
                        crate::ErrorCode::NotFound
                    } else {
                        crate::ErrorCode::Forbidden
                    };
                    assert_eq!(error.code, expected);
                }
                other => panic!("expected a decoded API envelope, got {other:?}"),
            }
        }
    }

    #[test]
    fn path_segment_encoding_leaves_agent_name_safe_characters() {
        assert_eq!(encode_path_segment("main-1_2~3"), "main-1_2~3");
        assert_eq!(encode_path_segment("a/b c?d"), "a%2Fb%20c%3Fd");
    }
}

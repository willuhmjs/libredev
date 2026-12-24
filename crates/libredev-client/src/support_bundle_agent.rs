//! Raw-byte agent runtime-debug-log reads for support-bundle tooling.
//!
//! Companion SDK to the server's `agents/debug_proxy.rs` route (see
//! `reports/support-bundle-agent-diagnostics.md`): a support bundle must
//! capture what the agent's own runtime logger saw, and the only honest
//! remote path to it is the workspace-read-authorized server proxy — the
//! agent's local API socket never leaves the workspace.
//!
//! * `GET /agents/{agent_id}/debug/logs?after=<RFC 3339>` — raw
//!   `text/plain; charset=utf-8` bytes with no JSON envelope, exactly as
//!   the agent produced them. [`Client::agent_debug_logs`] hands the bytes
//!   back untouched (bundles apply their own redaction before persisting)
//!   plus the stream's completeness verdict.
//! * Completeness rides the `X-LibreDev-Logs-Truncated: true|false`
//!   header on every success. A missing or unparseable value is reported
//!   as truncated: when the out-of-band signal is absent the only honest
//!   claim is "may be incomplete".
//! * Nothing is ever fabricated: older agents without the local route,
//!   unwired deployments, and offline agents all answer `503 UNAVAILABLE`
//!   (decoded as [`crate::Error::Api`]), and an invalid `after` cursor is
//!   the validation `400` — callers record a collection issue instead of
//!   writing an empty log file.

use crate::types::Id;
use crate::{Client, Result};

/// Header carrying stream completeness. Wire-mirrors the server's
/// `agents::debug_proxy::LOGS_TRUNCATED_HEADER` (and the agent's own
/// local-API header); HTTP names are case-insensitive, the lowercase
/// static form is the canonical one on the wire.
pub const LOGS_TRUNCATED_HEADER: &str = "x-libredev-logs-truncated";

/// One runtime debug-log capture: the bytes exactly as served and whether
/// they are known-complete.
#[derive(Clone)]
pub struct AgentDebugLogs {
    /// Raw log bytes, byte-for-byte as served (never re-encoded). May
    /// contain anything the agent logged — treat as sensitive.
    pub bytes: Vec<u8>,
    /// `false` only when the upstream explicitly answered complete.
    /// A cut, an absent header, or an unparseable header all read
    /// `true`.
    pub truncated: bool,
}

impl std::fmt::Debug for AgentDebugLogs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Log bodies can carry secrets; Debug shows size, never content.
        formatter
            .debug_struct("AgentDebugLogs")
            .field("bytes", &self.bytes.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}

impl AgentDebugLogs {
    /// Whether the capture carries no bytes at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The capture size in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
}

impl Client {
    /// Read one agent's runtime debug logs
    /// (`GET /agents/{agent_id}/debug/logs`). Requires workspace `read`;
    /// unseen or foreign agents answer `404`, grant-less callers `403`,
    /// agents that cannot be asked (older builds, unwired deployments,
    /// offline agents) answer `503 UNAVAILABLE` — all decoded as
    /// [`crate::Error::Api`], none as an empty success. `after` is an
    /// optional RFC 3339 cursor; malformed cursors are the server's
    /// validation `400`, sent verbatim so the server's error naming is
    /// what callers surface.
    pub async fn agent_debug_logs(
        &self,
        agent_id: Id,
        after: Option<&str>,
    ) -> Result<AgentDebugLogs> {
        let query = after.map(|after| serde_json::json!({ "after": after }));
        let response = self
            .send(
                reqwest::Method::GET,
                &format!("/agents/{agent_id}/debug/logs"),
                query,
                None,
            )
            .await?;
        // Only an explicit `false` claims completeness; anything else —
        // including a header some intermediary mangled — says "may be
        // incomplete", matching the server's posture for its own upstream.
        let truncated = response
            .headers()
            .get(LOGS_TRUNCATED_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(|value| !value.eq_ignore_ascii_case("false"))
            .unwrap_or(true);
        Ok(AgentDebugLogs {
            bytes: response.bytes().await?.to_vec(),
            truncated,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path, query_param},
    };

    const AGENT: Id = Id::from_u128(0x0189_0a5c_45d7_7e89_8f3a_bcf4_c924_f303);

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    #[tokio::test]
    async fn log_bytes_survive_the_stack_byte_for_byte() {
        // Rotated-log ordering plus arbitrary UTF-8 and control bytes:
        // the typed method must hand back exactly what was served.
        let raw = "=== rotation 2026-12-22T09:00:00Z ===\nold line\twith tab\n=== rotation active ===\nnew line é中\n".as_bytes().to_vec();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/agents/{AGENT}/debug/logs")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/plain; charset=utf-8")
                    .insert_header(LOGS_TRUNCATED_HEADER, "false")
                    .set_body_bytes(raw.clone()),
            )
            .mount(&server)
            .await;
        let logs = client(&server)
            .agent_debug_logs(AGENT, None)
            .await
            .expect("logs");
        assert_eq!(logs.bytes, raw);
        assert_eq!(logs.len(), raw.len());
        assert!(!logs.is_empty());
        assert!(!logs.truncated, "an explicit false header means complete");
    }

    #[tokio::test]
    async fn the_cursor_rides_the_query_and_absence_sends_none() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/agents/{AGENT}/debug/logs")))
            .and(query_param("after", "2026-12-23T10:15:30Z"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(LOGS_TRUNCATED_HEADER, "true")
                    .set_body_bytes(b"tail".to_vec()),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/agents/{AGENT}/debug/logs")))
            .and(|request: &wiremock::Request| {
                !request.url.query().unwrap_or_default().contains("after")
            })
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(LOGS_TRUNCATED_HEADER, "false")
                    .set_body_bytes(b"full".to_vec()),
            )
            .mount(&server)
            .await;
        let tail = client(&server)
            .agent_debug_logs(AGENT, Some("2026-12-23T10:15:30Z"))
            .await
            .expect("cursor read");
        assert_eq!(tail.bytes, b"tail");
        assert!(tail.truncated);
        let full = client(&server)
            .agent_debug_logs(AGENT, None)
            .await
            .expect("full read");
        assert_eq!(full.bytes, b"full");
    }

    #[tokio::test]
    async fn missing_or_mangled_completeness_headers_read_as_truncated() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/agents/{AGENT}/debug/logs")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"no header".to_vec()))
            .mount(&server)
            .await;
        let absent = client(&server)
            .agent_debug_logs(AGENT, None)
            .await
            .expect("header-free answer");
        assert!(
            absent.truncated,
            "an absent header cannot claim completeness"
        );
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/agents/{AGENT}/debug/logs")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(LOGS_TRUNCATED_HEADER, "yes-please")
                    .set_body_bytes(b"mangled".to_vec()),
            )
            .mount(&server)
            .await;
        let mangled = client(&server)
            .agent_debug_logs(AGENT, None)
            .await
            .expect("mangled header");
        assert!(
            mangled.truncated,
            "a non-boolean header cannot claim completeness"
        );
        // The header is case-insensitive on the wire: the canonical
        // mixed-case spelling must still be honoured as complete.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/agents/{AGENT}/debug/logs")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("X-LibreDev-Logs-Truncated", "false")
                    .set_body_bytes(b"mixed".to_vec()),
            )
            .mount(&server)
            .await;
        let mixed = client(&server)
            .agent_debug_logs(AGENT, None)
            .await
            .expect("mixed-case header");
        assert!(!mixed.truncated);
    }

    #[tokio::test]
    async fn unavailable_agents_decode_as_api_errors_never_empty_success() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/agents/{AGENT}/debug/logs")))
            .respond_with(ResponseTemplate::new(503).set_body_json(json!({
                "message": "Agent runtime logs are unavailable: the agent is not reachable.",
                "code": "UNAVAILABLE",
                "request_id": "req-1",
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .agent_debug_logs(AGENT, None)
            .await
            .expect_err("unreachable agent must not read as an empty log");
        let Error::Api { status, error } = error else {
            panic!("expected the decoded envelope, got {error:?}");
        };
        assert_eq!(status, 503);
        assert_eq!(error.code, crate::ErrorCode::Unavailable);
    }

    #[tokio::test]
    async fn bad_cursors_and_denials_decode_the_envelope() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/agents/{AGENT}/debug/logs")))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "Invalid log cursor.",
                "code": "VALIDATION_FAILED",
                "request_id": "req-2",
                "validations": {"after": "expected an RFC 3339 timestamp"},
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .agent_debug_logs(AGENT, Some("yesterday"))
            .await
            .expect_err("invalid cursor");
        let Error::Api { status, error } = error else {
            panic!("expected the decoded envelope, got {error:?}");
        };
        assert_eq!(status, 400);
        assert_eq!(error.code, crate::ErrorCode::ValidationFailed);
    }

    #[tokio::test]
    async fn debug_output_never_echoes_log_content_or_token() {
        let logs = AgentDebugLogs {
            bytes: b"secret token ldv_ag_superprivate".to_vec(),
            truncated: false,
        };
        let rendered = format!("{logs:?}");
        assert!(rendered.contains("bytes"), "{rendered}");
        assert!(!rendered.contains("ldv_ag_superprivate"), "{rendered}");
    }
}

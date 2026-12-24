//! Typed client for agent resource-usage reads (0056 resource-sample lane).
//!
//! Mirrors the server's EXISTING agent-detail route, mounted in
//! `crates/libredev-server/src/agents/detail.rs`:
//!
//! * `GET /agents/{agent_id}` — the agent's full projection; this lane
//!   consumes only its additive `resource_stats` field (current sample +
//!   bounded recent history from `agent_resource_samples`). There is
//!   deliberately **no dedicated resource-stats route**: reads ride the
//!   detail path, so workspace `read` RBAC and the existence-hiding 404 are
//!   the same gate that already governs the agent itself.
//!
//! Wire posture to know before calling:
//! - `resource_stats` is projected ONLY by this route. Sibling surfaces
//!   (e.g. `GET /builds/{build_id}/resources`) omit the key entirely, so
//!   decoding one with this slice would yield `None` — use the agent id,
//!   not a build fan-out.
//! - `None` from [`Client::get_agent_resource_stats`] means the server
//!   predates the projection (older payload without the key). It does NOT
//!   mean "no samples": a current server always projects the field, and
//!   "no samples yet" arrives as `Some(AgentResourceStats { current:
//!   None, .. })` — an honest no-data, never fabricated zeros.
//! - Denials never decode as empty: unknown/foreign agents answer `404`,
//!   grant-less callers `403`, both surfaced as [`crate::Error::Api`].

use crate::types::Id;
use crate::{Client, Result};

/// The shared DTOs live in `libredev-types` (single wire definition for
/// every consumer); this lane re-exports them beside its methods.
pub use crate::types::{AgentResourceSample, AgentResourceStats, AgentResourceUsage};

/// Decode slice of `GET /agents/{agent_id}`: only the additive projection
/// this lane owns, so the (large and evolving) rest of the agent payload
/// cannot break these reads.
#[derive(serde::Deserialize)]
struct AgentDetailResourceSlice {
    #[serde(default)]
    resource_stats: Option<AgentResourceStats>,
}

impl Client {
    /// Read one agent's current and recent CPU/memory samples
    /// (`GET /agents/{agent_id}`, field `resource_stats`). Requires
    /// workspace `read`; unseen or foreign agents answer `404`, grant-less
    /// callers `403`, both as decoded API errors. `Ok(None)` on servers
    /// older than the projection; `Ok(Some(stats))` with `current: None`
    /// is the server's honest "no samples inside the retention window".
    pub async fn get_agent_resource_stats(
        &self,
        agent_id: Id,
    ) -> Result<Option<AgentResourceStats>> {
        let slice: AgentDetailResourceSlice = self
            .get(
                &format!("/agents/{agent_id}"),
                None::<serde_json::Value>,
            )
            .await?;
        Ok(slice.resource_stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    const AGENT: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    fn agent_id() -> Id {
        Id::parse_str(AGENT).expect("agent id parses")
    }

    fn projected_detail(resource_stats: Value) -> Value {
        json!({
            "id": AGENT,
            "name": "dev",
            "resource_stats": resource_stats,
        })
    }

    fn stats_payload() -> Value {
        json!({
            "current": {
                "cpu_percent": 12.5,
                "memory_bytes": 1073741824,
                "collected_at": "2026-01-01T00:01:00Z",
                "age_seconds": 7,
            },
            "recent": [
                {
                    "collected_at": "2026-01-01T00:01:00Z",
                    "cpu_percent": 12.5,
                    "memory_bytes": 1073741824,
                },
                {
                    "collected_at": "2026-01-01T00:00:00Z",
                    "cpu_percent": 30.0,
                    "memory_bytes": 1082130432,
                },
            ],
            "retention_secs": 86400,
        })
    }

    #[tokio::test]
    async fn read_hits_the_agent_detail_route_and_decodes_the_projection() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/agents/{AGENT}")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(projected_detail(stats_payload())),
            )
            .mount(&server)
            .await;

        let stats = client(&server)
            .get_agent_resource_stats(agent_id())
            .await
            .expect("read succeeds")
            .expect("projection present");
        let current = stats.current.expect("current sample");
        assert_eq!(current.cpu_percent, 12.5);
        assert_eq!(current.memory_bytes, 1_073_741_824);
        assert_eq!(current.age_seconds, 7);
        assert_eq!(stats.recent.len(), 2);
        assert_eq!(stats.recent[0].cpu_percent, 12.5, "newest first");
        assert_eq!(stats.retention_secs, 86_400);
    }

    #[tokio::test]
    async fn no_samples_is_some_stats_with_no_current_not_an_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/agents/{AGENT}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(projected_detail(json!({
                "current": null,
                "recent": [],
                "retention_secs": 86400,
            }))))
            .mount(&server)
            .await;

        let stats = client(&server)
            .get_agent_resource_stats(agent_id())
            .await
            .expect("read succeeds")
            .expect("current servers always project the field");
        assert!(stats.current.is_none(), "no data stays no data");
        assert!(stats.recent.is_empty());
    }

    #[tokio::test]
    async fn an_older_server_without_the_field_reads_as_none() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/agents/{AGENT}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": AGENT,
                "name": "dev",
            })))
            .mount(&server)
            .await;

        let stats = client(&server)
            .get_agent_resource_stats(agent_id())
            .await
            .expect("older payloads still decode");
        assert!(stats.is_none(), "absence means the server predates it");
    }

    #[tokio::test]
    async fn denials_decode_as_api_errors_never_as_no_data() {
        for (status, code) in [(403u16, "FORBIDDEN"), (404u16, "NOT_FOUND")] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(format!("/api/v1/agents/{AGENT}")))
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
                .get_agent_resource_stats(agent_id())
                .await
                .expect_err("denials are API errors, never a quiet no-data");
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
}

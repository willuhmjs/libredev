//! Deployment statistics, SSH discovery, effective static experiments, and the
//! deployment-read mesh-coordinator debug snapshot.

use serde::{Deserialize, Serialize};

use crate::endpoints::ListQuery;
use crate::types::deployment::{
    CoordinatorDebugSnapshot, DeploymentStats, SshConfigResponse,
};
use crate::types::LocalBuildInfo;
use crate::{Client, Result};

/// Effective state of the closed LibreDev-owned static experiment catalog.
///
/// This is a deployment snapshot, not a user-scoped experiment or a Coder
/// Agents experiment. Unknown keys are refused rather than silently ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExperimentState {
    /// Whether fleet build updates are enabled on the serving replica.
    pub fleet_build_updates: bool,
    /// Whether fleet notifications are enabled on the serving replica.
    pub fleet_notifications: bool,
}

impl Default for ExperimentState {
    fn default() -> Self {
        Self {
            fleet_build_updates: true,
            fleet_notifications: true,
        }
    }
}

/// Descriptive alias for callers that prefer a deployment-qualified name.
pub type DeploymentExperiments = ExperimentState;

/// The existing build-info payload plus its effective experiment snapshot.
/// The original fields remain available through [`Self::build`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildInfoWithExperiments {
    #[serde(flatten)]
    pub build: LocalBuildInfo,
    pub experiments: ExperimentState,
}

impl Client {
    /// Authorization-scoped deployment statistics (`GET /deployment/stats`).
    /// Missing telemetry is represented by null fields and degradation
    /// metadata rather than synthetic zeroes.
    pub async fn deployment_stats(&self) -> Result<DeploymentStats> {
        self.get("/deployment/stats", None::<ListQuery>).await
    }

    /// Server-driven SSH hostname and option settings
    /// (`GET /deployment/ssh`). Clients must validate and filter the returned
    /// options before writing a local SSH configuration.
    pub async fn deployment_ssh_config(&self) -> Result<SshConfigResponse> {
        self.get("/deployment/ssh", None::<ListQuery>).await
    }

    /// Alias using the reference SDK's operation name.
    pub async fn ssh_configuration(&self) -> Result<SshConfigResponse> {
        self.deployment_ssh_config().await
    }

    /// Read build identity and effective static experiments together from the
    /// existing `GET /buildinfo` endpoint. No experiment route is required.
    pub async fn build_info_with_experiments(&self) -> Result<BuildInfoWithExperiments> {
        self.get("/buildinfo", None::<ListQuery>).await
    }

    /// Read only the effective closed experiment snapshot from the serving
    /// replica. Missing or malformed state is an error, never a synthetic
    /// default that could make a disabled deployment look enabled.
    pub async fn deployment_experiments(&self) -> Result<ExperimentState> {
        Ok(self.build_info_with_experiments().await?.experiments)
    }

    /// Read the deployment administrator's sanitized live mesh-coordinator
    /// snapshot (`GET /debug/coordinator`). Disabled and unwired coordinators
    /// remain `503 UNAVAILABLE`; an available empty mesh decodes as empty
    /// `nodes` and `tunnels` collections.
    pub async fn coordinator_debug_snapshot(&self) -> Result<CoordinatorDebugSnapshot> {
        self.get("/debug/coordinator", None::<ListQuery>).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn build_info_json(experiments: serde_json::Value) -> serde_json::Value {
        json!({
            "version": "0.1.0",
            "commit": null,
            "build_time": null,
            "dirty": false,
            "target_os": "linux",
            "target_arch": "x86_64",
            "agent_api_version": "1",
            "provisioner_api_version": "1",
            "external_url": "https://libredev.example/",
            "experiments": experiments,
        })
    }

    fn coordinator_wire() -> serde_json::Value {
        json!({
            "nodes": [
                {
                    "node_id": "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7",
                    "status": "live",
                    "endpoints": ["127.0.0.1:51820", "https://mesh.example:443"]
                },
                {
                    "node_id": "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f8",
                    "status": "lost",
                    "endpoints": ["[redacted]"]
                }
            ],
            "tunnels": [{
                "source_node_id": "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7",
                "destination_node_id": "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f8"
            }]
        })
    }

    #[test]
    fn experiment_state_defaults_preserve_current_behavior() {
        let state = ExperimentState::default();
        assert!(state.fleet_build_updates);
        assert!(state.fleet_notifications);
    }

    #[test]
    fn additive_build_info_decodes_typed_effective_state() {
        let decoded: BuildInfoWithExperiments = serde_json::from_value(build_info_json(json!({
            "fleet_build_updates": false,
            "fleet_notifications": true,
        })))
        .expect("build info with experiments");
        assert!(!decoded.experiments.fleet_build_updates);
        assert!(decoded.experiments.fleet_notifications);
        assert_eq!(decoded.build.version, "0.1.0");
    }

    #[test]
    fn unknown_experiment_keys_are_refused() {
        let error = serde_json::from_value::<ExperimentState>(json!({
            "fleet_build_updates": true,
            "fleet_notifications": true,
            "coder_agents": true,
        }))
        .expect_err("Coder-only or unknown keys must not enter the closed catalog");
        assert!(error.to_string().contains("unknown field"));
    }

    #[tokio::test]
    async fn sdk_method_reads_the_existing_build_info_route() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/buildinfo"))
            .respond_with(ResponseTemplate::new(200).set_body_json(build_info_json(json!({
                "fleet_build_updates": false,
                "fleet_notifications": true,
            }))))
            .mount(&server)
            .await;
        let state = Client::new(server.uri(), "test-token")
            .deployment_experiments()
            .await
            .expect("typed experiment state");
        assert!(!state.fleet_build_updates);
        assert!(state.fleet_notifications);
    }

    #[tokio::test]
    async fn sdk_method_reads_the_coordinator_debug_wire_contract() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/debug/coordinator"))
            .respond_with(ResponseTemplate::new(200).set_body_json(coordinator_wire()))
            .expect(1)
            .mount(&server)
            .await;

        let snapshot = Client::new(server.uri(), "test-token")
            .coordinator_debug_snapshot()
            .await
            .expect("typed coordinator snapshot");
        assert_eq!(snapshot.nodes.len(), 2);
        assert_eq!(
            snapshot.nodes[0].status,
            crate::types::deployment::CoordinatorNodeStatus::Live
        );
        assert_eq!(
            snapshot.nodes[1].status,
            crate::types::deployment::CoordinatorNodeStatus::Lost
        );
        assert_eq!(snapshot.tunnels.len(), 1);
        let requests = server.received_requests().await.expect("requests");
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method.as_str(), "GET");
    }

    #[tokio::test]
    async fn sdk_method_preserves_coordinator_unavailable_envelopes() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/debug/coordinator"))
            .respond_with(ResponseTemplate::new(503).set_body_json(json!({
                "message": "Mesh coordinator is unavailable.",
                "detail": "the mesh coordinator is not connected",
                "code": "UNAVAILABLE",
                "request_id": "request-1"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let error = Client::new(server.uri(), "test-token")
            .coordinator_debug_snapshot()
            .await
            .expect_err("unavailable must not decode as an empty mesh");
        let crate::Error::Api { status, error } = error else {
            panic!("expected an API error envelope");
        };
        assert_eq!(status, 503);
        assert_eq!(error.code, crate::ErrorCode::Unavailable);
    }

    #[test]
    fn coordinator_debug_output_never_renders_endpoint_values() {
        let snapshot: CoordinatorDebugSnapshot = serde_json::from_value(json!({
            "nodes": [{
                "node_id": "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7",
                "status": "live",
                "endpoints": ["https://user:CANARY_CREDENTIAL@mesh.example/CANARY_PATH?token=CANARY_TOKEN"]
            }],
            "tunnels": []
        }))
        .expect("closed coordinator DTO");

        let rendered = format!("{snapshot:?}");
        assert!(!rendered.contains("CANARY"), "{rendered}");
        assert!(!rendered.contains("mesh.example"), "{rendered}");
        assert!(rendered.contains("endpoints: 1"), "{rendered}");
    }

    #[test]
    fn coordinator_wire_rejects_unexpected_credential_fields() {
        for field in [
            "session_nonce",
            "node_pub",
            "resume_token",
            "token",
            "credentials",
        ] {
            let mut wire = coordinator_wire();
            wire["nodes"][0][field] = json!("CANARY_CREDENTIAL_FIELD");
            let error = serde_json::from_value::<CoordinatorDebugSnapshot>(wire)
                .expect_err("nonce, key material, tokens, and credentials are outside the DTO");
            assert!(
                error.to_string().contains("unknown field"),
                "field {field} must be rejected"
            );
        }
    }
}

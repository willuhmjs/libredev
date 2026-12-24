//! Typed client for the autostart parameter-mismatch preflight read.
//!
//! One lane-owned module (no `endpoints.rs` edits) for the LibreDev-owned
//! `GET /workspaces/{id}/autostart-preflight` route mounted by
//! `crates/libredev-server/src/workspaces/autostart_preflight.rs`. The
//! response DTO lives in `libredev-types` (single wire definition shared
//! with the server and the frontend); this module only exposes the typed
//! call beside its re-exports.
//!
//! What the answer means (server contract, mirrored here):
//!
//! * `applicable: false` — the workspace is not on the implemented
//!   `automatic_updates = always` path. Those policies autostart on the
//!   pinned version, so no version/parameter evaluation is performed and
//!   every evaluation field keeps its empty default. No other update mode
//!   is inferred and none (e.g. a `require_active_version` mode) exists.
//! * `applicable: true` with `parameter_mismatch: true` — the parameters
//!   the next autostart carries would fail the target version's schema
//!   exactly as the enqueue-time enforcement refuses them, so autostarts
//!   will keep failing until an authorized manual update re-collects the
//!   values. `missing_parameters` names the required fields; `diagnostics`
//!   carries field/message pairs only — parameter values never cross this
//!   surface, sensitive or otherwise.
//! * Access rides the workspace read: the `read` token scope, workspace
//!   `read` RBAC, and the credential's resource ceiling. Invisible
//!   workspaces answer `404`, never an existence-disclosing `403`.

use crate::types;
use crate::{Client, Result};

/// The shared DTOs live in `libredev-types` (single wire definition for
/// every consumer); this lane re-exports them beside its method.
pub use crate::types::{AutostartPreflight, AutostartPreflightDiagnostic};

impl Client {
    /// Predict the next autostart through
    /// `GET /workspaces/{id}/autostart-preflight`: the version the shared
    /// selection policy resolves, whether it differs from the latest
    /// build (`outdated`), and whether the carried parameter set would
    /// fail the target version's evaluation (`parameter_mismatch` plus
    /// `missing_parameters`/`diagnostics`). A version the policy cannot
    /// resolve arrives as `target_version_id: null` with `blocked_reason`
    /// naming the server's refusal. The read is side-effect free: it never
    /// enqueues a build or changes any policy.
    pub async fn autostart_preflight(&self, workspace_id: types::Id) -> Result<AutostartPreflight> {
        self.get(
            &format!("/workspaces/{workspace_id}/autostart-preflight"),
            None::<serde_json::Value>,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    const WORKSPACE: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const V1: &str = "218f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const V2: &str = "318f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const BUILD: &str = "418f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";

    #[tokio::test]
    async fn mismatch_answer_decodes_with_missing_parameters_and_diagnostics() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/workspaces/{WORKSPACE}/autostart-preflight"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "workspace_id": WORKSPACE,
                "automatic_updates": "always",
                "lock_updates": false,
                "applicable": true,
                "latest_build_id": BUILD,
                "latest_version_id": V1,
                "target_version_id": V2,
                "template_active_version_id": V2,
                "outdated": true,
                "parameter_mismatch": true,
                "missing_parameters": ["subnet"],
                "diagnostics": [
                    {"field": "subnet", "message": "is required with the current values"}
                ],
            })))
            .expect(1)
            .mount(&server)
            .await;
        let preflight = Client::new(server.uri(), "test-token")
            .autostart_preflight(types::Id::parse_str(WORKSPACE).expect("workspace id"))
            .await
            .expect("preflight should decode");
        assert!(preflight.applicable && preflight.outdated && preflight.parameter_mismatch);
        assert_eq!(preflight.target_version_id.map(|id| id.to_string()).as_deref(), Some(V2));
        assert_eq!(preflight.missing_parameters, ["subnet"]);
        assert_eq!(preflight.diagnostics[0].field, "subnet");
        assert_eq!(preflight.blocked_reason, None);
    }

    #[tokio::test]
    async fn unevaluated_policy_and_blocked_reason_use_wire_defaults() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/workspaces/{WORKSPACE}/autostart-preflight"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "workspace_id": WORKSPACE,
                "automatic_updates": "never",
                "lock_updates": false,
                "applicable": false,
                "outdated": false,
                "parameter_mismatch": false,
            })))
            .expect(1)
            .mount(&server)
            .await;
        let preflight = Client::new(server.uri(), "test-token")
            .autostart_preflight(types::Id::parse_str(WORKSPACE).expect("workspace id"))
            .await
            .expect("unevaluated answers 200 with defaults");
        assert!(!preflight.applicable);
        assert_eq!(preflight.automatic_updates, types::AutomaticUpdates::Never);
        assert!(preflight.target_version_id.is_none());
        assert!(preflight.missing_parameters.is_empty() && preflight.diagnostics.is_empty());

        let blocked = json!({
            "workspace_id": WORKSPACE,
            "automatic_updates": "always",
            "lock_updates": false,
            "applicable": true,
            "outdated": false,
            "parameter_mismatch": false,
            "blocked_reason": "Workspace has no pinned version and its template has no active version.",
        });
        assert!(
            serde_json::from_value::<AutostartPreflight>(blocked)
                .expect("blocked decodes")
                .blocked_reason
                .is_some()
        );
    }
}

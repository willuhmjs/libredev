//! Typed client for the organization workspace-sharing policy.
//!
//! One lane-owned module so `endpoints.rs` stays untouched. The settings
//! view and request DTOs live in `libredev-types::sharing_policy`; this
//! module owns the route wiring for `GET`/`PATCH
//! /organizations/{organization}/settings/workspace-sharing` (the
//! organization is addressed by id or exact name, like the organization
//! CRUD lane).
//!
//! The PATCH accepts the canonical `shareable_workspace_owners` mode and,
//! for older automation, the deprecated `sharing_disabled` boolean
//! (`true` → `none`, `false` → `everyone`). The mode wins when both keys
//! are sent; a body with neither — or an unrecognized mode string — is a
//! validation envelope on field `shareable_workspace_owners`. Use
//! [`UpdateWorkspaceSharingSettingsRequest::from_mode`] /
//! [`from_legacy_disabled`] to build bodies that always carry exactly one
//! spelling, and [`UpdateWorkspaceSharingSettingsRequest::resolved_mode`]
//! to check the effective mode before sending.
//!
//! Switching to a stricter mode is also the emergency revocation: the
//! server strips the ACLs the new mode no longer permits inside the same
//! transaction, so a successful PATCH means the revocation is already
//! durable.

use crate::types::sharing_policy::{
    ShareableWorkspaceOwners, UpdateWorkspaceSharingSettingsRequest, WorkspaceSharingSettings,
};
use crate::{Client, Result};

impl Client {
    /// The organization's sharing mode plus the derived
    /// `sharing_disabled` flag (`GET .../settings/workspace-sharing`).
    /// Requires organization `read`; the mode string is authoritative and
    /// the flag is derived.
    pub async fn organization_workspace_sharing(
        &self,
        organization: &str,
    ) -> Result<WorkspaceSharingSettings> {
        self.get(
            &format!("/organizations/{organization}/settings/workspace-sharing"),
            None::<serde_json::Value>,
        )
        .await
    }

    /// Set the organization's sharing mode
    /// (`PATCH .../settings/workspace-sharing`). Requires organization
    /// `update` — the same permission that renames the organization. A
    /// revoking mode doubles as the emergency revocation: grants the new
    /// mode no longer permits are stripped in the same server-side
    /// transaction. Unknown request keys are refused server-side, so a
    /// typo cannot silently no-op a revocation.
    pub async fn update_organization_workspace_sharing(
        &self,
        organization: &str,
        request: &UpdateWorkspaceSharingSettingsRequest,
    ) -> Result<WorkspaceSharingSettings> {
        self.patch(
            &format!("/organizations/{organization}/settings/workspace-sharing"),
            request,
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
        matchers::{body_json, method, path},
    };

    const ORG: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    fn settings(mode: &str, disabled: bool) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({
            "sharing_disabled": disabled,
            "shareable_workspace_owners": mode,
        }))
    }

    #[tokio::test]
    async fn settings_read_decodes_the_mode_and_derived_flag() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/organizations/{ORG}/settings/workspace-sharing"
            )))
            .respond_with(settings("service_accounts", false))
            .mount(&server)
            .await;
        let settings = client(&server)
            .organization_workspace_sharing(ORG)
            .await
            .expect("settings");
        assert_eq!(
            settings.shareable_workspace_owners,
            ShareableWorkspaceOwners::ServiceAccounts
        );
        assert!(!settings.sharing_disabled);
    }

    #[tokio::test]
    async fn canonical_mode_update_sends_only_the_mode_key() {
        let server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path("/api/v1/organizations/acme/settings/workspace-sharing"))
            .and(body_json(json!({"shareable_workspace_owners": "none"})))
            .respond_with(settings("none", true))
            .mount(&server)
            .await;
        let updated = client(&server)
            .update_organization_workspace_sharing(
                "acme",
                &UpdateWorkspaceSharingSettingsRequest::from_mode(
                    ShareableWorkspaceOwners::None,
                ),
            )
            .await
            .expect("mode set");
        // Revoking mode: the derived flag flips with the mode, and the
        // revocation already happened server-side.
        assert!(updated.sharing_disabled);
        assert_eq!(
            updated.shareable_workspace_owners,
            ShareableWorkspaceOwners::None
        );
    }

    #[tokio::test]
    async fn legacy_boolean_spelling_still_works_for_older_automation() {
        let server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path(format!(
                "/api/v1/organizations/{ORG}/settings/workspace-sharing"
            )))
            .and(body_json(json!({"sharing_disabled": true})))
            .respond_with(settings("none", true))
            .mount(&server)
            .await;
        let updated = client(&server)
            .update_organization_workspace_sharing(
                ORG,
                &UpdateWorkspaceSharingSettingsRequest::from_legacy_disabled(true),
            )
            .await
            .expect("legacy mode set");
        assert_eq!(updated.shareable_workspace_owners.as_str(), "none");
        // `false` maps back to `everyone` — check the pure resolution too.
        assert_eq!(
            UpdateWorkspaceSharingSettingsRequest::from_legacy_disabled(false)
                .resolved_mode(),
            Some(ShareableWorkspaceOwners::Everyone)
        );
    }

    #[tokio::test]
    async fn mode_wins_when_a_body_carries_both_spellings() {
        let server = MockServer::start().await;
        // A hand-built both-keys body keeps both on the wire; the server
        // resolves to the explicit mode (`none`), not the boolean
        // (`false` would mean `everyone`).
        Mock::given(method("PATCH"))
            .and(path(format!(
                "/api/v1/organizations/{ORG}/settings/workspace-sharing"
            )))
            .and(body_json(
                json!({"shareable_workspace_owners": "none", "sharing_disabled": false}),
            ))
            .respond_with(settings("none", true))
            .mount(&server)
            .await;
        let updated = client(&server)
            .update_organization_workspace_sharing(
                ORG,
                &UpdateWorkspaceSharingSettingsRequest {
                    shareable_workspace_owners: Some("none".to_owned()),
                    sharing_disabled: Some(false),
                },
            )
            .await
            .expect("mode precedence honored");
        assert_eq!(
            updated.shareable_workspace_owners,
            ShareableWorkspaceOwners::None
        );
    }

    #[tokio::test]
    async fn empty_body_is_refused_on_the_mode_field() {
        let server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path(format!(
                "/api/v1/organizations/{ORG}/settings/workspace-sharing"
            )))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "Invalid request.",
                "code": "VALIDATION_FAILED",
                "request_id": "req-1",
                "validations": [{
                    "field": "shareable_workspace_owners",
                    "detail": "expected one of [none, everyone, service_accounts]"
                }],
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .update_organization_workspace_sharing(
                ORG,
                &UpdateWorkspaceSharingSettingsRequest::default(),
            )
            .await
            .expect_err("neither key is a server-side validation error");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 400);
        assert_eq!(error.validations[0].field, "shareable_workspace_owners");
        // The DTO refuses to invent such a body: the resolver reports the
        // same refusal before the request would leave the client.
        assert_eq!(
            UpdateWorkspaceSharingSettingsRequest::default().resolved_mode(),
            None
        );
    }

    #[tokio::test]
    async fn unknown_mode_from_a_newer_server_decodes_instead_of_failing() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/api/v1/organizations/{ORG}/settings/workspace-sharing"
            )))
            .respond_with(settings("org_trusted", false))
            .mount(&server)
            .await;
        let settings = client(&server)
            .organization_workspace_sharing(ORG)
            .await
            .expect("forward-compatible mode");
        assert_eq!(
            settings.shareable_workspace_owners,
            ShareableWorkspaceOwners::Unknown
        );
        // Unknown modes fail closed on grant blocking and report the
        // literal spelling.
        assert!(settings.shareable_workspace_owners.blocks_grant(true));
        assert_eq!(settings.shareable_workspace_owners.as_str(), "unknown");
    }
}

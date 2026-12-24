//! Typed client for the bulk cleanup of unused template versions.
//!
//! Mirrors the server route `POST /templates/{template_id}/versions/cleanup`
//! (`crates/libredev-server/src/templates/lifecycle.rs`). The eligibility
//! predicate is server-enforced: a version is archived only when it is
//! unarchived, is not the template's active version, and no live workspace
//! consumes it through its newest build; `failed_only` narrows the sweep to
//! versions whose import job failed. Callers cannot name versions — the
//! reply carries exactly the ids this call archived.

use crate::types::Id;
use serde::{Deserialize, Serialize};

use crate::{Client, Result};

/// Request body for the cleanup. Defaults to the full sweep
/// (`failed_only: false`); an empty struct serializes to `{ "failed_only":
/// false }`, which the server accepts (it defaults the field too).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupTemplateVersionsRequest {
    /// Restrict the sweep to versions whose import job status is `failed`.
    pub failed_only: bool,
}

/// Response of the cleanup: exactly the version ids this call archived,
/// oldest first. An idempotent replay answers an empty list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupTemplateVersionsResponse {
    pub archived_version_ids: Vec<Id>,
}

impl Client {
    /// Bulk-archive the template's unused versions
    /// (`POST /templates/{template_id}/versions/cleanup`) and return the
    /// ids this call archived. `failed_only` restricts the sweep to
    /// versions whose import job failed; the active version and every
    /// version a live workspace's newest build pins are never archived.
    /// Unknown or soft-deleted templates answer `404`.
    ///
    /// # Errors
    ///
    /// Propagates transport failures and API errors unchanged, including
    /// `401` on a bad token, `403` without `template:manage` scope or RBAC
    /// `update`, and `404` on an unseen template.
    pub async fn cleanup_template_versions(
        &self,
        template_id: Id,
        failed_only: bool,
    ) -> Result<CleanupTemplateVersionsResponse> {
        self.post(
            &format!("/templates/{template_id}/versions/cleanup"),
            &CleanupTemplateVersionsRequest { failed_only },
        )
        .await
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

    const TEMPLATE: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    #[tokio::test]
    async fn cleanup_posts_the_exact_path_and_body_and_decodes_the_reply() {
        let server = MockServer::start().await;
        let archived = Id::now_v7();
        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/templates/{TEMPLATE}/versions/cleanup"
            )))
            .respond_with(move |request: &wiremock::Request| {
                let body: Value = serde_json::from_slice(&request.body).expect("json body");
                assert_eq!(body, json!({ "failed_only": true }));
                ResponseTemplate::new(200).set_body_json(json!({
                    "archived_version_ids": [archived],
                }))
            })
            .mount(&server)
            .await;

        let response = client(&server)
            .cleanup_template_versions(
                Id::parse_str(TEMPLATE).expect("template id should parse"),
                true,
            )
            .await
            .expect("cleanup should succeed");
        assert_eq!(response.archived_version_ids, vec![archived]);
    }

    #[tokio::test]
    async fn full_sweep_serializes_failed_only_false() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/api/v1/templates/{TEMPLATE}/versions/cleanup"
            )))
            .respond_with(move |request: &wiremock::Request| {
                let body: Value = serde_json::from_slice(&request.body).expect("json body");
                assert_eq!(body, json!({ "failed_only": false }));
                ResponseTemplate::new(200).set_body_json(json!({ "archived_version_ids": [] }))
            })
            .mount(&server)
            .await;

        let response = client(&server)
            .cleanup_template_versions(
                Id::parse_str(TEMPLATE).expect("template id should parse"),
                false,
            )
            .await
            .expect("idempotent replay should succeed");
        assert!(response.archived_version_ids.is_empty());
    }
}

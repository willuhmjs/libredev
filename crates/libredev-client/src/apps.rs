//! Typed client for the workspace-app management routes.
//!
//! One lane-owned module so `endpoints.rs` stays untouched. Request and
//! response DTOs live in `libredev-types::apps` (single wire definition
//! shared with the server); this module owns the route wiring:
//!
//! - `GET /agents/{agent}/apps` answers the `{"apps": […]}` envelope
//!   (unpaginated — deliberately not the generic `Page` shape).
//! - `POST /agents/{agent}/apps` (registration, `201 App`) and
//!   `PATCH /agents/{agent}/apps/{slug}` (user-managed fields only) send
//!   the independent [`AppRegistration`] / [`AppPatch`] documents, each
//!   `deny_unknown_fields` server-side: the registration carries the
//!   agent-declared coordinates, the patch only the user-managed ones.
//! - Slugs travel percent-encoded defensively; the server rule is
//!   `[a-z0-9]([a-z0-9-]*[a-z0-9])?` at most 12 characters, violations
//!   answer a validation envelope naming `slug`.
//! - The nested-`group` tri-state is preserved by the DTO: an absent key
//!   keeps the stored group, `null` clears it, a string sets it.
//! - The healthcheck clear convention: `PATCH` with
//!   `{"healthcheck": {"url": ""}}` removes the stored probe (the empty
//!   URL is stored and the `App` view reports `healthcheck: null`).
//!
//! RBAC: reads need app `read` scope on the agent, mutations `update`;
//! a missing app answers the canonical `404` envelope and a missing
//! permission the canonical `403`, so absence and prohibition never read
//! alike.

use crate::types::apps::{App, AppList, AppPatch, AppRegistration};
use crate::{Client, Result};

pub use crate::types::apps::AppHealthcheckInput;

impl Client {
    /// Every app registered by one agent, with live status rows
    /// (`GET /agents/{agent}/apps`, `{"apps": […]}` envelope).
    pub async fn list_agent_apps(&self, agent_id: &str) -> Result<AppList> {
        self.get(
            &format!("/agents/{agent_id}/apps"),
            None::<serde_json::Value>,
        )
        .await
    }

    /// One app by slug (`GET /agents/{agent}/apps/{slug}`); `404` when
    /// the agent has no such app.
    pub async fn agent_app(&self, agent_id: &str, slug: &str) -> Result<App> {
        self.get(
            &format!("/agents/{agent_id}/apps/{}", encode_slug(slug)),
            None::<serde_json::Value>,
        )
        .await
    }

    /// Declare (or re-declare) an app on the agent
    /// (`POST /agents/{agent}/apps`, `201 App`). The slug rule and the
    /// healthcheck defaults (60000 ms interval, threshold 1) are applied
    /// server-side; an empty `healthcheck.url` registers no probe.
    pub async fn register_agent_app(
        &self,
        agent_id: &str,
        registration: &AppRegistration,
    ) -> Result<App> {
        self.post(&format!("/agents/{agent_id}/apps"), registration)
            .await
    }

    /// Patch the user-managed fields of one app
    /// (`PATCH /agents/{agent}/apps/{slug}`). Omitted slots keep their
    /// stored value; see [`AppPatch`] for the `group` tri-state and the
    /// empty-URL healthcheck clear.
    pub async fn update_agent_app(
        &self,
        agent_id: &str,
        slug: &str,
        patch: &AppPatch,
    ) -> Result<App> {
        self.patch(
            &format!("/agents/{agent_id}/apps/{}", encode_slug(slug)),
            patch,
        )
        .await
    }

    /// Remove one app registration (`DELETE /agents/{agent}/apps/{slug}`,
    /// `204`). Re-running on an already-absent slug answers `404`.
    pub async fn delete_agent_app(&self, agent_id: &str, slug: &str) -> Result<()> {
        self.unit(
            reqwest::Method::DELETE,
            format!("/agents/{agent_id}/apps/{}", encode_slug(slug)),
            None::<serde_json::Value>,
            None,
        )
        .await
    }
}

/// Percent-encode everything outside RFC 3986 unreserved characters so
/// slugs with accidental separators or non-ASCII cannot break out of
/// their path segment. Valid slugs (`[a-z0-9-]`) pass through untouched.
fn encode_slug(slug: &str) -> String {
    let mut encoded = String::with_capacity(slug.len());
    for byte in slug.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(char::from(*byte));
            }
            other => encoded.push_str(&format!("%{other:02X}")),
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AppHealth, AppOpenIn, AppSharingLevel};
    use serde_json::{json, Value};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, body_string, method, path},
    };

    const AGENT: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7";
    const TS: &str = "2026-01-02T00:00:00Z";

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    fn app_json(slug: &str) -> Value {
        json!({
            "id": "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f8",
            "slug": slug,
            "url": "http://127.0.0.1:3000",
            "external": false,
            "display_name": "Code OSS",
            "command": "code-server",
            "icon": "/icon/code.svg",
            "subdomain": false,
            "subdomain_name": null,
            "sharing_level": "owner",
            "healthcheck": {"url": "http://127.0.0.1:3000/?health", "interval_ms": 60000, "threshold": 1},
            "health": "healthy",
            "group": null,
            "hidden": false,
            "open_in": "slim_window",
            "tooltip": "",
            "statuses": [],
        })
    }

    fn respond_with(reply: Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(reply)
    }

    #[tokio::test]
    async fn list_uses_the_apps_envelope_not_a_page() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/agents/{AGENT}/apps")))
            .respond_with(respond_with(json!({"apps": [app_json("code")]})))
            .mount(&server)
            .await;
        let list = client(&server).list_agent_apps(AGENT).await.expect("apps");
        assert_eq!(list.apps.len(), 1);
        assert_eq!(list.apps[0].slug, "code");
        assert_eq!(list.apps[0].health, AppHealth::Healthy);
        assert_eq!(list.apps[0].sharing_level, AppSharingLevel::Owner);
        assert_eq!(list.apps[0].open_in, AppOpenIn::SlimWindow);
    }

    #[tokio::test]
    async fn registration_sends_exact_server_keys_and_decodes_201() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/agents/{AGENT}/apps")))
            .and(body_json(json!({
                "slug": "code",
                "display_name": "Code OSS",
                "url": "http://127.0.0.1:3000",
                "external": false,
                "subdomain": false,
                "healthcheck": {"url": "http://127.0.0.1:3000/?health"},
                "hidden": false,
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(app_json("code")))
            .mount(&server)
            .await;
        let app = client(&server)
            .register_agent_app(
                AGENT,
                &AppRegistration::new("code")
                    .with_display_name("Code OSS")
                    .with_url("http://127.0.0.1:3000")
                    .with_healthcheck(AppHealthcheckInput::new("http://127.0.0.1:3000/?health")),
            )
            .await
            .expect("201 app");
        assert_eq!(app.slug, "code");
    }

    #[tokio::test]
    async fn invalid_slug_surfaces_the_named_validation() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/api/v1/agents/{AGENT}/apps")))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "Invalid request.",
                "code": "VALIDATION_FAILED",
                "request_id": "req-1",
                "validations": [{
                    "field": "slug",
                    "detail": "slug must be lowercase kebab-case, at most 12 characters."
                }],
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .register_agent_app(AGENT, &AppRegistration::new("Code OSS!"))
            .await
            .expect_err("server refuses the slug");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 400);
        assert_eq!(error.validations[0].field, "slug");
    }

    #[tokio::test]
    async fn patch_group_keeps_clears_and_sets_in_three_wire_shapes() {
        let server = MockServer::start().await;
        // Absent key: keep.
        Mock::given(method("PATCH"))
            .and(path(format!("/api/v1/agents/{AGENT}/apps/code")))
            .and(body_json(json!({})))
            .respond_with(respond_with(app_json("code")))
            .mount(&server)
            .await;
        client(&server)
            .update_agent_app(AGENT, "code", &AppPatch::default())
            .await
            .expect("keep-group patch");
        // The same client sends `{"group": null}` when asked to clear.
        assert_eq!(
            serde_json::to_value(AppPatch::new().clear_group()).expect("clear"),
            json!({"group": null})
        );
        assert_eq!(
            serde_json::to_value(AppPatch::new().with_group(Some("IDE".to_owned())))
                .expect("set"),
            json!({"group": "IDE"})
        );
    }

    #[tokio::test]
    async fn empty_healthcheck_url_is_sent_verbatim_as_the_clear() {
        let server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path(format!("/api/v1/agents/{AGENT}/apps/code")))
            .and(body_json(json!({"healthcheck": {"url": ""}})))
            .respond_with(respond_with(json!({
                "id": "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f8",
                "slug": "code", "url": "http://127.0.0.1:3000", "external": false,
                "display_name": "code", "command": null, "icon": "", "subdomain": false,
                "subdomain_name": null, "sharing_level": "owner",
                "healthcheck": null, "health": "disabled", "group": null,
                "hidden": false, "open_in": "slim_window", "tooltip": "", "statuses": [],
            })))
            .mount(&server)
            .await;
        let app = client(&server)
            .update_agent_app(
                AGENT,
                "code",
                &AppPatch::new().with_healthcheck(AppHealthcheckInput::new("")),
            )
            .await
            .expect("healthcheck cleared");
        assert_eq!(app.healthcheck, None);
        assert_eq!(app.health, AppHealth::Disabled);
    }

    #[tokio::test]
    async fn share_level_uses_the_patch_field_name() {
        let server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path(format!("/api/v1/agents/{AGENT}/apps/code")))
            .and(body_json(json!({"share_level": "authenticated"})))
            .respond_with(respond_with(app_json("code")))
            .mount(&server)
            .await;
        client(&server)
            .update_agent_app(
                AGENT,
                "code",
                &AppPatch::new().with_share_level(AppSharingLevel::Authenticated),
            )
            .await
            .expect("sharing patch");
    }

    #[tokio::test]
    async fn get_and_delete_address_the_slug_segment() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/agents/{AGENT}/apps/code")))
            .respond_with(respond_with(app_json("code")))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!("/api/v1/agents/{AGENT}/apps/code")))
            .and(body_string(""))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let app = client(&server).agent_app(AGENT, "code").await.expect("get");
        assert_eq!(app.display_name, "Code OSS");
        client(&server)
            .delete_agent_app(AGENT, "code")
            .await
            .expect("204 delete");
    }

    #[tokio::test]
    async fn missing_app_answers_the_canonical_not_found_envelope() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path(format!("/api/v1/agents/{AGENT}/apps/gone")))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "message": "Not found.",
                "code": "NOT_FOUND",
                "request_id": "req-2",
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .delete_agent_app(AGENT, "gone")
            .await
            .expect_err("404");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 404);
        assert_eq!(error.code, crate::ErrorCode::NotFound);
    }

    #[test]
    fn slug_encoding_passes_valid_slugs_and_escapes_the_rest() {
        assert_eq!(encode_slug("code"), "code");
        assert_eq!(encode_slug("my-app-12"), "my-app-12");
        assert_eq!(encode_slug("a b"), "a%20b");
        assert_eq!(encode_slug("a/b"), "a%2Fb");
        assert_eq!(encode_slug("é"), "%C3%A9");
    }
}

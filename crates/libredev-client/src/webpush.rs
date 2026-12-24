//! Typed client for the owner-scoped Web Push surface.
//!
//! One lane-owned module so `endpoints.rs` stays untouched. The wire DTOs
//! live in `libredev-types::webpush`; this module owns the route wiring:
//!
//! - `GET /notifications/webpush` answers the public settings document —
//!   availability plus the PUBLIC VAPID key only. The private half never
//!   crosses this wire: [`WebpushPublicConfig`] has no field for it, so a
//!   rogue response body loses any smuggled key material at decode.
//! - `POST /users/{user}/webpush/subscription` stores a subscription
//!   AFTER a real test push (a dead endpoint never lands) and answers
//!   `204`. Delivery failures answer the spec 17 envelope:
//!   `VALIDATION_FAILED` with a `subscription` field error for dead
//!   endpoints, `FORBIDDEN` when the template disables push,
//!   `UNAVAILABLE` when delivery is paused or a push service is
//!   unreachable.
//! - `DELETE /users/{user}/webpush/subscription` requires a JSON body —
//!   the endpoint URL is the ownership key — and answers `204`; a foreign
//!   endpoint is indistinguishable from an unknown one (`404`), so the
//!   surface leaks no cross-user existence.
//! - `POST /users/{user}/webpush/test` dispatches a test push with no
//!   body and answers `204`.
//!
//! `{user}` resolves like the rest of the user-addressed surface (`me`,
//! id string, or username). Self-addressed writes ride the
//! `update_personal` credential scope (plus the CSRF double-submit on
//! cookie sessions, which the client core attaches); foreign-addressed
//! writes keep the generic `update` scope plus ordinary RBAC, and the
//! config read requires `read_personal`.

pub use crate::types::webpush::{
    WebpushPublicConfig, WebpushSubscriptionDelete, WebpushSubscriptionInput,
};
use crate::{Client, Result};

impl Client {
    /// Public push settings (`GET /notifications/webpush`): whether push
    /// is available and the public VAPID key a service worker needs for
    /// `PushManager.subscribe`.
    pub async fn webpush_config(&self) -> Result<WebpushPublicConfig> {
        self.get("/notifications/webpush", None::<serde_json::Value>)
            .await
    }

    /// Register one browser push subscription
    /// (`POST /users/{user}/webpush/subscription`, `204`). The server
    /// validates by actually pushing first, so a success means the
    /// endpoint accepted the test payload.
    pub async fn subscribe_webpush(
        &self,
        user: &str,
        subscription: &WebpushSubscriptionInput,
    ) -> Result<()> {
        self.post_unit(
            &format!("/users/{user}/webpush/subscription"),
            subscription,
        )
        .await
    }

    /// Remove one subscription by endpoint
    /// (`DELETE /users/{user}/webpush/subscription`, `204`). The endpoint
    /// travels as a JSON body — this DELETE is not bodyless.
    pub async fn unsubscribe_webpush(
        &self,
        user: &str,
        deletion: &WebpushSubscriptionDelete,
    ) -> Result<()> {
        self.unit(
            reqwest::Method::DELETE,
            format!("/users/{user}/webpush/subscription"),
            None::<serde_json::Value>,
            Some(
                serde_json::to_value(deletion).expect("subscription delete body serializes"),
            ),
        )
        .await
    }

    /// Dispatch a test push to every stored subscription
    /// (`POST /users/{user}/webpush/test`, no body, `204`).
    pub async fn test_webpush(&self, user: &str) -> Result<()> {
        self.unit(
            reqwest::Method::POST,
            format!("/users/{user}/webpush/test"),
            None::<serde_json::Value>,
            None,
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
        matchers::{body_json, body_string, method, path},
    };

    const ENDPOINT: &str = "https://push.example/secret-token-abc";

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    #[tokio::test]
    async fn config_exposes_only_the_public_vapid_key() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/notifications/webpush"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "enabled": true,
                "public_key": "BPub-key-material",
                "private_key": "MUST-NEVER-BE-READ",
            })))
            .mount(&server)
            .await;
        let config = client(&server)
            .webpush_config()
            .await
            .expect("public config");
        assert!(config.enabled);
        assert_eq!(config.public_key.as_deref(), Some("BPub-key-material"));
        // A rogue body cannot smuggle the private half through the type.
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("MUST-NEVER-BE-READ"), "{rendered}");
        assert!(
            !serde_json::to_string(&config)
                .expect("serialize")
                .contains("MUST-NEVER-BE-READ")
        );
    }

    #[tokio::test]
    async fn unconfigured_push_reads_disabled_without_a_key() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/notifications/webpush"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"enabled": false})))
            .mount(&server)
            .await;
        let config = client(&server).webpush_config().await.expect("disabled");
        assert!(!config.enabled);
        assert_eq!(config.public_key, None);
        assert_eq!(config.csrf_token, None);
    }

    #[tokio::test]
    async fn subscription_posts_the_canonical_keys_and_accepts_204() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/users/me/webpush/subscription"))
            .and(body_json(json!({
                "endpoint": ENDPOINT,
                "auth_key": "auth-secret",
                "p256dh_key": "p256dh-secret",
            })))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        client(&server)
            .subscribe_webpush(
                "me",
                &WebpushSubscriptionInput::new(ENDPOINT, "auth-secret", "p256dh-secret"),
            )
            .await
            .expect("204 subscription");
        // The DTO's Debug never renders endpoint or key material.
        let debug = format!(
            "{:?}",
            WebpushSubscriptionInput::new(ENDPOINT, "auth-secret", "p256dh-secret")
        );
        assert!(!debug.contains("secret"), "{debug}");
    }

    #[tokio::test]
    async fn unsubscribe_sends_the_endpoint_as_json_body() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/api/v1/users/me/webpush/subscription"))
            .and(body_json(json!({"endpoint": ENDPOINT})))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        client(&server)
            .unsubscribe_webpush("me", &WebpushSubscriptionDelete::new(ENDPOINT))
            .await
            .expect("204 removal");
    }

    #[tokio::test]
    async fn unknown_or_foreign_endpoints_answer_identical_not_found() {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/api/v1/users/ada/webpush/subscription"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "message": "Not found.",
                "code": "NOT_FOUND",
                "request_id": "req-1",
            })))
            .mount(&server)
            .await;
        // Foreign endpoints land in this exact same envelope as unknown
        // ones — no cross-user existence oracle.
        let error = client(&server)
            .unsubscribe_webpush("ada", &WebpushSubscriptionDelete::new(ENDPOINT))
            .await
            .expect_err("404");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 404);
        assert_eq!(error.code, crate::ErrorCode::NotFound);
    }

    #[tokio::test]
    async fn test_push_is_bodyless_and_answers_204() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/users/me/webpush/test"))
            .and(body_string(""))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        client(&server).test_webpush("me").await.expect("test push");
    }

    #[tokio::test]
    async fn dead_endpoints_surface_the_subscription_validation() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/users/me/webpush/subscription"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "Invalid request.",
                "code": "VALIDATION_FAILED",
                "request_id": "req-2",
                "validations": [{"field": "subscription", "detail": "the push endpoint rejected the test push"}],
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .subscribe_webpush(
                "me",
                &WebpushSubscriptionInput::new("https://push.example/dead", "a", "b"),
            )
            .await
            .expect_err("dead endpoint is refused");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 400);
        assert_eq!(error.validations[0].field, "subscription");
    }

    #[tokio::test]
    async fn paused_delivery_answers_unavailable() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/users/me/webpush/test"))
            .respond_with(ResponseTemplate::new(503).set_body_json(json!({
                "message": "Push delivery is paused.",
                "code": "UNAVAILABLE",
                "request_id": "req-3",
            })))
            .mount(&server)
            .await;
        let error = client(&server)
            .test_webpush("me")
            .await
            .expect_err("paused delivery");
        let crate::Error::Api { status, error } = error else {
            panic!("expected the decoded api envelope, got {error:?}");
        };
        assert_eq!(status, 503);
        assert_eq!(error.code, crate::ErrorCode::Unavailable);
    }
}

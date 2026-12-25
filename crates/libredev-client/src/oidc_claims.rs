//! Typed client for owner-scoped and deployment-admin OIDC claims reads.

use crate::{Client, Result, types::oidc_claims::OidcClaimsResponse};

impl Client {
    /// Return the authenticated user's merged OIDC claims
    /// (`GET /users/me/oidc-claims`). The response is the claims object
    /// itself; an account with no stored claims decodes to an empty map.
    pub async fn oidc_claims(&self) -> Result<OidcClaimsResponse> {
        self.get("/users/me/oidc-claims", None::<serde_json::Value>)
            .await
    }

    /// Return a target user's merged OIDC claims for deployment administrators
    /// (`GET /debug/users/{user}/oidc-claims`). `user` may be a user id or
    /// username. The response is the same redacted top-level claims object as
    /// [`Client::oidc_claims`], never a `{ claims }` envelope.
    pub async fn user_oidc_claims(&self, user: &str) -> Result<OidcClaimsResponse> {
        self.get(
            &format!("/debug/users/{}/oidc-claims", encode_path_segment(user)),
            None::<serde_json::Value>,
        )
        .await
    }
}

/// Keep a caller-supplied target inside one URL path segment. Valid LibreDev
/// usernames and UUIDs pass through unchanged; separators and non-ASCII input
/// cannot turn into another route.
fn encode_path_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.as_bytes() {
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
    use serde_json::{Value, json};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    #[tokio::test]
    async fn oidc_claims_decodes_the_exact_top_level_wire_object() {
        let server = MockServer::start().await;
        let wire = json!({
            "sub": "subject-1",
            "email": "ada@example.com",
            "email_verified": true,
            "groups": ["engineering", "ops"],
            "profile": {"name": "Ada", "login_count": 3},
            "optional": null
        });
        Mock::given(method("GET"))
            .and(path("/api/v1/users/me/oidc-claims"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&wire))
            .expect(1)
            .mount(&server)
            .await;

        let response = Client::new(server.uri(), "ldv_pat_test")
            .oidc_claims()
            .await
            .expect("decode OIDC claims");

        assert_eq!(Value::from(response), wire);
        assert!(
            server.received_requests().await.expect("requests")[0]
                .url
                .path()
                .ends_with("/users/me/oidc-claims")
        );
    }

    #[tokio::test]
    async fn oidc_claims_decodes_empty_object_as_no_claims() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/users/me/oidc-claims"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .expect(1)
            .mount(&server)
            .await;

        let response = Client::new(server.uri(), "ldv_pat_test")
            .oidc_claims()
            .await
            .expect("decode empty claims");
        assert!(response.claims.is_empty());
    }

    #[tokio::test]
    async fn user_oidc_claims_uses_the_debug_target_route_and_wire_object() {
        let server = MockServer::start().await;
        let target = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7";
        let wire = json!({
            "sub": "subject-2",
            "access_token": "[redacted]",
            "nested": {"groups": ["engineering"], "refresh_token": "[redacted]"}
        });
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/debug/users/{target}/oidc-claims")))
            .respond_with(ResponseTemplate::new(200).set_body_json(&wire))
            .expect(1)
            .mount(&server)
            .await;

        let response = Client::new(server.uri(), "ldv_pat_test")
            .user_oidc_claims(target)
            .await
            .expect("decode target OIDC claims");

        assert_eq!(Value::from(response), wire);
        let requests = server.received_requests().await.expect("requests");
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method.as_str(), "GET");
        assert!(
            requests[0]
                .url
                .path()
                .ends_with(&format!("/debug/users/{target}/oidc-claims"))
        );
    }

    #[tokio::test]
    async fn user_oidc_claims_preserves_the_non_oidc_error_contract() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/debug/users/password-user/oidc-claims"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "message": "OIDC claims are available only for accounts with a linked OIDC identity.",
                "code": "VALIDATION_FAILED",
                "request_id": "request-1"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let error = Client::new(server.uri(), "ldv_pat_test")
            .user_oidc_claims("password-user")
            .await
            .expect_err("non-OIDC target must fail");
        let crate::Error::Api { status, error } = error else {
            panic!("expected an API error envelope");
        };
        assert_eq!(status, 400);
        assert!(error.message.contains("linked OIDC identity"));
    }
}

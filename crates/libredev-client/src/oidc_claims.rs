//! Typed client for the owner-scoped OIDC claims read.

use crate::{Client, Result, types::oidc_claims::OidcClaimsResponse};

impl Client {
    /// Return the authenticated user's merged OIDC claims
    /// (`GET /users/me/oidc-claims`). The response is the claims object
    /// itself; an account with no stored claims decodes to an empty map.
    pub async fn oidc_claims(&self) -> Result<OidcClaimsResponse> {
        self.get("/users/me/oidc-claims", None::<serde_json::Value>)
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
}

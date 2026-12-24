//! Public first-run setup status.

use crate::{Client, Result, types::auth::SetupStatus};

impl Client {
    /// Read the non-secret first-run setup projection (`GET /auth/setup-status`).
    /// This is intentionally read-only; bootstrap authorization remains with
    /// the server and its atomic first-owner check.
    pub async fn setup_status(&self) -> Result<SetupStatus> {
        self.get("/auth/setup-status", None::<serde_json::Value>)
            .await
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use super::*;

    #[tokio::test]
    async fn setup_status_uses_the_public_route_and_exact_wire_shape() {
        let server = MockServer::start().await;
        let wire = json!({
            "has_first_user": false,
            "password_enabled": true,
            "setup_token_required": true,
        });
        Mock::given(method("GET"))
            .and(path("/api/v1/auth/setup-status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(wire.clone()))
            .mount(&server)
            .await;

        let status = Client::anonymous(server.uri())
            .setup_status()
            .await
            .expect("setup status");

        assert_eq!(serde_json::to_value(status).expect("serialize"), wire);
    }
}

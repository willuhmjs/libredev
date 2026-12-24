//! Typed client for the mounted external-agent credentials route.
//!
//! `GET /workspaces/{workspaceId}/external-agent/{agentName}/credentials`
//! answers exactly one of two wire shapes for the agent of the workspace's
//! latest build: the legacy token answer `{command, agent_token}`, or the
//! instance-identity answer `{command, identity_provider}` with the token key
//! absent entirely (never `null`). Both decode into
//! [`types::jobs::ExternalAgentCredentials`], whose `Debug` redacts `command`
//! and `agent_token`.

use crate::{Client, Result, types::Id, types::jobs::ExternalAgentCredentials};

impl Client {
    /// Install credentials for one named external agent
    /// (`GET /workspaces/{workspaceId}/external-agent/{agentName}/credentials`).
    /// Token-authenticated agents receive `agent_token`; instance-identity
    /// agents receive `identity_provider` and no token. The route answers the
    /// existence-hiding 404 for callers without workspace `connect`, so a
    /// missing row and a denied caller decode through the same error path.
    pub async fn external_agent_credentials(
        &self,
        workspace_id: Id,
        agent_name: &str,
    ) -> Result<ExternalAgentCredentials> {
        self.get(
            &format!(
                "/workspaces/{workspace_id}/external-agent/{agent_name}/credentials"
            ),
            None::<serde_json::Value>,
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

    const WORKSPACE: &str = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55";
    const TOKEN: &str = "ldv_ag_external-agent-token-marker";

    fn credentials_path() -> String {
        format!("/api/v1/workspaces/{WORKSPACE}/external-agent/metal/credentials")
    }

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "ldv_pat_test")
    }

    async fn fetch(server: &MockServer) -> ExternalAgentCredentials {
        client(server)
            .external_agent_credentials(
                Id::parse_str(WORKSPACE).expect("workspace id"),
                "metal",
            )
            .await
            .expect("credentials decode")
    }

    fn assert_single_request_to(server: &MockServer, expected: &str) {
        let received = server.received_requests().await.expect("requests");
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].url.path(), expected);
    }

    #[tokio::test]
    async fn legacy_answer_is_exactly_command_plus_agent_token() {
        let server = MockServer::start().await;
        let wire = json!({
            "command": format!("curl -fsSL https://control.example/init-script/linux/amd64 | sh -s -- --token {TOKEN}"),
            "agent_token": TOKEN,
        });
        Mock::given(method("GET"))
            .and(path(credentials_path()))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("cache-control", "no-store")
                    .set_body_json(&wire),
            )
            .expect(1)
            .mount(&server)
            .await;

        let credentials = fetch(&server).await;
        assert_single_request_to(&server, &credentials_path());
        assert_eq!(credentials.command, wire["command"].as_str().expect("command"));
        assert_eq!(credentials.agent_token.as_deref(), Some(TOKEN));
        assert_eq!(credentials.identity_provider, None);
        // Exact legacy key set, and it round-trips without inventing keys.
        let keys: Vec<&str> = wire
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["agent_token", "command"]);
        let round_trip = serde_json::to_value(&credentials).expect("re-serialize");
        let keys: Vec<&str> = round_trip
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["agent_token", "command"]);
        assert_eq!(round_trip, wire);
    }

    #[tokio::test]
    async fn identity_answer_is_exactly_command_plus_identity_provider_with_no_token_key() {
        let server = MockServer::start().await;
        let wire = json!({
            "command": "curl -fsSL https://control.example/init-script/linux/amd64 | LIBREDEV_IDENTITY_PROVIDER=aws-instance-identity sh",
            "identity_provider": "aws-instance-identity",
        });
        Mock::given(method("GET"))
            .and(path(credentials_path()))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("cache-control", "no-store")
                    .set_body_json(&wire),
            )
            .expect(1)
            .mount(&server)
            .await;

        let credentials = fetch(&server).await;
        assert_single_request_to(&server, &credentials_path());
        assert_eq!(credentials.command, wire["command"].as_str().expect("command"));
        assert_eq!(
            credentials.identity_provider.as_deref(),
            Some("aws-instance-identity")
        );
        assert_eq!(credentials.agent_token, None);
        // The mounted contract forbids any `agent_token` key on the identity
        // answer — not even `null` — and the client must not reintroduce one.
        assert!(wire.as_object().expect("object").get("agent_token").is_none());
        let round_trip = serde_json::to_value(&credentials).expect("re-serialize");
        assert!(
            round_trip
                .as_object()
                .expect("object")
                .get("agent_token")
                .is_none(),
            "identity answers must carry no token key: {round_trip}"
        );
        let keys: Vec<&str> = round_trip
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["command", "identity_provider"]);
        assert_eq!(round_trip, wire);
    }

    #[tokio::test]
    async fn debug_and_output_canaries_never_carry_the_token_or_command() {
        let credentials = ExternalAgentCredentials {
            command: format!("install --token {TOKEN}"),
            agent_token: Some(TOKEN.to_owned()),
            identity_provider: None,
        };
        let debug = format!("{credentials:?}");
        assert!(debug.contains("<redacted>"), "missing redaction: {debug}");
        assert!(!debug.contains(TOKEN), "Debug leaked the token: {debug}");
        assert!(!debug.contains("install --token"), "Debug leaked the command: {debug}");
        // A value rendered into a generic output sink (via Value, as logs and
        // error envelopes would see after Debug) still only redacts.
        let rendered = Value::from(format!("{credentials:?}")).to_string();
        assert!(!rendered.contains(TOKEN), "output leaked the token: {rendered}");
    }
}

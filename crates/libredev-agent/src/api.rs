//! HTTP client for the agent-facing control-plane API.
//!
//! All unary reports are plain JSON over `reqwest` (rustls) against
//! `/api/v1/agent/*` (decision F1: REST control API, not mesh frames). The
//! [`AgentApi`] trait is the seam tests substitute with a mock.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use libredev_agent_api::{
    Ack, AppHealthRequest, AppStatusRequest, CloseRequest, ConnectionEventsRequest,
    DotfilesStateRequest, DotfilesStateResponse, FirewallLogsRequest, FirewallRulesResponse,
    HeartbeatRequest, HeartbeatResponse, HelloRequest, HelloResponse, LifecycleRequest,
    LifecycleResponse, ListeningPortsRequest, LogBatchRequest, LogBatchResponse, LogSource,
    LogSourcesResponse, Manifest, MetadataRequest, ScriptTimingsRequest, SecretsAckRequest,
    StartupRequest, StatsRequest, StatsResponse,
};
use serde::{Deserialize, Serialize};

pub type Result<T> = std::result::Result<T, ApiError>;

/// Agent-scoped external Git credential result.
///
/// Exactly one of `access_token` and `login_url` is present. The login URL is
/// a local, sanitized authorization path for the workspace owner; it is not a
/// provider URL containing OAuth state. Debug output redacts both credential
/// fields so diagnostics cannot accidentally print a token or a credential-
/// bearing URL.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ExternalAuthResponse {
    pub provider_id: String,
    pub authenticated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    pub optional: bool,
}

impl Default for ExternalAuthResponse {
    fn default() -> Self {
        Self {
            provider_id: String::new(),
            authenticated: false,
            access_token: None,
            login_url: None,
            expires_at: None,
            optional: false,
        }
    }
}

impl std::fmt::Debug for ExternalAuthResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExternalAuthResponse")
            .field("provider_id", &self.provider_id)
            .field("authenticated", &self.authenticated)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field("login_url", &self.login_url.as_ref().map(|_| "<redacted>"))
            .field("expires_at", &self.expires_at)
            .field("optional", &self.optional)
            .finish()
    }
}

/// Agent-scoped Git SSH keypair. The private half is required on the wire for
/// the agent-only route, but is redacted from every Debug representation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitSshKeyResponse {
    pub public_key: String,
    pub private_key: String,
}

impl std::fmt::Debug for GitSshKeyResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GitSshKeyResponse")
            .field("public_key", &self.public_key)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

/// Descriptive aliases for callers that prefer agent-qualified DTO names.
pub type AgentExternalAuthResponse = ExternalAuthResponse;
pub type AgentGitSshKey = GitSshKeyResponse;

/// Total budget for one HTTP request, including reading its response body.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// `409 stale_epoch`: the control plane bumped the epoch; the caller must
    /// end this connection epoch and redial.
    #[error("stale epoch")]
    StaleEpoch,
    #[error("agent api http {status}: {message}")]
    Http { status: u16, message: String },
    #[error("agent api transport: {0}")]
    Transport(String),
    #[error("agent api decode: {0}")]
    Decode(String),
    #[error("agent token is malformed")]
    InvalidToken,
}

impl ApiError {
    #[must_use]
    pub fn is_stale_epoch(&self) -> bool {
        matches!(self, Self::StaleEpoch)
    }
}

/// Everything the agent can ask the control plane to do over HTTP.
#[async_trait]
#[allow(clippy::trait_duplication_in_bounds)]
pub trait AgentApi: Send + Sync {
    /// Adopt a validated replacement credential for subsequent requests.
    /// Implementations that cannot rotate credentials must return an error.
    fn replace_token(&self, _token: &str) -> Result<()> {
        Err(ApiError::Transport(
            "agent API does not support credential replacement".to_owned(),
        ))
    }

    async fn hello(&self, req: HelloRequest) -> Result<HelloResponse>;
    async fn manifest(&self) -> Result<Manifest>;
    async fn startup(&self, req: StartupRequest) -> Result<Ack>;
    async fn heartbeat(&self, req: HeartbeatRequest) -> Result<HeartbeatResponse>;
    async fn lifecycle(&self, req: LifecycleRequest) -> Result<LifecycleResponse>;
    async fn log_sources(&self) -> Result<LogSourcesResponse>;
    async fn create_log_source(&self, source: LogSource) -> Result<LogSource>;
    async fn send_logs(&self, source_id: &str, req: LogBatchRequest) -> Result<LogBatchResponse>;
    async fn script_timings(&self, req: ScriptTimingsRequest) -> Result<Ack>;
    async fn metadata(&self, req: MetadataRequest) -> Result<Ack>;
    async fn app_health(&self, req: AppHealthRequest) -> Result<Ack>;
    /// Report one app status transition (`POST /app-status`). The server
    /// answers `204 No Content`; success is acknowledged with a synthetic
    /// [`Ack`]. Defaulted so older test doubles stay compiling;
    /// [`HttpAgentApi`] answers for real.
    async fn app_status(&self, _req: AppStatusRequest) -> Result<Ack> {
        Err(ApiError::Transport(
            "agent API does not implement app status reports".to_owned(),
        ))
    }
    /// Retrieve the workspace owner's credential for a provider declared by
    /// this agent's exact build. The Git URL is only used for the server's
    /// existing provider-host policy; the server derives owner and build from
    /// the authenticated agent, never from this argument.
    ///
    /// The default keeps older test doubles source-compatible. Production
    /// implementations must return an honest error rather than a fabricated
    /// credential.
    async fn external_auth(
        &self,
        _provider_id: &str,
        _git_url: &str,
    ) -> Result<ExternalAuthResponse> {
        Err(ApiError::Transport(
            "agent API does not implement external Git credentials".to_owned(),
        ))
    }
    /// Retrieve the workspace owner's current Git SSH keypair through the
    /// agent-only route. The default keeps older test doubles compiling.
    async fn git_ssh_key(&self) -> Result<GitSshKeyResponse> {
        Err(ApiError::Transport(
            "agent API does not implement Git SSH credentials".to_owned(),
        ))
    }
    /// Report this agent's scanned TCP loopback listener ports. Defaulted so
    /// mocks stay compiling; [`HttpAgentApi`] answers for real.
    async fn listening_ports(&self, _req: ListeningPortsRequest) -> Result<Ack> {
        Err(ApiError::Transport(
            "agent API does not implement listening-port reports".to_owned(),
        ))
    }
    /// Project the workspace CLI's dotfiles lifecycle state file
    /// (`POST /dotfiles-state`). The server derives the projected owner from
    /// this agent's credential, never from the body. Defaulted so older test
    /// doubles stay compiling; [`HttpAgentApi`] answers for real.
    async fn report_dotfiles_state(
        &self,
        _req: DotfilesStateRequest,
    ) -> Result<DotfilesStateResponse> {
        Err(ApiError::Transport(
            "agent API does not implement dotfiles state reports".to_owned(),
        ))
    }
    /// Pull the organization's currently published firewall policy. The
    /// default keeps older test doubles and API implementations compiling;
    /// production implementations must answer or return an honest error.
    async fn firewall_rules(&self) -> Result<FirewallRulesResponse> {
        Err(ApiError::Transport(
            "agent API does not implement firewall policy pulls".to_owned(),
        ))
    }
    /// Report one bounded batch of firewall decisions. Unacknowledged batches
    /// must be retried by the caller with the same per-session sequences.
    async fn report_firewall_logs(&self, _req: FirewallLogsRequest) -> Result<Ack> {
        Err(ApiError::Transport(
            "agent API does not implement firewall decision reports".to_owned(),
        ))
    }
    async fn stats(&self, req: StatsRequest) -> Result<StatsResponse>;
    async fn connections(&self, req: ConnectionEventsRequest) -> Result<Ack>;
    async fn secrets_ack(&self, req: SecretsAckRequest) -> Result<Ack>;
    async fn close(&self, req: CloseRequest) -> Result<Ack>;
}

/// [`AgentApi`] over HTTPS with the build-scoped bearer token.
pub struct HttpAgentApi {
    client: reqwest::Client,
    base: String,
    token: Arc<RwLock<String>>,
}

impl HttpAgentApi {
    /// Build a client for `base_url` (scheme validated by `AgentConfig`).
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Transport`] if the rustls client cannot be built.
    pub fn new(base_url: &str, token: &str) -> Result<Self> {
        let client = reqwest::Client::builder()
            .user_agent(concat!("libredev_agent/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(REQUEST_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| ApiError::Transport(e.to_string()))?;
        let base = base_url.trim_end_matches('/').to_owned();
        Ok(Self {
            client,
            base,
            token: Arc::new(RwLock::new(token.to_owned())),
        })
    }

    /// Replace the bearer token used by the next request.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::InvalidToken`] unless the replacement is canonical.
    pub fn replace_token(&self, token: &str) -> Result<()> {
        if !crate::config::canonical_agent_token(token) {
            return Err(ApiError::InvalidToken);
        }
        let mut stored = self.token.write().expect("agent token lock poisoned");
        stored.clear();
        stored.push_str(token);
        Ok(())
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    async fn send_json<T: serde::de::DeserializeOwned>(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<T> {
        let resp = req
            .send()
            .await
            .map_err(|e| ApiError::Transport(e.to_string()))?;
        let status = resp.status();
        if status == reqwest::StatusCode::CONFLICT {
            return Err(ApiError::StaleEpoch);
        }
        if !status.is_success() {
            let message = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http {
                status: status.as_u16(),
                message,
            });
        }
        resp.json::<T>()
            .await
            .map_err(|e| ApiError::Decode(e.to_string()))
    }

    /// Credential responses need a stricter error boundary than ordinary
    /// JSON reports. In particular, never include a response body or reqwest
    /// URL in an error: a proxy can reflect request material, and repository
    /// URLs are caller-controlled. The status is useful without any secret.
    async fn send_credential_json<T: serde::de::DeserializeOwned>(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<T> {
        let resp = req
            .send()
            .await
            .map_err(|_| ApiError::Transport("agent credential request failed".to_owned()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(ApiError::Http {
                status: status.as_u16(),
                message: "agent credential request failed".to_owned(),
            });
        }
        let body = resp.bytes().await.map_err(|_| {
            ApiError::Decode("agent credential response could not be read".to_owned())
        })?;
        serde_json::from_slice(&body)
            .map_err(|_| ApiError::Decode("agent credential response was invalid".to_owned()))
    }

    /// Success responses that carry no body (the app-status endpoint answers
    /// `204 No Content`): any `2xx` acknowledges the report, so there is
    /// nothing to decode. Epoch-conflict and error handling match
    /// [`Self::send_json`] because the report travels on the same epoch.
    async fn send_nocontent(&self, req: reqwest::RequestBuilder) -> Result<Ack> {
        let resp = req
            .send()
            .await
            .map_err(|e| ApiError::Transport(e.to_string()))?;
        let status = resp.status();
        if status == reqwest::StatusCode::CONFLICT {
            return Err(ApiError::StaleEpoch);
        }
        if !status.is_success() {
            let message = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http {
                status: status.as_u16(),
                message,
            });
        }
        Ok(Ack::ok())
    }

    fn auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let token = self
            .token
            .read()
            .expect("agent token lock poisoned")
            .clone();
        req.bearer_auth(token)
    }
}

#[async_trait]
impl AgentApi for HttpAgentApi {
    fn replace_token(&self, token: &str) -> Result<()> {
        HttpAgentApi::replace_token(self, token)
    }

    async fn hello(&self, req: HelloRequest) -> Result<HelloResponse> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/hello")))
            .json(&req);
        self.send_json(r).await
    }

    async fn manifest(&self) -> Result<Manifest> {
        let r = self.auth(self.client.get(self.url("/api/v1/agent/manifest")));
        self.send_json(r).await
    }

    async fn startup(&self, req: StartupRequest) -> Result<Ack> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/startup")))
            .json(&req);
        self.send_json(r).await
    }

    async fn heartbeat(&self, req: HeartbeatRequest) -> Result<HeartbeatResponse> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/heartbeat")))
            .json(&req);
        self.send_json(r).await
    }

    async fn lifecycle(&self, req: LifecycleRequest) -> Result<LifecycleResponse> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/lifecycle")))
            .json(&req);
        self.send_json(r).await
    }

    async fn log_sources(&self) -> Result<LogSourcesResponse> {
        let r = self.auth(self.client.get(self.url("/api/v1/agent/log-sources")));
        self.send_json(r).await
    }

    async fn create_log_source(&self, source: LogSource) -> Result<LogSource> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/log-sources")))
            .json(&source);
        self.send_json(r).await
    }

    async fn send_logs(&self, source_id: &str, req: LogBatchRequest) -> Result<LogBatchResponse> {
        let path = format!("/api/v1/agent/logs/{source_id}");
        let r = self.auth(self.client.post(self.url(&path))).json(&req);
        self.send_json(r).await
    }

    async fn script_timings(&self, req: ScriptTimingsRequest) -> Result<Ack> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/script-timings")))
            .json(&req);
        self.send_json(r).await
    }

    async fn metadata(&self, req: MetadataRequest) -> Result<Ack> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/metadata")))
            .json(&req);
        self.send_json(r).await
    }

    async fn app_health(&self, req: AppHealthRequest) -> Result<Ack> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/app-health")))
            .json(&req);
        self.send_json(r).await
    }

    async fn app_status(&self, req: AppStatusRequest) -> Result<Ack> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/app-status")))
            .json(&req);
        self.send_nocontent(r).await
    }

    async fn external_auth(
        &self,
        provider_id: &str,
        git_url: &str,
    ) -> Result<ExternalAuthResponse> {
        if !valid_provider_id(provider_id) {
            return Err(ApiError::Decode(
                "invalid external Git provider id".to_owned(),
            ));
        }
        // The URL travels in a JSON body, not a query string. This keeps
        // repository credentials out of request URLs and proxy logs. The
        // server rejects userinfo and enforces its provider host policy.
        let body = serde_json::json!({ "url": git_url });
        let path = format!("/api/v1/agent/external-auth/{provider_id}");
        let r = self.auth(self.client.post(self.url(&path))).json(&body);
        self.send_credential_json(r).await
    }

    async fn git_ssh_key(&self) -> Result<GitSshKeyResponse> {
        let r = self.auth(self.client.get(self.url("/api/v1/agent/gitsshkey")));
        self.send_credential_json(r).await
    }

    async fn listening_ports(&self, req: ListeningPortsRequest) -> Result<Ack> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/listening-ports")))
            .json(&req);
        self.send_json(r).await
    }

    async fn report_dotfiles_state(
        &self,
        req: DotfilesStateRequest,
    ) -> Result<DotfilesStateResponse> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/dotfiles-state")))
            .json(&req);
        self.send_json(r).await
    }

    async fn firewall_rules(&self) -> Result<FirewallRulesResponse> {
        let r = self.auth(self.client.get(self.url("/api/v1/agent/firewall/rules")));
        self.send_json(r).await
    }

    async fn report_firewall_logs(&self, req: FirewallLogsRequest) -> Result<Ack> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/firewall/logs")))
            .json(&req);
        self.send_json(r).await
    }

    async fn stats(&self, req: StatsRequest) -> Result<StatsResponse> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/stats")))
            .json(&req);
        self.send_json(r).await
    }

    async fn connections(&self, req: ConnectionEventsRequest) -> Result<Ack> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/connections")))
            .json(&req);
        self.send_json(r).await
    }

    async fn secrets_ack(&self, req: SecretsAckRequest) -> Result<Ack> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/secrets/ack")))
            .json(&req);
        self.send_json(r).await
    }

    async fn close(&self, req: CloseRequest) -> Result<Ack> {
        let r = self
            .auth(self.client.post(self.url("/api/v1/agent/close")))
            .json(&req);
        self.send_json(r).await
    }
}

fn valid_provider_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && id.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const OLD_TOKEN: &str = "ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";
    const NEW_TOKEN: &str = "ldv_ag_cccccccccccc_zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc0";

    async fn one_response(
        status: &'static str,
        body: &'static str,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buffer = [0_u8; 2048];
            loop {
                let count = stream.read(&mut buffer).await.unwrap();
                assert_ne!(count, 0, "client closed before completing request");
                request.extend_from_slice(&buffer[..count]);
                if let Some(header_end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&request[..header_end]);
                    let content_length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    if request.len() >= header_end + 4 + content_length {
                        break;
                    }
                }
            }
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8(request).unwrap()
        });
        (format!("http://{address}"), server)
    }

    #[tokio::test]
    async fn replacement_token_is_used_by_the_next_http_request() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut authorization = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buffer = [0_u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    let count = stream.read(&mut buffer).await.unwrap();
                    assert_ne!(count, 0, "client closed before sending headers");
                    request.extend_from_slice(&buffer[..count]);
                }
                let headers = String::from_utf8(request).unwrap();
                authorization.push(
                    headers
                        .lines()
                        .find(|line| {
                            line.to_ascii_lowercase()
                                .starts_with("authorization: bearer ")
                        })
                        .expect("bearer authorization header")
                        .to_owned(),
                );
                let body = b"{}";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.write_all(body).await.unwrap();
            }
            authorization
        });
        let api = HttpAgentApi::new(&format!("http://{address}"), OLD_TOKEN).unwrap();
        assert!(matches!(
            api.replace_token("not-a-token"),
            Err(ApiError::InvalidToken)
        ));

        api.manifest().await.unwrap();
        api.replace_token(NEW_TOKEN).unwrap();
        api.manifest().await.unwrap();

        let authorization = server.await.unwrap();
        assert_eq!(authorization.len(), 2);
        assert!(authorization[0].contains(OLD_TOKEN));
        assert!(authorization[1].contains(NEW_TOKEN));
        assert!(!authorization[1].contains(OLD_TOKEN));
    }

    #[tokio::test]
    async fn external_auth_uses_a_json_body_and_redacts_the_response() {
        let (base, server) = one_response(
            "200 OK",
            r#"{"provider_id":"github","authenticated":true,"access_token":"token-canary","optional":false}"#,
        )
        .await;
        let api = HttpAgentApi::new(&base, OLD_TOKEN).unwrap();
        let response = api
            .external_auth("github", "https://github.com/owner/repo.git")
            .await
            .unwrap();
        let request = server.await.unwrap();
        assert!(request.starts_with("POST /api/v1/agent/external-auth/github "));
        assert!(request.contains("\"url\":\"https://github.com/owner/repo.git\""));
        assert!(!request.contains("owner_id"));
        assert!(!format!("{response:?}").contains("token-canary"));
    }

    #[tokio::test]
    async fn git_ssh_key_uses_the_existing_agent_route_and_redacts_the_key() {
        let (base, server) = one_response(
            "200 OK",
            r#"{"public_key":"ssh-ed25519 public","private_key":"private-key-canary"}"#,
        )
        .await;
        let api = HttpAgentApi::new(&base, OLD_TOKEN).unwrap();
        let response = api.git_ssh_key().await.unwrap();
        let request = server.await.unwrap();
        assert!(request.starts_with("GET /api/v1/agent/gitsshkey "));
        assert_eq!(response.private_key, "private-key-canary");
        assert!(!format!("{response:?}").contains("private-key-canary"));
    }

    #[tokio::test]
    async fn credential_errors_do_not_reflect_response_bodies() {
        let (base, server) = one_response("401 Unauthorized", "token-canary").await;
        let api = HttpAgentApi::new(&base, OLD_TOKEN).unwrap();
        let error = api
            .external_auth("github", "https://github.com/owner/repo.git")
            .await
            .unwrap_err();
        let rendered = format!("{error:?} {error}");
        assert!(!rendered.contains("token-canary"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn app_status_posts_transition_and_returns_synthetic_ack() {
        let (base, server) = one_response("204 No Content", "").await;
        let api = HttpAgentApi::new(&base, OLD_TOKEN).unwrap();
        let ack = api
            .app_status(libredev_agent_api::AppStatusRequest {
                app_id: "0a9ebe6a-466d-4d6e-a9f8-3f0f2a6d1f2a".to_owned(),
                state: libredev_agent_api::AppStatusState::Complete,
                message: String::new(),
                uri: None,
            })
            .await
            .expect("acknowledged");
        assert!(ack.ok);
        let request = server.await.unwrap();
        assert!(request.starts_with("POST /api/v1/agent/app-status "));
        assert!(request.contains("\"state\":\"complete\""));
    }

    #[tokio::test]
    async fn app_status_maps_conflict_to_stale_epoch() {
        let (base, server) = one_response("409 Conflict", "stale_epoch").await;
        let api = HttpAgentApi::new(&base, OLD_TOKEN).unwrap();
        let error = api
            .app_status(libredev_agent_api::AppStatusRequest {
                app_id: "x".to_owned(),
                state: libredev_agent_api::AppStatusState::Working,
                message: String::new(),
                uri: None,
            })
            .await
            .expect_err("stale epoch");
        assert!(error.is_stale_epoch());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn firewall_api_preserves_the_authenticated_routes_and_wire_contract() {
        let (base, server) = one_response(
            "200 OK",
            r#"{"enabled":false,"default_action":"deny","version":0,"rules":[]}"#,
        )
        .await;
        let api = HttpAgentApi::new(&base, OLD_TOKEN).unwrap();
        let rules = api.firewall_rules().await.expect("policy response");
        assert_eq!(rules.version, 0);
        assert!(!rules.enabled);
        let request = server.await.unwrap();
        assert!(request.starts_with("GET /api/v1/agent/firewall/rules "));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer ")
        );
        assert!(request.contains(OLD_TOKEN));

        let (base, server) = one_response("200 OK", r#"{"ok":true}"#).await;
        let api = HttpAgentApi::new(&base, OLD_TOKEN).unwrap();
        let ack = api
            .report_firewall_logs(FirewallLogsRequest {
                session_id: "018f2f6d-7d60-7d6f-8d6f-2f6d7d60d6f2".to_owned(),
                confined_process_name: "libredev-agent".to_owned(),
                logs: vec![libredev_agent_api::FirewallDecisionLog {
                    sequence_number: 7,
                    captured_at: chrono::Utc::now(),
                    action: libredev_agent_api::FirewallAction::Allow,
                    protocol: libredev_agent_api::FirewallProtocol::Tcp,
                    direction: libredev_agent_api::FirewallDirection::Outbound,
                    destination: "127.0.0.1:443".to_owned(),
                    port: Some(443),
                    matched_rule: Some("allow-web".to_owned()),
                }],
            })
            .await
            .expect("report acknowledgement");
        assert!(ack.ok);
        let request = server.await.unwrap();
        assert!(request.starts_with("POST /api/v1/agent/firewall/logs "));
        let (head, body) = request.split_once("\r\n\r\n").expect("request body");
        assert!(
            head.to_ascii_lowercase()
                .contains("authorization: bearer ")
        );
        assert!(head.contains(OLD_TOKEN));
        assert!(body.contains("\"session_id\":\"018f2f6d-7d60-7d6f-8d6f-2f6d7d60d6f2\""));
        assert!(body.contains("\"confined_process_name\":\"libredev-agent\""));
        assert!(body.contains("\"sequence_number\":7"));
        assert!(body.contains("\"action\":\"allow\""));
        assert!(!body.contains(OLD_TOKEN), "the bearer token stays in auth only");
    }
}

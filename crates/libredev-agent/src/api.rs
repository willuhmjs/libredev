//! HTTP client for the agent-facing control-plane API.
//!
//! All unary reports are plain JSON over `reqwest` (rustls) against
//! `/api/v1/agent/*` (decision F1: REST control API, not mesh frames). The
//! [`AgentApi`] trait is the seam tests substitute with a mock.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use libredev_agent_api::{
    Ack, AppHealthRequest, CloseRequest, ConnectionEventsRequest, HeartbeatRequest,
    HeartbeatResponse, HelloRequest, HelloResponse, LifecycleRequest, LifecycleResponse,
    LogBatchRequest, LogBatchResponse, LogSource, LogSourcesResponse, Manifest, MetadataRequest,
    ScriptTimingsRequest, SecretsAckRequest, StartupRequest, StatsRequest, StatsResponse,
};

pub type Result<T> = std::result::Result<T, ApiError>;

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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const OLD_TOKEN: &str = "ldv_ag_aaaaaaaaaaaa_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";
    const NEW_TOKEN: &str = "ldv_ag_cccccccccccc_zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc0";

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
}

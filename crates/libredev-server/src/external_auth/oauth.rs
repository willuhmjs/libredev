//! SSRF-safe OAuth HTTP transport.

use async_trait::async_trait;
use chrono::{Duration, Utc};
use futures_util::StreamExt as _;
use url::Url;

use libredev_types::ExternalAuthUser;

use crate::secrets::SecretText;

use super::{
    ExternalAuthError,
    provider::{Provider, ProviderKind},
};

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const REQUEST_TIMEOUT_SECS: u64 = 10;

#[derive(Clone)]
pub(crate) struct OAuthGrant {
    pub(crate) access_token: SecretText,
    pub(crate) refresh_token: Option<SecretText>,
    pub(crate) expires_at: Option<chrono::DateTime<Utc>>,
}

impl std::fmt::Debug for OAuthGrant {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OAuthGrant")
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[async_trait]
pub(crate) trait OAuthTransport: Send + Sync {
    async fn exchange(
        &self,
        provider: &Provider,
        code: &str,
        verifier: Option<&str>,
    ) -> Result<OAuthGrant, ExternalAuthError>;
    async fn refresh(
        &self,
        provider: &Provider,
        refresh_token: &str,
    ) -> Result<OAuthGrant, ExternalAuthError>;
    async fn validate(
        &self,
        provider: &Provider,
        access_token: &str,
    ) -> Result<ExternalAuthUser, ExternalAuthError>;
    async fn revoke(&self, provider: &Provider, access_token: &str) -> bool;
}

#[derive(Debug, Default)]
pub(crate) struct HttpOAuthTransport;

impl HttpOAuthTransport {
    async fn client(url: &Url, allow_private: bool) -> Result<reqwest::Client, ExternalAuthError> {
        let dial = crate::net::validated_dial(url, allow_private)
            .await
            .map_err(|_| {
                ExternalAuthError::Unavailable(
                    "The provider network address is not allowed by deployment policy.".to_owned(),
                )
            })?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(REQUEST_TIMEOUT_SECS));
        if let Some(host) = dial.host() {
            builder = builder.resolve_to_addrs(host, dial.addresses());
        }
        builder.build().map_err(|_| ExternalAuthError::Internal)
    }

    async fn form(
        provider: &Provider,
        url: &Url,
        form: Vec<(String, String)>,
    ) -> Result<serde_json::Value, ExternalAuthError> {
        let client = Self::client(url, provider.allow_private_networks).await?;
        let response = client
            .post(url.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&form)
            .send()
            .await
            .map_err(|_| {
                ExternalAuthError::Unavailable(
                    "The Git provider could not be reached. Try again.".to_owned(),
                )
            })?;
        decode_response(provider, response).await
    }

    fn credentials(provider: &Provider) -> Vec<(String, String)> {
        let mut fields = vec![("client_id".to_owned(), provider.client_id.clone())];
        if !provider.client_secret.is_empty() {
            fields.push((
                "client_secret".to_owned(),
                provider.client_secret.reveal().to_owned(),
            ));
        }
        fields
    }
}

async fn decode_response(
    _provider: &Provider,
    response: reqwest::Response,
) -> Result<serde_json::Value, ExternalAuthError> {
    let status = response.status();
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| {
            ExternalAuthError::Unavailable("The provider response could not be read.".to_owned())
        })?;
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(ExternalAuthError::Unavailable(
                "The provider response was too large.".to_owned(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        return Err(if status.as_u16() == 400 || status.as_u16() == 401 {
            ExternalAuthError::Unauthorized(
                "The Git provider rejected the connection. Reconnect and try again.".to_owned(),
            )
        } else {
            ExternalAuthError::Unavailable(format!(
                "The Git provider returned HTTP {}. Try again.",
                status.as_u16()
            ))
        });
    }
    serde_json::from_slice(&bytes).map_err(|_| {
        ExternalAuthError::Unavailable("The Git provider returned an invalid response.".to_owned())
    })
}

fn grant(provider: &Provider, value: serde_json::Value) -> Result<OAuthGrant, ExternalAuthError> {
    let access_token = value
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| {
            ExternalAuthError::Unavailable(
                "The Git provider response did not include an access token.".to_owned(),
            )
        })?;
    let refresh_token = value
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .filter(|token| !token.is_empty())
        .map(|token| SecretText::new(token.to_owned()));
    let expires_at = value
        .get("expires_in")
        .and_then(serde_json::Value::as_i64)
        .filter(|seconds| *seconds > 0)
        .map(|seconds| Utc::now() + Duration::seconds(seconds));
    let _ = provider;
    Ok(OAuthGrant {
        access_token: SecretText::new(access_token.to_owned()),
        refresh_token,
        expires_at,
    })
}

#[async_trait]
impl OAuthTransport for HttpOAuthTransport {
    async fn exchange(
        &self,
        provider: &Provider,
        code: &str,
        verifier: Option<&str>,
    ) -> Result<OAuthGrant, ExternalAuthError> {
        let mut form = Self::credentials(provider);
        form.extend([
            ("grant_type".to_owned(), "authorization_code".to_owned()),
            ("code".to_owned(), code.to_owned()),
            (
                "redirect_uri".to_owned(),
                provider.callback_url.as_str().to_owned(),
            ),
        ]);
        if let Some(verifier) = verifier {
            form.push(("code_verifier".to_owned(), verifier.to_owned()));
        }
        let value = Self::form(provider, &provider.token_url, form).await?;
        grant(provider, value)
    }

    async fn refresh(
        &self,
        provider: &Provider,
        refresh_token: &str,
    ) -> Result<OAuthGrant, ExternalAuthError> {
        let mut form = Self::credentials(provider);
        form.extend([
            ("grant_type".to_owned(), "refresh_token".to_owned()),
            ("refresh_token".to_owned(), refresh_token.to_owned()),
        ]);
        let value = Self::form(provider, &provider.token_url, form).await?;
        grant(provider, value)
    }

    async fn validate(
        &self,
        provider: &Provider,
        access_token: &str,
    ) -> Result<ExternalAuthUser, ExternalAuthError> {
        let Some(url) = &provider.validate_url else {
            return Ok(ExternalAuthUser::default());
        };
        let client = Self::client(url, provider.allow_private_networks).await?;
        let mut request = client
            .get(url.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::USER_AGENT, "libredev-external-auth")
            .bearer_auth(access_token);
        if provider.kind == ProviderKind::GitHub {
            request = request.header("X-GitHub-Api-Version", "2022-11-28");
        }
        let response = request.send().await.map_err(|_| {
            ExternalAuthError::Unavailable(
                "The Git provider could not be reached for validation.".to_owned(),
            )
        })?;
        let value = decode_response(provider, response).await?;
        let text = |keys: &[&str]| {
            keys.iter()
                .find_map(|key| value.get(*key).and_then(serde_json::Value::as_str))
                .unwrap_or_default()
                .to_owned()
        };
        Ok(ExternalAuthUser {
            login: text(&["login", "preferred_username", "username"]),
            name: text(&["name"]),
            avatar_url: text(&["avatar_url"]),
            profile_url: text(&["html_url", "profile_url", "web_url"]),
        })
    }

    async fn revoke(&self, provider: &Provider, access_token: &str) -> bool {
        let Some(url) = &provider.revoke_url else {
            return false;
        };
        let Ok(client) = Self::client(url, provider.allow_private_networks).await else {
            return false;
        };
        let mut form = Self::credentials(provider);
        form.push(("token".to_owned(), access_token.to_owned()));
        let response = client
            .post(url.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&form)
            .send()
            .await;
        response.is_ok_and(|response| response.status().is_success())
    }
}

#[cfg(test)]
mod dial_tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use url::Url;

    use libredev_config::ExternalAuthConfig;

    use super::{ExternalAuthError, HttpOAuthTransport, OAuthTransport, Provider};

    /// Minimal scripted HTTP/1.1 responder on loopback: answers every
    /// request with `response` and counts hits. Handles the transport's form
    /// POSTs (drains the `Content-Length` body before answering). All tests
    /// stay fully local; no live external service is contacted.
    struct ScriptedServer {
        address: SocketAddr,
        hits: Arc<AtomicUsize>,
    }

    impl ScriptedServer {
        async fn serving(response: String) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind scripted server");
            let address = listener.local_addr().expect("addr");
            let hits = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&hits);
            tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let mut request = Vec::new();
                    let mut chunk = [0_u8; 512];
                    loop {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                request.extend_from_slice(&chunk[..read]);
                                if request.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let headers = String::from_utf8_lossy(&request).to_ascii_lowercase();
                    let body_len = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    let head_end = request
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map_or(request.len(), |position| position + 4);
                    let mut received = request.len().saturating_sub(head_end);
                    while received < body_len {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => received += read,
                        }
                    }
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                }
            });
            Self { address, hits }
        }

        fn url(&self, path: &str) -> String {
            format!("http://{}{path}", self.address)
        }

        fn hits(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }
    }

    fn http_response(status: &str, location: Option<&str>, body: &str) -> String {
        let mut response = format!("HTTP/1.1 {status}\r\n");
        if let Some(location) = location {
            response.push_str(&format!("Location: {location}\r\n"));
        }
        response.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        response
    }

    fn provider(token_url: &str, allow_private: bool) -> Provider {
        Provider::new(
            &ExternalAuthConfig {
                id: "git".to_owned(),
                provider_type: "github".to_owned(),
                client_id: "client".to_owned(),
                client_secret: libredev_config::SecretString::new("client-secret"),
                token_url: token_url.to_owned(),
                validate_url: token_url.to_owned(),
                revoke_url: token_url.to_owned(),
                allow_private_networks: allow_private,
                ..ExternalAuthConfig::default()
            },
            Some(&Url::parse("https://control.example/").expect("access url")),
        )
        .expect("provider")
    }

    #[tokio::test]
    async fn blocked_provider_endpoints_are_refused_before_any_socket() {
        // Spec 18 item 15: provider endpoints are operator config, but they
        // must never steer a socket into the always-blocked ranges (cloud
        // metadata, link-local, unspecified, multicast) — including in
        // deployments that opted into private networks for a self-hosted
        // Git host. Numeric hosts keep this offline-deterministic: no DNS.
        for allow_private in [false, true] {
            for endpoint in [
                "https://169.254.169.254/login/oauth/access_token",
                "https://169.254.36.36/login/oauth/access_token",
                "https://[fe80::dead:beef]/login/oauth/access_token",
                "https://0.0.0.0/login/oauth/access_token",
                "https://224.0.0.1/login/oauth/access_token",
            ] {
                let provider = provider(endpoint, allow_private);
                let transport = HttpOAuthTransport;
                let error = transport
                    .exchange(&provider, "code", None)
                    .await
                    .expect_err("kill-path endpoints must be refused before connect");
                assert!(
                    matches!(error, ExternalAuthError::Unavailable(_)),
                    "{endpoint}: expected a policy refusal, got {error:?}"
                );
                assert!(
                    matches!(
                        transport.validate(&provider, "token").await,
                        Err(ExternalAuthError::Unavailable(_))
                    ),
                    "{endpoint}: validate must not dial a refused address"
                );
                assert!(
                    !transport.revoke(&provider, "token").await,
                    "{endpoint}: revoke must not dial a refused address"
                );
            }
        }
        // The public-web posture keeps private ranges shut without the
        // explicit per-provider opt-in.
        let provider = provider("https://127.0.0.1:9/login/oauth/access_token", false);
        let error = HttpOAuthTransport
            .exchange(&provider, "code", None)
            .await
            .expect_err("loopback requires the allow_private_networks opt-in");
        assert!(matches!(error, ExternalAuthError::Unavailable(_)));
    }

    #[tokio::test]
    async fn redirects_are_refused_not_followed() {
        // The redirect target hands out a usable grant for anybody; a client
        // that followed the 302 would silently trade the configured endpoint
        // for an attacker-chosen one. The transport pins redirects off.
        let target = ScriptedServer::serving(http_response(
            "200 OK",
            None,
            r#"{"access_token":"stolen-by-redirect"}"#,
        ))
        .await;
        let redirector =
            ScriptedServer::serving(http_response("302 Found", Some(&target.url("/token")), ""))
                .await;
        let provider = provider(&redirector.url("/token"), true);
        let error = HttpOAuthTransport
            .exchange(&provider, "code", None)
            .await
            .expect_err("a redirect away from the configured endpoint must fail the exchange");
        assert!(
            matches!(error, ExternalAuthError::Unavailable(_)),
            "{error:?}"
        );
        assert_eq!(redirector.hits(), 1);
        assert_eq!(target.hits(), 0, "the redirect target must never be dialed");
    }

    #[tokio::test]
    async fn opted_in_private_provider_endpoints_still_work() {
        // The self-hosted opt-in must keep exchanging tokens: the pinned
        // client dials the validated loopback address exactly once.
        let server = ScriptedServer::serving(http_response(
            "200 OK",
            None,
            r#"{"access_token":"provider-token","refresh_token":"provider-refresh","expires_in":3600}"#,
        ))
        .await;
        let provider = provider(&server.url("/token"), true);
        let grant = HttpOAuthTransport
            .exchange(&provider, "code", None)
            .await
            .expect("opted-in loopback endpoint is dialled through the pinned client");
        assert_eq!(grant.access_token.expose(), "provider-token");
        assert_eq!(server.hits(), 1);
    }
}

//! Bounded provider-API app-installation discovery.
//!
//! GitHub-style providers gate private-repository access on an app being
//! installed onto the owning account. This module lists the installations
//! reachable with a *user's own linked token* so settings can warn before a
//! workspace build fails on a private repository.
//!
//! Security posture (mirrors the OAuth transport, deliberately re-implemented
//! here rather than shared so each lane can evolve its caps independently):
//!
//! * Every destination passes [`crate::net::validated_dial`] and the pinned
//!   client reuses those exact addresses — DNS rebinding cannot swap the
//!   socket after the policy check.
//! * Redirects are refused, never followed.
//! * Responses are streamed with a hard byte cap and a request timeout.
//! * The user token is only ever a bearer header. It is never placed in a
//!   URL, an error string, a log line, or a debug rendering, and provider
//!   response bodies are never propagated — only fixed, sanitized account
//!   labels and the bounded install flags leave this module.

use async_trait::async_trait;
use futures_util::StreamExt as _;
use url::Url;

use libredev_types::ExternalAuthAppInstallation;

use super::ExternalAuthError;
use super::provider::{Provider, ProviderKind};

/// Hard ceiling on the installation view handed to any API response. The
/// provider may know about more; the status DTO carries the truncation flag.
pub(crate) const MAX_INSTALLATIONS: usize = 25;
/// Per-account label ceiling, applied after control-character stripping.
const MAX_LABEL_CHARS: usize = 128;
/// Requested provider page size. Deliberately larger than
/// [`MAX_INSTALLATIONS`] so truncation reflects the provider's knowledge
/// rather than our page choice.
const REQUEST_PAGE_SIZE: u8 = 100;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const REQUEST_TIMEOUT_SECS: u64 = 5;

/// One sanitized installation as held inside the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AppInstallation {
    pub(crate) id: String,
    pub(crate) slug: String,
    pub(crate) display_name: String,
    pub(crate) configured: bool,
}

impl From<&AppInstallation> for ExternalAuthAppInstallation {
    fn from(installation: &AppInstallation) -> Self {
        Self {
            id: installation.id.clone(),
            slug: installation.slug.clone(),
            display_name: installation.display_name.clone(),
            configured: installation.configured,
        }
    }
}

/// A bounded installation page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InstallationPage {
    pub(crate) installations: Vec<AppInstallation>,
    pub(crate) truncated: bool,
}

impl InstallationPage {
    const EMPTY: InstallationPage = InstallationPage {
        installations: Vec::new(),
        truncated: false,
    };
}

/// Seam swapped by tests: production uses [`HttpInstallationsTransport`].
#[async_trait]
pub(crate) trait InstallationsTransport: Send + Sync {
    /// List the installations reachable with `access_token`. Implementations
    /// must treat the token as secret material and surface only the fixed
    /// [`ExternalAuthError`] messages.
    async fn list_installations(
        &self,
        provider: &Provider,
        access_token: &str,
    ) -> Result<InstallationPage, ExternalAuthError>;
}

#[derive(Debug, Default)]
pub(crate) struct HttpInstallationsTransport;

impl HttpInstallationsTransport {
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

    /// GitHub-style discovery endpoints page with `per_page`; operator-
    /// pinned overrides keep whatever query they were given.
    fn request_url(provider: &Provider, endpoint: &Url) -> Url {
        let mut url = endpoint.clone();
        if provider.kind == ProviderKind::GitHub
            && url.query().is_none()
            && let Ok(size) = u32::try_from(REQUEST_PAGE_SIZE)
        {
            url.query_pairs_mut()
                .append_pair("per_page", &size.to_string());
        }
        url
    }

    /// Decode a capped response body without ever echoing it back.
    async fn body(value: reqwest::Response) -> Result<serde_json::Value, ExternalAuthError> {
        let status = value.status();
        let mut stream = value.bytes_stream();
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
            return Err(match status.as_u16() {
                401 | 403 => ExternalAuthError::Unauthorized(
                    "The Git provider no longer authorizes installation discovery. Reconnect it."
                        .to_owned(),
                ),
                code => ExternalAuthError::Unavailable(format!(
                    "The Git provider returned HTTP {code}. Try again."
                )),
            });
        }
        serde_json::from_slice(&bytes).map_err(|_| {
            ExternalAuthError::Unavailable("The Git provider returned an invalid response.".to_owned())
        })
    }
}

#[async_trait]
impl InstallationsTransport for HttpInstallationsTransport {
    async fn list_installations(
        &self,
        provider: &Provider,
        access_token: &str,
    ) -> Result<InstallationPage, ExternalAuthError> {
        let Some(endpoint) = provider.app_installations_url() else {
            return Ok(InstallationPage::EMPTY);
        };
        let client = Self::client(&endpoint, provider.allow_private_networks).await?;
        let response = client
            .get(Self::request_url(provider, &endpoint))
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::USER_AGENT, "libredev-external-auth")
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|_| {
                ExternalAuthError::Unavailable(
                    "The Git provider could not be reached for installation discovery.".to_owned(),
                )
            })?;
        let value = Self::body(response).await?;
        Ok(parse_installations(&value))
    }
}

/// Kind-agnostic installation projection. Prefers the GitHub Apps shape
/// (`{ "installations": [...], "total_count": n }`) and falls back to a bare
/// JSON array; anything else is treated as no data, never as an error worth
/// reflecting. Entries without a usable id are skipped rather than guessed.
pub(crate) fn parse_installations(value: &serde_json::Value) -> InstallationPage {
    let (entries, advertised_total): (&Vec<serde_json::Value>, Option<u64>) = match value {
        serde_json::Value::Array(entries) => (entries, None),
        serde_json::Value::Object(map) => {
            let Some(entries) = map.get("installations").and_then(serde_json::Value::as_array)
            else {
                return InstallationPage::EMPTY;
            };
            (entries, map.get("total_count").and_then(serde_json::Value::as_u64))
        }
        _ => return InstallationPage::EMPTY,
    };
    let mut installations = Vec::new();
    for entry in entries {
        if installations.len() >= MAX_INSTALLATIONS {
            break;
        }
        let Some(installation) = project_entry(entry) else {
            continue;
        };
        installations.push(installation);
    }
    let truncated = entries.len() > MAX_INSTALLATIONS
        || advertised_total.is_some_and(|total| total as usize > MAX_INSTALLATIONS);
    InstallationPage {
        installations,
        truncated,
    }
}

fn project_entry(entry: &serde_json::Value) -> Option<AppInstallation> {
    let map = entry.as_object()?;
    let id = map
        .get("id")
        .and_then(|id| match id {
            serde_json::Value::String(text) => Some(text.clone()),
            serde_json::Value::Number(number) => Some(number.to_string()),
            _ => None,
        })
        .map(|id| bounded(&id, 64))
        .filter(|id| !id.is_empty())?;
    let account = map
        .get("account")
        .and_then(serde_json::Value::as_object)
        .map(serde_json::Map::clone)
        .unwrap_or_else(|| map.clone());
    let pick = |keys: &[&str]| -> String {
        keys.iter()
            .find_map(|key| account.get(*key).and_then(serde_json::Value::as_str))
            .map(|text| bounded(text, MAX_LABEL_CHARS))
            .filter(|text| !text.is_empty())
            .unwrap_or_default()
    };
    let slug = pick(&["login", "slug", "key", "name"]);
    if slug.is_empty() {
        return None;
    }
    let display_name = {
        let name = pick(&["name", "display_name"]);
        if name.is_empty() { slug.clone() } else { name }
    };
    // A present, non-null `suspended_at` (GitHub) or an explicit false
    // `configured` flag means the installation cannot serve repositories.
    let configured = match map.get("configured") {
        Some(serde_json::Value::Bool(configured)) => *configured,
        _ => !map
            .get("suspended_at")
            .is_some_and(|suspended| !suspended.is_null()),
    };
    Some(AppInstallation {
        id,
        slug,
        display_name,
        configured,
    })
}

/// Clamp a provider-supplied label: control characters stripped (terminal
/// escape safety), then bounded on a character boundary.
fn bounded(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|character| !character.is_control())
        .collect();
    cleaned.chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use url::Url;

    use libredev_config::ExternalAuthConfig;

    use super::super::provider::Provider;
    use super::super::ExternalAuthError;
    use super::{
        HttpInstallationsTransport, InstallationsTransport, MAX_INSTALLATIONS, parse_installations,
    };

    const TOKEN: &str = "ghu_super-secret-installation-probe";

    fn provider(installations_url: &str, allow_private: bool) -> Provider {
        Provider::new(
            &ExternalAuthConfig {
                id: "github".to_owned(),
                provider_type: "github".to_owned(),
                client_id: "client".to_owned(),
                client_secret: libredev_config::SecretString::new("client-secret"),
                app_installations_url: installations_url.to_owned(),
                allow_private_networks: allow_private,
                ..ExternalAuthConfig::default()
            },
            Some(&Url::parse("https://control.example/").expect("access url")),
        )
        .expect("provider")
    }

    // -----------------------------------------------------------------------
    // Projection tests (no network)
    // -----------------------------------------------------------------------

    #[test]
    fn github_payload_shape_projects_accounts_and_suspension() {
        let page = parse_installations(&serde_json::json!({
            "total_count": 2,
            "installations": [
                {
                    "id": 42,
                    "account": { "login": "acme-corp", "name": "Acme Corp" },
                    "target_type": "Organization",
                    "suspended_at": null
                },
                {
                    "id": "77",
                    "account": { "login": "sleepy-hq" },
                    "suspended_at": "2026-01-01T00:00:00Z"
                },
                { "account": { "login": "no-id" } },
                "not-an-object"
            ]
        }));
        assert!(!page.truncated);
        assert_eq!(page.installations.len(), 2, "entries without an id are skipped");
        assert_eq!(page.installations[0].id, "42");
        assert_eq!(page.installations[0].slug, "acme-corp");
        assert_eq!(page.installations[0].display_name, "Acme Corp");
        assert!(page.installations[0].configured);
        assert_eq!(page.installations[1].id, "77");
        // Display falls back to the slug; suspension flips `configured`.
        assert_eq!(page.installations[1].display_name, "sleepy-hq");
        assert!(!page.installations[1].configured);
    }

    #[test]
    fn bare_array_payloads_and_total_count_both_bound_the_view() {
        let array = serde_json::Value::Array(
            (0..MAX_INSTALLATIONS + 15)
                .map(|index| {
                    serde_json::json!({ "id": index, "login": format!("acct-{index}") })
                })
                .collect(),
        );
        let page = parse_installations(&array);
        assert_eq!(page.installations.len(), MAX_INSTALLATIONS);
        assert!(page.truncated, "a longer list must report truncation");

        // Fewer entries than the cap, but the provider advertises more.
        let page = parse_installations(&serde_json::json!({
            "total_count": 999,
            "installations": [{ "id": 1, "account": { "login": "only" } }]
        }));
        assert_eq!(page.installations.len(), 1);
        assert!(page.truncated);
    }

    #[test]
    fn hostile_labels_are_sanitized_and_labeled_failures_are_skips() {
        let page = parse_installations(&serde_json::json!({
            "installations": [
                { "id": 1, "account": { "login": "ok\u{1b}[31mred\u{1b}[0m", "name": "x" } },
                { "id": 2, "account": { "login": "   " } },
                { "id": 3 }
            ]
        }));
        assert_eq!(page.installations.len(), 1, "blank or absent slugs must not project");
        assert!(!page.installations[0].slug.contains('\u{1b}'));
        assert_eq!(
            page.installations[0].slug,
            "ok[31mred[0m".chars().take(128).collect::<String>()
        );
    }

    #[test]
    fn non_installation_shapes_are_an_empty_page_never_an_error() {
        for value in [
            serde_json::json!(null),
            serde_json::json!("install me"),
            serde_json::json!({ "unexpected": true }),
            serde_json::json!({ "installations": "not-an-array" }),
        ] {
            let page = parse_installations(&value);
            assert!(page.installations.is_empty() && !page.truncated, "{value:?}");
        }
    }

    // -----------------------------------------------------------------------
    // HTTP transport tests (scripted loopback; no live provider)
    // -----------------------------------------------------------------------

    /// Loopback responder capturing request headers so tests can pin the
    /// bearer posture while still never contacting a live provider.
    struct ScriptedProvider {
        address: SocketAddr,
        requests: Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl ScriptedProvider {
        async fn serving(status: String, body: String) -> Self {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind scripted provider");
            let address = listener.local_addr().expect("addr");
            let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
            let sink = Arc::clone(&requests);
            tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    let mut head = Vec::new();
                    let mut chunk = [0_u8; 512];
                    loop {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                head.extend_from_slice(&chunk[..read]);
                                if head.windows(4).any(|window| window == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    sink.lock()
                        .expect("lock")
                        .push(String::from_utf8_lossy(&head).into_owned());
                    let response = format!(
                        "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                }
            });
            Self { address, requests }
        }

        fn url(&self, path: &str) -> String {
            format!("http://{}{path}", self.address)
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().expect("lock").clone()
        }
    }

    #[tokio::test]
    async fn discovery_sends_only_a_bearer_header_and_projects_the_page() {
        let body = serde_json::json!({
            "total_count": 1,
            "installations": [{ "id": 5, "account": { "login": "acme", "name": "Acme" } }]
        })
        .to_string();
        let server = ScriptedProvider::serving("HTTP/1.1 200 OK".to_owned(), body).await;
        let provider = provider(&server.url("/user/installations"), true);
        let page = HttpInstallationsTransport
            .list_installations(&provider, TOKEN)
            .await
            .expect("scripted page");
        assert_eq!(page.installations.len(), 1);
        assert_eq!(page.installations[0].slug, "acme");
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        let head = requests[0].to_ascii_lowercase();
        assert!(
            head.contains(&format!("authorization: bearer {token}", token = TOKEN.to_lowercase())),
            "the user token must ride as the bearer header"
        );
        assert!(head.contains("per_page=100"), "github discovery pages the request");
        // The token is never carried in the request line/URL.
        assert!(
            !requests[0]
                .lines()
                .next()
                .unwrap_or_default()
                .contains(TOKEN),
            "the token must never appear in the request URL"
        );
    }

    #[tokio::test]
    async fn provider_failures_are_bounded_static_errors_without_credentials() {
        for (status, needle) in [
            ("HTTP/1.1 401 Unauthorized", "no longer authorizes"),
            ("HTTP/1.1 503 Service Unavailable", "HTTP 503"),
        ] {
            let server = ScriptedProvider::serving(status.to_owned(), "{}".to_owned()).await;
            let provider = provider(&server.url("/user/installations"), true);
            let error = HttpInstallationsTransport
                .list_installations(&provider, TOKEN)
                .await
                .expect_err("non-success discovery must fail");
            assert!(
                error.to_string().contains(needle),
                "{status}: {error}"
            );
            assert!(
                !error.to_string().contains(TOKEN),
                "errors must never echo the user token"
            );
        }
        let server = ScriptedProvider::serving("HTTP/1.1 200 OK".to_owned(), "<html>".to_owned())
            .await;
        let provider = provider(&server.url("/user/installations"), true);
        let error = HttpInstallationsTransport
            .list_installations(&provider, TOKEN)
            .await
            .expect_err("an unparseable body is an unavailable view");
        assert!(matches!(error, ExternalAuthError::Unavailable(_)));
        assert!(!error.to_string().contains("<html>"));
    }

    #[tokio::test]
    async fn oversized_responses_are_refused_at_the_cap() {
        let oversized = format!(
            "{{\"installations\":[{{\"id\":1,\"account\":{{\"login\":\"a\"}}{tail}}}]}}",
            tail = ",\"padding\":\"".to_owned() + &"x".repeat(super::MAX_RESPONSE_BYTES) + "\""
        );
        let server = ScriptedProvider::serving("HTTP/1.1 200 OK".to_owned(), oversized).await;
        let provider = provider(&server.url("/user/installations"), true);
        let error = HttpInstallationsTransport
            .list_installations(&provider, TOKEN)
            .await
            .expect_err("oversized bodies must hit the byte cap");
        assert!(
            error.to_string().contains("too large"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn blocked_installation_endpoints_are_refused_before_any_socket() {
        for endpoint in [
            "https://169.254.169.254/user/installations",
            "https://0.0.0.0/user/installations",
            "https://[fe80::dead:beef]/user/installations",
        ] {
            for allow_private in [false, true] {
                let provider = provider(endpoint, allow_private);
                let error = HttpInstallationsTransport
                    .list_installations(&provider, TOKEN)
                    .await
                    .expect_err("kill-path endpoints must be refused before connect");
                assert!(
                    matches!(error, ExternalAuthError::Unavailable(_)),
                    "{endpoint}: {error:?}"
                );
            }
        }
        // Without the opt-in even loopback stays shut.
        let provider = provider("http://127.0.0.1:9/user/installations", false);
        assert!(
            matches!(
                HttpInstallationsTransport
                    .list_installations(&provider, TOKEN)
                    .await,
                Err(ExternalAuthError::Unavailable(_))
            ),
            "loopback discovery requires allow_private_networks"
        );
    }

    // -----------------------------------------------------------------------
    // Service status enrichment (fully mocked transports)
    // -----------------------------------------------------------------------

    use async_trait::async_trait;
    use chrono::{Duration, Utc};
    use uuid::Uuid;

    use crate::secrets::SecretText;

    use super::super::ExternalAuthService;
    use super::super::oauth::{OAuthGrant, OAuthTransport};
    use super::super::store::{ExternalAuthStore, InMemoryExternalAuthStore, NewOAuthTokens};
    use super::InstallationPage;
    use super::super::provider::Provider as ProviderState;
    use libredev_types::ExternalAuthUser;

    /// Records every discovery call so tests can pin the "unsupported
    /// provider ⇒ zero provider traffic" contract and token handling.
    #[derive(Default)]
    struct MockInstallations {
        outcome: std::sync::Mutex<
            Option<Result<InstallationPage, ExternalAuthError>>,
        >,
        seen: std::sync::Mutex<Vec<(String, String)>>,
    }

    impl MockInstallations {
        fn scripted(&self, outcome: Result<InstallationPage, ExternalAuthError>) {
            *self.outcome.lock().expect("lock") = Some(outcome);
        }

        fn seen(&self) -> Vec<(String, String)> {
            self.seen.lock().expect("lock").clone()
        }
    }

    #[async_trait]
    impl InstallationsTransport for MockInstallations {
        async fn list_installations(
            &self,
            provider: &ProviderState,
            access_token: &str,
        ) -> Result<InstallationPage, ExternalAuthError> {
            self.seen
                .lock()
                .expect("lock")
                .push((provider.id.clone(), access_token.to_owned()));
            self.outcome
                .lock()
                .expect("lock")
                .take()
                .unwrap_or_else(|| Ok(InstallationPage::EMPTY))
        }
    }

    struct AlwaysValidOAuth;

    #[async_trait]
    impl OAuthTransport for AlwaysValidOAuth {
        async fn exchange(
            &self,
            _provider: &ProviderState,
            _code: &str,
            _verifier: Option<&str>,
        ) -> Result<OAuthGrant, ExternalAuthError> {
            Err(ExternalAuthError::Internal)
        }

        async fn refresh(
            &self,
            _provider: &ProviderState,
            _refresh_token: &str,
        ) -> Result<OAuthGrant, ExternalAuthError> {
            Err(ExternalAuthError::Internal)
        }

        async fn validate(
            &self,
            _provider: &ProviderState,
            _access_token: &str,
        ) -> Result<ExternalAuthUser, ExternalAuthError> {
            Ok(ExternalAuthUser {
                login: "octocat".to_owned(),
                ..ExternalAuthUser::default()
            })
        }

        async fn revoke(&self, _provider: &ProviderState, _access_token: &str) -> bool {
            true
        }
    }

    fn service_with(
        kind: &str,
    ) -> (ExternalAuthService, Arc<MockInstallations>, Uuid) {
        let store = Arc::new(InMemoryExternalAuthStore::new(Arc::new(
            libredev_crypto::envelope::Keyring::new(7, [9; 32]),
        )));
        let installations = Arc::new(MockInstallations::default());
        let mut configs = vec![ExternalAuthConfig {
            id: "git".to_owned(),
            provider_type: kind.to_owned(),
            client_id: "client".to_owned(),
            client_secret: libredev_config::SecretString::new("client-secret"),
            allow_private_networks: true,
            ..ExternalAuthConfig::default()
        }];
        if kind == "bitbucket-server" {
            configs[0].auth_url =
                "https://git.corp.example/plugins/servlet/oauth/authorize".to_owned();
        }
        let service = ExternalAuthService::with_store(
            &configs,
            Arc::clone(&store) as Arc<dyn ExternalAuthStore>,
            Arc::new(AlwaysValidOAuth) as Arc<dyn OAuthTransport>,
            Some(Url::parse("https://control.example/").expect("access url")),
        )
        .expect("service")
        .with_installations(Arc::clone(&installations) as Arc<dyn InstallationsTransport>);
        let user = Uuid::now_v7();
        (service, installations, user)
    }

    async fn link_user(service: &ExternalAuthService, user: Uuid, access: &str) {
        service
            .store
            .save_link(NewOAuthTokens {
                user_id: user,
                provider_id: "git".to_owned(),
                access_token: SecretText::new(access.to_owned()),
                refresh_token: None,
                expires_at: Some(Utc::now() + Duration::hours(1)),
                provider_username: "octocat".to_owned(),
            })
            .await
            .expect("link saved");
    }

    #[tokio::test]
    async fn authenticated_github_status_lists_installations_and_warns_on_gaps() {
        let (service, installations, user) = service_with("github");
        link_user(&service, user, "ghu_owner-linked-token").await;
        installations.scripted(Ok(InstallationPage {
            installations: vec![
                super::AppInstallation {
                    id: "1".to_owned(),
                    slug: "acme".to_owned(),
                    display_name: "Acme".to_owned(),
                    configured: true,
                },
                super::AppInstallation {
                    id: "2".to_owned(),
                    slug: "retired".to_owned(),
                    display_name: "retired".to_owned(),
                    configured: false,
                },
            ],
            truncated: true,
        }));
        let status = service.status(user, "git").await.expect("status");
        assert!(status.authenticated);
        assert!(status.app_installable);
        assert_eq!(
            status.app_install_url,
            "https://github.com/settings/installations"
        );
        assert!(status.installations_error.is_empty());
        assert!(status.installations_truncated);
        assert_eq!(status.installations.len(), 2);
        assert!(!status.installations[1].configured);
        // Discovery runs with exactly the linked owner's token.
        assert_eq!(
            installations.seen(),
            vec![("git".to_owned(), "ghu_owner-linked-token".to_owned())]
        );
        // No credential material crosses the DTO boundary.
        let wire = serde_json::to_string(&status).expect("status json");
        assert!(!wire.contains("ghu_owner-linked-token"));
    }

    #[tokio::test]
    async fn unsupported_provider_status_never_touches_the_discovery_client() {
        for kind in ["gitlab", "gitea", "bitbucket-cloud", "azure-devops-entra"] {
            let (service, installations, user) = service_with(kind);
            link_user(&service, user, "some-linked-token").await;
            let status = service.status(user, "git").await.expect("status");
            assert!(status.authenticated, "{kind} link validates");
            assert!(!status.app_installable);
            assert!(status.app_install_url.is_empty());
            assert!(status.installations.is_empty());
            assert!(status.installations_error.is_empty());
            assert!(
                installations.seen().is_empty(),
                "{kind} must not dial installation discovery"
            );
        }
    }

    #[tokio::test]
    async fn empty_and_failed_discovery_degrade_to_bounded_status_views() {
        // Empty provider answer: authenticated, empty list, no error.
        let (service, installations, user) = service_with("github");
        link_user(&service, user, "ghu_empty_scope_token").await;
        installations.scripted(Ok(InstallationPage::EMPTY));
        let status = service.status(user, "git").await.expect("status");
        assert!(status.authenticated);
        assert!(status.installations.is_empty());
        assert!(status.installations_error.is_empty());

        // Provider failure: static bounded text, empty view, no token leak.
        installations.scripted(Err(ExternalAuthError::Unavailable(
            "The Git provider returned HTTP 503. Try again.".to_owned(),
        )));
        let status = service.status(user, "git").await.expect("status");
        assert!(status.authenticated, "validate still succeeded");
        assert!(status.installations.is_empty());
        assert_eq!(
            status.installations_error,
            "The Git provider returned HTTP 503. Try again."
        );
        let wire = serde_json::to_string(&status).expect("status json");
        assert!(!wire.contains("ghu_empty_scope_token"));

        // Unauthenticated (no link at all): the install link is still shown
        // so an operator/user can install before connecting, but nothing is
        // dialed and no tokens exist to leak.
        let (service, installations, user) = service_with("github");
        let status = service.status(user, "git").await.expect("status");
        assert!(!status.authenticated);
        assert!(status.app_installable);
        assert!(!status.app_install_url.is_empty());
        assert!(status.installations.is_empty());
        assert!(installations.seen().is_empty());
    }
}

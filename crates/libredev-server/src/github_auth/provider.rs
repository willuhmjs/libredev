//! GitHub OAuth provider surface for the relying-party sign-in flow.
//!
//! One trait, two shapes: the production [`HttpGithubProvider`] speaks the
//! GitHub OAuth app + REST dialect with `reqwest`, and the integration
//! tests script the same trait without network. The trait is deliberately
//! GitHub-shaped (numeric user ids, `/user/emails`, org/team membership)
//! rather than a generic `OAuth2` abstraction — this lane is a distinct
//! GitHub flow, not a multi-provider engine (that is what the
//! `external_auth` linking lane and the OIDC lane each own).
//!
//! Endpoint bases come only from operator configuration (github.com or a
//! GitHub Enterprise Server base URL), never from request input, so the
//! client dials a fixed operator-chosen origin (the same trust posture as
//! the `openidconnect` client used by the OIDC lane).

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use url::Url;

use super::flow::FlowState;

/// The identity namespace for github.com sign-ins; stored as
/// `user_identities.issuer`. GHES deployments namespace under their API
/// base instead, so the same numeric id on two hosts is two identities.
pub const GITHUB_COM_API_BASE: &str = "https://api.github.com";

/// OAuth app authorization endpoints on github.com.
const GITHUB_COM_WEB_BASE: &str = "https://github.com";

/// Scopes always requested: the login, id, and name from `/user` plus the
/// verified-emails endpoint (a verified primary email is mandatory).
pub const BASE_SCOPES: [&str; 2] = ["read:user", "user:email"];

/// The extra scope the org/team allowlists need.
pub const ORG_SCOPE: &str = "read:org";

/// Response failures that mean "the provider refused or answered
/// nonsense": the login attempt is over (4xx to the browser).
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ProviderError {
    /// The token/user endpoint rejected the credential or answered with a
    /// shape this flow cannot consume.
    #[error("the GitHub provider refused the request: {0}")]
    Verification(String),
    /// Network, timeout, TLS, or oversized-response failure.
    #[error("the GitHub provider could not be reached: {0}")]
    Transport(String),
    /// Operator-visible configuration failure (base URL shape).
    #[error("invalid GitHub provider configuration: {0}")]
    Configuration(String),
}

/// Effective endpoint set derived from the (optional) enterprise base URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GithubEndpoints {
    /// Host that serves `/login/oauth/authorize`, `/login/oauth/access_token`,
    /// and `/login/device/code`.
    pub web_base: Url,
    /// Host that serves `/user`, `/user/emails`, and the org/team endpoints
    /// (`https://api.github.com`, or `<enterprise>/api/v3`).
    pub api_base: Url,
}

impl GithubEndpoints {
    /// github.com endpoints.
    #[must_use]
    pub fn github_com() -> Self {
        Self {
            web_base: Url::parse(GITHUB_COM_WEB_BASE).expect("static url"),
            api_base: Url::parse(GITHUB_COM_API_BASE).expect("static url"),
        }
    }

    /// Derive web/API bases from a GitHub Enterprise base URL. The base
    /// must be an `https` origin without path, query, fragment, or
    /// credentials — a bare host like `https://ghe.example.com`. (Plain
    /// `http` is accepted only for an explicit loopback development host.)
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError::Configuration`] for anything that is not
    /// an origin-only URL, or non-`https` off-loopback.
    pub fn from_enterprise_base(raw: &str) -> Result<Self, ProviderError> {
        let url = Url::parse(raw.trim()).map_err(|error| {
            ProviderError::Configuration(format!("enterprise base URL: {error}"))
        })?;
        if url.scheme() != "https"
            && !(url.scheme() == "http"
                && url
                    .host_str()
                    .is_some_and(|host| host == "localhost" || host == "127.0.0.1"))
        {
            return Err(ProviderError::Configuration(
                "the enterprise base URL must be https".to_owned(),
            ));
        }
        if url.path() != "/" && !url.path().is_empty() {
            return Err(ProviderError::Configuration(
                "the enterprise base URL must not carry a path".to_owned(),
            ));
        }
        if url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() {
            return Err(ProviderError::Configuration(
                "the enterprise base URL must be a bare origin".to_owned(),
            ));
        }
        let api_base = url
            .join("api/v3")
            .map_err(|error| ProviderError::Configuration(format!("api base: {error}")))?;
        Ok(Self {
            web_base: url,
            api_base: api_base.clone(),
        })
    }

    /// Value stored as `user_identities.issuer` for this endpoint set.
    #[must_use]
    pub fn issuer(&self) -> String {
        self.api_base.as_str().trim_end_matches('/').to_owned()
    }
}

/// The user record GitHub returns from `GET /user`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubUser {
    pub id: i64,
    pub login: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub avatar_url: String,
}

/// One entry of `GET /user/emails`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubEmail {
    pub email: String,
    #[serde(default)]
    pub primary: bool,
    #[serde(default)]
    pub verified: bool,
}

/// One entry of `GET /user/memberships/orgs` (fields this flow reads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrgMembership {
    /// The organization login.
    pub organization: String,
    /// `active` or `pending`; only active memberships satisfy the gate.
    pub state: String,
}

/// Access token handed back by either grant. GitHub issues no refresh
/// token for OAuth-app grants; the token lives ~8 hours and this lane
/// never persists it past the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubToken {
    pub access_token: String,
}

/// Begin-response fields of GitHub's device authorization
/// (`POST /login/device/code`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceAuthorization {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    pub expires_in: i64,
    pub interval: i64,
}

/// One device-poll outcome (RFC 8628 §3.5 error vocabulary plus success).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevicePoll {
    /// The user approved; GitHub issued the access token.
    Token(GithubToken),
    /// `authorization_pending` — keep polling at the interval.
    Pending,
    /// `slow_down` — the poller must raise its interval.
    SlowDown,
    /// `access_denied` — the user cancelled.
    Denied,
    /// `expired_token` — the code aged out.
    Expired,
    /// Any other refusal (`invalid_grant`, malformed code, …): terminal
    /// and unrecoverable for this code.
    Rejected(String),
}

/// The provider surface the sign-in flow needs.
#[async_trait]
pub trait GithubProvider: Send + Sync {
    /// The identity namespace (`user_identities.issuer`) this provider
    /// binds identities under.
    fn issuer(&self) -> String;

    /// The authorization-code request: client id, derived redirect URI,
    /// the sealed flow's `state`, the `S256` PKCE challenge, and the
    /// scopes effective for the deployment's allowlist posture.
    ///
    /// # Errors
    ///
    /// Configuration failures only (the URL is otherwise built locally).
    fn authorize_url(&self, flow: &FlowState, scopes: &[String]) -> Result<Url, ProviderError>;

    /// Exchange an authorization code with the PKCE verifier.
    ///
    /// # Errors
    ///
    /// [`ProviderError::Verification`] when GitHub refuses the grant,
    /// [`ProviderError::Transport`] on network failure.
    async fn exchange_code(&self, code: &str, verifier: &str)
    -> Result<GithubToken, ProviderError>;

    /// Start GitHub's device authorization for the configured client.
    ///
    /// # Errors
    ///
    /// See [`Self::exchange_code`].
    async fn authorize_device(
        &self,
        scopes: &[String],
    ) -> Result<DeviceAuthorization, ProviderError>;

    /// One poll of the device-code token grant.
    ///
    /// # Errors
    ///
    /// Never returns an error: transport failures surface as
    /// [`DevicePoll::Rejected`], which is terminal for the code.
    async fn poll_device(&self, device_code: &str) -> DevicePoll;

    /// `GET /user` with the access token.
    ///
    /// # Errors
    ///
    /// See [`Self::exchange_code`].
    async fn user(&self, token: &str) -> Result<GithubUser, ProviderError>;

    /// `GET /user/emails` with the access token.
    ///
    /// # Errors
    ///
    /// See [`Self::exchange_code`].
    async fn emails(&self, token: &str) -> Result<Vec<GithubEmail>, ProviderError>;

    /// `GET /user/memberships/orgs` with the access token.
    ///
    /// # Errors
    ///
    /// See [`Self::exchange_code`].
    async fn org_memberships(&self, token: &str) -> Result<Vec<OrgMembership>, ProviderError>;

    /// Whether `login` is a member of `org/team_slug`; a `404` (or a
    /// permission `403` — the calling token may not see the team) is
    /// honestly "not a member", never an error.
    ///
    /// # Errors
    ///
    /// Transport failures only.
    async fn team_member(
        &self,
        token: &str,
        org: &str,
        team_slug: &str,
        login: &str,
    ) -> Result<bool, ProviderError>;
}

// ---------------------------------------------------------------------------
// Production implementation
// ---------------------------------------------------------------------------

/// Bound on any provider response body; GitHub's payloads are all small
/// (the emails list is bounded server-side), so oversize is a hostile or
/// broken answer, not a big legitimate one.
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const GITHUB_API_VERSION: &str = "2022-11-28";

/// `reqwest`-backed provider speaking GitHub's OAuth app + REST dialect.
/// Construction is lazy: every dial builds a fresh client that is screened
/// and address-pinned (see `pinned_http`), so nothing touches the network
/// until a sign-in actually uses the provider.
pub struct HttpGithubProvider {
    endpoints: GithubEndpoints,
    client_id: String,
    client_secret: String,
    redirect_url: String,
}

impl std::fmt::Debug for HttpGithubProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpGithubProvider")
            .field("endpoints", &self.endpoints)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

impl HttpGithubProvider {
    /// Build the provider. Construction is lazy and network-free: address
    /// screening and client construction happen per dial (see
    /// [`Self::pinned_http`]), with redirects disabled and a request
    /// timeout enforced.
    ///
    /// # Errors
    ///
    /// Currently infallible; kept `Result` for parity with fallible
    /// provider backends.
    pub fn new(
        endpoints: GithubEndpoints,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_url: impl Into<String>,
    ) -> Result<Self, ProviderError> {
        Ok(Self {
            endpoints,
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            redirect_url: redirect_url.into(),
        })
    }

    fn authorize_form(&self, extra: Vec<(String, String)>) -> Vec<(String, String)> {
        let mut form = vec![("client_id".to_owned(), self.client_id.clone())];
        form.extend(extra);
        form
    }

    /// Spec 18 item 15 (SSRF): build a one-shot HTTP client for `url` whose
    /// destination was resolved and screened through the shared address
    /// policy (`crate::net::validated_dial`), with the connection pinned to
    /// the validated addresses so connect cannot re-resolve DNS into a
    /// blocked range. An operator-configured GHES base may live on a private
    /// network (mirroring the OIDC lane's discovery posture,
    /// `allow_private_networks = true`); cloud metadata, link-local,
    /// unspecified, and multicast targets are refused regardless. Redirects
    /// stay disabled so a screened answer cannot be steered afterwards.
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError::Verification`] with the policy reason when
    /// the host is missing, unresolvable, or resolves to a blocked address,
    /// and [`ProviderError::Transport`] on client-build failures.
    async fn pinned_http(url: &Url) -> Result<reqwest::Client, ProviderError> {
        let dial = crate::net::validated_dial(url, true)
            .await
            .map_err(ProviderError::Verification)?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT);
        if let Some(host) = dial.host() {
            builder = builder.resolve_to_addrs(host, dial.addresses());
        }
        builder
            .build()
            .map_err(|error| ProviderError::Transport(error.to_string()))
    }

    async fn post_form(
        &self,
        url: &Url,
        form: Vec<(String, String)>,
    ) -> Result<serde_json::Value, ProviderError> {
        let http = Self::pinned_http(url).await?;
        let response = http
            .post(url.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&form)
            .send()
            .await
            .map_err(|error| ProviderError::Transport(error.to_string()))?;
        decode_json(response).await
    }

    async fn get_json(&self, path: &str, token: &str) -> Result<serde_json::Value, ProviderError> {
        let url = self
            .endpoints
            .api_base
            .join(path)
            .map_err(|error| ProviderError::Configuration(format!("api path: {error}")))?;
        let http = Self::pinned_http(&url).await?;
        let response = http
            .get(url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await
            .map_err(|error| ProviderError::Transport(error.to_string()))?;
        decode_json(response).await
    }

    /// Shared device-grant poll: GitHub answers `200` with either the
    /// token or the RFC 8628 error field.
    async fn poll_device_inner(&self, device_code: &str) -> DevicePoll {
        let url = match self.endpoints.web_base.join("login/oauth/access_token") {
            Ok(url) => url,
            Err(error) => return DevicePoll::Rejected(format!("token url: {error}")),
        };
        let form = self.authorize_form(vec![
            ("device_code".to_owned(), device_code.to_owned()),
            ("grant_type".to_owned(), DEVICE_GRANT_TYPE.to_owned()),
        ]);
        match self.post_form(&url, form).await {
            Err(ProviderError::Transport(detail)) => DevicePoll::Rejected(detail),
            Err(ProviderError::Verification(detail) | ProviderError::Configuration(detail)) => {
                DevicePoll::Rejected(detail)
            }
            Ok(body) => match body.get("error").and_then(serde_json::Value::as_str) {
                Some("authorization_pending") => DevicePoll::Pending,
                Some("slow_down") => DevicePoll::SlowDown,
                Some("access_denied") => DevicePoll::Denied,
                Some("expired_token") => DevicePoll::Expired,
                Some(error) => DevicePoll::Rejected(error.to_owned()),
                None => body
                    .get("access_token")
                    .and_then(serde_json::Value::as_str)
                    .filter(|token| !token.is_empty())
                    .map_or_else(
                        || DevicePoll::Rejected("missing access_token".to_owned()),
                        |token| {
                            DevicePoll::Token(GithubToken {
                                access_token: token.to_owned(),
                            })
                        },
                    ),
            },
        }
    }
}

/// RFC 8628 §3.4 grant type for the device-code token poll.
pub const DEVICE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";

#[async_trait]
impl GithubProvider for HttpGithubProvider {
    fn issuer(&self) -> String {
        self.endpoints.issuer()
    }

    fn authorize_url(&self, flow: &FlowState, scopes: &[String]) -> Result<Url, ProviderError> {
        let mut url = self
            .endpoints
            .web_base
            .join("login/oauth/authorize")
            .map_err(|error| ProviderError::Configuration(format!("authorize url: {error}")))?;
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("client_id", &self.client_id)
                .append_pair("redirect_uri", &self.redirect_url)
                .append_pair("scope", &scopes.join(" "))
                .append_pair("state", &flow.state)
                .append_pair("code_challenge", &flow.pkce_challenge())
                .append_pair("code_challenge_method", "S256");
        }
        Ok(url)
    }

    async fn exchange_code(
        &self,
        code: &str,
        verifier: &str,
    ) -> Result<GithubToken, ProviderError> {
        let url = self
            .endpoints
            .web_base
            .join("login/oauth/access_token")
            .map_err(|error| ProviderError::Configuration(format!("token url: {error}")))?;
        let form = self.authorize_form(vec![
            ("redirect_uri".to_owned(), self.redirect_url.clone()),
            ("client_secret".to_owned(), self.client_secret.clone()),
            ("code".to_owned(), code.to_owned()),
            ("code_verifier".to_owned(), verifier.to_owned()),
            ("grant_type".to_owned(), "authorization_code".to_owned()),
        ]);
        let body = self.post_form(&url, form).await?;
        if let Some(error) = body.get("error").and_then(serde_json::Value::as_str) {
            return Err(ProviderError::Verification(error.to_owned()));
        }
        body.get("access_token")
            .and_then(serde_json::Value::as_str)
            .filter(|token| !token.is_empty())
            .map(|token| GithubToken {
                access_token: token.to_owned(),
            })
            .ok_or_else(|| ProviderError::Verification("missing access_token".to_owned()))
    }

    async fn authorize_device(
        &self,
        scopes: &[String],
    ) -> Result<DeviceAuthorization, ProviderError> {
        let url = self
            .endpoints
            .web_base
            .join("login/device/code")
            .map_err(|error| ProviderError::Configuration(format!("device url: {error}")))?;
        // The device flow carries the same scopes as the code flow so the
        // post-authorization policy sees identical claims.
        let form = self.authorize_form(vec![("scope".to_owned(), scopes.join(" "))]);
        let body = self.post_form(&url, form).await?;
        let string_field = |name: &str| -> Result<String, ProviderError> {
            body.get(name)
                .and_then(serde_json::Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| {
                    ProviderError::Verification(format!("device response missing {name}"))
                })
        };
        Ok(DeviceAuthorization {
            device_code: string_field("device_code")?,
            user_code: string_field("user_code")?,
            verification_uri: string_field("verification_uri")?,
            verification_uri_complete: body
                .get("verification_uri_complete")
                .and_then(serde_json::Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_owned),
            expires_in: body
                .get("expires_in")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(DEFAULT_DEVICE_EXPIRY_SECS),
            interval: body
                .get("interval")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(DEFAULT_DEVICE_INTERVAL_SECS),
        })
    }

    async fn poll_device(&self, device_code: &str) -> DevicePoll {
        self.poll_device_inner(device_code).await
    }

    async fn user(&self, token: &str) -> Result<GithubUser, ProviderError> {
        let body = self.get_json("user", token).await?;
        serde_json::from_value(body)
            .map_err(|error| ProviderError::Verification(format!("user payload: {error}")))
    }

    async fn emails(&self, token: &str) -> Result<Vec<GithubEmail>, ProviderError> {
        let body = self.get_json("user/emails", token).await?;
        serde_json::from_value(body)
            .map_err(|error| ProviderError::Verification(format!("emails payload: {error}")))
    }

    async fn org_memberships(&self, token: &str) -> Result<Vec<OrgMembership>, ProviderError> {
        let body = self.get_json("user/memberships/orgs", token).await?;
        let entries = body
            .as_array()
            .ok_or_else(|| ProviderError::Verification("memberships payload".to_owned()))?;
        Ok(entries
            .iter()
            .map(|entry| OrgMembership {
                organization: entry
                    .pointer("/organization/login")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                state: entry
                    .get("state")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            })
            .collect())
    }

    async fn team_member(
        &self,
        token: &str,
        org: &str,
        team_slug: &str,
        login: &str,
    ) -> Result<bool, ProviderError> {
        let path = format!("orgs/{org}/teams/{team_slug}/memberships/{login}");
        let url = self
            .endpoints
            .api_base
            .join(&path)
            .map_err(|error| ProviderError::Configuration(format!("team url: {error}")))?;
        let http = Self::pinned_http(&url).await?;
        let response = http
            .get(url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"))
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await
            .map_err(|error| ProviderError::Transport(error.to_string()))?;
        let status = response.status();
        if status == reqwest::StatusCode::OK {
            return Ok(true);
        }
        // A team the token cannot see is honestly "not a member"
        // (mirrors Coder's treatment of membership-lookup errors).
        if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::FORBIDDEN {
            return Ok(false);
        }
        Err(ProviderError::Verification(format!(
            "team lookup answered {status}"
        )))
    }
}

/// Scopes for a `requires_org_scope` posture.
#[must_use]
pub fn scopes_for(requires_org_scope: bool) -> Vec<String> {
    let mut scopes: Vec<String> = BASE_SCOPES
        .iter()
        .map(|scope| (*scope).to_owned())
        .collect();
    if requires_org_scope {
        scopes.push(ORG_SCOPE.to_owned());
    }
    scopes
}

/// Fallback device-code lifetime when GitHub omits `expires_in`
/// (GitHub's documented value is 900 seconds).
pub const DEFAULT_DEVICE_EXPIRY_SECS: i64 = 900;
/// RFC 8628 §3.2 fallback polling interval when GitHub omits `interval`.
pub const DEFAULT_DEVICE_INTERVAL_SECS: i64 = 5;

async fn decode_json(response: reqwest::Response) -> Result<serde_json::Value, ProviderError> {
    let status = response.status();
    let bytes = response
        .bytes()
        .await
        .map_err(|error| ProviderError::Transport(error.to_string()))?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(ProviderError::Transport("oversized response".to_owned()));
    }
    let body: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| ProviderError::Transport(format!("non-JSON response: {error}")))?;
    if status.is_success() {
        return Ok(body);
    }
    // GitHub's REST errors carry {message, documentation_url}; the OAuth
    // endpoints carry {error, error_description}. Surface the machine
    // token; the full cause stays in server logs.
    let detail = body
        .get("error")
        .and_then(serde_json::Value::as_str)
        .or_else(|| body.get("message").and_then(serde_json::Value::as_str))
        .unwrap_or("provider error")
        .to_owned();
    Err(ProviderError::Verification(format!("{status}: {detail}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn enterprise_base_derives_grhp_bases() {
        let endpoints = GithubEndpoints::from_enterprise_base("https://ghe.example.com/")
            .expect("valid ghes base");
        assert_eq!(endpoints.web_base.as_str(), "https://ghe.example.com/");
        assert_eq!(
            endpoints.api_base.as_str(),
            "https://ghe.example.com/api/v3"
        );
        assert_eq!(endpoints.issuer(), "https://ghe.example.com/api/v3");
        assert_eq!(GithubEndpoints::github_com().issuer(), GITHUB_COM_API_BASE);
    }

    #[test]
    fn enterprise_base_rejects_shaped_urls() {
        for raw in [
            "http://ghe.internal",
            "https://ghe.example.com/some/path",
            "https://ghe.example.com?next=1",
            "https://user@ghe.example.com",
            "not a url",
        ] {
            assert!(
                GithubEndpoints::from_enterprise_base(raw).is_err(),
                "must reject {raw:?}"
            );
        }
        assert!(GithubEndpoints::from_enterprise_base("http://localhost:8443").is_ok());
    }

    #[test]
    fn authorize_url_carries_state_and_pkce() {
        let provider = HttpGithubProvider::new(
            GithubEndpoints::github_com(),
            "client-id",
            "client-secret",
            "https://libredev.test/api/v1/auth/github/callback",
        )
        .expect("provider");
        let flow = FlowState::new("/", Utc::now()).expect("flow");
        let url = provider
            .authorize_url(&flow, &scopes_for(true))
            .expect("authorize url");
        assert_eq!(url.path(), "/login/oauth/authorize");
        assert_eq!(url.host_str(), Some("github.com"));
        let query: Vec<(String, String)> = url
            .query_pairs()
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
        let get = |key: &str| {
            query
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.clone())
        };
        assert_eq!(get("client_id").as_deref(), Some("client-id"));
        assert_eq!(
            get("redirect_uri").as_deref(),
            Some("https://libredev.test/api/v1/auth/github/callback")
        );
        assert_eq!(get("state").as_deref(), Some(flow.state.as_str()));
        assert_eq!(get("code_challenge_method").as_deref(), Some("S256"));
        assert_eq!(
            get("code_challenge").as_deref(),
            Some(flow.pkce_challenge().as_str())
        );
        assert_eq!(
            get("scope").as_deref(),
            Some("read:user user:email read:org")
        );
    }
}

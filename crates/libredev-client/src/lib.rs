//! Thin typed async client for the libredev control plane.
//!
//! One method per spec 02 endpoint group over `reqwest` (rustls only).
//! No retries; non-2xx responses decode into the spec 17 error envelope.
//! Wire types come from `libredev_types` with its `utoipa` feature off.
//!
//! Custom trust roots are threaded through one reviewed policy: when a
//! caller installs a `rustls::ClientConfig` via [`Client::with_tls`] (the
//! typed-client seam behind the CLI's `--client-tls-ca-file`), that single
//! config *replaces* the default roots for every dial — all `reqwest`
//! requests (including SSE streams and handoff redirect probes) and the
//! parameter-evaluation WebSocket. Without it, the compiled-in default
//! roots apply, exactly as before the seam.

// Every method fails exactly through `Error` (transport or decoded API
// envelope); an `# Errors` block on each of ~100 thin wrappers would restate
// the same sentence.
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::doc_markdown,
    // Unsupported catalog methods intentionally preserve the async client API
    // while returning a ready error without performing I/O.
    clippy::unused_async,
    clippy::unused_async_trait_impl
)]

pub mod agent_events;
// Autostart parameter-mismatch preflight lane: typed read beside the
// server's `workspaces/autostart_preflight.rs` route (no `endpoints.rs`
// growth; DTOs shared through `libredev-types`).
pub mod autostart;
// Value-free build-secret metadata read; shared DTO through `libredev-types`.
pub mod build_secrets;
pub mod deployment;
// Dotfiles server-route lane (reports/dotfiles-server-route.md): typed
// self-service read/write beside the server's `users/dotfiles.rs` route;
// DTOs shared through `libredev-types`, no `endpoints.rs` growth.
pub mod dotfiles;
pub mod endpoints;
pub mod external_agent;
// External-auth app-installation SDK lane (reports/external-provider-compatibility-installations.md):
// typed reads over the existing status route, no `endpoints.rs` growth.
pub mod external_auth_installations;
pub mod fleet_updates;
pub mod oauth2;
pub mod oidc_claims;
pub mod port_shares;
// Atomic active-version preset bulk invalidation lane
// (reports/active-version-preset-invalidation.md): typed call beside the
// server's `prebuilds/handlers.rs` bulk route; the view DTO is module-owned
// pending the OpenAPI surface handoff. No `endpoints.rs` growth.
pub mod prebuild_invalidation;
pub mod presets;
pub mod setup;
pub mod template_tags;
pub mod template_principals;
// Lifecycle-policy management surface (reports/template-lifecycle-policy-management.md):
// typed sparse read/write of `failure_ttl_ms`, `dormant_after_ms`,
// `auto_delete_when_dormant_ms`, `activity_bump_ms`, and
// `allow_user_cancel_jobs` over the existing template PATCH and schedule
// routes; no `endpoints.rs` growth, no new server routes.
pub mod template_policies;
pub mod template_version_cleanup;
pub mod template_version_compare;
pub mod workspace_operations;
pub mod workspace_proxy;
// Organization-safe workspace target resolution lane
// (reports/cli-organization-safe-resolution.md): bounded `owner/name` and
// bare-name resolution over the existing `GET /workspaces` filters plus the
// id read with a UUID-shaped-name 404 fallback. Built only on existing
// public primitives; no `endpoints.rs` growth, no new server routes.
pub mod workspace_resolution;
// Operational SDK families lane (reports/operational-sdk-families-lane.md).
pub mod account;
pub mod connectionlog;
pub mod insights;
pub mod notifications;
pub mod sharing_policy;
// Mounted domain SDK modules lane (reports/domain-sdk-modules-account-recovery.md):
// app management, firewall audit, web push, and token-key rotation.
pub mod apps;
pub mod firewall;
pub mod rotation;
pub mod webpush;
// Runtime profile collection lane (reports/runtime-profile-collection.md):
// raw-byte profile client beside the server's `debug/profile.rs` route;
// DTOs shared through `libredev-types`, no `endpoints.rs` growth.
pub mod profiling;
// Agent resource-sample reads lane (reports/resource-statistics-pipeline.md):
// typed read of the additive `resource_stats` projection on the EXISTING
// `GET /agents/{agent_id}` route beside the server's
// `agents/resource_stats.rs` store; no new route, no `endpoints.rs` growth.
pub mod resource_stats;
// Support-bundle agent diagnostics lane (reports/support-bundle-agent-diagnostics.md):
// raw-byte client for the workspace-read-authorized debug-log proxy beside
// the server's `agents/debug_proxy.rs` route; no `endpoints.rs` growth.
pub mod support_bundle_agent;

pub use endpoints::{Cursor, DownloadedFile, ListQuery, ListWorkspacesQuery, ProvisionerJobsQuery};

use serde::de::DeserializeOwned;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use thiserror::Error;

pub use libredev_types as types;
pub use libredev_types::{
    ApiError, CSRF_COOKIE_NAME, CSRF_HEADER_NAME, ErrorCode, Page, PageParams, SESSION_COOKIE_NAME,
};

/// Everything that can go wrong on a call.
#[derive(Debug, Error)]
pub enum Error {
    /// Transport failure (DNS, TLS, connection reset).
    #[error("transport error: {0}")]
    Transport(#[from] reqwest::Error),
    /// WebSocket handshake or frame transport failure.
    #[error("websocket error: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),
    /// A WebSocket URL or frame violated the evaluation protocol.
    #[error("websocket protocol error: {0}")]
    WebSocketProtocol(String),
    /// Server answered with the spec 17 error envelope.
    #[error("api error ({status}): {error}")]
    Api {
        /// HTTP status.
        status: u16,
        /// Decoded envelope.
        error: ApiError,
    },
    /// Non-2xx response without a decodable envelope.
    #[error("unexpected status {status}: {body}")]
    Status {
        /// HTTP status.
        status: u16,
        /// Raw body, truncated.
        body: String,
    },
    /// The endpoint has no implementation on the current server contract,
    /// so the call is refused client-side without touching the network.
    /// Each site documents what the server actually offers instead (or the
    /// lane that owns the route); this keeps absent surfaces from reading
    /// as ordinary `NOT_FOUND` phantoms.
    #[error("unsupported endpoint {endpoint}: {reason}")]
    Unsupported {
        /// Canonical endpoint identifier (e.g. `PUT /token-policy`).
        endpoint: &'static str,
        /// Why this is refused, and what to use instead when known.
        reason: &'static str,
    },
    /// A stream frame's payload did not decode into the requested type.
    #[error("invalid stream event: {0}")]
    Decode(#[from] serde_json::Error),
    /// A same-origin browser handoff did not contain the expected redirect.
    #[error("invalid browser handoff: {0}")]
    InvalidHandoff(String),
}

/// Result alias for client calls.
pub type Result<T> = std::result::Result<T, Error>;

/// Client bound to one control-plane base URL and an optional credential.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base_url: String,
    cookies: Option<Arc<Mutex<CookieJar>>>,
    bearer_auth: bool,
    /// Retained for the independent WebSocket handshake; never included in Debug.
    bearer_token: Option<String>,
    /// Custom trust policy installed by the `*_with_tls` constructors (the
    /// typed-client seam for the CLI's `--client-tls-ca-file`, gate 117):
    /// when `Some`, its root store *replaces* the compiled-in default roots
    /// for every HTTPS dial this client makes — reqwest requests, the
    /// parameter-evaluation WebSocket, and the browser-handoff redirect
    /// probes — exactly as the CLI's resolved bundle replaces defaults for
    /// `ControlPlane`/`HttpClient` (gate 112). The policy is shared by
    /// `Arc` and never rebuilt, so all transports verify against one
    /// reviewed `ClientConfig`; nothing here ever adds default roots to
    /// it. Never included in Debug.
    tls: Option<Arc<rustls::ClientConfig>>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
struct GithubConversionInitiation {
    state: String,
    expires_at: String,
    login_url: String,
    user_id: String,
    admin_initiated: bool,
}

/// The same-origin portion of a GitHub conversion. The external GitHub
/// authorization and callback are deliberately left to a browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubConversionHandoff {
    pub state: String,
    pub expires_at: String,
    pub login_url: String,
    pub user_id: String,
    pub admin_initiated: bool,
    pub authorization_url: String,
}

#[derive(Clone)]
struct Cookie {
    value: String,
    expires_at: Option<SystemTime>,
    secure: bool,
}

impl Cookie {
    fn new(value: String) -> Self {
        Self {
            value,
            expires_at: None,
            secure: true,
        }
    }
}

const GITHUB_FLOW_COOKIE_NAME: &str = "__Host-libredev_github_flow";
const GITHUB_CONVERSION_COOKIE_NAME: &str = "__Host-libredev_github_convert";

#[derive(Default)]
struct CookieJar {
    session_token: Option<Cookie>,
    csrf_token: Option<Cookie>,
    github_flow: Option<Cookie>,
    github_conversion: Option<Cookie>,
}

impl CookieJar {
    fn header_value(&mut self, now: SystemTime, url: &reqwest::Url) -> Option<String> {
        let mut pairs = Vec::with_capacity(4);
        let Self {
            session_token,
            csrf_token,
            github_flow,
            github_conversion,
        } = self;
        for (name, target) in [
            (SESSION_COOKIE_NAME, session_token),
            (CSRF_COOKIE_NAME, csrf_token),
            (GITHUB_FLOW_COOKIE_NAME, github_flow),
            (GITHUB_CONVERSION_COOKIE_NAME, github_conversion),
        ] {
            if target
                .as_ref()
                .is_some_and(|cookie| cookie.expires_at.is_some_and(|expiry| expiry <= now))
            {
                *target = None;
            }
            let Some(cookie) = target.as_ref() else {
                continue;
            };
            if cookie.secure && !secure_transport_allowed(url) {
                continue;
            }
            pairs.push(format!("{name}={}", cookie.value));
        }
        (!pairs.is_empty()).then(|| pairs.join("; "))
    }

    fn capture(&mut self, set_cookie: &str, now: SystemTime, url: &reqwest::Url) {
        let mut parts = set_cookie.split(';');
        let Some((name, value)) = parts.next().and_then(|pair| pair.trim().split_once('=')) else {
            return;
        };
        let name = name.trim();
        if name != SESSION_COOKIE_NAME
            && name != CSRF_COOKIE_NAME
            && name != GITHUB_FLOW_COOKIE_NAME
            && name != GITHUB_CONVERSION_COOKIE_NAME
        {
            return;
        }
        let mut max_age = None;
        let mut expires = None;
        let mut secure = false;
        for attribute in parts {
            let attribute = attribute.trim();
            if attribute.eq_ignore_ascii_case("secure") {
                secure = true;
                continue;
            }
            let Some((key, value)) = attribute.split_once('=') else {
                continue;
            };
            if key.trim().eq_ignore_ascii_case("max-age") {
                max_age = value.trim().parse::<i64>().ok();
            } else if key.trim().eq_ignore_ascii_case("expires") {
                expires = parse_http_date(value.trim());
            }
        }
        if secure && !secure_transport_allowed(url) {
            return;
        }
        let target = match name {
            SESSION_COOKIE_NAME => &mut self.session_token,
            CSRF_COOKIE_NAME => &mut self.csrf_token,
            GITHUB_FLOW_COOKIE_NAME => &mut self.github_flow,
            GITHUB_CONVERSION_COOKIE_NAME => &mut self.github_conversion,
            _ => return,
        };
        let cleared = value.is_empty()
            || max_age.is_some_and(|seconds| seconds <= 0)
            || (max_age.is_none() && expires.is_some_and(|expiry| expiry <= now));
        if cleared {
            *target = None;
            return;
        }
        let expires_at = match max_age {
            Some(seconds) if seconds > 0 => now.checked_add(Duration::from_secs(
                u64::try_from(seconds).unwrap_or(u64::MAX),
            )),
            Some(_) => None,
            None => expires,
        };
        if (max_age.is_some() && expires_at.is_none())
            || expires_at.is_some_and(|expiry| expiry <= now)
        {
            *target = None;
            return;
        }
        *target = Some(Cookie {
            value: value.to_owned(),
            expires_at,
            secure,
        });
    }
}

impl fmt::Debug for CookieJar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieJar")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "csrf_token",
                &self.csrf_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "github_flow",
                &self.github_flow.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "github_conversion",
                &self.github_conversion.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("base_url", &self.base_url)
            .field("cookies", &self.cookies)
            .field("bearer_auth", &self.bearer_auth)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Build a client for `base_url` (e.g. `http://127.0.0.1:3001`) sending
    /// `Authorization: Bearer <token>` on every request.
    ///
    /// This keeps the compiled-in default trust roots; for a deployment
    /// behind a private CA use [`Self::with_tls`] with the reviewed policy.
    #[must_use]
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self::with_credential(base_url.into(), Some(token.into()), None, None)
    }

    /// Build an unauthenticated client (public endpoints, login flows).
    #[must_use]
    pub fn anonymous(base_url: impl Into<String>) -> Self {
        Self::with_credential(base_url.into(), None, None, None)
    }

    /// Build a client that stores session, CSRF, and GitHub browser-flow cookies
    /// returned by login, bootstrap, or account conversion, then sends them on
    /// subsequent same-origin requests.
    #[must_use]
    pub fn cookie_jar(base_url: impl Into<String>) -> Self {
        Self::with_credential(base_url.into(), None, Some(CookieJar::default()), None)
    }

    /// Build a cookie-authenticated client from an existing session and CSRF
    /// token. The values are kept in memory and redacted from debug output;
    /// GitHub conversion cookies are captured separately when received.
    #[must_use]
    pub fn with_cookies(
        base_url: impl Into<String>,
        session_token: impl Into<String>,
        csrf_token: impl Into<String>,
    ) -> Self {
        let session_token = session_token.into();
        let csrf_token = csrf_token.into();
        Self::with_credential(
            base_url.into(),
            None,
            Some(CookieJar {
                session_token: (!session_token.is_empty()).then(|| Cookie::new(session_token)),
                csrf_token: (!csrf_token.is_empty()).then(|| Cookie::new(csrf_token)),
                ..CookieJar::default()
            }),
            None,
        )
    }

    /// Build a bearer client with a custom trust policy — the additive
    /// custom-CA seam behind the CLI's `--client-tls-ca-file` (gate 117).
    ///
    /// When `tls` is `Some`, its root store **replaces** the compiled-in
    /// default roots (private-CA parity with the CLI's resolved bundle,
    /// gate 112): every HTTPS request, the parameter-evaluation WebSocket
    /// dial, and the browser-handoff redirect probes of this client verify
    /// against exactly this one `ClientConfig` — it is never merged with
    /// defaults and never rebuilt per dial. Passing `None` preserves the
    /// default roots, exactly as [`Self::new`].
    ///
    /// Parsing (PEM bundle → `ClientConfig`) stays on the caller side so an
    /// unreadable or malformed file fails where it is reviewed, with
    /// credential-safe errors, before any network request; the CLI does
    /// this during `Context::resolve`. This client stores the reviewed
    /// config by `Arc` only and can surface it back verbatim through
    /// [`Self::tls_policy`], which lets callers prove with `Arc::ptr_eq`
    /// that HTTP and WebSocket transports share one policy.
    #[must_use]
    pub fn with_tls(
        base_url: impl Into<String>,
        token: impl Into<String>,
        tls: Option<Arc<rustls::ClientConfig>>,
    ) -> Self {
        Self::with_credential(base_url.into(), Some(token.into()), None, tls)
    }

    /// [`Self::anonymous`] with the custom trust policy of [`Self::with_tls`].
    #[must_use]
    pub fn anonymous_with_tls(
        base_url: impl Into<String>,
        tls: Option<Arc<rustls::ClientConfig>>,
    ) -> Self {
        Self::with_credential(base_url.into(), None, None, tls)
    }

    /// [`Self::cookie_jar`] with the custom trust policy of [`Self::with_tls`].
    #[must_use]
    pub fn cookie_jar_with_tls(
        base_url: impl Into<String>,
        tls: Option<Arc<rustls::ClientConfig>>,
    ) -> Self {
        Self::with_credential(base_url.into(), None, Some(CookieJar::default()), tls)
    }

    fn with_credential(
        base_url: impl Into<String>,
        token: Option<String>,
        cookies: Option<CookieJar>,
        tls: Option<Arc<rustls::ClientConfig>>,
    ) -> Self {
        let base_url = base_url.into();
        let bearer_token = token.clone();
        let bearer_auth = token.is_some();
        let mut builder = reqwest::Client::builder().default_headers({
            let mut headers = reqwest::header::HeaderMap::new();
            if let Some(token) = token
                && let Ok(value) =
                    reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
            {
                headers.insert(reqwest::header::AUTHORIZATION, value);
            }
            headers
        });
        // Reuse the reviewed policy rather than build a second trust
        // decision: reqwest verifies with exactly this `ClientConfig`
        // (and only its roots) when one is set; without one the default
        // rustls trust store applies, unchanged.
        if let Some(config) = tls.as_deref() {
            builder = builder.tls_backend_preconfigured(config.clone());
        }
        let http = builder
            .build()
            .expect("reqwest client with default builder settings and an optional preconfigured trust policy");
        Self {
            http,
            base_url: normalize_base(&base_url),
            cookies: cookies.map(|jar| Arc::new(Mutex::new(jar))),
            bearer_auth,
            bearer_token,
            tls,
        }
    }

    /// The normalized API base (no trailing slash).
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The custom trust policy installed by the `*_with_tls` constructors,
    /// or `None` when this client keeps the compiled-in default roots.
    ///
    /// The returned `Arc` is the very config every transport of this client
    /// dials with (reqwest requests, the parameter-evaluation WebSocket,
    /// and the redirect probes); callers threading `--client-tls-ca-file`
    /// use `Arc::ptr_eq` against their resolved policy to prove there is
    /// one reviewed root store, not a second conflicting one.
    #[must_use]
    pub fn tls_policy(&self) -> Option<&Arc<rustls::ClientConfig>> {
        self.tls.as_ref()
    }

    /// Redirect-probe transport for the browser-handoff flows: the same
    /// custom trust policy as every other dial of this client, with
    /// redirects never followed.
    pub(crate) fn probe_client(&self) -> std::result::Result<reqwest::Client, reqwest::Error> {
        let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
        if let Some(config) = self.tls.as_deref() {
            builder = builder.tls_backend_preconfigured(config.clone());
        }
        builder.build()
    }

    /// The WebSocket TLS connector matching the HTTP transport: when a
    /// custom policy is installed, `wss://` dials pin the very same
    /// `ClientConfig` (one root store, both transports); otherwise the
    /// `None` connector keeps tokio-tungstenite's compiled-in default
    /// roots, exactly as before the seam.
    pub(crate) fn ws_connector(&self) -> Option<tokio_tungstenite::Connector> {
        self.tls
            .as_ref()
            .map(|config| tokio_tungstenite::Connector::Rustls(Arc::clone(config)))
    }

    fn credential_headers_for_url(
        &self,
        method: &reqwest::Method,
        url: &str,
    ) -> (Option<String>, Option<String>) {
        let Some(cookies) = &self.cookies else {
            return (None, None);
        };
        let Ok(url) = reqwest::Url::parse(url) else {
            return (None, None);
        };
        let mut jar = cookies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cookie_header = jar.header_value(SystemTime::now(), &url);
        let csrf_header = if self.bearer_auth
            || is_safe_method(method)
            || jar
                .csrf_token
                .as_ref()
                .is_some_and(|cookie| cookie.secure && !secure_transport_allowed(&url))
        {
            None
        } else {
            jar.csrf_token.as_ref().map(|cookie| cookie.value.clone())
        };
        (cookie_header, csrf_header)
    }

    fn capture_cookies(&self, response: &reqwest::Response) {
        let Some(cookies) = &self.cookies else {
            return;
        };
        let values: Vec<String> = response
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .map(str::to_owned)
            .collect();
        if values.is_empty() {
            return;
        }
        let url = response.url().clone();
        let mut jar = cookies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for value in values {
            jar.capture(&value, SystemTime::now(), &url);
        }
    }

    /// Start self-service GitHub account conversion with a browser-style cookie
    /// jar and return the external authorization URL without following it.
    ///
    /// This is intentionally a handoff, not a claim that reqwest completed the
    /// GitHub flow. The caller must use a browser for GitHub and the callback;
    /// bearer-only and cookieless CLI clients are refused before any I/O.
    ///
    /// # Errors
    ///
    /// Returns `Unsupported` for non-browser credentials, transport/API errors,
    /// or a malformed same-origin handoff.
    pub async fn begin_github_conversion(
        &self,
        password: &str,
        redirect: &str,
    ) -> Result<GithubConversionHandoff> {
        if self.bearer_auth || self.cookies.is_none() {
            return Err(Error::Unsupported {
                endpoint: "POST /users/me/github/convert + GitHub browser callback",
                reason: "GitHub conversion requires a browser cookie jar; bearer-only CLI clients are refused",
            });
        }
        let initiation: GithubConversionInitiation = self
            .json(
                reqwest::Method::POST,
                "/users/me/github/convert".to_owned(),
                None::<serde_json::Value>,
                Some(serde_json::json!({"password": password, "redirect": redirect})),
            )
            .await?;
        let response = self.github_login_redirect(&initiation.login_url).await?;
        let authorization_url = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                Error::InvalidHandoff("GitHub login did not return a Location header".to_owned())
            })?
            .to_owned();
        Ok(GithubConversionHandoff {
            state: initiation.state,
            expires_at: initiation.expires_at,
            login_url: initiation.login_url,
            user_id: initiation.user_id,
            admin_initiated: initiation.admin_initiated,
            authorization_url,
        })
    }

    async fn github_login_redirect(&self, login_url: &str) -> Result<reqwest::Response> {
        let path = login_url
            .strip_prefix(API_PREFIX)
            .filter(|path| path.starts_with("/auth/github/login?"))
            .ok_or_else(|| {
                Error::InvalidHandoff("login_url is not a same-origin GitHub login path".to_owned())
            })?;
        let url = format!("{}{API_PREFIX}{path}", self.base_url);
        let (cookie_header, csrf_header) =
            self.credential_headers_for_url(&reqwest::Method::GET, &url);
        // The redirect probe is part of this client's transport: with a
        // custom policy installed it verifies against the very same
        // `ClientConfig`, never a fresh default-roots client.
        let http = self.probe_client()?;
        let mut request = http.get(url);
        if let Some(value) = cookie_header
            && let Ok(value) = reqwest::header::HeaderValue::from_str(&value)
        {
            request = request.header(reqwest::header::COOKIE, value);
        }
        if let Some(value) = csrf_header
            && let Ok(value) = reqwest::header::HeaderValue::from_str(&value)
        {
            request = request.header(CSRF_HEADER_NAME, value);
        }
        let response = request.send().await?;
        if response.status() == reqwest::StatusCode::FOUND {
            self.capture_cookies(&response);
            Ok(response)
        } else {
            self.finalize(response).await
        }
    }
}

fn secure_transport_allowed(url: &reqwest::Url) -> bool {
    if url.scheme() == "https" {
        return true;
    }
    if url.scheme() != "http" {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok_and(|address| address.is_loopback())
}

fn parse_http_date(value: &str) -> Option<SystemTime> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    let (day, month, year, time) = match parts.as_slice() {
        [weekday, day, month, year, time, zone]
            if weekday.ends_with(',') && zone.eq_ignore_ascii_case("GMT") =>
        {
            (*day, *month, (*year).parse::<i32>().ok()?, *time)
        }
        [weekday, date, time, zone]
            if weekday.ends_with(',') && zone.eq_ignore_ascii_case("GMT") =>
        {
            let (day, month, year) = date.split_once('-').and_then(|(day, rest)| {
                let (month, year) = rest.split_once('-')?;
                Some((day, month, year))
            })?;
            let year = year.parse::<i32>().ok()?;
            let year = if year >= 70 { year + 1900 } else { year + 2000 };
            (day, month, year, *time)
        }
        [weekday, month, day, time, year] if !weekday.ends_with(',') => {
            (*day, *month, (*year).parse::<i32>().ok()?, *time)
        }
        _ => return None,
    };
    let month = month_number(month)?;
    let day = day.parse::<u32>().ok()?;
    if day == 0 || day > days_in_month(year, month) {
        return None;
    }
    let (hour, rest) = time.split_once(':')?;
    let (minute, second) = rest.split_once(':')?;
    let hour = hour.parse::<i64>().ok()?;
    let minute = minute.parse::<i64>().ok()?;
    let second = second.parse::<i64>().ok()?;
    if hour > 23 || minute > 59 || second > 60 || hour < 0 || minute < 0 || second < 0 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let seconds = days
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second.min(59))?;
    if let Ok(secs) = u64::try_from(seconds) {
        SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(secs))
    } else {
        SystemTime::UNIX_EPOCH.checked_sub(Duration::from_secs(seconds.unsigned_abs()))
    }
}

fn month_number(month: &str) -> Option<u32> {
    Some(match month.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    })
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 400 == 0 || (year % 4 == 0 && year % 100 != 0) => 29,
        2 => 28,
        _ => 0,
    }
}

fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let year = i64::from(year) - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn normalize_base(base: &str) -> String {
    base.trim_end_matches('/').to_owned()
}

fn is_safe_method(method: &reqwest::Method) -> bool {
    method == reqwest::Method::GET
        || method == reqwest::Method::HEAD
        || method == reqwest::Method::OPTIONS
}

/// Every control-plane route lives under this prefix (spec 22 section 3.7).
pub const API_PREFIX: &str = "/api/v1";

impl Client {
    pub(crate) async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        query: Option<serde_json::Value>,
        body: Option<serde_json::Value>,
    ) -> Result<reqwest::Response> {
        self.send_with_headers(method, path, query, body, &[]).await
    }

    async fn send_with_headers(
        &self,
        method: reqwest::Method,
        path: &str,
        query: Option<serde_json::Value>,
        body: Option<serde_json::Value>,
        extra_headers: &[(reqwest::header::HeaderName, reqwest::header::HeaderValue)],
    ) -> Result<reqwest::Response> {
        let url = format!("{}{API_PREFIX}{path}", self.base_url);
        let (cookie_header, csrf_header) = self.credential_headers_for_url(&method, &url);
        let mut request = self.http.request(method, &url);
        if let Some(value) = cookie_header
            && let Ok(value) = reqwest::header::HeaderValue::from_str(&value)
        {
            request = request.header(reqwest::header::COOKIE, value);
        }
        if let Some(value) = csrf_header
            && let Ok(value) = reqwest::header::HeaderValue::from_str(&value)
        {
            request = request.header(CSRF_HEADER_NAME, value);
        }
        for (name, value) in extra_headers {
            request = request.header(name.clone(), value.clone());
        }
        if let Some(serde_json::Value::Object(map)) = query {
            let pairs: Vec<(String, String)> = map
                .into_iter()
                .filter_map(|(key, value)| match value {
                    serde_json::Value::Null => None,
                    serde_json::Value::String(text) => Some((key, text)),
                    other => Some((key, other.to_string())),
                })
                .collect();
            if !pairs.is_empty() {
                request = request.query(&pairs);
            }
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        self.finalize(request.send().await?).await
    }

    /// Shared response tail for every request shape (JSON, raw bytes,
    /// multipart): capture `Set-Cookie`, then turn non-2xx into the spec 17
    /// `Error::Api` envelope when decodable, else truncated `Error::Status`.
    async fn finalize(&self, response: reqwest::Response) -> Result<reqwest::Response> {
        self.capture_cookies(&response);
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        let body = response.text().await.unwrap_or_default();
        if let Ok(error) = serde_json::from_str::<ApiError>(&body) {
            return Err(Error::Api {
                status: status.as_u16(),
                error,
            });
        }
        let mut body = body;
        truncate_body(&mut body, MAX_ERROR_BODY_BYTES);
        Err(Error::Status {
            status: status.as_u16(),
            body,
        })
    }

    /// Raw-byte GET with identical credential and error handling as JSON
    /// calls; returns the body plus the response `Content-Type`. Serves
    /// success bodies that are not JSON (e.g. `GET /files/{id}`).
    pub(crate) async fn get_bytes(
        &self,
        path: impl Into<String>,
        query: Option<impl serde::Serialize>,
    ) -> Result<(Vec<u8>, Option<String>)> {
        let response = self
            .send(reqwest::Method::GET, &path.into(), to_query(query), None)
            .await?;
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        Ok((response.bytes().await?.to_vec(), content_type))
    }

    /// POST a pre-encoded body (e.g. a hand-built multipart form) under an
    /// explicit content type; the session/bearer credential rides the
    /// request as on every call and non-2xx answers decode identically.
    pub(crate) async fn post_raw(
        &self,
        path: impl Into<String>,
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<reqwest::Response> {
        let method = reqwest::Method::POST;
        let url = format!("{}{API_PREFIX}{}", self.base_url, path.into());
        let (cookie_header, csrf_header) = self.credential_headers_for_url(&method, &url);
        let mut request = self
            .http
            .request(method, &url)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .body(body);
        if let Some(value) = cookie_header
            && let Ok(value) = reqwest::header::HeaderValue::from_str(&value)
        {
            request = request.header(reqwest::header::COOKIE, value);
        }
        if let Some(value) = csrf_header
            && let Ok(value) = reqwest::header::HeaderValue::from_str(&value)
        {
            request = request.header(CSRF_HEADER_NAME, value);
        }
        self.finalize(request.send().await?).await
    }

    pub(crate) async fn json<T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: String,
        query: Option<impl serde::Serialize>,
        body: Option<serde_json::Value>,
    ) -> Result<T> {
        let response = self.send(method, &path, to_query(query), body).await?;
        Ok(response.json::<T>().await?)
    }

    pub(crate) async fn unit(
        &self,
        method: reqwest::Method,
        path: String,
        query: Option<impl serde::Serialize>,
        body: Option<serde_json::Value>,
    ) -> Result<()> {
        self.send(method, &path, to_query(query), body).await?;
        Ok(())
    }

    pub(crate) async fn get<T: DeserializeOwned>(
        &self,
        path: impl Into<String>,
        query: Option<impl serde::Serialize>,
    ) -> Result<T> {
        self.json(reqwest::Method::GET, path.into(), query, None)
            .await
    }

    pub(crate) async fn post<T: DeserializeOwned>(
        &self,
        path: impl Into<String>,
        body: &impl serde::Serialize,
    ) -> Result<T> {
        self.json(
            reqwest::Method::POST,
            path.into(),
            None::<serde_json::Value>,
            Some(to_value(body)),
        )
        .await
    }

    pub(crate) async fn post_unit(
        &self,
        path: impl Into<String>,
        body: &impl serde::Serialize,
    ) -> Result<()> {
        self.unit(
            reqwest::Method::POST,
            path.into(),
            None::<serde_json::Value>,
            Some(to_value(body)),
        )
        .await
    }

    pub(crate) async fn post_empty<T: DeserializeOwned>(
        &self,
        path: impl Into<String>,
    ) -> Result<T> {
        self.json(
            reqwest::Method::POST,
            path.into(),
            None::<serde_json::Value>,
            None,
        )
        .await
    }

    pub(crate) async fn post_empty_unit(&self, path: impl Into<String>) -> Result<()> {
        self.unit(
            reqwest::Method::POST,
            path.into(),
            None::<serde_json::Value>,
            None,
        )
        .await
    }

    pub(crate) async fn put<T: DeserializeOwned>(
        &self,
        path: impl Into<String>,
        body: &impl serde::Serialize,
    ) -> Result<T> {
        self.json(
            reqwest::Method::PUT,
            path.into(),
            None::<serde_json::Value>,
            Some(to_value(body)),
        )
        .await
    }

    pub(crate) async fn put_empty_unit(&self, path: impl Into<String>) -> Result<()> {
        self.unit(
            reqwest::Method::PUT,
            path.into(),
            None::<serde_json::Value>,
            None,
        )
        .await
    }

    pub(crate) async fn patch<T: DeserializeOwned>(
        &self,
        path: impl Into<String>,
        body: &impl serde::Serialize,
    ) -> Result<T> {
        self.json(
            reqwest::Method::PATCH,
            path.into(),
            None::<serde_json::Value>,
            Some(to_value(body)),
        )
        .await
    }

    pub(crate) async fn delete_unit(&self, path: impl Into<String>) -> Result<()> {
        self.unit(
            reqwest::Method::DELETE,
            path.into(),
            None::<serde_json::Value>,
            None,
        )
        .await
    }
}

fn to_query<Q: serde::Serialize>(query: Option<Q>) -> Option<serde_json::Value> {
    query.map(|q| serde_json::to_value(q).expect("query parameters are serializable"))
}

fn to_value<B: serde::Serialize>(body: &B) -> serde_json::Value {
    serde_json::to_value(body).expect("request bodies are serializable")
}

/// Byte cap applied to raw (non-envelope) error bodies before they are
/// carried in [`Error::Status`].
const MAX_ERROR_BODY_BYTES: usize = 1024;

/// Trim `body` to at most `max_bytes` bytes, cutting at the last character
/// boundary at or below the cap. Plain `String::truncate` panics when the
/// cap lands inside a multibyte UTF-8 sequence, and error bodies from
/// upstreams are arbitrary text.
fn truncate_body(body: &mut String, max_bytes: usize) {
    if body.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    body.truncate(end);
}

/// Convert a WebSocket handshake/frame error without losing the control-plane
/// error envelope when the server refused the upgrade with ordinary HTTP.
fn map_ws_error(error: tokio_tungstenite::tungstenite::Error) -> Error {
    match error {
        tokio_tungstenite::tungstenite::Error::Http(response) => {
            let status = response.status().as_u16();
            let bytes = response.body().as_deref().unwrap_or_default().to_vec();
            let mut body = String::from_utf8_lossy(&bytes).into_owned();
            if let Ok(error) = serde_json::from_str::<ApiError>(&body) {
                return Error::Api { status, error };
            }
            truncate_body(&mut body, MAX_ERROR_BODY_BYTES);
            Error::Status { status, body }
        }
        other => Error::WebSocket(other),
    }
}

// ---- Server-sent events (spec 21 section 2.2) ----

use futures_util::{SinkExt as _, StreamExt as _};

/// One decoded data frame from an [`EventStream`].
#[derive(Debug, Clone)]
pub struct StreamEvent<T> {
    /// The frame's resume cursor (SSE `id:`). Track it: on reconnect, pass
    /// it back as `last_event_id` for exact resume.
    pub id: Option<String>,
    /// Event name (`None` is the SSE default `message`).
    pub event: Option<String>,
    /// Decoded payload.
    pub data: T,
}

/// What an [`EventStream`] yields.
#[derive(Debug, Clone)]
pub enum StreamItem<T> {
    /// One data event.
    Event(StreamEvent<T>),
    /// The terminal `event: resync` frame (spec 21 section 2.2): the server
    /// ended the stream (client overflow, connection drain, or pubsub
    /// reset). The stream yields nothing after it. Re-query the resource
    /// list, then reconnect; the cursor semantics of the stream apply
    /// (workspace events replay the cursor build inclusive, notifications
    /// resume strictly after it).
    Resync {
        /// Machine-readable reason (`stream-overflow`, `connection-drain`,
        /// `listener-reset`).
        reason: String,
    },
}

/// A live SSE stream over an authenticated `GET`. Frames are parsed per
/// the SSE wire format: comment heartbeats (`: ping`) are skipped,
/// multi-line `data:` fields join with newlines, and the last cursor is
/// remembered for [`EventStream::last_event_id`].
pub struct EventStream {
    body: futures_util::stream::BoxStream<'static, std::result::Result<Vec<u8>, reqwest::Error>>,
    pending: Vec<u8>,
    done: bool,
    last_id: Option<String>,
}

impl EventStream {
    fn new<S>(body: S) -> Self
    where
        S: futures_util::Stream<Item = std::result::Result<Vec<u8>, reqwest::Error>>
            + Send
            + Unpin
            + 'static,
    {
        Self {
            body: Box::pin(body),
            pending: Vec::new(),
            done: false,
            last_id: None,
        }
    }

    /// The cursor of the last delivered event: reconnect with it after a
    /// transport error to resume exactly where the client's view stopped.
    #[must_use]
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_id.as_deref()
    }

    /// The next event, or `None` when the stream ended (server closed it,
    /// or a terminal [`StreamItem::Resync`] was delivered).
    pub async fn next<T: DeserializeOwned>(&mut self) -> Option<Result<StreamItem<T>>> {
        loop {
            if let Some(frame) = take_frame(&mut self.pending) {
                let resync = frame.event.as_deref() == Some("resync");
                if resync {
                    self.done = true;
                    let reason = serde_json::from_str::<serde_json::Value>(&frame.data)
                        .ok()
                        .and_then(|value| {
                            value
                                .get("reason")
                                .and_then(|reason| reason.as_str())
                                .map(str::to_owned)
                        })
                        .unwrap_or_else(|| "unknown".to_owned());
                    return Some(Ok(StreamItem::Resync { reason }));
                } else if let Some(id) = frame.id.clone() {
                    self.last_id = Some(id);
                }
                if frame.data.is_empty() {
                    // Cursor-only or keepalive frame: nothing to decode.
                    continue;
                }
                return Some(match serde_json::from_str::<T>(&frame.data) {
                    Ok(data) => Ok(StreamItem::Event(StreamEvent {
                        id: frame.id,
                        event: frame.event,
                        data,
                    })),
                    Err(error) => Err(Error::Decode(error)),
                });
            }
            if self.done {
                return None;
            }
            match self.body.next().await {
                Some(Ok(chunk)) => {
                    self.pending.extend_from_slice(&chunk);
                    normalize_newlines(&mut self.pending);
                }
                Some(Err(error)) => {
                    self.done = true;
                    return Some(Err(Error::Transport(error)));
                }
                None => self.done = true,
            }
        }
    }
}

/// A request/response WebSocket for dynamic parameter evaluation. The server
/// does not send an initial frame: call [`ParameterEvaluationStream::send`]
/// with an id, then use [`ParameterEvaluationStream::next`] and correlate the
/// returned id. Ping frames are answered automatically; binary frames and
/// malformed JSON are surfaced as errors rather than ignored.
pub struct ParameterEvaluationStream {
    socket: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
}

impl std::fmt::Debug for ParameterEvaluationStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ParameterEvaluationStream")
            .finish_non_exhaustive()
    }
}

impl ParameterEvaluationStream {
    /// Send one evaluation request as a text WebSocket frame.
    pub async fn send(&mut self, request: &types::EvaluateParametersWsRequest) -> Result<()> {
        let text = serde_json::to_string(request)?;
        self.socket
            .send(tokio_tungstenite::tungstenite::Message::Text(text.into()))
            .await
            .map_err(map_ws_error)?;
        Ok(())
    }

    /// Receive the next evaluation response, or `None` after a normal close.
    pub async fn next(&mut self) -> Option<Result<types::EvaluateParametersWsResponse>> {
        loop {
            match self.socket.next().await {
                Some(Ok(tokio_tungstenite::tungstenite::Message::Text(text))) => {
                    return Some(serde_json::from_str(text.as_str()).map_err(Error::Decode));
                }
                Some(Ok(tokio_tungstenite::tungstenite::Message::Ping(payload))) => {
                    if let Err(error) = self
                        .socket
                        .send(tokio_tungstenite::tungstenite::Message::Pong(payload))
                        .await
                    {
                        return Some(Err(map_ws_error(error)));
                    }
                }
                Some(Ok(
                    tokio_tungstenite::tungstenite::Message::Pong(_)
                    | tokio_tungstenite::tungstenite::Message::Frame(_),
                )) => {}
                Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(_))) => {
                    return Some(Err(Error::WebSocketProtocol(
                        "the evaluation server sent an unexpected binary frame".to_owned(),
                    )));
                }
                Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_))) | None => {
                    return None;
                }
                Some(Err(error)) => return Some(Err(map_ws_error(error))),
            }
        }
    }

    /// Close the WebSocket cleanly.
    pub async fn close(&mut self) -> Result<()> {
        self.socket.close(None).await.map_err(map_ws_error)
    }
}

impl Client {
    /// Open one SSE stream under `/api/v1`. The session/bearer credential
    /// rides the request as on every call; `last_event_id` is the exact
    /// resume cursor (`Last-Event-ID` header).
    pub(crate) async fn sse(&self, path: &str, last_event_id: Option<&str>) -> Result<EventStream> {
        let mut headers = vec![(
            reqwest::header::ACCEPT,
            reqwest::header::HeaderValue::from_static("text/event-stream"),
        )];
        if let Some(cursor) = last_event_id {
            // Cursors are UUIDs; an unrepresentable header value would only
            // come from a corrupt cursor, and an empty header is ignored
            // server-side (full replay), which is the safe fallback.
            headers.push((
                reqwest::header::HeaderName::from_static("last-event-id"),
                reqwest::header::HeaderValue::from_str(cursor)
                    .unwrap_or_else(|_| reqwest::header::HeaderValue::from_static("")),
            ));
        }
        let response = self
            .send_with_headers(reqwest::Method::GET, path, None, None, &headers)
            .await?;
        Ok(EventStream::new(
            response
                .bytes_stream()
                .map(|chunk| chunk.map(|bytes| bytes.to_vec())),
        ))
    }
}

impl Client {
    /// Open the mounted dynamic-parameter evaluation WebSocket. Credentials
    /// are applied to the independent handshake just as they are for HTTP;
    /// failed upgrades retain the ordinary API error envelope when available.
    pub(crate) async fn parameter_evaluation_ws(
        &self,
        path: &str,
    ) -> Result<ParameterEvaluationStream> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
        use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, COOKIE};
        use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};

        let http_url = format!("{}{API_PREFIX}{path}", self.base_url);
        let mut url = reqwest::Url::parse(&http_url).map_err(|error| {
            Error::WebSocketProtocol(format!("invalid control-plane URL: {error}"))
        })?;
        let scheme = match url.scheme() {
            "http" => "ws",
            "https" => "wss",
            other => {
                return Err(Error::WebSocketProtocol(format!(
                    "unsupported control-plane URL scheme: {other}"
                )));
            }
        };
        url.set_scheme(scheme).map_err(|()| {
            Error::WebSocketProtocol("could not construct WebSocket URL".to_owned())
        })?;
        let (cookie_header, csrf_header) =
            self.credential_headers_for_url(&reqwest::Method::GET, &http_url);
        let mut request = url.as_str().into_client_request().map_err(map_ws_error)?;
        if let Some(token) = &self.bearer_token
            && let Ok(value) = HeaderValue::from_str(&format!("Bearer {token}"))
        {
            request.headers_mut().insert(AUTHORIZATION, value);
        }
        if let Some(value) = cookie_header.and_then(|value| HeaderValue::from_str(&value).ok()) {
            request.headers_mut().insert(COOKIE, value);
        }
        if let Some(value) = csrf_header.and_then(|value| HeaderValue::from_str(&value).ok()) {
            request
                .headers_mut()
                .insert(HeaderName::from_static(CSRF_HEADER_NAME), value);
        }
        let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
            .max_message_size(Some(64 * 1024))
            .max_frame_size(Some(64 * 1024));
        // One reviewed policy, both transports: a custom CA bundle
        // installed via `with_tls` pins the very same rustls config this
        // client's reqwest transport verifies with; without one the
        // `None` connector keeps the compiled-in default roots.
        let (socket, _) = tokio_tungstenite::connect_async_tls_with_config(
            request,
            Some(config),
            false,
            self.ws_connector(),
        )
        .await
        .map_err(map_ws_error)?;
        Ok(ParameterEvaluationStream { socket })
    }
}

/// Normalize CRLF line endings to LF in the pending buffer (SSE servers may
/// use CRLF; the frame splitter below reads LF). A trailing lone `\r` is
/// left for the next chunk to resolve.
fn normalize_newlines(buf: &mut Vec<u8>) {
    let mut write = 0_usize;
    let mut read = 0_usize;
    while read < buf.len() {
        if buf[read] == b'\r' && buf.get(read + 1) == Some(&b'\n') {
            buf[write] = b'\n';
            write += 1;
            read += 2;
        } else {
            buf[write] = buf[read];
            write += 1;
            read += 1;
        }
    }
    buf.truncate(write);
}

struct RawFrame {
    id: Option<String>,
    event: Option<String>,
    data: String,
}

/// Split the oldest complete frame (terminated by a blank line) off the
/// buffer and parse its fields.
fn take_frame(buf: &mut Vec<u8>) -> Option<RawFrame> {
    let end = buf.windows(2).position(|window| window == b"\n\n")?;
    let raw: Vec<u8> = buf.drain(..end + 2).collect();
    let mut id = None;
    let mut event = None;
    let mut data_lines: Vec<&str> = Vec::new();
    let frame_text = String::from_utf8_lossy(&raw[..raw.len().saturating_sub(2)]);
    for line in frame_text.split('\n') {
        if line.is_empty() || line.starts_with(':') {
            // Empty line inside the scan range (impossible here) or a
            // comment heartbeat.
            continue;
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        match field {
            "id" => id = Some(value.to_owned()),
            "event" => event = Some(value.to_owned()),
            "data" => data_lines.push(value),
            // `retry:` and unknown fields carry no per-frame meaning here.
            _ => {}
        }
    }
    Some(RawFrame {
        id,
        event,
        data: data_lines.join("\n"),
    })
}

#[cfg(test)]
mod stream_tests {
    use super::{normalize_newlines, take_frame};

    #[test]
    fn frames_split_on_blank_lines_and_parse_fields() {
        let mut buf = b"id: 0193abc\nevent: message\ndata: {\"a\":1}\n\nkeep".to_vec();
        let frame = take_frame(&mut buf).expect("one frame");
        assert_eq!(frame.id.as_deref(), Some("0193abc"));
        assert_eq!(frame.event.as_deref(), Some("message"));
        assert_eq!(frame.data, "{\"a\":1}");
        assert_eq!(buf, b"keep");
    }

    #[test]
    fn comments_and_multiline_data_are_handled() {
        let mut buf = b": ping\n\ndata: line1\ndata: line2\n\n".to_vec();
        // The heartbeat comment forms an empty frame; the parser yields it
        // as empty data (the consumer skips it) and the data frame next.
        let first = take_frame(&mut buf).expect("heartbeat frame");
        assert_eq!(first.data, "");
        let second = take_frame(&mut buf).expect("data frame");
        assert_eq!(second.data, "line1\nline2");
    }

    #[test]
    fn crlf_normalizes_across_boundaries() {
        let mut buf = b"data: x\r".to_vec();
        normalize_newlines(&mut buf);
        assert_eq!(buf, b"data: x\r");
        buf.extend_from_slice(b"\n\n");
        normalize_newlines(&mut buf);
        let frame = take_frame(&mut buf).expect("frame");
        assert_eq!(frame.data, "x");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_url_trims_trailing_slashes() {
        let client = Client::new("http://127.0.0.1:3001///", "ldv_at_x");
        assert_eq!(client.base_url(), "http://127.0.0.1:3001");
    }

    /// A throwaway trust policy in the exact shape the CLI resolves for
    /// `--client-tls-ca-file` (a reviewed `ClientConfig` shared by `Arc`).
    /// An empty root store is enough for policy-plumbing assertions.
    fn custom_tls_policy() -> Arc<rustls::ClientConfig> {
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        )
    }

    #[test]
    fn existing_constructors_keep_the_old_call_syntax_and_default_roots() {
        // Source compatibility (gate 117): every pre-seam constructor call
        // shape still compiles unchanged and keeps the compiled-in default
        // trust roots; `with_tls(…, None)` behaves identically to `new`.
        let clients = [
            Client::new("http://127.0.0.1:3001///", "ldv_at_token"),
            Client::anonymous("http://127.0.0.1:3001"),
            Client::cookie_jar("http://127.0.0.1:3001"),
            Client::with_cookies("http://127.0.0.1:3001", "session", "csrf"),
            Client::with_tls("http://127.0.0.1:3001", "ldv_at_token", None),
            Client::anonymous_with_tls("http://127.0.0.1:3001", None),
            Client::cookie_jar_with_tls("http://127.0.0.1:3001", None),
        ];
        for client in &clients {
            assert_eq!(client.base_url(), "http://127.0.0.1:3001");
            assert!(
                client.tls_policy().is_none(),
                "unset policy must leave the default roots untouched"
            );
            assert!(
                client.ws_connector().is_none(),
                "unset policy must leave WebSocket dials on the default connector"
            );
            // The redirect probes build successfully under the default policy.
            let _ = client.probe_client().expect("default probe client");
        }
    }

    #[test]
    fn custom_policy_is_shared_by_identity_across_every_dial() {
        let policy = custom_tls_policy();
        let client =
            Client::with_tls("https://deploy.example", "ldv_at_secret", Some(Arc::clone(&policy)));
        // The reqwest transport was preconfigured from this exact config…
        assert!(Arc::ptr_eq(
            client.tls_policy().expect("policy installed"),
            &policy
        ));
        // …and the WebSocket dial builds its connector from the very same
        // `Arc`, not a second, conflicting `ClientConfig`. A single-arm
        // match is deliberate: the workspace is rustls-only, and if a
        // second TLS backend ever entered the graph this must fail to
        // compile until reviewed on purpose.
        let connector = client
            .ws_connector()
            .expect("a custom policy must pin the WebSocket transport too");
        assert!(matches!(
            connector,
            tokio_tungstenite::Connector::Rustls(_)
        ));
        let shared = match connector {
            tokio_tungstenite::Connector::Rustls(shared) => shared,
        };
        assert!(Arc::ptr_eq(&shared, &policy));
        // The handoff redirect probe builds under the custom policy too.
        let _ = client.probe_client().expect("custom probe client");
        // The anonymous and cookie-jar seams install the same policy shape.
        let anonymous = Client::anonymous_with_tls("https://deploy.example", Some(Arc::clone(&policy)));
        assert!(Arc::ptr_eq(anonymous.tls_policy().expect("policy"), &policy));
        let jar = Client::cookie_jar_with_tls("https://deploy.example", Some(Arc::clone(&policy)));
        assert!(Arc::ptr_eq(jar.tls_policy().expect("policy"), &policy));
    }

    #[test]
    fn clone_shares_the_policy_and_debug_never_shows_credentials() {
        let policy = custom_tls_policy();
        let client = Client::with_tls(
            "https://deploy.example",
            "ldv_at_supersecret",
            Some(Arc::clone(&policy)),
        );
        let clone = client.clone();
        assert!(Arc::ptr_eq(
            clone.tls_policy().expect("policy survives clone"),
            client.tls_policy().expect("policy")
        ));
        assert!(Arc::ptr_eq(clone.tls_policy().expect("clone"), &policy));
        let debug = format!("{client:?}");
        assert!(!debug.contains("ldv_at_supersecret"), "Debug leaked the token: {debug}");
    }

    #[test]
    fn truncate_body_keeps_short_and_exact_bodies() {
        let mut short = String::from("bad gateway");
        truncate_body(&mut short, MAX_ERROR_BODY_BYTES);
        assert_eq!(short, "bad gateway");

        let mut exact = "x".repeat(MAX_ERROR_BODY_BYTES);
        truncate_body(&mut exact, MAX_ERROR_BODY_BYTES);
        assert_eq!(exact.len(), MAX_ERROR_BODY_BYTES);
    }

    #[test]
    fn truncate_body_never_splits_multibyte_characters() {
        // 1023 ASCII bytes, then a 2-byte character straddling the 1024-byte
        // cap, then more content: `String::truncate(1024)` panics here
        // because byte 1024 is the middle of the `é` sequence.
        let mut body = "a".repeat(MAX_ERROR_BODY_BYTES - 1) + "éèç尾尾tail";
        let full = body.clone();
        truncate_body(&mut body, MAX_ERROR_BODY_BYTES);
        assert_eq!(body, full[..MAX_ERROR_BODY_BYTES - 1]);
        assert_eq!(body.len(), MAX_ERROR_BODY_BYTES - 1);
        assert!(body.is_char_boundary(body.len()));

        // 3- and 4-byte sequences straddling the cap the same way.
        for filler_width in [2_usize, 1, 0] {
            let mut body = "a".repeat(MAX_ERROR_BODY_BYTES - filler_width) + "中😀tail";
            truncate_body(&mut body, MAX_ERROR_BODY_BYTES);
            assert!(
                body.len() <= MAX_ERROR_BODY_BYTES && body.is_char_boundary(body.len()),
                "filler_width={filler_width} produced a split boundary"
            );
            assert!(
                body.ends_with(&"a".repeat(MAX_ERROR_BODY_BYTES - filler_width)),
                "filler_width={filler_width} must drop the straddling character whole"
            );
        }

        // A body made only of a character wider than the cap still truncates
        // cleanly (to empty), and an all-multibyte body keeps a valid prefix.
        let mut wide = "😀".repeat(400);
        truncate_body(&mut wide, MAX_ERROR_BODY_BYTES);
        assert_eq!(wide.len(), MAX_ERROR_BODY_BYTES / 4 * 4);
        assert!(wide.is_char_boundary(wide.len()));
    }

    #[test]
    fn credential_snapshots_keep_cookie_and_csrf_generations_together() {
        use std::sync::Barrier;
        use std::thread;

        const GENERATIONS: usize = 50_000;
        const READERS: usize = 4;

        let client = Arc::new(Client::with_cookies(
            "http://127.0.0.1:3001",
            "session-0",
            "csrf-0",
        ));
        let barrier = Arc::new(Barrier::new(READERS + 1));
        let mut readers = Vec::with_capacity(READERS);
        for _ in 0..READERS {
            let client = Arc::clone(&client);
            let barrier = Arc::clone(&barrier);
            readers.push(thread::spawn(move || {
                barrier.wait();
                for _ in 0..GENERATIONS {
                    let (cookie, csrf) = client.credential_headers_for_url(
                        &reqwest::Method::POST,
                        &format!("{}{API_PREFIX}", client.base_url),
                    );
                    let csrf = csrf.as_deref().expect("CSRF header");
                    let generation = csrf
                        .strip_prefix("csrf-")
                        .and_then(|value| value.parse::<usize>().ok())
                        .expect("CSRF generation");
                    let expected = format!(
                        "{SESSION_COOKIE_NAME}=session-{generation}; {CSRF_COOKIE_NAME}=csrf-{generation}"
                    );
                    assert_eq!(
                        cookie.as_deref(),
                        Some(expected.as_str()),
                        "mixed credential generations"
                    );
                }
            }));
        }

        let writer_client = Arc::clone(&client);
        let writer_barrier = Arc::clone(&barrier);
        let writer = thread::spawn(move || {
            writer_barrier.wait();
            let cookies = writer_client.cookies.as_ref().expect("cookie jar");
            for generation in 1..=GENERATIONS {
                let mut jar = cookies
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                jar.session_token = Some(Cookie::new(format!("session-{generation}")));
                jar.csrf_token = Some(Cookie::new(format!("csrf-{generation}")));
            }
        });

        writer.join().expect("credential writer");
        for reader in readers {
            reader.join().expect("credential reader");
        }
    }

    #[test]
    fn cookie_max_age_and_expires_use_the_supplied_clock() {
        let url = reqwest::Url::parse("https://example.com").expect("url");
        let now = SystemTime::UNIX_EPOCH;
        let mut jar = CookieJar::default();
        jar.capture(
            "__Host-libredev_session_token=session; Max-Age=10; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Secure",
            now,
            &url,
        );
        jar.capture(
            "libredev_csrf=csrf; Expires=Thu, 01 Jan 1970 00:00:10 GMT; Secure",
            now,
            &url,
        );
        let before_expiry = now + Duration::from_secs(9);
        assert_eq!(
            jar.header_value(before_expiry, &url).as_deref(),
            Some("__Host-libredev_session_token=session; libredev_csrf=csrf")
        );
        let at_expiry = now + Duration::from_secs(10);
        assert_eq!(jar.header_value(at_expiry, &url), None);

        jar.capture(
            "__Host-libredev_session_token=session-new; Max-Age=20; Secure",
            now,
            &url,
        );
        jar.capture("libredev_csrf=csrf-new; Max-Age=20; Secure", now, &url);
        assert_eq!(
            jar.header_value(now, &url).as_deref(),
            Some("__Host-libredev_session_token=session-new; libredev_csrf=csrf-new")
        );
        jar.capture(
            "__Host-libredev_session_token=; Max-Age=3600; Secure",
            now,
            &url,
        );
        assert_eq!(
            jar.header_value(now, &url).as_deref(),
            Some("libredev_csrf=csrf-new")
        );
    }

    #[test]
    fn secure_cookies_require_https_or_loopback() {
        let now = SystemTime::UNIX_EPOCH;
        let https = reqwest::Url::parse("https://example.com").expect("url");
        let mut jar = CookieJar::default();
        jar.capture(
            "__Host-libredev_session_token=session; Max-Age=60; Secure",
            now,
            &https,
        );
        jar.capture("libredev_csrf=csrf; Max-Age=60; Secure", now, &https);
        for insecure in ["http://example.com", "http://192.0.2.1"] {
            let url = reqwest::Url::parse(insecure).expect("url");
            assert_eq!(jar.header_value(now, &url), None, "{insecure}");
        }
        for allowed in [
            "https://example.com",
            "http://127.0.0.1",
            "http://[::1]",
            "http://localhost",
        ] {
            let url = reqwest::Url::parse(allowed).expect("url");
            assert!(
                jar.header_value(now, &url).is_some(),
                "secure cookie was not sent to {allowed}"
            );
        }

        let insecure_url = reqwest::Url::parse("http://example.com").expect("url");
        let mut rejected_jar = CookieJar::default();
        rejected_jar.capture(
            "__Host-libredev_session_token=rejected; Max-Age=60; Secure",
            now,
            &insecure_url,
        );
        assert!(rejected_jar.session_token.is_none());

        let mut insecure_jar = CookieJar::default();
        insecure_jar.capture("libredev_csrf=plain; Max-Age=60", now, &insecure_url);
        assert_eq!(
            insecure_jar.header_value(now, &insecure_url).as_deref(),
            Some("libredev_csrf=plain")
        );
    }

    #[tokio::test]
    async fn cookie_csrf_is_omitted_for_head_and_options() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let client = Client::with_cookies(server.uri(), "session", "csrf");

        for method in [reqwest::Method::HEAD, reqwest::Method::OPTIONS] {
            client
                .send(method, "/auth/methods", None, None)
                .await
                .expect("safe request");
        }

        let requests = server
            .received_requests()
            .await
            .expect("wiremock request recording");
        assert_eq!(requests.len(), 2);
        for request in requests {
            assert_eq!(request.headers.get(CSRF_HEADER_NAME), None);
        }
    }

    #[tokio::test]
    async fn github_conversion_handoff_retains_browser_cookies() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/users/me/github/convert"))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(serde_json::json!({
                        "state": "github-convert:state",
                        "expires_at": "2026-12-23T12:05:00Z",
                        "login_url": "/api/v1/auth/github/login?convert=github-convert%3Astate",
                        "user_id": "11111111-1111-1111-1111-111111111111",
                        "admin_initiated": false
                    }))
                    .append_header(
                        "Set-Cookie",
                        "__Host-libredev_github_convert=conversion; Path=/; Max-Age=300; Secure; HttpOnly; SameSite=Lax",
                    ),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/auth/github/login"))
            .respond_with(
                ResponseTemplate::new(302)
                    .append_header(
                        "Location",
                        "https://github.com/login/oauth/authorize?state=github-convert%3Astate",
                    )
                    .append_header(
                        "Set-Cookie",
                        "__Host-libredev_github_flow=flow; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax",
                    ),
            )
            .mount(&server)
            .await;
        let client = Client::with_cookies(server.uri(), "session", "csrf");
        let handoff = client
            .begin_github_conversion("current-password", "/security")
            .await
            .expect("browser handoff");
        assert_eq!(handoff.state, "github-convert:state");
        assert_eq!(
            handoff.authorization_url,
            "https://github.com/login/oauth/authorize?state=github-convert%3Astate"
        );
        let url = reqwest::Url::parse(&format!("{}{API_PREFIX}", server.uri())).expect("url");
        let cookies = client.cookies.as_ref().expect("cookie jar");
        let header = cookies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .header_value(SystemTime::now(), &url)
            .expect("retained cookies");
        assert!(header.contains("__Host-libredev_github_convert=conversion"));
        assert!(header.contains("__Host-libredev_github_flow=flow"));
        let requests = server.received_requests().await.expect("request recording");
        assert_eq!(requests.len(), 2);
        let login_cookie = requests[1]
            .headers
            .get(reqwest::header::COOKIE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        assert!(login_cookie.contains("__Host-libredev_github_convert=conversion"));
    }

    #[tokio::test]
    async fn github_conversion_refuses_bearer_and_cookieless_clients() {
        use wiremock::MockServer;

        let server = MockServer::start().await;
        for client in [
            Client::new(server.uri(), "ldv_at_bearer"),
            Client::anonymous(server.uri()),
        ] {
            let error = client
                .begin_github_conversion("current-password", "/security")
                .await
                .expect_err("browser-only flow must be refused");
            assert!(
                matches!(
                    &error,
                    Error::Unsupported { reason, .. }
                        if reason.contains("bearer-only CLI clients are refused")
                ),
                "{error}"
            );
        }
        assert!(
            server
                .received_requests()
                .await
                .expect("request recording")
                .is_empty(),
            "refusal must happen before network I/O"
        );
    }
}

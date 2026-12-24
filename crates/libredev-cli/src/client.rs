//! Control-plane client surface.
//!
//! The CLI talks to the API through the [`ControlPlane`] trait. Production uses
//! [`HttpClient`]; tests substitute a fake. Transport, API, and unsupported
//! behavior failures remain distinct so callers can report them accurately.

use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use futures_util::StreamExt as _;
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use crate::Context;

/// Errors from control-plane requests.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The server could not be contacted or answered with garbage.
    #[error("control plane unreachable: {0}")]
    Unreachable(String),
    /// The requested client behavior is not implemented.
    #[error("{0}")]
    Unsupported(String),
    /// The server answered with a non-success status.
    #[error("control plane returned HTTP {status}: {message}")]
    Api {
        /// HTTP status code.
        status: u16,
        /// Message extracted from the error envelope when present.
        message: String,
    },
    /// The `--header-command` failed, or emitted output that is not headers.
    #[error("--header-command failed: {0}")]
    HeaderCommand(String),
    /// A diagnostic response exceeded the caller's explicit byte budget.
    #[error("response exceeds the {max_bytes}-byte diagnostic bound")]
    ResponseTooLarge {
        /// Maximum accepted response size.
        max_bytes: usize,
    },
}

/// The authenticated identity behind a session token
/// (`GET /api/v1/users/me`).
#[derive(Debug, Clone, Deserialize)]
pub struct Whoami {
    /// Username of the token owner.
    pub username: String,
    /// User ID when the server provides one.
    #[serde(default)]
    pub id: Option<String>,
    /// Organization the token is scoped to.
    #[serde(default, alias = "organization_name")]
    pub organization: Option<String>,
}

/// Everything the CLI needs from the control plane. Object-safe so handlers
/// take `&dyn ControlPlane`.
#[async_trait]
pub trait ControlPlane: Send + Sync {
    /// Send `method path` against the context's deployment URL with the
    /// session token, extra headers, and optional JSON body applied.
    ///
    /// # Errors
    ///
    /// [`ClientError::Unreachable`] when the request cannot be completed,
    /// [`ClientError::Unsupported`] for unimplemented client behavior, and
    /// [`ClientError::Api`] for non-success statuses.
    async fn send(
        &self,
        ctx: &Context,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, ClientError>;

    /// [`Self::send`] with `GET` and no request body.
    async fn get(&self, ctx: &Context, path: &str) -> Result<Value, ClientError> {
        self.send(ctx, "GET", path, None).await
    }

    /// Send `method path` and report `(status, body)` for every HTTP status,
    /// keeping the full error envelope (including `code` and `validations[]`)
    /// instead of flattening it. Transport failures remain
    /// [`ClientError::Unreachable`]. Used by `templates push`, which branches on
    /// status codes (409 on a concurrent create) and must surface validation
    /// details verbatim.
    async fn request_full(
        &self,
        _ctx: &Context,
        _method: &str,
        _path: &str,
        _body: Option<Value>,
    ) -> Result<(u16, Value), ClientError> {
        Err(ClientError::Unsupported(
            "raw control-plane requests are not implemented by this client".to_owned(),
        ))
    }

    /// POST `bytes` as a `multipart/form-data` body under form field `field` with
    /// filename `file_name`, returning `(status, body)` like
    /// [`Self::request_full`]. This is the shape `POST /api/v1/files` accepts.
    async fn upload_file(
        &self,
        _ctx: &Context,
        _path: &str,
        _field: &str,
        _file_name: &str,
        _bytes: Vec<u8>,
    ) -> Result<(u16, Value), ClientError> {
        Err(ClientError::Unsupported(
            "multipart uploads are not implemented by this client".to_owned(),
        ))
    }

    /// GET a response body with an explicit byte ceiling and request timeout.
    /// Support bundles and network probes use this instead of the JSON helper
    /// so a broken or hostile endpoint cannot make them allocate without
    /// bound. The default keeps existing lightweight test clients source
    /// compatible by serializing their JSON response and applying the same
    /// post-serialization ceiling. Production clients stream with the bound.
    async fn get_bytes(
        &self,
        ctx: &Context,
        path: &str,
        max_bytes: usize,
        _timeout: Duration,
    ) -> Result<Vec<u8>, ClientError> {
        let body = self.get(ctx, path).await?;
        let bytes = serde_json::to_vec(&body)
            .map_err(|error| ClientError::Unreachable(error.to_string()))?;
        if bytes.len() > max_bytes {
            return Err(ClientError::ResponseTooLarge { max_bytes });
        }
        Ok(bytes)
    }

    /// GET a raw body and also report one response header value (the
    /// caller passes the lowercase wire name), so consumers that must
    /// honor an out-of-band signal — the support bundle's log-completeness
    /// header — get it in the same bounded round trip. The default
    /// degrades honestly for lightweight clients: bytes only, header
    /// reported `None` (absent), which callers must treat as "unknown,
    /// assume incomplete". Production clients read the real header.
    async fn get_bytes_with_header(
        &self,
        ctx: &Context,
        path: &str,
        max_bytes: usize,
        timeout: Duration,
        _header: &str,
    ) -> Result<(Vec<u8>, Option<String>), ClientError> {
        let bytes = self.get_bytes(ctx, path, max_bytes, timeout).await?;
        Ok((bytes, None))
    }
}

/// Real client over HTTPS via `reqwest`.
#[derive(Debug, Default)]
pub struct HttpClient {
    client: reqwest::Client,
}

/// Join one control-plane path onto the deployment URL while preserving a
/// path prefix.
///
/// `Url::join` resolves relative references against the base URL's
/// *directory*, so a deployment served under a prefix
/// (`https://host/deploy`) would silently lose `/deploy`. This treats the
/// whole base path as the prefix and appends `path` (whose optional `?query`
/// part is carried over verbatim), which is what path-prefix deployments
/// served behind a stripping proxy require.
pub(crate) fn api_url(base: &Url, path: &str) -> Result<Url, ClientError> {
    let (path_only, query) = match path.split_once('?') {
        Some((path_only, query)) => (path_only, Some(query)),
        None => (path, None),
    };
    let mut url = base.clone();
    let prefix = url.path().trim_end_matches('/');
    let joined = format!("{prefix}/{}", path_only.trim_start_matches('/'));
    url.set_path(&joined);
    url.set_query(query);
    url.set_fragment(None);
    Ok(url)
}

/// Run `--header-command` through the system shell and parse the headers it
/// prints on stdout.
///
/// Accepted formats (mirroring the Coder CLI contract the flag comes from):
/// a JSON object of string values (`{"Name": "value"}`), or one header per
/// line as `Name: value` / `Name=value`. A failing command or unparseable
/// output is an error, never a silent empty header set.
async fn header_command_headers(command: &str) -> Result<Vec<(String, String)>, ClientError> {
    let mut process = {
        #[cfg(windows)]
        {
            let mut process = tokio::process::Command::new("cmd");
            process.args(["/C", command]);
            process
        }
        #[cfg(not(windows))]
        {
            let mut process = tokio::process::Command::new("/bin/sh");
            process.arg("-c").arg(command);
            process
        }
    };
    let output = process
        .output()
        .await
        .map_err(|e| ClientError::HeaderCommand(format!("cannot execute {command:?}: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(ClientError::HeaderCommand(format!(
            "{command:?} exited with {}{}",
            output
                .status
                .code()
                .map_or_else(|| "a signal".to_owned(), |code| code.to_string()),
            if stderr.is_empty() {
                String::new()
            } else {
                format!(": {stderr}")
            }
        )));
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let mut headers = Vec::new();
    if text.starts_with('{') {
        let parsed: Result<serde_json::Map<String, Value>, _> = serde_json::from_str(&text);
        for (name, value) in
            parsed.map_err(|e| ClientError::HeaderCommand(format!("invalid JSON output: {e}")))?
        {
            let Value::String(value) = value else {
                return Err(ClientError::HeaderCommand(format!(
                    "JSON header {name:?} must be a string"
                )));
            };
            headers.push((name, value));
        }
    } else {
        for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
            let (name, value) = line
                .split_once(':')
                .or_else(|| line.split_once('='))
                .ok_or_else(|| {
                    ClientError::HeaderCommand(format!(
                        "line {line:?} is not `Name: value` or `Name=value`"
                    ))
                })?;
            if name.trim().is_empty() {
                return Err(ClientError::HeaderCommand(format!(
                    "line {line:?} has an empty header name"
                )));
            }
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    Ok(headers)
}

/// The headers every request carries: explicit `--header` values first (an
/// explicit value wins over the command's output for the same name), then
/// fresh `--header-command` output when configured. The command runs per
/// request on purpose — deployments use it for short-lived tokens.
pub(crate) async fn effective_headers(ctx: &Context) -> Result<Vec<(String, String)>, ClientError> {
    let mut headers = ctx.headers.clone();
    if let Some(command) = &ctx.header_command {
        for (name, value) in header_command_headers(command).await? {
            if !headers
                .iter()
                .any(|(existing, _)| existing.eq_ignore_ascii_case(&name))
            {
                headers.push((name, value));
            }
        }
    }
    Ok(headers)
}

impl HttpClient {
    /// A client with default settings (rustls only, per workspace policy).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    async fn apply_auth(
        request: reqwest::RequestBuilder,
        ctx: &Context,
    ) -> Result<reqwest::RequestBuilder, ClientError> {
        let mut request = request;
        if let Some(token) = &ctx.token {
            request = request.bearer_auth(token);
        }
        for (name, value) in effective_headers(ctx).await? {
            request = request.header(name.as_str(), value.as_str());
        }
        Ok(request)
    }

    pub(crate) fn guard_context(ctx: &Context) -> Result<&url::Url, ClientError> {
        // Check again at the transport boundary. Callers such as login and
        // bootstrap probes can override `ctx.url`; a stored bearer must never
        // follow that override without an explicit token.
        if ctx.token.is_some() && ctx.token_from_store {
            let matches = match (ctx.url.as_ref(), ctx.stored_token_url.as_ref()) {
                (Some(url), Some(stored_url)) => url == stored_url,
                _ => false,
            };
            if !matches {
                let stored = ctx
                    .stored_token_url
                    .as_ref()
                    .map(Url::to_string)
                    .unwrap_or_else(|| "an unknown deployment".to_owned());
                let destination = ctx
                    .url
                    .as_ref()
                    .map(Url::to_string)
                    .unwrap_or_else(|| "no deployment URL".to_owned());
                return Err(ClientError::Unsupported(format!(
                    "the stored session token belongs to {stored} and was not sent to \
                     {destination}: authenticate explicitly for this URL"
                )));
            }
        }
        // A stored token refused by credential isolation must not silently
        // degrade into an unauthenticated request: fail locally instead,
        // explaining the URL mismatch.
        if ctx.token.is_none()
            && let Some(refusal) = &ctx.refused_stored_token
        {
            return Err(ClientError::Unsupported(refusal.clone()));
        }
        ctx.url.as_ref().ok_or_else(|| {
            ClientError::Unreachable(
                "no deployment URL configured: pass --url, set LIBREDEV_URL, or run `libredev login`"
                    .to_owned(),
            )
        })
    }

    /// GET one bounded raw body, optionally capturing one response header
    /// value. Shared by the plain raw read (`ControlPlane::get_bytes`) and
    /// the header-aware variant (`get_bytes_with_header`) so both enforce
    /// the identical byte ceiling, timeout, auth, and honest non-2xx
    /// decode; a success body is never re-encoded.
    async fn get_raw(
        &self,
        ctx: &Context,
        path: &str,
        max_bytes: usize,
        timeout: Duration,
        capture_header: Option<&str>,
    ) -> Result<(Vec<u8>, Option<String>), ClientError> {
        let base = Self::guard_context(ctx)?;
        let url = api_url(base, path)?;
        let request = self.client.get(url).timeout(timeout);
        let request = Self::apply_auth(request, ctx).await?;
        let response = request
            .send()
            .await
            .map_err(|error| ClientError::Unreachable(error.to_string()))?;
        let status = response.status();
        let captured = capture_header
            .and_then(|name| response.headers().get(name))
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|error| ClientError::Unreachable(error.to_string()))?;
            if body.len().saturating_add(chunk.len()) > max_bytes {
                return Err(ClientError::ResponseTooLarge { max_bytes });
            }
            body.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            let message = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|value| {
                    value
                        .get("message")
                        .or_else(|| value.get("detail"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| {
                    if body.is_empty() {
                        status.canonical_reason().unwrap_or("error").to_owned()
                    } else {
                        String::from_utf8_lossy(&body).chars().take(4096).collect()
                    }
                });
            return Err(ClientError::Api {
                status: status.as_u16(),
                message,
            });
        }
        Ok((body, captured))
    }

    /// Complete one request: any HTTP status surfaces as `Ok((status, body))`.
    async fn transact(request: reqwest::RequestBuilder) -> Result<(u16, Value), ClientError> {
        let response = request
            .send()
            .await
            .map_err(|e| ClientError::Unreachable(e.to_string()))?;
        let status = response.status().as_u16();
        let body = response
            .text()
            .await
            .map_err(|e| ClientError::Unreachable(e.to_string()))?;
        if body.trim().is_empty() {
            return Ok((status, Value::Null));
        }
        Ok((
            status,
            serde_json::from_str(&body).unwrap_or(Value::String(body)),
        ))
    }

    /// Manual multipart assembly: the workspace pins `reqwest` without the
    /// `multipart` feature, so the body is assembled by hand per RFC 7578.
    fn multipart_body(field: &str, file_name: &str, boundary: &str, bytes: &[u8]) -> Vec<u8> {
        let mut payload = Vec::with_capacity(bytes.len() + 256);
        payload.extend_from_slice(
            format!(
                "--{boundary}\r\ncontent-disposition: form-data; name=\"{field}\"; \
                 filename=\"{file_name}\"\r\ncontent-type: application/x-tar\r\n\r\n"
            )
            .as_bytes(),
        );
        payload.extend_from_slice(bytes);
        payload.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        payload
    }
}

#[async_trait]
impl ControlPlane for HttpClient {
    async fn send(
        &self,
        ctx: &Context,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, ClientError> {
        let base = Self::guard_context(ctx)?;
        let url = api_url(base, path)?;
        let mut request = self.client.request(
            reqwest::Method::from_bytes(method.as_bytes())
                .map_err(|e| ClientError::Unreachable(e.to_string()))?,
            url,
        );
        request = Self::apply_auth(request, ctx).await?;
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .map_err(|e| ClientError::Unreachable(e.to_string()))?;
        let status = response.status();
        let body = response
            .text()
            .await
            .map_err(|e| ClientError::Unreachable(e.to_string()))?;
        if !status.is_success() {
            let message = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| {
                    v.get("message")
                        .or_else(|| v.get("detail"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| {
                    if body.trim().is_empty() {
                        status.canonical_reason().unwrap_or("error").to_owned()
                    } else {
                        body.trim().to_owned()
                    }
                });
            return Err(ClientError::Api {
                status: status.as_u16(),
                message,
            });
        }
        if body.trim().is_empty() {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_str(&body).unwrap_or(Value::String(body)))
    }

    async fn request_full(
        &self,
        ctx: &Context,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value), ClientError> {
        let base = Self::guard_context(ctx)?;
        let url = api_url(base, path)?;
        let mut request = self.client.request(
            reqwest::Method::from_bytes(method.as_bytes())
                .map_err(|e| ClientError::Unreachable(e.to_string()))?,
            url,
        );
        request = Self::apply_auth(request, ctx).await?;
        if let Some(body) = body {
            request = request.json(&body);
        }
        Self::transact(request).await
    }

    async fn upload_file(
        &self,
        ctx: &Context,
        path: &str,
        field: &str,
        file_name: &str,
        bytes: Vec<u8>,
    ) -> Result<(u16, Value), ClientError> {
        let base = Self::guard_context(ctx)?;
        let url = api_url(base, path)?;
        let boundary = "libredev-template-push";
        let payload = Self::multipart_body(field, file_name, boundary, &bytes);
        let request = self
            .client
            .post(url)
            .header(
                reqwest::header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(payload);
        let request = Self::apply_auth(request, ctx).await?;
        Self::transact(request).await
    }

    async fn get_bytes(
        &self,
        ctx: &Context,
        path: &str,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, ClientError> {
        Ok(Self::get_raw(ctx, path, max_bytes, timeout, None).await?.0)
    }

    async fn get_bytes_with_header(
        &self,
        ctx: &Context,
        path: &str,
        max_bytes: usize,
        timeout: Duration,
        header: &str,
    ) -> Result<(Vec<u8>, Option<String>), ClientError> {
        Self::get_raw(ctx, path, max_bytes, timeout, Some(header)).await
    }
}

/// Send a control-plane request with the session context applied, mapping
/// [`ClientError`] into `anyhow` so handlers propagate unchanged.
///
/// # Errors
///
/// [`ClientError`] mapped into `anyhow`: unreachable servers surface as
/// `control plane unreachable: ...`.
pub async fn remote(
    cp: &dyn ControlPlane,
    ctx: &Context,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<serde_json::Value> {
    Ok(cp.send(ctx, method, path, body).await?)
}

/// Resolve the session context against the control plane and parse the
/// identity (used by `login` and `whoami`).
///
/// # Errors
///
/// [`ClientError`] mapped into `anyhow`, so callers report
/// `control plane unreachable` unchanged.
pub async fn whoami(cp: &dyn ControlPlane, ctx: &Context) -> Result<Whoami> {
    let body = cp.get(ctx, "/api/v1/users/me").await?;
    let me: Whoami = serde_json::from_value(body)
        .map_err(|e| ClientError::Unreachable(format!("malformed /users/me response: {e}")))?;
    Ok(me)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::validate_url;

    fn base(raw: &str) -> Url {
        validate_url(raw).expect("valid base URL")
    }

    #[test]
    fn api_url_preserves_path_prefixes() {
        assert_eq!(
            api_url(&base("https://host/deploy"), "/api/v1/users")
                .unwrap()
                .as_str(),
            "https://host/deploy/api/v1/users"
        );
        assert_eq!(
            api_url(&base("https://host/a/b"), "api/v1/users/me")
                .unwrap()
                .as_str(),
            "https://host/a/b/api/v1/users/me"
        );
        assert_eq!(
            api_url(&base("https://host"), "/api/v1/users")
                .unwrap()
                .as_str(),
            "https://host/api/v1/users"
        );
    }

    #[test]
    fn api_url_carries_query_strings() {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("after", "eyJxIjoxfQ==")
            .append_pair("kind", "template_version_plan")
            .finish();
        let url = api_url(
            &base("https://host/deploy"),
            &format!("/api/v1/users?{query}"),
        )
        .unwrap();
        assert_eq!(url.path(), "/deploy/api/v1/users");
        let pairs = url
            .query_pairs()
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect::<Vec<_>>();
        assert_eq!(
            pairs,
            vec![
                ("after".to_owned(), "eyJxIjoxfQ==".to_owned()),
                ("kind".to_owned(), "template_version_plan".to_owned()),
            ]
        );
    }

    #[tokio::test]
    async fn header_command_parses_line_and_json_formats() {
        assert_eq!(
            header_command_headers("printf 'a: 1\\nB=2\\n'")
                .await
                .unwrap(),
            vec![
                ("a".to_owned(), "1".to_owned()),
                ("B".to_owned(), "2".to_owned()),
            ]
        );
        assert_eq!(
            header_command_headers("printf '{\"x-api-key\": \"secret\"}'")
                .await
                .unwrap(),
            vec![("x-api-key".to_owned(), "secret".to_owned())]
        );
        assert!(header_command_headers("true").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn header_command_failures_are_honest_errors() {
        let error = header_command_headers("exit 3")
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("exited with 3"), "{error}");
        let error = header_command_headers("printf 'garbage'")
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("Name: value"), "{error}");
    }

    fn diagnostic_context(url: Url, dir: &std::path::Path) -> Context {
        Context {
            url: Some(url),
            token: Some("test-token".to_owned()),
            token_from_store: false,
            stored_token_url: None,
            refused_stored_token: None,
            organization: None,
            headers: Vec::new(),
            proxy_headers: Vec::new(),
            header_command: None,
            global_config_dir: dir.to_owned(),
            store: crate::session::SessionStore::new(dir),
            verbose: 0,
            no_open: false,
            force_tty: false,
        }
    }

    #[tokio::test]
    async fn bounded_bytes_enforce_response_and_timeout_limits() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/large"))
            .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(128)))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/slow"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("late")
                    .set_delay(Duration::from_millis(100)),
            )
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let ctx = diagnostic_context(Url::parse(&server.uri()).unwrap(), dir.path());
        let client = HttpClient::new();
        let error = client
            .get_bytes(&ctx, "/api/v1/large", 16, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ClientError::ResponseTooLarge { max_bytes: 16 }
        ));
        let error = client
            .get_bytes(&ctx, "/api/v1/slow", 1024, Duration::from_millis(10))
            .await
            .unwrap_err();
        assert!(matches!(error, ClientError::Unreachable(_)), "{error}");
    }
}

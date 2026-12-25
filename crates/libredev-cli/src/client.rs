//! Control-plane client surface.
//!
//! The CLI talks to the API through the [`ControlPlane`] trait. Production uses
//! [`HttpClient`]; tests substitute a fake. Transport, API, and unsupported
//! behavior failures remain distinct so callers can report them accurately.

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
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

/// Parse one PEM CA bundle into the rustls client config every
/// control-plane transport shares when `--client-tls-ca-file` (or
/// `LIBREDEV_CLIENT_TLS_CA_FILE`) is set. The bundle *replaces* the default
/// trust roots (mirroring the flag's Coder semantics): deployments behind a
/// private CA verify against exactly this file. Errors are credential-safe:
/// they name the path and the structural defect, never the file contents.
pub(crate) fn client_tls_config(path: &Path) -> Result<Arc<rustls::ClientConfig>, ClientError> {
    let pem = std::fs::read(path).map_err(|error| {
        ClientError::Unsupported(format!(
            "cannot read --client-tls-ca-file {}: {error}",
            path.display()
        ))
    })?;
    let mut roots = rustls::RootCertStore::empty();
    let mut accepted = 0_usize;
    for certificate in pem_certificates(&pem)? {
        roots.add(certificate).map_err(|error| {
            ClientError::Unsupported(format!(
                "--client-tls-ca-file {} contains an unusable certificate: {error}",
                path.display()
            ))
        })?;
        accepted += 1;
    }
    if accepted == 0 {
        return Err(ClientError::Unsupported(format!(
            "--client-tls-ca-file {} contains no PEM certificates",
            path.display()
        )));
    }
    Ok(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

/// Extract every `BEGIN CERTIFICATE` section from a PEM bundle. Non-cert
/// sections are ignored; malformed base64 surfaces as an error.
fn pem_certificates(pem: &[u8]) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, ClientError> {
    use rustls::pki_types::pem::{SectionKind, from_buf};
    let mut reader = std::io::BufReader::new(pem);
    let mut certificates = Vec::new();
    loop {
        let parsed = from_buf(&mut reader)
            .map_err(|error| ClientError::Unsupported(format!("malformed PEM certificate: {error}")))?;
        let Some((kind, der)) = parsed else {
            return Ok(certificates);
        };
        if kind == SectionKind::Certificate {
            certificates.push(rustls::pki_types::CertificateDer::from(der));
        }
    }
}

/// The WebSocket TLS connector matching the HTTP transport: when a custom CA
/// bundle was resolved, `wss://` dials pin exactly the same rustls config
/// (one root store, both transports); otherwise the tokio-tungstenite
/// default (compiled-in webpki roots) applies.
#[must_use]
pub(crate) fn ws_connector(ctx: &Context) -> Option<tokio_tungstenite::Connector> {
    ctx.client_tls
        .as_ref()
        .map(|config| tokio_tungstenite::Connector::Rustls(Arc::clone(config)))
}

/// Typed SDK client carrying the resolved `--client-tls-ca-file` policy.
///
/// This is the configuration handoff from gate 112's [`Context::client_tls`]
/// to `libredev_client::Client` (gate 117): the ONE reviewed `ClientConfig`
/// parsed during `Context::resolve` (flag > `LIBREDEV_*` env > deprecated
/// `CODER_*` alias; unreadable or malformed bundles already failed locally,
/// credential-safe, before this point) is installed into the SDK by `Arc`
/// identity, never re-parsed and never merged with defaults. The returned
/// client's HTTP transport and its parameter-evaluation WebSocket dial both
/// pin this exact config (`libredev_client::Client::tls_policy` proves it),
/// so typed-client commands verify against the same root store as
/// `HttpClient::for_context` and the three `ws_connector` dial sites
/// (`ssh --stdio`, `port-forward --listen`, `speed test`). Without the flag
/// the policy is `None` and the SDK keeps its compiled-in default roots,
/// byte-identical to the pre-seam `Client::new` behavior.
///
/// Deployment URL and token follow the existing `require_*` rules: missing
/// values and credential isolation failures are local `anyhow` errors that
/// never leak token values.
///
/// # Errors
///
/// [`anyhow`] when no deployment URL or no usable token resolved (the same
/// explanations `require_url`/`require_token` give).
pub fn typed_client(ctx: &Context) -> Result<libredev_client::Client> {
    Ok(libredev_client::Client::with_tls(
        ctx.require_url()?.as_str(),
        ctx.require_token()?,
        ctx.client_tls.clone(),
    ))
}

// ---------------------------------------------------------------------------
// Verbose transport sink (gate 118: injected-stream integration)
// ---------------------------------------------------------------------------

/// Where per-request `--verbose` transport lines go while the CLI runs.
///
/// Gate 112 resolved the diagnostics *policy* onto [`Context::verbose`] and
/// wrote the initial `debug:` block to the caller's injected stderr stream,
/// but `remote()` had no stream in its signature, so its per-request lines
/// went to the process stderr (`eprintln!`) and were invisible to embedders
/// and tests that inject a buffer. This sink closes that gap without
/// changing any of the ~70 `remote()` call sites: an installed sink is
/// carried by the current task, deep call sites write through it, and when
/// no sink is installed the old process-stderr behavior is the fallback.
pub type VerboseSink = Arc<Mutex<dyn Write + Send>>;

tokio::task_local! {
    static VERBOSE_SINK: VerboseSink;
}

/// Run `future` with `sink` installed as the verbose transport line
/// destination for everything it awaits on this task. Spawned child tasks
/// deliberately do not inherit the sink; their lines take the process-stderr
/// fallback, exactly like before this seam existed.
pub async fn with_verbose_sink<T>(
    sink: VerboseSink,
    future: impl std::future::Future<Output = T>,
) -> T {
    VERBOSE_SINK.scope(sink, future).await
}

/// A [`VerboseSink`] that buffers bytes in memory (shared, flush-on-write)
/// plus a handle to read what was written. `execute_with_input` installs one
/// per invocation and drains it into the caller's injected stderr stream, so
/// per-request verbose lines land in the same buffer embedders captured the
/// `debug:` block from.
#[must_use]
pub fn buffering_verbose_sink() -> (VerboseSink, Arc<Mutex<Vec<u8>>>) {
    let buffer: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let sink: VerboseSink = Arc::clone(&buffer);
    (sink, buffer)
}

/// True when the current task runs with a verbose sink installed. The
/// process-stderr fallback is taken exactly when this is `false`.
#[must_use]
pub fn verbose_sink_installed() -> bool {
    VERBOSE_SINK.try_with(|_| ()).is_ok()
}

/// Emit one transport-level verbose line. Delivery goes to the sink
/// installed on the current task (written and flushed immediately so live
/// sinks stream the line), and to the process stderr when none is installed
/// — preserving gate 112's behavior for direct callers that never enter an
/// injected-stream run. Lines are pre-redacted by the caller; a sink write
/// error is swallowed exactly like `eprintln!`'s, because verbose output
/// must never change a command's handled-error or exit-code behavior, and
/// exactly one destination is chosen per line (sink or fallback, never
/// both), so no line can duplicate.
pub(crate) fn emit_verbose(line: &str) {
    let delivered = VERBOSE_SINK
        .try_with(|sink| {
            let mut sink = sink.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = writeln!(sink, "{line}");
            let _ = sink.flush();
        })
        .is_ok();
    if !delivered {
        eprintln!("{line}");
    }
}

impl HttpClient {
    /// A client with default settings (rustls only, per workspace policy).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A client honoring the context's transport policy. When
    /// `--client-tls-ca-file` resolved into [`Context::client_tls`], the
    /// preconfigured rustls config (and only its PEM bundle's roots) verifies
    /// the control plane — the same `ClientConfig` the WebSocket transports
    /// dial with via [`ws_connector`]. Without the flag the default rustls
    /// trust store applies, exactly as before.
    #[must_use]
    pub(crate) fn for_context(ctx: &Context) -> Self {
        let Some(config) = &ctx.client_tls else {
            return Self::new();
        };
        Self {
            client: reqwest::Client::builder()
                .tls_backend_preconfigured((**config).clone())
                .build()
                .expect("reqwest client with a preconfigured rustls config"),
        }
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
        let mut error_body_truncated = false;
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|error| ClientError::Unreachable(error.to_string()))?;
            if body.len().saturating_add(chunk.len()) > max_bytes {
                if matches!(status.as_u16(), 401 | 403) {
                    // Authorization status takes precedence over the diagnostic
                    // size failure so support bundles cannot mistake a fatal
                    // denial for a best-effort collection issue. Keep only the
                    // already-bounded prefix and stop reading the stream.
                    error_body_truncated = true;
                    break;
                }
                return Err(ClientError::ResponseTooLarge { max_bytes });
            }
            body.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            let mut message = serde_json::from_slice::<Value>(&body)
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
            if error_body_truncated {
                message = format!(
                    "{message}; response body exceeded the {max_bytes}-byte diagnostic bound and was truncated"
                );
            }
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
/// Under `--verbose` the request line is emitted through
/// [`emit_verbose`]: the injected stderr stream's sink when a run installed
/// one (`execute_with_input` does), the process stderr otherwise (gate 112
/// fallback). The line itself is unchanged from gate 112 — one
/// `libredev: METHOD path` per `remote()` call, never duplicated.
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
    if ctx.verbose > 0 {
        // Verbatim request line for troubleshooting; secrets inside query
        // strings are redacted before they reach the terminal.
        emit_verbose(&format!(
            "libredev: {method} {}",
            crate::redact_secrets(path)
        ));
    }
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
            client_tls: None,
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

    #[tokio::test]
    async fn bounded_bytes_preserve_oversized_authorization_statuses() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        for status in [401_u16, 403] {
            let request_path = format!("/api/v1/oversized-denial-{status}");
            Mock::given(method("GET"))
                .and(path(request_path.clone()))
                .respond_with(
                    ResponseTemplate::new(status).set_body_string("denied".repeat(32)),
                )
                .mount(&server)
                .await;

            let dir = tempfile::tempdir().unwrap();
            let ctx = diagnostic_context(Url::parse(&server.uri()).unwrap(), dir.path());
            let error = HttpClient::new()
                .get_bytes(&ctx, &request_path, 16, Duration::from_secs(1))
                .await
                .unwrap_err();
            match error {
                ClientError::Api {
                    status: actual,
                    message,
                } => {
                    assert_eq!(actual, status);
                    assert!(message.contains("16-byte"), "{message}");
                    assert!(message.contains("truncated"), "{message}");
                }
                other => panic!("oversized HTTP {status} lost its status: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn bounded_bytes_keep_ordinary_denials_and_error_body_limits() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        for status in [401_u16, 403] {
            let request_path = format!("/api/v1/ordinary-denial-{status}");
            Mock::given(method("GET"))
                .and(path(request_path.clone()))
                .respond_with(
                    ResponseTemplate::new(status)
                        .set_body_string(r#"{"message":"denied by policy"}"#),
                )
                .mount(&server)
                .await;

            let dir = tempfile::tempdir().unwrap();
            let ctx = diagnostic_context(Url::parse(&server.uri()).unwrap(), dir.path());
            let error = HttpClient::new()
                .get_bytes(&ctx, &request_path, 1024, Duration::from_secs(1))
                .await
                .unwrap_err();
            match error {
                ClientError::Api {
                    status: actual,
                    message,
                } => {
                    assert_eq!(actual, status);
                    assert_eq!(message, "denied by policy");
                }
                other => panic!("ordinary HTTP {status} changed mapping: {other:?}"),
            }
        }

        Mock::given(method("GET"))
            .and(path("/api/v1/long-denial"))
            .respond_with(ResponseTemplate::new(403).set_body_string("x".repeat(8192)))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let ctx = diagnostic_context(Url::parse(&server.uri()).unwrap(), dir.path());
        let error = HttpClient::new()
            .get_bytes(&ctx, "/api/v1/long-denial", 8192, Duration::from_secs(1))
            .await
            .unwrap_err();
        match error {
            ClientError::Api { status: 403, message } => {
                assert_eq!(message.chars().count(), 4096);
                assert!(message.bytes().all(|byte| byte == b'x'));
            }
            other => panic!("long ordinary denial changed mapping: {other:?}"),
        }
    }

    #[tokio::test]
    async fn bounded_bytes_keep_success_and_other_http_size_precedence() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        for (request_path, status) in [
            ("/api/v1/oversized-success", 200_u16),
            ("/api/v1/oversized-server-error", 500),
        ] {
            Mock::given(method("GET"))
                .and(path(request_path))
                .respond_with(ResponseTemplate::new(status).set_body_string("x".repeat(128)))
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path("/api/v1/ordinary-server-error"))
            .respond_with(
                ResponseTemplate::new(500)
                    .set_body_string(r#"{"message":"temporarily unavailable"}"#),
            )
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let ctx = diagnostic_context(Url::parse(&server.uri()).unwrap(), dir.path());
        let client = HttpClient::new();
        for request_path in [
            "/api/v1/oversized-success",
            "/api/v1/oversized-server-error",
        ] {
            let error = client
                .get_bytes(&ctx, request_path, 16, Duration::from_secs(1))
                .await
                .unwrap_err();
            assert!(
                matches!(error, ClientError::ResponseTooLarge { max_bytes: 16 }),
                "{request_path} changed size precedence: {error:?}"
            );
        }
        let error = client
            .get_bytes(
                &ctx,
                "/api/v1/ordinary-server-error",
                1024,
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
        match error {
            ClientError::Api { status: 500, message } => {
                assert_eq!(message, "temporarily unavailable");
            }
            other => panic!("ordinary HTTP 500 changed mapping: {other:?}"),
        }
    }

    /// A throwaway self-signed CA in the same rcgen shape the notify and
    /// mesh lanes use for TLS fixtures.
    fn mint_ca_pem(common_name: &str) -> String {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("P-384 key");
        let mut params =
            rcgen::CertificateParams::new(vec![common_name.to_owned()]).expect("CA params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .self_signed(&key)
            .expect("self-signed CA")
            .pem()
    }

    #[test]
    fn client_tls_config_accepts_a_pem_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        std::fs::write(
            &path,
            format!("{}{}", mint_ca_pem("unit-a"), mint_ca_pem("unit-b")),
        )
        .unwrap();
        let config = client_tls_config(&path).expect("bundle parses into a client config");
        // The config exists and is shared shape: both transports would clone
        // the same Arc allocation.
        let again = Arc::clone(&config);
        assert!(Arc::ptr_eq(&config, &again));
    }

    #[test]
    fn client_tls_config_failures_are_credential_safe_and_local() {
        let dir = tempfile::tempdir().unwrap();

        let missing = dir.path().join("nope.pem");
        let error = client_tls_config(&missing).expect_err("missing file must fail");
        assert!(error.to_string().contains("cannot read"), "{error}");

        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, "just some text, no PEM anywhere\n").unwrap();
        let error = client_tls_config(&empty).expect_err("no certificates must fail");
        assert!(
            error.to_string().contains("no PEM certificates"),
            "{error}"
        );

        let broken = dir.path().join("broken.pem");
        std::fs::write(
            &broken,
            "-----BEGIN CERTIFICATE-----\nnot-base64!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let error = client_tls_config(&broken).expect_err("malformed PEM must fail");
        let message = error.to_string();
        assert!(message.contains("malformed PEM"), "{message}");
        // Failures name the defect, never the bundle contents.
        assert!(!message.contains("not-base64"), "{message}");
    }

    #[test]
    fn ws_connector_mirrors_the_resolved_trust_policy() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = diagnostic_context(base("https://deploy.example"), dir.path());
        // Default policy: tokio-tungstenite keeps its compiled-in roots.
        assert!(ws_connector(&ctx).is_none());

        // Custom CA policy: the WebSocket connector carries the very same
        // rustls config the reqwest client was preconfigured with.
        let path = dir.path().join("ca.pem");
        std::fs::write(&path, mint_ca_pem("unit-ws")).unwrap();
        ctx.client_tls = Some(client_tls_config(&path).expect("valid bundle"));
        let connector = ws_connector(&ctx);
        assert!(
            matches!(connector, Some(tokio_tungstenite::Connector::Rustls(_))),
            "a resolved CA bundle must pin the WebSocket transport too"
        );
        // The HTTP client honors the same policy without panicking.
        let _client = HttpClient::for_context(&ctx);
    }

    #[test]
    fn typed_client_installs_the_resolved_policy_by_identity() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = diagnostic_context(base("https://deploy.example"), dir.path());
        // Unset: typed-client commands keep the compiled-in default roots,
        // byte-identical to the pre-seam `Client::new` behavior.
        let client = typed_client(&ctx).expect("URL and token are set");
        assert!(client.tls_policy().is_none());

        // Set: the very `Arc` `Context::resolve` parsed is installed —
        // never re-parsed, never merged with defaults, never rebuilt.
        let path = dir.path().join("ca.pem");
        std::fs::write(&path, mint_ca_pem("typed-unit")).unwrap();
        ctx.client_tls = Some(client_tls_config(&path).expect("valid bundle"));
        let client = typed_client(&ctx).expect("typed client builds");
        let policy = client.tls_policy().expect("custom policy installed");
        assert!(
            Arc::ptr_eq(
                policy,
                ctx.client_tls.as_ref().expect("resolved policy")
            ),
            "the typed client must reuse the one reviewed policy, not a second config"
        );
        // The three WebSocket dial sites (`ssh --stdio`, `port-forward
        // --listen`, `speed test`) route through `ws_connector`, which
        // pins this same `Arc`; the typed client's own parameter-
        // evaluation dial pins it inside the SDK. One root store, every
        // transport.
        match ws_connector(&ctx).expect("a resolved bundle pins WebSocket dials") {
            tokio_tungstenite::Connector::Rustls(shared) => assert!(Arc::ptr_eq(&shared, policy)),
        }
    }

    #[test]
    fn typed_client_fails_locally_without_a_deployment_or_credential() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Context {
            url: None,
            ..diagnostic_context(base("https://deploy.example"), dir.path())
        };
        let error = typed_client(&ctx).expect_err("a deployment URL is required");
        let message = error.to_string();
        assert!(message.contains("no deployment URL"), "{message}");

        let ctx = Context {
            token: None,
            ..diagnostic_context(base("https://deploy.example"), dir.path())
        };
        let error = typed_client(&ctx).expect_err("a token is required");
        let message = error.to_string();
        assert!(
            message.to_lowercase().contains("token"),
            "the failure must explain the credential layers: {message}"
        );
    }

    /// A control-plane fake that answers every request with `null`: the
    /// gate-118 verbose-sink tests exercise the diagnostics plumbing, not
    /// transport bytes (wiremock and the rustls suites own those).
    struct SilentPlane;

    #[async_trait]
    impl ControlPlane for SilentPlane {
        async fn send(
            &self,
            _ctx: &Context,
            _method: &str,
            _path: &str,
            _body: Option<Value>,
        ) -> std::result::Result<Value, ClientError> {
            Ok(Value::Null)
        }
    }

    fn captured_verbose(
        buffer: &Mutex<Vec<u8>>,
    ) -> String {
        String::from_utf8(
            buffer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
        .expect("captured verbose output is UTF-8")
    }

    #[tokio::test]
    async fn verbose_request_lines_route_through_the_installed_sink() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = diagnostic_context(base("https://deploy.example"), dir.path());
        ctx.verbose = 1;
        let (sink, buffer) = buffering_verbose_sink();
        with_verbose_sink(sink, async {
            assert!(
                verbose_sink_installed(),
                "inside the scope the sink is the verbose destination"
            );
            remote(&SilentPlane, &ctx, "GET", "/api/v1/users/me", None)
                .await
                .expect("the fake answers");
            remote(&SilentPlane, &ctx, "DELETE", "/api/v1/auth/session", None)
                .await
                .expect("the fake answers");
        })
        .await;
        let captured = captured_verbose(&buffer);
        assert_eq!(
            captured,
            "libredev: GET /api/v1/users/me\nlibredev: DELETE /api/v1/auth/session\n",
            "one flushed line per request, in request order, and nothing else"
        );
        assert!(
            !verbose_sink_installed(),
            "the sink is scoped to the run; after it ends the fallback returns"
        );
    }

    #[tokio::test]
    async fn verbose_sink_capture_redacts_secret_shaped_paths() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = diagnostic_context(base("https://deploy.example"), dir.path());
        ctx.verbose = 2;
        let (sink, buffer) = buffering_verbose_sink();
        with_verbose_sink(sink, async {
            remote(
                &SilentPlane,
                &ctx,
                "GET",
                "/api/v1/debug?session_token=dlp_never_surface&kind=x",
                None,
            )
            .await
            .expect("the fake answers");
            remote(&SilentPlane, &ctx, "GET", "/api/v1/ping?api_key:secret-value", None)
                .await
                .expect("the fake answers");
        })
        .await;
        let captured = captured_verbose(&buffer);
        assert!(
            captured.contains("session_token=[redacted]") && captured.contains("kind=x"),
            "{captured}"
        );
        assert!(captured.contains("api_key=[redacted]"), "{captured}");
        assert!(
            !captured.contains("dlp_never_surface") && !captured.contains("secret-value"),
            "secret parameter values never enter the captured stream: {captured}"
        );
    }

    #[tokio::test]
    async fn quiet_runs_write_no_verbose_lines_anywhere() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = diagnostic_context(base("https://deploy.example"), dir.path());
        assert_eq!(ctx.verbose, 0);
        let (sink, buffer) = buffering_verbose_sink();
        with_verbose_sink(sink, async {
            remote(&SilentPlane, &ctx, "GET", "/api/v1/users/me", None)
                .await
                .expect("the fake answers");
        })
        .await;
        assert!(
            captured_verbose(&buffer).is_empty(),
            "no verbosity, no transport lines"
        );
    }

    #[tokio::test]
    async fn without_an_installed_sink_the_fallback_path_keeps_working() {
        // The process-stderr fallback must never turn a request into an
        // error and never double-delivers (the line goes to exactly one
        // destination). The bytes themselves reaching the real process
        // stderr are pinned by the subprocess test in
        // `tests/gate118_verbose_injected_stream.rs`; unit tests here cannot
        // capture the harness' own stderr.
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = diagnostic_context(base("https://deploy.example"), dir.path());
        ctx.verbose = 1;
        assert!(
            !verbose_sink_installed(),
            "no scope was entered, so this is the fallback configuration"
        );
        remote(&SilentPlane, &ctx, "GET", "/api/v1/users/me", None)
            .await
            .expect("verbose lines never change request outcomes");
    }
}

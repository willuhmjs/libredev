//! Control-plane client surface.
//!
//! The CLI talks to the API through the [`ControlPlane`] trait. Production uses
//! [`HttpClient`]; tests substitute a fake. Transport, API, and unsupported
//! behavior failures remain distinct so callers can report them accurately.

use anyhow::Result;
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value;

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
}

/// Real client over HTTPS via `reqwest`.
#[derive(Debug, Default)]
pub struct HttpClient {
    client: reqwest::Client,
}

impl HttpClient {
    /// A client with default settings (rustls only, per workspace policy).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn apply_auth(request: reqwest::RequestBuilder, ctx: &Context) -> reqwest::RequestBuilder {
        let mut request = request;
        if let Some(token) = &ctx.token {
            request = request.bearer_auth(token);
        }
        for (name, value) in &ctx.headers {
            request = request.header(name.as_str(), value.as_str());
        }
        request
    }

    fn guard_context(ctx: &Context) -> Result<&url::Url, ClientError> {
        if ctx.header_command.is_some() {
            return Err(ClientError::Unsupported(
                "--header-command is not implemented for control-plane requests; use --header instead"
                    .to_owned(),
            ));
        }
        ctx.url.as_ref().ok_or_else(|| {
            ClientError::Unreachable(
                "no deployment URL configured: pass --url, set LIBREDEV_URL, or run `libredev login`"
                    .to_owned(),
            )
        })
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
        if ctx.header_command.is_some() {
            return Err(ClientError::Unsupported(
                "--header-command is not implemented for control-plane requests; use --header instead"
                    .to_owned(),
            ));
        }
        let base = ctx.url.as_ref().ok_or_else(|| {
            ClientError::Unreachable(
                "no deployment URL configured: pass --url, set LIBREDEV_URL, or run `libredev login`"
                    .to_owned(),
            )
        })?;
        let url = base
            .join(path.trim_start_matches('/'))
            .map_err(|e| ClientError::Unreachable(e.to_string()))?;
        let mut request = self.client.request(
            reqwest::Method::from_bytes(method.as_bytes())
                .map_err(|e| ClientError::Unreachable(e.to_string()))?,
            url,
        );
        if let Some(token) = &ctx.token {
            request = request.bearer_auth(token);
        }
        for (name, value) in &ctx.headers {
            request = request.header(name.as_str(), value.as_str());
        }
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
        let url = base
            .join(path.trim_start_matches('/'))
            .map_err(|e| ClientError::Unreachable(e.to_string()))?;
        let mut request = self.client.request(
            reqwest::Method::from_bytes(method.as_bytes())
                .map_err(|e| ClientError::Unreachable(e.to_string()))?,
            url,
        );
        request = Self::apply_auth(request, ctx);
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
        let url = base
            .join(path.trim_start_matches('/'))
            .map_err(|e| ClientError::Unreachable(e.to_string()))?;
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
        let request = Self::apply_auth(request, ctx);
        Self::transact(request).await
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

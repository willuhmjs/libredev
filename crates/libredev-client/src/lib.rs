//! Thin typed async client for the libredev control plane.
//!
//! One method per spec 02 endpoint group over `reqwest` (rustls only).
//! No retries; non-2xx responses decode into the spec 17 error envelope.
//! Wire types come from `libredev_types` with its `utoipa` feature off.

// Every method fails exactly through `Error` (transport or decoded API
// envelope); an `# Errors` block on each of ~100 thin wrappers would restate
// the same sentence.
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::doc_markdown
)]

pub mod endpoints;

pub use endpoints::{Cursor, ListQuery, ListWorkspacesQuery};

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
    /// A stream frame's payload did not decode into the requested type.
    #[error("invalid stream event: {0}")]
    Decode(#[from] serde_json::Error),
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

#[derive(Default)]
struct CookieJar {
    session_token: Option<Cookie>,
    csrf_token: Option<Cookie>,
}

impl CookieJar {
    fn header_value(&mut self, now: SystemTime, url: &reqwest::Url) -> Option<String> {
        let mut pairs = Vec::with_capacity(2);
        let Self {
            session_token,
            csrf_token,
        } = self;
        for (name, target) in [
            (SESSION_COOKIE_NAME, session_token),
            (CSRF_COOKIE_NAME, csrf_token),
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
        if name != SESSION_COOKIE_NAME && name != CSRF_COOKIE_NAME {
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
        let target = if name == SESSION_COOKIE_NAME {
            &mut self.session_token
        } else {
            &mut self.csrf_token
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
    #[must_use]
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self::with_credential(base_url.into(), Some(token.into()), None)
    }

    /// Build an unauthenticated client (public endpoints, login flows).
    #[must_use]
    pub fn anonymous(base_url: impl Into<String>) -> Self {
        Self::with_credential(base_url.into(), None, None)
    }

    /// Build a client that stores the session and CSRF cookies returned by
    /// login or bootstrap, then sends them on subsequent requests.
    #[must_use]
    pub fn cookie_jar(base_url: impl Into<String>) -> Self {
        Self::with_credential(base_url.into(), None, Some(CookieJar::default()))
    }

    /// Build a cookie-authenticated client from an existing session and CSRF
    /// token. The values are kept in memory and redacted from debug output.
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
            }),
        )
    }

    fn with_credential(
        base_url: impl Into<String>,
        token: Option<String>,
        cookies: Option<CookieJar>,
    ) -> Self {
        let base_url = base_url.into();
        let bearer_auth = token.is_some();
        let http = reqwest::Client::builder()
            .default_headers({
                let mut headers = reqwest::header::HeaderMap::new();
                if let Some(token) = token
                    && let Ok(value) =
                        reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
                {
                    headers.insert(reqwest::header::AUTHORIZATION, value);
                }
                headers
            })
            .build()
            .expect("reqwest client with default builder settings");
        Self {
            http,
            base_url: normalize_base(&base_url),
            cookies: cookies.map(|jar| Arc::new(Mutex::new(jar))),
            bearer_auth,
        }
    }

    /// The normalized API base (no trailing slash).
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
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
        let response = request.send().await?;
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
        body.truncate(1024);
        Err(Error::Status {
            status: status.as_u16(),
            body,
        })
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

    pub(crate) async fn put_unit(
        &self,
        path: impl Into<String>,
        body: &impl serde::Serialize,
    ) -> Result<()> {
        self.unit(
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

// ---- Server-sent events (spec 21 section 2.2) ----

use futures_util::StreamExt as _;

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
}

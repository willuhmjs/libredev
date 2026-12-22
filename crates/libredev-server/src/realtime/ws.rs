//! Guarded WebSocket transport (spec 21 section 2.3).
//!
//! The upgrade gate: drain, Origin, session authentication, resource RBAC,
//! and the connection cap are all answered with plain HTTP status codes
//! **before** the 101 response is produced. The `WebSocketUpgrade`
//! extractor is intentionally not used as a handler argument; the upgrade
//! is built from request parts only after every guard passed (the
//! terminal lane's [`crate::terminal::terminal_websocket`] proves the
//! ordering).
//!
//! Each accepted socket runs one writer loop on one task: events come from
//! the pump over a bounded channel, a ping every
//! [`super::HEARTBEAT_INTERVAL`] doubles as liveness probe (two missed
//! pong intervals close the socket), and every write carries
//! [`super::WRITE_TIMEOUT`] so a wedged client buffer tears the connection
//! down instead of stalling the pump (spec 2.4). The streams are one-way:
//! client data frames are a protocol violation and close with 1008.

use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Request};
use axum::http::HeaderMap;
use axum::http::header::{self, HeaderValue};
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::ApiError;
use crate::AppState;
use crate::authn::{AuthContext, AuthService, require_session};

use super::RETRY_AFTER_SECS;
use super::registry::{CloseSignal, StreamKind, StreamPermit};
use super::sse::resync_reason;

/// Close code used for every policy rejection of a client frame (RFC 6455
/// 1008: policy violation). The realtime streams are server-to-client.
const CLOSE_POLICY: u16 = 1008;

/// Close code for orderly server shutdown (RFC 6455 1001: going away).
const CLOSE_GOING_AWAY: u16 = 1001;

/// Items the pump (or the close machinery) hands the socket writer.
#[derive(Debug)]
pub(crate) enum Outbound {
    /// One event envelope, sent as a text frame.
    Frame(Value),
}

/// The WebSocket envelope, mirroring the SSE framing: `id` is the resume
/// cursor, `event` a name (`resync` is terminal), `data` the DTO.
#[must_use]
pub fn envelope(cursor: impl Into<String>, event: &'static str, data: &Value) -> Value {
    serde_json::json!({
        "id": cursor.into(),
        "event": event,
        "data": data,
    })
}

/// The terminal `resync` envelope for WS (same body as the SSE frame).
#[must_use]
pub fn resync_envelope(reason: &str) -> Value {
    serde_json::json!({
        "event": super::sse::RESYNC_EVENT,
        "data": { "reason": reason, "retry_after": RETRY_AFTER_SECS },
    })
}

/// 503 + `Retry-After` (the shared "try again shortly" shape for drain and
/// connection caps; spec 21 section 2.4: shed admission, never evict).
#[must_use]
pub(crate) fn capacity_response(what: &str) -> Response {
    let mut response = ApiError::from(libredev_common::Error::unavailable(format!(
        "Too many live realtime streams to admit this {what}."
    )))
    .into_response();
    response.headers_mut().insert(
        header::RETRY_AFTER,
        HeaderValue::from_static(RETRY_AFTER_SECS),
    );
    response
}

/// 503 + `Retry-After` for the drain gate (new streams must go elsewhere;
/// live streams stay until the drain machinery closes them with a resync).
#[must_use]
pub(crate) fn draining_response() -> Response {
    let mut response = ApiError::from(libredev_common::Error::unavailable(
        "Server is draining for shutdown.",
    ))
    .into_response();
    response.headers_mut().insert(
        header::RETRY_AFTER,
        HeaderValue::from_static(RETRY_AFTER_SECS),
    );
    response
}

/// The database is a hard prerequisite for the WS streams; answer with
/// the same plain-HTTP 503 as the other gates (no 101 before guards).
#[must_use]
pub(crate) fn no_pool_response() -> Response {
    ApiError::from(libredev_common::Error::unavailable(
        "Database is not reachable.",
    ))
    .into_response()
}

/// Runs the pre-upgrade guard chain: drain, Origin, then session
/// authentication. Returns the authenticated principal or the plain-HTTP
/// rejection to answer with. Resource RBAC runs in the caller (it needs
/// path parameters).
pub(crate) async fn guard_upgrade(
    state: &AppState,
    parts: &mut axum::http::request::Parts,
) -> Result<AuthContext, Response> {
    if state.drain.is_draining() {
        return Err(draining_response());
    }
    if !origin_allowed(&parts.headers, &state.config) {
        return Err(ApiError::from(libredev_common::Error::forbidden(
            "WebSocket origin is not allowed.",
        ))
        .into_response());
    }
    let auth_service = parts
        .extensions
        .get::<AuthService>()
        .cloned()
        .ok_or_else(|| {
            ApiError::from(libredev_common::Error::internal(
                "Authentication service is not mounted.",
            ))
            .into_response()
        })?;
    require_session(&auth_service, parts)
        .await
        .map_err(ApiError::into_response)
}

/// Same origin policy as the terminal lane (spec 21 section 2.3: the WS
/// upgrade must verify Origin; browsers do not send it on non-browser
/// clients, which stay allowed): no header passes; otherwise the origin
/// must match the wildcard domain, the configured access URL, or the
/// request Host.
fn origin_allowed(headers: &HeaderMap, config: &libredev_config::Deployment) -> bool {
    let Some(origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Some(origin_url) = origin
        .to_str()
        .ok()
        .and_then(|value| url::Url::parse(value).ok())
    else {
        return false;
    };
    if !matches!(origin_url.scheme(), "http" | "https") {
        return false;
    }
    if config
        .wildcard_domain
        .as_deref()
        .is_some_and(|domain| crate::middleware::cors::origin_matches(origin, domain))
    {
        return true;
    }
    if let Some(access_url) = &config.access_url
        && origin_url.scheme() == access_url.scheme()
        && origin_url.host_str().map(str::to_lowercase)
            == access_url.host_str().map(str::to_lowercase)
        && origin_url.port_or_known_default() == access_url.port_or_known_default()
    {
        return true;
    }
    headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .and_then(|host| url::Url::parse(&format!("http://{host}")).ok())
        .is_some_and(|host| {
            origin_url.host_str().map(str::to_lowercase) == host.host_str().map(str::to_lowercase)
                && origin_url.port_or_known_default() == host.port_or_known_default()
        })
}

/// Result of a passed gate: the upgrade itself plus everything the socket
/// task needs (permit last, so it lives until the socket exits).
pub(crate) struct GuardedUpgrade {
    pub(crate) upgrade: WebSocketUpgrade,
    pub(crate) permit: StreamPermit,
    pub(crate) close: CloseSignal,
    /// Pump side of the outbound queue (moved into the sink).
    pub(crate) outbound: mpsc::Sender<Outbound>,
    /// Socket side of the outbound queue (moved into [`run_socket`]).
    pub(crate) outbound_rx: mpsc::Receiver<Outbound>,
}

/// Completes the gate after RBAC passed: connection cap, then the actual
/// upgrade construction (the only code path that can yield a 101).
pub(crate) async fn admit_upgrade(
    state: &AppState,
    mut parts: axum::http::request::Parts,
    user: Uuid,
) -> Result<GuardedUpgrade, Response> {
    let permit = state
        .realtime
        .registry()
        .register(StreamKind::Websocket, user)
        .map_err(|_| capacity_response("WebSocket connection"))?;
    let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, state)
        .await
        .map_err(IntoResponse::into_response)?;
    let close = state.realtime.registry().close_signal();
    let capacity = state.realtime.options().ws_writer_capacity;
    let (outbound, outbound_rx) = mpsc::channel(capacity.max(4));
    Ok(GuardedUpgrade {
        upgrade,
        permit,
        close,
        outbound,
        outbound_rx,
    })
}

/// Takes the request apart for the guard chain (parts only; the upgrade is
/// built later so no guard runs after the 101 decision point).
pub(crate) fn split_request(request: Request) -> axum::http::request::Parts {
    let (parts, _body) = request.into_parts();
    parts
}

/// Runs the accepted socket: one task, one writer loop. Exits on client
/// close, protocol violation, write timeout, pong timeout, server close
/// flags, or pump completion (channel closed).
pub(crate) async fn run_socket(
    socket: WebSocket,
    outbound: mpsc::Receiver<Outbound>,
    close: CloseSignal,
    permit: StreamPermit,
    heartbeat: Duration,
    write_timeout: Duration,
    writer_capacity: usize,
) {
    run_socket_inner(
        socket,
        outbound,
        close,
        heartbeat,
        write_timeout,
        writer_capacity,
    )
    .await;
    // The permit outlives the socket by construction (dropped here, after
    // the transport is gone): drain sees the slot free exactly when the
    // connection is.
    drop(permit);
}

async fn run_socket_inner(
    socket: WebSocket,
    mut outbound: mpsc::Receiver<Outbound>,
    mut close: CloseSignal,
    heartbeat: Duration,
    write_timeout: Duration,
    writer_capacity: usize,
) {
    let (mut sink, mut stream) = socket.split();
    // Mirrors the creation-side clamp so the len comparison means "full".
    let writer_high_water = writer_capacity.max(4);
    let mut ticker = tokio::time::interval(heartbeat);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.reset();
    // Two missed heartbeat windows without a pong means the peer is gone
    // but TCP has not noticed yet (spec 21 section 2.3: ping every 15 s).
    let mut missed_pongs: u32 = 0;
    let mut forced = close.clone();

    loop {
        tokio::select! {
            biased;
            () = forced.wait_forced() => break,
            () = close.wait_closing() => {
                // Drain: deliver the terminal resync if the buffer takes
                // it, then a going-away close (spec 2.5: SSE ends with its
                // terminal event, WS with 1001).
                let frame = Message::Text(resync_envelope(resync_reason::DRAIN).to_string().into());
                let closing = CloseFrame {
                    code: CLOSE_GOING_AWAY,
                    reason: "server draining".into(),
                };
                let _ = write(&mut sink, frame, write_timeout).await;
                let _ = write(&mut sink, Message::Close(Some(closing)), write_timeout).await;
                break;
            }
            out = outbound.recv() => {
                match out {
                    Some(Outbound::Frame(value)) => {
                        let frame = Message::Text(value.to_string().into());
                        if !write(&mut sink, frame, write_timeout).await {
                            break;
                        }
                        // Backpressure: if the queue filled while we wrote,
                        // the client is too slow for exact resume to stay
                        // honest; resync and close (spec 2.1 rule 2).
                        if outbound.len() >= writer_high_water {
                            let frame = Message::Text(
                                resync_envelope(resync_reason::OVERFLOW).to_string().into(),
                            );
                            let _ = write(&mut sink, frame, write_timeout).await;
                            break;
                        }
                    }
                    None => {
                        // Pump finished (stream ended or task aborted).
                        let closing = CloseFrame {
                            code: CLOSE_GOING_AWAY,
                            reason: "stream finished".into(),
                        };
                        let _ = write(&mut sink, Message::Close(Some(closing)), write_timeout).await;
                        break;
                    }
                }
            }
            _ = ticker.tick() => {
                missed_pongs += 1;
                if missed_pongs >= 2 {
                    tracing::debug!("realtime websocket pong timeout; closing");
                    break;
                }
                if !write(
                    &mut sink,
                    Message::Ping(axum::body::Bytes::new()),
                    write_timeout,
                )
                .await
                {
                    break;
                }
            }
            message = stream.next() => {
                match message {
                    Some(Ok(Message::Pong(_))) => missed_pongs = 0,
                    Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                    Some(Ok(Message::Ping(payload))) => {
                        // tungstenite answers pongs at the protocol layer;
                        // nothing to do but keep the loop alive.
                        let _ = payload;
                    }
                    Some(Ok(Message::Text(_) | Message::Binary(_))) => {
                        // One-way streams: client data frames violate the
                        // protocol (spec 21 section 2.3).
                        let closing = CloseFrame {
                            code: CLOSE_POLICY,
                            reason: "streams are server to client".into(),
                        };
                        let _ = write(&mut sink, Message::Close(Some(closing)), write_timeout).await;
                        break;
                    }
                }
            }
        }
    }
    // Dropping both halves ends the transport (tokio-tungstenite closes).
}

/// One write with the per-write budget (spec 21 section 2.4: a wedged
/// client buffer tears the connection down rather than stalling writers).
async fn write<S>(sink: &mut S, message: Message, budget: Duration) -> bool
where
    S: futures_util::Sink<Message, Error = axum::Error> + Unpin,
{
    match tokio::time::timeout(budget, sink.send(message)).await {
        Ok(Ok(())) => true,
        Ok(Err(error)) => {
            tracing::debug!(%error, "realtime websocket write failed");
            false
        }
        Err(_elapsed) => {
            tracing::debug!("realtime websocket write timed out; closing");
            false
        }
    }
}

/// Reads the `lastEventId` resume cursor from an upgrade request's query
/// (browsers cannot set `Last-Event-ID` on a WebSocket handshake).
#[must_use]
pub(crate) fn resume_cursor(parts: &axum::http::request::Parts) -> Option<Uuid> {
    let raw = super::sse::last_event_id_query(parts.uri.query())?;
    raw.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn envelope_shapes_match_the_sse_contract() {
        let frame = envelope("cur-1", "update", &serde_json::json!({"a": 1}));
        assert_eq!(frame["id"], "cur-1");
        assert_eq!(frame["event"], "update");
        assert_eq!(frame["data"]["a"], 1);
        let resync = resync_envelope(resync_reason::OVERFLOW);
        assert_eq!(resync["event"], super::super::sse::RESYNC_EVENT);
        assert_eq!(resync["data"]["reason"], resync_reason::OVERFLOW);
        assert!(resync.get("id").is_none(), "resync carries no cursor");
    }

    #[test]
    fn origin_policy_matches_host_access_url_and_wildcard() {
        let mut config = libredev_config::Deployment::default();
        let mut headers = HeaderMap::new();
        // No Origin header (non-browser client): allowed.
        assert!(origin_allowed(&headers, &config));
        // Same-host origin: allowed.
        headers.insert(header::ORIGIN, "http://api.test".parse().expect("origin"));
        headers.insert(header::HOST, "api.test".parse().expect("host"));
        assert!(origin_allowed(&headers, &config));
        // Cross-site origin: blocked.
        headers.insert(
            header::ORIGIN,
            "https://evil.example".parse().expect("origin"),
        );
        assert!(!origin_allowed(&headers, &config));
        // Wildcard domain one label deep: allowed.
        config.wildcard_domain = Some("apps.dev".to_owned());
        headers.insert(
            header::ORIGIN,
            "https://x.apps.dev".parse().expect("origin"),
        );
        assert!(origin_allowed(&headers, &config));
        // Access URL origin: allowed.
        config.access_url = Some("https://libre.dev".parse().expect("url"));
        headers.insert(header::ORIGIN, "https://libre.dev".parse().expect("origin"));
        assert!(origin_allowed(&headers, &config));
    }

    #[tokio::test]
    async fn capacity_response_carries_retry_after() {
        let response = capacity_response("SSE stream");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some(RETRY_AFTER_SECS)
        );
    }
}

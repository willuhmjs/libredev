//! WebSocket coordination transport (spec 08, subprotocol `libremesh.v1`).
//!
//! Feature-gated behind `ws`. Two halves:
//!
//! - [`CoordinationClient`]: the node-side driver. Production deployments
//!   connect it to the server's `GET /api/v1/mesh/coordinate` route; the
//!   client generates its own 32-byte session nonce and passes it as the
//!   `session_nonce` query parameter so the `Hello` proof binds to the
//!   connection, mirroring the server's `connect_with_nonce` convention.
//! - [`serve_bridge`]: an embedded bridge from a raw TCP listener onto an
//!   in-process [`Coordinator`]. The server lane exposes the same semantics
//!   through its authenticated axum route; this bridge exists so embedded
//!   coordinators (and loopback tests without an HTTP stack) can speak the
//!   exact wire format: one length-prefixed `CoordFrame` per binary
//!   WebSocket message.

use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async, connect_async,
    tungstenite::{
        Error as WsError, Message,
        protocol::{CloseFrame, frame::coding::CloseCode},
    },
};

use crate::{
    Result,
    coordinator::{ConnectionHandle, Coordinator},
    error::Error,
    framing::{SUBPROTOCOL, decode_response, encode_request, encode_response},
    protocol as pb,
};

/// Query parameter carrying the client-chosen session nonce (32 bytes, hex).
pub const SESSION_NONCE_QUERY: &str = "session_nonce";

/// Generate the hex session nonce a client appends to the coordinate URL.
///
/// # Errors
///
/// Propagates operating-system entropy failures.
pub fn generate_session_nonce() -> Result<[u8; 32]> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|error| Error::Coordination(error.to_string()))?;
    Ok(nonce)
}

/// Canonical lowercase-hex encoding of a coordination session nonce. The
/// same encoding travels in the coordinate URL query, in dial grant `nonce`
/// claims (server mint from `Coordinator::node_session_nonce`), and in the
/// agent verifier's bound expectation, so all three agree by construction.
#[must_use]
pub fn encode_session_nonce(nonce: &[u8; 32]) -> String {
    hex::encode(nonce)
}

/// Split `http(s)://host[:port][/path]` into its parts. Minimal parser for
/// the control-plane base URL; the agent config already validated it.
fn split_base_url(base: &str) -> Option<(&'static str, &str, Option<u16>, &str)> {
    let (scheme, rest) = base.split_once("://")?;
    let scheme = match scheme {
        "https" | "wss" => "wss",
        "http" | "ws" => "ws",
        _ => return None,
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let path = path.trim_end_matches('/');
    if authority.starts_with('[') {
        let (host, port) = authority.split_once("]:")?;
        return Some((
            scheme,
            &authority[..=host.len()],
            Some(port.parse().ok()?),
            path,
        ));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => Some((scheme, host, Some(port.parse().ok()?), path)),
        None => Some((scheme, authority, None, path)),
    }
}

/// Build the coordinate URL for `base` (an `http(s)` control-plane URL).
///
/// # Errors
///
/// Returns [`Error::Coordination`] when `base` is not an `http(s)` URL with
/// a host.
pub fn coordinate_url(base: &str, session_nonce: &[u8; 32]) -> Result<String> {
    let (scheme, host, port, path) = split_base_url(base.trim())
        .filter(|(_, host, _, _)| !host.is_empty())
        .ok_or_else(|| Error::Coordination("invalid server url".into()))?;
    let port = port.map_or_else(String::new, |port| format!(":{port}"));
    // A path-prefixed deployment (`https://host/libredev`) keeps its prefix.
    Ok(format!(
        "{scheme}://{host}{port}{path}/api/v1/mesh/coordinate?{SESSION_NONCE_QUERY}={}",
        encode_session_nonce(session_nonce)
    ))
}

/// TLS material for `wss://` coordination dials into listeners that enforce
/// `tls.client_auth` (decision C19: mTLS client certs on both-endpoints-mine
/// hops).
///
/// Material comes from the operator-managed internal CA material that the
/// deployment already stages; C19 forbids inventing a second PKI, and client
/// certs minted for these hops are ECDSA P-384 so both rustls providers
/// verify them.
#[derive(Clone)]
pub struct WssClientTls {
    /// PEM bundle of CA certificates trusted to validate the server leaf.
    /// Required: identity dials pin an explicit bundle instead of
    /// compiled-in default roots.
    pub server_ca_pem: Vec<u8>,
    /// PEM certificate chain presented as the client identity (leaf first).
    pub client_chain_pem: Vec<u8>,
    /// PEM private key matching the client chain (PKCS#8, SEC1, or PKCS#1).
    pub client_key_pem: Vec<u8>,
}

impl std::fmt::Debug for WssClientTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WssClientTls")
            .field("server_ca_pem", &"[redacted]")
            .field("client_chain_pem", &"[redacted]")
            .field("client_key_pem", &"[redacted]")
            .finish()
    }
}

/// Build the rustls client config for identity dials: server authentication
/// against [`WssClientTls::server_ca_pem`] plus an always-presented client
/// identity (TLS presents the certificate whenever the server requests one,
/// satisfying `require-and-verify` and `verify-if-given` listeners).
///
/// # Errors
///
/// Returns [`Error::Coordination`] when a PEM bundle is malformed, holds no
/// usable certificate or key, or rustls rejects the material.
pub fn wss_client_config(tls: &WssClientTls) -> Result<std::sync::Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    let mut added = 0usize;
    for cert in read_pem_certs(&tls.server_ca_pem)? {
        roots
            .add(cert)
            .map_err(|error| Error::Coordination(format!("coordinate tls ca: {error}")))?;
        added += 1;
    }
    if added == 0 {
        return Err(Error::Coordination(
            "coordinate tls: server_ca_pem holds no CA certificates".into(),
        ));
    }
    let chain = read_pem_certs(&tls.client_chain_pem)?;
    if chain.is_empty() {
        return Err(Error::Coordination(
            "coordinate tls: client_chain_pem holds no certificates".into(),
        ));
    }
    let key = read_pem_key(&tls.client_key_pem)?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .and_then(|builder| {
            builder
                .with_root_certificates(roots)
                .with_client_auth_cert(chain, key)
        })
        .map_err(|error| Error::Coordination(format!("coordinate tls: {error}")))?;
    Ok(std::sync::Arc::new(config))
}

/// tungstenite connector carrying [`wss_client_config`], for callers that
/// drive `connect_async_tls_with_config` directly.
///
/// # Errors
///
/// Same as [`wss_client_config`].
pub fn wss_tls_connector(tls: &WssClientTls) -> Result<tokio_tungstenite::Connector> {
    Ok(tokio_tungstenite::Connector::Rustls(wss_client_config(
        tls,
    )?))
}

fn read_pem_certs(pem: &[u8]) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    use rustls::pki_types::pem::{SectionKind, from_buf};
    let mut reader = std::io::BufReader::new(pem);
    let mut certs = Vec::new();
    loop {
        let Some((kind, der)) = from_buf(&mut reader)
            .map_err(|error| Error::Coordination(format!("coordinate tls pem: {error}")))?
        else {
            return Ok(certs);
        };
        if kind == SectionKind::Certificate {
            certs.push(rustls::pki_types::CertificateDer::from(der));
        }
    }
}

fn read_pem_key(pem: &[u8]) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    use rustls::pki_types::pem::{SectionKind, from_buf};
    let mut reader = std::io::BufReader::new(pem);
    let mut key: Option<rustls::pki_types::PrivateKeyDer<'static>> = None;
    while let Some((kind, der)) = from_buf(&mut reader)
        .map_err(|error| Error::Coordination(format!("coordinate tls pem: {error}")))?
    {
        let candidate = match kind {
            SectionKind::PrivateKey => rustls::pki_types::PrivateKeyDer::Pkcs8(der.into()),
            SectionKind::EcPrivateKey => rustls::pki_types::PrivateKeyDer::Sec1(der.into()),
            SectionKind::RsaPrivateKey => rustls::pki_types::PrivateKeyDer::Pkcs1(der.into()),
            _ => continue,
        };
        if key.replace(candidate).is_some() {
            return Err(Error::Coordination(
                "coordinate tls: client_key_pem holds multiple private keys".into(),
            ));
        }
    }
    key.ok_or_else(|| {
        Error::Coordination("coordinate tls: client_key_pem holds no private key".into())
    })
}

/// Node-side coordination WebSocket connection.
pub struct CoordinationClient {
    ws: WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
}

impl CoordinationClient {
    /// Connect to `url` with the mesh subprotocol negotiated.
    ///
    /// # Errors
    ///
    /// Transport, handshake, and subprotocol failures surface as
    /// [`Error::Coordination`].
    pub async fn connect(url: &str) -> Result<Self> {
        let (ws, response) = connect_async(coordinate_request(url)?)
            .await
            .map_err(|error| Error::Coordination(format!("coordinate connect: {error}")))?;
        check_subprotocol(&response)?;
        Ok(Self { ws })
    }

    /// Connect presenting `Authorization: Bearer <bearer>` on the upgrade.
    /// Agents coordinate with their agent token (spec 08); the server
    /// answers 401 for upgrades with no credential.
    ///
    /// # Errors
    ///
    /// As [`Self::connect`], plus a bearer that cannot be header-encoded.
    pub async fn connect_with_bearer(url: &str, bearer: &str) -> Result<Self> {
        let mut request = coordinate_request(url)?;
        let value = tokio_tungstenite::tungstenite::http::HeaderValue::from_str(&format!(
            "Bearer {bearer}"
        ))
        .map_err(|error| Error::Coordination(format!("coordinate bearer: {error}")))?;
        request.headers_mut().insert("Authorization", value);
        let (ws, response) = connect_async(request)
            .await
            .map_err(|error| Error::Coordination(format!("coordinate connect: {error}")))?;
        check_subprotocol(&response)?;
        Ok(Self { ws })
    }

    /// Connect over `wss://` presenting a C19 client certificate, verifying
    /// the server against [`WssClientTls::server_ca_pem`]. Use this against
    /// listeners configured `tls.client_auth = require-and-verify` (or
    /// `verify-if-given` where an identity is available).
    ///
    /// # Errors
    ///
    /// As [`Self::connect`], plus TLS material failures from
    /// [`wss_client_config`].
    pub async fn connect_with_tls(url: &str, tls: WssClientTls) -> Result<Self> {
        let connector = wss_tls_connector(&tls)?;
        let (ws, response) = tokio_tungstenite::connect_async_tls_with_config(
            coordinate_request(url)?,
            None,
            false,
            Some(connector),
        )
        .await
        .map_err(|error| Error::Coordination(format!("coordinate connect: {error}")))?;
        check_subprotocol(&response)?;
        Ok(Self { ws })
    }

    /// Send one coordination request frame.
    pub async fn send(&mut self, request: &pb::CoordRequest) -> Result<()> {
        let frame = encode_request(request)?;
        self.ws
            .send(Message::Binary(frame.into()))
            .await
            .map_err(|error| Error::Coordination(format!("coordinate send: {error}")))
    }

    /// Send an application-level ping so intermediaries keep the session.
    pub async fn ping(&mut self) -> Result<()> {
        self.ws
            .send(Message::Ping(Vec::new().into()))
            .await
            .map_err(|error| Error::Coordination(format!("coordinate ping: {error}")))
    }

    /// Receive the next coordination response envelope.
    pub async fn recv(&mut self) -> Result<pb::CoordResponse> {
        loop {
            let message = self
                .ws
                .next()
                .await
                .ok_or_else(|| Error::Coordination("coordinate stream closed".into()))?
                .map_err(|error| Error::Coordination(format!("coordinate recv: {error}")))?;
            match message {
                Message::Binary(payload) => return decode_response(&payload),
                Message::Close(frame) => {
                    let reason = frame
                        .map_or_default(|frame| format!(" ({}: {})", frame.code, frame.reason));
                    return Err(Error::Coordination(format!(
                        "coordinate stream closed by peer{reason}"
                    )));
                }
                Message::Text(_) => {
                    return Err(Error::Coordination(
                        "coordinate stream sent a text message".into(),
                    ));
                }
                // Ping/Pong/Frame are handled by the tungstenite state
                // machine on the next poll; keep reading.
                _ => {}
            }
        }
    }

    /// Close the stream cleanly.
    pub async fn close(&mut self) {
        let _ = self.ws.send(Message::Close(None)).await;
    }
}

/// Build the handshake request for `url`.
///
/// `IntoClientRequest` injects the mandatory handshake headers
/// (Host/Connection/Upgrade/Sec-WebSocket-Version/Sec-WebSocket-Key); a
/// hand-built `Request` is passed to the server verbatim and lacks them.
fn coordinate_request(url: &str) -> Result<tokio_tungstenite::tungstenite::http::Request<()>> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut request = url
        .into_client_request()
        .map_err(|error| Error::Coordination(format!("coordinate request: {error}")))?;
    request.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        tokio_tungstenite::tungstenite::http::HeaderValue::from_static(SUBPROTOCOL),
    );
    Ok(request)
}

fn check_subprotocol(
    response: &tokio_tungstenite::tungstenite::handshake::client::Response,
) -> Result<()> {
    let negotiated = response
        .headers()
        .get("Sec-WebSocket-Protocol")
        .and_then(|value| value.to_str().ok())
        .is_none_or(|value| value == SUBPROTOCOL);
    if !negotiated {
        return Err(Error::Coordination(format!(
            "server did not negotiate the {SUBPROTOCOL} subprotocol"
        )));
    }
    Ok(())
}

/// Serve `coordinator` over raw WebSocket connections accepted from
/// `listener`. One in-process coordinate connection is created per upgraded
/// client via [`Coordinator::connect_with_nonce`], keyed by the
/// client-generated `session_nonce` query parameter; connections without a
/// valid nonce are closed. Returns once the listener stops accepting.
///
/// The bridge mirrors the server lane's axum route frame-for-frame (one
/// length-prefixed `CoordFrame` envelope per binary message), including
/// pushing coordinator-initiated events to the client.
pub async fn serve_bridge(coordinator: Coordinator, listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let coordinator = coordinator.clone();
                tokio::spawn(async move {
                    if let Err(error) = serve_connection(coordinator, stream).await {
                        tracing::debug!(%error, "coordinate bridge connection ended");
                    }
                });
            }
            Err(error) => {
                tracing::warn!(%error, "coordinate bridge accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

async fn serve_connection(coordinator: Coordinator, stream: TcpStream) -> Result<()> {
    let uri = Arc::new(std::sync::Mutex::new(String::new()));
    let captured = Arc::clone(&uri);
    let ws = accept_hdr_async(
        stream,
        move |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
              mut response: tokio_tungstenite::tungstenite::handshake::server::Response| {
            *captured.lock().expect("uri capture lock poisoned") = request.uri().to_string();
            // tungstenite does not negotiate subprotocols; echo ours when the
            // client offered it, or strict clients abort the handshake.
            let offered = request
                .headers()
                .get("Sec-WebSocket-Protocol")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            if offered
                .split(',')
                .any(|protocol| protocol.trim() == SUBPROTOCOL)
            {
                response.headers_mut().insert(
                    "Sec-WebSocket-Protocol",
                    tokio_tungstenite::tungstenite::http::HeaderValue::from_static(SUBPROTOCOL),
                );
            }
            Ok(response)
        },
    )
    .await
    .map_err(|error| Error::Coordination(format!("bridge handshake: {error}")))?;
    let session_nonce = parse_query_nonce(&uri.lock().expect("uri capture lock poisoned"))
        .ok_or_else(|| Error::Coordination("missing or invalid session_nonce".into()))?;
    let handle = coordinator.connect_with_nonce(session_nonce);
    bridge(coordinator, handle, ws).await
}

/// Drive one upgraded coordinate socket against its coordinator handle.
pub async fn bridge<S>(
    coordinator: Coordinator,
    handle: ConnectionHandle,
    mut ws: WebSocketStream<S>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let connection = handle.connection_id();
    loop {
        tokio::select! {
            message = ws.next() => {
                let Some(message) = message else {
                    break;
                };
                match message.map_err(|error| Error::Coordination(error.to_string()))? {
                    Message::Binary(payload) => {
                        let outcome = handle.handle_frame(&payload).await?;
                        drain_and_send(&handle, &mut ws).await?;
                        if let crate::coordinator::FrameOutcome::Closed(reason) = outcome {
                            let _ = ws
                                .send(Message::Close(Some(CloseFrame {
                                    code: CloseCode::Normal,
                                    reason: reason.to_string().into(),
                                })))
                                .await;
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    Message::Ping(payload) => {
                        let _ = ws.send(Message::Pong(payload)).await;
                    }
                    Message::Text(_) => {
                        let _ = ws
                            .send(Message::Close(Some(CloseFrame {
                                code: CloseCode::Protocol,
                                reason: "binary frames only".into(),
                            })))
                            .await;
                        break;
                    }
                    _ => {}
                }
            }
            response = handle.recv() => {
                match response {
                    Ok(response) => {
                        ws.send(Message::Binary(encode_response(&response)?.into()))
                            .await
                            .map_err(|error: WsError| Error::Coordination(error.to_string()))?;
                    }
                    Err(_) => break,
                }
            }
        }
    }
    // Subscribes, tunnels, and resume journals are released with the
    // connection; LOST marking happens inside the coordinator.
    let _ = coordinator.mark_lost(connection).await;
    Ok(())
}

/// Forward every queued coordinator response to the socket.
async fn drain_and_send<S>(handle: &ConnectionHandle, ws: &mut WebSocketStream<S>) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    while let Some(response) = handle.try_recv()? {
        ws.send(Message::Binary(encode_response(&response)?.into()))
            .await
            .map_err(|error: WsError| Error::Coordination(error.to_string()))?;
    }
    Ok(())
}

/// Extract the `session_nonce` query value: exactly 32 bytes of hex.
fn parse_query_nonce(uri: &str) -> Option<[u8; 32]> {
    let query = uri.split_once('?').map(|(_, query)| query)?;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=')?;
        if key != SESSION_NONCE_QUERY {
            continue;
        }
        let bytes = hex::decode(value).ok()?;
        return <[u8; 32]>::try_from(bytes).ok();
    }
    None
}

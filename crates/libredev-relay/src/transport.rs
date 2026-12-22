//! Mesh `PeerTransport` over an authenticated relay control stream.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use futures_util::future::poll_fn;
use futures_util::{Sink, Stream};
use tokio::sync::Mutex;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;

use crate::frame::{
    ErrorCode, Frame, FrameType, NOTE_SESSION_CLOSED, SUBPROTOCOL, decode_error, decode_hello_ack,
    decode_nonce, decode_note, decode_recv, encode_hello, encode_nonce, encode_send,
};
use crate::{Error, Relay, Result};
use libredev_mesh::{PeerTransport, TransportKind};

/// A relay-backed packet transport. Reads and writes have independent locks,
/// so a pending receive does not block sending. The connection driver is owned
/// and cancelled when this value is dropped.
pub struct RelayTransport {
    dst: Uuid,
    reader: Mutex<ReadHalf<yamux::Stream>>,
    writer: Mutex<WriteHalf<yamux::Stream>>,
    last_note: AtomicU16,
    driver: tokio::task::JoinHandle<()>,
}

impl RelayTransport {
    /// Connect through the embedded in-process relay endpoint.
    pub async fn connect_local(relay: &Arc<Relay>, token: &str, dst: Uuid) -> Result<Self> {
        Self::connect(
            relay.local_endpoint(),
            relay.yamux_config(),
            token,
            dst,
            relay.cfg.preauth_timeout,
        )
        .await
    }

    /// Connect to a relay's WebSocket endpoint over a real socket: the spec 08
    /// dial path for a node that cannot take direct connections. `url` is the
    /// relay's `ws://`/`wss://` base (or full path); when only an authority is
    /// given, [`crate::WS_PATH`] is appended. TLS termination for `wss://`
    /// comes from the deployment (webpki roots are compiled in; raw TLS and
    /// QUIC stay deferred per spec 22 §3.9 and decision F7).
    ///
    /// # Errors
    ///
    /// Transport, subprotocol, and HELLO admission failures surface as
    /// [`Error::Protocol`] (or [`Error::Io`] for socket errors).
    pub async fn connect_ws(url: &str, token: &str, dst: Uuid, timeout: Duration) -> Result<Self> {
        let (ws, response) = tokio_tungstenite::connect_async(relay_ws_request(url)?)
            .await
            .map_err(|error| Error::Protocol(format!("relay ws connect: {error}")))?;
        Self::finish_ws(ws, response, token, dst, timeout).await
    }

    /// [`Self::connect_ws`] with a C19 mTLS client identity: the dial presents
    /// `tls.client_chain_pem` whenever the TLS peer requests a client
    /// certificate and verifies the server against `tls.server_ca_pem`
    /// instead of the compiled-in default roots. Use this when the relay's
    /// `wss://` front is a listener enforcing `tls.client_auth =
    /// require-and-verify`. For `ws://` URLs the material is unused (there is
    /// no TLS layer to speak of).
    ///
    /// # Errors
    ///
    /// As [`Self::connect_ws`]; material failures surface as
    /// [`Error::Protocol`].
    pub async fn connect_ws_with_tls(
        url: &str,
        token: &str,
        dst: Uuid,
        timeout: Duration,
        tls: libredev_mesh::ws::WssClientTls,
    ) -> Result<Self> {
        let connector = libredev_mesh::ws::wss_tls_connector(&tls)
            .map_err(|error| Error::Protocol(format!("relay ws tls: {error}")))?;
        let (ws, response) = tokio_tungstenite::connect_async_tls_with_config(
            relay_ws_request(url)?,
            None,
            false,
            Some(connector),
        )
        .await
        .map_err(|error| Error::Protocol(format!("relay ws connect: {error}")))?;
        Self::finish_ws(ws, response, token, dst, timeout).await
    }

    async fn finish_ws(
        ws: WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
        response: tokio_tungstenite::tungstenite::handshake::client::Response,
        token: &str,
        dst: Uuid,
        timeout: Duration,
    ) -> Result<Self> {
        let negotiated = response
            .headers()
            .get(http::header::SEC_WEBSOCKET_PROTOCOL)
            .and_then(|value| value.to_str().ok())
            .is_none_or(|value| value == SUBPROTOCOL);
        if !negotiated {
            return Err(Error::Protocol(format!(
                "relay did not negotiate the {SUBPROTOCOL} subprotocol"
            )));
        }
        Self::connect(
            WsByte::new(ws),
            yamux::Config::default(),
            token,
            dst,
            timeout,
        )
        .await
    }

    /// Authenticate and open a control stream over a connected byte stream.
    pub async fn connect<T>(
        io: T,
        config: yamux::Config,
        token: &str,
        dst: Uuid,
        timeout: Duration,
    ) -> Result<Self>
    where
        T: futures::io::AsyncRead + futures::io::AsyncWrite + Unpin + Send + 'static,
    {
        let mut connection = yamux::Connection::new(io, config, yamux::Mode::Client);
        let mut stream = poll_fn(|cx| connection.poll_new_outbound(cx))
            .await
            .map_err(|error| Error::Protocol(error.to_string()))?;
        let driver = tokio::spawn(async move {
            while let Some(Ok(_)) = poll_fn(|cx| connection.poll_next_inbound(cx)).await {}
        });
        stream.write_all(&[crate::SERVICE_FRAMES]).await?;
        let hello = Frame::new(FrameType::Hello, encode_hello(token)?).encode()?;
        stream.write_all(&hello).await?;
        stream.flush().await?;
        let response = tokio::time::timeout(timeout, crate::read_frame(&mut stream))
            .await
            .map_err(|_| Error::Protocol("HELLO_ACK timeout".into()))?
            .map_err(Error::Frame)?
            .ok_or_else(|| Error::Protocol("connection closed during HELLO".into()))?;
        match response.kind {
            FrameType::HelloAck => {
                decode_hello_ack(&response.payload)?;
            }
            FrameType::HelloErr => {
                let error = decode_error(&response.payload)?;
                return Err(Error::Protocol(format!(
                    "relay admission failed: {}: {}",
                    error.code.as_str(),
                    error.message
                )));
            }
            _ => return Err(Error::Protocol("expected HELLO_ACK".into())),
        }
        let (reader, writer) = AsyncReadExt::split(stream);
        Ok(Self {
            dst,
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
            last_note: AtomicU16::new(0),
            driver,
        })
    }

    /// Code of the most recent `NOTE` diagnostic received on this control
    /// stream, e.g. [`crate::NOTE_ROUTE_READY`] after a `NO_SESSION` backoff
    /// when the destination attached, or `None` if none arrived yet.
    #[must_use]
    pub fn last_note_code(&self) -> Option<u16> {
        match self.last_note.load(Ordering::Relaxed) {
            0 => None,
            code => Some(code),
        }
    }

    async fn send_packet(&self, packet: &[u8]) -> Result<()> {
        let frame = Frame::new(FrameType::Send, encode_send(self.dst, packet)).encode()?;
        let mut writer = self.writer.lock().await;
        writer.write_all(&frame).await?;
        writer.flush().await?;
        Ok(())
    }

    async fn recv_packet(&self) -> Result<Vec<u8>> {
        let mut reader = self.reader.lock().await;
        loop {
            let frame = crate::read_frame(&mut *reader)
                .await?
                .ok_or_else(|| Error::Protocol("relay control stream closed".into()))?;
            match frame.kind {
                FrameType::Recv => {
                    let (_, packet) = decode_recv(&frame.payload)
                        .ok_or_else(|| Error::Protocol("invalid RECV".into()))?;
                    return Ok(packet.to_vec());
                }
                FrameType::Ping => {
                    let nonce = decode_nonce(&frame.payload)?;
                    let pong = Frame::new(FrameType::Pong, encode_nonce(nonce)).encode()?;
                    let mut writer = self.writer.lock().await;
                    writer.write_all(&pong).await?;
                    writer.flush().await?;
                }
                FrameType::Note => {
                    let note = decode_note(&frame.payload)?;
                    self.last_note.store(note.code, Ordering::Relaxed);
                    if note.code == NOTE_SESSION_CLOSED {
                        return Err(Error::Protocol(format!(
                            "relay peer detached: {}",
                            note.text
                        )));
                    }
                    // Diagnostics (e.g. NOTE_ROUTE_READY) are informational:
                    // the caller retries its next send and observes the note.
                }
                FrameType::Error => {
                    let error = decode_error(&frame.payload)?;
                    if error.code == ErrorCode::NoSession {
                        // Spec 08: NO_SESSION is the documented dial-time
                        // backoff signal, not a session fault. Keep the
                        // control stream; NOTE{ROUTE_READY} follows when the
                        // destination attaches.
                        continue;
                    }
                    return Err(Error::Protocol(format!(
                        "{}: {}",
                        error.code.as_str(),
                        error.message
                    )));
                }
                _ => return Err(Error::Protocol("unexpected relay frame".into())),
            }
        }
    }
}

impl Drop for RelayTransport {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// Build the relay-edge handshake request for `url` (authority or full path).
fn relay_ws_request(url: &str) -> Result<tokio_tungstenite::tungstenite::http::Request<()>> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    let full_url = if url.contains("/api/") {
        url.to_owned()
    } else {
        format!("{}{}", url.trim_end_matches('/'), crate::WS_PATH)
    };
    let mut request = full_url
        .as_str()
        .into_client_request()
        .map_err(|error| Error::Protocol(format!("relay ws request: {error}")))?;
    request.headers_mut().insert(
        http::header::SEC_WEBSOCKET_PROTOCOL,
        http::HeaderValue::from_static(SUBPROTOCOL),
    );
    Ok(request)
}

fn mesh_error(error: impl std::fmt::Display) -> libredev_mesh::Error {
    libredev_mesh::Error::Transport(error.to_string())
}

impl PeerTransport for RelayTransport {
    fn send<'life0, 'life1, 'async_trait>(
        &'life0 self,
        frame: &'life1 [u8],
    ) -> Pin<Box<dyn Future<Output = libredev_mesh::Result<()>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { self.send_packet(frame).await.map_err(mesh_error) })
    }

    fn recv<'life0, 'async_trait>(
        &'life0 self,
    ) -> Pin<Box<dyn Future<Output = libredev_mesh::Result<Vec<u8>>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { self.recv_packet().await.map_err(mesh_error) })
    }

    fn kind(&self) -> TransportKind {
        TransportKind::Relay
    }
}

/// Byte-stream view of a client WebSocket, the client mirror of the relay's
/// server-side adapter: one binary message carries a run of yamux bytes and
/// text messages are a protocol violation.
struct WsByte<S> {
    ws: WebSocketStream<S>,
    inflight: Vec<u8>,
    pos: usize,
}

impl<S> WsByte<S> {
    const fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            inflight: Vec::new(),
            pos: 0,
        }
    }
}

impl<S> AsyncRead for WsByte<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    WebSocketStream<S>:
        Stream<Item = std::result::Result<WsMessage, tokio_tungstenite::tungstenite::Error>>,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            if self.pos < self.inflight.len() {
                let n = (self.inflight.len() - self.pos).min(buf.len());
                buf[..n].copy_from_slice(&self.inflight[self.pos..self.pos + n]);
                self.pos += n;
                if self.pos == self.inflight.len() {
                    self.inflight.clear();
                    self.pos = 0;
                }
                return Poll::Ready(Ok(n));
            }
            match Pin::new(&mut self.ws).poll_next(cx) {
                Poll::Ready(Some(Ok(WsMessage::Binary(bytes)))) => {
                    self.inflight = bytes.to_vec();
                    self.pos = 0;
                }
                Poll::Ready(Some(Ok(WsMessage::Text(_)))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "text frames not allowed",
                    )));
                }
                Poll::Ready(Some(Ok(WsMessage::Close(_))) | None) => {
                    return Poll::Ready(Ok(0));
                }
                Poll::Ready(Some(Ok(
                    WsMessage::Ping(_) | WsMessage::Pong(_) | WsMessage::Frame(_),
                ))) => {}
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(io::Error::other(error))),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S> AsyncWrite for WsByte<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    WebSocketStream<S>: Sink<WsMessage, Error = tokio_tungstenite::tungstenite::Error>,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.ws).poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
            Poll::Pending => return Poll::Pending,
        }
        match Pin::new(&mut this.ws).start_send(WsMessage::Binary(buf.to_vec().into())) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(error) => Poll::Ready(Err(io::Error::other(error))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().ws)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().ws)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}

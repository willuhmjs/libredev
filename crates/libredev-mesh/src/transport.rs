//! Peer transports: direct `WireGuard` vs relay fallback, and the frame
//! queue discipline (spec 08): data plane 512, control plane 32, overflow
//! closes the connection rather than silently dropping a `WireGuard` frame.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::{Mutex, mpsc};

use crate::error::{Error, Result};

/// Max queued data-plane frames per peer.
pub const DATA_BUFFER_LIMIT: usize = 512;
/// Max queued control-plane frames per peer.
pub const CONTROL_BUFFER_LIMIT: usize = 32;

/// How a peer's frames currently travel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    Direct,
    Relay,
}

impl std::fmt::Display for TransportKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct => write!(f, "direct"),
            Self::Relay => write!(f, "relay"),
        }
    }
}

impl TransportKind {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "direct" => Ok(Self::Direct),
            "relay" => Ok(Self::Relay),
            other => Err(Error::Transport(format!("unknown transport {other}"))),
        }
    }
}

/// One live path to a peer, direct UDP or relayed through the server.
#[async_trait]
pub trait PeerTransport: Send + Sync {
    async fn send(&self, frame: &[u8]) -> Result<()>;
    async fn recv(&self) -> Result<Vec<u8>>;
    fn kind(&self) -> TransportKind;
}

/// Bounded frame queue honoring close-not-drop.
#[derive(Clone)]
struct FrameQueue {
    tx: mpsc::Sender<Vec<u8>>,
    rx: Arc<Mutex<mpsc::Receiver<Vec<u8>>>>,
    limit: usize,
}

impl FrameQueue {
    fn new(limit: usize) -> Self {
        let (tx, rx) = mpsc::channel(limit);
        Self {
            tx,
            rx: Arc::new(Mutex::new(rx)),
            limit,
        }
    }

    fn push(&self, frame: &[u8]) -> Result<()> {
        match self.tx.try_send(frame.to_vec()) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err(Error::Transport(format!(
                "frame queue at limit {} closing connection",
                self.limit
            ))),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(Error::Transport("peer connection closed".into()))
            }
        }
    }

    async fn pop(&self) -> Result<Vec<u8>> {
        self.rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| Error::Transport("peer connection closed".into()))
    }
}

/// Half of an in-memory duplex link, for tests and relay plumbing.
pub struct DuplexEndpoint {
    out: FrameQueue,
    inflow: FrameQueue,
}

impl DuplexEndpoint {
    fn new(out: FrameQueue, inflow: FrameQueue) -> Self {
        Self { out, inflow }
    }
}

#[async_trait]
impl PeerTransport for DuplexEndpoint {
    async fn send(&self, frame: &[u8]) -> Result<()> {
        self.out.push(frame)
    }

    async fn recv(&self) -> Result<Vec<u8>> {
        self.inflow.pop().await
    }

    fn kind(&self) -> TransportKind {
        TransportKind::Direct
    }
}

/// Two loopback endpoints; frames written on one are read on the other.
#[must_use]
pub fn duplex_pair() -> (DuplexEndpoint, DuplexEndpoint) {
    let a_out = FrameQueue::new(DATA_BUFFER_LIMIT);
    let b_out = FrameQueue::new(DATA_BUFFER_LIMIT);
    (
        DuplexEndpoint::new(a_out.clone(), b_out.clone()),
        DuplexEndpoint::new(b_out, a_out),
    )
}

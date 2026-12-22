//! `boringtun` Device wrapper (spec 08): wraps `boringtun::noise::Tunn`
//! behind the crate's `PeerTransport` abstraction. No host `tun`
//! interface is needed: IP packets enter through `send_ip` and decrypted
//! packets exit through `recv_ip`, with an in-memory transport carrying
//! the encrypted frames. The `tun-device` feature adds a real-interface
//! helper for manual runs.

use std::net::IpAddr;
use std::sync::Arc;

use boringtun::noise::{Tunn, TunnResult};
use tokio::sync::{Mutex, mpsc};

use crate::error::{Error, Result};
use crate::identity::{KeyPair, PublicKey};
use crate::transport::PeerTransport;

const FRAME_MAX: usize = 2048;

/// (encrypted frames, decrypted IP packets) produced by one `drain`.
type DrainOut = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// Initial pump seed: encrypt this IP packet, or ingest this frame.
enum Seed {
    Enc(Vec<u8>),
    Dec(Vec<u8>),
}

/// Run the `Tunn` state machine to `Done`, collecting owned outputs.
/// Empty-datagram follow-up calls flush queued packets, per the
/// `decapsulate` contract.
fn drain(tunn: &mut Tunn, seed: Seed) -> std::result::Result<DrainOut, String> {
    let mut dst = vec![0u8; FRAME_MAX];
    let mut seed = Some(seed);
    let mut network = Vec::new();
    let mut tunnel = Vec::new();
    let mut budget = 128;
    loop {
        budget -= 1;
        if budget == 0 {
            return Err("tunn: drain budget exhausted".into());
        }
        let result = match seed.take() {
            Some(Seed::Enc(packet)) => tunn.encapsulate(&packet, &mut dst),
            Some(Seed::Dec(frame)) => tunn.decapsulate(None::<IpAddr>, &frame, &mut dst),
            None => tunn.decapsulate(None::<IpAddr>, &[], &mut dst),
        };
        match result {
            TunnResult::Done => return Ok((network, tunnel)),
            TunnResult::Err(e) => return Err(format!("tunn: {e:?}")),
            TunnResult::WriteToNetwork(frame) => network.push(frame.to_vec()),
            TunnResult::WriteToTunnelV4(packet, _) | TunnResult::WriteToTunnelV6(packet, _) => {
                tunnel.push(packet.to_vec());
            }
        }
    }
}

/// One `WireGuard` endpoint speaking through a pluggable transport.
pub struct MeshDevice {
    tunn: Mutex<Tunn>,
    transport: Arc<dyn PeerTransport>,
    decrypted_tx: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
    decrypted_rx: Mutex<Option<mpsc::UnboundedReceiver<Vec<u8>>>>,
}

impl MeshDevice {
    /// Create a device for `keypair` paired with `peer` over `transport`.
    #[must_use]
    pub fn new(keypair: &KeyPair, peer: PublicKey, transport: Arc<dyn PeerTransport>) -> Arc<Self> {
        let secret = boringtun::x25519::StaticSecret::from(*keypair.secret_bytes());
        let remote = boringtun::x25519::PublicKey::from(*peer.as_bytes());
        let tunn = Tunn::new(secret, remote, None, Some(25), 0, None);
        let (tx, rx) = mpsc::unbounded_channel();
        Arc::new(Self {
            tunn: Mutex::new(tunn),
            transport,
            decrypted_tx: Mutex::new(Some(tx)),
            decrypted_rx: Mutex::new(Some(rx)),
        })
    }

    async fn publish(&self, network: Vec<Vec<u8>>, tunnel: Vec<Vec<u8>>) -> Result<()> {
        for frame in network {
            self.transport.send(&frame).await?;
        }
        if !tunnel.is_empty() {
            let mut tx = self.decrypted_tx.lock().await;
            if let Some(tx) = tx.as_mut() {
                for packet in tunnel {
                    let _ = tx.send(packet);
                }
            }
        }
        Ok(())
    }

    async fn run(&self, seed: Seed) -> Result<()> {
        let mut tunn = self.tunn.lock().await;
        let (network, tunnel) = drain(&mut tunn, seed).map_err(Error::Device)?;
        drop(tunn);
        self.publish(network, tunnel).await
    }

    /// Inject an IP packet; it is encrypted (triggering a handshake first
    /// if needed) and emitted over the transport.
    pub async fn send_ip(&self, packet: &[u8]) -> Result<()> {
        self.run(Seed::Enc(packet.to_vec())).await
    }

    /// One decrypted IP packet, waiting as needed.
    pub async fn recv_ip(&self) -> Result<Vec<u8>> {
        let mut rx = self.decrypted_rx.lock().await;
        let rx = rx
            .as_mut()
            .ok_or_else(|| Error::Device("recv_ip called twice".into()))?;
        rx.recv()
            .await
            .ok_or_else(|| Error::Device("device queue closed".into()))
    }

    /// Consume one transport frame (from `PeerTransport::recv`).
    pub async fn handle_frame(&self, frame: &[u8]) -> Result<()> {
        self.run(Seed::Dec(frame.to_vec())).await
    }

    /// Background pump: read frames from the transport forever.
    pub async fn pump(self: Arc<Self>) -> Result<()> {
        loop {
            let frame = self.transport.recv().await?;
            self.handle_frame(&frame).await?;
        }
    }
}

/// Real-interface variant (manual runs only; feature `tun-device`).
///
/// # Errors
///
/// Propagates `tun` construction failures.
#[cfg(feature = "tun-device")]
pub fn real_tun(name: &str, ula_cidr: &str) -> Result<tun::Device> {
    let address = ula_cidr
        .split('/')
        .next()
        .ok_or_else(|| Error::Device("tun: empty address".into()))?;
    let mut config = tun::Configuration::default();
    config.tun_name(name);
    config.address(address);
    config.layer(tun::Layer::L3);
    tun::create(&config).map_err(|e| Error::Device(format!("tun: {e}")))
}

//! Netcheck: RFC 8489 STUN Binding probes to learn the public address and
//! NAT behavior of this node (spec 08).

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use crate::error::{Error, Result};

pub const STUN_HEADER_LEN: usize = 20;
pub const MAGIC_COOKIE: u32 = 0x2112_A442;
const TYPE_BINDING_REQUEST: u16 = 0x0001;
const TYPE_BINDING_SUCCESS: u16 = 0x0101;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Build a STUN Binding request with a random 12-byte transaction id.
#[must_use]
pub fn binding_request(txid: &[u8; 12]) -> [u8; STUN_HEADER_LEN] {
    let mut pkt = [0u8; STUN_HEADER_LEN];
    pkt[0..2].copy_from_slice(&TYPE_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(txid);
    pkt
}

/// Parse a Binding success response and extract XOR-MAPPED-ADDRESS.
pub fn parse_binding_response(pkt: &[u8], expect_txid: &[u8; 12]) -> Result<SocketAddr> {
    if pkt.len() < STUN_HEADER_LEN {
        return Err(Error::Transport("stun: short message".into()));
    }
    let mtype = u16::from_be_bytes(pkt[0..2].try_into().unwrap());
    let cookie = u32::from_be_bytes(pkt[4..8].try_into().unwrap());
    if mtype != TYPE_BINDING_SUCCESS || cookie != MAGIC_COOKIE {
        return Err(Error::Transport("stun: not a binding response".into()));
    }
    if &pkt[8..20] != expect_txid {
        return Err(Error::Transport("stun: transaction id mismatch".into()));
    }
    let len = u16::from_be_bytes(pkt[2..4].try_into().unwrap()) as usize;
    let attrs = &pkt[STUN_HEADER_LEN..STUN_HEADER_LEN + len.min(pkt.len() - STUN_HEADER_LEN)];
    let mut i = 0;
    while i + 4 <= attrs.len() {
        let atype = u16::from_be_bytes(attrs[i..i + 2].try_into().unwrap());
        let alen = u16::from_be_bytes(attrs[i + 2..i + 4].try_into().unwrap()) as usize;
        let body_start = i + 4;
        let body_end = body_start + alen;
        if body_end > attrs.len() {
            break;
        }
        if atype == ATTR_XOR_MAPPED_ADDRESS && alen >= 8 {
            let body = &attrs[body_start..body_end];
            let family = body[1];
            let port = u16::from_be_bytes(body[2..4].try_into().unwrap())
                ^ ((MAGIC_COOKIE >> 16) & 0xFFFF) as u16;
            let ip = if family == 0x01 {
                let mut octets = [0u8; 4];
                octets.copy_from_slice(&body[4..8]);
                for (o, x) in octets.iter_mut().zip(MAGIC_COOKIE.to_be_bytes()) {
                    *o ^= x;
                }
                IpAddr::V4(Ipv4Addr::from(octets))
            } else {
                return Err(Error::Transport("stun: IPv6 not supported".into()));
            };
            return Ok(SocketAddr::new(ip, port));
        }
        i = body_start + alen.div_ceil(4) * 4;
    }
    Err(Error::Transport("stun: no XOR-MAPPED-ADDRESS".into()))
}

/// Probe a STUN server once with the given socket.
pub fn probe(server: SocketAddr, timeout: Duration) -> Result<SocketAddr> {
    let socket = UdpSocket::bind(if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    socket.set_read_timeout(Some(timeout))?;
    let mut txid = [0u8; 12];
    getrandom::fill(&mut txid).map_err(|e| Error::Transport(e.to_string()))?;
    socket.send_to(&binding_request(&txid), server)?;
    let mut buf = [0u8; 1024];
    let n = socket.recv(&mut buf)?;
    parse_binding_response(&buf[..n], &txid)
}

//! Minimal STUN Binding responder (RFC 8489 subset), config-only and off
//! by default. Answers `Binding Request` with `Binding Success Response`
//! carrying `XOR-MAPPED-ADDRESS` of the packet source; everything else
//! is ignored.

use std::net::{IpAddr, SocketAddr};

use tokio::net::UdpSocket;

const TYPE_BINDING_REQUEST: u16 = 0x0001;
const TYPE_BINDING_SUCCESS: u16 = 0x0101;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const HEADER_LEN: usize = 20;

/// Answer one datagram; `None` means "not a Binding Request, ignore".
/// The response echoes the request's magic cookie for compatibility
/// with clients that probe with non-RFC cookies (see report notes).
#[must_use]
pub fn binding_response(pkt: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
    if pkt.len() < HEADER_LEN {
        return None;
    }
    let mtype = u16::from_be_bytes(pkt[0..2].try_into().ok()?);
    let alen = u16::from_be_bytes(pkt[2..4].try_into().ok()?) as usize;
    if mtype != TYPE_BINDING_REQUEST || !alen.is_multiple_of(4) || HEADER_LEN + alen != pkt.len() {
        return None;
    }
    let cookie = &pkt[4..8];
    let txid = &pkt[8..20];

    // XOR-MAPPED-ADDRESS value: 0x00 | family | xport | xaddr.
    let mut attr = Vec::with_capacity(4 + 8);
    let value: Vec<u8> = match peer.ip() {
        IpAddr::V4(ip) => {
            let xport = peer.port() ^ u16::from_be_bytes([cookie[0], cookie[1]]);
            let xaddr: Vec<u8> = ip.octets().iter().zip(cookie).map(|(o, c)| o ^ c).collect();
            let mut v = vec![0x00, 0x01];
            v.extend_from_slice(&xport.to_be_bytes());
            v.extend_from_slice(&xaddr);
            v
        }
        IpAddr::V6(ip) => {
            // RFC 8489: IPv6 xaddr XORs cookie || transaction id.
            let mut xid = [0u8; 16];
            xid[..4].copy_from_slice(cookie);
            xid[4..].copy_from_slice(txid);
            let xport = peer.port() ^ u16::from_be_bytes([cookie[0], cookie[1]]);
            let mut v = vec![0x00, 0x02];
            v.extend_from_slice(&xport.to_be_bytes());
            for (o, x) in ip.octets().iter().zip(xid) {
                v.push(o ^ x);
            }
            v
        }
    };
    attr.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    attr.extend_from_slice(&(value.len() as u16).to_be_bytes());
    attr.extend_from_slice(&value);

    let mut resp = Vec::with_capacity(HEADER_LEN + attr.len());
    resp.extend_from_slice(&TYPE_BINDING_SUCCESS.to_be_bytes());
    resp.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    resp.extend_from_slice(cookie);
    resp.extend_from_slice(txid);
    resp.extend_from_slice(&attr);
    Some(resp)
}

/// Serve Binding requests on a bound socket until it fails or is cancelled.
pub async fn serve(sock: UdpSocket) -> std::io::Result<()> {
    let mut buf = [0u8; 1024];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        if let Some(resp) = binding_response(&buf[..n], peer) {
            sock.send_to(&resp, peer).await?;
        }
    }
}

/// Spawn the responder on `addr`, returning the bound address. Off
/// unless the operator configures `stun_listen`.
pub async fn spawn(addr: SocketAddr) -> std::io::Result<SocketAddr> {
    let sock = UdpSocket::bind(addr).await?;
    let bound = sock.local_addr()?;
    tracing::info!(%bound, "stun binding responder listening");
    tokio::spawn(serve(sock));
    Ok(bound)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_non_binding_traffic() {
        assert!(binding_response(b"hi", "127.0.0.1:1".parse().unwrap()).is_none());
        let mut req = [0u8; 20];
        req[0..2].copy_from_slice(&0x0003u16.to_be_bytes());
        assert!(binding_response(&req, "127.0.0.1:1".parse().unwrap()).is_none());
    }
}

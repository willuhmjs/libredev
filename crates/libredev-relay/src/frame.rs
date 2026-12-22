//! Relay-v1 frame codec (spec 08).
//!
//! ```text
//! ver:u8 = 1 | type:u8 | len:u32be | payload[len]
//! ```

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub const PROTO_VERSION: u8 = 1;
pub const MAX_FRAME_LEN: usize = 16_384;
pub const MAX_PACKET_LEN: usize = 1_440;
pub const HEADER_LEN: usize = 6;
/// WebSocket subprotocol negotiated on the relay endpoint
/// (`GET /api/v1/relay/ws`, spec 08 "Endpoints").
pub const SUBPROTOCOL: &str = "librerelay.v1";
/// Default WebSocket path the relay serves (spec 08 "Endpoints").
pub const WS_PATH: &str = "/api/v1/relay/ws";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    Hello = 0x01,
    HelloAck = 0x02,
    HelloErr = 0x03,
    Ping = 0x10,
    Pong = 0x11,
    Send = 0x12,
    Recv = 0x13,
    Note = 0x14,
    Error = 0x15,
}

impl FrameType {
    #[must_use]
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::Hello),
            0x02 => Some(Self::HelloAck),
            0x03 => Some(Self::HelloErr),
            0x10 => Some(Self::Ping),
            0x11 => Some(Self::Pong),
            0x12 => Some(Self::Send),
            0x13 => Some(Self::Recv),
            0x14 => Some(Self::Note),
            0x15 => Some(Self::Error),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("frame too large: {0} > {MAX_FRAME_LEN}")]
    TooLarge(usize),
    #[error("unsupported protocol version {0}")]
    BadVersion(u8),
    #[error("unknown frame type {0:#x}")]
    BadType(u8),
    #[error("invalid payload: {0}")]
    InvalidPayload(String),
    #[error("payload does not fit its length prefix")]
    LengthOverflow,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

fn invalid(message: impl Into<String>) -> FrameError {
    FrameError::InvalidPayload(message.into())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: FrameType,
    pub payload: Vec<u8>,
}

impl Frame {
    #[must_use]
    pub fn new(kind: FrameType, payload: Vec<u8>) -> Self {
        Self { kind, payload }
    }

    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        let len = u32::try_from(self.payload.len()).map_err(|_| FrameError::LengthOverflow)?;
        if self.payload.len() > MAX_FRAME_LEN {
            return Err(FrameError::TooLarge(self.payload.len()));
        }
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.push(PROTO_VERSION);
        out.push(self.kind.as_u8());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decode one frame from the front of `buf` without consuming it.
    pub fn decode(buf: &[u8]) -> Result<Option<(Frame, usize)>, FrameError> {
        if buf.len() < HEADER_LEN {
            return Ok(None);
        }
        if buf[0] != PROTO_VERSION {
            return Err(FrameError::BadVersion(buf[0]));
        }
        let kind = FrameType::from_u8(buf[1]).ok_or(FrameError::BadType(buf[1]))?;
        let len = u32::from_be_bytes(buf[2..6].try_into().expect("six-byte header")) as usize;
        if len > MAX_FRAME_LEN {
            return Err(FrameError::TooLarge(len));
        }
        let total = HEADER_LEN + len;
        if buf.len() < total {
            return Ok(None);
        }
        Ok(Some((
            Self::new(kind, buf[HEADER_LEN..total].to_vec()),
            total,
        )))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u16)]
pub enum ErrorCode {
    BadFrame = 0x0001,
    BadToken = 0x0002,
    TokenExpired = 0x0003,
    Replaced = 0x0004,
    NoSession = 0x0005,
    SlowConsumer = 0x0006,
    NotImplemented = 0x0007,
    RateLimited = 0x0008,
    ServerFull = 0x0009,
    Internal = 0x00ff,
}

impl ErrorCode {
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    #[must_use]
    pub const fn from_u16(value: u16) -> Option<Self> {
        match value {
            0x0001 => Some(Self::BadFrame),
            0x0002 => Some(Self::BadToken),
            0x0003 => Some(Self::TokenExpired),
            0x0004 => Some(Self::Replaced),
            0x0005 => Some(Self::NoSession),
            0x0006 => Some(Self::SlowConsumer),
            0x0007 => Some(Self::NotImplemented),
            0x0008 => Some(Self::RateLimited),
            0x0009 => Some(Self::ServerFull),
            0x00ff => Some(Self::Internal),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadFrame => "bad_frame",
            Self::BadToken => "bad_token",
            Self::TokenExpired => "token_expired",
            Self::Replaced => "replaced",
            Self::NoSession => "no_session",
            Self::SlowConsumer => "slow_consumer",
            Self::NotImplemented => "not_implemented",
            Self::RateLimited => "rate_limited",
            Self::ServerFull => "server_full",
            Self::Internal => "internal",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloAck {
    pub session_id: u64,
    pub observed_addr: String,
    pub keepalive_ms: u32,
    pub max_packet: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorMessage {
    pub code: ErrorCode,
    pub message: String,
}

pub type HelloErr = ErrorMessage;

/// NOTE diagnostic codes (spec 08 frame table). NOTE is the non-fatal
/// diagnostic channel, so its codes are a relay-local namespace distinct from
/// the fatal [`ErrorCode`] table.
///
/// [`NOTE_SESSION_CLOSED`] tells a session's recent receivers that the peer
/// they were routing to detached gracefully. [`NOTE_ROUTE_READY`] ends a
/// dialer's `NO_SESSION` backoff early when the waited-for node attaches.
pub const NOTE_SESSION_CLOSED: u16 = 0x0010;
pub const NOTE_ROUTE_READY: u16 = 0x0011;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub code: u16,
    pub text: String,
}

impl Note {
    #[must_use]
    pub fn new(code: u16, text: impl Into<String>) -> Self {
        Self {
            code,
            text: text.into(),
        }
    }
}

fn put_string(out: &mut Vec<u8>, value: &str, prefixed: bool) -> Result<(), FrameError> {
    if prefixed {
        let len = u16::try_from(value.len()).map_err(|_| FrameError::LengthOverflow)?;
        out.extend_from_slice(&len.to_be_bytes());
    }
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn take<'a>(payload: &mut &'a [u8], len: usize) -> Result<&'a [u8], FrameError> {
    if payload.len() < len {
        return Err(invalid("truncated field"));
    }
    let (head, tail) = payload.split_at(len);
    *payload = tail;
    Ok(head)
}

fn take_u16(payload: &mut &[u8]) -> Result<u16, FrameError> {
    Ok(u16::from_be_bytes(
        take(payload, 2)?.try_into().expect("two bytes"),
    ))
}

fn take_u32(payload: &mut &[u8]) -> Result<u32, FrameError> {
    Ok(u32::from_be_bytes(
        take(payload, 4)?.try_into().expect("four bytes"),
    ))
}

fn take_u64(payload: &mut &[u8]) -> Result<u64, FrameError> {
    Ok(u64::from_be_bytes(
        take(payload, 8)?.try_into().expect("eight bytes"),
    ))
}

fn take_string(payload: &mut &[u8], prefixed: bool) -> Result<String, FrameError> {
    let len = if prefixed {
        take_u16(payload)? as usize
    } else {
        payload.len()
    };
    let bytes = take(payload, len)?;
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| invalid("string is not UTF-8"))
}

fn finish(payload: &[u8]) -> Result<(), FrameError> {
    if payload.is_empty() {
        Ok(())
    } else {
        Err(invalid("trailing payload bytes"))
    }
}

pub fn encode_hello(token: &str) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::with_capacity(2 + token.len());
    put_string(&mut out, token, true)?;
    Ok(out)
}

pub fn decode_hello(payload: &[u8]) -> Result<Hello, FrameError> {
    let mut rest = payload;
    let token = take_string(&mut rest, true)?;
    finish(rest)?;
    Ok(Hello { token })
}

pub fn encode_hello_ack(ack: &HelloAck) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::new();
    out.extend_from_slice(&ack.session_id.to_be_bytes());
    put_string(&mut out, &ack.observed_addr, true)?;
    out.extend_from_slice(&ack.keepalive_ms.to_be_bytes());
    out.extend_from_slice(&ack.max_packet.to_be_bytes());
    Ok(out)
}

pub fn decode_hello_ack(payload: &[u8]) -> Result<HelloAck, FrameError> {
    let mut rest = payload;
    let session_id = take_u64(&mut rest)?;
    let observed_addr = take_string(&mut rest, true)?;
    let keepalive_ms = take_u32(&mut rest)?;
    let max_packet = take_u16(&mut rest)?;
    finish(rest)?;
    Ok(HelloAck {
        session_id,
        observed_addr,
        keepalive_ms,
        max_packet,
    })
}

pub fn encode_error(code: ErrorCode, message: &str) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::with_capacity(2 + message.len());
    out.extend_from_slice(&code.as_u16().to_be_bytes());
    put_string(&mut out, message, false)?;
    Ok(out)
}

pub fn decode_error(payload: &[u8]) -> Result<ErrorMessage, FrameError> {
    let mut rest = payload;
    let raw = take_u16(&mut rest)?;
    let code = ErrorCode::from_u16(raw).ok_or_else(|| invalid("unknown error code"))?;
    let message = take_string(&mut rest, false)?;
    finish(rest)?;
    Ok(ErrorMessage { code, message })
}

pub fn encode_note(note: &Note) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + note.text.len());
    out.extend_from_slice(&note.code.to_be_bytes());
    out.extend_from_slice(note.text.as_bytes());
    out
}

pub fn decode_note(payload: &[u8]) -> Result<Note, FrameError> {
    let mut rest = payload;
    let code = take_u16(&mut rest)?;
    let text = take_string(&mut rest, false)?;
    finish(rest)?;
    Ok(Note { code, text })
}

pub fn encode_nonce(nonce: u64) -> Vec<u8> {
    nonce.to_be_bytes().to_vec()
}

pub fn decode_nonce(payload: &[u8]) -> Result<u64, FrameError> {
    let mut rest = payload;
    let nonce = take_u64(&mut rest)?;
    finish(rest)?;
    Ok(nonce)
}

/// `SEND` payload: `dst:16 || wg_packet`.
pub fn encode_send(dst: Uuid, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + data.len());
    out.extend_from_slice(dst.as_bytes());
    out.extend_from_slice(data);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendParts<'a> {
    pub dst: Uuid,
    pub data: &'a [u8],
}

pub fn decode_send(payload: &[u8]) -> Option<SendParts<'_>> {
    if payload.len() < 16 {
        return None;
    }
    Some(SendParts {
        dst: Uuid::from_slice(&payload[..16]).ok()?,
        data: &payload[16..],
    })
}

/// `RECV` payload: `src:16 || wg_packet`.
pub fn encode_recv(src: Uuid, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + data.len());
    out.extend_from_slice(src.as_bytes());
    out.extend_from_slice(data);
    out
}

pub fn decode_recv(payload: &[u8]) -> Option<(Uuid, &[u8])> {
    if payload.len() < 16 {
        return None;
    }
    Some((Uuid::from_slice(&payload[..16]).ok()?, &payload[16..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xorshift(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    #[test]
    fn codec_roundtrip_fuzz() {
        let mut state = 0x2545_F491_4F6C_DD1D;
        let types = [
            FrameType::Hello,
            FrameType::HelloAck,
            FrameType::HelloErr,
            FrameType::Ping,
            FrameType::Pong,
            FrameType::Send,
            FrameType::Recv,
            FrameType::Note,
            FrameType::Error,
        ];
        for i in 0..5_000usize {
            let kind = types[i % types.len()];
            let len = (xorshift(&mut state) as usize) % (MAX_FRAME_LEN + 1);
            let payload: Vec<u8> = (0..len).map(|_| xorshift(&mut state) as u8).collect();
            let frame = Frame::new(kind, payload.clone());
            let bytes = frame.encode().expect("encode");
            assert_eq!(&bytes[..2], &[1, kind.as_u8()]);
            let (decoded, used) = Frame::decode(&bytes).expect("decode").expect("complete");
            assert_eq!(used, bytes.len());
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn codec_rejects_bad_input() {
        assert!(matches!(
            Frame::decode(&[2, 1, 0, 0, 0, 0]),
            Err(FrameError::BadVersion(2))
        ));
        assert!(matches!(
            Frame::decode(&[1, 9, 0, 0, 0, 0]),
            Err(FrameError::BadType(9))
        ));
        let mut big = [0u8; HEADER_LEN];
        big[0] = 1;
        big[1] = FrameType::Send.as_u8();
        big[2..6].copy_from_slice(&16_385u32.to_be_bytes());
        assert!(matches!(
            Frame::decode(&big),
            Err(FrameError::TooLarge(16_385))
        ));
        assert_eq!(Frame::decode(&[1, 6, 0, 0, 0]).unwrap(), None);
        assert!(
            Frame::new(FrameType::Ping, vec![0; MAX_FRAME_LEN + 1])
                .encode()
                .is_err()
        );
    }

    #[test]
    fn wire_payloads_roundtrip() {
        let hello = encode_hello("ldv_token").unwrap();
        assert_eq!(&hello[..2], &[0, 9]);
        assert_eq!(decode_hello(&hello).unwrap().token, "ldv_token");

        let ack = HelloAck {
            session_id: 42,
            observed_addr: "127.0.0.1:1234".into(),
            keepalive_ms: 30_000,
            max_packet: 1_440,
        };
        assert_eq!(
            decode_hello_ack(&encode_hello_ack(&ack).unwrap()).unwrap(),
            ack
        );

        let error = ErrorMessage {
            code: ErrorCode::NoSession,
            message: "missing".into(),
        };
        assert_eq!(
            decode_error(&encode_error(error.code, &error.message).unwrap()).unwrap(),
            error
        );
        assert_eq!(decode_nonce(&encode_nonce(99)).unwrap(), 99);

        let note = Note::new(NOTE_ROUTE_READY, "node attached");
        let encoded = encode_note(&note);
        assert_eq!(&encoded[..2], &[0x00, 0x11]);
        assert_eq!(decode_note(&encoded).unwrap(), note);
        assert!(decode_note(&[0x00]).is_err());
        assert!(decode_note(&encoded[..encoded.len() - 1]).is_ok());

        let dst = Uuid::now_v7();
        let src = Uuid::now_v7();
        let sent = encode_send(dst, b"handshake");
        let parts = decode_send(&sent).unwrap();
        assert_eq!(parts.dst, dst);
        assert_eq!(parts.data, b"handshake");
        let recv = encode_recv(src, parts.data);
        assert_eq!(decode_recv(&recv).unwrap(), (src, &b"handshake"[..]));
        assert!(decode_send(&[0u8; 15]).is_none());
        assert!(decode_recv(&[0u8; 15]).is_none());
    }
}

//! Shared terminal-over-mesh wire frame codec.
//!
//! Both the server terminal dial adapter
//! (`libredev-server`'s `terminal_mesh`) and the agent mesh acceptance path
//! (`libredev-agent`'s `mesh`) are the two ends of one frame protocol. This
//! module is that protocol's single source of truth: the frame-type byte
//! table, the payload cap, and the `type:u8 | length:u32be | payload[length]`
//! codec. The two crates depend on this crate instead of each replicating the
//! table privately, so any drift is a compile error, and the wire bytes are
//! pinned by the unit tests below rather than by inspection.
//!
//! Spec 08 (`08-mesh-relay.md`) keeps mesh membership itself (`WireGuard` keys,
//! coordinate streams, relay dialing) inside `libredev-mesh`; the terminal
//! frame table here is the transport-agnostic message envelope that rides an
//! already-established, ordered, bidirectional stream (a `WireGuard`-latched TCP
//! connection, a relay-forwarded session, or an in-process duplex), not the
//! coordination or relay wire formats.
//!
//! # Frame table
//!
//! | type | name        | direction   | payload |
//! |------|-------------|-------------|---------|
//! | 0x01 | `HELLO`     | peer -> agent | `dial::HelloDial` JSON (`{"agent_id":"...","jwt":"..."}`, spec 37) |
//! | 0x02 | `HELLO_ACK` | agent -> peer | `{"ok":true}` |
//! | 0x03 | `HELLO_NACK`| agent -> peer | `{"ok":false,"reason":"..."}`, then close |
//! | 0x04 | `INIT`      | peer -> agent | `TerminalInit` JSON document |
//! | 0x05 | `INPUT`     | peer -> agent | raw terminal bytes |
//! | 0x06 | `RESIZE`    | peer -> agent | `TerminalControl::Resize` JSON |
//! | 0x07 | `CONTROL`   | agent -> peer | `TerminalControl::Ready` or `TerminalControl::Exit` JSON |
//! | 0x08 | `OUTPUT`    | agent -> peer | raw terminal bytes |
//!
//! Payload semantics (JSON shapes, credential handling, refusal posture) are
//! owned by the end that produces or consumes them; only the envelope layout
//! and the byte values of the table live here.

pub mod dial;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest frame payload accepted in either direction. Both the server chunk
/// bound and the agent acceptance bound are this value; the codec refuses
/// anything larger on both encode and decode.
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

/// Header size: one frame-type byte plus a big-endian `u32` payload length.
pub const FRAME_HEADER_BYTES: usize = 5;

/// Frame type byte: peer-to-agent credential hello (`{"token":"..."}` JSON).
pub const FRAME_HELLO: u8 = 0x01;
/// Frame type byte: agent-to-peer hello acceptance (`{"ok":true}` JSON).
pub const FRAME_HELLO_ACK: u8 = 0x02;
/// Frame type byte: agent refusal (`{"ok":false,"reason":"..."}` JSON).
pub const FRAME_HELLO_NACK: u8 = 0x03;
/// Frame type byte: `TerminalInit` JSON document.
pub const FRAME_INIT: u8 = 0x04;
/// Frame type byte: raw terminal input bytes.
pub const FRAME_INPUT: u8 = 0x05;
/// Frame type byte: `TerminalControl::Resize` JSON.
pub const FRAME_RESIZE: u8 = 0x06;
/// Frame type byte: agent-side `TerminalControl` JSON (`Ready` or `Exit`).
pub const FRAME_CONTROL: u8 = 0x07;
/// Frame type byte: raw terminal output bytes.
pub const FRAME_OUTPUT: u8 = 0x08;

/// A terminal-over-mesh frame type.
///
/// The variants mirror the `FRAME_*` constants exactly; use
/// [`FrameType::as_u8`] and [`FrameType::from_u8`] to move between the wire
/// byte and this type. The enum is `#[non_exhaustive]` so new frame types can
/// be added without a breaking change; callers must handle the unknown case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FrameType {
    /// See [`FRAME_HELLO`].
    Hello,
    /// See [`FRAME_HELLO_ACK`].
    HelloAck,
    /// See [`FRAME_HELLO_NACK`].
    HelloNack,
    /// See [`FRAME_INIT`].
    Init,
    /// See [`FRAME_INPUT`].
    Input,
    /// See [`FRAME_RESIZE`].
    Resize,
    /// See [`FRAME_CONTROL`].
    Control,
    /// See [`FRAME_OUTPUT`].
    Output,
}

impl FrameType {
    /// Every frame type in wire-byte order, for exhaustive table-driven tests
    /// and documentation checks.
    pub const ALL: [FrameType; 8] = [
        FrameType::Hello,
        FrameType::HelloAck,
        FrameType::HelloNack,
        FrameType::Init,
        FrameType::Input,
        FrameType::Resize,
        FrameType::Control,
        FrameType::Output,
    ];

    /// The single wire byte that identifies this frame type.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            FrameType::Hello => FRAME_HELLO,
            FrameType::HelloAck => FRAME_HELLO_ACK,
            FrameType::HelloNack => FRAME_HELLO_NACK,
            FrameType::Init => FRAME_INIT,
            FrameType::Input => FRAME_INPUT,
            FrameType::Resize => FRAME_RESIZE,
            FrameType::Control => FRAME_CONTROL,
            FrameType::Output => FRAME_OUTPUT,
        }
    }

    /// Parse a frame type from its wire byte, or `None` for an unassigned
    /// byte. Unknown types are a protocol error the caller must refuse; the
    /// codec itself stays byte-agnostic and surfaces the raw byte.
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<FrameType> {
        match value {
            FRAME_HELLO => Some(FrameType::Hello),
            FRAME_HELLO_ACK => Some(FrameType::HelloAck),
            FRAME_HELLO_NACK => Some(FrameType::HelloNack),
            FRAME_INIT => Some(FrameType::Init),
            FRAME_INPUT => Some(FrameType::Input),
            FRAME_RESIZE => Some(FrameType::Resize),
            FRAME_CONTROL => Some(FrameType::Control),
            FRAME_OUTPUT => Some(FrameType::Output),
            _ => None,
        }
    }
}

/// Frame codec failures. The codec stays transport-agnostic; each end maps
/// this onto its own error type.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FrameError {
    /// A header or payload was cut short mid-frame. This is never a clean
    /// end-of-stream; a partial message must never be read as a whole one.
    #[error("frame was truncated")]
    Truncated,
    /// A declared or attempted payload length exceeds [`MAX_FRAME_BYTES`].
    #[error("frame of {0} bytes exceeds the {MAX_FRAME_BYTES}-byte limit")]
    TooLarge(usize),
    /// The underlying transport failed.
    #[error("transport failed: {0}")]
    Transport(#[from] std::io::Error),
}

impl FrameError {
    /// The short protocol-reason text both ends embed in their error types.
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            FrameError::Truncated => "frame was truncated".to_owned(),
            FrameError::TooLarge(length) => {
                format!("frame of {length} bytes exceeds the {MAX_FRAME_BYTES}-byte limit")
            }
            FrameError::Transport(error) => error.to_string(),
        }
    }
}

impl From<FrameError> for std::io::Error {
    /// Map a codec failure back onto a transport error so an async pump can
    /// propagate it as `std::io::Error`. A truncated frame reads as an
    /// unexpected end of input; an oversized frame as invalid data.
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::Transport(error) => error,
            FrameError::Truncated => {
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "frame was truncated")
            }
            FrameError::TooLarge(length) => std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("frame of {length} bytes exceeds the {MAX_FRAME_BYTES}-byte limit"),
            ),
        }
    }
}

/// Encode one frame into `type:u8 | length:u32be | payload`, enforcing
/// [`MAX_FRAME_BYTES`] on the payload.
///
/// # Errors
///
/// Returns [`FrameError::TooLarge`] when `payload` exceeds [`MAX_FRAME_BYTES`]
/// or its length does not fit a `u32`.
#[must_use = "the encoded frame must be written or dropped"]
pub fn encode_frame(kind: u8, payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(payload.len()));
    }
    let length = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge(payload.len()))?;
    let mut frame = Vec::with_capacity(FRAME_HEADER_BYTES + payload.len());
    frame.push(kind);
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Write one frame in a single buffered pass, flushing so it never lingers in
/// a local buffer.
///
/// # Errors
///
/// Returns [`FrameError::TooLarge`] for an oversized payload or
/// [`FrameError::Transport`] when the write or flush fails.
#[must_use = "the frame is only written once the returned future is awaited"]
pub async fn write_frame<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    kind: u8,
    payload: &[u8],
) -> Result<(), FrameError> {
    let frame = encode_frame(kind, payload)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Read one frame. `Ok(None)` is a clean end-of-stream at a frame boundary;
/// a truncated header or payload, or an oversized declared length, is an
/// error so a partial message is never mistaken for a complete one.
///
/// # Errors
///
/// Returns [`FrameError::Truncated`], [`FrameError::TooLarge`], or
/// [`FrameError::Transport`].
#[must_use = "the frame is only read once the returned future is awaited"]
pub async fn read_frame<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> Result<Option<(u8, Vec<u8>)>, FrameError> {
    let kind = match reader.read_u8().await {
        Ok(kind) => kind,
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let length = match reader.read_u32().await {
        Ok(length) => usize::try_from(length).unwrap_or(usize::MAX),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(FrameError::Truncated);
        }
        Err(error) => return Err(error.into()),
    };
    if length > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge(length));
    }
    let mut payload = vec![0_u8; length];
    if let Err(error) = reader.read_exact(&mut payload).await {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            return Err(FrameError::Truncated);
        }
        return Err(error.into());
    }
    Ok(Some((kind, payload)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, duplex};

    /// Every assigned byte of the table, exactly as the wire documents it.
    /// Changing a constant here without updating the wire table (and both
    /// endpoints, which now compile against these values) fails this test.
    #[test]
    fn frame_table_pins_the_documented_bytes() {
        assert_eq!(FRAME_HELLO, 0x01);
        assert_eq!(FRAME_HELLO_ACK, 0x02);
        assert_eq!(FRAME_HELLO_NACK, 0x03);
        assert_eq!(FRAME_INIT, 0x04);
        assert_eq!(FRAME_INPUT, 0x05);
        assert_eq!(FRAME_RESIZE, 0x06);
        assert_eq!(FRAME_CONTROL, 0x07);
        assert_eq!(FRAME_OUTPUT, 0x08);
        assert_eq!(MAX_FRAME_BYTES, 64 * 1024);
        assert_eq!(FRAME_HEADER_BYTES, 5);
    }

    #[test]
    fn frame_type_conversions_round_trip_the_table() {
        let expected_bytes = [0x01_u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(FrameType::ALL.len(), expected_bytes.len());
        let mut seen = Vec::new();
        for kind in FrameType::ALL {
            let byte = kind.as_u8();
            assert_eq!(
                FrameType::from_u8(byte),
                Some(kind),
                "byte {byte:#04x} must map back to {kind:?}"
            );
            seen.push(byte);
        }
        assert_eq!(seen, expected_bytes, "the table is in wire-byte order");
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), expected_bytes.len(), "no byte is reused");
    }

    #[test]
    fn unknown_frame_type_bytes_are_rejected() {
        for byte in [0x00, 0x09, 0x0a, 0x7f, 0xfe, 0xff] {
            assert_eq!(
                FrameType::from_u8(byte),
                None,
                "byte {byte:#04x} is unassigned and must not parse"
            );
        }
    }

    #[test]
    fn encode_pins_the_exact_wire_bytes() {
        // Layout: type:u8 | length:u32be | payload. One payload per type so a
        // single wrong byte in the table fails on that type's assertion.
        let payloads: [(u8, &[u8]); 8] = [
            (FRAME_HELLO, br#"{"token":"t"}"#),
            (FRAME_HELLO_ACK, br#"{"ok":true}"#),
            (FRAME_HELLO_NACK, br#"{"ok":false,"reason":"no"}"#),
            (FRAME_INIT, br#"{"session":"s"}"#),
            (FRAME_INPUT, b"ls\n"),
            (FRAME_RESIZE, br#"{"cols":100,"rows":30}"#),
            (FRAME_CONTROL, br#"{"state":"ready"}"#),
            (FRAME_OUTPUT, b"$ "),
        ];
        for (kind, payload) in payloads {
            let mut want = Vec::new();
            want.push(kind);
            want.extend_from_slice(
                &u32::try_from(payload.len())
                    .expect("test payload fits u32")
                    .to_be_bytes(),
            );
            want.extend_from_slice(payload);
            assert_eq!(
                encode_frame(kind, payload).expect("test payload encodes"),
                want,
                "frame type {kind:#04x} must encode type:u8 | length:u32be | payload"
            );
        }
        assert_eq!(
            encode_frame(FRAME_INPUT, b"").expect("empty payload encodes"),
            vec![0x05, 0, 0, 0, 0],
            "an empty payload is a five-byte header and nothing else"
        );
    }

    #[test]
    fn encode_enforces_the_payload_cap() {
        assert!(encode_frame(FRAME_OUTPUT, &vec![0_u8; MAX_FRAME_BYTES]).is_ok());
        assert!(matches!(
            encode_frame(FRAME_OUTPUT, &vec![0_u8; MAX_FRAME_BYTES + 1]),
            Err(FrameError::TooLarge(length)) if length == MAX_FRAME_BYTES + 1
        ));
    }

    #[tokio::test]
    async fn every_frame_type_round_trips_over_the_wire() {
        for kind in FrameType::ALL {
            let (mut writer, mut reader) = duplex(4096);
            let payload = format!("payload-for-{:?}", kind.as_u8());
            write_frame(&mut writer, kind.as_u8(), payload.as_bytes())
                .await
                .expect("frame writes");
            // Close the write half so a decode bug (e.g. reading one byte too
            // many) surfaces as truncation rather than hanging.
            writer
                .shutdown()
                .await
                .expect("write half closes after the frame");
            let read = read_frame(&mut reader)
                .await
                .expect("frame decodes")
                .expect("frame arrives");
            assert_eq!(read.0, kind.as_u8());
            assert_eq!(read.1, payload.as_bytes(), "payload survives the codec");
            assert_eq!(
                read_frame(&mut reader).await.expect("stream end is clean"),
                None,
                "a clean end-of-stream at a frame boundary reads as None"
            );
        }
    }

    #[tokio::test]
    async fn a_frame_type_the_codec_carries_may_still_be_protocol_unknown() {
        // The codec is byte-agnostic: it carries any type byte faithfully so
        // each endpoint can refuse it with the byte named in its error. Only
        // the table (checked by the endpoints via FrameType) rejects it.
        let unknown = 0x09_u8;
        let (mut writer, mut reader) = duplex(1024);
        write_frame(&mut writer, unknown, b"anything")
            .await
            .expect("codec carries unknown types");
        let (kind, payload) = read_frame(&mut reader)
            .await
            .expect("frame decodes")
            .expect("frame arrives");
        assert_eq!(kind, unknown);
        assert_eq!(payload, b"anything");
        assert_eq!(FrameType::from_u8(kind), None, "the table refuses it");
    }

    #[tokio::test]
    async fn truncated_headers_and_payloads_are_errors_never_none() {
        // Truncated header: a single type byte with no length.
        let (mut writer, mut reader) = duplex(64);
        writer.write_all(&[FRAME_HELLO]).await.expect("byte writes");
        writer.shutdown().await.expect("half closes");
        assert!(matches!(
            read_frame(&mut reader).await,
            Err(FrameError::Truncated)
        ));

        // Truncated payload: declared length longer than what arrives.
        let (mut writer, mut reader) = duplex(64);
        writer
            .write_all(&[FRAME_INPUT, 0, 0, 0, 8, b'a', b'b'])
            .await
            .expect("partial frame writes");
        writer.shutdown().await.expect("half closes");
        assert!(matches!(
            read_frame(&mut reader).await,
            Err(FrameError::Truncated)
        ));
    }

    #[tokio::test]
    async fn oversized_declared_lengths_are_refused_before_reading() {
        let (mut writer, mut reader) = duplex(64);
        writer
            .write_all(&[FRAME_OUTPUT, 0xff, 0xff, 0xff, 0xff])
            .await
            .expect("header writes");
        // Deliberately no shutdown and no payload: the codec must fail on the
        // declared length instead of waiting to allocate 4 GiB.
        assert!(matches!(
            read_frame(&mut reader).await,
            Err(FrameError::TooLarge(0xffff_ffff))
        ));
    }
}

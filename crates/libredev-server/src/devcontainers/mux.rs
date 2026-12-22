//! The Docker 8-byte stream header codec (DECISION-B: "Stream framing codec
//! must have its own unit tests (split headers, partial frames, demux
//! ordering)").
//!
//! Ported unchanged from the agent-side mechanism module when the controller
//! moved to the server (spec 38, section 14). Every non-TTY Docker stream
//! (container logs, `exec start` with the default multiplexed attach)
//! prefixes each payload with an eight-byte header: one stream-type byte
//! (`0` stdin, `1` stdout, `2` stderr), three zero padding bytes, and a
//! big-endian `u32` payload length. The decoder is a resumable state machine
//! so any arrival split (mid-header, mid-payload, several frames in one
//! read) decodes to the same event sequence.

/// Bytes in one stream header.
pub const HEADER_BYTES: usize = 8;

/// Multiplexed Docker stream kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MuxStream {
    Stdin = 0,
    Stdout = 1,
    Stderr = 2,
}

impl MuxStream {
    /// Header type byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decode the header type byte; only the three defined kinds exist.
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Stdin),
            1 => Some(Self::Stdout),
            2 => Some(Self::Stderr),
            _ => None,
        }
    }
}

/// One decoded frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MuxFrame {
    pub stream: MuxStream,
    pub payload: Vec<u8>,
}

/// Encode one frame (used for writing stdin into an exec stream).
#[must_use]
pub fn encode_frame(stream: MuxStream, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_BYTES + payload.len());
    out.push(stream.as_u8());
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(payload);
    out
}

/// Framing failure on the mux byte stream.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MuxError {
    #[error("unknown docker stream type byte {0}")]
    UnknownStreamType(u8),
    #[error("frame length {length} exceeds the {limit} byte payload already decoded")]
    ImplausibleLength { length: u32, limit: usize },
}

/// Resumable decoder: feed bytes as they arrive, receive complete frames.
///
/// Frames are buffered only as they actually arrive; the decoder never
/// pre-allocates a payload from an advertised length, and rejects payloads
/// that grow past [`MuxDecoder::MAX_FRAME_PAYLOAD`] so a corrupt header
/// cannot force an allocation.
#[derive(Debug, Default)]
pub struct MuxDecoder {
    header: Vec<u8>,
    stream: Option<MuxStream>,
    remaining: usize,
    payload: Vec<u8>,
}

impl MuxDecoder {
    /// Largest accepted single-frame payload (the Docker daemon itself caps
    /// writes at 32 KiB; this bound keeps corrupt headers from stalling).
    pub const MAX_FRAME_PAYLOAD: usize = 1 << 20;

    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Decode every whole frame contained in `bytes`, retaining any partial
    /// tail for the next call.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<MuxFrame>, MuxError> {
        let mut frames = Vec::new();
        let mut cursor = 0usize;
        while cursor < bytes.len() {
            if self.stream.is_none() {
                let take = std::cmp::min(HEADER_BYTES - self.header.len(), bytes.len() - cursor);
                self.header.extend_from_slice(&bytes[cursor..cursor + take]);
                cursor += take;
                if self.header.len() == HEADER_BYTES {
                    let stream = MuxStream::from_u8(self.header[0])
                        .ok_or(MuxError::UnknownStreamType(self.header[0]))?;
                    let length = u32::from_be_bytes([
                        self.header[4],
                        self.header[5],
                        self.header[6],
                        self.header[7],
                    ]);
                    if usize::try_from(length).unwrap_or(usize::MAX) > Self::MAX_FRAME_PAYLOAD {
                        return Err(MuxError::ImplausibleLength {
                            length,
                            limit: Self::MAX_FRAME_PAYLOAD,
                        });
                    }
                    self.stream = Some(stream);
                    self.remaining = length as usize;
                    self.header.clear();
                    if self.remaining == 0 {
                        // Emit zero-length frames immediately: no payload
                        // bytes will ever arrive to trigger the flush.
                        frames.push(self.take_frame());
                    }
                }
                continue;
            }
            if self.remaining == 0 {
                frames.push(self.take_frame());
                continue;
            }
            let take = std::cmp::min(self.remaining, bytes.len() - cursor);
            self.payload
                .extend_from_slice(&bytes[cursor..cursor + take]);
            self.remaining -= take;
            cursor += take;
            if self.remaining == 0 {
                frames.push(self.take_frame());
            }
        }
        Ok(frames)
    }

    /// Whether no partial header or payload is retained (a clean stream end
    /// must satisfy this).
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.header.is_empty() && self.stream.is_none()
    }

    fn take_frame(&mut self) -> MuxFrame {
        let stream = self
            .stream
            .take()
            .expect("frame completion requires a header");
        self.remaining = 0;
        MuxFrame {
            stream,
            payload: std::mem::take(&mut self.payload),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed_all<'a>(
        decoder: &mut MuxDecoder,
        chunks: impl IntoIterator<Item = &'a [u8]>,
    ) -> Vec<MuxFrame> {
        let mut frames = Vec::new();
        for chunk in chunks {
            frames.extend(decoder.push(chunk).expect("decode"));
        }
        frames
    }

    #[test]
    fn encode_sets_type_padding_and_big_endian_length() {
        let frame = encode_frame(MuxStream::Stderr, b"boom");
        assert_eq!(&frame[..8], &[2, 0, 0, 0, 0, 0, 0, 4]);
        assert_eq!(&frame[8..], b"boom");
        assert_eq!(encode_frame(MuxStream::Stdin, b"x")[4..8], [0, 0, 0, 1]);
    }

    #[test]
    fn single_frame_roundtrips() {
        let mut decoder = MuxDecoder::new();
        let mut frames = feed_all(
            &mut decoder,
            [
                encode_frame(MuxStream::Stdout, b"hello").as_slice(),
                encode_frame(MuxStream::Stderr, b"bad").as_slice(),
            ],
        );
        assert_eq!(frames.len(), 2);
        let second = frames.pop().expect("two frames");
        let first = frames.pop().expect("two frames");
        assert_eq!(
            first,
            MuxFrame {
                stream: MuxStream::Stdout,
                payload: b"hello".to_vec()
            }
        );
        assert_eq!(
            second,
            MuxFrame {
                stream: MuxStream::Stderr,
                payload: b"bad".to_vec()
            }
        );
        assert!(decoder.is_idle());
    }

    #[test]
    fn header_split_across_pushes() {
        let frame = encode_frame(MuxStream::Stdout, b"payload");
        let mut decoder = MuxDecoder::new();
        // A five-byte header prefix decodes nothing and retains the partial.
        assert_eq!(decoder.push(&frame[..5]).unwrap(), Vec::<MuxFrame>::new());
        assert!(!decoder.is_idle());
        let frames = decoder.push(&frame[5..]).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload, b"payload");
        assert!(decoder.is_idle());
    }

    #[test]
    fn payload_split_one_byte_at_a_time() {
        let mut wire = encode_frame(MuxStream::Stdout, b"abcdef");
        wire.extend(encode_frame(MuxStream::Stderr, b"xy"));
        let mut decoder = MuxDecoder::new();
        let mut frames = Vec::new();
        for byte in &wire {
            frames.extend(decoder.push(&[*byte]).unwrap());
        }
        assert_eq!(
            frames,
            vec![
                MuxFrame {
                    stream: MuxStream::Stdout,
                    payload: b"abcdef".to_vec()
                },
                MuxFrame {
                    stream: MuxStream::Stderr,
                    payload: b"xy".to_vec()
                },
            ]
        );
    }

    #[test]
    fn demux_order_and_interleaving_are_preserved() {
        let mut wire = Vec::new();
        wire.extend(encode_frame(MuxStream::Stdout, b"1"));
        wire.extend(encode_frame(MuxStream::Stderr, b"E"));
        wire.extend(encode_frame(MuxStream::Stdout, b"2"));
        let frames = feed_all(&mut MuxDecoder::new(), [wire.as_slice()]);
        assert_eq!(
            frames
                .iter()
                .map(|f| (f.stream, f.payload.clone()))
                .collect::<Vec<_>>(),
            vec![
                (MuxStream::Stdout, b"1".to_vec()),
                (MuxStream::Stderr, b"E".to_vec()),
                (MuxStream::Stdout, b"2".to_vec()),
            ]
        );
    }

    #[test]
    fn zero_length_frames_decode() {
        let frames = feed_all(
            &mut MuxDecoder::new(),
            [encode_frame(MuxStream::Stdout, b"").as_slice()],
        );
        assert_eq!(
            frames,
            vec![MuxFrame {
                stream: MuxStream::Stdout,
                payload: Vec::new()
            }]
        );
    }

    #[test]
    fn unknown_stream_type_and_oversized_length_are_errors() {
        let mut bad_type = [0_u8; HEADER_BYTES];
        bad_type[0] = 7;
        assert_eq!(
            MuxDecoder::new().push(&bad_type),
            Err(MuxError::UnknownStreamType(7))
        );

        let mut huge = [0_u8; HEADER_BYTES];
        huge[0] = MuxStream::Stdout.as_u8();
        huge[4..].copy_from_slice(&(u32::MAX).to_be_bytes());
        assert!(matches!(
            MuxDecoder::new().push(&huge),
            Err(MuxError::ImplausibleLength { .. })
        ));
    }
}

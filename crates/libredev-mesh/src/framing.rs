//! Length-prefixed protobuf framing for the coordinate stream.

use prost::Message as _;

use crate::error::{Error, Result};
use crate::proto::libredev::mesh::v1 as pb;

pub const SUBPROTOCOL: &str = "libremesh.v1";
pub const FRAME_HEADER_LEN: usize = 4;
/// The realtime transport's inbound WebSocket message ceiling.
pub const MAX_FRAME_LEN: usize = 256 * 1024;

/// Encode one envelope as `4-byte BE length || protobuf`.
pub fn encode_frame(frame: &pb::CoordFrame) -> Result<Vec<u8>> {
    let payload = frame.encode_to_vec();
    if payload.len() > MAX_FRAME_LEN {
        return Err(Error::Coordination(format!(
            "frame length {} exceeds {MAX_FRAME_LEN}",
            payload.len()
        )));
    }
    let length = u32::try_from(payload.len())
        .map_err(|_| Error::Coordination("frame length does not fit u32".into()))?;
    let mut encoded = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    encoded.extend_from_slice(&length.to_be_bytes());
    encoded.extend_from_slice(&payload);
    Ok(encoded)
}

/// Decode exactly one length-prefixed envelope, rejecting truncation and trailing bytes.
pub fn decode_frame(encoded: &[u8]) -> Result<pb::CoordFrame> {
    if encoded.len() < FRAME_HEADER_LEN {
        return Err(Error::Coordination("truncated frame header".into()));
    }
    let declared = u32::from_be_bytes(
        encoded[..FRAME_HEADER_LEN]
            .try_into()
            .map_err(|_| Error::Coordination("truncated frame header".into()))?,
    ) as usize;
    if declared > MAX_FRAME_LEN {
        return Err(Error::Coordination(format!(
            "frame length {declared} exceeds {MAX_FRAME_LEN}"
        )));
    }
    if encoded.len() != FRAME_HEADER_LEN + declared {
        return Err(Error::Coordination(format!(
            "frame length mismatch: declared {declared}, got {}",
            encoded.len().saturating_sub(FRAME_HEADER_LEN)
        )));
    }
    let frame = pb::CoordFrame::decode(&encoded[FRAME_HEADER_LEN..])?;
    if frame.msg.is_none() {
        return Err(Error::Coordination("empty coordination envelope".into()));
    }
    Ok(frame)
}

pub fn encode_request(request: &pb::CoordRequest) -> Result<Vec<u8>> {
    encode_frame(&pb::CoordFrame {
        msg: Some(pb::coord_frame::Msg::Request(request.clone())),
    })
}

pub fn encode_response(response: &pb::CoordResponse) -> Result<Vec<u8>> {
    encode_frame(&pb::CoordFrame {
        msg: Some(pb::coord_frame::Msg::Response(response.clone())),
    })
}

pub fn decode_request(encoded: &[u8]) -> Result<pb::CoordRequest> {
    match decode_frame(encoded)?.msg {
        Some(pb::coord_frame::Msg::Request(request)) => Ok(request),
        Some(pb::coord_frame::Msg::Response(_)) => {
            Err(Error::Coordination("expected request, got response".into()))
        }
        None => Err(Error::Coordination("empty coordination envelope".into())),
    }
}

pub fn decode_response(encoded: &[u8]) -> Result<pb::CoordResponse> {
    match decode_frame(encoded)?.msg {
        Some(pb::coord_frame::Msg::Response(response)) => Ok(response),
        Some(pb::coord_frame::Msg::Request(_)) => {
            Err(Error::Coordination("expected response, got request".into()))
        }
        None => Err(Error::Coordination("empty coordination envelope".into())),
    }
}

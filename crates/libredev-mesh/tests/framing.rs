use libredev_mesh::framing::{
    MAX_FRAME_LEN, SUBPROTOCOL, decode_frame, decode_request, decode_response, encode_request,
    encode_response,
};
use libredev_mesh::protocol as pb;
use uuid::Uuid;

#[test]
fn length_prefixed_protobuf_round_trip() {
    assert_eq!(SUBPROTOCOL, "libremesh.v1");
    let request = pb::CoordRequest {
        msg: Some(pb::coord_request::Msg::Subscribe(pb::Subscribe {
            node_id: Uuid::nil().to_string(),
        })),
    };
    let encoded = encode_request(&request).expect("encode request");
    let payload_len = encoded.len() - 4;
    assert_eq!(
        &encoded[..4],
        &u32::try_from(payload_len)
            .expect("frame length fits u32")
            .to_be_bytes()
    );
    assert_eq!(decode_request(&encoded).expect("decode request"), request);

    let response = pb::CoordResponse {
        msg: Some(pb::coord_response::Msg::Error("example".into())),
    };
    let encoded = encode_response(&response).expect("encode response");
    assert_eq!(
        decode_response(&encoded).expect("decode response"),
        response
    );
    assert!(matches!(
        decode_frame(&encoded).expect("decode envelope").msg,
        Some(pb::coord_frame::Msg::Response(_))
    ));
}

#[test]
fn framing_rejects_oversize_truncation_and_trailing_bytes() {
    let oversized_len = u32::try_from(MAX_FRAME_LEN)
        .expect("frame limit fits u32")
        .checked_add(1)
        .expect("oversize length fits u32");
    let mut oversized_header = oversized_len.to_be_bytes().to_vec();
    oversized_header.extend_from_slice(&[0; 8]);
    assert!(decode_frame(&oversized_header).is_err());

    let oversized_request = pb::CoordRequest {
        msg: Some(pb::coord_request::Msg::Subscribe(pb::Subscribe {
            node_id: "x".repeat(MAX_FRAME_LEN),
        })),
    };
    assert!(encode_request(&oversized_request).is_err());

    let request = pb::CoordRequest {
        msg: Some(pb::coord_request::Msg::DeleteSelf(pb::DeleteSelf {
            reason: "done".into(),
        })),
    };
    let encoded = encode_request(&request).expect("encode request");
    assert!(decode_frame(&encoded[..3]).is_err());
    assert!(decode_frame(&encoded[..encoded.len() - 1]).is_err());
    let mut trailing = encoded;
    trailing.push(0);
    assert!(decode_frame(&trailing).is_err());
}

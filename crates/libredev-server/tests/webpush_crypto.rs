use base64::{Engine as _, engine::general_purpose};
use libredev_server::webpush::crypto::{VapidKeyPair, encrypt_payload_with_sender};
use p256::{
    SecretKey,
    elliptic_curve::{Generate as _, sec1::ToSec1Point as _},
};

fn b64(value: &str) -> Vec<u8> {
    general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .expect("base64url")
}

#[test]
fn rfc8291_single_record_vector_is_exact() {
    let receiver_private =
        SecretKey::from_slice(&b64("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"))
            .expect("receiver key");
    let receiver_point = receiver_private
        .public_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let sender = SecretKey::from_slice(&b64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
        .expect("sender key");
    let salt: [u8; 16] = b64("DGv6ra1nlYgDCS1FRnbzlw").try_into().expect("salt");
    let body = encrypt_payload_with_sender(
        b"When I grow up, I want to be a watermelon",
        &b64("BTBZMqHH6r4Tts7J_aSIgg"),
        &receiver_private.public_key(),
        &receiver_point,
        &sender,
        salt,
    )
    .expect("encrypt");
    let expected = b64(concat!(
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml",
        "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT",
        "pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
    ));
    assert_eq!(body, expected);
}

#[test]
fn vapid_identity_is_usable_and_private_material_is_redacted() {
    let pair = VapidKeyPair::generate().expect("generate identity");
    let endpoint = url::Url::parse("https://push.example.net/subscription/abc").expect("URL");
    let authorization = pair
        .authorization(
            &endpoint,
            chrono::Utc::now(),
            Some("mailto:push@example.com"),
        )
        .expect("authorization");
    assert!(authorization.starts_with("vapid t="));
    assert!(authorization.contains(", k="));
    assert!(!format!("{pair:?}").contains(&pair.private_key_encoded()));

    let decoded = VapidKeyPair::from_encoded(&pair.private_key_encoded(), pair.public_key())
        .expect("round-trip configured identity");
    assert_eq!(decoded.public_key(), pair.public_key());
}

#[test]
fn random_encryption_uses_fresh_sender_and_salt() {
    let receiver = SecretKey::try_generate().expect("receiver key");
    let point = receiver.public_key().to_sec1_point(false);
    let point = point.as_bytes().to_vec();
    let auth = [9_u8; 16];
    let first = encrypt_payload_with_sender(
        b"payload",
        &auth,
        &receiver.public_key(),
        &point,
        &SecretKey::try_generate().expect("sender"),
        [1_u8; 16],
    )
    .expect("first encryption");
    let second = encrypt_payload_with_sender(
        b"payload",
        &auth,
        &receiver.public_key(),
        &point,
        &SecretKey::try_generate().expect("sender"),
        [2_u8; 16],
    )
    .expect("second encryption");
    assert_ne!(first, second);
    assert_eq!(first.len(), second.len());
}

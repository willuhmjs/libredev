use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use libredev_mesh::token::{AUDIENCE, CLOCK_SKEW, ISSUER, MAX_TTL};
use libredev_mesh::{RelayTokenClaims, RelayTokenTrust};
use uuid::Uuid;

const NOW: i64 = 1_700_000_000;
const KID: &str = "control-plane-2026-12";

fn signing_key(byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[byte; 32])
}

fn trust(key: &SigningKey) -> RelayTokenTrust {
    RelayTokenTrust::from([(KID.to_string(), key.verifying_key())])
}

fn claims() -> RelayTokenClaims {
    RelayTokenClaims {
        iss: ISSUER.into(),
        aud: AUDIENCE.into(),
        sub: Uuid::from_u128(0x1234).to_string(),
        wg: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7; 32]),
        exp: NOW + MAX_TTL,
        iat: NOW,
        jti: "unique-token-id".into(),
    }
}

fn sign_compact(
    claims: &RelayTokenClaims,
    key: &SigningKey,
    alg: &str,
    typ: &str,
    kid: &str,
) -> String {
    let payload = serde_json::to_value(claims).expect("claims JSON");
    sign_json(&payload, key, alg, typ, kid)
}

fn sign_json(
    payload: &serde_json::Value,
    key: &SigningKey,
    alg: &str,
    typ: &str,
    kid: &str,
) -> String {
    let encode = |value: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value);
    let header = encode(
        serde_json::to_string(&serde_json::json!({"alg": alg, "typ": typ, "kid": kid}))
            .expect("header JSON")
            .as_bytes(),
    );
    let payload = encode(
        serde_json::to_string(payload)
            .expect("payload JSON")
            .as_bytes(),
    );
    let input = format!("{header}.{payload}");
    let signature = key.sign(input.as_bytes());
    format!("{input}.{}", encode(&signature.to_bytes()))
}

fn verify_error(token: &str, key: &SigningKey, now: i64) -> String {
    RelayTokenClaims::verify(token, &trust(key), now)
        .expect_err("token must be rejected")
        .to_string()
}

#[test]
fn ed25519_roundtrip_and_trust_list_rejections() {
    let key = signing_key(11);
    let claims = claims();
    let token = claims.encode(&key, KID).expect("mint token");

    let mut parts = token.split('.');
    let header = parts.next().expect("header");
    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header)
        .expect("header base64url");
    let header: serde_json::Value = serde_json::from_slice(&header).expect("header JSON");
    assert_eq!(header["alg"], "EdDSA");
    assert_eq!(header["typ"], "JWT");
    assert_eq!(header["kid"], KID);
    assert_eq!(
        RelayTokenClaims::verify(&token, &trust(&key), NOW).expect("verify token"),
        claims
    );

    let wrong_key = signing_key(12);
    assert!(
        verify_error(&token, &wrong_key, NOW).contains("signature mismatch"),
        "a different key with the same kid must not verify"
    );
    let unknown = RelayTokenTrust::from([("another-key".to_string(), key.verifying_key())]);
    assert!(
        RelayTokenClaims::verify(&token, &unknown, NOW)
            .expect_err("unknown kid must fail")
            .to_string()
            .contains("unknown kid")
    );

    for malformed in ["not-a-jwt", "a.b.c.d", "a.b", ". . ."] {
        assert!(RelayTokenClaims::verify(malformed, &trust(&key), NOW).is_err());
    }
}

#[test]
fn jws_header_and_required_claims_are_enforced() {
    let key = signing_key(21);
    let valid = claims();

    for (alg, typ, kid, expected) in [
        ("HS256", "JWT", KID, "alg must be EdDSA"),
        ("EdDSA", "JWS", KID, "typ must be JWT"),
        ("EdDSA", "JWT", "", "missing kid"),
    ] {
        let token = sign_compact(&valid, &key, alg, typ, kid);
        assert!(verify_error(&token, &key, NOW).contains(expected));
    }
    assert!(valid.encode(&key, "").is_err());

    let cases = vec![
        (
            RelayTokenClaims {
                iss: "other".into(),
                ..valid.clone()
            },
            "bad iss",
        ),
        (
            RelayTokenClaims {
                aud: "other".into(),
                ..valid.clone()
            },
            "bad aud",
        ),
        (
            RelayTokenClaims {
                sub: "not-a-uuid".into(),
                ..valid.clone()
            },
            "sub is not a uuid",
        ),
        (
            RelayTokenClaims {
                wg: "not+base64url".into(),
                ..valid.clone()
            },
            "base64",
        ),
        (
            RelayTokenClaims {
                wg: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7; 31]),
                ..valid.clone()
            },
            "wg must decode to 32 bytes",
        ),
        (
            RelayTokenClaims {
                jti: String::new(),
                ..valid.clone()
            },
            "missing jti",
        ),
    ];

    for (claims, expected) in cases {
        let token = sign_compact(&claims, &key, "EdDSA", "JWT", KID);
        assert!(
            verify_error(&token, &key, NOW).contains(expected),
            "expected {expected:?} for {claims:?}"
        );
        assert!(claims.encode(&key, KID).is_err());
    }

    let mut missing_jti = serde_json::to_value(&valid).expect("claims JSON");
    missing_jti
        .as_object_mut()
        .expect("claims object")
        .remove("jti");
    let token = sign_json(&missing_jti, &key, "EdDSA", "JWT", KID);
    assert!(verify_error(&token, &key, NOW).contains("claims:"));
}

#[test]
fn lifetime_and_clock_skew_boundaries_are_exact() {
    let key = signing_key(31);
    let valid = claims();
    let token = valid.encode(&key, KID).expect("mint token");

    assert!(RelayTokenClaims::verify(&token, &trust(&key), NOW - CLOCK_SKEW).is_ok());
    assert!(verify_error(&token, &key, NOW - CLOCK_SKEW - 1).contains("not yet valid"));
    assert!(RelayTokenClaims::verify(&token, &trust(&key), valid.exp).is_ok());
    assert!(
        verify_error(&token, &key, valid.exp + 1).contains("maximum age exceeded"),
        "clock skew must not extend the 60-second maximum age"
    );

    let minimum = RelayTokenClaims {
        exp: NOW + 1,
        ..valid.clone()
    };
    let minimum = minimum.encode(&key, KID).expect("one-second TTL");
    assert!(RelayTokenClaims::verify(&minimum, &trust(&key), NOW).is_ok());
    assert!(
        RelayTokenClaims::verify(&minimum, &trust(&key), NOW + CLOCK_SKEW).is_ok(),
        "expiry skew remains valid inside the maximum-age window"
    );
    assert!(
        verify_error(&minimum, &key, NOW + CLOCK_SKEW + 1).contains("expired"),
        "a token older than 60 seconds is rejected even within expiry skew"
    );

    let too_long = RelayTokenClaims {
        exp: NOW + MAX_TTL + 1,
        ..valid.clone()
    };
    assert!(too_long.encode(&key, KID).is_err());
    let too_long = sign_compact(&too_long, &key, "EdDSA", "JWT", KID);
    assert!(verify_error(&too_long, &key, NOW).contains("exp - iat"));

    let zero_ttl = RelayTokenClaims { exp: NOW, ..valid };
    assert!(zero_ttl.encode(&key, KID).is_err());
    let zero_ttl = sign_compact(&zero_ttl, &key, "EdDSA", "JWT", KID);
    assert!(verify_error(&zero_ttl, &key, NOW).contains("exp - iat"));
}

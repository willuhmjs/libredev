use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use libredev_mesh::resume::{
    RESUME_AUDIENCE, RESUME_ISSUER, RESUME_REFRESH_SECS, RESUME_TTL_SECS, ResumeTokenClaims,
    ResumeTokens,
};
use uuid::Uuid;

fn token_signer(secret: u8) -> ResumeTokens {
    ResumeTokens::new(SigningKey::from_bytes(&[secret; 32]), "resume-test")
}

fn sign_parts(
    header: &serde_json::Value,
    claims: &ResumeTokenClaims,
    signing_key: &SigningKey,
) -> String {
    let encode = |value: Vec<u8>| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value);
    let header = encode(serde_json::to_vec(header).expect("header json"));
    let payload = encode(serde_json::to_vec(claims).expect("claims json"));
    let input = format!("{header}.{payload}");
    let signature = signing_key.sign(input.as_bytes());
    format!("{input}.{}", encode(signature.to_bytes().to_vec()))
}

#[test]
fn resume_jwt_enforces_eddsa_kid_claims_expiry_and_subject() {
    let tokens = token_signer(7);
    let node_id = Uuid::new_v4();
    let now = 1_700_000_000;
    let issued = tokens.mint(node_id, now).expect("mint resume token");
    assert_eq!(issued.expires_at, now + RESUME_TTL_SECS);
    assert_eq!(issued.refresh_in, RESUME_REFRESH_SECS);

    let mut parts = issued.token.split('.');
    let header = parts.next().expect("header");
    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header)
        .expect("decode header");
    let header: serde_json::Value = serde_json::from_slice(&header).expect("header json");
    assert_eq!(header["alg"], "EdDSA");
    assert_eq!(header["typ"], "JWT");
    assert_eq!(header["kid"], "resume-test");

    let claims = tokens
        .verify_for(&issued.token, node_id, now)
        .expect("verify resume token");
    assert_eq!(claims.iss, RESUME_ISSUER);
    assert_eq!(claims.aud, RESUME_AUDIENCE);
    assert_eq!(claims.sub, node_id.to_string());
    assert_eq!(claims.iat, now);
    assert_eq!(claims.exp, now + RESUME_TTL_SECS);
    assert_ne!(claims.jti, "");

    let signing_key = SigningKey::from_bytes(&[7; 32]);
    let valid_header = serde_json::json!({
        "alg": "EdDSA",
        "typ": "JWT",
        "kid": "resume-test",
    });
    let mut wrong_alg = valid_header.clone();
    wrong_alg["alg"] = "none".into();
    let wrong_alg = sign_parts(&wrong_alg, &claims, &signing_key);
    assert!(
        tokens.verify(&wrong_alg, now).is_err(),
        "accepted a correctly signed token with the wrong algorithm"
    );
    let mut wrong_kid = valid_header.clone();
    wrong_kid["kid"] = "unknown".into();
    let wrong_kid = sign_parts(&wrong_kid, &claims, &signing_key);
    assert!(
        tokens.verify(&wrong_kid, now).is_err(),
        "accepted a correctly signed token with an unknown kid"
    );
    let mut wrong_typ = valid_header;
    wrong_typ["typ"] = "not-jwt".into();
    let wrong_typ = sign_parts(&wrong_typ, &claims, &signing_key);
    assert!(
        tokens.verify(&wrong_typ, now).is_err(),
        "accepted a correctly signed token with the wrong typ"
    );

    assert!(tokens.verify(&issued.token, now - 1).is_err());
    assert!(tokens.verify(&issued.token, now + RESUME_TTL_SECS).is_err());
    assert!(
        tokens
            .verify_for(&issued.token, Uuid::new_v4(), now)
            .is_err()
    );
    assert!(token_signer(8).verify(&issued.token, now).is_err());

    let mut parts = issued.token.split('.');
    let header = parts.next().expect("header");
    let payload = parts.next().expect("payload");
    let mut signature = parts.next().expect("signature").as_bytes().to_vec();
    signature[0] = if signature[0] == b'A' { b'B' } else { b'A' };
    let signature = String::from_utf8(signature).expect("base64 signature");
    let tampered = format!("{header}.{payload}.{signature}");
    assert!(tokens.verify(&tampered, now).is_err());

    let mut bad_claims = ResumeTokenClaims {
        iss: RESUME_ISSUER.into(),
        aud: "wrong-audience".into(),
        sub: node_id.to_string(),
        exp: now + RESUME_TTL_SECS,
        iat: now,
        jti: Uuid::new_v4().to_string(),
    };
    assert!(
        bad_claims
            .encode(&SigningKey::from_bytes(&[7; 32]), "resume-test")
            .is_err()
    );
    bad_claims.aud = RESUME_AUDIENCE.into();
    bad_claims.exp = now + RESUME_TTL_SECS + 1;
    assert!(
        bad_claims
            .encode(&SigningKey::from_bytes(&[7; 32]), "resume-test")
            .is_err()
    );
}

#[test]
fn resume_refresh_occurs_at_half_life() {
    let tokens = token_signer(9);
    let node_id = Uuid::new_v4();
    let now = 1_800_000_000;
    let issued = tokens.mint(node_id, now).expect("mint resume token");

    let before = tokens
        .refresh(&issued.token, node_id, now + RESUME_REFRESH_SECS - 1)
        .expect("refresh before half-life");
    assert_eq!(before.token, issued.token);
    assert_eq!(before.refresh_in, 1);

    let half_life = now + RESUME_REFRESH_SECS;
    let refreshed = tokens
        .refresh(&issued.token, node_id, half_life)
        .expect("refresh at half-life");
    assert_ne!(refreshed.token, issued.token);
    assert_eq!(refreshed.expires_at, half_life + RESUME_TTL_SECS);
    assert_eq!(refreshed.refresh_in, RESUME_REFRESH_SECS);
    assert!(
        tokens
            .verify_for(&refreshed.token, node_id, half_life)
            .is_ok()
    );
}

//! Spec 18 §6 item 10 gate: cryptographic key material and token secrets
//! must never appear in `Debug` output, and the canonical plaintext form
//! of a token must remain available only through `Display`/explicit
//! accessors (the one-time rendering path).

use libredev_crypto::{
    envelope::Keyring,
    ring::{FEATURE_TOKEN_HASH, FIRST_SEQUENCE, KeyEntry, KeyRing},
    token::{Token, TokenType},
};

/// The secret component of the canonical rendering. The base64url secret
/// may itself contain `_`, so strip by known prefix instead of splitting.
fn secret_of(token: &Token) -> String {
    let prefix = format!("ldv_{}_{}_", token.kind(), token.id());
    token
        .to_string()
        .strip_prefix(&prefix)
        .expect("canonical rendering starts with the kind and id")
        .to_owned()
}

#[test]
fn token_debug_redacts_the_secret_display_is_the_canonical_rendering() {
    let token = Token::mint(TokenType::ApiSession).expect("mint");
    let rendered = token.to_string();
    assert!(
        rendered.starts_with("ldv_at_"),
        "wire form drifted: {rendered}"
    );
    assert_eq!(rendered, token.to_string(), "rendering must be stable");

    let secret = secret_of(&token);
    assert_ne!(secret, "");

    let debug = format!("{token:?}");
    assert!(
        !debug.contains(&secret),
        "Token Debug leaks the secret: {debug}"
    );
    assert!(
        debug.contains("[REDACTED]"),
        "redaction marker gone: {debug}"
    );
    // The lookup id is public by design and must stay visible for logs.
    assert!(
        debug.contains(token.id()),
        "id should remain visible: {debug}"
    );
}

#[test]
fn token_roundtrips_only_canonical_renderings() {
    let token = Token::mint(TokenType::Personal).expect("mint");
    let reparsed = Token::parse(&token.to_string()).expect("canonical parse");
    assert!(token.validate(&reparsed));
    // Debug on the reparsed copy must be just as safe.
    let debug = format!("{reparsed:?}");
    let secret = secret_of(&token);
    assert!(!debug.contains(&secret), "reparsed Debug leaks: {debug}");
}

#[test]
fn key_entry_debug_redacts_key_material() {
    let entry = KeyEntry::new(FEATURE_TOKEN_HASH, FIRST_SEQUENCE, [9u8; 32]);
    let debug = format!("{entry:?}");
    assert!(
        debug.contains("<redacted>"),
        "redaction marker gone: {debug}"
    );
    assert!(
        !debug.contains("9, 9, 9"),
        "KeyEntry Debug dumps raw bytes: {debug}"
    );
}

#[test]
fn key_ring_debug_shows_metadata_only() {
    let ring = KeyRing::new([
        KeyEntry::new(FEATURE_TOKEN_HASH, FIRST_SEQUENCE, [9u8; 32]),
        KeyEntry::new("envelope", 2, [42u8; 32]),
    ])
    .expect("distinct slots");
    let debug = format!("{ring:?}");
    assert!(
        !debug.contains("9, 9, 9") && !debug.contains("42, 42, 42"),
        "KeyRing Debug dumps raw bytes: {debug}"
    );
    // Metadata needed for ops triage (features and sequences) stays.
    assert!(
        debug.contains("token_hash") && debug.contains("envelope"),
        "{debug}"
    );
}

#[test]
fn envelope_keyring_debug_never_shows_root_keys() {
    let keyring = Keyring::new(3, [5u8; 32]);
    let debug = format!("{keyring:?}");
    assert!(
        !debug.contains("5, 5, 5"),
        "Keyring Debug dumps raw key bytes: {debug}"
    );
    assert!(
        debug.contains("active_version"),
        "ops metadata lost: {debug}"
    );
}

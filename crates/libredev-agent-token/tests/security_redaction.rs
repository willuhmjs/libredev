//! Spec 18 §6 item 10 gate at the agent-token crate boundary: the agent
//! token's plaintext must be reachable only through the explicit
//! `as_str`/`Display` one-time rendering path, never through `Debug`.

use libredev_agent_token::AgentToken;

#[test]
fn debug_redacts_the_secret_and_keeps_the_public_id() {
    let token = AgentToken::generate().expect("generate");
    let plaintext = token.as_str();
    assert!(
        plaintext.starts_with("ldv_ag_"),
        "wire form drifted: {plaintext}"
    );

    let debug = format!("{token:?}");
    // The base64url secret can contain `_`; strip by the known prefix.
    let secret = plaintext
        .strip_prefix(&format!("ldv_ag_{}_", token.id()))
        .expect("canonical rendering")
        .to_owned();
    assert!(
        !debug.contains(&secret) && !debug.contains(&plaintext),
        "AgentToken Debug leaks the token: {debug}"
    );
    assert!(
        debug.contains("[REDACTED]"),
        "redaction marker gone: {debug}"
    );
    assert!(
        debug.contains(token.id()),
        "public id should stay visible: {debug}"
    );
}

#[test]
fn display_is_the_canonical_plaintext_rendering() {
    let token = AgentToken::generate().expect("generate");
    // Display and as_str agree: both are the deliberate one-time
    // delivery path for provisioning output.
    assert_eq!(token.as_str(), token.to_string());
    let reparsed = token.to_string().parse::<AgentToken>().expect("round-trip");
    assert_eq!(token.id(), reparsed.id());
    assert_eq!(token.as_str(), reparsed.as_str());
}

#[test]
fn parse_rejects_foreign_token_types_and_mangled_forms() {
    let token = AgentToken::generate().expect("generate");
    let plaintext = token.as_str();

    // A token that is byte-canonical but of the wrong type is rejected.
    let foreign = plaintext.replacen("ldv_ag_", "ldv_at_", 1);
    assert!(AgentToken::parse(&foreign).is_err(), "wrong type accepted");

    // Case flips and truncation are rejected, so a partial copy-paste
    // can never authenticate.
    assert!(AgentToken::parse(&plaintext.to_uppercase()).is_err());
    assert!(AgentToken::parse(&plaintext[..plaintext.len() - 1]).is_err());
    assert!(AgentToken::parse("").is_err());
}

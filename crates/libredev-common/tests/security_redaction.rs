//! Spec 18 §6 item 10/13 gate for the shared redaction primitives.
//!
//! [`scrub_tokens`] and [`SecretString`] are the crate's public
//! anti-leak API. Spec 18 item 13 additionally requires that error text
//! reaching the wire be scrubbed; the wire-path characterization lives
//! in `libredev-server/tests/security_redaction.rs` (finding F-RED-1).
//! These tests pin the primitives that fix must build on.

use libredev_common::{Envelope, Error, redact::SecretString, redact::scrub_tokens};

const SECRET: &str = "A1B2c3D4e5F6g7H8i9J0kLmNoPqRsTuVwXyZabcde12";

fn token(kind: &str) -> String {
    format!("ldv_{kind}_0123456789ab_{SECRET}")
}

#[test]
fn scrub_tokens_redacts_full_shape_but_keeps_the_kind() {
    let input = format!("Bearer {} failed upstream", token("at"));
    let scrubbed = scrub_tokens(&input);
    assert!(
        !scrubbed.contains(SECRET) && !scrubbed.contains("0123456789ab"),
        "secret survived scrubbing: {scrubbed}"
    );
    assert!(
        scrubbed.contains("ldv_at_[redacted]"),
        "kind segment must survive for support triage: {scrubbed}"
    );
    assert!(
        scrubbed.starts_with("Bearer "),
        "prefix text mangled: {scrubbed}"
    );
    assert!(
        scrubbed.ends_with(" failed upstream"),
        "tail mangled: {scrubbed}"
    );
}

#[test]
fn scrub_tokens_handles_every_adjacency_shape() {
    // Multiple tokens, delimiter-bounded tokens, and a bare prefix.
    let input = format!(
        r#"{{"a":"{}",'b':"{}", "bare": "ldv_", "clean": "ok"}}"#,
        token("pat"),
        token("ag"),
    );
    let scrubbed = scrub_tokens(&input);
    assert!(!scrubbed.contains(SECRET), "leak: {scrubbed}");
    assert!(scrubbed.contains("ldv_pat_[redacted]"), "pat: {scrubbed}");
    assert!(scrubbed.contains("ldv_ag_[redacted]"), "ag: {scrubbed}");
    assert!(
        scrubbed.contains("\"bare\": \"[redacted]\""),
        "bare prefix must scrub to the marker: {scrubbed}"
    );
    assert!(
        scrubbed.contains("\"clean\": \"ok\""),
        "text lost: {scrubbed}"
    );
}

#[test]
fn scrub_tokens_is_idempotent_and_safe_on_plain_text() {
    let plain = "no tokens here, only prose";
    assert_eq!(plain, scrub_tokens(plain), "plain text mangled");
    assert_eq!("", scrub_tokens(""));
    let mixed = format!("{} trailing ldv_ tail", token("at"));
    let once = scrub_tokens(&mixed);
    assert_eq!(once, scrub_tokens(&once), "scrubbing must be idempotent");
}

#[test]
fn secret_string_never_renders_plaintext() {
    let secret = SecretString::new(token("at"));
    assert_eq!("***", secret.to_string());
    assert_eq!("SecretString(\"***\")", format!("{secret:?}"));
    assert!(!format!("{:?}", vec![secret.clone()]).contains(SECRET));
    assert_eq!(token("at"), secret.expose_secret());
}

/// Spec 17 §2.5: an `ldv_` token embedded in an error detail is scrubbed
/// before the envelope leaves `from_error`, so it never reaches the client.
/// (Landed with finding F-RED-1.)
#[test]
fn envelope_detail_is_scrubbed_at_the_common_layer() {
    let err = Error::internal_detail("dial failed", format!("token {} rejected", token("ot")));
    let envelope = Envelope::from_error(&err, "req-common-control");
    let detail = envelope.detail.expect("detail preserved");
    assert!(
        !detail.contains(&token("ot")) && !detail.contains(SECRET),
        "envelope detail leaked a token: {detail}"
    );
    assert!(
        detail.contains("[redacted]"),
        "detail not scrubbed: {detail}"
    );
}

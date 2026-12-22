//! TOTP (RFC 6238) enrollment material and verification.
//!
//! Spec 10 pins the parameters: SHA-1, six digits, 30-second step, and a
//! plus/minus one step verification window. `totp-rs` is used for the secret
//! generation, the `otpauth://` URI, and the windowed code check; the
//! parameters are assembled in one place here so they cannot drift.
//!
//! Seeds are stored as base32 strings behind [`crate::mfa::SecretBox`];
//! production must seal them with the `totp_seed` envelope key (spec 18
//! section 4, handoff in [`crate::mfa`]).

use totp_rs::{Algorithm, Builder, Secret, Totp};

/// Step size in seconds (spec 10).
pub const TOTP_PERIOD_SECS: u64 = 30;
/// Verification window in steps on either side of now (spec 10: plus/minus 1).
pub const TOTP_SKEW_STEPS: u16 = 1;
/// Digits in an accepted code (spec 10).
pub const TOTP_DIGITS: u8 = 6;

/// Generates a fresh 160-bit seed, base32-encoded without padding, for the
/// enrollment QR code and manual entry.
#[must_use]
pub fn generate_secret() -> String {
    // totp-rs generates 20 bytes (the RFC 6238 SHA-1 recommendation).
    Secret::generate().to_base32()
}

/// Builds the `otpauth://totp/{issuer}:{account}?secret=...` URI shown at
/// enrollment time (spec 10: enrollment returns a URI/QR for the app).
///
/// # Errors
///
/// Returns [`Error::validation`] if the seed is not valid base32, and
/// [`Error::internal`] if the labels cannot be encoded into a URI.
///
/// [`Error::validation`]: libredev_common::Error::validation
/// [`Error::internal`]: libredev_common::Error::internal
pub fn otpauth_url(
    secret_b32: &str,
    issuer: &str,
    account: &str,
) -> Result<String, libredev_common::Error> {
    let secret = Secret::try_from_base32(secret_b32).map_err(|e| {
        libredev_common::Error::validation(format!("invalid authenticator secret: {e}"))
    })?;
    let totp = build(secret, Some(issuer), Some(account))?;
    totp.to_url()
        .map_err(|e| libredev_common::Error::internal(format!("otpauth url: {e}")))
}

/// Verifies a six-digit code against `secret_b32` at unix time `now_unix`,
/// accepting the current step and [`TOTP_SKEW_STEPS`] steps either side.
///
/// The submitted code is normalized (trim, exactly six ASCII digits) before
/// comparison; anything else fails closed. The library's windowed check
/// scans `origin ± skew` steps, matching the spec window exactly.
///
/// # Errors
///
/// Returns [`Error::internal`] only when the stored seed is unreadable,
/// which callers treat as a server-side integrity problem, not user error.
///
/// [`Error::internal`]: libredev_common::Error::internal
pub fn verify_code(
    secret_b32: &str,
    code: &str,
    now_unix: i64,
) -> Result<bool, libredev_common::Error> {
    let Some(submitted) = normalize_code(code) else {
        return Ok(false);
    };
    let totp = build_secret(secret_b32, None, None)?;
    // Fail closed on a pre-epoch clock as well as on bad input.
    let Ok(now_unix) = u64::try_from(now_unix) else {
        return Ok(false);
    };
    Ok(totp.check(&submitted, now_unix).is_some())
}

/// Derives the code for `secret_b32` at unix time `now_unix` (test helper
/// for enrollment round-trips).
///
/// # Errors
///
/// Returns [`Error::internal`] when the seed is unreadable.
///
/// [`Error::internal`]: libredev_common::Error::internal
pub fn code_at(secret_b32: &str, now_unix: u64) -> Result<String, libredev_common::Error> {
    let totp = build_secret(secret_b32, None, None)?;
    Ok(totp.generate(now_unix).to_string())
}

/// Trims and requires exactly six ASCII digits; returns the normalized code.
#[must_use]
pub fn normalize_code(code: &str) -> Option<String> {
    let trimmed = code.trim();
    if trimmed.len() != usize::from(TOTP_DIGITS) || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn build_secret(
    secret_b32: &str,
    issuer: Option<&str>,
    account: Option<&str>,
) -> Result<Totp, libredev_common::Error> {
    let secret = Secret::try_from_base32(secret_b32).map_err(|_| {
        libredev_common::Error::internal("Stored authenticator secret is unreadable.")
    })?;
    build(secret, issuer, account)
}

fn build(
    secret: Secret,
    issuer: Option<&str>,
    account: Option<&str>,
) -> Result<Totp, libredev_common::Error> {
    let mut builder = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(TOTP_DIGITS)
        .with_step_duration(TOTP_PERIOD_SECS)
        .with_skew(TOTP_SKEW_STEPS)
        .with_secret(secret);
    if let Some(issuer) = issuer {
        builder = builder.with_issuer(Some(issuer.to_owned()));
    }
    if let Some(account) = account {
        builder = builder.with_account_name(account.to_owned());
    }
    builder
        .build()
        .map_err(|e| libredev_common::Error::internal(format!("totp build: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_secrets_round_trip_as_base32() {
        let secret = generate_secret();
        assert!(Secret::try_from_base32(&secret).is_ok());
        assert_ne!(secret, generate_secret());
    }

    #[test]
    fn code_normalization_is_strict() {
        assert_eq!(normalize_code(" 123456 ").as_deref(), Some("123456"));
        assert_eq!(normalize_code("12345"), None);
        assert_eq!(normalize_code("1234567"), None);
        assert_eq!(normalize_code("12345x"), None);
        assert_eq!(normalize_code(""), None);
    }

    #[test]
    fn otpauth_url_carries_secret_and_labels() {
        let secret = generate_secret();
        let url = otpauth_url(&secret, "libredev", "ada@example.com").unwrap();
        // Labels are percent-encoded by the library.
        assert!(url.starts_with("otpauth://totp/libredev:ada%40example.com"));
        assert!(url.contains(&format!("secret={secret}")));
        assert!(url.contains("issuer=libredev"));
    }

    #[test]
    fn verify_accepts_current_code_and_rejects_wrong_digits() {
        let secret = generate_secret();
        let now = 1_700_000_000i64;
        let current = code_at(&secret, u64::try_from(now).unwrap()).unwrap();
        assert!(current.len() == 6 && current.bytes().all(|b| b.is_ascii_digit()));
        assert!(verify_code(&secret, &current, now).unwrap());
        let wrong = if current == "000000" {
            "000001"
        } else {
            "000000"
        };
        assert!(!verify_code(&secret, wrong, now).unwrap());
        // Surrounding whitespace is tolerated (paste from an app), but
        // anything that is not six digits after trimming fails closed.
        assert!(verify_code(&secret, &format!(" {current} "), now).unwrap());
        assert!(!verify_code(&secret, &format!("{current}9"), now).unwrap());
    }

    #[test]
    fn verify_window_covers_adjacent_steps_only() {
        let secret = generate_secret();
        let now = 1_700_000_015i64;
        let now_u64 = u64::try_from(now).unwrap();
        // One period ahead is inside the ±1 window.
        let ahead = code_at(&secret, now_u64 + 30).unwrap();
        assert!(verify_code(&secret, &ahead, now).unwrap());
        // Two periods ahead is outside it.
        let far = code_at(&secret, now_u64 + 60).unwrap();
        assert!(!verify_code(&secret, &far, now).unwrap());
    }

    #[test]
    fn unreadable_secret_is_a_server_error() {
        assert!(verify_code("not base32 !!", "123456", 1_700_000_000).is_err());
    }
}

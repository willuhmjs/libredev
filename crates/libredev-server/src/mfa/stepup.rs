//! Step-up proof checking and the `428 Precondition Required` and `410 Gone`
//! responses the passkey routes speak.
//!
//! Spec 10: "Registering a passkey (or any second factor) requires a fresh
//! first factor in the same session: a password or TOTP authentication, or
//! an OIDC login, at most 10 minutes old, per the session `amr`. Otherwise
//! the API answers `428 Precondition Required` with a step-up challenge."
//!
//! `libredev-common::Error` carries a closed code taxonomy with no 428 or
//! 410 yet, so these two responses are built here as envelope-shaped JSON
//! ([`crate::authn`]'s request-id middleware does not rewrite them; that is
//! acceptable until `Code::PreconditionRequired` and `Code::Gone` land in
//! the shared taxonomy, tracked in the module handoffs).

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use serde_json::json;

use crate::authn::store::{Amr, AuthMethod, TokenRecord};

/// Why the caller was asked to reprove the first factor. Rendered into the
/// challenge so clients can show the right prompt.
#[derive(Debug, Clone, Copy)]
pub enum StepUpReason {
    /// Beginning a passkey registration.
    PasskeyEnrollment,
    /// Beginning a second-factor (TOTP) enrollment.
    FactorEnrollment,
    /// Removing a factor.
    FactorRemoval,
}

impl StepUpReason {
    /// The stable machine-readable reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PasskeyEnrollment => "passkey_enrollment",
            Self::FactorEnrollment => "factor_enrollment",
            Self::FactorRemoval => "factor_removal",
        }
    }

    /// User-facing prose for the challenge message.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::PasskeyEnrollment => {
                "Re-authenticate to register a passkey; your last sign-in is too old."
            }
            Self::FactorEnrollment => {
                "Re-authenticate to enroll an authenticator; your last sign-in is too old."
            }
            Self::FactorRemoval => {
                "Re-authenticate to remove this factor; your last sign-in is too old."
            }
        }
    }
}

/// The 428 body's `challenge` object: what the client must present and how
/// fresh it must be.
#[derive(Debug, Serialize)]
pub struct StepUpChallenge {
    /// Why the proof is demanded.
    pub reason: &'static str,
    /// Accepted proof kinds the caller can satisfy next.
    pub methods: Vec<String>,
    /// Maximum age of the proof in seconds (spec 10: 600).
    pub max_age_secs: i64,
}

/// Builds the `428 Precondition Required` response carrying the challenge.
///
/// `methods` lists the proofs this deployment can accept (`password`,
/// `totp`, `oidc`, `passkey`); the client replays the original request with
/// a fresh first factor.
#[must_use]
pub fn step_up_response(reason: StepUpReason, methods: &[&str], max_age_secs: i64) -> Response {
    let challenge = StepUpChallenge {
        reason: reason.as_str(),
        methods: methods.iter().map(|method| (*method).to_owned()).collect(),
        max_age_secs,
    };
    let body = json!({
        "message": reason.message(),
        "code": "PRECONDITION_REQUIRED",
        "request_id": "",
        "challenge": challenge,
    });
    (StatusCode::PRECONDITION_REQUIRED, Json(body)).into_response()
}

/// Builds the `410 Gone` response for an unknown, expired, or already
/// consumed WebAuthn ceremony id (spec 10: challenges are single-use).
#[must_use]
pub fn gone_response() -> Response {
    let body = json!({
        "message": "This verification step has expired or was already used; begin again.",
        "code": "CEREMONY_EXPIRED",
        "request_id": "",
    });
    (StatusCode::GONE, Json(body)).into_response()
}

/// Why a session does not carry a fresh first-factor proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUpMissing {
    /// The session predates the [`super::STEP_UP_WINDOW_SECS`] window.
    TooOld,
    /// No password, TOTP, WebAuthn, or OIDC element is recorded on the
    /// session.
    NoPrimary,
}

/// Pure step-up gate over a session token (spec 10, "Step-up").
///
/// Fresh means the session was created no more than `window` ago (a
/// negative age, i.e. a future-dated session, also fails). The proof is the
/// `pwd`, `otp`, or `webauthn` element on the session `amr`; a session whose
/// `auth_method` is `oidc` counts on its own because the identity provider
/// asserted the user (spec 10 treats "OIDC login at most 10 minutes old" as
/// a valid step-up).
///
/// # Errors
///
/// [`StepUpMissing::TooOld`] when the session is older than `window` (or
/// dated in the future), [`StepUpMissing::NoPrimary`] when its `amr`
/// carries no fresh primary proof.
pub fn fresh_primary_proof(
    token: &TokenRecord,
    now: DateTime<Utc>,
    window: Duration,
) -> Result<(), StepUpMissing> {
    let age = now.signed_duration_since(token.created_at);
    if age < Duration::zero() || age > window {
        return Err(StepUpMissing::TooOld);
    }
    let amr = token.amr;
    let proved = amr.contains(Amr::PWD)
        || amr.contains(Amr::OTP)
        || amr.contains(Amr::WEBAUTHN)
        || token.auth_method == AuthMethod::Oidc;
    if proved {
        Ok(())
    } else {
        Err(StepUpMissing::NoPrimary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authn::store::TokenKind;
    use crate::mfa::step_up_window;
    use uuid::Uuid;

    fn fixed_now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_766_150_400, 0).expect("fixed timestamp")
    }

    fn at(seconds_ago: i64, now: DateTime<Utc>) -> DateTime<Utc> {
        now - Duration::seconds(seconds_ago)
    }

    fn token(amr: Amr, method: AuthMethod, created: DateTime<Utc>) -> TokenRecord {
        TokenRecord {
            id: "tok".to_owned(),
            user_id: Uuid::nil(),
            kind: TokenKind::Session,
            hashed_secret: String::new(),
            scopes: vec!["libredev:all".to_owned()],
            name: "session".to_owned(),
            created_at: created,
            lifetime_secs: 3600,
            last_used_at: None,
            last_used_ip: None,
            expires_at: created + Duration::hours(1),
            absolute_expires_at: None,
            auth_method: method,
            amr,
            revoked_at: None,
            csrf_token: None,
            pending_mfa: false,
        }
    }

    #[test]
    fn fresh_password_and_otp_proofs_pass() {
        let now = fixed_now();
        for amr in [Amr::PWD, Amr::OTP, Amr::WEBAUTHN, Amr::PWD.union(Amr::OTP)] {
            let session = token(amr, AuthMethod::Password, at(599, now));
            assert_eq!(fresh_primary_proof(&session, now, step_up_window()), Ok(()));
        }
    }

    #[test]
    fn stale_proof_is_too_old() {
        let now = fixed_now();
        let session = token(Amr::PWD, AuthMethod::Password, at(601, now));
        assert_eq!(
            fresh_primary_proof(&session, now, step_up_window()),
            Err(StepUpMissing::TooOld)
        );
    }

    #[test]
    fn future_dated_sessions_are_refused() {
        let now = fixed_now();
        let session = token(Amr::PWD, AuthMethod::Password, at(-60, now));
        assert_eq!(
            fresh_primary_proof(&session, now, step_up_window()),
            Err(StepUpMissing::TooOld)
        );
    }

    #[test]
    fn token_only_sessions_have_no_primary() {
        let now = fixed_now();
        let pat = token(Amr::empty(), AuthMethod::Token, at(1, now));
        assert_eq!(
            fresh_primary_proof(&pat, now, step_up_window()),
            Err(StepUpMissing::NoPrimary)
        );
    }

    #[test]
    fn oidc_sessions_count_as_fresh_proof() {
        let now = fixed_now();
        let session = token(Amr::empty(), AuthMethod::Oidc, at(300, now));
        assert_eq!(fresh_primary_proof(&session, now, step_up_window()), Ok(()));
        // Stale OIDC is still refused.
        let stale = token(Amr::empty(), AuthMethod::Oidc, at(700, now));
        assert_eq!(
            fresh_primary_proof(&stale, now, step_up_window()),
            Err(StepUpMissing::TooOld)
        );
    }

    #[test]
    fn step_up_response_carries_the_challenge() {
        let response = step_up_response(
            StepUpReason::PasskeyEnrollment,
            &["password", "totp", "oidc"],
            600,
        );
        assert_eq!(response.status(), StatusCode::PRECONDITION_REQUIRED);
    }
}

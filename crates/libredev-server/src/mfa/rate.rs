//! Second-factor attempt budgets for the MFA verify surface (spec 10).
//!
//! Spec 10's rate-limit table pins the auth classes (login, password, OTP,
//! passkey begin/finish) at 10 attempts per minute per caller on fixed
//! one-minute in-process windows, and explicitly rejects persistent account
//! lockout as a `DoS` vector. The passkey ceremonies already ride
//! [`crate::mfa::MfaService::check_ceremony`]; this budget covers the
//! code-guessing surface, `POST /auth/mfa/verify`, for both code shapes:
//! six-digit TOTP confirmations and single-use recovery-code consumptions
//! draw on one shared per-account and per-IP budget, so neither shape can
//! double the guess rate. One exhausted dimension answers 429 with
//! `Retry-After`; the window self-clears (there is no state to unlock).
//!
//! Wiring note for the owning lane: this file is declared from
//! [`crate::mfa::handlers`] with `#[path]` because `mfa/mod.rs` is owned by
//! another lane. Replace that block with `pub mod rate;` in `mfa/mod.rs`
//! and change the import in `handlers.rs` to `use super::rate::...`; the
//! module itself needs no edits.

use std::{net::IpAddr, time::Duration};

use uuid::Uuid;

use crate::{ApiError, middleware::RateLimiter};

/// Spec 10: the OTP/verify auth class answers 10/min per caller.
pub(crate) const VERIFY_ATTEMPTS_PER_MINUTE: u32 = 10;

/// Shared second-factor attempt budget for the MFA verify surface. One
/// instance rides each [`crate::mfa::handlers::mfa_router`] mount, so the
/// windows are process-local exactly like the other in-process auth
/// limiters ([`crate::authn::service::AuthService`] and the global
/// [`RateLimiter`]).
#[derive(Clone)]
pub(crate) struct MfaAttemptBudgets {
    verify: RateLimiter,
}

impl Default for MfaAttemptBudgets {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for MfaAttemptBudgets {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MfaAttemptBudgets")
    }
}

impl MfaAttemptBudgets {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            verify: RateLimiter::per_minute(VERIFY_ATTEMPTS_PER_MINUTE),
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_verify_limit(limit: u32) -> Self {
        Self {
            verify: RateLimiter::per_minute(limit),
        }
    }

    /// Charge one second-factor verification attempt made by `user_id` from
    /// `client_ip`. Both dimensions share one budget table under distinct
    /// keys, so a distributed guesser cannot refresh the account budget by
    /// rotating source addresses, and one address spraying accounts cannot
    /// exceed the per-caller rate. The account unit is consumed even when
    /// the IP budget refuses, which is the conservative ordering (attempts
    /// never pass uncounted).
    ///
    /// # Errors
    ///
    /// `RATE_LIMITED` (429, `Retry-After`) once the account or the caller IP
    /// has spent [`VERIFY_ATTEMPTS_PER_MINUTE`] attempts in the current
    /// fixed one-minute window.
    pub(crate) fn charge_verify(&self, user_id: Uuid, client_ip: IpAddr) -> Result<(), ApiError> {
        for key in [
            &format!("verify:account:{user_id}"),
            &format!("verify:ip:{client_ip}"),
        ] {
            self.verify.check(key).map_err(too_many_attempts)?;
        }
        Ok(())
    }
}

fn too_many_attempts(retry_after: Duration) -> ApiError {
    ApiError::from(libredev_common::Error::rate_limited(
        "Too many verification attempts.",
        Some(retry_after),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP_A: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 1));
    const IP_B: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 2));

    #[test]
    fn an_exhausted_account_is_blocked_behind_every_source_address() {
        let budgets = MfaAttemptBudgets::with_verify_limit(3);
        let user = Uuid::now_v7();
        for _ in 0..3 {
            budgets.charge_verify(user, IP_A).expect("within budget");
        }
        let error = budgets
            .charge_verify(user, IP_B)
            .expect_err("account budget is spent regardless of source");
        let response = axum::response::IntoResponse::into_response(error);
        assert_eq!(response.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn an_exhausted_address_stops_fresh_accounts_on_that_address() {
        let budgets = MfaAttemptBudgets::with_verify_limit(3);
        for _ in 0..3 {
            budgets
                .charge_verify(Uuid::now_v7(), IP_A)
                .expect("within budget");
        }
        budgets
            .charge_verify(Uuid::now_v7(), IP_A)
            .expect_err("address budget is spent");
        budgets
            .charge_verify(Uuid::now_v7(), IP_B)
            .expect("other callers keep their own budget");
    }
}

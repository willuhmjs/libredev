//! Cookie attributes for browser credentials.

pub use crate::middleware::csrf::PENDING_MFA_COOKIE;
use crate::middleware::csrf::{CSRF_COOKIE, SESSION_COOKIE};

pub const SESSION_COOKIE_MAX_AGE: i64 = 365 * 24 * 3600;

fn cookie(name: &str, value: &str, max_age: i64, http_only: bool) -> String {
    format!(
        "{name}={value}; Path=/; Max-Age={max_age}; Secure; SameSite=Lax{}",
        if http_only { "; HttpOnly" } else { "" }
    )
}

#[must_use]
pub fn session_cookie(value: &str) -> String {
    cookie(SESSION_COOKIE, value, SESSION_COOKIE_MAX_AGE, true)
}

#[must_use]
pub fn clear_session_cookie() -> String {
    cookie(SESSION_COOKIE, "", 0, true)
}

#[must_use]
pub fn csrf_cookie(value: &str) -> String {
    csrf_cookie_with_ttl(value, SESSION_COOKIE_MAX_AGE)
}

/// CSRF proof bound to a short-lived credential (the pending-MFA window).
#[must_use]
pub fn csrf_cookie_with_ttl(value: &str, max_age: i64) -> String {
    cookie(CSRF_COOKIE, value, max_age, false)
}

#[must_use]
pub fn clear_csrf_cookie() -> String {
    cookie(CSRF_COOKIE, "", 0, false)
}

#[must_use]
pub fn mfa_cookie(value: &str, ttl_secs: i64) -> String {
    cookie(PENDING_MFA_COOKIE, value, ttl_secs, true)
}

#[must_use]
pub fn clear_mfa_cookie() -> String {
    cookie(PENDING_MFA_COOKIE, "", 0, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_cookie_attributes_are_not_downgradable() {
        let session = session_cookie("ldv_at_id_secret");
        assert!(session.starts_with("__Host-libredev_session_token="));
        for attribute in [
            "Path=/",
            "Secure",
            "SameSite=Lax",
            "HttpOnly",
            "Max-Age=31536000",
        ] {
            assert!(session.contains(attribute));
        }
        assert!(!session.contains("Domain="));
        let csrf = csrf_cookie("proof");
        assert!(csrf.starts_with("libredev_csrf=proof"));
        assert!(csrf.contains("Secure"));
        assert!(!csrf.contains("HttpOnly"));
        assert!(clear_session_cookie().contains("Max-Age=0"));
        assert!(mfa_cookie("pending", 300).starts_with("__Host-libredev_mfa="));
    }
}

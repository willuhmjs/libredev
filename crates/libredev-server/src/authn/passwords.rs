//! Argon2id password hashing, entropy policy, and the gated legacy verifier.
//!
//! Passwords use `m = 64 MiB, t = 3, p = 1`, a 16-byte salt, a 32-byte tag,
//! and PHC encoding. Empty stored hashes take a simulated-hash path. The
//! policy floor is 52 entropy bits and the maximum length is 64 bytes.
//!
//! The PBKDF2-SHA256 verifier is isolated behind a runtime gate for legacy
//! imports. It never joins the main login path; imported accounts rotate to
//! argon2id after a successful legacy verification.

use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher as PhcPasswordHasher, PasswordVerifier,
    Version,
};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::authn::tokens::rand_bytes;

/// Maximum accepted password length (spec 10 reference policy).
pub const MAX_PASSWORD_LEN: usize = 64;
/// Default entropy floor on the `go-password-validator` scale.
pub const DEFAULT_ENTROPY_FLOOR: f64 = 52.0;

/// Argon2id parameter set. Production default is spec-18-pinned; tests dial
/// `m_cost` down explicitly through [`Argon2Params::test_default`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub m_kib: u32,
    /// Time cost (iterations).
    pub t: u32,
    /// Parallelism.
    pub p: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            m_kib: 65_536,
            t: 3,
            p: 1,
        }
    }
}

impl Argon2Params {
    /// Cheap-but-real parameters for unit and integration tests only.
    /// Server assembly must use [`Argon2Params::default`] (spec 18 section 6
    /// item 2); these values must never reach a production call site.
    #[must_use]
    pub const fn test_default() -> Self {
        Self {
            m_kib: 8_192,
            t: 1,
            p: 1,
        }
    }

    fn build(&self) -> Result<Argon2<'static>, String> {
        let params = Params::new(self.m_kib, self.t, self.p, Some(32))
            .map_err(|e| format!("invalid argon2 parameters: {e}"))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

/// The main-path password hasher. Stateless apart from pinned parameters.
#[derive(Clone)]
pub struct PasswordHasher {
    params: Argon2Params,
    /// One fixed dummy hash used for the simulated comparison against empty
    /// stored hashes (SSO accounts): full cost, never matches.
    simulated: std::sync::OnceLock<String>,
}

impl std::fmt::Debug for PasswordHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordHasher")
            .field("params", &self.params)
            .field("simulated_initialized", &self.simulated.get().is_some())
            .finish()
    }
}

impl PasswordHasher {
    #[must_use]
    pub fn new(params: Argon2Params) -> Self {
        Self {
            params,
            simulated: std::sync::OnceLock::new(),
        }
    }

    /// Hash a password to a PHC string with a fresh 16-byte `OsRNG` salt.
    ///
    /// # Errors
    ///
    /// Returns a descriptive string if the OS CSPRNG or argon2 fails.
    pub fn hash(&self, password: &str) -> Result<String, String> {
        let mut salt_bytes = [0u8; 16];
        rand_bytes(&mut salt_bytes).map_err(|e| e.to_string())?;
        let phc = self
            .params
            .build()?
            .hash_password_with_salt(password.as_bytes(), &salt_bytes)
            .map_err(|e| e.to_string())?;
        Ok(phc.to_string())
    }

    /// Verify a candidate password against a stored PHC string. Empty or
    /// foreign-scheme stored values compare against the simulated hash: full
    /// argon2 cost, uniform `false` (spec 18 item 2).
    #[must_use]
    pub fn verify(&self, password: &str, stored: &str) -> bool {
        if let Ok(parsed) = PasswordHash::new(stored) {
            return self
                .params
                .build()
                .is_ok_and(|ctx| ctx.verify_password(password.as_bytes(), &parsed).is_ok());
        }
        let dummy = self.simulated.get_or_init(|| {
            let mut bytes = [0u8; 24];
            // A CSPRNG failure here must not fail the request; the dummy
            // stays fixed-cost either way.
            let _ignored = rand_bytes(&mut bytes);
            self.hash(&hex::encode(bytes)).unwrap_or_default()
        });
        if let Ok(parsed) = PasswordHash::new(dummy) {
            let _ignored = self
                .params
                .build()
                .map(|ctx| ctx.verify_password(password.as_bytes(), &parsed));
        }
        false
    }
}

/// Character-class entropy port of `go-password-validator`: the pool grows
/// with the classes present and the score is `len * log2(pool)`.
#[must_use]
pub fn entropy_bits(password: &str) -> f64 {
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut symbol = false;
    for c in password.chars() {
        if c.is_ascii_lowercase() {
            lower = true;
        } else if c.is_ascii_uppercase() {
            upper = true;
        } else if c.is_ascii_digit() {
            digit = true;
        } else if !c.is_whitespace() {
            symbol = true;
        }
    }
    let pool = u32::from(lower) * 26
        + u32::from(upper) * 26
        + u32::from(digit) * 10
        + u32::from(symbol) * 33;
    if pool == 0 {
        return 0.0;
    }
    let length = u32::try_from(password.chars().count()).unwrap_or(u32::MAX);
    f64::from(length) * f64::from(pool).log2()
}

/// Policy check: entropy floor plus length cap. Errors are field-tagged for
/// the spec-17 envelope.
///
/// # Errors
///
/// Validation error when empty, over-long, or below the floor.
pub fn validate_password(password: &str, floor_bits: f64) -> Result<(), libredev_common::Error> {
    if password.is_empty() {
        return Err(
            libredev_common::Error::validation("Password must not be empty.")
                .with_validation("password", "password must not be empty"),
        );
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(
            libredev_common::Error::validation("Password is too long.").with_validation(
                "password",
                format!("maximum length is {MAX_PASSWORD_LEN} characters"),
            ),
        );
    }
    let score = entropy_bits(password);
    if score < floor_bits {
        return Err(
            libredev_common::Error::validation("Password is not strong enough.").with_validation(
                "password",
                format!("entropy {score:.0} bits is below the floor of {floor_bits:.0} bits"),
            ),
        );
    }
    Ok(())
}

/// Runtime flag holder for the F8 importer path. Never enabled by default;
/// the login path does not read it.
#[derive(Debug, Default)]
pub struct LegacyVerifierGate(std::sync::atomic::AtomicBool);

impl LegacyVerifierGate {
    #[must_use]
    pub fn new(enabled: bool) -> Self {
        Self(std::sync::atomic::AtomicBool::new(enabled))
    }

    #[must_use]
    pub fn enabled(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Flip at runtime only for an explicit legacy import.
    pub fn set(&self, enabled: bool) {
        self.0.store(enabled, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Verify a password against a legacy
/// `$pbkdf2-sha256$<iter>$<b64salt>$<b64hash>` scheme string
/// (spec 31 F8). Returns `None` when the string is not in that format,
/// `Some(matches)` otherwise.
#[must_use]
pub fn verify_legacy_pbkdf2(password: &str, scheme: &str) -> Option<bool> {
    let body = scheme.strip_prefix("$pbkdf2-sha256$")?;
    let (iter, rest) = body.split_once('$')?;
    let (salt_b64, hash_b64) = rest.split_once('$')?;
    if hash_b64.contains('$') {
        return None;
    }
    let iterations: u32 = iter.parse().ok()?;
    let salt = STANDARD_NO_PAD.decode(salt_b64).ok()?;
    let want = STANDARD_NO_PAD.decode(hash_b64).ok()?;
    if iterations == 0 || want.is_empty() {
        return None;
    }
    let got = pbkdf2_sha256(password.as_bytes(), &salt, iterations, want.len());
    Some(got.len() == want.len() && bool::from(got.ct_eq(&want)))
}

/// Textbook PBKDF2-HMAC-SHA256, used only by the legacy verifier above; the
/// main path is argon2id.
fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut block = 1u32;
    while out.len() < out_len {
        let mut mac = Hmac::<Sha256>::new_from_slice(password).expect("HMAC takes any key length");
        mac.update(salt);
        mac.update(&block.to_be_bytes());
        let mut u = mac.clone().finalize().into_bytes().to_vec();
        let mut t = u.clone();
        for _ in 1..iterations {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(password).expect("HMAC takes any key length");
            mac.update(&u);
            u = mac.finalize().into_bytes().to_vec();
            for (acc, part) in t.iter_mut().zip(&u) {
                *acc ^= part;
            }
        }
        out.extend(t);
        block += 1;
    }
    out.truncate(out_len);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cheap() -> PasswordHasher {
        PasswordHasher::new(Argon2Params::test_default())
    }

    #[test]
    fn phc_roundtrip_and_wrong_password() {
        let hasher = cheap();
        let phc = hasher.hash("Tr0ub4dor&3xyzzy!long").unwrap();
        assert!(phc.starts_with("$argon2id$v=19$m=8192,t=1,p=1$"));
        assert!(hasher.verify("Tr0ub4dor&3xyzzy!long", &phc));
        assert!(!hasher.verify("wrong", &phc));
        assert!(!hasher.verify("", &phc));
    }

    #[test]
    fn production_params_match_spec18() {
        let params = Argon2Params::default();
        assert_eq!((params.m_kib, params.t, params.p), (65_536, 3, 1));
    }

    #[test]
    fn empty_or_foreign_stored_hash_never_matches() {
        let hasher = cheap();
        assert!(!hasher.verify("", ""));
        assert!(!hasher.verify("anything", ""));
        assert!(!hasher.verify("anything", "not-a-phc-string"));
        // A legacy PBKDF2 hash in the users table must not authenticate on
        // the main path (F8: forced argon2id rotation first).
        assert!(!hasher.verify("hunter2AAA", "$pbkdf2-sha256$1000$c2FsdA$aGVsbG8"));
    }

    #[test]
    fn entropy_policy_matrix() {
        // Below the 52-bit floor.
        assert!(validate_password("password", DEFAULT_ENTROPY_FLOOR).is_err());
        assert!(validate_password("123456", DEFAULT_ENTROPY_FLOOR).is_err());
        assert!(validate_password("", DEFAULT_ENTROPY_FLOOR).is_err());
        // 12 lowercase chars: 12 * log2(26) ~ 56.4 bits, above the floor.
        assert!(validate_password("abcdefghijkl", DEFAULT_ENTROPY_FLOOR).is_ok());
        assert!(validate_password("CorrectHorseBatteryStaple!", DEFAULT_ENTROPY_FLOOR).is_ok());
        // Length cap: over 64 chars is rejected even when strong.
        assert!(validate_password(&"a".repeat(65), DEFAULT_ENTROPY_FLOOR).is_err());
        // 64 lowercase chars sit below the floor of a 26-pool? No: 64*4.7 >= 52.
        assert!(validate_password(&"a".repeat(64), DEFAULT_ENTROPY_FLOOR).is_ok());
    }

    #[test]
    fn legacy_pbkdf2_verifier_roundtrip_and_gating() {
        let salt = [7u8; 16];
        let hash = pbkdf2_sha256(b"hunter2AAA", &salt, 100, 64);
        let scheme = format!(
            "$pbkdf2-sha256$100${}${}",
            STANDARD_NO_PAD.encode(salt),
            STANDARD_NO_PAD.encode(&hash)
        );
        assert_eq!(verify_legacy_pbkdf2("hunter2AAA", &scheme), Some(true));
        assert_eq!(verify_legacy_pbkdf2("hunter2AAB", &scheme), Some(false));
        // Not a legacy scheme string: None, so callers fall through.
        assert_eq!(
            verify_legacy_pbkdf2("x", "$argon2id$v=19$m=1,t=1,p=1$c2FsdA$abcd"),
            None
        );
        assert_eq!(verify_legacy_pbkdf2("x", "garbage"), None);
        assert_eq!(
            verify_legacy_pbkdf2("x", "$pbkdf2-sha256$0$c2FsdA$abcd"),
            None
        );
        assert_eq!(verify_legacy_pbkdf2("x", &format!("{scheme}$")), None);
        let gate = LegacyVerifierGate::default();
        assert!(!gate.enabled());
        gate.set(true);
        assert!(gate.enabled());
    }
}

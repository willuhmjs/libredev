//! Single-use recovery codes (spec 10, "Account recovery").
//!
//! Enrollment confirmation mints ten codes of the form `XXXXX-XXXXX-XXXXX`
//! over an alphabet that excludes visually confusable characters. Only
//! argon2id PHC strings are stored, in `user_recovery_codes.hashed_code`
//! (`bytea`; the PHC bytes are stored as UTF-8, see the flag in
//! [`crate::mfa::store`]). A code authenticates only inside a pending-MFA
//! session, is marked used atomically, and can never mint another factor.
//!
//! Production hashing delegates to `libredev-crypto`'s fixed-parameter
//! password module (argon2id, `m = 64 MiB, t = 3, p = 1`; spec 18 section 4
//! pins low-entropy input parameters). Tests inject
//! [`RecoveryCodeHasher::test_default`], mirroring the cheap-parameter seam
//! of [`crate::authn::passwords::Argon2Params::test_default`].

use crate::authn::{
    passwords::{Argon2Params, PasswordHasher},
    tokens::rand_bytes,
};

/// Codes issued per enrollment (spec 10).
pub const RECOVERY_CODE_COUNT: usize = crate::mfa::RECOVERY_CODE_COUNT;
/// Characters per group in the display format.
const GROUP_LEN: usize = 5;
const GROUPS: usize = 3;
/// Unambiguous alphabet: uppercase minus `I`, `L`, `O`, `U`, digits minus
/// `0`, `1`. 30 symbols, so rejection sampling keeps the draw unbiased.
const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTVWXYZ23456789";

/// Hashes and verifies recovery codes.
#[derive(Debug, Clone)]
pub enum RecoveryCodeHasher {
    /// Fixed spec-18 parameters via `libredev-crypto::password`.
    Production,
    /// Cheap argon2id parameters for tests only; never for a server build.
    Test(PasswordHasher),
}

impl RecoveryCodeHasher {
    /// The production hasher.
    #[must_use]
    pub fn production() -> Self {
        Self::Production
    }

    /// A test hasher with `Argon2Params::test_default`, mirroring how
    /// `authn` injects cheap password hashing into tests.
    #[must_use]
    pub fn test_default() -> Self {
        Self::Test(PasswordHasher::new(Argon2Params::test_default()))
    }

    /// Hash a normalized code to the bytes stored in `hashed_code`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::internal`] if the CSPRNG or argon2 fails.
    ///
    /// [`Error::internal`]: libredev_common::Error::internal
    pub fn hash(&self, normalized_code: &str) -> Result<Vec<u8>, libredev_common::Error> {
        let phc = match self {
            Self::Production => {
                libredev_crypto::password::hash_password(normalized_code).map_err(|e| {
                    libredev_common::Error::internal("Could not hash recovery code.")
                        .with_detail(e.to_string())
                })?
            }
            Self::Test(hasher) => hasher.hash(normalized_code).map_err(|e| {
                libredev_common::Error::internal("Could not hash recovery code.").with_detail(e)
            })?,
        };
        Ok(phc.into_bytes())
    }

    /// Constant-time-ish verification against stored PHC bytes. Any stored
    /// value that is not valid UTF-8 or not a parseable PHC string fails
    /// closed.
    #[must_use]
    pub fn matches(&self, normalized_code: &str, hashed: &[u8]) -> bool {
        let Ok(stored) = std::str::from_utf8(hashed) else {
            return false;
        };
        match self {
            Self::Production => {
                libredev_crypto::password::verify_password(normalized_code, stored).unwrap_or(false)
            }
            Self::Test(test_hasher) => test_hasher.verify(normalized_code, stored),
        }
    }
}

/// Generates one display code (`XXXXX-XXXXX-XXXXX`).
///
/// # Errors
///
/// Returns [`Error::internal`] on CSPRNG failure.
///
/// [`Error::internal`]: libredev_common::Error::internal
pub fn generate_code() -> Result<String, libredev_common::Error> {
    let mut raw = String::with_capacity(GROUP_LEN * GROUPS + GROUPS - 1);
    for group in 0..GROUPS {
        if group > 0 {
            raw.push('-');
        }
        for _ in 0..GROUP_LEN {
            raw.push(char::from(unbiased_draw()?));
        }
    }
    Ok(raw)
}

/// Generates `count` distinct display codes and their storage hashes, in the
/// same order (index `i` of one lines up with index `i` of the other).
///
/// # Errors
///
/// Propagates CSPRNG or hashing failures.
pub fn issue_set(
    hasher: &RecoveryCodeHasher,
    count: usize,
) -> Result<(Vec<String>, Vec<Vec<u8>>), libredev_common::Error> {
    let mut displays = Vec::with_capacity(count);
    let mut digests = Vec::with_capacity(count);
    let mut attempts = 0usize;
    while displays.len() < count {
        // Guard against a (cryptographically improbable) collision loop.
        if attempts > count * 10 {
            return Err(libredev_common::Error::internal(
                "could not mint distinct recovery codes",
            ));
        }
        attempts += 1;
        let code = generate_code()?;
        if displays.contains(&code) {
            continue;
        }
        // Store the hash of the canonical (normalized) form so verification,
        // which normalizes user input before hashing, compares like for like.
        // Generated codes contain only alphabet characters and separators, so
        // stripping the separators is exactly `normalize`.
        digests.push(hasher.hash(&code.replace('-', ""))?);
        displays.push(code);
    }
    Ok((displays, digests))
}

/// Canonicalizes user input for hashing and comparison: upper-cased, with
/// spaces and dashes removed, and exactly fifteen alphabet characters.
/// Returns the bare 15-character form.
#[must_use]
pub fn normalize(input: &str) -> Option<String> {
    let bare: String = input
        .trim()
        .chars()
        .filter(|c| !matches!(c, '-' | ' ' | '_'))
        .flat_map(char::to_uppercase)
        .collect();
    if bare.len() != GROUP_LEN * GROUPS {
        return None;
    }
    if bare.bytes().all(|b| ALPHABET.contains(&b)) {
        Some(bare)
    } else {
        None
    }
}

/// True when `input` is even shaped like a recovery code (after
/// normalization), used to route ambiguous MFA submissions between the
/// six-digit TOTP path and this one.
#[must_use]
pub fn looks_like_recovery_code(input: &str) -> bool {
    normalize(input).is_some()
}

fn unbiased_draw() -> Result<u8, libredev_common::Error> {
    // Rejection sampling: 256 is not a multiple of the 30-character alphabet,
    // so discard the draws that would bias the distribution. `window` is the
    // largest multiple of the alphabet length within `0..=u8::MAX`.
    let range = u16::from(u8::MAX) + 1;
    let window = range - range % u16::try_from(ALPHABET.len()).expect("alphabet fits in u16");
    loop {
        let mut byte = [0u8; 1];
        rand_bytes(&mut byte).map_err(|_| libredev_common::Error::internal("CSPRNG failure"))?;
        if u16::from(byte[0]) < window {
            return Ok(ALPHABET[usize::from(byte[0]) % ALPHABET.len()]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_codes_have_the_documented_shape() {
        let code = generate_code().unwrap();
        let parts: Vec<&str> = code.split('-').collect();
        assert_eq!(parts.len(), 3);
        assert!(parts.iter().all(|part| part.len() == GROUP_LEN));
        for excluded in ['I', 'L', 'O', 'U', '0', '1'] {
            assert!(!code.contains(excluded));
        }
        assert_eq!(normalize(&code).unwrap().len(), GROUP_LEN * GROUPS);
    }

    #[test]
    fn issue_set_mints_distinct_aligned_pairs() {
        let hasher = RecoveryCodeHasher::test_default();
        let (displays, digests) = issue_set(&hasher, RECOVERY_CODE_COUNT).unwrap();
        assert_eq!(displays.len(), RECOVERY_CODE_COUNT);
        assert_eq!(digests.len(), RECOVERY_CODE_COUNT);
        let mut sorted = displays.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), RECOVERY_CODE_COUNT);
        for (display, digest) in displays.iter().zip(&digests) {
            assert!(hasher.matches(&normalize(display).unwrap(), digest));
        }
    }

    #[test]
    fn hash_is_salted_and_verification_is_exact() {
        let hasher = RecoveryCodeHasher::test_default();
        let code = normalize(&generate_code().unwrap()).unwrap();
        let first = hasher.hash(&code).unwrap();
        let second = hasher.hash(&code).unwrap();
        assert_ne!(first, second, "salt must differ per hash");
        assert!(
            std::str::from_utf8(&first)
                .unwrap()
                .starts_with("$argon2id$")
        );
        assert!(hasher.matches(&code, &first));
        let other = normalize(&generate_code().unwrap()).unwrap();
        assert!(!hasher.matches(&other, &first));
        assert!(!hasher.matches(&code, b"not a phc string"));
    }

    #[test]
    fn normalize_accepts_formatting_variants_only() {
        let bare = "ABCDEFGHJKMNPQR";
        assert_eq!(normalize("abcde-fghjk-mnpqr").as_deref(), Some(bare));
        assert_eq!(normalize(" ABCDEFGHJKMNPQR ").as_deref(), Some(bare));
        assert_eq!(
            normalize("ABCDEFGHIJK-MNPQR").as_deref(),
            None,
            "confusable letters are rejected"
        );
        assert_eq!(normalize("ABCDEFGHIJKL"), None, "too short");
        assert!(looks_like_recovery_code("abcde fghjk mnpqr"));
        assert!(!looks_like_recovery_code("123456"));
    }
}

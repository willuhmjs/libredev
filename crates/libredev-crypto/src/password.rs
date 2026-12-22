//! Argon2id password hashing with fixed parameters and PHC string storage.

use argon2::{
    Algorithm, Argon2, Params, PasswordHasher, Version, password_hash::phc::PasswordHash,
};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::rng;

/// Argon2 memory cost in KiB (64 MiB).
pub const MEMORY_KIB: u32 = 64 * 1024;
/// Argon2 iteration count.
pub const ITERATIONS: u32 = 3;
/// Argon2 lane count.
pub const PARALLELISM: u32 = 1;
/// Random salt length in bytes.
pub const SALT_LEN: usize = 16;
/// Derived tag length in bytes.
pub const TAG_LEN: usize = 32;
const VERSION: u32 = 19;
const PARAMS_PHC: &str = "m=65536,t=3,p=1";

/// Password hashing failures that never contain password material.
#[derive(Debug, Error)]
pub enum Error {
    /// Operating-system entropy failed while generating a salt.
    #[error(transparent)]
    Random(#[from] rng::Error),
    /// Argon2 could not compute the requested hash.
    #[error("password hashing failed")]
    Hash(#[from] argon2::Error),
    /// The PHC string could not be encoded.
    #[error("password hash encoding failed")]
    Encoding(#[from] argon2::password_hash::Error),
    /// The stored PHC string is malformed or uses unapproved parameters.
    #[error("invalid password hash")]
    InvalidHash,
}

fn params() -> Params {
    Params::new(MEMORY_KIB, ITERATIONS, PARALLELISM, Some(TAG_LEN))
        .expect("the fixed Argon2id parameters are valid")
}

fn argon2id() -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params())
}

fn hash_with_salt(password: &[u8], salt: &[u8; SALT_LEN]) -> Result<String, Error> {
    Ok(argon2id()
        .hash_password_with_salt(password, salt)?
        .to_string())
}

/// Hash a password with a fresh 16-byte operating-system random salt.
///
/// The result uses Argon2id version 19 with `m=65536,t=3,p=1` and a 32-byte tag.
///
/// # Errors
///
/// Returns an error if entropy acquisition or Argon2id hashing fails.
pub fn hash_password(password: impl AsRef<[u8]>) -> Result<String, Error> {
    let salt = rng::random()?;
    hash_with_salt(password.as_ref(), &salt)
}

/// Verify a password against a strict Argon2id PHC string.
///
/// Only version 19, the fixed password parameters, a 16-byte salt, and a
/// 32-byte tag are accepted. Tag comparison is constant-time. An empty stored
/// hash performs a full-cost dummy computation and returns `Ok(false)`.
///
/// # Errors
///
/// Returns [`Error::InvalidHash`] for malformed or unapproved stored hashes,
/// or an Argon2id error if computation fails. A wrong password returns `Ok(false)`.
pub fn verify_password(password: impl AsRef<[u8]>, encoded: &str) -> Result<bool, Error> {
    let password = password.as_ref();
    if encoded.is_empty() {
        let mut dummy = [0_u8; TAG_LEN];
        argon2id().hash_password_into(password, &[0_u8; SALT_LEN], &mut dummy)?;
        return Ok(false);
    }

    let parsed = PasswordHash::new(encoded).map_err(|_| Error::InvalidHash)?;
    if parsed.algorithm.as_str() != argon2::ARGON2ID_IDENT.as_str()
        || parsed.version != Some(VERSION)
        || parsed.params.as_str() != PARAMS_PHC
    {
        return Err(Error::InvalidHash);
    }

    let parsed_params = Params::try_from(&parsed).map_err(|_| Error::InvalidHash)?;
    if parsed_params.m_cost() != MEMORY_KIB
        || parsed_params.t_cost() != ITERATIONS
        || parsed_params.p_cost() != PARALLELISM
        || parsed_params.output_len() != Some(TAG_LEN)
    {
        return Err(Error::InvalidHash);
    }

    let salt = parsed.salt.as_ref().ok_or(Error::InvalidHash)?;
    let expected = parsed.hash.as_ref().ok_or(Error::InvalidHash)?;
    if salt.len() != SALT_LEN || expected.len() != TAG_LEN {
        return Err(Error::InvalidHash);
    }

    let mut actual = [0_u8; TAG_LEN];
    argon2id().hash_password_into(password, salt.as_ref(), &mut actual)?;
    Ok(bool::from(actual.as_slice().ct_eq(expected.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::{Error, hash_password, hash_with_salt, verify_password};

    const PASSWORD: &[u8] = b"correct horse battery staple";
    const SALT: &[u8; 16] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    const PHC: &str = "$argon2id$v=19$m=65536,t=3,p=1$AAECAwQFBgcICQoLDA0ODw$DRo8ZSPI8G5OCvnFFapbVEjP69aDjy1Sw9i2743cPC4";

    #[test]
    fn independent_argon2id_vector_and_wrong_password_behave_exactly() {
        let encoded = hash_with_salt(PASSWORD, SALT).expect("hash known vector");

        assert_eq!(encoded, PHC);
        assert!(verify_password(PASSWORD, PHC).expect("verify known vector"));
        assert!(!verify_password(b"wrong password", PHC).expect("reject wrong password"));
    }

    #[test]
    fn fresh_hashes_use_random_salts_and_verify_their_own_password() {
        let first = hash_password(PASSWORD).expect("hash first password");
        let second = hash_password(PASSWORD).expect("hash second password");

        assert_ne!(first, second, "fresh salts unexpectedly matched");
        assert!(first.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
        assert!(verify_password(PASSWORD, &first).expect("verify first hash"));
        assert!(verify_password(PASSWORD, &second).expect("verify second hash"));
        assert!(!verify_password(b"wrong password", &first).expect("reject wrong password"));
    }

    #[test]
    fn verification_rejects_parameter_and_algorithm_downgrades() {
        let cases = [
            PHC.replace("m=65536", "m=32"),
            PHC.replace("t=3", "t=1"),
            PHC.replace("argon2id", "argon2i"),
            PHC.replace("v=19", "v=16"),
            PHC.replace("m=65536,t=3,p=1", "m=65536,t=3,p=1,x=1"),
            "not a PHC string".to_owned(),
        ];

        for candidate in cases {
            assert!(matches!(
                verify_password(PASSWORD, &candidate),
                Err(Error::InvalidHash)
            ));
        }
    }
}

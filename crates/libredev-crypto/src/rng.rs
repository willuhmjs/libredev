//! Operating-system entropy chokepoint.

use thiserror::Error;

const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const UNBIASED_LIMIT: u8 = 248;

/// An operating-system entropy failure.
#[derive(Debug, Error)]
pub enum Error {
    /// The operating system could not provide random bytes.
    #[error("operating system entropy unavailable")]
    Entropy(#[from] getrandom::Error),
}

/// Fill a buffer with bytes from the operating system.
///
/// No deterministic fallback is used when the operating system fails.
///
/// # Errors
///
/// Returns [`Error::Entropy`] when the operating system entropy source fails.
pub fn fill_bytes(dest: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(dest)?;
    Ok(())
}

/// Return an array filled with operating-system random bytes.
///
/// # Errors
///
/// Returns [`Error::Entropy`] when the operating system entropy source fails.
pub fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0_u8; N];
    fill_bytes(&mut bytes)?;
    Ok(bytes)
}

/// Return a base62 string using unbiased rejection sampling.
///
/// # Errors
///
/// Returns [`Error::Entropy`] when the operating system entropy source fails.
pub fn base62(len: usize) -> Result<String, Error> {
    let mut output = String::with_capacity(len);
    let mut buffer = [0_u8; 64];

    while output.len() < len {
        fill_bytes(&mut buffer)?;
        for byte in buffer {
            if byte >= UNBIASED_LIMIT {
                continue;
            }
            output.push(char::from(BASE62[usize::from(byte % 62)]));
            if output.len() == len {
                break;
            }
        }
    }

    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::{BASE62, base62, random};

    #[test]
    fn operating_system_entropy_fills_requested_sizes() {
        let empty = random::<0>().expect("empty random array");
        let bytes = random::<32>().expect("operating system randomness");
        let id = base62(12).expect("operating system randomness");

        assert_eq!(empty.as_slice(), []);
        assert_eq!(bytes.len(), 32);
        assert_eq!(id.len(), 12);
        assert!(id.bytes().all(|byte| BASE62.contains(&byte)));
    }

    #[test]
    fn independent_entropy_draws_do_not_repeat() {
        let first = random::<32>().expect("operating system randomness");
        let second = random::<32>().expect("operating system randomness");

        assert_ne!(first, second, "two OS entropy draws unexpectedly matched");
    }
}

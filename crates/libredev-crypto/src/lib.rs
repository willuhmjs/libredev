//! Entropy, token minting and parsing, password hashing, key rings, and
//! envelope encryption primitives.
//!
//! All random values used by this crate come from [`rng`], which fills buffers
//! directly from the operating system and returns errors instead of falling
//! back to deterministic randomness.

#![forbid(unsafe_code)]
#![allow(clippy::module_name_repetitions)]

pub mod envelope;
pub mod password;
pub mod ring;
pub mod rng;
pub mod token;

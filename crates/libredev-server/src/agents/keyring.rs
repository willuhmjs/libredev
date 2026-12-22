//! Agent-token keyring seam (spec 35 section 3, spec 07 "Agent-facing API
//! surface").
//!
//! Storage hashes on `workspace_agents.auth_token_hash` use the canonical
//! spec-35 layout: `seq(4 bytes big-endian) || HMAC-SHA256(k_tok(seq),
//! secret)`, where `k_tok(seq)` is the per-sequence token-hash keyring secret
//! run through the shared `libre/token-hash/v1` HKDF construction inside
//! [`AgentToken::hash`]. Verification resolves the sequence prefix, honors
//! `deletes_at` (a deleted sequence never verifies), and compares
//! constant-time inside `crypto::token::verify_secret`.
//!
//! The ring is the injectable seam for [`AgentService`](crate::agents): the
//! durable ring (resolved from `encryption_keys (feature='token_hash')`)
//! lands with the spec-35 durable-auth cutover; until then
//! [`EphemeralKeyRing::dev`] mints a process-lifetime key, matching the
//! "ephemeral key, tokens die with the process" dev rule (spec 35 section
//! 2.2).

use std::fmt;

use chrono::{DateTime, Utc};
use libredev_agent_token::{AgentToken, TokenError};

/// Length of the big-endian keyring-sequence prefix in a stored hash.
pub const SEQ_PREFIX_LEN: usize = 4;
/// Full canonical stored hash length: sequence prefix plus HMAC-SHA256.
pub const STORED_HASH_LEN: usize = SEQ_PREFIX_LEN + 32;

/// A `(seq, key, deletes_at)` entry in the token-hash keyring.
#[derive(Clone)]
pub struct RingEntry {
    /// Keyring sequence number stored in the hash prefix.
    pub seq: u32,
    /// Raw `token_hash` feature secret for this sequence. `AgentToken::hash`
    /// derives the storage subkey from it via the shared HKDF construction;
    /// the raw bytes are never used as a key directly (spec 35 section 2.3).
    pub root_key: [u8; 32],
    /// Retention deadline. After this instant the sequence is retired and
    /// hashes carrying it never verify again (spec 35 section 3.2).
    pub deletes_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for RingEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RingEntry")
            .field("seq", &self.seq)
            .field("root_key", &"[REDACTED]")
            .field("deletes_at", &self.deletes_at)
            .finish()
    }
}

/// Resolvable set of token-hash keyring sequences.
pub trait KeyRing: Send + Sync + fmt::Debug {
    /// The keyring secret for `seq`, or `None` when the sequence is unknown
    /// or retired past its `deletes_at` (spec 35 section 3.2).
    fn root_key(&self, seq: u32) -> Option<[u8; 32]>;

    /// The sequence used for newly minted hashes.
    fn active_seq(&self) -> u32;

    /// All sequences that still verify, active first.
    fn live_seqs(&self) -> Vec<u32>;

    /// Canonical stored hash: `seq(4BE) || HMAC-SHA256(k_tok(seq), secret)`
    /// under the active sequence.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::KeyOperation`] when the active key is missing or
    /// the underlying key operation fails.
    fn hash(&self, token: &AgentToken) -> Result<Vec<u8>, TokenError> {
        self.hash_with_seq(token, self.active_seq())
    }

    /// Hash under an explicit sequence. Exposed for migration tooling and
    /// tests; key resolution ignores `deletes_at` so a retiring sequence can
    /// still re-hash live rows before its deadline.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::KeyOperation`] when `seq` has no key or the
    /// underlying key operation fails.
    fn hash_with_seq(&self, token: &AgentToken, seq: u32) -> Result<Vec<u8>, TokenError> {
        let key = self.root_key_any(seq).ok_or(TokenError::KeyOperation)?;
        let hmac = token.hash(&key)?;
        let mut stored = Vec::with_capacity(STORED_HASH_LEN);
        stored.extend_from_slice(&seq.to_be_bytes());
        stored.extend_from_slice(&hmac);
        Ok(stored)
    }

    /// Candidate stored hashes for one parsed token: one per live sequence,
    /// enabling exact-index lookup on `auth_token_hash` instead of a scan.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::KeyOperation`] if a live sequence loses its key
    /// between listing and hashing.
    fn lookup_hashes(&self, token: &AgentToken) -> Result<Vec<(u32, Vec<u8>)>, TokenError> {
        self.live_seqs()
            .into_iter()
            .map(|seq| Ok((seq, self.hash_with_seq(token, seq)?)))
            .collect()
    }

    /// Verify a presented token against a stored hash, resolving the
    /// sequence prefix. A retired or unknown sequence verifies false rather
    /// than erroring (spec 35 section 3.2).
    ///
    /// # Errors
    ///
    /// Returns a parse error for a noncanonical or non-agent candidate.
    fn verify(&self, candidate: &str, stored_hash: &[u8]) -> Result<bool, TokenError> {
        let token = AgentToken::parse(candidate)?;
        let Some((seq, hmac)) = split_stored(stored_hash) else {
            return Ok(false);
        };
        let Some(key) = self.root_key(seq) else {
            return Ok(false);
        };
        // The presented secret is fixed-width; recomputing and comparing the
        // 32-byte HMAC is what `verify_secret` does constant-time.
        let expected = token.hash(&key)?;
        Ok(constant_time_eq(expected.as_slice(), hmac))
    }

    /// Key lookup that ignores the retention deadline (migration re-hash
    /// only). Defaults to [`KeyRing::root_key`] for rings without a
    /// retention policy.
    fn root_key_any(&self, seq: u32) -> Option<[u8; 32]> {
        self.root_key(seq)
    }
}

/// Split `seq(4BE) || hmac(32)`; `None` for any other length.
#[must_use]
pub fn split_stored(stored: &[u8]) -> Option<(u32, &[u8])> {
    if stored.len() != STORED_HASH_LEN {
        return None;
    }
    let (prefix, hmac) = stored.split_at(SEQ_PREFIX_LEN);
    let seq = u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
    Some((seq, hmac))
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    left.len() == right.len() && bool::from(left.ct_eq(right))
}

/// Process-lifetime keyring: random keys generated at construction, nothing
/// durable. This is the dev/test ring (spec 35 section 2.2); the durable ring
/// over `encryption_keys` arrives with the cutover.
#[derive(Debug)]
pub struct EphemeralKeyRing {
    entries: Vec<RingEntry>,
    active_seq: u32,
}

impl EphemeralKeyRing {
    /// Single live sequence (`seq = 1`) with a fresh random key. Token
    /// hashes minted against it die with the process.
    #[must_use]
    pub fn dev() -> Self {
        Self::dev_with_seq(1)
    }

    /// Single live sequence at the given sequence number.
    #[must_use]
    pub fn dev_with_seq(seq: u32) -> Self {
        Self {
            entries: vec![RingEntry {
                seq,
                root_key: random_key(),
                deletes_at: None,
            }],
            active_seq: seq,
        }
    }

    /// Explicit entry set (tests: retired sequences, multi-seq rotations).
    /// Panics when `active_seq` has no entry.
    #[must_use]
    pub fn new(entries: Vec<RingEntry>, active_seq: u32) -> Self {
        assert!(
            entries.iter().any(|entry| entry.seq == active_seq),
            "active sequence {active_seq} must exist in the ring"
        );
        Self {
            entries,
            active_seq,
        }
    }

    fn entry(&self, seq: u32) -> Option<&RingEntry> {
        self.entries.iter().find(|entry| entry.seq == seq)
    }
}

impl KeyRing for EphemeralKeyRing {
    fn root_key(&self, seq: u32) -> Option<[u8; 32]> {
        let entry = self.entry(seq)?;
        if entry
            .deletes_at
            .is_some_and(|deletes_at| deletes_at <= Utc::now())
        {
            return None;
        }
        Some(entry.root_key)
    }

    fn active_seq(&self) -> u32 {
        self.active_seq
    }

    fn live_seqs(&self) -> Vec<u32> {
        let mut live: Vec<u32> = self
            .entries
            .iter()
            .filter(|entry| {
                entry
                    .deletes_at
                    .is_none_or(|deletes_at| deletes_at > Utc::now())
            })
            .map(|entry| entry.seq)
            .collect();
        live.sort_unstable_by(|left, right| right.cmp(left));
        live
    }

    fn root_key_any(&self, seq: u32) -> Option<[u8; 32]> {
        self.entry(seq).map(|entry| entry.root_key)
    }
}

fn random_key() -> [u8; 32] {
    let mut key = [0_u8; 32];
    getrandom::fill(&mut key).expect("operating-system entropy");
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> AgentToken {
        AgentToken::generate().expect("mint agent token")
    }

    fn retired_entry(seq: u32, root_key: [u8; 32]) -> RingEntry {
        RingEntry {
            seq,
            root_key,
            deletes_at: Some(Utc::now() - chrono::Duration::seconds(1)),
        }
    }

    #[test]
    fn stored_hash_carries_big_endian_sequence_prefix() {
        let ring = EphemeralKeyRing::dev_with_seq(7);
        let stored = ring.hash(&token()).expect("hash");
        assert_eq!(stored.len(), STORED_HASH_LEN);
        assert_eq!(split_stored(&stored).expect("split").0, 7);
    }

    #[test]
    fn verification_roundtrips_and_rejects_wrong_material() {
        let ring = EphemeralKeyRing::dev();
        let minted = token();
        let stored = ring.hash(&minted).expect("hash");
        assert!(
            ring.verify(&minted.as_str(), &stored).expect("verify"),
            "canonical token verifies against its own hash"
        );
        assert!(
            !ring
                .verify(&token().as_str(), &stored)
                .expect("verify wrong token"),
            "a different token must not verify"
        );
    }

    #[test]
    fn retired_sequence_never_verifies_but_lookup_excludes_it() {
        let active_key = random_key();
        let retired_key = random_key();
        let minted = token();
        let retired_hash = {
            let pre_retirement = EphemeralKeyRing::new(
                vec![RingEntry {
                    seq: 2,
                    root_key: retired_key,
                    deletes_at: None,
                }],
                2,
            );
            pre_retirement
                .hash_with_seq(&minted, 2)
                .expect("hash under retiring seq")
        };
        let ring = EphemeralKeyRing::new(
            vec![
                RingEntry {
                    seq: 3,
                    root_key: active_key,
                    deletes_at: None,
                },
                retired_entry(2, retired_key),
            ],
            3,
        );
        assert_eq!(ring.live_seqs(), vec![3]);
        assert!(
            !ring
                .verify(&minted.as_str(), &retired_hash)
                .expect("verify retired seq"),
            "a hash under a deleted sequence must not verify"
        );
        let lookups = ring.lookup_hashes(&minted).expect("lookup");
        assert_eq!(lookups.len(), 1);
        assert_eq!(lookups[0].0, 3);
    }

    #[test]
    fn lookup_finds_hash_minted_under_older_live_sequence() {
        let old_key = random_key();
        let minted = token();
        let older = EphemeralKeyRing::new(
            vec![RingEntry {
                seq: 1,
                root_key: old_key,
                deletes_at: None,
            }],
            1,
        );
        let stored = older.hash(&minted).expect("hash at mint time");
        let rotated = EphemeralKeyRing::new(
            vec![
                RingEntry {
                    seq: 2,
                    root_key: random_key(),
                    deletes_at: None,
                },
                RingEntry {
                    seq: 1,
                    root_key: old_key,
                    deletes_at: None,
                },
            ],
            2,
        );
        let lookups = rotated.lookup_hashes(&minted).expect("lookup");
        assert!(
            lookups.iter().any(|(_, hash)| *hash == stored),
            "the old-sequence candidate must be offered for lookup"
        );
    }

    #[test]
    fn malformed_stored_length_never_verifies() {
        let ring = EphemeralKeyRing::dev();
        let minted = token();
        for stored in [Vec::new(), vec![0_u8; 32], vec![0_u8; 37]] {
            assert!(
                !ring
                    .verify(&minted.as_str(), &stored)
                    .expect("wrong-length stored hash is a false, not an error"),
                "len {}",
                stored.len()
            );
        }
    }
}

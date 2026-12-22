//! In-memory key ring over the `encryption_keys` row shape (spec 35 sections 2-3).
//!
//! The durable store keeps `(feature, sequence, secret, starts_at, deletes_at)`
//! rows whose `secret` column is envelope-wrapped at rest. [`KeyRing`] is the
//! runtime view of already-loaded, already-unwrapped rows. It resolves the
//! `token_hash` feature for canonical §3.1 hashing, honors `deletes_at` during
//! verification (§3.2), and exposes the sliding re-hash step (§3.3) without the
//! crypto crate touching the database. Loading rows and wrapping/unwrapping
//! `secret` with the `envelope` feature are store-layer concerns.

use std::{
    collections::BTreeMap,
    fmt,
    time::{Duration, SystemTime},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::token;

/// Feature naming the peppered token-hash ring (spec 35 §2.4).
pub const FEATURE_TOKEN_HASH: &str = "token_hash";
/// Feature wrapping all other key material and vault secrets (spec 35 §2.4).
pub const FEATURE_ENVELOPE: &str = "envelope";
/// Sequence of the row seeded at first boot (spec 35 §4.5).
pub const FIRST_SEQUENCE: u32 = 1;
/// Stored hash length: 4-byte big-endian sequence plus the 32-byte MAC (§3.1).
pub const HASH_LEN: usize = 4 + 32;
/// Text-column discriminator for sequence-tagged hashes (§3.5).
pub const TEXT_PREFIX: &str = "v1:";
/// Text-column discriminator for low-entropy argon2id PHC hashes (§3.5).
pub const PHC_ARGON2ID_PREFIX: &str = "$argon2id$";

const KEY_LEN: usize = 32;
const SEQ_LEN: usize = 4;

/// Seed material for the first `token_hash` sequence, derived from the
/// deployment root key. HKDF `Expand` info label; the per-sequence subkey
/// still derives through `token::hash_secret` on top of this material.
const FIRST_BOOT_SEED_INFO: &[u8] = b"libre/token-hash/seed/v1";

/// Key-ring failures. Messages name features and sequences, never key material.
#[derive(Debug, Error)]
pub enum RingError {
    /// Two entries claim the same `(feature, sequence)` slot.
    #[error("duplicate key entry for feature {feature:?} sequence {sequence}")]
    DuplicateEntry {
        /// Conflicting feature name.
        feature: String,
        /// Conflicting sequence number.
        sequence: u32,
    },
    /// The ring has no sequence that is valid for hashing at this instant.
    #[error("no active key for feature {feature:?}")]
    NoActiveKey {
        /// Feature whose ring is empty or fully retired.
        feature: String,
    },
    /// A stored hash is not 36 bytes, or text form is not canonical `v1:`.
    #[error("stored token hash is malformed")]
    MalformedHash,
    /// A key derivation or MAC operation failed.
    #[error(transparent)]
    Token(#[from] token::Error),
}

/// One unwrapped `encryption_keys` row.
#[derive(Clone)]
pub struct KeyEntry {
    feature: String,
    sequence: u32,
    key: Zeroizing<[u8; KEY_LEN]>,
    starts_at: Option<SystemTime>,
    deletes_at: Option<SystemTime>,
}

impl KeyEntry {
    /// Wrap one key material row. `key` must come from an unwrapped
    /// `encryption_keys.secret`, never from a log or a config string.
    #[must_use]
    pub fn new(feature: impl Into<String>, sequence: u32, key: [u8; KEY_LEN]) -> Self {
        Self {
            feature: feature.into(),
            sequence,
            key: Zeroizing::new(key),
            starts_at: None,
            deletes_at: None,
        }
    }

    /// Set the row's `starts_at` bound.
    #[must_use]
    pub const fn with_starts_at(mut self, starts_at: SystemTime) -> Self {
        self.starts_at = Some(starts_at);
        self
    }

    /// Set the row's `deletes_at` bound; at and after it the sequence never
    /// verifies again (spec 35 §3.2).
    #[must_use]
    pub const fn with_deletes_at(mut self, deletes_at: SystemTime) -> Self {
        self.deletes_at = Some(deletes_at);
        self
    }

    /// Feature name of this row.
    #[must_use]
    pub fn feature(&self) -> &str {
        &self.feature
    }

    /// Keyring sequence of this row.
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }

    /// Raw key material, exposed for envelope wrapping when persisting the
    /// row. Never log or display the result.
    #[must_use]
    pub fn secret(&self) -> &[u8; KEY_LEN] {
        &self.key
    }

    /// Whether the row's `deletes_at` bound has been reached.
    #[must_use]
    pub fn is_deleted(&self, now: SystemTime) -> bool {
        self.deletes_at.is_some_and(|deletes_at| now >= deletes_at)
    }

    /// Whether the row may serve hashing at `now`: started, not deleted.
    #[must_use]
    pub fn is_live(&self, now: SystemTime) -> bool {
        !self.is_deleted(now) && self.starts_at.is_none_or(|starts_at| now >= starts_at)
    }

    fn derive(&self, secret: &[u8; KEY_LEN]) -> Result<[u8; KEY_LEN], RingError> {
        Ok(token::hash_secret(&self.key, secret)?)
    }
}

impl fmt::Debug for KeyEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyEntry")
            .field("feature", &self.feature)
            .field("sequence", &self.sequence)
            .field("key", &"<redacted>")
            .field("starts_at", &self.starts_at)
            .field("deletes_at", &self.deletes_at)
            .finish()
    }
}

/// Runtime view of the `encryption_keys` table for one process.
#[derive(Clone, Default)]
pub struct KeyRing {
    features: BTreeMap<String, BTreeMap<u32, KeyEntry>>,
}

impl KeyRing {
    /// Build a ring from loaded rows.
    ///
    /// # Errors
    ///
    /// Returns [`RingError::DuplicateEntry`] when two entries share one
    /// `(feature, sequence)` slot.
    pub fn new(entries: impl IntoIterator<Item = KeyEntry>) -> Result<Self, RingError> {
        let mut features: BTreeMap<String, BTreeMap<u32, KeyEntry>> = BTreeMap::new();
        for entry in entries {
            let previous = features
                .entry(entry.feature.clone())
                .or_default()
                .insert(entry.sequence, entry);
            if let Some(duplicate) = previous {
                return Err(RingError::DuplicateEntry {
                    feature: duplicate.feature,
                    sequence: duplicate.sequence,
                });
            }
        }
        Ok(Self { features })
    }

    /// The sequence used for new hashes: the highest live sequence for the
    /// feature (spec 35 §3.1: active sequence at mint time).
    #[must_use]
    pub fn active_entry(&self, feature: &str, now: SystemTime) -> Option<&KeyEntry> {
        self.features.get(feature).and_then(|sequences| {
            sequences
                .values()
                .filter(|entry| entry.is_live(now))
                .max_by_key(|entry| entry.sequence)
        })
    }

    /// Compute the canonical §3.1 storage hash under the active sequence:
    /// `sequence(4 bytes big-endian) || HMAC-SHA256(k_tok(sequence), secret)`.
    ///
    /// # Errors
    ///
    /// Returns [`RingError::NoActiveKey`] when the feature has no live
    /// sequence, or [`RingError::Token`] on a derivation failure.
    pub fn hash(
        &self,
        feature: &str,
        secret: &[u8; KEY_LEN],
        now: SystemTime,
    ) -> Result<Vec<u8>, RingError> {
        let entry = self
            .active_entry(feature, now)
            .ok_or_else(|| RingError::NoActiveKey {
                feature: feature.to_owned(),
            })?;
        let mac = entry.derive(secret)?;
        let mut stored = Vec::with_capacity(HASH_LEN);
        stored.extend(entry.sequence().to_be_bytes());
        stored.extend(mac);
        Ok(stored)
    }

    /// Verify a secret against a stored §3.1 hash, honoring `deletes_at`:
    /// a retired or missing sequence never verifies (spec 35 §3.2).
    ///
    /// # Errors
    ///
    /// Returns [`RingError::MalformedHash`] for wrong-length input, or
    /// [`RingError::Token`] on a derivation failure.
    ///
    /// # Panics
    ///
    /// Never: `split_stored` enforces the MAC length before the array
    /// conversion.
    pub fn verify(
        &self,
        feature: &str,
        secret: &[u8; KEY_LEN],
        stored: &[u8],
        now: SystemTime,
    ) -> Result<bool, RingError> {
        let (sequence, mac) = split_stored(stored)?;
        let Some(entry) = self
            .entry(feature, sequence)
            .filter(|entry| !entry.is_deleted(now))
        else {
            return Ok(false);
        };
        let mac: [u8; KEY_LEN] = mac
            .try_into()
            .expect("slice length checked in split_stored");
        Ok(bool::from(entry.derive(secret)?.ct_eq(&mac)))
    }

    /// Sliding re-hash step (spec 35 §3.3), store-agnostic: when `stored`
    /// verifies against a sequence older than the active one, returns the
    /// re-hashed value under the active sequence for the caller to persist
    /// on the same request path. Returns `Ok(None)` when the row is already
    /// current, does not verify, or cannot be re-hashed; persistence and
    /// failure handling stay with the store.
    ///
    /// # Errors
    ///
    /// Returns [`RingError::MalformedHash`] for wrong-length input, or
    /// [`RingError::Token`] on a derivation failure.
    ///
    /// # Panics
    ///
    /// Never: `split_stored` enforces the MAC length before the array
    /// conversion.
    pub fn rehash_if_stale(
        &self,
        feature: &str,
        secret: &[u8; KEY_LEN],
        stored: &[u8],
        now: SystemTime,
    ) -> Result<Option<Vec<u8>>, RingError> {
        let (sequence, mac) = split_stored(stored)?;
        let Some(active) = self.active_entry(feature, now) else {
            return Ok(None);
        };
        if active.sequence() == sequence {
            return Ok(None);
        }
        let mac: [u8; KEY_LEN] = mac
            .try_into()
            .expect("slice length checked in split_stored");
        let stale_matches = self
            .entry(feature, sequence)
            .filter(|entry| !entry.is_deleted(now))
            .is_some_and(|entry| {
                entry
                    .derive(secret)
                    .is_ok_and(|actual| bool::from(actual.ct_eq(&mac)))
            });
        if stale_matches {
            Ok(Some(self.hash(feature, secret, now)?))
        } else {
            Ok(None)
        }
    }

    /// The entry for one exact sequence, deleted or not.
    #[must_use]
    pub fn entry(&self, feature: &str, sequence: u32) -> Option<&KeyEntry> {
        self.features
            .get(feature)
            .and_then(|entries| entries.get(&sequence))
    }

    /// Sequences present for a feature, ascending (metrics and admin surfaces).
    #[must_use]
    pub fn sequences(&self, feature: &str) -> Vec<u32> {
        self.features
            .get(feature)
            .map_or_else(Vec::new, |entries| entries.keys().copied().collect())
    }
}

/// Lifecycle state of one `token_hash` sequence at an instant, for the admin
/// rotation surface (spec 35 sections 3 and 6 step P5). Never exposes key
/// material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceState {
    /// The highest live sequence: signs new hashes (section 3.1).
    Active,
    /// Live but superseded: rows that still carry it verify and slide onto
    /// the active sequence on their next check (section 3.3).
    Retiring,
    /// `starts_at` is in the future: neither signs nor carries rows yet.
    Pending,
    /// `deletes_at` has been reached: rows carrying this sequence no longer
    /// verify and are effectively revoked (section 3.2).
    Expired,
}

/// One sequence's admin projection: identity and lifecycle window, no key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequenceStatus {
    /// Keyring sequence number.
    pub sequence: u32,
    /// When the row started serving hashing, if bounded.
    pub starts_at: Option<SystemTime>,
    /// When the row stops verifying, if scheduled.
    pub deletes_at: Option<SystemTime>,
    /// Lifecycle state at the queried instant.
    pub state: SequenceState,
}

/// The rotation decision for one feature at an instant (spec 35 section 6
/// step P5 admin surface): a pure read of the ring that answers the three
/// questions the rotation runbook poses, without mutating or reading secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationDecision {
    /// Feature the decision covers.
    pub feature: String,
    /// The sequence that signs new hashes: the highest live sequence, or
    /// `None` when the feature has none live (section 3.1).
    pub signing: Option<u32>,
    /// Sequences that still verify at `now` (`deletes_at` not reached),
    /// ascending. Includes the signing sequence (section 3.2/3.3).
    pub verifying: Vec<u32>,
    /// Sequences whose `deletes_at` has been reached: stored rows carrying
    /// them no longer verify (section 3.2/3.3).
    pub unreadable: Vec<u32>,
}

/// The transition produced by [`KeyRing::insert`] (a rotation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InsertedKey {
    /// The freshly minted sequence, now active.
    pub sequence: u32,
    /// The sequence that signed before this insert, `None` when the feature
    /// was empty. Those rows slide onto the new sequence via re-hash.
    pub superseded: Option<u32>,
    /// The effective `deletes_at` of the superseded sequence: the freshly
    /// scheduled `now + keep_old`, or a retirement announced by an earlier
    /// rotation when one was already set. `None` when nothing was superseded
    /// or the schedule overflowed.
    pub superseded_deletes_at: Option<SystemTime>,
}

impl KeyRing {
    /// Sequence a rotation insert would mint for `feature`: one past the
    /// highest existing sequence, or [`FIRST_SEQUENCE`] for an empty feature.
    /// Pure; pairs with the durable store's `INSERT ... (feature, sequence)`.
    #[must_use]
    pub fn next_sequence(&self, feature: &str) -> u32 {
        self.features
            .get(feature)
            .and_then(|entries| entries.keys().next_back().copied())
            .map_or(FIRST_SEQUENCE, |highest| highest.saturating_add(1))
    }

    /// Pure rotation decision for `feature` at `now` (spec 35 section 6 step
    /// P5): which sequence signs new hashes, which still verify, and which
    /// have gone unreadable. A read-only view over the same live/deleted
    /// predicates hashing and verification use.
    #[must_use]
    pub fn rotation_decision(&self, feature: &str, now: SystemTime) -> RotationDecision {
        let signing = self.active_entry(feature, now).map(KeyEntry::sequence);
        let (verifying, unreadable) = self.features.get(feature).map_or_default(|entries| {
            let mut verifying = Vec::new();
            let mut unreadable = Vec::new();
            for entry in entries.values() {
                if entry.is_deleted(now) {
                    unreadable.push(entry.sequence);
                } else {
                    verifying.push(entry.sequence);
                }
            }
            (verifying, unreadable)
        });
        RotationDecision {
            feature: feature.to_owned(),
            signing,
            verifying,
            unreadable,
        }
    }

    /// Admin view of `feature`'s sequences with lifecycle state, ascending,
    /// key material withheld (spec 35 section 6 step P5 admin surface).
    #[must_use]
    pub fn list_with_state(&self, feature: &str, now: SystemTime) -> Vec<SequenceStatus> {
        let signing = self.active_entry(feature, now).map(KeyEntry::sequence);
        self.features.get(feature).map_or_default(|entries| {
            entries
                .values()
                .map(|entry| SequenceStatus {
                    sequence: entry.sequence,
                    starts_at: entry.starts_at,
                    deletes_at: entry.deletes_at,
                    state: if entry.is_deleted(now) {
                        SequenceState::Expired
                    } else if Some(entry.sequence) == signing {
                        SequenceState::Active
                    } else if entry.is_live(now) {
                        SequenceState::Retiring
                    } else {
                        SequenceState::Pending
                    },
                })
                .collect()
        })
    }

    /// Insert a freshly minted sequence as the new active key and retire the
    /// previous one, the ring mutation behind the admin rotate verb (spec 35
    /// section 6 step P5). `key` is the new row's secret (the durable store's
    /// envelope unwrap), never a log or config string. The sequence is
    /// [`KeyRing::next_sequence`] with `starts_at = now`. The highest
    /// previously-live sequence (the one that signed before this call) gets
    /// `deletes_at = now + keep_old`: it keeps verifying the rows that still
    /// carry it until then, and those rows slide onto the new sequence on
    /// their next verification (section 3.3). Sequences that already carry a
    /// `deletes_at`, and non-active sequences, are left untouched. On
    /// `now + keep_old` overflow the superseded sequence is left unscheduled
    /// (it keeps verifying rather than silently revoking live tokens).
    ///
    /// # Errors
    ///
    /// Returns [`RingError::DuplicateEntry`] if the computed sequence is
    /// already present, which cannot happen for a monotonic ring.
    ///
    /// # Panics
    ///
    /// Never in practice: the internal `expect` only guards the invariant
    /// that the superseded sequence stays in the map between lookup and
    /// update.
    pub fn insert(
        &mut self,
        feature: &str,
        key: [u8; KEY_LEN],
        keep_old: Duration,
        now: SystemTime,
    ) -> Result<InsertedKey, RingError> {
        let feature = feature.to_owned();
        let entries = self.features.entry(feature.clone()).or_default();
        let sequence = entries
            .keys()
            .next_back()
            .map_or(FIRST_SEQUENCE, |highest| highest.saturating_add(1));
        if entries.contains_key(&sequence) {
            return Err(RingError::DuplicateEntry { feature, sequence });
        }
        let superseded = entries
            .values()
            .filter(|entry| entry.is_live(now))
            .max_by_key(|entry| entry.sequence)
            .map(|entry| entry.sequence);
        let mut superseded_deletes_at = None;
        if let Some(superseded) = superseded {
            let entry = entries.get_mut(&superseded).expect("present above");
            if entry.deletes_at.is_none() {
                entry.deletes_at = now.checked_add(keep_old);
            }
            superseded_deletes_at = entry.deletes_at;
        }
        entries.insert(
            sequence,
            KeyEntry::new(feature.clone(), sequence, key).with_starts_at(now),
        );
        Ok(InsertedKey {
            sequence,
            superseded,
            superseded_deletes_at,
        })
    }

    /// Force `feature`'s `sequence` to stop verifying immediately (the admin
    /// retire verb, spec 35 section 6 step P5): sets `deletes_at` to `now`,
    /// moving an already-future schedule earlier but never later (a retired
    /// sequence never becomes verifiable again). Returns `false` when the
    /// sequence is not in the ring.
    pub fn retire_now(&mut self, feature: &str, sequence: u32, now: SystemTime) -> bool {
        let Some(entries) = self.features.get_mut(feature) else {
            return false;
        };
        let Some(entry) = entries.get_mut(&sequence) else {
            return false;
        };
        if entry.deletes_at.is_none_or(|existing| existing > now) {
            entry.deletes_at = Some(now);
        }
        true
    }
}

impl fmt::Debug for KeyRing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyRing")
            .field(
                "features",
                &self
                    .features
                    .iter()
                    .map(|(feature, entries)| {
                        (feature, entries.keys().copied().collect::<Vec<_>>())
                    })
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

fn split_stored(stored: &[u8]) -> Result<(u32, &[u8]), RingError> {
    if stored.len() != HASH_LEN {
        return Err(RingError::MalformedHash);
    }
    let sequence = u32::from_be_bytes(
        stored[..SEQ_LEN]
            .try_into()
            .expect("slice length checked above"),
    );
    Ok((sequence, &stored[SEQ_LEN..]))
}

/// Derive the seed material for the first `token_hash` row from the root key.
///
/// The derivation is deterministic so concurrent first boots of the same
/// deployment converge on one row secret; see [`first_boot_entry`] for the
/// persistence contract.
///
/// # Panics
///
/// Never: the 32-byte output is far below the HKDF-Expand limit.
#[must_use]
pub fn first_boot_secret(root_key: &[u8; KEY_LEN]) -> Zeroizing<[u8; KEY_LEN]> {
    let hkdf = Hkdf::<Sha256>::new(None, root_key);
    let mut secret = [0_u8; KEY_LEN];
    hkdf.expand(FIRST_BOOT_SEED_INFO, &mut secret)
        .expect("32-byte output is far below the HKDF-Expand limit");
    Zeroizing::new(secret)
}

/// The `(token_hash, 1)` row a durable deployment seeds at first boot
/// (spec 35 §4.5).
///
/// Database call-site contract for the durable store: derive this once per
/// boot, envelope-wrap [`KeyEntry::secret`] under the `envelope` feature, and
/// `INSERT ... ON CONFLICT DO NOTHING` inside a transaction holding an
/// advisory lock (for example `pg_advisory_xact_lock` on a dedicated
/// namespace) so parallel first boots insert one row. Deterministic derivation
/// makes even a lost race harmless.
#[must_use]
pub fn first_boot_entry(root_key: &[u8; KEY_LEN], starts_at: SystemTime) -> KeyEntry {
    KeyEntry::new(
        FEATURE_TOKEN_HASH,
        FIRST_SEQUENCE,
        *first_boot_secret(root_key),
    )
    .with_starts_at(starts_at)
}

/// A ring holding only the first-boot `token_hash` row (no rotation history).
///
/// # Panics
///
/// Never: a freshly derived single entry cannot conflict.
#[must_use]
pub fn first_boot_ring(root_key: &[u8; KEY_LEN], now: SystemTime) -> KeyRing {
    KeyRing::new([first_boot_entry(root_key, now)])
        .expect("a freshly derived single entry cannot conflict")
}

/// Encode a stored §3.1 hash for a text column as `v1:<seq-hex>:<base64url>`
/// (spec 35 §3.5). The sequence is eight lowercase hex digits of the 4-byte
/// big-endian prefix.
///
/// # Errors
///
/// Returns [`RingError::MalformedHash`] when `stored` is not [`HASH_LEN`]
/// bytes.
pub fn encode_text(stored: &[u8]) -> Result<String, RingError> {
    let (sequence, mac) = split_stored(stored)?;
    Ok(format!(
        "{TEXT_PREFIX}{sequence:08x}:{}",
        URL_SAFE_NO_PAD.encode(mac)
    ))
}

/// Decode the §3.5 text form back into the canonical §3.1 bytes. Strict:
/// lowercase padded hex, no base64 padding, canonical base64url only.
///
/// # Errors
///
/// Returns [`RingError::MalformedHash`] for any deviation from the canonical
/// text form, including `$argon2id$` PHC strings (branch on
/// [`is_phc_hash`] first when the column mixes both forms).
pub fn decode_text(text: &str) -> Result<Vec<u8>, RingError> {
    let rest = text
        .strip_prefix(TEXT_PREFIX)
        .ok_or(RingError::MalformedHash)?;
    let (sequence_hex, mac_b64) = rest.split_once(':').ok_or(RingError::MalformedHash)?;
    if sequence_hex.len() != SEQ_LEN * 2
        || !sequence_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(RingError::MalformedHash);
    }
    let sequence = u32::from_str_radix(sequence_hex, 16).map_err(|_| RingError::MalformedHash)?;
    let mac = URL_SAFE_NO_PAD
        .decode(mac_b64)
        .map_err(|_| RingError::MalformedHash)?;
    if mac.len() != KEY_LEN || URL_SAFE_NO_PAD.encode(&mac) != mac_b64 {
        return Err(RingError::MalformedHash);
    }
    let mut stored = Vec::with_capacity(HASH_LEN);
    stored.extend(sequence.to_be_bytes());
    stored.extend(mac);
    Ok(stored)
}

/// Whether a text-column value is an argon2id PHC hash (password-reset OTPs
/// and other low-entropy material; spec 35 §3.5).
#[must_use]
pub fn is_phc_hash(text: &str) -> bool {
    text.starts_with(PHC_ARGON2ID_PREFIX)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    const SECRET_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    /// 0x00..0x1f, matching [`SECRET_B64`]; expanded from the base64url form
    /// because `core::array::from_fn` is not const-stable on this toolchain.
    const KEY_RANGE: [u8; KEY_LEN] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];
    const KEY_AA: [u8; KEY_LEN] = [0xAA; KEY_LEN];
    const NOW_SECS: u64 = 1_700_000_000;

    fn secret_bytes() -> [u8; KEY_LEN] {
        let decoded = URL_SAFE_NO_PAD.decode(SECRET_B64).expect("vector");
        decoded.try_into().expect("32-byte vector")
    }

    /// Secret bytes 32..63: the secret of the R1 vector in
    /// [`token::hash_secret`]'s own test, reused for cross-crate pinning.
    fn token_vector_secret() -> [u8; KEY_LEN] {
        core::array::from_fn(|index| u8::try_from(index + 32).expect("small vector index"))
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn hash_is_sequence_prefixed_peppered_hmac() {
        // Byte pin of the canonical section 3.1 layout: sequence 1 big-endian,
        // then HMAC-SHA256(HKDF-Expand(key, "libre/token-hash/v1"), secret).
        let now = at(NOW_SECS);
        let ring =
            KeyRing::new([KeyEntry::new(FEATURE_TOKEN_HASH, 1, KEY_RANGE)]).expect("single entry");
        let secret = token_vector_secret();
        let stored = ring.hash(FEATURE_TOKEN_HASH, &secret, now).expect("hash");

        assert_eq!(
            hex::encode(&stored),
            "00000001d9c5abd3f7c93ea40bf2162954f118c1dc39078f33c3564a147baa6812a381e2"
        );
        assert_eq!(stored.len(), HASH_LEN);
        assert!(
            ring.verify(FEATURE_TOKEN_HASH, &secret, &stored, now)
                .expect("verify")
        );
        assert_eq!(
            encode_text(&stored).expect("encode"),
            "v1:00000001:2cWr0_fJPqQL8hYpVPEYwdw5B48zw1ZKFHuqaBKjgeI"
        );
    }

    #[test]
    fn sequence_encoding_is_big_endian_and_active_is_highest_live() {
        let now = at(NOW_SECS);
        let ring = KeyRing::new([
            KeyEntry::new(FEATURE_TOKEN_HASH, 1, KEY_RANGE),
            KeyEntry::new(FEATURE_TOKEN_HASH, 2, KEY_AA),
            KeyEntry::new(FEATURE_TOKEN_HASH, 3, KEY_AA).with_starts_at(at(u64::from(u32::MAX))),
        ])
        .expect("ring");

        let stored = ring
            .hash(FEATURE_TOKEN_HASH, &secret_bytes(), now)
            .expect("hash");
        // Sequence 2 is active because sequence 3 has not started yet.
        assert_eq!(
            hex::encode(&stored),
            "00000002b7bc3cd7fe53b1f29c8c3ef7ccb00b7c44250a6e09b2206a26625492e5b4aea5"
        );
        assert_eq!(
            ring.active_entry(FEATURE_TOKEN_HASH, now)
                .expect("active")
                .sequence(),
            2
        );
        assert_eq!(ring.sequences(FEATURE_TOKEN_HASH), vec![1, 2, 3]);
    }

    #[test]
    fn rotation_verifies_old_sequence_then_rehashes_to_active() {
        let now = at(NOW_SECS);
        let ring = KeyRing::new([
            KeyEntry::new(FEATURE_TOKEN_HASH, 1, KEY_RANGE),
            KeyEntry::new(FEATURE_TOKEN_HASH, 2, KEY_AA).with_starts_at(now),
        ])
        .expect("ring");
        // Mint before sequence 2 starts: the row carries sequence 1.
        let stale = ring
            .hash(FEATURE_TOKEN_HASH, &secret_bytes(), at(1))
            .expect("hash under sequence 1");
        assert_eq!(&stale[..4], &[0, 0, 0, 1]);

        assert!(
            ring.verify(FEATURE_TOKEN_HASH, &secret_bytes(), &stale, now)
                .expect("old sequence still verifies")
        );

        let rehashed = ring
            .rehash_if_stale(FEATURE_TOKEN_HASH, &secret_bytes(), &stale, now)
            .expect("rehash")
            .expect("stale sequence re-hashes");
        assert_eq!(&rehashed[..4], &[0, 0, 0, 2]);
        assert!(
            ring.verify(FEATURE_TOKEN_HASH, &secret_bytes(), &rehashed, now)
                .expect("verify new")
        );
        assert!(
            ring.rehash_if_stale(FEATURE_TOKEN_HASH, &secret_bytes(), &rehashed, now)
                .expect("current sequence needs no work")
                .is_none()
        );
    }

    #[test]
    fn deleted_sequence_never_verifies_or_rehashes() {
        let now = at(NOW_SECS);
        let ring = KeyRing::new([
            KeyEntry::new(FEATURE_TOKEN_HASH, 1, KEY_RANGE).with_deletes_at(at(1_500_000_000)),
            KeyEntry::new(FEATURE_TOKEN_HASH, 2, KEY_AA).with_starts_at(now),
        ])
        .expect("ring");
        let stale = ring
            .hash(FEATURE_TOKEN_HASH, &secret_bytes(), at(1))
            .expect("hash under live sequence 1");

        assert!(
            !ring
                .verify(FEATURE_TOKEN_HASH, &secret_bytes(), &stale, now)
                .expect("deleted sequence reports false, not an error")
        );
        assert!(
            ring.rehash_if_stale(FEATURE_TOKEN_HASH, &secret_bytes(), &stale, now)
                .expect("deleted rehash")
                .is_none()
        );
    }

    #[test]
    fn verification_rejects_wrong_secret_and_malformed_hashes() {
        let now = at(NOW_SECS);
        let ring = KeyRing::new([KeyEntry::new(FEATURE_TOKEN_HASH, 1, KEY_RANGE)]).expect("entry");
        let stored = ring
            .hash(FEATURE_TOKEN_HASH, &secret_bytes(), now)
            .expect("hash");
        let mut wrong = secret_bytes();
        wrong[0] ^= 1;

        assert!(
            !ring
                .verify(FEATURE_TOKEN_HASH, &wrong, &stored, now)
                .expect("wrong secret")
        );
        assert!(
            ring.verify(FEATURE_TOKEN_HASH, &secret_bytes(), &stored[..35], now)
                .is_err_and(|error| matches!(error, RingError::MalformedHash))
        );
        assert!(
            !ring
                .verify(FEATURE_TOKEN_HASH, &secret_bytes(), &[0; HASH_LEN], now)
                .expect("unknown sequence reports false")
        );
    }

    #[test]
    fn empty_and_unknown_rings_refuse_to_hash() {
        let now = at(NOW_SECS);
        assert!(
            KeyRing::default()
                .hash(FEATURE_TOKEN_HASH, &secret_bytes(), now)
                .is_err_and(|error| matches!(error, RingError::NoActiveKey { .. }))
        );
        let ring = KeyRing::new([KeyEntry::new(FEATURE_ENVELOPE, 1, KEY_RANGE)]).expect("entry");
        assert!(
            ring.hash(FEATURE_TOKEN_HASH, &secret_bytes(), now)
                .is_err_and(|error| matches!(error, RingError::NoActiveKey { .. }))
        );
    }

    #[test]
    fn duplicate_sequence_is_rejected() {
        assert!(
            KeyRing::new([
                KeyEntry::new(FEATURE_TOKEN_HASH, 1, KEY_RANGE),
                KeyEntry::new(FEATURE_TOKEN_HASH, 1, KEY_AA),
            ])
            .is_err_and(|error| matches!(error, RingError::DuplicateEntry { sequence: 1, .. }))
        );
    }

    #[test]
    fn first_boot_chain_is_deterministic_from_the_root_key() {
        let now = at(NOW_SECS);
        let ring = first_boot_ring(&KEY_RANGE, now);
        assert_eq!(
            ring.active_entry(FEATURE_TOKEN_HASH, now)
                .expect("active")
                .sequence(),
            FIRST_SEQUENCE
        );
        let stored = ring
            .hash(FEATURE_TOKEN_HASH, &secret_bytes(), now)
            .expect("hash");

        assert_eq!(
            first_boot_secret(&KEY_RANGE).as_slice(),
            hex::decode("a0a47d816840a87e99af118dbd0240f4f09e9f181b16a556b8801f10fc940556")
                .expect("vector")
        );
        assert_eq!(
            hex::encode(&stored),
            "0000000148afa6d53f5ae519d5d52ecf221fc3bcf703c45f1e94657f1db40be23dc8d346"
        );
    }

    #[test]
    fn text_form_roundtrips_and_rejects_everything_else() {
        let stored: Vec<u8> = [vec![0, 0, 1, 2], vec![7u8; 32]].concat();
        let text = encode_text(&stored).expect("encode");
        assert_eq!(
            text,
            "v1:00000102:BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"
        );
        assert_eq!(decode_text(&text).expect("decode"), stored);

        for candidate in [
            String::new(),
            "v1:00000102".to_owned(),
            "v1:000001:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            "v1:00000102:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            "v1:0000010G:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            "v1:0000010A:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$0hZU77hfG4K3".to_owned(),
            format!("v1:00000102:{}", "A".repeat(42)),
            // 43 chars but noncanonical: the final symbol carries set bits
            // beyond the 32-byte payload.
            format!("v1:00000102:{}B", "A".repeat(42)),
        ] {
            assert!(
                decode_text(&candidate)
                    .is_err_and(|error| matches!(error, RingError::MalformedHash)),
                "accepted {candidate:?}"
            );
        }
        assert!(is_phc_hash(
            "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$0hZU77hfG4K3"
        ));
        assert!(!is_phc_hash(&text));
    }

    #[test]
    fn debug_output_redacts_key_material() {
        let entry = KeyEntry::new(FEATURE_TOKEN_HASH, 1, KEY_AA);
        let raw = format!("{:?}", entry.secret());
        let entry_debug = format!("{entry:?}");
        let ring_debug = format!("{:?}", KeyRing::new([entry]).expect("entry"));

        assert!(entry_debug.contains("<redacted>"));
        assert!(!entry_debug.contains(&raw));
        assert!(!ring_debug.contains(&raw));
    }

    // ---------------------------------------------------------------------
    // Rotation matrix (spec 35 section 6 step P5): insert keeps the old
    // sequence verifiable for the keep-old window, then unreadable.
    // ---------------------------------------------------------------------

    const KEEP_OLD: Duration = Duration::from_secs(3_600);

    #[test]
    fn insert_retires_the_previous_sequence_within_the_keep_old_window() {
        let now = at(NOW_SECS);
        let secret = secret_bytes();
        let mut ring =
            KeyRing::new([KeyEntry::new(FEATURE_TOKEN_HASH, 1, KEY_RANGE)]).expect("one");
        let old = ring
            .hash(FEATURE_TOKEN_HASH, &secret, now)
            .expect("hash under 1");

        let before = ring.rotation_decision(FEATURE_TOKEN_HASH, now);
        assert_eq!(
            (before.signing, ring.next_sequence(FEATURE_TOKEN_HASH)),
            (Some(1), 2)
        );

        let outcome = ring
            .insert(FEATURE_TOKEN_HASH, KEY_AA, KEEP_OLD, now)
            .expect("rotate in sequence 2");
        assert_eq!(outcome.sequence, 2);
        assert_eq!(outcome.superseded, Some(1));
        assert_eq!(outcome.superseded_deletes_at, Some(now + KEEP_OLD));

        // Inside the window: old hashes still verify and slide upward.
        let in_window = ring.rotation_decision(FEATURE_TOKEN_HASH, now);
        assert_eq!(in_window.signing, Some(2));
        assert_eq!(in_window.verifying, vec![1, 2]);
        assert_eq!(in_window.unreadable, Vec::new());
        assert!(
            ring.verify(FEATURE_TOKEN_HASH, &secret, &old, now)
                .expect("window verify")
        );
        let rehashed = ring
            .rehash_if_stale(FEATURE_TOKEN_HASH, &secret, &old, now)
            .expect("rehash")
            .expect("stale rows re-hash onto the signing sequence");
        assert_eq!(&rehashed[..4], &[0, 0, 0, 2]);
        let statuses = ring.list_with_state(FEATURE_TOKEN_HASH, now);
        assert_eq!(statuses[0].state, SequenceState::Retiring);
        assert_eq!(statuses[1].state, SequenceState::Active);

        // After the window: the old sequence is unreadable, so rows that
        // never verified again in time are effectively revoked (section 3.3).
        let later = now + KEEP_OLD;
        let after = ring.rotation_decision(FEATURE_TOKEN_HASH, later);
        assert_eq!(after.signing, Some(2));
        assert_eq!(after.verifying, vec![2]);
        assert_eq!(after.unreadable, vec![1]);
        assert!(
            !ring
                .verify(FEATURE_TOKEN_HASH, &secret, &old, later)
                .expect("post-window fails closed")
        );
        assert!(
            ring.rehash_if_stale(FEATURE_TOKEN_HASH, &secret, &old, later)
                .expect("post-window rehash")
                .is_none()
        );
        let statuses = ring.list_with_state(FEATURE_TOKEN_HASH, later);
        assert_eq!(statuses[0].state, SequenceState::Expired);
        assert_eq!(statuses[0].deletes_at, Some(now + KEEP_OLD));
        assert_eq!(statuses[1].state, SequenceState::Active);
    }

    #[test]
    fn insert_never_disturbs_an_announced_retirement() {
        let now = at(NOW_SECS);
        let mut ring =
            KeyRing::new([KeyEntry::new(FEATURE_TOKEN_HASH, 1, KEY_RANGE)]).expect("one");
        let first = ring
            .insert(FEATURE_TOKEN_HASH, KEY_AA, KEEP_OLD, now)
            .expect("rotate in 2");
        ring.insert(FEATURE_TOKEN_HASH, KEY_RANGE, KEEP_OLD, now + KEEP_OLD / 2)
            .expect("rotate in 3");

        // Sequence 1 keeps its original schedule; only the previous signing
        // sequence gets a new one, and it is now + window of the second call.
        assert_eq!(first.superseded_deletes_at, Some(now + KEEP_OLD));
        assert_eq!(
            ring.entry(FEATURE_TOKEN_HASH, 1).expect("one").deletes_at,
            Some(now + KEEP_OLD)
        );
        assert_eq!(
            ring.entry(FEATURE_TOKEN_HASH, 2).expect("two").deletes_at,
            Some(now + KEEP_OLD / 2 + KEEP_OLD)
        );
        assert_eq!(ring.sequences(FEATURE_TOKEN_HASH), vec![1, 2, 3]);
    }

    #[test]
    fn insert_without_a_window_leaves_the_previous_sequence_live() {
        let now = at(NOW_SECS);
        let mut ring =
            KeyRing::new([KeyEntry::new(FEATURE_TOKEN_HASH, 1, KEY_RANGE)]).expect("one");
        let outcome = ring
            .insert(FEATURE_TOKEN_HASH, KEY_AA, Duration::MAX, now)
            .expect("rotate in 2");
        // `now + Duration::MAX` overflows, which leaves the superseded
        // sequence unscheduled: no retirement window at all.
        assert_eq!(outcome.superseded_deletes_at, None);
        let far_future = at(NOW_SECS * 4);
        let decision = ring.rotation_decision(FEATURE_TOKEN_HASH, far_future);
        assert_eq!(decision.signing, Some(2));
        assert_eq!(decision.verifying, vec![1, 2]);
        assert_eq!(decision.unreadable, Vec::new());
    }

    #[test]
    fn insert_always_uses_the_next_free_slot() {
        let now = at(NOW_SECS);
        // A gapped history (rows retired and hard-deleted out of band): the
        // next slot follows the highest surviving sequence, never a hole.
        let mut ring = KeyRing::new([
            KeyEntry::new(FEATURE_TOKEN_HASH, 1, KEY_RANGE),
            KeyEntry::new(FEATURE_TOKEN_HASH, 4, KEY_AA),
        ])
        .expect("gapped ring");
        assert_eq!(ring.next_sequence(FEATURE_TOKEN_HASH), 5);
        let outcome = ring
            .insert(FEATURE_TOKEN_HASH, KEY_RANGE, KEEP_OLD, now)
            .expect("rotate in 5");
        assert_eq!(outcome.sequence, 5);
        assert_eq!(ring.sequences(FEATURE_TOKEN_HASH), vec![1, 4, 5]);
        assert_eq!(ring.next_sequence(FEATURE_TOKEN_HASH), 6);
        assert_eq!(ring.next_sequence(FEATURE_ENVELOPE), FIRST_SEQUENCE);
    }

    #[test]
    fn retire_now_is_immediate_idempotent_and_unknown_is_false() {
        let now = at(NOW_SECS);
        let secret = secret_bytes();
        let mut ring = KeyRing::new([
            KeyEntry::new(FEATURE_TOKEN_HASH, 1, KEY_RANGE),
            KeyEntry::new(FEATURE_TOKEN_HASH, 2, KEY_AA),
        ])
        .expect("ring");
        let stored = ring
            .hash(FEATURE_TOKEN_HASH, &secret, now)
            .expect("hash under 2");
        assert_eq!(
            ring.rotation_decision(FEATURE_TOKEN_HASH, now).signing,
            Some(2)
        );

        assert!(ring.retire_now(FEATURE_TOKEN_HASH, 1, now));
        assert!(ring.retire_now(FEATURE_TOKEN_HASH, 1, now), "idempotent");
        assert!(
            !ring.retire_now(FEATURE_TOKEN_HASH, 77, now),
            "unknown sequence"
        );

        let decision = ring.rotation_decision(FEATURE_TOKEN_HASH, now);
        assert_eq!(decision.signing, Some(2));
        assert_eq!(decision.verifying, vec![2]);
        assert_eq!(decision.unreadable, vec![1]);
        // `stored` was hashed under sequence 2; only retiring that sequence
        // can make it fail closed.
        assert!(ring.retire_now(FEATURE_TOKEN_HASH, 2, now));
        assert!(
            !ring
                .verify(FEATURE_TOKEN_HASH, &secret, &stored, now)
                .expect("retired fails closed")
        );

        // Retiring the signing sequence is pure mechanism: the caller (the
        // rotation service) refuses it, the ring answers with no active key.
        assert!(ring.retire_now(FEATURE_TOKEN_HASH, 2, now));
        assert_eq!(
            ring.rotation_decision(FEATURE_TOKEN_HASH, now).signing,
            None
        );
        assert!(
            ring.hash(FEATURE_TOKEN_HASH, &secret, now)
                .is_err_and(|error| matches!(error, RingError::NoActiveKey { .. }))
        );
    }

    #[test]
    fn a_future_starts_at_sequence_is_pending_but_still_verifies() {
        let now = at(NOW_SECS);
        let secret = secret_bytes();
        let ring = KeyRing::new([
            KeyEntry::new(FEATURE_TOKEN_HASH, 1, KEY_RANGE),
            KeyEntry::new(FEATURE_TOKEN_HASH, 2, KEY_AA).with_starts_at(at(NOW_SECS * 2)),
        ])
        .expect("ring");
        let statuses = ring.list_with_state(FEATURE_TOKEN_HASH, now);
        assert_eq!(statuses[0].state, SequenceState::Active);
        assert_eq!(statuses[1].state, SequenceState::Pending);
        // Verification honors deletes_at only (section 3.2), so a pending
        // sequence is in the verifying set and verifies a stored hash that
        // carries it; in practice none of its rows exist yet because it
        // never signed anything before its starts_at.
        let signed_after_start = ring
            .hash(FEATURE_TOKEN_HASH, &secret, at(NOW_SECS * 2))
            .expect("sequence 2 signs once started");
        assert_eq!(&signed_after_start[..4], &[0, 0, 0, 2]);
        assert!(
            ring.verify(FEATURE_TOKEN_HASH, &secret, &signed_after_start, now)
                .expect("pending sequence still verifies")
        );
        let decision = ring.rotation_decision(FEATURE_TOKEN_HASH, now);
        assert_eq!(decision.signing, Some(1));
        assert_eq!(decision.verifying, vec![1, 2]);
    }

    #[test]
    fn rotation_decision_and_next_sequence_on_an_empty_ring() {
        let now = at(NOW_SECS);
        let ring = KeyRing::default();
        let decision = ring.rotation_decision(FEATURE_TOKEN_HASH, now);
        assert_eq!(decision.feature, FEATURE_TOKEN_HASH);
        assert_eq!(decision.signing, None);
        assert_eq!(decision.verifying, Vec::new());
        assert_eq!(decision.unreadable, Vec::new());
        assert_eq!(ring.next_sequence(FEATURE_TOKEN_HASH), FIRST_SEQUENCE);
        assert_eq!(ring.list_with_state(FEATURE_TOKEN_HASH, now), Vec::new());
    }
}

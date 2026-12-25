//! Minting, parsing, and canonical peppered-HMAC storage hashes for `ldv_`
//! credentials.
//!
//! Token secrets are 256-bit full-entropy values, so they are stored as
//! `sequence(4BE) || HMAC-SHA256(k_tok(sequence), secret)` against the
//! `token_hash` keyring (spec 35 section 3.1), never argon2id. The legacy
//! argon2id token hasher is removed without a feature flag (spec 35 section
//! 3.4: no durable argon2 token rows ever existed): [`TokenHasher::verify`]
//! accepts only the `v1:<seq-hex>:<base64url>` form and rejects
//! `$argon2id$` records. Low-entropy material (passwords, OTPs) stays
//! argon2id in [`super::passwords`].

use std::{fmt, sync::Arc, time::SystemTime};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use libredev_crypto::ring::{self, FEATURE_TOKEN_HASH, FIRST_SEQUENCE, KeyEntry, KeyRing};

pub const TOKEN_PREFIX: &str = "ldv_";
pub const ID_LEN: usize = 12;
pub const SECRET_LEN: usize = 43;
pub const TOKEN_TYPES: [&str; 7] = ["at", "pat", "ot", "ag", "pr", "dl", "px"];

const SECRET_BYTES: usize = 32;

const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("token is malformed: expected `ldv_<type>_<id12>_<secret43>`")]
    Malformed,
    #[error("unknown token type segment")]
    UnknownType,
    #[error("random bytes unavailable: {0}")]
    Entropy(#[from] getrandom::Error),
    #[error("token hash failed: {0}")]
    Hash(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TokenParts<'a> {
    pub kind: &'a str,
    pub id: &'a str,
    pub secret: &'a str,
}

impl fmt::Debug for TokenParts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenParts")
            .field("kind", &self.kind)
            .field("id", &self.id)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// # Errors
///
/// Returns an error when the operating system random source fails.
pub fn rand_bytes(buf: &mut [u8]) -> Result<(), TokenError> {
    getrandom::fill(buf)?;
    Ok(())
}

/// # Errors
///
/// Returns an error when the operating system random source fails.
pub fn random_base64url<const N: usize>() -> Result<String, TokenError> {
    let mut bytes = [0u8; N];
    rand_bytes(&mut bytes)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn sample_base62(len: usize) -> Result<String, TokenError> {
    const UNBIASED_LIMIT: u16 = 248;
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 128];
    while out.len() < len {
        rand_bytes(&mut buf)?;
        for byte in buf {
            if u16::from(byte) < UNBIASED_LIMIT {
                out.push(BASE62[usize::from(byte) % BASE62.len()] as char);
                if out.len() == len {
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// Returns `(id, secret, full)`. Only a hash of `secret` is persisted.
///
/// # Errors
///
/// Returns an error when the operating system random source fails or `kind` is
/// not registered.
pub fn mint(kind: &str) -> Result<(String, String, String), TokenError> {
    if !TOKEN_TYPES.contains(&kind) {
        return Err(TokenError::UnknownType);
    }
    let id = sample_base62(ID_LEN)?;
    let secret = random_base64url::<32>()?;
    let full = format!("{TOKEN_PREFIX}{kind}_{id}_{secret}");
    Ok((id, secret, full))
}

/// # Errors
///
/// Returns an error for a non-canonical layout, alphabet, length, or type.
pub fn parse(raw: &str) -> Result<TokenParts<'_>, TokenError> {
    let rest = raw
        .strip_prefix(TOKEN_PREFIX)
        .ok_or(TokenError::Malformed)?;
    let (kind, rest) = rest.split_once('_').ok_or(TokenError::Malformed)?;
    if !TOKEN_TYPES.contains(&kind) {
        return Err(TokenError::UnknownType);
    }
    let (id, secret) = rest.split_once('_').ok_or(TokenError::Malformed)?;
    if id.len() != ID_LEN || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(TokenError::Malformed);
    }
    if secret.len() != SECRET_LEN
        || !secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || URL_SAFE_NO_PAD
            .decode(secret)
            .map_or(true, |decoded| decoded.len() != 32)
    {
        return Err(TokenError::Malformed);
    }
    Ok(TokenParts { kind, id, secret })
}

fn decode_secret(secret: &str) -> Result<[u8; SECRET_BYTES], TokenError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(secret)
        .map_err(|_| TokenError::Malformed)?;
    let fixed: [u8; SECRET_BYTES] = decoded.try_into().map_err(|_| TokenError::Malformed)?;
    if URL_SAFE_NO_PAD.encode(fixed) != secret {
        return Err(TokenError::Malformed);
    }
    Ok(fixed)
}

/// Canonical peppered-HMAC hasher over the `token_hash` keyring
/// (spec 35 section 3). Stateless apart from the ring handle.
///
/// The handle is a [`SharedTokenRing`], so the hashers cloned from one
/// service (authn store, OAuth2 minter, provisioner verifier, …) all observe
/// the SAME live view: a rotation or retirement that swaps the ring through
/// [`SharedTokenRing::swap`] changes every clone's behavior without
/// reconstructing any consumer (spec 35 sections 3.2/3.3/6 P5 live-ring
/// rule). Constructions that are handed a plain `KeyRing` snapshot start a
/// fresh shared ring nobody publishes to, which behaves exactly like the
/// old immutable `Arc<KeyRing>` field.
#[derive(Debug, Clone)]
pub struct TokenHasher {
    ring: Arc<SharedTokenRing>,
}

/// One mutable `token_hash` ring view shared by every clone of every
/// consumer built on it. Readers take the short read lock only long enough
/// to clone the inner `Arc<KeyRing>`, so hashing never holds a lock across
/// work; writers (rotation apply, the `ring_sync` listener) swap in a fully
/// formed ring, never mutate in place.
///
/// The generation travels under the same lock as the snapshot. A verification
/// cache can therefore tie an entry to one exact view rather than to a ring
/// pointer and a separately sampled counter.
#[derive(Debug)]
pub struct SharedTokenRing {
    current: std::sync::RwLock<VersionedRing>,
}

#[derive(Debug)]
struct VersionedRing {
    ring: Arc<KeyRing>,
    generation: u64,
}

impl Default for SharedTokenRing {
    fn default() -> Self {
        Self {
            current: std::sync::RwLock::new(VersionedRing {
                ring: Arc::new(KeyRing::default()),
                generation: 0,
            }),
        }
    }
}

impl SharedTokenRing {
    /// Start a shared view over `ring`.
    #[must_use]
    pub fn new(ring: KeyRing) -> Arc<Self> {
        Arc::new(Self {
            current: std::sync::RwLock::new(VersionedRing {
                ring: Arc::new(ring),
                generation: 0,
            }),
        })
    }

    /// Current ring snapshot (cheap `Arc` clone).
    #[must_use]
    pub fn snapshot(&self) -> Arc<KeyRing> {
        self.read().0
    }

    /// Replace the live ring and return the previous snapshot. Every
    /// `TokenHasher` clone sharing this handle adopts from this call on, and
    /// every verification-cache entry tied to an earlier generation misses.
    pub fn swap(&self, ring: KeyRing) -> Arc<KeyRing> {
        self.replace(Arc::new(ring))
    }

    /// Replace the live ring with an already-shared snapshot. Adoption is a
    /// generation boundary even when the caller reuses an equivalent `Arc`.
    pub fn adopt(&self, ring: Arc<KeyRing>) -> Arc<KeyRing> {
        self.replace(ring)
    }

    fn replace(&self, ring: Arc<KeyRing>) -> Arc<KeyRing> {
        let mut guard = match self.current.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let generation = guard
            .generation
            .checked_add(1)
            .expect("shared token-ring generation exhausted");
        std::mem::replace(
            &mut *guard,
            VersionedRing {
                ring,
                generation,
            },
        )
        .ring
    }

    fn read(&self) -> (Arc<KeyRing>, u64) {
        let guard = match self.current.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        (Arc::clone(&guard.ring), guard.generation)
    }
}

/// The exact ring view and sequence deadline behind one successful secret
/// verification. Cache entries carry this context; it is never constructed
/// for a failed verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RingVerification {
    pub generation: u64,
    pub not_after: Option<SystemTime>,
}

impl Default for TokenHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenHasher {
    /// Development hasher with one fresh random ring sequence that dies with
    /// the process: tokens minted here stop verifying on restart (spec 35
    /// section 2's ephemeral-key rule). Durable assemblies must construct via
    /// [`Self::from_root_key`] or [`Self::with_ring`]; the server boot
    /// assembly owns that choice and its refusal rules.
    ///
    /// # Panics
    ///
    /// If the operating-system RNG fails, which is fatal for credential
    /// hashing anyway.
    #[must_use]
    pub fn new() -> Self {
        let key = libredev_crypto::rng::random::<SECRET_BYTES>()
            .expect("operating-system entropy is required to hash credentials");
        Self::with_ring(
            KeyRing::new([KeyEntry::new(FEATURE_TOKEN_HASH, FIRST_SEQUENCE, key)])
                .expect("one fresh entry cannot conflict"),
        )
    }

    /// Durable boot path: a first-boot ring seeded deterministically from the
    /// deployment root key (spec 35 sections 2 and 4.5). Callers persist the
    /// seeded `(token_hash, 1)` row through the database store; the
    /// derivation is deterministic so concurrent first boots converge.
    #[must_use]
    pub fn from_root_key(root_key: &[u8; SECRET_BYTES]) -> Self {
        Self::with_ring(ring::first_boot_ring(root_key, SystemTime::now()))
    }

    /// Full ring view, including rotation history, loaded by the store. The
    /// ring becomes a private shared view: clones of this hasher share it,
    /// but nothing outside adopts updates. Durable assemblies that must
    /// adopt rotation without a restart hand the same [`SharedTokenRing`]
    /// handle to every consumer through [`Self::with_shared_ring`].
    #[must_use]
    pub fn with_ring(ring: KeyRing) -> Self {
        Self {
            ring: SharedTokenRing::new(ring),
        }
    }

    /// Live-ring construction: the hasher reads through `ring` on every
    /// operation, so a later [`SharedTokenRing::swap`] (rotation apply or
    /// the epoch listener) reaches this hasher and every clone of it —
    /// rotation and retirement adopt without reconstructing the consumer
    /// (spec 35 section 6 P5 live-ring rule).
    #[must_use]
    pub fn with_shared_ring(ring: Arc<SharedTokenRing>) -> Self {
        Self { ring }
    }

    /// The shared handle behind this hasher, for assemblies that publish
    /// rotation/retirement updates into it.
    #[must_use]
    pub fn shared_ring(&self) -> Arc<SharedTokenRing> {
        Arc::clone(&self.ring)
    }

    /// Current ring snapshot (cheap `Arc` clone), for store paths that
    /// mirror hasher decisions outside the hash/verify helpers.
    #[must_use]
    pub fn ring_snapshot(&self) -> Arc<KeyRing> {
        self.ring.snapshot()
    }

    /// Generation of the current shared view, for cache lookup validation.
    pub(crate) fn ring_generation(&self) -> u64 {
        self.ring.read().1
    }

    /// Verify against one atomic ring snapshot and return the cache context
    /// only when verification succeeds. `not_after` is the stored sequence's
    /// own `deletes_at`, so a cache entry can never outlive real sequence
    /// expiry even when no listener swap happens at that instant.
    pub(crate) fn verify_for_cache(
        &self,
        secret: &str,
        stored_hash: &str,
    ) -> Option<RingVerification> {
        let (snapshot, generation) = self.ring.read();
        let secret = decode_secret(secret).ok()?;
        let stored = ring::decode_text(stored_hash).ok()?;
        let now = SystemTime::now();
        if !snapshot
            .verify(FEATURE_TOKEN_HASH, &secret, &stored, now)
            .unwrap_or(false)
        {
            return None;
        }
        let sequence = u32::from_be_bytes(stored.get(..4)?.try_into().ok()?);
        let not_after = snapshot
            .list_with_state(FEATURE_TOKEN_HASH, now)
            .into_iter()
            .find(|status| status.sequence == sequence)
            .and_then(|status| status.deletes_at);
        Some(RingVerification {
            generation,
            not_after,
        })
    }

    /// Cheap deterministic hasher for tests. Test-only: never select this in
    /// server assembly (spec 18 section 6 item 2's test-params rule).
    #[must_use]
    pub fn test_default() -> Self {
        Self::from_root_key(&[3; SECRET_BYTES])
    }

    /// Sequence new hashes carry, when any live sequence exists.
    #[must_use]
    pub fn active_sequence(&self) -> Option<u32> {
        self.ring
            .snapshot()
            .active_entry(FEATURE_TOKEN_HASH, SystemTime::now())
            .map(KeyEntry::sequence)
    }

    /// Canonical section 3.1 bytes (`sequence(4BE) || HMAC-SHA256(...)`) for
    /// bytea columns such as `api_keys.hashed_secret`.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError::Malformed`] for a non-canonical secret,
    /// [`TokenError::Hash`] when the ring has no active sequence or the MAC
    /// fails.
    pub fn hash_secret_bytes(&self, secret: &str) -> Result<Vec<u8>, TokenError> {
        let ring = self.ring.snapshot();
        ring.hash(
            FEATURE_TOKEN_HASH,
            &decode_secret(secret)?,
            SystemTime::now(),
        )
        .map_err(|error| TokenError::Hash(error.to_string()))
    }

    /// Text-column form `v1:<seq-hex>:<base64url hmac>` (spec 35 section
    /// 3.5), used for the in-memory store and `one_time_keys` login codes.
    ///
    /// # Errors
    ///
    /// As [`Self::hash_secret_bytes`].
    pub fn hash_secret(&self, secret: &str) -> Result<String, TokenError> {
        let stored = self.hash_secret_bytes(secret)?;
        ring::encode_text(&stored).map_err(|error| TokenError::Hash(error.to_string()))
    }

    #[must_use]
    pub fn verify(&self, secret: &str, stored_hash: &str) -> bool {
        // `$argon2id$` records (and anything else non-canonical) fail closed:
        // argon2 token hashing was removed outright (spec 35 section 3.4).
        let Ok(stored) = ring::decode_text(stored_hash) else {
            return false;
        };
        self.verify_bytes(secret, &stored)
    }

    /// Bytea-form verification against the raw section 3.1 layout.
    #[must_use]
    pub fn verify_bytes(&self, secret: &str, stored_hash: &[u8]) -> bool {
        let Ok(secret) = decode_secret(secret) else {
            return false;
        };
        self.ring
            .snapshot()
            .verify(FEATURE_TOKEN_HASH, &secret, stored_hash, SystemTime::now())
            .unwrap_or(false)
    }

    /// Sliding re-hash (spec 35 section 3.3): when `stored_hash` verifies
    /// under a retired-but-not-deleted sequence, return the re-hashed value
    /// under the active sequence for the caller to persist best-effort on
    /// the same request path. `None` means nothing to do (current, invalid,
    /// or unavailable).
    #[must_use]
    pub fn rehash_if_stale(&self, secret: &str, stored_hash: &str) -> Option<String> {
        let secret = decode_secret(secret).ok()?;
        let stored = ring::decode_text(stored_hash).ok()?;
        let rehashed = self
            .ring
            .snapshot()
            .rehash_if_stale(FEATURE_TOKEN_HASH, &secret, &stored, SystemTime::now())
            .ok()??;
        ring::encode_text(&rehashed).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    /// base64url of bytes 32..=63, the secret the independent HMAC vectors in
    /// libredev-crypto's ring suite are computed over.
    const RING_VECTOR_SECRET: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";

    fn wrong_secret() -> String {
        SECRET.replacen('E', "F", 1)
    }

    #[test]
    fn mint_parse_roundtrip_across_registered_types() {
        for kind in ["at", "pat", "ot", "pr"] {
            let (id, secret, full) = mint(kind).unwrap();
            let parts = parse(&full).unwrap();
            assert_eq!(
                (parts.kind, parts.id, parts.secret),
                (kind, id.as_str(), secret.as_str())
            );
        }
        assert!(matches!(mint("zz"), Err(TokenError::UnknownType)));
        assert!(mint("lic").is_err());
    }

    #[test]
    fn parser_rejects_mutations() {
        let (id, secret, full) = mint("pat").unwrap();
        assert!(parse(&full).is_ok());
        assert!(parse(&full.replacen("ldv_", "other_", 1)).is_err());
        assert!(parse(&format!("ldv_pat_{}_{}", &id[..11], secret)).is_err());
        assert!(parse(&format!("ldv_pat_{id}_{}", &secret[..42])).is_err());
        assert!(parse(&format!("{full}_trailing")).is_err());
        assert!(parse(&format!("ldv_zzz_{id}_{secret}")).is_err());
    }

    #[test]
    fn stored_hash_is_the_canonical_text_format() {
        // Byte pin through the ring: sequence 1 big-endian plus the
        // independent HMAC vector, expressed as the section 3.5 text form.
        let key: [u8; 32] = core::array::from_fn(|index| u8::try_from(index).expect("small key"));
        let hasher = TokenHasher::with_ring(
            KeyRing::new([KeyEntry::new(FEATURE_TOKEN_HASH, 1, key)]).expect("entry"),
        );

        let stored = hasher.hash_secret(RING_VECTOR_SECRET).expect("hash");
        assert_eq!(
            stored,
            "v1:00000001:2cWr0_fJPqQL8hYpVPEYwdw5B48zw1ZKFHuqaBKjgeI"
        );
        assert_eq!(
            hex::encode(hasher.hash_secret_bytes(RING_VECTOR_SECRET).expect("bytes")),
            "00000001d9c5abd3f7c93ea40bf2162954f118c1dc39078f33c3564a147baa6812a381e2"
        );
        assert_eq!(hasher.active_sequence(), Some(1));
        assert!(hasher.verify(RING_VECTOR_SECRET, &stored));
        assert!(!hasher.verify(&wrong_secret(), &stored));
    }

    #[test]
    fn root_key_derivation_is_deterministic_across_hashers() {
        // Independent vector: root 0..31 seeds row material a0a47d816840a87e
        // and therefore this sequence-1 hash.
        let root: [u8; 32] = core::array::from_fn(|index| u8::try_from(index).unwrap_or(u8::MAX));
        let first = TokenHasher::from_root_key(&root);
        let second = TokenHasher::from_root_key(&root);
        let stored = first.hash_secret(SECRET).expect("hash");
        assert_eq!(
            stored,
            "v1:00000001:SK-m1T9a5RnV1S7PIh_DvPcDxF8elGV_HbQL4j3I00Y"
        );
        assert!(second.verify(SECRET, &stored));
        assert!(!TokenHasher::from_root_key(&[4; 32]).verify(SECRET, &stored));
    }

    #[test]
    fn test_default_uses_the_same_canonical_construction() {
        let hasher = TokenHasher::test_default();
        let stored = hasher.hash_secret(SECRET).expect("hash");
        assert_eq!(
            stored,
            "v1:00000001:CDa-sviYw5dHu_7p1PxnNvUiJkTEvsUaLtfyYQ3b9Zg"
        );
        assert!(hasher.verify(SECRET, &stored));
    }

    #[test]
    fn argon2id_token_hashes_are_removed_not_feature_flagged() {
        // No durable argon2 token rows ever existed (spec 35 section 3.4),
        // so old-format records simply fail closed. There is no code path
        // that can verify them: absence asserted by behavior.
        let hasher = TokenHasher::test_default();
        let legacy = "$argon2id$v=19$m=8192,t=1,p=1$c2FsdHNhbHRzYWx0MTI$0hZU77hfG4K3kQ0P";
        assert!(!hasher.verify(SECRET, legacy));
        assert!(!hasher.verify(SECRET, ""));
        assert!(!hasher.verify(
            SECRET,
            "000000012cWr0_fJPqQL8hYpVPEYwdw5B48zw1ZKFHuqaBKjgeI"
        ));
        assert!(
            TokenHasher::test_default()
                .hash_secret(SECRET)
                .expect("hash")
                .starts_with("v1:00000001:")
        );
        assert!(!legacy.starts_with("v1:"));
    }

    #[test]
    fn hash_and_verify_reject_noncanonical_secrets() {
        let hasher = TokenHasher::test_default();
        assert!(matches!(
            hasher.hash_secret("not-base64!!"),
            Err(TokenError::Malformed)
        ));
        assert!(matches!(
            hasher.hash_secret(&SECRET[..42]),
            Err(TokenError::Malformed)
        ));
        assert!(!hasher.verify(
            "short",
            "v1:00000001:2cWr0_fJPqQL8hYpVPEYwdw5B48zw1ZKFHuqaBKjgeI"
        ));
    }

    #[test]
    fn rotation_rehashes_stale_sequences_and_honors_deletes_at() {
        let key_one: [u8; 32] = [0xA1; 32];
        let key_two: [u8; 32] = [0xB2; 32];
        // 2100-01-01; `from_hours` (clippy's pick) is not stable yet.
        #[allow(clippy::duration_suboptimal_units)]
        let future = std::time::UNIX_EPOCH + std::time::Duration::from_secs(4_102_444_800);
        let stale_ring = KeyRing::new([
            KeyEntry::new(FEATURE_TOKEN_HASH, 1, key_one),
            KeyEntry::new(FEATURE_TOKEN_HASH, 2, key_two).with_starts_at(future),
        ])
        .expect("ring");
        let stale = TokenHasher::with_ring(stale_ring);
        let stored = stale.hash_secret(SECRET).expect("hash under sequence 1");
        assert!(stored.starts_with("v1:00000001:"));

        let rotated = KeyRing::new([
            KeyEntry::new(FEATURE_TOKEN_HASH, 1, key_one),
            KeyEntry::new(FEATURE_TOKEN_HASH, 2, key_two),
        ])
        .expect("ring");
        let rotated = TokenHasher::with_ring(rotated);
        assert!(rotated.verify(SECRET, &stored));
        let rehashed = rotated
            .rehash_if_stale(SECRET, &stored)
            .expect("stale row re-hashes");
        assert!(rehashed.starts_with("v1:00000002:"));
        assert!(rotated.verify(SECRET, &rehashed));
        assert!(rotated.rehash_if_stale(SECRET, &rehashed).is_none());
        assert!(rotated.rehash_if_stale(&wrong_secret(), &stored).is_none());

        let deleted = KeyRing::new([
            KeyEntry::new(FEATURE_TOKEN_HASH, 1, key_one).with_deletes_at(std::time::UNIX_EPOCH),
            KeyEntry::new(FEATURE_TOKEN_HASH, 2, key_two),
        ])
        .expect("ring");
        let deleted = TokenHasher::with_ring(deleted);
        assert!(!deleted.verify(SECRET, &stored));
        assert!(deleted.rehash_if_stale(SECRET, &stored).is_none());
    }

    #[test]
    fn random_dev_hashers_never_verify_each_others_tokens() {
        let stored = TokenHasher::new().hash_secret(SECRET).expect("hash");
        assert!(!TokenHasher::new().verify(SECRET, &stored));
        assert!(!TokenHasher::test_default().verify(SECRET, &stored));
    }

    #[test]
    fn shared_ring_swaps_reach_every_clone_without_reconstruction() {
        // One live handle, two independently cloned hashers (the minter and
        // verifier roles of the live-ring contract): a swap must change the
        // signing sequence of BOTH, and a retirement must make the retired
        // sequence refuse verification in BOTH, with no hasher rebuilt.
        let key_one: [u8; 32] = [0xA1; 32];
        let key_two: [u8; 32] = [0xB2; 32];
        let shared = SharedTokenRing::new(
            KeyRing::new([KeyEntry::new(FEATURE_TOKEN_HASH, 1, key_one)]).expect("entry"),
        );
        let minter = TokenHasher::with_shared_ring(Arc::clone(&shared));
        let verifier = minter.clone();
        assert_eq!(minter.active_sequence(), Some(1));

        let stored = minter.hash_secret(SECRET).expect("hash under sequence 1");
        assert!(stored.starts_with("v1:00000001:"));

        let mut rotated = KeyRing::new([
            KeyEntry::new(FEATURE_TOKEN_HASH, 1, key_one),
            KeyEntry::new(FEATURE_TOKEN_HASH, 2, key_two),
        ])
        .expect("rotated ring");
        shared.swap(rotated);
        assert_eq!(minter.active_sequence(), Some(2));
        assert_eq!(verifier.active_sequence(), Some(2));
        // Old row still verifies (retiring window) and slides upward.
        assert!(verifier.verify(SECRET, &stored));
        assert!(
            minter
                .rehash_if_stale(SECRET, &stored)
                .expect("stale slides")
                .starts_with("v1:00000002:")
        );

        // Retirement: drop sequence 1's entry from the live view; both
        // clones refuse the old hash without any reconstruction.
        let retired = KeyRing::new([KeyEntry::new(FEATURE_TOKEN_HASH, 2, key_two)]).expect("ring");
        shared.swap(retired);
        assert!(
            !verifier.verify(SECRET, &stored),
            "clone adopted the retirement"
        );
        assert!(!minter.verify(SECRET, &stored), "minter adopted too");
    }

    #[test]
    fn cache_generation_tracks_schedule_material_and_retirement_mutations() {
        let key_one = [0xA1; 32];
        let key_two = [0xB2; 32];
        let now = SystemTime::now();
        let first_deadline = now + std::time::Duration::from_secs(3_600);
        let maximum_deadline = now + std::time::Duration::from_secs(7_200);
        let shared = SharedTokenRing::new(
            KeyRing::new([
                KeyEntry::new(FEATURE_TOKEN_HASH, 1, key_one)
                    .with_deletes_at(first_deadline),
                KeyEntry::new(FEATURE_TOKEN_HASH, 2, key_two)
                    .with_deletes_at(maximum_deadline),
            ])
            .expect("initial ring"),
        );
        let hasher = TokenHasher::with_shared_ring(Arc::clone(&shared));
        let stored_under_one = TokenHasher::with_ring(
            KeyRing::new([KeyEntry::new(FEATURE_TOKEN_HASH, 1, key_one)]).expect("sequence one"),
        )
        .hash_secret(SECRET)
        .expect("stored sequence-one hash");

        let initial = hasher
            .verify_for_cache(SECRET, &stored_under_one)
            .expect("initial verification");
        assert_eq!(initial.generation, 0);
        assert_eq!(initial.not_after, Some(first_deadline));

        // Pull the NON-MAXIMUM sequence forward without changing sequence
        // count, maximum sequence, or the maximum deletes_at.
        let pulled_forward = now + std::time::Duration::from_secs(60);
        shared.swap(
            KeyRing::new([
                KeyEntry::new(FEATURE_TOKEN_HASH, 1, key_one)
                    .with_deletes_at(pulled_forward),
                KeyEntry::new(FEATURE_TOKEN_HASH, 2, key_two)
                    .with_deletes_at(maximum_deadline),
            ])
            .expect("pulled-forward ring"),
        );
        let pulled = hasher
            .verify_for_cache(SECRET, &stored_under_one)
            .expect("still-live pulled-forward sequence");
        assert_eq!(pulled.generation, 1);
        assert_eq!(pulled.not_after, Some(pulled_forward));

        // Adoption that clears sequence-one material is another generation
        // boundary, and the old credential can no longer produce a context.
        shared.adopt(Arc::new(
            KeyRing::new([
                KeyEntry::new(FEATURE_TOKEN_HASH, 2, key_two)
                    .with_deletes_at(maximum_deadline),
            ])
            .expect("material-cleared ring"),
        ));
        assert_eq!(hasher.ring_generation(), 2);
        assert!(hasher.verify_for_cache(SECRET, &stored_under_one).is_none());

        // Retirement with material still present and a repeated adopt both
        // advance the generation; neither can reuse an earlier cache entry.
        shared.swap(
            KeyRing::new([KeyEntry::new(FEATURE_TOKEN_HASH, 2, key_two)
                .with_deletes_at(std::time::UNIX_EPOCH)])
            .expect("retired ring"),
        );
        assert_eq!(hasher.ring_generation(), 3);
        let retired_snapshot = shared.snapshot();
        shared.adopt(retired_snapshot);
        assert_eq!(hasher.ring_generation(), 4);
    }

    #[test]
    fn snapshot_constructed_hashers_stay_frozen_when_their_ring_is_swapped_by_others() {
        // with_ring starts a PRIVATE shared view: a clone sees the same
        // object, but there is no external handle to swap, matching the
        // historical immutable-snapshot behavior of boot code paths until
        // the boot lane adopts SharedTokenRing wiring.
        let hasher = TokenHasher::with_ring(
            KeyRing::new([KeyEntry::new(FEATURE_TOKEN_HASH, 1, [0xA1; 32])]).expect("entry"),
        );
        let stored = hasher.hash_secret(SECRET).expect("hash");
        let same_view = hasher.clone();
        same_view
            .shared_ring()
            .swap(KeyRing::new([KeyEntry::new(FEATURE_TOKEN_HASH, 9, [0xB2; 32])]).expect("ring"));
        // The clone shared the handle, so the swap is visible to the
        // original as well: sequence 1 is gone and verification fails
        // closed. This asserts clones and the handle are ONE view.
        assert_eq!(hasher.active_sequence(), Some(9));
        assert!(!hasher.verify(SECRET, &stored));
    }
}

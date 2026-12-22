//! Property harness for `libredev-agent-token` (spec 18 §6 item 20, lane
//! GAP-P): the agent-token parse surface accepts exactly the canonical
//! `ldv_ag_<id12>_<secret43>` grammar over its whole domain, rejects every
//! other registered type and every non-canonical spelling, and its peppered
//! hash verification is bound to the exact (root key, secret, hash) triple.
//! Generalizes the fixed vectors in the crate's unit tests; pure in-process.
//!
//! Determinism: case counts are fixed and forking is disabled; a failing
//! seed is persisted to `proptest-regressions/libredev-agent-token/
//! token_properties.txt` and must be committed for CI replay.
//!
//! Canonical 43-character base64url secrets are generated structurally: 42
//! characters from the `URL_SAFE_NO_PAD` alphabet, then a final character at an
//! alphabet index divisible by 4 (only its top four bits carry data, so the
//! encoding is canonical exactly when the last symbol's low two bits are
//! zero). No encoder is needed and no dependency is added beyond proptest.

use libredev_agent_token::{AgentToken, TokenError};
use proptest::prelude::*;
use proptest::sample::select;

fn config() -> ProptestConfig {
    let mut config = ProptestConfig::with_cases(256);
    config.fork = false;
    config
}

/// Registered types other than `ag` whose canonical spellings an agent
/// parser must refuse.
static FOREIGN_TYPES: [&str; 5] = ["at", "pat", "ot", "pr", "dl"];

fn canonical_agent() -> impl Strategy<Value = (String, String)> {
    (
        r"[a-zA-Z0-9]{12}",
        r"[a-zA-Z0-9_-]{42}",
        r"[AEIMQUYcgkosw048]",
    )
        .prop_map(|(id, head, last)| {
            let secret = format!("{head}{last}");
            (format!("ldv_ag_{id}_{secret}"), id)
        })
}

proptest! {
    #![proptest_config(config())]

    /// Every canonical agent spelling parses, preserves its lookup id, and
    /// renders back identically through `as_str`, `Display`, and `FromStr`.
    #[test]
    fn canonical_agents_roundtrip((spelling, id) in canonical_agent()) {
        let token = AgentToken::parse(&spelling).expect("canonical agent token parses");

        assert_eq!(token.id(), id);
        assert_eq!(token.as_str(), spelling);
        assert_eq!(token.to_string(), spelling);
        assert_eq!(spelling.parse::<AgentToken>().expect("FromStr matches parse"), token);
    }

    /// Valid canonical tokens of every other registered type are refused,
    /// generalized from the fixed type-swap list in the unit tests.
    #[test]
    fn other_registered_types_are_refused(
        kind in select(&FOREIGN_TYPES[..]),
        id in r"[a-zA-Z0-9]{12}",
        head in r"[a-zA-Z0-9_-]{42}",
        last in r"[AEIMQUYcgkosw048]",
    ) {
        let raw = format!("ldv_{kind}_{id}_{head}{last}");
        assert!(
            matches!(AgentToken::parse(&raw), Err(TokenError::InvalidFormat)),
            "agent parser accepted type {kind:?}"
        );
    }

    /// Unregistered type segments never parse (either the shared grammar
    /// rejects them or the type gate does).
    #[test]
    fn unregistered_types_are_refused(
        kind in r"[a-z]{1,4}",
        id in r"[a-zA-Z0-9]{12}",
        head in r"[a-zA-Z0-9_-]{42}",
        last in r"[AEIMQUYcgkosw048]",
    ) {
        prop_assume!(kind != "ag");
        let raw = format!("ldv_{kind}_{id}_{head}{last}");
        assert!(AgentToken::parse(&raw).is_err(), "accepted type segment {kind:?}");
    }

    /// Non-canonical base64url secrets (nonzero trailing bits) are refused
    /// even though they decode to 32 bytes, generalized across all 48
    /// non-canonical final symbols.
    ///
    /// 43 chars carry 258 bits for 32 bytes: only the final TWO bits
    /// must be zero, so the canonical endings are the 16 symbols with
    /// alphabet index % 4 == 0 and these 48 are their complement.
    #[test]
    fn non_canonical_secret_endings_are_refused(
        id in r"[a-zA-Z0-9]{12}",
        head in r"[a-zA-Z0-9_-]{42}",
        last in r"[abdefhijlmnpqrtuvxyzBCDFGHJKLNOPRSTVWXZ1235679_-]",
    ) {
        let raw = format!("ldv_ag_{id}_{head}{last}");
        assert!(
            matches!(AgentToken::parse(&raw), Err(TokenError::InvalidFormat)),
            "accepted non-canonical secret ending {last:?}"
        );
    }

    /// The fuzz gate: arbitrary Unicode input never panics the parser (every
    /// outcome is a value or an error).
    #[test]
    fn arbitrary_input_never_panics(raw in any::<String>()) {
        let _result = AgentToken::parse(&raw);
    }

    /// Verification is bound to the exact triple: the peppered hash accepts
    /// only its own token under its own root key. A changed root key, any
    /// single-character change inside the 43-character secret field, or a
    /// mutated/stored-hash length change never yields `true`.
    #[test]
    fn verification_is_bound_to_root_secret_and_hash(
        (spelling, _id) in canonical_agent(),
        root_key in any::<[u8; 32]>(),
        root_bit in 0..256usize,
        position in 0..43usize,
        replacement in r"[a-zA-Z0-9_-]",
    ) {
        let token = AgentToken::parse(&spelling).expect("canonical agent token parses");
        let stored = token.hash(&root_key).expect("hash");
        assert!(AgentToken::verify(&root_key, &spelling, &stored).expect("canonical pair verifies"));

        let mut wrong_root = root_key;
        wrong_root[root_bit / 8] ^= 1 << (root_bit % 8);
        assert!(
            !AgentToken::verify(&wrong_root, &spelling, &stored).expect("wrong-root verify runs"),
            "wrong root key verified the token"
        );

        let replacement: char = replacement.chars().next().expect("single-char regex");
        let mut chars: Vec<char> = spelling.chars().collect();
        let index = 20 + (position % 43); // inside the secret field of the 63-byte form
        prop_assume!(chars[index] != replacement);
        chars[index] = replacement;
        let candidate: String = chars.into_iter().collect();
        if let Ok(valid) = AgentToken::verify(&root_key, &candidate, &stored) {
            assert!(!valid, "tampered secret {candidate:?} verified");
        }

        let mut mutated_hash = stored;
        mutated_hash[position % 32] ^= 1 << (position % 8);
        assert!(
            !AgentToken::verify(&root_key, &spelling, &mutated_hash).expect("mutated-hash verify runs"),
            "mutated stored hash verified the token"
        );
        assert!(matches!(
            AgentToken::verify(&root_key, &spelling, &stored[..31]),
            Err(TokenError::InvalidHashLength)
        ));
        assert!(matches!(
            AgentToken::verify(&root_key, &spelling, &[stored.as_slice(), &[0_u8]].concat()),
            Err(TokenError::InvalidHashLength)
        ));
    }

    /// `PartialEq` on parsed tokens is exactly string identity over the
    /// canonical domain (constant-time comparison cannot collapse distinct
    /// tokens or split identical ones).
    #[test]
    fn equality_matches_string_identity(
        (spelling_a, _id_a) in canonical_agent(),
        (spelling_b, _id_b) in canonical_agent(),
    ) {
        let a = AgentToken::parse(&spelling_a).expect("canonical a");
        let b = AgentToken::parse(&spelling_b).expect("canonical b");
        assert_eq!(a == b, spelling_a == spelling_b);
    }

    /// Hashing is deterministic: the same token under the same root key
    /// always produces the same 32-byte storage hash.
    #[test]
    fn hash_is_deterministic((spelling, _id) in canonical_agent(), root_key in any::<[u8; 32]>()) {
        let token = AgentToken::parse(&spelling).expect("canonical agent token parses");
        assert_eq!(token.hash(&root_key).expect("first"), token.hash(&root_key).expect("second"));
    }
}

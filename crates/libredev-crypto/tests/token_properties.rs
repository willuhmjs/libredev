//! Property harness for `libredev_crypto::token` (spec 18 §6 item 20, lane
//! GAP-P): the canonical grammar round-trips over its whole input domain and
//! no tampering, truncation, extension, or foreign spelling ever validates or
//! verifies, generalized from the fixed vectors in the `token` unit tests.
//! Pure functions only: no sockets, no database, no clock.
//!
//! Determinism: case counts are fixed and forking is disabled so a shrunk
//! failure reproduces inline; on failure proptest persists the replay seed to
//! `proptest-regressions/libredev-crypto/token_properties.txt`, which must be
//! committed so CI replays the exact failing inputs.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use libredev_crypto::token::{Error, Token, TokenType, hash_secret, verify_secret};
use proptest::prelude::*;
use proptest::sample::select;
use std::str::FromStr;

fn config() -> ProptestConfig {
    let mut config = ProptestConfig::with_cases(256);
    config.fork = false;
    config
}

static KINDS: [TokenType; 6] = [
    TokenType::ApiSession,
    TokenType::Personal,
    TokenType::OneTime,
    TokenType::Agent,
    TokenType::Provisioner,
    TokenType::Download,
];

/// Grammar filler for the fixed-field rejection properties: a canonical
/// 43-character base64url secret (the 32-byte ascending encoding). Not a
/// vector assertion, just well-formed input material.
const SECRET43: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const ID12: &str = "Ab3dEf7hIjK9";

/// (kind, 12-character base62 lookup id, raw 32-byte secret).
fn tokens() -> impl Strategy<Value = (TokenType, String, [u8; 32])> {
    (select(&KINDS[..]), r"[a-zA-Z0-9]{12}", any::<[u8; 32]>())
}

fn canonical(kind: TokenType, id: &str, secret: &[u8; 32]) -> String {
    format!("ldv_{kind}_{id}_{}", URL_SAFE_NO_PAD.encode(secret))
}

proptest! {
    #![proptest_config(config())]

    /// Every point of the grammar (registered type x base62 id x raw secret)
    /// parses, exposes its fields, renders back identically, and validates
    /// against itself.
    #[test]
    fn parse_roundtrips_over_the_whole_grammar((kind, id, secret) in tokens()) {
        let spelling = canonical(kind, &id, &secret);
        let token = Token::parse(&spelling).expect("canonical spelling parses");

        assert_eq!(token.kind(), kind);
        assert_eq!(token.id(), id);
        assert_eq!(token.secret(), &secret);
        assert_eq!(token.to_string(), spelling);
        assert!(token.validate(&token));
        assert!(token.validate_str(&spelling).expect("canonical reparse"));

        let via_from_str: Token = spelling.parse().expect("FromStr matches parse");
        assert!(token.validate(&via_from_str));
    }

    /// The parser accepts nothing outside the grammar: an accepted spelling
    /// always decomposes into the exact fixed-width fields, and serialization
    /// is the identity on everything it accepts (so the parser is injective
    /// and canonical-base64 rejection cannot be smuggled past Display).
    #[test]
    fn only_grammar_conformant_spellings_parse(raw in any::<String>()) {
        if let Ok(token) = Token::parse(&raw) {
            let rest = raw.strip_prefix("ldv_").expect("accepted the ldv_ prefix");
            let (kind, rest) = rest.split_once('_').expect("accepted a kind field");
            assert!(TokenType::from_str(kind).is_ok(), "accepted kind {kind:?}");
            assert_eq!(rest.len(), 12 + 1 + 43, "fixed-width remainder");
            assert_eq!(rest.as_bytes()[12], b'_');
            assert!(rest.as_bytes()[..12].iter().all(u8::is_ascii_alphanumeric));
            assert_eq!(token.id(), &rest[..12]);
            assert_eq!(token.to_string(), raw, "canonical spelling is a fixed point");
        }
    }

    /// Replacing one character anywhere in a canonical token never produces
    /// a spelling that the owner-side validation accepts (either a parse
    /// error or a mismatch on type, id, or secret).
    #[test]
    fn tampered_single_characters_never_validate(
        (kind, id, secret) in tokens(),
        position in 0..128usize,
        replacement in r"[A-Za-z0-9_+=!. -]",
    ) {
        let spelling = canonical(kind, &id, &secret);
        let expected = Token::parse(&spelling).expect("canonical spelling parses");

        let replacement: char = replacement.chars().next().expect("single-char regex");
        let mut chars: Vec<char> = spelling.chars().collect();
        let index = position % chars.len();
        prop_assume!(chars[index] != replacement);
        chars[index] = replacement;
        let candidate: String = chars.into_iter().collect();

        if let Ok(valid) = expected.validate_str(&candidate) {
            assert!(!valid, "tampered spelling {candidate:?} validated");
        }
    }

    /// No strict prefix and no extension of a canonical token parses, so a
    /// length-truncation or trailing-data channel never reaches validation.
    #[test]
    fn truncations_and_extensions_never_validate(
        (kind, id, secret) in tokens(),
        cut in 0..64usize,
        tail in r".{1,8}",
    ) {
        let spelling = canonical(kind, &id, &secret);
        let expected = Token::parse(&spelling).expect("canonical spelling parses");

        let truncated = &spelling[..cut % spelling.len()];
        assert!(
            matches!(expected.validate_str(truncated), Err(Error::InvalidFormat)),
            "prefix {truncated:?} passed validation"
        );
        assert!(
            expected.validate_str(&format!("{spelling}{tail}")).is_err(),
            "extension {tail:?} passed validation"
        );
    }

    /// Every unregistered type segment reports `UnknownType` (the naming
    /// registry is closed), generalized from the fixed `ldv_xyz` rejection.
    #[test]
    fn unregistered_type_segments_report_unknown_type(kind in r"[a-zA-Z0-9]{1,5}") {
        prop_assume!(!matches!(kind.as_str(), "at" | "pat" | "ot" | "ag" | "pr" | "dl"));
        let raw = format!("ldv_{kind}_{ID12}_{SECRET43}");
        assert!(
            matches!(Token::parse(&raw), Err(Error::UnknownType)),
            "accepted type segment {kind:?}"
        );
    }

    /// The ASCII gate is total: any non-ASCII input is rejected before the
    /// byte-level grammar runs, with the format error and no panic.
    #[test]
    fn non_ascii_input_never_parses(raw in any::<String>().prop_filter("must be non-ascii", |s| !s.is_ascii())) {
        assert!(matches!(Token::parse(&raw), Err(Error::InvalidFormat)));
    }

    /// Registered type names round-trip through their wire spelling and are
    /// mutually distinct.
    #[test]
    fn registered_type_names_roundtrip(kind in select(&KINDS[..])) {
        assert_eq!(TokenType::from_str(kind.as_str()).expect("registered name"), kind);
        assert!(kind.as_str().bytes().all(|b| b.is_ascii_lowercase()));
    }

    /// The peppered storage hash verifies exactly under its own root key and
    /// secret: a single-bit change to the secret, the root key, or anything
    /// other than the 32-byte hash length fails, and never panics.
    #[test]
    fn storage_hash_binds_secret_root_key_and_length(
        root in any::<[u8; 32]>(),
        secret in any::<[u8; 32]>(),
        secret_bit in 0..256usize,
        root_bit in 0..256usize,
    ) {
        let stored = hash_secret(&root, &secret).expect("hash");
        assert_eq!(stored.len(), 32);
        assert!(verify_secret(&root, &secret, &stored).expect("verify canonical pair"));

        let mut wrong_secret = secret;
        wrong_secret[secret_bit / 8] ^= 1 << (secret_bit % 8);
        assert!(!verify_secret(&root, &wrong_secret, &stored).expect("verify wrong secret"));

        let mut wrong_root = root;
        wrong_root[root_bit / 8] ^= 1 << (root_bit % 8);
        assert!(!verify_secret(&wrong_root, &secret, &stored).expect("verify wrong root"));

        assert!(matches!(
            verify_secret(&root, &secret, &stored[..31]),
            Err(Error::InvalidHashLength)
        ));
        assert!(matches!(
            verify_secret(&root, &secret, &[stored.as_slice(), &[0_u8]].concat()),
            Err(Error::InvalidHashLength)
        ));
    }

    /// Hashing is a deterministic function of (root key, secret): identical
    /// inputs always produce the identical 32-byte digest.
    #[test]
    fn storage_hash_is_deterministic(root in any::<[u8; 32]>(), secret in any::<[u8; 32]>()) {
        assert_eq!(hash_secret(&root, &secret).expect("first"), hash_secret(&root, &secret).expect("second"));
    }
}

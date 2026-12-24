//! Property harness for the pure security predicates of `libredev-server`
//! (spec 18 §6 item 20, lane GAP-P): the `csrf::decide` decision matrix,
//! exact-match CSRF exemption lookup, `constant_time_eq`, the wildcard app
//! host grammar (`parse_app_host`), the ES256 app-token verifier
//! (round-trip, audience separation, host/subject/issuer/request binding,
//! tamper and cross-key refusal, TTL clamping, expiry bounds, sign-in
//! replay), and the `authn::tokens` parser plus peppered `TokenHasher`, all
//! over generated inputs rather than the fixed vectors pinned by the
//! existing suite. Pure in-process functions: no sockets, no database, no
//! Argon2 cost (the only key material is ephemeral P-256 generation).
//!
//! Determinism: case counts are fixed and forking is disabled; a failing
//! seed is persisted to `proptest-regressions/libredev-server/
//! security_properties.txt` and must be committed for CI replay.

use axum::http::Method;
use chrono::{Duration, TimeZone, Utc};
use libredev_server::apps::{
    APP_GRANT_AUDIENCE, APP_SIGNIN_AUDIENCE, APP_TOKEN_TTL_MAX, AppJtiSet, AppTarget,
    AppTokenError, AppTokenSigner, parse_app_host, parse_audience, verify_app_grant,
    verify_app_signin,
};
use libredev_server::authn::middleware::QUERY_TOKEN_ROUTES;
use libredev_server::authn::tokens::{
    self as authn_tokens, TOKEN_TYPES, TokenError as AuthnTokenError, TokenHasher,
};
use libredev_server::middleware::csrf::{self, CSRF_EXEMPT_PATHS, Decision};
use proptest::prelude::*;
use proptest::sample::select;
use uuid::Uuid;

fn config() -> ProptestConfig {
    let mut config = ProptestConfig::with_cases(256);
    config.fork = false;
    config
}

/// Lighter budget for properties that mint ES256 keys per case.
fn key_config() -> ProptestConfig {
    let mut config = ProptestConfig::with_cases(64);
    config.fork = false;
    config
}

// ---------------------------------------------------------------------
// csrf::decide and the exemption table
// ---------------------------------------------------------------------

static METHODS: [Method; 9] = [
    Method::GET,
    Method::HEAD,
    Method::OPTIONS,
    Method::POST,
    Method::PUT,
    Method::PATCH,
    Method::DELETE,
    Method::TRACE,
    Method::CONNECT,
];

static SEC_FETCH_SITES: [Option<&str>; 8] = [
    None,
    Some("cross-site"),
    Some("same-origin"),
    Some("same-site"),
    Some("none"),
    Some(""),
    Some("Cross-Site"),
    Some("cross-site "),
];

/// The registered parser domain, pinned by assignment to `TOKEN_TYPES` so a
/// new credential type fails to compile until this harness acknowledges it.
/// As of the workspace-proxy lane the seventh entry is `px`, the
/// registration-plane credential; the parser property below must enumerate
/// it, and the fixed cases at the bottom of the file pin its scoping.
static SERVER_TOKEN_TYPES: [&str; 7] = TOKEN_TYPES;

/// Spec 10 rules 1-4 restated as an executable reference: safe methods and
/// cookie-less requests are exempt; a bearer credential or a session-token
/// echo satisfies the guard; only an unprotected cookie-authenticated
/// mutation with the exact `cross-site` marker hard-rejects, everything
/// else demands the CSRF header.
fn reference_decision(
    method: &Method,
    has_session_cookie: bool,
    bearer: bool,
    echo_matches_cookie: bool,
    sec_fetch_site: Option<&str>,
) -> Decision {
    let safe = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    if safe || !has_session_cookie || bearer || echo_matches_cookie {
        Decision::Exempt
    } else if sec_fetch_site == Some("cross-site") {
        Decision::RejectCrossSite
    } else {
        Decision::RequireToken
    }
}

// ---------------------------------------------------------------------
// wildcard app host grammar
// ---------------------------------------------------------------------

/// Non-empty `[a-zA-Z0-9-]` label that cannot contain the `--` separator,
/// matching what `parse_app_host` accepts without ambiguity.
fn clean_label() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("a".to_owned()),
        r"[a-zA-Z0-9][a-zA-Z0-9-]{1,14}[a-zA-Z0-9]",
    ]
    .prop_filter("label must not carry the -- separator", |s| {
        !s.contains("--")
    })
}

fn slug_label() -> impl Strategy<Value = String> {
    prop_oneof![Just("v".to_owned()), r"[a-z][a-z0-9-]{1,10}[a-z0-9]"]
        .prop_filter("slug must not carry the -- separator", |s| {
            !s.contains("--")
        })
}

static ZONES: [&str; 2] = ["apps.example.com", "wild.card.test"];

/// Canonical base64url secret material (43 characters) for the
/// `authn::tokens` grammar, generated structurally: 42 alphabet characters
/// plus a final character at an alphabet index divisible by 4.
fn canonical_secret43() -> impl Strategy<Value = String> {
    (r"[a-zA-Z0-9_-]{42}", r"[AEIMQUYcgkosw048]").prop_map(|(head, last)| format!("{head}{last}"))
}

/// Complement of the canonical 43-char secret endings: 43 base64url
/// chars carry 258 bits for 32 bytes, so only the final TWO bits must be
/// zero - exactly the 16 symbols in `canonical_secret43` end a valid
/// spelling; these 48 must all be refused.
const NONCANONICAL_LAST_CLASS: &str = "[abdefhijlmnpqrtuvxyzBCDFGHJKLNOPRSTVWXZ1235679_-]";

proptest! {
    #![proptest_config(config())]

    /// The pure decision matrix equals the spec-10 reference over the full
    /// input domain (method, cookie presence, bearer, echo, `Sec-Fetch-Site`
    /// including case and trailing-space variants), generalizing the pinned
    /// matrix rows in the module's unit tests.
    #[test]
    fn csrf_decide_matches_the_spec_matrix(
        method in prop_oneof![
            select(&METHODS[..]),
            r"[A-Z]{1,10}".prop_map(|name| Method::from_bytes(name.as_bytes())
                .expect("uppercase ASCII is a valid method token")),
        ],
        has_session_cookie in any::<bool>(),
        bearer in any::<bool>(),
        echo_matches_cookie in any::<bool>(),
        sec_fetch_site in select(&SEC_FETCH_SITES[..]),
    ) {
        let decision = csrf::decide(&method, has_session_cookie, bearer, echo_matches_cookie, sec_fetch_site);
        assert_eq!(decision, reference_decision(&method, has_session_cookie, bearer, echo_matches_cookie, sec_fetch_site));
    }

    /// `constant_time_eq` is exactly slice equality for arbitrary inputs
    /// (including unequal lengths, which it short-circuits).
    #[test]
    fn constant_time_eq_agrees_with_slice_equality(
        a in prop::collection::vec(any::<u8>(), 0..40),
        b in prop::collection::vec(any::<u8>(), 0..40),
    ) {
        assert_eq!(csrf::constant_time_eq(&a, &b), a == b);
        assert!(csrf::constant_time_eq(&a, &a));
    }

    /// The exemption table matches exact strings only: wrapping any listed
    /// path with a prefix or suffix (including regex-flavoured characters)
    /// never matches, and deleting any character never matches. This
    /// generalizes the golden anchored-table test to every edit of every
    /// entry.
    #[test]
    fn csrf_exemptions_match_only_exact_paths(
        path in select(CSRF_EXEMPT_PATHS),
        prefix in r"/?[a-z]{0,6}",
        suffix in r"[a-z/?*+.]{0,6}",
        delete_position in 0..64usize,
    ) {
        let wrapped = format!("{prefix}{path}{suffix}");
        if wrapped == path {
            assert!(CSRF_EXEMPT_PATHS.contains(&wrapped.as_str()));
        } else {
            assert!(!CSRF_EXEMPT_PATHS.contains(&wrapped.as_str()), "prefix/suffix {wrapped:?} matched");
        }
        let mut chars: Vec<char> = path.chars().collect();
        chars.remove(delete_position % chars.len());
        let shortened: String = chars.into_iter().collect();
        assert!(!CSRF_EXEMPT_PATHS.contains(&shortened.as_str()), "shortened {shortened:?} matched");
    }

    /// Slug-shaped wildcard hosts parse back exactly: the slug, workspace,
    /// and owner labels survive verbatim, and no `https_upstream` flag is
    /// invented for the slug shape.
    #[test]
    fn slug_hosts_parse_back(slug in slug_label(), workspace in clean_label(), owner in clean_label(), zone in select(&ZONES[..])) {
        let host = format!("{slug}--{workspace}--{owner}.{zone}");
        let parsed = parse_app_host(&host).unwrap_or_else(|| panic!("slug host {host:?} rejected"));
        assert_eq!(parsed.target, AppTarget::SubdomainApp { slug: slug.clone() });
        assert_eq!(parsed.workspace, workspace);
        assert_eq!(parsed.owner, owner);
        assert!(!parsed.https_upstream);
    }

    /// Port-shaped wildcard hosts parse back exactly: the numeric port is
    /// dialed without the `s` suffix, and the suffix only sets
    /// `https_upstream`.
    #[test]
    fn port_hosts_parse_back(
        port in 1_u16..=65535,
        https in any::<bool>(),
        agent in clean_label(),
        workspace in clean_label(),
        owner in clean_label(),
        zone in select(&ZONES[..]),
    ) {
        let label = if https { format!("{port}s") } else { port.to_string() };
        let host = format!("{label}--{agent}--{workspace}--{owner}.{zone}");
        let parsed = parse_app_host(&host).unwrap_or_else(|| panic!("port host {host:?} rejected"));
        assert_eq!(parsed.target, AppTarget::Port { port, agent_name: agent.clone() });
        assert_eq!(parsed.https_upstream, https);
        assert_eq!(parsed.workspace, workspace);
        assert_eq!(parsed.owner, owner);
    }

    /// Whatever the parser accepts obeys the structural invariants (a zone
    /// dot, non-empty separator-free labels, a nonzero port for the port
    /// shape, a digit-free leftmost label for the slug shape) and it never
    /// panics on arbitrary input.
    #[test]
    fn parsed_hosts_satisfy_the_grammar_invariants(host in any::<String>()) {
        if let Some(parsed) = parse_app_host(&host) {
            assert!(host.contains('.'));
            assert!(!parsed.owner.is_empty() && !parsed.workspace.is_empty());
            assert!(!parsed.owner.contains("--") && !parsed.workspace.contains("--"));
            match &parsed.target {
                AppTarget::Port { port, agent_name } => {
                    assert!(*port > 0);
                    assert!(!agent_name.is_empty() && !agent_name.contains("--"));
                }
                AppTarget::SubdomainApp { slug } => {
                    assert_ne!(slug, "");
                    assert!(!slug.as_bytes()[0].is_ascii_digit(), "digit-leading label {slug:?} accepted");
                    assert!(!parsed.https_upstream);
                }
            }
        }
    }

    /// A host without a zone dot (and a host with an empty zone) can never
    /// be app traffic.
    #[test]
    fn hosts_without_a_zone_dot_never_parse(label in r"[a-zA-Z0-9_.-]{0,60}".prop_filter("no dot", |s| !s.contains('.')), trailing_dot in any::<bool>()) {
        let host = if trailing_dot { format!("{label}.") } else { label };
        assert!(parse_app_host(&host).is_none(), "accepted dotless host {host:?}");
    }

    /// The reserved five-part preview shape and any six-or-more-part label
    /// are refused outright rather than silently resolving (spec 26 U3).
    #[test]
    fn preview_and_overlong_labels_are_rejected(
        parts in prop::collection::vec(clean_label(), 5..=6),
        zone in select(&ZONES[..]),
    ) {
        let host = format!("{}.{}", parts.join("--"), zone);
        assert!(parse_app_host(&host).is_none(), "accepted overlong label {host:?}");
    }

    /// A three-part host whose leftmost label starts with a digit is a
    /// malformed port host, never a slug app (slugs never start digits).
    #[test]
    fn digit_leading_three_part_hosts_are_rejected(
        digit_label in r"[0-9][a-z0-9]{0,5}",
        workspace in clean_label(),
        owner in clean_label(),
        zone in select(&ZONES[..]),
    ) {
        let host = format!("{digit_label}--{workspace}--{owner}.{zone}");
        assert!(parse_app_host(&host).is_none(), "accepted digit-leading slug {host:?}");
    }
}

proptest! {
    #![proptest_config(key_config())]

    /// Mint-then-verify round-trip for grants: every claim the caller asked
    /// for comes back exactly, the TTL is clamped to the one-hour cap, and
    /// `parse_audience` routes the token to the grant verifier without
    /// trusting it.
    #[test]
    fn grant_roundtrip_pins_every_claim(
        issuer in r"[a-z][a-z0-9.:/-]{0,30}",
        user_bytes in any::<[u8; 16]>(),
        host in r"[a-z][a-z0-9.-]{0,39}",
        secs in 1_500_000_000_i64..2_000_000_000_i64,
        ttl in 1_i64..7_200,
    ) {
        let signer = AppTokenSigner::generate();
        let user = Uuid::from_bytes(user_bytes);
        let now = Utc.timestamp_opt(secs, 0).single().expect("generated timestamp");
        let token = signer
            .mint_grant(&issuer, user, &host, now, Duration::seconds(ttl))
            .expect("mint grant");

        let claims = verify_app_grant(&token, &signer.jwks(), Some(&issuer), Some(user), Some(&host), now)
            .expect("matching verifier accepts its own grant");
        assert_eq!(claims.iss, issuer);
        assert_eq!(claims.sub, user);
        assert_eq!(claims.host, host);
        assert_eq!(claims.aud, APP_GRANT_AUDIENCE);
        assert_eq!(claims.nbf, claims.iat);
        assert_eq!(claims.exp - claims.iat, ttl.min(APP_TOKEN_TTL_MAX.num_seconds()));
        assert_ne!(claims.jti, "");
        assert_eq!(parse_audience(&token).as_deref(), Some(APP_GRANT_AUDIENCE));
    }

    /// Host binding: a grant verifies under any case variant of its host
    /// (comparison is ASCII-case-insensitive) while a host that differs
    /// beyond case is refused with `bad-host`; the claim keeps the minted
    /// spelling.
    #[test]
    fn grant_host_binding_is_case_insensitive_and_exact(
        host in r"[a-z][a-z0-9-]{1,20}",
        foreign in r"[a-z][a-z0-9-]{1,20}",
        user_bytes in any::<[u8; 16]>(),
        secs in 1_500_000_000_i64..2_000_000_000_i64,
    ) {
        prop_assume!(!host.eq_ignore_ascii_case(&foreign));
        let signer = AppTokenSigner::generate();
        let user = Uuid::from_bytes(user_bytes);
        let now = Utc.timestamp_opt(secs, 0).single().expect("generated timestamp");
        let token = signer.mint_grant("issuer", user, &host, now, Duration::seconds(60)).expect("mint");

        let claims = verify_app_grant(&token, &signer.jwks(), None, None, Some(&host.to_ascii_uppercase()), now)
            .expect("case-variant host verifies");
        assert_eq!(claims.host, host);
        assert!(matches!(
            verify_app_grant(&token, &signer.jwks(), None, None, Some(&foreign), now),
            Err(AppTokenError::BadHost)
        ));
    }

    /// Audience isolation across both token kinds: a sign-in token never
    /// satisfies the grant verifier and vice versa, with the wrong
    /// `aud` named in the error (generalizing the fixed pair in
    /// `apps_tokens.rs`).
    #[test]
    fn audiences_are_isolated(
        host in r"[a-z][a-z0-9.-]{1,30}",
        request_id in r"[a-zA-Z0-9-]{1,24}",
        user_bytes in any::<[u8; 16]>(),
        secs in 1_500_000_000_i64..2_000_000_000_i64,
    ) {
        let signer = AppTokenSigner::generate();
        let user = Uuid::from_bytes(user_bytes);
        let now = Utc.timestamp_opt(secs, 0).single().expect("generated timestamp");
        let grant = signer.mint_grant("issuer", user, &host, now, Duration::seconds(60)).expect("mint grant");
        let signin = signer.mint_signin("issuer", user, &request_id, now, Duration::seconds(60)).expect("mint signin");

        assert!(matches!(
            verify_app_grant(&signin, &signer.jwks(), None, None, None, now),
            Err(AppTokenError::BadAudience(aud)) if aud == APP_SIGNIN_AUDIENCE
        ));
        assert!(matches!(
            verify_app_signin(&grant, &signer.jwks(), None, None, None, &AppJtiSet::new(8), now),
            Err(AppTokenError::BadAudience(aud)) if aud == APP_GRANT_AUDIENCE
        ));
        assert_eq!(parse_audience(&grant).as_deref(), Some(APP_GRANT_AUDIENCE));
        assert_eq!(parse_audience(&signin).as_deref(), Some(APP_SIGNIN_AUDIENCE));
    }

    /// Cross-key refusal: a token minted by one ephemeral process key is
    /// refused by another process's published key set with `unknown-key`
    /// (the kid thumbprint does not exist there).
    #[test]
    fn cross_key_presentation_is_refused(secs in 1_500_000_000_i64..2_000_000_000_i64) {
        let minting = AppTokenSigner::generate();
        let foreign = AppTokenSigner::generate();
        let now = Utc.timestamp_opt(secs, 0).single().expect("generated timestamp");
        let token = minting
            .mint_grant("issuer", Uuid::now_v7(), "app.example.com", now, Duration::seconds(60))
            .expect("mint");
        assert!(matches!(
            verify_app_grant(&token, &foreign.jwks(), None, None, None, now),
            Err(AppTokenError::UnknownKey(_))
        ));
    }

    /// Signature binding of the payload: any single-character change inside
    /// the payload or signature segment fails signature verification before
    /// any claim is consulted, so tampered claims cannot reach the policy
    /// checks.
    #[test]
    fn tampered_segments_fail_signature(
        secs in 1_500_000_000_i64..2_000_000_000_i64,
        position in 0..256usize,
        replacement in select(&['A', 'B', 'x', '9', '0', '-', '_', 'K', 'm', 'Q'][..]),
        tamper_payload in any::<bool>(),
    ) {
        let signer = AppTokenSigner::generate();
        let now = Utc.timestamp_opt(secs, 0).single().expect("generated timestamp");
        let token = signer
            .mint_grant("issuer", Uuid::now_v7(), "app.example.com", now, Duration::seconds(60))
            .expect("mint");
        let segments: Vec<&str> = token.split('.').collect();
        assert_eq!(segments.len(), 3);

        let target = if tamper_payload { segments[1] } else { segments[2] };
        let mut chars: Vec<char> = target.chars().collect();
        let index = position % chars.len();
        prop_assume!(chars[index] != replacement);
        chars[index] = replacement;
        let tampered: String = chars.into_iter().collect();
        let candidate = if tamper_payload {
            format!("{}.{}.{}", segments[0], tampered, segments[2])
        } else {
            format!("{}.{}.{}", segments[0], segments[1], tampered)
        };

        match verify_app_grant(&candidate, &signer.jwks(), None, None, None, now) {
            // A replacement can also break the segment's strict base64url
            // spelling; that is refused at decode time, still never
            // reaching the claim checks.
            Err(AppTokenError::BadSignature | AppTokenError::Malformed(_)) => {}
            Ok(_) => panic!("tampered candidate verified: {candidate}"),
            Err(other) => panic!("tampered candidate reached claim checks: {other}"),
        }
    }

    /// Time bounds around the pinned 60-second skew window: a grant verifies
    /// at its mint time and through `exp`, is refused strictly past
    /// `exp + 60`, and is refused strictly before `nbf - 60`.
    #[test]
    fn grant_time_bounds_honor_the_skew_window(
        secs in 1_500_000_000_i64..2_000_000_000_i64,
        ttl in 1_i64..600,
    ) {
        let signer = AppTokenSigner::generate();
        let now = Utc.timestamp_opt(secs, 0).single().expect("generated timestamp");
        let token = signer
            .mint_grant("issuer", Uuid::now_v7(), "app.example.com", now, Duration::seconds(ttl))
            .expect("mint");

        verify_app_grant(&token, &signer.jwks(), None, None, None, now).expect("valid at mint time");
        verify_app_grant(&token, &signer.jwks(), None, None, None, now + Duration::seconds(ttl))
            .expect("valid through expiry");
        assert!(matches!(
            verify_app_grant(&token, &signer.jwks(), None, None, None, now + Duration::seconds(ttl + 61)),
            Err(AppTokenError::Expired)
        ));
        assert!(matches!(
            verify_app_grant(&token, &signer.jwks(), None, None, None, now - Duration::seconds(61)),
            Err(AppTokenError::NotValidYet)
        ));
    }

    /// Sign-in request binding and single use: verification refuses a token
    /// minted for a different `request_id`, refuses replay of an accepted
    /// `jti`, accepts a fresh set exactly once, and refuses an empty
    /// request id structurally.
    #[test]
    fn signin_binds_request_and_consumes_jti(
        request_id in r"[a-zA-Z0-9-]{1,24}",
        foreign_request in r"[a-zA-Z0-9-]{1,24}",
        user_bytes in any::<[u8; 16]>(),
        secs in 1_500_000_000_i64..2_000_000_000_i64,
    ) {
        prop_assume!(request_id != foreign_request);
        let signer = AppTokenSigner::generate();
        let user = Uuid::from_bytes(user_bytes);
        let now = Utc.timestamp_opt(secs, 0).single().expect("generated timestamp");
        let token = signer
            .mint_signin("issuer", user, &request_id, now, Duration::seconds(60))
            .expect("mint signin");

        let used = AppJtiSet::new(64);
        let claims = verify_app_signin(&token, &signer.jwks(), Some("issuer"), Some(user), Some(&request_id), &used, now)
            .expect("matching request verifies");
        assert_eq!(claims.request_id, request_id);
        assert!(matches!(
            verify_app_signin(&token, &signer.jwks(), Some("issuer"), Some(user), Some(&request_id), &used, now),
            Err(AppTokenError::Replayed)
        ));
        assert!(matches!(
            verify_app_signin(&token, &signer.jwks(), Some("issuer"), Some(user), Some(&foreign_request), &AppJtiSet::new(64), now),
            Err(AppTokenError::BadRequest)
        ));

        let empty = signer
            .mint_signin("issuer", user, "", now, Duration::seconds(60))
            .expect("mint empty request id");
        assert!(matches!(
            verify_app_signin(&empty, &signer.jwks(), None, None, None, &AppJtiSet::new(64), now),
            Err(AppTokenError::Malformed(_))
        ));
    }

    /// The `jti` single-use guard accepts every id exactly once while the
    /// set stays below its configured eviction bound, for arbitrary
    /// identifiers. (Eviction above `limit` is a documented bounded-memory
    /// tradeoff covered by the unit tests; here `limit` stays above the two
    /// ids under test so no clear-on-pressure fires.)
    #[test]
    fn jti_set_accepts_each_id_once(
        jti in r".{0,40}",
        other_jti in r".{0,40}",
        limit in 3_usize..64,
    ) {
        prop_assume!(jti != other_jti);
        let set = AppJtiSet::new(limit);
        assert!(set.accept(&jti));
        assert!(!set.accept(&jti));
        assert!(set.accept(&other_jti));
        assert!(!set.accept(&other_jti));
    }

    /// `parse_audience` (unverified routing hint) needs a claims segment:
    /// strings without a dot never produce an audience.
    #[test]
    fn parse_audience_refuses_segmentless_input(token in r"[a-zA-Z0-9_-]{0,30}") {
        assert!(parse_audience(&token).is_none());
    }

    /// Subject and issuer pinning: verification with a different viewer or
    /// a different deployment issuer fails with the named reason, while
    /// omitting the pin still accepts the token.
    #[test]
    fn grant_subject_and_issuer_are_pinned(
        user_bytes in any::<[u8; 16]>(),
        foreign_user_bytes in any::<[u8; 16]>(),
        secs in 1_500_000_000_i64..2_000_000_000_i64,
    ) {
        prop_assume!(user_bytes != foreign_user_bytes);
        let signer = AppTokenSigner::generate();
        let user = Uuid::from_bytes(user_bytes);
        let foreign_user = Uuid::from_bytes(foreign_user_bytes);
        let now = Utc.timestamp_opt(secs, 0).single().expect("generated timestamp");
        let token = signer
            .mint_grant("issuer", user, "app.example.com", now, Duration::seconds(60))
            .expect("mint");

        verify_app_grant(&token, &signer.jwks(), Some("issuer"), Some(user), None, now).expect("pinned pair accepts");
        assert!(matches!(
            verify_app_grant(&token, &signer.jwks(), None, Some(foreign_user), None, now),
            Err(AppTokenError::BadSubject)
        ));
        assert!(matches!(
            verify_app_grant(&token, &signer.jwks(), Some("other-issuer"), None, None, now),
            Err(AppTokenError::BadIssuer)
        ));
    }
}

fn noncanonical_last() -> impl Strategy<Value = String> {
    // string_regex generates full matches, so anchors are implicit
    // (and rejected by the generator).
    proptest::string::string_regex(NONCANONICAL_LAST_CLASS)
        .expect("static non-canonical class regex")
}

proptest! {
    #![proptest_config(config())]

    /// The `authn::tokens` parser accepts exactly the canonical
    /// `ldv_<type>_<id12>_<secret43>` spelling across its whole domain.
    #[test]
    fn authn_parser_roundtrips_canonical_spellings(
        kind in select(&SERVER_TOKEN_TYPES[..]),
        id in r"[a-zA-Z0-9]{12}",
        secret in canonical_secret43(),
    ) {
        let raw = format!("ldv_{kind}_{id}_{secret}");
        let parts = authn_tokens::parse(&raw).expect("canonical spelling parses");
        assert_eq!(parts.kind, kind);
        assert_eq!(parts.id, id);
        assert_eq!(parts.secret, secret);
    }

    /// Nothing outside the grammar parses: an accepted spelling always has a
    /// registered type, a 12-character alphanumeric id, and a 43-character
    /// base64url alphabet secret.
    #[test]
    fn authn_parser_accepts_only_the_grammar(raw in any::<String>()) {
        if let Ok(parts) = authn_tokens::parse(&raw) {
            assert!(raw.starts_with("ldv_"));
            assert!(TOKEN_TYPES.contains(&parts.kind));
            assert_eq!(parts.id.len(), 12);
            assert!(parts.id.bytes().all(|b| b.is_ascii_alphanumeric()));
            assert_eq!(parts.secret.len(), 43);
            assert!(parts.secret.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        }
    }

    /// Unregistered type segments report `UnknownType` even when the rest
    /// of the spelling is perfectly canonical.
    #[test]
    fn authn_parser_names_unknown_types(
        kind in r"[a-z]{1,4}",
        id in r"[a-zA-Z0-9]{12}",
        secret in canonical_secret43(),
    ) {
        prop_assume!(!TOKEN_TYPES.contains(&kind.as_str()));
        let raw = format!("ldv_{kind}_{id}_{secret}");
        assert!(
            matches!(authn_tokens::parse(&raw), Err(AuthnTokenError::UnknownType)),
            "accepted type segment {kind:?}"
        );
    }

    /// The peppered hasher round-trips across arbitrary root keys and
    /// canonical secrets: deterministic construction, exact verification,
    /// refusal under a different root key, a tampered secret, or mutated /
    /// truncated stored-hash bytes, and structural refusal of
    /// non-canonical secrets on the hash path.
    #[test]
    fn token_hasher_binds_root_secret_and_stored_bytes(
        root in any::<[u8; 32]>(),
        foreign_root in any::<[u8; 32]>(),
        secret in canonical_secret43(),
        position in 0..43usize,
        replacement in r"[a-zA-Z0-9_-]",
        hash_bit in 0..256usize,
    ) {
        prop_assume!(root != foreign_root);
        let hasher = TokenHasher::from_root_key(&root);
        let stored = hasher.hash_secret(&secret).expect("canonical secret hashes");
        assert!(stored.starts_with("v1:"));

        // Deterministic construction: the same root key rebuilds the ring.
        let twin = TokenHasher::from_root_key(&root);
        assert_eq!(twin.hash_secret(&secret).expect("twin hash"), stored);
        assert!(hasher.verify(&secret, &stored));
        assert!(twin.verify(&secret, &stored));

        assert!(!TokenHasher::from_root_key(&foreign_root).verify(&secret, &stored), "foreign root verified");

        let replacement: char = replacement.chars().next().expect("single-char regex");
        let mut chars: Vec<char> = secret.chars().collect();
        prop_assume!(chars[position] != replacement);
        chars[position] = replacement;
        let tampered: String = chars.into_iter().collect();
        assert!(!hasher.verify(&tampered, &stored), "tampered secret verified");

        let bytes = hasher.hash_secret_bytes(&secret).expect("byte form");
        assert_eq!(bytes.len(), 36); // sequence(4BE) || HMAC-SHA256
        assert!(hasher.verify_bytes(&secret, &bytes));
        let mut mutated = bytes.clone();
        mutated[hash_bit / 8] ^= 1 << (hash_bit % 8);
        assert!(!hasher.verify_bytes(&secret, &mutated), "mutated stored bytes verified");
        assert!(!hasher.verify_bytes(&secret, &bytes[..35]), "truncated stored bytes verified");

        let head: String = secret.chars().take(42).collect();
        assert!(matches!(
            hasher.hash_secret(&format!("{head}B")),
            Err(AuthnTokenError::Malformed)
        ));
    }

    /// The hash path rejects every non-canonical secret ending (nonzero
    /// trailing bits), across all 48 non-canonical final symbols.
    #[test]
    fn token_hasher_refuses_non_canonical_secrets(
        head in r"[a-zA-Z0-9_-]{42}",
        last in noncanonical_last(),
    ) {
        let hasher = TokenHasher::from_root_key(&[7; 32]);
        assert!(matches!(
            hasher.hash_secret(&format!("{head}{last}")),
            Err(AuthnTokenError::Malformed)
        ));
    }
}

// ---------------------------------------------------------------------
// `px`: the workspace-proxy registration credential's scoping decisions
// ---------------------------------------------------------------------

/// `px` is a registered parser type (it must round-trip like every other
/// credential so the plane's own extractor can split it), and the pinned
/// fixture really does enumerate it — the property above only widens its
/// domain if this set does.
#[test]
fn proxy_credential_type_is_registered_and_pinned() {
    assert!(
        SERVER_TOKEN_TYPES.contains(&"px"),
        "the plane's type left the fixture"
    );
    assert_eq!(
        &SERVER_TOKEN_TYPES[..],
        &TOKEN_TYPES[..],
        "fixture must track the parser"
    );
    let parts =
        authn_tokens::parse("ldv_px_aaaaaaaaaaaa_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .expect("canonical px spelling parses");
    assert_eq!(parts.kind, "px");
    assert_eq!(parts.id, "aaaaaaaaaaaa");
    // Registered types are excluded from the UnknownType property above,
    // so pin the exclusion for exactly this one: a stray `px` segment is
    // grammar, never an unknown type.
    assert!(TOKEN_TYPES.contains(&"px"));
}

/// The plane's requests arrive as bearer-only POSTs with no session cookie
/// ever attached (a proxy never has one). Under the spec-10 reference and
/// the implementation alike, the bearer/no-cookie exemptions fire before any
/// `cross-site` marker can demand a CSRF header the daemon could not
/// provide, and both sides must agree on Exempt for every method.
#[test]
fn proxy_plane_bearer_calls_are_csrf_inert() {
    for method in METHODS.iter() {
        let reference = reference_decision(method, false, true, false, Some("cross-site"));
        let actual = csrf::decide(method, false, true, false, Some("cross-site"));
        assert_eq!(
            actual, reference,
            "reference and implementation diverge on {method}"
        );
        assert_eq!(
            actual,
            Decision::Exempt,
            "bearer-only px call gated on {method}"
        );
    }
}

/// The mirror-image decision: `px` authenticates only through its own
/// bearer header, so no `/workspaceproxies` route may join the query-token
/// table — a credential that can ride a URL is a credential that leaks
/// through logs, referrers, and history. The two pre-existing ambient
/// routes stay exactly as pinned.
#[test]
fn proxy_plane_stays_closed_to_the_query_transport() {
    assert!(
        QUERY_TOKEN_ROUTES
            .iter()
            .all(|route| !route.starts_with("/api/v1/workspaceproxies")),
        "the registration plane must never accept query-string credentials"
    );
    assert_eq!(
        QUERY_TOKEN_ROUTES,
        ["/api/v1/mesh/coordinate", "/api/v1/relay/ws"].as_slice(),
        "the ambient-route set is closed: px joined the token types, not the transports"
    );
}

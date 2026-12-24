//! App-token codec coverage (spec 09 "App tokens", spec 18 §1.18):
//! roundtrip, audience separation, claim pinning, expiry windows, replay
//! protection for sign-in tokens, and the JWKS shape. Pure in-process;
//! no sockets and no database.

use base64::Engine as _;
use base64::engine::general_purpose;
use chrono::{Duration, SubsecRound, Utc};
use libredev_server::apps::{
    APP_GRANT_AUDIENCE, APP_SIGNIN_AUDIENCE, APP_TOKEN_TTL, APP_TOKEN_TTL_MAX, AppJtiSet,
    AppTokenError, AppTokenSigner, parse_audience, verify_app_grant, verify_app_signin,
};
use uuid::Uuid;

const ISSUER: &str = "http://control.test";
const HOST: &str = "devtool--dev-gpu--alice.example.com";

fn now() -> chrono::DateTime<Utc> {
    // Second-truncated to match claim timestamps, which carry seconds.
    Utc::now().trunc_subsecs(0)
}

#[test]
fn grant_roundtrip_reveals_exact_claims() {
    let signer = AppTokenSigner::generate();
    let user = Uuid::now_v7();
    let now = now();
    let token = signer
        .mint_grant(ISSUER, user, HOST, now, APP_TOKEN_TTL)
        .expect("mint");
    let claims = verify_app_grant(
        &token,
        &signer.jwks(),
        Some(ISSUER),
        Some(user),
        Some(HOST),
        now,
    )
    .expect("verify");
    assert_eq!(claims.iss, ISSUER);
    assert_eq!(claims.aud, APP_GRANT_AUDIENCE);
    assert_eq!(claims.sub, user);
    assert_eq!(claims.host, HOST);
    assert_ne!(claims.jti, "");
    assert_eq!(claims.iat, now.timestamp());
    assert_eq!(claims.exp, (now + APP_TOKEN_TTL).timestamp());
}

#[test]
fn grant_is_reusable_within_its_lifetime() {
    // The browser re-sends the cookie with every asset request; the grant
    // must not be single-use.
    let signer = AppTokenSigner::generate();
    let user = Uuid::now_v7();
    let now = now();
    let token = signer
        .mint_grant(ISSUER, user, HOST, now, APP_TOKEN_TTL)
        .expect("mint");
    let jwks = signer.jwks();
    for _ in 0..3 {
        assert!(verify_app_grant(&token, &jwks, Some(ISSUER), Some(user), Some(HOST), now).is_ok());
    }
}

#[test]
fn grant_host_binds_case_insensitively_and_refuses_other_hosts() {
    let signer = AppTokenSigner::generate();
    let user = Uuid::now_v7();
    let now = now();
    let token = signer
        .mint_grant(ISSUER, user, HOST, now, APP_TOKEN_TTL)
        .expect("mint");
    let jwks = signer.jwks();
    assert!(
        verify_app_grant(
            &token,
            &jwks,
            None,
            None,
            Some("DevTool--Dev-GPU--Alice.EXAMPLE.com"),
            now,
        )
        .is_ok()
    );
    for other in [
        "other--dev-gpu--alice.example.com",
        "devtool--dev-gpu--bob.example.com",
        "devtool.example.com",
    ] {
        assert_eq!(
            verify_app_grant(&token, &jwks, None, None, Some(other), now),
            Err(AppTokenError::BadHost),
            "grant for {HOST} must not unlock {other}"
        );
    }
}

#[test]
fn grant_pins_subject_and_issuer_when_requested() {
    let signer = AppTokenSigner::generate();
    let user = Uuid::now_v7();
    let now = now();
    let token = signer
        .mint_grant(ISSUER, user, HOST, now, APP_TOKEN_TTL)
        .expect("mint");
    let jwks = signer.jwks();
    assert_eq!(
        verify_app_grant(
            &token,
            &jwks,
            Some(ISSUER),
            Some(Uuid::now_v7()),
            Some(HOST),
            now,
        ),
        Err(AppTokenError::BadSubject)
    );
    assert_eq!(
        verify_app_grant(
            &token,
            &jwks,
            Some("https://other.example"),
            Some(user),
            Some(HOST),
            now,
        ),
        Err(AppTokenError::BadIssuer)
    );
    // Unpinned dimensions still verify.
    assert!(
        verify_app_grant(&token, &jwks, None, None, None, now)
            .is_ok_and(|claims| claims.sub == user)
    );
}

#[test]
fn path_grant_folds_only_the_dns_host_not_the_route() {
    let signer = AppTokenSigner::generate();
    let user = Uuid::now_v7();
    let now = now();
    let identity = "control.test/@alice/devbox.main/apps/hub";
    let token = signer
        .mint_grant(ISSUER, user, identity, now, APP_TOKEN_TTL)
        .expect("mint path grant");
    let jwks = signer.jwks();

    // DNS host spelling is case-insensitive, while path segments are route
    // identity: an agent-qualified grant must not cross to another agent or
    // app spelling merely because ASCII case differs.
    assert!(
        verify_app_grant(
            &token,
            &jwks,
            Some(ISSUER),
            Some(user),
            Some("CONTROL.TEST/@alice/devbox.main/apps/hub"),
            now,
        )
        .is_ok()
    );
    for other in [
        "control.test/@alice/devbox.MAIN/apps/hub",
        "control.test/@alice/devbox.main/apps/HUB",
        "control.test/@alice/otherbox.main/apps/hub",
    ] {
        assert_eq!(
            verify_app_grant(&token, &jwks, None, None, Some(other), now),
            Err(AppTokenError::BadHost),
            "path grant for {identity} must not unlock {other}"
        );
    }
}

#[test]
fn signin_path_binding_expiry_and_replay_are_enforced() {
    let signer = AppTokenSigner::generate();
    let user = Uuid::now_v7();
    let now = now();
    let identity = "control.test/@alice/devbox.main/apps/hub";
    let token = signer
        .mint_signin(ISSUER, user, identity, now, APP_TOKEN_TTL)
        .expect("mint path sign-in");
    let jwks = signer.jwks();
    let used = AppJtiSet::new(8);

    assert!(
        verify_app_signin(
            &token,
            &jwks,
            Some(ISSUER),
            Some(user),
            Some(identity),
            &used,
            now,
        )
        .is_ok()
    );
    assert_eq!(
        verify_app_signin(
            &token,
            &jwks,
            None,
            None,
            Some("control.test/@alice/devbox.MAIN/apps/hub"),
            &AppJtiSet::new(8),
            now,
        ),
        Err(AppTokenError::BadRequest)
    );
    assert_eq!(
        verify_app_signin(&token, &jwks, None, None, Some(identity), &used, now,),
        Err(AppTokenError::Replayed)
    );

    let expired = signer
        .mint_signin(
            ISSUER,
            user,
            identity,
            now - Duration::seconds(180),
            APP_TOKEN_TTL,
        )
        .expect("mint expired sign-in");
    assert_eq!(
        verify_app_signin(
            &expired,
            &jwks,
            None,
            None,
            Some(identity),
            &AppJtiSet::new(8),
            now,
        ),
        Err(AppTokenError::Expired)
    );
}

#[test]
fn token_minting_clamps_ttl_to_the_cap() {
    let signer = AppTokenSigner::generate();
    let now = now();
    let token = signer
        .mint_grant(ISSUER, Uuid::now_v7(), HOST, now, Duration::days(1))
        .expect("mint");
    let claims = verify_app_grant(&token, &signer.jwks(), None, None, None, now).expect("verify");
    assert_eq!(claims.exp - claims.iat, APP_TOKEN_TTL_MAX.num_seconds());
}

#[test]
fn expiry_and_not_before_respect_the_skew_window() {
    let signer = AppTokenSigner::generate();
    let user = Uuid::now_v7();
    let now = now();
    let token = signer
        .mint_grant(ISSUER, user, HOST, now, APP_TOKEN_TTL)
        .expect("mint");
    let jwks = signer.jwks();
    // Just past expiry + skew is refused; inside the skew still passes.
    assert_eq!(
        verify_app_grant(
            &token,
            &jwks,
            None,
            Some(user),
            Some(HOST),
            now + APP_TOKEN_TTL + Duration::seconds(61),
        ),
        Err(AppTokenError::Expired)
    );
    assert!(
        verify_app_grant(
            &token,
            &jwks,
            None,
            Some(user),
            Some(HOST),
            now + APP_TOKEN_TTL + Duration::seconds(59),
        )
        .is_ok()
    );
    // Tokens minted "in the future" beyond the skew are not yet valid.
    assert_eq!(
        verify_app_grant(
            &token,
            &jwks,
            None,
            Some(user),
            Some(HOST),
            now - Duration::seconds(120),
        ),
        Err(AppTokenError::NotValidYet)
    );
}

#[test]
fn audiences_are_isolated_across_the_two_verifiers() {
    let signer = AppTokenSigner::generate();
    let user = Uuid::now_v7();
    let now = now();
    let grant = signer
        .mint_grant(ISSUER, user, HOST, now, APP_TOKEN_TTL)
        .expect("mint grant");
    let signin = signer
        .mint_signin(ISSUER, user, "req-1", now, APP_TOKEN_TTL)
        .expect("mint signin");
    let jwks = signer.jwks();
    // Same key, same shape: only the audience separates the kinds.
    assert_eq!(
        verify_app_grant(&signin, &jwks, None, None, None, now),
        Err(AppTokenError::BadAudience(APP_SIGNIN_AUDIENCE.to_owned()))
    );
    let jti_set = AppJtiSet::new(1024);
    assert_eq!(
        verify_app_signin(&grant, &jwks, None, None, None, &jti_set, now),
        Err(AppTokenError::BadAudience(APP_GRANT_AUDIENCE.to_owned()))
    );
}

#[test]
fn signin_roundtrip_binds_request_and_refuses_replay() {
    let signer = AppTokenSigner::generate();
    let user = Uuid::now_v7();
    let now = now();
    let token = signer
        .mint_signin(ISSUER, user, "req-42", now, APP_TOKEN_TTL)
        .expect("mint");
    let jwks = signer.jwks();
    let jti_set = AppJtiSet::new(1024);
    let claims = verify_app_signin(
        &token,
        &jwks,
        Some(ISSUER),
        Some(user),
        Some("req-42"),
        &jti_set,
        now,
    )
    .expect("first presentation verifies");
    assert_eq!(claims.request_id, "req-42");
    assert_eq!(claims.sub, user);
    assert_eq!(
        verify_app_signin(
            &token,
            &jwks,
            Some(ISSUER),
            Some(user),
            Some("req-42"),
            &jti_set,
            now,
        ),
        Err(AppTokenError::Replayed),
        "a presented sign-in token must never verify twice"
    );
    // A different request id refuses even before replay bookkeeping.
    let other = AppJtiSet::new(1024);
    assert_eq!(
        verify_app_signin(&token, &jwks, None, None, Some("req-43"), &other, now,),
        Err(AppTokenError::BadRequest)
    );
}

#[test]
fn jti_set_is_exclusive_and_fails_closed_at_capacity() {
    let set = AppJtiSet::new(4);
    assert!(set.accept("a"));
    assert!(!set.accept("a"));
    assert!(set.accept("b"));
    assert!(set.accept("c"));
    assert!(set.accept("d"));
    // Pressure must fail closed, never clear accepted ids and reopen replay.
    assert!(!set.accept("e"), "a full set refuses new ids");
    assert!(!set.accept("a"), "a full set never revives old ids");
    assert!(AppJtiSet::default().accept("default"), "default is usable");
}

#[test]
fn tampered_payload_fails_the_signature() {
    let signer = AppTokenSigner::generate();
    let user = Uuid::now_v7();
    let now = now();
    let token = signer
        .mint_grant(ISSUER, user, HOST, now, APP_TOKEN_TTL)
        .expect("mint");
    let segments: Vec<&str> = token.split('.').collect();
    assert_eq!(segments.len(), 3);
    // Flip every `a`/`b` in the claims segment: still base64url, different
    // bytes, so the signature must fail before any claim is trusted.
    let tampered: String = segments[1]
        .chars()
        .map(|c| match c {
            'a' => 'b',
            'b' => 'a',
            other => other,
        })
        .collect();
    let forged = format!("{}.{tampered}.{}", segments[0], segments[2]);
    assert_eq!(
        verify_app_grant(&forged, &signer.jwks(), None, None, None, now),
        Err(AppTokenError::BadSignature)
    );
}

#[test]
fn header_shape_is_pinned() {
    let signer = AppTokenSigner::generate();
    let jwks = signer.jwks();
    let now = now();
    let token = signer
        .mint_grant(ISSUER, Uuid::now_v7(), HOST, now, APP_TOKEN_TTL)
        .expect("mint");
    let segments: Vec<&str> = token.split('.').collect();
    let encode = |value: &serde_json::Value| {
        general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).expect("json"))
    };
    // `none` and a different ES curve both refuse to pass as ES256.
    for alg in ["none", "ES384", "RS256"] {
        let header = encode(&serde_json::json!({"alg": alg, "typ": "JWT", "kid": signer.kid()}));
        let swapped = format!("{header}.{}.{}", segments[1], segments[2]);
        let error = verify_app_grant(&swapped, &jwks, None, None, None, now)
            .expect_err("non-pinned algorithm must fail");
        assert!(
            matches!(&error, AppTokenError::Malformed(reason) if reason.contains("algorithm")),
            "expected an algorithm rejection, got {error}"
        );
    }
    // Garbage shapes never panic.
    assert!(matches!(
        verify_app_grant("not-a-token", &jwks, None, None, None, now),
        Err(AppTokenError::Malformed(_))
    ));
    assert!(matches!(
        verify_app_grant("a.b", &jwks, None, None, None, now),
        Err(AppTokenError::Malformed(_))
    ));
    assert!(matches!(
        verify_app_grant("a.b.c.d", &jwks, None, None, None, now),
        Err(AppTokenError::Malformed(_))
    ));
}

#[test]
fn unknown_kid_is_refused_and_cross_key_forgery_fails() {
    let signer = AppTokenSigner::generate();
    let other = AppTokenSigner::generate();
    let now = now();
    let token = signer
        .mint_grant(ISSUER, Uuid::now_v7(), HOST, now, APP_TOKEN_TTL)
        .expect("mint");
    // Verifying against a JWKS that does not publish the signing key.
    assert_eq!(
        verify_app_grant(&token, &other.jwks(), None, None, None, now),
        Err(AppTokenError::UnknownKey(signer.kid().to_owned()))
    );
    // Two signers, one kid each: an empty key set is unknown, not empty-key.
    let empty = libredev_server::apps::AppJwks { keys: Vec::new() };
    assert_eq!(
        verify_app_grant(&token, &empty, None, None, None, now),
        Err(AppTokenError::UnknownKey(signer.kid().to_owned()))
    );
}

#[test]
fn parse_audience_routes_without_verification() {
    let signer = AppTokenSigner::generate();
    let now = now();
    let grant = signer
        .mint_grant(ISSUER, Uuid::now_v7(), HOST, now, APP_TOKEN_TTL)
        .expect("mint");
    let signin = signer
        .mint_signin(ISSUER, Uuid::now_v7(), "req", now, APP_TOKEN_TTL)
        .expect("mint");
    assert_eq!(parse_audience(&grant).as_deref(), Some(APP_GRANT_AUDIENCE));
    assert_eq!(
        parse_audience(&signin).as_deref(),
        Some(APP_SIGNIN_AUDIENCE)
    );
    assert_eq!(parse_audience("garbage"), None);
    assert_eq!(parse_audience("only.two"), None);
    // Claims segment that is not JSON at all.
    let junk = general_purpose::URL_SAFE_NO_PAD.encode(b"hello world");
    assert_eq!(parse_audience(&format!("head.{junk}.sig")), None);
}

#[test]
fn jwks_publishes_the_signing_key_verbatim() {
    let signer = AppTokenSigner::generate();
    let jwks = signer.jwks();
    assert_eq!(jwks.keys.len(), 1);
    let key = &jwks.keys[0];
    assert_eq!(key.kty, "EC");
    assert_eq!(key.crv, "P-256");
    assert_eq!(key.kid, signer.kid());
    for coordinate in [&key.x, &key.y] {
        let bytes = general_purpose::URL_SAFE_NO_PAD
            .decode(coordinate)
            .expect("base64url coordinate");
        assert_eq!(bytes.len(), 32, "P-256 coordinates are 32 bytes");
    }
    // A JWK that lies about its curve never becomes a verification point.
    let mut broken = key.clone();
    broken.crv = "P-384".to_owned();
    let jwks = libredev_server::apps::AppJwks { keys: vec![broken] };
    let token = signer
        .mint_grant(ISSUER, Uuid::now_v7(), HOST, now(), APP_TOKEN_TTL)
        .expect("mint");
    assert!(matches!(
        verify_app_grant(&token, &jwks, None, None, None, now()),
        Err(AppTokenError::Malformed(_))
    ));
}

//! Spec 35 section 5.2 conformance gate: one behavioral test set run against
//! BOTH `InMemoryAuthStore` and the new `PgAuthStore` over real Postgres.
//!
//! The harness drives the published `libredev_server::authn::pg_store`
//! module directly, so rotation-coordination changes cannot diverge between
//! a path-included copy and production. `TestPg` and the fresh database stay
//! alive for the whole test (spec 35 section 5.2).
//!
//! Runtime-composed test SQL is wrapped in `sqlx::AssertSqlSafe` per repo
//! rules; all store SQL itself lives in `authn/pg_store.rs`.

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use chrono::{DateTime, Duration as ChronoDuration, SubsecRound, Utc};
use libredev_crypto::ring::{FEATURE_TOKEN_HASH, KeyEntry, KeyRing};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Type imports mirror the server's authn modules; the store itself comes from
// the published crate below rather than a path-included source copy.
// ---------------------------------------------------------------------------
#[allow(unused_imports)]
mod authn {
    pub mod store {
        pub use libredev_server::authn::store::*;
    }
    pub mod tokens {
        pub use libredev_server::authn::tokens::*;
    }
    pub mod passwords {
        pub use libredev_server::authn::passwords::*;
    }
}

use authn::{
    passwords::{Argon2Params, PasswordHasher},
    store::{
        Amr, AuthMethod, AuthStore, InMemoryAuthStore, NewToken, Role, StoreError, TokenKind,
        TokenRecord, UserRecord, UserStatus,
    },
    tokens,
    tokens::TokenHasher,
};
use libredev_server::authn::pg_store::{OneTimeKeyReason, PgAuthStore};

// ---------------------------------------------------------------------------
// Allowed divergence list (spec 35 section 5.2 requires divergences to fail
// CI; these are recorded exceptions with citations, each asserted on the
// Pg side and branch-gated on the shared path).
//
// D1 ephemeral-ring restart: `InMemoryAuthStore` pairs with a process-local
//   `TokenHasher` (spec 35 sections 2.2, 5.3); tokens die with the process.
//   Restart-verification cannot be shared, so the harness verifies within
//   one hasher instance only.
// D2 touch beyond absolute expiry: spec 35 section 4.1 says sliding refresh
//   never passes `absolute_expires_at`; the Pg store enforces that in SQL,
//   the in-memory store applies whatever the caller passes. Shared cases
//   branch on `Caps::clamps_touch_at_absolute`.
// D3 csrf_token / pending_mfa: closed by the 0010 delta (api_keys columns);
//   both stores now round-trip the minted values on the create echo, id
//   reads, and listings (`durable_token_side_channels_round_trip`).
// D4 role and login_type on read: users has no role/login_type columns and
//   spec 35 section 5.1 puts RBAC binding out of scope, so Pg reads return
//   `Role::Member`/`AuthMethod::Password`; create-path returns match the
//   caller's input on both stores.
// D5 user OTP hydration: closed by the 0010 delta (`one_time_keys.user_id`);
//   the shared user case below now asserts hydrated hashed_otp on both
//   stores.
// D6 passcode user binding: the Pg consume matches the handler-verified
//   expected hash (all the durable schema can bind), the in-memory store
//   matches within the user row. Same-user redemption - the only flow the
//   handlers produce - is identical on both; the cross-user behavior is
//   asserted explicitly in `passcode_redemption_is_hash_bound_across_users`.
// D7 re-hash-on-use: the sliding re-hash persistence step (spec 35 section
//   3.3) has no in-memory counterpart to exercise: the dev ring is a single
//   ephemeral sequence with no rotation history (spec 35 section 2.2). The
//   sequence-bump assertion is Pg-only, mirroring how D1 excludes rotation.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Caps {
    clamps_touch_at_absolute: bool,
    preserves_role_on_read: bool,
}

const MEMORY_CAPS: Caps = Caps {
    clamps_touch_at_absolute: false,
    preserves_role_on_read: true,
};

const PG_CAPS: Caps = Caps {
    clamps_touch_at_absolute: true,
    preserves_role_on_read: false,
};

/// Mirror of the `require_session` record predicate minus the D3 fields, so
/// "expired/revoked is invalid" is asserted identically for both stores.
fn session_valid(record: &TokenRecord, now: DateTime<Utc>) -> bool {
    record.revoked_at.is_none()
        && record.expires_at > now
        // Mirrors the middleware: an absent absolute expiry is unbounded,
        // not invalid.
        && record
            .absolute_expires_at
            .is_none_or(|absolute| absolute > now)
}

fn new_token(
    user_id: Uuid,
    kind: TokenKind,
    hashed_secret: String,
    lifetime_secs: i64,
    absolute_lifetime_secs: Option<i64>,
) -> NewToken {
    NewToken {
        user_id,
        kind,
        hashed_secret,
        scopes: vec!["libredev:all".to_owned(), "audit:read".to_owned()],
        name: format!("{kind:?}-case"),
        lifetime_secs,
        absolute_lifetime_secs,
        auth_method: AuthMethod::Password,
        amr: Amr::PWD.union(Amr::OTP),
        pending_mfa: false,
        csrf_token: Some("csrf-value".to_owned()),
    }
}

async fn create_user(store: &dyn AuthStore, tag: &str) -> UserRecord {
    store
        .create_user(
            &format!("{tag}@example.com"),
            tag,
            "phc:stored",
            Role::Member,
        )
        .await
        .expect("create user")
}

async fn minted_token(
    store: &dyn AuthStore,
    hasher: &TokenHasher,
    user_id: Uuid,
    kind: TokenKind,
    lifetime_secs: i64,
    absolute_lifetime_secs: Option<i64>,
) -> (String, String, TokenRecord) {
    let (id, secret, _full) = tokens::mint(kind.token_type()).expect("mint");
    let digest = hasher.hash_secret(&secret).expect("hash");
    let record = store
        .create_token(
            &id,
            new_token(user_id, kind, digest, lifetime_secs, absolute_lifetime_secs),
        )
        .await
        .expect("create token");
    (id, secret, record)
}

// ---------------------------------------------------------------------------
// Shared conformance cases (spec 35 section 5.2). Each case runs against
// clean store state: a fresh in-memory store per case, truncated tables per
// case on Postgres.
// ---------------------------------------------------------------------------

async fn case_users(store: &dyn AuthStore, caps: &Caps) {
    assert_eq!(store.count_users().await.unwrap(), 0);
    let created = store
        .create_user(" Ops@Example.COM ", "  Ada  ", "phc:one", Role::Owner)
        .await
        .unwrap();
    assert_eq!(created.email, "ops@example.com");
    assert_eq!(created.username, "Ada");
    assert_eq!(created.role, Role::Owner);
    assert_eq!(created.status, UserStatus::Active);
    assert_eq!(store.count_users().await.unwrap(), 1);

    let by_email = store
        .find_user_by_email("OPS@EXAMPLE.com")
        .await
        .unwrap()
        .expect("lookup normalizes case");
    assert_eq!(by_email.id, created.id);
    assert_eq!(by_email.hashed_password, "phc:one");
    assert_eq!(
        by_email.role,
        if caps.preserves_role_on_read {
            Role::Owner
        } else {
            Role::Member
        },
        "D4: role binding is out of spec 35 scope on the durable path"
    );
    assert_eq!(by_email.login_type, AuthMethod::Password);

    // Duplicate email conflicts on both stores.
    let duplicate = store
        .create_user("ops@example.com", "other", "phc:two", Role::Member)
        .await;
    assert!(matches!(duplicate, Err(StoreError::Conflict(_))));

    store.reactivate_user(created.id).await.expect("reactivate");
    let unknown = store.reactivate_user(Uuid::nil()).await;
    assert!(matches!(unknown, Err(StoreError::Internal(_))));

    store
        .set_password(created.id, "phc:three")
        .await
        .expect("set password");
    let password_read = store.find_user_by_id(created.id).await.unwrap().unwrap();
    assert_eq!(password_read.hashed_password, "phc:three");
    assert!(matches!(
        store.set_password(Uuid::nil(), "x").await,
        Err(StoreError::Internal(_))
    ));

    // Both stores hydrate a pending passcode (0010 `one_time_keys.user_id`).
    // Round to microseconds: Postgres `timestamptz` stores at that precision.
    let expiry = (Utc::now() + ChronoDuration::minutes(5)).round_subsecs(6);
    store
        .set_one_time_passcode(created.id, "$argon2id$pending", expiry)
        .await
        .expect("store passcode");
    let reloaded = store.find_user_by_id(created.id).await.unwrap().unwrap();
    assert_eq!(reloaded.hashed_otp.as_deref(), Some("$argon2id$pending"));
    assert_eq!(reloaded.otp_expires_at, Some(expiry));
}

async fn case_first_owner(store: &dyn AuthStore) {
    let owner = store
        .create_first_owner("root@example.com", "root", "phc:root")
        .await
        .expect("first owner");
    assert_eq!(owner.role, Role::Owner);
    assert_eq!(store.count_users().await.unwrap(), 1);
    let second = store
        .create_first_owner("other@example.com", "other", "phc:other")
        .await;
    assert!(matches!(second, Err(StoreError::Conflict(_))), "{second:?}");
}

async fn case_concurrent_first_owner(store: &dyn AuthStore) {
    let (first, second) = tokio::join!(
        store.create_first_owner("a@example.com", "a", "phc:a"),
        store.create_first_owner("b@example.com", "b", "phc:b"),
    );
    let attempts = [&first, &second];
    let wins = attempts.iter().filter(|attempt| attempt.is_ok()).count();
    assert_eq!(wins, 1, "exactly one first owner wins across processes");
    assert!(
        attempts
            .iter()
            .filter(|attempt| attempt.is_err())
            .all(|attempt| matches!(attempt.as_ref().err(), Some(StoreError::Conflict(_)))),
        "losers get AlreadyExists-style conflicts"
    );
    assert_eq!(store.count_users().await.unwrap(), 1);
}

async fn case_token_roundtrip_kinds(store: &dyn AuthStore, hasher: &TokenHasher) {
    let user = create_user(store, "kinds").await;
    let mut issued = Vec::new();
    for kind in [
        TokenKind::Session,
        TokenKind::Pat,
        TokenKind::Provisioner,
        TokenKind::OauthApp,
    ] {
        let (id, secret, record) =
            minted_token(store, hasher, user.id, kind, 3_600, Some(7_200)).await;
        issued.push((id, secret, kind));
        assert_eq!(record.kind, kind);
        assert_eq!(
            record.scopes,
            vec!["libredev:all".to_owned(), "audit:read".to_owned()]
        );
        assert_eq!(record.auth_method, AuthMethod::Password);
        assert!(record.amr.contains(Amr::PWD) && record.amr.contains(Amr::OTP));
        // Side channels round-trip on both stores (0010 api_keys columns).
        assert!(record.csrf_token.is_some());
        assert!(!record.pending_mfa);
        assert!(record.last_used_at.is_none());
        assert!(record.last_used_ip.is_none());
        assert!(record.revoked_at.is_none());
    }

    // Kind isolation: exactly four rows, each kind once.
    let listed = store.list_tokens_for_user(user.id).await.unwrap();
    assert_eq!(listed.len(), 4);
    let mut listed_kinds: Vec<String> =
        listed.iter().map(|row| format!("{:?}", row.kind)).collect();
    listed_kinds.sort();
    let mut expected_kinds: Vec<String> = [
        TokenKind::Session,
        TokenKind::Pat,
        TokenKind::Provisioner,
        TokenKind::OauthApp,
    ]
    .iter()
    .map(|kind| format!("{kind:?}"))
    .collect();
    expected_kinds.sort();
    assert_eq!(listed_kinds, expected_kinds);

    for (id, _secret, kind) in &issued {
        let row = store.find_token_by_id(id).await.unwrap().expect("stored");
        assert_eq!(row.kind, *kind);
        assert_eq!(
            row.kind.token_type(),
            kind.token_type(),
            "the kind that minted the token must survive the round trip (middleware routes on it)"
        );
        assert_eq!(row.lifetime_secs, 3_600, "lifetime survives the round trip");
        let window = row.expires_at - row.created_at;
        assert!(
            window >= ChronoDuration::seconds(3_595) && window <= ChronoDuration::seconds(3_605),
            "expires_at rides created_at + lifetime: {window:?}"
        );
        let absolute = row.absolute_expires_at.expect("absolute ceiling");
        assert!(absolute > row.expires_at);
        assert_eq!(row.csrf_token.as_deref(), Some("csrf-value"));
        assert!(!row.pending_mfa);
    }

    // Duplicate id conflicts; unknown user refuses on both stores. Both
    // inserts carry valid hashes and unique names so only the tested
    // constraint can fire.
    let (dupe_id, _, _) = &issued[0];
    let mut duplicate = new_token(
        user.id,
        TokenKind::Pat,
        hasher
            .hash_secret(&tokens::mint("pat").expect("mint").1)
            .expect("valid hash"),
        60,
        None,
    );
    "duplicate-case".clone_into(&mut duplicate.name);
    let duplicate = store.create_token(dupe_id, duplicate).await;
    assert!(
        matches!(duplicate, Err(StoreError::Conflict(_))),
        "{duplicate:?}"
    );

    let orphan = new_token(
        Uuid::nil(),
        TokenKind::Pat,
        hasher
            .hash_secret(&tokens::mint("pat").expect("mint").1)
            .expect("valid hash"),
        60,
        None,
    );
    let orphan = store.create_token("zzzzzzzzzzzz", orphan).await;
    assert!(matches!(orphan, Err(StoreError::Internal(_))), "{orphan:?}");
}

async fn case_verify_secret(store: &dyn AuthStore, hasher: &TokenHasher) {
    let user = create_user(store, "verify").await;
    let (id, secret, _) = minted_token(store, hasher, user.id, TokenKind::Pat, 3_600, None).await;
    let record = store.find_token_by_id(&id).await.unwrap().expect("row");
    assert!(
        hasher.verify(&secret, &record.hashed_secret),
        "good secret verifies"
    );
    assert!(
        !hasher.verify(&"A".repeat(43), &record.hashed_secret),
        "bad secret fails"
    );
    assert!(
        !hasher.verify(&secret, "$argon2id$v=19$m=8192,t=1,p=1$c2FsdA$x"),
        "argon2 token records fail closed (spec 35 3.4)"
    );
}

async fn case_revoke_single(store: &dyn AuthStore, hasher: &TokenHasher) {
    let user = create_user(store, "revoke").await;
    let (id, _secret, record) =
        minted_token(store, hasher, user.id, TokenKind::Session, 3_600, None).await;
    let now = Utc::now();
    assert!(session_valid(&record, now));
    store.revoke_token(&id).await.expect("revoke");
    let revoked = store
        .find_token_by_id(&id)
        .await
        .unwrap()
        .expect("kept for audit");
    let first_stamp = revoked.revoked_at.expect("revoked_at set");
    assert!(!session_valid(&revoked, first_stamp), "revoked is invalid");
    store.revoke_token(&id).await.expect("revoke is idempotent");
    let again = store
        .find_token_by_id(&id)
        .await
        .unwrap()
        .expect("still kept");
    assert!(
        again.revoked_at.unwrap() >= first_stamp,
        "row stays revoked"
    );
    store
        .revoke_token("missing-id")
        .await
        .expect("unknown id is a no-op");
}

async fn case_expiry_predicates(store: &dyn AuthStore, hasher: &TokenHasher) {
    let user = create_user(store, "expiry").await;
    // Sliding expiry: a short-lived row dies once expires_at passes.
    let (_, _, short) =
        minted_token(store, hasher, user.id, TokenKind::Session, 1, Some(3_600)).await;
    assert!(session_valid(&short, short.created_at));
    assert!(
        !session_valid(&short, short.created_at + ChronoDuration::seconds(2)),
        "expired sessions are invalid on both stores"
    );
    // Absolute ceiling: expires_at still in the future, ceiling passed.
    let (_, _, capped) =
        minted_token(store, hasher, user.id, TokenKind::Session, 3_600, Some(2)).await;
    let later = capped.created_at + ChronoDuration::seconds(3);
    assert!(capped.expires_at > later, "relative expiry still open");
    assert!(
        !session_valid(&capped, later),
        "absolute_expires_at must veto even with open expires_at (spec 10 ceiling)"
    );
}

async fn case_touch_policy(store: &dyn AuthStore, hasher: &TokenHasher, caps: &Caps) {
    let user = create_user(store, "touch").await;
    let (id, _, record) = minted_token(
        store,
        hasher,
        user.id,
        TokenKind::Session,
        3_600,
        Some(7_200),
    )
    .await;
    // Round to microseconds so the value survives Postgres `timestamptz`
    // storage unchanged and the read-back can be compared exactly.
    let now = Utc::now().round_subsecs(6);
    store
        .touch_token(&id, Some(now), Some("203.0.113.7".to_owned()), None)
        .await
        .expect("touch last used");
    let touched = store.find_token_by_id(&id).await.unwrap().expect("row");
    assert_eq!(touched.last_used_at, Some(now));
    assert_eq!(touched.last_used_ip.as_deref(), Some("203.0.113.7"));

    // Sliding refresh inside the ceiling slides on both stores.
    let slid = record.created_at + ChronoDuration::seconds(1_800);
    store
        .touch_token(&id, None, None, Some(slid))
        .await
        .expect("slide");
    assert_eq!(
        store
            .find_token_by_id(&id)
            .await
            .unwrap()
            .unwrap()
            .expires_at,
        slid
    );

    // Past the ceiling: Pg clamps in SQL (spec 35 4.1), in-memory accepts
    // whatever it is given (D2).
    let over = record.created_at + ChronoDuration::seconds(99_999);
    store
        .touch_token(&id, None, None, Some(over))
        .await
        .expect("touch");
    let after = store.find_token_by_id(&id).await.unwrap().unwrap();
    if caps.clamps_touch_at_absolute {
        assert_eq!(
            after.expires_at, slid,
            "sliding refresh never passes the ceiling"
        );
    } else {
        assert_eq!(after.expires_at, over, "dev store is caller-trusted");
    }
    // Touch on unknown id is a silent no-op on both stores.
    store
        .touch_token("missing-id", Some(now), None, None)
        .await
        .expect("no-op");
}

async fn case_revoke_all(store: &dyn AuthStore, hasher: &TokenHasher) {
    let alice = create_user(store, "alice").await;
    let bob = create_user(store, "bob").await;
    let (a1, _, _) = minted_token(store, hasher, alice.id, TokenKind::Session, 3_600, None).await;
    let (a2, _, _) = minted_token(store, hasher, alice.id, TokenKind::Pat, 3_600, None).await;
    let (b1, _, _) = minted_token(store, hasher, bob.id, TokenKind::Session, 3_600, None).await;

    assert_eq!(store.revoke_all_for_user(alice.id).await.unwrap(), 2);
    assert_eq!(
        store.revoke_all_for_user(alice.id).await.unwrap(),
        0,
        "counts only rows revoked now (spec 35 5.1)"
    );
    for id in [&a1, &a2] {
        assert!(
            store
                .find_token_by_id(id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at
                .is_some()
        );
    }
    assert!(
        store
            .find_token_by_id(&b1)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none(),
        "revocation is per-user"
    );
    assert_eq!(store.revoke_all_for_user(Uuid::nil()).await.unwrap(), 0);
}

async fn case_otp_redemption(store: &dyn AuthStore, hasher: &TokenHasher) {
    let user = create_user(store, "otp").await;
    let (id, _, _) = minted_token(store, hasher, user.id, TokenKind::Session, 3_600, None).await;
    let hashed_otp = "$argon2id$v=19$m=8192,t=1,p=1$c2FsdA$0hZU77hfG4K3";
    let future = Utc::now() + ChronoDuration::minutes(5);
    store
        .set_one_time_passcode(user.id, hashed_otp, future)
        .await
        .expect("set passcode");

    // Wrong expected hash: no redemption, password intact.
    assert!(
        !store
            .consume_one_time_passcode(user.id, "$argon2id$wrong", "phc:new", Utc::now())
            .await
            .unwrap(),
        "the expected-hash binding gates redemption (spec 35 5.1)"
    );
    assert_eq!(
        store
            .find_user_by_id(user.id)
            .await
            .unwrap()
            .unwrap()
            .hashed_password,
        "phc:stored"
    );

    // Correct redemption: password replaced and all tokens revoked as one
    // store operation.
    assert!(
        store
            .consume_one_time_passcode(user.id, hashed_otp, "phc:new", Utc::now())
            .await
            .unwrap()
    );
    let after = store.find_user_by_id(user.id).await.unwrap().unwrap();
    assert_eq!(after.hashed_password, "phc:new");
    assert!(
        after.hashed_otp.is_none(),
        "a redeemed passcode never verifies again on the store that hydrates it (D5)"
    );
    assert!(
        store
            .find_token_by_id(&id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );

    // Reuse fails (used), and an expired passcode fails even with the right
    // hash.
    assert!(
        !store
            .consume_one_time_passcode(user.id, hashed_otp, "phc:again", Utc::now())
            .await
            .unwrap()
    );
    let past = Utc::now() - ChronoDuration::minutes(1);
    store
        .set_one_time_passcode(user.id, "$argon2id$expired-code", past)
        .await
        .expect("set expired passcode");
    assert!(
        !store
            .consume_one_time_passcode(user.id, "$argon2id$expired-code", "phc:x", Utc::now())
            .await
            .unwrap(),
        "expiry is enforced by the store, not just the handler"
    );
    // Unknown user: false without side effects on either store.
    assert!(
        !store
            .consume_one_time_passcode(Uuid::nil(), "$argon2id$expired-code", "phc:x", Utc::now())
            .await
            .unwrap()
    );
}

async fn case_missing_lookups(store: &dyn AuthStore) {
    assert!(store.find_token_by_id("nobody").await.unwrap().is_none());
    assert!(
        store
            .find_user_by_email("nobody@example.com")
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.find_user_by_id(Uuid::nil()).await.unwrap().is_none());
    assert!(
        store
            .list_tokens_for_user(Uuid::nil())
            .await
            .unwrap()
            .is_empty()
    );
}

#[derive(Clone, Copy)]
enum Case {
    Users,
    FirstOwner,
    ConcurrentFirstOwner,
    TokenRoundtripKinds,
    VerifySecret,
    RevokeSingle,
    ExpiryPredicates,
    TouchPolicy,
    RevokeAll,
    OtpRedemption,
    MissingLookups,
}

impl Case {
    const ALL: [Case; 11] = [
        Case::Users,
        Case::FirstOwner,
        Case::ConcurrentFirstOwner,
        Case::TokenRoundtripKinds,
        Case::VerifySecret,
        Case::RevokeSingle,
        Case::ExpiryPredicates,
        Case::TouchPolicy,
        Case::RevokeAll,
        Case::OtpRedemption,
        Case::MissingLookups,
    ];

    async fn run(self, store: &dyn AuthStore, hasher: &TokenHasher, caps: &Caps) {
        match self {
            Self::Users => case_users(store, caps).await,
            Self::FirstOwner => case_first_owner(store).await,
            Self::ConcurrentFirstOwner => case_concurrent_first_owner(store).await,
            Self::TokenRoundtripKinds => case_token_roundtrip_kinds(store, hasher).await,
            Self::VerifySecret => case_verify_secret(store, hasher).await,
            Self::RevokeSingle => case_revoke_single(store, hasher).await,
            Self::ExpiryPredicates => case_expiry_predicates(store, hasher).await,
            Self::TouchPolicy => case_touch_policy(store, hasher, caps).await,
            Self::RevokeAll => case_revoke_all(store, hasher).await,
            Self::OtpRedemption => case_otp_redemption(store, hasher).await,
            Self::MissingLookups => case_missing_lookups(store).await,
        }
    }
}

#[tokio::test]
async fn in_memory_store_conformance_baseline() {
    let hasher = TokenHasher::test_default();
    for case in Case::ALL {
        let store = InMemoryAuthStore::new();
        case.run(&store, &hasher, &MEMORY_CAPS).await;
    }
}

async fn reset_state(pool: &sqlx::PgPool) {
    sqlx::query(sqlx::AssertSqlSafe(
        "TRUNCATE users, api_keys, one_time_keys",
    ))
    .execute(pool)
    .await
    .expect("reset durable state between cases");
}

async fn migrated_pool(pg: &TestPg, tag: &str) -> (FreshDb, sqlx::PgPool) {
    let db = pg.fresh_db(tag).await.expect("fresh database");
    let pool = db.pool().await.expect("pool for fresh database");
    let migrations = bundled_migrations().expect("bundled migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply bundled migrations");
    (db, pool)
}

/// Rendezvous with the production writer only after PostgreSQL reports that
/// it is actually queued on the rotation advisory lock.
async fn wait_for_rotation_lock_wait(pool: &sqlx::PgPool) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let waiting = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(
                "SELECT count(*)::bigint FROM pg_stat_activity
                  WHERE datname = current_database() AND pid <> pg_backend_pid()
                    AND wait_event_type = 'Lock' AND query LIKE '%pg_advisory_xact_lock%'",
            ))
            .fetch_one(pool)
            .await
            .expect("read rotation-lock wait");
            if waiting > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("credential writer never waited for the rotation lock");
}

/// One fixed ring shape for the shared pass: store and hasher carry the same
/// sequence-1 material so verification mirrors the service pairing.
fn fixed_ring() -> KeyRing {
    KeyRing::new([KeyEntry::new(FEATURE_TOKEN_HASH, 1, [7u8; 32])]).expect("single entry")
}

#[tokio::test]
async fn pg_store_conformance_matches_in_memory() {
    let pg = TestPg::start()
        .await
        .expect("real Postgres for the conformance gate");
    let (_db, pool) = migrated_pool(&pg, "pgauthconf").await;
    let store = PgAuthStore::new(pool.clone(), Arc::new(fixed_ring()));
    let hasher = TokenHasher::with_ring(fixed_ring());
    for case in Case::ALL {
        reset_state(&pool).await;
        case.run(&store, &hasher, &PG_CAPS).await;
    }
    // `pg` and `_db` stay alive for the whole test (spec 35 5.2); the store
    // keeps its own pool handle.
}

// ---------------------------------------------------------------------------
// Pg-only behavior: durable boot, rotation re-hash, one-time keys, and the
// divergences recorded above asserted on the durable side.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn first_boot_seeds_the_token_hash_row_idempotently() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "pgauthboot").await;
    let root = [3u8; 32];
    assert!(
        PgAuthStore::seed_token_hash_ring(&pool, &root)
            .await
            .expect("first seed"),
        "first boot inserts the row"
    );
    assert!(
        !PgAuthStore::seed_token_hash_ring(&pool, &[9u8; 32])
            .await
            .expect("second seed"),
        "ON CONFLICT keeps the first row even under a different root key"
    );
    let (feature, sequence): (String, i32) =
        sqlx::query_as::<_, (String, i32)>(sqlx::AssertSqlSafe(
            "SELECT feature, sequence FROM encryption_keys WHERE feature = 'token_hash'",
        ))
        .fetch_one(&pool)
        .await
        .expect("exactly one seeded row");
    assert_eq!((feature.as_str(), sequence), ("token_hash", 1));

    let ring = PgAuthStore::load_token_hash_ring(&pool)
        .await
        .expect("load ring");
    assert_eq!(ring.sequences(FEATURE_TOKEN_HASH), vec![1]);

    // The loaded ring matches an independent root-key hasher: a token digest
    // with from_root_key verifies through the durable store end to end.
    let store = PgAuthStore::connect_durable(pool.clone(), &root)
        .await
        .expect("durable boot");
    let boot_hasher = TokenHasher::from_root_key(&root);
    let user = create_user(&store, "bootowner").await;
    let (id, secret, _full) = tokens::mint("pat").expect("mint");
    store
        .create_token(
            &id,
            new_token(
                user.id,
                TokenKind::Pat,
                boot_hasher.hash_secret(&secret).expect("hash"),
                600,
                None,
            ),
        )
        .await
        .expect("create token under the booted ring");
    let record = store.find_token_by_id(&id).await.unwrap().expect("row");
    assert!(
        store.verify_token_secret(&record, &secret).await,
        "boot ring verifies"
    );
    assert!(
        !store.verify_token_secret(&record, &"A".repeat(43)).await,
        "a different secret still fails through the durable seam"
    );
}

#[tokio::test]
async fn rotation_rehash_bumps_the_row_sequence_on_use() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "pgauthrot").await;
    let key_one = [0xA1_u8; 32];
    let key_two = [0xB2_u8; 32];
    let future = SystemTime::now() + std::time::Duration::from_hours(24);
    let stale_ring = || {
        KeyRing::new([
            KeyEntry::new(FEATURE_TOKEN_HASH, 1, key_one),
            KeyEntry::new(FEATURE_TOKEN_HASH, 2, key_two).with_starts_at(future),
        ])
        .expect("ring")
    };
    let store = PgAuthStore::new(pool.clone(), Arc::new(stale_ring()));
    let stale_hasher = TokenHasher::with_ring(stale_ring());
    let user = create_user(&store, "rot").await;
    let (id, secret, _) =
        minted_token(&store, &stale_hasher, user.id, TokenKind::Pat, 3_600, None).await;
    let stored_bytes = async || -> Vec<u8> {
        sqlx::query_scalar::<_, Vec<u8>>(sqlx::AssertSqlSafe(
            "SELECT hashed_secret FROM api_keys WHERE token_id = $1",
        ))
        .bind(&id)
        .fetch_one(&pool)
        .await
        .expect("hashed_secret row")
    };
    assert_eq!(
        &stored_bytes().await[..4],
        &[0, 0, 0, 1],
        "mint under sequence 1"
    );

    // Rotate: sequence 2 goes live; the row still carries sequence 1.
    let rotated = || {
        KeyRing::new([
            KeyEntry::new(FEATURE_TOKEN_HASH, 1, key_one),
            KeyEntry::new(FEATURE_TOKEN_HASH, 2, key_two),
        ])
        .expect("ring")
    };
    let store = PgAuthStore::new(pool.clone(), Arc::new(rotated()));
    let rotated_hasher = TokenHasher::with_ring(rotated());
    let record = store.find_token_by_id(&id).await.unwrap().expect("row");
    assert!(
        store.verify_token_secret(&record, &secret).await,
        "a retired-but-not-deleted sequence still verifies (spec 35 3.2)"
    );
    assert_eq!(
        &stored_bytes().await[..4],
        &[0, 0, 0, 2],
        "verification slid the row to the active sequence (spec 35 3.3, D7)"
    );
    let reread = store.find_token_by_id(&id).await.unwrap().expect("re-read");
    assert!(store.verify_token_secret(&reread, &secret).await);
    assert!(rotated_hasher.verify(&secret, &reread.hashed_secret));
    assert!(
        !store.verify_token_secret(&reread, &"A".repeat(43)).await,
        "a bad secret fails and never triggers a rewrite"
    );
    assert_eq!(
        &stored_bytes().await[..4],
        &[0, 0, 0, 2],
        "row unchanged by failed verify"
    );
}

#[tokio::test]
async fn login_code_consume_is_once_under_concurrent_join() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "pgauthotk").await;
    let store = PgAuthStore::new(pool.clone(), Arc::new(fixed_ring()));
    let hasher = TokenHasher::with_ring(fixed_ring());
    let (_id, secret, _full) = tokens::mint("ot").expect("login code");
    store
        .store_one_time_key(
            &hasher.hash_secret(&secret).expect("v1 hash"),
            OneTimeKeyReason::LoginCode,
            Utc::now() + ChronoDuration::minutes(1),
            Some("203.0.113.9"),
        )
        .await
        .expect("store login code");

    let (first, second) = tokio::join!(
        store.consume_one_time_key(&secret),
        store.consume_one_time_key(&secret),
    );
    let wins = usize::from(first.as_ref().unwrap().is_some())
        + usize::from(second.as_ref().unwrap().is_some());
    assert_eq!(wins, 1, "DELETE ... RETURNING admits exactly one consumer");
    let winner = first.unwrap().or(second.unwrap()).expect("one winner");
    assert_eq!(winner.reason, "login_code");

    assert!(
        store.consume_one_time_key(&secret).await.unwrap().is_none(),
        "code is dead"
    );
    assert!(
        store
            .consume_one_time_key(&"A".repeat(43))
            .await
            .unwrap()
            .is_none(),
        "a wrong secret matches nothing"
    );
    let remaining: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(
        "SELECT count(*) FROM one_time_keys WHERE reason = 'login_code'",
    ))
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(
        remaining, 0,
        "consumed login codes are deleted, not tombstoned"
    );
}

#[tokio::test]
async fn argon2_passcode_and_v1_rows_stay_in_their_lanes() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "pgauthotp").await;
    let store = PgAuthStore::new(pool.clone(), Arc::new(fixed_ring()));
    let hasher = TokenHasher::with_ring(fixed_ring());
    let passwords = PasswordHasher::new(Argon2Params::test_default());
    let code = "246813";
    store
        .store_one_time_key(
            &passwords.hash(code).expect("phc hash"),
            OneTimeKeyReason::PasswordReset,
            Utc::now() + ChronoDuration::minutes(5),
            None,
        )
        .await
        .expect("store passcode");
    let (_id, secret, _) = tokens::mint("ot").expect("login code");
    store
        .store_one_time_key(
            &hasher.hash_secret(&secret).expect("v1 hash"),
            OneTimeKeyReason::LoginCode,
            Utc::now() + ChronoDuration::minutes(5),
            None,
        )
        .await
        .expect("store login code");

    // The 6-digit code never reaches the HMAC lane...
    assert!(
        store.consume_one_time_key(code).await.unwrap().is_none(),
        "PHC rows are not HMAC candidates (spec 35 3.5 discriminator)"
    );
    // ...and the two concurrent OTP consumes admit one winner.
    let (a, b) = tokio::join!(
        store.consume_password_otp(code, OneTimeKeyReason::PasswordReset, &passwords),
        store.consume_password_otp(code, OneTimeKeyReason::PasswordReset, &passwords),
    );
    let wins =
        usize::from(a.as_ref().unwrap().is_some()) + usize::from(b.as_ref().unwrap().is_some());
    assert_eq!(wins, 1, "single-winner claim on the argon2 lane too");
    assert!(
        store
            .consume_password_otp(code, OneTimeKeyReason::PasswordReset, &passwords)
            .await
            .unwrap()
            .is_none()
    );

    // ...and the login code never reaches the argon2 lane.
    assert!(
        store
            .consume_password_otp(&secret, OneTimeKeyReason::LoginCode, &passwords)
            .await
            .unwrap()
            .is_none(),
        "v1 rows are never argon2-compared"
    );
    assert!(store.consume_one_time_key(&secret).await.unwrap().is_some());
}

#[tokio::test]
async fn passcode_redemption_is_hash_bound_across_users() {
    // D6 recorded, not endorsed: durable consumption binds to the
    // handler-verified expected hash because one_time_keys has no user_id
    // (contradiction C3). The pre-migration durable path therefore leans on
    // the handler having verified the code against the user first.
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "pgauthotx").await;
    let store = PgAuthStore::new(pool.clone(), Arc::new(fixed_ring()));
    let alice = create_user(&store, "alice-cross").await;
    let bob = create_user(&store, "bob-cross").await;
    store
        .set_one_time_passcode(
            alice.id,
            "$argon2id$only-alice",
            Utc::now() + ChronoDuration::minutes(2),
        )
        .await
        .expect("set");
    assert!(
        store
            .consume_one_time_passcode(bob.id, "$argon2id$only-alice", "phc:evil", Utc::now())
            .await
            .unwrap(),
        "D6: the hash match redeems for whichever user id is passed"
    );
    assert_eq!(
        store
            .find_user_by_id(bob.id)
            .await
            .unwrap()
            .unwrap()
            .hashed_password,
        "phc:evil"
    );
    assert_eq!(
        store
            .find_user_by_id(alice.id)
            .await
            .unwrap()
            .unwrap()
            .hashed_password,
        "phc:stored"
    );
}

#[tokio::test]
async fn durable_token_side_channels_round_trip() {
    // 0010 `api_keys` columns: a mint carrying csrf_token/pending_mfa
    // echoes them on create and returns them from the id read and the
    // listing, matching the in-memory store.
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "pgauthd3").await;
    let store = PgAuthStore::new(pool.clone(), Arc::new(fixed_ring()));
    let hasher = TokenHasher::with_ring(fixed_ring());
    let user = create_user(&store, "d3").await;
    let (id, secret, _full) = tokens::mint(TokenKind::Session.token_type()).expect("mint");
    let digest = hasher.hash_secret(&secret).expect("hash");
    let mut input = new_token(user.id, TokenKind::Session, digest, 600, None);
    input.pending_mfa = true;
    let record = store.create_token(&id, input).await.expect("create token");
    assert_eq!(
        record.csrf_token.as_deref(),
        Some("csrf-value"),
        "create echo carries the minted values"
    );
    assert!(record.pending_mfa, "pending-MFA gate rides the session");
    let stored = store.find_token_by_id(&id).await.unwrap().expect("row");
    assert_eq!(stored.csrf_token, record.csrf_token);
    assert!(stored.pending_mfa);
    assert!(
        hasher.verify(&secret, &stored.hashed_secret),
        "hash round trip survives the column additions"
    );
    let listed = store.list_tokens_for_user(user.id).await.unwrap();
    assert!(
        listed
            .iter()
            .any(|row| row.id == id && row.pending_mfa && row.csrf_token.is_some())
    );
}

#[tokio::test]
async fn pg_mint_stamps_the_full_ttl_after_a_rotation_lock_wait() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "pgauthlockwaitttl").await;
    let root = [13_u8; 32];
    let store = PgAuthStore::connect_durable(pool.clone(), &root)
        .await
        .expect("durable store");
    let user = create_user(&store, "lock-wait-ttl").await;
    let hasher = TokenHasher::from_root_key(&root);
    let (id, secret, _full) = tokens::mint("pat").expect("mint");
    let input = new_token(
        user.id,
        TokenKind::Pat,
        hasher.hash_secret(&secret).expect("hash"),
        1,
        Some(2),
    );

    let started_at = Utc::now();
    let mut blocker = pool.begin().await.expect("begin lock holder");
    sqlx::query(sqlx::AssertSqlSafe(
        "SELECT pg_advisory_xact_lock(hashtext('lock token-hash-keyring-rotate')::bigint)",
    ))
    .execute(&mut *blocker)
    .await
    .expect("hold rotation lock");
    let pending = {
        let store = store.clone();
        tokio::spawn(async move { store.create_token(&id, input).await })
    };
    wait_for_rotation_lock_wait(&pool).await;

    // The old pre-lock timestamp would already have a dead relative expiry.
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let released_at = Utc::now();
    blocker.commit().await.expect("release rotation lock");
    let record = tokio::time::timeout(Duration::from_secs(30), pending)
        .await
        .expect("mint completion")
        .expect("mint task")
        .expect("live mint after lock wait");

    assert!(
        record.created_at > started_at + ChronoDuration::seconds(1),
        "created_at must be stamped after the wait, not at request arrival"
    );
    assert!(
        record.created_at >= released_at - ChronoDuration::microseconds(2),
        "microsecond rounding may only move the echo back two microseconds"
    );
    assert_eq!(
        record.expires_at - record.created_at,
        ChronoDuration::seconds(1),
        "the complete relative TTL survives the lock wait"
    );
    assert_eq!(
        record.absolute_expires_at,
        Some(record.created_at + ChronoDuration::seconds(2)),
        "relative and absolute expiries retain their exact shared base"
    );
    assert!(session_valid(&record, Utc::now()));

    let stored = store
        .find_token_by_id(&id)
        .await
        .expect("read mint")
        .expect("stored row");
    assert_eq!(stored.created_at, record.created_at);
    assert_eq!(stored.expires_at, record.expires_at);
    assert_eq!(stored.absolute_expires_at, record.absolute_expires_at);
    assert!(
        store.verify_token_secret(&stored, &secret).await,
        "normal issuance still returns a record matching its plaintext"
    );
}

#[tokio::test]
async fn pg_mint_rejects_the_exact_expiry_boundary_without_inserting() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "pgauthexpiryboundary").await;
    let store = PgAuthStore::new(pool.clone(), Arc::new(fixed_ring()));
    let hasher = TokenHasher::with_ring(fixed_ring());
    let user = create_user(&store, "expiry-boundary").await;

    for (tag, lifetime, absolute) in [
        ("relative", 0, None),
        ("absolute", 60, Some(0)),
    ] {
        let (id, secret, _full) = tokens::mint("pat").expect("mint boundary credential");
        let mut input = new_token(
            user.id,
            TokenKind::Pat,
            hasher.hash_secret(&secret).expect("hash"),
            lifetime,
            absolute,
        );
        input.name = format!("boundary-{tag}");
        let rejected = store.create_token(&id, input).await;
        assert!(
            matches!(rejected, Err(StoreError::Conflict(_))),
            "{tag} expiry equal to the validity check is already dead: {rejected:?}"
        );
        assert!(
            store
                .find_token_by_id(&id)
                .await
                .expect("read rejected mint")
                .is_none(),
            "{tag} boundary rejection rolls back without a success record"
        );
    }
}

#[tokio::test]
async fn pg_stale_hash_rolls_back_and_one_fresh_retry_succeeds() {
    let pg = TestPg::start().await.expect("real Postgres");
    let (_db, pool) = migrated_pool(&pg, "pgauthfreshretry").await;
    let root = [17_u8; 32];
    let store = PgAuthStore::connect_durable(pool.clone(), &root)
        .await
        .expect("durable store");
    let user = create_user(&store, "fresh-retry").await;
    let stale_hasher = TokenHasher::from_root_key(&root);
    let (id, secret, _full) = tokens::mint("pat").expect("mint delayed credential");
    let stale_hash = stale_hasher.hash_secret(&secret).expect("stale hash");

    // Add a higher durable signing row while retaining sequence 1 and its
    // legacy-readable material. The already-computed sequence-1 hash is now
    // stale; loading both rows supplies the sequence-2 hasher for exactly one
    // caller-driven retry without deleting the old reference population.
    sqlx::query(sqlx::AssertSqlSafe(
        "INSERT INTO encryption_keys (feature, sequence, secret, starts_at, deletes_at) \
         SELECT feature, 2, secret, starts_at, deletes_at FROM encryption_keys \
          WHERE feature = 'token_hash' AND sequence = 1",
    ))
    .execute(&pool)
    .await
    .expect("advance signing sequence");
    let rejected = store
        .create_token(
            &id,
            new_token(
                user.id,
                TokenKind::Pat,
                stale_hash,
                60,
                None,
            ),
        )
        .await;
    assert!(
        matches!(rejected, Err(StoreError::Conflict(_))),
        "stale material cannot produce a successful plaintext response: {rejected:?}"
    );
    assert!(
        store
            .find_token_by_id(&id)
            .await
            .expect("read stale rejection")
            .is_none(),
        "stale hash rejection leaves no inserted row"
    );

    let current_ring = PgAuthStore::load_token_hash_ring(&pool)
        .await
        .expect("load fresh signing ring");
    assert_eq!(current_ring.sequences(FEATURE_TOKEN_HASH), vec![1, 2]);
    let fresh_hasher = TokenHasher::with_ring(current_ring);
    let record = store
        .create_token(
            &id,
            new_token(
                user.id,
                TokenKind::Pat,
                fresh_hasher.hash_secret(&secret).expect("fresh hash"),
                60,
                None,
            ),
        )
        .await
        .expect("one fresh retry succeeds");
    assert!(session_valid(&record, Utc::now()));
    let stored = store
        .find_token_by_id(&id)
        .await
        .expect("read fresh retry")
        .expect("fresh row");
    assert!(
        fresh_hasher.verify(&secret, &stored.hashed_secret),
        "only the freshly hashed retry matches the plaintext"
    );
}

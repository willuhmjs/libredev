//! Envelope-at-rest tests for the OIDC identity token columns
//! (`user_identities.oauth_access_token` / `oauth_refresh_token`, spec 18).
//!
//! Covers the full write/read contract of `PgOidcStore`: every non-empty
//! token is sealed under purpose `oauth_token` with AAD bound to the
//! identity row UUID and stored in the self-describing
//! `ldv1.<key_version>.<base64>` text encoding; pre-change plaintext rows
//! still read and are re-sealed on read; tampered or foreign envelopes fail
//! closed. Like the other `*_pg` suites these tests skip without a Postgres
//! dependency (`LIBREDEV_TEST_PG` or Docker); `TestPg` reaps its container
//! on drop, so every test keeps the handle alive for as long as the pool is
//! used (known trap: dropping it early kills the server under the pool).

use std::sync::Arc;

use chrono::{TimeZone, Utc};
use serde_json::json;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use libredev_crypto::envelope::Keyring;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    authn::store::Role,
    oidc::store::{IdpTokens, InMemoryOidcStore, OidcStore, PgOidcStore},
};

const KEY_V1: [u8; 32] = [0x4f; 32];

fn keyring_v1() -> Arc<Keyring> {
    Arc::new(Keyring::new(1, KEY_V1))
}

const ISSUER: &str = "https://idp.example.com/";

fn expiry() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2030, 1, 1, 0, 0, 0).unwrap()
}

fn tokens(access: &str, refresh: &str) -> IdpTokens {
    IdpTokens {
        access_token: Some(access.to_owned()),
        refresh_token: Some(refresh.to_owned()),
        expiry: Some(expiry()),
    }
}

async fn migrated_db(pg: &TestPg, tag: &str) -> (FreshDb, PgPool) {
    let db = pg.fresh_db(tag).await.expect("create fresh database");
    let pool = db.single_pool().expect("create single-connection pool");
    let migrations = bundled_migrations().expect("load migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("apply migrations");
    (db, pool)
}

/// Starts Postgres and hands back the handle together with the migrated
/// database; callers must keep all three alive for as long as the pool is
/// used.
async fn test_pg(tag: &str) -> Option<(TestPg, FreshDb, PgPool)> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("[{tag}] postgres dependency failed: {error}"),
    };
    let (db, pool) = migrated_db(&pg, tag).await;
    Some((pg, db, pool))
}

async fn seed_user(pool: &PgPool) -> Uuid {
    let user = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active') \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(user)
    .bind(format!("user-{user}"))
    .bind(format!("user-{user}@example.com"))
    .execute(pool)
    .await
    .expect("seed user");
    user
}

async fn raw_token_columns(pool: &PgPool, external_id: &str) -> (String, String) {
    let row = sqlx::query(
        "SELECT oauth_access_token, oauth_refresh_token FROM user_identities \
         WHERE method = 'oidc' AND issuer = $1 AND external_id = $2",
    )
    .bind(ISSUER)
    .bind(external_id)
    .fetch_one(pool)
    .await
    .expect("read raw token columns");
    (
        row.try_get("oauth_access_token").expect("access column"),
        row.try_get("oauth_refresh_token").expect("refresh column"),
    )
}

/// Writes provisioned through the keyring land as `ldv1.` envelopes, never
/// plaintext, and decrypt back exactly; refresh keeps the empty-sentinel
/// "previous token stays" semantics.
#[tokio::test]
async fn envelope_round_trip_encrypts_at_rest() {
    let Some((_pg, _db, pool)) = test_pg("oidctok_round_trip").await else {
        return;
    };
    let store = PgOidcStore::with_keyring(pool.clone(), keyring_v1());
    store
        .provision_user(
            "round@trip.example",
            "roundtrip",
            Role::Member,
            ISSUER,
            "sub-rt",
            &tokens("at-plain-1", "rt-plain-1"),
            &json!({"sub": "sub-rt"}),
        )
        .await
        .expect("provision user");

    let (access, refresh) = raw_token_columns(&pool, "sub-rt").await;
    assert!(
        access.starts_with("ldv1."),
        "stored access token is an envelope"
    );
    assert!(
        refresh.starts_with("ldv1."),
        "stored refresh token is an envelope"
    );
    assert!(
        !access.contains("at-plain-1") && !refresh.contains("rt-plain-1"),
        "a database dump must not contain token material"
    );

    let stored = store
        .identity_tokens(ISSUER, "sub-rt")
        .await
        .expect("read tokens")
        .expect("identity exists");
    assert_eq!(stored.access_token.as_deref(), Some("at-plain-1"));
    assert_eq!(stored.refresh_token.as_deref(), Some("rt-plain-1"));
    assert_eq!(stored.expiry, Some(expiry()));

    // Refresh with only an access token: the sealed refresh blob (and its
    // decryptable value) must survive untouched.
    let refresh_before = refresh.clone();
    store
        .refresh_identity(
            ISSUER,
            "sub-rt",
            &IdpTokens {
                access_token: Some("at-plain-2".to_owned()),
                ..Default::default()
            },
            &json!({"sub": "sub-rt"}),
        )
        .await
        .expect("refresh identity");
    let (_access, refresh) = raw_token_columns(&pool, "sub-rt").await;
    assert_eq!(refresh, refresh_before, "keeps the previous sealed blob");
    let stored = store
        .identity_tokens(ISSUER, "sub-rt")
        .await
        .expect("re-read tokens")
        .expect("identity exists");
    assert_eq!(stored.access_token.as_deref(), Some("at-plain-2"));
    assert_eq!(stored.refresh_token.as_deref(), Some("rt-plain-1"));

    // Unknown identity reads as None, not an error.
    assert!(
        store
            .identity_tokens(ISSUER, "nobody")
            .await
            .expect("query unknown identity")
            .is_none()
    );
}

/// Rows written before the envelope write path stay readable and are
/// re-sealed on the first read that has a keyring; empty sentinels are
/// never encrypted.
#[tokio::test]
async fn legacy_plaintext_falls_back_and_upgrades_on_read() {
    let Some((_pg, _db, pool)) = test_pg("oidctok_legacy_upgrade").await else {
        return;
    };
    let user = seed_user(&pool).await;
    sqlx::query(
        "INSERT INTO user_identities (user_id, method, issuer, external_id, \
            oauth_access_token, oauth_refresh_token) \
         VALUES ($1, 'oidc', $2, 'sub-legacy', 'legacy-access', '')",
    )
    .bind(user)
    .bind(ISSUER)
    .execute(&pool)
    .await
    .expect("seed legacy row");

    let store = PgOidcStore::with_keyring(pool.clone(), keyring_v1());
    let stored = store
        .identity_tokens(ISSUER, "sub-legacy")
        .await
        .expect("legacy read")
        .expect("legacy row exists");
    assert_eq!(stored.access_token.as_deref(), Some("legacy-access"));
    assert_eq!(stored.refresh_token, None, "the empty sentinel stays unset");

    // Upgrade-on-read: the column now carries an envelope, and the value
    // still decrypts back to the legacy plaintext.
    let (access, refresh) = raw_token_columns(&pool, "sub-legacy").await;
    assert!(
        access.starts_with("ldv1."),
        "the legacy column was re-sealed in place"
    );
    assert_eq!(refresh, "", "empty sentinels are never encrypted");
    let stored = store
        .identity_tokens(ISSUER, "sub-legacy")
        .await
        .expect("post-upgrade read")
        .expect("row still exists");
    assert_eq!(stored.access_token.as_deref(), Some("legacy-access"));
}

/// Row binding and version handling fail closed: a blob moved to another
/// identity row authenticates against its own AAD only, and an unknown key
/// version refuses to open.
#[tokio::test]
async fn moved_or_unknown_version_envelopes_fail_closed() {
    let Some((_pg, _db, pool)) = test_pg("oidctok_fail_closed").await else {
        return;
    };
    let store = PgOidcStore::with_keyring(pool.clone(), keyring_v1());
    for subject in ["sub-a", "sub-b"] {
        store
            .provision_user(
                &format!("{subject}@fail.example"),
                subject,
                Role::Member,
                ISSUER,
                subject,
                &tokens("at-a", "rt-a"),
                &json!({"sub": subject}),
            )
            .await
            .expect("provision user");
    }

    // A ciphertext copied between rows fails the AAD row binding.
    sqlx::query(
        "UPDATE user_identities AS target \
            SET oauth_access_token = source.oauth_access_token \
           FROM user_identities AS source \
          WHERE target.external_id = 'sub-a' AND source.external_id = 'sub-b'",
    )
    .execute(&pool)
    .await
    .expect("swap ciphertext between rows");
    let error = store
        .identity_tokens(ISSUER, "sub-a")
        .await
        .expect_err("a blob bound to another row must refuse decryption");
    assert!(
        matches!(
            error,
            libredev_server::authn::store::StoreError::Internal(_)
        ),
        "expected a store refusal, got {error:?}"
    );

    // An envelope naming a key version the keyring does not hold is refused
    // rather than guessed at.
    let (access, _) = raw_token_columns(&pool, "sub-b").await;
    let body = access
        .strip_prefix("ldv1.1.")
        .expect("v1 envelope")
        .to_owned();
    sqlx::query(
        "UPDATE user_identities SET oauth_access_token = $2 \
         WHERE method = 'oidc' AND issuer = $1 AND external_id = 'sub-b'",
    )
    .bind(ISSUER)
    .bind(format!("ldv1.9.{body}"))
    .execute(&pool)
    .await
    .expect("rewrite key version");
    store
        .identity_tokens(ISSUER, "sub-b")
        .await
        .expect_err("an unknown key version must refuse decryption");
}

/// A store without a keyring (no deployment root key) never decrypts sealed
/// rows silently and never fabricates tokens: sealed reads fail closed and
/// fresh writes pass through as plaintext, matching the pre-spec-18
/// development behavior the constructor warns about.
#[tokio::test]
async fn keyringless_store_refuses_sealed_rows_and_passes_plaintext_through() {
    let Some((_pg, _db, pool)) = test_pg("oidctok_keyringless").await else {
        return;
    };
    let keyed = PgOidcStore::with_keyring(pool.clone(), keyring_v1());
    keyed
        .provision_user(
            "sealed@keyless.example",
            "sealed",
            Role::Member,
            ISSUER,
            "sub-keyed",
            &tokens("at-sealed", "rt-sealed"),
            &json!({"sub": "sub-keyed"}),
        )
        .await
        .expect("provision with keyring");

    let plain = PgOidcStore::new(pool.clone());
    let error = plain
        .identity_tokens(ISSUER, "sub-keyed")
        .await
        .expect_err("sealed rows must not open without the keyring");
    assert!(
        matches!(
            error,
            libredev_server::authn::store::StoreError::Internal(_)
        ),
        "expected a store refusal, got {error:?}"
    );

    plain
        .provision_user(
            "plain@keyless.example",
            "plaindev",
            Role::Member,
            ISSUER,
            "sub-plain",
            &tokens("at-plain", "rt-plain"),
            &json!({"sub": "sub-plain"}),
        )
        .await
        .expect("provision without keyring");
    let (access, refresh) = raw_token_columns(&pool, "sub-plain").await;
    assert_eq!(access, "at-plain", "passthrough keeps dev mode readable");
    assert_eq!(refresh, "rt-plain");
    let stored = plain
        .identity_tokens(ISSUER, "sub-plain")
        .await
        .expect("passthrough read")
        .expect("row exists");
    assert_eq!(stored.access_token.as_deref(), Some("at-plain"));
}

/// The admin bind path seals tokens exactly like provisioning.
#[tokio::test]
async fn bind_identity_seals_tokens() {
    let Some((_pg, _db, pool)) = test_pg("oidctok_bind").await else {
        return;
    };
    let user = seed_user(&pool).await;
    let store = PgOidcStore::with_keyring(pool.clone(), keyring_v1());
    store
        .bind_identity(
            user,
            ISSUER,
            "sub-bind",
            &tokens("at-bind", "rt-bind"),
            &json!({"sub": "sub-bind"}),
        )
        .await
        .expect("bind identity");
    let (access, refresh) = raw_token_columns(&pool, "sub-bind").await;
    assert!(access.starts_with("ldv1.") && refresh.starts_with("ldv1."));
    assert!(!access.contains("at-bind") && !refresh.contains("rt-bind"));
    let stored = store
        .identity_tokens(ISSUER, "sub-bind")
        .await
        .expect("read bound tokens")
        .expect("bound row exists");
    assert_eq!(stored.access_token.as_deref(), Some("at-bind"));
    assert_eq!(stored.refresh_token.as_deref(), Some("rt-bind"));
}

#[tokio::test]
async fn owner_provisioning_seeds_default_org_and_site_role() {
    let Some((_pg, _db, pool)) = test_pg("oidctok_owner_bootstrap").await else {
        return;
    };
    let store = PgOidcStore::with_keyring(pool.clone(), keyring_v1());
    let user = store
        .provision_user(
            "owner@bootstrap.example",
            "ownerbootstrap",
            Role::Owner,
            ISSUER,
            "sub-owner-bootstrap",
            &tokens("at-owner", "rt-owner"),
            &json!({"sub": "sub-owner-bootstrap"}),
        )
        .await
        .expect("provision owner");
    assert_eq!(user.role, Role::Owner);

    let organization_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM organizations WHERE name = 'default' AND is_default AND deleted_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("default organization");
    let role_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM roles WHERE organization_id IS NULL AND name = 'owner' AND deleted_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("owner role");
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM organization_members WHERE organization_id = $1 AND user_id = $2)",
        )
        .bind(organization_id)
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .expect("membership query"),
        "owner joins the default organization"
    );
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM role_assignments WHERE role_id = $1 AND user_id = $2 AND organization_id = $3)",
        )
        .bind(role_id)
        .bind(user.id)
        .bind(Uuid::nil())
        .fetch_one(&pool)
        .await
        .expect("assignment query"),
        "owner receives the site-sentinel assignment"
    );
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM role_grants WHERE role_id = $1 AND level = 'site' AND effect = 'allow' AND resource_type = '*' AND action = '*')",
        )
        .bind(role_id)
        .fetch_one(&pool)
        .await
        .expect("grant query"),
        "owner role carries the site wildcard grant"
    );
}

/// The in-memory store implements the same unset-token merge semantics
/// (no Postgres dependency: runs even when the pg suites above skip).
#[tokio::test]
async fn in_memory_store_round_trips_tokens() {
    let store = InMemoryOidcStore::new();
    let user = Uuid::now_v7();
    store
        .bind_identity(
            user,
            ISSUER,
            "sub-mem",
            &tokens("at-mem", "rt-mem"),
            &json!({"sub": "sub-mem"}),
        )
        .await
        .expect("bind");
    store
        .refresh_identity(
            ISSUER,
            "sub-mem",
            &IdpTokens {
                access_token: Some("at-mem-2".to_owned()),
                ..Default::default()
            },
            &json!({}),
        )
        .await
        .expect("refresh");
    let stored = store
        .identity_tokens(ISSUER, "sub-mem")
        .await
        .expect("read tokens")
        .expect("identity exists");
    assert_eq!(stored.access_token.as_deref(), Some("at-mem-2"));
    assert_eq!(stored.refresh_token.as_deref(), Some("rt-mem"));
    assert!(
        store
            .identity_tokens(ISSUER, "unknown")
            .await
            .expect("query unknown")
            .is_none()
    );
}

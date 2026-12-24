//! Flat `/tokens/{id}` fleet authorization A/B tests (see
//! `reports/flat-token-fleet-authorization.md`).
//!
//! The flat routes name no owner, so after the fix they load the credential
//! row first and authorize through the fleet path against the token's actual
//! `user_id` with the operation's verb (Read / Update / Delete), using the
//! OWNER UUID as the fleet resource address (token ids are base62 strings).
//! `Authorizer::from_context` intersects role authority with the calling
//! credential's `authorization_scope()`, so these tests pin down the exact
//! A/B posture over real Postgres-backed RBAC resolution:
//!
//! - a deployment-owner PAT pinned to user A (`resource:<A>` allow-list)
//!   can inspect/expire/revoke user A's credentials but is hidden (404, not
//!   403) from user B's PATs, sessions, OAuth-app tokens, and provisioner
//!   credentials — the regression the old coarse `Role::Owner` shortcut
//!   allowed;
//! - an unpinned `libredev:all` owner credential (browser session or
//!   full-scope PAT) keeps the intended break-glass posture over every
//!   credential kind;
//! - self-service on `token:manage` still works for the credential's own
//!   owner (the documented deliberate exception to the
//!   `read_personal`/`update_personal` lanes);
//! - unknown ids and foreign denials collapse to a uniform 404.
//!
//! PostgreSQL-unavailable environments skip: the fixture needs the real
//! migrations because the authorizer resolves grants from the database.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
};
use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, UserRecord, resource_scope_entry,
};
use libredev_server::authn::tokens::{TokenHasher, mint};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::shutdown::NoopRegistry;
use libredev_server::{AppState, ServerOptions, router};
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const PASSWORD: &str = "CorrectHorseBatteryStaple!";

/// The victim's credential kinds. The flat routes must treat every kind
/// alike: the authorization question is about the OWNER, never the kind.
const VICTIM_KINDS: [(&str, TokenKind); 4] = [
    ("pat", TokenKind::Pat),
    ("session", TokenKind::Session),
    ("oauth_app", TokenKind::OauthApp),
    ("provisioner", TokenKind::Provisioner),
];

struct Ctx {
    _pg: TestPg,
    app: Router,
    store: Arc<InMemoryAuthStore>,
    auth: AuthService,

    owner_token: String,
    owner_break_glass: String,
    owner_pinned_to_a: String,

    /// User A: the owner credential's allow-list pins this principal.
    ally: UserRecord,
    ally_pat: String,

    /// User B: the victim whose credentials of every kind must stay hidden.
    victim: UserRecord,
    victim_self: String,
    victim_tokens: Vec<(String, &'static str, TokenKind)>,

    /// User C: a plain member with no grants at all.
    stranger_token: String,
}

impl Ctx {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip().await.expect("postgres container") else {
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = fresh.pool().await.expect("pool");
        migrate(
            &pool,
            &bundled_migrations().expect("migrations"),
            MigrateDirection::Up,
        )
        .await
        .expect("apply migrations");

        let config = libredev_config::Deployment::default();
        let store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_hashers(
            store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            TokenHasher::test_default(),
        );

        // The two sides of the A/B matrix plus a plain stranger member.
        let owner = store
            .create_user("owner-flat@example.com", "owner-flat", PASSWORD, Role::Owner)
            .await
            .expect("owner");
        let ally = store
            .create_user("ally-a@example.com", "ally-a", PASSWORD, Role::Member)
            .await
            .expect("ally (user A)");
        let victim = store
            .create_user("victim-b@example.com", "victim-b", PASSWORD, Role::Member)
            .await
            .expect("victim (user B)");
        let stranger = store
            .create_user("stranger-c@example.com", "stranger-c", PASSWORD, Role::Member)
            .await
            .expect("stranger (user C)");
        for user in [&owner, &ally, &victim, &stranger] {
            seed_user(&pool, user.id, &user.username, &user.email).await;
        }

        // Owner credentials: the browser session and a full-scope PAT are the
        // two break-glass shapes (both carry `authorization_scope() == None`);
        // the pinned PAT carries `libredev:all` power PLUS a `resource:<A>`
        // pin — exactly the credential the old coarse shortcut leaked.
        let owner_token = auth
            .issue_session(&owner, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("owner session")
            .token;
        let owner_break_glass = mint_pat(&auth, &owner, &["libredev:all"]).await;
        let owner_pinned_to_a = mint_pinned_pat(&auth, &owner, &["libredev:all"], ally.id).await;

        // User A owns one PAT; the pin's positive control acts on it.
        let ally_pat = mint_pat(&auth, &ally, &["read"]).await;

        // User B owns a credential of every kind plus a self-service PAT.
        let victim_self = mint_pat(&auth, &victim, &["token:manage"]).await;
        let mut victim_tokens = Vec::new();
        for (wire, kind) in VICTIM_KINDS {
            let id = seed_token(&auth, &victim, kind, &["read"], &format!("victim-{wire}")).await;
            victim_tokens.push((id, wire, kind));
        }

        let stranger_token = auth
            .issue_session(&stranger, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("stranger session")
            .token;

        let state = AppState::with_options(
            config,
            ServerOptions::default(),
            Some(pool),
            Arc::new(NoopRegistry),
        )
        .with_auth(auth.clone());
        let api = router::auth_routes(auth.clone())
            .layer(AddExtensionLayer::new(auth.clone()))
            .with_state(state.clone());
        let app = Router::new().nest("/api/v1", api).with_state(state);

        Some(Self {
            _pg: pg,
            app,
            store,
            auth,
            owner_token,
            owner_break_glass,
            owner_pinned_to_a,
            ally,
            ally_pat,
            victim,
            victim_self,
            victim_tokens,
            stranger_token,
        })
    }

    async fn req(&self, method: Method, uri: &str, bearer: &str) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
            .await
            .expect("body");
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json")
        };
        (status, body)
    }

    async fn get(&self, id: &str, bearer: &str) -> (StatusCode, Value) {
        self.req(Method::GET, &format!("/api/v1/tokens/{id}"), bearer)
            .await
    }

    async fn delete(&self, id: &str, bearer: &str) -> (StatusCode, Value) {
        self.req(Method::DELETE, &format!("/api/v1/tokens/{id}"), bearer)
            .await
    }

    async fn expire(&self, id: &str, bearer: &str) -> (StatusCode, Value) {
        self.req(
            Method::POST,
            &format!("/api/v1/tokens/{id}/expire"),
            bearer,
        )
        .await
    }

    async fn revoked(&self, id: &str) -> bool {
        self.store
            .find_token_by_id(id)
            .await
            .expect("lookup")
            .expect("token row")
            .revoked_at
            .is_some()
    }
}

/// Mint a real base62 credential and register its row (lane-local helper,
/// no production surface). Returns `(id, full_secret)`.
async fn mint_credential(
    auth: &AuthService,
    user: &UserRecord,
    kind: TokenKind,
    scopes: &[String],
    name: &str,
) -> (String, String) {
    let (id, secret, full) = mint(kind.token_type()).expect("mint");
    let hashed_secret = auth.tokens().hash_secret(&secret).expect("hash");
    auth.store()
        .create_token(
            &id,
            NewToken {
                user_id: user.id,
                kind,
                hashed_secret,
                scopes: scopes.to_vec(),
                name: name.to_owned(),
                lifetime_secs: 3_600,
                absolute_lifetime_secs: None,
                auth_method: AuthMethod::Token,
                amr: Amr::empty(),
                pending_mfa: false,
                csrf_token: None,
            },
        )
        .await
        .expect("token row");
    (id, full)
}

fn scope_list(scopes: &[&str]) -> Vec<String> {
    scopes.iter().map(|scope| (*scope).to_owned()).collect()
}

/// Mint a caller PAT and return its full bearer secret.
async fn mint_pat(auth: &AuthService, user: &UserRecord, scopes: &[&str]) -> String {
    mint_credential(auth, user, TokenKind::Pat, &scope_list(scopes), "test-pat")
        .await
        .1
}

/// Mint an owner PAT whose resource allow-list is pinned to `pinned` (the
/// fleet address is the OWNER uuid — see the report).
async fn mint_pinned_pat(
    auth: &AuthService,
    user: &UserRecord,
    scopes: &[&str],
    pinned: Uuid,
) -> String {
    let mut scopes = scope_list(scopes);
    scopes.push(resource_scope_entry(pinned));
    mint_credential(auth, user, TokenKind::Pat, &scopes, "test-pinned-pat")
        .await
        .1
}

/// Seed a target credential (victim or ally row, never a caller) and return
/// its token id.
async fn seed_token(
    auth: &AuthService,
    user: &UserRecord,
    kind: TokenKind,
    scopes: &[&str],
    name: &str,
) -> String {
    mint_credential(auth, user, kind, &scope_list(scopes), name)
        .await
        .0
}

async fn seed_user(pool: &PgPool, id: Uuid, username: &str, email: &str) {
    sqlx::query(
        "INSERT INTO users (id, username, email, name, hashed_password, status) \
         VALUES ($1, $2, $3, $4, $5, 'active'::user_status)",
    )
    .bind(id)
    .bind(username)
    .bind(email)
    .bind(format!("User {username}"))
    .bind(PASSWORD.as_bytes())
    .execute(pool)
    .await
    .expect("seed user");
}

#[tokio::test]
async fn unknown_flat_token_ids_answer_404_for_every_caller() {
    let Some(ctx) = Ctx::start("flat-unknown").await else {
        return;
    };
    // Unknown ids never reach the authorization gate: uniform 404 for the
    // break-glass session, a full-scope PAT, the pinned owner PAT, and an
    // ordinary member's self PAT, on all three flat verbs.
    for bearer in [
        &ctx.owner_token,
        &ctx.owner_break_glass,
        &ctx.owner_pinned_to_a,
        &ctx.victim_self,
    ] {
        for id in ["nonexistent-id", "not-even-base62!!"] {
            let (status, body) = ctx.get(id, bearer).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "unknown GET {id}: {body}");
            let (status, body) = ctx.delete(id, bearer).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "unknown DELETE {id}: {body}");
            let (status, body) = ctx.expire(id, bearer).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "unknown expire {id}: {body}");
        }
    }
}

#[tokio::test]
async fn owner_pinned_to_user_a_cannot_touch_user_b_credentials_of_any_kind() {
    let Some(ctx) = Ctx::start("flat-pin-foreign").await else {
        return;
    };
    // The regression: a `libredev:all` owner credential pinned to user A's
    // UUID. Roles allow everything (the site wildcard rides the Owner bit);
    // the credential ceiling answers. Every attempt on user B's row — PAT,
    // browser session, OAuth-app token, or provisioner credential — must
    // hide as 404 on the owner-less flat path, and must leave the credential
    // live (refusals never mutate).
    for (id, wire, kind) in &ctx.victim_tokens {
        let (status, body) = ctx.get(id, &ctx.owner_pinned_to_a).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "pinned owner must not inspect user B's {wire} ({kind:?}): {body}"
        );
        let (status, body) = ctx.expire(id, &ctx.owner_pinned_to_a).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "pinned owner must not expire user B's {wire}: {body}"
        );
        let (status, body) = ctx.delete(id, &ctx.owner_pinned_to_a).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "pinned owner must not revoke user B's {wire}: {body}"
        );
        assert!(
            !ctx.revoked(id).await,
            "refused {wire} must stay live (no revocation on denial)"
        );
    }
    // Control: the same victim rows stay visible to the UNPINNED owner
    // session, so the denials above answer the pin, not fixture plumbing.
    let (status, body) = ctx.get(&ctx.ally_pat, &ctx.owner_token).await;
    assert_eq!(status, StatusCode::OK, "unpinned session reads A's pat: {body}");
    let (status, body) = ctx.get(&ctx.victim_tokens[0].0, &ctx.owner_token).await;
    assert_eq!(status, StatusCode::OK, "unpinned session reads B's pat: {body}");
}

#[tokio::test]
async fn pinned_owner_still_reaches_the_pinned_user_credentials() {
    let Some(ctx) = Ctx::start("flat-pin-inside").await else {
        return;
    };
    // Positive control for the pin: the fleet address is the OWNER UUID, so
    // `resource:<A>` is exactly the id the check addresses — inspection
    // (Read), expiry (Update), and revocation (Delete) all pass for user A's
    // rows, through the owner-attached resource the pin names.
    let (status, view) = ctx.get(&ctx.ally_pat, &ctx.owner_pinned_to_a).await;
    assert_eq!(status, StatusCode::OK, "pinned read: {view}");
    assert_eq!(view["id"], ctx.ally_pat.as_str());
    assert_eq!(view["user_id"], ctx.ally.id.to_string());
    assert_eq!(view["kind"], "pat");

    let second =
        seed_token(&ctx.auth, &ctx.ally, TokenKind::Pat, &["read"], "ally-second").await;
    let (status, body) = ctx.expire(&ctx.ally_pat, &ctx.owner_pinned_to_a).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "pinned expire: {body}");
    assert!(ctx.revoked(&ctx.ally_pat).await, "expire soft-revokes");
    let (status, body) = ctx.delete(&second, &ctx.owner_pinned_to_a).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "pinned revoke: {body}");
    assert!(ctx.revoked(&second).await, "delete revokes");
}

#[tokio::test]
async fn full_scope_owner_credentials_break_glass_over_every_credential_kind() {
    let Some(ctx) = Ctx::start("flat-break-glass").await else {
        return;
    };
    // Unrestricted `libredev:all` credentials (browser session and full-scope
    // PAT) carry no derived scope and ride role authority: the intended
    // owner break-glass posture over every kind, with the fleet path
    // addressing user B's owner UUID.
    for (id, wire, kind) in &ctx.victim_tokens {
        for (label, bearer) in [
            ("session", ctx.owner_token.as_str()),
            ("pat", ctx.owner_break_glass.as_str()),
        ] {
            let (status, view) = ctx.get(id, bearer).await;
            assert_eq!(status, StatusCode::OK, "{label} reads B's {wire}: {view}");
            assert_eq!(view["user_id"], ctx.victim.id.to_string());
            assert_eq!(view["kind"], *wire, "kind {kind:?} must round-trip");
        }
    }
    // Expiry (Update verb) and revocation (Delete verb) reach foreign rows.
    let (status, body) = ctx
        .expire(&ctx.victim_tokens[2].0, &ctx.owner_break_glass)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "break-glass expire: {body}");
    assert!(ctx.revoked(&ctx.victim_tokens[2].0).await);
    let (status, body) = ctx
        .delete(&ctx.victim_tokens[3].0, &ctx.owner_token)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "break-glass revoke: {body}");
    assert!(ctx.revoked(&ctx.victim_tokens[3].0).await);
    // Revoked rows stay inspectable (the view carries `revoked_at`), so the
    // audit anchor the expired-key retention sweep excludes stays visible:
    // expire/revoke are soft lifecycle states, never hard deletes.
    let (status, view) = ctx.get(&ctx.victim_tokens[2].0, &ctx.owner_token).await;
    assert_eq!(status, StatusCode::OK, "revoked stays readable: {view}");
    assert!(view["revoked_at"].is_string());
}

#[tokio::test]
async fn members_self_service_their_own_credentials_across_kinds() {
    let Some(ctx) = Ctx::start("flat-self-service").await else {
        return;
    };
    // The deliberate exception (documented in the report and at
    // `authorized_flat_token`): self-service rides the `token:manage`
    // credential scope, not `read_personal`/`update_personal`, for every
    // kind the member owns.
    let own_pat =
        seed_token(&ctx.auth, &ctx.victim, TokenKind::Pat, &["read"], "own-readable").await;
    let (status, view) = ctx.get(&own_pat, &ctx.victim_self).await;
    assert_eq!(status, StatusCode::OK, "self inspect: {view}");
    assert_eq!(view["user_id"], ctx.victim.id.to_string());

    let (status, body) = ctx
        .expire(&ctx.victim_tokens[1].0, &ctx.victim_self)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "self expire session: {body}");
    assert!(ctx.revoked(&ctx.victim_tokens[1].0).await);
    let (status, body) = ctx
        .delete(&ctx.victim_tokens[2].0, &ctx.victim_self)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "self revoke oauth_app: {body}");
    assert!(ctx.revoked(&ctx.victim_tokens[2].0).await);

    // Self-service is not a foreign backdoor: the same credential sees user
    // A's row only as a 404.
    let (status, body) = ctx.get(&ctx.ally_pat, &ctx.victim_self).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "foreign read hides: {body}");
    assert!(!ctx.revoked(&ctx.ally_pat).await);

    // A member may revoke the very PAT they are calling with, and the
    // revocation takes effect immediately (the next call is 401).
    let (status, body) = ctx.delete(&ctx.victim_self, &ctx.victim_self).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "self revoke own pat: {body}");
    let (status, _) = ctx.get(&own_pat, &ctx.victim_self).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "revoked bearer must die");
}

#[tokio::test]
async fn stranger_member_foreign_access_collapses_to_404() {
    let Some(ctx) = Ctx::start("flat-stranger").await else {
        return;
    };
    // A plain member with no grants at all: every flat verb on every kind of
    // user B's credential denies through the engine and the flat routes hide
    // the denial as 404 — the pre-fix hiding shape kept for everyone (the
    // coarse Owner shortcut used to skip the check for owners entirely).
    for (id, wire, _) in &ctx.victim_tokens {
        let (status, body) = ctx.get(id, &ctx.stranger_token).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "stranger GET {wire}: {body}");
        let (status, body) = ctx.expire(id, &ctx.stranger_token).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "stranger expire {wire}: {body}"
        );
        let (status, body) = ctx.delete(id, &ctx.stranger_token).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "stranger delete {wire}: {body}"
        );
    }
    for (id, wire, _) in &ctx.victim_tokens {
        assert!(
            !ctx.revoked(id).await,
            "user B's {wire} must be untouched by stranger denials"
        );
    }
}

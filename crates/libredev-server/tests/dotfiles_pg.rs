//! HTTP authentication, owner-isolation, validation, and projection
//! contracts for `/users/me/dotfiles` (lane
//! reports/dotfiles-server-route.md).
//!
//! Pins the exact wire contract the completed site client
//! (`site/src/lib/api/dotfiles.ts`) consumes: personal-literal credential
//! gates (`read_personal`/`update_personal`) including PAT fail-closed
//! behavior, self-only addressing, argv-safe repository/branch validation,
//! configuration-only `PUT` semantics, and the verbatim CLI lifecycle
//! projection (success/failure history, `.bak` conflict backups, and the
//! confirmed install-script path survive configuration edits unchanged).
//! Lifecycle rows are written directly in SQL because CLI-state ingestion
//! is a separate future lane; the CLI state file remains the local source
//! of truth.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    AppState,
    authn::{
        AuthService, AuthStore, InMemoryAuthStore,
        store::{Amr, AuthMethod, NewToken, Role, TokenKind},
        tokens::{self, TokenHasher},
    },
    router::api_router_with_auth,
};
use serde_json::{Value, json};
use sqlx::{PgPool, Row as _};
use tower::ServiceExt as _;
use uuid::Uuid;

struct Fixture {
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    app: Router,
    first_id: Uuid,
    first_token: String,
    second_token: String,
    auth_store: Arc<InMemoryAuthStore>,
    token_hasher: TokenHasher,
}

async fn fixture(tag: &str) -> Option<Fixture> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("postgres dependency failed: {error}"),
    };
    let fresh = pg.fresh_db(tag).await.expect("fresh database");
    let pool = fresh.pool().await.expect("pool");
    migrate(
        &pool,
        &bundled_migrations().expect("migrations"),
        MigrateDirection::Up,
    )
    .await
    .expect("migrate");

    let config = libredev_config::Deployment::default();
    let auth_store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_store(auth_store.clone(), &config);
    let first = auth_store
        .create_user("first@example.test", "first", "unused", Role::Member)
        .await
        .expect("first principal");
    let second = auth_store
        .create_user("second@example.test", "second", "unused", Role::Member)
        .await
        .expect("second principal");
    let first_token = auth
        .issue_session(&first, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("first session")
        .token;
    let second_token = auth
        .issue_session(&second, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("second session")
        .token;
    for (id, username) in [(first.id, "first"), (second.id, "second")] {
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')",
        )
        .bind(id)
        .bind(username)
        .bind(format!("{username}@example.test"))
        .execute(&pool)
        .await
        .expect("database user");
    }

    let mut state = AppState::new(config);
    state.db = Some(pool.clone());
    let state = state.with_auth(auth.clone());
    let app = Router::new()
        .nest("/api/v1", api_router_with_auth(&state, auth))
        .with_state(state);
    Some(Fixture {
        _pg: pg,
        fresh,
        pool,
        app,
        first_id: first.id,
        first_token,
        second_token,
        auth_store,
        token_hasher: TokenHasher::test_default(),
    })
}

async fn request(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    let response = app
        .clone()
        .oneshot(
            builder
                .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

impl Fixture {
    /// Mint a PAT for the first user with the exact plain scopes.
    async fn pat(&self, scopes: &[&str]) -> String {
        let (id, secret, token) = tokens::mint("pat").expect("mint pat");
        self.auth_store
            .create_token(
                &id,
                NewToken {
                    user_id: self.first_id,
                    kind: TokenKind::Pat,
                    hashed_secret: self.token_hasher.hash_secret(&secret).expect("hash"),
                    scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                    name: "dotfiles-route-test".to_owned(),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method: AuthMethod::Password,
                    amr: Amr::PWD,
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("store pat");
        token
    }

    /// Simulate a lifecycle ingestion write (the future CLI-state reporter
    /// lane's job): a completed `success` run with a preserved `.bak`
    /// conflict and a failure history that the success never erased.
    async fn seed_lifecycle_success(&self, repository: &str) {
        sqlx::query(
            "INSERT INTO user_dotfiles (user_id, repository, branch, status, \
                last_success_at, last_failure_at, last_error, conflicts, install_script, \
                instructions) \
             VALUES ($1, $2, 'main', 'success', \
                '2026-12-23T10:00:00Z', '2026-12-22T09:00:00Z', NULL, \
                '[{\"source\": \"/home/coder/.dotfiles/.vimrc\", \
                     \"destination\": \"/home/coder/.vimrc\", \
                     \"backup\": \"/home/coder/.vimrc.bak.1\"}]'::jsonb, \
                NULL, \
                '[\"Review the conflict at /home/coder/.vimrc; the previous file is preserved at /home/coder/.vimrc.bak.1.\"]'::jsonb) \
             ON CONFLICT (user_id) DO UPDATE SET \
                repository = EXCLUDED.repository, \
                status = EXCLUDED.status",
        )
        .bind(self.first_id)
        .bind(repository)
        .execute(&self.pool)
        .await
        .expect("seed lifecycle");
    }

    async fn stored(&self, user_id: Uuid) -> Option<(String, Option<String>)> {
        sqlx::query("SELECT repository, branch FROM user_dotfiles WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .expect("stored")
            .map(|row| (row.get("repository"), row.get("branch")))
    }
}

const ROUTE: &str = "/api/v1/users/me/dotfiles";

#[tokio::test]
async fn unauthenticated_callers_are_rejected() {
    let Some(fx) = fixture("dotfiles-authn").await else {
        eprintln!("SKIP dotfiles-authn: Postgres is unavailable");
        return;
    };
    let (status, body) = request(&fx.app, Method::GET, ROUTE, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "body: {body}");
    let (status, body) = request(
        &fx.app,
        Method::PUT,
        ROUTE,
        None,
        Some(json!({"repository": "https://example.invalid/d.git", "branch": null})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "body: {body}");
}

#[tokio::test]
async fn get_projects_the_unconfigured_state_with_the_exact_site_keys() {
    let Some(fx) = fixture("dotfiles-unconfigured").await else {
        eprintln!("SKIP dotfiles-unconfigured: Postgres is unavailable");
        return;
    };
    let (status, body) = request(&fx.app, Method::GET, ROUTE, Some(&fx.first_token), None).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    // The completed site interface declares exactly these nine fields.
    let mut keys: Vec<&str> = body
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "branch",
            "conflicts",
            "install_script",
            "instructions",
            "last_error",
            "last_failure_at",
            "last_success_at",
            "repository",
            "status",
        ]
    );
    assert_eq!(body["repository"], json!(""));
    assert_eq!(body["branch"], Value::Null);
    assert_eq!(body["status"], json!("never"));
    assert_eq!(body["last_success_at"], Value::Null);
    assert_eq!(body["last_failure_at"], Value::Null);
    assert_eq!(body["conflicts"], json!([]));
    assert_eq!(body["install_script"], Value::Null);
    assert_eq!(
        body["instructions"],
        json!(["Configure a repository and run `libredev dotfiles <url>`."])
    );
}

#[tokio::test]
async fn put_persists_configuration_and_is_owner_scoped() {
    let Some(fx) = fixture("dotfiles-owner").await else {
        eprintln!("SKIP dotfiles-owner: Postgres is unavailable");
        return;
    };
    let (status, body) = request(
        &fx.app,
        Method::PUT,
        ROUTE,
        Some(&fx.first_token),
        Some(json!({
            "repository": "https://example.invalid/dotfiles.git",
            "branch": "main"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["repository"], json!("https://example.invalid/dotfiles.git"));
    assert_eq!(body["branch"], json!("main"));
    // A configuration-only save projects the (still absent) lifecycle state
    // honestly: nothing here claims a run that did not happen.
    assert_eq!(body["status"], json!("never"));

    let (status, body) = request(&fx.app, Method::GET, ROUTE, Some(&fx.first_token), None).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["repository"], json!("https://example.invalid/dotfiles.git"));

    // The second user addresses only their own row (the route has no
    // caller-supplied id), and sees nothing of the first user's state.
    let (status, body) = request(&fx.app, Method::GET, ROUTE, Some(&fx.second_token), None).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["repository"], json!(""), "foreign state must not leak");
    let (status, body) = request(
        &fx.app,
        Method::PUT,
        ROUTE,
        Some(&fx.second_token),
        Some(json!({"repository": "git@example.invalid:second.git", "branch": null})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(
        fx.stored(fx.first_id).await,
        Some((
            "https://example.invalid/dotfiles.git".to_owned(),
            Some("main".to_owned())
        )),
        "the owner rows never intersect"
    );

    // Foreign addressing via a user-name path is not mounted at all: the
    // call 404s like any unknown path instead of probing existence.
    let (status, _) = request(
        &fx.app,
        Method::GET,
        "/api/v1/users/first/dotfiles",
        Some(&fx.second_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn put_rejects_unsafe_values_and_lifecycle_smuggling() {
    let Some(fx) = fixture("dotfiles-validation").await else {
        eprintln!("SKIP dotfiles-validation: Postgres is unavailable");
        return;
    };
    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "shell metacharacters",
            json!({"repository": "https://example.invalid/r.git;touch x", "branch": null}),
            "repository",
        ),
        (
            "whitespace (argv/host-key overrides cannot hide here)",
            json!({"repository": "https://example.invalid/r.git GIT_SSH_COMMAND=evil", "branch": null}),
            "repository",
        ),
        (
            "command substitution",
            json!({"repository": "https://example.invalid/$(id).git", "branch": null}),
            "repository",
        ),
        (
            "empty repository",
            json!({"repository": "", "branch": null}),
            "repository",
        ),
        (
            "missing repository",
            json!({"branch": "main"}),
            "body",
        ),
        (
            "git option branch",
            json!({"repository": "https://example.invalid/r.git", "branch": "-upload-pack=bad"}),
            "branch",
        ),
        (
            "refspec traversal branch",
            json!({"repository": "https://example.invalid/r.git", "branch": "a..b"}),
            "branch",
        ),
        (
            "install-script smuggling is refused (confirmation stays in the CLI)",
            json!({"repository": "https://example.invalid/r.git", "install_script": "install.sh"}),
            "body",
        ),
        (
            "lifecycle-status smuggling is refused",
            json!({"repository": "https://example.invalid/r.git", "status": "success"}),
            "body",
        ),
    ];
    for (what, body, expected_field) in cases {
        let (status, envelope) =
            request(&fx.app, Method::PUT, ROUTE, Some(&fx.first_token), Some(body))
                .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: body {envelope}");
        assert_eq!(
            envelope["validations"][0]["field"],
            json!(expected_field),
            "{what}: envelope {envelope}"
        );
    }
    // Nothing persisted through any rejected call.
    assert_eq!(fx.stored(fx.first_id).await, None);
}

#[tokio::test]
async fn lifecycle_projection_and_bak_backups_survive_configuration_edits() {
    let Some(fx) = fixture("dotfiles-lifecycle").await else {
        eprintln!("SKIP dotfiles-lifecycle: Postgres is unavailable");
        return;
    };
    fx.seed_lifecycle_success("https://example.invalid/dotfiles.git")
        .await;

    let (status, body) = request(&fx.app, Method::GET, ROUTE, Some(&fx.first_token), None).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["status"], json!("success"));
    assert_eq!(body["last_success_at"], json!("2026-12-23T10:00:00Z"));
    // The CLI never erases failure history on a later success; the
    // projection carries both timestamps.
    assert_eq!(body["last_failure_at"], json!("2026-12-22T09:00:00Z"));
    assert_eq!(body["last_error"], Value::Null);
    assert_eq!(body["conflicts"][0]["backup"], json!("/home/coder/.vimrc.bak.1"));
    assert_eq!(body["install_script"], Value::Null);
    assert!(
        body["instructions"][0]
            .as_str()
            .is_some_and(|text| text.contains(".vimrc.bak.1")),
        "recovery instructions name the preserved backup: {body}"
    );

    // A configuration edit is configuration-only: the site save never
    // clears conflicts, backup paths, history, or the install-script
    // projection.
    let (status, body) = request(
        &fx.app,
        Method::PUT,
        ROUTE,
        Some(&fx.first_token),
        Some(json!({"repository": "https://example.invalid/new.git", "branch": null})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["repository"], json!("https://example.invalid/new.git"));
    assert_eq!(body["branch"], Value::Null);
    assert_eq!(body["status"], json!("success"));
    assert_eq!(body["conflicts"][0]["backup"], json!("/home/coder/.vimrc.bak.1"));
    assert!(body["last_failure_at"].is_string());

    // A later failure run is projected with its error while the success
    // timestamp remains (mirrors the CLI failure-state write).
    sqlx::query(
        "UPDATE user_dotfiles SET status = 'failure', last_error = $2, \
            last_failure_at = '2026-12-24T08:00:00Z' WHERE user_id = $1",
    )
    .bind(fx.first_id)
    .bind("git clone failed (exit 128): host key verification rejected")
    .execute(&fx.pool)
    .await
    .expect("record failure");
    let (status, body) = request(&fx.app, Method::GET, ROUTE, Some(&fx.first_token), None).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["status"], json!("failure"));
    assert_eq!(body["last_failure_at"], json!("2026-12-24T08:00:00Z"));
    assert_eq!(body["last_success_at"], json!("2026-12-23T10:00:00Z"));
    assert!(
        body["last_error"]
            .as_str()
            .is_some_and(|text| text.contains("host key verification")),
        "the honest error text reaches the settings page: {body}"
    );
}

#[tokio::test]
async fn pat_credentials_enforce_the_personal_literals() {
    let Some(fx) = fixture("dotfiles-pat").await else {
        eprintln!("SKIP dotfiles-pat: Postgres is unavailable");
        return;
    };
    let save = || json!({"repository": "https://example.invalid/dotfiles.git", "branch": null});

    // Empty scope: fail closed on both halves, before any query.
    let empty = fx.pat(&[]).await;
    for method in [Method::GET, Method::PUT] {
        let (status, _) = request(
            &fx.app,
            method.clone(),
            ROUTE,
            Some(&empty),
            (method == Method::PUT).then(save),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} with no scopes");
    }

    // Generic literals are not the personal ones: refused on both halves.
    let generic = fx.pat(&["read", "update"]).await;
    let (status, _) = request(&fx.app, Method::GET, ROUTE, Some(&generic), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "generic read is not read_personal");
    let (status, _) = request(&fx.app, Method::PUT, ROUTE, Some(&generic), Some(save()))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "generic update is not update_personal");

    // read_personal: reads pass, writes fail before any persistence.
    let read_only = fx.pat(&["read_personal"]).await;
    let (status, body) = request(&fx.app, Method::GET, ROUTE, Some(&read_only), None).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let (status, _) = request(&fx.app, Method::PUT, ROUTE, Some(&read_only), Some(save()))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(fx.stored(fx.first_id).await, None, "refused write persisted nothing");

    // update_personal covers the owner-scoped save.
    let write = fx.pat(&["update_personal"]).await;
    let (status, body) = request(&fx.app, Method::PUT, ROUTE, Some(&write), Some(save())).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(fx.stored(fx.first_id).await.map(|row| row.0), Some("https://example.invalid/dotfiles.git".to_owned()));
}

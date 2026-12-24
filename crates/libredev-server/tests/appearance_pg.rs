//! HTTP persistence and owner-isolation contracts for `/users/me/appearance`.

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
        store::{Amr, AuthMethod, Role},
    },
    router::api_router_with_auth,
};
use serde_json::{Value, json};
use sqlx::PgPool;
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
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("JSON response")
    };
    (status, value)
}

#[tokio::test]
async fn appearance_is_validated_persistent_and_isolated_per_owner() {
    let Some(fixture) = fixture("appearance-api").await else {
        return;
    };
    let path = "/api/v1/users/me/appearance";

    let (status, body) = request(&fixture.app, Method::GET, path, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    let (status, defaults) = request(
        &fixture.app,
        Method::GET,
        path,
        Some(&fixture.first_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{defaults}");
    assert_eq!(defaults["theme_option"], "system");
    assert_eq!(defaults["terminal_font"], "jetbrains-mono");

    for invalid in [
        json!({"theme_option": "blue"}),
        json!({"terminal_font": "not-a-font"}),
        json!({"theme_option": null}),
        json!({"user_id": fixture.first_id}),
        json!({}),
    ] {
        let (status, body) = request(
            &fixture.app,
            Method::PUT,
            path,
            Some(&fixture.first_token),
            Some(invalid),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], "VALIDATION_FAILED");
    }

    let (status, updated) = request(
        &fixture.app,
        Method::PUT,
        path,
        Some(&fixture.first_token),
        Some(json!({"theme_option": "dark", "terminal_font": "fira-code"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["theme_option"], "dark");
    assert_eq!(updated["terminal_font"], "fira-code");
    let stored: (String, String) =
        sqlx::query_as("SELECT theme_option, terminal_font FROM users WHERE id = $1")
            .bind(fixture.first_id)
            .fetch_one(&fixture.pool)
            .await
            .expect("persisted appearance");
    assert_eq!(stored, ("dark".to_owned(), "fira-code".to_owned()));

    // A second authenticated owner receives only their own row, even when the
    // first user's id is known. A partial update preserves the second default.
    let (status, second_defaults) = request(
        &fixture.app,
        Method::GET,
        path,
        Some(&fixture.second_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second_defaults}");
    assert_eq!(second_defaults["theme_option"], "system");
    assert_eq!(second_defaults["terminal_font"], "jetbrains-mono");
    let (status, second_updated) = request(
        &fixture.app,
        Method::PUT,
        path,
        Some(&fixture.second_token),
        Some(json!({"theme_option": "light"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second_updated}");
    assert_eq!(second_updated["theme_option"], "light");
    assert_eq!(second_updated["terminal_font"], "jetbrains-mono");

    let (status, first_after) = request(
        &fixture.app,
        Method::GET,
        path,
        Some(&fixture.first_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first_after}");
    assert_eq!(first_after["theme_option"], "dark");
    assert_eq!(first_after["terminal_font"], "fira-code");

    let (status, _) = request(
        &fixture.app,
        Method::POST,
        path,
        Some(&fixture.first_token),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

    fixture.fresh.destroy().await.expect("destroy database");
}

/// Additive accessibility contract (migration 0055): the new fields answer
/// on GET, sync mode validates its slots against the post-merge state,
/// sparse updates keep omitted slots and the unset font size untouched,
/// sizes are bounds-checked, and an explicit null clears the size back to
/// the 13px unset default.
#[tokio::test]
async fn accessibility_fields_validate_modes_slots_and_size_bounds() {
    let Some(fixture) = fixture("appearance-accessibility").await else {
        return;
    };
    let path = "/api/v1/users/me/appearance";

    // Migration-era defaults for rows created after 0055: single mode, slot
    // defaults on the wire, and the font size still unset (wire null).
    let (status, defaults) = request(
        &fixture.app,
        Method::GET,
        path,
        Some(&fixture.first_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{defaults}");
    assert_eq!(defaults["theme_mode"], "single");
    assert_eq!(defaults["theme_light"], "light");
    assert_eq!(defaults["theme_dark"], "dark");
    assert!(defaults["terminal_font_size"].is_null());

    // Closed vocabularies and bounds, each named in its validation field.
    for invalid in [
        json!({"theme_mode": "duo"}),
        json!({"theme_light": "neon"}),
        json!({"theme_dark": "solarized-midnight"}),
        json!({"theme_mode": null}),
        json!({"terminal_font_size": 7}),
        json!({"terminal_font_size": 33}),
        json!({"terminal_font_size": "13"}),
        json!({}),
    ] {
        let (status, body) = request(
            &fixture.app,
            Method::PUT,
            path,
            Some(&fixture.first_token),
            Some(invalid),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], "VALIDATION_FAILED");
    }

    // Sync mode against unset stored slots: the request must name the
    // missing slot it does not carry.
    let (status, missing) = request(
        &fixture.app,
        Method::PUT,
        path,
        Some(&fixture.first_token),
        Some(json!({"theme_mode": "sync"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{missing}");
    assert_eq!(missing["validations"][0]["field"], "theme_light");

    // Sync with both independent slots lands and persists.
    let (status, synced) = request(
        &fixture.app,
        Method::PUT,
        path,
        Some(&fixture.first_token),
        Some(json!({
            "theme_mode": "sync",
            "theme_light": "solarized-light",
            "theme_dark": "high-contrast-dark",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{synced}");
    assert_eq!(synced["theme_mode"], "sync");
    assert_eq!(synced["theme_light"], "solarized-light");
    assert_eq!(synced["theme_dark"], "high-contrast-dark");

    // A sparse update preserves both slots (no re-send) and the size stays
    // unset on the wire.
    let (status, sparse) = request(
        &fixture.app,
        Method::PUT,
        path,
        Some(&fixture.first_token),
        Some(json!({"theme_option": "dark"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sparse}");
    assert_eq!(sparse["theme_option"], "dark");
    assert_eq!(sparse["theme_light"], "solarized-light");
    assert_eq!(sparse["theme_dark"], "high-contrast-dark");
    assert!(sparse["terminal_font_size"].is_null());
    let stored: (String, String, String, Option<i16>) = sqlx::query_as(
        "SELECT theme_mode, theme_light, theme_dark, terminal_font_size \
         FROM users WHERE id = $1",
    )
    .bind(fixture.first_id)
    .fetch_one(&fixture.pool)
    .await
    .expect("persisted accessibility state");
    assert_eq!(
        stored,
        (
            "sync".to_owned(),
            "solarized-light".to_owned(),
            "high-contrast-dark".to_owned(),
            None,
        )
    );

    // Bounds are inclusive at 8 and 32; explicit null clears back to unset
    // so the client returns to the preserved 13px behavior.
    for size in [8u64, 32] {
        let (status, sized) = request(
            &fixture.app,
            Method::PUT,
            path,
            Some(&fixture.first_token),
            Some(json!({"terminal_font_size": size})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{sized}");
        assert_eq!(sized["terminal_font_size"], size);
    }
    let (status, cleared) = request(
        &fixture.app,
        Method::PUT,
        path,
        Some(&fixture.first_token),
        Some(json!({"terminal_font_size": null})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert!(cleared["terminal_font_size"].is_null());
    let unset_size: Option<i16> =
        sqlx::query_scalar("SELECT terminal_font_size FROM users WHERE id = $1")
            .bind(fixture.first_id)
            .fetch_one(&fixture.pool)
            .await
            .expect("stored size");
    assert_eq!(unset_size, None);

    fixture.fresh.destroy().await.expect("destroy database");
}

//! HTTP lifecycle tests for self-service user secrets. Uses the real vault
//! store and envelope keyring, with independent authenticated principals to
//! prove that organization membership does not confer cross-user access.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use libredev_crypto::envelope::Keyring;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    AppState, ServerOptions,
    authn::{
        AuthService, AuthStore, InMemoryAuthStore,
        store::{Amr, AuthMethod, Role},
    },
    secrets::{
        DeliveryPolicy, FilePathPolicy, SecretAccess, SecretsBudgets, SecretsService, http,
    },
    shutdown::NoopRegistry,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct Fixture {
    _pg: TestPg,
    _db: FreshDb,
    pool: PgPool,
    app: Router,
    organization: Uuid,
    owner: Uuid,
    owner_token: String,
    other_token: String,
    secrets: Arc<SecretsService>,
}

async fn fixture(tag: &str) -> Option<Fixture> {
    fixture_with_policy(tag, DeliveryPolicy::default()).await
}

/// Same fixture on an explicitly injected delivery policy — the seam the
/// file-path kill switch (`disable_user_secret_file_path` →
/// `FilePathPolicy::Blocked` at boot) is tested through.
async fn fixture_with_policy(tag: &str, policy: DeliveryPolicy) -> Option<Fixture> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("postgres dependency failed: {error}"),
    };
    let db = pg.fresh_db(tag).await.expect("fresh database");
    let pool = db.pool().await.expect("pool");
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
    let owner_record = auth_store
        .create_user("owner@example.com", "owner", "unused", Role::Member)
        .await
        .expect("owner principal");
    let other_record = auth_store
        .create_user("other@example.com", "other", "unused", Role::Member)
        .await
        .expect("other principal");
    let owner_token = auth
        .issue_session(&owner_record, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("owner session")
        .token;
    let other_token = auth
        .issue_session(&other_record, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("other session")
        .token;

    let organization = Uuid::now_v7();
    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'secret-test')")
        .bind(organization)
        .execute(&pool)
        .await
        .expect("organization");
    for (user, username) in [(owner_record.id, "owner"), (other_record.id, "other")] {
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')",
        )
        .bind(user)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .execute(&pool)
        .await
        .expect("database user");
        sqlx::query("INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2)")
            .bind(organization)
            .bind(user)
            .execute(&pool)
            .await
            .expect("membership");
    }

    let secrets = Arc::new(SecretsService::new(
        pool.clone(),
        Keyring::new(1, [0x61; 32]),
        SecretsBudgets::default(),
        policy,
    ));
    let mut state = AppState::with_options(
        config,
        ServerOptions::default(),
        Some(pool.clone()),
        Arc::new(NoopRegistry),
    )
    .with_auth(auth.clone());
    state.secrets = Some(secrets.clone());
    let app = Router::new()
        .nest(
            "/api/v1",
            http::routes().layer(AddExtensionLayer::new(auth)),
        )
        .with_state(state);

    Some(Fixture {
        _pg: pg,
        _db: db,
        pool,
        app,
        organization,
        owner: owner_record.id,
        owner_token,
        other_token,
        secrets,
    })
}

async fn request(
    app: &Router,
    method: Method,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .expect("request");
    let response = app.clone().oneshot(request).await.expect("response");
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

fn collection_path(fixture: &Fixture, user: &str) -> String {
    format!(
        "/api/v1/users/{user}/secrets?organization={}",
        fixture.organization
    )
}

fn item_path(fixture: &Fixture, user: &str, name: &str) -> String {
    format!(
        "/api/v1/users/{user}/secrets/{name}?organization={}",
        fixture.organization
    )
}

#[tokio::test]
async fn lifecycle_is_validated_redacted_and_round_trips_through_encryption() {
    let Some(fixture) = fixture("user-secrets-lifecycle").await else {
        return;
    };
    let (status, created) = request(
        &fixture.app,
        Method::POST,
        &collection_path(&fixture, "me"),
        &fixture.owner_token,
        Some(json!({
            "name": "API_KEY",
            "description": "CI credential",
            "value": "first-plaintext",
            "env_name": "API_KEY",
            "file_path": "",
            "enabled": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["name"], "API_KEY");
    assert_eq!(created["env_name"], "API_KEY");
    assert_eq!(created["enabled"], true);
    assert!(created.get("value").is_none());
    assert!(!created.to_string().contains("first-plaintext"));

    let stored: Vec<u8> =
        sqlx::query_scalar("SELECT encrypted_value FROM vault_secrets WHERE id = $1")
            .bind(
                created["id"]
                    .as_str()
                    .and_then(|id| Uuid::parse_str(id).ok())
                    .expect("id"),
            )
            .fetch_one(&fixture.pool)
            .await
            .expect("ciphertext");
    assert!(
        !stored
            .windows(b"first-plaintext".len())
            .any(|window| window == b"first-plaintext")
    );

    let (status, listed) = request(
        &fixture.app,
        Method::GET,
        &collection_path(&fixture, "me"),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed.as_array().map(Vec::len), Some(1));
    assert!(!listed.to_string().contains("first-plaintext"));
    assert!(listed[0].get("encrypted_value").is_none());

    // Disabling and clearing both targets is one valid atomic patch.
    let (status, disabled) = request(
        &fixture.app,
        Method::PATCH,
        &item_path(&fixture, "me", "API_KEY"),
        &fixture.owner_token,
        Some(json!({"enabled": false, "env_name": "", "file_path": ""})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disabled}");
    assert_eq!(disabled["enabled"], false);

    // Re-enabling a targetless row fails validation without echoing values.
    let (status, invalid) = request(
        &fixture.app,
        Method::PATCH,
        &item_path(&fixture, "me", "API_KEY"),
        &fixture.owner_token,
        Some(json!({"enabled": true})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}");
    assert!(!invalid.to_string().contains("first-plaintext"));

    let (status, updated) = request(
        &fixture.app,
        Method::PATCH,
        &item_path(&fixture, "me", "API_KEY"),
        &fixture.owner_token,
        Some(json!({
            "value": "second-plaintext",
            "env_name": "API_KEY",
            "enabled": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert!(!updated.to_string().contains("second-plaintext"));
    let access =
        SecretAccess::for_owner(fixture.owner, [fixture.organization].into_iter().collect());
    let decrypted = fixture
        .secrets
        .vault_secret_value(&access, fixture.organization, "API_KEY")
        .await
        .expect("round-trip decryption");
    assert_eq!(decrypted.value.expose(), "second-plaintext");
    assert!(!format!("{decrypted:?}").contains("second-plaintext"));

    let (status, _) = request(
        &fixture.app,
        Method::DELETE,
        &item_path(&fixture, "me", "API_KEY"),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = request(
        &fixture.app,
        Method::GET,
        &item_path(&fixture, "me", "API_KEY"),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn cross_user_read_and_write_are_denied_even_in_the_same_org() {
    let Some(fixture) = fixture("user-secrets-cross-user").await else {
        return;
    };
    let (status, created) = request(
        &fixture.app,
        Method::POST,
        &collection_path(&fixture, "me"),
        &fixture.owner_token,
        Some(json!({
            "name": "PRIVATE",
            "value": "owner-only-plaintext",
            "env_name": "PRIVATE",
            "enabled": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    for method in [Method::GET, Method::PATCH, Method::DELETE] {
        let body = (method == Method::PATCH).then(|| json!({"enabled": false}));
        let (status, denial) = request(
            &fixture.app,
            method,
            &item_path(&fixture, &fixture.owner.to_string(), "PRIVATE"),
            &fixture.other_token,
            body,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{denial}");
        assert!(!denial.to_string().contains("owner-only-plaintext"));
    }

    // The other member's own collection is empty, and a same-name mutation
    // cannot reach the owner's row through the owner-only SQL predicate.
    let (status, listed) = request(
        &fixture.app,
        Method::GET,
        &collection_path(&fixture, "me"),
        &fixture.other_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed, json!([]));
    let (status, _) = request(
        &fixture.app,
        Method::PATCH,
        &item_path(&fixture, "me", "PRIVATE"),
        &fixture.other_token,
        Some(json!({"enabled": false})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let access =
        SecretAccess::for_owner(fixture.owner, [fixture.organization].into_iter().collect());
    let owner_copy = fixture
        .secrets
        .vault_secret(&access, fixture.organization, "PRIVATE")
        .await
        .expect("owner row remains intact");
    assert!(owner_copy.enabled);
}

#[tokio::test]
async fn create_rejects_invalid_targets_without_reflecting_the_value() {
    let Some(fixture) = fixture("user-secrets-validation").await else {
        return;
    };
    for body in [
        json!({"name": "NO_TARGET", "value": "do-not-echo", "enabled": true}),
        json!({
            "name": "BAD_ENV",
            "value": "do-not-echo",
            "env_name": "9INVALID",
            "enabled": true
        }),
        json!({
            "name": "EMPTY",
            "value": "",
            "env_name": "EMPTY",
            "enabled": true
        }),
    ] {
        let (status, error) = request(
            &fixture.app,
            Method::POST,
            &collection_path(&fixture, "me"),
            &fixture.owner_token,
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert!(!error.to_string().contains("do-not-echo"));
    }
}

#[tokio::test]
async fn routes_mount_with_auth_gating_and_exact_methods() {
    let Some(fixture) = fixture("user-secrets-routes").await else {
        return;
    };

    // Unauthenticated and unknown-token requests are rejected by the auth
    // extractor before any handler or store code runs.
    for token in [None, Some("ldv_ag_unknown")] {
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&collection_path(&fixture, "me"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = fixture
            .app
            .clone()
            .oneshot(builder.body(Body::empty()).expect("request"))
            .await
            .expect("response");
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "token: {token:?}"
        );
    }

    // The collection route exists but does not accept PUT; a path that is
    // not registered at all falls through to 404 rather than 405.
    let (status, _) = request(
        &fixture.app,
        Method::PUT,
        &collection_path(&fixture, "me"),
        &fixture.owner_token,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    let (status, _) = request(
        &fixture.app,
        Method::GET,
        "/api/v1/users/me/secretz",
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The capabilities probe reports the deployment file-path switch and is
    // itself authenticated.
    let (status, capabilities) = request(
        &fixture.app,
        Method::GET,
        "/api/v1/deployment/user-secrets/capabilities",
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{capabilities}");
    assert_eq!(capabilities, json!({ "file_path_delivery_enabled": true }));
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/deployment/user-secrets/capabilities")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// With `disable_user_secret_file_path` set (boot injects
/// `FilePathPolicy::Blocked`), the capabilities route reports the injected
/// policy truthfully, create refuses file targets by name while env targets
/// keep landing, and a stored pre-disable path is preserved verbatim:
/// unrelated patches keep it, re-stating it is a no-op, retargeting stays
/// refused.
#[tokio::test]
async fn blocked_deployment_reports_capabilities_and_preserves_stored_targets() {
    let Some(fixture) = fixture_with_policy(
        "user-secrets-file-blocked",
        DeliveryPolicy {
            file_path: FilePathPolicy::Blocked,
        },
    )
    .await
    else {
        return;
    };

    // Honest capabilities: false exactly when the injected policy blocks.
    let (status, capabilities) = request(
        &fixture.app,
        Method::GET,
        "/api/v1/deployment/user-secrets/capabilities",
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{capabilities}");
    assert_eq!(
        capabilities,
        json!({ "file_path_delivery_enabled": false })
    );

    // Create: the file target is refused by name; env-only rows succeed.
    let (status, refused) = request(
        &fixture.app,
        Method::POST,
        &collection_path(&fixture, "me"),
        &fixture.owner_token,
        Some(json!({
            "name": "FILE_ONE",
            "value": "v",
            "env_name": "FILE_ONE",
            "file_path": "~/app/token",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "file create: {refused}");
    assert_eq!(refused["validations"][0]["field"], "file_path");
    let (status, created) = request(
        &fixture.app,
        Method::POST,
        &collection_path(&fixture, "me"),
        &fixture.owner_token,
        Some(json!({"name": "ENV_ONE", "value": "v", "env_name": "ENV_ONE"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "env create: {created}");
    assert_eq!(created["file_path"], "");

    // Seed a stored path the way a pre-disable deployment would have left
    // it, then prove the blocked lifecycle API preserves it.
    sqlx::query(
        "UPDATE vault_secrets SET file_path = '~/legacy/path' \
         WHERE organization_id = $1 AND name = 'ENV_ONE' AND owner_id = $2",
    )
    .bind(fixture.organization)
    .bind(fixture.owner)
    .execute(&fixture.pool)
    .await
    .expect("seed a stored file target");

    let (status, patched) = request(
        &fixture.app,
        Method::PATCH,
        &item_path(&fixture, "me", "ENV_ONE"),
        &fixture.owner_token,
        Some(json!({"description": "kept while blocked"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "description patch: {patched}");
    assert_eq!(
        patched["file_path"], "~/legacy/path",
        "stored paths survive unrelated updates without destructive rewrites"
    );

    let (status, retarget) = request(
        &fixture.app,
        Method::PATCH,
        &item_path(&fixture, "me", "ENV_ONE"),
        &fixture.owner_token,
        Some(json!({"file_path": "~/other/path"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "retarget: {retarget}");
    assert_eq!(retarget["validations"][0]["field"], "file_path");

    let (status, restated) = request(
        &fixture.app,
        Method::PATCH,
        &item_path(&fixture, "me", "ENV_ONE"),
        &fixture.owner_token,
        Some(json!({"file_path": "~/legacy/path"})),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "re-stating the stored path is unchanged: {restated}"
    );
    assert_eq!(restated["file_path"], "~/legacy/path");
}

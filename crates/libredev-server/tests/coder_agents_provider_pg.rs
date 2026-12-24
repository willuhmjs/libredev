//! End-to-end provider route, RBAC, revision, and redaction tests.
//!
//! These tests use an in-process router and a fresh test Postgres database;
//! they make no outbound AI requests. Postgres-unavailable runs skip through
//! the repository's standard `TestPg::start_or_skip` seam.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    AppState,
    audit::{AuditRecorder, InMemoryStore as AuditMemoryStore},
    authn::{
        AuthService, InMemoryAuthStore,
        store::{
            Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, UserRecord, resource_scope_entry,
        },
        tokens,
    },
    coder_agents::{
        CoderAgentStore, CredentialBroker, ProviderRouteService, SqlCoderAgentStore,
        provider_routes,
    },
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const CANARY: &str = "provider-route-canary-do-not-leak";
const OTHER_CANARY: &str = "other-user-canary-do-not-leak";

struct Fixture {
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    state: AppState,
    app: Router,
    auth: AuthService,
    auth_store: Arc<InMemoryAuthStore>,
    audit: Arc<AuditMemoryStore>,
    owner: UserRecord,
    peer: UserRecord,
    owner_token: String,
    peer_token: String,
    outsider_token: String,
    organization: Uuid,
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(std::time::Duration::from_secs(60))
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        let organization = Uuid::now_v7();
        let other_organization = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO organizations (id, name) VALUES ($1, 'provider-a'), ($2, 'provider-b')",
        )
        .bind(organization)
        .bind(other_organization)
        .execute(&pool)
        .await
        .expect("seed organizations");

        let mut config = libredev_config::Deployment::default();
        config.audit.disable_stdout = true;
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let (owner, owner_token) = person(
            &auth_store,
            &auth,
            &pool,
            "provider-owner",
            Role::Member,
            &[organization],
        )
        .await;
        let (peer, peer_token) = person(
            &auth_store,
            &auth,
            &pool,
            "provider-peer",
            Role::Member,
            &[organization],
        )
        .await;
        let (_outsider, outsider_token) = person(
            &auth_store,
            &auth,
            &pool,
            "provider-outsider",
            Role::Member,
            &[other_organization],
        )
        .await;
        libredev_server::authorization::invalidate_role_cache();

        let audit = Arc::new(AuditMemoryStore::new());
        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        state = state.with_audit(Arc::new(
            AuditRecorder::new(audit.clone()).without_exporters(),
        ));
        let store: Arc<dyn CoderAgentStore> = Arc::new(SqlCoderAgentStore::new(pool.clone()));
        let broker = Arc::new(CredentialBroker::from_root_key(store.clone(), [42; 32]));
        let service = ProviderRouteService::new(pool.clone(), store, broker);
        let app = Router::new()
            .nest(
                "/api/v1",
                provider_routes()
                    .layer(AddExtensionLayer::new(auth.clone()))
                    .layer(AddExtensionLayer::new(service))
                    .with_state(state.clone()),
            )
            .with_state(state.clone());
        Some(Self {
            _pg: pg,
            fresh,
            pool,
            state,
            app,
            auth,
            auth_store,
            audit,
            owner,
            peer,
            owner_token,
            peer_token,
            outsider_token,
            organization,
        })
    }

    async fn close(self) {
        self.pool.close().await;
        self.fresh.destroy().await.expect("destroy fresh database");
    }

    async fn pat(&self, user: &UserRecord, scopes: Vec<String>) -> String {
        let (id, secret, full) = tokens::mint("pat").expect("mint PAT");
        let hashed_secret = self.auth.tokens().hash_secret(&secret).expect("hash PAT");
        self.auth_store
            .create_token(
                &id,
                NewToken {
                    user_id: user.id,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes,
                    name: "provider-test-pat".to_owned(),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(7200),
                    auth_method: AuthMethod::Token,
                    amr: Amr::PWD,
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("create PAT");
        full
    }

    fn ephemeral_app(&self) -> Router {
        let store: Arc<dyn CoderAgentStore> = Arc::new(SqlCoderAgentStore::new(self.pool.clone()));
        let broker = Arc::new(CredentialBroker::new(store.clone(), None));
        let service = ProviderRouteService::new(self.pool.clone(), store, broker);
        Router::new()
            .nest(
                "/api/v1",
                provider_routes()
                    .layer(AddExtensionLayer::new(self.auth.clone()))
                    .layer(AddExtensionLayer::new(service))
                    .with_state(self.state.clone()),
            )
            .with_state(self.state.clone())
    }
}

async fn person(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
    username: &str,
    role: Role,
    organizations: &[Uuid],
) -> (UserRecord, String) {
    let user = auth_store
        .create_user(
            &format!("{username}@example.com"),
            username,
            "not-a-password-hash",
            role,
        )
        .await
        .expect("create auth user");
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')")
        .bind(user.id)
        .bind(&user.username)
        .bind(&user.email)
        .execute(pool)
        .await
        .expect("seed auth user");
    for organization in organizations {
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user.id)
            .bind(organization)
            .execute(pool)
            .await
            .expect("seed membership");
    }
    let session = auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");
    (user, session.token)
}

async fn call(
    app: &Router,
    method: &str,
    uri: String,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    let bytes = if let Some(body) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        serde_json::to_vec(&body).expect("encode request")
    } else {
        Vec::new()
    };
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(bytes)).expect("request"))
        .await
        .expect("route response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response bytes");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, value)
}

fn create_body(organization: Uuid, name: &str) -> Value {
    json!({
        "schema_version": 1,
        "organization_id": organization,
        "name": name,
        "provider_type": "openai_compatible",
        "base_url": "https://provider.example.com/v1",
        "enabled": true,
        "model_allowlist": ["model-1", "model-2"]
    })
}

fn credential_body(secret: &str, revision: u64) -> Value {
    json!({
        "schema_version": 1,
        "kind": "api_key",
        "label": "primary",
        "expected_revision": revision,
        "secret": secret
    })
}

async fn create_provider(fixture: &Fixture, name: &str) -> Value {
    let (status, body) = call(
        &fixture.app,
        "POST",
        "/api/v1/coder-agents/v1/ai/providers".to_owned(),
        &fixture.owner_token,
        Some(create_body(fixture.organization, name)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body
}

#[tokio::test]
async fn provider_crud_credentials_revisions_and_redaction() {
    let Some(fixture) = Fixture::start("coder-provider-crud").await else {
        return;
    };
    let provider = create_provider(&fixture, "primary").await;
    let provider_id = Uuid::parse_str(provider["id"].as_str().expect("provider id")).expect("uuid");
    assert_eq!(provider["model_allowlist"], json!(["model-1", "model-2"]));
    assert_eq!(provider["models"].as_array().expect("models").len(), 2);

    let (status, list) = call(
        &fixture.app,
        "GET",
        format!(
            "/api/v1/coder-agents/v1/ai/providers?organization_id={}",
            fixture.organization
        ),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["items"].as_array().expect("items").len(), 1);

    let (status, invalid_create) = call(
        &fixture.app,
        "POST",
        format!("/api/v1/coder-agents/v1/ai/providers/{provider_id}/credentials"),
        &fixture.owner_token,
        Some(credential_body(CANARY, 1)),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{invalid_create}");
    let (status, created) = call(
        &fixture.app,
        "POST",
        format!("/api/v1/coder-agents/v1/ai/providers/{provider_id}/credentials"),
        &fixture.owner_token,
        Some(credential_body(CANARY, 0)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert!(!created.to_string().contains(CANARY));
    assert!(created.get("ciphertext").is_none());
    let credential_id =
        Uuid::parse_str(created["id"].as_str().expect("credential id")).expect("uuid");
    assert_eq!(created["revision"], json!(1));

    let (status, stale) = call(
        &fixture.app,
        "PATCH",
        format!("/api/v1/coder-agents/v1/ai/providers/{provider_id}"),
        &fixture.owner_token,
        Some(json!({
            "schema_version": 1,
            "expected_revision": 99,
            "enabled": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    let (status, updated) = call(
        &fixture.app,
        "PATCH",
        format!("/api/v1/coder-agents/v1/ai/providers/{provider_id}"),
        &fixture.owner_token,
        Some(json!({
            "schema_version": 1,
            "expected_revision": 1,
            "enabled": false,
            "model_allowlist": ["model-3"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["revision"], json!(2));
    assert_eq!(updated["enabled"], json!(false));

    let (status, rotated) = call(
        &fixture.app,
        "PUT",
        format!("/api/v1/coder-agents/v1/ai/providers/{provider_id}/credentials/{credential_id}"),
        &fixture.owner_token,
        Some(credential_body("rotated-secret-canary", 1)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    assert_eq!(rotated["revision"], json!(2));
    assert!(!rotated.to_string().contains("rotated-secret-canary"));

    let (status, conflict) = call(
        &fixture.app,
        "PUT",
        format!("/api/v1/coder-agents/v1/ai/providers/{provider_id}/credentials/{credential_id}"),
        &fixture.owner_token,
        Some(credential_body("stale-secret-canary", 1)),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert!(!conflict.to_string().contains("stale-secret-canary"));

    let (status, deleted) = call(
        &fixture.app,
        "DELETE",
        format!(
            "/api/v1/coder-agents/v1/ai/providers/{provider_id}/credentials/{credential_id}?expected_revision=2"
        ),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["configured"], json!(false));

    // A read-only ACL share can read provider metadata but cannot see
    // credential labels/rotation metadata without ReadSecret.
    sqlx::query("UPDATE ai_providers SET user_acl = $2 WHERE id = $1")
        .bind(provider_id)
        .bind(json!({ fixture.peer.id.to_string(): ["read"] }))
        .execute(&fixture.pool)
        .await
        .expect("share provider read");
    libredev_server::authorization::invalidate_role_cache();
    let (status, peer_view) = call(
        &fixture.app,
        "GET",
        format!("/api/v1/coder-agents/v1/ai/providers/{provider_id}"),
        &fixture.peer_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{peer_view}");
    assert_eq!(peer_view["credentials"], json!([]));

    let audit = serde_json::to_string(&fixture.audit.events()).expect("audit JSON");
    assert!(!audit.contains(CANARY));
    assert!(!audit.contains("rotated-secret-canary"));
    assert!(!audit.contains("stale-secret-canary"));
    assert!(!audit.contains("ciphertext"));
    fixture.close().await;
}

#[tokio::test]
async fn personal_keys_are_owner_scoped_and_revision_checked() {
    let Some(fixture) = Fixture::start("coder-provider-personal").await else {
        return;
    };
    let provider = create_provider(&fixture, "personal-provider").await;
    let provider_id = provider["id"].as_str().expect("provider id");
    let (status, owner_key) = call(
        &fixture.app,
        "PUT",
        format!("/api/v1/me/ai-provider-credentials/{provider_id}"),
        &fixture.owner_token,
        Some(credential_body(CANARY, 0)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{owner_key}");
    assert_eq!(owner_key["user_id"], json!(fixture.owner.id));
    assert!(!owner_key.to_string().contains(CANARY));
    let (status, peer_key) = call(
        &fixture.app,
        "PUT",
        format!("/api/v1/me/ai-provider-credentials/{provider_id}"),
        &fixture.peer_token,
        Some(credential_body(OTHER_CANARY, 0)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{peer_key}");
    assert_eq!(peer_key["user_id"], json!(fixture.peer.id));

    let (status, owner_list) = call(
        &fixture.app,
        "GET",
        "/api/v1/me/ai-provider-credentials".to_owned(),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(owner_list["items"].as_array().expect("items").len(), 1);
    assert_eq!(owner_list["items"][0]["user_id"], json!(fixture.owner.id));
    assert!(!owner_list.to_string().contains(OTHER_CANARY));

    let (status, stale) = call(
        &fixture.app,
        "PUT",
        format!("/api/v1/me/ai-provider-credentials/{provider_id}"),
        &fixture.owner_token,
        Some(credential_body("stale-personal-canary", 0)),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    let (status, rotated) = call(
        &fixture.app,
        "PUT",
        format!("/api/v1/me/ai-provider-credentials/{provider_id}"),
        &fixture.owner_token,
        Some(credential_body("rotated-personal-canary", 1)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    assert_eq!(rotated["revision"], json!(2));

    // Self-service revocation remains available after membership loss; the
    // row is still selected only by AuthContext's user ID.
    sqlx::query("DELETE FROM organization_members WHERE user_id = $1 AND organization_id = $2")
        .bind(fixture.owner.id)
        .bind(fixture.organization)
        .execute(&fixture.pool)
        .await
        .expect("remove owner membership");
    libredev_server::authorization::invalidate_role_cache();

    let (status, wrong_delete) = call(
        &fixture.app,
        "DELETE",
        format!("/api/v1/me/ai-provider-credentials/{provider_id}?expected_revision=1"),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{wrong_delete}");
    let (status, deleted) = call(
        &fixture.app,
        "DELETE",
        format!("/api/v1/me/ai-provider-credentials/{provider_id}?expected_revision=2"),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["configured"], json!(false));
    let (status, owner_list) = call(
        &fixture.app,
        "GET",
        "/api/v1/me/ai-provider-credentials".to_owned(),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(owner_list["items"], json!([]));
    // The peer's key remains independently present.
    let (status, peer_list) = call(
        &fixture.app,
        "GET",
        "/api/v1/me/ai-provider-credentials".to_owned(),
        &fixture.peer_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(peer_list["items"].as_array().expect("items").len(), 1);
    fixture.close().await;
}

#[tokio::test]
async fn personal_pat_scopes_and_provider_allowlist_are_enforced() {
    let Some(fixture) = Fixture::start("coder-provider-personal-pat").await else {
        return;
    };
    let provider = create_provider(&fixture, "personal-pat-provider").await;
    let provider_id = provider["id"].as_str().expect("provider id");
    let (status, created) = call(
        &fixture.app,
        "PUT",
        format!("/api/v1/me/ai-provider-credentials/{provider_id}"),
        &fixture.owner_token,
        Some(credential_body(CANARY, 0)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    let personal_pat = fixture
        .pat(
            &fixture.owner,
            vec![
                "read_personal".to_owned(),
                "update_personal".to_owned(),
                resource_scope_entry(Uuid::parse_str(provider_id).expect("provider uuid")),
            ],
        )
        .await;
    let (status, list) = call(
        &fixture.app,
        "GET",
        "/api/v1/me/ai-provider-credentials".to_owned(),
        &personal_pat,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["items"].as_array().expect("items").len(), 1);
    let (status, rotated) = call(
        &fixture.app,
        "PUT",
        format!("/api/v1/me/ai-provider-credentials/{provider_id}"),
        &personal_pat,
        Some(credential_body("pat-rotated-canary", 1)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let (status, deleted) = call(
        &fixture.app,
        "DELETE",
        format!("/api/v1/me/ai-provider-credentials/{provider_id}?expected_revision=2"),
        &personal_pat,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");

    let generic_read_pat = fixture.pat(&fixture.owner, vec!["read".to_owned()]).await;
    let (status, response) = call(
        &fixture.app,
        "GET",
        "/api/v1/me/ai-provider-credentials".to_owned(),
        &generic_read_pat,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");

    let create_pat = fixture
        .pat(
            &fixture.owner,
            vec![
                "update_personal".to_owned(),
                "coder_agents:create".to_owned(),
            ],
        )
        .await;
    let (status, created) = call(
        &fixture.app,
        "PUT",
        format!("/api/v1/me/ai-provider-credentials/{provider_id}"),
        &create_pat,
        Some(credential_body("pat-created-canary", 0)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    fixture.close().await;
}

#[tokio::test]
async fn cross_org_access_and_restricted_pat_creation_are_refused() {
    let Some(fixture) = Fixture::start("coder-provider-tenancy").await else {
        return;
    };
    let provider = create_provider(&fixture, "tenant-provider").await;
    let provider_id = provider["id"].as_str().expect("provider id");
    for (method, uri, body) in [
        (
            "GET",
            format!("/api/v1/coder-agents/v1/ai/providers/{provider_id}"),
            None,
        ),
        (
            "PATCH",
            format!("/api/v1/coder-agents/v1/ai/providers/{provider_id}"),
            Some(json!({"schema_version": 1, "expected_revision": 1, "enabled": false})),
        ),
        (
            "GET",
            format!(
                "/api/v1/coder-agents/v1/ai/providers?organization_id={}",
                fixture.organization
            ),
            None,
        ),
    ] {
        let (status, response) =
            call(&fixture.app, method, uri, &fixture.outsider_token, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {response}");
    }
    let (status, response) = call(
        &fixture.app,
        "PUT",
        format!("/api/v1/me/ai-provider-credentials/{provider_id}"),
        &fixture.outsider_token,
        Some(credential_body(CANARY, 0)),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{response}");

    let restricted = fixture
        .pat(
            &fixture.owner,
            vec![
                "coder_agents:create".to_owned(),
                resource_scope_entry(Uuid::parse_str(provider_id).expect("provider uuid")),
            ],
        )
        .await;
    let (status, response) = call(
        &fixture.app,
        "POST",
        "/api/v1/coder-agents/v1/ai/providers".to_owned(),
        &restricted,
        Some(create_body(fixture.organization, "must-not-create")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");

    let malformed = fixture
        .pat(
            &fixture.owner,
            vec!["read".to_owned(), "resource:not-a-uuid".to_owned()],
        )
        .await;
    let (status, response) = call(
        &fixture.app,
        "GET",
        format!("/api/v1/coder-agents/v1/ai/providers/{provider_id}"),
        &malformed,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
    fixture.close().await;
}

#[tokio::test]
async fn full_server_router_mounts_the_provider_surface() {
    let Some(fixture) = Fixture::start("coder-provider-full-router").await else {
        return;
    };
    create_provider(&fixture, "mounted-provider").await;
    let app = Router::new()
        .nest(
            "/api/v1",
            libredev_server::router::api_router_with_auth(&fixture.state, fixture.auth.clone()),
        )
        .with_state(fixture.state.clone());
    let (status, body) = call(
        &app,
        "GET",
        format!(
            "/api/v1/coder-agents/v1/ai/providers?organization_id={}",
            fixture.organization
        ),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"].as_array().expect("items").len(), 1);
    fixture.close().await;
}

#[tokio::test]
async fn unsafe_configuration_and_ephemeral_mode_fail_closed() {
    let Some(fixture) = Fixture::start("coder-provider-security").await else {
        return;
    };
    for (provider_type, base_url) in [
        ("openai_compatible", "http://provider.example.com/v1"),
        (
            "openai_compatible",
            "https://user:pass@provider.example.com/v1",
        ),
        ("openai_compatible", "https://127.0.0.1/v1"),
        ("openai_compatible", "not a URL"),
        ("future_adapter", "https://provider.example.com/v1"),
    ] {
        let mut body = create_body(fixture.organization, "unsafe");
        body["provider_type"] = json!(provider_type);
        body["base_url"] = json!(base_url);
        let (status, response) = call(
            &fixture.app,
            "POST",
            "/api/v1/coder-agents/v1/ai/providers".to_owned(),
            &fixture.owner_token,
            Some(body),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{provider_type} {base_url} {response}"
        );
        assert!(!response.to_string().contains(base_url));
    }
    let provider = create_provider(&fixture, "ephemeral-provider").await;
    let provider_id = provider["id"].as_str().expect("provider id");
    let ephemeral = fixture.ephemeral_app();
    let (status, response) = call(
        &ephemeral,
        "POST",
        format!("/api/v1/coder-agents/v1/ai/providers/{provider_id}/credentials"),
        &fixture.owner_token,
        Some(credential_body(CANARY, 0)),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{response}");
    assert_eq!(response["code"], json!("UNAVAILABLE"));
    assert!(!response.to_string().contains(CANARY));
    let count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM ai_provider_credentials WHERE provider_id = $1",
    )
    .bind(Uuid::parse_str(provider_id).expect("provider uuid"))
    .fetch_one(&fixture.pool)
    .await
    .expect("credential count");
    assert_eq!(count, 0);
    fixture.close().await;
}

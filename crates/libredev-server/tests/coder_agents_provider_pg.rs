//! End-to-end provider route, RBAC, revision, and redaction tests.
//!
//! These tests use an in-process router and a fresh test Postgres database;
//! they make no outbound AI requests. Postgres-unavailable runs skip through
//! the repository's standard `TestPg::start_or_skip` seam.

use std::{collections::BTreeSet, sync::Arc};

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

fn provider_list_uri(organization: &str, limit: Option<usize>, cursor: Option<&str>) -> String {
    let mut uri = format!(
        "/api/v1/coder-agents/v1/ai/providers?organization_id={organization}"
    );
    if let Some(limit) = limit {
        uri.push_str(&format!("&limit={limit}"));
    }
    if let Some(cursor) = cursor {
        uri.push_str(&format!("&cursor={cursor}"));
    }
    uri
}

fn page_item_ids(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .expect("page items")
        .iter()
        .map(|item| {
            item["id"]
                .as_str()
                .expect("provider ID")
                .to_owned()
        })
        .collect()
}

fn page_next_cursor(page: &Value) -> Option<String> {
    page["next_cursor"].as_str().map(str::to_owned)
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
    create_provider(&fixture, "mounted-provider-a").await;
    create_provider(&fixture, "mounted-provider-b").await;
    let app = Router::new()
        .nest(
            "/api/v1",
            libredev_server::router::api_router_with_auth(&fixture.state, fixture.auth.clone()),
        )
        .with_state(fixture.state.clone());
    let organization = fixture.organization.to_string();
    let (status, first) = call(
        &app,
        "GET",
        provider_list_uri(&organization, Some(1), None),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(page_item_ids(&first).len(), 1);
    let cursor = page_next_cursor(&first).expect("full-router second page");
    let (status, second) = call(
        &app,
        "GET",
        provider_list_uri(&organization, Some(1), Some(&cursor)),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(page_item_ids(&second).len(), 1);
    assert_eq!(second["next_cursor"], Value::Null);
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

#[tokio::test]
async fn provider_route_keyset_pages_have_accurate_cursors_and_stable_tie_order() {
    let Some(fixture) = Fixture::start("coder-provider-pagination-pages").await else {
        return;
    };
    for name in ["provider-a", "provider-b", "provider-c", "provider-d", "provider-e"] {
        create_provider(&fixture, name).await;
    }
    // Equal timestamps force the UUID tie-breaker to determine every page.
    sqlx::query(
        "UPDATE ai_providers SET created_at = '2020-01-01T00:00:00Z'::timestamptz \
         WHERE organization_id = $1",
    )
    .bind(fixture.organization)
    .execute(&fixture.pool)
    .await
    .expect("align provider timestamps");
    let organization = fixture.organization.to_string();
    let (status, unordered) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, None, None),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{unordered}");
    let mut expected = page_item_ids(&unordered);
    expected.sort();

    let (status, first) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, Some(2), None),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(page_item_ids(&first), expected[..2].to_vec());
    let first_cursor = page_next_cursor(&first).expect("first page cursor");

    let (status, middle) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, Some(2), Some(&first_cursor)),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{middle}");
    assert_eq!(page_item_ids(&middle), expected[2..4].to_vec());
    let middle_cursor = page_next_cursor(&middle).expect("middle page cursor");

    let (status, last) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, Some(2), Some(&middle_cursor)),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{last}");
    assert_eq!(page_item_ids(&last), expected[4..].to_vec());
    assert_eq!(last["next_cursor"], Value::Null);
    let all_ids: Vec<String> = [&first, &middle, &last]
        .into_iter()
        .flat_map(page_item_ids)
        .collect();
    assert_eq!(all_ids.iter().collect::<BTreeSet<_>>().len(), all_ids.len());

    for uri in [
        provider_list_uri(&organization, Some(0), None),
        provider_list_uri(&organization, Some(101), None),
        format!(
            "/api/v1/coder-agents/v1/ai/providers?organization_id={organization}&limit=-1"
        ),
        format!(
            "/api/v1/coder-agents/v1/ai/providers?organization_id={organization}&limit=nope"
        ),
        format!(
            "/api/v1/coder-agents/v1/ai/providers?organization_id={organization}&unknown=true"
        ),
    ] {
        let (status, response) =
            call(&fixture.app, "GET", uri, &fixture.owner_token, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    }
    let (status, maximum) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, Some(100), None),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{maximum}");
    assert_eq!(page_item_ids(&maximum), expected);
    assert_eq!(maximum["next_cursor"], Value::Null);
    fixture.close().await;
}

#[tokio::test]
async fn provider_route_rejects_cursor_tampering_and_cross_org_reuse() {
    let Some(fixture) = Fixture::start("coder-provider-pagination-cursors").await else {
        return;
    };
    create_provider(&fixture, "provider-a").await;
    create_provider(&fixture, "provider-b").await;
    let organization = fixture.organization.to_string();
    let (status, first) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, Some(1), None),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let cursor = page_next_cursor(&first).expect("page cursor");
    let mut tampered_bytes = cursor.clone().into_bytes();
    tampered_bytes[0] = if tampered_bytes[0] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(tampered_bytes).expect("ASCII cursor");
    for invalid in [
        "not-a-cursor".to_owned(),
        String::new(),
        format!("{cursor}="),
        tampered,
    ] {
        let (status, response) = call(
            &fixture.app,
            "GET",
            provider_list_uri(&organization, Some(1), Some(&invalid)),
            &fixture.owner_token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert!(!response.to_string().contains(&cursor));
    }

    let other_organization = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM organizations WHERE name = 'provider-b'",
    )
    .fetch_one(&fixture.pool)
    .await
    .expect("other organization");
    sqlx::query(
        "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
    )
    .bind(fixture.owner.id)
    .bind(other_organization)
    .execute(&fixture.pool)
    .await
    .expect("add owner to second organization");
    libredev_server::authorization::invalidate_role_cache();
    let (status, response) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&other_organization.to_string(), Some(1), Some(&cursor)),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");

    // Membership/existence hiding runs before cursor validation for outsiders.
    let (status, response) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, Some(1), Some("not-a-cursor")),
        &fixture.outsider_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{response}");
    fixture.close().await;
}

#[tokio::test]
async fn provider_route_resolves_uuid_and_canonical_slugs_and_validates_empty_lists() {
    let Some(fixture) = Fixture::start("coder-provider-pagination-orgs").await else {
        return;
    };
    let created = create_provider(&fixture, "provider-a").await;
    let created_id = created["id"].as_str().expect("provider ID").to_owned();
    for organization in [
        fixture.organization.to_string(),
        "provider-a".to_owned(),
        "PrOvIdEr-A".to_owned(),
    ] {
        let (status, page) = call(
            &fixture.app,
            "GET",
            provider_list_uri(&organization, None, None),
            &fixture.owner_token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page_item_ids(&page), vec![created_id.clone()]);
        assert_eq!(page["next_cursor"], Value::Null);
    }

    for organization in [Uuid::now_v7().to_string(), "missing-provider-org".to_owned()] {
        let (status, response) = call(
            &fixture.app,
            "GET",
            provider_list_uri(&organization, None, None),
            &fixture.owner_token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{response}");
    }
    for uri in [
        "/api/v1/coder-agents/v1/ai/providers?organization_id=bad%20slug".to_owned(),
        format!(
            "/api/v1/coder-agents/v1/ai/providers?organization_id={}",
            "a".repeat(65)
        ),
    ] {
        let (status, response) =
            call(&fixture.app, "GET", uri, &fixture.owner_token, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    }

    // Display names are human labels, never canonical slug aliases.
    sqlx::query("UPDATE organizations SET display_name = 'display-alias' WHERE id = $1")
        .bind(fixture.organization)
        .execute(&fixture.pool)
        .await
        .expect("seed display name");
    let (status, response) = call(
        &fixture.app,
        "GET",
        provider_list_uri("display-alias", None, None),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{response}");

    let (status, empty) = call(
        &fixture.app,
        "GET",
        provider_list_uri("provider-b", None, None),
        &fixture.outsider_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["items"], json!([]));
    assert_eq!(empty["next_cursor"], Value::Null);

    // The production unique index prevents this state. Drop it only in this
    // fresh database to prove inconsistent case-variant matches fail closed.
    sqlx::query("DROP INDEX organizations_name_active")
        .execute(&fixture.pool)
        .await
        .expect("drop uniqueness guard for ambiguity fixture");
    sqlx::query(
        "INSERT INTO organizations (id, name) VALUES ($1, 'DuplicateSlug'), ($2, 'duplicateslug')",
    )
        .bind(Uuid::now_v7())
        .bind(Uuid::now_v7())
        .execute(&fixture.pool)
        .await
        .expect("seed ambiguous slugs");
    let (status, response) = call(
        &fixture.app,
        "GET",
        provider_list_uri("DUPLICATESLUG", None, None),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{response}");
    fixture.close().await;
}

#[tokio::test]
async fn provider_route_filters_rbac_and_pat_scope_before_paginating() {
    let Some(fixture) = Fixture::start("coder-provider-pagination-rbac").await else {
        return;
    };
    for name in ["provider-a", "provider-b", "provider-c"] {
        create_provider(&fixture, name).await;
    }
    let organization = fixture.organization.to_string();
    let (status, owner_page) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, None, None),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_page}");
    let ordered = page_item_ids(&owner_page);
    assert_eq!(ordered.len(), 3);

    let (status, empty) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, Some(1), None),
        &fixture.peer_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["items"], json!([]));
    assert_eq!(empty["next_cursor"], Value::Null);

    for provider_id in [&ordered[0], &ordered[2]] {
        sqlx::query("UPDATE ai_providers SET user_acl = $2 WHERE id = $1")
            .bind(Uuid::parse_str(provider_id).expect("provider UUID"))
            .bind(json!({ fixture.peer.id.to_string(): ["read"] }))
            .execute(&fixture.pool)
            .await
            .expect("share provider read");
    }
    libredev_server::authorization::invalidate_role_cache();

    let (status, first) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, Some(1), None),
        &fixture.peer_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(page_item_ids(&first), vec![ordered[0].clone()]);
    let cursor = page_next_cursor(&first).expect("second readable row exists");
    let (status, second) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, Some(1), Some(&cursor)),
        &fixture.peer_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(page_item_ids(&second), vec![ordered[2].clone()]);
    assert_eq!(second["next_cursor"], Value::Null);

    // A resource-restricted PAT cannot reuse a session cursor to widen its
    // scope. The first-row PAT also gets a terminal cursor although a later
    // ACL-readable row exists, because that row is outside the PAT allow-list.
    let first_pat = fixture
        .pat(
            &fixture.peer,
            vec![
                "read".to_owned(),
                resource_scope_entry(Uuid::parse_str(&ordered[0]).expect("provider UUID")),
            ],
        )
        .await;
    let (status, first_only) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, Some(1), None),
        &first_pat,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first_only}");
    assert_eq!(page_item_ids(&first_only), vec![ordered[0].clone()]);
    assert_eq!(first_only["next_cursor"], Value::Null);

    let third_pat = fixture
        .pat(
            &fixture.peer,
            vec![
                "read".to_owned(),
                resource_scope_entry(Uuid::parse_str(&ordered[2]).expect("provider UUID")),
            ],
        )
        .await;
    let (status, third_only) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, Some(1), Some(&cursor)),
        &third_pat,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{third_only}");
    assert_eq!(page_item_ids(&third_only), vec![ordered[2].clone()]);
    assert_eq!(third_only["next_cursor"], Value::Null);
    fixture.close().await;
}

#[tokio::test]
async fn provider_route_cursor_survives_delete_and_insert_without_duplicates() {
    let Some(fixture) = Fixture::start("coder-provider-pagination-mutations").await else {
        return;
    };
    for name in ["provider-a", "provider-b", "provider-c", "provider-d"] {
        create_provider(&fixture, name).await;
    }
    sqlx::query(
        "UPDATE ai_providers SET created_at = '2020-01-01T00:00:00Z'::timestamptz \
         WHERE organization_id = $1",
    )
    .bind(fixture.organization)
    .execute(&fixture.pool)
    .await
    .expect("align provider timestamps");
    let organization = fixture.organization.to_string();
    let (status, owner_page) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, None, None),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_page}");
    let mut ordered = page_item_ids(&owner_page);
    ordered.sort();

    let (status, first) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, Some(2), None),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(page_item_ids(&first), ordered[..2].to_vec());
    let cursor = page_next_cursor(&first).expect("first page cursor");
    let deleted_id = ordered[1].clone();
    let (status, deleted) = call(
        &fixture.app,
        "DELETE",
        format!(
            "/api/v1/coder-agents/v1/ai/providers/{deleted_id}?expected_revision=1"
        ),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    let inserted = create_provider(&fixture, "provider-e").await;
    let inserted_id = inserted["id"].as_str().expect("inserted ID").to_owned();

    let (status, second) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, Some(2), Some(&cursor)),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(page_item_ids(&second), ordered[2..4].to_vec());
    let second_cursor = page_next_cursor(&second).expect("inserted row remains");
    let (status, third) = call(
        &fixture.app,
        "GET",
        provider_list_uri(&organization, Some(2), Some(&second_cursor)),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{third}");
    assert_eq!(page_item_ids(&third), vec![inserted_id]);
    assert_eq!(third["next_cursor"], Value::Null);

    let all_ids: Vec<String> = [&first, &second, &third]
        .into_iter()
        .flat_map(page_item_ids)
        .collect();
    assert_eq!(all_ids.iter().collect::<BTreeSet<_>>().len(), all_ids.len());
    assert!(!page_item_ids(&second).contains(&deleted_id));
    assert!(!page_item_ids(&third).contains(&deleted_id));
    fixture.close().await;
}

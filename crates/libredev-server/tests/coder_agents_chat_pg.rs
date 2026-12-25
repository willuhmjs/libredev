//! Fresh-Postgres chat route, RBAC, pagination, redaction, and provider
//! regression tests. These tests are written but NOT run under gate 168's
//! no-cargo/no-test restriction. They make no outbound AI requests.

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
        ChatRouteService, CoderAgentStore, CredentialBroker, EncryptedCredential,
        ProviderRouteService, ProviderWrite, SqlCoderAgentStore, chat_routes, provider_routes,
    },
};
use libredev_types::coder_agents::{
    AiProvider, AiProviderType, CreateAiProvider,
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const SECRET_CANARY: &str = "chat-route-secret-canary-do-not-leak";
const CONTENT_CANARY: &str = "chat-message-content-canary-not-for-audit";

struct Fixture {
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    state: AppState,
    app: Router,
    auth: AuthService,
    auth_store: Arc<InMemoryAuthStore>,
    audit: Arc<AuditMemoryStore>,
    store: Arc<dyn CoderAgentStore>,
    owner: UserRecord,
    peer: UserRecord,
    outsider: UserRecord,
    owner_token: String,
    peer_token: String,
    outsider_token: String,
    organization: Uuid,
    other_organization: Uuid,
    provider: AiProvider,
    foreign_provider: AiProvider,
    workspace: Uuid,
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
            .max_connections(6)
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
            "INSERT INTO organizations (id, name) VALUES ($1, 'chat-a'), ($2, 'chat-b')",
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
            "chat-owner",
            &[organization],
        )
        .await;
        let (peer, peer_token) = person(
            &auth_store,
            &auth,
            &pool,
            "chat-peer",
            &[organization],
        )
        .await;
        let (outsider, outsider_token) = person(
            &auth_store,
            &auth,
            &pool,
            "chat-outsider",
            &[other_organization],
        )
        .await;
        let workspace = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) \
             VALUES ($1, $2, $3, $4, 'chat-workspace')",
        )
        .bind(workspace)
        .bind(organization)
        .bind(owner.id)
        .bind(Uuid::now_v7())
        .execute(&pool)
        .await
        .expect("seed workspace");
        libredev_server::authorization::invalidate_role_cache();

        let sql_store = SqlCoderAgentStore::new(pool.clone());
        let provider = sql_store
            .write_provider(
                organization,
                owner.id,
                ProviderWrite::Create(provider_input(organization, "chat-provider")),
            )
            .await
            .expect("seed provider");
        let foreign_provider = sql_store
            .write_provider(
                other_organization,
                outsider.id,
                ProviderWrite::Create(provider_input(other_organization, "foreign-provider")),
            )
            .await
            .expect("seed foreign provider");
        let store: Arc<dyn CoderAgentStore> = Arc::new(sql_store);

        let audit = Arc::new(AuditMemoryStore::new());
        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        state = state.with_audit(Arc::new(
            AuditRecorder::new(audit.clone()).without_exporters(),
        ));
        let chat_service = ChatRouteService::new(pool.clone(), store.clone());
        let broker = Arc::new(CredentialBroker::from_root_key(store.clone(), [42; 32]));
        let provider_service = ProviderRouteService::new(pool.clone(), store.clone(), broker);
        let app = Router::new()
            .nest(
                "/api/v1",
                provider_routes()
                    .merge(chat_routes())
                    .layer(AddExtensionLayer::new(auth.clone()))
                    .layer(AddExtensionLayer::new(chat_service))
                    .layer(AddExtensionLayer::new(provider_service))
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
            store,
            owner,
            peer,
            outsider,
            owner_token,
            peer_token,
            outsider_token,
            organization,
            other_organization,
            provider,
            foreign_provider,
            workspace,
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
                    name: "chat-test-pat".to_owned(),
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
}

fn provider_input(organization: Uuid, name: &str) -> CreateAiProvider {
    CreateAiProvider {
        schema_version: 1,
        organization_id: organization,
        name: name.to_owned(),
        provider_type: AiProviderType::OpenaiCompatible,
        base_url: "https://provider.example.com/v1".to_owned(),
        enabled: true,
        model_allowlist: vec!["model-1".to_owned(), "model-2".to_owned()],
    }
}

async fn person(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
    username: &str,
    organizations: &[Uuid],
) -> (UserRecord, String) {
    let user = auth_store
        .create_user(
            &format!("{username}@example.com"),
            username,
            "not-a-password-hash",
            Role::Member,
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

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(request)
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
    send(
        app,
        builder.body(Body::from(bytes)).expect("request"),
    )
    .await
}

async fn call_without_auth(app: &Router, method: &str, uri: String) -> (StatusCode, Value) {
    send(
        app,
        Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .expect("request"),
    )
    .await
}

async fn call_raw(
    app: &Router,
    method: &str,
    uri: String,
    token: &str,
    bytes: Vec<u8>,
) -> (StatusCode, Value) {
    send(
        app,
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(bytes))
            .expect("request"),
    )
    .await
}

fn provider_body(organization: Uuid, name: &str) -> Value {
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

async fn create_provider_http(fixture: &Fixture, name: &str) -> Value {
    let (status, body) = call(
        &fixture.app,
        "POST",
        "/api/v1/coder-agents/v1/ai/providers".to_owned(),
        &fixture.owner_token,
        Some(provider_body(fixture.organization, name)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body
}

fn chat_body(fixture: &Fixture, title: &str, workspace_id: Option<Uuid>) -> Value {
    json!({
        "schema_version": 1,
        "organization_id": fixture.organization,
        "workspace_id": workspace_id,
        "title": title,
        "provider_id": fixture.provider.id,
        "model_id": "model-1"
    })
}

async fn create_chat_as(
    fixture: &Fixture,
    token: &str,
    title: &str,
    workspace_id: Option<Uuid>,
) -> (StatusCode, Value) {
    call(
        &fixture.app,
        "POST",
        "/api/v1/coder-agents/v1/chats".to_owned(),
        token,
        Some(chat_body(fixture, title, workspace_id)),
    )
    .await
}

async fn create_chat(fixture: &Fixture, title: &str, workspace_id: Option<Uuid>) -> Value {
    let (status, body) = create_chat_as(fixture, &fixture.owner_token, title, workspace_id).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body
}

fn chat_uri(chat: &Value) -> String {
    format!(
        "/api/v1/coder-agents/v1/chats/{}",
        chat["id"].as_str().expect("chat id")
    )
}

fn message_body(content: &str) -> Value {
    json!({
        "schema_version": 1,
        "content": content,
        "attachment_ids": [],
        "skill_ids": []
    })
}

async fn post_message(fixture: &Fixture, chat: &Value, content: &str) -> Value {
    let (status, body) = call(
        &fixture.app,
        "POST",
        format!("{}/messages", chat_uri(chat)),
        &fixture.owner_token,
        Some(message_body(content)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body
}

async fn set_chat_acl(fixture: &Fixture, chat_id: Uuid, user_id: Uuid, actions: Value) {
    sqlx::query("UPDATE coder_chats SET user_acl = $2 WHERE id = $1")
        .bind(chat_id)
        .bind(json!({ user_id.to_string(): actions }))
        .execute(&fixture.pool)
        .await
        .expect("set chat ACL");
    libredev_server::authorization::invalidate_role_cache();
}

async fn set_workspace_acl(fixture: &Fixture, user_id: Uuid, actions: Value) {
    sqlx::query("UPDATE workspaces SET user_acl = $2 WHERE id = $1")
        .bind(fixture.workspace)
        .bind(json!({ user_id.to_string(): actions }))
        .execute(&fixture.pool)
        .await
        .expect("set workspace ACL");
    libredev_server::authorization::invalidate_role_cache();
}

fn page_ids(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .expect("page items")
        .iter()
        .map(|item| {
            item["id"]
                .as_str()
                .expect("item id")
                .to_owned()
        })
        .collect()
}

fn id(value: &Value) -> Uuid {
    Uuid::parse_str(value["id"].as_str().expect("UUID")).expect("parse UUID")
}

#[tokio::test]
async fn chat_crud_messages_acl_revisions_and_existence_hiding() {
    let Some(fixture) = Fixture::start("coder-chat-crud").await else {
        return;
    };
    let list_uri = format!(
        "/api/v1/coder-agents/v1/chats?organization_id={}",
        fixture.organization
    );
    let (status, _) = call_without_auth(&fixture.app, "GET", list_uri).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let chat = create_chat(&fixture, "crud", None).await;
    let chat_id = id(&chat);
    assert_eq!(chat["schema_version"], json!(1));
    assert_eq!(chat["owner_id"], json!(fixture.owner.id));
    assert_eq!(chat["workspace_id"], Value::Null);
    assert_eq!(chat["revision"], json!(1));
    for absent in [
        "user_acl",
        "group_acl",
        "credentials",
        "ciphertext",
        "lease_token",
        "secret",
    ] {
        assert!(chat.get(absent).is_none(), "unexpected {absent} in {chat}");
    }

    for token in [&fixture.peer_token, &fixture.outsider_token] {
        let (status, response) = call(
            &fixture.app,
            "GET",
            chat_uri(&chat),
            token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{response}");
    }

    let (status, updated) = call(
        &fixture.app,
        "PATCH",
        chat_uri(&chat),
        &fixture.owner_token,
        Some(json!({
            "schema_version": 1,
            "expected_revision": 1,
            "title": "updated"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["revision"], json!(2));
    let (status, stale) = call(
        &fixture.app,
        "PATCH",
        chat_uri(&chat),
        &fixture.owner_token,
        Some(json!({
            "schema_version": 1,
            "expected_revision": 1,
            "title": "stale"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");

    let message = post_message(&fixture, &chat, "hello").await;
    assert_eq!(message["role"], json!("user"));
    assert_eq!(message["message_number"], json!(1));
    assert_eq!(message["revision"], json!(1));
    assert_eq!(message["attachment_ids"], json!([]));
    assert_eq!(message["skill_ids"], json!([]));
    assert_eq!(message["run_id"], Value::Null);
    let (status, history) = call(
        &fixture.app,
        "GET",
        format!("{}/messages", chat_uri(&chat)),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    assert_eq!(
        page_ids(&history),
        vec![message["id"].as_str().expect("message id").to_owned()]
    );

    let (status, acl) = call(
        &fixture.app,
        "PATCH",
        format!("{}/acl", chat_uri(&chat)),
        &fixture.owner_token,
        Some(json!({
            "schema_version": 1,
            "expected_revision": 2,
            "acl": {
                "user_grants": [{"principal_id": fixture.peer.id, "actions": ["read"]}],
                "group_grants": []
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{acl}");
    assert_eq!(acl["revision"], json!(3));
    let (status, acl_view) = call(
        &fixture.app,
        "GET",
        format!("{}/acl", chat_uri(&chat)),
        &fixture.peer_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{acl_view}");
    assert_eq!(acl_view["acl"]["user_grants"][0]["principal_id"], json!(fixture.peer.id));

    // A read share permits reads, including ACL/history reads, but no mutation.
    let (status, peer_chat) = call(
        &fixture.app,
        "GET",
        chat_uri(&chat),
        &fixture.peer_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{peer_chat}");
    for (method, suffix, body) in [
        ("PATCH", "", Some(json!({"schema_version": 1, "expected_revision": 3, "title": "peer"}))),
        ("POST", "/messages", Some(message_body("peer"))),
        ("PATCH", "/acl", Some(json!({"schema_version": 1, "expected_revision": 3, "acl": {"user_grants": [], "group_grants": []}}))),
        ("DELETE", "?expected_revision=3", None),
    ] {
        let (status, response) = call(
            &fixture.app,
            method,
            format!("{}{}", chat_uri(&chat), suffix),
            &fixture.peer_token,
            body,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {suffix}: {response}");
    }
    for (method, suffix, body) in [
        ("GET", "/messages", None),
        ("GET", "/acl", None),
        ("PATCH", "", Some(json!({"schema_version": 1, "expected_revision": 3, "title": "foreign"}))),
        ("POST", "/messages", Some(message_body("foreign"))),
    ] {
        let (status, response) = call(
            &fixture.app,
            method,
            format!("{}{}", chat_uri(&chat), suffix),
            &fixture.outsider_token,
            body,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {suffix}: {response}");
    }

    let message_id = message["id"].as_str().expect("message id");
    let (status, edited) = call(
        &fixture.app,
        "PATCH",
        format!("{}/messages/{message_id}", chat_uri(&chat)),
        &fixture.owner_token,
        Some(json!({
            "schema_version": 1,
            "expected_revision": 1,
            "content": "edited"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert_eq!(edited["revision"], json!(2));
    assert_eq!(edited["content"], json!("edited"));

    let (status, deleted) = call(
        &fixture.app,
        "DELETE",
        format!("{}?expected_revision=3", chat_uri(&chat)),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["revision"], json!(4));
    let (status, _) = call(
        &fixture.app,
        "GET",
        chat_uri(&chat),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &fixture.app,
        "GET",
        format!("{}/messages", chat_uri(&chat)),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let audit = serde_json::to_string(&fixture.audit.events()).expect("audit JSON");
    assert!(!audit.contains("hello"));
    assert!(!audit.contains("edited"));
    assert!(!audit.contains("ciphertext"));
    assert!(!audit.contains("lease_token"));
    fixture.close().await;
}

#[tokio::test]
async fn member_writes_require_chat_and_linked_workspace_acl() {
    let Some(fixture) = Fixture::start("coder-chat-workspace-acl").await else {
        return;
    };
    let linked = create_chat(&fixture, "linked", Some(fixture.workspace)).await;
    let linked_id = id(&linked);
    let (status, acl) = call(
        &fixture.app,
        "PATCH",
        format!("{}/acl", chat_uri(&linked)),
        &fixture.owner_token,
        Some(json!({
            "schema_version": 1,
            "expected_revision": 1,
            "acl": {
                "user_grants": [{"principal_id": fixture.peer.id, "actions": ["read", "update"]}],
                "group_grants": []
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{acl}");

    // Workspace read without update makes the chat readable but not writable.
    set_workspace_acl(&fixture, fixture.peer.id, json!(["read"])).await;
    let (status, response) = call(
        &fixture.app,
        "GET",
        chat_uri(&linked),
        &fixture.peer_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let (status, response) = call(
        &fixture.app,
        "POST",
        format!("{}/messages", chat_uri(&linked)),
        &fixture.peer_token,
        Some(message_body("blocked")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");

    set_workspace_acl(&fixture, fixture.peer.id, json!(["read", "update"])).await;
    let (status, response) = call(
        &fixture.app,
        "POST",
        format!("{}/messages", chat_uri(&linked)),
        &fixture.peer_token,
        Some(message_body("allowed")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{response}");
    assert_eq!(response["role"], json!("user"));

    // Read and write are independent ceilings: update-only workspace ACL can
    // write but cannot read, while losing both hides the linked chat as 404.
    set_workspace_acl(&fixture, fixture.peer.id, json!(["update"])).await;
    let (status, response) = call(
        &fixture.app,
        "GET",
        chat_uri(&linked),
        &fixture.peer_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{response}");
    let (status, response) = call(
        &fixture.app,
        "POST",
        format!("{}/messages", chat_uri(&linked)),
        &fixture.peer_token,
        Some(message_body("write-only")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{response}");
    set_workspace_acl(&fixture, fixture.peer.id, json!([])).await;
    let (status, response) = call(
        &fixture.app,
        "POST",
        format!("{}/messages", chat_uri(&linked)),
        &fixture.peer_token,
        Some(message_body("hidden")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{response}");

    // An unlinked chat needs only its own read/update ACL, never workspace RBAC.
    let unlinked = create_chat(&fixture, "unlinked", None).await;
    let (status, acl) = call(
        &fixture.app,
        "PATCH",
        format!("{}/acl", chat_uri(&unlinked)),
        &fixture.owner_token,
        Some(json!({
            "schema_version": 1,
            "expected_revision": 1,
            "acl": {
                "user_grants": [{"principal_id": fixture.peer.id, "actions": ["read", "update"]}],
                "group_grants": []
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{acl}");
    let (status, response) = call(
        &fixture.app,
        "POST",
        format!("{}/messages", chat_uri(&unlinked)),
        &fixture.peer_token,
        Some(message_body("member")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{response}");

    // Even a legacy/direct cross-organization ACL entry is inert at the engine.
    set_chat_acl(&fixture, linked_id, fixture.outsider.id, json!(["read", "update"])).await;
    let (status, response) = call(
        &fixture.app,
        "GET",
        chat_uri(&linked),
        &fixture.outsider_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{response}");

    // Membership removal wins over a still-present direct ACL entry on the
    // next request; the route checks it independently of owner floors.
    sqlx::query(
        "DELETE FROM organization_members WHERE user_id = $1 AND organization_id = $2",
    )
    .bind(fixture.peer.id)
    .bind(fixture.organization)
    .execute(&fixture.pool)
    .await
    .expect("remove peer membership");
    libredev_server::authorization::invalidate_role_cache();
    for (method, suffix, body) in [
        ("GET", "", None),
        ("POST", "/messages", Some(message_body("former-member"))),
    ] {
        let (status, response) = call(
            &fixture.app,
            method,
            format!("{}{}", chat_uri(&unlinked), suffix),
            &fixture.peer_token,
            body,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{response}");
    }

    sqlx::query("UPDATE organizations SET deleted_at = now() WHERE id = $1")
        .bind(fixture.organization)
        .execute(&fixture.pool)
        .await
        .expect("soft-delete organization");
    let (status, response) = call(
        &fixture.app,
        "GET",
        chat_uri(&unlinked),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{response}");
    fixture.close().await;
}

#[tokio::test]
async fn chat_and_message_pagination_are_bounded_filtered_and_cursor_bound() {
    let Some(fixture) = Fixture::start("coder-chat-pagination").await else {
        return;
    };
    let mut chats = Vec::new();
    for index in 0..5 {
        chats.push(create_chat(&fixture, &format!("page-{index}"), None).await);
    }
    sqlx::query(
        "UPDATE coder_chats SET created_at = '2020-01-01T00:00:00Z'::timestamptz \
         WHERE organization_id = $1",
    )
    .bind(fixture.organization)
    .execute(&fixture.pool)
    .await
    .expect("align chat timestamps");
    let organization = fixture.organization.to_string();
    let list = |limit: Option<usize>, cursor: Option<&str>| {
        let mut uri = format!(
            "/api/v1/coder-agents/v1/chats?organization_id={organization}"
        );
        if let Some(limit) = limit {
            uri.push_str(&format!("&limit={limit}"));
        }
        if let Some(cursor) = cursor {
            uri.push_str(&format!("&cursor={cursor}"));
        }
        uri
    };
    let (status, all) = call(
        &fixture.app,
        "GET",
        list(Some(100), None),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{all}");
    let mut expected = page_ids(&all);
    expected.sort();
    assert_eq!(expected.len(), 5);

    let (status, first) = call(
        &fixture.app,
        "GET",
        list(Some(2), None),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(page_ids(&first), expected[..2].to_vec());
    let first_cursor = first["next_cursor"].as_str().expect("first cursor").to_owned();
    let (status, second) = call(
        &fixture.app,
        "GET",
        list(Some(2), Some(&first_cursor)),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(page_ids(&second), expected[2..4].to_vec());
    let second_cursor = second["next_cursor"].as_str().expect("second cursor").to_owned();
    let (status, last) = call(
        &fixture.app,
        "GET",
        list(Some(2), Some(&second_cursor)),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{last}");
    assert_eq!(page_ids(&last), expected[4..].to_vec());
    assert_eq!(last["next_cursor"], Value::Null);

    for uri in [
        list(Some(0), None),
        list(Some(101), None),
        format!("/api/v1/coder-agents/v1/chats?organization_id={organization}&limit=-1"),
        format!("/api/v1/coder-agents/v1/chats?organization_id={organization}&limit=nope"),
        format!("/api/v1/coder-agents/v1/chats?organization_id={organization}&unknown=true"),
    ] {
        let (status, response) = call(&fixture.app, "GET", uri, &fixture.owner_token, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    }
    let (status, empty) = call(
        &fixture.app,
        "GET",
        list(Some(1), None),
        &fixture.peer_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["items"], json!([]));
    assert_eq!(empty["next_cursor"], Value::Null);

    // Denied rows do not consume page slots or produce a next cursor.
    set_chat_acl(
        &fixture,
        Uuid::parse_str(&expected[0]).expect("first UUID"),
        fixture.peer.id,
        json!(["read"]),
    )
    .await;
    set_chat_acl(
        &fixture,
        Uuid::parse_str(&expected[2]).expect("third UUID"),
        fixture.peer.id,
        json!(["read"]),
    )
    .await;
    let (status, peer_first) = call(
        &fixture.app,
        "GET",
        list(Some(1), None),
        &fixture.peer_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{peer_first}");
    assert_eq!(page_ids(&peer_first), vec![expected[0].clone()]);
    let peer_cursor = peer_first["next_cursor"].as_str().expect("peer cursor").to_owned();
    let (status, peer_second) = call(
        &fixture.app,
        "GET",
        list(Some(1), Some(&peer_cursor)),
        &fixture.peer_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{peer_second}");
    assert_eq!(page_ids(&peer_second), vec![expected[2].clone()]);
    assert_eq!(peer_second["next_cursor"], Value::Null);

    for organization in ["chat-a".to_owned(), "CHAT-A".to_owned()] {
        let (status, slug_page) = call(
            &fixture.app,
            "GET",
            format!("/api/v1/coder-agents/v1/chats?organization_id={organization}&limit=1"),
            &fixture.owner_token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{slug_page}");
        assert_eq!(page_ids(&slug_page).len(), 1);
    }
    for uri in [
        "/api/v1/coder-agents/v1/chats?organization_id=bad%20slug".to_owned(),
        "/api/v1/coder-agents/v1/chats?organization_id=missing-chat-org".to_owned(),
    ] {
        let (status, _) = call(&fixture.app, "GET", uri, &fixture.owner_token, None).await;
        assert_eq!(
            status,
            if uri.contains("bad%20") {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::NOT_FOUND
            }
        );
    }
    let (status, _) = call(
        &fixture.app,
        "GET",
        list(Some(1), None),
        &fixture.outsider_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let mut tampered = first_cursor.clone().into_bytes();
    tampered[0] = if tampered[0] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(tampered).expect("ASCII cursor");
    let (status, response) = call(
        &fixture.app,
        "GET",
        list(Some(2), Some(&tampered)),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert!(!response.to_string().contains(&first_cursor));

    // Cursors bind both organization and the optional workspace filter.
    sqlx::query(
        "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
    )
    .bind(fixture.owner.id)
    .bind(fixture.other_organization)
    .execute(&fixture.pool)
    .await
    .expect("add second org membership");
    libredev_server::authorization::invalidate_role_cache();
    let (status, _) = call(
        &fixture.app,
        "GET",
        format!(
            "/api/v1/coder-agents/v1/chats?organization_id={}&limit=2&cursor={first_cursor}",
            fixture.other_organization
        ),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let linked = create_chat(&fixture, "workspace-page", Some(fixture.workspace)).await;
    let workspace_list = format!(
        "/api/v1/coder-agents/v1/chats/by-workspace?organization_id={organization}\
         &workspace_id={}",
        fixture.workspace
    );
    let (status, workspace_page) = call(
        &fixture.app,
        "GET",
        workspace_list.clone(),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{workspace_page}");
    assert_eq!(page_ids(&workspace_page), vec![linked["id"].as_str().expect("linked id").to_owned()]);
    let (status, _) = call(
        &fixture.app,
        "GET",
        format!("{workspace_list}&limit=2&cursor={first_cursor}"),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let linked_second = create_chat(&fixture, "workspace-page-2", Some(fixture.workspace)).await;
    let (status, workspace_all) = call(
        &fixture.app,
        "GET",
        format!("{workspace_list}&limit=100"),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{workspace_all}");
    let workspace_expected = page_ids(&workspace_all);
    assert_eq!(workspace_expected.len(), 2);
    assert!(workspace_expected.contains(&linked["id"].as_str().expect("linked id").to_owned()));
    assert!(workspace_expected.contains(&linked_second["id"].as_str().expect("linked second id").to_owned()));
    let (status, workspace_first) = call(
        &fixture.app,
        "GET",
        format!("{workspace_list}&limit=1"),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{workspace_first}");
    assert_eq!(page_ids(&workspace_first), vec![workspace_expected[0].clone()]);
    let workspace_cursor = workspace_first["next_cursor"]
        .as_str()
        .expect("workspace cursor")
        .to_owned();
    let (status, workspace_second) = call(
        &fixture.app,
        "GET",
        format!("{workspace_list}&limit=1&cursor={workspace_cursor}"),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{workspace_second}");
    assert_eq!(page_ids(&workspace_second), vec![workspace_expected[1].clone()]);
    assert_eq!(workspace_second["next_cursor"], Value::Null);

    // Message numbers provide a strict keyset order within one authorized chat.
    let message_chat = &chats[0];
    for content in ["one", "two", "three"] {
        post_message(&fixture, message_chat, content).await;
    }
    let messages_uri = format!("{}/messages", chat_uri(message_chat));
    let (status, first_messages) = call(
        &fixture.app,
        "GET",
        format!("{messages_uri}?limit=2"),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first_messages}");
    assert_eq!(first_messages["items"].as_array().expect("messages").len(), 2);
    assert_eq!(first_messages["items"][0]["message_number"], json!(1));
    assert_eq!(first_messages["items"][1]["message_number"], json!(2));
    let message_cursor = first_messages["next_cursor"]
        .as_str()
        .expect("message cursor")
        .to_owned();
    let (status, last_messages) = call(
        &fixture.app,
        "GET",
        format!("{messages_uri}?limit=2&cursor={message_cursor}"),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{last_messages}");
    assert_eq!(last_messages["items"].as_array().expect("messages").len(), 1);
    assert_eq!(last_messages["items"][0]["message_number"], json!(3));
    assert_eq!(last_messages["next_cursor"], Value::Null);
    for suffix in ["?limit=0", "?limit=101", "?limit=nope", "?unknown=true"] {
        let (status, response) = call(
            &fixture.app,
            "GET",
            format!("{messages_uri}{suffix}"),
            &fixture.owner_token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    }
    let (status, _) = call(
        &fixture.app,
        "GET",
        format!("{}/messages?cursor={message_cursor}", chat_uri(&chats[1])),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &fixture.app,
        "GET",
        format!("{messages_uri}?cursor=not-a-cursor"),
        &fixture.outsider_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    fixture.close().await;
}

#[tokio::test]
async fn pat_scopes_and_resource_allowlists_cap_every_chat_and_workspace_check() {
    let Some(fixture) = Fixture::start("coder-chat-pats").await else {
        return;
    };
    let first = create_chat(&fixture, "pat-first", None).await;
    let second = create_chat(&fixture, "pat-second", None).await;

    let read_pat = fixture.pat(&fixture.owner, vec!["read".to_owned()]).await;
    let (status, _) = call(
        &fixture.app,
        "GET",
        chat_uri(&first),
        &read_pat,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for (method, suffix, body) in [
        ("POST", "/messages", Some(message_body("read-only"))),
        ("PATCH", "", Some(json!({"schema_version": 1, "expected_revision": 1, "title": "no"}))),
        ("DELETE", "?expected_revision=1", None),
        ("PATCH", "/acl", Some(json!({"schema_version": 1, "expected_revision": 1, "acl": {"user_grants": [], "group_grants": []}}))),
    ] {
        let (status, response) = call(
            &fixture.app,
            method,
            format!("{}{}", chat_uri(&first), suffix),
            &read_pat,
            body,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {suffix}: {response}");
    }

    let update_pat = fixture
        .pat(&fixture.owner, vec!["update".to_owned()])
        .await;
    let (status, _) = call(
        &fixture.app,
        "GET",
        chat_uri(&first),
        &update_pat,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, response) = call(
        &fixture.app,
        "POST",
        format!("{}/messages", chat_uri(&first)),
        &update_pat,
        Some(message_body("update-only")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{response}");
    let (status, response) = call(
        &fixture.app,
        "PATCH",
        chat_uri(&first),
        &update_pat,
        Some(json!({"schema_version": 1, "expected_revision": 1, "title": "updated"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");

    let create_pat = fixture
        .pat(
            &fixture.owner,
            vec!["read".to_owned(), "coder_agents:create".to_owned()],
        )
        .await;
    let (status, response) = create_chat_as(&fixture, &create_pat, "created", None).await;
    assert_eq!(status, StatusCode::CREATED, "{response}");
    let (status, response) = create_chat_as(
        &fixture,
        &create_pat,
        "workspace-needs-update",
        Some(fixture.workspace),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
    let restricted_create = fixture
        .pat(
            &fixture.owner,
            vec![
                "read".to_owned(),
                "coder_agents:create".to_owned(),
                resource_scope_entry(Uuid::now_v7()),
            ],
        )
        .await;
    let (status, response) = create_chat_as(&fixture, &restricted_create, "restricted", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");

    let run_pat = fixture
        .pat(&fixture.owner, vec!["coder_agents:run".to_owned()])
        .await;
    for (method, suffix, body) in [
        ("GET", "", None),
        ("POST", "/messages", Some(message_body("run-is-not-update"))),
    ] {
        let (status, response) = call(
            &fixture.app,
            method,
            format!("{}{}", chat_uri(&first), suffix),
            &run_pat,
            body,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{response}");
    }

    let first_id = id(&first);
    let second_id = id(&second);
    let pinned = fixture
        .pat(
            &fixture.owner,
            vec![
                "read".to_owned(),
                "update".to_owned(),
                resource_scope_entry(first_id),
            ],
        )
        .await;
    for (chat, expected) in [(&first, StatusCode::OK), (&second, StatusCode::NOT_FOUND)] {
        let (status, response) = call(
            &fixture.app,
            "GET",
            chat_uri(chat),
            &pinned,
            None,
        )
        .await;
        assert_eq!(status, expected, "{response}");
        let (status, response) = call(
            &fixture.app,
            "POST",
            format!("{}/messages", chat_uri(chat)),
            &pinned,
            Some(message_body("pinned")),
        )
        .await;
        assert_eq!(
            status,
            if expected == StatusCode::OK {
                StatusCode::CREATED
            } else {
                StatusCode::NOT_FOUND
            },
            "{response}"
        );
    }
    assert_ne!(first_id, second_id);

    // A linked row pins both IDs: a chat-only PAT cannot reuse chat authority
    // to bypass the workspace scope ceiling.
    let linked = create_chat(&fixture, "pinned-workspace", Some(fixture.workspace)).await;
    let linked_id = id(&linked);
    let chat_only = fixture
        .pat(
            &fixture.owner,
            vec![
                "read".to_owned(),
                "update".to_owned(),
                resource_scope_entry(linked_id),
            ],
        )
        .await;
    let (status, response) = call(
        &fixture.app,
        "GET",
        chat_uri(&linked),
        &chat_only,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{response}");
    let both = fixture
        .pat(
            &fixture.owner,
            vec![
                "read".to_owned(),
                "update".to_owned(),
                resource_scope_entry(linked_id),
                resource_scope_entry(fixture.workspace),
            ],
        )
        .await;
    let (status, response) = call(
        &fixture.app,
        "GET",
        chat_uri(&linked),
        &both,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let (status, response) = call(
        &fixture.app,
        "POST",
        format!("{}/messages", chat_uri(&linked)),
        &both,
        Some(message_body("both-pinned")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{response}");

    let malformed = fixture
        .pat(
            &fixture.owner,
            vec!["read".to_owned(), "resource:not-a-uuid".to_owned()],
        )
        .await;
    let (status, response) = call(
        &fixture.app,
        "GET",
        chat_uri(&first),
        &malformed,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
    fixture.close().await;
}

#[tokio::test]
async fn invalid_dtos_bounds_acl_validation_and_message_edit_conflicts_are_sanitized() {
    let Some(fixture) = Fixture::start("coder-chat-invalid").await else {
        return;
    };
    let create_uri = "/api/v1/coder-agents/v1/chats".to_owned();
    let mut invalid_chats = Vec::new();
    let mut unknown = chat_body(&fixture, "unknown", None);
    unknown["unexpected"] = json!(true);
    invalid_chats.push(unknown);
    let mut missing_version = chat_body(&fixture, "missing", None);
    assert!(
        missing_version
            .as_object_mut()
            .expect("object")
            .remove("schema_version")
            .is_some()
    );
    invalid_chats.push(missing_version);
    let mut wrong_version = chat_body(&fixture, "version", None);
    wrong_version["schema_version"] = json!(2);
    invalid_chats.push(wrong_version);
    invalid_chats.push(chat_body(&fixture, "", None));
    invalid_chats.push(chat_body(&fixture, &"t".repeat(257), None));
    let mut control_title = chat_body(&fixture, "control", None);
    control_title["title"] = json!("bad\u{0}title");
    invalid_chats.push(control_title);
    let mut bad_model = chat_body(&fixture, "model", None);
    bad_model["model_id"] = json!("not a model");
    invalid_chats.push(bad_model);
    let mut nil_provider = chat_body(&fixture, "nil", None);
    nil_provider["provider_id"] = json!(Uuid::nil());
    invalid_chats.push(nil_provider);
    let mut disabled_model = chat_body(&fixture, "disabled-model", None);
    disabled_model["model_id"] = json!("model-3");
    invalid_chats.push(disabled_model);
    for body in invalid_chats {
        let (status, response) = call(
            &fixture.app,
            "POST",
            create_uri.clone(),
            &fixture.owner_token,
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    }

    let mut foreign_provider = chat_body(&fixture, "foreign-provider", None);
    foreign_provider["provider_id"] = json!(fixture.foreign_provider.id);
    let (status, response) = call(
        &fixture.app,
        "POST",
        create_uri.clone(),
        &fixture.owner_token,
        Some(foreign_provider),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{response}");
    let (status, response) = call(
        &fixture.app,
        "POST",
        create_uri.clone(),
        &fixture.owner_token,
        Some(chat_body(&fixture, "missing-workspace", Some(Uuid::now_v7()))),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{response}");
    sqlx::query("UPDATE ai_providers SET enabled = false WHERE id = $1")
        .bind(fixture.provider.id)
        .execute(&fixture.pool)
        .await
        .expect("disable provider");
    let (status, response) = call(
        &fixture.app,
        "POST",
        create_uri.clone(),
        &fixture.owner_token,
        Some(chat_body(&fixture, "disabled", None)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    sqlx::query("UPDATE ai_providers SET enabled = true WHERE id = $1")
        .bind(fixture.provider.id)
        .execute(&fixture.pool)
        .await
        .expect("enable provider");

    let first = create_chat(&fixture, "invalid-messages", None).await;
    let second = create_chat(&fixture, "other-chat", None).await;
    let messages_uri = format!("{}/messages", chat_uri(&first));
    let duplicate = Uuid::now_v7();
    let invalid_messages = vec![
        json!({"schema_version": 1, "content": "unknown", "extra": true}),
        json!({"content": "missing version"}),
        message_body(""),
        message_body("   "),
        message_body(&"x".repeat(65_537)),
        json!({"schema_version": 1, "content": "duplicate", "attachment_ids": [duplicate, duplicate], "skill_ids": []}),
        json!({"schema_version": 1, "content": "too many", "attachment_ids": vec![Uuid::now_v7(); 65], "skill_ids": []}),
        json!({"schema_version": 1, "content": "nil", "attachment_ids": [Uuid::nil()], "skill_ids": []}),
        json!({"schema_version": 1, "content": "bad\u{0}control", "attachment_ids": [], "skill_ids": []}),
    ];
    for body in invalid_messages {
        let (status, response) = call(
            &fixture.app,
            "POST",
            messages_uri.clone(),
            &fixture.owner_token,
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert!(!response.to_string().contains("bad\u{0}control"));
    }
    let (status, maximum) = call(
        &fixture.app,
        "POST",
        messages_uri.clone(),
        &fixture.owner_token,
        Some(message_body(&"x".repeat(65_536))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{maximum}");
    let (status, response) = call_raw(
        &fixture.app,
        "POST",
        messages_uri.clone(),
        &fixture.owner_token,
        br#"{"schema_version":1,"content":"malformed-canary""#.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert!(!response.to_string().contains("malformed-canary"));

    let (status, response) = call(
        &fixture.app,
        "PATCH",
        chat_uri(&first),
        &fixture.owner_token,
        Some(json!({"schema_version": 1, "expected_revision": "one", "title": "bad"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    let (status, response) = call(
        &fixture.app,
        "PATCH",
        chat_uri(&first),
        &fixture.owner_token,
        Some(json!({"schema_version": 1, "expected_revision": 1, "status": "future"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    let (status, response) = call(
        &fixture.app,
        "PATCH",
        chat_uri(&first),
        &fixture.owner_token,
        Some(json!({"schema_version": 1, "expected_revision": 99, "title": "stale"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{response}");
    for uri in [chat_uri(&first), format!("{}?unknown=1", chat_uri(&first))] {
        let (status, response) = call(
            &fixture.app,
            "DELETE",
            uri,
            &fixture.owner_token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    }

    let other_message = post_message(&fixture, &second, "other").await;
    let other_message_id = other_message["id"].as_str().expect("other message id");
    let (status, response) = call(
        &fixture.app,
        "PATCH",
        format!("{}/messages/{other_message_id}", chat_uri(&first)),
        &fixture.owner_token,
        Some(json!({"schema_version": 1, "expected_revision": 1, "content": "cross-chat"})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{response}");
    let assistant_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO coder_chat_messages \
         (id, chat_id, message_number, role, content) VALUES ($1, $2, 99, 'assistant', 'assistant')",
    )
    .bind(assistant_id)
    .bind(id(&first))
    .execute(&fixture.pool)
    .await
    .expect("seed assistant message");
    let (status, response) = call(
        &fixture.app,
        "PATCH",
        format!("{}/messages/{assistant_id}", chat_uri(&first)),
        &fixture.owner_token,
        Some(json!({"schema_version": 1, "expected_revision": 1, "content": "not-allowed"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{response}");

    let acl_uri = format!("{}/acl", chat_uri(&first));
    let invalid_acls = vec![
        json!({"schema_version": 1, "expected_revision": 1, "acl": {"user_grants": [{"principal_id": fixture.peer.id, "actions": ["share"]}], "group_grants": []}}),
        json!({"schema_version": 1, "expected_revision": 1, "acl": {"user_grants": [{"principal_id": fixture.peer.id, "actions": ["read", "read"]}], "group_grants": []}}),
        json!({"schema_version": 1, "expected_revision": 1, "acl": {"user_grants": [{"principal_id": fixture.peer.id, "actions": []}], "group_grants": []}}),
        json!({"schema_version": 1, "expected_revision": 1, "acl": {"user_grants": [{"principal_id": fixture.peer.id, "actions": ["read"]}, {"principal_id": fixture.peer.id, "actions": ["update"]}], "group_grants": []}}),
        json!({"schema_version": 1, "expected_revision": 1, "acl": {"user_grants": [{"principal_id": fixture.outsider.id, "actions": ["read"]}], "group_grants": []}}),
        json!({"schema_version": 1, "expected_revision": 1, "acl": {"user_grants": [{"principal_id": fixture.peer.id, "actions": ["read"], "extra": true}], "group_grants": []}}),
    ];
    for body in invalid_acls {
        let (status, response) = call(
            &fixture.app,
            "PATCH",
            acl_uri.clone(),
            &fixture.owner_token,
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert!(!response.to_string().contains(&fixture.outsider.id.to_string()));
    }
    fixture.close().await;
}

#[tokio::test]
async fn secrets_stay_out_of_chat_projections_and_provider_routes_regress_cleanly() {
    let Some(fixture) = Fixture::start("coder-chat-redaction-provider").await else {
        return;
    };
    let chat = create_chat(&fixture, "redaction", None).await;
    let first_message = post_message(&fixture, &chat, CONTENT_CANARY).await;
    fixture
        .store
        .put_provider_credential(
            fixture.organization,
            fixture.provider.id,
            None,
            0,
            EncryptedCredential {
                row_id: None,
                kind: "api_key".to_owned(),
                label: "primary".to_owned(),
                ciphertext: SECRET_CANARY.as_bytes().to_vec(),
                key_version: 1,
            },
        )
        .await
        .expect("seed sealed provider metadata");

    let attachment_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO coder_attachments \
         (id, chat_id, organization_id, owner_id, filename, media_type, sha256, size_bytes, \
          ciphertext, key_version) \
         VALUES ($1, $2, $3, $4, 'canary.txt', 'text/plain', $5, 4, $6, 1)",
    )
    .bind(attachment_id)
    .bind(id(&chat))
    .bind(fixture.organization)
    .bind(fixture.owner.id)
    .bind("a".repeat(64))
    .bind(SECRET_CANARY.as_bytes().to_vec())
    .execute(&fixture.pool)
    .await
    .expect("seed attachment ciphertext");
    let (status, attachment_message) = call(
        &fixture.app,
        "POST",
        format!("{}/messages", chat_uri(&chat)),
        &fixture.owner_token,
        Some(json!({
            "schema_version": 1,
            "content": "attachment reference",
            "attachment_ids": [attachment_id],
            "skill_ids": []
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{attachment_message}");
    assert_eq!(attachment_message["attachment_ids"], json!([attachment_id]));
    assert!(attachment_message.get("ciphertext").is_none());
    assert!(attachment_message.get("content_bytes").is_none());

    // A completed run retains sealed lease material in the durable substrate;
    // none of the chat/message routes may project it.
    sqlx::query(
        "INSERT INTO coder_chat_runs \
         (id, chat_id, message_id, status, provider_id, model_id, idempotency_key, \
          lease_token_ciphertext, lease_key_version, completed_at) \
         VALUES ($1, $2, $3, 'succeeded', $4, 'model-1', 'redaction-run', $5, 1, now())",
    )
    .bind(Uuid::now_v7())
    .bind(id(&chat))
    .bind(id(&first_message))
    .bind(fixture.provider.id)
    .bind(SECRET_CANARY.as_bytes().to_vec())
    .execute(&fixture.pool)
    .await
    .expect("seed sealed lease");

    let mut projections = Vec::new();
    for (method, uri) in [
        ("GET", chat_uri(&chat)),
        (
            "GET",
            format!(
                "/api/v1/coder-agents/v1/chats?organization_id={}",
                fixture.organization
            ),
        ),
        ("GET", format!("{}/messages", chat_uri(&chat))),
        ("GET", format!("{}/acl", chat_uri(&chat))),
    ] {
        let (status, body) = call(&fixture.app, method, uri, &fixture.owner_token, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        projections.push(body);
    }
    projections.push(attachment_message);
    for projection in &projections {
        let wire = projection.to_string();
        assert!(!wire.contains(SECRET_CANARY), "{wire}");
        assert!(!wire.contains("ciphertext"), "{wire}");
        assert!(!wire.contains("lease_token"), "{wire}");
        assert!(!wire.contains("api_key"), "{wire}");
    }
    let audit = serde_json::to_string(&fixture.audit.events()).expect("audit JSON");
    assert!(!audit.contains(SECRET_CANARY));
    assert!(!audit.contains(CONTENT_CANARY));
    assert!(!audit.contains("ciphertext"));
    assert!(!audit.contains("lease_token"));

    // Existing provider projections also remain secret-free.
    let (status, provider) = call(
        &fixture.app,
        "GET",
        format!(
            "/api/v1/coder-agents/v1/ai/providers/{}",
            fixture.provider.id
        ),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{provider}");
    assert_eq!(provider["credentials"][0]["label"], json!("primary"));
    assert!(!provider.to_string().contains(SECRET_CANARY));
    assert!(!provider.to_string().contains("ciphertext"));

    // Gate-159 provider keyset pagination and canonical slug behavior still
    // work when the chat router is merged beside the provider router.
    create_provider_http(&fixture, "regression-b").await;
    create_provider_http(&fixture, "regression-c").await;
    let mut cursor = None;
    let mut provider_ids = Vec::new();
    for _ in 0..5 {
        let mut uri =
            "/api/v1/coder-agents/v1/ai/providers?organization_id=CHAT-A&limit=1".to_owned();
        if let Some(cursor) = &cursor {
            uri.push_str(&format!("&cursor={cursor}"));
        }
        let (status, page) = call(&fixture.app, "GET", uri, &fixture.owner_token, None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        provider_ids.extend(page_ids(&page));
        cursor = page["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert!(cursor.is_none());
    assert_eq!(provider_ids.len(), 3);
    provider_ids.sort();
    provider_ids.dedup();
    assert_eq!(provider_ids.len(), 3);
    let (status, personal) = call(
        &fixture.app,
        "GET",
        "/api/v1/me/ai-provider-credentials".to_owned(),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{personal}");
    assert_eq!(personal["items"], json!([]));

    // Production router composition reconstructs both services per request;
    // chat mounting must not change the provider cursor key or route behavior.
    let full_app = Router::new()
        .nest(
            "/api/v1",
            libredev_server::router::api_router_with_auth(&fixture.state, fixture.auth.clone()),
        )
        .with_state(fixture.state.clone());
    let (status, full_providers) = call(
        &full_app,
        "GET",
        "/api/v1/coder-agents/v1/ai/providers?organization_id=chat-a&limit=1".to_owned(),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{full_providers}");
    assert_eq!(page_ids(&full_providers).len(), 1);
    assert!(full_providers["next_cursor"].is_string());
    let (status, full_chats) = call(
        &full_app,
        "GET",
        format!(
            "/api/v1/coder-agents/v1/chats?organization_id={}&limit=1",
            fixture.organization
        ),
        &fixture.owner_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{full_chats}");
    assert_eq!(page_ids(&full_chats), vec![id(&chat).to_string()]);
    assert_eq!(full_chats["next_cursor"], Value::Null);
    fixture.close().await;
}

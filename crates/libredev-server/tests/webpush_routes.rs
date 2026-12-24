//! Real-Postgres Web Push route tests. Push transport is mocked; authentication,
//! target resolution, RBAC, subscriptions, preferences, and pause use the real
//! server and database paths.

use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use axum::Router;
use base64::{Engine as _, engine::general_purpose};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_notify::Store as NotifyStore;
use libredev_server::{
    AppState,
    authn::{
        AuthService, AuthStore, InMemoryAuthStore,
        store::{Amr, AuthMethod, NewToken, Role, TokenKind, resource_scope_entry},
        tokens,
    },
    webpush::{
        PgDeliveryGate, PgSubscriptionStore, PushRequest, PushResponse, PushTransport,
        WebpushService,
    },
};
use p256::{
    SecretKey,
    elliptic_curve::{Generate as _, sec1::ToSec1Point as _},
};
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct Fixture {
    _pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    addr: SocketAddr,
    member_token: String,
    admin_token: String,
    member_id: Uuid,
    other_id: Uuid,
    auth: AuthService,
    server: JoinHandle<()>,
    transport: Arc<MockTransport>,
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip().await.expect("classify Postgres") else {
            eprintln!("SKIP webpush routes/{tag}: Postgres unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = sqlx::PgPool::connect(&fresh.url).await.expect("connect");
        let migrations = bundled_migrations().expect("migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let vapid = libredev_server::webpush::crypto::VapidKeyPair::generate().expect("VAPID");
        let mut config = libredev_config::Deployment::default();
        config.webpush = Some(libredev_config::WebpushConfig {
            vapid_public_key: vapid.public_key().to_owned(),
            vapid_private_key: libredev_config::SecretString::new(vapid.private_key_encoded()),
            vapid_subject: Some("mailto:push@example.com".to_owned()),
        });
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let member = auth_store
            .create_user("member@example.com", "member", "hash", Role::Member)
            .await
            .expect("member");
        let other = auth_store
            .create_user("other@example.com", "other", "hash", Role::Member)
            .await
            .expect("other");
        let admin = auth_store
            .create_user("admin@example.com", "admin", "hash", Role::Owner)
            .await
            .expect("admin");
        let member_session = auth
            .issue_session(&member, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("member session");
        let admin_session = auth
            .issue_session(&admin, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("admin session");
        for (id, username, email) in [
            (member.id, "member", "member@example.com"),
            (other.id, "other", "other@example.com"),
            (admin.id, "admin", "admin@example.com"),
        ] {
            sqlx::query(
                "INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')",
            )
            .bind(id)
            .bind(username)
            .bind(email)
            .execute(&pool)
            .await
            .expect("seed user");
        }

        let transport = Arc::new(MockTransport::default());
        let service = WebpushService::with_dependencies(
            config.clone(),
            Some(pool.clone()),
            Arc::new(PgSubscriptionStore::new(pool.clone())),
            Arc::new(PgDeliveryGate::new(NotifyStore::new(pool.clone()))),
            transport.clone(),
        );
        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                libredev_server::webpush::routes()
                    .layer(AddExtensionLayer::new(auth.clone()))
                    .layer(AddExtensionLayer::new(Arc::new(service))),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Some(Self {
            _pg: pg,
            fresh,
            pool,
            addr,
            member_token: member_session.token,
            admin_token: admin_session.token,
            member_id: member.id,
            other_id: other.id,
            auth,
            server,
            transport,
        })
    }

    /// Mint a PAT for `user` with the exact scope names given (plus a
    /// resource allow-list when provided). An empty scope list stays empty:
    /// it is the fail-closed credential this suite pins.
    async fn pat(&self, user: Uuid, scopes: &[&str], allowed_resources: &[Uuid]) -> String {
        let (id, secret, token) = tokens::mint("pat").expect("mint PAT");
        let hashed_secret = self
            .auth
            .tokens()
            .hash_secret(&secret)
            .expect("hash PAT secret");
        let mut canonical = scopes
            .iter()
            .map(|scope| (*scope).to_owned())
            .collect::<Vec<_>>();
        canonical.extend(allowed_resources.iter().map(|id| resource_scope_entry(*id)));
        self.auth
            .store()
            .create_token(
                &id,
                NewToken {
                    user_id: user,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes: canonical,
                    name: format!("webpush-personal-{id}"),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: None,
                    auth_method: AuthMethod::Token,
                    amr: Amr::empty(),
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("store PAT");
        token
    }

    async fn finish(self) {
        self.server.abort();
        self.pool.close().await;
        self.fresh.destroy().await.expect("drop database");
    }

    async fn request(
        &self,
        token: &str,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
        cookie: Option<&str>,
    ) -> (reqwest::StatusCode, Value) {
        let mut request = reqwest::Client::new()
            .request(method, format!("http://{}{path}", self.addr))
            .bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        if let Some(cookie) = cookie {
            request = request.header(reqwest::header::COOKIE, cookie);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let text = response.text().await.expect("body");
        let value = if text.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or_else(|error| panic!("{status} {text}: {error}"))
        };
        (status, value)
    }
}

#[derive(Default)]
struct MockTransport {
    statuses: Mutex<VecDeque<u16>>,
    requests: Mutex<Vec<PushRequest>>,
}

#[async_trait::async_trait]
impl PushTransport for MockTransport {
    async fn send(
        &self,
        request: PushRequest,
    ) -> Result<PushResponse, libredev_server::webpush::WebpushError> {
        self.requests.lock().expect("requests").push(request);
        let status = self
            .statuses
            .lock()
            .expect("statuses")
            .pop_front()
            .unwrap_or(201);
        Ok(PushResponse {
            status,
            body: vec![],
        })
    }
}

fn browser_input(endpoint: &str) -> Value {
    let secret = SecretKey::try_generate().expect("browser key");
    let point = secret.public_key().to_sec1_point(false);
    json!({
        "endpoint": endpoint,
        "auth_key": general_purpose::URL_SAFE_NO_PAD.encode([7_u8; 16]),
        "p256dh_key": general_purpose::URL_SAFE_NO_PAD.encode(point.as_bytes())
    })
}

#[tokio::test]
async fn subscription_routes_upsert_test_delete_and_redact_vapid() {
    let Some(f) = Fixture::start("routes-lifecycle").await else {
        return;
    };
    let endpoint = "https://push.example.com/one";
    let (status, _) = f
        .request(
            &f.member_token,
            reqwest::Method::POST,
            "/api/v1/users/me/webpush/subscription",
            Some(browser_input(endpoint)),
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::NO_CONTENT);
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM push_subscriptions WHERE user_id = $1")
            .bind(f.member_id)
            .fetch_one(&f.pool)
            .await
            .expect("count");
    assert_eq!(count, 1);

    // Re-subscribing rotates keys in place rather than adding a duplicate.
    let (status, _) = f
        .request(
            &f.member_token,
            reqwest::Method::POST,
            "/api/v1/users/me/webpush/subscription",
            Some(browser_input(endpoint)),
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::NO_CONTENT);
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM push_subscriptions WHERE user_id = $1")
            .bind(f.member_id)
            .fetch_one(&f.pool)
            .await
            .expect("count after rotation");
    assert_eq!(count, 1);

    let (status, _) = f
        .request(
            &f.member_token,
            reqwest::Method::POST,
            "/api/v1/users/me/webpush/test",
            Some(json!({})),
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::NO_CONTENT);
    assert!(!f.transport.requests.lock().expect("requests").is_empty());

    let (status, body) = f
        .request(
            &f.member_token,
            reqwest::Method::GET,
            "/api/v1/notifications/webpush",
            None,
            Some("libredev_csrf=proof"),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(body["enabled"], true);
    assert_eq!(body["csrf_token"], "proof");
    assert!(!body.to_string().contains("vapid_private"));

    for expected in [
        reqwest::StatusCode::NO_CONTENT,
        reqwest::StatusCode::NOT_FOUND,
    ] {
        let (status, _) = f
            .request(
                &f.member_token,
                reqwest::Method::DELETE,
                "/api/v1/users/me/webpush/subscription",
                Some(json!({ "endpoint": endpoint })),
                None,
            )
            .await;
        assert_eq!(status, expected);
    }
    f.finish().await;
}

#[tokio::test]
async fn member_cannot_mutate_or_test_another_users_subscriptions() {
    let Some(f) = Fixture::start("routes-owner").await else {
        return;
    };
    let other_path = format!("/api/v1/users/{}/webpush/subscription", f.other_id);
    let (status, _) = f
        .request(
            &f.member_token,
            reqwest::Method::POST,
            &other_path,
            Some(browser_input("https://push.example.com/foreign")),
            None,
        )
        .await;
    assert!(status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::NOT_FOUND);
    let (status, _) = f
        .request(
            &f.member_token,
            reqwest::Method::DELETE,
            &other_path,
            Some(json!({ "endpoint": "https://push.example.com/foreign" })),
            None,
        )
        .await;
    assert!(status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::NOT_FOUND);
    let (status, _) = f
        .request(
            &f.member_token,
            reqwest::Method::POST,
            &format!("/api/v1/users/{}/webpush/test", f.other_id),
            Some(json!({})),
            None,
        )
        .await;
    assert!(status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::NOT_FOUND);
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM push_subscriptions WHERE user_id = $1")
            .bind(f.other_id)
            .fetch_one(&f.pool)
            .await
            .expect("foreign count");
    assert_eq!(count, 0);

    // Deployment owners retain the explicit owner-RBAC override.
    let (status, _) = f
        .request(
            &f.admin_token,
            reqwest::Method::POST,
            &other_path,
            Some(browser_input("https://push.example.com/admin")),
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::NO_CONTENT);
    f.finish().await;
}

#[tokio::test]
async fn invalid_endpoints_and_pause_or_opt_out_never_reach_transport() {
    let Some(f) = Fixture::start("routes-gates").await else {
        return;
    };
    let (status, _) = f
        .request(
            &f.member_token,
            reqwest::Method::POST,
            "/api/v1/users/me/webpush/subscription",
            Some(browser_input("http://127.0.0.1/private")),
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    assert!(f.transport.requests.lock().expect("requests").is_empty());

    NotifyStore::new(f.pool.clone())
        .set_notifier_paused(true)
        .await
        .expect("pause");
    let (status, _) = f
        .request(
            &f.member_token,
            reqwest::Method::POST,
            "/api/v1/users/me/webpush/test",
            Some(json!({})),
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert!(f.transport.requests.lock().expect("requests").is_empty());

    NotifyStore::new(f.pool.clone())
        .set_notifier_paused(false)
        .await
        .expect("resume");
    let template_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM notification_templates WHERE name = 'test-notification'",
    )
    .fetch_one(&f.pool)
    .await
    .expect("template");
    NotifyStore::new(f.pool.clone())
        .update_preferences(f.member_id, &[(template_id, true)].into_iter().collect())
        .await
        .expect("opt out");
    let (status, _) = f
        .request(
            &f.member_token,
            reqwest::Method::POST,
            "/api/v1/users/me/webpush/test",
            Some(json!({})),
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    assert!(f.transport.requests.lock().expect("requests").is_empty());
    f.finish().await;
}

#[tokio::test]
async fn generated_vapid_private_key_is_encrypted_and_reloadable() {
    let Some(f) = Fixture::start("routes-key-storage").await else {
        return;
    };
    let mut config = libredev_config::Deployment::default();
    config.secret_key =
        Some(libredev_config::SecretKey::parse(&"00".repeat(32)).expect("test root key"));
    let first = WebpushService::new(config.clone(), Some(f.pool.clone()));
    let public = first.public_key().await.expect("generate VAPID identity");
    let stored_private: String =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'webpush_vapid_private_key'")
            .fetch_one(&f.pool)
            .await
            .expect("stored private key");
    assert!(
        stored_private.starts_with("v1:"),
        "private key must use envelope format"
    );

    // A fresh service with the same root key can decrypt and reload exactly
    // the same public identity; no plaintext private key is stored.
    let second = WebpushService::new(config, Some(f.pool.clone()));
    assert_eq!(
        second.public_key().await.expect("reload VAPID identity"),
        public
    );
    let stored_public: String =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'webpush_vapid_public_key'")
            .fetch_one(&f.pool)
            .await
            .expect("stored public key");
    assert_eq!(stored_public, public);
    f.finish().await;
}

/// Self-targeted Web Push mutations and reads enforce the narrow personal
/// literals: empty and generic-scope PATs fail closed on every route;
/// `read_personal` may read the config but never reach the transport;
/// `update_personal` retains the owner's self-service path; full sessions
/// keep working.
#[tokio::test]
async fn empty_and_read_only_credentials_cannot_mutate_webpush() {
    let Some(f) = Fixture::start("routes-personal-scopes").await else {
        return;
    };
    let empty_pat = f.pat(f.member_id, &[], &[]).await;
    let generic_read = f.pat(f.member_id, &["read"], &[]).await;
    let generic_write = f.pat(f.member_id, &["update"], &[]).await;
    let personal_read = f.pat(f.member_id, &["read_personal"], &[]).await;
    let personal_write = f.pat(f.member_id, &["update_personal"], &[]).await;

    // Reads: empty and generic-scope credentials fail closed;
    // `read_personal` passes, and the personal-write name grants reads
    // nothing.
    let (status, _) = f
        .request(
            &empty_pat,
            reqwest::Method::GET,
            "/api/v1/notifications/webpush",
            None,
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    let (status, _) = f
        .request(
            &generic_read,
            reqwest::Method::GET,
            "/api/v1/notifications/webpush",
            None,
            None,
        )
        .await;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "generic read must not reach the personal webpush surface"
    );
    let (status, body) = f
        .request(
            &personal_read,
            reqwest::Method::GET,
            "/api/v1/notifications/webpush",
            None,
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {body}");
    assert_eq!(body["enabled"], true);
    let (status, _) = f
        .request(
            &personal_write,
            reqwest::Method::GET,
            "/api/v1/notifications/webpush",
            None,
            None,
        )
        .await;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the personal write name grants reads nothing"
    );

    // Mutations: empty, both generic names, and the personal read name are
    // refused before any push or subscription write; the mock transport
    // stays untouched.
    let endpoint = "https://push.example.com/scope-gate";
    for restricted in [&empty_pat, &generic_read, &generic_write, &personal_read] {
        let (status, _) = f
            .request(
                restricted,
                reqwest::Method::POST,
                "/api/v1/users/me/webpush/subscription",
                Some(browser_input(endpoint)),
                None,
            )
            .await;
        assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
        let (status, _) = f
            .request(
                restricted,
                reqwest::Method::POST,
                "/api/v1/users/me/webpush/test",
                Some(json!({})),
                None,
            )
            .await;
        assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
        let (status, _) = f
            .request(
                restricted,
                reqwest::Method::DELETE,
                "/api/v1/users/me/webpush/subscription",
                Some(json!({ "endpoint": endpoint })),
                None,
            )
            .await;
        assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    }
    assert!(f.transport.requests.lock().expect("requests").is_empty());
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM push_subscriptions WHERE user_id = $1")
            .bind(f.member_id)
            .fetch_one(&f.pool)
            .await
            .expect("count");
    assert_eq!(count, 0, "scope denials must not write subscriptions");

    // The personal-write PAT (a role-less member through the engine's
    // personal floor) keeps the owner self-service path alive.
    let (status, _) = f
        .request(
            &personal_write,
            reqwest::Method::POST,
            "/api/v1/users/me/webpush/subscription",
            Some(browser_input(endpoint)),
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::NO_CONTENT);
    let (status, _) = f
        .request(
            &personal_write,
            reqwest::Method::POST,
            "/api/v1/users/me/webpush/test",
            Some(json!({})),
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::NO_CONTENT);
    assert!(!f.transport.requests.lock().expect("requests").is_empty());
    let (status, _) = f
        .request(
            &personal_write,
            reqwest::Method::DELETE,
            "/api/v1/users/me/webpush/subscription",
            Some(json!({ "endpoint": endpoint })),
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::NO_CONTENT);
    f.finish().await;
}

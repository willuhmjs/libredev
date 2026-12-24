//! Focused verified-email-change security tests. These are intentionally
//! write-only lane artifacts: run the focused cargo tests and PostgreSQL site
//! checks in the validation lane, not during implementation.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, StatusCode, header},
};
use chrono::{DateTime, Utc};
use libredev_config::{Deployment, SmtpConfig};
use libredev_crypto::ring::KeyRing;
use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    AppState, ServerOptions,
    authn::{
        AuthService,
        passwords::{Argon2Params, PasswordHasher},
        pg_store::PgAuthStore,
        store::{
            Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, UserRecord,
        },
        tokens::{self, TokenHasher},
    },
    router,
    shutdown::NoopRegistry,
};
use serde_json::{Value, json};
use sqlx::{PgPool, Row as _};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const PASSWORD: &str = "CorrectHorseBatteryStaple!";
const NEW_PASSWORD: &str = "AnotherHorseBatteryStaple!";

struct Ctx {
    _pg: TestPg,
    pool: PgPool,
    app: Router,
    auth: AuthService,
    store: Arc<PgAuthStore>,
    owner: UserRecord,
    owner_token: String,
}

impl Ctx {
    async fn start(tag: &str, smtp: Option<SocketAddr>) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip().await.expect("postgres container") else {
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = fresh.pool().await.expect("pool");
        migrate(
            &pool,
            &bundled_migrations().expect("bundled migrations"),
            MigrateDirection::Up,
        )
        .await
        .expect("apply migrations");

        let ring = Arc::new(KeyRing::new(1, [0x42; 32]));
        let store = Arc::new(PgAuthStore::new(pool.clone(), ring.clone()));
        let mut config = Deployment::default();
        if let Some(address) = smtp {
            config.smtp = Some(SmtpConfig {
                host: address.ip().to_string(),
                port: address.port(),
                from: Some("security@example.com".to_owned()),
                ..SmtpConfig::default()
            });
        }
        let auth = AuthService::with_hashers(
            store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            TokenHasher::with_ring(ring.as_ref().clone()),
        );
        let owner = store
            .create_first_owner(
                "owner@example.com",
                "owner",
                &auth.passwords().hash(PASSWORD).expect("owner hash"),
            )
            .await
            .expect("first owner");
        let owner_token = auth
            .issue_session(&owner, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("owner session")
            .token;
        let state = AppState::with_options(
            config,
            ServerOptions::default(),
            Some(pool.clone()),
            Arc::new(NoopRegistry),
        )
        .with_auth(auth.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                router::users_routes()
                    .merge(router::backfill_routes())
                    .merge(router::auth_routes(auth.clone()))
                    .layer(AddExtensionLayer::new(auth.clone()))
                    .with_state(state.clone()),
            )
            .with_state(state);
        Some(Self {
            _pg: pg,
            pool,
            app,
            auth,
            store,
            owner,
            owner_token,
        })
    }

    async fn req(
        &self,
        method: Method,
        uri: &str,
        body: Value,
        bearer: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = self
            .app
            .clone()
            .oneshot(
                builder
                    .body(Body::from(body.to_string()))
                    .expect("request"),
            )
            .await
            .expect("service call");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("response body");
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("JSON response")
        };
        (status, body)
    }

    async fn create_user(&self, username: &str, email: &str) -> (UserRecord, String) {
        let user = self
            .store
            .create_user(
                email,
                username,
                &self.auth.passwords().hash(PASSWORD).expect("password hash"),
                Role::Member,
            )
            .await
            .expect("create user");
        let session = self
            .auth
            .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("user session")
            .token;
        (user, session)
    }

    async fn create_pat(&self, user: &UserRecord, name: &str) -> String {
        let (id, secret, full) = tokens::mint("pat").expect("mint PAT");
        self.store
            .create_token(
                &id,
                NewToken {
                    user_id: user.id,
                    kind: TokenKind::Pat,
                    hashed_secret: self
                        .auth
                        .tokens()
                        .hash_secret(&secret)
                        .expect("PAT hash"),
                    scopes: vec!["libredev:all".to_owned()],
                    name: name.to_owned(),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: None,
                    auth_method: AuthMethod::Password,
                    amr: Amr::empty(),
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("create PAT");
        full
    }
}

async fn email(pool: &PgPool, user_id: Uuid) -> String {
    sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("email")
}

async fn revoked_credentials(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM api_keys WHERE user_id = $1 AND revoked_at IS NOT NULL",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("revoked credentials")
}

async fn challenge_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM email_change_challenges")
        .fetch_one(pool)
        .await
        .expect("challenge count")
}

async fn grant_delegated_user_update(pool: &PgPool, user_id: Uuid) {
    let role_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO roles (id, organization_id, name, display_name) VALUES ($1, NULL, 'delegated-user-admin', 'Delegated user admin')",
    )
    .bind(role_id)
    .execute(pool)
    .await
    .expect("role");
    sqlx::query(
        "INSERT INTO role_grants (role_id, level, effect, resource_type, action) VALUES ($1, 'site', 'allow', 'user', 'update')",
    )
    .bind(role_id)
    .execute(pool)
    .await
    .expect("grant");
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, NULL)",
    )
    .bind(role_id)
    .bind(user_id)
    .execute(pool)
    .await
    .expect("assignment");
    libredev_server::authorization::invalidate_role_cache();
}

async fn seed_otp(pool: &PgPool, auth: &AuthService, user_id: Uuid, code: &str) {
    let hashed = auth.passwords().hash(code).expect("OTP hash");
    sqlx::query(
        "INSERT INTO one_time_keys (hashed_secret, reason, expires_at, user_id) \
         VALUES ($1, 'password_reset', now() + interval '20 minutes', $2)",
    )
    .bind(hashed)
    .bind(user_id)
    .execute(pool)
    .await
    .expect("seed OTP");
}

struct SmtpCapture {
    address: SocketAddr,
    messages: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl SmtpCapture {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("SMTP listener");
        let address = listener.local_addr().expect("SMTP address");
        let messages = Arc::new(Mutex::new(Vec::new()));
        let task_messages = Arc::clone(&messages);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                serve_smtp(stream, Arc::clone(&task_messages)).await;
            }
        });
        Self {
            address,
            messages,
            task,
        }
    }

    fn messages(&self) -> Vec<String> {
        self.messages.lock().expect("messages").clone()
    }
}

impl Drop for SmtpCapture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve_smtp(stream: TcpStream, messages: Arc<Mutex<Vec<String>>>) {
    let mut stream = stream;
    if stream.write_all(b"220 localhost ESMTP\r\n").await.is_err() {
        return;
    }
    let mut reader = BufReader::new(stream);
    let mut body = String::new();
    let mut reading_data = false;
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if reading_data {
            if line == ".\r\n" || line == ".\n" {
                messages.lock().expect("messages").push(body);
                body.clear();
                reading_data = false;
                if reader.get_mut().write_all(b"250 queued\r\n").await.is_err() {
                    return;
                }
            } else {
                body.push_str(&line);
            }
            continue;
        }
        let command = line.trim().to_ascii_uppercase();
        if command == "QUIT" {
            let _ = reader.get_mut().write_all(b"221 bye\r\n").await;
            return;
        }
        let response = if command == "DATA" {
            reading_data = true;
            "354 send data\r\n"
        } else {
            "250 ok\r\n"
        };
        if reader.get_mut().write_all(response.as_bytes()).await.is_err() {
            return;
        }
    }
}

fn challenge_from_message(message: &str) -> String {
    message
        .lines()
        .find_map(|line| line.trim().strip_prefix("Challenge: "))
        .expect("challenge in captured message")
        .to_owned()
}

#[tokio::test]
async fn profile_email_refusal_and_unconfigured_delivery_are_honest() {
    let Some(ctx) = Ctx::start("email_refusal", None).await else {
        return;
    };
    let before = email(&ctx.pool, ctx.owner.id).await;
    let (status, body) = ctx
        .req(
            Method::PATCH,
            "/api/v1/users/me",
            json!({"name": "Changed", "email": "attacker@example.com"}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["validations"][0]["field"], "email");
    assert_eq!(email(&ctx.pool, ctx.owner.id).await, before);

    let (status, _) = ctx
        .req(
            Method::PATCH,
            "/api/v1/users/owner",
            json!({"email": "attacker@example.com"}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = ctx
        .req(
            Method::PATCH,
            "/api/v1/users/me",
            json!({"email": null}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "explicit null: {body}");

    let (status, body) = ctx
        .req(
            Method::PUT,
            "/api/v1/users/me/email-change",
            json!({"email": "new@example.com"}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "body: {body}");
    assert_eq!(email(&ctx.pool, ctx.owner.id).await, before);
    assert_eq!(challenge_count(&ctx.pool).await, 0);
}

#[tokio::test]
async fn owner_change_revokes_credentials_and_recovery_uses_only_new_email() {
    let capture = SmtpCapture::start().await;
    let Some(ctx) = Ctx::start("email_owner", Some(capture.address)).await else {
        return;
    };
    let (target, target_session) = ctx.create_user("target", "target@example.com").await;
    let target_pat = ctx.create_pat(&target, "target-pat").await;
    seed_otp(&ctx.pool, &ctx.auth, target.id, "123456").await;

    let (status, started) = ctx
        .req(
            Method::PUT,
            &format!("/api/v1/users/{}/email-change", target.id),
            json!({"email": "  New.Address@Example.COM "}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "body: {started}");
    let challenge_id: Uuid = started["challenge_id"]
        .as_str()
        .expect("challenge id")
        .parse()
        .expect("challenge uuid");
    let messages = capture.messages();
    let secret = challenge_from_message(messages.last().expect("captured email"));
    assert!(!started.to_string().contains(secret.as_str()));
    let stored_hash: String = sqlx::query_scalar(
        "SELECT hashed_challenge FROM email_change_challenges WHERE id = $1",
    )
    .bind(challenge_id)
    .fetch_one(&ctx.pool)
    .await
    .expect("stored hash");
    assert_ne!(stored_hash, secret);
    assert!(!stored_hash.contains(secret.as_str()));
    let normalized: String = sqlx::query_scalar(
        "SELECT new_email FROM email_change_challenges WHERE id = $1",
    )
    .bind(challenge_id)
    .fetch_one(&ctx.pool)
    .await
    .expect("normalized address");
    assert_eq!(normalized, "new.address@example.com");

    let (status, _) = ctx
        .req(
            Method::POST,
            &format!("/api/v1/users/{}/email-change", target.id),
            json!({"challenge_id": challenge_id, "challenge": &secret}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(email(&ctx.pool, target.id).await, "new.address@example.com");
    assert_eq!(revoked_credentials(&ctx.pool, target.id).await, 2);
    let (status, _) = ctx
        .req(
            Method::GET,
            "/api/v1/users/me",
            Value::Null,
            Some(&target_session),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = ctx
        .req(
            Method::GET,
            "/api/v1/users/me",
            Value::Null,
            Some(&target_pat),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = ctx
        .req(
            Method::POST,
            &format!("/api/v1/users/{}/email-change", target.id),
            json!({"challenge_id": challenge_id, "challenge": &secret}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "replay must fail");

    let (status, _) = ctx
        .req(
            Method::POST,
            "/api/v1/auth/otp/change-password",
            json!({"email": "target@example.com", "otp": "123456", "password": NEW_PASSWORD}),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "old recovery address");

    seed_otp(&ctx.pool, &ctx.auth, target.id, "654321").await;
    let (status, _) = ctx
        .req(
            Method::POST,
            "/api/v1/auth/otp/change-password",
            json!({"email": "new.address@example.com", "otp": "654321", "password": NEW_PASSWORD}),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "new recovery address");
    let (status, _) = ctx
        .req(
            Method::POST,
            "/api/v1/auth/session",
            json!({"email": "new.address@example.com", "password": NEW_PASSWORD}),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "login after recovery");

    // The existing owner break-glass password reset remains available and
    // revokes the target's credentials without involving email verification.
    let (status, _) = ctx
        .req(
            Method::PUT,
            &format!("/api/v1/users/{}/password", target.id),
            json!({"password": PASSWORD}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "break-glass reset");
}

#[tokio::test]
async fn delegated_admin_and_stale_step_up_are_denied() {
    let Some(ctx) = Ctx::start("email_delegated", None).await else {
        return;
    };
    let (target, target_session) = ctx.create_user("target", "target@example.com").await;
    let (delegated, delegated_session) = ctx
        .create_user("delegated", "delegated@example.com")
        .await;
    grant_delegated_user_update(&ctx.pool, delegated.id).await;
    let (status, body) = ctx
        .req(
            Method::PUT,
            &format!("/api/v1/users/{}/email-change", target.id),
            json!({"email": "redirect@example.com"}),
            Some(&delegated_session),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "body: {body}");
    assert_eq!(email(&ctx.pool, target.id).await, "target@example.com");
    assert_eq!(challenge_count(&ctx.pool).await, 0);

    sqlx::query("UPDATE api_keys SET created_at = now() - interval '11 minutes' WHERE user_id = $1")
        .bind(target.id)
        .execute(&ctx.pool)
        .await
        .expect("age session");
    let (status, body) = ctx
        .req(
            Method::PUT,
            "/api/v1/users/me/email-change",
            json!({"email": "new@example.com"}),
            Some(&target_session),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "body: {body}");
    assert_eq!(body["challenge"]["reason"], "email_change");
    assert_eq!(challenge_count(&ctx.pool).await, 0);
}

#[tokio::test]
async fn challenge_expiry_replay_resend_and_uniqueness_are_enforced() {
    let capture = SmtpCapture::start().await;
    let Some(ctx) = Ctx::start("email_challenges", Some(capture.address)).await else {
        return;
    };
    let (target, _) = ctx.create_user("target", "target@example.com").await;
    ctx.create_user("taken", "taken@example.com").await;
    let (status, _) = ctx
        .req(
            Method::PUT,
            &format!("/api/v1/users/{}/email-change", target.id),
            json!({"email": "taken@example.com"}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, started) = ctx
        .req(
            Method::PUT,
            &format!("/api/v1/users/{}/email-change", target.id),
            json!({"email": "new@example.com"}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let challenge_id: Uuid = started["challenge_id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("uuid");
    let first = challenge_from_message(capture.messages().last().expect("first email"));
    let (status, _) = ctx
        .req(
            Method::POST,
            &format!("/api/v1/users/{}/email-change/resend", target.id),
            json!({"challenge_id": challenge_id}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "resend interval");

    sqlx::query("UPDATE email_change_challenges SET last_sent_at = now() - interval '2 minutes' WHERE id = $1")
        .bind(challenge_id)
        .execute(&ctx.pool)
        .await
        .expect("age resend");
    let (status, _) = ctx
        .req(
            Method::POST,
            &format!("/api/v1/users/{}/email-change/resend", target.id),
            json!({"challenge_id": challenge_id}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let second = challenge_from_message(capture.messages().last().expect("second email"));
    assert_ne!(first, second);
    let (status, _) = ctx
        .req(
            Method::POST,
            &format!("/api/v1/users/{}/email-change", target.id),
            json!({"challenge_id": challenge_id, "challenge": first}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "old challenge after resend");

    sqlx::query("UPDATE email_change_challenges SET created_at = now() - interval '1 hour', expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(challenge_id)
        .execute(&ctx.pool)
        .await
        .expect("expire challenge");
    let (status, _) = ctx
        .req(
            Method::POST,
            &format!("/api/v1/users/{}/email-change", target.id),
            json!({"challenge_id": challenge_id, "challenge": second}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "expired challenge");
    assert_eq!(email(&ctx.pool, target.id).await, "target@example.com");
}

#[tokio::test]
async fn resend_limit_is_bounded() {
    let capture = SmtpCapture::start().await;
    let Some(ctx) = Ctx::start("email_resend_limit", Some(capture.address)).await else {
        return;
    };
    let (target, _) = ctx.create_user("target", "target@example.com").await;
    let (status, started) = ctx
        .req(
            Method::PUT,
            &format!("/api/v1/users/{}/email-change", target.id),
            json!({"email": "new@example.com"}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let challenge_id: Uuid = started["challenge_id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("uuid");
    for _ in 0..2 {
        sqlx::query("UPDATE email_change_challenges SET last_sent_at = now() - interval '2 minutes' WHERE id = $1")
            .bind(challenge_id)
            .execute(&ctx.pool)
            .await
            .expect("age resend");
        let (status, _) = ctx
            .req(
                Method::POST,
                &format!("/api/v1/users/{}/email-change/resend", target.id),
                json!({"challenge_id": challenge_id}),
                Some(&ctx.owner_token),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED);
    }
    sqlx::query("UPDATE email_change_challenges SET last_sent_at = now() - interval '2 minutes' WHERE id = $1")
        .bind(challenge_id)
        .execute(&ctx.pool)
        .await
        .expect("age final resend");
    let (status, _) = ctx
        .req(
            Method::POST,
            &format!("/api/v1/users/{}/email-change/resend", target.id),
            json!({"challenge_id": challenge_id}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn audit_failure_rolls_back_email_revocation_and_outbox() {
    let capture = SmtpCapture::start().await;
    let Some(ctx) = Ctx::start("email_atomic", Some(capture.address)).await else {
        return;
    };
    let (target, _) = ctx.create_user("target", "target@example.com").await;
    ctx.create_pat(&target, "target-pat").await;
    let (status, started) = ctx
        .req(
            Method::PUT,
            &format!("/api/v1/users/{}/email-change", target.id),
            json!({"email": "new@example.com"}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let challenge_id: Uuid = started["challenge_id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("uuid");
    let secret = challenge_from_message(capture.messages().last().expect("email"));
    let audit_before: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs")
        .fetch_one(&ctx.pool)
        .await
        .expect("audit count");
    let outbox_before: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_export_outbox")
        .fetch_one(&ctx.pool)
        .await
        .expect("outbox count");
    sqlx::query(
        "CREATE FUNCTION fail_email_change_audit() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'forced audit failure'; END; $$",
    )
    .execute(&ctx.pool)
    .await
    .expect("failure function");
    sqlx::query(
        "CREATE TRIGGER fail_email_change_audit BEFORE INSERT ON audit_logs \
         FOR EACH ROW EXECUTE FUNCTION fail_email_change_audit()",
    )
    .execute(&ctx.pool)
    .await
    .expect("failure trigger");

    let (status, _) = ctx
        .req(
            Method::POST,
            &format!("/api/v1/users/{}/email-change", target.id),
            json!({"challenge_id": challenge_id, "challenge": &secret}),
            Some(&ctx.owner_token),
        )
        .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(email(&ctx.pool, target.id).await, "target@example.com");
    assert_eq!(revoked_credentials(&ctx.pool, target.id).await, 0);
    let used: Option<DateTime<Utc>> = sqlx::query_scalar("SELECT used_at FROM email_change_challenges WHERE id = $1")
        .bind(challenge_id)
        .fetch_one(&ctx.pool)
        .await
        .expect("challenge state");
    assert!(used.is_none());
    let audit_after: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs")
        .fetch_one(&ctx.pool)
        .await
        .expect("audit count");
    let outbox_after: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_export_outbox")
        .fetch_one(&ctx.pool)
        .await
        .expect("outbox count");
    assert_eq!(audit_after, audit_before);
    assert_eq!(outbox_after, outbox_before);
}

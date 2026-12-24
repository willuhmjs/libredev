//! PostgreSQL integration coverage for self-hosted workspace proxies:
//! `GET|POST /workspaceproxies`, `GET|PATCH|DELETE /workspaceproxies/{id|name}`,
//! and the `POST /workspaceproxies/me/{register,heartbeat,deregister}`
//! plane.
//!
//! Pins the security-relevant contract end to end: the one-time `ldv_px_`
//! secret (hashed-only at rest, never re-displayed, dead on revocation),
//! structural credential scoping (the credential serves its own
//! registration plane and nothing else; session tokens never serve the
//! plane), registration-driven region selection with read-time TTL
//! failover in the composed relay map and `/regions`, the site-scoped RBAC
//! funnel (organization grants cannot claim a site resource), transactional
//! audit with the public id segment named and the secret absent, and the
//! reviewed PATCH (changed-fields-only diffs, explicit rotation whose old
//! credential dies at the same commit, and conflicts that roll the whole
//! transaction — credential swap included — back without an audit trail).

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use axum::routing::get;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::audit::{AuditRecorder, SqlAuditStore};
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::tokens::TokenHasher;
use libredev_server::authn::{AuthContext, AuthService, InMemoryAuthStore};
use libredev_server::{AppState, authn, meta, workspace_proxy};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row as _};
use tower::ServiceExt as _;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

/// The exact wire fields a proxy row may ever carry. A token, a hash, or
/// a `token_id` appearing here is a leak by definition, so the shape is
/// pinned closed rather than spot-checked.
const PROXY_FIELDS: [&str; 16] = [
    "created_at",
    "deregistered_at",
    "display_name",
    "endpoint_host",
    "heartbeat_ttl_seconds",
    "icon",
    "id",
    "last_heartbeat_at",
    "name",
    "region_id",
    "registered_at",
    "status",
    "stun_port",
    "version",
    "wildcard_hostname",
    "wss_path",
];

#[derive(Clone)]
struct Actor {
    id: Uuid,
    token: String,
}

struct Fixture {
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    app: Router,
    state: AppState,
    hasher: TokenHasher,
    organization_id: Uuid,
    other_organization_id: Uuid,
    owner: Actor,
    peer: Actor,
    outsider: Actor,
}

async fn seed_actor(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &authn::AuthService,
    pool: &PgPool,
    name: &str,
    organizations: &[Uuid],
    role: Role,
) -> Actor {
    let user = auth_store
        .create_user(&format!("{name}@example.com"), name, "seeded", role)
        .await
        .expect("user");
    for organization_id in organizations {
        sqlx::query("INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2)")
            .bind(organization_id)
            .bind(user.id)
            .execute(pool)
            .await
            .expect("membership");
    }
    let token = auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("session")
        .token;
    Actor { id: user.id, token }
}

/// A session-authenticated probe: proves a proxy credential cannot open
/// any session surface (the plane is not the API).
async fn session_probe(auth: AuthContext) -> axum::Json<Value> {
    json!({ "user": auth.user.id.to_string() }).into()
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip().await.expect("classify postgres") else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh db");
        let pool = PgPoolOptions::new()
            .max_connections(12)
            .connect(&fresh.url)
            .await
            .expect("connect");
        let migrations = bundled_migrations().expect("migrations");
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");

        let organization_id = Uuid::now_v7();
        let other_organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'primary'), ($2, 'other')")
            .bind(organization_id)
            .bind(other_organization_id)
            .execute(&pool)
            .await
            .expect("organizations");

        let config = libredev_config::Deployment::default();
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let hasher = TokenHasher::test_default();
        let auth = AuthService::with_hashers(
            auth_store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            hasher.clone(),
        );
        let owner = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "owner",
            &[organization_id],
            Role::Owner,
        )
        .await;
        let peer = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "peer",
            &[organization_id],
            Role::Member,
        )
        .await;
        let outsider = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "outsider",
            &[other_organization_id],
            Role::Member,
        )
        .await;

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        // The create handler hashes the minted secret with the state's
        // ring and the plane verifies against it: one ring, shared.
        state.auth = auth.clone();
        state = state.with_audit(Arc::new(
            AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone()))).without_exporters(),
        ));
        let app = Router::new()
            .nest(
                "/api/v1",
                workspace_proxy::routes()
                    .merge(meta::routes())
                    .route("/__session_probe", get(session_probe))
                    .layer(AddExtensionLayer::new(auth)),
            )
            .with_state(state.clone());
        Some(Self {
            _pg: pg,
            fresh,
            pool,
            app,
            state,
            hasher,
            organization_id,
            other_organization_id,
            owner,
            peer,
            outsider,
        })
    }

    async fn finish(self) {
        let Self { fresh, pool, .. } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop db");
    }

    async fn send(&self, actor: &Actor, method: &str, path: &str) -> (StatusCode, Value) {
        self.send_body(actor, method, path, None).await
    }

    async fn send_body(
        &self,
        actor: &Actor,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.send_raw(&actor.token.clone(), method, path, body)
            .await
    }

    async fn send_raw(
        &self,
        token: &str,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {token}"));
        if method != "GET" {
            builder = builder.header("content-type", "application/json");
        }
        let body = body
            .map(|value| Body::from(value.to_string()))
            .unwrap_or_default();
        let response = self
            .app
            .clone()
            .oneshot(builder.body(body).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body")
            .to_vec();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        (status, value)
    }

    async fn create(&self, actor: &Actor, body: Value) -> (StatusCode, Value) {
        self.send_body(actor, "POST", "/api/v1/workspaceproxies", Some(body))
            .await
    }

    /// Mint + register one live proxy, returning its row and token.
    async fn registered(&self, name: &str, host: &str) -> (Value, String) {
        let (status, created) = self
            .create(
                &self.owner,
                json!({ "name": name, "wildcard_hostname": format!("*.{name}.apps.example") }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "create {name}: {created}");
        let token = created["token"].as_str().expect("token").to_owned();
        let (status, response) = self
            .send_raw(
                &token,
                "POST",
                "/api/v1/workspaceproxies/me/register",
                Some(json!({ "endpoint_host": host })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "register {name}: {response}");
        (created["proxy"].clone(), token)
    }

    /// Grant one actor a role at `level` over `resource_type` (site rows
    /// carry a NULL organization).
    async fn grant(&self, actor: &Actor, level: &str, resource_type: &str, actions: &[&str]) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, NULL, $2)")
            .bind(role_id)
            .bind(format!("proxy-admin-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("role");
        for action in actions {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
                 VALUES ($1, $2, 'allow', $3, $4)",
            )
            .bind(role_id)
            .bind(level)
            .bind(resource_type)
            .bind(action)
            .execute(&self.pool)
            .await
            .expect("grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(actor.id)
        // Site-scope assignments carry the zero-UUID sentinel (the
        // column is NOT NULL; the evaluator ignores it for site roles).
        .bind(if level == "org" {
            self.organization_id
        } else {
            Uuid::nil()
        })
        .execute(&self.pool)
        .await
        .expect("assignment");
        libredev_server::authorization::invalidate_role_cache();
    }

    async fn proxy_row(&self, id: Uuid) -> (Option<String>, Vec<u8>) {
        let row =
            sqlx::query("SELECT token_id, hashed_secret FROM workspace_proxies WHERE id = $1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .expect("row");
        match row {
            Some(row) => (
                Some(row.try_get::<String, _>("token_id").expect("token_id")),
                row.try_get::<Vec<u8>, _>("hashed_secret").expect("hashed"),
            ),
            None => (None, Vec::new()),
        }
    }

    async fn audit_rows(&self, action: &str) -> Vec<Value> {
        let rows = sqlx::query(
            "SELECT diff FROM audit_logs WHERE resource_type = 'workspace_proxy' \
             AND action = $1 ORDER BY created_at",
        )
        .bind(action)
        .fetch_all(&self.pool)
        .await
        .expect("audit rows");
        rows.iter()
            .map(|row| row.try_get::<Value, _>("diff").unwrap_or(Value::Null))
            .collect()
    }
}

fn split_token(token: &str) -> (String, String) {
    let rest = token.strip_prefix("ldv_px_").expect("prefix");
    let (id, secret) = rest.split_once('_').expect("layout");
    (id.to_owned(), secret.to_owned())
}

#[tokio::test]
async fn create_mints_a_scoped_credential_and_the_plane_drives_it() {
    let Some(fixture) = Fixture::start("workspace_proxy_credential").await else {
        return;
    };

    // Create: one-time token, closed row shape, auto region from 2.
    let (status, created) = fixture
        .create(
            &fixture.owner,
            json!({ "name": "eu-west", "display_name": "Frankfurt", "heartbeat_ttl_seconds": 60 }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(
        created
            .as_object()
            .expect("object")
            .keys()
            .collect::<Vec<_>>(),
        vec!["proxy", "token"],
        "only the proxy row and the one-time token are ever returned"
    );
    let token = created["token"].as_str().expect("token").to_owned();
    assert!(token.starts_with("ldv_px_"), "canonical prefix: {token}");
    let proxy = &created["proxy"];
    assert_eq!(proxy["status"], json!("offline"));
    assert_eq!(
        proxy["region_id"],
        json!(2),
        "regions start after the embedded id 1"
    );
    let fields: Vec<_> = proxy.as_object().expect("row").keys().collect();
    let mut expected: Vec<&str> = PROXY_FIELDS.to_vec();
    expected.sort_unstable();
    let mut sorted = fields.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, expected, "row shape pinned closed");
    let proxy_id: Uuid = proxy["id"].as_str().expect("id").parse().expect("uuid");

    // At rest: the public id selects the row, the secret exists only as
    // the deployment HMAC, and the create token carries exactly it.
    let (id, secret) = split_token(&token);
    let (stored_id, stored_hash) = fixture.proxy_row(proxy_id).await;
    assert_eq!(stored_id.as_deref(), Some(id.as_str()));
    assert!(fixture.hasher.verify_bytes(&secret, &stored_hash));
    assert!(
        !String::from_utf8_lossy(&stored_hash).contains(&secret),
        "the plaintext secret must never reach storage"
    );

    // The management surfaces never re-display the secret (nor the public
    // id segment): replaying the mint is impossible by construction.
    let (status, list) = fixture
        .send(&fixture.owner, "GET", "/api/v1/workspaceproxies")
        .await;
    assert_eq!(status, StatusCode::OK);
    let body = list.to_string();
    assert!(
        !body.contains(&token) && !body.contains(&id),
        "list leaked: {body}"
    );
    let listed = list["proxies"].as_array().expect("proxies");
    assert_eq!(listed.len(), 1);
    let listed_fields: Vec<_> = listed[0]
        .as_object()
        .expect("row")
        .keys()
        .map(String::as_str)
        .collect();
    let mut listed_sorted = listed_fields.clone();
    listed_sorted.sort_unstable();
    assert_eq!(listed_sorted, expected);
    let (status, detail) = fixture
        .send(&fixture.owner, "GET", "/api/v1/workspaceproxies/EU-WEST")
        .await;
    assert_eq!(status, StatusCode::OK, "case-insensitive name selector");
    assert_eq!(detail["id"], proxy["id"]);

    // Registration binds the facts and takes the region live.
    let (status, response) = fixture
        .send_raw(
            &token,
            "POST",
            "/api/v1/workspaceproxies/me/register",
            Some(json!({
                "name": "eu-west",
                "endpoint_host": "relay.example.com",
                "wss_path": "/relay/ws",
                "stun_port": 3478,
                "version": "v0.1.0",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response, json!({ "heartbeat_ttl_seconds": 60 }));
    let (status, detail) = fixture
        .send(
            &fixture.owner,
            "GET",
            &format!("/api/v1/workspaceproxies/{proxy_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["status"], json!("connected"));
    assert_eq!(detail["endpoint_host"], json!("relay.example.com"));
    assert_eq!(detail["wss_path"], json!("/relay/ws"));
    assert_eq!(detail["stun_port"], json!(3478));
    assert_eq!(detail["version"], json!("v0.1.0"));
    assert!(detail["registered_at"].is_string());

    // Identity assertions are guards, not mutations: they must agree.
    let (status, response) = fixture
        .send_raw(
            &token,
            "POST",
            "/api/v1/workspaceproxies/me/register",
            Some(json!({ "name": "us-east", "endpoint_host": "relay.example.com" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "foreign name: {response}");
    let (status, response) = fixture
        .send_raw(
            &token,
            "POST",
            "/api/v1/workspaceproxies/me/register",
            Some(json!({ "region_id": 9, "endpoint_host": "relay.example.com" })),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "foreign region: {response}"
    );

    // Heartbeat keeps the row fresh and answers honestly.
    let (status, response) = fixture
        .send_raw(
            &token,
            "POST",
            "/api/v1/workspaceproxies/me/heartbeat",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        response,
        json!({ "heartbeat_ttl_seconds": 60, "deregistered": false })
    );

    // Deregistration withholds the region; heartbeats report the truth
    // without extending a withheld row's freshness.
    let (status, response) = fixture
        .send_raw(
            &token,
            "POST",
            "/api/v1/workspaceproxies/me/deregister",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response, json!({ "deregistered": true }));
    let stale = sqlx::query(
        "SELECT EXTRACT(EPOCH FROM now() - last_heartbeat_at)::bigint \
         FROM workspace_proxies WHERE id = $1",
    )
    .bind(proxy_id)
    .fetch_one(&fixture.pool)
    .await
    .expect("stale")
    .try_get::<i64, _>(0)
    .expect("stale i64");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let (status, response) = fixture
        .send_raw(
            &token,
            "POST",
            "/api/v1/workspaceproxies/me/heartbeat",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(response["deregistered"], json!(true));
    let after = sqlx::query(
        "SELECT EXTRACT(EPOCH FROM now() - last_heartbeat_at)::bigint \
         FROM workspace_proxies WHERE id = $1",
    )
    .bind(proxy_id)
    .fetch_one(&fixture.pool)
    .await
    .expect("after")
    .try_get::<i64, _>(0)
    .expect("after i64");
    assert!(after >= stale, "a withheld proxy must not gain freshness");
    let (status, detail) = fixture
        .send(
            &fixture.owner,
            "GET",
            &format!("/api/v1/workspaceproxies/{proxy_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["status"], json!("deregistered"));

    // Re-registration revives the same identity (graceful stop/start).
    let (status, response) = fixture
        .send_raw(
            &token,
            "POST",
            "/api/v1/workspaceproxies/me/register",
            Some(json!({ "endpoint_host": "relay2.example.com" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let (_, detail) = fixture
        .send(
            &fixture.owner,
            "GET",
            &format!("/api/v1/workspaceproxies/{proxy_id}"),
        )
        .await;
    assert_eq!(detail["status"], json!("connected"));
    assert_eq!(detail["endpoint_host"], json!("relay2.example.com"));
    assert!(detail["deregistered_at"].is_null());

    // Authentication is uniform-401 and all-or-nothing: wrong secret,
    // unknown id, malformed shapes, absent header, and a session token
    // presented to the plane are indistinguishable.
    let wrong_secret = format!(
        "ldv_px_{id}_{}",
        if secret.starts_with('a') {
            format!("b{}", &secret[1..])
        } else {
            format!("a{}", &secret[1..])
        }
    );
    let unknown = format!(
        "ldv_px_{}_{secret}",
        if id.starts_with('z') {
            "y".to_owned() + &id[1..]
        } else {
            "z".to_owned() + &id[1..]
        }
    );
    for bad in [
        wrong_secret.clone(),
        unknown.clone(),
        "ldv_px_short_x".to_owned(),
        "ldv_px_aaaaaaaaaaaa_short".to_owned(),
        "not-a-token".to_owned(),
        fixture.owner.token.clone(),
    ] {
        let (status, _) = fixture
            .send_raw(
                &bad,
                "POST",
                "/api/v1/workspaceproxies/me/register",
                Some(json!({
                    "endpoint_host": "evil.example.com",
                })),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "credential {bad:?}");
        assert!(
            !body_of(&fixture, proxy_id).await.contains("evil"),
            "a rejected credential must not have written"
        );
    }

    // Structural scoping: the same credential opens nothing else.
    let (status, _) = fixture
        .send_raw(&token, "GET", "/api/v1/__session_probe", None)
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "proxy token on a session route"
    );
    let (status, _) = fixture
        .send_raw(&token, "GET", "/api/v1/workspaceproxies", None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "proxy token on the API");

    // A heartbeat before registration is a usage error, not a shortcut.
    let (status, second) = fixture
        .create(&fixture.owner, json!({ "name": "never-registered" }))
        .await;
    assert_eq!(status, StatusCode::OK);
    let second_token = second["token"].as_str().expect("token").to_owned();
    let (status, _) = fixture
        .send_raw(
            &second_token,
            "POST",
            "/api/v1/workspaceproxies/me/heartbeat",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Revocation is deletion: the row goes and every surface for its
    // credential answers the uniform 401 immediately.
    let (status, _) = fixture
        .send(
            &fixture.owner,
            "DELETE",
            &format!("/api/v1/workspaceproxies/{proxy_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = fixture
        .send_raw(
            &token,
            "POST",
            "/api/v1/workspaceproxies/me/heartbeat",
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "revoked credential must die"
    );
    let (status, _) = fixture
        .send_raw(
            &token,
            "POST",
            "/api/v1/workspaceproxies/me/register",
            Some(json!({ "endpoint_host": "relay.example.com" })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = fixture
        .send(
            &fixture.owner,
            "GET",
            &format!("/api/v1/workspaceproxies/{proxy_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Audit: create/delete name the public id segment, never the secret;
    // the register transition and the deregistration are each recorded.
    // The diff is a field→change map: `new` on create, `old` on delete,
    // `secret: true` on the hashed bytes.
    let creates = fixture.audit_rows("create").await;
    assert_eq!(creates.len(), 2, "one trail row per minted proxy");
    let create = &creates[0];
    assert_eq!(create["name"]["new"], json!("eu-west"));
    assert_eq!(create["region_id"]["new"], json!(2));
    assert_eq!(create["public_id"]["new"], json!(id));
    assert_eq!(create["hashed_secret"]["secret"], json!(true));
    assert_eq!(
        create["public_id"]["secret"],
        json!(false),
        "the id segment is not a secret"
    );
    assert!(
        create["hashed_secret"].get("new").is_none(),
        "hashed bytes never appear"
    );
    let deletes = fixture.audit_rows("delete").await;
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0]["name"]["old"], json!("eu-west"));
    assert_eq!(deletes[0]["public_id"]["old"], json!(id));
    assert_eq!(
        deletes[0]["endpoint_host"]["old"],
        json!("relay2.example.com")
    );
    assert_eq!(deletes[0]["hashed_secret"]["secret"], json!(true));
    let serialized = format!("{creates:?}{deletes:?}");
    assert!(
        !serialized.contains(&secret),
        "secret reached the audit trail"
    );
    let writes = fixture.audit_rows("write").await;
    assert_eq!(writes.len(), 1, "one deregistration transition recorded");
    assert_eq!(writes[0]["deregistered"]["new"], json!(true));
    let registers = fixture.audit_rows("register").await;
    assert_eq!(
        registers.len(),
        2,
        "the first registration and the revival are transitions"
    );
    assert_eq!(registers[0]["registered"]["new"], json!(true));
    assert_eq!(
        registers[0]["endpoint_host"]["new"],
        json!("relay.example.com")
    );

    fixture.finish().await;
}

async fn body_of(fixture: &Fixture, id: Uuid) -> String {
    let (_, detail) = fixture
        .send(
            &fixture.owner,
            "GET",
            &format!("/api/v1/workspaceproxies/{id}"),
        )
        .await;
    detail.to_string()
}

#[tokio::test]
async fn region_selection_and_failover_follow_the_heartbeat() {
    let Some(fixture) = Fixture::start("workspace_proxy_regions").await else {
        return;
    };

    let (alpha, _) = fixture.registered("alpha", "relay-a.example.com").await;
    let (beta, beta_token) = fixture.registered("beta", "relay-b.example.com").await;
    assert_eq!(alpha["region_id"], json!(2));
    assert_eq!(beta["region_id"], json!(3), "auto-assignment is unique");

    // The composed relay map carries both proxy regions as standalone,
    // WebSocket-only regions on top of the embedded primary (region 1).
    let map = workspace_proxy::store::compose_relay_map(&fixture.state);
    let ids: Vec<i32> = map.regions.iter().map(|r| r.region_id).collect();
    assert_eq!(
        ids,
        vec![1, 2, 3],
        "the embedded region stays, proxies compose in"
    );
    let region = map
        .regions
        .iter()
        .find(|r| r.region_id == 2)
        .expect("alpha region");
    assert!(!region.embedded);
    assert_eq!(region.nodes[0].host, "relay-a.example.com");
    assert_eq!(region.nodes[0].tcp_port, 0, "v1 is WebSocket-only");
    assert_eq!(
        region.home_params.as_ref().expect("home").preferred_relay,
        2
    );

    // `/regions` renders them for the browser next to the embedded
    // primary, with the proxy's wildcard host, honest `unknown` health,
    // and no embedded-app URL bleed.
    let (status, regions) = fixture.send(&fixture.owner, "GET", "/api/v1/regions").await;
    assert_eq!(status, StatusCode::OK, "{regions}");
    let rows = regions["regions"].as_array().expect("regions");
    assert_eq!(rows.len(), 3, "embedded plus both proxies");
    assert_eq!(rows[1]["id"], json!("2"));
    assert_eq!(rows[1]["wildcard_hostname"], json!("*.alpha.apps.example"));
    assert_eq!(rows[1]["healthy"], json!(false));

    // Region pinning is deployment-unique; names are case-insensitively
    // unique; region ids below 2 are refused before touching the store.
    let (status, _) = fixture
        .create(&fixture.owner, json!({ "name": "gamma", "region_id": 3 }))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "duplicate region id");
    let (status, _) = fixture
        .create(&fixture.owner, json!({ "name": "ALPHA" }))
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "duplicate name (case-insensitive)"
    );
    let (status, _) = fixture
        .create(&fixture.owner, json!({ "name": "delta", "region_id": 1 }))
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "region 1 is the embedded id"
    );
    let (status, _) = fixture
        .create(&fixture.owner, json!({ "name": "bad name" }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // A rolled-back 409 leaves no audit trail row either.
    assert!(
        fixture.audit_rows("create").await.len() == 2,
        "409 must not audit"
    );

    // Failover is read-time: a lapsed TTL drops the region from every
    // surface without any write beyond the missed heartbeat itself.
    sqlx::query(
        "UPDATE workspace_proxies SET last_heartbeat_at = now() - interval '999 seconds' \
         WHERE name = 'alpha'",
    )
    .execute(&fixture.pool)
    .await
    .expect("age alpha");
    workspace_proxy::refresh_regions(&fixture.state).await;
    let map = workspace_proxy::store::compose_relay_map(&fixture.state);
    let ids: Vec<i32> = map
        .regions
        .iter()
        .filter(|r| !r.embedded)
        .map(|r| r.region_id)
        .collect();
    assert_eq!(ids, vec![3], "the lapsed region fails over");
    let (_, regions) = fixture.send(&fixture.owner, "GET", "/api/v1/regions").await;
    let rows = regions["regions"].as_array().expect("regions");
    assert_eq!(rows.len(), 2, "embedded plus the surviving beta");
    assert_eq!(rows[1]["id"], json!("3"));
    // The stale proxy still appears in the inventory, marked unhealthy.
    let (_, detail) = fixture
        .send(
            &fixture.owner,
            "GET",
            &format!(
                "/api/v1/workspaceproxies/{}",
                alpha["id"].as_str().expect("id")
            ),
        )
        .await;
    assert_eq!(detail["status"], json!("unhealthy"));

    // Deletion is the other failover, so prove that path explicitly
    // (alpha stays lapsed; only beta can act, and its revocation must
    // drop its region from every surface).
    let (status, _) = fixture
        .send(
            &fixture.owner,
            "DELETE",
            &format!(
                "/api/v1/workspaceproxies/{}",
                beta["id"].as_str().expect("id")
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let map = workspace_proxy::store::compose_relay_map(&fixture.state);
    let ids: Vec<i32> = map
        .regions
        .iter()
        .filter(|r| !r.embedded)
        .map(|r| r.region_id)
        .collect();
    assert!(
        ids.is_empty(),
        "the live region dropped with deletion; the lapsed one was already out"
    );
    // And beta's dead credential cannot resurrect it from the plane.
    let (status, _) = fixture
        .send_raw(
            &beta_token,
            "POST",
            "/api/v1/workspaceproxies/me/register",
            Some(json!({ "endpoint_host": "relay-b.example.com" })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    fixture.finish().await;
}

#[tokio::test]
async fn site_rbac_gates_the_surface_and_org_grants_cannot_claim_it() {
    let Some(fixture) = Fixture::start("workspace_proxy_rbac").await else {
        return;
    };
    let (proxy, _) = fixture.registered("eu-west", "relay.example.com").await;
    let proxy_id = proxy["id"].as_str().expect("id").to_owned();

    // An ungranted member learns nothing: the collection denies 403, and
    // every row-addressed probe is the same 404 as a miss.
    let (status, _) = fixture
        .send(&fixture.peer, "GET", "/api/v1/workspaceproxies")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = fixture
        .send(
            &fixture.peer,
            "GET",
            &format!("/api/v1/workspaceproxies/{proxy_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "existence stays hidden");
    let (status, _) = fixture
        .send(
            &fixture.peer,
            "DELETE",
            &format!("/api/v1/workspaceproxies/{proxy_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = fixture
        .create(&fixture.peer, json!({ "name": "sneaky" }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "unscoped create is a 403");
    // The other organization behaves identically (site resource).
    let (status, _) = fixture
        .send(&fixture.outsider, "GET", "/api/v1/workspaceproxies")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Organization-level grants deliberately never fire for the
    // site-scoped proxy resource: a proxy is deployment routing, not an
    // organization object, and no org admin can claim it.
    fixture
        .grant(
            &fixture.peer,
            "org",
            "workspace_proxy",
            &["read", "create", "delete"],
        )
        .await;
    let (status, _) = fixture
        .send(&fixture.peer, "GET", "/api/v1/workspaceproxies")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "org grants must not fire");
    let (status, _) = fixture
        .send(
            &fixture.peer,
            "GET",
            &format!("/api/v1/workspaceproxies/{proxy_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A site read grant opens reads and nothing else.
    fixture
        .grant(&fixture.peer, "site", "workspace_proxy", &["read"])
        .await;
    let (status, list) = fixture
        .send(&fixture.peer, "GET", "/api/v1/workspaceproxies")
        .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["proxies"].as_array().expect("proxies").len(), 1);
    let (status, _) = fixture
        .send(
            &fixture.peer,
            "GET",
            &format!("/api/v1/workspaceproxies/{proxy_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = fixture
        .send(
            &fixture.peer,
            "DELETE",
            &format!("/api/v1/workspaceproxies/{proxy_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "readable but not deletable");
    let (status, _) = fixture
        .create(&fixture.peer, json!({ "name": "still-no" }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The deployment owner wildcard satisfies every verb.
    let (status, _) = fixture
        .send(
            &fixture.owner,
            "DELETE",
            &format!("/api/v1/workspaceproxies/{proxy_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    fixture.finish().await;
}

/// Metadata-only PATCH, then explicit rotation: the token appears in the
/// response exactly when the body asked, the row swap kills the old
/// credential at the same commit that births the new one, and the audit
/// trail describes changes (never hashes).
#[tokio::test]
async fn patch_updates_metadata_and_rotates_the_credential_transactionally() {
    let Some(fixture) = Fixture::start("workspace_proxy_patch").await else {
        return;
    };
    let (proxy, token) = fixture.registered("eu-west", "relay.example.com").await;
    let proxy_id: Uuid = proxy["id"].as_str().expect("id").parse().expect("uuid");
    let (old_id, old_secret) = split_token(&token);

    // Metadata diff: 200 with the row and no token key at all — the
    // response shape is pinned closed the same way create's is.
    let (status, updated) = fixture
        .send_body(
            &fixture.owner,
            "PATCH",
            "/api/v1/workspaceproxies/eu-west",
            Some(json!({
                "display_name": "Frankfurt",
                "wildcard_hostname": "*.fra.apps.example",
                "heartbeat_ttl_seconds": 300,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(
        updated
            .as_object()
            .expect("object")
            .keys()
            .collect::<Vec<_>>(),
        vec!["proxy"],
        "no token key without rotation"
    );
    let row = &updated["proxy"];
    let mut fields: Vec<&str> = row
        .as_object()
        .expect("row")
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    let mut expected: Vec<&str> = PROXY_FIELDS.to_vec();
    expected.sort_unstable();
    assert_eq!(fields, expected, "row shape pinned closed");
    assert_eq!(row["display_name"], json!("Frankfurt"));
    assert_eq!(row["wildcard_hostname"], json!("*.fra.apps.example"));
    assert_eq!(row["heartbeat_ttl_seconds"], json!(300));
    assert_eq!(
        row["name"],
        json!("eu-west"),
        "the selector identity is immutable"
    );
    assert_eq!(row["status"], json!("connected"), "the row stays live");

    // Metadata feeds the region snapshot: the PATCH refreshes it exactly
    // like the plane does, so `/regions` shows the new wildcard now.
    let (status, regions) = fixture.send(&fixture.owner, "GET", "/api/v1/regions").await;
    assert_eq!(status, StatusCode::OK, "{regions}");
    let rows = regions["regions"].as_array().expect("regions");
    let region = rows
        .iter()
        .find(|r| r["id"] == json!("2"))
        .expect("alpha region");
    assert_eq!(region["wildcard_hostname"], json!("*.fra.apps.example"));

    // Rotation: the explicit verb, nothing else in the body.
    let (status, rotated) = fixture
        .send_body(
            &fixture.owner,
            "PATCH",
            "/api/v1/workspaceproxies/eu-west",
            Some(json!({ "rotate_token": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    assert_eq!(
        rotated
            .as_object()
            .expect("object")
            .keys()
            .collect::<Vec<_>>(),
        vec!["proxy", "token"],
        "rotation returns exactly the row and the one-time credential"
    );
    let new_token = rotated["token"].as_str().expect("token").to_owned();
    assert!(new_token.starts_with("ldv_px_"), "canonical prefix");
    assert_ne!(new_token, token, "rotation must actually mint");
    let (new_id, new_secret) = split_token(&new_token);
    assert_ne!(new_id, old_id);
    let (stored_id, stored_hash) = fixture.proxy_row(proxy_id).await;
    assert_eq!(
        stored_id.as_deref(),
        Some(new_id.as_str()),
        "the row now resolves to the new id segment"
    );
    assert!(fixture.hasher.verify_bytes(&new_secret, &stored_hash));
    assert!(
        !fixture.hasher.verify_bytes(&old_secret, &stored_hash),
        "the old secret must not verify against the replaced bytes"
    );

    // Old credential dead, new credential live, immediately on both ends.
    let (status, _) = fixture
        .send_raw(
            &token,
            "POST",
            "/api/v1/workspaceproxies/me/heartbeat",
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the old token died at commit"
    );
    let (status, _) = fixture
        .send_raw(
            &token,
            "POST",
            "/api/v1/workspaceproxies/me/register",
            Some(json!({ "endpoint_host": "relay.example.com" })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "register too");
    let (status, response) = fixture
        .send_raw(
            &new_token,
            "POST",
            "/api/v1/workspaceproxies/me/heartbeat",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "the new token serves immediately");
    assert_eq!(
        response["heartbeat_ttl_seconds"],
        json!(300),
        "the PATCHed TTL took effect at the next read"
    );

    // Audit: exactly two write rows (metadata, rotation). The metadata
    // row never mentions the credential; the rotation row names both id
    // segments and marks the hashed bytes with presence only.
    let writes = fixture.audit_rows("write").await;
    assert_eq!(writes.len(), 2, "{writes:?}");
    assert_eq!(writes[0]["display_name"]["old"], json!(""));
    assert_eq!(writes[0]["display_name"]["new"], json!("Frankfurt"));
    assert_eq!(writes[0]["heartbeat_ttl_seconds"]["old"], json!(120));
    assert_eq!(writes[0]["heartbeat_ttl_seconds"]["new"], json!(300));
    assert!(
        writes[0].get("public_id").is_none(),
        "metadata does not touch the credential"
    );
    assert!(writes[0].get("hashed_secret").is_none());
    assert_eq!(writes[1]["public_id"]["old"], json!(old_id));
    assert_eq!(writes[1]["public_id"]["new"], json!(new_id));
    assert_eq!(writes[1]["public_id"]["secret"], json!(false));
    assert_eq!(writes[1]["hashed_secret"]["secret"], json!(true));
    assert!(
        writes[1]["hashed_secret"].get("old").is_none()
            && writes[1]["hashed_secret"].get("new").is_none(),
        "hashed bytes never appear"
    );
    let serialized = format!("{writes:?}");
    assert!(
        !serialized.contains(&old_secret) && !serialized.contains(&new_secret),
        "secret reached the audit trail"
    );

    fixture.finish().await;
}

/// A rolled-back PATCH (unique region conflict) must leave neither changed
/// rows, nor a swapped-in pre-minted credential, nor an audit trail; and
/// only the committed path refreshes the region snapshot.
#[tokio::test]
async fn patch_conflicts_roll_back_and_only_commits_refresh_the_regions() {
    let Some(fixture) = Fixture::start("workspace_proxy_patch_rollback").await else {
        return;
    };
    let (alpha, alpha_token) = fixture.registered("alpha", "relay-a.example.com").await;
    let (_beta, _) = fixture.registered("beta", "relay-b.example.com").await;
    let alpha_id: Uuid = alpha["id"].as_str().expect("id").parse().expect("uuid");
    let (before_id, _) = split_token(&alpha_token);
    let (stored_id_before, stored_hash_before) = fixture.proxy_row(alpha_id).await;

    // Re-pin onto beta's region AND rotate in one body: the unique index
    // aborts the whole transaction, and the credential minted before the
    // transaction opened must not leak into the row on the way out.
    let (status, response) = fixture
        .send_body(
            &fixture.owner,
            "PATCH",
            "/api/v1/workspaceproxies/alpha",
            Some(json!({ "region_id": 3, "rotate_token": true })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{response}");
    assert!(
        response.get("token").is_none(),
        "a rolled-back rotation issues nothing"
    );
    let (stored_id, stored_hash) = fixture.proxy_row(alpha_id).await;
    assert_eq!(
        stored_id.as_deref(),
        Some(before_id.as_str()),
        "the row keeps its live credential"
    );
    assert_eq!(
        stored_id, stored_id_before,
        "the same id segment still selects the row after rollback"
    );
    assert_eq!(
        stored_hash, stored_hash_before,
        "the bytes were never replaced"
    );
    let (status, _) = fixture
        .send_raw(
            &alpha_token,
            "POST",
            "/api/v1/workspaceproxies/me/heartbeat",
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the old credential survived the rollback"
    );
    let (status, detail) = fixture
        .send(
            &fixture.owner,
            "GET",
            &format!("/api/v1/workspaceproxies/{alpha_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["region_id"], json!(2), "no partial region write");
    assert!(
        fixture.audit_rows("write").await.is_empty(),
        "409 must not audit"
    );
    let map = workspace_proxy::store::compose_relay_map(&fixture.state);
    let ids: Vec<i32> = map.regions.iter().map(|r| r.region_id).collect();
    assert_eq!(
        ids,
        vec![1, 2, 3],
        "the failed write left the snapshot alone"
    );

    // Region ids below 2 die before the transaction opens (400, not 409).
    let (status, _) = fixture
        .send_body(
            &fixture.owner,
            "PATCH",
            "/api/v1/workspaceproxies/alpha",
            Some(json!({ "region_id": 1 })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(fixture.audit_rows("write").await.is_empty());

    // The committed path: re-pin to a free region, and the snapshot plus
    // `/regions` converge immediately after the commit.
    let (status, updated) = fixture
        .send_body(
            &fixture.owner,
            "PATCH",
            "/api/v1/workspaceproxies/alpha",
            Some(json!({ "region_id": 4, "wildcard_hostname": "*.fra.example" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    let map = workspace_proxy::store::compose_relay_map(&fixture.state);
    let ids: Vec<i32> = map
        .regions
        .iter()
        .filter(|r| !r.embedded)
        .map(|r| r.region_id)
        .collect();
    assert_eq!(ids, vec![3, 4], "the moved region left 2 and took 4");
    let (_, regions) = fixture.send(&fixture.owner, "GET", "/api/v1/regions").await;
    let rows = regions["regions"].as_array().expect("regions");
    let moved = rows
        .iter()
        .find(|r| r["id"] == json!("4"))
        .expect("moved region");
    assert_eq!(moved["wildcard_hostname"], json!("*.fra.example"));
    let writes = fixture.audit_rows("write").await;
    assert_eq!(writes.len(), 1, "only the committed PATCH is audited");
    assert_eq!(writes[0]["region_id"]["old"], json!(2));
    assert_eq!(writes[0]["region_id"]["new"], json!(4));

    fixture.finish().await;
}

/// Empty change-sets and out-of-vocabulary fields are refused (400) before
/// the row is touched; an ignored-unknown field (`name`) degrades into the
/// empty-body refusal rather than an edit; and a same-value PATCH is a
/// legal 200 that audits nothing.
#[tokio::test]
async fn patch_refuses_empty_and_bad_bodies_without_touching_the_row() {
    let Some(fixture) = Fixture::start("workspace_proxy_patch_validation").await else {
        return;
    };
    let (proxy, token) = fixture.registered("eu-west", "relay.example.com").await;
    let proxy_id = proxy["id"].as_str().expect("id").to_owned();

    let cases: &[(&str, Value, &str)] = &[
        ("empty body", json!({}), "body"),
        (
            "explicit no-rotation is an empty body",
            json!({"rotate_token": false}),
            "body",
        ),
        (
            "immutable name is ignored, leaving nothing",
            json!({"name": "renamed"}),
            "body",
        ),
        (
            "ttl below floor",
            json!({"heartbeat_ttl_seconds": 9}),
            "heartbeat_ttl_seconds",
        ),
        (
            "ttl above ceiling",
            json!({"heartbeat_ttl_seconds": 3601}),
            "heartbeat_ttl_seconds",
        ),
        ("embedded region", json!({"region_id": 1}), "region_id"),
        ("relative icon", json!({"icon": "icon.png"}), "icon"),
        (
            "url instead of hostname",
            json!({"wildcard_hostname": "https://apps.example"}),
            "hostname",
        ),
    ];
    for (label, body, field) in cases {
        let (status, response) = fixture
            .send_body(
                &fixture.owner,
                "PATCH",
                &format!("/api/v1/workspaceproxies/{proxy_id}"),
                Some(body.clone()),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {response}");
        assert_eq!(
            response
                .pointer("/validations/0/field")
                .and_then(Value::as_str),
            Some(*field),
            "{label}: field"
        );
    }
    // None of the refusals wrote anything: the row is byte-identical, the
    // credential still serves, and no trail row exists.
    let (status, detail) = fixture
        .send(
            &fixture.owner,
            "GET",
            &format!("/api/v1/workspaceproxies/{proxy_id}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["name"], json!("eu-west"), "name was never renamed");
    assert_eq!(detail["region_id"], proxy["region_id"]);
    assert_eq!(detail["heartbeat_ttl_seconds"], json!(120));
    let (status, _) = fixture
        .send_raw(
            &token,
            "POST",
            "/api/v1/workspaceproxies/me/heartbeat",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        fixture.audit_rows("write").await.is_empty(),
        "refusals never audit"
    );

    // A same-value PATCH is legal (200) but describes no change, so the
    // trail stays empty — writes are transitions, not touches.
    let (status, response) = fixture
        .send_body(
            &fixture.owner,
            "PATCH",
            &format!("/api/v1/workspaceproxies/{proxy_id}"),
            Some(json!({"display_name": ""})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    assert_eq!(response["proxy"]["status"], json!("connected"));
    assert!(response.get("token").is_none());
    assert!(
        fixture.audit_rows("write").await.is_empty(),
        "no transition, no trail"
    );

    fixture.finish().await;
}

/// The PATCH verb rides the same site-scoped funnel: org grants never
/// fire, unreadable rows answer the uniform 404, readable rows answer 403
/// without an `update` grant, and rotation counts as a write.
#[tokio::test]
async fn patch_requires_a_site_update_grant() {
    let Some(fixture) = Fixture::start("workspace_proxy_patch_rbac").await else {
        return;
    };
    let (proxy, token) = fixture.registered("eu-west", "relay.example.com").await;
    let proxy_id = proxy["id"].as_str().expect("id").to_owned();
    let path = format!("/api/v1/workspaceproxies/{proxy_id}");

    // Ungranted (same org and cross org): row-addressed denies are 404s.
    for actor in [&fixture.peer, &fixture.outsider] {
        let (status, _) = fixture
            .send_body(actor, "PATCH", &path, Some(json!({"display_name": "x"})))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "existence stays hidden");
    }
    // Organization-level update grants deliberately never fire.
    fixture
        .grant(&fixture.peer, "org", "workspace_proxy", &["update"])
        .await;
    let (status, _) = fixture
        .send_body(
            &fixture.peer,
            "PATCH",
            &path,
            Some(json!({"display_name": "x"})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "org grants must not fire");

    // Site read makes the row visible but not writable: 403.
    fixture
        .grant(&fixture.peer, "site", "workspace_proxy", &["read"])
        .await;
    let (status, _) = fixture
        .send_body(
            &fixture.peer,
            "PATCH",
            &path,
            Some(json!({"display_name": "x"})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "readable but not writable");

    // A read-only actor cannot rotate either: rotation is a write, and
    // the live credential is untouched by the refusal.
    fixture
        .grant(&fixture.outsider, "site", "workspace_proxy", &["read"])
        .await;
    let (status, _) = fixture
        .send_body(
            &fixture.outsider,
            "PATCH",
            &path,
            Some(json!({"rotate_token": true})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = fixture
        .send_raw(
            &token,
            "POST",
            "/api/v1/workspaceproxies/me/heartbeat",
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the refused rotation changed nothing"
    );

    // The site update grant opens exactly the write verb.
    fixture
        .grant(&fixture.peer, "site", "workspace_proxy", &["update"])
        .await;
    let (status, updated) = fixture
        .send_body(
            &fixture.peer,
            "PATCH",
            &path,
            Some(json!({"display_name": "Granted"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["proxy"]["display_name"], json!("Granted"));
    let (status, _) = fixture.send(&fixture.peer, "DELETE", &path).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "update does not imply delete"
    );

    fixture.finish().await;
}

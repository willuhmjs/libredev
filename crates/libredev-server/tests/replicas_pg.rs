//! PG-gated acceptance suite for `GET /api/v1/replicas` (spec 21 section
//! 2.6 "Replica liveness for UI"; path per the M5 fork resolution in
//! spec 26). The route mounts under `/api/v1` and reads the same `nodes`
//! registry the membership layer writes: live, stale-before-reap, and
//! reaped replica rows answer with the liveness split (`healthy` flips on
//! the heartbeat predicate immediately; `status`/`stopped_at` follow the
//! reap), mesh endpoint nodes stay out of the view, non-deployment-owners
//! get the canonical 403, anonymous callers the 401, and a state without
//! a durable database answers 503.
//!
//! Staleness is forced by moving `heartbeat_at` into the past (same
//! technique as `realtime_ha_coordination_pg.rs`), so no test sleeps for
//! spec windows.

use std::{net::SocketAddr, sync::Arc};

use axum::Router;
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::authn::{
    AuthService, InMemoryAuthStore,
    store::{Amr, AuthMethod, AuthStore, Role},
};
use libredev_server::scheduler::NodeMembership;
use serde_json::Value;
use sqlx::PgPool;
use tokio::net::TcpListener;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

/// Membership's spec dead-after default (seconds), asserted against the
/// registered rows so the endpoint surfaces the same threshold the
/// membership layer writes.
const SPEC_DEAD_AFTER_SECONDS: i64 = 15;

struct Fix {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    addr: SocketAddr,
    /// Same routes mounted on a state without a database (503 posture).
    offline_addr: SocketAddr,
    servers: Vec<tokio::task::JoinHandle<()>>,
    owner_token: String,
    member_token: String,
}

impl Fix {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(12)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let config = libredev_config::Deployment::default();
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let (_, owner_token) = seed_person(
            &auth_store,
            &auth,
            &pool,
            "root",
            "root@example.com",
            Role::Owner,
        )
        .await;
        let (_, member_token) = seed_person(
            &auth_store,
            &auth,
            &pool,
            "member",
            "member@example.com",
            Role::Member,
        )
        .await;

        let mut state = AppState::new(config.clone());
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                libredev_server::scheduler::replicas::routes()
                    .layer(AddExtensionLayer::new(auth.clone()))
                    .with_state(state.clone()),
            )
            .with_state(state);

        // Same mount on a state whose `db` slot is empty: the honest 503
        // posture for assemblies without the durable registry.
        let offline_state = AppState::new(config);
        let offline_app = Router::new()
            .nest(
                "/api/v1",
                libredev_server::scheduler::replicas::routes()
                    .layer(AddExtensionLayer::new(auth))
                    .with_state(offline_state.clone()),
            )
            .with_state(offline_state);

        let (addr, server) = serve(app).await;
        let (offline_addr, offline_server) = serve(offline_app).await;
        Some(Self {
            pg,
            fresh,
            pool,
            addr,
            offline_addr,
            servers: vec![server, offline_server],
            owner_token,
            member_token,
        })
    }

    async fn finish(self) {
        let Self {
            pg: _pg,
            fresh,
            pool,
            servers,
            ..
        } = self;
        for server in servers {
            server.abort();
        }
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }

    /// Register a replica row through the real membership boot path.
    async fn register_replica(&self, hostname: &str, version: &str, relay: Option<&str>) -> Uuid {
        let id = Uuid::now_v7();
        let membership = NodeMembership::new(self.pool.clone(), id, hostname, version);
        let membership = match relay {
            Some(relay) => membership.with_relay_address(relay),
            None => membership,
        };
        membership.register().await.expect("register replica");
        id
    }

    async fn get(&self, token: Option<&str>, path_addr: SocketAddr) -> (StatusCode, Value) {
        let mut request = reqwest::Client::new().get(format!("http://{path_addr}/api/v1/replicas"));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
    }
}

async fn serve(app: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("listener address");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, server)
}

async fn seed_person(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
    username: &str,
    email: &str,
    role: Role,
) -> (Uuid, String) {
    let user = auth_store
        .create_user(email, username, "not-a-password-hash", role)
        .await
        .expect("create auth user");
    let issued = auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')")
        .bind(user.id)
        .bind(username)
        .bind(email)
        .execute(pool)
        .await
        .expect("seed user");
    (user.id, issued.token)
}

fn replica_by_id(body: &Value, id: Uuid) -> &Value {
    body["replicas"]
        .as_array()
        .expect("replicas array")
        .iter()
        .find(|replica| replica["id"] == Value::String(id.to_string()))
        .unwrap_or_else(|| panic!("replica {id} missing from {body}"))
}

/// The registry view: live rows, the stale-before-reap split, the reaped
/// shape, and the exclusion of mesh endpoint nodes.
#[tokio::test]
async fn replicas_route_answers_owner_with_the_membership_registry() {
    let Some(fix) = Fix::start("replicas_registry").await else {
        return;
    };

    // Empty registry is an empty list, not an error.
    let (status, body) = fix.get(Some(&fix.owner_token), fix.addr).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["count"], serde_json::json!(0));
    assert_eq!(
        body["replicas"].as_array().expect("array"),
        &Vec::<serde_json::Value>::new()
    );

    let live = fix
        .register_replica("replica-a", "v1.2.3", Some("http://relay-a:3340"))
        .await;
    let stale = fix.register_replica("replica-b", "v1.2.3", None).await;

    // A 0002 mesh endpoint node (is_replica = false) must never surface.
    sqlx::query(
        "INSERT INTO nodes (id, organization_id, name, is_replica)
         VALUES ($1, $2, 'mesh-endpoint', false)",
    )
    .bind(Uuid::now_v7())
    .bind(Uuid::nil())
    .execute(&fix.pool)
    .await
    .expect("seed mesh endpoint node");

    // Staleness without a reap: heartbeat moved past the dead-after
    // window, registry row still `ready` (the reap election flips it).
    sqlx::query("UPDATE nodes SET heartbeat_at = now() - interval '30 seconds' WHERE id = $1")
        .bind(stale)
        .execute(&fix.pool)
        .await
        .expect("age replica heartbeat");

    let (status, body) = fix.get(Some(&fix.owner_token), fix.addr).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["count"],
        serde_json::json!(2),
        "mesh endpoint excluded"
    );
    let ids: Vec<&str> = body["replicas"]
        .as_array()
        .expect("array")
        .iter()
        .map(|replica| replica["id"].as_str().expect("id string"))
        .collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted, "rows arrive in the membership sort order");

    let live_view = replica_by_id(&body, live);
    assert_eq!(live_view["name"], Value::String(live.to_string()));
    assert_eq!(live_view["hostname"], serde_json::json!("replica-a"));
    assert_eq!(live_view["version"], serde_json::json!("v1.2.3"));
    assert_eq!(live_view["status"], serde_json::json!("ready"));
    assert_eq!(live_view["healthy"], serde_json::json!(true));
    assert_eq!(live_view["is_primary"], serde_json::json!(true));
    assert_eq!(
        live_view["relay_address"],
        serde_json::json!("http://relay-a:3340")
    );
    assert!(live_view["started_at"].is_string(), "boot stamp present");
    assert!(
        live_view["heartbeat_at"].is_string(),
        "heartbeat stamp present"
    );
    assert!(live_view["stopped_at"].is_null());
    assert_eq!(
        live_view["dead_after_seconds"],
        serde_json::json!(SPEC_DEAD_AFTER_SECONDS)
    );

    let stale_view = replica_by_id(&body, stale);
    assert_eq!(
        stale_view["healthy"],
        serde_json::json!(false),
        "heartbeat aged out of the dead-after window"
    );
    assert_eq!(
        stale_view["status"],
        serde_json::json!("ready"),
        "status follows the reap election, not the heartbeat predicate"
    );
    assert!(
        stale_view["relay_address"].is_null(),
        "unset relay serializes as null"
    );

    // The reap shape (mirrors `NodeMembership::reap_guarded`'s UPDATE).
    sqlx::query(
        "UPDATE nodes SET stopped_at = now(), status = 'unhealthy', updated_at = now()
          WHERE id = $1",
    )
    .bind(stale)
    .execute(&fix.pool)
    .await
    .expect("reap stale replica");
    let (status, body) = fix.get(Some(&fix.owner_token), fix.addr).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let reaped = replica_by_id(&body, stale);
    assert_eq!(reaped["healthy"], serde_json::json!(false));
    assert_eq!(reaped["status"], serde_json::json!("unhealthy"));
    assert!(reaped["stopped_at"].is_string(), "stopped stamp present");

    fix.finish().await;
}

/// RBAC posture: deployment owner reads, members get the canonical 403,
/// anonymous callers the 401.
#[tokio::test]
async fn replicas_are_deployment_owner_scoped() {
    let Some(fix) = Fix::start("replicas_rbac").await else {
        return;
    };
    fix.register_replica("replica-a", "v1.2.3", None).await;

    let (status, body) = fix.get(Some(&fix.member_token), fix.addr).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], serde_json::json!("FORBIDDEN"));

    let (status, body) = fix.get(None, fix.addr).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["code"], serde_json::json!("UNAUTHENTICATED"));

    fix.finish().await;
}

/// Without the durable registry the read refuses with the honest 503
/// instead of fabricating an empty membership view.
#[tokio::test]
async fn replicas_without_durable_database_answer_unavailable() {
    let Some(fix) = Fix::start("replicas_no_db").await else {
        return;
    };

    let (status, body) = fix.get(Some(&fix.owner_token), fix.offline_addr).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], serde_json::json!("UNAVAILABLE"));

    fix.finish().await;
}

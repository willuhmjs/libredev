//! Real-Postgres deployment statistics contract.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use libredev_config::Deployment;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    AppState, ServerOptions,
    authn::{
        AuthService, InMemoryAuthStore,
        store::{Amr, AuthMethod, AuthStore as _, Role},
    },
    router::api_router_with_auth,
    shutdown::NoopRegistry,
};
use sqlx::PgPool;
use tower::ServiceExt as _;
use uuid::Uuid;

struct Fixture {
    _pg: TestPg,
    db: FreshDb,
    pool: PgPool,
    app: Router,
    token: String,
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip().await.expect("classify Postgres") else {
            return None;
        };
        let db = pg.fresh_db(tag).await.expect("fresh database");
        let pool = db.pool().await.expect("pool");
        migrate(
            &pool,
            &bundled_migrations().expect("migrations"),
            MigrateDirection::Up,
        )
        .await
        .expect("apply migrations");
        let config = Deployment::default();
        let store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(store.clone(), &config);
        let user = store
            .create_user(
                "stats@example.com",
                "stats",
                "not-a-password-hash",
                Role::Owner,
            )
            .await
            .expect("owner");
        let token = auth
            .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("session")
            .token;
        let state = AppState::with_options(
            config,
            ServerOptions::default(),
            Some(pool.clone()),
            Arc::new(NoopRegistry),
        )
        .with_auth(auth.clone());
        let app = Router::new()
            .nest("/api/v1", api_router_with_auth(&state, auth))
            .with_state(state);
        Some(Self {
            _pg: pg,
            db,
            pool,
            app,
            token,
        })
    }

    async fn finish(self) {
        self.pool.close().await;
        self.db.destroy().await.expect("destroy database");
    }
}

async fn get(fixture: &Fixture, token: Option<&str>) -> (StatusCode, String) {
    let mut request = Request::builder()
        .method("GET")
        .uri("/api/v1/deployment/stats");
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = fixture
        .app
        .clone()
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body");
    (status, String::from_utf8(bytes.to_vec()).expect("utf8"))
}

async fn seed(fixture: &Fixture) {
    let pool = &fixture.pool;
    let organization = Uuid::now_v7();
    let owner = Uuid::now_v7();
    let template = Uuid::now_v7();
    let version = Uuid::now_v7();
    let mut connection_workspace = Uuid::nil();
    for (name, transition, job_status) in [
        ("running", "start", "succeeded"),
        ("stopped", "stop", "succeeded"),
        ("failed", "start", "failed"),
        ("starting", "start", "running"),
    ] {
        let workspace = Uuid::now_v7();
        if name == "running" {
            connection_workspace = workspace;
        }
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(workspace)
        .bind(organization)
        .bind(owner)
        .bind(template)
        .bind(name)
        .execute(pool)
        .await
        .expect("workspace");
        let job = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                (id, organization_id, initiator_id, job_type, provisioner, input,
                 started_at, completed_at, error)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}',
                     CASE WHEN $4 = 'pending' THEN NULL ELSE now() END,
                     CASE WHEN $4 = 'running' THEN NULL ELSE now() END,
                     CASE WHEN $4 = 'failed' THEN 'failed marker' ELSE '' END)",
        )
        .bind(job)
        .bind(organization)
        .bind(owner)
        .bind(job_status)
        .execute(pool)
        .await
        .expect("job");
        sqlx::query(
            "INSERT INTO workspace_builds
                (id, workspace_id, template_version_id, build_number, transition,
                 initiator_id, job_id)
             VALUES ($1, $2, $3, 1, $4::workspace_transition, $5, $6)",
        )
        .bind(Uuid::now_v7())
        .bind(workspace)
        .bind(version)
        .bind(transition)
        .bind(owner)
        .bind(job)
        .execute(pool)
        .await
        .expect("build");
    }
    // A workspace with no build is pending rather than an invented failure.
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
         VALUES ($1, $2, $3, $4, 'pending')",
    )
    .bind(Uuid::now_v7())
    .bind(organization)
    .bind(owner)
    .bind(template)
    .execute(pool)
    .await
    .expect("pending workspace");

    let workspace = connection_workspace;
    for (method, rx, tx, age_minutes) in [
        ("ssh", Some(100_i64), Some(50_i64), 1),
        ("workspace_app", None, Some(25_i64), 2),
        ("ssh", Some(999_i64), Some(999_i64), 60),
    ] {
        sqlx::query(
            "INSERT INTO connection_logs
                (id, organization_id, workspace_id, user_id, method, connect_time,
                 rx_bytes, tx_bytes, disconnect_reason, user_agent)
             VALUES ($1, $2, $3, $4, $5, now() - ($6 * interval '1 minute'),
                     $7, $8, 'secret-disconnect-marker', 'secret-agent-marker')",
        )
        .bind(Uuid::now_v7())
        .bind(organization)
        .bind(workspace)
        .bind(owner)
        .bind(method)
        .bind(age_minutes)
        .bind(rx)
        .bind(tx)
        .execute(pool)
        .await
        .expect("connection");
    }

    let agent = Uuid::now_v7();
    for (minutes, latency, apps) in [
        (2, 10.0, r#"{"localhost:8080":1}"#),
        (
            1,
            20.0,
            r#"{"localhost:8080":2,"https://user:pass@example.test:443":4}"#,
        ),
    ] {
        sqlx::query(
            "INSERT INTO agent_stats
                (user_id, agent_id, workspace_id, template_id, connections,
                 created_at, latency_ms, apps_session_count)
             VALUES ($1, $2, $3, $4, 1, now() - ($5 * interval '1 minute'), $6, $7::jsonb)",
        )
        .bind(owner)
        .bind(agent)
        .bind(workspace)
        .bind(template)
        .bind(minutes)
        .bind(latency)
        .bind(apps)
        .execute(pool)
        .await
        .expect("agent stats");
    }
}

#[tokio::test]
async fn stats_are_empty_then_authorized_aggregates_with_redaction_and_degradation() {
    let Some(fixture) = Fixture::start("deployment_stats").await else {
        eprintln!("SKIP deployment_stats_pg: Postgres is unavailable");
        return;
    };

    let (status, body) = get(&fixture, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    let (status, body) = get(&fixture, Some(&fixture.token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let empty: serde_json::Value = serde_json::from_str(&body).expect("empty stats");
    assert_eq!(empty["workspaces"]["pending"], 0);
    assert_eq!(empty["workspaces"]["rx_bytes"], serde_json::Value::Null);
    assert_eq!(
        empty["workspaces"]["connection_latency_ms"]["p50"],
        serde_json::Value::Null
    );
    assert_eq!(empty["degraded"], false);

    seed(&fixture).await;
    let (status, body) = get(&fixture, Some(&fixture.token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let stats: serde_json::Value = serde_json::from_str(&body).expect("stats");
    assert_eq!(stats["workspaces"]["pending"], 1);
    assert_eq!(stats["workspaces"]["running"], 1);
    assert_eq!(stats["workspaces"]["stopped"], 1);
    assert_eq!(stats["workspaces"]["failed"], 1);
    assert_eq!(stats["workspaces"]["building"], 1);
    assert_eq!(stats["workspaces"]["rx_bytes"], 100);
    assert_eq!(stats["workspaces"]["tx_bytes"], 75);
    assert_eq!(stats["workspaces"]["traffic_partial"], true);
    assert!(stats["workspaces"]["connection_latency_ms"]["p50"].is_number());
    assert_eq!(stats["session_count"]["ssh"], 1);
    assert_eq!(stats["session_count"]["workspace_app"], 1);
    assert_eq!(stats["session_count"]["total"], 2);
    assert_eq!(stats["session_count"]["apps"]["localhost:8080"]["count"], 2);
    assert_eq!(stats["degraded"], true);
    assert!(
        stats["warnings"]
            .as_array()
            .expect("warnings")
            .iter()
            .any(|warning| warning == "TRAFFIC_PARTIAL")
    );
    assert!(
        stats["warnings"]
            .as_array()
            .expect("warnings")
            .iter()
            .any(|warning| warning == "APP_SESSION_DATA_INVALID")
    );
    for marker in [
        "secret-disconnect-marker",
        "secret-agent-marker",
        "user:pass",
        "example.test",
    ] {
        assert!(!body.contains(marker), "response leaked {marker}: {body}");
    }

    fixture.finish().await;
}

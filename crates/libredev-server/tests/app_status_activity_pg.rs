//! Real-PostgreSQL coverage for the app-status → workspace-activity producer.
//!
//! These tests exercise the authenticated `POST /api/v1/agent/app-status`
//! route and the real usage/activity transaction. They pin the transition
//! gate, verified identity attribution, lifecycle monotonicity and exclusions,
//! and the best-effort failure boundary. Written but NOT RUN at authoring
//! time; see `reports/app-status-activity-pipeline.md` for the handoff.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{Method, StatusCode, header};
use chrono::{DateTime, Duration, Utc};
use libredev_agent_token::AgentToken;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::agents::{AgentService, EphemeralKeyRing, KeyRing};
use libredev_server::{AppState, router};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use uuid::Uuid;

struct AgentFixture {
    workspace_id: Uuid,
    owner_id: Uuid,
    agent_id: Uuid,
    app_id: Uuid,
    token: String,
}

struct Fixture {
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    app: Router,
    primary: AgentFixture,
    secondary: AgentFixture,
}

#[derive(Debug, sqlx::FromRow)]
struct PingRow {
    workspace_id: Uuid,
    agent_id: Option<Uuid>,
    user_id: Option<Uuid>,
    source: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, sqlx::FromRow)]
struct Lifecycle {
    last_used_at: DateTime<Utc>,
    deadline_at: Option<DateTime<Utc>>,
    dormant_at: Option<DateTime<Utc>>,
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
            .max_connections(12)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name, display_name) VALUES ($1, $2, $2)")
            .bind(organization_id)
            .bind(format!("app-status-activity-{tag}"))
            .execute(&pool)
            .await
            .expect("seed organization");
        let primary_owner = Uuid::now_v7();
        let secondary_owner = Uuid::now_v7();
        for (user_id, username) in [
            (primary_owner, "app-status-primary"),
            (secondary_owner, "app-status-secondary"),
        ] {
            sqlx::query(
                "INSERT INTO users (id, username, email, name, status) \
                 VALUES ($1, $2, $3, $2, 'active')",
            )
            .bind(user_id)
            .bind(username)
            .bind(format!("{username}@example.com"))
            .execute(&pool)
            .await
            .expect("seed owner");
            sqlx::query(
                "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
            )
            .bind(user_id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        }

        let keyring = Arc::new(EphemeralKeyRing::dev());
        let primary =
            Self::seed_agent(&pool, organization_id, primary_owner, &keyring, "primary").await;
        let secondary =
            Self::seed_agent(&pool, organization_id, secondary_owner, &keyring, "secondary").await;
        let service = Arc::new(AgentService::new(keyring));
        let mut state = AppState::new(libredev_config::Deployment::default());
        state.db = Some(pool.clone());
        state.agents = service;
        let app = router::base_router(state);

        Some(Self {
            _pg: pg,
            fresh,
            pool,
            app,
            primary,
            secondary,
        })
    }

    /// Seed a complete authenticated-agent chain and a succeeded start build
    /// with an old deadline, so a real activity bump has something to move.
    async fn seed_agent(
        pool: &PgPool,
        organization_id: Uuid,
        owner_id: Uuid,
        keyring: &Arc<EphemeralKeyRing>,
        suffix: &str,
    ) -> AgentFixture {
        let template_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO templates
                 (id, organization_id, name, provisioner, created_by,
                  default_ttl_ms, dormant_after_ms, activity_bump_ms)
             VALUES ($1, $2, $3, 'terraform', $4, 0, 0, 3600000)",
        )
        .bind(template_id)
        .bind(organization_id)
        .bind(format!("template-{suffix}"))
        .bind(owner_id)
        .execute(pool)
        .await
        .expect("seed template");

        let import_job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  workspace_tags, completed_at)
             VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb,
                     '{\"scope\": \"organization\"}'::jsonb, now())",
        )
        .bind(import_job_id)
        .bind(organization_id)
        .bind(owner_id)
        .execute(pool)
        .await
        .expect("seed import job");
        let source_file_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(source_file_id)
        .bind(format!("app-status-{suffix}"))
        .bind(owner_id)
        .bind(b"app-status-source-archive".to_vec())
        .execute(pool)
        .await
        .expect("seed source file");
        let version_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id,
                  source_file_id)
             VALUES ($1, $2, $3, 'v1', $4, $5, $6)",
        )
        .bind(version_id)
        .bind(template_id)
        .bind(organization_id)
        .bind(owner_id)
        .bind(import_job_id)
        .bind(source_file_id)
        .execute(pool)
        .await
        .expect("seed template version");
        sqlx::query("UPDATE templates SET active_version_id = $2 WHERE id = $1")
            .bind(template_id)
            .bind(version_id)
            .execute(pool)
            .await
            .expect("activate template version");

        let workspace_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces
                 (id, organization_id, owner_id, template_id, name, last_used_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(workspace_id)
        .bind(organization_id)
        .bind(owner_id)
        .bind(template_id)
        .bind(format!("workspace-{suffix}"))
        .bind(Utc::now() - Duration::days(2))
        .execute(pool)
        .await
        .expect("seed workspace");
        let job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  started_at, completed_at, error)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}'::jsonb, $4, $5, '')",
        )
        .bind(job_id)
        .bind(organization_id)
        .bind(owner_id)
        .bind(Utc::now() - Duration::minutes(5))
        .bind(Utc::now())
        .execute(pool)
        .await
        .expect("seed succeeded build job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, reason, job_id, deadline_at, max_deadline_at)
             VALUES ($1, $2, $3, 1, 'start', $4, 'initiator', $5, $6, NULL)",
        )
        .bind(Uuid::now_v7())
        .bind(workspace_id)
        .bind(version_id)
        .bind(owner_id)
        .bind(job_id)
        .bind(Utc::now() - Duration::minutes(5))
        .execute(pool)
        .await
        .expect("seed start build");
        let resource_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspace_resources (id, job_id, transition, type, name) \
             VALUES ($1, $2, 'start', 'docker_container', 'dev')",
        )
        .bind(resource_id)
        .bind(job_id)
        .execute(pool)
        .await
        .expect("seed resource");

        let agent_id = Uuid::now_v7();
        let token = AgentToken::generate().expect("mint agent token");
        sqlx::query(
            "INSERT INTO workspace_agents
                 (id, resource_id, name, auth_token_hash, architecture,
                  operating_system, directory, version, first_connected_at)
             VALUES ($1, $2, 'main', $3, 'amd64', 'linux', '/home/coder', 'v1', now())",
        )
        .bind(agent_id)
        .bind(resource_id)
        .bind(keyring.hash(&token).expect("hash agent token"))
        .execute(pool)
        .await
        .expect("seed agent");
        let app_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspace_apps (id, agent_id, slug, display_name, url) \
             VALUES ($1, $2, 'code', 'Code', 'http://127.0.0.1:8080')",
        )
        .bind(app_id)
        .bind(agent_id)
        .execute(pool)
        .await
        .expect("seed app");

        AgentFixture {
            workspace_id,
            owner_id,
            agent_id,
            app_id,
            token: token.as_str().to_owned(),
        }
    }

    async fn post_json(&self, token: &str, payload: Value) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("http://localhost/api/v1/agent/app-status")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::from(payload.to_string()))
                    .expect("request"),
            )
            .await
            .expect("response");
        decode(response).await
    }

    async fn post_status(
        &self,
        token: &str,
        app_id: Uuid,
        state: &str,
    ) -> (StatusCode, Value) {
        self.post_json(
            token,
            json!({ "app_id": app_id.to_string(), "state": state }),
        )
        .await
    }

    async fn report(&self, agent: &AgentFixture, state: &str) {
        let (status, body) = self.post_status(&agent.token, agent.app_id, state).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{state}: {body}");
    }

    async fn status_count(&self, app_id: Uuid) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM workspace_app_statuses WHERE app_id = $1")
            .bind(app_id)
            .fetch_one(&self.pool)
            .await
            .expect("status count")
    }

    async fn latest_state(&self, app_id: Uuid) -> String {
        sqlx::query_scalar(
            "SELECT state FROM workspace_app_statuses WHERE app_id = $1 \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(app_id)
        .fetch_one(&self.pool)
        .await
        .expect("latest status")
    }

    async fn pings(&self, workspace_id: Uuid) -> Vec<PingRow> {
        sqlx::query_as::<_, PingRow>(
            "SELECT workspace_id, agent_id, user_id, meta->>'source' AS source \
             FROM workspace_usage_pings WHERE workspace_id = $1 ORDER BY pinged_at, id",
        )
        .bind(workspace_id)
        .fetch_all(&self.pool)
        .await
        .expect("usage pings")
    }

    async fn lifecycle(&self, workspace_id: Uuid) -> Lifecycle {
        sqlx::query_as::<_, Lifecycle>(
            "SELECT w.last_used_at, b.deadline_at, w.dormant_at \
             FROM workspaces w JOIN workspace_builds b ON b.workspace_id = w.id \
             WHERE w.id = $1 ORDER BY b.build_number DESC LIMIT 1",
        )
        .bind(workspace_id)
        .fetch_one(&self.pool)
        .await
        .expect("workspace lifecycle")
    }

    async fn finish(self) {
        let Self { pool, fresh, .. } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }
}

async fn decode(response: axum::response::Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("response body");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, value)
}

fn assert_ping_identity(ping: &PingRow, agent: &AgentFixture) {
    assert_eq!(ping.workspace_id, agent.workspace_id);
    assert_eq!(ping.agent_id, Some(agent.agent_id));
    assert_eq!(ping.user_id, Some(agent.owner_id));
    assert_eq!(ping.source.as_deref(), Some("workspace_app"));
}

#[tokio::test]
async fn initial_and_repeated_working_record_verified_activity() {
    let Some(f) = Fixture::start("app-status-initial-working").await else {
        return;
    };
    let before = f.lifecycle(f.primary.workspace_id).await;

    f.report(&f.primary, "working").await;
    let after_first = f.lifecycle(f.primary.workspace_id).await;
    assert!(after_first.last_used_at > before.last_used_at);
    assert!(
        after_first.deadline_at.expect("bumped deadline")
            > before.deadline_at.expect("seeded deadline")
    );

    f.report(&f.primary, "working").await;
    let after_second = f.lifecycle(f.primary.workspace_id).await;
    assert!(after_second.last_used_at >= after_first.last_used_at);
    assert!(after_second.deadline_at >= after_first.deadline_at);
    assert_eq!(f.status_count(f.primary.app_id).await, 2);
    let pings = f.pings(f.primary.workspace_id).await;
    assert_eq!(pings.len(), 2, "every working report records activity");
    for ping in &pings {
        assert_ping_identity(ping, &f.primary);
    }
    f.finish().await;
}

#[tokio::test]
async fn every_transition_away_from_working_records_activity() {
    let Some(f) = Fixture::start("app-status-working-departures").await else {
        return;
    };

    for state in [
        "working", "idle", "working", "complete", "working", "failure",
    ] {
        f.report(&f.primary, state).await;
    }

    assert_eq!(f.status_count(f.primary.app_id).await, 6);
    assert_eq!(f.latest_state(f.primary.app_id).await, "failure");
    assert_eq!(
        f.pings(f.primary.workspace_id).await.len(),
        6,
        "initial working plus all three working departures and their re-entries bump"
    );
    f.finish().await;
}

#[tokio::test]
async fn unrelated_transitions_insert_status_without_activity() {
    let Some(f) = Fixture::start("app-status-unrelated").await else {
        return;
    };
    let before = f.lifecycle(f.primary.workspace_id).await;

    for state in ["idle", "idle", "complete", "failure", "idle"] {
        f.report(&f.primary, state).await;
    }

    assert_eq!(f.status_count(f.primary.app_id).await, 5);
    assert_eq!(f.latest_state(f.primary.app_id).await, "idle");
    assert!(f.pings(f.primary.workspace_id).await.is_empty());
    assert_eq!(f.lifecycle(f.primary.workspace_id).await, before);
    f.finish().await;
}

#[tokio::test]
async fn activity_never_regresses_dormancy_or_deadline_and_never_creates_one() {
    let Some(f) = Fixture::start("app-status-monotonicity").await else {
        return;
    };
    let future_last_used = Utc::now() + Duration::days(2);
    let future_deadline = Utc::now() + Duration::days(30);
    sqlx::query("UPDATE workspaces SET last_used_at = $2 WHERE id = $1")
        .bind(f.primary.workspace_id)
        .bind(future_last_used)
        .execute(&f.pool)
        .await
        .expect("seed future last-used clock");
    sqlx::query("UPDATE workspace_builds SET deadline_at = $2 WHERE workspace_id = $1")
        .bind(f.primary.workspace_id)
        .bind(future_deadline)
        .execute(&f.pool)
        .await
        .expect("seed future deadline");
    // Read back the values so the equality assertion uses PostgreSQL's
    // microsecond timestamptz representation, not chrono's nanosecond clock.
    let future = f.lifecycle(f.primary.workspace_id).await;
    assert!(future.last_used_at > Utc::now());
    assert!(future.deadline_at.is_some());

    f.report(&f.primary, "working").await;
    f.report(&f.primary, "working").await;
    assert_eq!(f.lifecycle(f.primary.workspace_id).await, future);
    assert_eq!(f.pings(f.primary.workspace_id).await.len(), 2);

    sqlx::query("UPDATE workspace_builds SET deadline_at = NULL WHERE workspace_id = $1")
        .bind(f.primary.workspace_id)
        .execute(&f.pool)
        .await
        .expect("remove deadline");
    f.report(&f.primary, "idle").await;
    f.report(&f.primary, "working").await;
    let without_deadline = Lifecycle {
        deadline_at: None,
        ..future
    };
    assert_eq!(
        f.lifecycle(f.primary.workspace_id).await,
        without_deadline,
        "both leaving and entering working preserve manual-shutdown NULL"
    );
    assert_eq!(f.pings(f.primary.workspace_id).await.len(), 4);
    f.finish().await;
}

#[tokio::test]
async fn prebuild_and_dormant_exclusions_survive_the_producer() {
    let Some(f) = Fixture::start("app-status-exclusions").await else {
        return;
    };
    sqlx::query("UPDATE workspaces SET is_prebuild = true WHERE id = $1")
        .bind(f.primary.workspace_id)
        .execute(&f.pool)
        .await
        .expect("mark prebuild");
    let prebuild_before = f.lifecycle(f.primary.workspace_id).await;
    f.report(&f.primary, "working").await;
    f.report(&f.primary, "idle").await;
    assert_eq!(
        f.lifecycle(f.primary.workspace_id).await,
        prebuild_before,
        "prebuild lifecycle clocks remain untouched on entry and departure"
    );
    assert_eq!(
        f.pings(f.primary.workspace_id).await.len(),
        2,
        "the existing primitive still retains keyless evidence"
    );

    let dormant_at = Utc::now() - Duration::hours(1);
    sqlx::query("UPDATE workspaces SET dormant_at = $2 WHERE id = $1")
        .bind(f.secondary.workspace_id)
        .bind(dormant_at)
        .execute(&f.pool)
        .await
        .expect("mark dormant");
    let dormant_before = f.lifecycle(f.secondary.workspace_id).await;
    f.report(&f.secondary, "working").await;
    f.report(&f.secondary, "complete").await;
    assert_eq!(
        f.lifecycle(f.secondary.workspace_id).await,
        dormant_before,
        "dormant workspace is not resurrected and its deadline does not move"
    );
    assert_eq!(f.pings(f.secondary.workspace_id).await.len(), 2);
    f.finish().await;
}

#[tokio::test]
async fn authentication_validation_and_ownership_bind_every_bump() {
    let Some(f) = Fixture::start("app-status-identity").await else {
        return;
    };
    f.report(&f.primary, "working").await;
    let primary_pings = f.pings(f.primary.workspace_id).await;
    assert_eq!(primary_pings.len(), 1);
    assert_ping_identity(&primary_pings[0], &f.primary);

    let (status, body) = f
        .post_status(&f.primary.token, f.secondary.app_id, "working")
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(f.status_count(f.secondary.app_id).await, 0);
    assert!(f.pings(f.secondary.workspace_id).await.is_empty());
    assert_eq!(f.pings(f.primary.workspace_id).await.len(), 1);

    f.report(&f.secondary, "working").await;
    let secondary_pings = f.pings(f.secondary.workspace_id).await;
    assert_eq!(secondary_pings.len(), 1);
    assert_ping_identity(&secondary_pings[0], &f.secondary);
    assert_ne!(secondary_pings[0].user_id, primary_pings[0].user_id);

    // Client-supplied identity fields are not merely ignored: the existing
    // deny-unknown-fields wire contract rejects them before any write.
    let (status, body) = f
        .post_json(
            &f.primary.token,
            json!({
                "app_id": f.primary.app_id.to_string(),
                "state": "working",
                "workspace_id": f.secondary.workspace_id.to_string(),
                "user_id": f.secondary.owner_id.to_string(),
            }),
        )
        .await;
    assert!(status.is_client_error(), "{status}: {body}");
    let (status, body) = f
        .post_status(&f.primary.token, f.primary.app_id, "paused")
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = f
        .post_json(
            &f.primary.token,
            json!({ "app_id": "not-a-uuid", "state": "idle" }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(f.status_count(f.primary.app_id).await, 1);
    assert_eq!(f.status_count(f.secondary.app_id).await, 1);
    assert_eq!(f.pings(f.primary.workspace_id).await.len(), 1);
    assert_eq!(f.pings(f.secondary.workspace_id).await.len(), 1);
    f.finish().await;
}

#[tokio::test]
async fn activity_failure_preserves_status_and_rolls_back_only_activity() {
    let Some(f) = Fixture::start("app-status-bump-failure").await else {
        return;
    };
    let before = f.lifecycle(f.primary.workspace_id).await;
    sqlx::query(
        r#"CREATE FUNCTION reject_activity_ping() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN
               RAISE EXCEPTION 'forced app-status activity failure';
           END;
           $$"#,
    )
    .execute(&f.pool)
    .await
    .expect("create failure function");
    sqlx::query(
        "CREATE TRIGGER reject_activity_ping_trigger BEFORE INSERT ON workspace_usage_pings \
         FOR EACH ROW EXECUTE FUNCTION reject_activity_ping()",
    )
    .execute(&f.pool)
    .await
    .expect("create failure trigger");

    // bump_best_effort logs the database error. The already-committed status
    // and its 204 survive, while the activity transaction leaves no partial
    // ping or lifecycle move behind.
    f.report(&f.primary, "working").await;
    assert_eq!(f.status_count(f.primary.app_id).await, 1);
    assert_eq!(f.latest_state(f.primary.app_id).await, "working");
    assert!(f.pings(f.primary.workspace_id).await.is_empty());
    assert_eq!(f.lifecycle(f.primary.workspace_id).await, before);

    sqlx::query("DROP TRIGGER reject_activity_ping_trigger ON workspace_usage_pings")
        .execute(&f.pool)
        .await
        .expect("remove failure trigger");
    f.report(&f.primary, "idle").await;
    assert_eq!(f.status_count(f.primary.app_id).await, 2);
    assert_eq!(f.pings(f.primary.workspace_id).await.len(), 1);
    let recovered = f.lifecycle(f.primary.workspace_id).await;
    assert!(recovered.last_used_at > before.last_used_at);
    assert!(
        recovered.deadline_at.expect("recovered deadline") > before.deadline_at.expect("seeded")
    );
    f.finish().await;
}

#[tokio::test]
async fn failed_status_insert_never_reaches_activity() {
    let Some(f) = Fixture::start("app-status-insert-failure").await else {
        return;
    };
    let before = f.lifecycle(f.primary.workspace_id).await;
    sqlx::query(
        r#"CREATE FUNCTION reject_app_status_insert() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN
               RAISE EXCEPTION 'forced app-status insert failure';
           END;
           $$"#,
    )
    .execute(&f.pool)
    .await
    .expect("create failure function");
    sqlx::query(
        "CREATE TRIGGER reject_app_status_insert_trigger \
         BEFORE INSERT ON workspace_app_statuses \
         FOR EACH ROW EXECUTE FUNCTION reject_app_status_insert()",
    )
    .execute(&f.pool)
    .await
    .expect("create failure trigger");

    let (status, body) = f
        .post_status(&f.primary.token, f.primary.app_id, "working")
        .await;
    assert!(status.is_server_error(), "{status}: {body}");
    assert_eq!(f.status_count(f.primary.app_id).await, 0);
    assert!(f.pings(f.primary.workspace_id).await.is_empty());
    assert_eq!(f.lifecycle(f.primary.workspace_id).await, before);
    f.finish().await;
}

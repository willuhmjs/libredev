//! Postgres integration coverage for build timing projection and reads.
//!
//! These tests use the same fake-daemon terminal payload + projector path as
//! the build resource suite. Postgres availability is classified by TestPg;
//! unavailable databases skip rather than weakening the assertions.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use chrono::{DateTime, Utc};
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_server::AppState;
use libredev_server::agents::{EphemeralKeyRing, RingEntry};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::builds::{BuildProjector, PepperedAgentTokenHasher};
use libredev_server::{builds, workspaces};
use prost::Message as _;
use serde_json::{Value, json};
use sqlx::Row as _;
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const ROOT_KEY: [u8; 32] = [9_u8; 32];

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    addr: SocketAddr,
    session_token: String,
    other_session_token: String,
    server: tokio::task::JoinHandle<()>,
    template_id: Uuid,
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

        let config = libredev_config::Deployment {
            access_url: Some(url::Url::parse("http://control.test/").expect("access url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let auth_user = auth_store
            .create_user(
                "ada@example.com",
                "ada",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create auth user");
        let other_user = auth_store
            .create_user(
                "other@example.com",
                "other",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create other auth user");
        let issued = auth
            .issue_session(&auth_user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");
        let other_issued = auth
            .issue_session(&other_user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue other session");

        let user_id = auth_user.id;
        let other_user_id = other_user.id;
        let organization_id = Uuid::now_v7();
        let template_id = Uuid::now_v7();
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        for (id, username, email) in [
            (user_id, "ada", "ada@example.com"),
            (other_user_id, "other", "other@example.com"),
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
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user_id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  workspace_tags, completed_at)
             VALUES ($1, $2, $2, 'template_version_import', 'terraform', '{}'::jsonb,
                      '{\"scope\": \"organization\"}'::jsonb, now())",
        )
        .bind(import_job_id)
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("seed import job");
        let file_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(file_id)
        .bind(format!("seed-{version_id}"))
        .bind(user_id)
        .bind(b"seed-source-archive".to_vec())
        .execute(&pool)
        .await
        .expect("seed source file");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id,
                  source_file_id)
             VALUES ($1, $2, $3, 'v1', $4, $5, $6)",
        )
        .bind(version_id)
        .bind(template_id)
        .bind(organization_id)
        .bind(user_id)
        .bind(import_job_id)
        .bind(file_id)
        .execute(&pool)
        .await
        .expect("seed version");
        sqlx::query(
            "INSERT INTO templates
                 (id, organization_id, name, provisioner, active_version_id, created_by)
             VALUES ($1, $2, 'dev', 'terraform', $3, $4)",
        )
        .bind(template_id)
        .bind(organization_id)
        .bind(version_id)
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("seed template");
        sqlx::query(
            "INSERT INTO quota_policies (owner_id, organization_id, allowance_credits)
             VALUES ($1, $2, 100)",
        )
        .bind(user_id)
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("seed credit allowance");

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
                    .merge(builds::routes())
                    .layer(AddExtensionLayer::new(auth))
                    .with_state(state.clone()),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Some(Self {
            pg,
            fresh,
            pool,
            addr,
            session_token: issued.token,
            other_session_token: other_issued.token,
            server,
            template_id,
        })
    }

    async fn finish(self) {
        let Self {
            pg: _pg,
            fresh,
            pool,
            server,
            ..
        } = self;
        server.abort();
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }

    async fn request_as(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
        token: &str,
    ) -> reqwest::Response {
        let mut request = reqwest::Client::new()
            .request(method, format!("http://{}{path}", self.addr))
            .bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        request.send().await.expect("request")
    }

    async fn json_as(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
        token: &str,
    ) -> (StatusCode, Value) {
        let response = self.request_as(method.clone(), path, body, token).await;
        let status = response.status();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
    }

    async fn json_of(&self, method: reqwest::Method, path: &str) -> (StatusCode, Value) {
        self.json_as(method, path, None, &self.session_token).await
    }

    async fn create_workspace(&self, name: &str) -> Value {
        let (status, value) = self
            .json_as(
                reqwest::Method::POST,
                "/api/v1/workspaces",
                Some(json!({ "name": name, "template_id": self.template_id })),
                &self.session_token,
            )
            .await;
        assert!(status.is_success(), "create workspace: {value}");
        value
    }

    async fn job_for_build(&self, build_id: Uuid) -> Uuid {
        sqlx::query_scalar("SELECT job_id FROM workspace_builds WHERE id = $1")
            .bind(build_id)
            .fetch_one(&self.pool)
            .await
            .expect("job id")
    }

    async fn complete(&self, job_id: Uuid, completed: pb::CompletedWorkspaceBuild) {
        let payload = pb::CompletedJob {
            job_id: job_id.to_string(),
            r#type: Some(pb::completed_job::Type::WorkspaceBuild(completed)),
        }
        .encode_to_vec();
        sqlx::query(
            "UPDATE provisioner_jobs
             SET started_at = COALESCE(started_at, now() - interval '1 minute'),
                 completed_at = now(), error = '', terminal_payload = $2
             WHERE id = $1",
        )
        .bind(job_id)
        .bind(&payload)
        .execute(&self.pool)
        .await
        .expect("terminalize job");
    }

    async fn fail(&self, job_id: Uuid, failed: pb::FailedWorkspaceBuild) {
        let payload = pb::FailedJob {
            job_id: job_id.to_string(),
            error: "apply failed".into(),
            error_code: String::new(),
            r#type: Some(pb::failed_job::Type::WorkspaceBuild(failed)),
        }
        .encode_to_vec();
        sqlx::query(
            "UPDATE provisioner_jobs
             SET started_at = COALESCE(started_at, now() - interval '1 minute'),
                 completed_at = now(), error = 'apply failed', terminal_payload = $2
             WHERE id = $1",
        )
        .bind(job_id)
        .bind(&payload)
        .execute(&self.pool)
        .await
        .expect("terminalize failed job");
    }

    fn projector(&self) -> BuildProjector {
        BuildProjector::new(
            self.pool.clone(),
            Arc::new(PepperedAgentTokenHasher::new(projector_keyring())),
        )
    }
}

fn projector_keyring() -> Arc<EphemeralKeyRing> {
    Arc::new(EphemeralKeyRing::new(
        vec![RingEntry {
            seq: 1,
            root_key: ROOT_KEY,
            deletes_at: None,
        }],
        1,
    ))
}

fn timestamp(value: DateTime<Utc>) -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: value.timestamp(),
        nanos: i32::try_from(value.timestamp_subsec_nanos()).unwrap_or(0),
    }
}

fn timing(stage: &str, started_at: DateTime<Utc>, ended_at: DateTime<Utc>) -> pb::Timing {
    pb::Timing {
        stage: stage.into(),
        action: "create".into(),
        section: String::new(),
        duration_ms: (ended_at - started_at).num_milliseconds(),
        start: Some(timestamp(started_at)),
        end: Some(timestamp(ended_at)),
        source: "terraform".into(),
        resource: format!("libredev_instance.{stage}"),
    }
}

fn completed(timings: Vec<pb::Timing>) -> pb::CompletedWorkspaceBuild {
    pb::CompletedWorkspaceBuild {
        timings,
        ..Default::default()
    }
}

fn build_ids(created: &Value) -> (Uuid, Uuid) {
    (
        Uuid::parse_str(created["id"].as_str().expect("workspace id")).expect("workspace uuid"),
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("build id"))
            .expect("build uuid"),
    )
}

#[tokio::test]
async fn successful_projection_persists_timings_and_replay_is_idempotent() {
    let Some(f) = Fixture::start("build_timings_success").await else {
        return;
    };
    let created = f.create_workspace("dev").await;
    let (_, build_id) = build_ids(&created);
    let job_id = f.job_for_build(build_id).await;
    let started = Utc::now() - chrono::Duration::seconds(20);
    let ended = started + chrono::Duration::seconds(5);
    let payload = completed(vec![timing("apply", started, ended)]);
    f.complete(job_id, payload.clone()).await;

    assert!(f.projector().project_job(job_id).await.expect("project"));
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM provisioner_job_timings WHERE job_id = $1")
            .bind(job_id)
            .fetch_one(&f.pool)
            .await
            .expect("timing count");
    assert_eq!(count, 1);
    let row = sqlx::query("SELECT stage, source, action, resource, started_at, ended_at FROM provisioner_job_timings WHERE job_id = $1")
        .bind(job_id)
        .fetch_one(&f.pool)
        .await
        .expect("timing row");
    assert_eq!(row.try_get::<String, _>("stage").expect("stage"), "apply");
    assert_eq!(
        row.try_get::<String, _>("source").expect("source"),
        "terraform"
    );
    assert_eq!(
        row.try_get::<DateTime<Utc>, _>("started_at")
            .expect("start")
            .timestamp_micros(),
        started.timestamp_micros()
    );
    assert_eq!(
        row.try_get::<DateTime<Utc>, _>("ended_at")
            .expect("end")
            .timestamp_micros(),
        ended.timestamp_micros()
    );

    assert!(!f.projector().project_job(job_id).await.expect("replay"));
    let count_after_replay: i64 =
        sqlx::query_scalar("SELECT count(*) FROM provisioner_job_timings WHERE job_id = $1")
            .bind(job_id)
            .fetch_one(&f.pool)
            .await
            .expect("timing count after replay");
    assert_eq!(count_after_replay, count);

    // A newer terminal payload replaces the set rather than appending a
    // duplicate copy, even when the payload is byte-identical.
    sqlx::query(
        "UPDATE provisioner_jobs SET completed_at = now() + interval '1 second' WHERE id = $1",
    )
    .bind(job_id)
    .execute(&f.pool)
    .await
    .expect("reterminalize");
    assert!(f.projector().project_job(job_id).await.expect("reproject"));
    let count_after_reproject: i64 =
        sqlx::query_scalar("SELECT count(*) FROM provisioner_job_timings WHERE job_id = $1")
            .bind(job_id)
            .fetch_one(&f.pool)
            .await
            .expect("timing count after reproject");
    assert_eq!(count_after_reproject, 1);
    f.finish().await;
}

#[tokio::test]
async fn failed_projection_keeps_timings_without_partial_state() {
    let Some(f) = Fixture::start("build_timings_failed").await else {
        return;
    };
    let created = f.create_workspace("dev").await;
    let (_, build_id) = build_ids(&created);
    let job_id = f.job_for_build(build_id).await;
    let started = Utc::now() - chrono::Duration::seconds(10);
    let ended = started + chrono::Duration::seconds(2);
    f.fail(
        job_id,
        pb::FailedWorkspaceBuild {
            state: Vec::new(),
            timings: vec![timing("apply", started, ended)],
        },
    )
    .await;
    assert!(
        f.projector()
            .project_job(job_id)
            .await
            .expect("project failure")
    );
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM provisioner_job_timings WHERE job_id = $1")
            .bind(job_id)
            .fetch_one(&f.pool)
            .await
            .expect("failed timing count");
    assert_eq!(count, 1);
    let state: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT provisioner_state FROM workspace_builds WHERE id = $1")
            .bind(build_id)
            .fetch_one(&f.pool)
            .await
            .expect("failed state");
    assert!(state.is_none() || state.as_deref().is_some_and(|bytes| bytes.is_empty()));
    assert!(
        !f.projector()
            .project_job(job_id)
            .await
            .expect("failure replay")
    );
    f.finish().await;
}

#[tokio::test]
async fn aggregation_routes_are_build_scoped_and_latest_workspace_uses_latest_build() {
    let Some(f) = Fixture::start("build_timings_aggregation").await else {
        return;
    };
    let created = f.create_workspace("dev").await;
    let (workspace_id, first_build_id) = build_ids(&created);
    let first_job_id = f.job_for_build(first_build_id).await;
    let resource_id = Uuid::now_v7();
    let agent_id = Uuid::now_v7();
    let script_id = Uuid::now_v7();
    let started = Utc::now() - chrono::Duration::seconds(30);
    let ended = started + chrono::Duration::seconds(5);
    f.complete(
        first_job_id,
        pb::CompletedWorkspaceBuild {
            timings: vec![timing("apply", started, ended)],
            resources: vec![pb::Resource {
                id: resource_id.to_string(),
                name: "main".into(),
                r#type: "libredev_instance".into(),
                agents: vec![pb::Agent {
                    id: agent_id.to_string(),
                    name: "main".into(),
                    resource_id: resource_id.to_string(),
                    scripts: vec![pb::Script {
                        id: script_id.to_string(),
                        display_name: "Install".into(),
                        script: "true".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        },
    )
    .await;
    assert!(
        f.projector()
            .project_job(first_job_id)
            .await
            .expect("project first")
    );
    let connected = Utc::now() - chrono::Duration::seconds(20);
    sqlx::query("UPDATE workspace_agents SET created_at = $2, first_connected_at = $3, last_connected_at = $3 WHERE id = $1")
        .bind(agent_id)
        .bind(started)
        .bind(connected)
        .execute(&f.pool)
        .await
        .expect("seed connection");
    for (offset, status, exit_code) in [(-10, "exit_failure", 1), (-5, "ok", 0)] {
        sqlx::query(
            "INSERT INTO workspace_agent_script_timings
                 (workspace_agent_script_id, stage, started_at, ended_at, status, exit_code)
             VALUES ($1, 'start', $2, $3, $4, $5)",
        )
        .bind(script_id)
        .bind(started + chrono::Duration::seconds(offset))
        .bind(started + chrono::Duration::seconds(offset + 1))
        .bind(status)
        .bind(exit_code)
        .execute(&f.pool)
        .await
        .expect("seed script timing");
    }

    let (status, first) = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/builds/{first_build_id}/timings"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "build timings: {first}");
    assert_eq!(
        first["provisioner_timings"]
            .as_array()
            .expect("provisioner")
            .len(),
        1
    );
    assert_eq!(
        first["agent_script_timings"]
            .as_array()
            .expect("scripts")
            .len(),
        1
    );
    assert_eq!(first["agent_script_timings"][0]["status"], "ok");
    assert_eq!(first["agent_connection_timings"][0]["stage"], "connect");

    let (status, latest) = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace_id}/timings"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "workspace timings: {latest}");
    assert_eq!(latest["provisioner_timings"], first["provisioner_timings"]);

    // A second build has no agent rows. The latest-workspace response must
    // not leak the first build's scripts or connections into it.
    let (status, second_build) = f
        .json_as(
            reqwest::Method::POST,
            &format!("/api/v1/workspaces/{workspace_id}/builds"),
            Some(json!({ "transition": "start" })),
            &f.session_token,
        )
        .await;
    assert!(status.is_success(), "enqueue second build: {second_build}");
    let second_build_id = Uuid::parse_str(second_build["id"].as_str().expect("second build id"))
        .expect("second build uuid");
    let second_job_id = f.job_for_build(second_build_id).await;
    f.complete(
        second_job_id,
        completed(vec![timing("plan", started, ended)]),
    )
    .await;
    assert!(
        f.projector()
            .project_job(second_job_id)
            .await
            .expect("project second")
    );
    let (status, latest) = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace_id}/timings"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "latest timings: {latest}");
    assert_eq!(latest["provisioner_timings"][0]["stage"], "plan");
    assert_eq!(latest["agent_script_timings"], json!([]));
    assert_eq!(latest["agent_connection_timings"], json!([]));

    // The exact old build remains readable and still has its own agent rows.
    let (status, old) = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/builds/{first_build_id}/timings"),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        old["agent_script_timings"]
            .as_array()
            .expect("old scripts")
            .len(),
        1
    );

    let (status, _) = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/builds/{}/timings", Uuid::now_v7()),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .json_as(
            reqwest::Method::GET,
            &format!("/api/v1/builds/{first_build_id}/timings"),
            None,
            &f.other_session_token,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "cross-user build read is hidden"
    );
    let (status, _) = f
        .json_as(
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace_id}/timings"),
            None,
            &f.other_session_token,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "cross-user workspace read is hidden"
    );
    f.finish().await;
}

//! Real-Postgres integration tests for the workspace/build control plane:
//! creation with the atomic first-build enqueue, the active-build guard,
//! completion projection (state, resources, agents, auth token hashes),
//! dormancy clearing, list views, orphan delete with secret clearing, failed
//! projection, and the SSE build-logs stream.
//!
//! Jobs are terminalized directly in SQL the way `PgStore::complete_job` /
//! `fail_job` do (terminal prost payload + `completed_at`); the projector is
//! then exercised as the standalone seam it is (transport gap: no completion
//! hook exists yet, see the module docs of `libredev_server::builds::project`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_server::AppState;
use libredev_server::agents::{EphemeralKeyRing, KeyRing as _, RingEntry};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::builds::{BuildProjector, PepperedAgentTokenHasher};
use libredev_server::{builds, workspaces};
use prost::Message as _;
use serde_json::json;
use sqlx::Row;
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const ROOT_KEY: [u8; 32] = [7_u8; 32];

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    addr: SocketAddr,
    session_token: String,
    server: tokio::task::JoinHandle<()>,
    // Seed ids retained for diagnostics; asserted via HTTP surfaces instead.
    #[allow(dead_code)]
    user_id: Uuid,
    #[allow(dead_code)]
    organization_id: Uuid,
    template_id: Uuid,
    #[allow(dead_code)]
    version_id: Uuid,
    #[allow(dead_code)]
    import_job_id: Uuid,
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

        // HTTP surface first: the seeded database user must share the authn
        // user id so display joins and membership checks line up.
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
        let issued = auth
            .issue_session(&auth_user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");

        let user_id = auth_user.id;
        let organization_id = Uuid::now_v7();
        let template_id = Uuid::now_v7();
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, 'ada', 'ada@example.com', 'active')")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("seed user");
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

        // HTTP surface with the real pool attached.
        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
                    .merge(builds::routes_with_log_poll(Duration::from_millis(20)))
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
            server,
            user_id: auth_user.id,
            organization_id,
            template_id,
            version_id,
            import_job_id,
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

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> reqwest::Response {
        let mut request = reqwest::Client::new()
            .request(method, self.url(path))
            .bearer_auth(&self.session_token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        request.send().await.expect("request")
    }

    async fn json_of(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let response = self.request(method.clone(), path, body).await;
        let status = response.status();
        let value: serde_json::Value = response.json().await.unwrap_or_else(|error| {
            panic!("{method} {path} status {status}: body parse failed: {error}")
        });
        assert!(status.is_success(), "{method} {path} -> {status}: {value}");
        value
    }

    async fn create_workspace(&self, name: &str) -> serde_json::Value {
        self.json_of(
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({ "name": name, "template_id": self.template_id })),
        )
        .await
    }

    async fn post_build(
        &self,
        workspace_id: Uuid,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let response = self
            .request(
                reqwest::Method::POST,
                &format!("/api/v1/workspaces/{workspace_id}/builds"),
                Some(body),
            )
            .await;
        let status = response.status();
        let value = response.json().await.unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    async fn job_for_build(&self, build_id: Uuid) -> Uuid {
        sqlx::query_scalar("SELECT job_id FROM workspace_builds WHERE id = $1")
            .bind(build_id)
            .fetch_one(&self.pool)
            .await
            .expect("job id")
    }

    async fn decode_build_job(&self, build_id: Uuid) -> pb::WorkspaceBuildJob {
        let job_id = self.job_for_build(build_id).await;
        let payload: Vec<u8> =
            sqlx::query_scalar("SELECT payload FROM provisioner_jobs WHERE id = $1")
                .bind(job_id)
                .fetch_one(&self.pool)
                .await
                .expect("job payload");
        pb::WorkspaceBuildJob::decode(payload.as_slice()).expect("decode build job")
    }

    /// Terminalize a job the way the provisionerd store does.
    async fn terminalize(&self, job_id: Uuid, payload: &[u8], error: &str) {
        sqlx::query(
            "UPDATE provisioner_jobs
             SET started_at = COALESCE(started_at, now()), completed_at = now(),
                 error = $2, terminal_payload = $3
             WHERE id = $1",
        )
        .bind(job_id)
        .bind(error)
        .bind(payload)
        .execute(&self.pool)
        .await
        .expect("terminalize job");
    }

    async fn complete_with(&self, job_id: Uuid, completed: pb::CompletedWorkspaceBuild) {
        let payload = pb::CompletedJob {
            job_id: job_id.to_string(),
            r#type: Some(pb::completed_job::Type::WorkspaceBuild(completed)),
        }
        .encode_to_vec();
        self.terminalize(job_id, &payload, "").await;
    }

    fn projector(&self) -> BuildProjector {
        BuildProjector::new(
            self.pool.clone(),
            Arc::new(PepperedAgentTokenHasher::new(projector_keyring())),
        )
    }
}

/// The projector's hasher now stores canonical seq-prefixed hashes from the
/// agent keyring (spec 35); tests assert against the same ring.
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

fn empty_build() -> pb::CompletedWorkspaceBuild {
    pb::CompletedWorkspaceBuild {
        state: Vec::new(),
        resources: Vec::new(),
        timings: Vec::new(),
        modules: Vec::new(),
        resource_replacements: Vec::new(),
        daily_cost: 0.0,
    }
}

fn completed_state(state: &[u8]) -> pb::CompletedWorkspaceBuild {
    pb::CompletedWorkspaceBuild {
        state: state.to_vec(),
        ..empty_build()
    }
}

fn empty_terraform_state() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "version": 4,
        "terraform_version": "1.13.2",
        "resources": [],
    }))
    .expect("empty Terraform state")
}

#[tokio::test]
async fn full_lifecycle_with_projection() {
    let Some(f) = Fixture::start("ws_lifecycle").await else {
        return;
    };

    // --- create: workspace + build 1 + job in one step --------------------
    let created = f.create_workspace("dev").await;
    assert_eq!(created["status"], "pending");
    assert_eq!(created["latest_build"]["build_number"], 1);
    assert_eq!(created["latest_build"]["transition"], "start");
    assert_eq!(created["latest_build"]["job"]["status"], "pending");
    let workspace_id = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    let build_id =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("id")).expect("uuid");
    let job_id = f.job_for_build(build_id).await;

    // The job payload mirrors the provisionerd column contract.
    let row = sqlx::query(
        "SELECT payload, tags, initiator_kind, initiator_name,
                job_type::text AS kind, provisioner::text AS provisioner,
                template_source_archive
         FROM provisioner_jobs WHERE id = $1",
    )
    .bind(job_id)
    .fetch_one(&f.pool)
    .await
    .expect("job row");
    let payload: Vec<u8> = row.try_get("payload").expect("payload");
    // The daemon claims jobs, not files: the build job carries a copy of the
    // version's source archive so tofu plans against the template module
    // instead of an empty directory.
    let archive: Vec<u8> = row
        .try_get("template_source_archive")
        .expect("template source archive");
    assert_eq!(archive, b"seed-source-archive");
    let job = pb::WorkspaceBuildJob::decode(payload.as_slice()).expect("decode job payload");
    assert_eq!(job.workspace_name, "dev");
    assert_eq!(job.workspace_build_id, build_id.to_string());
    assert_eq!(job.transition, pb::WorkspaceTransition::Start as i32);
    let metadata = job.metadata.expect("metadata");
    assert_eq!(metadata.build_number, 1);
    assert_eq!(metadata.workspace_id, workspace_id.to_string());
    assert_eq!(metadata.access_url, "http://control.test/");
    let kind: String = row.try_get("kind").expect("kind");
    assert_eq!(kind, "workspace_build");
    let initiator_kind: String = row.try_get("initiator_kind").expect("initiator kind");
    assert_eq!(initiator_kind, "human");
    let initiator_name: String = row.try_get("initiator_name").expect("initiator name");
    assert_eq!(initiator_name, "ada");
    let tags: serde_json::Value = row.try_get("tags").expect("tags");
    assert_eq!(tags["scope"], "organization"); // copied from the import job

    // --- active-build guard -----------------------------------------------
    let (status, body) = f
        .post_build(workspace_id, json!({ "transition": "start" }))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["code"], "CONFLICT");
    assert_eq!(body["message"], "A workspace build is already active.");

    // --- fake daemon completion with agent tokens in state ----------------
    let agent_id = Uuid::now_v7();
    let resource_id = Uuid::now_v7();
    let agent_token = libredev_agent_token::AgentToken::generate().expect("token");
    let state_json = json!({
        "version": 4,
        "terraform_version": "1.9.8",
        "resources": [
            {
                "mode": "managed", "type": "libredev_agent", "name": "instances",
                "instances": [{
                    "attributes": {
                        "id": agent_id.to_string(),
                        "name": "agent-1",
                        "token": agent_token.as_str(),
                    }
                }]
            },
            {
                "mode": "managed", "type": "libredev_instance", "name": "main",
                "instances": [{ "attributes": { "id": resource_id.to_string() } }]
            }
        ]
    });
    let state_bytes = serde_json::to_vec(&state_json).expect("state bytes");
    f.complete_with(
        job_id,
        pb::CompletedWorkspaceBuild {
            state: state_bytes.clone(),
            resources: vec![pb::Resource {
                id: resource_id.to_string(),
                name: "main".into(),
                r#type: "libredev_instance".into(),
                agents: vec![pb::Agent {
                    id: agent_id.to_string(),
                    instance_id: "i-1".into(),
                    resource_id: resource_id.to_string(),
                    arch: "amd64".into(),
                    operating_system: "linux".into(),
                    apps: Vec::new(),
                    scripts: Vec::new(),
                    display_apps: Vec::new(),
                }],
                instance_type: "t3.medium".into(),
                arch: "amd64".into(),
                daily_cost: 5.4,
            }],
            timings: Vec::new(),
            modules: vec![pb::Module {
                key: "module.main".into(),
                source: "registry/dev/main".into(),
                version: "1.0.0".into(),
                direct: true,
            }],
            resource_replacements: Vec::new(),
            daily_cost: 5.4,
        },
    )
    .await;

    let projector = f.projector();
    assert_eq!(projector.project_pending(10).await.expect("sweep"), 1);
    assert!(
        !projector.project_job(job_id).await.expect("replay"),
        "reprojection must no-op"
    );

    let agent: sqlx::postgres::PgRow = sqlx::query(
        "SELECT auth_token_hash, name, architecture, operating_system, resource_id
         FROM workspace_agents WHERE id = $1",
    )
    .bind(agent_id)
    .fetch_one(&f.pool)
    .await
    .expect("projected agent");
    let expected_hash = projector_keyring().hash(&agent_token).expect("hash");
    let stored_hash: Vec<u8> = agent.try_get("auth_token_hash").expect("hash");
    assert_eq!(stored_hash, expected_hash);
    let name: String = agent.try_get("name").expect("name");
    assert_eq!(name, "agent-1"); // lifted from state attributes

    let resource_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM workspace_resources WHERE job_id = $1")
            .bind(job_id)
            .fetch_one(&f.pool)
            .await
            .expect("resource count");
    assert_eq!(resource_count, 1);
    let module_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM workspace_modules WHERE job_id = $1")
            .bind(job_id)
            .fetch_one(&f.pool)
            .await
            .expect("module count");
    assert_eq!(module_count, 1);
    let stored_state: Vec<u8> =
        sqlx::query_scalar("SELECT provisioner_state FROM workspace_builds WHERE id = $1")
            .bind(build_id)
            .fetch_one(&f.pool)
            .await
            .expect("state");
    assert_eq!(stored_state, state_bytes);

    let build_view = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/builds/{build_id}"),
            None,
        )
        .await;
    assert_eq!(build_view["status"], "running");
    assert_eq!(build_view["job"]["status"], "succeeded");
    assert_eq!(build_view["daily_cost_ms"], 5);
    let workspace_view = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace_id}"),
            None,
        )
        .await;
    assert_eq!(workspace_view["status"], "running");
    assert_eq!(workspace_view["latest_build"]["build_number"], 1);

    // --- stop build ---------------------------------------------------------
    let (status, stop_view) = f
        .post_build(workspace_id, json!({ "transition": "stop" }))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(stop_view["build_number"], 2);
    let stop_build_id = Uuid::parse_str(stop_view["id"].as_str().expect("id")).expect("uuid");
    let stop_job_id = f.job_for_build(stop_build_id).await;
    // A secret injected by the first build must be cleared by orphan delete
    // later in this test.
    sqlx::query(
        "INSERT INTO workspace_secrets
             (workspace_id, workspace_build_id, name, value, env_name, source)
         VALUES ($1, $2, 'db_password', 'plaintext', 'DB_PASSWORD', 'request')",
    )
    .bind(workspace_id)
    .bind(build_id)
    .execute(&f.pool)
    .await
    .expect("seed secret");
    f.complete_with(stop_job_id, empty_build()).await;
    assert_eq!(projector.project_pending(10).await.expect("sweep stop"), 1);
    let workspace_view = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace_id}"),
            None,
        )
        .await;
    assert_eq!(workspace_view["status"], "stopped");
    let live_agents: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM workspace_agents WHERE id = $1 AND deleted_at IS NULL)",
    )
    .bind(agent_id)
    .fetch_one(&f.pool)
    .await
    .expect("agent liveness");
    assert!(!live_agents, "a successful stop retires prior-build agents");

    // --- dormant clear on the next start -----------------------------------
    sqlx::query("UPDATE workspaces SET dormant_at = now() WHERE id = $1")
        .bind(workspace_id)
        .execute(&f.pool)
        .await
        .expect("force dormant");
    // R3.2 enforcement is live: the projection stamped a 5 ms daily cost on
    // the first start and settling left real uptime, so grant a budget and
    // keep this lifecycle test about lifecycle, not quota.
    sqlx::query(
        "INSERT INTO quota_policies (owner_id, organization_id, allowance_ms)
         VALUES ($1, $2, 3_600_000)
         ON CONFLICT (owner_id, organization_id)
         DO UPDATE SET allowance_ms = EXCLUDED.allowance_ms",
    )
    .bind(f.user_id)
    .bind(f.organization_id)
    .execute(&f.pool)
    .await
    .expect("seed quota allowance");
    let (status, start_view) = f
        .post_build(workspace_id, json!({ "transition": "start" }))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(start_view["build_number"], 3);
    let dormant: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT dormant_at FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_one(&f.pool)
            .await
            .expect("dormant_at");
    assert!(dormant.is_none(), "start clears dormant_at atomically");
    let start_build_id = Uuid::parse_str(start_view["id"].as_str().expect("id")).expect("uuid");
    let start_job_id = f.job_for_build(start_build_id).await;
    f.complete_with(start_job_id, empty_build()).await;
    assert_eq!(projector.project_pending(10).await.expect("sweep start"), 1);

    // --- list + build history ----------------------------------------------
    let list = f
        .json_of(reqwest::Method::GET, "/api/v1/workspaces", None)
        .await;
    assert!(
        list["next_cursor"].is_null(),
        "a single-page list carries no cursor"
    );
    let items = list["items"].as_array().expect("page items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["latest_build"]["build_number"], 3);
    let history = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace_id}/builds"),
            None,
        )
        .await;
    let history = history.as_array().expect("array");
    assert_eq!(history.len(), 3);
    assert_eq!(history[0]["build_number"], 3); // newest first

    // --- orphan delete -------------------------------------------------------
    let response = f
        .request(
            reqwest::Method::DELETE,
            &format!("/api/v1/workspaces/{workspace_id}?orphan=true"),
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let deleted: bool =
        sqlx::query_scalar("SELECT deleted_at IS NOT NULL FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_one(&f.pool)
            .await
            .expect("deleted flag");
    assert!(deleted, "orphan delete soft-deletes the workspace");
    let orphan = sqlx::query(
        "SELECT j.completed_at IS NOT NULL AS done, j.terminal_payload
         FROM workspace_builds b JOIN provisioner_jobs j ON j.id = b.job_id
         WHERE b.workspace_id = $1 AND b.build_number = 4",
    )
    .bind(workspace_id)
    .fetch_one(&f.pool)
    .await
    .expect("orphan job");
    let done: bool = orphan.try_get("done").expect("done");
    assert!(done, "orphan delete completes its job immediately");
    let terminal: Vec<u8> = orphan.try_get("terminal_payload").expect("terminal");
    pb::CompletedJob::decode(terminal.as_slice()).expect("orphan terminal decodes");
    let secret_row =
        sqlx::query("SELECT value, cleared_at FROM workspace_secrets WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_one(&f.pool)
            .await
            .expect("secret row");
    let value: Option<String> = secret_row.try_get("value").expect("value");
    let cleared_at: Option<chrono::DateTime<chrono::Utc>> =
        secret_row.try_get("cleared_at").expect("cleared_at");
    assert_eq!(value, None, "orphan delete clears secret values");
    assert!(cleared_at.is_some(), "cleared_at is stamped");
    let missing = f
        .request(
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace_id}"),
            None,
        )
        .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    f.finish().await;
}

#[tokio::test]
async fn build_pin_uses_terminal_state_before_projection() {
    let Some(f) = Fixture::start("ws_pin_terminal").await else {
        return;
    };
    let created = f.create_workspace("pin").await;
    let workspace_id = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    let first_build =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("id")).expect("uuid");
    let first_state = b"first-start-state".to_vec();
    f.complete_with(
        f.job_for_build(first_build).await,
        completed_state(&first_state),
    )
    .await;
    assert_eq!(
        f.projector()
            .project_pending(10)
            .await
            .expect("first sweep"),
        1
    );

    // Complete the stop, but do not run the resource projector. The API can
    // already report stopped and release the active-build guard here.
    let (status, stop) = f
        .post_build(workspace_id, json!({ "transition": "stop" }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "stop: {stop}");
    let stop_build = Uuid::parse_str(stop["id"].as_str().expect("stop id")).expect("uuid");
    let stop_state = empty_terraform_state();
    f.complete_with(
        f.job_for_build(stop_build).await,
        completed_state(&stop_state),
    )
    .await;
    let projected: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT provisioner_state FROM workspace_builds WHERE id = $1")
            .bind(stop_build)
            .fetch_one(&f.pool)
            .await
            .expect("stop projection column");
    assert!(projected.is_none(), "the stop is deliberately unprojected");

    // Enqueue in the completion/projection gap. The new start must inherit
    // the stop's durable empty-state document, not the pre-stop start state.
    let (status, start) = f
        .post_build(workspace_id, json!({ "transition": "start" }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "start: {start}");
    let start_build = Uuid::parse_str(start["id"].as_str().expect("start id")).expect("uuid");
    let job = f.decode_build_job(start_build).await;
    assert_eq!(
        job.state, stop_state,
        "the next build must use terminal state before projection catches up"
    );
    assert_ne!(job.state, first_state);

    f.finish().await;
}

#[tokio::test]
async fn build_pin_uses_unprojected_partial_failure_state() {
    let Some(f) = Fixture::start("ws_pin_partial").await else {
        return;
    };
    let created = f.create_workspace("partial").await;
    let workspace_id = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    let first_build =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("id")).expect("uuid");
    let first_state = b"first-start-state".to_vec();
    f.complete_with(
        f.job_for_build(first_build).await,
        completed_state(&first_state),
    )
    .await;
    assert_eq!(
        f.projector()
            .project_pending(10)
            .await
            .expect("first sweep"),
        1
    );

    let (status, failed) = f
        .post_build(workspace_id, json!({ "transition": "stop" }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "failed stop: {failed}");
    let failed_build = Uuid::parse_str(failed["id"].as_str().expect("failed id")).expect("uuid");
    let failed_job = f.job_for_build(failed_build).await;
    let partial_state = b"partial-stop-state".to_vec();
    let terminal = pb::FailedJob {
        job_id: failed_job.to_string(),
        error: "apply failed".into(),
        error_code: String::new(),
        r#type: Some(pb::failed_job::Type::WorkspaceBuild(
            pb::FailedWorkspaceBuild {
                state: partial_state.clone(),
                timings: Vec::new(),
            },
        )),
    };
    f.terminalize(failed_job, &terminal.encode_to_vec(), "apply failed")
        .await;

    let (status, retry) = f
        .post_build(workspace_id, json!({ "transition": "start" }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "retry: {retry}");
    let retry_build = Uuid::parse_str(retry["id"].as_str().expect("retry id")).expect("uuid");
    let job = f.decode_build_job(retry_build).await;
    assert_eq!(
        job.state, partial_state,
        "partial terminal state must survive the projection gap"
    );
    assert_ne!(job.state, first_state);

    f.finish().await;
}

#[tokio::test]
async fn build_pin_falls_back_through_unprojected_success() {
    let Some(f) = Fixture::start("ws_pin_fallback").await else {
        return;
    };
    let created = f.create_workspace("fallback").await;
    let workspace_id = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    let first_build =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("id")).expect("uuid");
    let first_state = b"unprojected-first-state".to_vec();
    f.complete_with(
        f.job_for_build(first_build).await,
        completed_state(&first_state),
    )
    .await;

    // The newest build failed before applying and has no partial state. The
    // older successful build is also unprojected, so its terminal payload is
    // the only durable source of the fallback baseline.
    let (status, failed) = f
        .post_build(workspace_id, json!({ "transition": "stop" }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "failed stop: {failed}");
    let failed_build = Uuid::parse_str(failed["id"].as_str().expect("failed id")).expect("uuid");
    let failed_job = f.job_for_build(failed_build).await;
    let terminal = pb::FailedJob {
        job_id: failed_job.to_string(),
        error: "plan failed".into(),
        error_code: String::new(),
        r#type: None,
    };
    f.terminalize(failed_job, &terminal.encode_to_vec(), "plan failed")
        .await;

    // A malformed failed payload is treated like the projector treats it:
    // no partial state, rather than a permanent error that blocks retries.
    let (status, malformed) = f
        .post_build(workspace_id, json!({ "transition": "stop" }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "malformed stop: {malformed}");
    let malformed_build =
        Uuid::parse_str(malformed["id"].as_str().expect("malformed id")).expect("uuid");
    let malformed_job = f.job_for_build(malformed_build).await;
    f.terminalize(malformed_job, b"not a protobuf", "plan failed")
        .await;

    let (status, retry) = f
        .post_build(workspace_id, json!({ "transition": "start" }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "retry: {retry}");
    let retry_build = Uuid::parse_str(retry["id"].as_str().expect("retry id")).expect("uuid");
    let job = f.decode_build_job(retry_build).await;
    assert_eq!(
        job.state, first_state,
        "fallback must skip stateless/malformed failures and inspect terminal payloads"
    );

    f.finish().await;
}

#[tokio::test]
async fn failed_build_keeps_partial_state() {
    let Some(f) = Fixture::start("ws_failure").await else {
        return;
    };
    let created = f.create_workspace("flaky").await;
    let build_id =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("id")).expect("uuid");
    let job_id = f.job_for_build(build_id).await;

    let failed = pb::FailedJob {
        job_id: job_id.to_string(),
        error: "terraform apply failed".into(),
        error_code: String::new(),
        r#type: Some(pb::failed_job::Type::WorkspaceBuild(
            pb::FailedWorkspaceBuild {
                state: b"partial-state-bytes".to_vec(),
                timings: Vec::new(),
            },
        )),
    };
    f.terminalize(job_id, &failed.encode_to_vec(), "terraform apply failed")
        .await;

    let projector = f.projector();
    assert!(
        projector
            .project_job(job_id)
            .await
            .expect("project failure")
    );
    let state: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT provisioner_state FROM workspace_builds WHERE id = $1")
            .bind(build_id)
            .fetch_one(&f.pool)
            .await
            .expect("state");
    assert_eq!(state.expect("partial state"), b"partial-state-bytes");

    let build_view = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/builds/{build_id}"),
            None,
        )
        .await;
    assert_eq!(build_view["status"], "failed");
    assert_eq!(build_view["job"]["error"], "terraform apply failed");
    let workspace_id =
        Uuid::parse_str(build_view["workspace_id"].as_str().expect("id")).expect("uuid");
    let workspace_view = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace_id}"),
            None,
        )
        .await;
    assert_eq!(workspace_view["status"], "failed");

    // Retrying a failed build is allowed and gets a fresh build number.
    let (status, retry) = f
        .post_build(workspace_id, json!({ "transition": "start" }))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(retry["build_number"], 2);

    f.finish().await;
}

#[tokio::test]
async fn build_logs_stream_over_sse() {
    let Some(f) = Fixture::start("ws_logs").await else {
        return;
    };
    let created = f.create_workspace("talky").await;
    let build_id =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("id")).expect("uuid");
    let job_id = f.job_for_build(build_id).await;

    for (stage, output) in [
        ("plan", "planning 3 resources"),
        ("apply", "applied 3 resources"),
    ] {
        sqlx::query(
            "INSERT INTO provisioner_job_logs
                 (job_id, source, level, created_at_ms, stage, output)
             VALUES ($1, 'provisioner', 'info', 0, $2, $3)",
        )
        .bind(job_id)
        .bind(stage)
        .bind(output)
        .execute(&f.pool)
        .await
        .expect("seed log");
    }
    // Terminalize so the poll pump drains and ends the stream.
    f.complete_with(job_id, empty_build()).await;

    let response = f
        .request(
            reqwest::Method::GET,
            &format!("/api/v1/builds/{build_id}/logs"),
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.text().await.expect("sse body");
    assert!(body.contains("planning 3 resources"), "body: {body}");
    assert!(body.contains("applied 3 resources"), "body: {body}");
    assert!(body.contains("event: terminal"), "body: {body}");
    assert!(body.contains("\"succeeded\""), "body: {body}");

    f.finish().await;
}

#[tokio::test]
async fn list_pages_filters_and_preserves_visibility() {
    let Some(f) = Fixture::start("ws_list_page").await else {
        return;
    };
    // Created out of list order on purpose: the page order is lower(name).
    for name in ["bravo", "alpha", "charlie"] {
        f.create_workspace(name).await;
    }

    // --- cursor page over the whole list ------------------------------------
    let first = f
        .json_of(reqwest::Method::GET, "/api/v1/workspaces?limit=2", None)
        .await;
    let items = first["items"].as_array().expect("page items");
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["name"], "alpha");
    assert_eq!(items[1]["name"], "bravo");
    let cursor = first["next_cursor"].as_str().expect("second page cursor");

    let second = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/workspaces?limit=2&after={cursor}"),
            None,
        )
        .await;
    let items = second["items"].as_array().expect("page items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["name"], "charlie");
    assert!(
        second["next_cursor"].is_null(),
        "the last page carries no cursor"
    );

    // --- owner and name filters (spec 02: owner=alice&name=dev) -------------
    for owner in ["ada", "me"] {
        let exact = f
            .json_of(
                reqwest::Method::GET,
                &format!("/api/v1/workspaces?owner={owner}&name=bravo"),
                None,
            )
            .await;
        let items = exact["items"].as_array().expect("page items");
        assert_eq!(items.len(), 1, "owner={owner}");
        assert_eq!(items[0]["name"], "bravo");
        assert!(exact["next_cursor"].is_null());
    }
    let named = f
        .json_of(
            reqwest::Method::GET,
            "/api/v1/workspaces?name=charlie",
            None,
        )
        .await;
    assert_eq!(named["items"].as_array().expect("items").len(), 1);

    // Visibility stays caller-scoped: another owner's filter narrows to empty.
    let foreign = f
        .json_of(
            reqwest::Method::GET,
            "/api/v1/workspaces?owner=someone-else&name=alpha",
            None,
        )
        .await;
    assert_eq!(
        foreign["items"].as_array().expect("items"),
        &Vec::<serde_json::Value>::new()
    );
    assert!(foreign["next_cursor"].is_null());

    f.finish().await;
}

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
use libredev_crypto::envelope::Keyring;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_server::AppState;
use libredev_server::agents::{EphemeralKeyRing, KeyRing as _, RingEntry};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::builds::{BuildProjector, PepperedAgentTokenHasher};
use libredev_server::secrets::{DeliveryPolicy, SecretsBudgets, SecretsService};
use libredev_server::{builds, workspaces};
use prost::Message as _;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection as _, PgConnection, Row};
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
        state.secrets = Some(Arc::new(SecretsService::new(
            pool.clone(),
            Keyring::new(1, ROOT_KEY),
            SecretsBudgets::default(),
            DeliveryPolicy::default(),
        )));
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

    async fn seed_inactive_version(&self) -> Uuid {
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  workspace_tags, completed_at)
             VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb,
                     '{}'::jsonb, now())",
        )
        .bind(import_job_id)
        .bind(self.organization_id)
        .bind(self.user_id)
        .execute(&self.pool)
        .await
        .expect("seed inactive import job");
        let source_file_id: Uuid =
            sqlx::query_scalar("SELECT source_file_id FROM template_versions WHERE id = $1")
                .bind(self.version_id)
                .fetch_one(&self.pool)
                .await
                .expect("active source file");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id,
                  source_file_id)
             VALUES ($1, $2, $3, 'v0', $4, $5, $6)",
        )
        .bind(version_id)
        .bind(self.template_id)
        .bind(self.organization_id)
        .bind(self.user_id)
        .bind(import_job_id)
        .bind(source_file_id)
        .execute(&self.pool)
        .await
        .expect("seed inactive version");
        version_id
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

    // The first actual completion is quota-checked too; give this lifecycle
    // test a credit budget before creating the workspace.
    sqlx::query(
        "INSERT INTO quota_policies
             (owner_id, organization_id, allowance_credits, allowance_ms)
         VALUES ($1, $2, 1_000_000, 3_600_000)",
    )
    .bind(f.user_id)
    .bind(f.organization_id)
    .execute(&f.pool)
    .await
    .expect("seed quota allowance");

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
    assert_eq!(tags["owner"], "");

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
                    ..Default::default()
                }],
                instance_type: "t3.medium".into(),
                arch: "amd64".into(),
                daily_cost: 5.0,
                ..Default::default()
            }],
            timings: Vec::new(),
            modules: vec![pb::Module {
                key: "module.main".into(),
                source: "registry/dev/main".into(),
                version: "1.0.0".into(),
                direct: true,
            }],
            resource_replacements: Vec::new(),
            daily_cost: 5.0,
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
    assert_eq!(build_view["daily_cost_credits"], 5);
    assert_eq!(build_view["daily_cost_ms"], serde_json::Value::Null);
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
    // Credit enforcement is live: the projection stamped a 5 credit/day cost
    // on the first start, so grant a budget and keep this test about lifecycle.
    sqlx::query(
        "INSERT INTO quota_policies
             (owner_id, organization_id, allowance_credits, allowance_ms)
         VALUES ($1, $2, 1_000_000, 3_600_000)
         ON CONFLICT (owner_id, organization_id)
         DO UPDATE SET allowance_credits = EXCLUDED.allowance_credits,
                       allowance_ms = EXCLUDED.allowance_ms",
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
async fn non_active_version_pin_requires_template_update_permission() {
    let Some(f) = Fixture::start("ws_version_pin_authz").await else {
        return;
    };
    let inactive_version = f.seed_inactive_version().await;

    // A plain organization member cannot forge a non-active create pin.
    let response = f
        .request(
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({
                "name": "denied-create",
                "template_id": f.template_id,
                "template_version_id": inactive_version,
            })),
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body: serde_json::Value = response.json().await.expect("error envelope");
    assert_eq!(body["code"], "FORBIDDEN");
    let created_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM workspaces WHERE name = 'denied-create'")
            .fetch_one(&f.pool)
            .await
            .expect("denied create count");
    assert_eq!(created_rows, 0);

    // Naming the current active version remains valid for that same member.
    let created = f
        .json_of(
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({
                "name": "active-pin",
                "template_id": f.template_id,
                "template_version_id": f.version_id,
            })),
        )
        .await;
    assert_eq!(
        created["latest_build"]["template_version_id"],
        f.version_id.to_string()
    );
    let workspace_id =
        Uuid::parse_str(created["id"].as_str().expect("workspace id")).expect("uuid");
    let first_build =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("build id")).expect("uuid");
    f.complete_with(f.job_for_build(first_build).await, empty_build())
        .await;

    // The build endpoint enforces the same rule before enqueueing a pin.
    let (status, body) = f
        .post_build(
            workspace_id,
            json!({ "transition": "stop", "template_version_id": inactive_version }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "denied build: {body}");
    assert_eq!(body["code"], "FORBIDDEN");

    // An org-scoped template update grant authorizes both creation paths.
    let role_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO roles (id, organization_id, name, display_name)
         VALUES ($1, $2, 'template-admin', 'Template admin')",
    )
    .bind(role_id)
    .bind(f.organization_id)
    .execute(&f.pool)
    .await
    .expect("seed template admin role");
    sqlx::query(
        "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
         VALUES ($1, 'org', 'allow', 'template', 'update')",
    )
    .bind(role_id)
    .execute(&f.pool)
    .await
    .expect("seed template update grant");
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
    )
    .bind(role_id)
    .bind(f.user_id)
    .bind(f.organization_id)
    .execute(&f.pool)
    .await
    .expect("assign template admin role");
    libredev_server::authorization::invalidate_role_cache();

    let (status, stopped) = f
        .post_build(
            workspace_id,
            json!({ "transition": "stop", "template_version_id": inactive_version }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "authorized build: {stopped}");
    assert_eq!(stopped["template_version_id"], inactive_version.to_string());

    let administered = f
        .json_of(
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({
                "name": "administered-pin",
                "template_id": f.template_id,
                "template_version_id": inactive_version,
            })),
        )
        .await;
    assert_eq!(
        administered["latest_build"]["template_version_id"],
        inactive_version.to_string()
    );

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

    // Without an owner, ACL, or role grant, another owner's filter stays empty.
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

async fn grant_workspace_schedule_role(f: &Fixture, actions: &[&str]) {
    let role_id = Uuid::now_v7();
    sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
        .bind(role_id)
        .bind(f.organization_id)
        .bind(format!("schedule-{role_id}"))
        .execute(&f.pool)
        .await
        .expect("seed schedule role");
    for action in actions {
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
             VALUES ($1, 'user', 'allow', 'workspace', $2)",
        )
        .bind(role_id)
        .bind(action)
        .execute(&f.pool)
        .await
        .expect("seed schedule grant");
    }
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id)
         VALUES ($1, $2, $3)",
    )
    .bind(role_id)
    .bind(f.user_id)
    .bind(f.organization_id)
    .execute(&f.pool)
    .await
    .expect("assign schedule role");
    libredev_server::authorization::invalidate_role_cache();
}

#[tokio::test]
async fn scheduling_api_persists_cron_ttl_and_enforces_template_policy() {
    let Some(f) = Fixture::start("ws_scheduling").await else {
        return;
    };
    grant_workspace_schedule_role(&f, &["read", "update"]).await;
    let created = f.create_workspace("scheduled").await;
    let workspace_id = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    let path = format!("/api/v1/workspaces/{workspace_id}/scheduling");

    let initial = f.json_of(reqwest::Method::GET, &path, None).await;
    assert_eq!(initial["can_update"], true);
    assert_eq!(initial["allow_user_autostart"], true);
    assert_eq!(initial["allow_user_autostop"], true);
    assert_eq!(initial["effective_ttl_ms"], 604_800_000_i64);

    let updated = f
        .json_of(
            reqwest::Method::PUT,
            &path,
            Some(json!({
                "autostart_schedule": "30 9 * * 1-5",
                "ttl_ms": 3_600_000_i64,
                "automatic_updates": "always"
            })),
        )
        .await;
    assert_eq!(updated["autostart_schedule"], "30 9 * * 1-5");
    assert_eq!(updated["ttl_ms"], 3_600_000_i64);
    assert_eq!(updated["automatic_updates"], "always");
    assert!(updated["next_start_at"].as_str().is_some());
    assert_eq!(
        updated["deadline_at"], created["latest_build"]["deadline"],
        "a positive TTL edit leaves the current build deadline for the next start"
    );
    let stored: (
        Option<String>,
        Option<i64>,
        Option<chrono::DateTime<chrono::Utc>>,
        String,
    ) = sqlx::query_as(
        "SELECT autostart_cron, auto_stop_ttl_ms, next_start_at, update_policy::text
             FROM workspaces WHERE id = $1",
    )
    .bind(workspace_id)
    .fetch_one(&f.pool)
    .await
    .expect("stored schedule");
    assert_eq!(stored.0.as_deref(), Some("30 9 * * 1-5"));
    assert_eq!(stored.1, Some(3_600_000));
    assert!(stored.2.is_some());
    assert_eq!(stored.3, "automatic");

    sqlx::query("UPDATE templates SET allow_user_autostart = false WHERE id = $1")
        .bind(f.template_id)
        .execute(&f.pool)
        .await
        .expect("disallow autostart");
    let response = f
        .request(
            reqwest::Method::PUT,
            &path,
            Some(json!({"autostart_schedule": "0 10 * * *"})),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    sqlx::query("UPDATE templates SET allow_user_autostart = true, allow_user_autostop = false WHERE id = $1")
        .bind(f.template_id)
        .execute(&f.pool)
        .await
        .expect("restore autostart and disallow autostop");
    let response = f
        .request(
            reqwest::Method::PUT,
            &path,
            Some(json!({"ttl_ms": 7_200_000_i64})),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    sqlx::query("UPDATE templates SET allow_user_autostop = true WHERE id = $1")
        .bind(f.template_id)
        .execute(&f.pool)
        .await
        .expect("restore autostop");

    sqlx::query("UPDATE workspaces SET lock_autostart = true, lock_autostop = true WHERE id = $1")
        .bind(workspace_id)
        .execute(&f.pool)
        .await
        .expect("lock schedule");
    for body in [
        json!({"autostart_schedule": "0 10 * * *"}),
        json!({"ttl_ms": 7_200_000_i64}),
    ] {
        let response = f.request(reqwest::Method::PUT, &path, Some(body)).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }
    sqlx::query(
        "UPDATE workspaces SET lock_autostart = false, lock_autostop = false WHERE id = $1",
    )
    .bind(workspace_id)
    .execute(&f.pool)
    .await
    .expect("unlock schedule");

    let disabled = f
        .json_of(
            reqwest::Method::PUT,
            &path,
            Some(json!({"autostart_schedule": null, "ttl_ms": null})),
        )
        .await;
    assert!(disabled["autostart_schedule"].is_null());
    assert!(disabled["next_start_at"].is_null());
    assert_eq!(disabled["ttl_ms"], 0);
    assert_eq!(disabled["effective_ttl_ms"], 0);
    assert!(disabled["deadline_at"].is_null());

    sqlx::query("UPDATE workspaces SET is_prebuild = true WHERE id = $1")
        .bind(workspace_id)
        .execute(&f.pool)
        .await
        .expect("mark prebuild");
    let response = f
        .request(
            reqwest::Method::PUT,
            &path,
            Some(json!({"ttl_ms": 3_600_000_i64})),
        )
        .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);

    f.finish().await;
}

#[tokio::test]
async fn scheduling_read_does_not_imply_update_rbac() {
    let Some(f) = Fixture::start("ws_schedule_rbac").await else {
        return;
    };
    grant_workspace_schedule_role(&f, &["read"]).await;
    let created = f.create_workspace("read-only").await;
    let workspace_id = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    let path = format!("/api/v1/workspaces/{workspace_id}/scheduling");
    let view = f.json_of(reqwest::Method::GET, &path, None).await;
    assert_eq!(view["can_update"], false);
    let response = f
        .request(
            reqwest::Method::PUT,
            &path,
            Some(json!({"ttl_ms": 3_600_000_i64})),
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    f.finish().await;
}

#[tokio::test]
async fn workspace_create_applies_default_schedule_and_explicit_overrides() {
    let Some(f) = Fixture::start("ws_default_schedule").await else {
        return;
    };
    let default = json!({
        "autostart_schedule": "CRON_TZ=UTC 30 9 * * 1-5",
        "ttl_ms": 7_200_000_i64
    })
    .to_string();
    sqlx::query("INSERT INTO user_configs (user_id, key, value) VALUES ($1, $2, $3)")
        .bind(f.user_id)
        .bind("default_workspace_schedule")
        .bind(default)
        .execute(&f.pool)
        .await
        .expect("seed default workspace schedule");

    let created = f.create_workspace("defaulted").await;
    assert_eq!(created["autostart_schedule"], "CRON_TZ=UTC 30 9 * * 1-5");
    assert_eq!(created["ttl_ms"], 7_200_000_i64);
    assert!(created["next_start_at"].as_str().is_some());

    let explicit = f
        .json_of(
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({
                "name": "explicit",
                "template_id": f.template_id,
                "autostart_schedule": "",
                "ttl_ms": 0
            })),
        )
        .await;
    assert!(explicit["autostart_schedule"].is_null());
    assert_eq!(explicit["ttl_ms"], 0);
    f.finish().await;
}

#[tokio::test]
async fn user_schedule_routes_persist_defaults_and_quiet_hours() {
    let Some(f) = Fixture::start("ws_user_schedule_routes").await else {
        return;
    };
    let default_path = "/api/v1/users/me/workspace-schedule";
    let updated = f
        .json_of(
            reqwest::Method::PUT,
            default_path,
            Some(json!({
                "autostart_schedule": "CRON_TZ=UTC 30 9 * * 1-5",
                "ttl_ms": 7_200_000_i64
            })),
        )
        .await;
    assert_eq!(updated["autostart_schedule"], "CRON_TZ=UTC 30 9 * * 1-5");
    assert_eq!(updated["ttl_ms"], 7_200_000_i64);
    let loaded = f.json_of(reqwest::Method::GET, default_path, None).await;
    assert_eq!(loaded["ttl_ms"], 7_200_000_i64);

    let quiet_path = "/api/v1/users/me/quiet-hours";
    let quiet = f
        .json_of(
            reqwest::Method::PUT,
            quiet_path,
            Some(json!({"schedule": "CRON_TZ=UTC 0 0 * * *"})),
        )
        .await;
    assert_eq!(quiet["raw_schedule"], "CRON_TZ=UTC 0 0 * * *");
    assert_eq!(quiet["user_set"], true);
    assert_eq!(quiet["time"], "00:00");
    assert_eq!(quiet["timezone"], "UTC");
    assert!(quiet["next"].as_str().is_some());

    // Deployment settings are administrator-only, and a template schedule
    // update requires the template update grant rather than workspace update.
    let deployment = f
        .request(reqwest::Method::GET, "/api/v1/deployment/quiet-hours", None)
        .await;
    assert_eq!(deployment.status(), StatusCode::FORBIDDEN);
    let template_path = format!("/api/v1/templates/{}/schedule", f.template_id);
    let denied = f
        .request(
            reqwest::Method::PUT,
            &template_path,
            Some(json!({"autostart_block_days_of_week": 1})),
        )
        .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let role_id = Uuid::now_v7();
    sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
        .bind(role_id)
        .bind(f.organization_id)
        .bind(format!("schedule-template-admin-{role_id}"))
        .execute(&f.pool)
        .await
        .expect("seed template schedule role");
    sqlx::query(
        "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
         VALUES ($1, 'org', 'allow', 'template', 'update')",
    )
    .bind(role_id)
    .execute(&f.pool)
    .await
    .expect("grant template schedule update");
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id)
         VALUES ($1, $2, $3)",
    )
    .bind(role_id)
    .bind(f.user_id)
    .bind(f.organization_id)
    .execute(&f.pool)
    .await
    .expect("assign template schedule role");
    libredev_server::authorization::invalidate_role_cache();
    let updated = f
        .json_of(
            reqwest::Method::PUT,
            &template_path,
            Some(json!({
                "autostop_requirement_days_of_week": 1,
                "autostop_requirement_weeks": 1,
                "autostart_block_days_of_week": 1,
                "allow_user_autostart": true,
                "allow_user_autostop": true
            })),
        )
        .await;
    assert_eq!(updated["autostop_requirement_days_of_week"], 1);
    assert_eq!(updated["autostart_block_days_of_week"], 1);
    assert_eq!(updated["can_update"], true);
    f.finish().await;
}

async fn stored_default_schedule_row(f: &Fixture) -> Option<String> {
    sqlx::query_scalar(
        "SELECT value FROM user_configs WHERE user_id = $1 AND key = 'default_workspace_schedule'",
    )
    .bind(f.user_id)
    .fetch_optional(&f.pool)
    .await
    .expect("stored default schedule")
}

const DEFAULT_SCHEDULE_ADVISORY_LOCK_QUERY: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))";
const DEFAULT_SCHEDULE_UPSERT_QUERY: &str =
    "INSERT INTO user_configs (user_id, key, value, updated_at)";

async fn seed_default_schedule_row(f: &Fixture, schedule: serde_json::Value) {
    sqlx::query(
        "INSERT INTO user_configs (user_id, key, value)
         VALUES ($1, 'default_workspace_schedule', $2)",
    )
    .bind(f.user_id)
    .bind(schedule.to_string())
    .execute(&f.pool)
    .await
    .expect("seed default schedule");
}

async fn stored_default_schedule_json(f: &Fixture) -> serde_json::Value {
    let stored = stored_default_schedule_row(f)
        .await
        .expect("stored default schedule JSON");
    serde_json::from_str(&stored).expect("decode default schedule JSON")
}

fn spawn_default_schedule_put(
    f: &Fixture,
    body: serde_json::Value,
) -> tokio::task::JoinHandle<(StatusCode, serde_json::Value)> {
    let url = f.url("/api/v1/users/me/workspace-schedule");
    let token = f.session_token.clone();
    tokio::spawn(async move {
        let response = reqwest::Client::new()
            .put(url)
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .expect("concurrent default schedule PUT");
        let status = response.status();
        let body = response
            .json()
            .await
            .expect("concurrent default schedule response");
        (status, body)
    })
}

async fn await_default_schedule_put(
    request: tokio::task::JoinHandle<(StatusCode, serde_json::Value)>,
) -> (StatusCode, serde_json::Value) {
    tokio::time::timeout(Duration::from_secs(30), request)
        .await
        .expect("default schedule PUT timed out")
        .expect("default schedule PUT task")
}

/// Rendezvous on a real PostgreSQL lock wait rather than sleeping and hoping
/// two requests overlap. The fragment matches the blocked statement's text in
/// `pg_stat_activity`; the polling statement itself only contains a bind param.
async fn wait_for_default_schedule_lock(f: &Fixture, query_fragment: &str) {
    let pattern = format!("%{query_fragment}%");
    let mut blocked = false;
    for _ in 0..500 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*)::bigint FROM pg_stat_activity
             WHERE datname = current_database() AND pid <> pg_backend_pid()
               AND wait_event_type = 'Lock' AND query LIKE $1",
        )
        .bind(&pattern)
        .fetch_one(&f.pool)
        .await
        .expect("poll default schedule lock waits");
        if waiting > 0 {
            blocked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        blocked,
        "default schedule statement never blocked on the expected lock: {query_fragment}"
    );
}

async fn stored_workspace_schedule_row(
    f: &Fixture,
    workspace: Uuid,
) -> (Option<String>, Option<i64>) {
    sqlx::query_as("SELECT autostart_cron, auto_stop_ttl_ms FROM workspaces WHERE id = $1")
        .bind(workspace)
        .fetch_one(&f.pool)
        .await
        .expect("stored workspace schedule")
}

#[tokio::test]
async fn user_default_schedule_merge_preserves_bulk_scope_and_validates_exclusions() {
    let Some(f) = Fixture::start("ws_default_schedule_merge").await else {
        return;
    };
    grant_workspace_schedule_role(&f, &["read", "update"]).await;
    let alpha = f.create_workspace("merge-alpha").await;
    let bravo = f.create_workspace("merge-bravo").await;
    let alpha_id = Uuid::parse_str(alpha["id"].as_str().expect("id")).expect("alpha uuid");
    let bravo_id = Uuid::parse_str(bravo["id"].as_str().expect("id")).expect("bravo uuid");
    let bravo_before = stored_workspace_schedule_row(&f, bravo_id).await;
    let default_path = "/api/v1/users/me/workspace-schedule";

    // The complete document round-trips through one PUT: the bulk scope and
    // the exclusion are stored, echoed, and applied — the excluded row is
    // skipped while the included row adopts the default.
    let saved = f
        .json_of(
            reqwest::Method::PUT,
            default_path,
            Some(json!({
                "autostart_schedule": "CRON_TZ=UTC 30 9 * * 1-5",
                "ttl_ms": 7_200_000_i64,
                "apply_to_existing_workspaces": true,
                "excluded_workspace_ids": [bravo_id],
            })),
        )
        .await;
    assert_eq!(saved["apply_to_existing_workspaces"], true);
    assert_eq!(saved["excluded_workspace_ids"], json!([bravo_id]));
    let alpha_after = stored_workspace_schedule_row(&f, alpha_id).await;
    assert_eq!(alpha_after.0.as_deref(), Some("CRON_TZ=UTC 30 9 * * 1-5"));
    assert_eq!(alpha_after.1, Some(7_200_000));
    assert_eq!(
        stored_workspace_schedule_row(&f, bravo_id).await,
        bravo_before
    );

    // The exact older-client body that used to silently erase the saved bulk
    // scope and exclusions: omitted fields are now preserved in the same
    // transaction, and the preserved exclusion keeps skipping its row.
    let merged = f
        .json_of(
            reqwest::Method::PUT,
            default_path,
            Some(json!({
                "autostart_schedule": "CRON_TZ=UTC 0 10 * * *",
                "ttl_ms": 3_600_000_i64,
            })),
        )
        .await;
    assert_eq!(merged["apply_to_existing_workspaces"], true);
    assert_eq!(merged["excluded_workspace_ids"], json!([bravo_id]));
    let alpha_after = stored_workspace_schedule_row(&f, alpha_id).await;
    assert_eq!(alpha_after.0.as_deref(), Some("CRON_TZ=UTC 0 10 * * *"));
    assert_eq!(alpha_after.1, Some(3_600_000));
    assert_eq!(
        stored_workspace_schedule_row(&f, bravo_id).await,
        bravo_before,
        "a preserved exclusion must still be skipped by the merged document"
    );

    // An explicit null TTL is honored (clear to template inheritance) while
    // every omitted field stays unchanged.
    let merged = f
        .json_of(
            reqwest::Method::PUT,
            default_path,
            Some(json!({"ttl_ms": null})),
        )
        .await;
    assert!(merged.get("ttl_ms").is_none_or(|ttl| ttl.is_null()));
    assert_eq!(merged["autostart_schedule"], "CRON_TZ=UTC 0 10 * * *");
    assert_eq!(merged["apply_to_existing_workspaces"], true);

    // A malformed exclusion id is a field-level validation error raised
    // before the write, not a silently dropped exclusion.
    let stored_before = stored_default_schedule_row(&f)
        .await
        .expect("saved default before invalid saves");
    let response = f
        .request(
            reqwest::Method::PUT,
            default_path,
            Some(json!({"excluded_workspace_ids": ["not-a-uuid"]})),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = response.json().await.expect("malformed id response");
    assert_eq!(body["validations"][0]["field"], "excluded_workspace_ids");
    assert!(body["validations"][0]["detail"]
        .as_str()
        .is_some_and(|detail| detail.contains("not-a-uuid")));

    // A well-formed id that names no workspace of the caller is refused for
    // the same field, and the stored default is untouched.
    let response = f
        .request(
            reqwest::Method::PUT,
            default_path,
            Some(json!({"excluded_workspace_ids": [Uuid::now_v7().to_string()]})),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = response.json().await.expect("unknown id response");
    assert_eq!(body["validations"][0]["field"], "excluded_workspace_ids");
    assert_eq!(
        stored_default_schedule_row(&f).await.as_deref(),
        Some(stored_before.as_str()),
        "rejected saves must write nothing"
    );

    // An explicit false plus empty list clears the scope when intended, so a
    // later bulk-enabled save without exclusions reaches every row.
    let cleared = f
        .json_of(
            reqwest::Method::PUT,
            default_path,
            Some(json!({
                "apply_to_existing_workspaces": false,
                "excluded_workspace_ids": [],
            })),
        )
        .await;
    assert!(cleared.get("apply_to_existing_workspaces").is_none());
    assert!(cleared
        .get("excluded_workspace_ids")
        .is_none_or(|ids| ids.as_array().is_none_or(|ids| ids.is_empty())));
    let applied = f
        .json_of(
            reqwest::Method::PUT,
            default_path,
            Some(json!({
                "autostart_schedule": "CRON_TZ=UTC 15 8 * * *",
                "ttl_ms": 5_400_000_i64,
                "apply_to_existing_workspaces": true,
                "excluded_workspace_ids": [],
            })),
        )
        .await;
    assert!(applied.get("excluded_workspace_ids").is_none());
    for id in [alpha_id, bravo_id] {
        let stored = stored_workspace_schedule_row(&f, id).await;
        assert_eq!(stored.0.as_deref(), Some("CRON_TZ=UTC 15 8 * * *"));
        assert_eq!(stored.1, Some(5_400_000));
    }
    f.finish().await;
}

#[tokio::test]
async fn concurrent_disjoint_default_schedule_puts_merge_the_latest_document() {
    let Some(f) = Fixture::start("ws_default_schedule_concurrent_disjoint").await else {
        return;
    };
    grant_workspace_schedule_role(&f, &["read", "update"]).await;
    seed_default_schedule_row(
        &f,
        json!({
            "autostart_schedule": "0 8 * * *",
            "ttl_ms": 60_000_i64,
            "apply_to_existing_workspaces": false
        }),
    )
    .await;

    // Hold the existing document row so the first PUT verifiably finishes its
    // read and blocks at the upsert. The second PUT must then wait on the
    // per-user advisory lock, rather than reading the same original document.
    let mut blocker = PgConnection::connect(&f.fresh.url)
        .await
        .expect("connect default schedule blocker");
    let mut blocker_tx = blocker.begin().await.expect("begin blocker");
    sqlx::query(
        "SELECT value FROM user_configs
         WHERE user_id = $1 AND key = 'default_workspace_schedule'
         FOR UPDATE",
    )
    .bind(f.user_id)
    .fetch_one(&mut *blocker_tx)
    .await
    .expect("lock original default schedule");

    let first = spawn_default_schedule_put(
        &f,
        json!({"autostart_schedule": "30 9 * * 1-5"}),
    );
    wait_for_default_schedule_lock(&f, DEFAULT_SCHEDULE_UPSERT_QUERY).await;
    let second = spawn_default_schedule_put(&f, json!({"ttl_ms": 7_200_000_i64}));
    wait_for_default_schedule_lock(&f, DEFAULT_SCHEDULE_ADVISORY_LOCK_QUERY).await;
    blocker_tx.commit().await.expect("release document row");
    drop(blocker);

    let (first_status, first_body) = await_default_schedule_put(first).await;
    let (second_status, second_body) = await_default_schedule_put(second).await;
    assert_eq!(first_status, StatusCode::OK, "{first_body}");
    assert_eq!(second_status, StatusCode::OK, "{second_body}");
    assert_eq!(second_body["autostart_schedule"], "30 9 * * 1-5");
    assert_eq!(second_body["ttl_ms"], 7_200_000_i64);

    let saved = stored_default_schedule_json(&f).await;
    assert_eq!(saved["autostart_schedule"], "30 9 * * 1-5");
    assert_eq!(saved["ttl_ms"], 7_200_000_i64);
    assert_ne!(
        saved
            .get("apply_to_existing_workspaces")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
    f.finish().await;
}

#[tokio::test]
async fn concurrent_default_schedule_clears_beat_a_stale_omitting_put() {
    let Some(f) = Fixture::start("ws_default_schedule_concurrent_clear").await else {
        return;
    };
    grant_workspace_schedule_role(&f, &["read", "update"]).await;
    seed_default_schedule_row(
        &f,
        json!({
            "autostart_schedule": "0 8 * * *",
            "ttl_ms": 60_000_i64,
            "apply_to_existing_workspaces": true
        }),
    )
    .await;

    let mut blocker = PgConnection::connect(&f.fresh.url)
        .await
        .expect("connect default schedule blocker");
    let mut blocker_tx = blocker.begin().await.expect("begin blocker");
    sqlx::query(
        "SELECT value FROM user_configs
         WHERE user_id = $1 AND key = 'default_workspace_schedule'
         FOR UPDATE",
    )
    .bind(f.user_id)
    .fetch_one(&mut *blocker_tx)
    .await
    .expect("lock original default schedule");

    // The clears acquire the user lock first. A cron-only legacy PUT starts
    // while they are in flight and omits both fields, so it must read and
    // preserve the newly cleared false/null values instead of stale true/TTL.
    let clear = spawn_default_schedule_put(
        &f,
        json!({"apply_to_existing_workspaces": false, "ttl_ms": null}),
    );
    wait_for_default_schedule_lock(&f, DEFAULT_SCHEDULE_UPSERT_QUERY).await;
    let cron_only = spawn_default_schedule_put(
        &f,
        json!({"autostart_schedule": "0 10 * * *"}),
    );
    wait_for_default_schedule_lock(&f, DEFAULT_SCHEDULE_ADVISORY_LOCK_QUERY).await;
    blocker_tx.commit().await.expect("release document row");
    drop(blocker);

    let (clear_status, clear_body) = await_default_schedule_put(clear).await;
    let (cron_status, cron_body) = await_default_schedule_put(cron_only).await;
    assert_eq!(clear_status, StatusCode::OK, "{clear_body}");
    assert_eq!(cron_status, StatusCode::OK, "{cron_body}");
    assert_ne!(
        cron_body
            .get("apply_to_existing_workspaces")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert!(cron_body.get("ttl_ms").is_none_or(|ttl| ttl.is_null()));
    let saved = stored_default_schedule_json(&f).await;
    assert_eq!(saved["autostart_schedule"], "0 10 * * *");
    assert!(saved.get("ttl_ms").is_none_or(|ttl| ttl.is_null()));
    assert_ne!(
        saved
            .get("apply_to_existing_workspaces")
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "the omitting PUT must not resurrect the stale bulk scope or TTL"
    );
    f.finish().await;
}

#[tokio::test]
async fn overlapping_first_default_schedule_writes_both_survive() {
    let Some(f) = Fixture::start("ws_default_schedule_concurrent_first").await else {
        return;
    };
    grant_workspace_schedule_role(&f, &["read", "update"]).await;
    assert_eq!(stored_default_schedule_row(&f).await, None);

    // user_configs has no parent-row FK to lock, so install a test-only insert
    // gate. It pauses the first insert after the absent-document read while a
    // separate transaction holds the user row. No production hook is needed.
    let function = format!("ds_first_write_{}", Uuid::now_v7().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION {function}() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             PERFORM id FROM users WHERE id = NEW.user_id FOR UPDATE;
             RETURN NEW;
         END;
         $$"
    )))
    .execute(&f.pool)
    .await
    .expect("create first-write gate function");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER ds_first_write_gate
         BEFORE INSERT ON user_configs
         FOR EACH ROW WHEN (NEW.key = 'default_workspace_schedule')
         EXECUTE FUNCTION {function}()"
    )))
    .execute(&f.pool)
    .await
    .expect("create first-write gate trigger");

    let mut blocker = PgConnection::connect(&f.fresh.url)
        .await
        .expect("connect first-write blocker");
    let mut blocker_tx = blocker.begin().await.expect("begin blocker");
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(f.user_id)
        .fetch_one(&mut *blocker_tx)
        .await
        .expect("lock first-write gate row");

    let first = spawn_default_schedule_put(
        &f,
        json!({"autostart_schedule": "30 9 * * 1-5"}),
    );
    wait_for_default_schedule_lock(&f, DEFAULT_SCHEDULE_UPSERT_QUERY).await;
    let second = spawn_default_schedule_put(&f, json!({"ttl_ms": 7_200_000_i64}));
    wait_for_default_schedule_lock(&f, DEFAULT_SCHEDULE_ADVISORY_LOCK_QUERY).await;
    blocker_tx.commit().await.expect("release first-write gate");
    drop(blocker);

    let (first_status, first_body) = await_default_schedule_put(first).await;
    let (second_status, second_body) = await_default_schedule_put(second).await;
    assert_eq!(first_status, StatusCode::OK, "{first_body}");
    assert_eq!(second_status, StatusCode::OK, "{second_body}");
    let saved = stored_default_schedule_json(&f).await;
    assert_eq!(saved["autostart_schedule"], "30 9 * * 1-5");
    assert_eq!(saved["ttl_ms"], 7_200_000_i64);
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM user_configs
         WHERE user_id = $1 AND key = 'default_workspace_schedule'",
    )
    .bind(f.user_id)
    .fetch_one(&f.pool)
    .await
    .expect("count default schedule rows");
    assert_eq!(rows, 1);
    f.finish().await;
}

#[tokio::test]
async fn invalid_exclusion_rolls_back_and_releases_lock_to_a_waiter() {
    let Some(f) = Fixture::start("ws_default_schedule_concurrent_rollback").await else {
        return;
    };
    grant_workspace_schedule_role(&f, &["read", "update"]).await;
    seed_default_schedule_row(
        &f,
        json!({
            "autostart_schedule": "0 8 * * *",
            "ttl_ms": 60_000_i64,
            "apply_to_existing_workspaces": false
        }),
    )
    .await;

    // Pause the invalid request inside exclusion ownership validation, after
    // it owns the advisory lock. A valid sparse PUT queues behind that lock.
    let mut blocker = PgConnection::connect(&f.fresh.url)
        .await
        .expect("connect exclusion blocker");
    let mut blocker_tx = blocker.begin().await.expect("begin blocker");
    sqlx::query("LOCK TABLE workspaces IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker_tx)
        .await
        .expect("lock workspaces for exclusion validation");

    let invalid = spawn_default_schedule_put(
        &f,
        json!({
            "autostart_schedule": "30 9 * * 1-5",
            "excluded_workspace_ids": [Uuid::now_v7()]
        }),
    );
    wait_for_default_schedule_lock(
        &f,
        "SELECT id FROM workspaces WHERE id = ANY($1) AND owner_id = $2",
    )
    .await;
    let valid = spawn_default_schedule_put(&f, json!({"ttl_ms": 7_200_000_i64}));
    wait_for_default_schedule_lock(&f, DEFAULT_SCHEDULE_ADVISORY_LOCK_QUERY).await;
    blocker_tx
        .commit()
        .await
        .expect("release exclusion validation");
    drop(blocker);

    let (invalid_status, invalid_body) = await_default_schedule_put(invalid).await;
    assert_eq!(invalid_status, StatusCode::BAD_REQUEST, "{invalid_body}");
    assert_eq!(
        invalid_body["validations"][0]["field"],
        "excluded_workspace_ids"
    );
    let (valid_status, valid_body) = await_default_schedule_put(valid).await;
    assert_eq!(
        valid_status,
        StatusCode::OK,
        "rollback must release the per-user lock to the waiter: {valid_body}"
    );
    assert_eq!(valid_body["autostart_schedule"], "0 8 * * *");
    assert_eq!(valid_body["ttl_ms"], 7_200_000_i64);

    let saved = stored_default_schedule_json(&f).await;
    assert_eq!(
        saved["autostart_schedule"], "0 8 * * *",
        "the rejected cron change must roll back"
    );
    assert_eq!(saved["ttl_ms"], 7_200_000_i64);
    f.finish().await;
}

#[tokio::test]
async fn running_deadline_can_be_extended_and_disabled() {
    let Some(f) = Fixture::start("ws_schedule_extend").await else {
        return;
    };
    grant_workspace_schedule_role(&f, &["read", "update"]).await;
    let created = f.create_workspace("extend").await;
    let workspace_id = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    let build_id =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("id")).expect("build uuid");
    let original_deadline = created["latest_build"]["deadline"]
        .as_str()
        .expect("start build captures template TTL")
        .to_owned();
    let job_id = f.job_for_build(build_id).await;
    f.complete_with(job_id, empty_build()).await;

    let extended = f
        .json_of(
            reqwest::Method::POST,
            &format!("/api/v1/workspaces/{workspace_id}/extend"),
            Some(json!({"duration_ms": 3_600_000_i64})),
        )
        .await;
    let new_deadline = extended["latest_build"]["deadline"]
        .as_str()
        .expect("extended deadline");
    let original = chrono::DateTime::parse_from_rfc3339(&original_deadline).expect("original");
    let new = chrono::DateTime::parse_from_rfc3339(new_deadline).expect("extended");
    assert_eq!(
        new.signed_duration_since(original),
        chrono::Duration::hours(1)
    );
    let reason: String =
        sqlx::query_scalar("SELECT deadline_reason::text FROM workspace_builds WHERE id = $1")
            .bind(build_id)
            .fetch_one(&f.pool)
            .await
            .expect("deadline reason");
    assert_eq!(reason, "user_changed");

    // A hard maximum is enforced independently of the duration bounds. The
    // rejected extension must leave the previously extended deadline intact.
    let maximum = original + chrono::Duration::hours(2);
    sqlx::query("UPDATE workspace_builds SET max_deadline_at = $2 WHERE id = $1")
        .bind(build_id)
        .bind(maximum)
        .execute(&f.pool)
        .await
        .expect("set maximum deadline");
    let response = f
        .request(
            reqwest::Method::POST,
            &format!("/api/v1/workspaces/{workspace_id}/extend"),
            Some(json!({"duration_ms": 3 * 3_600_000_i64})),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let unchanged: serde_json::Value = response.json().await.expect("validation response");
    assert_eq!(unchanged["validations"][0]["field"], "duration_ms");
    assert!(
        unchanged["validations"][0]["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("maximum"))
    );
    let current: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT deadline_at FROM workspace_builds WHERE id = $1")
            .bind(build_id)
            .fetch_one(&f.pool)
            .await
            .expect("deadline after rejected extension");
    assert_eq!(current, new.with_timezone(&chrono::Utc));

    let scheduling_path = format!("/api/v1/workspaces/{workspace_id}/scheduling");
    let disabled = f
        .json_of(
            reqwest::Method::PUT,
            &scheduling_path,
            Some(json!({"ttl_ms": 0})),
        )
        .await;
    assert!(disabled["deadline_at"].is_null());
    let response = f
        .request(
            reqwest::Method::POST,
            &format!("/api/v1/workspaces/{workspace_id}/extend"),
            Some(json!({"duration_ms": 3_600_000_i64})),
        )
        .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    f.finish().await;
}

// ---------------------------------------------------------------------------
// Build-input continuity, sensitivity, and at-rest protection
// ---------------------------------------------------------------------------

const RICH_SECRET_MARKER: &str = "rich-parameter-test-marker";
const CLASSIC_SECRET_MARKER: &str = "classic-variable-test-marker";

fn encode_stored_messages<T: prost::Message>(values: &[T]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for value in values {
        let encoded = value.encode_to_vec();
        bytes.extend_from_slice(
            &u32::try_from(encoded.len())
                .expect("message length")
                .to_be_bytes(),
        );
        bytes.extend_from_slice(&encoded);
    }
    bytes
}

fn proto_value<'a>(values: &'a [pb::VariableValue], name: &str) -> &'a pb::VariableValue {
    values
        .iter()
        .find(|value| value.name == name)
        .unwrap_or_else(|| panic!("missing provisioner value {name}"))
}

fn view_build_id(view: &serde_json::Value) -> Uuid {
    let value = view
        .get("latest_build")
        .unwrap_or(view)
        .get("id")
        .and_then(serde_json::Value::as_str)
        .expect("build id");
    Uuid::parse_str(value).expect("build uuid")
}

async fn complete_build(f: &Fixture, build_id: Uuid) {
    let job_id = f.job_for_build(build_id).await;
    f.complete_with(job_id, empty_build()).await;
}

async fn seed_build_input_schema(
    f: &Fixture,
    version_id: Uuid,
    import_job_id: Uuid,
    classic_image: &str,
    classic_secret: &str,
) {
    for (name, schema, order) in [
        (
            "region",
            json!({"type": "string", "default": "schema-default"}),
            0,
        ),
        (
            "token",
            json!({"type": "string", "x-libredev": {"sensitive": true}}),
            1,
        ),
    ] {
        sqlx::query(
            "INSERT INTO template_version_parameters
                 (template_version_id, name, schema, display_order)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(version_id)
        .bind(name)
        .bind(schema)
        .bind(order)
        .execute(&f.pool)
        .await
        .expect("seed rich parameter schema");
    }
    let schema = vec![
        pb::TemplateVariable {
            name: "image".to_owned(),
            default_value: "default-image".to_owned(),
            ..Default::default()
        },
        pb::TemplateVariable {
            name: "classic_token".to_owned(),
            required: true,
            sensitive: true,
            ..Default::default()
        },
    ];
    let import = pb::TemplateImportJob {
        metadata: None,
        user_variable_values: vec![
            pb::VariableValue {
                name: "image".to_owned(),
                value: classic_image.to_owned(),
                sensitive: false,
            },
            pb::VariableValue {
                name: "classic_token".to_owned(),
                value: classic_secret.to_owned(),
                sensitive: true,
            },
        ],
    };
    sqlx::query(
        "UPDATE provisioner_jobs
            SET payload = $2, template_variables = $3, resolved_values_set = false
          WHERE id = $1",
    )
    .bind(import_job_id)
    .bind(import.encode_to_vec())
    .bind(encode_stored_messages(&schema))
    .execute(&f.pool)
    .await
    .expect("seed classic variable schema");
}

async fn assert_sensitive_row_encrypted(
    f: &Fixture,
    table: &str,
    build_id: Uuid,
    name: &str,
    marker: &str,
) {
    // Table names are fixed by the two call sites, never caller-controlled.
    assert!(matches!(
        table,
        "workspace_build_parameters" | "workspace_build_variables"
    ));
    let sql = format!(
        "SELECT value, sensitive, key_version FROM {table}
          WHERE workspace_build_id = $1 AND name = $2"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(build_id)
        .bind(name)
        .fetch_one(&f.pool)
        .await
        .expect("stored sensitive build input");
    let stored: String = row.try_get("value").expect("stored value");
    let sensitive: bool = row.try_get("sensitive").expect("sensitive flag");
    let key_version: i32 = row.try_get("key_version").expect("key version");
    assert!(sensitive, "schema sensitivity was not persisted");
    assert!(key_version > 0, "sensitive row has no key-version mirror");
    assert!(
        stored.starts_with("ldv1."),
        "sensitive row is not enveloped"
    );
    assert!(
        !stored.contains(marker),
        "sensitive plaintext reached durable storage"
    );
}

async fn stored_build_input_names(f: &Fixture, table: &str, build_id: Uuid) -> Vec<String> {
    let sql = match table {
        "workspace_build_parameters" => {
            "SELECT name FROM workspace_build_parameters
              WHERE workspace_build_id = $1 ORDER BY name"
        }
        "workspace_build_variables" => {
            "SELECT name FROM workspace_build_variables
              WHERE workspace_build_id = $1 ORDER BY name"
        }
        _ => panic!("unexpected build input table"),
    };
    sqlx::query_scalar(sql)
        .bind(build_id)
        .fetch_all(&f.pool)
        .await
        .expect("stored build input names")
}

#[tokio::test]
async fn follow_up_builds_inherit_effective_inputs_and_explicit_overrides_win() {
    let Some(f) = Fixture::start("ws_build_input_continuity").await else {
        return;
    };
    seed_build_input_schema(
        &f,
        f.version_id,
        f.import_job_id,
        "version-image",
        CLASSIC_SECRET_MARKER,
    )
    .await;
    let created = f
        .json_of(
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({
                "name": "continuous",
                "template_id": f.template_id,
                "parameters": [
                    {"name": "region", "value": "initial-region"},
                    {"name": "token", "value": RICH_SECRET_MARKER}
                ]
            })),
        )
        .await;
    let response_wire = serde_json::to_string(&created).expect("response JSON");
    assert!(
        !response_wire.contains(RICH_SECRET_MARKER)
            && !response_wire.contains(CLASSIC_SECRET_MARKER),
        "build API response disclosed sensitive input"
    );
    let workspace_id =
        Uuid::parse_str(created["id"].as_str().expect("workspace id")).expect("uuid");
    let first_build = view_build_id(&created);
    let first = f.decode_build_job(first_build).await;
    assert!(first.previous_parameter_values.is_empty());
    assert_eq!(
        proto_value(&first.rich_parameter_values, "region").value,
        "initial-region"
    );
    let first_token = proto_value(&first.rich_parameter_values, "token");
    assert!(first_token.sensitive);
    assert!(
        first_token.value == RICH_SECRET_MARKER,
        "rich secret did not reach provisioning"
    );
    let first_classic = proto_value(&first.variable_values, "classic_token");
    assert!(first_classic.sensitive);
    assert!(
        first_classic.value == CLASSIC_SECRET_MARKER,
        "classic secret did not reach provisioning"
    );
    assert_sensitive_row_encrypted(
        &f,
        "workspace_build_parameters",
        first_build,
        "token",
        RICH_SECRET_MARKER,
    )
    .await;
    assert_sensitive_row_encrypted(
        &f,
        "workspace_build_variables",
        first_build,
        "classic_token",
        CLASSIC_SECRET_MARKER,
    )
    .await;
    complete_build(&f, first_build).await;

    // Legacy clients still send an empty array.  It means no overrides, not
    // permission to erase the previous effective set.
    let (status, stop) = f
        .post_build(
            workspace_id,
            json!({"transition": "stop", "rich_parameter_values": []}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "stop build was rejected");
    let stop_build = view_build_id(&stop);
    let stop_job = f.decode_build_job(stop_build).await;
    assert_eq!(stop_job.previous_parameter_values.len(), 2);
    assert_eq!(
        proto_value(&stop_job.previous_parameter_values, "region").value,
        "initial-region"
    );
    assert!(
        proto_value(&stop_job.rich_parameter_values, "token").value == RICH_SECRET_MARKER,
        "stop erased the inherited rich secret"
    );
    assert!(
        proto_value(&stop_job.variable_values, "classic_token").value == CLASSIC_SECRET_MARKER,
        "stop erased the inherited classic secret"
    );
    complete_build(&f, stop_build).await;

    let (status, started) = f
        .post_build(
            workspace_id,
            json!({
                "transition": "start",
                "rich_parameter_values": [{"name": "region", "value": "override-region"}],
                "variable_values": {"image": "override-image"}
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "start build was rejected");
    let start_build = view_build_id(&started);
    let start = f.decode_build_job(start_build).await;
    assert_eq!(
        proto_value(&start.rich_parameter_values, "region").value,
        "override-region"
    );
    assert!(
        proto_value(&start.rich_parameter_values, "token").value == RICH_SECRET_MARKER,
        "explicit override displaced an unspecified secret"
    );
    assert_eq!(
        proto_value(&start.variable_values, "image").value,
        "override-image"
    );
    assert!(
        proto_value(&start.variable_values, "classic_token").value == CLASSIC_SECRET_MARKER,
        "classic override displaced an unspecified secret"
    );
    assert_eq!(start.previous_parameter_values.len(), 2);
    assert_eq!(
        proto_value(&start.previous_parameter_values, "region").value,
        "initial-region",
        "previous values must be the prior effective set, not the new overrides"
    );
    assert!(
        proto_value(&start.previous_parameter_values, "token").sensitive,
        "previous sensitive flag was lost"
    );
    assert_sensitive_row_encrypted(
        &f,
        "workspace_build_parameters",
        start_build,
        "token",
        RICH_SECRET_MARKER,
    )
    .await;
    f.finish().await;
}

#[tokio::test]
async fn same_template_version_update_filters_rich_values_and_uses_new_classic_schema() {
    let Some(f) = Fixture::start("ws_build_input_version_update").await else {
        return;
    };
    seed_build_input_schema(
        &f,
        f.version_id,
        f.import_job_id,
        "old-version-image",
        CLASSIC_SECRET_MARKER,
    )
    .await;
    let created = f
        .json_of(
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({
                "name": "versioned",
                "template_id": f.template_id,
                "parameters": [
                    {"name": "region", "value": "before-update"},
                    {"name": "token", "value": RICH_SECRET_MARKER}
                ]
            })),
        )
        .await;
    let workspace_id =
        Uuid::parse_str(created["id"].as_str().expect("workspace id")).expect("uuid");
    complete_build(&f, view_build_id(&created)).await;

    let new_version = f.seed_inactive_version().await;
    let new_import: Uuid =
        sqlx::query_scalar("SELECT import_job_id FROM template_versions WHERE id = $1")
            .bind(new_version)
            .fetch_one(&f.pool)
            .await
            .expect("new import job");
    let new_classic_marker = "new-classic-version-marker";
    seed_build_input_schema(
        &f,
        new_version,
        new_import,
        "new-version-image",
        new_classic_marker,
    )
    .await;
    sqlx::query("UPDATE templates SET active_version_id = $2 WHERE id = $1")
        .bind(f.template_id)
        .bind(new_version)
        .execute(&f.pool)
        .await
        .expect("activate new version");

    let (status, updated) = f
        .post_build(
            workspace_id,
            json!({"transition": "start", "template_version_id": new_version}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "same-template update was rejected"
    );
    let job = f.decode_build_job(view_build_id(&updated)).await;
    assert_eq!(
        proto_value(&job.rich_parameter_values, "region").value,
        "before-update",
        "target schema did not safely carry the matching rich value"
    );
    assert!(
        proto_value(&job.rich_parameter_values, "token").value == RICH_SECRET_MARKER,
        "same-template update lost the rich secret"
    );
    assert_eq!(
        proto_value(&job.variable_values, "image").value,
        "new-version-image",
        "classic values must come from the target version on update"
    );
    let classic = proto_value(&job.variable_values, "classic_token");
    assert!(classic.sensitive);
    assert!(
        classic.value == new_classic_marker && classic.value != CLASSIC_SECRET_MARKER,
        "classic secret was blindly inherited across versions"
    );
    assert_eq!(job.previous_parameter_values.len(), 2);
    f.finish().await;
}

#[tokio::test]
async fn cross_template_history_is_refused_before_a_follow_up_build_is_inserted() {
    let Some(f) = Fixture::start("ws_build_input_cross_template").await else {
        return;
    };
    let created = f.create_workspace("cross-template").await;
    let workspace_id =
        Uuid::parse_str(created["id"].as_str().expect("workspace id")).expect("uuid");
    let first_build = view_build_id(&created);
    complete_build(&f, first_build).await;

    let other_template = Uuid::now_v7();
    let other_version = Uuid::now_v7();
    let other_import = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs
             (id, organization_id, initiator_id, job_type, provisioner, input, completed_at)
         VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb, now())",
    )
    .bind(other_import)
    .bind(f.organization_id)
    .bind(f.user_id)
    .execute(&f.pool)
    .await
    .expect("seed other import");
    let source_file_id: Uuid =
        sqlx::query_scalar("SELECT source_file_id FROM template_versions WHERE id = $1")
            .bind(f.version_id)
            .fetch_one(&f.pool)
            .await
            .expect("source file");
    sqlx::query(
        "INSERT INTO template_versions
             (id, template_id, organization_id, name, created_by, import_job_id, source_file_id)
         VALUES ($1, NULL, $2, 'other-v1', $3, $4, $5)",
    )
    .bind(other_version)
    .bind(f.organization_id)
    .bind(f.user_id)
    .bind(other_import)
    .bind(source_file_id)
    .execute(&f.pool)
    .await
    .expect("seed other version");
    sqlx::query(
        "INSERT INTO templates
             (id, organization_id, name, provisioner, active_version_id, created_by)
         VALUES ($1, $2, 'other-template', 'terraform', $3, $4)",
    )
    .bind(other_template)
    .bind(f.organization_id)
    .bind(other_version)
    .bind(f.user_id)
    .execute(&f.pool)
    .await
    .expect("seed other template");
    sqlx::query("UPDATE template_versions SET template_id = $2 WHERE id = $1")
        .bind(other_version)
        .bind(other_template)
        .execute(&f.pool)
        .await
        .expect("attach other version");
    // Simulate legacy/corrupt history to exercise the resolver's own ownership
    // check rather than only the HTTP pin validator.
    sqlx::query("UPDATE workspace_builds SET template_version_id = $2 WHERE id = $1")
        .bind(first_build)
        .bind(other_version)
        .execute(&f.pool)
        .await
        .expect("seed cross-template history");

    let (status, body) = f
        .post_build(
            workspace_id,
            json!({"transition": "stop", "template_version_id": f.version_id}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "cross-template history was accepted: {body}"
    );
    let builds: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM workspace_builds WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_one(&f.pool)
            .await
            .expect("build count");
    assert_eq!(
        builds, 1,
        "refusal must not leave a partial follow-up build"
    );
    f.finish().await;
}

#[tokio::test]
async fn ephemeral_inputs_are_not_persisted_but_durable_inputs_keep_continuity() {
    let Some(f) = Fixture::start("ws_build_input_ephemeral").await else {
        return;
    };
    seed_build_input_schema(
        &f,
        f.version_id,
        f.import_job_id,
        "version-image",
        CLASSIC_SECRET_MARKER,
    )
    .await;
    sqlx::query(
        "INSERT INTO template_version_parameters
             (template_version_id, name, schema, display_order)
         VALUES ($1, 'nonce', $2, 2)",
    )
    .bind(f.version_id)
    .bind(json!({
        "type": "string",
        "default": "fresh-rich-default",
        "x-libredev": {"mutable": true, "ephemeral": true, "sensitive": true}
    }))
    .execute(&f.pool)
    .await
    .expect("seed ephemeral rich schema");
    let classic_schema = vec![
        pb::TemplateVariable {
            name: "image".to_owned(),
            default_value: "default-image".to_owned(),
            ..Default::default()
        },
        pb::TemplateVariable {
            name: "classic_token".to_owned(),
            required: true,
            sensitive: true,
            ..Default::default()
        },
        pb::TemplateVariable {
            name: "classic_nonce".to_owned(),
            default_value: "fresh-classic-default".to_owned(),
            sensitive: true,
            ephemeral: true,
            ..Default::default()
        },
    ];
    sqlx::query("UPDATE provisioner_jobs SET template_variables = $2 WHERE id = $1")
        .bind(f.import_job_id)
        .bind(encode_stored_messages(&classic_schema))
        .execute(&f.pool)
        .await
        .expect("seed ephemeral classic schema");

    let created = f
        .json_of(
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({
                "name": "ephemeral-continuity",
                "template_id": f.template_id,
                "parameters": [
                    {"name": "region", "value": "initial-region"},
                    {"name": "token", "value": RICH_SECRET_MARKER},
                    {"name": "nonce", "value": "initial-rich-secret"}
                ],
                "variable_values": {"classic_nonce": "initial-classic-secret"}
            })),
        )
        .await;
    let workspace_id =
        Uuid::parse_str(created["id"].as_str().expect("workspace id")).expect("workspace uuid");
    let first_build = view_build_id(&created);
    let first = f.decode_build_job(first_build).await;
    let first_nonce = proto_value(&first.rich_parameter_values, "nonce");
    assert_eq!(first_nonce.value, "initial-rich-secret");
    assert!(first_nonce.sensitive);
    let first_classic_nonce = proto_value(&first.variable_values, "classic_nonce");
    assert_eq!(first_classic_nonce.value, "initial-classic-secret");
    assert!(first_classic_nonce.sensitive);

    assert_eq!(
        stored_build_input_names(&f, "workspace_build_parameters", first_build).await,
        ["region", "token"]
    );
    assert_eq!(
        stored_build_input_names(&f, "workspace_build_variables", first_build).await,
        ["classic_token", "image"]
    );
    assert_sensitive_row_encrypted(
        &f,
        "workspace_build_parameters",
        first_build,
        "token",
        RICH_SECRET_MARKER,
    )
    .await;
    assert_sensitive_row_encrypted(
        &f,
        "workspace_build_variables",
        first_build,
        "classic_token",
        CLASSIC_SECRET_MARKER,
    )
    .await;
    complete_build(&f, first_build).await;

    let (status, stopped) = f
        .post_build(
            workspace_id,
            json!({
                "transition": "stop",
                "rich_parameter_values": [
                    {"name": "region", "value": "follow-up-region"}
                ],
                "variable_values": {"image": "follow-up-image"}
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "follow-up: {stopped}");
    let stop_build = view_build_id(&stopped);
    let stop = f.decode_build_job(stop_build).await;
    assert_eq!(
        proto_value(&stop.rich_parameter_values, "region").value,
        "follow-up-region"
    );
    let stop_nonce = proto_value(&stop.rich_parameter_values, "nonce");
    assert_eq!(stop_nonce.value, "fresh-rich-default");
    assert!(stop_nonce.sensitive);
    assert_eq!(
        proto_value(&stop.variable_values, "image").value,
        "follow-up-image"
    );
    let stop_classic_nonce = proto_value(&stop.variable_values, "classic_nonce");
    assert_eq!(stop_classic_nonce.value, "fresh-classic-default");
    assert!(stop_classic_nonce.sensitive);
    assert_eq!(stop.previous_parameter_values.len(), 2);
    assert_eq!(
        proto_value(&stop.previous_parameter_values, "region").value,
        "initial-region"
    );
    assert!(
        !stop
            .previous_parameter_values
            .iter()
            .any(|value| value.name == "nonce")
    );

    assert_eq!(
        stored_build_input_names(&f, "workspace_build_parameters", stop_build).await,
        ["region", "token"]
    );
    assert_eq!(
        stored_build_input_names(&f, "workspace_build_variables", stop_build).await,
        ["classic_token", "image"]
    );
    assert_sensitive_row_encrypted(
        &f,
        "workspace_build_parameters",
        stop_build,
        "token",
        RICH_SECRET_MARKER,
    )
    .await;
    assert_sensitive_row_encrypted(
        &f,
        "workspace_build_variables",
        stop_build,
        "classic_token",
        CLASSIC_SECRET_MARKER,
    )
    .await;
    f.finish().await;
}

/// Cold-create overlay (decision F4): a create naming a preset persists the
/// pin, the preset's declared defaults fill the first build's parameters, and
/// explicit request values win over the preset.
#[tokio::test]
async fn create_with_preset_overlays_defaults_and_persists_the_pin() {
    let Some(f) = Fixture::start("ws_preset_overlay").await else {
        return;
    };
    for (name, order) in [("region", 0), ("cpus", 1)] {
        sqlx::query(
            "INSERT INTO template_version_parameters
                 (template_version_id, name, schema, display_order)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(f.version_id)
        .bind(name)
        .bind(json!({"type": "string"}))
        .bind(order)
        .execute(&f.pool)
        .await
        .expect("seed rich parameter schema");
    }
    let preset_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO template_presets
             (id, template_version_id, name, description, is_default)
         VALUES ($1, $2, 'small', 'Two cores', true)",
    )
    .bind(preset_id)
    .bind(f.version_id)
    .execute(&f.pool)
    .await
    .expect("seed preset");
    for (name, value) in [("region", "eu"), ("cpus", "2")] {
        sqlx::query(
            "INSERT INTO template_preset_parameters (preset_id, name, value)
             VALUES ($1, $2, $3)",
        )
        .bind(preset_id)
        .bind(name)
        .bind(value)
        .execute(&f.pool)
        .await
        .expect("seed preset parameter");
    }

    let created = f
        .json_of(
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({
                "name": "pinned",
                "template_id": f.template_id,
                "preset_id": preset_id,
                "parameters": [{"name": "cpus", "value": "4"}]
            })),
        )
        .await;
    let stored: Option<Uuid> = sqlx::query_scalar("SELECT preset_id FROM workspaces WHERE id = $1")
        .bind(Uuid::parse_str(created["id"].as_str().expect("workspace id")).expect("uuid"))
        .fetch_one(&f.pool)
        .await
        .expect("stored preset pin");
    assert_eq!(stored, Some(preset_id), "decision F4 persists the pin");

    let job = f.decode_build_job(view_build_id(&created)).await;
    assert_eq!(
        proto_value(&job.rich_parameter_values, "region").value,
        "eu",
        "the preset default fills the unspecified parameter"
    );
    assert_eq!(
        proto_value(&job.rich_parameter_values, "cpus").value,
        "4",
        "explicit request values win over the preset"
    );
    f.finish().await;
}

/// A preset that does not exist, or belongs to another version/template, is a
/// 400 rather than a silently ignored pin (presets never cross templates).
#[tokio::test]
async fn create_with_unknown_or_foreign_preset_is_rejected() {
    let Some(f) = Fixture::start("ws_preset_reject").await else {
        return;
    };

    let response = f
        .request(
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({
                "name": "ghost",
                "template_id": f.template_id,
                "preset_id": Uuid::now_v7()
            })),
        )
        .await;
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: serde_json::Value = response.json().await.expect("error body");
    assert_eq!(body["code"], "VALIDATION_FAILED");

    // A preset pinned to a different (inactive) version of the same template
    // is still foreign to the version being built.
    let other_version = f.seed_inactive_version().await;
    let foreign_preset = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO template_presets (id, template_version_id, name)
         VALUES ($1, $2, 'other-version-preset')",
    )
    .bind(foreign_preset)
    .bind(other_version)
    .execute(&f.pool)
    .await
    .expect("seed foreign preset");
    let response = f
        .request(
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({
                "name": "crossed",
                "template_id": f.template_id,
                "preset_id": foreign_preset
            })),
        )
        .await;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "a preset of another version must not be accepted for the active build"
    );
    f.finish().await;
}

/// The canonical reads (`GET /workspaces/{id}`, `GET /workspaces`) carry the
/// latest-build agent health rollup and the resolved sharing ACL principals.
#[tokio::test]
async fn view_and_list_carry_health_rollup_and_shared_principals() {
    let Some(f) = Fixture::start("workspace_view_health_sharing").await else {
        return;
    };
    let created = f.create_workspace("dev").await;
    let workspace_id =
        Uuid::parse_str(created["id"].as_str().expect("workspace id")).expect("workspace id uuid");

    let viewed = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace_id}"),
            None,
        )
        .await;
    // A fresh workspace has no resources yet, so the rollup is healthy by
    // definition and the sharing list is the empty array, never absent.
    assert_eq!(
        viewed["health"],
        json!({"healthy": true, "failing_agents": []})
    );
    assert_eq!(viewed["shared_with"], json!([]));

    // Share the row with a live peer user and a group through the same
    // ACL document the sharing API writes.
    let peer = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO users (id, username, email, status)
         VALUES ($1, 'peer', 'peer@example.invalid', 'active')",
    )
    .bind(peer)
    .execute(&f.pool)
    .await
    .expect("seed peer user");
    sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
        .bind(peer)
        .bind(f.organization_id)
        .execute(&f.pool)
        .await
        .expect("seed peer membership");
    let group = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO groups (id, organization_id, name, display_name)
         VALUES ($1, $2, 'devs', 'Devs')",
    )
    .bind(group)
    .bind(f.organization_id)
    .execute(&f.pool)
    .await
    .expect("seed group");
    let mut user_acl = serde_json::Map::new();
    user_acl.insert(peer.to_string(), json!(["read", "update"]));
    let mut group_acl = serde_json::Map::new();
    group_acl.insert(group.to_string(), json!(["read"]));
    sqlx::query("UPDATE workspaces SET user_acl = $2, group_acl = $3 WHERE id = $1")
        .bind(workspace_id)
        .bind(serde_json::Value::Object(user_acl))
        .bind(serde_json::Value::Object(group_acl))
        .execute(&f.pool)
        .await
        .expect("seed workspace ACL");

    let viewed = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace_id}"),
            None,
        )
        .await;
    let shared = viewed["shared_with"].as_array().expect("shared_with array");
    assert_eq!(shared.len(), 2, "user grants sort before groups: {viewed}");
    assert_eq!(shared[0]["id"], json!(peer.to_string()));
    assert_eq!(shared[0]["actor_type"], "user");
    assert_eq!(shared[0]["name"], "peer");
    assert_eq!(shared[0]["roles"], json!(["read", "update"]));
    assert_eq!(shared[1]["id"], json!(group.to_string()));
    assert_eq!(shared[1]["actor_type"], "group");
    assert_eq!(shared[1]["name"], "devs");
    assert_eq!(shared[1]["roles"], json!(["read"]));

    let page = f
        .json_of(reqwest::Method::GET, "/api/v1/workspaces", None)
        .await;
    let item = page["items"]
        .as_array()
        .expect("page items")
        .iter()
        .find(|workspace| workspace["id"] == json!(workspace_id.to_string()))
        .expect("workspace on page");
    assert_eq!(item["health"]["healthy"], json!(true));
    assert_eq!(item["shared_with"].as_array().expect("array").len(), 2);
    f.finish().await;
}

/// A deprecated template refuses NEW workspaces (409 whose message names the
/// cause) while the existing workspace's operational surface is untouched:
/// the deprecation gate lives on the create path only, so reads (and the
/// start/stop/update paths exercised by the lifecycle tests) never consult
/// it.
#[tokio::test]
async fn deprecated_template_refuses_new_workspaces_and_leaves_existing_running() {
    let Some(f) = Fixture::start("ws-deprecated").await else {
        return;
    };
    let created = f.create_workspace("legacy").await;
    let workspace_id = created["id"].as_str().expect("workspace id").to_owned();

    sqlx::query("UPDATE templates SET deprecated_reason = $1 WHERE id = $2")
        .bind("use the kubernetes template")
        .bind(f.template_id)
        .execute(&f.pool)
        .await
        .expect("deprecate template");

    let response = f
        .request(
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({ "name": "never", "template_id": f.template_id })),
        )
        .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = response.json().await.expect("error body");
    assert!(body.to_string().contains("deprecated"), "{body}");
    let orphan: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspaces WHERE name = 'never' AND deleted_at IS NULL",
    )
    .fetch_one(&f.pool)
    .await
    .expect("count refused creates");
    assert_eq!(orphan, 0, "the refusal lands no workspace row");

    // The existing workspace is unaffected by the marker.
    let view = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace_id}"),
            None,
        )
        .await;
    assert_eq!(view["name"], "legacy");

    f.finish().await;
}

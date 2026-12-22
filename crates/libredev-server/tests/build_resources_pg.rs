//! Real-Postgres integration tests for the build resources fan-out
//! (`GET /builds/{id}` `resources` and `GET /builds/{id}/resources`).
//!
//! The build rides the same fake-daemon completion + projector path as
//! `workspaces_pg.rs`: create through the API, terminalize the job with a
//! prost payload, sweep the projector, then read the wire surfaces. Agent
//! liveness columns, apps, log sources, and metadata are seeded with the
//! same shapes the agent control plane writes.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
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
use serde_json::json;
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

    async fn json_of_with(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let response = self.request(method.clone(), path, body).await;
        let status = response.status();
        let value: serde_json::Value = response.json().await.unwrap_or_else(|error| {
            panic!("{method} {path} status {status}: body parse failed: {error}")
        });
        (status, value)
    }

    async fn json_of(
        &self,
        method: reqwest::Method,
        path: &str,
    ) -> (StatusCode, serde_json::Value) {
        self.json_of_with(method, path, None).await
    }

    async fn create_workspace(&self, name: &str) -> serde_json::Value {
        let (status, value) = self
            .json_of_with(
                reqwest::Method::POST,
                "/api/v1/workspaces",
                Some(json!({ "name": name, "template_id": self.template_id })),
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

    /// Terminalize a job the way the provisionerd store does, with one
    /// resource carrying one agent.
    async fn complete_with_agent(&self, job_id: Uuid, resource_id: Uuid, agent_id: Uuid) {
        let payload = pb::CompletedJob {
            job_id: job_id.to_string(),
            r#type: Some(pb::completed_job::Type::WorkspaceBuild(
                pb::CompletedWorkspaceBuild {
                    state: Vec::new(),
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
                            display_apps: vec!["vscode".into(), "web_terminal".into()],
                        }],
                        instance_type: "t3.medium".into(),
                        arch: "amd64".into(),
                        daily_cost: 5.4,
                    }],
                    timings: Vec::new(),
                    modules: Vec::new(),
                    resource_replacements: Vec::new(),
                    daily_cost: 5.4,
                },
            )),
        }
        .encode_to_vec();
        sqlx::query(
            "UPDATE provisioner_jobs
             SET started_at = COALESCE(started_at, now()), completed_at = now(),
                 error = '', terminal_payload = $2
             WHERE id = $1",
        )
        .bind(job_id)
        .bind(&payload)
        .execute(&self.pool)
        .await
        .expect("terminalize job");
    }

    fn projector(&self) -> BuildProjector {
        BuildProjector::new(
            self.pool.clone(),
            Arc::new(PepperedAgentTokenHasher::new(projector_keyring())),
        )
    }
}

/// The projector's hasher stores canonical seq-prefixed hashes from the
/// agent keyring (spec 35); minted replacement tokens need the same ring.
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

#[tokio::test]
async fn resources_absent_before_projection_and_endpoint_answers_empty() {
    let Some(f) = Fixture::start("buildres_empty").await else {
        return;
    };

    let created = f.create_workspace("dev").await;
    let build_id =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("id")).expect("uuid");

    // Nothing projected yet: the embedded field is absent (skip-when-empty)
    // and the sub-resource answers an empty array.
    let (status, build_view) = f
        .json_of(reqwest::Method::GET, &format!("/api/v1/builds/{build_id}"))
        .await;
    assert!(status.is_success(), "get build: {build_view}");
    assert!(
        build_view.get("resources").is_none(),
        "resources must stay absent before projection: {build_view}"
    );

    let (status, resources) = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/builds/{build_id}/resources"),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resources, json!([]), "unprojected builds answer []");

    // Unknown builds read as absent on both surfaces (spec 17 envelope).
    let other = Uuid::now_v7();
    let (status, body) = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/builds/{other}/resources"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "unknown build: {body}");
    assert_eq!(body["code"], "NOT_FOUND");

    f.finish().await;
}

#[tokio::test]
async fn fanout_embeds_projected_resources_and_live_agent_state() {
    let Some(f) = Fixture::start("buildres_fanout").await else {
        return;
    };

    let created = f.create_workspace("dev").await;
    let workspace_id = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    let build_id =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("id")).expect("uuid");
    let job_id = f.job_for_build(build_id).await;
    let resource_id = Uuid::now_v7();
    let agent_id = Uuid::now_v7();
    f.complete_with_agent(job_id, resource_id, agent_id).await;
    assert_eq!(f.projector().project_pending(10).await.expect("project"), 1);

    // Freshly projected, never-connected agent: connecting, lifecycle created,
    // no apps yet.
    let (status, resources) = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/builds/{build_id}/resources"),
        )
        .await;
    assert!(status.is_success(), "resources: {resources}");
    let resources = resources.as_array().expect("bare array");
    assert_eq!(resources.len(), 1);
    let resource = &resources[0];
    assert_eq!(resource["id"], resource_id.to_string());
    assert_eq!(resource["workspace_id"], workspace_id.to_string());
    assert_eq!(resource["workspace_build_id"], build_id.to_string());
    assert_eq!(resource["job_id"], job_id.to_string());
    assert_eq!(resource["transition"], "start");
    assert_eq!(resource["kind"], "libredev_instance");
    assert_eq!(resource["name"], "main");
    assert_eq!(resource["daily_cost_ms"], 5);
    let agent = &resource["agents"][0];
    assert_eq!(agent["id"], agent_id.to_string());
    assert_eq!(
        agent["name"], "i-1",
        "name falls back to the plan instance id"
    );
    assert_eq!(agent["resource_id"], resource_id.to_string());
    assert_eq!(agent["lifecycle_state"], "created");
    assert_eq!(
        agent["status"], "connecting",
        "never connected, no timeout set"
    );
    assert_eq!(agent["apps"], json!([]));
    assert_eq!(agent["display_apps"], json!(["vscode", "web_terminal"]));
    let stored_display_apps: Vec<String> =
        sqlx::query_scalar("SELECT display_apps FROM workspace_agents WHERE id = $1")
            .bind(agent_id)
            .fetch_one(&f.pool)
            .await
            .expect("projected display apps");
    assert_eq!(stored_display_apps, ["vscode", "web_terminal"]);
    assert_eq!(agent["health"]["healthy"], false);

    // Simulate the agent control plane: startup (version + directory),
    // lifecycle ready, hello/heartbeat liveness, plus one app, one log
    // source, metadata, and one log line.
    sqlx::query(
        "UPDATE workspace_agents
            SET lifecycle_state = 'ready', started_at = now(), ready_at = now(),
                first_connected_at = now(), last_connected_at = now(),
                disconnected_at = NULL, version = '0.1.0',
                directory = '/home/dev', updated_at = now()
          WHERE id = $1",
    )
    .bind(agent_id)
    .execute(&f.pool)
    .await
    .expect("stamp lifecycle + liveness");
    sqlx::query(
        "INSERT INTO workspace_apps (agent_id, slug, display_name, external)
         VALUES ($1, 'code-server', 'code-server', false)",
    )
    .bind(agent_id)
    .execute(&f.pool)
    .await
    .expect("seed app");
    sqlx::query(
        "INSERT INTO workspace_agent_log_sources (workspace_agent_id, display_name)
         VALUES ($1, 'startup')",
    )
    .bind(agent_id)
    .execute(&f.pool)
    .await
    .expect("seed log source");
    sqlx::query(
        "INSERT INTO workspace_agent_metadata (agent_id, key, value)
         VALUES ($1, 'commit', 'abc123')",
    )
    .bind(agent_id)
    .execute(&f.pool)
    .await
    .expect("seed agent metadata");
    sqlx::query("INSERT INTO workspace_agent_logs (agent_id, output) VALUES ($1, 'hello')")
        .bind(agent_id)
        .execute(&f.pool)
        .await
        .expect("seed agent log");

    let agent = {
        let (status, resources) = f
            .json_of(
                reqwest::Method::GET,
                &format!("/api/v1/builds/{build_id}/resources"),
            )
            .await;
        assert!(status.is_success(), "resources: {resources}");
        resources[0]["agents"][0].clone()
    };
    assert_eq!(agent["lifecycle_state"], "ready");
    assert_eq!(agent["status"], "connected");
    assert_eq!(agent["health"]["healthy"], true);
    assert_eq!(agent["health"]["reason"], "");
    assert_eq!(agent["apps"][0]["slug"], "code-server");
    assert_eq!(agent["apps"][0]["sharing_level"], "owner");
    assert_eq!(agent["directory"], "/home/dev");
    assert_eq!(agent["expanded_directory"], "/home/dev");
    assert_eq!(agent["version"], "0.1.0");
    assert_eq!(agent["log_sources"].as_array().expect("sources").len(), 1);
    assert_eq!(agent["metadata"][0]["key"], "commit");
    assert_eq!(agent["metadata"][0]["value"], "abc123");
    assert_eq!(agent["logs_length"], 5);

    // The embedded `resources` field on GET /builds/{id} matches the
    // sub-resource (this is exactly what the e2e agent legs poll).
    let (status, build_view) = f
        .json_of(reqwest::Method::GET, &format!("/api/v1/builds/{build_id}"))
        .await;
    assert!(status.is_success(), "get build: {build_view}");
    let embedded = &build_view["resources"];
    assert_eq!(embedded.as_array().expect("array").len(), 1);
    assert_eq!(embedded[0]["agents"][0]["status"], "connected");
    assert_eq!(
        embedded[0]["agents"][0]["apps"][0]["slug"].as_str(),
        Some("code-server")
    );
    assert_eq!(embedded[0]["agents"][0]["lifecycle_state"], "ready");

    // A scheduled disconnect (lease loss stamps `disconnected_at`) flips the
    // derived status without touching lifecycle state.
    sqlx::query("UPDATE workspace_agents SET disconnected_at = now() WHERE id = $1")
        .bind(agent_id)
        .execute(&f.pool)
        .await
        .expect("stamp disconnect");
    let (_, resources) = f
        .json_of(
            reqwest::Method::GET,
            &format!("/api/v1/builds/{build_id}/resources"),
        )
        .await;
    assert_eq!(resources[0]["agents"][0]["status"], "disconnected");
    assert_eq!(resources[0]["agents"][0]["lifecycle_state"], "ready");
    assert_eq!(resources[0]["agents"][0]["health"]["healthy"], false);

    f.finish().await;
}

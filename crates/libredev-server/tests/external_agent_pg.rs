//! Real-PostgreSQL tests for the external (physical-machine / VM) agent
//! lane: completion projection of `libredev_external_agent` resources
//! (`has_external_agent`, `auth_kind`), the connect-gated credentials
//! endpoint (install command shape, RBAC, instance-ID refusals), and the
//! public install-script/binary surface.
//!
//! Run with: `cargo test -p libredev-server --test external_agent_pg`

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use http::StatusCode;
use libredev_agent_token::AgentToken;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_server::AppState;
use libredev_server::agents::{EphemeralKeyRing, RingEntry};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind};
use libredev_server::authn::tokens;
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::builds::{self, BuildProjector, PepperedAgentTokenHasher};
use libredev_server::workspaces::{self, external_agent};
use prost::Message as _;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const ROOT_KEY: [u8; 32] = [7_u8; 32];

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

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    addr: std::net::SocketAddr,
    session_token: String,
    peer_session: String,
    outsider_session: String,
    server: tokio::task::JoinHandle<()>,
    owner_id: Uuid,
    organization_id: Uuid,
    other_organization_id: Uuid,
    /// Same-organization peer with no grants until a test seeds ACLs.
    peer_id: Uuid,
    template_id: Uuid,
    auth: AuthService,
    auth_store: Arc<InMemoryAuthStore>,
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        Self::start_with(tag, None).await
    }

    async fn start_with(tag: &str, binary_dir: Option<PathBuf>) -> Option<Self> {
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
            external_agent_binary_dir: binary_dir.map(|dir| dir.display().to_string()),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let owner = auth_store
            .create_user("ada@example.com", "ada", "not-a-hash", Role::Member)
            .await
            .expect("owner user");
        let peer = auth_store
            .create_user("dan@example.com", "dan", "not-a-hash", Role::Member)
            .await
            .expect("peer user");
        let outsider = auth_store
            .create_user("eve@example.com", "eve", "not-a-hash", Role::Member)
            .await
            .expect("outsider user");
        let session = auth
            .issue_session(&owner, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("session");
        let peer_session = auth
            .issue_session(&peer, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("peer session");
        let outsider_session = auth
            .issue_session(&outsider, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("outsider session");

        let organization_id = Uuid::now_v7();
        let other_organization_id = Uuid::now_v7();
        let template_id = Uuid::now_v7();
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'primary'), ($2, 'other')")
            .bind(organization_id)
            .bind(other_organization_id)
            .execute(&pool)
            .await
            .expect("seed organizations");
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES \
             ($1, 'ada', 'ada@example.com', 'active'), \
             ($2, 'dan', 'dan@example.com', 'active'), \
             ($3, 'eve', 'eve@example.com', 'active')",
        )
        .bind(owner.id)
        .bind(peer.id)
        .bind(outsider.id)
        .execute(&pool)
        .await
        .expect("seed users");
        sqlx::query(
            "INSERT INTO organization_members (user_id, organization_id) VALUES \
             ($1, $3), ($2, $3), ($4, $5)",
        )
        .bind(owner.id)
        .bind(peer.id)
        .bind(organization_id)
        .bind(outsider.id)
        .bind(other_organization_id)
        .execute(&pool)
        .await
        .expect("seed memberships");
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
        .bind(owner.id)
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
        .bind(owner.id)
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
        .bind(owner.id)
        .execute(&pool)
        .await
        .expect("seed template");
        sqlx::query(
            "INSERT INTO quota_policies (owner_id, organization_id, allowance_credits)
             VALUES ($1, $2, 100)",
        )
        .bind(owner.id)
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
                    .merge(external_agent::init_script_routes())
                    .layer(AddExtensionLayer::new(auth.clone()))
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
            session_token: session.token,
            peer_session: peer_session.token,
            outsider_session: outsider_session.token,
            server,
            owner_id: owner.id,
            organization_id,
            other_organization_id,
            peer_id: peer.id,
            template_id,
            auth: auth.clone(),
            auth_store,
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

    async fn get_with(&self, path: &str, token: &str) -> reqwest::Response {
        reqwest::Client::new()
            .get(self.url(path))
            .bearer_auth(token)
            .send()
            .await
            .expect("request")
    }

    async fn get(&self, path: &str) -> reqwest::Response {
        self.get_with(path, &self.session_token).await
    }

    async fn json_of(&self, path: &str) -> (StatusCode, serde_json::Value) {
        let response = self.get(path).await;
        let status = response.status();
        let value = response
            .json()
            .await
            .unwrap_or_else(|error| panic!("{path} status {status}: body parse failed: {error}"));
        (status, value)
    }

    async fn create_workspace(&self, name: &str) -> serde_json::Value {
        let response = reqwest::Client::new()
            .post(self.url("/api/v1/workspaces"))
            .bearer_auth(&self.session_token)
            .json(&json!({ "name": name, "template_id": self.template_id }))
            .send()
            .await
            .expect("create");
        let status = response.status();
        let value: serde_json::Value = response.json().await.expect("json");
        assert!(status.is_success(), "create workspace: {value}");
        value
    }

    /// Create a workspace and project one real external or ordinary build.
    /// The returned create view predates projection; callers use its ids and
    /// re-read the list/get views when asserting the projected flag.
    async fn create_projected_workspace(
        &self,
        name: &str,
        resource_type: &str,
    ) -> serde_json::Value {
        let created = self.create_workspace(name).await;
        let build_id = Uuid::parse_str(
            created["latest_build"]["id"]
                .as_str()
                .expect("build id"),
        )
        .expect("build uuid");
        let job_id = self.job_for_build(build_id).await;
        let agent_id = Uuid::now_v7();
        let token = AgentToken::generate()
            .expect("mint agent token")
            .to_string();
        let external = matches!(
            resource_type,
            "libredev_external_agent" | "coder_external_agent"
        );
        let state_type = if external {
            resource_type
        } else {
            "libredev_agent"
        };
        let state = Self::agent_state(state_type, agent_id, &token, "token");
        self.complete(
            job_id,
            resource_type,
            Uuid::now_v7(),
            agent_id,
            "linux",
            state,
        )
        .await;
        assert_eq!(
            self.projector().project_pending(10).await.expect("project"),
            1,
            "project {name}"
        );
        assert_eq!(self.build_has_external_agent(build_id).await, external);
        created
    }

    async fn set_build_has_external_agent(&self, build_id: Uuid, value: bool) {
        sqlx::query("UPDATE workspace_builds SET has_external_agent = $2 WHERE id = $1")
            .bind(build_id)
            .bind(value)
            .execute(&self.pool)
            .await
            .expect("set latest-build external-agent projection");
    }

    async fn job_for_build(&self, build_id: Uuid) -> Uuid {
        sqlx::query_scalar("SELECT job_id FROM workspace_builds WHERE id = $1")
            .bind(build_id)
            .fetch_one(&self.pool)
            .await
            .expect("job id")
    }

    /// Terminalize a workspace-build job with one agent-typed resource
    /// carrying one agent, and `state` as the raw terraform state document.
    async fn complete(
        &self,
        job_id: Uuid,
        resource_type: &str,
        resource_id: Uuid,
        agent_id: Uuid,
        os: &str,
        state: Vec<u8>,
    ) {
        let payload = pb::CompletedJob {
            job_id: job_id.to_string(),
            r#type: Some(pb::completed_job::Type::WorkspaceBuild(
                pb::CompletedWorkspaceBuild {
                    state,
                    resources: vec![pb::Resource {
                        id: resource_id.to_string(),
                        name: "metal".into(),
                        r#type: resource_type.into(),
                        agents: vec![pb::Agent {
                            id: agent_id.to_string(),
                            resource_id: resource_id.to_string(),
                            arch: "amd64".into(),
                            operating_system: os.into(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }],
                    ..Default::default()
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

    /// Terraform-state JSON carrying one agent instance with `attributes`.
    fn agent_state(resource_type: &str, agent_id: Uuid, token: &str, auth: &str) -> Vec<u8> {
        json!({
            "format_version": "1.0",
            "terraform_version": "1.8.4",
            "resources": [{
                "module_address": "",
                "mode": "managed",
                "type": resource_type,
                "name": "metal",
                "provider_name": "registry.terraform.io/libredev/libredev",
                "instances": [{
                    "schema_version": 0,
                    "attributes": {
                        "id": agent_id.to_string(),
                        "name": "metal",
                        "token": token,
                        "os": "linux",
                        "arch": "amd64",
                        "auth": auth
                    }
                }]
            }]
        })
        .to_string()
        .into_bytes()
    }

    fn identity_agent_state(agent_id: Uuid, provider: &str) -> Vec<u8> {
        let state = Self::agent_state("libredev_external_agent", agent_id, "", "instance-id");
        let mut document: serde_json::Value =
            serde_json::from_slice(&state).expect("agent state JSON");
        document["resources"][0]["instances"][0]["attributes"]["identity_provider"] =
            json!(provider);
        serde_json::to_vec(&document).expect("identity agent state")
    }

    fn projector(&self) -> BuildProjector {
        BuildProjector::new(
            self.pool.clone(),
            Arc::new(PepperedAgentTokenHasher::new(projector_keyring())),
        )
    }

    /// Mint a PAT for the owner with the given scopes; returns the full
    /// bearer token (`ldv_pat_...`).
    async fn owner_pat(&self, name: &str, scopes: Vec<String>) -> String {
        let (pat_id, pat_secret, pat) = tokens::mint("pat").expect("mint pat");
        self.auth_store
            .create_token(
                &pat_id,
                NewToken {
                    user_id: self.owner_id,
                    kind: TokenKind::Pat,
                    hashed_secret: self.auth.tokens().hash_secret(&pat_secret).expect("hash"),
                    scopes,
                    name: name.to_owned(),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method: AuthMethod::Password,
                    amr: Amr::PWD,
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("store pat");
        pat
    }

    async fn set_workspace_acl(&self, workspace: Uuid, user_acl: serde_json::Value) {
        sqlx::query("UPDATE workspaces SET user_acl = $2 WHERE id = $1")
            .bind(workspace)
            .bind(user_acl)
            .execute(&self.pool)
            .await
            .expect("set acl");
    }

    async fn agent_auth_kind(&self, agent_id: Uuid) -> String {
        sqlx::query_scalar("SELECT auth_kind FROM workspace_agents WHERE id = $1")
            .bind(agent_id)
            .fetch_one(&self.pool)
            .await
            .expect("auth kind")
    }

    async fn build_has_external_agent(&self, build_id: Uuid) -> bool {
        sqlx::query_scalar("SELECT has_external_agent FROM workspace_builds WHERE id = $1")
            .bind(build_id)
            .fetch_one(&self.pool)
            .await
            .expect("has_external_agent")
    }
}

fn credentials_path(workspace: Uuid, agent: &str) -> String {
    format!("/api/v1/workspaces/{workspace}/external-agent/{agent}/credentials")
}

fn created_workspace_id(created: &Value) -> Uuid {
    Uuid::parse_str(created["id"].as_str().expect("workspace id")).expect("workspace uuid")
}

fn created_build_id(created: &Value) -> Uuid {
    Uuid::parse_str(created["latest_build"]["id"].as_str().expect("build id"))
        .expect("build uuid")
}

async fn list_json(f: &Fixture, path: &str, token: &str) -> (StatusCode, Value) {
    let response = f.get_with(path, token).await;
    let status = response.status();
    let body = response.json().await.expect("workspace list JSON");
    (status, body)
}

fn item_names(page: &Value) -> Vec<&str> {
    page["items"]
        .as_array()
        .expect("workspace list items")
        .iter()
        .map(|item| item["name"].as_str().expect("workspace name"))
        .collect()
}

#[tokio::test]
async fn workspace_list_external_agent_filter_tri_state_composition_and_cursor_pages() {
    let Some(f) = Fixture::start("extagent_list_filter").await else {
        return;
    };
    for (name, resource_type) in [
        ("charlie-external", "libredev_external_agent"),
        ("alpha-external", "coder_external_agent"),
        ("delta-cloud", "libredev_instance"),
        ("bravo-cloud", "libredev_instance"),
        ("echo-external", "libredev_external_agent"),
    ] {
        f.create_projected_workspace(name, resource_type).await;
    }

    let (status, all) = list_json(
        &f,
        "/api/v1/workspaces?limit=10",
        &f.session_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        item_names(&all),
        [
            "alpha-external",
            "bravo-cloud",
            "charlie-external",
            "delta-cloud",
            "echo-external",
        ],
        "omitting the new filter preserves the ordinary listing"
    );

    let (status, external) = list_json(
        &f,
        "/api/v1/workspaces?limit=10&has_external_agent=true",
        &f.session_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        item_names(&external),
        ["alpha-external", "charlie-external", "echo-external"]
    );
    let (status, ordinary) = list_json(
        &f,
        "/api/v1/workspaces?limit=10&has_external_agent=false",
        &f.session_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_names(&ordinary), ["bravo-cloud", "delta-cloud"]);

    let alpha: Uuid = sqlx::query_scalar("SELECT id FROM workspaces WHERE name = 'alpha-external'")
        .fetch_one(&f.pool)
        .await
        .expect("alpha id");
    let bravo: Uuid = sqlx::query_scalar("SELECT id FROM workspaces WHERE name = 'bravo-cloud'")
        .fetch_one(&f.pool)
        .await
        .expect("bravo id");
    sqlx::query("UPDATE workspaces SET favorite = true WHERE id = ANY($1)")
        .bind(vec![alpha, bravo])
        .execute(&f.pool)
        .await
        .expect("star one external and one ordinary workspace");

    let (status, combined) = list_json(
        &f,
        "/api/v1/workspaces?owner=me&name=alpha-external&favorites=true&has_external_agent=true",
        &f.session_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_names(&combined), ["alpha-external"]);
    let (status, wrong_flag) = list_json(
        &f,
        "/api/v1/workspaces?owner=me&name=alpha-external&favorites=true&has_external_agent=false",
        &f.session_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(item_names(&wrong_flag).is_empty());
    let (status, starred_external) = list_json(
        &f,
        "/api/v1/workspaces?owner=ada&favorites=true&has_external_agent=true",
        &f.session_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        item_names(&starred_external),
        ["alpha-external"],
        "favorites and the external predicate both narrow the same candidates"
    );
    let (status, favorites_false) = list_json(
        &f,
        "/api/v1/workspaces?favorites=false&has_external_agent=true",
        &f.session_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        item_names(&favorites_false),
        ["alpha-external", "charlie-external", "echo-external"],
        "favorites=false retains its existing meaning: no favorites narrowing"
    );
    let (status, foreign_owner) = list_json(
        &f,
        "/api/v1/workspaces?owner=someone-else&has_external_agent=true",
        &f.session_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(item_names(&foreign_owner).is_empty());

    // Nonexternal rows sort between external rows. Filtering in the candidate
    // SQL before the unchanged (lower(name), id) keyset must not consume page
    // slots, duplicate rows, or omit the tail.
    let mut path = "/api/v1/workspaces?limit=1&has_external_agent=true".to_owned();
    let mut paged = Vec::new();
    let mut pages = 0_usize;
    loop {
        let (status, page) = list_json(&f, &path, &f.session_token).await;
        assert_eq!(status, StatusCode::OK, "{path}: {page}");
        pages += 1;
        paged.extend(
            item_names(&page)
                .into_iter()
                .map(str::to_owned),
        );
        let next = page["next_cursor"].as_str().map(str::to_owned);
        let Some(cursor) = next else {
            break;
        };
        path = format!("/api/v1/workspaces?limit=1&has_external_agent=true&after={cursor}");
        assert!(pages < 3, "cursor cycle did not terminate: {paged:?}");
    }
    assert_eq!(pages, 3);
    assert_eq!(
        paged,
        ["alpha-external", "charlie-external", "echo-external"]
    );

    let (status, invalid) = list_json(
        &f,
        "/api/v1/workspaces?has_external_agent=maybe",
        &f.session_token,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(invalid["validations"][0]["field"], "has_external_agent");

    f.finish().await;
}

#[tokio::test]
async fn workspace_list_external_agent_filter_uses_latest_build_and_existing_rbac() {
    let Some(f) = Fixture::start("extagent_list_latest_rbac").await else {
        return;
    };
    let created = f
        .create_projected_workspace("metal", "libredev_external_agent")
        .await;
    let workspace = created_workspace_id(&created);
    let first_build = created_build_id(&created);
    let path = "/api/v1/workspaces?has_external_agent=true";

    for token in [&f.peer_session, &f.outsider_session] {
        let (status, page) = list_json(&f, path, token).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            item_names(&page).is_empty(),
            "the external predicate must not widen read visibility"
        );
    }
    f.set_workspace_acl(workspace, json!({ f.peer_id.to_string(): ["read"] }))
        .await;
    let (status, peer_page) = list_json(&f, path, &f.peer_session).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_names(&peer_page), ["metal"]);
    let (status, peer_ordinary) = list_json(
        &f,
        "/api/v1/workspaces?has_external_agent=false",
        &f.peer_session,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(item_names(&peer_ordinary).is_empty());

    let under_scoped = f.owner_pat("list-no-read", Vec::new()).await;
    let (status, _) = list_json(&f, path, &under_scoped).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let read_scoped = f.owner_pat("list-read", vec!["read".to_owned()]).await;
    let (status, scoped_page) = list_json(&f, path, &read_scoped).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_names(&scoped_page), ["metal"]);

    // A newer ordinary build supersedes an older external one. The predicate
    // follows the same highest-build_number relationship as latest_build in
    // the response, rather than matching any historical external build.
    let first_job = f.job_for_build(first_build).await;
    sqlx::query("UPDATE provisioner_jobs SET completed_at = now(), error = '' WHERE id = $1")
        .bind(first_job)
        .execute(&f.pool)
        .await
        .expect("complete first build");
    let response = reqwest::Client::new()
        .post(f.url(&format!("/api/v1/workspaces/{workspace}/builds")))
        .bearer_auth(&f.session_token)
        .json(&json!({"transition": "stop"}))
        .send()
        .await
        .expect("create second build");
    assert_eq!(response.status(), StatusCode::CREATED);
    let second: Value = response.json().await.expect("second build JSON");
    let second_build = Uuid::parse_str(second["id"].as_str().expect("second build id"))
        .expect("second build uuid");
    assert!(!f.build_has_external_agent(second_build).await);
    let (status, latest_ordinary) = list_json(&f, path, &f.session_token).await;
    assert_eq!(status, StatusCode::OK);
    assert!(item_names(&latest_ordinary).is_empty());
    let (status, latest_ordinary) = list_json(
        &f,
        "/api/v1/workspaces?has_external_agent=false",
        &f.session_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_names(&latest_ordinary), ["metal"]);

    f.set_build_has_external_agent(second_build, true).await;
    let (status, latest_external) = list_json(&f, path, &f.session_token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_names(&latest_external), ["metal"]);
    let (status, latest_not_ordinary) = list_json(
        &f,
        "/api/v1/workspaces?has_external_agent=false",
        &f.session_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(item_names(&latest_not_ordinary).is_empty());

    // With no build there is no latest-build external projection, so the
    // defined false branch includes the workspace and true excludes it.
    sqlx::query("DELETE FROM workspace_builds WHERE workspace_id = $1")
        .bind(workspace)
        .execute(&f.pool)
        .await
        .expect("remove builds for no-latest-build case");
    let (status, no_build_external) = list_json(&f, path, &f.session_token).await;
    assert_eq!(status, StatusCode::OK);
    assert!(item_names(&no_build_external).is_empty());
    let (status, no_build_ordinary) = list_json(
        &f,
        "/api/v1/workspaces?has_external_agent=false",
        &f.session_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(item_names(&no_build_ordinary), ["metal"]);

    f.finish().await;
}

/// End-to-end happy path: an external agent projects `has_external_agent`
/// and the owner receives the copyable install command carrying the state
/// token, `Cache-Control: no-store`.
#[tokio::test]
async fn credentials_endpoint_returns_the_install_command() {
    let Some(f) = Fixture::start("extagent_creds").await else {
        return;
    };
    let created = f.create_workspace("metal").await;
    let workspace = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    let build_id =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("id")).expect("uuid");
    let job_id = f.job_for_build(build_id).await;

    let agent_id = Uuid::now_v7();
    let resource_id = Uuid::now_v7();
    let token = AgentToken::generate()
        .expect("mint agent token")
        .to_string();
    let state = Fixture::agent_state("libredev_external_agent", agent_id, &token, "token");
    f.complete(
        job_id,
        "libredev_external_agent",
        resource_id,
        agent_id,
        "linux",
        state,
    )
    .await;
    assert_eq!(f.projector().project_pending(10).await.expect("project"), 1);

    assert!(f.build_has_external_agent(build_id).await);
    assert_eq!(f.agent_auth_kind(agent_id).await, "token");
    // The flag rides the public build view too.
    let (status, workspace_view) = f.json_of(&format!("/api/v1/workspaces/{workspace}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        workspace_view["latest_build"]["has_external_agent"].as_bool(),
        Some(true),
        "the build view exposes the flag"
    );

    let response = f.get(&credentials_path(workspace, "metal")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store"),
        "install tokens must not be cacheable"
    );
    let body: serde_json::Value = response.json().await.expect("json");
    assert_eq!(body["agent_token"].as_str(), Some(token.as_str()));
    let expected_command = format!(
        "curl -fsSL \"http://control.test/api/v1/init-script/linux/amd64\" | \
         LIBREDEV_AGENT_TOKEN=\"{token}\" sh"
    );
    assert_eq!(
        body["command"].as_str(),
        Some(expected_command.as_str()),
        "access URL must join without a double slash"
    );

    // Case-insensitive lookup matches the reference (agent names are unique
    // per build only case-insensitively).
    let response = f.get(&credentials_path(workspace, "METAL")).await;
    assert_eq!(response.status(), StatusCode::OK);

    // Unknown agent names answer the fixed 404.
    let response = f.get(&credentials_path(workspace, "ghost")).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    f.finish().await;
}

/// Identity agents receive a token-free command with their exact provider and
/// agent name. No `agent_token` is returned or embedded on this path.
async fn assert_identity_credentials(provider: &str) {
    let Some(f) = Fixture::start(&format!("extagent_instanceid_{provider}")).await else {
        return;
    };
    let created = f.create_workspace("metal").await;
    let workspace = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    let build_id =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("id")).expect("uuid");
    let job_id = f.job_for_build(build_id).await;
    let agent_id = Uuid::now_v7();
    let resource_id = Uuid::now_v7();
    let state = Fixture::identity_agent_state(agent_id, provider);
    f.complete(
        job_id,
        "libredev_external_agent",
        resource_id,
        agent_id,
        "linux",
        state,
    )
    .await;
    assert_eq!(f.projector().project_pending(10).await.expect("project"), 1);
    assert_eq!(f.agent_auth_kind(agent_id).await, "instance_id");

    let response = f.get(&credentials_path(workspace, "metal")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    let body: serde_json::Value = response.json().await.expect("json");
    assert_eq!(body["identity_provider"].as_str(), Some(provider));
    assert!(
        body.get("agent_token").is_none(),
        "identity path returned a token"
    );
    let command = body["command"].as_str().expect("identity command");
    assert!(command.contains(&format!("LIBREDEV_AGENT_AUTH=\"{provider}\"")));
    assert!(command.contains("LIBREDEV_AGENT_NAME=\"metal\""));
    assert!(!command.contains("LIBREDEV_AGENT_TOKEN"));
    assert!(!command.contains("ldv_ag_"));

    // Lookup is case-insensitive, but the exchange selector must use the
    // canonical database name rather than the caller's casing.
    let response = f.get(&credentials_path(workspace, "METAL")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = response.json().await.expect("json");
    let command = body["command"].as_str().expect("identity command");
    assert!(command.contains("LIBREDEV_AGENT_NAME=\"metal\""));
    assert!(!command.contains("LIBREDEV_AGENT_NAME=\"METAL\""));
    f.finish().await;
}

#[tokio::test]
async fn credentials_return_token_free_aws_identity_command() {
    assert_identity_credentials("aws-instance-identity").await;
}

#[tokio::test]
async fn credentials_return_token_free_azure_identity_command() {
    assert_identity_credentials("azure-instance-identity").await;
}

#[tokio::test]
async fn credentials_return_token_free_google_identity_command() {
    assert_identity_credentials("google-instance-identity").await;
}

async fn assert_identity_configuration_rejected(tag: &str, agent_id: Uuid, state: Vec<u8>) {
    let Some(f) = Fixture::start(tag).await else {
        return;
    };
    let created = f.create_workspace("metal").await;
    let workspace = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    let build_id =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("id")).expect("uuid");
    let job_id = f.job_for_build(build_id).await;
    f.complete(
        job_id,
        "libredev_external_agent",
        Uuid::now_v7(),
        agent_id,
        "linux",
        state,
    )
    .await;
    assert_eq!(f.projector().project_pending(10).await.expect("project"), 1);
    let response = f.get(&credentials_path(workspace, "metal")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = response.json().await.expect("json");
    assert!(
        body["message"]
            .as_str()
            .expect("message")
            .contains("provider")
    );
    // The configuration detail is visible only after the same authorization
    // gates; an outsider still receives the existence-hiding 404.
    let response = f
        .get_with(&credentials_path(workspace, "metal"), &f.outsider_session)
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    f.finish().await;
}

#[tokio::test]
async fn credentials_reject_missing_identity_provider_after_authorization() {
    let agent_id = Uuid::now_v7();
    assert_identity_configuration_rejected(
        "extagent_missing_provider",
        agent_id,
        Fixture::agent_state("libredev_external_agent", agent_id, "", "instance-id"),
    )
    .await;
}

#[tokio::test]
async fn credentials_reject_unsupported_identity_provider_after_authorization() {
    let agent_id = Uuid::now_v7();
    assert_identity_configuration_rejected(
        "extagent_unsupported_provider",
        agent_id,
        Fixture::identity_agent_state(agent_id, "other"),
    )
    .await;
}

/// Workspaces without external agents answer the same 404 shape, so the
/// endpoint never confirms absence with a different status or body.
#[tokio::test]
async fn credentials_hide_workspaces_without_external_agents() {
    let Some(f) = Fixture::start("extagent_none").await else {
        return;
    };
    let created = f.create_workspace("cloud").await;
    let workspace = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    let build_id =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("id")).expect("uuid");
    let job_id = f.job_for_build(build_id).await;

    let agent_id = Uuid::now_v7();
    let resource_id = Uuid::now_v7();
    let token = AgentToken::generate()
        .expect("mint agent token")
        .to_string();
    // A regular compute build: resource typed `libredev_instance` with a
    // regular agent.
    let state = Fixture::agent_state("libredev_agent", agent_id, &token, "token");
    f.complete(
        job_id,
        "libredev_instance",
        resource_id,
        agent_id,
        "linux",
        state,
    )
    .await;
    assert_eq!(f.projector().project_pending(10).await.expect("project"), 1);
    assert!(!f.build_has_external_agent(build_id).await);

    let response = f.get(&credentials_path(workspace, "metal")).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // Even the owner cannot reach a regular agent through this route with
    // its real name: the agent must be an external-agent-typed row of the
    // latest build, not merely a row of that build.
    let response = f.get(&credentials_path(workspace, "metal")).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    f.finish().await;
}

/// The route gates on `connect`: a read-only ACL reader gets the same 404 as
/// an invisible caller, a reader-with-connect gets the credential, and
/// scoped PATs need the `connection:use` scope, not `read`.
#[tokio::test]
async fn credentials_gate_on_connect_and_scope() {
    let Some(f) = Fixture::start("extagent_rbac").await else {
        return;
    };
    let created = f.create_workspace("metal").await;
    let workspace = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    let build_id =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("id")).expect("uuid");
    let job_id = f.job_for_build(build_id).await;
    let agent_id = Uuid::now_v7();
    let resource_id = Uuid::now_v7();
    let token = AgentToken::generate()
        .expect("mint agent token")
        .to_string();
    let state = Fixture::agent_state("libredev_external_agent", agent_id, &token, "token");
    f.complete(
        job_id,
        "libredev_external_agent",
        resource_id,
        agent_id,
        "linux",
        state,
    )
    .await;
    assert_eq!(f.projector().project_pending(10).await.expect("project"), 1);

    // A same-org peer with no grants cannot even see the workspace: 404.
    let peer_session = f.peer_session.clone();
    let path = credentials_path(workspace, "metal");
    let response = f.get_with(&path, &peer_session).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // Read-only grant: readable row, denied connect — still 404, never 403
    // and never a different body that would disclose the external agent.
    f.set_workspace_acl(workspace, json!({ f.peer_id.to_string(): ["read"] }))
        .await;
    let response = f.get_with(&path, &peer_session).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let readable: serde_json::Value = f
        .get_with(&format!("/api/v1/workspaces/{workspace}"), &peer_session)
        .await
        .json()
        .await
        .expect("peer can read the row");
    assert_eq!(
        readable["id"].as_str(),
        Some(workspace.to_string().as_str())
    );

    // Granting connect (the share/use actions) opens the route for the peer.
    f.set_workspace_acl(
        workspace,
        json!({ f.peer_id.to_string(): ["read", "connect"] }),
    )
    .await;
    let response = f.get_with(&path, &peer_session).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = response.json().await.expect("json");
    assert_eq!(body["agent_token"].as_str(), Some(token.as_str()));

    // Scoped PATs: `read` alone is refused with the same 404; the
    // `connection:use` scope passes.
    let read_only = f.owner_pat("pat", vec!["read".to_owned()]).await;
    let response = f.get_with(&path, &read_only).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let connect_pat = f.owner_pat("pat", vec!["connection:use".to_owned()]).await;
    let response = f.get_with(&path, &connect_pat).await;
    assert_eq!(response.status(), StatusCode::OK);

    f.finish().await;
}

/// Identity credentials retain the same connect/scope and tenant isolation as
/// token credentials, while returning no bearer token.
#[tokio::test]
async fn identity_credentials_gate_on_connect_scope_and_cross_org() {
    let Some(f) = Fixture::start("extagent_identity_rbac").await else {
        return;
    };
    let created = f.create_workspace("metal").await;
    let workspace = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    let build_id =
        Uuid::parse_str(created["latest_build"]["id"].as_str().expect("id")).expect("uuid");
    let job_id = f.job_for_build(build_id).await;
    let agent_id = Uuid::now_v7();
    let state = Fixture::identity_agent_state(agent_id, "aws-instance-identity");
    f.complete(
        job_id,
        "libredev_external_agent",
        Uuid::now_v7(),
        agent_id,
        "linux",
        state,
    )
    .await;
    assert_eq!(f.projector().project_pending(10).await.expect("project"), 1);
    let path = credentials_path(workspace, "metal");

    let response = f.get_with(&path, &f.peer_session).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    f.set_workspace_acl(workspace, json!({ f.peer_id.to_string(): ["read"] }))
        .await;
    let response = f.get_with(&path, &f.peer_session).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    f.set_workspace_acl(
        workspace,
        json!({ f.peer_id.to_string(): ["read", "connect"] }),
    )
    .await;
    let response = f.get_with(&path, &f.peer_session).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = response.json().await.expect("json");
    assert_eq!(
        body["identity_provider"].as_str(),
        Some("aws-instance-identity")
    );
    assert!(body.get("agent_token").is_none());

    let read_only = f.owner_pat("identity-read", vec!["read".to_owned()]).await;
    let response = f.get_with(&path, &read_only).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let connect = f
        .owner_pat("identity-connect", vec!["connection:use".to_owned()])
        .await;
    let response = f.get_with(&path, &connect).await;
    assert_eq!(response.status(), StatusCode::OK);

    // A member of another organization receives the same fixed hiding 404,
    // even though the owner and same-org peer can use the route.
    let response = f.get_with(&path, &f.outsider_session).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let workspace_org: Uuid =
        sqlx::query_scalar("SELECT organization_id FROM workspaces WHERE id = $1")
            .bind(workspace)
            .fetch_one(&f.pool)
            .await
            .expect("workspace organization");
    assert_eq!(workspace_org, f.organization_id);
    let other_members: i64 =
        sqlx::query_scalar("SELECT count(*) FROM organization_members WHERE organization_id = $1")
            .bind(f.other_organization_id)
            .fetch_one(&f.pool)
            .await
            .expect("other organization membership");
    assert_eq!(other_members, 1);

    f.finish().await;
}

/// The install-script pair: scripts render for every provider-accepted
/// platform without configuration (they carry no secret), binaries stream
/// from `external_agent_binary_dir`, and unconfigured or unknown targets
/// answer honestly.
#[tokio::test]
async fn init_script_surface_serves_scripts_and_binaries() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let binary = b"\x7fELF fake agent binary".to_vec();
    std::fs::write(dir.path().join("libredev-agent-linux-amd64"), &binary).expect("write binary");
    let Some(f) = Fixture::start_with("extagent_script", Some(dir.path().to_path_buf())).await
    else {
        return;
    };

    // POSIX script: token-gated, dials the configured access URL.
    let response = f.get("/api/v1/init-script/linux/amd64").await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.text().await.expect("script body");
    assert!(body.starts_with("#!/bin/sh"));
    assert!(body.contains("LIBREDEV_AGENT_TOKEN"));
    assert!(body.contains("LIBREDEV_AGENT_AUTH"));
    assert!(
        body.contains("aws-instance-identity|azure-instance-identity|google-instance-identity")
    );
    assert!(body.contains("LIBREDEV_AGENT_URL='http://control.test'"));
    assert!(body.contains("/api/v1/init-script/linux/amd64/binary"));

    // Windows script renders PowerShell.
    let response = f.get("/api/v1/init-script/windows/amd64").await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.text().await.expect("script body");
    assert!(body.contains("$env:LIBREDEV_AGENT_TOKEN"));
    assert!(body.contains("$identityProviders = @('aws-instance-identity', 'azure-instance-identity', 'google-instance-identity')"));
    assert!(body.contains("$env:LIBREDEV_AGENT_AUTH = [string]$env:LIBREDEV_AGENT_AUTH"));
    assert!(body.contains("Invoke-WebRequest"));

    // Unknown platforms never reach the filesystem (a percent-encoded `..`
    // is normalized away by the URL layer before it even reaches the
    // router; the handler additionally rejects decoded `..` — pinned in the
    // unit tests).
    let response = f.get("/api/v1/init-script/plan9/amd64").await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response = f.get("/api/v1/init-script/%2e%2e/amd64").await;
    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "dot segments are normalized away and never reach the handler"
    );

    // Binary streams from the configured directory.
    let response = f.get("/api/v1/init-script/linux/amd64/binary").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/octet-stream")
    );
    assert_eq!(response.bytes().await.expect("bytes").as_ref(), &binary[..]);

    // Served-but-missing platforms answer 404, not 500.
    let response = f.get("/api/v1/init-script/macos/arm64/binary").await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    f.finish().await;
}

/// Without `external_agent_binary_dir` the script still renders (public,
/// secret-free) but the binary route answers 404.
#[tokio::test]
async fn binary_route_is_honest_without_configuration() {
    let Some(f) = Fixture::start("extagent_nobinary").await else {
        return;
    };
    let response = f.get("/api/v1/init-script/linux/amd64").await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = f.get("/api/v1/init-script/linux/amd64/binary").await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    f.finish().await;
}

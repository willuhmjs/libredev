//! Real-Postgres coverage for the devcontainer control plane (spec 38
//! section 18): parent-scoped list/watch, the recreate/delete verbs,
//! existence hiding, the unwired-executor `503 LDC01` posture, the
//! delete's lineage cleanup with audit, and the bootstrap store seams.
//! Skips cleanly when no test Postgres is available.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::audit::{AuditRecorder, SqlAuditStore};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::devcontainers::{self, store};
use serde_json::Value;
use sqlx::Row;
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

/// Executor state for this test binary: deliberately unwired. Neither the
/// per-state override nor the process-global slot is ever installed, so
/// the recreate verb must answer the fail-closed `503 LDC01` without
/// touching Docker (spec 38 section 2's posture until the DC-BOOT lane
/// installs the real controller).
struct Actor {
    id: Uuid,
    token: String,
}

impl Actor {
    fn bearer(&self) -> String {
        self.token.clone()
    }
}

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    base: String,
    server: tokio::task::JoinHandle<()>,
    alice: Actor,
    bob: Actor,
    carol: Actor,
    dan: Actor,
    organization_id: Uuid,
    workspace_id: Uuid,
    parent_agent_id: Uuid,
    child_one: Uuid,
    child_two: Uuid,
    devcontainer_one: Uuid,
    devcontainer_two: Uuid,
}

impl Fixture {
    /// Brings up Postgres with migrations, four users in distinct RBAC
    /// positions, and one parent agent (`main`) owning two devcontainers
    /// (`alpha`, `beta`) in alice's workspace `devbox`:
    ///
    /// * alice: workspace owner, org-member level `read`/`update`.
    /// * bob: colleague with org-level `read` (no `update`).
    /// * carol: colleague with org-level `update` only (no `read`).
    /// * dan: not an organization member and holding no grants at all.
    async fn start(tag: &str) -> Option<Self> {
        Self::start_with_poll(tag, Duration::from_millis(1)).await
    }

    async fn start_with_poll(tag: &str, watch_poll: Duration) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")
        else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh database");
        let pool = PgPoolOptions::new()
            .max_connections(8)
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

        let organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name, display_name) VALUES ($1, $2, $2)")
            .bind(organization_id)
            .bind(format!("org-{tag}"))
            .execute(&pool)
            .await
            .expect("seed organization");

        let alice = Self::make_user(&auth_store, &auth, &pool, "alice").await;
        let bob = Self::make_user(&auth_store, &auth, &pool, "bob").await;
        let carol = Self::make_user(&auth_store, &auth, &pool, "carol").await;
        let dan = Self::make_user(&auth_store, &auth, &pool, "dan").await;
        for member in [&alice, &bob, &carol] {
            sqlx::query(
                "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
            )
            .bind(member.id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        }

        // alice acts on her own workspace (org_member level grants fire
        // only for owned resources); bob and carol act across the org.
        Self::grant_role(
            &pool,
            organization_id,
            "member-role",
            "org_member",
            &["read", "update"],
            alice.id,
        )
        .await;
        Self::grant_role(
            &pool,
            organization_id,
            "peer-role",
            "org",
            &["read"],
            bob.id,
        )
        .await;
        Self::grant_role(
            &pool,
            organization_id,
            "writer-role",
            "org",
            &["update"],
            carol.id,
        )
        .await;

        // The lineage: workspace -> latest build -> resource -> parent
        // agent, plus the two child agents the devcontainer rows own.
        let workspace_id = Uuid::now_v7();
        let resource_id = Uuid::now_v7();
        let parent_agent_id = Uuid::now_v7();
        let child_one = Uuid::now_v7();
        let child_two = Uuid::now_v7();
        let job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
             VALUES ($1, $2, $3, $4, 'devbox')",
        )
        .bind(workspace_id)
        .bind(organization_id)
        .bind(alice.id)
        .bind(Uuid::now_v7())
        .execute(&pool)
        .await
        .expect("seed workspace");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, job_id)
             VALUES ($1, $2, $3, 1, 'start', $4, $5)",
        )
        .bind(Uuid::now_v7())
        .bind(workspace_id)
        .bind(Uuid::now_v7())
        .bind(alice.id)
        .bind(job_id)
        .execute(&pool)
        .await
        .expect("seed build");
        sqlx::query(
            "INSERT INTO workspace_resources (id, job_id, transition, type, name)
             VALUES ($1, $2, 'start', 'docker_container', 'dev')",
        )
        .bind(resource_id)
        .bind(job_id)
        .execute(&pool)
        .await
        .expect("seed resource");
        sqlx::query(
            "INSERT INTO workspace_agents
                 (id, resource_id, name, auth_token_hash, architecture,
                  operating_system, first_connected_at)
             VALUES ($1, $2, 'main', '\\x00', 'amd64', 'linux', now())",
        )
        .bind(parent_agent_id)
        .bind(resource_id)
        .execute(&pool)
        .await
        .expect("seed parent agent");
        for child in [child_one, child_two] {
            sqlx::query(
                "INSERT INTO workspace_agents
                     (id, resource_id, name, auth_token_hash, architecture,
                      operating_system, parent_id, audience)
                 VALUES ($1, $2, $3, NULL, 'amd64', 'linux', $4, 'devcontainer_child')",
            )
            .bind(child)
            .bind(resource_id)
            .bind(format!("child-{child}"))
            .bind(parent_agent_id)
            .execute(&pool)
            .await
            .expect("seed child agent");
        }

        // The two devcontainer rows (alpha running with a log source,
        // beta stopped).
        let devcontainer_one = Uuid::now_v7();
        let devcontainer_two = Uuid::now_v7();
        for (id, agent, name, folder, status, container) in [
            (
                devcontainer_one,
                child_one,
                "alpha",
                "/work/alpha",
                "running",
                Some("container-alpha"),
            ),
            (
                devcontainer_two,
                child_two,
                "beta",
                "/work/beta",
                "stopped",
                None,
            ),
        ] {
            sqlx::query(
                "INSERT INTO workspace_devcontainers
                     (id, organization_id, workspace_id, parent_agent_id, agent_id,
                      name, workspace_folder, config_path, image, config_hash,
                      container_id, status, forward_ports)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
                         'mcr.microsoft.com/devcontainers/base:debian', 'sha256:seed',
                         $9, $10, '{}')",
            )
            .bind(id)
            .bind(organization_id)
            .bind(workspace_id)
            .bind(parent_agent_id)
            .bind(agent)
            .bind(name)
            .bind(folder)
            .bind(format!("{folder}/.devcontainer/devcontainer.json"))
            .bind(container)
            .bind(status)
            .execute(&pool)
            .await
            .expect("seed devcontainer");
        }
        sqlx::query(
            "INSERT INTO workspace_agent_log_sources
                 (id, workspace_agent_id, display_name, icon)
             VALUES ($1, $2, 'devcontainer', '')",
        )
        .bind(store::reserved_log_source_id(child_one))
        .bind(child_one)
        .execute(&pool)
        .await
        .expect("seed reserved log source");

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        // Route audit into the durable SQL store so the assertions below
        // can read `audit_logs` directly.
        state.audit = Arc::new(AuditRecorder::new(Arc::new(SqlAuditStore::new(
            pool.clone(),
        ))));
        let app = Router::new()
            .nest(
                "/api/v1",
                devcontainers::routes_with_watch_poll(watch_poll)
                    .layer(AddExtensionLayer::new(auth))
                    .with_state(state.clone()),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let base = format!(
            "http://{}",
            listener.local_addr().expect("listener address")
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Some(Self {
            pg,
            fresh,
            pool,
            base,
            server,
            alice,
            bob,
            carol,
            dan,
            organization_id,
            workspace_id,
            parent_agent_id,
            child_one,
            child_two,
            devcontainer_one,
            devcontainer_two,
        })
    }

    async fn make_user(
        auth_store: &Arc<InMemoryAuthStore>,
        auth: &AuthService,
        pool: &sqlx::PgPool,
        username: &str,
    ) -> Actor {
        let record = auth_store
            .create_user(
                &format!("{username}@example.com"),
                username,
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create auth user");
        sqlx::query(
            "INSERT INTO users (id, username, email, name, status)
             VALUES ($1, $2, $3, $2, 'active')",
        )
        .bind(record.id)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .execute(pool)
        .await
        .expect("seed user row");
        let issued = auth
            .issue_session(&record, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");
        Actor {
            id: record.id,
            token: issued.token,
        }
    }

    async fn grant_role(
        pool: &sqlx::PgPool,
        organization_id: Uuid,
        name: &str,
        level: &str,
        actions: &[&'static str],
        user_id: Uuid,
    ) {
        let role_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO roles (id, organization_id, name, display_name, is_system)
             VALUES ($1, $2, $3, $3, TRUE)",
        )
        .bind(role_id)
        .bind(organization_id)
        .bind(name)
        .execute(pool)
        .await
        .expect("seed role");
        for action in actions {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
                 VALUES ($1, $2, 'allow', 'workspace', $3)",
            )
            .bind(role_id)
            .bind(level)
            .bind(action)
            .execute(pool)
            .await
            .expect("seed grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(user_id)
        .bind(organization_id)
        .execute(pool)
        .await
        .unwrap_or_else(|_| panic!("assign role {name}"));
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

    async fn call(
        &self,
        actor: Option<&Actor>,
        method: reqwest::Method,
        path: &str,
    ) -> (StatusCode, Value) {
        let mut request = reqwest::Client::new().request(method, format!("{}{path}", self.base));
        if let Some(actor) = actor {
            request = request.bearer_auth(actor.bearer());
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
    }

    fn watch_path(&self) -> String {
        format!(
            "/api/v1/agents/{}/devcontainers/watch",
            self.parent_agent_id
        )
    }

    async fn open_watch(&self, actor: &Actor) -> reqwest::Response {
        reqwest::Client::new()
            .get(format!("{}{}", self.base, self.watch_path()))
            .bearer_auth(actor.bearer())
            .header(http::header::ACCEPT, "text/event-stream")
            .send()
            .await
            .expect("open devcontainer watch")
    }
}

/// Small SSE reader for the watch contract. It retains partial wire chunks
/// and exposes named frames without confusing heartbeat comments with DTOs.
struct SseReader {
    response: reqwest::Response,
    buffer: Vec<u8>,
}

impl SseReader {
    fn new(response: reqwest::Response) -> Self {
        Self {
            response,
            buffer: Vec::new(),
        }
    }

    async fn next_frame(&mut self) -> Option<String> {
        loop {
            if let Some(frame) = self.take_frame() {
                return Some(frame);
            }
            match tokio::time::timeout(Duration::from_secs(10), self.response.chunk())
                .await
                .expect("SSE frame deadline")
                .expect("SSE response chunk")
            {
                Some(chunk) => self.buffer.extend_from_slice(&chunk),
                None => return None,
            }
        }
    }

    async fn next_event_named(&mut self, name: &str) -> Option<Value> {
        loop {
            let frame = self.next_frame().await?;
            if sse_field(&frame, "event").as_deref() == Some(name) {
                return Some(
                    serde_json::from_str(&sse_field(&frame, "data").expect("event data"))
                        .expect("event JSON"),
                );
            }
        }
    }

    fn take_frame(&mut self) -> Option<String> {
        let end = self.buffer.windows(2).position(|window| window == b"\n\n")?;
        let raw: Vec<u8> = self.buffer.drain(..end + 2).collect();
        Some(String::from_utf8_lossy(&raw[..raw.len() - 2]).into_owned())
    }
}

fn sse_field(frame: &str, key: &str) -> Option<String> {
    frame.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name == key).then(|| value.strip_prefix(' ').unwrap_or(value).to_owned())
    })
}

#[tokio::test]
async fn list_watches_recreates_and_deletes_through_the_parent_agent() {
    let Some(fixture) = Fixture::start("dc-api").await else {
        return;
    };

    // Authentication first: anonymous callers get the 401 envelope.
    let (status, body) = fixture
        .call(None, reqwest::Method::GET, "/api/v1/agents/x/devcontainers")
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "anonymous {body}");

    // List: alice (owner) and bob (org read) see both rows ordered by
    // name; carol (org update only) and dan (outsider) are refused.
    let (status, body) = fixture
        .call(
            Some(&fixture.alice),
            reqwest::Method::GET,
            &format!("/api/v1/agents/{}/devcontainers", fixture.parent_agent_id),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "alice list: {body}");
    let rows = body["devcontainers"]
        .as_array()
        .expect("devcontainers array");
    assert_eq!(rows.len(), 2, "both children list");
    assert_eq!(rows[0]["name"], "alpha");
    assert_eq!(rows[1]["name"], "beta");
    assert_eq!(rows[0]["id"], fixture.devcontainer_one.to_string());
    assert_eq!(rows[0]["status"], "running");
    assert_eq!(rows[1]["status"], "stopped");
    assert_eq!(rows[0]["workspace_id"], fixture.workspace_id.to_string());
    assert_eq!(
        rows[0]["parent_agent_id"],
        fixture.parent_agent_id.to_string()
    );
    assert_eq!(rows[0]["agent_id"], fixture.child_one.to_string());
    assert_eq!(rows[0]["workspace_folder"], "/work/alpha");
    assert_eq!(
        rows[0]["config_path"],
        "/work/alpha/.devcontainer/devcontainer.json"
    );
    assert_eq!(rows[0]["container_id"], "container-alpha");
    assert_eq!(rows[0]["dirty"], false);
    assert_eq!(rows[0]["error"], "");
    assert!(
        rows[0].get("bootstrap_token_hash").is_none()
            && rows[0].get("bootstrap_expires_at").is_none(),
        "credential columns never reach the wire"
    );

    let (status, _) = fixture
        .call(
            Some(&fixture.bob),
            reqwest::Method::GET,
            &format!("/api/v1/agents/{}/devcontainers", fixture.parent_agent_id),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "bob org-read may list");
    let (status, _) = fixture
        .call(
            Some(&fixture.carol),
            reqwest::Method::GET,
            &format!("/api/v1/agents/{}/devcontainers", fixture.parent_agent_id),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "carol update-only may not list"
    );
    let (status, _) = fixture
        .call(
            Some(&fixture.dan),
            reqwest::Method::GET,
            &format!("/api/v1/agents/{}/devcontainers", fixture.parent_agent_id),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "dan may not list");

    // Existence hiding: an unknown parent is a 404, indistinguishable
    // from a foreign one.
    let (status, _) = fixture
        .call(
            Some(&fixture.alice),
            reqwest::Method::GET,
            &format!("/api/v1/agents/{}/devcontainers", Uuid::now_v7()),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "unknown parent hides");

    // Watch: the same gate as list, then an SSE stream carrying the
    // authorized rows.
    let response = reqwest::Client::new()
        .get(format!(
            "{}/api/v1/agents/{}/devcontainers/watch",
            fixture.base, fixture.parent_agent_id
        ))
        .bearer_auth(fixture.alice.bearer())
        .header(http::header::ACCEPT, "text/event-stream")
        .timeout(std::time::Duration::from_secs(2))
        .send()
        .await
        .expect("watch request");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/event-stream")),
        "SSE content type"
    );
    let (status, _) = fixture
        .call(
            Some(&fixture.bob),
            reqwest::Method::GET,
            &format!(
                "/api/v1/agents/{}/devcontainers/watch",
                fixture.parent_agent_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "bob org-read may watch");
    let (status, _) = fixture
        .call(
            Some(&fixture.dan),
            reqwest::Method::GET,
            &format!(
                "/api/v1/agents/{}/devcontainers/watch",
                fixture.parent_agent_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "dan may not watch");

    // Recreate: org-read may not; alice's call fails closed LDC01 while
    // the controller is unwired, and the row state is untouched.
    let recreate_path = format!(
        "/api/v1/agents/{}/devcontainers/{}/recreate",
        fixture.parent_agent_id, fixture.devcontainer_one
    );
    let (status, _) = fixture
        .call(Some(&fixture.bob), reqwest::Method::POST, &recreate_path)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "bob may not recreate");
    let (status, body) = fixture
        .call(Some(&fixture.alice), reqwest::Method::POST, &recreate_path)
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "unwired: {body}");
    let message = body["message"].as_str().unwrap_or_default();
    assert!(message.contains("LDC01"), "unwired names LDC01: {body}");
    let row_status: String =
        sqlx::query_scalar("SELECT status FROM workspace_devcontainers WHERE id = $1")
            .bind(fixture.devcontainer_one)
            .fetch_one(&fixture.pool)
            .await
            .expect("status after refused recreate");
    assert_eq!(row_status, "running", "refused recreate leaves the row");

    // A child id under a parent that does not own it is a 404.
    let (status, _) = fixture
        .call(
            Some(&fixture.alice),
            reqwest::Method::DELETE,
            &format!(
                "/api/v1/agents/{}/devcontainers/{}",
                Uuid::now_v7(),
                fixture.devcontainer_one
            ),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "wrong parent hides");

    // Delete: org-update is required; alice's delete takes the row, the
    // child agent row, and the child's log sources, and records audit.
    let (status, _) = fixture
        .call(
            Some(&fixture.bob),
            reqwest::Method::DELETE,
            &format!(
                "/api/v1/agents/{}/devcontainers/{}",
                fixture.parent_agent_id, fixture.devcontainer_two
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "bob may not delete");
    let (status, body) = fixture
        .call(
            Some(&fixture.alice),
            reqwest::Method::DELETE,
            &format!(
                "/api/v1/agents/{}/devcontainers/{}",
                fixture.parent_agent_id, fixture.devcontainer_two
            ),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "alice deletes: {body}");
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM workspace_devcontainers WHERE id = $1")
            .bind(fixture.devcontainer_two)
            .fetch_one(&fixture.pool)
            .await
            .expect("count after delete");
    assert_eq!(remaining, 0, "row gone");
    let children: i64 = sqlx::query_scalar("SELECT count(*) FROM workspace_agents WHERE id = $1")
        .bind(fixture.child_two)
        .fetch_one(&fixture.pool)
        .await
        .expect("count child after delete");
    assert_eq!(children, 0, "child agent row gone with its handle");
    let audits: Vec<(String, String)> = sqlx::query(
        "SELECT action, resource_id FROM audit_logs WHERE resource_type = 'devcontainer' ORDER BY created_at",
    )
    .fetch_all(&fixture.pool)
    .await
    .expect("audit rows")
    .into_iter()
    .map(|row| (row.get(0), row.get(1)))
    .collect();
    assert_eq!(
        audits,
        vec![("delete".to_owned(), fixture.devcontainer_two.to_string())],
        "the delete audits as devcontainer/delete"
    );

    // And the list shrinks to the survivor.
    let (status, body) = fixture
        .call(
            Some(&fixture.alice),
            reqwest::Method::GET,
            &format!("/api/v1/agents/{}/devcontainers", fixture.parent_agent_id),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let rows = body["devcontainers"].as_array().expect("array");
    assert_eq!(rows.len(), 1, "one child remains: {body}");
    assert_eq!(rows[0]["name"], "alpha");

    fixture.finish().await;
}

#[tokio::test]
async fn watch_reauthorizes_workspace_read_revocation_and_refuses_reconnect() {
    let Some(fixture) = Fixture::start_with_poll("dc-watch-revoke", Duration::from_millis(50))
        .await
    else {
        return;
    };
    let response = fixture.open_watch(&fixture.alice).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut reader = SseReader::new(response);
    for expected in ["alpha", "beta"] {
        let event = reader
            .next_event_named("devcontainer")
            .await
            .expect("initial authorized DTO");
        assert_eq!(event["name"], expected);
    }

    // This is the same invalidation a role writer performs. The next pass
    // must resolve a fresh authorizer instead of trusting the request's
    // original grants for the remaining 300-poll budget.
    sqlx::query(
        "DELETE FROM role_assignments \
         WHERE user_id = $1 AND role_id IN \
         (SELECT id FROM roles WHERE organization_id = $2 AND name = 'member-role')",
    )
    .bind(fixture.alice.id)
    .bind(fixture.organization_id)
    .execute(&fixture.pool)
    .await
    .expect("revoke workspace read");
    libredev_server::authorization::invalidate_role_cache();

    let resync = reader
        .next_event_named("resync")
        .await
        .expect("terminal resync after revocation");
    assert_eq!(resync["reason"], "workspace-changed");
    assert!(
        reader.next_frame().await.is_none(),
        "the terminal resync closes the response"
    );

    // Reconnect is a new HTTP authorization, not a continuation of the old
    // stream's grant.
    let (status, body) = fixture
        .call(
            Some(&fixture.alice),
            reqwest::Method::GET,
            &fixture.watch_path(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "reconnect: {body}");
    fixture.finish().await;
}

#[tokio::test]
async fn watch_initial_auth_hiding_and_authorized_root_child_reads_are_preserved() {
    let Some(fixture) = Fixture::start_with_poll("dc-watch-initial", Duration::from_millis(50))
        .await
    else {
        return;
    };
    let (status, body) = fixture
        .call(None, reqwest::Method::GET, &fixture.watch_path())
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "anonymous {body}");
    let (status, body) = fixture
        .call(
            Some(&fixture.carol),
            reqwest::Method::GET,
            &fixture.watch_path(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "update-only member {body}");
    let unknown = format!("/api/v1/agents/{}/devcontainers/watch", Uuid::now_v7());
    let (status, body) = fixture
        .call(Some(&fixture.alice), reqwest::Method::GET, &unknown)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "unknown parent {body}");

    // Bob has legitimate org-level workspace read, not merely an owner
    // fast-path. Both root/child rows retain their full DTO fields.
    let response = fixture.open_watch(&fixture.bob).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut reader = SseReader::new(response);
    let alpha = reader
        .next_event_named("devcontainer")
        .await
        .expect("alpha DTO");
    let beta = reader
        .next_event_named("devcontainer")
        .await
        .expect("beta DTO");
    assert_eq!(alpha["name"], "alpha");
    assert_eq!(alpha["image"], "mcr.microsoft.com/devcontainers/base:debian");
    assert_eq!(alpha["workspace_folder"], "/work/alpha");
    assert_eq!(alpha["status"], "running");
    assert_eq!(beta["name"], "beta");
    assert_eq!(beta["workspace_folder"], "/work/beta");
    assert_eq!(beta["status"], "stopped");
    fixture.finish().await;
}

#[tokio::test]
async fn watch_denial_drops_dtos_and_never_emits_revoked_fields() {
    let Some(fixture) = Fixture::start_with_poll("dc-watch-no-dto", Duration::from_millis(100))
        .await
    else {
        return;
    };
    let response = fixture.open_watch(&fixture.alice).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut reader = SseReader::new(response);
    for _ in 0..2 {
        reader
            .next_event_named("devcontainer")
            .await
            .expect("initial DTO");
    }

    // Change the workspace coordinates and sensitive row fields in one
    // transaction. A poll can only see the old authorized snapshot or the
    // new denied snapshot, never an authorized read of the new values.
    let mut tx = fixture.pool.begin().await.expect("begin denial transition");
    sqlx::query("UPDATE workspaces SET owner_id = $2 WHERE id = $1")
        .bind(fixture.workspace_id)
        .bind(fixture.bob.id)
        .execute(&mut *tx)
        .await
        .expect("move workspace owner");
    sqlx::query(
        "UPDATE workspace_devcontainers \
         SET image = 'revoked-image', workspace_folder = '/revoked-folder', \
             status = 'error', error = 'revoked-error', updated_at = now() \
         WHERE id = $1",
    )
    .bind(fixture.devcontainer_one)
    .execute(&mut *tx)
    .await
    .expect("change DTO after revocation");
    tx.commit().await.expect("commit denial transition");

    let mut saw_resync = false;
    while let Some(frame) = reader.next_frame().await {
        assert_ne!(
            sse_field(&frame, "event").as_deref(),
            Some("devcontainer"),
            "a DTO was emitted after denial: {frame}"
        );
        for forbidden in [
            "revoked-image",
            "/revoked-folder",
            "revoked-error",
        ] {
            assert!(!frame.contains(forbidden), "post-denial DTO leaked: {frame}");
        }
        if sse_field(&frame, "event").as_deref() == Some("resync") {
            let data: Value = serde_json::from_str(
                &sse_field(&frame, "data").expect("resync data"),
            )
            .expect("resync JSON");
            assert_eq!(data["reason"], "workspace-changed");
            saw_resync = true;
            break;
        }
    }
    assert!(saw_resync, "denial must end in the shared resync vocabulary");
    fixture.finish().await;
}

#[tokio::test]
async fn watch_workspace_move_and_parent_deletion_require_a_fresh_stream() {
    let Some(fixture) = Fixture::start_with_poll("dc-watch-move", Duration::from_millis(50))
        .await
    else {
        return;
    };
    let response = fixture.open_watch(&fixture.alice).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut reader = SseReader::new(response);
    for _ in 0..2 {
        reader
            .next_event_named("devcontainer")
            .await
            .expect("initial DTO");
    }

    let new_workspace = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) \
         VALUES ($1, $2, $3, $4, 'moved')",
    )
    .bind(new_workspace)
    .bind(fixture.organization_id)
    .bind(fixture.alice.id)
    .bind(Uuid::now_v7())
    .execute(&fixture.pool)
    .await
    .expect("seed destination workspace");
    sqlx::query("UPDATE workspace_builds SET workspace_id = $2 WHERE workspace_id = $1")
        .bind(fixture.workspace_id)
        .bind(new_workspace)
        .execute(&fixture.pool)
        .await
        .expect("move parent lineage");
    let resync = reader
        .next_event_named("resync")
        .await
        .expect("workspace move resync");
    assert_eq!(resync["reason"], "workspace-changed");

    // A fresh connection is authorized against the destination workspace,
    // but the old rows must not reappear under that new grant.
    let (status, body) = fixture
        .call(
            Some(&fixture.alice),
            reqwest::Method::GET,
            &format!(
                "/api/v1/agents/{}/devcontainers",
                fixture.parent_agent_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "destination list: {body}");
    assert_eq!(body["devcontainers"].as_array().expect("array").len(), 0);

    let response = fixture.open_watch(&fixture.alice).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut destination = SseReader::new(response);
    let first = destination.next_frame().await.expect("destination frame");
    assert_ne!(
        sse_field(&first, "event").as_deref(),
        Some("devcontainer"),
        "old workspace DTOs crossed the move: {first}"
    );

    sqlx::query("UPDATE workspace_agents SET deleted_at = now() WHERE id = $1")
        .bind(fixture.parent_agent_id)
        .execute(&fixture.pool)
        .await
        .expect("delete parent");
    let resync = destination
        .next_event_named("resync")
        .await
        .expect("parent deletion resync");
    assert_eq!(resync["reason"], "workspace-changed");
    fixture.finish().await;
}

#[tokio::test]
async fn watch_backend_failure_closes_with_listener_reset() {
    let Some(fixture) = Fixture::start_with_poll("dc-watch-backend", Duration::from_millis(50))
        .await
    else {
        return;
    };
    let response = fixture.open_watch(&fixture.alice).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut reader = SseReader::new(response);
    for _ in 0..2 {
        reader
            .next_event_named("devcontainer")
            .await
            .expect("initial DTO");
    }
    fixture.pool.close().await;
    let resync = reader
        .next_event_named("resync")
        .await
        .expect("backend resync");
    assert_eq!(resync["reason"], "listener-reset");
    fixture.finish().await;
}

#[tokio::test]
async fn bootstrap_mint_consume_is_single_use_and_agent_bound() {
    let Some(fixture) = Fixture::start("dc-api-bootstrap").await else {
        return;
    };
    let pool = fixture.pool.clone();
    let child = fixture.child_one;
    let devcontainer = fixture.devcontainer_one;

    let hash_a = b"bootstrap-hash-a";
    let hash_b = b"bootstrap-hash-b";
    let live = chrono::Utc::now() + chrono::Duration::seconds(60);
    let expired = chrono::Utc::now() - chrono::Duration::seconds(1);

    // Mint then consume with the wrong hash or wrong agent: the row is
    // untouched and the pair survives for the right caller.
    store::mint_bootstrap(&pool, devcontainer, hash_a, live)
        .await
        .expect("mint");
    let wrong_hash = store::consume_bootstrap_for_agent(&pool, hash_b, child)
        .await
        .expect("consume wrong hash");
    assert!(wrong_hash.is_none(), "wrong hash never consumes");

    // Expiry is checked against the database clock.
    store::mint_bootstrap(&pool, devcontainer, hash_a, expired)
        .await
        .expect("re-mint expired");
    let stale = store::consume_bootstrap_for_agent(&pool, hash_a, child)
        .await
        .expect("consume expired");
    assert!(stale.is_none(), "expired bootstrap never consumes");

    // A live bootstrap consumes exactly once, bound to its agent id.
    store::mint_bootstrap(&pool, devcontainer, hash_a, live)
        .await
        .expect("re-mint live");
    let wrong_agent = store::consume_bootstrap_for_agent(&pool, hash_a, fixture.child_two)
        .await
        .expect("consume for other agent");
    assert!(wrong_agent.is_none(), "bootstrap is agent-bound");
    let row = store::consume_bootstrap_for_agent(&pool, hash_a, child)
        .await
        .expect("consume")
        .expect("live bootstrap consumes");
    assert_eq!(row.id, devcontainer);
    assert_eq!(
        row.agent_id, child,
        "the consumed row names its child agent"
    );
    let replay = store::consume_bootstrap_for_agent(&pool, hash_a, child)
        .await
        .expect("replay consume");
    assert!(replay.is_none(), "a consumed bootstrap cannot replay");

    // The reserved log-source id is deterministic and the insert is
    // idempotent (spec 38 section 5 item 4).
    let reserved = store::reserved_log_source_id(child);
    assert_eq!(reserved, store::reserved_log_source_id(child));
    store::insert_reserved_log_source_tx(&pool, child)
        .await
        .expect("insert reserved source");
    store::insert_reserved_log_source_tx(&pool, child)
        .await
        .expect("reserved insert is idempotent");
    let named: Option<String> =
        sqlx::query_scalar("SELECT display_name FROM workspace_agent_log_sources WHERE id = $1")
            .bind(reserved)
            .fetch_optional(&pool)
            .await
            .expect("read reserved source");
    assert_eq!(named.as_deref(), Some("devcontainer"));

    fixture.finish().await;
}

#[tokio::test]
async fn delete_is_atomic_across_the_child_lineage() {
    let Some(fixture) = Fixture::start("dc-api-delete-atomic").await else {
        return;
    };
    let pool = fixture.pool.clone();

    // The store's lineage delete refuses a child of another parent and
    // returns the deleted row for audit when it matches.
    let foreign = store::delete_child_tx(
        &mut pool.begin().await.expect("begin"),
        fixture.devcontainer_one,
        Uuid::now_v7(),
        fixture.organization_id,
    )
    .await
    .expect("foreign parent lookup");
    assert!(foreign.is_none(), "delete is parent-bound");

    let mut tx = pool.begin().await.expect("begin delete");
    let deleted = store::delete_child_tx(
        &mut tx,
        fixture.devcontainer_one,
        fixture.parent_agent_id,
        fixture.organization_id,
    )
    .await
    .expect("delete")
    .expect("matching lineage deletes");
    assert_eq!(deleted.id, fixture.devcontainer_one);
    assert_eq!(deleted.name, "alpha");
    tx.commit().await.expect("commit delete");

    let agents: i64 = sqlx::query_scalar("SELECT count(*) FROM workspace_agents WHERE id = $1")
        .bind(fixture.child_one)
        .fetch_one(&pool)
        .await
        .expect("count child");
    assert_eq!(agents, 0, "child agent row gone");
    let sources: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_agent_log_sources WHERE workspace_agent_id = $1",
    )
    .bind(fixture.child_one)
    .fetch_one(&pool)
    .await
    .expect("count log sources");
    assert_eq!(sources, 0, "the reserved source goes with its agent");

    fixture.finish().await;
}

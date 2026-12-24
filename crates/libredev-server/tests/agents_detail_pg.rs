//! Real-PostgreSQL tests for the authorized agent detail read and the
//! reported-metadata watch:
//! `GET /api/v1/agents/{agent_id}` and
//! `GET /api/v1/agents/{agent_id}/metadata/watch`.
//!
//! Covers the workspace-read RBAC lane on both routes (unknown agents
//! 404, cross-org and grant-less refusals, PAT scope gate, org grant
//! opening the reads), the detail projection (fan-out contents plus the
//! sensitive-metadata masking shared with the build resources surface),
//! and the SSE watch (full current set on connect, wake-driven re-read
//! carrying the new value, cross-tenant refusal on the upgrade).
//!
//! Run with: `cargo test -p libredev-server --test agents_detail_pg`

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use futures_util::StreamExt as _;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::agents::agent_detail_routes;
use libredev_server::agents::debug_proxy::{
    AgentDebugProxy, AgentLocalApiDial, DuplexStream,
};
use libredev_server::authn::AuthService;
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, InMemoryAuthStore, NewToken, Role, TokenKind,
};
use libredev_server::authn::tokens::{self, TokenHasher};
use libredev_server::authorization::invalidate_role_cache;
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct CountingDial {
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl AgentLocalApiDial for CountingDial {
    async fn dial_local_api(
        &self,
        _user: &libredev_server::authn::store::UserRecord,
        _token_scope: Option<libredev_server::authorization::model::Scope>,
        _workspace_id: Uuid,
        _agent_id: Uuid,
    ) -> Result<Box<dyn DuplexStream>, libredev_mesh::dial::DialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(libredev_mesh::dial::DialError::unavailable(
            "the test dial counter was reached",
        ))
    }
}

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    app: Router,
    state: AppState,
    auth: AuthService,
    owner: String,
    peer: String,
    outsider: String,
    bare_pat: String,
    peer_id: Uuid,
    org_a: Uuid,
    agent_id: Uuid,
    source_id: Uuid,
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

        let config = libredev_config::Deployment::default();
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let token_hasher = TokenHasher::test_default();
        let service = AuthService::with_hashers(
            auth_store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            token_hasher.clone(),
        );

        let owner = auth_store
            .create_user("ada@example.com", "ada", "not-a-hash", Role::Member)
            .await
            .expect("owner user");
        let peer = auth_store
            .create_user("dan@example.com", "dan", "not-a-hash", Role::Member)
            .await
            .expect("peer user");
        let outsider = auth_store
            .create_user("bob@example.com", "bob", "not-a-hash", Role::Member)
            .await
            .expect("outsider user");
        let owner_session = service
            .issue_session(&owner, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("owner session")
            .token;
        let peer_session = service
            .issue_session(&peer, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("peer session")
            .token;
        let outsider_session = service
            .issue_session(&outsider, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("outsider session")
            .token;
        let (pat_id, pat_secret, pat) = tokens::mint("pat").expect("mint pat");
        auth_store
            .create_token(
                &pat_id,
                NewToken {
                    user_id: owner.id,
                    kind: TokenKind::Pat,
                    hashed_secret: token_hasher.hash_secret(&pat_secret).expect("hash"),
                    scopes: vec![],
                    name: "detail-bare".to_owned(),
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

        let org_a = Uuid::now_v7();
        let org_b = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO organizations (id, name, display_name, is_default) \
             VALUES ($1, 'alpha', 'Alpha', TRUE), ($2, 'beta', 'Beta', FALSE)",
        )
        .bind(org_a)
        .bind(org_b)
        .execute(&pool)
        .await
        .expect("seed organizations");
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES \
             ($1, 'ada', 'ada@example.com', 'active'), \
             ($2, 'dan', 'dan@example.com', 'active'), \
             ($3, 'bob', 'bob@example.com', 'active')",
        )
        .bind(owner.id)
        .bind(peer.id)
        .bind(outsider.id)
        .execute(&pool)
        .await
        .expect("seed users");
        sqlx::query(
            "INSERT INTO organization_members (user_id, organization_id) VALUES \
             ($1, $2), ($3, $2), ($4, $5)",
        )
        .bind(owner.id)
        .bind(org_a)
        .bind(peer.id)
        .bind(outsider.id)
        .bind(org_b)
        .execute(&pool)
        .await
        .expect("seed memberships");

        // Template -> workspace -> build -> job -> resource -> agent chain
        // for `devcontainers::store::agent_facts` to resolve.
        let template_id: Uuid = sqlx::query_scalar(
            "INSERT INTO templates (organization_id, name, display_name, description, icon, \
             provisioner, created_by) \
             VALUES ($1, 'docker', 'Docker', '', '', 'terraform'::provisioner_type, $2) \
             RETURNING id",
        )
        .bind(org_a)
        .bind(owner.id)
        .fetch_one(&pool)
        .await
        .expect("seed template");
        let version_job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, \
             input) VALUES ($1, $2, 'template_version_import', 'terraform'::provisioner_type, \
             '{}'::jsonb) RETURNING id",
        )
        .bind(org_a)
        .bind(owner.id)
        .fetch_one(&pool)
        .await
        .expect("seed version import job");
        let version_id: Uuid = sqlx::query_scalar(
            "INSERT INTO template_versions (template_id, organization_id, name, message, readme, \
             created_by, import_job_id) VALUES ($1, $2, 'v1', '', '', $3, $4) RETURNING id",
        )
        .bind(template_id)
        .bind(org_a)
        .bind(owner.id)
        .bind(version_job_id)
        .fetch_one(&pool)
        .await
        .expect("seed version");
        let workspace_id: Uuid = sqlx::query_scalar(
            "INSERT INTO workspaces (organization_id, owner_id, template_id, name) \
             VALUES ($1, $2, $3, 'dev') RETURNING id",
        )
        .bind(org_a)
        .bind(owner.id)
        .bind(template_id)
        .fetch_one(&pool)
        .await
        .expect("seed workspace");
        let job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, \
             input) VALUES ($1, $2, 'workspace_build', 'terraform'::provisioner_type, '{}'::jsonb) \
             RETURNING id",
        )
        .bind(org_a)
        .bind(owner.id)
        .fetch_one(&pool)
        .await
        .expect("seed job");
        sqlx::query(
            "INSERT INTO workspace_builds (workspace_id, template_version_id, build_number, \
             transition, initiator_id, job_id) \
             VALUES ($1, $2, 1, 'start', $3, $4)",
        )
        .bind(workspace_id)
        .bind(version_id)
        .bind(owner.id)
        .bind(job_id)
        .execute(&pool)
        .await
        .expect("seed build");
        let resource_id: Uuid = sqlx::query_scalar(
            "INSERT INTO workspace_resources (job_id, transition, type, name) \
             VALUES ($1, 'start', 'docker_container', 'dev') RETURNING id",
        )
        .bind(job_id)
        .fetch_one(&pool)
        .await
        .expect("seed resource");
        let agent_id: Uuid = sqlx::query_scalar(
            "INSERT INTO workspace_agents (resource_id, name, auth_token_hash, architecture, \
             operating_system, directory, version) \
             VALUES ($1, 'dev', '\\x00'::bytea, 'amd64', 'linux', '/home/coder', 'v1.0.0') \
             RETURNING id",
        )
        .bind(resource_id)
        .fetch_one(&pool)
        .await
        .expect("seed agent");

        // A registered log source and reported metadata (one plain, one
        // sensitive) so the projection has fan-out content to assert.
        let source_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspace_agent_log_sources (id, workspace_agent_id, display_name, icon) \
             VALUES ($1, $2, 'startup', '')",
        )
        .bind(source_id)
        .bind(agent_id)
        .execute(&pool)
        .await
        .expect("seed log source");
        for (key, value, sensitive) in [("disk", "42%", false), ("api_token", "super-secret", true)]
        {
            sqlx::query(
                "INSERT INTO workspace_agent_metadata (agent_id, key, value, type, sensitive) \
                 VALUES ($1, $2, $3, '', $4)",
            )
            .bind(agent_id)
            .bind(key)
            .bind(value)
            .bind(sensitive)
            .execute(&pool)
            .await
            .expect("seed metadata");
        }

        // Owner holds the workspace-read grant the product's default
        // member role provides.
        let role_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, 'default-member')",
        )
        .bind(role_id)
        .bind(org_a)
        .execute(&pool)
        .await
        .expect("role");
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
             VALUES ($1, 'org', 'allow', 'workspace', 'read')",
        )
        .bind(role_id)
        .execute(&pool)
        .await
        .expect("grant");
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(owner.id)
        .bind(org_a)
        .execute(&pool)
        .await
        .expect("assignment");
        invalidate_role_cache();

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                agent_detail_routes().layer(AddExtensionLayer::new(service.clone())),
            )
            .with_state(state.clone());

        Some(Self {
            pg,
            fresh,
            pool,
            app,
            state,
            auth: service,
            owner: owner_session,
            peer: peer_session,
            outsider: outsider_session,
            bare_pat: pat,
            peer_id: peer.id,
            org_a,
            agent_id,
            source_id,
        })
    }

    /// Attach an org-level workspace-read role for `user`.
    async fn grant_workspace_read(&self, user_id: Uuid) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(self.org_a)
            .bind(format!("detail-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("role");
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
             VALUES ($1, 'org', 'allow', 'workspace', 'read')",
        )
        .bind(role_id)
        .execute(&self.pool)
        .await
        .expect("grant");
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(user_id)
        .bind(self.org_a)
        .execute(&self.pool)
        .await
        .expect("assignment");
        invalidate_role_cache();
    }

    /// Report metadata the way the agent lane's store does and publish
    /// the watch wake the real `POST /agent/metadata` handler publishes.
    async fn report_metadata(&self, key: &str, value: &str) {
        sqlx::query(
            "INSERT INTO workspace_agent_metadata (agent_id, key, value, type, sensitive) \
             VALUES ($1, $2, $3, '', false) \
             ON CONFLICT (agent_id, key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(self.agent_id)
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await
        .expect("report metadata");
        libredev_server::realtime::wake::publish_local(
            &libredev_server::realtime::topic::Topic::agent_metadata(self.agent_id),
            b"",
        )
        .await;
    }

    fn debug_app(&self, dial: Arc<CountingDial>) -> Router {
        Router::new()
            .nest(
                "/api/v1",
                libredev_server::agents::debug_proxy::routes_with(Arc::new(
                    AgentDebugProxy::new(dial),
                ))
                .layer(AddExtensionLayer::new(self.auth.clone())),
            )
            .with_state(self.state.clone())
    }

    async fn send_debug(&self, app: &Router, token: &str, path: &str) -> StatusCode {
        app.clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .header("x-request-id", "debug-log-it")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response")
            .status()
    }

    async fn send(&self, token: &str, path: &str) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .header("x-request-id", "detail-it")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body");
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        (status, value)
    }

    /// Open a stream expecting a status refusal; a non-OK response is
    /// returned after dropping the (never-started) body. A 200 drops the
    /// response too, which ends the writer channel and stops the pump.
    async fn open_status(&self, token: &str, path: &str) -> StatusCode {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(path)
                    .header("accept", "text/event-stream")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        let status = response.status();
        drop(response);
        status
    }

    async fn finish(self) {
        let Self {
            pg, fresh, pool, ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
        drop(pg);
    }
}

#[tokio::test]
async fn agent_detail_requires_workspace_read() {
    let Some(f) = Fixture::start("agent_detail_rbac").await else {
        return;
    };
    // Unknown agents hide as 404, matching every neighbor route.
    let (status, _) = f
        .send(&f.owner, &format!("/api/v1/agents/{}", Uuid::now_v7()))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Foreign org, grant-less same-org member, and a scope-less PAT all
    // refuse with the canonical 403 before any projection is loaded.
    let (status, _) = f
        .send(&f.outsider, &format!("/api/v1/agents/{}", f.agent_id))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = f
        .send(&f.peer, &format!("/api/v1/agents/{}", f.agent_id))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = f
        .send(&f.bare_pat, &format!("/api/v1/agents/{}", f.agent_id))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The owner reads through the default-member grant...
    let (status, body) = f
        .send(&f.owner, &format!("/api/v1/agents/{}", f.agent_id))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["id"], f.agent_id.to_string());
    assert_eq!(body["name"], "dev");
    assert_eq!(body["operating_system"], "linux");
    assert_eq!(body["directory"], "/home/coder");
    assert_eq!(body["expanded_directory"], "/home/coder");
    assert_eq!(body["log_sources"].as_array().expect("sources").len(), 1);
    assert_eq!(body["log_sources"][0]["id"], f.source_id.to_string());
    assert_eq!(body["log_sources"][0]["display_name"], "startup");

    // ...and an org workspace-read grant opens the same view to a peer.
    f.grant_workspace_read(f.peer_id).await;
    let (status, _) = f
        .send(&f.peer, &format!("/api/v1/agents/{}", f.agent_id))
        .await;
    assert_eq!(status, StatusCode::OK);
    f.finish().await;
}

#[tokio::test]
async fn debug_log_gate_and_cursor_validation_happen_before_dial() {
    let Some(f) = Fixture::start("agent_debug_log_gate").await else {
        return;
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let app = f.debug_app(Arc::new(CountingDial {
        calls: Arc::clone(&calls),
    }));
    let path = format!("/api/v1/agents/{}/debug/logs", f.agent_id);

    let status = f
        .send_debug(&app, &f.owner, &format!("{path}?after=not-rfc3339"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(calls.load(Ordering::SeqCst), 0, "invalid cursor dialed");
    for query in [
        "after=",
        "after=2026-12-23T10%3A00%3A00Z&after=2026-12-23T11%3A00%3A00Z",
    ] {
        let status = f.send_debug(&app, &f.owner, &format!("{path}?{query}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0, "empty/duplicate cursor dialed");

    for token in [&f.outsider, &f.peer] {
        let status = f.send_debug(&app, token, &path).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0, "denied caller dialed");

    let status = f
        .send_debug(
            &app,
            &f.owner,
            &format!("/api/v1/agents/{}/debug/logs", Uuid::now_v7()),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(calls.load(Ordering::SeqCst), 0, "unknown agent dialed");

    let status = f.send_debug(&app, &f.owner, &path).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(calls.load(Ordering::SeqCst), 1, "authorized read should dial once");
    f.finish().await;
}

#[tokio::test]
async fn agent_detail_masks_sensitive_metadata() {
    let Some(f) = Fixture::start("agent_detail_masking").await else {
        return;
    };
    let (status, body) = f
        .send(&f.owner, &format!("/api/v1/agents/{}", f.agent_id))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text = body.to_string();
    assert!(!text.contains("super-secret"), "secret leaked: {text}");
    let metadata = body["metadata"].as_array().expect("metadata");
    assert_eq!(metadata.len(), 2);
    // Ordered by key: api_token then disk.
    assert_eq!(metadata[0]["key"], "api_token");
    assert_eq!(metadata[0]["value"], "[redacted]");
    assert_eq!(metadata[1]["key"], "disk");
    assert_eq!(metadata[1]["value"], "42%");
    assert!(metadata[1]["age_seconds"].as_i64().is_some());
    f.finish().await;
}

#[tokio::test]
async fn metadata_watch_refuses_without_workspace_read() {
    let Some(f) = Fixture::start("metadata_watch_authz").await else {
        return;
    };
    // The watch upgrade rides the same gate as the JSON reads: no stream
    // opens for a caller who cannot read the page.
    let status = f
        .open_status(
            &f.outsider,
            &format!("/api/v1/agents/{}/metadata/watch", f.agent_id),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let status = f
        .open_status(
            &f.peer,
            &format!("/api/v1/agents/{}/metadata/watch", f.agent_id),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Unknown agents hide as 404 even for an authorized caller.
    let status = f
        .open_status(
            &f.owner,
            &format!("/api/v1/agents/{}/metadata/watch", Uuid::now_v7()),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    f.finish().await;
}

#[tokio::test]
async fn metadata_watch_streams_full_set_then_wake_driven_update() {
    let Some(f) = Fixture::start("metadata_watch_stream").await else {
        return;
    };
    let response = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/agents/{}/metadata/watch", f.agent_id))
                .header("accept", "text/event-stream")
                .header("authorization", format!("Bearer {}", f.owner))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("watch response");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
        "text/event-stream"
    );
    let mut stream = response.into_body().into_data_stream();
    let mut text = String::new();

    // First frame: the complete current set, sensitive value masked.
    pump_until(&mut stream, &mut text, "\"disk\"")
        .await
        .expect("initial metadata set reaches the client");
    assert!(
        text.contains("agent-metadata"),
        "event name missing: {text}"
    );
    assert!(text.contains("[redacted]"));
    assert!(!text.contains("super-secret"), "secret leaked: {text}");

    // A reported value plus its wake arrives without another poll; the
    // frame is the full new set, not a delta.
    f.report_metadata("gpu", "A100").await;
    pump_until(&mut stream, &mut text, "\"gpu\"")
        .await
        .expect("wake-driven metadata update reaches the client");
    assert!(text.contains("A100"));

    drop(stream);
    f.finish().await;
}

/// Read body chunks until `needle` shows up in the accumulated SSE text.
async fn pump_until<S, B, E>(stream: &mut S, text: &mut String, needle: &str) -> Result<(), ()>
where
    S: futures_util::Stream<Item = Result<B, E>> + Unpin,
    B: AsRef<[u8]>,
{
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while !text.contains(needle) {
        let chunk = tokio::time::timeout_at(deadline, stream.next())
            .await
            .map_err(|_| ())?
            .ok_or(())?
            .map_err(|_| ())?;
        text.push_str(&String::from_utf8_lossy(chunk.as_ref()));
    }
    Ok(())
}

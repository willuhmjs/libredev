//! Real-PostgreSQL tests for the user-facing agent startup-log reads:
//! `GET /api/v1/agents/{agent_id}/startup-logs`.
//!
//! Covers the workspace-read RBAC lane (owner floor, org grant, cross-org
//! and grant-less refusals, PAT scope gate), the `after`/`Last-Event-ID`
//! cursor resume, page limits, per-row source attribution (migration
//! 0047), the sensitive-assignment redaction net over the agent API's
//! stored script output, and the SSE follow mode (backfill + wake-driven
//! delivery with the row id as the resume cursor).
//!
//! Run with: `cargo test -p libredev-server --test agents_startup_logs_pg`

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use futures_util::StreamExt as _;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::agents::startup_log_routes;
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

const SECRET_CANARY: &str = "ghp_canary-secret-value";
const JSON_CANARY: &str = "json-canary-value";

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    app: Router,
    owner: String,
    peer: String,
    outsider: String,
    bare_pat: String,
    peer_id: Uuid,
    org_a: Uuid,
    agent_id: Uuid,
    source_id: Uuid,
    /// Log row ids oldest first.
    log_ids: Vec<i64>,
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
                    name: "startup-bare".to_owned(),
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

        // Template → workspace → build → job → resource → agent chain for
        // `devcontainers::store::agent_facts` to resolve.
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
             operating_system) VALUES ($1, 'dev', '\\x00'::bytea, 'amd64', 'linux') \
             RETURNING id",
        )
        .bind(resource_id)
        .fetch_one(&pool)
        .await
        .expect("seed agent");

        // The agent's startup-script log source plus shipped output. Rows
        // carry their per-row source (migration 0047): the middle line is
        // seeded unattributed to pin the honest `nil` answer for legacy
        // rows next to attributed ones.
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
        let mut log_ids = Vec::new();
        for (index, output) in [
            "Preparing workspace",
            &format!("export GH_TOKEN={SECRET_CANARY}"),
            &format!("{{\"password\": \"{JSON_CANARY}\", \"region\": \"us-east\"}}"),
        ]
        .into_iter()
        .enumerate()
        {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO workspace_agent_logs (agent_id, level, output, log_source_id) \
                 VALUES ($1, 'warn', $2, $3) RETURNING id",
            )
            .bind(agent_id)
            .bind(output)
            .bind(if index == 1 { None } else { Some(source_id) })
            .fetch_one(&pool)
            .await
            .expect("seed log");
            log_ids.push(id);
        }

        // The lane shares the devcontainer agent-read posture: access comes
        // from workspace-read grants (deployments hand members the default
        // org-member role; fixtures grant it explicitly). The owner gets
        // the same grant the product's default role would.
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
                startup_log_routes().layer(AddExtensionLayer::new(service)),
            )
            .with_state(state);

        Some(Self {
            pg,
            fresh,
            pool,
            app,
            owner: owner_session,
            peer: peer_session,
            outsider: outsider_session,
            bare_pat: pat,
            peer_id: peer.id,
            org_a,
            agent_id,
            source_id,
            log_ids,
        })
    }

    /// Attach an org-level role with `workspace` allows for `user`.
    async fn grant_workspace_read(&self, user_id: Uuid) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(self.org_a)
            .bind(format!("startup-{role_id}"))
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

    async fn finish(self) {
        let Self {
            pg, fresh, pool, ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
        drop(pg);
    }

    async fn send_with(
        &self,
        token: &str,
        path: &str,
        extra_headers: &[(&str, String)],
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method("GET")
            .uri(path)
            .header("x-request-id", "startup-it")
            .header("authorization", format!("Bearer {token}"));
        for (name, value) in extra_headers {
            builder = builder.header(*name, value);
        }
        let response = self
            .app
            .clone()
            .oneshot(builder.body(Body::empty()).expect("request"))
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

    async fn send(&self, token: &str, path: &str) -> (StatusCode, Value) {
        self.send_with(token, path, &[]).await
    }

    fn logs_path(&self, query: &str) -> String {
        let base = format!("/api/v1/agents/{}/startup-logs", self.agent_id);
        if query.is_empty() {
            base
        } else {
            format!("{base}?{query}")
        }
    }
}

#[tokio::test]
async fn startup_logs_require_workspace_read() {
    let Some(f) = Fixture::start("startup_logs_rbac").await else {
        return;
    };
    // Unknown agents hide as 404.
    let (status, _) = f
        .send(
            &f.owner,
            &format!("/api/v1/agents/{}/startup-logs", Uuid::now_v7()),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Foreign organization and grant-less same-org members refuse with the
    // canonical 403 (the shared Authorizer funnel, same as devcontainer
    // agent reads).
    let (status, _) = f.send(&f.outsider, &f.logs_path("")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = f.send(&f.peer, &f.logs_path("")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // A scope-less PAT refuses before any data access.
    let (status, _) = f.send(&f.bare_pat, &f.logs_path("")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The workspace owner reads through the role assignment the product's
    // default member role provides (seeded by the fixture).
    let (status, body) = f.send(&f.owner, &f.logs_path("")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let lines = body.as_array().expect("log array");
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["output"], "Preparing workspace");
    assert_eq!(lines[0]["level"], "warn");
    // Per-row source attribution (migration 0047): rows report the source
    // they were ingested through, and an unattributed row reports nil.
    assert_eq!(lines[0]["source_id"], f.source_id.to_string());
    assert_eq!(lines[1]["source_id"], Uuid::nil().to_string());
    assert_eq!(lines[2]["source_id"], f.source_id.to_string());
    assert!(lines[0]["id"].as_i64().is_some());
    assert!(lines[0]["created_at"].as_str().is_some());

    // An org workspace-read grant opens the same page to the peer.
    f.grant_workspace_read(f.peer_id).await;
    let (status, body) = f.send(&f.peer, &f.logs_path("")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.as_array().expect("log array").len(), 3);
    f.finish().await;
}

#[tokio::test]
async fn startup_logs_never_echo_secret_assignments() {
    let Some(f) = Fixture::start("startup_logs_redaction").await else {
        return;
    };
    let (status, body) = f.send(&f.owner, &f.logs_path("")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text = body.to_string();
    assert!(!text.contains(SECRET_CANARY), "{text}");
    assert!(!text.contains(JSON_CANARY), "{text}");
    let lines = body.as_array().expect("log array");
    assert_eq!(lines[1]["output"], "export GH_TOKEN=***");
    assert_eq!(
        lines[2]["output"],
        "{\"password\": \"***\", \"region\": \"us-east\"}"
    );
    f.finish().await;
}

#[tokio::test]
async fn startup_logs_resume_by_cursor_and_limit_page() {
    let Some(f) = Fixture::start("startup_logs_cursor").await else {
        return;
    };
    let first = f.log_ids[0];
    let second = f.log_ids[1];

    // Explicit `after` returns only newer rows.
    let (status, body) = f
        .send(&f.owner, &f.logs_path(&format!("after={first}")))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let lines = body.as_array().expect("log array");
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["id"].as_i64().expect("id"), second);

    // The SSE resume header behaves identically.
    let (status, body) = f
        .send_with(
            &f.owner,
            &f.logs_path(""),
            &[("last-event-id", first.to_string())],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.as_array().expect("log array").len(), 2);

    // `limit` pages through the table.
    let (status, body) = f.send(&f.owner, &f.logs_path("limit=1")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page = body.as_array().expect("page");
    assert_eq!(page.len(), 1);
    assert_eq!(page[0]["output"], "Preparing workspace");
    let last_id = page[0]["id"].as_i64().expect("id");
    let (status, body) = f
        .send(&f.owner, &f.logs_path(&format!("after={last_id}&limit=1")))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let next = body.as_array().expect("page");
    assert_eq!(next.len(), 1);
    assert_eq!(next[0]["output"], "export GH_TOKEN=***");

    // Malformed cursors are 400, not silent full pages.
    let (status, _) = f.send(&f.owner, &f.logs_path("after=-1")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .send_with(
            &f.owner,
            &f.logs_path(""),
            &[("last-event-id", "abc".to_owned())],
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A cursor past the end answers an empty page (idempotent resume).
    let (status, body) = f.send(&f.owner, &f.logs_path("after=999999999")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.as_array().expect("empty page").is_empty());
    f.finish().await;
}

#[tokio::test]
async fn startup_logs_report_nil_source_without_registered_sources() {
    let Some(f) = Fixture::start("startup_logs_nil_source").await else {
        return;
    };
    // A child agent with logs but no registered source still reads: rows
    // ingested without a source id (or before migration 0047) report nil,
    // which is the honest answer — never the agent's first registered
    // source.
    let resource_id: Uuid = sqlx::query_scalar(
        "INSERT INTO workspace_resources (job_id, transition, type, name) \
         VALUES ((SELECT job_id FROM workspace_builds WHERE workspace_id = \
                  (SELECT id FROM workspaces WHERE name = 'dev')), 'start', \
                  'docker_container', 'child') RETURNING id",
    )
    .fetch_one(&f.pool)
    .await
    .expect("seed child resource");
    let child_id: Uuid = sqlx::query_scalar(
        "INSERT INTO workspace_agents (resource_id, name, auth_token_hash, architecture, \
         operating_system) VALUES ($1, 'child', '\\x01'::bytea, 'amd64', 'linux') RETURNING id",
    )
    .bind(resource_id)
    .fetch_one(&f.pool)
    .await
    .expect("seed child agent");
    sqlx::query("INSERT INTO workspace_agent_logs (agent_id, output) VALUES ($1, 'child line')")
        .bind(child_id)
        .execute(&f.pool)
        .await
        .expect("seed child log");

    let (status, body) = f
        .send(&f.owner, &format!("/api/v1/agents/{child_id}/startup-logs"))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let lines = body.as_array().expect("log array");
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["source_id"], Uuid::nil().to_string());
    f.finish().await;
}

#[tokio::test]
async fn startup_logs_follow_streams_backfill_then_wake_delivered_rows() {
    let Some(f) = Fixture::start("startup_logs_follow").await else {
        return;
    };
    let response = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(f.logs_path("follow=true"))
                .header("authorization", format!("Bearer {}", f.owner))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("follow response");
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

    // Backfill first: the three seeded rows arrive oldest-first, each
    // event `id:` carrying the row id (the exact resume cursor).
    for id in &f.log_ids {
        pump_until(&mut stream, &mut text, |text| sse_event_id(text, *id))
            .await
            .expect("backfill event reaches the client");
    }

    // A new row plus its follow wake arrives without a client poll; the
    // event cursor is the new row id so a reconnect resumes exactly here.
    let id = f.append_line("followed line").await;
    pump_until(&mut stream, &mut text, |text| sse_event_id(text, id))
        .await
        .expect("wake-driven event reaches the client");
    assert!(text.contains("followed line"));

    drop(stream);
    f.finish().await;
}

#[tokio::test]
async fn startup_logs_follow_resumes_after_the_last_event_id() {
    let Some(f) = Fixture::start("startup_logs_follow_resume").await else {
        return;
    };
    let response = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(f.logs_path("follow=true"))
                .header("authorization", format!("Bearer {}", f.owner))
                .header("last-event-id", f.log_ids[0].to_string())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("follow response");
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.into_body().into_data_stream();
    let mut text = String::new();

    // Only rows strictly after the resume cursor stream: the second row
    // arrives, the first never does.
    pump_until(&mut stream, &mut text, |text| {
        sse_event_id(text, f.log_ids[1])
    })
    .await
    .expect("resumed event reaches the client");
    assert!(!sse_event_id(&text, f.log_ids[0]));

    drop(stream);
    f.finish().await;
}

#[tokio::test]
async fn startup_logs_follow_refuses_without_workspace_read() {
    let Some(f) = Fixture::start("startup_logs_follow_authz").await else {
        return;
    };
    // The follow upgrade rides the same gate as the JSON page: a
    // grant-less caller gets the canonical refusal, not a stream.
    let response = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(f.logs_path("follow=true"))
                .header("authorization", format!("Bearer {}", f.outsider))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("follow response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    f.finish().await;
}

impl Fixture {
    /// Insert one attributed line and publish the follow wake the real
    /// ingestion publishes (the pump must not depend on its own inserts).
    async fn append_line(&self, output: &str) -> i64 {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO workspace_agent_logs (agent_id, level, output, log_source_id) \
             VALUES ($1, 'info', $2, $3) RETURNING id",
        )
        .bind(self.agent_id)
        .bind(output)
        .bind(self.source_id)
        .fetch_one(&self.pool)
        .await
        .expect("append log line");
        libredev_server::realtime::wake::publish_local(
            &libredev_server::realtime::topic::Topic::agent_logs(self.agent_id),
            b"",
        )
        .await;
        id
    }
}

/// Read body chunks until `ready` accepts the accumulated SSE text.
async fn pump_until<S, B, E, F>(stream: &mut S, text: &mut String, ready: F) -> Result<(), String>
where
    S: futures_util::Stream<Item = Result<B, E>> + Unpin,
    B: AsRef<[u8]>,
    F: Fn(&str) -> bool,
{
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while !ready(text) {
        let chunk = tokio::time::timeout_at(deadline, stream.next())
            .await
            .map_err(|_| text.clone())?
            .ok_or_else(|| text.clone())?
            .map_err(|_| text.clone())?;
        text.push_str(&String::from_utf8_lossy(chunk.as_ref()));
    }
    Ok(())
}

/// True when the SSE text carries an `id:` field with exactly this value
/// (the row id), not merely a prefix-matching one.
fn sse_event_id(text: &str, id: i64) -> bool {
    let needle = format!("id: {id}");
    let bare = format!("id:{id}");
    for needle in [needle.as_str(), bare.as_str()] {
        let mut search = text;
        while let Some(pos) = search.find(needle) {
            let rest = &search[pos + needle.len()..];
            if !rest.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                return true;
            }
            search = &search[pos + needle.len()..];
        }
    }
    false
}

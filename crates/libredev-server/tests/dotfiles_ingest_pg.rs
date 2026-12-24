//! Real-PostgreSQL tests for the CLI dotfiles lifecycle ingestion lane
//! (`POST /api/v1/agent/dotfiles-state` → the lifecycle columns behind
//! `GET /api/v1/users/me/dotfiles`), lane
//! reports/dotfiles-lifecycle-ingestion.md.
//!
//! Coverage:
//! - owner binding is structural: the projection lands on the owner of
//!   the *authenticated agent's* workspace chain; a second owner's agent
//!   touches only its own owner's row, and every identity-smuggling body
//!   (`user_id`, `owner_id`, `workspace_id`, `epoch`, …) fails closed;
//! - repository/branch binding: a state file for an old repository or
//!   branch is refused (`config_mismatch`) once the user edits their
//!   configuration, and the refused report provably did not move the
//!   lifecycle row;
//! - monotonic ordering: older or replayed reports never move the
//!   projection backwards (`stale`), exact replays are idempotent, and
//!   success/failure history coexist through per-column monotonic merges
//!   regardless of arrival order;
//! - honest absence: an older agent (or a `never` state) leaves the exact
//!   `never` projection the site lane pinned — nine keys, `never`, empty
//!   repository — and invalid reports write nothing at all;
//! - projection compatibility: after a valid report the GET body still
//!   carries the exact nine site keys, the canonical allowlisted
//!   `install_script` (never the reported absolute path), `.bak` conflict
//!   rows verbatim, and credential-redacted, single-line error text.
//!
//! Timestamps are relative to `Utc::now()` (never fixed future values) so
//! the clock-skew refusal gate is exercised only deliberately.
//!
//! Run with: `cargo test -p libredev-server --test dotfiles_ingest_pg`
//! (skips when Postgres is unavailable). NOT EXECUTED at authoring time —
//! see `reports/dotfiles-lifecycle-ingestion.md` for the validation
//! handoff.

use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use libredev_agent_api::DotfilesStateRequest;
use libredev_agent_token::AgentToken;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    AppState,
    agents::{AgentService, EphemeralKeyRing, KeyRing as _},
    authn::{
        AuthService, AuthStore, InMemoryAuthStore,
        store::{Amr, AuthMethod, Role},
    },
    router::api_router_with_auth,
};
use serde_json::{Value, json};
use sqlx::{PgPool, Row as _};
use tower::ServiceExt as _;
use uuid::Uuid;

const DOTFILES_ROUTE: &str = "/api/v1/users/me/dotfiles";
const INGEST_ROUTE: &str = "/api/v1/agent/dotfiles-state";
const REPOSITORY: &str = "https://example.invalid/dotfiles.git";
const OTHER_REPOSITORY: &str = "git@example.invalid:other/dotfiles.git";

struct Fixture {
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    app: Router,
    /// Session principals (the GET/PUT configuration surface).
    first_id: Uuid,
    first_token: String,
    second_id: Uuid,
    second_token: String,
    /// Agent credentials: one per owner's workspace.
    agent_token: String,
    second_agent_token: String,
}

async fn fixture(tag: &str) -> Option<Fixture> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("postgres dependency failed: {error}"),
    };
    let fresh = pg.fresh_db(tag).await.expect("fresh database");
    let pool = fresh.pool().await.expect("pool");
    migrate(
        &pool,
        &bundled_migrations().expect("migrations"),
        MigrateDirection::Up,
    )
    .await
    .expect("migrate");

    let config = libredev_config::Deployment::default();
    let auth_store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_store(auth_store.clone(), &config);
    let first = auth_store
        .create_user("first@example.test", "first", "unused", Role::Member)
        .await
        .expect("first principal");
    let second = auth_store
        .create_user("second@example.test", "second", "unused", Role::Member)
        .await
        .expect("second principal");
    let first_token = auth
        .issue_session(&first, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("first session")
        .token;
    let second_token = auth
        .issue_session(&second, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("second session")
        .token;
    for (id, username) in [(first.id, "first"), (second.id, "second")] {
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')",
        )
        .bind(id)
        .bind(username)
        .bind(format!("{username}@example.test"))
        .execute(&pool)
        .await
        .expect("database user");
    }

    let org: Uuid = sqlx::query_scalar(
        "INSERT INTO organizations (name, display_name, is_default) \
         VALUES ('alpha', 'Alpha', TRUE) RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .expect("seed org");
    sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2), ($3, $2)")
        .bind(first.id)
        .bind(org)
        .bind(second.id)
        .execute(&pool)
        .await
        .expect("seed memberships");

    // One template/version chain; each owner gets a workspace whose newest
    // build carries a resource the workspace agent hangs off (the exact
    // chain `load_agent_context` joins to derive the owner).
    let template_id: Uuid = sqlx::query_scalar(
        "INSERT INTO templates (organization_id, name, display_name, description, icon, \
         provisioner, created_by) \
         VALUES ($1, 'docker', 'Docker', '', '', 'terraform'::provisioner_type, $2) \
         RETURNING id",
    )
    .bind(org)
    .bind(first.id)
    .fetch_one(&pool)
    .await
    .expect("seed template");
    let version_job_id: Uuid = sqlx::query_scalar(
        "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, \
         input) VALUES ($1, $2, 'template_version_import', 'terraform'::provisioner_type, \
         '{}'::jsonb) RETURNING id",
    )
    .bind(org)
    .bind(first.id)
    .fetch_one(&pool)
    .await
    .expect("seed version import job");
    let version_id: Uuid = sqlx::query_scalar(
        "INSERT INTO template_versions (template_id, organization_id, name, message, readme, \
         created_by, import_job_id) VALUES ($1, $2, 'v1', '', '', $3, $4) RETURNING id",
    )
    .bind(template_id)
    .bind(org)
    .bind(first.id)
    .bind(version_job_id)
    .fetch_one(&pool)
    .await
    .expect("seed version");

    let keyring = Arc::new(EphemeralKeyRing::dev());
    let agent_token = AgentToken::generate().expect("mint agent token");
    let second_agent_token = AgentToken::generate().expect("mint second agent token");
    for (owner_id, name, token) in [
        (first.id, "dev", &agent_token),
        (second.id, "dev-2", &second_agent_token),
    ] {
        let workspace_id: Uuid = sqlx::query_scalar(
            "INSERT INTO workspaces (organization_id, owner_id, template_id, name) \
             VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(org)
        .bind(owner_id)
        .bind(template_id)
        .bind(name)
        .fetch_one(&pool)
        .await
        .expect("seed workspace");
        let job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, \
             input) VALUES ($1, $2, 'workspace_build', 'terraform'::provisioner_type, '{}'::jsonb) \
             RETURNING id",
        )
        .bind(org)
        .bind(owner_id)
        .fetch_one(&pool)
        .await
        .expect("seed build job");
        sqlx::query(
            "INSERT INTO workspace_builds (workspace_id, template_version_id, build_number, \
             transition, initiator_id, job_id) VALUES ($1, $2, 1, 'start', $3, $4)",
        )
        .bind(workspace_id)
        .bind(version_id)
        .bind(owner_id)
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
        sqlx::query(
            "INSERT INTO workspace_agents (id, resource_id, name, auth_token_hash, \
             architecture, operating_system, directory, version) \
             VALUES ($1, $2, $3, $4, 'amd64', 'linux', '/home/coder', 'v1.0.0')",
        )
        .bind(Uuid::now_v7())
        .bind(resource_id)
        .bind(name)
        .bind(keyring.hash(token).expect("hash token"))
        .execute(&pool)
        .await
        .expect("seed agent");
    }

    let mut state = AppState::new(config);
    state.db = Some(pool.clone());
    // The agent routes inside `api_router_with_auth` verify tokens against
    // the state's ring, so the seeded hashes must come from this service.
    state.agents = Arc::new(AgentService::new(keyring.clone()));
    let state = state.with_auth(auth.clone());
    let app = Router::new()
        .nest("/api/v1", api_router_with_auth(&state, auth))
        .with_state(state);
    Some(Fixture {
        _pg: pg,
        fresh,
        pool,
        app,
        first_id: first.id,
        first_token,
        second_id: second.id,
        second_token,
        agent_token: agent_token.as_str(),
        second_agent_token: second_agent_token.as_str(),
    })
}

async fn request(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    let response = app
        .clone()
        .oneshot(
            builder
                .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

impl Fixture {
    /// `POST /agent/dotfiles-state` with an arbitrary JSON document (the
    /// valid-state builder below produces the well-shaped ones, so invalid
    /// probes here are deliberately wire-level).
    async fn report(&self, token: &str, document: Value) -> (StatusCode, Value) {
        request(
            &self.app,
            Method::POST,
            INGEST_ROUTE,
            Some(token),
            Some(document),
        )
        .await
    }

    /// A completed success run with history, a `.bak` conflict, a reported
    /// absolute install-script path, and instructions — the exact shape the
    /// agent reads out of the CLI state file.
    fn state_document(
        &self,
        repository: &str,
        branch: Value,
        success: Option<DateTime<Utc>>,
        failure: Option<DateTime<Utc>>,
    ) -> Value {
        json!({
            "repository": repository,
            "branch": branch,
            "status": if failure.map_or(true, |f| success.is_some_and(|s| s >= f)) { "success" } else { "failure" },
            "last_success_at": success,
            "last_failure_at": failure,
            "last_error": Value::Null,
            "conflicts": [{
                "source": "/home/coder/.dotfiles/.vimrc",
                "destination": "/home/coder/.vimrc",
                "backup": "/home/coder/.vimrc.bak.1"
            }],
            "install_script": "/home/coder/.dotfiles/install.sh",
            "instructions": ["Review the conflict at /home/coder/.vimrc."]
        })
    }

    async fn get(&self, token: &str) -> (StatusCode, Value) {
        request(&self.app, Method::GET, DOTFILES_ROUTE, Some(token), None).await
    }

    async fn put_configuration(&self, token: &str, repository: &str, branch: Value) {
        let (status, body) = request(
            &self.app,
            Method::PUT,
            DOTFILES_ROUTE,
            Some(token),
            Some(json!({"repository": repository, "branch": branch})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "PUT body: {body}");
    }

    /// The lifecycle half of one owner's stored row (ordering key check).
    async fn lifecycle(&self, user_id: Uuid) -> Option<(String, Option<String>, (Option<DateTime<Utc>>, Option<DateTime<Utc>>))> {
        sqlx::query(
            "SELECT repository, branch, last_success_at, last_failure_at \
               FROM user_dotfiles WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .expect("stored")
        .map(|row| {
            (
                row.get("repository"),
                row.get("branch"),
                (row.get("last_success_at"), row.get("last_failure_at")),
            )
        })
    }
}

fn hours_ago(hours: i64) -> DateTime<Utc> {
    Utc::now() - ChronoDuration::hours(hours)
}

#[tokio::test]
async fn first_report_seeds_the_binding_and_get_projects_the_lifecycle() {
    let Some(fx) = fixture("dotfiles-ingest-first").await else {
        eprintln!("SKIP dotfiles-ingest-first: Postgres is unavailable");
        return;
    };
    // Before any report the projection honestly stays `never`.
    let (status, body) = fx.get(&fx.first_token).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["status"], json!("never"));
    assert_eq!(body["repository"], json!(""));

    let document = fx.state_document(
        REPOSITORY,
        json!("main"),
        Some(hours_ago(1)),
        Some(hours_ago(3)),
    );
    let (status, body) = fx.report(&fx.agent_token, document).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["applied"], json!(true), "body: {body}");
    assert!(body.get("reason").is_none() || body["reason"].is_null());

    // The owner's projection: exact nine site keys, binding seeded from
    // the report, canonical allowlist install script (never the reported
    // absolute path), and the `.bak` conflict row verbatim.
    let (status, body) = fx.get(&fx.first_token).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let mut keys: Vec<&str> = body
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "branch",
            "conflicts",
            "install_script",
            "instructions",
            "last_error",
            "last_failure_at",
            "last_success_at",
            "repository",
            "status",
        ]
    );
    assert_eq!(body["repository"], json!(REPOSITORY));
    assert_eq!(body["branch"], json!("main"));
    assert_eq!(body["status"], json!("success"));
    assert_ne!(body["last_success_at"], Value::Null);
    assert_ne!(body["last_failure_at"], Value::Null);
    assert_eq!(body["install_script"], json!("install.sh"));
    assert_eq!(
        body["conflicts"],
        json!([{
            "source": "/home/coder/.dotfiles/.vimrc",
            "destination": "/home/coder/.vimrc",
            "backup": "/home/coder/.vimrc.bak.1"
        }])
    );
    assert_eq!(
        body["instructions"],
        json!(["Review the conflict at /home/coder/.vimrc."])
    );

    // The second user addresses only their own (still honest `never`)
    // row: the report can never project into a foreign user's state.
    let (status, body) = fx.get(&fx.second_token).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["status"], json!("never"));
    assert_eq!(body["repository"], json!(""));
    assert!(fx.lifecycle(fx.second_id).await.is_none());
}

#[tokio::test]
async fn identity_smuggling_and_invalid_reports_fail_closed_with_no_write() {
    let Some(fx) = fixture("dotfiles-ingest-invalid").await else {
        eprintln!("SKIP dotfiles-ingest-invalid: Postgres is unavailable");
        return;
    };
    let valid = fx.state_document(REPOSITORY, json!("main"), Some(hours_ago(1)), None);

    // Ownership and epoch keys are unknown fields: refused whole, and the
    // projection must not exist afterwards either.
    for smuggled in [
        {
            let mut d = valid.clone();
            d["user_id"] = json!("someone-else");
            d
        },
        {
            let mut d = valid.clone();
            d["owner_id"] = json!(fx.second_id.to_string());
            d
        },
        {
            let mut d = valid.clone();
            d["workspace_id"] = json!(Uuid::now_v7().to_string());
            d
        },
        {
            let mut d = valid.clone();
            d["epoch"] = json!(7);
            d
        },
        // `never` is not a reportable run (honesty rule).
        {
            let mut d = valid.clone();
            d["status"] = json!("never");
            d
        },
        // Unknown status vocabulary.
        {
            let mut d = valid.clone();
            d["status"] = json!("reconciling");
            d
        },
        // Unrecognized (arbitrary) install script: allowlist only.
        {
            let mut d = valid.clone();
            d["install_script"] = json!("/tmp/evil.sh");
            d
        },
        // A conflict whose backup is not a CLI `.bak` preservation.
        {
            let mut d = valid.clone();
            d["conflicts"][0]["backup"] = json!("/home/coder/.vimrc");
            d
        },
        // Repository spellings that would reach Git argv unsafely.
        {
            let mut d = valid.clone();
            d["repository"] = json!("https://example.invalid/r.git GIT_SSH_COMMAND=evil");
            d
        },
        // A success cannot carry error text.
        {
            let mut d = valid.clone();
            d["last_error"] = json!("everything is fine");
            d
        },
        // A timestamp far beyond any credible clock skew.
        {
            let mut d = valid.clone();
            d["last_success_at"] = json!((Utc::now() + ChronoDuration::hours(1)).to_rfc3339());
            d
        },
        // Non-RFC3339 timestamps never coerce.
        {
            let mut d = valid.clone();
            d["last_success_at"] = json!("yesterday-ish");
            d
        },
        // A success hiding a *newer* failure stamp falsifies the run.
        {
            let mut d = valid.clone();
            d["last_failure_at"] = json!((Utc::now() - ChronoDuration::minutes(1)).to_rfc3339());
            d
        },
        // Missing required fields.
        json!({"status": "success"}),
    ] {
        let (status, body) = fx.report(&fx.agent_token, smuggled.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{smuggled} body: {body}");
    }
    // Oversized collections: 65 conflicts exceed DOTFILES_MAX_CONFLICTS.
    let mut bulk = valid.clone();
    bulk["conflicts"] = json!(
        (0..65)
            .map(|index| json!({
                "source": format!("/home/coder/.dotfiles/.file{index}"),
                "destination": format!("/home/coder/.file{index}"),
                "backup": format!("/home/coder/.file{index}.bak")
            }))
            .collect::<Vec<_>>()
    );
    let (status, body) = fx.report(&fx.agent_token, bulk).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");

    // None of the above wrote anything: the projection is still the
    // honest, untouched absence.
    let (status, body) = fx.get(&fx.first_token).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["status"], json!("never"));
    assert_eq!(body["repository"], json!(""));
    assert!(fx.lifecycle(fx.first_id).await.is_none());

    // An unauthenticated or foreign-credential call cannot ingest either.
    let (status, _) = request(&fx.app, Method::POST, INGEST_ROUTE, None, Some(valid.clone())).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = request(
        &fx.app,
        Method::POST,
        INGEST_ROUTE,
        Some(&fx.first_token),
        Some(valid.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a session token is not an agent token");
}

#[tokio::test]
async fn configuration_edits_refuse_reports_for_the_old_binding() {
    let Some(fx) = fixture("dotfiles-ingest-mismatch").await else {
        eprintln!("SKIP dotfiles-ingest-mismatch: Postgres is unavailable");
        return;
    };
    let document = fx.state_document(REPOSITORY, json!("main"), Some(hours_ago(1)), None);
    let (status, body) = fx.report(&fx.agent_token, document.clone()).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["applied"], json!(true));

    // The user switches their configuration to another repository.
    fx.put_configuration(&fx.first_token, OTHER_REPOSITORY, json!("main"))
        .await;

    // The workspace still holds the OLD state file; its report — even with
    // a strictly newer timestamp — must refuse, not overwrite the binding
    // or the lifecycle row the user now looks at.
    let mut newer_for_old = document.clone();
    newer_for_old["last_success_at"] = json!(hours_ago(0).to_rfc3339());
    let (status, body) = fx.report(&fx.agent_token, newer_for_old).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["applied"], json!(false));
    assert_eq!(body["reason"], json!("config_mismatch"));

    let stored = fx.lifecycle(fx.first_id).await.expect("row");
    assert_eq!(stored.0, OTHER_REPOSITORY, "the edit owns the binding now");
    assert_eq!(
        stored.2 .0,
        Some(
            document["last_success_at"]
                .as_str()
                .expect("rfc3339 in document")
                .parse()
                .expect("rfc3339")
        ),
        "the refused report provably did not move the projection"
    );

    // A branch-only edit binds too.
    fx.put_configuration(&fx.first_token, OTHER_REPOSITORY, json!("dev"))
        .await;
    let (status, body) = fx
        .report(
            &fx.agent_token,
            fx.state_document(OTHER_REPOSITORY, json!("main"), Some(Utc::now()), None),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["applied"], json!(false));
    assert_eq!(body["reason"], json!("config_mismatch"));
}

#[tokio::test]
async fn older_reports_never_move_the_projection_backwards() {
    let Some(fx) = fixture("dotfiles-ingest-stale").await else {
        eprintln!("SKIP dotfiles-ingest-stale: Postgres is unavailable");
        return;
    };
    let newest_document =
        fx.state_document(REPOSITORY, json!("main"), Some(hours_ago(1)), Some(hours_ago(3)));
    let (status, body) = fx.report(&fx.agent_token, newest_document.clone()).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["applied"], json!(true));
    let stored = fx.lifecycle(fx.first_id).await.expect("row").2;

    // A delayed report of an older run (a reconnecting agent replaying
    // its file): acknowledged with `stale`, row untouched.
    let older = fx.state_document(REPOSITORY, json!("main"), Some(hours_ago(2)), Some(hours_ago(4)));
    let (status, body) = fx.report(&fx.agent_token, older).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["applied"], json!(false));
    assert_eq!(body["reason"], json!("stale"));
    assert_eq!(fx.lifecycle(fx.first_id).await.expect("row").2, stored);

    // The exact same document replayed (identical ordering key):
    // idempotent re-apply, same stored values.
    let (status, body) = fx.report(&fx.agent_token, newest_document).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["applied"], json!(true), "an exact replay is idempotent");
    assert_eq!(fx.lifecycle(fx.first_id).await.expect("row").2, stored);

    // A genuinely newer run applies and moves the projection forward.
    let mut newer = fx.state_document(REPOSITORY, json!("main"), Some(hours_ago(1)), None);
    newer["last_success_at"] = json!(hours_ago(0).to_rfc3339());
    let (status, body) = fx.report(&fx.agent_token, newer).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["applied"], json!(true));
    assert!(fx.lifecycle(fx.first_id).await.expect("row").2 .0 > stored.0);
}

#[tokio::test]
async fn success_and_failure_history_coexist_across_arrival_orders() {
    let Some(fx) = fixture("dotfiles-ingest-history").await else {
        eprintln!("SKIP dotfiles-ingest-history: Postgres is unavailable");
        return;
    };
    // First: a success run only (no failure history yet).
    let success = fx.state_document(REPOSITORY, Value::Null, Some(hours_ago(5)), None);
    let (status, body) = fx.report(&fx.agent_token, success).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["applied"], json!(true));

    // Then a failure report for a newer run that does not restate the old
    // success timestamp (the file was rebuilt, say). The per-column
    // merge must keep BOTH timestamps: history is never truncated by the
    // newer run, while the status advances to the newest truth.
    let mut failure = fx.state_document(REPOSITORY, Value::Null, None, Some(hours_ago(1)));
    failure["status"] = json!("failure");
    failure["last_error"] = json!("git pull failed (exit 1)");
    let (status, body) = fx.report(&fx.agent_token, failure).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["applied"], json!(true));

    let stored = fx.lifecycle(fx.first_id).await.expect("row").2;
    assert!(stored.0.is_some(), "the older success survived the newer failure");
    assert!(stored.1.is_some(), "the newer failure landed");
    assert!(stored.0 < stored.1);
    let (status, body) = fx.get(&fx.first_token).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["status"], json!("failure"));
    assert_eq!(body["last_error"], json!("git pull failed (exit 1)"));
}

#[tokio::test]
async fn credential_bearing_error_text_is_redacted_in_the_projection() {
    let Some(fx) = fixture("dotfiles-ingest-redact").await else {
        eprintln!("SKIP dotfiles-ingest-redact: Postgres is unavailable");
        return;
    };
    let mut failure = fx.state_document(REPOSITORY, json!("main"), None, Some(hours_ago(1)));
    failure["status"] = json!("failure");
    failure["last_error"] =
        json!("clone https://user:ghp_supersecret@github.com/owner/dotfiles.git\n\tfailed\tx");
    let (status, body) = fx.report(&fx.agent_token, failure).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["applied"], json!(true));

    let (status, body) = fx.get(&fx.first_token).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let error = body["last_error"].as_str().expect("projected error");
    assert!(!error.contains("ghp_supersecret"), "{error}");
    assert!(error.contains("https://***@github.com/owner/dotfiles.git"), "{error}");
    assert!(!error.contains('\n') && !error.contains('\t'), "{error:?}");
}

#[tokio::test]
async fn each_agent_projects_only_its_own_owners_row() {
    let Some(fx) = fixture("dotfiles-ingest-scope").await else {
        eprintln!("SKIP dotfiles-ingest-scope: Postgres is unavailable");
        return;
    };
    // Second owner's agent reports the same repository content: it may
    // only ever land on the second owner's row (the token is the scope;
    // the body carries no identity at all).
    let document = fx.state_document(REPOSITORY, json!("main"), Some(hours_ago(1)), None);
    let (status, body) = fx.report(&fx.second_agent_token, document).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["applied"], json!(true));

    assert!(fx.lifecycle(fx.second_id).await.is_some());
    assert!(
        fx.lifecycle(fx.first_id).await.is_none(),
        "a workspace agent can never project into another owner's row"
    );

    // And the first owner's GET still honestly says `never`.
    let (status, body) = fx.get(&fx.first_token).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["status"], json!("never"));
}

/// Quiet compile guard: the DTO the agent produces is the shape the route
/// consumes, so this file's JSON documents and the typed contract cannot
/// drift silently.
#[allow(dead_code)]
fn dto_lockstep(document: Value) -> DotfilesStateRequest {
    serde_json::from_value(document).expect("state documents parse into the wire DTO")
}

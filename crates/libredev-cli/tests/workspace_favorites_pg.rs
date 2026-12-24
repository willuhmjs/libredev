//! Router-backed CLI contract tests for workspace favorites: the real
//! `workspaces::routes()` router on a fresh Postgres database, driven by
//! `libredev_cli::execute`. This is the proof that `ws favorite`/
//! `ws unfavorite`/`ws ls --favorites` are no longer phantom routes: owner
//! stars round-trip through the HTTP surface, the favorites filter narrows
//! server-side, and the authorization matrix answers strangers with 404 and
//! read-only ACL recipients with 403 — each observed through CLI exit codes
//! and output. Skips with a note when Postgres is unavailable, the same
//! posture as the server-side `*_pg.rs` suites.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use axum::Router;
use http::StatusCode;
use libredev_cli::Env;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::workspaces;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    owner_token: String,
    peer_token: String,
    /// Auth/database id of the read-only ACL recipient ("solo").
    reader_id: Uuid,
    reader_token: String,
    organization_id: Uuid,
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
        let mut users = Vec::new();
        for (email, username) in [
            ("ada@example.com", "ada"),
            ("grace@example.com", "grace"),
            ("solo@example.com", "solo"),
        ] {
            let user = auth_store
                .create_user(email, username, "not-a-password-hash", Role::Member)
                .await
                .expect("create auth user");
            let session = auth
                .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
                .await
                .expect("issue session");
            sqlx::query(
                "INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')",
            )
            .bind(user.id)
            .bind(username)
            .bind(email)
            .execute(&pool)
            .await
            .expect("seed user");
            users.push((user.id, session.token));
        }
        let ((user_id, owner_token), (peer_id, peer_token), (reader_id, reader_token)) =
            (users[0].clone(), users[1].clone(), users[2].clone());

        let organization_id = Uuid::now_v7();
        let template_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user_id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        let import_job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  workspace_tags, completed_at)
             VALUES ($1, $2, $2, 'template_version_import', 'terraform', '{}'::jsonb,
                     '{}'::jsonb, now())",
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
        .bind(format!("seed-{template_id}"))
        .bind(user_id)
        .bind(b"seed-source-archive".to_vec())
        .execute(&pool)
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
        let _ = peer_id;

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
                    .layer(tower_http::add_extension::AddExtensionLayer::new(auth))
                    .with_state(state.clone()),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("listener addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Some(Self {
            pg,
            fresh,
            pool,
            addr,
            server,
            owner_token,
            peer_token,
            reader_id,
            reader_token,
            organization_id,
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

    async fn create_workspace(&self, name: &str) -> Value {
        let response = reqwest::Client::new()
            .post(format!("http://{}/api/v1/workspaces", self.addr))
            .bearer_auth(&self.owner_token)
            .json(&json!({ "name": name, "template_id": self.template_id }))
            .send()
            .await
            .expect("create request");
        assert_eq!(response.status(), StatusCode::CREATED, "create {name}");
        response.json().await.expect("workspace view")
    }

    async fn grant_reader(&self, workspace_id: Uuid) {
        // Row ACLs only vote inside the resource's organization. The reader
        // starts as a stranger, so grant membership before the read ACL.
        sqlx::query(
            "INSERT INTO organization_members (user_id, organization_id)
             VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(self.reader_id)
        .bind(self.organization_id)
        .execute(&self.pool)
        .await
        .expect("add reader organization membership");
        libredev_server::authorization::invalidate_role_cache();
        sqlx::query("UPDATE workspaces SET user_acl = $2 WHERE id = $1")
            .bind(workspace_id)
            .bind(json!({ self.reader_id.to_string(): ["read"] }))
            .execute(&self.pool)
            .await
            .expect("grant reader ACL");
    }
}

fn env_for(server_addr: SocketAddr, token: &str, config_dir: &Path) -> Env {
    Env::default()
        .with("LIBREDEV_URL", format!("http://{server_addr}"))
        .with("LIBREDEV_SESSION_TOKEN", token)
        .with(
            "LIBREDEV_CONFIG_DIR",
            config_dir.to_str().expect("utf-8 path"),
        )
}

async fn run(argv: &[&str], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_string()];
    full.extend(argv.iter().map(|s| (*s).to_string()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = libredev_cli::execute(full, env, &mut out, &mut err).await;
    (
        code,
        String::from_utf8(out).expect("stdout is UTF-8"),
        String::from_utf8(err).expect("stderr is UTF-8"),
    )
}

fn page_item_names(payload: &str) -> Vec<String> {
    let parsed: Value = serde_json::from_str(payload.trim()).expect("json page");
    parsed["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["name"].as_str().expect("name").to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn favorite_round_trip_and_filtering_through_the_real_router() {
    let Some(fx) = Fixture::start("cli-favorites-roundtrip").await else {
        return;
    };
    let dir = tempfile::tempdir().expect("config dir");
    let env = env_for(fx.addr, &fx.owner_token.clone(), dir.path());

    let starred = fx.create_workspace("starred").await;
    let plain = fx.create_workspace("plain").await;
    let starred_id = starred["id"].as_str().expect("id").to_owned();
    let _ = plain;

    let (code, out, err) = run(&["ws", "favorite", "starred"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(
        out.contains(&format!("ok: PUT /api/v1/workspaces/{starred_id}/favorite")),
        "stdout: {out}"
    );

    // The flag reads back through the detail route…
    let (code, out, err) = run(&["ws", "show", "starred", "-o", "json"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    let view: Value = serde_json::from_str(out.trim()).expect("workspace json");
    assert_eq!(view["favorite"], json!(true), "stdout: {out}");

    // …and the list filter narrows server-side.
    let (code, out, err) = run(&["ws", "ls", "--favorites", "-o", "json"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(page_item_names(&out), ["starred"], "stdout: {out}");

    let (code, out, err) = run(&["ws", "unfavorite", "starred"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("ok: DELETE"), "stdout: {out}");
    let (code, out, err) = run(&["ws", "ls", "--favorites", "-o", "json"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(page_item_names(&out).is_empty(), "stdout: {out}");

    // The plain listing keeps its full scope.
    let (code, out, err) = run(&["ws", "ls", "-o", "json"], &env).await;
    assert_eq!(code, 0, "stderr: {err}");
    let mut names = page_item_names(&out);
    names.sort();
    assert_eq!(names, ["plain", "starred"], "stdout: {out}");

    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn favorite_authorizes_strangers_with_404_and_readers_with_403() {
    let Some(fx) = Fixture::start("cli-favorites-authz").await else {
        return;
    };
    let created = fx.create_workspace("private").await;
    let workspace_id = created["id"].as_str().expect("id").to_owned();

    // A stranger (no membership, no ACL): the workspace is invisible, so the
    // favorite route answers 404 and the CLI fails. The UUID is passed
    // directly so the probe hits the favorite route, not name resolution.
    let dir = tempfile::tempdir().expect("config dir");
    let peer_env = env_for(fx.addr, &fx.peer_token.clone(), dir.path());
    let (code, _out, err) = run(&["ws", "favorite", &workspace_id], &peer_env).await;
    assert_eq!(
        code, 1,
        "a stranger must not be able to star a private workspace"
    );
    assert!(err.contains("HTTP 404"), "stderr: {err}");

    // The stranger's listing proves nothing leaked either.
    let (code, out, err) = run(&["ws", "ls", "-o", "json"], &peer_env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert!(page_item_names(&out).is_empty(), "stdout: {out}");

    // A read-only ACL recipient can see the workspace but not star it:
    // favorite routes are owner-only, so read access answers 403.
    fx.grant_reader(Uuid::parse_str(&workspace_id).expect("workspace uuid"))
        .await;
    let reader_env = env_for(fx.addr, &fx.reader_token.clone(), dir.path());
    let (code, out, err) = run(&["ws", "ls", "-o", "json"], &reader_env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(page_item_names(&out), ["private"], "stdout: {out}");
    let (code, _out, err) = run(&["ws", "favorite", &workspace_id], &reader_env).await;
    assert_eq!(code, 1, "read access must not imply the update grant");
    assert!(err.contains("HTTP 403"), "stderr: {err}");

    // The owner still succeeds on the same workspace (positive control).
    let owner_dir = tempfile::tempdir().expect("config dir");
    let owner_env = env_for(fx.addr, &fx.owner_token.clone(), owner_dir.path());
    let (code, _out, err) = run(&["ws", "favorite", &workspace_id], &owner_env).await;
    assert_eq!(code, 0, "stderr: {err}");

    fx.finish().await;
}

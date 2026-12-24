//! Real-Postgres tests for the workspace update-policy and favorites lanes:
//! `automatic_updates=always` starts ride a ready template active version,
//! manual policies (and unready imports) keep the pinned version, locked
//! updates refuse version-changing pins with 409 while accepting no-op pins,
//! and favorites authorize only for the workspace owner with an owner-scoped
//! server-side list filter. Jobs are terminalized directly in SQL the way the
//! provisionerd store does (`completed_at` set, empty error => succeeded via the stored
//! generated `status` column).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::{builds, workspaces};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    addr: SocketAddr,
    session_token: String,
    /// Session token of a second user who is a member of no organization.
    peer_token: String,
    server: tokio::task::JoinHandle<()>,
    user_id: Uuid,
    organization_id: Uuid,
    template_id: Uuid,
    /// The seeded, initially active template version ("v1").
    version_id: Uuid,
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
        // A second authenticated user with a database row but no
        // organization membership: the invisible-peer caller.
        let peer_user = auth_store
            .create_user(
                "grace@example.com",
                "grace",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create peer user");
        let peer_issued = auth
            .issue_session(&peer_user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue peer session");

        let user_id = auth_user.id;
        let organization_id = Uuid::now_v7();
        let template_id = Uuid::now_v7();
        let version_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users (id, username, email, status) \
             VALUES ($1, 'ada', 'ada@example.com', 'active')",
        )
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("seed user");
        sqlx::query(
            "INSERT INTO users (id, username, email, status) \
             VALUES ($1, 'grace', 'grace@example.com', 'active')",
        )
        .bind(peer_user.id)
        .execute(&pool)
        .await
        .expect("seed peer user");
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user_id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        Self::seed_version(
            &pool,
            version_id,
            template_id,
            organization_id,
            user_id,
            "v1",
            true,
        )
        .await;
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
                    .merge(builds::routes_with_log_poll(Duration::from_millis(20)))
                    .layer(AddExtensionLayer::new(auth))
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
            session_token: issued.token,
            peer_token: peer_issued.token,
            server,
            user_id,
            organization_id,
            template_id,
            version_id,
        })
    }

    /// Seed a template version with its import job either succeeded
    /// (`import_ready`, the automatic-upgrade gate) or still pending.
    async fn seed_version(
        pool: &sqlx::PgPool,
        version_id: Uuid,
        template_id: Uuid,
        organization_id: Uuid,
        user_id: Uuid,
        name: &str,
        import_ready: bool,
    ) {
        let import_job_id = Uuid::now_v7();
        let completed = if import_ready { "now()" } else { "NULL" };
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  workspace_tags, completed_at)
             VALUES ($1, $2, $2, 'template_version_import', 'terraform', '{{}}'::jsonb,
                     '{{}}'::jsonb, {completed})"
        )))
        .bind(import_job_id)
        .bind(organization_id)
        .execute(pool)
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
        .execute(pool)
        .await
        .expect("seed source file");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id,
                  source_file_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(version_id)
        .bind(template_id)
        .bind(organization_id)
        .bind(name)
        .bind(user_id)
        .bind(import_job_id)
        .bind(file_id)
        .execute(pool)
        .await
        .expect("seed version");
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

    async fn request_as(
        &self,
        actor_token: &str,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> reqwest::Response {
        let mut request = reqwest::Client::new()
            .request(method, self.url(path))
            .bearer_auth(actor_token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        request.send().await.expect("request")
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> reqwest::Response {
        self.request_as(&self.session_token.clone(), method, path, body)
            .await
    }

    async fn json_of(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let response = self.request(method, path, body).await;
        assert!(
            response.status().is_success(),
            "GET/POST {path} answered {}",
            response.status()
        );
        response.json().await.expect("json body")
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

    /// Terminalize the workspace's latest build job as succeeded (the way the
    /// provisionerd store does), clearing the active-build guard.
    async fn succeed_latest_build(&self, workspace_id: Uuid) {
        sqlx::query(
            "UPDATE provisioner_jobs SET completed_at = now()
             WHERE id = (SELECT b.job_id FROM workspace_builds b
                         JOIN provisioner_jobs j ON j.id = b.job_id
                         WHERE b.workspace_id = $1
                         ORDER BY b.build_number DESC LIMIT 1)",
        )
        .bind(workspace_id)
        .execute(&self.pool)
        .await
        .expect("succeed latest build job");
    }

    async fn set_update_policy(&self, workspace_id: Uuid, policy: &str) {
        sqlx::query(
            "UPDATE workspaces SET update_policy = $2::workspace_update_policy WHERE id = $1",
        )
        .bind(workspace_id)
        .bind(policy)
        .execute(&self.pool)
        .await
        .expect("set update policy");
    }

    async fn set_lock_updates(&self, workspace_id: Uuid, locked: bool) {
        sqlx::query("UPDATE workspaces SET lock_updates = $2 WHERE id = $1")
            .bind(workspace_id)
            .bind(locked)
            .execute(&self.pool)
            .await
            .expect("set lock_updates");
    }

    /// Seed `v2` (optionally with a finished import) and make it active.
    async fn activate_version(&self, version_id: Uuid, import_ready: bool) {
        Self::seed_version(
            &self.pool,
            version_id,
            self.template_id,
            self.organization_id,
            self.user_id,
            "v2",
            import_ready,
        )
        .await;
        sqlx::query("UPDATE templates SET active_version_id = $2 WHERE id = $1")
            .bind(self.template_id)
            .bind(version_id)
            .execute(&self.pool)
            .await
            .expect("flip active version");
    }

    /// Run the workspace to a stopped state on its seeded v1: build #1
    /// (start, from create) and build #2 (stop) both terminalized.
    async fn create_and_stop(&self, name: &str) -> Uuid {
        let created = self.create_workspace(name).await;
        let workspace_id: Uuid = created["id"].as_str().expect("id").parse().expect("uuid");
        self.succeed_latest_build(workspace_id).await;
        let (status, _) = self
            .post_build(workspace_id, json!({ "transition": "stop" }))
            .await;
        assert_eq!(status, StatusCode::CREATED, "stop enqueues: {status}");
        self.succeed_latest_build(workspace_id).await;
        workspace_id
    }

    async fn get_workspace(&self, workspace_id: Uuid) -> serde_json::Value {
        self.json_of(
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace_id}"),
            None,
        )
        .await
    }
}

/// Automatic policy: a start with no explicit pin rides the template's
/// active version once its import succeeded. Manual policy keeps the pin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_policy_moves_starts_to_the_ready_active_version() {
    let Some(fx) = Fixture::start("auto-update").await else {
        return;
    };
    let workspace_id = fx.create_and_stop("dev").await;

    // v1 -> v2 with a finished import; policy says always update on start.
    let v2 = Uuid::now_v7();
    fx.activate_version(v2, true).await;
    fx.set_update_policy(workspace_id, "automatic").await;

    let view = fx.get_workspace(workspace_id).await;
    assert!(
        view["outdated"].as_bool().expect("outdated"),
        "v1 behind v2"
    );
    assert_eq!(view["template_active_version_id"], json!(v2.to_string()));
    assert_eq!(view["automatic_updates"], json!("always"));

    let (status, build) = fx
        .post_build(workspace_id, json!({ "transition": "start" }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "start accepted: {build}");
    assert_eq!(
        build["template_version_id"].as_str().expect("version"),
        v2.to_string(),
        "automatic start rode the active version"
    );

    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_policy_and_unready_imports_keep_the_pinned_version() {
    let Some(fx) = Fixture::start("auto-update-pinned").await else {
        return;
    };

    // Manual policy: the active-version flip changes nothing.
    let manual = fx.create_and_stop("manual").await;
    let v2 = Uuid::now_v7();
    fx.activate_version(v2, true).await;
    let (status, build) = fx
        .post_build(manual, json!({ "transition": "start" }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "start accepted: {build}");
    assert_eq!(
        build["template_version_id"].as_str().expect("version"),
        fx.version_id.to_string(),
        "manual start stayed on the pinned version"
    );
    let view = fx.get_workspace(manual).await;
    assert_eq!(view["automatic_updates"], json!("never"));
    assert!(view["outdated"].as_bool().expect("outdated"));

    // Automatic policy but the new active version's import is still pending:
    // the start honestly defers to the pin instead of failing or upgrading.
    fx.succeed_latest_build(manual).await;
    fx.set_update_policy(manual, "automatic").await;
    let v3 = Uuid::now_v7();
    Fixture::seed_version(
        &fx.pool,
        v3,
        fx.template_id,
        fx.organization_id,
        fx.user_id,
        "v3",
        false,
    )
    .await;
    sqlx::query("UPDATE templates SET active_version_id = $2 WHERE id = $1")
        .bind(fx.template_id)
        .bind(v3)
        .execute(&fx.pool)
        .await
        .expect("flip active version");
    let (status, build) = fx.post_build(manual, json!({ "transition": "stop" })).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        build["template_version_id"].as_str().expect("version"),
        fx.version_id.to_string(),
        "unimported active version never rides a build"
    );

    fx.finish().await;
}

/// Locking updates freezes the workspace on its pinned version: a pin that
/// matches stays legal, one that moves the workspace answers 409.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locked_updates_refuse_version_changing_pins() {
    let Some(fx) = Fixture::start("lock-updates").await else {
        return;
    };
    let workspace_id = fx.create_and_stop("locked").await;
    let v2 = Uuid::now_v7();
    fx.activate_version(v2, true).await;
    fx.set_lock_updates(workspace_id, true).await;

    // The active version is pinnable by its owner (authorization passes),
    // but it would move the locked workspace: 409.
    let (status, body) = fx
        .post_build(
            workspace_id,
            json!({ "transition": "start", "template_version_id": v2.to_string() }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "version-changing pin refused while locked: {body}"
    );
    assert!(
        body.to_string().contains("locked"),
        "the refusal explains the lock: {body}"
    );

    // A no-op pin (the version the workspace already runs) stays legal.
    let (status, build) = fx
        .post_build(
            workspace_id,
            json!({ "transition": "start", "template_version_id": fx.version_id.to_string() }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "no-op pin accepted: {build}");
    assert_eq!(
        build["template_version_id"].as_str().expect("version"),
        fx.version_id.to_string()
    );

    fx.finish().await;
}

/// Favorites: PUT/DELETE answer 204 and flip the served flag; the list
/// filter narrows server-side; an invisible peer answers 404.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn favorites_round_trip_filter_and_authorize() {
    let Some(fx) = Fixture::start("favorites").await else {
        return;
    };
    let starred = fx.create_workspace("starred").await;
    let starred_id: Uuid = starred["id"].as_str().expect("id").parse().expect("uuid");
    let plain = fx.create_workspace("plain").await;
    let plain_id: Uuid = plain["id"].as_str().expect("id").parse().expect("uuid");
    assert_eq!(
        starred["favorite"],
        json!(false),
        "fresh workspaces unstarred"
    );

    let put = fx
        .request(
            reqwest::Method::PUT,
            &format!("/api/v1/workspaces/{starred_id}/favorite"),
            None,
        )
        .await;
    assert_eq!(put.status(), StatusCode::NO_CONTENT, "star answers 204");
    let view = fx.get_workspace(starred_id).await;
    assert_eq!(view["favorite"], json!(true), "the flag round-trips");

    let page = fx
        .json_of(
            reqwest::Method::GET,
            "/api/v1/workspaces?favorites=true",
            None,
        )
        .await;
    let names: Vec<&str> = page["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, ["starred"], "the filter keeps only favorites");

    let bad = fx
        .request(
            reqwest::Method::GET,
            "/api/v1/workspaces?favorites=maybe",
            None,
        )
        .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST, "bogus filter value");

    // A peer with no relation to the workspace: invisible on the list, and
    // the favorite route answers 404, not 403.
    let denied = fx
        .request_as(
            &fx.peer_token.clone(),
            reqwest::Method::PUT,
            &format!("/api/v1/workspaces/{starred_id}/favorite"),
            None,
        )
        .await;
    assert_eq!(
        denied.status(),
        StatusCode::NOT_FOUND,
        "invisible workspaces stay invisible on the favorite route"
    );

    // Unstar: the flag and the filter both follow.
    let del = fx
        .request(
            reqwest::Method::DELETE,
            &format!("/api/v1/workspaces/{starred_id}/favorite"),
            None,
        )
        .await;
    assert_eq!(del.status(), StatusCode::NO_CONTENT, "unstar answers 204");
    let view = fx.get_workspace(starred_id).await;
    assert_eq!(view["favorite"], json!(false));
    let page = fx
        .json_of(
            reqwest::Method::GET,
            "/api/v1/workspaces?favorites=true",
            None,
        )
        .await;
    assert_eq!(page["items"].as_array().expect("items").len(), 0);
    // The unfiltered page still carries both workspaces.
    let all = fx
        .json_of(reqwest::Method::GET, "/api/v1/workspaces", None)
        .await;
    assert_eq!(all["items"].as_array().expect("items").len(), 2);
    let _ = plain_id;

    fx.finish().await;
}

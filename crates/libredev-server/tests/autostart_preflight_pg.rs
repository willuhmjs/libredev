//! Real-Postgres tests for the autostart parameter-mismatch preflight
//! (`GET /workspaces/{id}/autostart-preflight`, lane
//! reports/autostart-parameter-preflight.md).
//!
//! The preflight must mirror the enqueue exactly: the same version-selection
//! policy (ready active under `automatic_updates=always`, otherwise the pin)
//! and the same parameter-carriage rule (durable values count only when the
//! target equals the version that produced them; an upgrade carries
//! nothing). These tests pin both halves end to end, plus the read gates:
//! workspace-read RBAC, PAT scopes and resource ceilings, and cross-org
//! existence hiding. Jobs are terminalized directly in SQL the way the
//! provisionerd store does, exactly like `workspace_policies_pg.rs`.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, InMemoryAuthStore, NewToken, Role, TokenKind,
};
use libredev_server::authn::AuthService;
use libredev_server::authn::tokens::{self, TokenHasher};
use libredev_server::{builds, workspaces};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    addr: std::net::SocketAddr,
    session_token: String,
    /// Session token of a second user who is a member of no organization.
    peer_token: String,
    auth_store: Arc<InMemoryAuthStore>,
    token_hasher: TokenHasher,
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
            .create_user("ada@example.com", "ada", "not-a-password-hash", Role::Member)
            .await
            .expect("create auth user");
        let issued = auth
            .issue_session(&auth_user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");
        let peer_user = auth_store
            .create_user("grace@example.com", "grace", "not-a-password-hash", Role::Member)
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
        Self::seed_version(&pool, version_id, template_id, organization_id, user_id, "v1", true)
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
            auth_store,
            token_hasher: TokenHasher::test_default(),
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

    /// Attach the evaluated rich-parameter schemas to a seeded version.
    /// `required` names become `x-libredev.required` string parameters — the
    /// same schema documents the enforcement and the evaluation routes read.
    async fn seed_schemas(pool: &sqlx::PgPool, version_id: Uuid, required: &[&str], optional: &[&str]) {
        for name in required {
            sqlx::query(
                "INSERT INTO template_version_parameters (template_version_id, name, schema) \
                 VALUES ($1, $2, $3)",
            )
            .bind(version_id)
            .bind(name)
            .bind(json!({"type": "string", "x-libredev": {"required": true}}))
            .execute(pool)
            .await
            .expect("seed required schema");
        }
        for name in optional {
            sqlx::query(
                "INSERT INTO template_version_parameters (template_version_id, name, schema) \
                 VALUES ($1, $2, $3)",
            )
            .bind(version_id)
            .bind(name)
            .bind(json!({"type": "string"}))
            .execute(pool)
            .await
            .expect("seed optional schema");
        }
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
        body: Option<Value>,
    ) -> reqwest::Response {
        let mut request = reqwest::Client::new()
            .request(method, self.url(path))
            .bearer_auth(actor_token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        request.send().await.expect("request")
    }

    async fn json_of(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Value {
        let response = self.request_as(&self.session_token.clone(), method, path, body).await;
        let status = response.status();
        assert!(status.is_success(), "{method} {path} answered {status}");
        response.json().await.expect("json body")
    }

    /// Call the preflight and return the raw status/body pair.
    async fn preflight_as(&self, token: &str, workspace_id: Uuid) -> (StatusCode, Value) {
        let response = self
            .request_as(
                token,
                reqwest::Method::GET,
                &format!("/api/v1/workspaces/{workspace_id}/autostart-preflight"),
                None,
            )
            .await;
        let status = response.status();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
    }

    async fn preflight(&self, workspace_id: Uuid) -> Value {
        let (status, value) = self.preflight_as(&self.session_token.clone(), workspace_id).await;
        assert_eq!(status, StatusCode::OK, "preflight answers 200: {value}");
        value
    }

    async fn create_workspace(&self, name: &str) -> Uuid {
        let created = self
            .json_of(
                reqwest::Method::POST,
                "/api/v1/workspaces",
                Some(json!({ "name": name, "template_id": self.template_id })),
            )
            .await;
        created["id"].as_str().expect("id").parse().expect("uuid")
    }

    /// Terminalize the workspace's latest build job as succeeded.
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

    /// Seed durable rich-parameter rows on the workspace's latest build —
    /// the exact carried set an autostart inherits.
    async fn seed_carried_parameters(&self, workspace_id: Uuid, values: &[(&str, &str)]) {
        for (name, value) in values {
            sqlx::query(
                "INSERT INTO workspace_build_parameters
                     (workspace_build_id, name, value, sensitive, key_version)
                 SELECT id, $2, $3, false, 0 FROM workspace_builds
                  WHERE workspace_id = $1
                  ORDER BY build_number DESC LIMIT 1",
            )
            .bind(workspace_id)
            .bind(name)
            .bind(value)
            .execute(&self.pool)
            .await
            .expect("seed carried parameter");
        }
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

    /// Seed a version (optionally ready-imported) and make it active.
    async fn activate_version(&self, version_id: Uuid, import_ready: bool) {
        Self::seed_version(
            &self.pool,
            version_id,
            self.template_id,
            self.organization_id,
            self.user_id,
            "v-next",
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

    /// Create the workspace, run it to stopped on the seeded v1.
    async fn create_and_stop(&self, name: &str) -> Uuid {
        let workspace_id = self.create_workspace(name).await;
        self.succeed_latest_build(workspace_id).await;
        let response = self
            .request_as(
                &self.session_token.clone(),
                reqwest::Method::POST,
                &format!("/api/v1/workspaces/{workspace_id}/builds"),
                Some(json!({ "transition": "stop" })),
            )
            .await;
        assert_eq!(response.status(), StatusCode::CREATED, "stop enqueues");
        self.succeed_latest_build(workspace_id).await;
        workspace_id
    }

    /// Mint a PAT for the fixture user with the exact plain scopes/ceilings.
    async fn pat(&self, scopes: &[&str]) -> String {
        let (id, secret, token) = tokens::mint("pat").expect("mint pat");
        self.auth_store
            .create_token(
                &id,
                NewToken {
                    user_id: self.user_id,
                    kind: TokenKind::Pat,
                    hashed_secret: self.token_hasher.hash_secret(&secret).expect("hash"),
                    scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                    name: "autostart-preflight-test".to_owned(),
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
        token
    }

    /// Seed a workspace row directly (no build ever enqueued) for the
    /// absent-latest-build path.
    async fn seed_workspace_without_builds(&self, name: &str, template_id: Uuid) -> Uuid {
        let workspace_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(workspace_id)
        .bind(self.organization_id)
        .bind(self.user_id)
        .bind(template_id)
        .bind(name)
        .execute(&self.pool)
        .await
        .expect("seed build-less workspace");
        workspace_id
    }
}

/// The matching case: target resolves to the pinned version and the carried
/// durable values satisfy the target's required schema — no warning.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn matching_carried_parameters_report_a_clean_preflight() {
    let Some(fx) = Fixture::start("preflight-match").await else {
        return;
    };
    let workspace_id = fx.create_and_stop("dev").await;
    fx.set_update_policy(workspace_id, "automatic").await;
    // v1 (still active, pinned by the latest build) requires `region`, and
    // the latest build carries `region=eu`: the next autostart passes.
    Fixture::seed_schemas(&fx.pool, fx.version_id, &["region"], &[]).await;
    fx.seed_carried_parameters(workspace_id, &[("region", "eu")]).await;

    let view = fx.preflight(workspace_id).await;
    assert_eq!(view["applicable"], json!(true));
    assert_eq!(view["automatic_updates"], json!("always"));
    assert_eq!(
        view["target_version_id"].as_str().expect("target"),
        fx.version_id.to_string(),
        "active == pinned resolves to the pinned version"
    );
    assert_eq!(view["outdated"], json!(false));
    assert_eq!(view["parameter_mismatch"], json!(false));
    assert_eq!(view["missing_parameters"], json!([]));
    assert_eq!(view["diagnostics"], json!([]));
    assert!(view["blocked_reason"].is_null());
    assert!(view["latest_build_id"].is_string());

    fx.finish().await;
}

/// The mismatch case: `automatic_updates=always` with a ready active version
/// that adds a newly required parameter. The upgrade carries nothing (the
/// enforcement re-collects parameters on a version change), so preflight
/// predicts the enqueue refusal before the autostart ever fails. A manual
/// update that supplies the value flips the answer back to clean.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn newly_required_parameter_on_the_upgrade_target_is_predicted() {
    let Some(fx) = Fixture::start("preflight-mismatch").await else {
        return;
    };
    let workspace_id = fx.create_and_stop("dev").await;
    fx.set_update_policy(workspace_id, "automatic").await;

    // v2 becomes active with `region` optional and `subnet` newly required.
    let v2 = Uuid::now_v7();
    fx.activate_version(v2, true).await;
    Fixture::seed_schemas(&fx.pool, v2, &["subnet"], &["region"]).await;
    fx.seed_carried_parameters(workspace_id, &[("region", "eu")]).await;

    let view = fx.preflight(workspace_id).await;
    assert_eq!(view["applicable"], json!(true));
    assert_eq!(
        view["target_version_id"].as_str().expect("target"),
        v2.to_string(),
        "automatic + ready active rides the upgrade"
    );
    assert_eq!(view["outdated"], json!(true));
    assert_eq!(view["parameter_mismatch"], json!(true));
    assert_eq!(
        view["missing_parameters"],
        json!(["subnet"]),
        "only the newly required parameter is missing; the optional one is not"
    );
    assert_eq!(view["diagnostics"][0]["field"], json!("subnet"));
    assert!(
        view["diagnostics"][0]["message"].as_str().is_some_and(|m| !m.is_empty()),
        "diagnostics carry the refusal message: {view}"
    );
    let rendered = view.to_string();
    assert!(!rendered.contains("\"eu\""), "carried values never reach the wire: {rendered}");

    // The guided manual update: pin the active version and supply the value.
    let response = fx
        .request_as(
            &fx.session_token.clone(),
            reqwest::Method::POST,
            &format!("/api/v1/workspaces/{workspace_id}/builds"),
            Some(json!({
                "transition": "start",
                "template_version_id": v2.to_string(),
                "rich_parameter_values": [
                    {"name": "region", "value": "eu"},
                    {"name": "subnet", "value": "10.0.0.0/24"}
                ],
            })),
        )
        .await;
    assert_eq!(
        response.status(),
        StatusCode::CREATED,
        "the manual update enqueues with the values: {view}"
    );
    fx.succeed_latest_build(workspace_id).await;

    let after = fx.preflight(workspace_id).await;
    assert_eq!(after["outdated"], json!(false));
    assert_eq!(
        after["parameter_mismatch"], json!(false),
        "the matching set now evaluates clean: {after}"
    );
    assert_eq!(after["missing_parameters"], json!([]));

    fx.finish().await;
}

/// Version selection honesty: an active version whose import has not
/// finished never rides the preflight's target — the autostart defers to the
/// pin, exactly like `ready_upgrade_target` promises.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unready_active_version_keeps_the_pinned_target() {
    let Some(fx) = Fixture::start("preflight-unready").await else {
        return;
    };
    let workspace_id = fx.create_and_stop("dev").await;
    fx.set_update_policy(workspace_id, "automatic").await;
    let v2 = Uuid::now_v7();
    fx.activate_version(v2, false).await;
    // Even with a guaranteed mismatch upstairs (required parameter, nothing
    // carried) the deferral must keep the target on the pin.
    Fixture::seed_schemas(&fx.pool, v2, &["subnet"], &[]).await;

    let view = fx.preflight(workspace_id).await;
    assert_eq!(view["applicable"], json!(true));
    assert_eq!(
        view["target_version_id"].as_str().expect("target"),
        fx.version_id.to_string(),
        "an unimported active version is not a target"
    );
    assert_eq!(view["outdated"], json!(false));
    assert_eq!(view["parameter_mismatch"], json!(false));

    fx.finish().await;
}

/// A workspace with no build has nothing carried and nothing pinned: the
/// target is the template active version (reported honestly, with required
/// parameters flagged), and without any active version the response names
/// the server's own refusal instead of inventing a version.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn absent_latest_build_targets_the_active_or_names_the_block() {
    let Some(fx) = Fixture::start("preflight-nobuild").await else {
        return;
    };
    Fixture::seed_schemas(&fx.pool, fx.version_id, &["region"], &[]).await;
    let workspace_id = fx.seed_workspace_without_builds("fresh", fx.template_id).await;
    fx.set_update_policy(workspace_id, "automatic").await;

    let view = fx.preflight(workspace_id).await;
    assert_eq!(view["applicable"], json!(true));
    assert!(view["latest_build_id"].is_null(), "no build was ever recorded");
    assert!(view["latest_version_id"].is_null());
    assert_eq!(
        view["target_version_id"].as_str().expect("target"),
        fx.version_id.to_string(),
        "with no pin the template active version is the target"
    );
    assert_eq!(view["outdated"], json!(false), "behind nothing is never behind");
    assert_eq!(view["parameter_mismatch"], json!(true));
    assert_eq!(view["missing_parameters"], json!(["region"]));

    // No pin, no active version: the refusal is surfaced, not guessed.
    let bare_template = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO templates (id, organization_id, name, provisioner, created_by) \
         VALUES ($1, $2, 'bare', 'terraform', $3)",
    )
    .bind(bare_template)
    .bind(fx.organization_id)
    .bind(fx.user_id)
    .execute(&fx.pool)
    .await
    .expect("seed bare template");
    let blocked = fx.seed_workspace_without_builds("blocked", bare_template).await;
    fx.set_update_policy(blocked, "automatic").await;
    let view = fx.preflight(blocked).await;
    assert_eq!(view["applicable"], json!(true));
    assert!(view["target_version_id"].is_null());
    assert!(
        view["blocked_reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("no active version")),
        "the server refusal is carried verbatim: {view}"
    );

    fx.finish().await;
}

/// Policy gating: anything other than `automatic_updates=always` answers
/// `applicable: false` with empty evaluation fields (nothing is inferred),
/// and an update-locked `always` workspace stays on its pin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn other_policies_stay_unevaluated_and_locks_keep_the_pin() {
    let Some(fx) = Fixture::start("preflight-policies").await else {
        return;
    };

    // Manual policy (the wire `never`): outdated in the view, but nothing
    // to preflight — the autostart stays on the pin.
    let manual = fx.create_and_stop("manual").await;
    let v2 = Uuid::now_v7();
    fx.activate_version(v2, true).await;
    Fixture::seed_schemas(&fx.pool, v2, &["subnet"], &[]).await;
    let view = fx.preflight(manual).await;
    assert_eq!(view["applicable"], json!(false));
    assert_eq!(view["automatic_updates"], json!("never"));
    assert_eq!(view["outdated"], json!(false));
    assert_eq!(view["parameter_mismatch"], json!(false));
    assert!(view["diagnostics"].is_array() && view["diagnostics"].as_array().is_some_and(Vec::is_empty));
    assert!(view["target_version_id"].is_null(), "no evaluation, no answer");

    // Automatic but update-locked: still the always path (applicable), yet
    // the policy defers to the pin, so nothing mismatches.
    let locked = fx.create_and_stop("locked").await;
    fx.set_update_policy(locked, "automatic").await;
    fx.set_lock_updates(locked, true).await;
    let view = fx.preflight(locked).await;
    assert_eq!(view["applicable"], json!(true));
    assert_eq!(view["lock_updates"], json!(true));
    assert_eq!(
        view["target_version_id"].as_str().expect("target"),
        fx.version_id.to_string(),
        "locked updates stay on the pin"
    );
    assert_eq!(view["outdated"], json!(false));
    assert_eq!(view["parameter_mismatch"], json!(false));

    fx.finish().await;
}

/// Read gates: workspace-read RBAC (a cross-org peer gets 404, never an
/// existence disclosure), the PAT `read` scope (a mutation-scoped-only
/// token gets 403), and the PAT resource ceiling (a pinned token reads only
/// its allowed workspace).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preflight_authorizes_like_the_workspace_read() {
    let Some(fx) = Fixture::start("preflight-authz").await else {
        return;
    };
    let workspace_id = fx.create_and_stop("dev").await;
    let other_id = fx.create_and_stop("other").await;
    fx.set_update_policy(workspace_id, "automatic").await;
    fx.set_update_policy(other_id, "automatic").await;

    // A peer outside the organization: the workspace stays invisible.
    let (status, _) = fx.preflight_as(&fx.peer_token.clone(), workspace_id).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "cross-org workspaces stay hidden");

    // A token without the plain `read` scope is refused by the scope check.
    let update_only = fx.pat(&["workspace:update"]).await;
    let (status, _) = fx.preflight_as(&update_only, workspace_id).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no read scope, no preflight");

    // A `read`-scoped PAT rides the owner floor and reads normally.
    let read_token = fx.pat(&["read"]).await;
    let (status, view) = fx.preflight_as(&read_token, workspace_id).await;
    assert_eq!(status, StatusCode::OK, "read scope authorizes: {view}");
    assert_eq!(view["applicable"], json!(true));

    // A resource-ceiled PAT only sees the pinned workspace.
    let pinned = fx.pat(&["read", &format!("resource:{other_id}")]).await;
    let (status, _) = fx.preflight_as(&pinned, workspace_id).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "the ceiling hides the rest");
    let (status, view) = fx.preflight_as(&pinned, other_id).await;
    assert_eq!(status, StatusCode::OK, "the pinned resource reads: {view}");

    fx.finish().await;
}

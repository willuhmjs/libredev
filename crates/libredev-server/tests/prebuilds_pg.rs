//! Real-Postgres tests for the R4.1 prebuilds lane: reconciler convergence,
//! expiry, backoff and the hard failure limit, claim semantics (oldest-first,
//! `SKIP LOCKED` concurrency, quota re-attribution), cold fallback on
//! ambiguous matches, RBAC organization isolation, and the scheduler's
//! pool-member exemption.
//!
//! The reconciler is driven directly (`sweep_once`); pool CRUD and the claim
//! endpoint are exercised over HTTP with the same harness the quota and
//! workspace tests use. Member builds are terminalized in SQL (like
//! `quota_pg.rs` does) and agents are seeded through the resource chain so
//! claim eligibility reads the real rows.

use std::{sync::Arc, time::Duration as StdDuration};

use axum::Router;
use chrono::{DateTime, Utc};
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::builds;
use libredev_server::prebuilds::reconciler::PrebuildReconciler;
use libredev_server::scheduler::{DbWorkspaceActions, Scheduler};
use libredev_server::workspaces;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

/// Fixed UUID seeded by migration 0012; read from the row anyway so the test
/// proves the seed rather than the constant.
const PREBUILDS_USERNAME: &str = "prebuilds";

struct Fix {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    ada_token: String,
    outsider_token: String,
    ada_id: Uuid,
    #[expect(
        dead_code,
        reason = "seeded so the outsider's membership is real; reads go through SQL"
    )]
    outsider_id: Uuid,
    organization_id: Uuid,
    template_id: Uuid,
    version_id: Uuid,
}

impl Fix {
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
            access_url: Some(url::Url::parse("http://prebuild.test/").expect("access url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);

        let (ada_id, ada_token) =
            seed_person(&auth_store, &auth, &pool, "ada", "ada@example.com").await;
        let (outsider_id, outsider_token) = seed_person(
            &auth_store,
            &auth,
            &pool,
            "outsider",
            "outsider@example.com",
        )
        .await;

        let organization_id = Uuid::now_v7();
        let other_org_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'primary'), ($2, 'other')")
            .bind(organization_id)
            .bind(other_org_id)
            .execute(&pool)
            .await
            .expect("seed organizations");
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(ada_id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed ada membership");
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(outsider_id)
            .bind(other_org_id)
            .execute(&pool)
            .await
            .expect("seed outsider membership");

        let (template_id, version_id) = seed_template(&pool, organization_id, ada_id, "dev").await;

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
                    .merge(builds::routes_with_log_poll(StdDuration::from_millis(20)))
                    .merge(libredev_server::prebuilds::handlers::routes())
                    .layer(AddExtensionLayer::new(auth))
                    .with_state(state.clone()),
            )
            .with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0")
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
            server,
            ada_token,
            outsider_token,
            ada_id,
            outsider_id,
            organization_id,
            template_id,
            version_id,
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

    async fn request(
        &self,
        token: &str,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut request = reqwest::Client::new()
            .request(method, format!("http://{}{path}", self.addr))
            .bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let value = response.json().await.unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    async fn put_pool(
        &self,
        token: &str,
        template_id: Uuid,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        self.request(
            token,
            reqwest::Method::PUT,
            &format!("/api/v1/templates/{template_id}/prebuild-pools"),
            Some(body),
        )
        .await
    }

    async fn claim(&self, token: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
        self.request(
            token,
            reqwest::Method::POST,
            "/api/v1/workspaces/claim-prebuild",
            Some(body),
        )
        .await
    }

    fn reconciler(&self, backoff_tick: StdDuration) -> PrebuildReconciler {
        PrebuildReconciler::new(self.pool.clone(), "http://prebuild.test/")
            .with_intervals(StdDuration::from_secs(1), backoff_tick)
    }

    async fn prebuilds_user_id(&self) -> Uuid {
        sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
            .bind(PREBUILDS_USERNAME)
            .fetch_one(&self.pool)
            .await
            .expect("prebuilds system user must be seeded by migration 0012")
    }

    async fn seed_preset(&self, version_id: Uuid, name: &str, parameters: &[(&str, &str)]) -> Uuid {
        let preset_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO template_presets (id, template_version_id, name)
             VALUES ($1, $2, $3)",
        )
        .bind(preset_id)
        .bind(version_id)
        .bind(name)
        .execute(&self.pool)
        .await
        .expect("seed preset");
        for (pname, pvalue) in parameters {
            sqlx::query(
                "INSERT INTO template_preset_parameters (preset_id, name, value)
                 VALUES ($1, $2, $3)",
            )
            .bind(preset_id)
            .bind(pname)
            .bind(pvalue)
            .execute(&self.pool)
            .await
            .expect("seed preset parameter");
        }
        preset_id
    }

    /// A preset parameterless preset for convergence tests.
    async fn seed_plain_preset(&self, name: &str) -> Uuid {
        self.seed_preset(self.version_id, name, &[]).await
    }

    async fn sweep(
        &self,
        backoff_tick: StdDuration,
    ) -> libredev_server::prebuilds::reconciler::SweepReport {
        self.reconciler(backoff_tick)
            .sweep_once()
            .await
            .expect("prebuild sweep")
    }

    /// Pool member (instance joined to its workspace) for assertions.
    async fn members(&self, pool_id: Uuid) -> Vec<(Uuid, Uuid, String)> {
        sqlx::query(
            "SELECT pi.id, pi.workspace_id, pi.state::text
             FROM prebuild_instances pi
             WHERE pi.pool_id = $1
             ORDER BY pi.created_at, pi.id",
        )
        .bind(pool_id)
        .fetch_all(&self.pool)
        .await
        .expect("list members")
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect()
    }

    /// Terminalize a member's build job; `error` non-empty marks it failed.
    /// `started_at` equals `completed_at` so the job carries zero uptime: a
    /// claim's quota settle then charges exactly the forecast cost, not the
    /// member's warm idle time.
    async fn terminalize_member_job(&self, workspace_id: Uuid, error: &str) {
        sqlx::query(
            "UPDATE provisioner_jobs j
             SET started_at = COALESCE(j.started_at, NOW()),
                 completed_at = NOW(),
                 error = $2
             FROM workspace_builds b
             WHERE b.job_id = j.id AND b.workspace_id = $1 AND b.build_number = 1",
        )
        .bind(workspace_id)
        .bind(error)
        .execute(&self.pool)
        .await
        .expect("terminalize member job");
    }

    /// Seed a ready agent on the member's build #1 job, and stamp the build's
    /// `daily_cost_ms` so the claim's quota forecast has a real cost.
    async fn promote_ready(&self, workspace_id: Uuid, cost_ms: i32) {
        let job_id: Uuid = sqlx::query_scalar(
            "SELECT job_id FROM workspace_builds WHERE workspace_id = $1 AND build_number = 1",
        )
        .bind(workspace_id)
        .fetch_one(&self.pool)
        .await
        .expect("member job");
        let resource = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspace_resources (id, job_id, transition, type, name)
             VALUES ($1, $2, 'start', 'docker_container', 'dev')",
        )
        .bind(resource)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("seed member resource");
        // Unique token hash: workspace_agents enforces an active-unique
        // index on auth_token_hash, so a constant seed value collides once
        // two members exist.
        let token_hash = Uuid::now_v7().as_bytes().to_vec();
        sqlx::query(
            "INSERT INTO workspace_agents
                 (id, resource_id, name, auth_token_hash, architecture,
                  operating_system, lifecycle_state, ready_at)
             VALUES ($1, $2, 'agent', $3, 'unknown', 'linux',
                     'ready', now())",
        )
        .bind(Uuid::now_v7())
        .bind(resource)
        .bind(&token_hash)
        .execute(&self.pool)
        .await
        .expect("seed ready member agent");
        sqlx::query("UPDATE workspace_builds SET daily_cost_ms = $2 WHERE workspace_id = $1")
            .bind(workspace_id)
            .bind(cost_ms)
            .execute(&self.pool)
            .await
            .expect("stamp member cost");
    }

    /// Create one ready member: pool sized 1, sweep, succeed the build with
    /// an agent, sweep again. Returns `(pool_id, workspace_id)`.
    async fn one_ready_member(&self, preset_id: Uuid) -> (Uuid, Uuid) {
        let (status, body) = self
            .put_pool(
                &self.ada_token,
                self.template_id,
                json!({ "preset_id": preset_id, "min_ready": 1, "max_ready": 1 }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "pool write: {body}");
        let pool_id: Uuid = body["id"].as_str().expect("pool id").parse().expect("uuid");
        let report = self.sweep(StdDuration::from_secs(3600)).await;
        assert_eq!(report.members_created, 1, "member must be created");
        let members = self.members(pool_id).await;
        assert_eq!(members.len(), 1);
        let workspace_id = members[0].1;
        self.terminalize_member_job(workspace_id, "").await;
        self.promote_ready(workspace_id, 4_000).await;
        let report = self.sweep(StdDuration::from_secs(3600)).await;
        assert_eq!(report.members_ready, 1, "member must promote to ready");
        (pool_id, workspace_id)
    }

    async fn consumed_ms(&self, owner_id: Uuid) -> Option<i64> {
        sqlx::query_scalar(
            "SELECT consumed_ms FROM quota_policies
             WHERE owner_id = $1 AND organization_id = $2",
        )
        .bind(owner_id)
        .bind(self.organization_id)
        .fetch_optional(&self.pool)
        .await
        .expect("read policy")
    }

    async fn seed_policy(&self, owner_id: Uuid, allowance_ms: i64) {
        sqlx::query(
            "INSERT INTO quota_policies
                 (owner_id, organization_id, allowance_ms, consumed_ms, fence_version)
             VALUES ($1, $2, $3, 0, 1)",
        )
        .bind(owner_id)
        .bind(self.organization_id)
        .bind(allowance_ms)
        .execute(&self.pool)
        .await
        .expect("seed policy");
    }

    async fn add_build_row(
        &self,
        workspace_id: Uuid,
        build_number: i32,
        transition: &str,
        deadline_at: Option<DateTime<Utc>>,
    ) {
        let job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  started_at, completed_at)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}'::jsonb,
                     now() - interval '5 minutes', now() - interval '4 minutes')",
        )
        .bind(job_id)
        .bind(self.organization_id)
        .bind(self.ada_id)
        .execute(&self.pool)
        .await
        .expect("seed sched job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, reason, job_id, deadline_at)
             VALUES ($1, $2, $3, $4, $5::workspace_transition, $6, 'initiator', $7, $8)",
        )
        .bind(Uuid::now_v7())
        .bind(workspace_id)
        .bind(self.version_id)
        .bind(build_number)
        .bind(transition)
        .bind(self.ada_id)
        .bind(job_id)
        .bind(deadline_at)
        .execute(&self.pool)
        .await
        .expect("seed sched build");
    }
}

async fn seed_person(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
    username: &str,
    email: &str,
) -> (Uuid, String) {
    let user = auth_store
        .create_user(email, username, "not-a-password-hash", Role::Member)
        .await
        .expect("create auth user");
    let issued = auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')")
        .bind(user.id)
        .bind(username)
        .bind(email)
        .execute(pool)
        .await
        .expect("seed user");
    (user.id, issued.token)
}

async fn seed_template(
    pool: &PgPool,
    organization_id: Uuid,
    creator_id: Uuid,
    name: &str,
) -> (Uuid, Uuid) {
    let template_id = Uuid::now_v7();
    let version_id = Uuid::now_v7();
    let import_job_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs
             (id, organization_id, initiator_id, job_type, provisioner, input,
              workspace_tags, completed_at)
         VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb,
                 '{\"scope\": \"organization\"}'::jsonb, now())",
    )
    .bind(import_job_id)
    .bind(organization_id)
    .bind(creator_id)
    .execute(pool)
    .await
    .expect("seed import job");
    let source_file_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
         VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
    )
    .bind(source_file_id)
    .bind(format!("seed-{version_id}"))
    .bind(creator_id)
    .bind(b"seed-source-archive".to_vec())
    .execute(pool)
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
    .bind(creator_id)
    .bind(import_job_id)
    .bind(source_file_id)
    .execute(pool)
    .await
    .expect("seed version");
    sqlx::query(
        "INSERT INTO templates
             (id, organization_id, name, provisioner, active_version_id, created_by)
         VALUES ($1, $2, $3, 'terraform', $4, $5)",
    )
    .bind(template_id)
    .bind(organization_id)
    .bind(name)
    .bind(version_id)
    .bind(creator_id)
    .execute(pool)
    .await
    .expect("seed template");
    (template_id, version_id)
}

// ---------------------------------------------------------------------------
// Reconciler
// ---------------------------------------------------------------------------

/// Convergence: an admin pool write is answered by creations owned by the
/// `prebuilds` system user through the standard enqueue path, promotions
/// happen when builds and agents land, a converged pool creates nothing more,
/// and pool deletion retires every live member through a delete build.
/// Pool creations also prove "creations charge nobody": no `quota_policies`
/// row is touched for the creator or the system user.
#[tokio::test]
async fn pool_crud_converges_and_deletes() {
    let Some(fix) = Fix::start("pb-converge").await else {
        return;
    };
    let preset_id = fix.seed_plain_preset("small").await;
    let system_id = fix.prebuilds_user_id().await;

    let (status, body) = fix
        .put_pool(
            &fix.ada_token,
            fix.template_id,
            json!({ "preset_id": preset_id, "min_ready": 2, "max_ready": 2 }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "pool write: {body}");
    let pool_id: Uuid = body["id"].as_str().expect("pool id").parse().expect("uuid");
    assert_eq!(body["min_ready"], json!(2));

    let (status, listed) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::GET,
            &format!("/api/v1/templates/{}/prebuild-pools", fix.template_id),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed.as_array().expect("list").len(), 1);

    let (status, status_view) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::GET,
            &format!(
                "/api/v1/templates/{}/prebuild-pools/status",
                fix.template_id
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(status_view[0]["status"], json!("healthy"));
    assert_eq!(status_view[0]["hard_failure_limit"], json!(10));
    assert_eq!(status_view[0]["in_window"], json!(true));

    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_created, 2, "desired 2 must be created");
    let members = fix.members(pool_id).await;
    assert_eq!(members.len(), 2);
    for (_, workspace_id, state) in &members {
        assert_eq!(state, "building");
        let initiator: Uuid =
            sqlx::query_scalar("SELECT initiator_id FROM workspace_builds WHERE workspace_id = $1")
                .bind(workspace_id)
                .fetch_one(&fix.pool)
                .await
                .expect("member build");
        assert_eq!(
            initiator, system_id,
            "member build #1 is initiated by the prebuilds user"
        );
        let is_prebuild: bool =
            sqlx::query_scalar("SELECT is_prebuild FROM workspaces WHERE id = $1")
                .bind(workspace_id)
                .fetch_one(&fix.pool)
                .await
                .expect("member row");
        assert!(is_prebuild);
    }
    assert_eq!(
        fix.consumed_ms(fix.ada_id).await,
        None,
        "pool creations must not touch the pool author's quota"
    );
    assert_eq!(
        fix.consumed_ms(system_id).await,
        None,
        "pool creations must not charge the system user either"
    );

    for (_, workspace_id, _) in &members {
        fix.terminalize_member_job(*workspace_id, "").await;
        fix.promote_ready(*workspace_id, 1_000).await;
    }
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_ready, 2);
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(
        (
            report.members_created,
            report.members_ready,
            report.members_deleted
        ),
        (0, 0, 0),
        "a converged pool is a no-op"
    );

    let (_, status_view) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::GET,
            &format!(
                "/api/v1/templates/{}/prebuild-pools/status",
                fix.template_id
            ),
            None,
        )
        .await;
    assert_eq!(status_view[0]["ready_count"], json!(2));

    let (status, _) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::DELETE,
            &format!(
                "/api/v1/templates/{}/prebuild-pools/{pool_id}",
                fix.template_id
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    for (_, workspace_id, state) in fix.members(pool_id).await {
        assert_eq!(state, "discarded");
        let (deleting, delete_builds): (Option<DateTime<Utc>>, i64) = sqlx::query_as(
            "SELECT w.deleting_at,
                    (SELECT count(*) FROM workspace_builds b
                      WHERE b.workspace_id = w.id AND b.transition = 'delete')
             FROM workspaces w WHERE w.id = $1",
        )
        .bind(workspace_id)
        .fetch_one(&fix.pool)
        .await
        .expect("member delete state");
        assert!(deleting.is_some(), "retired members are being deleted");
        assert_eq!(delete_builds, 1, "retirement went through a delete build");
    }
    fix.finish().await;
}

/// A ready member whose TTL lapsed is retired (discarded + delete build).
#[tokio::test]
async fn expired_member_is_retired() {
    let Some(fix) = Fix::start("pb-expiry").await else {
        return;
    };
    let preset_id = fix.seed_plain_preset("small").await;
    let (pool_id, workspace_id) = fix.one_ready_member(preset_id).await;
    sqlx::query("UPDATE prebuild_instances SET expires_at = now() - interval '1 minute'")
        .execute(&fix.pool)
        .await
        .expect("expire member");

    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_deleted, 1);
    assert_eq!(fix.members(pool_id).await[0].2, "discarded");
    let delete_builds: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_builds WHERE workspace_id = $1 AND transition = 'delete'",
    )
    .bind(workspace_id)
    .fetch_one(&fix.pool)
    .await
    .expect("delete builds");
    assert_eq!(delete_builds, 1);
    fix.finish().await;
}

/// Failure handling: a failed member build flips the pool to `backoff` and
/// re-arms after `last_failure_at + failure_count * backoff_tick`; reaching
/// the hard limit freezes creation (`hard_limited`) until an admin rewrites
/// the pool.
#[tokio::test]
async fn backoff_rearms_and_hard_limit_freezes() {
    let Some(fix) = Fix::start("pb-backoff").await else {
        return;
    };
    let preset_id = fix.seed_plain_preset("small").await;
    let (status, body) = fix
        .put_pool(
            &fix.ada_token,
            fix.template_id,
            json!({ "preset_id": preset_id, "min_ready": 1, "max_ready": 1 }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "pool write: {body}");
    let pool_id: Uuid = body["id"].as_str().expect("pool id").parse().expect("uuid");

    fix.sweep(StdDuration::from_secs(3600)).await;
    let (pool_status, failure_count): (String, i32) =
        sqlx::query_as("SELECT status, failure_count FROM prebuild_pools WHERE id = $1")
            .bind(pool_id)
            .fetch_one(&fix.pool)
            .await
            .expect("pool row");
    assert_eq!((pool_status.as_str(), failure_count), ("healthy", 0));

    let member = fix.members(pool_id).await.remove(0);
    fix.terminalize_member_job(member.1, "provisioner exploded")
        .await;
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.failures_counted, 1);
    assert_eq!(report.members_created, 0, "backoff window blocks creates");
    let (pool_status, failure_count): (String, i32) =
        sqlx::query_as("SELECT status, failure_count FROM prebuild_pools WHERE id = $1")
            .bind(pool_id)
            .fetch_one(&fix.pool)
            .await
            .expect("pool row");
    assert_eq!((pool_status.as_str(), failure_count), ("backoff", 1));

    // Linear backoff elapsed (`1 * 3600 s`): the next tick re-arms and fills.
    sqlx::query(
        "UPDATE prebuild_pools SET last_failure_at = now() - interval '2 hours' WHERE id = $1",
    )
    .bind(pool_id)
    .execute(&fix.pool)
    .await
    .expect("age backoff");
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_created, 1, "backoff expiry refills the pool");
    let (pool_status, failure_count): (String, i32) =
        sqlx::query_as("SELECT status, failure_count FROM prebuild_pools WHERE id = $1")
            .bind(pool_id)
            .fetch_one(&fix.pool)
            .await
            .expect("pool row");
    assert_eq!((pool_status.as_str(), failure_count), ("healthy", 0));

    // One failure short of the limit, then one more failure freezes it.
    sqlx::query("UPDATE prebuild_pools SET failure_count = 9 WHERE id = $1")
        .bind(pool_id)
        .execute(&fix.pool)
        .await
        .expect("prime failure count");
    // The refilled member, not the round-1 discarded row: only the live
    // building member's failure counts toward the limit.
    let member = fix
        .members(pool_id)
        .await
        .into_iter()
        .find(|(_, _, state)| state == "building")
        .expect("building member after refill");
    fix.terminalize_member_job(member.1, "again").await;
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_created, 0);
    let pool_status: String = sqlx::query_scalar("SELECT status FROM prebuild_pools WHERE id = $1")
        .bind(pool_id)
        .fetch_one(&fix.pool)
        .await
        .expect("pool row");
    assert_eq!(pool_status, "hard_limited");

    // Even an elapsed backoff window must not revive a hard-limited pool.
    sqlx::query(
        "UPDATE prebuild_pools SET last_failure_at = now() - interval '1 day' WHERE id = $1",
    )
    .bind(pool_id)
    .execute(&fix.pool)
    .await
    .expect("age backoff");
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_created, 0, "hard_limited stays frozen");

    // The admin write is the only exit: same PUT re-arms the pool.
    let (status, body) = fix
        .put_pool(
            &fix.ada_token,
            fix.template_id,
            json!({ "preset_id": preset_id, "min_ready": 1, "max_ready": 1 }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "admin re-arm write: {body}");
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_created, 1, "admin write exits hard_limited");
    fix.finish().await;
}

// ---------------------------------------------------------------------------
// Claim
// ---------------------------------------------------------------------------

/// The happy-path claim: oldest ready member wins, ownership and quota move
/// to the claimer inside the claim transaction, and the claim build belongs
/// to the claimer while build #1 keeps its `prebuilds` attribution.
#[tokio::test]
async fn claim_reassigns_oldest_member_and_moves_quota() {
    let Some(fix) = Fix::start("pb-claim").await else {
        return;
    };
    let system_id = fix.prebuilds_user_id().await;
    let preset_id = fix
        .seed_preset(fix.version_id, "small", &[("region", "eu")])
        .await;
    fix.seed_policy(fix.ada_id, 10_000_000).await;

    // Two members; the second seeded is backdated so it becomes the oldest.
    let (status, body) = fix
        .put_pool(
            &fix.ada_token,
            fix.template_id,
            json!({ "preset_id": preset_id, "min_ready": 2, "max_ready": 2 }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "pool write: {body}");
    let pool_id: Uuid = body["id"].as_str().expect("pool id").parse().expect("uuid");
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_created, 2);
    let members = fix.members(pool_id).await;
    let (first_member_id, older_ws, _) = (members[0].0, members[0].1, &members[0].2);
    for (_, workspace_id, _) in &members {
        fix.terminalize_member_job(*workspace_id, "").await;
        fix.promote_ready(*workspace_id, 4_000).await;
    }
    sqlx::query(
        "UPDATE prebuild_instances SET created_at = created_at - interval '1 hour' WHERE id = $1",
    )
    .bind(first_member_id)
    .execute(&fix.pool)
    .await
    .expect("backdate older member");
    assert_eq!(
        fix.sweep(StdDuration::from_secs(3600)).await.members_ready,
        2
    );
    assert_eq!(
        fix.consumed_ms(fix.ada_id).await,
        Some(0),
        "pool traffic must not consume the claimer's budget"
    );

    let (status, view) = fix
        .claim(
            &fix.ada_token,
            json!({
                "template_id": fix.template_id,
                "preset_id": preset_id,
                "name": "warmie",
                "parameters": [{ "name": "region", "value": "eu" }],
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "claim: {view}");
    let claimed_ws: Uuid = view["id"].as_str().expect("id").parse().expect("uuid");
    assert_eq!(
        claimed_ws, older_ws,
        "oldest ready member wins (SKIP LOCKED order)"
    );
    assert_eq!(view["is_prebuild"], json!(false));
    assert_eq!(view["name"], json!("warmie"));
    assert_eq!(view["owner"]["id"], json!(fix.ada_id.to_string()));

    let row: (String, Option<Uuid>, bool, Uuid) = sqlx::query_as(
        "SELECT pi.state::text, pi.claimed_by, w.is_prebuild_claim,
                (SELECT initiator_id FROM workspace_builds
                  WHERE workspace_id = w.id AND build_number = 2)
         FROM prebuild_instances pi
         JOIN workspaces w ON w.id = pi.workspace_id
         WHERE pi.id = $1",
    )
    .bind(first_member_id)
    .fetch_one(&fix.pool)
    .await
    .expect("claimed rows");
    assert_eq!(row.0, "claimed");
    assert_eq!(row.1, Some(fix.ada_id));
    assert!(row.2, "claimed workspaces carry is_prebuild_claim");
    assert_eq!(row.3, fix.ada_id, "claim build belongs to the claimer");

    // Attribution after claim: build #1 keeps the prebuilds user forever.
    let first_initiator: Uuid = sqlx::query_scalar(
        "SELECT initiator_id FROM workspace_builds WHERE workspace_id = $1 AND build_number = 1",
    )
    .bind(older_ws)
    .fetch_one(&fix.pool)
    .await
    .expect("build #1");
    assert_eq!(first_initiator, system_id);

    // Quota moved inside the claim transaction: the claimer now reserves the
    // member's forecast daily cost, and the claim build carries the stamp.
    assert_eq!(
        fix.consumed_ms(fix.ada_id).await,
        Some(4_000),
        "claim consumes the claimer's quota"
    );
    let claim_cost: i32 = sqlx::query_scalar(
        "SELECT daily_cost_ms FROM workspace_builds WHERE workspace_id = $1 AND build_number = 2",
    )
    .bind(older_ws)
    .fetch_one(&fix.pool)
    .await
    .expect("claim build cost");
    assert_eq!(claim_cost, 4_000, "the claim build carries the reservation");
    let claim_preset: Option<Uuid> = sqlx::query_scalar(
        "SELECT preset_id FROM workspace_builds WHERE workspace_id = $1 AND build_number = 2",
    )
    .bind(older_ws)
    .fetch_one(&fix.pool)
    .await
    .expect("claim build preset");
    assert_eq!(claim_preset, Some(preset_id));
    assert_eq!(
        fix.consumed_ms(system_id).await,
        None,
        "the system user is never charged"
    );
    fix.finish().await;
}

/// Two concurrent claims must never receive the same member: `SKIP LOCKED`
/// hands each transaction a different row.
#[tokio::test]
async fn concurrent_claims_never_share_a_member() {
    let Some(fix) = Fix::start("pb-concurrent").await else {
        return;
    };
    let preset_id = fix.seed_plain_preset("small").await;
    let (status, body) = fix
        .put_pool(
            &fix.ada_token,
            fix.template_id,
            json!({ "preset_id": preset_id, "min_ready": 2, "max_ready": 2 }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "pool write: {body}");
    let pool_id: Uuid = body["id"].as_str().expect("pool id").parse().expect("uuid");
    fix.sweep(StdDuration::from_secs(3600)).await;
    for (_, workspace_id, _) in fix.members(pool_id).await {
        fix.terminalize_member_job(workspace_id, "").await;
        fix.promote_ready(workspace_id, 0).await;
    }
    fix.sweep(StdDuration::from_secs(3600)).await;
    // Claims charge the claimer inside the claim transaction; without a
    // policy the zero-default allowance refuses even the idle-time settle.
    fix.seed_policy(fix.ada_id, 3_600_000).await;

    let first = fix.claim(
        &fix.ada_token,
        json!({ "template_id": fix.template_id, "preset_id": preset_id, "name": "first" }),
    );
    let second = fix.claim(
        &fix.ada_token,
        json!({ "template_id": fix.template_id, "preset_id": preset_id, "name": "second" }),
    );
    let (r1, r2) = tokio::join!(first, second);
    assert_eq!(r1.0, StatusCode::OK, "claim one: {}", r1.1);
    assert_eq!(r2.0, StatusCode::OK, "claim two: {}", r2.1);
    let id1: Uuid = r1.1["id"].as_str().expect("id1").parse().expect("uuid");
    let id2: Uuid = r2.1["id"].as_str().expect("id2").parse().expect("uuid");
    assert_ne!(id1, id2, "the same member must never be claimed twice");
    let claimed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM prebuild_instances WHERE pool_id = $1 AND state = 'claimed'",
    )
    .bind(pool_id)
    .fetch_one(&fix.pool)
    .await
    .expect("count claimed");
    assert_eq!(claimed, 2);
    fix.finish().await;
}

/// Largest-exact-subset matching: a request that matches two presets
/// equally, or matches none, cold-creates instead of guessing.
#[tokio::test]
async fn ambiguous_and_mismatched_requests_fall_back_cold() {
    let Some(fix) = Fix::start("pb-ambiguous").await else {
        return;
    };
    let preset_a = fix
        .seed_preset(fix.version_id, "a", &[("region", "eu")])
        .await;
    let preset_b = fix
        .seed_preset(fix.version_id, "b", &[("region", "eu"), ("size", "s")])
        .await;
    for preset_id in [preset_a, preset_b] {
        let (status, body) = fix
            .put_pool(
                &fix.ada_token,
                fix.template_id,
                json!({ "preset_id": preset_id, "min_ready": 1, "max_ready": 1 }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "pool write: {body}");
    }
    fix.sweep(StdDuration::from_secs(3600)).await;
    let building: i64 =
        sqlx::query_scalar("SELECT count(*) FROM prebuild_instances WHERE state = 'building'")
            .fetch_one(&fix.pool)
            .await
            .expect("count");
    assert_eq!(building, 2);
    for workspace_id in fix
        .pool_members_all()
        .await
        .into_iter()
        .map(|(_, workspace)| workspace)
    {
        fix.terminalize_member_job(workspace_id, "").await;
        fix.promote_ready(workspace_id, 0).await;
    }
    fix.sweep(StdDuration::from_secs(3600)).await;

    // `region=eu` matches both presets at score 1 -> ambiguous -> cold.
    let (status, view) = fix
        .claim(
            &fix.ada_token,
            json!({
                "template_id": fix.template_id,
                "name": "coldie",
                "parameters": [{ "name": "region", "value": "eu" }],
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "cold fallback: {view}");
    assert_eq!(view["is_prebuild"], json!(false));
    let claimed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM prebuild_instances WHERE state = 'claimed'")
            .fetch_one(&fix.pool)
            .await
            .expect("count claimed");
    assert_eq!(claimed, 0, "an ambiguous match must not claim anything");
    let cold_id: Uuid = view["id"].as_str().expect("id").parse().expect("uuid");
    let cold_builds: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_builds WHERE workspace_id = $1 AND initiator_id = $2",
    )
    .bind(cold_id)
    .bind(fix.ada_id)
    .fetch_one(&fix.pool)
    .await
    .expect("cold build");
    assert_eq!(
        cold_builds, 1,
        "the fallback is the claimer's own first build"
    );

    // No preset agrees with `region=mars` -> also cold.
    let (status, _) = fix
        .claim(
            &fix.ada_token,
            json!({
                "template_id": fix.template_id,
                "name": "coldie2",
                "parameters": [{ "name": "region", "value": "mars" }],
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let claimed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM prebuild_instances WHERE state = 'claimed'")
            .fetch_one(&fix.pool)
            .await
            .expect("count claimed");
    assert_eq!(claimed, 0);
    fix.finish().await;
}

impl Fix {
    /// Every member row's (id, workspace) across all pools (helper for the
    /// ambiguous test's two-pool setup).
    async fn pool_members_all(&self) -> Vec<(Uuid, Uuid)> {
        sqlx::query("SELECT id, workspace_id FROM prebuild_instances ORDER BY created_at, id")
            .fetch_all(&self.pool)
            .await
            .expect("all members")
            .iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// RBAC and scheduler exemption
// ---------------------------------------------------------------------------

/// Organization isolation on the pool API and the claim path.
#[tokio::test]
async fn pool_api_and_claims_are_org_isolated() {
    let Some(fix) = Fix::start("pb-rbac").await else {
        return;
    };
    let preset_id = fix.seed_plain_preset("small").await;
    let (status, _) = fix
        .put_pool(
            &fix.ada_token,
            fix.template_id,
            json!({ "preset_id": preset_id, "min_ready": 1, "max_ready": 1 }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = fix
        .request(
            &fix.outsider_token,
            reqwest::Method::GET,
            &format!("/api/v1/templates/{}/prebuild-pools", fix.template_id),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "outsiders cannot read pools");

    let (status, _) = fix
        .put_pool(
            &fix.outsider_token,
            fix.template_id,
            json!({ "preset_id": preset_id, "min_ready": 5, "max_ready": 5 }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "outsiders cannot write pools"
    );

    // Even with a ready member, an outsider's claim cannot see the pool and
    // the cold fallback then fails the workspace-create org gate (404).
    fix.sweep(StdDuration::from_secs(3600)).await;
    let (status, body) = fix
        .claim(
            &fix.outsider_token,
            json!({ "template_id": fix.template_id, "name": "steal-me" }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "outsider claim: {body}");
    let claimed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM prebuild_instances WHERE state = 'claimed'")
            .fetch_one(&fix.pool)
            .await
            .expect("count claimed");
    assert_eq!(claimed, 0);
    fix.finish().await;
}

/// Pool members are invisible to the lifecycle scheduler: an autostop-eligible
/// member gets no stop build while an identical human workspace does.
#[tokio::test]
async fn scheduler_exempts_pool_members() {
    let Some(fix) = Fix::start("pb-scheduler").await else {
        return;
    };
    let now = Utc::now();
    let control = Uuid::now_v7();
    let member = Uuid::now_v7();
    for (id, name, is_prebuild) in [
        (control, "sched-control", false),
        (member, "sched-member", true),
    ] {
        sqlx::query(
            "INSERT INTO workspaces
                 (id, organization_id, owner_id, template_id, name, is_prebuild)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(id)
        .bind(fix.organization_id)
        .bind(fix.ada_id)
        .bind(fix.template_id)
        .bind(name)
        .bind(is_prebuild)
        .execute(&fix.pool)
        .await
        .expect("seed workspace");
        // A succeeded start whose deadline lapsed: the autostop condition.
        fix.add_build_row(id, 1, "start", Some(now - chrono::Duration::minutes(10)))
            .await;
    }

    let actions = Arc::new(DbWorkspaceActions::new(
        fix.pool.clone(),
        "http://sched.test/",
    ));
    let scheduler = Scheduler::new(fix.pool.clone(), actions);
    let report = scheduler
        .sweep_once(now, 10)
        .await
        .expect("scheduler sweep");
    assert_eq!(report.acted, 1, "only the human workspace is acted on");

    let member_builds: i64 =
        sqlx::query_scalar("SELECT count(*) FROM workspace_builds WHERE workspace_id = $1")
            .bind(member)
            .fetch_one(&fix.pool)
            .await
            .expect("member builds");
    assert_eq!(member_builds, 1, "the pool member received no stop build");
    fix.finish().await;
}

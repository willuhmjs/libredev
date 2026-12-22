//! Real-Postgres tests for R3.2 build-time quota enforcement and the quota
//! API (spec 33 R3.2; C04 uptime milliseconds).
//!
//! Enforcement is exercised through its live seams: HTTP build creation and
//! the scheduler sweep for the API paths, and the exported
//! [`libredev_server::quotas::enforce`] entry points on a caller-held
//! transaction for the settle arithmetic, the lock-timeout contract, and the
//! same-transaction rollback claim. Jobs are terminalized in SQL the way
//! `workspaces_pg.rs` and `scheduler_pg.rs` do; the quota ledger is read
//! straight from `quota_policies` and `audit_logs`.

use std::{sync::Arc, time::Duration as StdDuration};

use axum::Router;
use chrono::{DateTime, Duration, Utc};
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::builds;
use libredev_server::quotas::enforce::{enforce_start_tx, set_lock_timeout_ms, settle_stop_tx};
use libredev_server::scheduler::{DbWorkspaceActions, Scheduler};
use libredev_server::workspaces;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection as _, PgPool, Row, Transaction};
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct Fix {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    ada_token: String,
    reader_token: String,
    outsider_token: String,
    ada_id: Uuid,
    reader_id: Uuid,
    outsider_id: Uuid,
    organization_id: Uuid,
    #[expect(
        dead_code,
        reason = "seeded so the outsider's membership is real; reads go through SQL"
    )]
    other_org_id: Uuid,
    template_id: Uuid,
    version_id: Uuid,
    #[expect(dead_code, reason = "companion template for the outsider organization")]
    other_template_id: Uuid,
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
            access_url: Some(url::Url::parse("http://quota.test/").expect("access url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);

        // ada owns the workspaces; reader and outsider cover the quota API
        // RBAC matrix (org reader role vs organization outsider).
        let (ada_id, ada_token) =
            seed_person(&auth_store, &auth, &pool, "ada", "ada@example.com").await;
        let (reader_id, reader_token) =
            seed_person(&auth_store, &auth, &pool, "reader", "reader@example.com").await;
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
        for user_id in [ada_id, reader_id] {
            sqlx::query(
                "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
            )
            .bind(user_id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        }
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(outsider_id)
            .bind(other_org_id)
            .execute(&pool)
            .await
            .expect("seed outsider membership");

        let (template_id, version_id) = seed_template(&pool, organization_id, ada_id, "dev").await;
        let (other_template_id, _) =
            seed_template(&pool, other_org_id, outsider_id, "elsewhere").await;

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        state.audit = Arc::new(libredev_server::audit::AuditRecorder::new(Arc::new(
            libredev_server::audit::SqlAuditStore::new(pool.clone()),
        )));
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
                    .merge(builds::routes_with_log_poll(StdDuration::from_millis(20)))
                    .merge(libredev_server::quotas::routes())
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
            reader_token,
            outsider_token,
            ada_id,
            reader_id,
            outsider_id,
            organization_id,
            other_org_id,
            template_id,
            version_id,
            other_template_id,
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

    async fn post_build(
        &self,
        token: &str,
        workspace_id: Uuid,
        transition: &str,
    ) -> (StatusCode, serde_json::Value) {
        self.request(
            token,
            reqwest::Method::POST,
            &format!("/api/v1/workspaces/{workspace_id}/builds"),
            Some(json!({ "transition": transition })),
        )
        .await
    }

    async fn create_workspace_as(
        &self,
        token: &str,
        name: &str,
        template_id: Uuid,
    ) -> (StatusCode, serde_json::Value) {
        self.request(
            token,
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({ "name": name, "template_id": template_id })),
        )
        .await
    }

    async fn seed_policy(&self, owner_id: Uuid, allowance_ms: i64, consumed_ms: i64) {
        sqlx::query(
            "INSERT INTO quota_policies
                 (owner_id, organization_id, allowance_ms, consumed_ms, fence_version)
             VALUES ($1, $2, $3, $4, 1)",
        )
        .bind(owner_id)
        .bind(self.organization_id)
        .bind(allowance_ms)
        .bind(consumed_ms)
        .execute(&self.pool)
        .await
        .expect("seed policy");
    }

    async fn read_policy(&self, owner_id: Uuid) -> Option<(i64, i64, i64)> {
        sqlx::query(
            "SELECT allowance_ms, consumed_ms, fence_version FROM quota_policies
             WHERE owner_id = $1 AND organization_id = $2",
        )
        .bind(owner_id)
        .bind(self.organization_id)
        .fetch_optional(&self.pool)
        .await
        .expect("read policy")
        .map(|row| (row.get(0), row.get(1), row.get(2)))
    }

    /// A workspace seeded straight in SQL (like `scheduler_pg.rs` does),
    /// owned by ada in the primary organization.
    async fn add_workspace(&self, name: &str, is_prebuild: bool) -> Uuid {
        let workspace_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces
                 (id, organization_id, owner_id, template_id, name, autostart_cron,
                  next_start_at, last_used_at, is_prebuild)
             VALUES ($1, $2, $3, $4, $5, $6, $7, now(), $8)",
        )
        .bind(workspace_id)
        .bind(self.organization_id)
        .bind(self.ada_id)
        .bind(self.template_id)
        .bind(name)
        .bind(Option::<String>::None)
        .bind(Option::<DateTime<Utc>>::None)
        .bind(is_prebuild)
        .execute(&self.pool)
        .await
        .expect("seed workspace");
        workspace_id
    }

    /// One build with its provisioner job terminalized. `cost_ms` stamps
    /// `workspace_builds.daily_cost_ms`, which is the reservation ledger the
    /// enforcement path reads.
    async fn complete_build_job(&self, workspace_id: Uuid, build_number: i32) {
        sqlx::query(
            "UPDATE provisioner_jobs j
             SET started_at = COALESCE(j.started_at, NOW() - INTERVAL '2 minutes'),
                 completed_at = NOW()
             FROM workspace_builds b
             WHERE b.job_id = j.id AND b.workspace_id = $1 AND b.build_number = $2",
        )
        .bind(workspace_id)
        .bind(build_number)
        .execute(&self.pool)
        .await
        .expect("finish build job");
    }

    async fn add_build(
        &self,
        workspace_id: Uuid,
        build_number: i32,
        transition: &str,
        completed_at: Option<DateTime<Utc>>,
        cost_ms: i32,
    ) {
        let job_id = Uuid::now_v7();
        let (started_at, error) = match completed_at {
            Some(at) => (Some(at - Duration::minutes(1)), ""),
            None => (None, ""),
        };
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  started_at, completed_at, error)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}'::jsonb, $4, $5, $6)",
        )
        .bind(job_id)
        .bind(self.organization_id)
        .bind(self.ada_id)
        .bind(started_at)
        .bind(completed_at)
        .bind(error)
        .execute(&self.pool)
        .await
        .expect("seed job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, reason, job_id, daily_cost_ms)
             VALUES ($1, $2, $3, $4, $5::workspace_transition, $6, 'initiator', $7, $8)",
        )
        .bind(Uuid::now_v7())
        .bind(workspace_id)
        .bind(self.version_id)
        .bind(build_number)
        .bind(transition)
        .bind(self.ada_id)
        .bind(job_id)
        .bind(cost_ms)
        .execute(&self.pool)
        .await
        .expect("seed build");
    }

    async fn build_count(&self, workspace_id: Uuid) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM workspace_builds WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_one(&self.pool)
            .await
            .expect("count builds")
    }

    async fn quota_audit_kinds(&self) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT additional_values->'additional_fields'->>'kind' FROM audit_logs
             WHERE resource_type = 'workspace'
               AND additional_values->'additional_fields'->>'kind' IN
                   ('quota_reserved', 'quota_settled', 'quota_cost_unknown')
             ORDER BY created_at",
        )
        .fetch_all(&self.pool)
        .await
        .expect("read quota audit rows")
    }

    async fn assign_org_role(&self, user_id: Uuid, grants: &[(&str, &str)]) {
        let role_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO roles (id, organization_id, name, display_name)
             VALUES ($1, $2, $3, 'quota test role')",
        )
        .bind(role_id)
        .bind(self.organization_id)
        .bind(format!("quota-role-{role_id}"))
        .execute(&self.pool)
        .await
        .expect("seed role");
        for (resource_type, action) in grants {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
                 VALUES ($1, 'org', 'allow', $2, $3)",
            )
            .bind(role_id)
            .bind(resource_type)
            .bind(action)
            .execute(&self.pool)
            .await
            .expect("seed grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id)
             VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(user_id)
        .bind(self.organization_id)
        .execute(&self.pool)
        .await
        .expect("seed assignment");
        libredev_server::authorization::invalidate_role_cache();
    }

    /// A live group (plus a deleted one that must never count) carrying
    /// `quota_allowance_ms` for ada.
    async fn seed_group_allowance(&self, allowance_ms: i64) {
        let group_id = Uuid::now_v7();
        let deleted_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO groups (id, organization_id, name, quota_allowance_ms)
             VALUES ($1, $2, 'budget', $3), ($4, $2, 'ghost', 9_000_000)",
        )
        .bind(group_id)
        .bind(self.organization_id)
        .bind(allowance_ms)
        .bind(deleted_id)
        .execute(&self.pool)
        .await
        .expect("seed groups");
        sqlx::query("UPDATE groups SET deleted_at = now() WHERE id = $1")
            .bind(deleted_id)
            .execute(&self.pool)
            .await
            .expect("soft-delete group");
        sqlx::query("INSERT INTO group_members (user_id, group_id) VALUES ($1, $2), ($1, $3)")
            .bind(self.ada_id)
            .bind(group_id)
            .bind(deleted_id)
            .execute(&self.pool)
            .await
            .expect("seed group membership");
    }

    /// Run `body` on a transaction holding the workspace row lock, matching
    /// the fixed lock order the enforcement module documents. `commit`
    /// persists whatever the body wrote; dropping the transaction (the
    /// `false` path) is itself the rollback under test.
    async fn on_locked_tx<T, F, Fut>(&self, workspace_id: Uuid, commit: bool, body: F) -> T
    where
        F: FnOnce(Transaction<'static, sqlx::Postgres>, Uuid) -> Fut,
        Fut: std::future::Future<Output = (T, Transaction<'static, sqlx::Postgres>)>,
    {
        let mut tx = self.pool.begin().await.expect("begin");
        sqlx::query("SELECT id FROM workspaces WHERE id = $1 FOR UPDATE")
            .bind(workspace_id)
            .fetch_optional(&mut *tx)
            .await
            .expect("lock workspace");
        let (value, tx) = body(tx, workspace_id).await;
        if commit {
            tx.commit().await.expect("commit");
        } else {
            drop(tx);
        }
        value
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

fn base() -> DateTime<Utc> {
    use chrono::Timelike as _;
    let now = Utc::now().naive_utc();
    let time = now.time();
    let truncated =
        chrono::NaiveTime::from_hms_opt(time.hour(), time.minute(), 0).expect("valid time");
    chrono::DateTime::from_naive_utc_and_offset(now.date().and_time(truncated), Utc)
}

// ---------------------------------------------------------------------------
// Boundary enforcement at build creation
// ---------------------------------------------------------------------------

/// Spend equal to the allowance passes; one millisecond more is a 429
/// `QUOTA_EXCEEDED` that leaves no build, no consumption write, and no
/// quota audit behind (spec 33 R3.2 exact-boundary test).
#[tokio::test]
async fn start_build_enforces_exact_boundary() {
    let Some(fix) = Fix::start("quota-boundary").await else {
        return;
    };
    // Stopped workspace whose last start cost 500 ms (the forecast a new
    // start charges), consumed 500 of a 1000 ms allowance: 500 + 500 == 1000.
    let now = base();
    let ws = fix.add_workspace("exact", false).await;
    fix.add_build(ws, 1, "start", Some(now - Duration::hours(2)), 500)
        .await;
    fix.add_build(ws, 2, "stop", Some(now - Duration::hours(1)), 0)
        .await;
    fix.seed_policy(fix.ada_id, 1_000, 500).await;

    let (status, body) = fix.post_build(&fix.ada_token, ws, "start").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (allowance, consumed, fence) = fix.read_policy(fix.ada_id).await.expect("policy");
    assert_eq!((allowance, consumed), (1_000, 1_000));
    assert_eq!(fence, 2, "the consumption write bumps the fence");
    assert_eq!(fix.build_count(ws).await, 3);
    assert_eq!(
        fix.quota_audit_kinds().await,
        vec!["quota_reserved".to_owned()]
    );
    // The reservation is stamped on the new build row (the settle ledger).
    let stamped: i32 = sqlx::query_scalar(
        "SELECT daily_cost_ms FROM workspace_builds WHERE workspace_id = $1 AND build_number = 3",
    )
    .bind(ws)
    .fetch_one(&fix.pool)
    .await
    .expect("read stamped cost");
    assert_eq!(stamped, 500);

    // One millisecond over: consumed 501, same forecast 500 > 1000 - 501.
    // Build 3's job must complete first: the active-build guard rejects any
    // enqueue while the previous job is unfinished, before quota runs.
    fix.complete_build_job(ws, 3).await;
    fix.add_build(ws, 4, "stop", Some(Utc::now()), 0).await;
    sqlx::query(
        "UPDATE quota_policies SET consumed_ms = 501, fence_version = fence_version + 1
         WHERE owner_id = $1 AND organization_id = $2",
    )
    .bind(fix.ada_id)
    .bind(fix.organization_id)
    .execute(&fix.pool)
    .await
    .expect("nudge consumption over the boundary");
    let audits_before = fix.quota_audit_kinds().await.len();
    let (status, body) = fix.post_build(&fix.ada_token, ws, "start").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["code"].as_str(), Some("QUOTA_EXCEEDED"));
    assert_eq!(fix.build_count(ws).await, 4, "rejection inserts no build");
    let (allowance, consumed, fence) = fix.read_policy(fix.ada_id).await.expect("policy");
    assert_eq!((allowance, consumed, fence), (1_000, 501, 3));
    assert_eq!(
        fix.quota_audit_kinds().await.len(),
        audits_before,
        "the rejected transaction wrote no audit row"
    );
    fix.finish().await;
}

/// An unknown resource cost never blocks (C04): the first start of a
/// workspace with no history is admitted with an audit warning, and the
/// transaction that rolls back leaves no trace of a reservation at all.
#[tokio::test]
async fn unknown_cost_admits_with_audit_warning() {
    let Some(fix) = Fix::start("quota-unknown-cost").await else {
        return;
    };
    // No policy row at all: a zero group default would reject any known
    // cost; the unknown forecast must still pass.
    let (status, body) = fix
        .create_workspace_as(&fix.ada_token, "first-start", fix.template_id)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let kinds = fix.quota_audit_kinds().await;
    assert_eq!(kinds, vec!["quota_cost_unknown".to_owned()]);
    let policy: i64 = sqlx::query_scalar("SELECT count(*) FROM quota_policies")
        .fetch_one(&fix.pool)
        .await
        .expect("count policies");
    assert_eq!(policy, 0, "no charge means no materialized row");

    // Same-transaction rollback: a reservation whose transaction aborts
    // leaves neither consumption nor audit behind.
    let ws = fix.add_workspace("rolled-back", false).await;
    let now = base();
    fix.add_build(ws, 1, "stop", Some(now), 0).await;
    fix.seed_group_allowance(10_000).await;
    // Seed a known forecast first so the enforcement path charges: start 1
    // then stop 2 make the latest start cost 400.
    fix.add_build(ws, 3, "start", Some(now), 400).await;
    fix.add_build(ws, 4, "stop", Some(now), 0).await;
    let reserved = fix
        .on_locked_tx(ws, false, |mut tx, id| async move {
            let outcome = enforce_start_tx(&mut tx, id, "rolled-back").await;
            (outcome, tx)
        })
        .await;
    assert_eq!(reserved.expect("enforce reserves"), 400);
    // The reservation committed nowhere: dropping the transaction without a
    // commit rolls the reservation and its audit back together.
    assert_eq!(fix.read_policy(fix.ada_id).await, None);
    assert_eq!(
        fix.quota_audit_kinds().await,
        vec!["quota_cost_unknown".to_owned()],
        "the rolled-back reservation added no audit row"
    );
    fix.finish().await;
}

/// Two starts racing for one remaining budget: exactly one 201, exactly one
/// 429, and the ledger moves exactly once (fixed lock order, policy-row
/// `FOR UPDATE`).
#[tokio::test]
async fn concurrent_starts_admit_exactly_one() {
    let Some(fix) = Fix::start("quota-race").await else {
        return;
    };
    let now = base();
    fix.seed_policy(fix.ada_id, 100, 0).await;
    let mut workspaces = Vec::new();
    for name in ["first", "second"] {
        let ws = fix.add_workspace(name, false).await;
        fix.add_build(ws, 1, "start", Some(now - Duration::hours(2)), 100)
            .await;
        fix.add_build(ws, 2, "stop", Some(now - Duration::hours(1)), 0)
            .await;
        workspaces.push(ws);
    }
    let (response_a, response_b) = tokio::join!(
        fix.post_build(&fix.ada_token, workspaces[0], "start"),
        fix.post_build(&fix.ada_token, workspaces[1], "start"),
    );
    let statuses = [response_a.0, response_b.0];
    let created = statuses
        .iter()
        .filter(|s| **s == StatusCode::CREATED)
        .count();
    let refused = statuses
        .iter()
        .filter(|s| **s == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert_eq!((created, refused), (1, 1), "statuses {statuses:?}");

    // Exactly one start build was enqueued across the pair.
    let starts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_builds WHERE transition = 'start' AND build_number = 3",
    )
    .fetch_one(&fix.pool)
    .await
    .expect("count starts");
    assert_eq!(starts, 1);
    let (allowance, consumed, fence) = fix.read_policy(fix.ada_id).await.expect("policy");
    assert_eq!((allowance, consumed, fence), (100, 100, 2));
    fix.finish().await;
}

// ---------------------------------------------------------------------------
// Stop-side settlement
// ---------------------------------------------------------------------------

/// Stop is never budget-rejected and settles the reservation to actual
/// uptime: the reserved amount is replaced by the wall-clock uptime of the
/// successful start, which can legitimately exceed the allowance.
#[tokio::test]
async fn stop_is_never_rejected_and_settles_to_uptime() {
    let Some(fix) = Fix::start("quota-settle").await else {
        return;
    };
    let now = base();
    let ws = fix.add_workspace("running", false).await;
    // A start that succeeded two hours ago with a 500 ms reservation; the
    // ledger carries that reservation at 950 of a 1000 ms allowance.
    fix.add_build(ws, 1, "start", Some(now - Duration::hours(2)), 500)
        .await;
    fix.seed_policy(fix.ada_id, 1_000, 950).await;

    let (status, body) = fix.post_build(&fix.ada_token, ws, "stop").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (_, consumed, fence) = fix.read_policy(fix.ada_id).await.expect("policy");
    let expected = now - Duration::hours(2);
    let uptime_ms = (Utc::now() - expected).num_milliseconds();
    assert!(
        (consumed - uptime_ms).abs() < 5_000,
        "settled to actual uptime: consumed {consumed}, expected ~{uptime_ms}"
    );
    assert_eq!(fence, 2);
    assert_eq!(
        fix.quota_audit_kinds().await,
        vec!["quota_settled".to_owned()]
    );

    // A settled workspace stops at zero again without any further write.
    fix.add_build(ws, 3, "stop", Some(Utc::now()), 0).await;
    let settled = fix
        .on_locked_tx(ws, false, |mut tx, id| async move {
            let outcome = settle_stop_tx(&mut tx, id, "running").await;
            (outcome, tx)
        })
        .await;
    assert!(settled.is_ok());
    let (_, consumed_again, _) = fix.read_policy(fix.ada_id).await.expect("policy");
    assert_eq!(
        consumed_again, consumed,
        "a stop of a stopped workspace is a no-op"
    );
    fix.finish().await;
}

// ---------------------------------------------------------------------------
// Allowance resolution and exemptions
// ---------------------------------------------------------------------------

/// Without a policy row the group-summed default governs (deleted groups
/// excluded), the effective default surfaces through the user quota read,
/// and the first charge materializes the row at that default.
#[tokio::test]
async fn group_default_governs_and_first_charge_materializes() {
    let Some(fix) = Fix::start("quota-group-default").await else {
        return;
    };
    fix.seed_group_allowance(500).await;

    // Synthetic default through the API before any enforcement touched the
    // ledger: allowance 500, zero consumption, zero fence.
    let (status, body) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::GET,
            &format!(
                "/api/v1/users/{}/quota?organization_id={}",
                fix.ada_id, fix.organization_id
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["allowance_ms"].as_i64(), Some(500));
    assert_eq!(body["consumed_ms"].as_i64(), Some(0));
    assert_eq!(body["fence_version"].as_i64(), Some(0));

    let now = base();
    let ws = fix.add_workspace("budgeted", false).await;
    fix.add_build(ws, 1, "start", Some(now - Duration::hours(2)), 300)
        .await;
    fix.add_build(ws, 2, "stop", Some(now - Duration::hours(1)), 0)
        .await;
    let reserved = fix
        .on_locked_tx(ws, true, |mut tx, id| async move {
            let outcome = enforce_start_tx(&mut tx, id, "budgeted").await;
            (outcome, tx)
        })
        .await
        .expect("first charge succeeds");
    assert_eq!(reserved, 300);
    let policy = fix
        .read_policy(fix.ada_id)
        .await
        .expect("row materialized on first charge");
    assert_eq!(policy, (500, 300, 1));
    // The committed reservation is visible to the next check; the second
    // start of a second workspace now busts the default budget.
    let ws2 = fix.add_workspace("budgeted-2", false).await;
    fix.add_build(ws2, 1, "start", Some(now - Duration::hours(2)), 300)
        .await;
    fix.add_build(ws2, 2, "stop", Some(now - Duration::hours(1)), 0)
        .await;
    let over = fix
        .on_locked_tx(ws2, true, |mut tx, id| async move {
            let outcome = enforce_start_tx(&mut tx, id, "budgeted-2").await;
            (outcome, tx)
        })
        .await;
    let error = over.expect_err("second charge busts the group default");
    assert_eq!(error.code(), libredev_common::Code::QuotaExceeded);
    // And the row did not move under the failed check.
    assert_eq!(fix.read_policy(fix.ada_id).await, Some((500, 300, 1)));
    fix.finish().await;
}

/// Pool members are exempt end to end: a ready pool instance starts with a
/// zero budget and zero consumption, leaving no ledger or audit trace.
#[tokio::test]
async fn pool_members_are_exempt() {
    let Some(fix) = Fix::start("quota-prebuild-exempt").await else {
        return;
    };
    let now = base();
    let ws = fix.add_workspace("pool-member", true).await;
    fix.add_build(ws, 1, "start", Some(now - Duration::hours(2)), 5_000)
        .await;
    fix.add_build(ws, 2, "stop", Some(now - Duration::hours(1)), 0)
        .await;
    let reserved = fix
        .on_locked_tx(ws, true, |mut tx, id| async move {
            let outcome = enforce_start_tx(&mut tx, id, "pool-member").await;
            (outcome, tx)
        })
        .await
        .expect("pool members never enforce");
    assert_eq!(reserved, 0);
    assert_eq!(fix.read_policy(fix.ada_id).await, None);
    assert_eq!(fix.quota_audit_kinds().await, Vec::<String>::new());
    fix.finish().await;
}

// ---------------------------------------------------------------------------
// Scheduler seam
// ---------------------------------------------------------------------------

/// An autostart over quota is a benign skip: the sweep reports no action,
/// enqueues no build, does not move the ledger, and keeps the schedule due
/// for the next tick.
#[tokio::test]
async fn scheduled_autostart_over_quota_skips_without_side_effects() {
    let Some(fix) = Fix::start("quota-autostart-skip").await else {
        return;
    };
    let now = base();
    let ws = fix.add_workspace("croner", false).await;
    fix.add_build(ws, 1, "start", Some(now - Duration::hours(3)), 100)
        .await;
    fix.add_build(ws, 2, "stop", Some(now - Duration::hours(2)), 0)
        .await;
    fix.seed_policy(fix.ada_id, 100, 100).await;
    sqlx::query(
        "UPDATE workspaces SET autostart_cron = '0 9 * * *', next_start_at = $2
         WHERE id = $1",
    )
    .bind(ws)
    .bind(now - Duration::minutes(1))
    .execute(&fix.pool)
    .await
    .expect("make autostart due");

    let actions = Arc::new(DbWorkspaceActions::new(
        fix.pool.clone(),
        "http://quota.test/",
    ));
    let scheduler = Arc::new(Scheduler::new(fix.pool.clone(), actions));
    let report = scheduler.sweep_once(now, 10).await.expect("sweep");
    assert!(
        !report.actions.contains(&"autostart"),
        "over-quota autostart must not act: {:?}",
        report.actions
    );
    assert_eq!(
        fix.build_count(ws).await,
        2,
        "skipped sweep enqueues no build"
    );
    let (allowance, consumed, fence) = fix.read_policy(fix.ada_id).await.expect("policy");
    assert_eq!(
        (allowance, consumed, fence),
        (100, 100, 1),
        "ledger untouched"
    );
    let still_due: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT next_start_at FROM workspaces WHERE id = $1")
            .bind(ws)
            .fetch_one(&fix.pool)
            .await
            .expect("read next_start_at");
    assert_eq!(
        still_due,
        Some(now - Duration::minutes(1)),
        "the skipped sweep keeps the schedule due for the next tick"
    );

    // And when the budget admits it, the same sweep enqueues the start with
    // the reservation stamped (the settle ledger for the autostop later).
    sqlx::query(
        "UPDATE quota_policies SET allowance_ms = 5_000, consumed_ms = 0,
                                   fence_version = fence_version + 1
         WHERE owner_id = $1 AND organization_id = $2",
    )
    .bind(fix.ada_id)
    .bind(fix.organization_id)
    .execute(&fix.pool)
    .await
    .expect("free the budget");
    let report = scheduler
        .sweep_once(now + Duration::minutes(1), 10)
        .await
        .expect("second sweep");
    assert!(
        report.actions.contains(&"autostart"),
        "admitted autostart acts: {:?}",
        report.actions
    );
    assert_eq!(fix.build_count(ws).await, 3);
    let (_, consumed, _) = fix.read_policy(fix.ada_id).await.expect("policy");
    assert_eq!(consumed, 100, "the scheduled start reserved its forecast");
    fix.finish().await;
}

// ---------------------------------------------------------------------------
// Lock-timeout contract
// ---------------------------------------------------------------------------

/// A contended policy row is waited for under the bounded lock timeout; a
/// timeout is `UNAVAILABLE` (a storage verdict), never a quota verdict.
#[tokio::test]
async fn lock_timeout_reports_unavailable_not_quota() {
    let Some(fix) = Fix::start("quota-lock-timeout").await else {
        return;
    };
    let now = base();
    let ws = fix.add_workspace("contended", false).await;
    fix.add_build(ws, 1, "start", Some(now - Duration::hours(2)), 10)
        .await;
    fix.add_build(ws, 2, "stop", Some(now - Duration::hours(1)), 0)
        .await;
    fix.seed_policy(fix.ada_id, 10_000, 0).await;

    let mut holder = sqlx::PgConnection::connect(&fix.fresh.url)
        .await
        .expect("second connection");
    sqlx::query("BEGIN")
        .execute(&mut holder)
        .await
        .expect("begin holder");
    sqlx::query(
        "SELECT 1 FROM quota_policies WHERE owner_id = $1 AND organization_id = $2 FOR UPDATE",
    )
    .bind(fix.ada_id)
    .bind(fix.organization_id)
    .fetch_one(&mut holder)
    .await
    .expect("hold the policy row");

    let previous_timeout = libredev_server::quotas::enforce::lock_timeout_ms();
    set_lock_timeout_ms(50);
    let outcome = fix
        .on_locked_tx(ws, false, |mut tx, id| async move {
            let outcome = enforce_start_tx(&mut tx, id, "contended").await;
            (outcome, tx)
        })
        .await;
    set_lock_timeout_ms(previous_timeout);
    let error = outcome.expect_err("the held row must time out");
    assert_eq!(error.code(), libredev_common::Code::Unavailable);

    // Once the holder releases, the same enforcement proceeds.
    sqlx::query("COMMIT")
        .execute(&mut holder)
        .await
        .expect("release holder");
    let reserved = fix
        .on_locked_tx(ws, true, |mut tx, id| async move {
            let outcome = enforce_start_tx(&mut tx, id, "contended").await;
            (outcome, tx)
        })
        .await
        .expect("enforcement proceeds after release");
    assert_eq!(reserved, 10);
    fix.finish().await;
}

// ---------------------------------------------------------------------------
// Quota API: RBAC, roundtrip, per-workspace view
// ---------------------------------------------------------------------------

#[tokio::test]
async fn quota_api_rbac_and_roundtrip() {
    let Some(fix) = Fix::start("quota-api").await else {
        return;
    };
    let org = fix.organization_id.to_string();

    // Unknown organization reads as 404 before any RBAC question.
    let ghost = Uuid::now_v7().to_string();
    let (status, _) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::GET,
            &format!("/api/v1/organizations/{ghost}/quotas"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Ada is an ordinary member: no grants, so both organization quota
    // reads and writes are the canonical 403.
    let (status, body) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::GET,
            &format!("/api/v1/organizations/{org}/quotas"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let put_body = json!({ "owner_id": fix.ada_id, "allowance_ms": 1_000 });
    let (status, _) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::PUT,
            &format!("/api/v1/organizations/{org}/quotas"),
            Some(put_body.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Reader holds organization read only.
    fix.assign_org_role(fix.reader_id, &[("organization", "read")])
        .await;
    let (status, body) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::GET,
            &format!("/api/v1/organizations/{org}/quotas"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.as_array().map(Vec::len), Some(0));
    let (status, _) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::PUT,
            &format!("/api/v1/organizations/{org}/quotas"),
            Some(put_body.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "read does not buy update");

    // Grant update: the upsert returns the row, bumps the fence, and audits.
    fix.assign_org_role(fix.reader_id, &[("organization", "update")])
        .await;
    let (status, body) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::PUT,
            &format!("/api/v1/organizations/{org}/quotas"),
            Some(json!({ "owner_id": fix.ada_id, "allowance_ms": 1_000 })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["owner_id"].as_str(),
        Some(fix.ada_id.to_string().as_str())
    );
    assert_eq!(body["allowance_ms"].as_i64(), Some(1_000));
    assert_eq!(body["fence_version"].as_i64(), Some(1));
    let audit_kind: Option<String> = sqlx::query_scalar(
        "SELECT additional_values->'additional_fields'->>'kind' FROM audit_logs
         WHERE resource_type = 'user'
           AND additional_values->'additional_fields'->>'kind' = 'quota_allowance_updated'",
    )
    .fetch_one(&fix.pool)
    .await
    .ok();
    assert_eq!(audit_kind.as_deref(), Some("quota_allowance_updated"));

    // Negative allowance is a validation failure under the ms contract.
    let (status, _) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::PUT,
            &format!("/api/v1/organizations/{org}/quotas"),
            Some(json!({ "owner_id": fix.ada_id, "allowance_ms": -5 })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The list surface now shows the stored row.
    let (status, body) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::GET,
            &format!("/api/v1/organizations/{org}/quotas"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.as_array().map(Vec::len), Some(1));
    assert_eq!(body[0]["allowance_ms"].as_i64(), Some(1_000));

    // Per-user reads: self passes without any grant; the organization
    // reader reads someone else; an outsider of this organization sees 404
    // for anyone (existence stays hidden), including themselves.
    let (status, body) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::GET,
            &format!("/api/v1/users/{}/quota?organization_id={org}", fix.ada_id),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["allowance_ms"].as_i64(), Some(1_000));
    let (status, _) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::GET,
            &format!("/api/v1/users/ada/quota?organization_id={org}"),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "organization read covers other users"
    );
    let (status, _) = fix
        .request(
            &fix.outsider_token,
            reqwest::Method::GET,
            &format!(
                "/api/v1/users/{}/quota?organization_id={org}",
                fix.outsider_id
            ),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "not a member of this organization"
    );
    // organization_id is required on the per-user surface.
    let (status, _) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::GET,
            &format!("/api/v1/users/{}/quota", fix.ada_id),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The per-workspace view carries the reservation ledger per live,
    // non-pool workspace against the governing allowance.
    let now = base();
    let ws = fix.add_workspace("ledgered", false).await;
    fix.add_build(ws, 1, "start", Some(now - Duration::hours(2)), 300)
        .await;
    let pool_member = fix.add_workspace("pool", true).await;
    let (status, body) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::GET,
            &format!(
                "/api/v1/users/{}/workspace-quota?organization_id={org}",
                fix.ada_id
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = body.as_array().expect("array body");
    assert_eq!(rows.len(), 1, "pool members stay out of the ledger view");
    assert_eq!(
        rows[0]["workspace_id"].as_str(),
        Some(ws.to_string().as_str())
    );
    assert_eq!(rows[0]["consumed_ms"].as_i64(), Some(300));
    assert_eq!(rows[0]["allowance_ms"].as_i64(), Some(1_000));
    assert!(
        !rows
            .iter()
            .any(|r| r["workspace_id"].as_str() == Some(pool_member.to_string().as_str()))
    );

    // PUT for a non-member is 404 (quotas only exist for members).
    let (status, _) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::PUT,
            &format!("/api/v1/organizations/{org}/quotas"),
            Some(json!({ "owner_id": fix.outsider_id, "allowance_ms": 10 })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    fix.finish().await;
}

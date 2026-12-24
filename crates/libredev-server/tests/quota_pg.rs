//! Real-Postgres tests for quota schema v2: generic whole credits/day.
//!
//! These tests exercise HTTP build admission, the transactional ledger seams,
//! and the real completion projector. Legacy millisecond values are seeded
//! independently to prove they are never reinterpreted as credits.

use std::{
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use axum::Router;
use chrono::{DateTime, Duration, Utc};
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_server::AppState;
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, resource_scope_entry,
};
use libredev_server::authn::tokens;
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::builds::{self, AgentTokenHasher, BuildProjector};
use libredev_server::quotas::enforce::{
    enforce_start_tx, set_lock_timeout_ms, settle_completed_build_tx, settle_stop_tx,
};
use libredev_server::workspaces;
use prost::Message as _;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection as _, PgPool, Transaction};
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

// The lock-timeout test changes a process-wide value. Serializing this suite
// keeps that test seam from shortening another test's lock wait.
static TEST_SERIAL: Mutex<()> = Mutex::new(());

struct Fix {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    auth: AuthService,
    ada_token: String,
    reader_token: String,
    ada_id: Uuid,
    reader_id: Uuid,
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
            access_url: Some(url::Url::parse("http://quota.test/").expect("access url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let (ada_id, ada_token) = seed_person(
            &auth_store,
            &auth,
            &pool,
            "ada",
            "ada@example.com",
            Role::Member,
        )
        .await;
        let (reader_id, reader_token) = seed_person(
            &auth_store,
            &auth,
            &pool,
            "reader",
            "reader@example.com",
            Role::Member,
        )
        .await;
        let organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'primary')")
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed organization");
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
        let (template_id, version_id) = seed_template(&pool, organization_id, ada_id, "dev").await;

        let auth_handle = auth.clone();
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
            auth: auth_handle,
            ada_token,
            reader_token,
            ada_id,
            reader_id,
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

    async fn post_build(
        &self,
        workspace_id: Uuid,
        transition: &str,
    ) -> (StatusCode, serde_json::Value) {
        self.request(
            &self.ada_token,
            reqwest::Method::POST,
            &format!("/api/v1/workspaces/{workspace_id}/builds"),
            Some(json!({ "transition": transition })),
        )
        .await
    }

    async fn create_workspace(&self, name: &str) -> (StatusCode, serde_json::Value) {
        self.request(
            &self.ada_token,
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({ "name": name, "template_id": self.template_id })),
        )
        .await
    }

    async fn user_quota(&self) -> serde_json::Value {
        let (status, body) = self
            .request(
                &self.ada_token,
                reqwest::Method::GET,
                &format!(
                    "/api/v1/users/{}/quota?organization_id={}",
                    self.ada_id, self.organization_id
                ),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn seed_policy(&self, allowance_credits: Option<i64>, allowance_ms: i64) {
        sqlx::query(
            "INSERT INTO quota_policies
                 (owner_id, organization_id, allowance_credits, allowance_ms, consumed_ms, fence_version)
             VALUES ($1, $2, $3, $4, 0, 1)",
        )
        .bind(self.ada_id)
        .bind(self.organization_id)
        .bind(allowance_credits)
        .bind(allowance_ms)
        .execute(&self.pool)
        .await
        .expect("seed policy");
    }

    async fn set_credit_allowance(&self, allowance: i64) {
        sqlx::query(
            "UPDATE quota_policies
             SET allowance_credits = $3, fence_version = fence_version + 1
             WHERE owner_id = $1 AND organization_id = $2",
        )
        .bind(self.ada_id)
        .bind(self.organization_id)
        .bind(allowance)
        .execute(&self.pool)
        .await
        .expect("set credit allowance");
    }

    async fn add_group(&self, name: &str, credits: Option<i64>, legacy_ms: i64, deleted: bool) {
        let group_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO groups
                 (id, organization_id, name, quota_allowance_credits, quota_allowance_ms, deleted_at)
             VALUES ($1, $2, $3, $4, $5, CASE WHEN $6 THEN now() END)",
        )
        .bind(group_id)
        .bind(self.organization_id)
        .bind(name)
        .bind(credits)
        .bind(legacy_ms)
        .bind(deleted)
        .execute(&self.pool)
        .await
        .expect("seed group");
        sqlx::query("INSERT INTO group_members (user_id, group_id) VALUES ($1, $2)")
            .bind(self.ada_id)
            .bind(group_id)
            .execute(&self.pool)
            .await
            .expect("seed group membership");
    }

    async fn add_workspace(&self, name: &str, is_prebuild: bool) -> Uuid {
        let workspace_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces
                 (id, organization_id, owner_id, template_id, name, last_used_at, is_prebuild)
             VALUES ($1, $2, $3, $4, $5, now(), $6)",
        )
        .bind(workspace_id)
        .bind(self.organization_id)
        .bind(self.ada_id)
        .bind(self.template_id)
        .bind(name)
        .bind(is_prebuild)
        .execute(&self.pool)
        .await
        .expect("seed workspace");
        workspace_id
    }

    /// Add one build with independent declared/reserved/current credit values.
    /// `completed_at = None` leaves an active job for projector tests.
    async fn add_build(
        &self,
        workspace_id: Uuid,
        build_number: i32,
        transition: &str,
        completed_at: Option<DateTime<Utc>>,
        cost_credits: Option<i64>,
        consumed_credits: i64,
    ) -> Uuid {
        let job_id = Uuid::now_v7();
        let build_id = Uuid::now_v7();
        let started_at = completed_at.map(|at| at - Duration::minutes(1));
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  started_at, completed_at, error)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}'::jsonb, $4, $5, '')",
        )
        .bind(job_id)
        .bind(self.organization_id)
        .bind(self.ada_id)
        .bind(started_at)
        .bind(completed_at)
        .execute(&self.pool)
        .await
        .expect("seed job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, reason, job_id, daily_cost_credits,
                  reserved_cost_credits, quota_consumed_credits, daily_cost_ms)
             VALUES ($1, $2, $3, $4, $5::workspace_transition, $6, 'initiator', $7,
                     $8, $8, $9, 987654)",
        )
        .bind(build_id)
        .bind(workspace_id)
        .bind(self.version_id)
        .bind(build_number)
        .bind(transition)
        .bind(self.ada_id)
        .bind(job_id)
        .bind(cost_credits)
        .bind(consumed_credits)
        .execute(&self.pool)
        .await
        .expect("seed build");
        build_id
    }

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

    async fn project_completion(
        &self,
        workspace_id: Uuid,
        build_number: i32,
        daily_cost: f64,
    ) -> bool {
        let job_id: Uuid = sqlx::query_scalar(
            "SELECT job_id FROM workspace_builds
             WHERE workspace_id = $1 AND build_number = $2",
        )
        .bind(workspace_id)
        .bind(build_number)
        .fetch_one(&self.pool)
        .await
        .expect("projection job");
        let terminal = pb::CompletedJob {
            job_id: job_id.to_string(),
            r#type: Some(pb::completed_job::Type::WorkspaceBuild(
                pb::CompletedWorkspaceBuild {
                    state: Vec::new(),
                    resources: Vec::new(),
                    timings: Vec::new(),
                    modules: Vec::new(),
                    resource_replacements: Vec::new(),
                    daily_cost,
                },
            )),
        };
        sqlx::query(
            "UPDATE provisioner_jobs
             SET started_at = COALESCE(started_at, NOW()), completed_at = NOW(),
                 terminal_payload = $2
             WHERE id = $1",
        )
        .bind(job_id)
        .bind(terminal.encode_to_vec())
        .execute(&self.pool)
        .await
        .expect("terminalize projection job");
        BuildProjector::new(self.pool.clone(), Arc::new(TestHasher))
            .project_job(job_id)
            .await
            .expect("project completion")
    }

    async fn consumed(&self) -> i64 {
        sqlx::query_scalar(
            "SELECT COALESCE(SUM(COALESCE(lb.quota_consumed_credits, 0))::bigint, 0)
             FROM workspaces w
             LEFT JOIN LATERAL (
                 SELECT b.quota_consumed_credits FROM workspace_builds b
                 WHERE b.workspace_id = w.id ORDER BY b.build_number DESC LIMIT 1
             ) lb ON TRUE
             WHERE w.owner_id = $1 AND w.organization_id = $2
               AND w.deleted_at IS NULL AND w.is_prebuild = false",
        )
        .bind(self.ada_id)
        .bind(self.organization_id)
        .fetch_one(&self.pool)
        .await
        .expect("read consumption")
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
                   ('quota_reserved', 'quota_released', 'quota_completed', 'quota_cost_unknown')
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

    /// Mint a real owner-or-member PAT through the auth store: `scopes` are
    /// the plain scope names, `allowed_resources` become `resource:<uuid>`
    /// allow-list entries (the shape `TokenRecord::authorization_scope`
    /// reads). Returns the bearer token.
    async fn pat(&self, user_id: Uuid, scopes: &[&str], allowed_resources: &[Uuid]) -> String {
        let (id, secret, token) = tokens::mint("pat").expect("mint PAT");
        let hashed_secret = self
            .auth
            .tokens()
            .hash_secret(&secret)
            .expect("hash PAT secret");
        let mut canonical_scopes = scopes
            .iter()
            .map(|scope| (*scope).to_owned())
            .collect::<Vec<_>>();
        canonical_scopes.extend(
            allowed_resources
                .iter()
                .map(|resource| resource_scope_entry(*resource)),
        );
        self.auth
            .store()
            .create_token(
                &id,
                NewToken {
                    user_id,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes: canonical_scopes,
                    name: format!("quota-pat-{id}"),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: None,
                    auth_method: AuthMethod::Token,
                    amr: Amr::empty(),
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("store PAT");
        token
    }

    /// Seed a live person (auth store, users row, session token) for the
    /// two-organization authorization cases.
    async fn add_person(&self, username: &str, email: &str, role: Role) -> (Uuid, String) {
        let user = self
            .auth
            .store()
            .create_user(email, username, "not-a-password-hash", role)
            .await
            .expect("create auth user");
        let issued = self
            .auth
            .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");
        sqlx::query(
            "INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')",
        )
        .bind(user.id)
        .bind(username)
        .bind(email)
        .execute(&self.pool)
        .await
        .expect("seed user");
        (user.id, issued.token)
    }

    async fn seed_org(&self, name: &str) -> Uuid {
        let organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, $2)")
            .bind(organization_id)
            .bind(name)
            .execute(&self.pool)
            .await
            .expect("seed organization");
        organization_id
    }

    async fn add_membership(&self, user_id: Uuid, organization_id: Uuid) {
        sqlx::query(
            "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
        )
        .bind(user_id)
        .bind(organization_id)
        .execute(&self.pool)
        .await
        .expect("seed membership");
        libredev_server::authorization::invalidate_role_cache();
    }

    async fn seed_member_policy(&self, owner_id: Uuid, organization_id: Uuid, credits: i64) {
        sqlx::query(
            "INSERT INTO quota_policies
                 (owner_id, organization_id, allowance_credits, allowance_ms, consumed_ms, fence_version)
             VALUES ($1, $2, $3, 0, 0, 1)",
        )
        .bind(owner_id)
        .bind(organization_id)
        .bind(credits)
        .execute(&self.pool)
        .await
        .expect("seed member policy");
    }

    async fn policy_row(&self, owner_id: Uuid, organization_id: Uuid) -> Option<Option<i64>> {
        sqlx::query_scalar(
            "SELECT allowance_credits FROM quota_policies
             WHERE owner_id = $1 AND organization_id = $2",
        )
        .bind(owner_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await
        .expect("read policy row")
    }

    /// Successful quota-allowance writes, in order, each labeled with the
    /// organization it audited. Refusals must never extend this list.
    async fn quota_write_audits(&self) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT additional_values->'additional_fields'->>'organization_id' FROM audit_logs
             WHERE resource_type = 'user'
               AND additional_values->'additional_fields'->>'kind' = 'quota_allowance_updated'
             ORDER BY created_at",
        )
        .fetch_all(&self.pool)
        .await
        .expect("read quota write audits")
    }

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

#[derive(Clone)]
struct TestHasher;

impl AgentTokenHasher for TestHasher {
    fn hash_token(&self, plaintext: &str) -> Result<Vec<u8>, libredev_common::Error> {
        Ok(plaintext.as_bytes().to_vec())
    }

    fn mint_hash(&self) -> Result<Vec<u8>, libredev_common::Error> {
        Ok(Uuid::now_v7().as_bytes().to_vec())
    }

    fn mint_pair(&self) -> Result<(String, Vec<u8>), libredev_common::Error> {
        let token = Uuid::now_v7().to_string();
        Ok((token.clone(), token.into_bytes()))
    }
}

async fn seed_person(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
    username: &str,
    email: &str,
    role: Role,
) -> (Uuid, String) {
    let user = auth_store
        .create_user(email, username, "not-a-password-hash", role)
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
        "INSERT INTO files (id, hash, created_by, mimetype, data, kind)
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
             (id, template_id, organization_id, name, created_by, import_job_id, source_file_id)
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

fn now() -> DateTime<Utc> {
    Utc::now()
}

#[tokio::test]
async fn group_allowances_sum_and_only_latest_live_builds_consume() {
    let _serial = TEST_SERIAL.lock().unwrap();
    let Some(fix) = Fix::start("credit-groups-latest").await else {
        return;
    };
    fix.add_group("everyone", Some(1), 9_000_000, false).await;
    fix.add_group("ugrad", Some(1), 8_000_000, false).await;
    fix.add_group("faculty", Some(3), 7_000_000, false).await;
    fix.add_group("deleted", Some(100), 6_000_000, true).await;

    let stopped = fix.add_workspace("stopped", false).await;
    fix.add_build(
        stopped,
        1,
        "start",
        Some(now() - Duration::hours(2)),
        Some(99),
        99,
    )
    .await;
    fix.add_build(
        stopped,
        2,
        "stop",
        Some(now() - Duration::hours(1)),
        Some(0),
        0,
    )
    .await;
    let running = fix.add_workspace("running", false).await;
    fix.add_build(
        running,
        1,
        "start",
        Some(now() - Duration::hours(2)),
        Some(50),
        50,
    )
    .await;
    fix.add_build(
        running,
        2,
        "start",
        Some(now() - Duration::hours(1)),
        Some(3),
        3,
    )
    .await;
    let deleted = fix.add_workspace("deleted", false).await;
    fix.add_build(deleted, 1, "start", Some(now()), Some(50), 50)
        .await;
    sqlx::query("UPDATE workspaces SET deleted_at = now() WHERE id = $1")
        .bind(deleted)
        .execute(&fix.pool)
        .await
        .unwrap();
    let pool = fix.add_workspace("pool", true).await;
    fix.add_build(pool, 1, "start", Some(now()), Some(50), 50)
        .await;

    let quota = fix.user_quota().await;
    assert_eq!(quota["allowance_credits"], json!(5));
    assert_eq!(quota["consumed_credits"], json!(3));
    assert_eq!(quota["allowance_ms"], json!(24_000_000_i64));
    assert_eq!(quota["consumed_ms"], json!(0));

    let (status, rows) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::GET,
            &format!(
                "/api/v1/users/{}/workspace-quota?organization_id={}",
                fix.ada_id, fix.organization_id
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rows}");
    let rows = rows.as_array().expect("workspace quota array");
    assert_eq!(
        rows.len(),
        2,
        "deleted and prebuild workspaces are excluded"
    );
    assert_eq!(rows[0]["consumed_credits"], json!(3));
    assert_eq!(rows[1]["consumed_credits"], json!(0));
    assert!(rows.iter().all(|row| row["cost_known"] == json!(true)));

    // Materializing a policy row must not freeze the group-summed allowance.
    fix.add_group("systems", Some(1_000_000), 1, false).await;
    let (status, body) = fix.post_build(stopped, "start").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        fix.consumed().await,
        102,
        "99 new + 3 unrelated latest build"
    );
    fix.add_group("additional", Some(2), 1, false).await;
    let quota = fix.user_quota().await;
    assert_eq!(quota["allowance_credits"], json!(1_000_007));
    assert_eq!(quota["consumed_credits"], json!(102));
    assert_eq!(
        quota["allowance_ms"],
        json!(24_000_001_i64),
        "auto credit rows seed rather than reset the legacy group allowance"
    );
    fix.finish().await;
}

#[tokio::test]
async fn exact_boundary_zero_and_unknown_costs_are_distinct() {
    let _serial = TEST_SERIAL.lock().unwrap();
    let Some(fix) = Fix::start("credit-boundary-zero").await else {
        return;
    };
    fix.seed_policy(Some(5), 5_000_000).await;
    let ws = fix.add_workspace("exact", false).await;
    fix.add_build(ws, 1, "start", Some(now() - Duration::hours(2)), Some(5), 5)
        .await;
    fix.add_build(ws, 2, "stop", Some(now() - Duration::hours(1)), Some(0), 0)
        .await;

    let (status, body) = fix.post_build(ws, "start").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(fix.consumed().await, 5, "5 + 5 replaces the stopped zero");
    let stamped: (Option<i64>, Option<i64>, i64) = sqlx::query_as(
        "SELECT daily_cost_credits, reserved_cost_credits, quota_consumed_credits
         FROM workspace_builds WHERE workspace_id = $1 AND build_number = 3",
    )
    .bind(ws)
    .fetch_one(&fix.pool)
    .await
    .unwrap();
    assert_eq!(stamped, (Some(5), Some(5), 5));
    fix.complete_build_job(ws, 3).await;
    let (status, body) = fix.post_build(ws, "stop").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(fix.consumed().await, 0, "stop releases the latest start");

    // A known zero works with a zero allowance; a positive cost does not.
    fix.set_credit_allowance(0).await;
    let zero = fix.add_workspace("zero", false).await;
    fix.add_build(
        zero,
        1,
        "start",
        Some(now() - Duration::hours(1)),
        Some(0),
        0,
    )
    .await;
    fix.add_build(zero, 2, "stop", Some(now()), Some(0), 0)
        .await;
    let (status, body) = fix.post_build(zero, "start").await;
    assert_eq!(status, StatusCode::CREATED, "zero cost: {body}");
    assert_eq!(fix.consumed().await, 0);
    let positive = fix.add_workspace("positive", false).await;
    fix.add_build(
        positive,
        1,
        "start",
        Some(now() - Duration::hours(1)),
        Some(1),
        0,
    )
    .await;
    fix.add_build(positive, 2, "stop", Some(now()), Some(0), 0)
        .await;
    let (status, body) = fix.post_build(positive, "start").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(
        fix.build_count(positive).await,
        2,
        "rejection inserts no build"
    );

    // Unknown first cost is admitted with NULL, not mistaken for known zero.
    let (status, body) = fix.create_workspace("unknown").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let unknown_id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    let unknown: (Option<i64>, i64) = sqlx::query_as(
        "SELECT daily_cost_credits, quota_consumed_credits
         FROM workspace_builds WHERE workspace_id = $1",
    )
    .bind(unknown_id)
    .fetch_one(&fix.pool)
    .await
    .unwrap();
    assert_eq!(unknown, (None, 0));
    assert!(
        fix.quota_audit_kinds()
            .await
            .contains(&"quota_cost_unknown".to_owned())
    );
    fix.complete_build_job(unknown_id, 1).await;
    let build_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM workspace_builds WHERE workspace_id = $1 AND build_number = 1",
    )
    .bind(unknown_id)
    .fetch_one(&fix.pool)
    .await
    .unwrap();
    let settled = fix
        .on_locked_tx(unknown_id, true, |mut tx, _id| async move {
            let result = settle_completed_build_tx(&mut tx, build_id, 0, true).await;
            (result, tx)
        })
        .await;
    assert!(settled.is_ok(), "actual zero completes: {settled:?}");
    let known: Option<i64> =
        sqlx::query_scalar("SELECT daily_cost_credits FROM workspace_builds WHERE id = $1")
            .bind(build_id)
            .fetch_one(&fix.pool)
            .await
            .unwrap();
    assert_eq!(known, Some(0));

    // A failed unknown start releases its zero contribution but remains
    // unknown; failure must not turn NULL into a verified zero-cost build.
    let unknown_failed = fix.add_workspace("unknown-failed", false).await;
    let unknown_failed_build = fix
        .add_build(unknown_failed, 1, "start", None, None, 0)
        .await;
    let failed = fix
        .on_locked_tx(unknown_failed, true, |mut tx, _id| async move {
            let result = settle_completed_build_tx(&mut tx, unknown_failed_build, 0, false).await;
            (result, tx)
        })
        .await;
    assert!(failed.is_ok(), "failed unknown start releases: {failed:?}");
    let unknown_cost: Option<i64> =
        sqlx::query_scalar("SELECT daily_cost_credits FROM workspace_builds WHERE id = $1")
            .bind(unknown_failed_build)
            .fetch_one(&fix.pool)
            .await
            .expect("unknown failed build cost");
    assert_eq!(unknown_cost, None);
    assert_eq!(fix.consumed().await, 0);
    fix.finish().await;
}

#[tokio::test]
async fn concurrent_first_starts_cannot_overspend() {
    let _serial = TEST_SERIAL.lock().unwrap();
    let Some(fix) = Fix::start("credit-race").await else {
        return;
    };
    fix.add_group("everyone", Some(100), 999_000_000, false)
        .await;
    let mut workspaces = Vec::new();
    for name in ["first", "second"] {
        let ws = fix.add_workspace(name, false).await;
        fix.add_build(
            ws,
            1,
            "start",
            Some(now() - Duration::hours(2)),
            Some(100),
            0,
        )
        .await;
        fix.add_build(ws, 2, "stop", Some(now() - Duration::hours(1)), Some(0), 0)
            .await;
        workspaces.push(ws);
    }
    let (a, b) = tokio::join!(
        fix.post_build(workspaces[0], "start"),
        fix.post_build(workspaces[1], "start"),
    );
    let statuses = [a.0, b.0];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::CREATED)
            .count(),
        1,
        "statuses {statuses:?}: {:?} {:?}",
        a.1,
        b.1
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::TOO_MANY_REQUESTS)
            .count(),
        1,
        "statuses {statuses:?}"
    );
    assert_eq!(fix.consumed().await, 100);
    let starts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_builds WHERE transition = 'start' AND build_number = 3",
    )
    .fetch_one(&fix.pool)
    .await
    .unwrap();
    assert_eq!(starts, 1);
    let override_value: Option<Option<i64>> = sqlx::query_scalar(
        "SELECT allowance_credits FROM quota_policies
         WHERE owner_id = $1 AND organization_id = $2",
    )
    .bind(fix.ada_id)
    .bind(fix.organization_id)
    .fetch_optional(&fix.pool)
    .await
    .unwrap();
    assert_eq!(
        override_value,
        Some(None),
        "auto ledger rows do not freeze group allowance"
    );
    fix.finish().await;
}

#[tokio::test]
async fn completion_changes_only_its_build_and_stop_or_failure_releases() {
    let _serial = TEST_SERIAL.lock().unwrap();
    let Some(fix) = Fix::start("credit-completion-delta").await else {
        return;
    };
    fix.seed_policy(Some(10), 0).await;
    let first = fix.add_workspace("first", false).await;
    let first_build = fix
        .add_build(first, 1, "start", Some(now()), Some(4), 4)
        .await;
    let second = fix.add_workspace("second", false).await;
    let second_build = fix
        .add_build(second, 1, "start", Some(now()), Some(3), 3)
        .await;
    assert_eq!(fix.consumed().await, 7);

    let completed = fix
        .on_locked_tx(first, true, |mut tx, _| async move {
            let result = settle_completed_build_tx(&mut tx, first_build, 2, true).await;
            (result, tx)
        })
        .await;
    assert!(completed.is_ok(), "{completed:?}");
    assert_eq!(fix.consumed().await, 5, "2 actual + 3 unrelated");
    let first_row: (Option<i64>, Option<i64>, i64) = sqlx::query_as(
        "SELECT daily_cost_credits, reserved_cost_credits, quota_consumed_credits
         FROM workspace_builds WHERE id = $1",
    )
    .bind(first_build)
    .fetch_one(&fix.pool)
    .await
    .unwrap();
    assert_eq!(
        first_row,
        (Some(2), Some(4), 2),
        "actual changes; forecast is retained"
    );
    let unrelated: i64 =
        sqlx::query_scalar("SELECT quota_consumed_credits FROM workspace_builds WHERE id = $1")
            .bind(second_build)
            .fetch_one(&fix.pool)
            .await
            .unwrap();
    assert_eq!(unrelated, 3);

    let stopped = fix
        .on_locked_tx(first, true, |mut tx, id| async move {
            let result = settle_stop_tx(&mut tx, id, "first").await;
            (result, tx)
        })
        .await;
    assert!(stopped.is_ok());
    assert_eq!(
        fix.consumed().await,
        3,
        "stop releases only the first workspace"
    );
    let failed = fix
        .on_locked_tx(second, true, |mut tx, _| async move {
            let result = settle_completed_build_tx(&mut tx, second_build, 0, false).await;
            (result, tx)
        })
        .await;
    assert!(failed.is_ok());
    assert_eq!(
        fix.consumed().await,
        0,
        "failed start releases its reservation"
    );
    fix.finish().await;
}

#[tokio::test]
async fn actual_over_allowance_is_atomic_and_preserves_unrelated_reservations() {
    let _serial = TEST_SERIAL.lock().unwrap();
    let Some(fix) = Fix::start("credit-actual-over").await else {
        return;
    };
    fix.seed_policy(Some(5), 0).await;
    let first = fix.add_workspace("first", false).await;
    let first_build = fix
        .add_build(first, 1, "start", Some(now()), Some(1), 1)
        .await;
    let second = fix.add_workspace("second", false).await;
    let second_build = fix
        .add_build(second, 1, "start", Some(now()), Some(4), 4)
        .await;

    let rejected = fix
        .on_locked_tx(first, false, |mut tx, _| async move {
            let result = settle_completed_build_tx(&mut tx, first_build, 2, true).await;
            (result, tx)
        })
        .await;
    assert_eq!(
        rejected
            .expect_err("actual 2 + unrelated 4 exceeds 5")
            .code(),
        libredev_common::Code::QuotaExceeded
    );
    assert_eq!(fix.consumed().await, 5);
    let released = fix
        .on_locked_tx(first, true, |mut tx, _| async move {
            let result = settle_completed_build_tx(&mut tx, first_build, 0, false).await;
            (result, tx)
        })
        .await;
    assert!(released.is_ok());
    assert_eq!(
        fix.consumed().await,
        4,
        "unrelated reservation is untouched"
    );
    let unrelated: i64 =
        sqlx::query_scalar("SELECT quota_consumed_credits FROM workspace_builds WHERE id = $1")
            .bind(second_build)
            .fetch_one(&fix.pool)
            .await
            .unwrap();
    assert_eq!(unrelated, 4);
    fix.finish().await;
}

#[tokio::test]
async fn projector_commits_actual_cost_and_fails_invalid_or_over_quota_costs() {
    let _serial = TEST_SERIAL.lock().unwrap();
    let Some(fix) = Fix::start("credit-projector").await else {
        return;
    };
    fix.seed_policy(Some(5), 0).await;
    let actual = fix.add_workspace("actual", false).await;
    let actual_build = fix.add_build(actual, 1, "start", None, Some(1), 1).await;
    let unrelated = fix.add_workspace("unrelated", false).await;
    fix.add_build(unrelated, 1, "start", Some(now()), Some(2), 2)
        .await;
    assert!(fix.project_completion(actual, 1, 2.0).await);
    assert_eq!(fix.consumed().await, 4, "2 actual + 2 unrelated");
    let row: (Option<i64>, Option<i64>, i64) = sqlx::query_as(
        "SELECT daily_cost_credits, reserved_cost_credits, quota_consumed_credits
         FROM workspace_builds WHERE id = $1",
    )
    .bind(actual_build)
    .fetch_one(&fix.pool)
    .await
    .unwrap();
    assert_eq!(row, (Some(2), Some(1), 2));

    let invalid = fix.add_workspace("invalid", false).await;
    let invalid_build = fix.add_build(invalid, 1, "start", None, Some(1), 1).await;
    assert!(fix.project_completion(invalid, 1, 0.25).await);
    let invalid_job: (String, String) = sqlx::query_as(
        "SELECT j.error, j.error_code FROM provisioner_jobs j
         JOIN workspace_builds b ON b.job_id = j.id
         WHERE b.workspace_id = $1",
    )
    .bind(invalid)
    .fetch_one(&fix.pool)
    .await
    .unwrap();
    assert_eq!(invalid_job.1, "INVALID_DAILY_COST");
    assert!(invalid_job.0.contains("whole number"), "{}", invalid_job.0);
    let invalid_cost: Option<i64> =
        sqlx::query_scalar("SELECT daily_cost_credits FROM workspace_builds WHERE id = $1")
            .bind(invalid_build)
            .fetch_one(&fix.pool)
            .await
            .expect("invalid build cost");
    assert_eq!(
        invalid_cost,
        Some(1),
        "a failed projection preserves the forecast instead of inventing zero cost"
    );
    assert_eq!(
        fix.consumed().await,
        4,
        "invalid start releases only itself"
    );

    // Actual 2 + unrelated 4 is over a new allowance of 5. Projection marks
    // the job failed and releases the active reservation, not the other build.
    fix.set_credit_allowance(5).await;
    let over = fix.add_workspace("over", false).await;
    fix.add_build(over, 1, "start", None, Some(1), 1).await;
    let other = fix.add_workspace("other", false).await;
    fix.add_build(other, 1, "start", Some(now()), Some(4), 4)
        .await;
    // Existing actual+unrelated consumption is 4, so use a fresh owner policy
    // large enough for those rows and isolate the over-budget arithmetic by
    // releasing the earlier workspaces first.
    for ws in [actual, unrelated, invalid] {
        let _ = fix
            .on_locked_tx(ws, true, |mut tx, id| async move {
                let result = settle_stop_tx(&mut tx, id, "cleanup").await;
                (result, tx)
            })
            .await;
    }
    assert_eq!(
        fix.consumed().await,
        5,
        "over 1 + other 4 before completion"
    );
    assert!(fix.project_completion(over, 1, 2.0).await);
    let over_job: (String, String) = sqlx::query_as(
        "SELECT j.error, j.error_code FROM provisioner_jobs j
         JOIN workspace_builds b ON b.job_id = j.id
         WHERE b.workspace_id = $1",
    )
    .bind(over)
    .fetch_one(&fix.pool)
    .await
    .unwrap();
    assert_eq!(over_job.1, "QUOTA_EXCEEDED");
    assert_eq!(fix.consumed().await, 4, "only the unrelated 4 remains");
    fix.finish().await;
}

#[tokio::test]
async fn prebuild_cost_is_exempt_until_claim_attribution() {
    let _serial = TEST_SERIAL.lock().unwrap();
    let Some(fix) = Fix::start("credit-prebuild").await else {
        return;
    };
    fix.seed_policy(Some(4), 0).await;
    let ws = fix.add_workspace("warm", true).await;
    fix.add_build(ws, 1, "start", Some(now()), Some(4), 0).await;
    let exempt = fix
        .on_locked_tx(ws, true, |mut tx, id| async move {
            let result = enforce_start_tx(&mut tx, id, "warm").await;
            (result, tx)
        })
        .await;
    assert_eq!(exempt.expect("prebuild exempt"), None);
    assert_eq!(fix.consumed().await, 0);

    // This is the same ownership transition used by the real claim path. The
    // warm build has declared cost 4 but current contribution zero.
    sqlx::query(
        "UPDATE workspaces SET is_prebuild = false, is_prebuild_claim = true WHERE id = $1",
    )
    .bind(ws)
    .execute(&fix.pool)
    .await
    .unwrap();
    let claimed = fix
        .on_locked_tx(ws, true, |mut tx, id| async move {
            let result = enforce_start_tx(&mut tx, id, "warm").await;
            (result, tx)
        })
        .await;
    assert_eq!(claimed.expect("claim forecast"), Some(4));
    fix.add_build(ws, 2, "start", None, Some(4), 4).await;
    assert_eq!(fix.consumed().await, 4);
    fix.finish().await;
}

#[tokio::test]
async fn credit_policy_api_keeps_legacy_units_independent() {
    let _serial = TEST_SERIAL.lock().unwrap();
    let Some(fix) = Fix::start("credit-api").await else {
        return;
    };
    let org = fix.organization_id;
    let path = format!("/api/v1/organizations/{org}/quotas");
    let (status, _) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::PUT,
            &path,
            Some(json!({"owner_id": fix.ada_id, "allowance_credits": 5})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    fix.assign_org_role(
        fix.reader_id,
        &[("organization", "read"), ("organization", "update")],
    )
    .await;

    let (status, body) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::PUT,
            &path,
            Some(json!({"owner_id": fix.ada_id, "allowance_credits": 5})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["allowance_credits"], json!(5));
    assert_eq!(body["allowance_ms"], json!(0));

    let (status, body) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::PUT,
            &path,
            Some(json!({"owner_id": fix.ada_id, "allowance_ms": 999})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["allowance_credits"],
        json!(5),
        "legacy write changes no credits"
    );
    assert_eq!(body["allowance_ms"], json!(999));
    assert_eq!(fix.user_quota().await["allowance_credits"], json!(5));

    for payload in [
        json!({"owner_id": fix.ada_id, "allowance_credits": -1}),
        json!({"owner_id": fix.ada_id}),
        json!({"owner_id": fix.ada_id, "allowance_credits": 1, "allowance_ms": 1}),
    ] {
        let (status, body) = fix
            .request(
                &fix.reader_token,
                reqwest::Method::PUT,
                &path,
                Some(payload),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    fix.finish().await;
}

#[tokio::test]
async fn lock_timeout_is_unavailable_not_a_quota_verdict() {
    let _serial = TEST_SERIAL.lock().unwrap();
    let Some(fix) = Fix::start("credit-lock-timeout").await else {
        return;
    };
    fix.seed_policy(Some(10), 0).await;
    let ws = fix.add_workspace("contended", false).await;
    fix.add_build(
        ws,
        1,
        "start",
        Some(now() - Duration::hours(1)),
        Some(10),
        0,
    )
    .await;
    fix.add_build(ws, 2, "stop", Some(now()), Some(0), 0).await;
    let mut holder = sqlx::PgConnection::connect(&fix.fresh.url)
        .await
        .expect("second connection");
    sqlx::query("BEGIN").execute(&mut holder).await.unwrap();
    sqlx::query(
        "SELECT 1 FROM quota_policies WHERE owner_id = $1 AND organization_id = $2 FOR UPDATE",
    )
    .bind(fix.ada_id)
    .bind(fix.organization_id)
    .fetch_one(&mut holder)
    .await
    .expect("hold policy row");

    let previous = libredev_server::quotas::enforce::lock_timeout_ms();
    set_lock_timeout_ms(50);
    let outcome = fix
        .on_locked_tx(ws, false, |mut tx, id| async move {
            let result = enforce_start_tx(&mut tx, id, "contended").await;
            (result, tx)
        })
        .await;
    set_lock_timeout_ms(previous);
    assert_eq!(
        outcome.expect_err("held row must time out").code(),
        libredev_common::Code::Unavailable
    );
    sqlx::query("COMMIT").execute(&mut holder).await.unwrap();
    let reserved = fix
        .on_locked_tx(ws, true, |mut tx, id| async move {
            let result = enforce_start_tx(&mut tx, id, "contended").await;
            (result, tx)
        })
        .await;
    assert_eq!(reserved.expect("after lock release"), Some(10));
    fix.finish().await;
}

/// Real-Postgres owner-PAT matrix across two organizations. The deployment
/// owner bit must never short-circuit the quota surface: every decision goes
/// through the engine, which intersects the owner's site-wide grants with the
/// credential's plain scopes and `resource:<uuid>` allow-list (organization-
/// addressed checks address the organization id). Proven per credential:
///
/// * an empty-scope owner PAT reaches nothing (403 everywhere, no audit);
/// * a read-only owner PAT reads both organizations but mutates neither;
/// * a `libredev:all` owner PAT allow-listed to organization A reads and
///   mutates A only — organization B stays denied even where the owner holds
///   plain membership, and refusals write no audit row;
/// * an unpinned `libredev:all` owner PAT keeps the intended full-scope
///   owner posture in both organizations;
/// * the self-quota membership path stays membership-gated (no second
///   organization authorization), coarse `read` scope only;
/// * unknown organizations remain existence-hiding 404s for every credential.
#[tokio::test]
async fn owner_pat_quota_matrix_caps_scopes_allowlists_and_organizations() {
    let _serial = TEST_SERIAL.lock().unwrap();
    let Some(fix) = Fix::start("credit-owner-pat-matrix").await else {
        return;
    };
    let org_a = fix.organization_id;
    let org_b = fix.seed_org("secondary").await;
    let (owner_id, _owner_session) = fix
        .add_person("owner", "owner@example.com", Role::Owner)
        .await;
    let (bea_id, _bea_session) = fix.add_person("bea", "bea@example.com", Role::Member).await;
    fix.add_membership(owner_id, org_a).await;
    fix.add_membership(owner_id, org_b).await;
    fix.add_membership(bea_id, org_b).await;
    fix.seed_policy(Some(5), 0).await;
    fix.seed_member_policy(bea_id, org_b, 9).await;

    let empty_pat = fix.pat(owner_id, &[], &[]).await;
    let read_pat = fix.pat(owner_id, &["read"], &[]).await;
    let pinned_pat = fix.pat(owner_id, &["libredev:all"], &[org_a]).await;
    let full_pat = fix.pat(owner_id, &["libredev:all"], &[]).await;

    let list_path = |org: Uuid| format!("/api/v1/organizations/{org}/quotas");
    let quota_path =
        |target: Uuid, org: Uuid| format!("/api/v1/users/{target}/quota?organization_id={org}");
    let ws_path = |target: Uuid, org: Uuid| {
        format!("/api/v1/users/{target}/workspace-quota?organization_id={org}")
    };

    // Empty-scope owner PAT: the coarse gates refuse everything and the
    // engine (empty allow list) would too; nothing mutates, nothing audits.
    for org in [org_a, org_b] {
        let (status, body) = fix
            .request(&empty_pat, reqwest::Method::GET, &list_path(org), None)
            .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "empty-scope list {org}: {body}"
        );
        for path in [quota_path(bea_id, org), ws_path(bea_id, org)] {
            let (status, body) = fix
                .request(&empty_pat, reqwest::Method::GET, &path, None)
                .await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "empty-scope foreign read {path}: {body}"
            );
        }
        let (status, body) = fix
            .request(
                &empty_pat,
                reqwest::Method::PUT,
                &list_path(org),
                Some(json!({"owner_id": owner_id, "allowance_credits": 1})),
            )
            .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "empty-scope put {org}: {body}"
        );
    }
    let (status, body) = fix
        .request(
            &empty_pat,
            reqwest::Method::GET,
            &quota_path(owner_id, org_a),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "empty-scope self read: {body}"
    );
    assert!(
        fix.quota_write_audits().await.is_empty(),
        "refusals audit nothing"
    );
    assert_eq!(fix.policy_row(owner_id, org_a).await, None);
    assert_eq!(fix.policy_row(owner_id, org_b).await, None);

    // Read-only owner PAT: reads flow in both organizations (the scope
    // narrows verbs, not ids), mutations never do. Listings are strictly
    // per-organization.
    for (org, member, credits) in [(org_a, fix.ada_id, 5), (org_b, bea_id, 9)] {
        let (status, rows) = fix
            .request(&read_pat, reqwest::Method::GET, &list_path(org), None)
            .await;
        assert_eq!(status, StatusCode::OK, "read-only list {org}: {rows}");
        let rows = rows.as_array().expect("policy list");
        assert_eq!(rows.len(), 1, "one row per organization: {rows:?}");
        assert_eq!(rows[0]["owner_id"], json!(member.to_string()));
        assert_eq!(rows[0]["organization_id"], json!(org.to_string()));
        assert_eq!(rows[0]["allowance_credits"], json!(credits));
        let (status, body) = fix
            .request(
                &read_pat,
                reqwest::Method::PUT,
                &list_path(org),
                Some(json!({"owner_id": member, "allowance_credits": 2})),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "read-only put {org}: {body}");
    }
    for (target, org) in [(fix.ada_id, org_a), (bea_id, org_b)] {
        let (status, body) = fix
            .request(
                &read_pat,
                reqwest::Method::GET,
                &quota_path(target, org),
                None,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "read-only foreign quota {org}: {body}"
        );
        let (status, body) = fix
            .request(&read_pat, reqwest::Method::GET, &ws_path(target, org), None)
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "read-only workspace quota {org}: {body}"
        );
    }
    let (status, body) = fix
        .request(
            &read_pat,
            reqwest::Method::GET,
            &quota_path(owner_id, org_b),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "read-only self read: {body}");
    assert!(
        fix.quota_write_audits().await.is_empty(),
        "read-only writes audit nothing"
    );
    assert_eq!(fix.policy_row(fix.ada_id, org_b).await, None);

    // `libredev:all` pinned to organization A: full quota administration
    // inside A, nothing in B — not even where the owner's membership holds,
    // because the allow-list ceilings the owner's site grants.
    let (status, body) = fix
        .request(&pinned_pat, reqwest::Method::GET, &list_path(org_a), None)
        .await;
    assert_eq!(status, StatusCode::OK, "pinned list A: {body}");
    let (status, body) = fix
        .request(
            &pinned_pat,
            reqwest::Method::GET,
            &quota_path(fix.ada_id, org_a),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "pinned foreign read A: {body}");
    let (status, body) = fix
        .request(
            &pinned_pat,
            reqwest::Method::GET,
            &ws_path(fix.ada_id, org_a),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "pinned workspace read A: {body}");
    // The intentional self-quota membership path: the owner is also a member
    // of B, and their OWN budget stays membership-gated — never a second
    // organization authorization on top of the coarse `read` scope.
    let (status, body) = fix
        .request(
            &pinned_pat,
            reqwest::Method::GET,
            &quota_path(owner_id, org_b),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "pinned self read B (membership path): {body}"
    );

    let (status, body) = fix
        .request(
            &pinned_pat,
            reqwest::Method::PUT,
            &list_path(org_a),
            Some(json!({"owner_id": owner_id, "allowance_credits": 7})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "pinned put A: {body}");
    assert_eq!(body["allowance_credits"], json!(7));
    assert_eq!(body["organization_id"], json!(org_a.to_string()));
    assert_eq!(fix.policy_row(owner_id, org_a).await, Some(Some(7)));
    assert_eq!(
        fix.quota_write_audits().await,
        vec![org_a.to_string()],
        "audit-on-success"
    );

    let (status, body) = fix
        .request(&pinned_pat, reqwest::Method::GET, &list_path(org_b), None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "pinned list B: {body}");
    for path in [quota_path(bea_id, org_b), ws_path(bea_id, org_b)] {
        let (status, body) = fix
            .request(&pinned_pat, reqwest::Method::GET, &path, None)
            .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "pinned foreign read {path}: {body}"
        );
    }
    let (status, body) = fix
        .request(
            &pinned_pat,
            reqwest::Method::PUT,
            &list_path(org_b),
            // The owner IS a member of B: this 403 can only come from the
            // allow-list ceiling, not from membership or validation.
            Some(json!({"owner_id": owner_id, "allowance_credits": 3})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "pinned put B: {body}");
    assert_eq!(
        fix.policy_row(owner_id, org_b).await,
        None,
        "refused write stores nothing"
    );
    assert_eq!(
        fix.quota_write_audits().await,
        vec![org_a.to_string()],
        "refused organization-B write audits nothing"
    );

    // Unpinned `libredev:all` owner PAT: the intended full-scope owner
    // posture — both organizations fully readable and writable.
    for org in [org_a, org_b] {
        let (status, body) = fix
            .request(&full_pat, reqwest::Method::GET, &list_path(org), None)
            .await;
        assert_eq!(status, StatusCode::OK, "full-scope list {org}: {body}");
    }
    let (status, body) = fix
        .request(
            &full_pat,
            reqwest::Method::GET,
            &quota_path(bea_id, org_b),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "full-scope foreign read B: {body}");
    let (status, body) = fix
        .request(
            &full_pat,
            reqwest::Method::PUT,
            &list_path(org_b),
            Some(json!({"owner_id": owner_id, "allowance_credits": 3})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "full-scope put B: {body}");
    assert_eq!(body["allowance_credits"], json!(3));
    assert_eq!(fix.policy_row(owner_id, org_b).await, Some(Some(3)));
    let mut audits = fix.quota_write_audits().await;
    audits.sort();
    let mut expected = vec![org_a.to_string(), org_b.to_string()];
    expected.sort();
    assert_eq!(audits, expected, "one audit per successful write");

    // Existence hiding precedes every gate, for the narrowest credential.
    let ghost = Uuid::now_v7();
    for token in [&empty_pat, &read_pat, &pinned_pat, &full_pat] {
        let (status, _) = fix
            .request(token, reqwest::Method::GET, &list_path(ghost), None)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "unknown organization hides");
        let (status, _) = fix
            .request(
                token,
                reqwest::Method::PUT,
                &list_path(ghost),
                Some(json!({"owner_id": owner_id, "allowance_credits": 1})),
            )
            .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "unknown organization hides on write"
        );
    }
    fix.finish().await;
}

/// Delegated (non-owner) organization-role regression across two
/// organizations: an org-A `organization` read+update role session reaches
/// A end to end and nothing in B even with plain B membership (the known-org
/// asymmetry), a scoped delegated PAT intersects the role with its credential
/// (organization:manage works inside A, `read` never mutates), and unknown
/// organizations stay 404.
#[tokio::test]
async fn delegated_quota_role_stays_inside_the_granting_organization() {
    let _serial = TEST_SERIAL.lock().unwrap();
    let Some(fix) = Fix::start("credit-delegated-two-org").await else {
        return;
    };
    let org_a = fix.organization_id;
    let org_b = fix.seed_org("secondary").await;
    // Reader is a MEMBER of B: denials there answer the grant question, not
    // the membership question.
    fix.add_membership(fix.reader_id, org_b).await;
    let (bea_id, _bea_session) = fix.add_person("bea", "bea@example.com", Role::Member).await;
    fix.add_membership(bea_id, org_b).await;
    fix.seed_member_policy(bea_id, org_b, 9).await;
    fix.assign_org_role(
        fix.reader_id,
        &[("organization", "read"), ("organization", "update")],
    )
    .await;

    let list_path = |org: Uuid| format!("/api/v1/organizations/{org}/quotas");
    let quota_path =
        |target: Uuid, org: Uuid| format!("/api/v1/users/{target}/quota?organization_id={org}");

    // Session (carries `libredev:all`, so only RBAC decides): full access in
    // A, hard denial in B.
    let (status, body) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::PUT,
            &list_path(org_a),
            Some(json!({"owner_id": fix.ada_id, "allowance_credits": 4})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "delegated session put A: {body}");
    assert_eq!(body["allowance_credits"], json!(4));
    let (status, rows) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::GET,
            &list_path(org_a),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "delegated session list A: {rows}");
    let rows = rows.as_array().expect("policy list");
    assert_eq!(
        rows.len(),
        1,
        "the B row never appears in the A listing: {rows:?}"
    );
    assert_eq!(rows[0]["owner_id"], json!(fix.ada_id.to_string()));
    let (status, body) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::GET,
            &list_path(org_b),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "delegated session list B: {body}"
    );
    let (status, body) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::GET,
            &quota_path(bea_id, org_b),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "delegated session foreign read B: {body}"
    );
    let (status, body) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::PUT,
            &list_path(org_b),
            Some(json!({"owner_id": bea_id, "allowance_credits": 5})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "delegated session put B: {body}"
    );
    assert_eq!(
        fix.policy_row(bea_id, org_b).await,
        Some(Some(9)),
        "refused write stores nothing"
    );

    // Delegated PAT narrowed to `organization:manage`: the coarse gate lets
    // the named authority through and the role still pins it to A.
    let manage_pat = fix.pat(fix.reader_id, &["organization:manage"], &[]).await;
    let (status, body) = fix
        .request(&manage_pat, reqwest::Method::GET, &list_path(org_a), None)
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "delegated manage-pat list A: {body}"
    );
    let (status, body) = fix
        .request(
            &manage_pat,
            reqwest::Method::PUT,
            &list_path(org_a),
            Some(json!({"owner_id": fix.ada_id, "allowance_credits": 6})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "delegated manage-pat put A: {body}");
    assert_eq!(fix.policy_row(fix.ada_id, org_a).await, Some(Some(6)));
    let (status, body) = fix
        .request(&manage_pat, reqwest::Method::GET, &list_path(org_b), None)
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "delegated manage-pat list B: {body}"
    );
    let (status, body) = fix
        .request(
            &manage_pat,
            reqwest::Method::PUT,
            &list_path(org_b),
            Some(json!({"owner_id": bea_id, "allowance_credits": 5})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "delegated manage-pat put B: {body}"
    );

    // Delegated PAT with only the plain `read` scope: reads inside A, never
    // a mutation (coarse organization:manage gate and the engine agree).
    let read_pat = fix.pat(fix.reader_id, &["read"], &[]).await;
    let (status, body) = fix
        .request(
            &read_pat,
            reqwest::Method::GET,
            &quota_path(fix.ada_id, org_a),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "delegated read-pat foreign read A: {body}"
    );
    let (status, body) = fix
        .request(
            &read_pat,
            reqwest::Method::PUT,
            &list_path(org_a),
            Some(json!({"owner_id": fix.ada_id, "allowance_credits": 8})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "delegated read-pat put A: {body}"
    );
    let (status, body) = fix
        .request(&read_pat, reqwest::Method::GET, &list_path(org_b), None)
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "delegated read-pat list B: {body}"
    );
    assert_eq!(
        fix.policy_row(fix.ada_id, org_a).await,
        Some(Some(6)),
        "refused write changed nothing"
    );
    assert_eq!(
        fix.policy_row(bea_id, org_b).await,
        Some(Some(9)),
        "B rows are untouchable"
    );

    // Exactly the two successful writes audited; refusals stayed silent.
    assert_eq!(
        fix.quota_write_audits().await,
        vec![org_a.to_string(), org_a.to_string()],
        "audit-on-success only"
    );

    // Existence hiding precedes the role checks.
    let ghost = Uuid::now_v7();
    let (status, _) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::GET,
            &list_path(ghost),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "unknown organization hides");
    let (status, _) = fix
        .request(
            &fix.reader_token,
            reqwest::Method::PUT,
            &list_path(ghost),
            Some(json!({"owner_id": fix.ada_id, "allowance_credits": 1})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "unknown organization hides on write"
    );
    fix.finish().await;
}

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
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, resource_scope_entry,
};
use libredev_server::authn::tokens;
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
    /// Org member who is NOT the template creator: the authorizer-only pool
    /// gate distinguishes this actor from the creator floor.
    mate_id: Uuid,
    mate_token: String,
    /// Creator's `template:manage` PAT allow-listed to the seeded template.
    pat_manage: String,
    /// Creator's `template:manage` PAT allow-listed to an unrelated id
    /// (scope intersection must fail closed, hiding even existence).
    pat_foreign: String,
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
        let (mate_id, mate_token) =
            seed_person(&auth_store, &auth, &pool, "mate", "mate@example.com").await;
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(mate_id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed mate membership");

        let (template_id, version_id) = seed_template(&pool, organization_id, ada_id, "dev").await;

        // Scoped PATs riding the creator's identity: one allow-listed to the
        // seeded template, one allow-listed to an unrelated id.
        let pat_manage = mint_pat(&auth, ada_id, &["template:manage"], &[template_id]).await;
        let pat_foreign = mint_pat(&auth, ada_id, &["template:manage"], &[Uuid::now_v7()]).await;

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let audit_store: Arc<dyn libredev_server::audit::AuditStore> =
            Arc::new(libredev_server::audit::SqlAuditStore::new(pool.clone()));
        state.audit = Arc::new(
            libredev_server::audit::AuditRecorder::new(audit_store).with_outbox(Arc::new(
                libredev_server::audit::AuditOutbox::new(pool.clone()),
            )),
        );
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
            mate_id,
            mate_token,
            pat_manage,
            pat_foreign,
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

    /// Flip the template's lifecycle deprecation marker (empty = current).
    async fn set_deprecated(&self, reason: &str) {
        sqlx::query("UPDATE templates SET deprecated_reason = $1 WHERE id = $2")
            .bind(reason)
            .bind(self.template_id)
            .execute(&self.pool)
            .await
            .expect("toggle template deprecation");
    }

    /// Count of audit rows written with the lane's `kind` (the store wraps
    /// event payloads in an `additional_fields` envelope).
    async fn audit_count(&self, kind: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM audit_logs
             WHERE additional_values->'additional_fields'->>'kind' = $1",
        )
        .bind(kind)
        .fetch_one(&self.pool)
        .await
        .expect("count audit rows")
    }

    /// Seed a role with `level`/`effect` grants on `resource_type` actions
    /// and assign it to a user (`organization = None` for site roles, which
    /// assign with the nil-uuid sentinel). Invalidates the process-wide role
    /// cache like the authorization lane's helper.
    async fn grant_role(
        &self,
        user_id: Uuid,
        organization: Option<Uuid>,
        level: &str,
        effect: &str,
        resource_type: &str,
        actions: &[&str],
    ) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(organization)
            .bind(format!("prebuild-authz-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("seed role");
        for action in actions {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(role_id)
            .bind(level)
            .bind(effect)
            .bind(resource_type)
            .bind(action)
            .execute(&self.pool)
            .await
            .expect("seed role grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id)
             VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(user_id)
        .bind(organization.unwrap_or_else(Uuid::nil))
        .execute(&self.pool)
        .await
        .expect("assign role");
        libredev_server::authorization::invalidate_role_cache();
    }

    /// Grow the pool by one ready member (fills the deficit after a claim or
    /// an invalidation drain): sweep, succeed the build with an agent, sweep
    /// again. Returns the new member's workspace id.
    async fn grow_ready_member(&self, pool_id: Uuid) -> Uuid {
        let report = self.sweep(StdDuration::from_secs(3600)).await;
        assert_eq!(report.members_created, 1, "deficit must refill");
        let member = self
            .members(pool_id)
            .await
            .into_iter()
            .find(|(_, _, state)| state == "building")
            .expect("refill member must be building");
        self.terminalize_member_job(member.1, "").await;
        self.promote_ready(member.1, 4).await;
        let report = self.sweep(StdDuration::from_secs(3600)).await;
        assert_eq!(report.members_ready, 1, "refill must promote to ready");
        member.1
    }

    async fn put_reconciliation(
        &self,
        token: &str,
        paused: bool,
    ) -> (StatusCode, serde_json::Value) {
        self.request(
            token,
            reqwest::Method::PUT,
            "/api/v1/prebuilds/reconciliation",
            Some(json!({ "paused": paused })),
        )
        .await
    }

    async fn get_reconciliation(&self, token: &str) -> (StatusCode, serde_json::Value) {
        self.request(
            token,
            reqwest::Method::GET,
            "/api/v1/prebuilds/reconciliation",
            None,
        )
        .await
    }

    async fn invalidate_preset(
        &self,
        token: &str,
        template_id: Uuid,
        preset_id: Uuid,
    ) -> (StatusCode, serde_json::Value) {
        self.request(
            token,
            reqwest::Method::POST,
            &format!("/api/v1/templates/{template_id}/presets/{preset_id}/invalidate"),
            None,
        )
        .await
    }

    /// `POST /templates/{id}/prebuilds/invalidate`: the atomic bulk stamp
    /// sweep of the template's active version.
    async fn bulk_invalidate(&self, token: &str) -> (StatusCode, serde_json::Value) {
        self.request(
            token,
            reqwest::Method::POST,
            &format!("/api/v1/templates/{}/prebuilds/invalidate", self.template_id),
            None,
        )
        .await
    }

    /// Count of queued export rows carrying the lane's `kind` in their
    /// serialized event payload (proves the outbox rode the same
    /// transaction as the stamps and the audit rows).
    async fn outbox_count(&self, kind: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM audit_export_outbox
             WHERE payload->'additional_fields'->>'kind' = $1",
        )
        .bind(kind)
        .fetch_one(&self.pool)
        .await
        .expect("count outbox rows")
    }

    /// The durable invalidation stamp of one preset (`None` = never stamped).
    async fn preset_invalidated_at(&self, preset_id: Uuid) -> Option<DateTime<Utc>> {
        sqlx::query_scalar("SELECT invalidated_at FROM template_presets WHERE id = $1")
            .bind(preset_id)
            .fetch_optional(&self.pool)
            .await
            .expect("read preset stamp")
            .flatten()
    }

    /// Seed an additional (inactive by construction) version of the fix's
    /// template with a completed import job and source file, mirroring
    /// `seed_template`'s version seeding. Bulk invalidation must never stamp
    /// presets that hang off anything but the row `active_version_id`.
    async fn seed_version(&self, name: &str) -> Uuid {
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
        .bind(self.organization_id)
        .bind(self.ada_id)
        .execute(&self.pool)
        .await
        .expect("seed extra import job");
        let source_file_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(source_file_id)
        .bind(format!("seed-{version_id}"))
        .bind(self.ada_id)
        .bind(b"seed-source-archive".to_vec())
        .execute(&self.pool)
        .await
        .expect("seed extra source file");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id,
                  source_file_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(version_id)
        .bind(self.template_id)
        .bind(self.organization_id)
        .bind(name)
        .bind(self.ada_id)
        .bind(import_job_id)
        .bind(source_file_id)
        .execute(&self.pool)
        .await
        .expect("seed extra version");
        version_id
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
    /// declared credit cost. Its current contribution remains zero until claim.
    async fn promote_ready(&self, workspace_id: Uuid, cost_credits: i64) {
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
        sqlx::query(
            "UPDATE workspace_builds
             SET daily_cost_credits = $2, reserved_cost_credits = $2,
                 quota_consumed_credits = 0
             WHERE workspace_id = $1",
        )
        .bind(workspace_id)
        .bind(cost_credits)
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
        self.promote_ready(workspace_id, 4).await;
        let report = self.sweep(StdDuration::from_secs(3600)).await;
        assert_eq!(report.members_ready, 1, "member must promote to ready");
        (pool_id, workspace_id)
    }

    async fn consumed_credits(&self, owner_id: Uuid) -> Option<i64> {
        let policy_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM quota_policies
                            WHERE owner_id = $1 AND organization_id = $2)",
        )
        .bind(owner_id)
        .bind(self.organization_id)
        .fetch_one(&self.pool)
        .await
        .expect("check policy");
        if !policy_exists {
            return None;
        }
        let consumed: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(COALESCE(lb.quota_consumed_credits, 0))::bigint, 0)
             FROM workspaces w
             LEFT JOIN LATERAL (
                 SELECT b.quota_consumed_credits FROM workspace_builds b
                 WHERE b.workspace_id = w.id ORDER BY b.build_number DESC LIMIT 1
             ) lb ON TRUE
             WHERE w.owner_id = $1 AND w.organization_id = $2
               AND w.deleted_at IS NULL AND w.is_prebuild = false",
        )
        .bind(owner_id)
        .bind(self.organization_id)
        .fetch_one(&self.pool)
        .await
        .expect("read latest-build consumption");
        Some(consumed)
    }

    async fn seed_policy(&self, owner_id: Uuid, allowance_credits: i64) {
        sqlx::query(
            "INSERT INTO quota_policies
                 (owner_id, organization_id, allowance_credits, consumed_ms, fence_version)
             VALUES ($1, $2, $3, 0, 1)",
        )
        .bind(owner_id)
        .bind(self.organization_id)
        .bind(allowance_credits)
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

/// Mint a PAT for `user_id` with the given canonical scopes plus a resource
/// allow-list (`resource:<uuid>` entries). The returned string is the bearer
/// secret; the token id never reaches the wire.
async fn mint_pat(auth: &AuthService, user_id: Uuid, scopes: &[&str], allowed: &[Uuid]) -> String {
    let (id, secret, token) = tokens::mint("pat").expect("mint PAT");
    let hashed_secret = auth.tokens().hash_secret(&secret).expect("hash PAT");
    let mut canonical_scopes = scopes
        .iter()
        .map(|scope| (*scope).to_owned())
        .collect::<Vec<_>>();
    canonical_scopes.extend(allowed.iter().map(|id| resource_scope_entry(*id)));
    auth.store()
        .create_token(
            &id,
            NewToken {
                user_id,
                kind: TokenKind::Pat,
                hashed_secret,
                scopes: canonical_scopes,
                name: format!("prebuild-authz-{id}"),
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
        fix.consumed_credits(fix.ada_id).await,
        None,
        "pool creations must not touch the pool author's quota"
    );
    assert_eq!(
        fix.consumed_credits(system_id).await,
        None,
        "pool creations must not charge the system user either"
    );

    for (_, workspace_id, _) in &members {
        fix.terminalize_member_job(*workspace_id, "").await;
        fix.promote_ready(*workspace_id, 1).await;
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
    fix.seed_policy(fix.ada_id, 10).await;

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
    let remaining_ws = members[1].1;
    for (_, workspace_id, _) in &members {
        fix.terminalize_member_job(*workspace_id, "").await;
        fix.promote_ready(*workspace_id, 4).await;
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
        fix.consumed_credits(fix.ada_id).await,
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
        fix.consumed_credits(fix.ada_id).await,
        Some(4),
        "claim consumes the claimer's quota"
    );
    let claim_cost: Option<i64> = sqlx::query_scalar(
        "SELECT daily_cost_credits FROM workspace_builds WHERE workspace_id = $1 AND build_number = 2",
    )
    .bind(older_ws)
    .fetch_one(&fix.pool)
    .await
    .expect("claim build cost");
    assert_eq!(
        claim_cost,
        Some(4),
        "the claim build carries the reservation"
    );
    let claim_preset: Option<Uuid> = sqlx::query_scalar(
        "SELECT preset_id FROM workspace_builds WHERE workspace_id = $1 AND build_number = 2",
    )
    .bind(older_ws)
    .fetch_one(&fix.pool)
    .await
    .expect("claim build preset");
    assert_eq!(claim_preset, Some(preset_id));
    assert_eq!(
        fix.consumed_credits(system_id).await,
        None,
        "the system user is never charged"
    );

    // The claim has exactly one workspace-create audit row and one matching
    // transactional outbox row, carrying actor and template/preset context.
    let create_audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs
         WHERE resource_type = 'workspace' AND resource_id = $1 AND action = 'create'",
    )
    .bind(claimed_ws.to_string())
    .fetch_one(&fix.pool)
    .await
    .expect("claim create audits");
    assert_eq!(create_audits, 1);
    let claim_audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs
         WHERE resource_type = 'workspace' AND resource_id = $1
           AND additional_values->'additional_fields'->>'kind' = 'prebuild_claim'",
    )
    .bind(claimed_ws.to_string())
    .fetch_one(&fix.pool)
    .await
    .expect("claim-specific audits");
    assert_eq!(claim_audits, 1, "exactly one claim-specific audit event");
    let claim_outbox: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_export_outbox
         WHERE payload->>'resource_id' = $1
           AND payload->'additional_fields'->>'kind' = 'prebuild_claim'",
    )
    .bind(claimed_ws.to_string())
    .fetch_one(&fix.pool)
    .await
    .expect("claim-specific outbox rows");
    assert_eq!(claim_outbox, 1, "exactly one claim-specific outbox row");
    let outbox_rows = sqlx::query(
        "SELECT user_id, organization_id, payload FROM audit_export_outbox
         WHERE payload->>'resource_id' = $1 AND payload->>'action' = 'create'",
    )
    .bind(claimed_ws.to_string())
    .fetch_all(&fix.pool)
    .await
    .expect("claim outbox rows");
    assert_eq!(outbox_rows.len(), 1);
    let outbox = &outbox_rows[0];
    assert_eq!(
        outbox.try_get::<Option<Uuid>, _>("user_id").expect("actor"),
        Some(fix.ada_id)
    );
    assert_eq!(
        outbox
            .try_get::<Option<Uuid>, _>("organization_id")
            .expect("organization"),
        Some(fix.organization_id)
    );
    let payload: serde_json::Value = outbox.try_get("payload").expect("outbox payload");
    assert_eq!(payload["resource_target"], json!("warmie"));
    assert_eq!(
        payload["additional_fields"]["template_id"],
        json!(fix.template_id.to_string())
    );
    assert_eq!(
        payload["additional_fields"]["preset_id"],
        json!(preset_id.to_string())
    );
    assert_eq!(payload["additional_fields"]["preset_name"], json!("small"));
    assert_eq!(
        payload["additional_fields"]["pool_id"],
        json!(pool_id.to_string())
    );

    // A rejected claim (the name is already owned by the claimer) must not
    // add either half of the audit trail, even though another member is ready.
    let audits_before_rejection: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs")
        .fetch_one(&fix.pool)
        .await
        .expect("audit count before rejected claim");
    let outbox_before_rejection: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_export_outbox")
            .fetch_one(&fix.pool)
            .await
            .expect("outbox count before rejected claim");
    let (status, body) = fix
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
    assert_eq!(status, StatusCode::CONFLICT, "rejected claim: {body}");
    let audits_after_rejection: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs")
        .fetch_one(&fix.pool)
        .await
        .expect("audit count after rejected claim");
    let outbox_after_rejection: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_export_outbox")
            .fetch_one(&fix.pool)
            .await
            .expect("outbox count after rejected claim");
    assert_eq!(audits_after_rejection, audits_before_rejection);
    assert_eq!(outbox_after_rejection, outbox_before_rejection);

    // Force the outbox insert to fail after the claim's domain writes. The
    // whole claim, including its audit row and outbox row, must roll back.
    sqlx::query(
        "CREATE OR REPLACE FUNCTION fail_claim_audit() RETURNS trigger AS $$
         BEGIN RAISE EXCEPTION 'forced audit failure'; END;
         $$ LANGUAGE plpgsql",
    )
    .execute(&fix.pool)
    .await
    .expect("create failing audit function");
    sqlx::query(
        "CREATE TRIGGER fail_claim_audit BEFORE INSERT ON audit_export_outbox
         FOR EACH ROW EXECUTE FUNCTION fail_claim_audit()",
    )
    .execute(&fix.pool)
    .await
    .expect("create failing audit trigger");
    let (status, body) = fix
        .claim(
            &fix.ada_token,
            json!({
                "template_id": fix.template_id,
                "preset_id": preset_id,
                "name": "rollback",
                "parameters": [{ "name": "region", "value": "eu" }],
            }),
        )
        .await;
    sqlx::query("DROP TRIGGER fail_claim_audit ON audit_export_outbox")
        .execute(&fix.pool)
        .await
        .expect("drop failing audit trigger");
    sqlx::query("DROP FUNCTION fail_claim_audit()")
        .execute(&fix.pool)
        .await
        .expect("drop failing audit function");
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "claim: {body}");
    assert!(body.to_string().contains("forced audit failure"), "{body}");
    let rollback_workspaces: i64 =
        sqlx::query_scalar("SELECT count(*) FROM workspaces WHERE name = 'rollback'")
            .fetch_one(&fix.pool)
            .await
            .expect("rollback workspaces");
    assert_eq!(rollback_workspaces, 0);
    let rollback_audits: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE resource_target = 'rollback'")
            .fetch_one(&fix.pool)
            .await
            .expect("rollback audits");
    assert_eq!(rollback_audits, 0);
    let rollback_outbox: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_export_outbox
         WHERE payload->>'resource_target' = 'rollback'",
    )
    .fetch_one(&fix.pool)
    .await
    .expect("rollback outbox");
    assert_eq!(rollback_outbox, 0);
    let remaining_state: String =
        sqlx::query_scalar("SELECT state::text FROM prebuild_instances WHERE workspace_id = $1")
            .bind(remaining_ws)
            .fetch_one(&fix.pool)
            .await
            .expect("remaining member state");
    assert_eq!(
        remaining_state, "ready",
        "failed claim leaves its member ready"
    );
    let failed_claim_builds: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_builds WHERE workspace_id = $1 AND build_number = 2",
    )
    .bind(remaining_ws)
    .fetch_one(&fix.pool)
    .await
    .expect("failed claim builds");
    assert_eq!(failed_claim_builds, 0, "failed claim enqueues no build");
    assert_eq!(
        fix.consumed_credits(fix.ada_id).await,
        Some(4),
        "failed claim rolls back its quota reservation"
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
    fix.seed_policy(fix.ada_id, 3_600).await;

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
    let cold_audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs
         WHERE resource_type = 'workspace' AND resource_id = $1 AND action = 'create'",
    )
    .bind(cold_id.to_string())
    .fetch_one(&fix.pool)
    .await
    .expect("cold create audits");
    assert_eq!(
        cold_audits, 1,
        "cold fallback emits exactly one create event"
    );
    let cold_outbox: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_export_outbox
         WHERE payload->>'resource_id' = $1 AND payload->>'action' = 'create'",
    )
    .bind(cold_id.to_string())
    .fetch_one(&fix.pool)
    .await
    .expect("cold create outbox");
    assert_eq!(cold_outbox, 1);
    let rejected_claim_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs
         WHERE resource_id = $1 AND additional_values->'additional_fields'->>'kind' = 'prebuild_claim'",
    )
    .bind(cold_id.to_string())
    .fetch_one(&fix.pool)
    .await
    .expect("rejected claim events");
    assert_eq!(
        rejected_claim_events, 0,
        "a rejected claim emits no claim event"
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
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "outsiders cannot read pools (existence hidden: no readable grant)"
    );

    let (status, _) = fix
        .put_pool(
            &fix.outsider_token,
            fix.template_id,
            json!({ "preset_id": preset_id, "min_ready": 5, "max_ready": 5 }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "outsiders cannot write pools (existence hidden via the Read fallback)"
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

/// The pool/preset routes run through the shared scoped template authorizer:
/// the creator floor alone answers reads/writes for the creator; a plain
/// organization member sees nothing (the engine carries no org-member default
/// read — pool visibility is granted, not assumed); an org role turns reads
/// and writes on, an explicit deny refuses writes while the template stays
/// readable (403 not 404); restricted PATs intersect even the creator floor
/// (a foreign allow-list hides the resource entirely); the creator's delete
/// verb rides the same floor.
#[tokio::test]
async fn pool_routes_run_through_the_template_authorizer() {
    let Some(fix) = Fix::start("pb-authz").await else {
        return;
    };
    let preset_id = fix.seed_plain_preset("small").await;
    let pools_url = format!("/api/v1/templates/{}/prebuild-pools", fix.template_id);

    // Creator (ada owns the seeded template row): the floor grant alone
    // answers the list.
    let (status, _) = fix
        .request(&fix.ada_token, reqwest::Method::GET, &pools_url, None)
        .await;
    assert_eq!(status, StatusCode::OK, "creator may list pools");

    // Non-creator org member and foreign org member: no readable grant
    // exists, so both verbs hide the template entirely.
    for token in [&fix.mate_token, &fix.outsider_token] {
        let (status, _) = fix
            .request(token, reqwest::Method::GET, &pools_url, None)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "unreadable pool list: 404");
    }
    let (status, _) = fix
        .put_pool(
            &fix.mate_token,
            fix.template_id,
            json!({ "preset_id": preset_id, "min_ready": 1, "max_ready": 1 }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "unreadable pool write: 404");

    // Org-level role with read+update: reads and writes open up…
    fix.grant_role(
        fix.mate_id,
        Some(fix.organization_id),
        "org",
        "allow",
        "template",
        &["read", "update"],
    )
    .await;
    let (status, _) = fix
        .request(&fix.mate_token, reqwest::Method::GET, &pools_url, None)
        .await;
    assert_eq!(status, StatusCode::OK, "role read opens the pool list");
    let (status, body) = fix
        .put_pool(
            &fix.mate_token,
            fix.template_id,
            json!({ "preset_id": preset_id, "min_ready": 1, "max_ready": 1 }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "role update writes pools: {body}");
    let pool_id: Uuid = body["id"].as_str().expect("pool id").parse().expect("uuid");
    // …but `delete` was never granted, and the template IS readable now, so
    // the refusal is the readable-but-insufficient 403.
    let (status, _) = fix
        .request(
            &fix.mate_token,
            reqwest::Method::DELETE,
            &format!("{pools_url}/{pool_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "ungated delete verb: 403");

    // An explicit org-level deny on update outranks the allow role at the
    // same level; the read allow keeps the template readable → 403.
    fix.grant_role(
        fix.mate_id,
        Some(fix.organization_id),
        "org",
        "deny",
        "template",
        &["update"],
    )
    .await;
    let (status, _) = fix
        .put_pool(
            &fix.mate_token,
            fix.template_id,
            json!({ "preset_id": preset_id, "min_ready": 2, "max_ready": 2 }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "explicit deny: 403");
    let (status, _) = fix
        .request(&fix.mate_token, reqwest::Method::GET, &pools_url, None)
        .await;
    assert_eq!(status, StatusCode::OK, "deny on update keeps reads alive");

    // Creator PATs: `template:manage` covers the token gate either way, so
    // only the resource allow-list can distinguish them. The matching id
    // writes; the foreign id intersect-kills the creator floor entirely,
    // hiding even existence.
    let (status, _) = fix
        .put_pool(
            &fix.pat_manage,
            fix.template_id,
            json!({ "preset_id": preset_id, "min_ready": 1, "max_ready": 1 }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "allow-listed PAT writes");
    let (status, _) = fix
        .put_pool(
            &fix.pat_foreign,
            fix.template_id,
            json!({ "preset_id": preset_id, "min_ready": 1, "max_ready": 1 }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "foreign allow-list intersects the floor away"
    );

    // The creator floor carries every action, including Delete; the pool
    // row and its audit commit together.
    let (status, _) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::DELETE,
            &format!("{pools_url}/{pool_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "creator deletes the pool");

    fix.finish().await;
}

/// Deprecated templates refuse NEW workspaces identically on every entry
/// path — direct create, inline preset-backed create, and the dedicated
/// claim (which must leave the warm member untouched) — while foreign
/// templates stay hidden (404 before the deprecation refusal) and already
/// claimed workspaces keep their operational surface. Lifting the marker
/// returns warm claiming without touching the pool.
#[tokio::test]
async fn deprecated_templates_refuse_new_workspaces_on_every_entry_path() {
    let Some(fix) = Fix::start("pb-deprecated").await else {
        return;
    };
    let preset_id = fix.seed_plain_preset("small").await;
    // The claimer needs a quota policy: a claim settles the member's cost
    // onto the human owner (429 without one, as the quota-lane tests show).
    fix.seed_policy(fix.ada_id, 3_600).await;
    let (pool_id, _) = fix.one_ready_member(preset_id).await;

    // Claim the ready member while the template is current: this workspace
    // is the "existing" control for the rest of the test.
    let (status, _) = fix
        .claim(
            &fix.ada_token,
            json!({ "template_id": fix.template_id, "name": "keeper" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "warm claim while current");
    let claimed_id = {
        let row: Option<(Uuid,)> =
            sqlx::query_as("SELECT workspace_id FROM prebuild_instances WHERE state = 'claimed'")
                .fetch_optional(&fix.pool)
                .await
                .expect("claimed member");
        row.expect("keeper must own the claimed member").0
    };
    // Grow a second ready member so the deprecation assertions below run
    // against a pool that genuinely has warm capacity.
    fix.grow_ready_member(pool_id).await;

    fix.set_deprecated("use the kubernetes template").await;

    // Direct create.
    let (status, body) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({ "name": "never-direct", "template_id": fix.template_id })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "direct create: {body}");
    assert!(body.to_string().contains("deprecated"), "{body}");

    // Inline preset-backed create (refused before any claim is attempted).
    let (status, body) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({
                "name": "never-inline",
                "template_id": fix.template_id,
                "preset_id": preset_id,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "inline claim: {body}");

    // Dedicated claim: refused, and the warm member survives untouched.
    let (status, body) = fix
        .claim(
            &fix.ada_token,
            json!({ "template_id": fix.template_id, "name": "never-warm" }),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "warm claim: {body}");
    let ready: i64 =
        sqlx::query_scalar("SELECT count(*) FROM prebuild_instances WHERE state = 'ready'")
            .fetch_one(&fix.pool)
            .await
            .expect("count ready");
    assert_eq!(ready, 1, "a refused claim consumes no member");

    // Foreign claimer: existence hiding precedes the deprecation refusal.
    let (status, _) = fix
        .claim(
            &fix.outsider_token,
            json!({ "template_id": fix.template_id, "name": "steal" }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "foreign claim stays 404");

    // The already-claimed workspace is unaffected: its read surface serves.
    let (status, view) = fix
        .request(
            &fix.ada_token,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{claimed_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "existing workspace keeps its view");
    assert_eq!(view["name"], "keeper");

    // Lifting the marker returns warm claiming with no pool rework.
    fix.set_deprecated("").await;
    let (status, _) = fix
        .claim(
            &fix.ada_token,
            json!({ "template_id": fix.template_id, "name": "warm-now" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "current template claims again");
    let ready: i64 =
        sqlx::query_scalar("SELECT count(*) FROM prebuild_instances WHERE state = 'ready'")
            .fetch_one(&fix.pool)
            .await
            .expect("count ready");
    assert_eq!(ready, 0, "the released member is claimed again");

    fix.finish().await;
}

/// The global reconciliation pause is durable, deployment-RBAC-gated, and
/// freezes only the sweep: pool writes keep landing while paused, the sweep
/// creates nothing until resumed, and both toggles audit. Non-deployment
/// admins answer 403 on both verbs.
#[tokio::test]
async fn global_pause_freezes_and_resumes_the_sweep() {
    let Some(fix) = Fix::start("pb-pause").await else {
        return;
    };
    // ada gains deployment read+update through a site-level role; mate stays
    // a plain member and must be refused.
    fix.grant_role(
        fix.ada_id,
        None,
        "site",
        "allow",
        "deployment",
        &["read", "update"],
    )
    .await;

    let (status, body) = fix.get_reconciliation(&fix.ada_token).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "deployment read opens the state: {body}"
    );
    assert_eq!(body["reconciliation_paused"], false);
    let (status, _) = fix.get_reconciliation(&fix.mate_token).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no site role: 403");
    let (status, _) = fix.put_reconciliation(&fix.mate_token, true).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no site role: cannot pause");

    let (status, body) = fix.put_reconciliation(&fix.ada_token, true).await;
    assert_eq!(status, StatusCode::OK, "pause: {body}");
    assert_eq!(body["reconciliation_paused"], true);

    // Pool administration keeps working while paused; only the sweep stops.
    let preset_id = fix.seed_plain_preset("small").await;
    let (status, body) = fix
        .put_pool(
            &fix.ada_token,
            fix.template_id,
            json!({ "preset_id": preset_id, "min_ready": 1, "max_ready": 1 }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "pool write while paused: {body}");
    let pool_id: Uuid = body["id"].as_str().expect("pool id").parse().expect("uuid");
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_created, 0, "paused sweep creates nothing");
    assert_eq!(
        fix.members(pool_id).await.len(),
        0,
        "no member rows while paused"
    );

    let (status, body) = fix.put_reconciliation(&fix.ada_token, false).await;
    assert_eq!(status, StatusCode::OK, "resume: {body}");
    assert_eq!(body["reconciliation_paused"], false);
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_created, 1, "resumed sweep refills");

    assert_eq!(
        fix.audit_count("prebuild_reconciliation_pause").await,
        2,
        "both toggles audit"
    );

    fix.finish().await;
}

/// Preset invalidation is template-Update RBAC, stamps durably with its
/// audit row, and is level-triggered: the next sweep drains exactly the
/// members older than the stamp (claimed workspaces are never touched) and
/// the deficit refills fresh members that survive later sweeps.
#[tokio::test]
async fn preset_invalidation_drains_and_refills_warm_members() {
    let Some(fix) = Fix::start("pb-invalidate").await else {
        return;
    };
    let preset_id = fix.seed_plain_preset("small").await;
    let (pool_id, old_member_ws) = fix.one_ready_member(preset_id).await;

    // RBAC and ownership checks precede the stamp.
    let (status, _) = fix
        .invalidate_preset(&fix.outsider_token, fix.template_id, preset_id)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "foreign template: 404");
    let (status, _) = fix
        .invalidate_preset(&fix.ada_token, fix.template_id, Uuid::now_v7())
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "preset of another template: 404"
    );

    let (status, body) = fix
        .invalidate_preset(&fix.ada_token, fix.template_id, preset_id)
        .await;
    assert_eq!(status, StatusCode::OK, "creator invalidates: {body}");
    assert_eq!(body["preset_id"], preset_id.to_string());
    assert!(
        chrono::DateTime::parse_from_rfc3339(body["invalidated_at"].as_str().expect("stamp"))
            .is_ok(),
        "stamp is an rfc3339 instant: {body}"
    );
    assert_eq!(
        fix.audit_count("prebuild_preset_invalidate").await,
        1,
        "invalidation audits"
    );

    // One sweep drains the stale member and creates the refill.
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_deleted, 1, "pre-stamp member drains");
    assert_eq!(report.members_created, 1, "deficit refills");
    let members = fix.members(pool_id).await;
    let old_state = members
        .iter()
        .find(|(_, ws, _)| *ws == old_member_ws)
        .expect("old member row survives as history")
        .2
        .clone();
    assert_eq!(old_state, "discarded", "drained member is discarded");
    let new_ws = members
        .iter()
        .find(|(_, ws, _)| *ws != old_member_ws)
        .expect("refill member")
        .1;
    assert_eq!(
        fix.audit_count("prebuild_preset_drain").await,
        1,
        "the drain audits"
    );

    // Level-triggered: a member created after the stamp survives.
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(
        report.members_deleted, 0,
        "post-stamp members are never re-drained"
    );
    assert_eq!(report.members_created, 0, "the pool is already whole");

    // The refill completes through the standard path and goes ready.
    fix.terminalize_member_job(new_ws, "").await;
    fix.promote_ready(new_ws, 4).await;
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_ready, 1, "refill promotes to ready");
    let ready_ws: Uuid =
        sqlx::query_scalar("SELECT workspace_id FROM prebuild_instances WHERE state = 'ready'")
            .fetch_one(&fix.pool)
            .await
            .expect("ready member");
    assert_eq!(ready_ws, new_ws);

    fix.finish().await;
}

// ---------------------------------------------------------------------------
// Bulk active-version invalidation
// ---------------------------------------------------------------------------

/// Bulk invalidation stamps every preset of the active version with one
/// shared instant, returns the ids ordered by name, and commits each stamp
/// with its audit row and export-outbox row: the counts, the envelope
/// content (template + active-version facts), and the level-triggered drain
/// of an affected pool all prove the sweep is atomic and complete.
#[tokio::test]
async fn bulk_invalidation_stamps_every_active_version_preset_with_audit_and_outbox() {
    let Some(fix) = Fix::start("pb-bulk-stamp").await else {
        return;
    };
    let small = fix.seed_plain_preset("small").await;
    let large = fix.seed_plain_preset("large").await;
    let (pool_id, old_member_ws) = fix.one_ready_member(small).await;

    let (status, body) = fix.bulk_invalidate(&fix.ada_token).await;
    assert_eq!(status, StatusCode::OK, "creator stamps the sweep: {body}");
    assert_eq!(body["active_version_id"], fix.version_id.to_string());
    let ids: Vec<String> = body["preset_ids"]
        .as_array()
        .expect("preset id array")
        .iter()
        .map(|id| id.as_str().expect("preset id").to_owned())
        .collect();
    assert_eq!(
        ids,
        vec![large.to_string(), small.to_string()],
        "every active-version preset, ordered by name then id"
    );
    chrono::DateTime::parse_from_rfc3339(body["invalidated_at"].as_str().expect("stamp"))
        .expect("stamp is an rfc3339 instant");

    // Both presets carry one shared durable instant.
    let stamp_small = fix
        .preset_invalidated_at(small)
        .await
        .expect("small stamped");
    let stamp_large = fix
        .preset_invalidated_at(large)
        .await
        .expect("large stamped");
    assert_eq!(stamp_small, stamp_large, "one stamp for the whole sweep");

    // Audit and outbox: exactly one row per stamp, contents name the
    // template and the stamped active version.
    assert_eq!(
        fix.audit_count("prebuild_preset_bulk_invalidate").await,
        2,
        "one audit row per stamped preset"
    );
    assert_eq!(
        fix.outbox_count("prebuild_preset_bulk_invalidate").await,
        2,
        "the export rows ride the same transaction"
    );
    let (audited_template, audited_version): (String, String) = sqlx::query_as(
        "SELECT additional_values->'additional_fields'->>'template_id',
                additional_values->'additional_fields'->>'active_version_id'
         FROM audit_logs
         WHERE additional_values->'additional_fields'->>'kind' = 'prebuild_preset_bulk_invalidate'
         LIMIT 1",
    )
    .fetch_one(&fix.pool)
    .await
    .expect("audit envelope facts");
    assert_eq!(audited_template, fix.template_id.to_string());
    assert_eq!(audited_version, fix.version_id.to_string());
    let outbox_kind: Option<String> = sqlx::query_scalar(
        "SELECT payload->'additional_fields'->>'kind' FROM audit_export_outbox
         WHERE payload->'additional_fields'->>'kind' = 'prebuild_preset_bulk_invalidate'
         LIMIT 1",
    )
    .fetch_optional(&fix.pool)
    .await
    .expect("outbox payload kind");
    assert_eq!(
        outbox_kind.as_deref(),
        Some("prebuild_preset_bulk_invalidate")
    );

    // The reconciler needs no bulk-specific wiring: the existing stamp drain
    // picks the pool up on its next sweep and refills the deficit.
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_deleted, 1, "pre-stamp member drains");
    assert_eq!(report.members_created, 1, "deficit refills");
    let members = fix.members(pool_id).await;
    assert_eq!(
        members
            .iter()
            .find(|(_, ws, _)| *ws == old_member_ws)
            .expect("drained member row survives as history")
            .2,
        "discarded"
    );

    fix.finish().await;
}

/// The active version is the selector: presets of an inactive version of the
/// same template are never stamped and never returned, re-pointing the
/// pointer moves the sweep's target, and a template without any active
/// version answers the pool-write `409` (bulk invalidation targets the
/// version the reconciler builds).
#[tokio::test]
async fn bulk_invalidation_is_bound_to_the_active_version() {
    let Some(fix) = Fix::start("pb-bulk-binding").await else {
        return;
    };
    let active_preset = fix.seed_plain_preset("active-only").await;
    let stale_version = fix.seed_version("v2").await;
    let stale_preset = fix.seed_preset(stale_version, "stale", &[]).await;

    let (status, body) = fix.bulk_invalidate(&fix.ada_token).await;
    assert_eq!(status, StatusCode::OK, "stamp the active version: {body}");
    let ids: Vec<String> = body["preset_ids"]
        .as_array()
        .expect("preset id array")
        .iter()
        .map(|id| id.as_str().expect("preset id").to_owned())
        .collect();
    assert_eq!(ids, vec![active_preset.to_string()], "active only");
    assert!(
        fix.preset_invalidated_at(stale_preset).await.is_none(),
        "a preset of an inactive version is never stamped"
    );

    // Re-pointing the pointer moves the sweep's target; the previously
    // stamped active-version preset stays stamped but drops out of the set.
    sqlx::query("UPDATE templates SET active_version_id = $1 WHERE id = $2")
        .bind(stale_version)
        .bind(fix.template_id)
        .execute(&fix.pool)
        .await
        .expect("move active version pointer");
    let (status, body) = fix.bulk_invalidate(&fix.ada_token).await;
    assert_eq!(status, StatusCode::OK, "sweep follows the pointer: {body}");
    assert_eq!(body["active_version_id"], stale_version.to_string());
    let ids: Vec<String> = body["preset_ids"]
        .as_array()
        .expect("preset id array")
        .iter()
        .map(|id| id.as_str().expect("preset id").to_owned())
        .collect();
    assert_eq!(ids, vec![stale_preset.to_string()]);
    assert!(fix.preset_invalidated_at(stale_preset).await.is_some());

    // No active version: the pool-write conflict, not a silent empty sweep.
    sqlx::query("UPDATE templates SET active_version_id = NULL WHERE id = $1")
        .bind(fix.template_id)
        .execute(&fix.pool)
        .await
        .expect("clear active version");
    let (status, body) = fix.bulk_invalidate(&fix.ada_token).await;
    assert_eq!(status, StatusCode::CONFLICT, "no active version: {body}");
    assert!(
        body["validations"]
            .to_string()
            .contains("template has no active version"),
        "the conflict names the cause: {body}"
    );

    fix.finish().await;
}

/// An active version without presets is the successful empty answer (like
/// the enumeration reads): `200` with an empty id list, no stamps, and — the
/// atomicity boundary — no audit or outbox rows either, because nothing
/// happened to record.
#[tokio::test]
async fn bulk_invalidation_without_presets_is_a_successful_empty_sweep() {
    let Some(fix) = Fix::start("pb-bulk-empty").await else {
        return;
    };
    // The seeded template's active version carries no presets at all.

    let (status, body) = fix.bulk_invalidate(&fix.ada_token).await;
    assert_eq!(status, StatusCode::OK, "empty sweep succeeds: {body}");
    assert_eq!(body["active_version_id"], fix.version_id.to_string());
    assert_eq!(
        body["preset_ids"].as_array().expect("preset id array").len(),
        0,
        "nothing to stamp, nothing to return"
    );
    assert_eq!(
        fix.audit_count("prebuild_preset_bulk_invalidate").await,
        0,
        "an empty sweep records nothing"
    );
    assert_eq!(
        fix.outbox_count("prebuild_preset_bulk_invalidate").await,
        0,
        "an empty sweep exports nothing"
    );

    fix.finish().await;
}

/// Already-invalidated presets are re-stamped, not refused: two consecutive
/// sweeps return the same set, the durable instant moves forward, and the
/// single following reconciliation drain still removes each pre-stamp member
/// exactly once and then settles (level-triggered, safe to repeat).
#[tokio::test]
async fn bulk_invalidation_re_stamps_already_invalidated_presets_idempotently() {
    let Some(fix) = Fix::start("pb-bulk-idempotent").await else {
        return;
    };
    let preset_a = fix.seed_plain_preset("alpha").await;
    let _preset_b = fix.seed_plain_preset("beta").await;
    let (pool_id, old_member_ws) = fix.one_ready_member(preset_a).await;

    let (status, first) = fix.bulk_invalidate(&fix.ada_token).await;
    assert_eq!(status, StatusCode::OK, "first sweep: {first}");
    let first_stamp = fix
        .preset_invalidated_at(preset_a)
        .await
        .expect("first stamp");

    // Second sweep with no reconciliation in between: same ids, newer stamp.
    let (status, second) = fix.bulk_invalidate(&fix.ada_token).await;
    assert_eq!(status, StatusCode::OK, "re-stamp is accepted: {second}");
    assert_eq!(first["preset_ids"], second["preset_ids"], "same set");
    let second_stamp = fix
        .preset_invalidated_at(preset_a)
        .await
        .expect("second stamp");
    assert!(
        second_stamp >= first_stamp,
        "the instant only moves forward"
    );
    assert_eq!(
        fix.audit_count("prebuild_preset_bulk_invalidate").await,
        4,
        "each sweep records its own sweep"
    );
    assert_eq!(
        fix.outbox_count("prebuild_preset_bulk_invalidate").await,
        4,
        "each committed sweep exports its own rows"
    );

    // One drain regardless of stamp count: the member predates both stamps
    // and is retired exactly once; a further sweep is a no-op.
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_deleted, 1, "drained once, not twice");
    assert_eq!(report.members_created, 1, "deficit refills");
    assert_eq!(
        fix.members(pool_id)
            .await
            .iter()
            .find(|(_, ws, _)| *ws == old_member_ws)
            .expect("history row survives")
            .2,
        "discarded"
    );
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_deleted, 0, "level-triggered settles");
    assert_eq!(report.members_created, 0, "the pool is already whole");

    fix.finish().await;
}

/// The bulk route funnels through the exact template authorizer the pool
/// writes use: foreign callers get the existence-hiding `404` (and no
/// stamp), a role `update` grant opens the sweep, an explicit deny answers
/// the readable-but-insufficient `403`, and the PAT resource allow-list
/// ceiling holds — an unrelated allow-list intersects even the creator floor
/// away, while the allow-listed PAT stamps through.
#[tokio::test]
async fn bulk_invalidation_routes_run_through_the_template_authorizer() {
    let Some(fix) = Fix::start("pb-bulk-authz").await else {
        return;
    };
    let preset_id = fix.seed_plain_preset("small").await;

    // No grants at all: outsider and same-org non-creator are hidden.
    for token in [&fix.outsider_token, &fix.mate_token] {
        let (status, _) = fix.bulk_invalidate(token).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "unreadable template: 404");
    }
    assert!(
        fix.preset_invalidated_at(preset_id).await.is_none(),
        "a denied sweep stamps nothing"
    );
    assert_eq!(
        fix.audit_count("prebuild_preset_bulk_invalidate").await,
        0,
        "a denied sweep records nothing"
    );

    // Org role with read+update opens it…
    fix.grant_role(
        fix.mate_id,
        Some(fix.organization_id),
        "org",
        "allow",
        "template",
        &["read", "update"],
    )
    .await;
    let (status, body) = fix.bulk_invalidate(&fix.mate_token).await;
    assert_eq!(status, StatusCode::OK, "role update stamps: {body}");

    // …an explicit deny on update answers 403 (template still readable).
    fix.grant_role(
        fix.mate_id,
        Some(fix.organization_id),
        "org",
        "deny",
        "template",
        &["update"],
    )
    .await;
    let (status, _) = fix.bulk_invalidate(&fix.mate_token).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "explicit deny: 403");

    // PAT ceilings: allow-listed to the template writes; allow-listed to an
    // unrelated id loses the creator floor to the scope intersection and
    // gets the hiding 404 — no stamp, no audit.
    let (status, _) = fix.bulk_invalidate(&fix.pat_foreign).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "foreign allow-list intersects the floor away"
    );
    let audit_before_manage = fix.audit_count("prebuild_preset_bulk_invalidate").await;
    let (status, _) = fix.bulk_invalidate(&fix.pat_manage).await;
    assert_eq!(status, StatusCode::OK, "allow-listed PAT stamps");
    assert_eq!(
        fix.audit_count("prebuild_preset_bulk_invalidate").await,
        audit_before_manage + 1,
        "the accepted sweep audits; the refused one did not"
    );

    fix.finish().await;
}

/// Atomicity through a real in-transaction failure: a trigger that rejects
/// only the SECOND bulk audit row aborts the sweep mid-loop — after the
/// first stamp, its audit row, and its outbox row were already written. The
/// response is a server error and NONE of it survives: no stamp on either
/// preset, no audit row, no outbox row. Removing the injection lets the
/// same request commit the whole sweep, proving the rollback was the
/// failure's, not a partial-commit design.
#[tokio::test]
async fn bulk_invalidation_rolls_back_stamps_audit_and_outbox_together() {
    let Some(fix) = Fix::start("pb-bulk-rollback").await else {
        return;
    };
    let preset_a = fix.seed_plain_preset("alpha").await;
    let preset_b = fix.seed_plain_preset("beta").await;

    // Stamped in name order (alpha, then beta): reject only the SECOND
    // preset's audit row, so the transaction dies after the first stamp,
    // its audit row, and its outbox row were already written. An atomic
    // sweep must roll all three back together.
    sqlx::query(
        "CREATE OR REPLACE FUNCTION pb_fail_second_bulk_audit() RETURNS trigger AS $$
         BEGIN RAISE EXCEPTION 'injected bulk audit failure'; END;
         $$ LANGUAGE plpgsql",
    )
    .execute(&fix.pool)
    .await
    .expect("create failing bulk audit function");
    sqlx::query(&format!(
        "CREATE TRIGGER pb_bulk_audit_second_fail BEFORE INSERT ON audit_logs
         FOR EACH ROW
         WHEN (NEW.additional_values->'additional_fields'->>'kind'
                   = 'prebuild_preset_bulk_invalidate'
               AND NEW.resource_id = '{preset_b}')
         EXECUTE FUNCTION pb_fail_second_bulk_audit()"
    ))
    .execute(&fix.pool)
    .await
    .expect("create failing bulk audit trigger");

    let (status, body) = fix.bulk_invalidate(&fix.ada_token).await;
    assert!(
        status.is_server_error(),
        "the injected failure fails the whole sweep, got {status}: {body}"
    );
    assert!(
        body.to_string().contains("injected bulk audit failure"),
        "the failure surfaces from inside the transaction: {body}"
    );
    assert!(
        fix.preset_invalidated_at(preset_a).await.is_none(),
        "the first stamp rolled back with the second audit"
    );
    assert!(
        fix.preset_invalidated_at(preset_b).await.is_none(),
        "no partial stamp survives"
    );
    assert_eq!(
        fix.audit_count("prebuild_preset_bulk_invalidate").await,
        0,
        "no audit row survives"
    );
    assert_eq!(
        fix.outbox_count("prebuild_preset_bulk_invalidate").await,
        0,
        "the enqueued export row rolled back too"
    );

    sqlx::query("DROP TRIGGER pb_bulk_audit_second_fail ON audit_logs")
        .execute(&fix.pool)
        .await
        .expect("drop failing bulk audit trigger");
    sqlx::query("DROP FUNCTION pb_fail_second_bulk_audit()")
        .execute(&fix.pool)
        .await
        .expect("drop failing bulk audit function");
    let (status, body) = fix.bulk_invalidate(&fix.ada_token).await;
    assert_eq!(status, StatusCode::OK, "without the failure it commits: {body}");
    assert_eq!(
        body["preset_ids"].as_array().expect("preset ids").len(),
        2
    );
    assert_eq!(
        fix.audit_count("prebuild_preset_bulk_invalidate").await,
        2,
        "the same sweep commits when the failure is gone"
    );
    assert_eq!(
        fix.outbox_count("prebuild_preset_bulk_invalidate").await,
        2,
        "audit and outbox commit as one"
    );

    fix.finish().await;
}

/// The whole point of the bulk stamp: one sweep drains the pre-stamp warm
/// fleet of EVERY pool on the version and refills each, while an
/// already-claimed workspace — even one that predates the stamp — stays with
/// its owner untouched.
#[tokio::test]
async fn bulk_invalidation_drains_and_refills_every_active_pool() {
    let Some(fix) = Fix::start("pb-bulk-drain").await else {
        return;
    };
    fix.seed_policy(fix.ada_id, 3_600).await;
    let small = fix.seed_plain_preset("small").await;
    let large = fix.seed_plain_preset("large").await;
    let (pool_small, ws_small) = fix.one_ready_member(small).await;
    let (_pool_large, _ws_large) = fix.one_ready_member(large).await;

    // Claim the small pool's member BEFORE the stamp: the human's workspace
    // must survive every later drain no matter how old it is.
    let (status, _body) = fix
        .claim(
            &fix.ada_token,
            json!({ "template_id": fix.template_id, "preset_id": small, "name": "keeper" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "warm claim before the stamp");
    // Grow a replacement so both pools hold a pre-stamp warm member.
    fix.grow_ready_member(pool_small).await;

    let (status, body) = fix.bulk_invalidate(&fix.ada_token).await;
    assert_eq!(status, StatusCode::OK, "stamp both presets: {body}");
    assert_eq!(
        body["preset_ids"].as_array().expect("preset ids").len(),
        2
    );

    // One sweep per pool: pre-stamp ready member drained, deficit refilled.
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_deleted, 2, "both pools drain their member");
    assert_eq!(report.members_created, 2, "both pools refill");
    let claimed_state: String =
        sqlx::query_scalar("SELECT state::text FROM prebuild_instances WHERE workspace_id = $1")
            .bind(ws_small)
            .fetch_one(&fix.pool)
            .await
            .expect("claimed member row");
    assert_eq!(
        claimed_state, "claimed",
        "the claimed pre-stamp member is never drained"
    );

    // Level-triggered settle: the post-stamp refills are never re-drained.
    let report = fix.sweep(StdDuration::from_secs(3600)).await;
    assert_eq!(report.members_deleted, 0);
    assert_eq!(report.members_created, 0);

    fix.finish().await;
}

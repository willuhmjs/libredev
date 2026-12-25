//! Real-PostgreSQL integration tests for the template lifecycle surface:
//! metadata PATCH, safe DELETE with live-workspace reporting, and version
//! archive/unarchive. Authorization goes through the `role_grants` engine,
//! so same-organization membership alone never mutates: peers without a
//! `template` read grant see `404`, readers without the action grant see
//! `403`, and creators keep their owner floor.
//!
//! The fixture mirrors `tests/templates_files.rs` (shared user ids between
//! the auth store and the `users` rows) and the role seeding from
//! `tests/job_control_pg.rs`.
//!
//! Run with: `cargo test -p libredev-server --test templates_lifecycle_pg`

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use chrono::{DateTime, Duration, DurationRound, Utc};
use libredev_crypto::envelope::Keyring;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::authn::AuthService;
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, InMemoryAuthStore, NewToken, Role, TokenKind, UserStatus,
    resource_scope_entry,
};
use libredev_server::authn::tokens::{self, TokenHasher};
use libredev_server::authorization::invalidate_role_cache;
use libredev_server::secrets::{DeliveryPolicy, SecretsBudgets, SecretsService};
use libredev_server::templates::CleanupVersionsOutcome;
use libredev_server::templates::SqlTemplateStore;
use libredev_server::templates::TemplateStore as _;
use libredev_server::templates::templates_routes;
use libredev_server::{builds, workspaces};
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    app: Router,
    /// Full-scope session for the template creator (org A member).
    creator: String,
    /// Full-scope session for a second org A member with no grants.
    peer: String,
    /// Full-scope session for an org B member (cross-organization).
    outsider: String,
    /// PAT with no scopes for the creator (scope-gate check).
    bare_pat: String,
    auth_store: Arc<InMemoryAuthStore>,
    token_hasher: TokenHasher,
    creator_id: Uuid,
    peer_id: Uuid,
    org_a: Uuid,
    org_b: Uuid,
    template_id: Uuid,
    /// Succeeded, initially inactive version.
    version_one: Uuid,
    /// Succeeded version pinned as the template's active version.
    version_two: Uuid,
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
        let token_hasher = TokenHasher::test_default();
        let service = AuthService::with_hashers(
            auth_store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            token_hasher.clone(),
        );

        let creator = auth_store
            .create_user(
                "ada@example.com",
                "ada",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create creator");
        let peer = auth_store
            .create_user(
                "dan@example.com",
                "dan",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create peer");
        let outsider = auth_store
            .create_user(
                "bob@example.com",
                "bob",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create outsider");
        let creator_session = service
            .issue_session(&creator, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue creator session")
            .token;
        let peer_session = service
            .issue_session(&peer, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue peer session")
            .token;
        let outsider_session = service
            .issue_session(&outsider, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue outsider session")
            .token;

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
        .bind(creator.id)
        .bind(peer.id)
        .bind(outsider.id)
        .execute(&pool)
        .await
        .expect("seed users");
        sqlx::query(
            "INSERT INTO organization_members (user_id, organization_id) VALUES \
             ($1, $2), ($3, $2), ($4, $5)",
        )
        .bind(creator.id)
        .bind(org_a)
        .bind(peer.id)
        .bind(outsider.id)
        .bind(org_b)
        .execute(&pool)
        .await
        .expect("seed memberships");

        let (bare_pat_id, bare_secret, bare_pat) = tokens::mint("pat").expect("mint pat");
        auth_store
            .create_token(
                &bare_pat_id,
                NewToken {
                    user_id: creator.id,
                    kind: TokenKind::Pat,
                    hashed_secret: token_hasher
                        .hash_secret(&bare_secret)
                        .expect("hash pat secret"),
                    scopes: vec![],
                    name: "lifecycle-bare".to_owned(),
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

        // Template owned by `creator` in org A with two succeeded versions;
        // version two is active.
        let template_id: Uuid = sqlx::query_scalar(
            "INSERT INTO templates (organization_id, name, display_name, description, icon, \
             provisioner, created_by) \
             VALUES ($1, 'docker', 'Docker', 'Local docker templates', '', \
                     'terraform'::provisioner_type, $2) \
             RETURNING id",
        )
        .bind(org_a)
        .bind(creator.id)
        .fetch_one(&pool)
        .await
        .expect("seed template");
        let version_one = Self::seed_version(&pool, org_a, creator.id, template_id, "v1").await;
        let version_two = Self::seed_version(&pool, org_a, creator.id, template_id, "v2").await;
        sqlx::query("UPDATE templates SET active_version_id = $2 WHERE id = $1")
            .bind(template_id)
            .bind(version_two)
            .execute(&pool)
            .await
            .expect("activate v2");

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        state.secrets = Some(Arc::new(SecretsService::new(
            pool.clone(),
            Keyring::new(1, [7_u8; 32]),
            SecretsBudgets::default(),
            DeliveryPolicy::default(),
        )));
        // Production assembly posture: SQL audit store plus the export
        // outbox, so the lifecycle handlers' transaction-joined audit writes
        // land in the same database the assertions below inspect.
        state.audit = Arc::new(
            libredev_server::audit::AuditRecorder::new(Arc::new(
                libredev_server::audit::SqlAuditStore::new(pool.clone()),
            ))
            .with_outbox(Arc::new(libredev_server::audit::AuditOutbox::new(
                pool.clone(),
            ))),
        );
        let app = Router::new()
            .nest(
                "/api/v1",
                templates_routes()
                    .merge(workspaces::routes())
                    .merge(builds::routes())
                    .layer(AddExtensionLayer::new(service)),
            )
            .with_state(state);

        Some(Self {
            pg,
            fresh,
            pool,
            app,
            creator: creator_session,
            peer: peer_session,
            outsider: outsider_session,
            bare_pat,
            auth_store,
            token_hasher,
            creator_id: creator.id,
            peer_id: peer.id,
            org_a,
            org_b,
            template_id,
            version_one,
            version_two,
        })
    }

    /// One succeeded import job plus its version row; returns the version id.
    async fn seed_version(
        pool: &sqlx::PgPool,
        organization_id: Uuid,
        initiator_id: Uuid,
        template_id: Uuid,
        name: &str,
    ) -> Uuid {
        let job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO provisioner_jobs (organization_id, initiator_id, initiator_kind, \
             initiator_name, job_type, provisioner, tags, input, completed_at) \
             VALUES ($1, $2, 'human', 'ada', 'template_version_import', \
                     'terraform'::provisioner_type, '{}'::jsonb, '{}'::jsonb, \
                     now()) \
             RETURNING id",
        )
        .bind(organization_id)
        .bind(initiator_id)
        .fetch_one(pool)
        .await
        .expect("seed import job");
        // Build enqueue copies the version's source archive onto its job. Keep
        // the fixture's versions as complete as real imported versions so the
        // workspace creation path can exercise the real inheritance logic.
        let file_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(file_id)
        .bind(format!("seed-{file_id}"))
        .bind(initiator_id)
        .bind(b"seed-source-archive".to_vec())
        .execute(pool)
        .await
        .expect("seed source file");
        sqlx::query_scalar(
            "INSERT INTO template_versions (template_id, organization_id, name, message, \
             readme, created_by, import_job_id, source_file_id) \
             VALUES ($1, $2, $3, '', '', $4, $5, $6) RETURNING id",
        )
        .bind(template_id)
        .bind(organization_id)
        .bind(name)
        .bind(initiator_id)
        .bind(job_id)
        .bind(file_id)
        .fetch_one(pool)
        .await
        .expect("seed version")
    }

    /// Seed a live (non-prebuild) workspace on the template whose newest
    /// build pins `version_id`; returns the workspace id.
    async fn seed_workspace(&self, name: &str, owner_id: Uuid, version_id: Uuid) -> Uuid {
        let template_id: Uuid =
            sqlx::query_scalar("SELECT id FROM templates WHERE id = $1 AND deleted_at IS NULL")
                .bind(self.template_id)
                .fetch_one(&self.pool)
                .await
                .expect("live template");
        let job_id: Uuid =
            sqlx::query_scalar("SELECT import_job_id FROM template_versions WHERE id = $1")
                .bind(version_id)
                .fetch_one(&self.pool)
                .await
                .expect("version job");
        let workspace_id: Uuid = sqlx::query_scalar(
            "INSERT INTO workspaces (organization_id, owner_id, template_id, name) \
             VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(self.org_a)
        .bind(owner_id)
        .bind(template_id)
        .bind(name)
        .fetch_one(&self.pool)
        .await
        .expect("seed workspace");
        sqlx::query(
            "INSERT INTO workspace_builds (workspace_id, template_version_id, build_number, \
             transition, initiator_id, job_id) \
             VALUES ($1, $2, 1, 'start', $3, $4)",
        )
        .bind(workspace_id)
        .bind(version_id)
        .bind(owner_id)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("seed build");
        workspace_id
    }

    /// Attach an org-level role with one allow grant per action to `user`.
    async fn grant(&self, user_id: Uuid, actions: &[&str]) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(self.org_a)
            .bind(format!("lifecycle-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("role");
        for action in actions {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
                 VALUES ($1, 'org', 'allow', 'template', $2)",
            )
            .bind(role_id)
            .bind(action)
            .execute(&self.pool)
            .await
            .expect("grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(user_id)
        .bind(self.org_a)
        .execute(&self.pool)
        .await
        .expect("assignment");
        invalidate_role_cache();
    }

    async fn mint_pat(
        &self,
        user_id: Uuid,
        scopes: Vec<String>,
        auth_method: AuthMethod,
        amr: Amr,
    ) -> String {
        let (id, secret, raw) = tokens::mint("pat").expect("mint pat");
        self.auth_store
            .create_token(
                &id,
                NewToken {
                    user_id,
                    kind: TokenKind::Pat,
                    hashed_secret: self
                        .token_hasher
                        .hash_secret(&secret)
                        .expect("hash pat secret"),
                    scopes,
                    name: "lifecycle-restricted".to_owned(),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method,
                    amr,
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("store restricted pat");
        raw
    }

    async fn create_service_account(&self, username: &str) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users \
             (id, username, email, status, is_service_account, login_type, hashed_password) \
             VALUES ($1, $2, '', 'active', TRUE, 'none', NULL)",
        )
        .bind(id)
        .bind(username)
        .execute(&self.pool)
        .await
        .expect("seed service account");
        self.auth_store
            .create_service_account(id, username, Role::Member, UserStatus::Active)
            .await
            .expect("memory service account");
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(id)
            .bind(self.org_a)
            .execute(&self.pool)
            .await
            .expect("service account membership");
        id
    }

    async fn seed_template(&self, name: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO templates (organization_id, name, provisioner, created_by) \
             VALUES ($1, $2, 'terraform'::provisioner_type, $3) RETURNING id",
        )
        .bind(self.org_a)
        .bind(name)
        .bind(self.creator_id)
        .fetch_one(&self.pool)
        .await
        .expect("seed second template")
    }

    async fn soft_deleted(&self) -> bool {
        sqlx::query_scalar("SELECT deleted_at IS NOT NULL FROM templates WHERE id = $1")
            .bind(self.template_id)
            .fetch_one(&self.pool)
            .await
            .expect("template row")
    }

    async fn live_workspaces(&self) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*)::bigint FROM workspaces \
             WHERE template_id = $1 AND deleted_at IS NULL",
        )
        .bind(self.template_id)
        .fetch_one(&self.pool)
        .await
        .expect("workspace count")
    }

    /// Mark the version's import job failed (the generated status column
    /// flips to `failed` once `error` is set on a completed job).
    async fn fail_job(&self, version_id: Uuid) {
        sqlx::query(
            "UPDATE provisioner_jobs SET error = 'import exploded' \
             WHERE id = (SELECT import_job_id FROM template_versions WHERE id = $1)",
        )
        .bind(version_id)
        .execute(&self.pool)
        .await
        .expect("fail import job");
    }

    /// Append one more build to an existing workspace, superseding its
    /// current newest build as the version consumer.
    async fn add_build(&self, workspace_id: Uuid, version_id: Uuid, build_number: i32) {
        let job_id: Uuid =
            sqlx::query_scalar("SELECT import_job_id FROM template_versions WHERE id = $1")
                .bind(version_id)
                .fetch_one(&self.pool)
                .await
                .expect("version job");
        sqlx::query(
            "INSERT INTO workspace_builds (workspace_id, template_version_id, build_number, \
             transition, initiator_id, job_id) \
             VALUES ($1, $2, $3, 'start', $4, $5)",
        )
        .bind(workspace_id)
        .bind(version_id)
        .bind(build_number)
        .bind(self.creator_id)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("seed extra build");
    }

    async fn mark_latest_build_stopped(&self, workspace_id: Uuid) {
        sqlx::query(
            "UPDATE provisioner_jobs SET completed_at = now(), error = '' \
             WHERE id = (SELECT job_id FROM workspace_builds \
                         WHERE workspace_id = $1 ORDER BY build_number DESC LIMIT 1)",
        )
        .bind(workspace_id)
        .execute(&self.pool)
        .await
        .expect("succeed latest job");
        sqlx::query(
            "UPDATE workspace_builds SET transition = 'stop' \
             WHERE id = (SELECT id FROM workspace_builds \
                         WHERE workspace_id = $1 ORDER BY build_number DESC LIMIT 1)",
        )
        .bind(workspace_id)
        .execute(&self.pool)
        .await
        .expect("mark latest build stopped");
    }

    async fn latest_deadline_and_next(
        &self,
        workspace_id: Uuid,
    ) -> (Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
        sqlx::query_as(
            "SELECT b.deadline_at, w.next_start_at \
             FROM workspace_builds b JOIN workspaces w ON w.id = b.workspace_id \
             WHERE b.workspace_id = $1 ORDER BY b.build_number DESC LIMIT 1",
        )
        .bind(workspace_id)
        .fetch_one(&self.pool)
        .await
        .expect("latest deadline and autostart cursor")
    }

    async fn build_count(&self, workspace_id: Uuid) -> i64 {
        sqlx::query_scalar("SELECT count(*)::bigint FROM workspace_builds WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_one(&self.pool)
            .await
            .expect("workspace build count")
    }

    async fn record_activity(
        &self,
        now: DateTime<Utc>,
        workspace_id: Uuid,
    ) -> Result<workspaces::usage::ActivityOutcome, libredev_common::Error> {
        workspaces::usage::record_activity(
            &self.pool,
            now,
            &workspaces::usage::ActivityFacts {
                workspace_id,
                agent_id: None,
                user_id: Some(self.creator_id),
            },
            workspaces::usage::ActivitySource::Terminal,
        )
        .await
    }

    async fn finish(self) {
        let Self {
            pg, fresh, pool, ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
        drop(pg);
    }

    async fn send(
        &self,
        token: &str,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("x-request-id", "lifecycle-it")
            .header("authorization", format!("Bearer {token}"));
        let body = match body {
            Some(value) => {
                builder = builder.header("content-type", "application/json");
                Body::from(value.to_string())
            }
            None => Body::empty(),
        };
        let response = self
            .app
            .clone()
            .oneshot(builder.body(body).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body");
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        (status, value)
    }
}

#[tokio::test]
async fn patch_metadata_enforces_role_grants() {
    let Some(f) = Fixture::start("lifecycle_patch_rbac").await else {
        return;
    };
    let path = format!("/api/v1/templates/{}", f.template_id);

    // Cross-organization outsiders cannot even see the template.
    let (status, _) = f
        .send(
            &f.outsider,
            "PATCH",
            &path,
            Some(json!({ "description": "pwned" })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Same-org membership alone: unreadable, so 404 (existence-hiding).
    let (status, _) = f
        .send(&f.peer, "PATCH", &path, Some(json!({ "description": "x" })))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Read grant alone turns the answer into an explicit denial.
    f.grant(f.peer_id, &["read"]).await;
    let (status, _) = f
        .send(&f.peer, "PATCH", &path, Some(json!({ "description": "x" })))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The matching update grant allows the write and returns the row.
    f.grant(f.peer_id, &["update"]).await;
    let (status, body) = f
        .send(
            &f.peer,
            "PATCH",
            &path,
            Some(json!({
                "display_name": "Docker CE",
                "description": "Updated",
                "icon": "/icon/docker.svg",
                "deprecation_message": "use kubernetes instead",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["display_name"], "Docker CE");
    assert_eq!(body["description"], "Updated");
    assert_eq!(body["icon"], "/icon/docker.svg");
    assert_eq!(body["deprecated_reason"], "use kubernetes instead");
    assert_eq!(body["name"], "docker");

    // The creator's owner floor allows writes without any grant.
    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({ "deprecation_message": "" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["deprecated_reason"], "");

    // An empty patch or unknown fields are validation failures, not writes.
    let (status, _) = f.send(&f.creator, "PATCH", &path, Some(json!({}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .send(&f.creator, "PATCH", &path, Some(json!({ "ttl": 5 })))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Negative TTLs are validation failures and never silently no-op.
    let (status, _) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({ "default_ttl_ms": -1 })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Token scopes still gate before role evaluation: a grant-less PAT is
    // refused even for the creator.
    let (status, _) = f
        .send(
            &f.bare_pat,
            "PATCH",
            &path,
            Some(json!({ "display_name": "nope" })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    f.finish().await;
}

#[tokio::test]
async fn require_active_version_is_an_explicit_unsupported_field() {
    let Some(f) = Fixture::start("lifecycle_require_active_version").await else {
        return;
    };
    let path = format!("/api/v1/templates/{}", f.template_id);

    // The mode is not in the OpenAPI write contract and the handler
    // refuses every spelling of it — `true` and `false` alike — rather
    // than silently accepting an enforcement mode nothing implements.
    for value in [json!(true), json!(false)] {
        let (status, body) = f
            .send(
                &f.creator,
                "PATCH",
                &path,
                Some(json!({ "require_active_version": value })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["message"]
                .as_str()
                .is_some_and(|m| m.contains("require_active_version")),
            "{body}"
        );
    }

    // Mixed into an otherwise legal patch it still refuses the whole
    // write: nothing is applied, before or after.
    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({
                "require_active_version": true,
                "description": "should not stick",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, row) = f.send(&f.creator, "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK, "{row}");
    assert_ne!(row["description"], "should not stick");

    // The response wire always answers the template TTL as a non-null
    // integer (what the OpenAPI response schema requires), and 0 stays a
    // distinct fact — "autostop disabled" — never an absence.
    let (status, row) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({ "default_ttl_ms": 0 })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{row}");
    assert!(row["default_ttl_ms"].is_number(), "{row}");
    assert_eq!(row["default_ttl_ms"], 0);
    f.finish().await;
}

#[tokio::test]
async fn rename_requires_the_allow_renames_gate() {
    let Some(f) = Fixture::start("lifecycle_rename").await else {
        return;
    };
    let path = format!("/api/v1/templates/{}", f.template_id);

    // Renames are refused while the row-level gate is closed.
    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({ "name": "docker-ce" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (_, current) = f.send(&f.creator, "GET", &path, None).await;
    assert_eq!(current["name"], "docker");

    // Same-name patches are not renames and pass.
    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({ "name": "docker" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Opening the gate in the same patch authorizes this rename.
    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({ "name": "docker-ce", "allow_renames": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "docker-ce");

    // Invalid and duplicate names are rejected.
    let (status, _) = f
        .send(&f.creator, "PATCH", &path, Some(json!({ "name": "D" })))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let sibling: Uuid = sqlx::query_scalar(
        "INSERT INTO templates (organization_id, name, provisioner, created_by) \
         VALUES ($1, 'sibling', 'terraform'::provisioner_type, $2) RETURNING id",
    )
    .bind(f.org_a)
    .bind(f.creator_id)
    .fetch_one(&f.pool)
    .await
    .expect("seed sibling");
    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({ "name": "sibling" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|m| m.contains("already exists"))
    );
    // The sibling stays live: the failed rename committed nothing.
    let (_, check) = f
        .send(
            &f.creator,
            "GET",
            &format!("/api/v1/templates/{sibling}"),
            None,
        )
        .await;
    assert_eq!(check["name"], "sibling");
    f.finish().await;
}

#[tokio::test]
async fn delete_reports_live_workspaces_and_force_overrides() {
    let Some(f) = Fixture::start("lifecycle_delete").await else {
        return;
    };
    let path = format!("/api/v1/templates/{}", f.template_id);

    f.seed_workspace("api-box", f.creator_id, f.version_two)
        .await;
    f.seed_workspace("Data-Box", f.peer_id, f.version_one).await;

    // RBAC first: the peer without a delete grant cannot delete.
    f.grant(f.peer_id, &["read", "update"]).await;
    let (status, _) = f.send(&f.peer, "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = f.send(&f.outsider, "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The creator hits the workspace-safety wall listing live consumers.
    let (status, body) = f.send(&f.creator, "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let message = body["message"].as_str().expect("conflict message");
    assert!(message.contains("2 active workspaces"), "{message}");
    assert!(
        message.contains("api-box") && message.contains("Data-Box"),
        "{message}"
    );
    assert!(message.contains("force"), "{message}");
    assert!(!f.soft_deleted().await, "conflict must not delete anything");

    // Prebuild pool instances are not existing workspaces: seeding one on
    // an otherwise-empty template must not block the plain delete.
    sqlx::query(
        "INSERT INTO workspaces (organization_id, owner_id, template_id, name, is_prebuild) \
         VALUES ($1, $2, $3, 'pool-1', TRUE)",
    )
    .bind(f.org_a)
    .bind(f.creator_id)
    .bind(f.template_id)
    .execute(&f.pool)
    .await
    .expect("seed prebuild");
    let (status, _) = f.send(&f.creator, "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "real workspaces still block");

    // Force keeps the workspaces and their builds; only the template is
    // soft-deleted.
    let (status, _) = f
        .send(&f.creator, "DELETE", &format!("{path}?force=true"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(f.soft_deleted().await);
    assert_eq!(
        f.live_workspaces().await,
        3,
        "workspaces stay for their owners"
    );

    // Deleted templates answer 404 for everything afterwards.
    let (status, _) = f.send(&f.creator, "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .send(&f.creator, "PATCH", &path, Some(json!({ "icon": "x" })))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    f.finish().await;
}

#[tokio::test]
async fn delete_requires_delete_grant_from_peers() {
    let Some(f) = Fixture::start("lifecycle_delete_grant").await else {
        return;
    };
    let path = format!("/api/v1/templates/{}", f.template_id);

    // A peer with the org delete grant (and read) may delete an empty
    // template even without owning it.
    f.grant(f.peer_id, &["read", "delete"]).await;
    let (status, _) = f.send(&f.peer, "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(f.soft_deleted().await);
    f.finish().await;
}

#[tokio::test]
async fn archive_unarchive_guards_active_version_and_uses() {
    let Some(f) = Fixture::start("lifecycle_archive").await else {
        return;
    };
    let archive_path =
        |version: Uuid| format!("/api/v1/templates/{}/versions/{version}", f.template_id);
    // v1 is live-pinned by one workspace, so its usage count must surface.
    f.seed_workspace("old-box", f.peer_id, f.version_one).await;

    // The peer sees 404 until it can read; read alone still cannot write.
    let (status, _) = f
        .send(
            &f.peer,
            "PATCH",
            &archive_path(f.version_one),
            Some(json!({ "archived": true })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    f.grant(f.peer_id, &["read"]).await;
    let (status, _) = f
        .send(
            &f.peer,
            "PATCH",
            &archive_path(f.version_one),
            Some(json!({ "archived": true })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Archiving the active version is refused with an actionable message.
    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &archive_path(f.version_two),
            Some(json!({ "archived": true })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|m| m.contains("active version"))
    );

    // Archiving an inactive version works even while live workspaces pin
    // it, and reports the usage count.
    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &archive_path(f.version_one),
            Some(json!({ "archived": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["archived"], true);
    assert_eq!(body["workspace_count"], 1);

    // The version list surfaces the flag; activation of archived versions
    // stays refused.
    let (status, body) = f
        .send(
            &f.creator,
            "GET",
            &format!("/api/v1/templates/{}/versions", f.template_id),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let archived = body["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["id"] == f.version_one.to_string())
        .expect("v1 row");
    assert_eq!(archived["archived"], true);
    assert_eq!(archived["workspace_count"], 1);
    let activate_path = format!("/api/v1/templates/{}/versions/active", f.template_id);
    let activate = |version: Uuid| json!({ "version_id": version.to_string() });
    let (status, _) = f
        .send(
            &f.creator,
            "PUT",
            &activate_path,
            Some(activate(f.version_one)),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "archived versions cannot activate"
    );

    // Once the active pointer moves away, the old active version can be
    // archived, and unarchive always restores eligibility. The peer needs
    // the matching update grant first (read alone stayed a 403 above).
    f.grant(f.peer_id, &["update"]).await;
    let (status, body) = f
        .send(
            &f.peer,
            "PATCH",
            &archive_path(f.version_one),
            Some(json!({ "archived": false })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["archived"], false);
    let (status, body) = f
        .send(
            &f.creator,
            "PUT",
            &activate_path,
            Some(activate(f.version_one)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["active_version_id"], f.version_one.to_string());
    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &archive_path(f.version_two),
            Some(json!({ "archived": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["archived"], true);

    // Unknown versions 404; the request schema is strict.
    let (status, _) = f
        .send(
            &f.creator,
            "PATCH",
            &archive_path(Uuid::now_v7()),
            Some(json!({ "archived": true })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .send(
            &f.creator,
            "PATCH",
            &archive_path(f.version_one),
            Some(json!({ "active": true })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    f.finish().await;
}

// ---------------------------------------------------------------------------
// Transactional audit posture: every lifecycle mutation records its audit
// row (and export-queue entry) on the same transaction as the domain write,
// so neither a crash nor a refused mutation can split the pair.
// ---------------------------------------------------------------------------

/// (action, resource_type, actor, target, diff) for audit rows on one resource.
async fn audit_rows(
    f: &Fixture,
    resource_id: Uuid,
) -> Vec<(String, String, Option<Uuid>, Option<String>, Value)> {
    let rows = sqlx::query_as::<_, (String, String, Option<Uuid>, Option<String>, Value)>(
        "SELECT action::text, resource_type, user_id, resource_target, diff \
         FROM audit_logs WHERE resource_id = $1 ORDER BY created_at, id",
    )
    .bind(resource_id.to_string())
    .fetch_all(&f.pool)
    .await
    .expect("read audit rows");
    rows
}

async fn queued_exports(f: &Fixture) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_export_outbox")
        .fetch_one(&f.pool)
        .await
        .expect("count queued exports")
}

#[tokio::test]
async fn lifecycle_mutations_record_audit_events_on_the_same_commit() {
    let Some(f) = Fixture::start("lifecycle_audit_cov").await else {
        return;
    };
    let tpath = format!("/api/v1/templates/{}", f.template_id);
    let vpath = |version: Uuid| format!("/api/v1/templates/{}/versions/{version}", f.template_id);

    let (status, _) = f
        .send(
            &f.creator,
            "PATCH",
            &tpath,
            Some(json!({ "description": "audited by tx" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // A refused mutation (rename gate) must not leave an audit row behind.
    let (status, _) = f
        .send(
            &f.creator,
            "PATCH",
            &tpath,
            Some(json!({ "name": "gated" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, _) = f
        .send(
            &f.creator,
            "PATCH",
            &vpath(f.version_one),
            Some(json!({ "archived": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = f.send(&f.creator, "DELETE", &tpath, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Template resource: exactly the metadata write and the delete — the
    // refused rename recorded nothing.
    let rows = audit_rows(&f, f.template_id).await;
    assert_eq!(rows.len(), 2, "{rows:?}");
    let (action, resource, actor, _, diff) = &rows[0];
    assert_eq!(action, "write");
    assert_eq!(resource, "template");
    assert_eq!(*actor, Some(f.creator_id));
    assert!(diff.to_string().contains("audited by tx"), "{diff}");
    let (action, resource, _, _, diff) = &rows[1];
    assert_eq!(action, "delete");
    assert_eq!(resource, "template");
    assert_eq!(diff["name"]["old"], "docker", "{diff}");

    // Version resource: the archive write with its before/after snapshot.
    // `TEMPLATE_FIELDS` tracks `archived`, so the flag flip lands in the
    // diff with its secret-safe (bool) old/new projection.
    let rows = audit_rows(&f, f.version_one).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "write");
    assert_eq!(rows[0].1, "template_version");
    assert_eq!(rows[0].2, Some(f.creator_id));
    assert_eq!(rows[0].3.as_deref(), Some("docker/v1"), "{rows:?}");
    assert_eq!(rows[0].4["archived"]["old"], false, "{:?}", rows[0].4);
    assert_eq!(rows[0].4["archived"]["new"], true, "{:?}", rows[0].4);

    // Every committed event queued its export atomically with its audit row.
    assert_eq!(queued_exports(&f).await, 3);
    f.finish().await;
}

#[tokio::test]
async fn rolled_back_transaction_drops_domain_write_audit_and_export_together() {
    let Some(f) = Fixture::start("lifecycle_audit_rollback").await else {
        return;
    };
    let recorder = libredev_server::audit::AuditRecorder::new(Arc::new(
        libredev_server::audit::SqlAuditStore::new(f.pool.clone()),
    ))
    .with_outbox(Arc::new(libredev_server::audit::AuditOutbox::new(
        f.pool.clone(),
    )));
    let event = || {
        let mut event = libredev_server::audit::AuditEvent::background(
            libredev_server::audit::AuditAction::Write,
            libredev_server::audit::AuditResource::new(
                libredev_server::audit::AuditResourceType::Template,
                f.template_id.to_string(),
            ),
        )
        .with_organization(f.org_a);
        event.user_id = Some(f.creator_id);
        event
    };

    // Crash window: the domain write and its audit row are on one
    // transaction that never commits — nothing may survive.
    {
        let mut tx = f.pool.begin().await.expect("begin");
        sqlx::query("UPDATE templates SET description = $2, updated_at = now() WHERE id = $1")
            .bind(f.template_id)
            .bind("crash-window")
            .execute(&mut *tx)
            .await
            .expect("domain write");
        recorder
            .record_tx(&mut tx, &event())
            .await
            .expect("audit row joins the transaction");
        tx.rollback().await.expect("roll back");
    }
    let description: Option<String> =
        sqlx::query_scalar("SELECT description FROM templates WHERE id = $1")
            .bind(f.template_id)
            .fetch_one(&f.pool)
            .await
            .expect("read description");
    assert_ne!(description.as_deref(), Some("crash-window"));
    assert!(audit_rows(&f, f.template_id).await.is_empty());
    assert_eq!(queued_exports(&f).await, 0);

    // The same pair on a committed transaction persists together — domain
    // write, audit row, and export queue entry in one atomic step.
    {
        let mut tx = f.pool.begin().await.expect("begin");
        sqlx::query("UPDATE templates SET description = $2, updated_at = now() WHERE id = $1")
            .bind(f.template_id)
            .bind("crash-window")
            .execute(&mut *tx)
            .await
            .expect("domain write");
        recorder
            .record_tx(&mut tx, &event())
            .await
            .expect("audit row joins the transaction");
        tx.commit().await.expect("commit");
    }
    let description: Option<String> =
        sqlx::query_scalar("SELECT description FROM templates WHERE id = $1")
            .bind(f.template_id)
            .fetch_one(&f.pool)
            .await
            .expect("read description");
    assert_eq!(description.as_deref(), Some("crash-window"));
    let rows = audit_rows(&f, f.template_id).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "write");
    assert_eq!(rows[0].2, Some(f.creator_id));
    assert_eq!(queued_exports(&f).await, 1);
    f.finish().await;
}

// ---------------------------------------------------------------------------
// Event coverage for the write endpoints that previously recorded nothing:
// template create, version import, activate, and dry-run. Every accepted
// request emits its event on the domain transaction; every refusal emits
// nothing.
// ---------------------------------------------------------------------------

async fn audit_total(f: &Fixture) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_logs")
        .fetch_one(&f.pool)
        .await
        .expect("count audit rows")
}

#[tokio::test]
async fn create_import_activate_and_dry_run_record_audit_events() {
    let Some(f) = Fixture::start("lifecycle_audit_ops").await else {
        return;
    };

    // 1. Template create.
    let (status, created) = f
        .send(
            &f.creator,
            "POST",
            "/api/v1/templates",
            Some(json!({ "name": "audit-new" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let new_template: Uuid = created["id"].as_str().expect("id").parse().expect("uuid");

    // Refused duplicate create contributes no event.
    let (status, _) = f
        .send(
            &f.creator,
            "POST",
            "/api/v1/templates",
            Some(json!({ "name": "audit-new" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let rows = audit_rows(&f, new_template).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "create");
    assert_eq!(rows[0].1, "template");
    assert_eq!(rows[0].2, Some(f.creator_id));
    assert_eq!(rows[0].3.as_deref(), Some("audit-new"));
    assert_eq!(rows[0].4["name"]["new"], "audit-new", "{}", rows[0].4);

    // 2. Version import (embedded starter push into the new template).
    let (status, imported) = f
        .send(
            &f.creator,
            "POST",
            &format!("/api/v1/templates/{new_template}/versions"),
            Some(json!({ "example_id": libredev_server::templates::DOCKER_LOCAL_ID, "name": "imp-1" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let imported_version: Uuid = imported["id"].as_str().expect("id").parse().expect("uuid");

    let rows = audit_rows(&f, imported_version).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "create");
    assert_eq!(rows[0].1, "template_version");
    assert_eq!(rows[0].2, Some(f.creator_id));
    assert_eq!(rows[0].3.as_deref(), Some("audit-new/imp-1"));
    assert_eq!(rows[0].4["name"]["new"], "imp-1", "{}", rows[0].4);

    // 3. Activate: flip the fixture template from v2 to v1.
    let (status, _) = f
        .send(
            &f.creator,
            "PUT",
            &format!("/api/v1/templates/{}/versions/active", f.template_id),
            Some(json!({ "version_id": f.version_one.to_string() })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let rows = audit_rows(&f, f.template_id).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "write");
    assert_eq!(rows[0].1, "template");
    assert_eq!(rows[0].2, Some(f.creator_id));
    assert_eq!(
        rows[0].4["active_version_id"]["old"],
        f.version_two.to_string()
    );
    assert_eq!(
        rows[0].4["active_version_id"]["new"],
        f.version_one.to_string()
    );

    // 4. Archive v2 (now inactive), then a refused activate of the archived
    //    version — the refusal adds no event.
    let (status, _) = f
        .send(
            &f.creator,
            "PATCH",
            &format!(
                "/api/v1/templates/{}/versions/{}",
                f.template_id, f.version_two
            ),
            Some(json!({ "archived": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = f
        .send(
            &f.creator,
            "PUT",
            &format!("/api/v1/templates/{}/versions/active", f.template_id),
            Some(json!({ "version_id": f.version_two.to_string() })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(audit_rows(&f, f.template_id).await.len(), 1);

    // 5. Dry-run: refused on the archived version (no event), accepted on
    //    the active succeeded v1 (event on the job row).
    let (status, _) = f
        .send(
            &f.creator,
            "POST",
            &format!("/api/v1/versions/{}/dry-run", f.version_two),
            Some(json!({ "workspace_name": "plan-refused" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, job) = f
        .send(
            &f.creator,
            "POST",
            &format!("/api/v1/versions/{}/dry-run", f.version_one),
            Some(json!({ "workspace_name": "plan-audit" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{job}");
    let dry_run_job: Uuid = job["id"].as_str().expect("id").parse().expect("uuid");

    let rows = audit_rows(&f, dry_run_job).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "create");
    assert_eq!(rows[0].1, "template_dry_run");
    assert_eq!(rows[0].2, Some(f.creator_id));
    assert_eq!(rows[0].3.as_deref(), Some("docker/v1"));
    let additional: Value =
        sqlx::query_scalar("SELECT additional_values FROM audit_logs WHERE resource_id = $1")
            .bind(dry_run_job.to_string())
            .fetch_one(&f.pool)
            .await
            .expect("dry-run additional");
    let additional = &additional["additional_fields"];
    assert_eq!(additional["workspace_name"], "plan-audit", "{additional}");
    assert_eq!(additional["variable_names"], json!([]), "{additional}");
    assert!(
        !additional.to_string().contains("plan-refused"),
        "{additional}"
    );

    // Exactly five accepted operations, zero refused ones — and every event
    // queued its export on the same commit.
    assert_eq!(audit_total(&f).await, 5);
    assert_eq!(queued_exports(&f).await, 5);
    f.finish().await;
}

#[tokio::test]
async fn template_create_pair_rolls_back_and_commits_atomically() {
    let Some(f) = Fixture::start("lifecycle_audit_create_rollback").await else {
        return;
    };
    let recorder = libredev_server::audit::AuditRecorder::new(Arc::new(
        libredev_server::audit::SqlAuditStore::new(f.pool.clone()),
    ))
    .with_outbox(Arc::new(libredev_server::audit::AuditOutbox::new(
        f.pool.clone(),
    )));
    let store = libredev_server::templates::SqlTemplateStore::new(f.pool.clone());
    let actor = libredev_server::templates::Actor {
        id: f.creator_id,
        username: "creator".to_owned(),
        email: "alice@example.com".to_owned(),
    };
    let input = libredev_server::templates::NewTemplate {
        name: "crash-create".to_owned(),
        display_name: String::new(),
        description: String::new(),
        icon: String::new(),
        provisioner: "terraform".to_owned(),
        default_ttl_ms: None,
        autostop_warn_ms: None,
        failure_ttl_ms: None,
        dormant_after_ms: None,
        auto_delete_when_dormant_ms: None,
        activity_bump_ms: None,
        allow_user_cancel_jobs: None,
        browser_only: None,
        max_port_share_level: None,
    };

    // Crash before commit: neither the template row nor its audit event nor
    // the export-queue entry may survive.
    {
        let mut tx = f.pool.begin().await.expect("begin");
        let created = store
            .create_template_tx(&mut tx, &actor, f.org_a, &input)
            .await
            .expect("create on transaction");
        let mut event = libredev_server::audit::AuditEvent::background(
            libredev_server::audit::AuditAction::Create,
            libredev_server::audit::AuditResource::new(
                libredev_server::audit::AuditResourceType::Template,
                created.id.to_string(),
            )
            .with_target(created.name.clone()),
        )
        .with_organization(f.org_a);
        event.user_id = Some(f.creator_id);
        recorder
            .record_tx(&mut tx, &event)
            .await
            .expect("audit row joins the transaction");
        tx.rollback().await.expect("roll back");
    }
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM templates WHERE name = 'crash-create' AND deleted_at IS NULL",
    )
    .fetch_one(&f.pool)
    .await
    .expect("count templates");
    assert_eq!(live, 0);
    assert_eq!(audit_total(&f).await, 0);
    assert_eq!(queued_exports(&f).await, 0);

    // The same transaction committed: row, event, and queue entry all land.
    {
        let mut tx = f.pool.begin().await.expect("begin");
        let created = store
            .create_template_tx(&mut tx, &actor, f.org_a, &input)
            .await
            .expect("create on transaction");
        let mut event = libredev_server::audit::AuditEvent::background(
            libredev_server::audit::AuditAction::Create,
            libredev_server::audit::AuditResource::new(
                libredev_server::audit::AuditResourceType::Template,
                created.id.to_string(),
            )
            .with_target(created.name.clone()),
        )
        .with_organization(f.org_a);
        event.user_id = Some(f.creator_id);
        recorder
            .record_tx(&mut tx, &event)
            .await
            .expect("audit row joins the transaction");
        tx.commit().await.expect("commit");
    }
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM templates WHERE name = 'crash-create' AND deleted_at IS NULL",
    )
    .fetch_one(&f.pool)
    .await
    .expect("count templates");
    assert_eq!(live, 1);
    let rows = audit_rows(
        &f,
        sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM templates WHERE name = 'crash-create' AND deleted_at IS NULL",
        )
        .fetch_one(&f.pool)
        .await
        .expect("created id"),
    )
    .await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "create");
    assert_eq!(queued_exports(&f).await, 1);
    f.finish().await;
}

#[tokio::test]
async fn port_share_cap_changes_reconcile_existing_shares() {
    let Some(f) = Fixture::start("lifecycle_port_share_cap").await else {
        return;
    };
    let path = format!("/api/v1/templates/{}", f.template_id);

    let (status, created) = f
        .send(
            &f.creator,
            "POST",
            "/api/v1/templates",
            Some(json!({ "name": "cap-create", "max_port_share_level": "organization" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["max_port_share_level"], "organization");
    let (status, _) = f
        .send(
            &f.creator,
            "POST",
            "/api/v1/templates",
            Some(json!({ "name": "cap-create-invalid", "max_port_share_level": "world" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The database spelling is accepted as an alias; the wire field remains
    // max_port_share_level.
    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({ "max_port_sharing_level": "public" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["max_port_share_level"], "public");

    let workspace_id = f
        .seed_workspace("cap-box", f.creator_id, f.version_two)
        .await;
    let job_id: Uuid =
        sqlx::query_scalar("SELECT job_id FROM workspace_builds WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_one(&f.pool)
            .await
            .expect("build job");
    let (resource_id, agent_id) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query(
        "INSERT INTO workspace_resources (id, job_id, transition, type, name)
         VALUES ($1, $2, 'start', 'docker_container', 'dev')",
    )
    .bind(resource_id)
    .bind(job_id)
    .execute(&f.pool)
    .await
    .expect("seed resource");
    sqlx::query(
        "INSERT INTO workspace_agents
             (id, resource_id, name, auth_token_hash, architecture, operating_system)
         VALUES ($1, $2, 'main', $3, 'amd64', 'linux')",
    )
    .bind(agent_id)
    .bind(resource_id)
    .bind(vec![0_u8])
    .execute(&f.pool)
    .await
    .expect("seed agent");
    sqlx::query(
        "INSERT INTO workspace_apps (agent_id, slug, sharing_level)
         VALUES ($1, 'app', 'public')",
    )
    .bind(agent_id)
    .execute(&f.pool)
    .await
    .expect("seed app");

    for (port, level) in [
        (5601, "public"),
        (5602, "authenticated"),
        (5603, "organization"),
        (5604, "owner"),
    ] {
        sqlx::query(
            "INSERT INTO workspace_agent_port_shares
                 (workspace_id, agent_name, port, share_level, protocol)
             VALUES ($1, 'main', $2, $3::app_sharing_level, 'http')",
        )
        .bind(workspace_id)
        .bind(port)
        .bind(level)
        .execute(&f.pool)
        .await
        .expect("seed port share");
    }

    async fn app_level(f: &Fixture, agent_id: Uuid) -> String {
        sqlx::query_scalar("SELECT sharing_level FROM workspace_apps WHERE agent_id = $1")
            .bind(agent_id)
            .fetch_one(&f.pool)
            .await
            .expect("app sharing level")
    }

    async fn levels(f: &Fixture, workspace_id: Uuid) -> Vec<(i32, String)> {
        sqlx::query_as(
            "SELECT port, share_level::text FROM workspace_agent_port_shares \
             WHERE workspace_id = $1 ORDER BY port",
        )
        .bind(workspace_id)
        .fetch_all(&f.pool)
        .await
        .expect("read shares")
    }

    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({ "max_port_share_level": "authenticated" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        levels(&f, workspace_id).await,
        vec![
            (5601, "authenticated".to_owned()),
            (5602, "authenticated".to_owned()),
            (5603, "organization".to_owned()),
            (5604, "owner".to_owned()),
        ]
    );
    assert_eq!(app_level(&f, agent_id).await, "authenticated");

    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({ "max_port_share_level": "organization" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        levels(&f, workspace_id).await,
        vec![
            (5601, "organization".to_owned()),
            (5602, "organization".to_owned()),
            (5603, "organization".to_owned()),
            (5604, "owner".to_owned()),
        ]
    );
    assert_eq!(app_level(&f, agent_id).await, "organization");

    // Invalid values do not partially apply a cap or its reconciliation.
    let (status, _) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({ "max_port_share_level": "world" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let cap: String =
        sqlx::query_scalar("SELECT max_port_sharing_level::text FROM templates WHERE id = $1")
            .bind(f.template_id)
            .fetch_one(&f.pool)
            .await
            .expect("cap");
    assert_eq!(cap, "organization");

    // Public is a no-op for existing rows; owner removes every delegated row.
    let (status, _) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({ "max_port_share_level": "public" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(levels(&f, workspace_id).await.len(), 4);
    assert_eq!(app_level(&f, agent_id).await, "organization");
    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({ "max_port_share_level": "owner" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(levels(&f, workspace_id).await.is_empty());
    assert_eq!(app_level(&f, agent_id).await, "owner");

    f.finish().await;
}

#[tokio::test]
async fn default_ttl_create_patch_validation_audit_and_build_inheritance() {
    let Some(f) = Fixture::start("lifecycle_default_ttl").await else {
        return;
    };

    let (status, created) = f
        .send(
            &f.creator,
            "POST",
            "/api/v1/templates",
            Some(json!({
                "name": "ttl-explicit",
                "organization_name": "alpha",
                "provisioner": "terraform",
                "default_ttl_ms": 120_000
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["default_ttl_ms"], 120_000);
    assert_eq!(created["provisioner"], "terraform");
    assert_eq!(created["created_by"], f.creator_id.to_string());
    assert!(created["active_version_id"].is_null());
    assert_eq!(created["deprecated_reason"], "");
    let created_id =
        Uuid::parse_str(created["id"].as_str().expect("created id")).expect("created uuid");
    let created_audit = audit_rows(&f, created_id).await;
    assert!(
        created_audit
            .iter()
            .any(|row| { row.4["default_ttl_ms"]["new"] == 120_000_i64 }),
        "create TTL audit diff missing: {created_audit:?}"
    );

    let (status, omitted) = f
        .send(
            &f.creator,
            "POST",
            "/api/v1/templates",
            Some(json!({"name": "ttl-omitted"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{omitted}");
    assert_eq!(omitted["default_ttl_ms"], 604_800_000_i64);

    let (status, _) = f
        .send(
            &f.creator,
            "POST",
            "/api/v1/templates",
            Some(json!({"name": "ttl-invalid", "default_ttl_ms": -1})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let invalid_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM templates WHERE name = 'ttl-invalid' AND deleted_at IS NULL",
    )
    .fetch_one(&f.pool)
    .await
    .expect("invalid create count");
    assert_eq!(invalid_rows, 0);

    let path = format!("/api/v1/templates/{}", f.template_id);
    let (status, patched) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({"default_ttl_ms": 60_000})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["default_ttl_ms"], 60_000);
    assert_eq!(patched["created_by"], f.creator_id.to_string());
    assert_eq!(patched["active_version_id"], f.version_two.to_string());
    assert_eq!(patched["deprecated_reason"], "");

    // Omitting the field preserves the stored TTL while other fields change.
    let (status, omitted_patch) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({"description": "ttl omitted"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{omitted_patch}");
    assert_eq!(omitted_patch["default_ttl_ms"], 60_000);
    assert_eq!(omitted_patch["description"], "ttl omitted");

    let (status, _) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({"default_ttl_ms": -1})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let stored_ttl: i64 = sqlx::query_scalar("SELECT default_ttl_ms FROM templates WHERE id = $1")
        .bind(f.template_id)
        .fetch_one(&f.pool)
        .await
        .expect("stored ttl");
    assert_eq!(stored_ttl, 60_000);

    // Zero is a valid explicit disable, not an omitted field.
    let (status, zero) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({"default_ttl_ms": 0})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{zero}");
    assert_eq!(zero["default_ttl_ms"], 0);
    let (status, _) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({"default_ttl_ms": 60_000})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let rows = audit_rows(&f, f.template_id).await;
    assert!(
        rows.iter().any(|row| {
            row.4["default_ttl_ms"]["old"] == 604_800_000_i64
                && row.4["default_ttl_ms"]["new"] == 60_000_i64
        }),
        "TTL audit diff missing: {rows:?}"
    );

    // The existing enqueue path reads the patched template default when a
    // start build has no workspace-specific TTL override.
    let (status, workspace) = f
        .send(
            &f.creator,
            "POST",
            "/api/v1/workspaces",
            Some(json!({"name": "ttl-inherit", "template_id": f.template_id})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{workspace}");
    let workspace_id =
        Uuid::parse_str(workspace["id"].as_str().expect("workspace id")).expect("workspace uuid");
    let deadline: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
        "SELECT deadline_at FROM workspace_builds \
         WHERE workspace_id = $1 ORDER BY build_number DESC LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_one(&f.pool)
    .await
    .expect("start build deadline");
    let deadline = deadline.expect("template TTL should set a deadline");
    let remaining = deadline.signed_duration_since(chrono::Utc::now());
    assert!(
        remaining > chrono::Duration::seconds(0) && remaining <= chrono::Duration::seconds(120),
        "unexpected inherited TTL: {remaining}"
    );

    // Zero disables the inherited deadline on the next start as well.
    let (status, _) = f
        .send(
            &f.creator,
            "PATCH",
            &path,
            Some(json!({"default_ttl_ms": 0})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, disabled) = f
        .send(
            &f.creator,
            "POST",
            "/api/v1/workspaces",
            Some(json!({"name": "ttl-disabled", "template_id": f.template_id})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{disabled}");
    let disabled_id =
        Uuid::parse_str(disabled["id"].as_str().expect("workspace id")).expect("workspace uuid");
    let disabled_deadline: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
        "SELECT deadline_at FROM workspace_builds \
         WHERE workspace_id = $1 ORDER BY build_number DESC LIMIT 1",
    )
    .bind(disabled_id)
    .fetch_one(&f.pool)
    .await
    .expect("disabled build deadline");
    assert!(
        disabled_deadline.is_none(),
        "zero TTL must disable autostop"
    );

    f.finish().await;
}

#[tokio::test]
async fn restricted_pat_cannot_escape_template_resource_allowlist() {
    let Some(f) = Fixture::start("lifecycle_restricted_pat").await else {
        return;
    };
    let other = f.seed_template("other").await;
    let allowed = f.template_id;
    let restricted = f
        .mint_pat(
            f.creator_id,
            vec![
                "read".to_owned(),
                "template:manage".to_owned(),
                resource_scope_entry(allowed),
            ],
            AuthMethod::Password,
            Amr::PWD,
        )
        .await;
    let allowed_path = format!("/api/v1/templates/{allowed}");
    let other_path = format!("/api/v1/templates/{other}");

    let (status, body) = f.send(&restricted, "GET", &allowed_path, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = f.send(&restricted, "GET", &other_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, list) = f.send(&restricted, "GET", "/api/v1/templates", None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let items = list["items"].as_array().expect("template items");
    assert_eq!(items.len(), 1, "{list}");
    assert_eq!(items[0]["id"], allowed.to_string());

    let (status, body) = f
        .send(
            &restricted,
            "PATCH",
            &allowed_path,
            Some(json!({"description": "allowlisted"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = f
        .send(
            &restricted,
            "PATCH",
            &other_path,
            Some(json!({"description": "denied"})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f.send(&restricted, "DELETE", &other_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A non-creator with the same role grants also remains constrained by the
    // PAT resource list, while the allowlisted resource remains usable.
    f.grant(f.peer_id, &["read", "update", "delete"]).await;
    let peer_pat = f
        .mint_pat(
            f.peer_id,
            vec![
                "read".to_owned(),
                "template:manage".to_owned(),
                resource_scope_entry(allowed),
            ],
            AuthMethod::Password,
            Amr::PWD,
        )
        .await;
    let (status, body) = f
        .send(
            &peer_pat,
            "PATCH",
            &allowed_path,
            Some(json!({"display_name": "allowlisted peer"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = f
        .send(
            &peer_pat,
            "PATCH",
            &other_path,
            Some(json!({"display_name": "denied peer"})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f.send(&peer_pat, "DELETE", &other_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f.send(&peer_pat, "DELETE", &allowed_path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(f.soft_deleted().await);

    f.finish().await;
}

#[tokio::test]
async fn service_account_empty_scope_fails_closed_but_valid_scope_works() {
    let Some(f) = Fixture::start("lifecycle_service_account_scope").await else {
        return;
    };
    let service = f.create_service_account("service").await;
    f.grant(service, &["read", "update", "delete"]).await;
    let path = format!("/api/v1/templates/{}", f.template_id);
    let empty = f
        .mint_pat(service, vec![], AuthMethod::None, Amr::empty())
        .await;

    let (status, _) = f.send(&empty, "GET", &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, list) = f.send(&empty, "GET", "/api/v1/templates", None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["total"], 0, "{list}");
    let (status, _) = f
        .send(
            &empty,
            "PATCH",
            &path,
            Some(json!({"description": "denied"})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = f.send(&empty, "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A service-account scope with an action but no resource-id restriction
    // retains its intended organization-wide behavior.
    let scoped = f
        .mint_pat(
            service,
            vec!["template:manage".to_owned()],
            AuthMethod::None,
            Amr::empty(),
        )
        .await;
    let (status, body) = f.send(&scoped, "GET", &path, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = f
        .send(
            &scoped,
            "PATCH",
            &path,
            Some(json!({"description": "service allowed"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    f.finish().await;
}

// ---------------------------------------------------------------------------
// Bulk version cleanup: the eligibility predicate (unarchived, never the
// active version, no live workspace consuming the version through its
// NEWEST build, optionally failed imports only) lives entirely server-side.
// Callers can only narrow it with `failed_only`; every changed version gets
// one audit event on the same transaction.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cleanup_archives_only_unused_versions_and_replays_clean() {
    let Some(f) = Fixture::start("lifecycle_cleanup").await else {
        return;
    };
    let v3 = Fixture::seed_version(&f.pool, f.org_a, f.creator_id, f.template_id, "v3").await;
    let v4 = Fixture::seed_version(&f.pool, f.org_a, f.creator_id, f.template_id, "v4").await;
    let v5 = Fixture::seed_version(&f.pool, f.org_a, f.creator_id, f.template_id, "v5").await;
    f.fail_job(v4).await;
    // "roaming" superseded v1: its newest build (2) pins v3, while v1 only
    // survives in the superseded older build, which must not protect v1.
    let roaming = f
        .seed_workspace("roaming", f.creator_id, f.version_one)
        .await;
    f.add_build(roaming, v3, 2).await;
    // "pinned" is consumed directly by its newest build: protected.
    f.seed_workspace("pinned", f.peer_id, v5).await;

    let cpath = format!("/api/v1/templates/{}/versions/cleanup", f.template_id);

    // The failed-only sweep archives exactly the failed import job.
    let (status, body) = f
        .send(
            &f.creator,
            "POST",
            &cpath,
            Some(json!({ "failed_only": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["archived_version_ids"], json!([v4.to_string()]));
    // Replaying it is an idempotent no-op: nothing changed, nothing reported.
    let (status, body) = f
        .send(
            &f.creator,
            "POST",
            &cpath,
            Some(json!({ "failed_only": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["archived_version_ids"], json!([]));

    // The full sweep adds the unconsumed version: v1 survives only in a
    // superseded build, so it is archived. Active v2, newest-build consumers
    // v3 and v5, and the already-archived v4 all stay untouched.
    let (status, body) = f.send(&f.creator, "POST", &cpath, Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["archived_version_ids"],
        json!([f.version_one.to_string()])
    );
    let (status, body) = f
        .send(
            &f.creator,
            "POST",
            &cpath,
            Some(json!({ "failed_only": false })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["archived_version_ids"], json!([]));

    // The version list shows exactly v1 and v4 archived.
    let (status, body) = f
        .send(
            &f.creator,
            "GET",
            &format!("/api/v1/templates/{}/versions", f.template_id),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for item in body["items"].as_array().expect("items") {
        let id = Uuid::parse_str(item["id"].as_str().expect("id")).expect("uuid id");
        let changed = id == f.version_one || id == v4;
        assert_eq!(item["archived"], changed, "flag for {id}");
    }

    // One audit event per changed version: a write on the template_version
    // resource by the creator, with the archived flag flipping in the diff.
    for (version, name) in [(f.version_one, "v1"), (v4, "v4")] {
        let rows = audit_rows(&f, version).await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].0, "write");
        assert_eq!(rows[0].1, "template_version");
        assert_eq!(rows[0].2, Some(f.creator_id));
        assert_eq!(
            rows[0].3.as_deref(),
            Some(format!("docker/{name}").as_str())
        );
        assert_eq!(rows[0].4["archived"]["old"], false, "{:?}", rows[0].4);
        assert_eq!(rows[0].4["archived"]["new"], true, "{:?}", rows[0].4);
    }
    // Nothing was audited for the versions that did not change, and each
    // event queued exactly one export entry on the same commit.
    assert_eq!(audit_total(&f).await, 2);
    assert_eq!(queued_exports(&f).await, 2);
    f.finish().await;
}

#[tokio::test]
async fn cleanup_requires_scope_and_update_grant_and_hides_foreign_templates() {
    let Some(f) = Fixture::start("lifecycle_cleanup_rbac").await else {
        return;
    };
    let cpath = format!("/api/v1/templates/{}/versions/cleanup", f.template_id);

    // Cross-organization members cannot even see the template.
    let (status, _) = f.send(&f.outsider, "POST", &cpath, Some(json!({}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Token scope gates before role evaluation: the creator's grant-less PAT
    // is refused like any other missing scope.
    let (status, _) = f.send(&f.bare_pat, "POST", &cpath, Some(json!({}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Same-org membership alone stays a 404; read alone turns it into an
    // explicit 403. Neither may archive anything.
    let (status, _) = f.send(&f.peer, "POST", &cpath, Some(json!({}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    f.grant(f.peer_id, &["read"]).await;
    let (status, _) = f.send(&f.peer, "POST", &cpath, Some(json!({}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let untouched: bool =
        sqlx::query_scalar("SELECT archived FROM template_versions WHERE id = $1")
            .bind(f.version_one)
            .fetch_one(&f.pool)
            .await
            .expect("v1 flag");
    assert!(!untouched);

    // The update grant runs the sweep for a peer: the full body archives
    // the unconsumed, inactive v1 and nothing else (v2 is active).
    f.grant(f.peer_id, &["update"]).await;
    let (status, body) = f
        .send(
            &f.peer,
            "POST",
            &cpath,
            Some(json!({ "failed_only": false })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["archived_version_ids"],
        json!([f.version_one.to_string()])
    );

    // Unknown templates 404 (also for their owner-to-be: any id not visible
    // to the caller). The body schema is strict — a caller can never name
    // versions to archive, only narrow the sweep.
    let (status, _) = f
        .send(
            &f.creator,
            "POST",
            &format!("/api/v1/templates/{}/versions/cleanup", Uuid::now_v7()),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .send(
            &f.creator,
            "POST",
            &cpath,
            Some(json!({ "version_ids": [f.version_one.to_string()] })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .send(&f.creator, "POST", &cpath, Some(json!({ "all": true })))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    f.finish().await;
}

#[tokio::test]
async fn cleanup_sweep_audit_and_export_roll_back_and_commit_together() {
    let Some(f) = Fixture::start("lifecycle_cleanup_rollback").await else {
        return;
    };
    let store = SqlTemplateStore::new(f.pool.clone());
    let recorder = libredev_server::audit::AuditRecorder::new(Arc::new(
        libredev_server::audit::SqlAuditStore::new(f.pool.clone()),
    ))
    .with_outbox(Arc::new(libredev_server::audit::AuditOutbox::new(
        f.pool.clone(),
    )));

    // Crash window: the sweep plus its per-version audit rows sit on a
    // transaction that never commits — nothing may survive.
    {
        let mut tx = f.pool.begin().await.expect("begin");
        let CleanupVersionsOutcome::Applied { archived } = store
            .cleanup_versions_tx(&mut *tx, f.template_id, false)
            .await
            .expect("tx cleanup")
        else {
            panic!("live template must apply the sweep");
        };
        // No workspaces exist: v1 is the only inactive unconsumed version.
        assert_eq!(
            archived.iter().map(|v| v.id).collect::<Vec<_>>(),
            vec![f.version_one]
        );
        for version in &archived {
            let mut event = libredev_server::audit::AuditEvent::background(
                libredev_server::audit::AuditAction::Write,
                libredev_server::audit::AuditResource::new(
                    libredev_server::audit::AuditResourceType::TemplateVersion,
                    version.id.to_string(),
                ),
            )
            .with_organization(f.org_a);
            event.user_id = Some(f.creator_id);
            recorder
                .record_tx(&mut tx, &event)
                .await
                .expect("audit rows join the transaction");
        }
        tx.rollback().await.expect("roll back");
    }
    let archived: bool = sqlx::query_scalar("SELECT archived FROM template_versions WHERE id = $1")
        .bind(f.version_one)
        .fetch_one(&f.pool)
        .await
        .expect("v1 flag");
    assert!(!archived, "a rolled-back sweep must not persist");
    assert_eq!(audit_total(&f).await, 0);
    assert_eq!(queued_exports(&f).await, 0);

    // The identical sweep on a committed transaction lands the domain write,
    // the audit rows, and the export queue entries together — and reports
    // the same changed set, proving the rollback left no partial state.
    {
        let mut tx = f.pool.begin().await.expect("begin");
        let CleanupVersionsOutcome::Applied { archived } = store
            .cleanup_versions_tx(&mut *tx, f.template_id, false)
            .await
            .expect("tx cleanup 2")
        else {
            panic!("live template must apply the sweep");
        };
        assert_eq!(
            archived.iter().map(|v| v.id).collect::<Vec<_>>(),
            vec![f.version_one]
        );
        for version in &archived {
            let mut event = libredev_server::audit::AuditEvent::background(
                libredev_server::audit::AuditAction::Write,
                libredev_server::audit::AuditResource::new(
                    libredev_server::audit::AuditResourceType::TemplateVersion,
                    version.id.to_string(),
                ),
            )
            .with_organization(f.org_a);
            event.user_id = Some(f.creator_id);
            recorder
                .record_tx(&mut tx, &event)
                .await
                .expect("audit rows join the transaction");
        }
        tx.commit().await.expect("commit");
    }
    let archived: bool = sqlx::query_scalar("SELECT archived FROM template_versions WHERE id = $1")
        .bind(f.version_one)
        .fetch_one(&f.pool)
        .await
        .expect("v1 flag");
    assert!(archived);
    assert_eq!(audit_total(&f).await, 1);
    assert_eq!(queued_exports(&f).await, 1);
    f.finish().await;
}

// ---------------------------------------------------------------------------
// Lifecycle-policy management: `failure_ttl_ms`, `dormant_after_ms`,
// `auto_delete_when_dormant_ms`, `activity_bump_ms`, and
// `allow_user_cancel_jobs` through create, the sparse metadata PATCH, and the
// schedule contract. Zero means DISABLED everywhere; absent means "keep";
// negatives and i64 overflow are refused before any write.
// ---------------------------------------------------------------------------

/// Read the five lifecycle-policy columns straight from the template row.
async fn policy_row(f: &Fixture, template_id: Uuid) -> (i64, i64, i64, i64, bool) {
    sqlx::query_as::<_, (i64, i64, i64, i64, bool)>(
        "SELECT failure_ttl_ms, dormant_after_ms, auto_delete_when_dormant_ms, \
                activity_bump_ms, allow_user_cancel_jobs \
         FROM templates WHERE id = $1",
    )
    .bind(template_id)
    .fetch_one(&f.pool)
    .await
    .expect("policy columns")
}

#[tokio::test]
async fn create_applies_schema_defaults_keeps_explicit_zero_and_refuses_negatives() {
    let Some(f) = Fixture::start("lifecycle_policy_create").await else {
        return;
    };

    // Omitted keys land on the migration-0001 defaults: cleanup/dormancy/
    // auto-delete disabled (0), activity bump one hour, cancellation allowed.
    let (status, body) = f
        .send(
            &f.creator,
            "POST",
            "/api/v1/templates",
            Some(json!({ "name": "defaults-only", "organization_name": "alpha" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["failure_ttl_ms"], 0);
    assert_eq!(body["dormant_after_ms"], 0);
    assert_eq!(body["auto_delete_when_dormant_ms"], 0);
    assert_eq!(body["activity_bump_ms"], 3_600_000);
    assert_eq!(body["allow_user_cancel_jobs"], true);
    let defaults_id = Uuid::parse_str(body["id"].as_str().expect("id")).expect("uuid");

    // Explicit values — zero and false included — survive exactly.
    let (status, body) = f
        .send(
            &f.creator,
            "POST",
            "/api/v1/templates",
            Some(json!({
                "name": "explicit-policy",
                "organization_name": "alpha",
                "failure_ttl_ms": 86_400_000,
                "dormant_after_ms": 0,
                "auto_delete_when_dormant_ms": 604_800_000,
                "activity_bump_ms": 0,
                "allow_user_cancel_jobs": false,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["failure_ttl_ms"], 86_400_000);
    assert_eq!(body["dormant_after_ms"], 0);
    assert_eq!(body["auto_delete_when_dormant_ms"], 604_800_000);
    assert_eq!(body["activity_bump_ms"], 0, "zero is explicit, not the default");
    assert_eq!(body["allow_user_cancel_jobs"], false);
    let explicit_id = Uuid::parse_str(body["id"].as_str().expect("id")).expect("uuid");
    assert_eq!(
        policy_row(&f, explicit_id).await,
        (86_400_000, 0, 604_800_000, 0, false)
    );

    // Every negative timing is refused with the validation envelope naming
    // the field, and nothing is written for the refused create.
    for field in [
        "failure_ttl_ms",
        "dormant_after_ms",
        "auto_delete_when_dormant_ms",
        "activity_bump_ms",
    ] {
        let (status, body) = f
            .send(
                &f.creator,
                "POST",
                "/api/v1/templates",
                Some(json!({
                    "name": format!("negative-{field}"),
                    "organization_name": "alpha",
                    field: -1,
                })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {body}");
        assert_eq!(body["code"], "VALIDATION_FAILED");
        assert!(
            body["validations"]
                .as_array()
                .is_some_and(|entries| entries
                    .iter()
                    .any(|entry| entry["field"].as_str() == Some(field))),
            "refusal names {field}: {body}"
        );
    }

    // i64 overflow is refused by the strict body decode, before any write.
    let (status, body) = f
        .send(
            &f.creator,
            "POST",
            "/api/v1/templates",
            Some(json!({
                "name": "overflow-policy",
                "organization_name": "alpha",
                "dormant_after_ms": 9_223_372_036_854_775_808i128,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let orphan: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM templates \
         WHERE name IN ('negative-failure_ttl_ms', 'negative-dormant_after_ms', \
                        'negative-auto_delete_when_dormant_ms', 'negative-activity_bump_ms', \
                        'overflow-policy')",
    )
    .fetch_one(&f.pool)
    .await
    .expect("count refused creates");
    assert_eq!(orphan, 0, "a refused create writes no template row");
    let _ = defaults_id;
    f.finish().await;
}

#[tokio::test]
async fn sparse_policy_patch_keeps_omitted_values_and_audits_only_changes() {
    let Some(f) = Fixture::start("lifecycle_policy_patch").await else {
        return;
    };
    let tpath = format!("/api/v1/templates/{}", f.template_id);
    let audit_before = audit_rows(&f, f.template_id).await.len();
    let exports_before = queued_exports(&f).await;

    // Seed a fully populated policy through the same PATCH contract.
    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &tpath,
            Some(json!({
                "failure_ttl_ms": 86_400_000,
                "dormant_after_ms": 604_800_000,
                "auto_delete_when_dormant_ms": 1_209_600_000,
                "activity_bump_ms": 7_200_000,
                "allow_user_cancel_jobs": true,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(policy_row(&f, f.template_id).await, (86_400_000, 604_800_000, 1_209_600_000, 7_200_000, true));

    // Sparse merge PATCH: only the two sent keys change; zero and false are
    // real writes, the omitted keys keep their stored values.
    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &tpath,
            Some(json!({ "dormant_after_ms": 0, "allow_user_cancel_jobs": false })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["dormant_after_ms"], 0);
    assert_eq!(body["allow_user_cancel_jobs"], false);
    assert_eq!(body["failure_ttl_ms"], 86_400_000);
    assert_eq!(body["auto_delete_when_dormant_ms"], 1_209_600_000);
    assert_eq!(body["activity_bump_ms"], 7_200_000);
    assert_eq!(policy_row(&f, f.template_id).await, (86_400_000, 0, 1_209_600_000, 7_200_000, false));

    // The PATCH's audit row carries explicit old/new diff entries for exactly
    // the changed keys (plus the full snapshots), and its export entry rides
    // the same transaction.
    let rows = audit_rows(&f, f.template_id).await;
    assert_eq!(rows.len(), audit_before + 2, "seed PATCH + sparse PATCH");
    let (_, _, _, _, diff) = rows.last().expect("sparse PATCH row");
    let diff = diff.as_object().expect("diff object");
    assert_eq!(diff["dormant_after_ms"]["old"], 604_800_000);
    assert_eq!(diff["dormant_after_ms"]["new"], 0);
    assert_eq!(diff["allow_user_cancel_jobs"]["old"], true);
    assert_eq!(diff["allow_user_cancel_jobs"]["new"], false);
    for unchanged in [
        "failure_ttl_ms",
        "auto_delete_when_dormant_ms",
        "activity_bump_ms",
    ] {
        assert!(
            !diff.contains_key(unchanged),
            "unchanged key {unchanged} must not appear in the diff: {diff:?}"
        );
    }
    assert_eq!(queued_exports(&f).await, exports_before + 2);

    // A negative timing is refused and leaves both the row and the audit
    // trail untouched.
    let (status, body) = f
        .send(
            &f.creator,
            "PATCH",
            &tpath,
            Some(json!({ "failure_ttl_ms": -5 })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "VALIDATION_FAILED");
    assert_eq!(policy_row(&f, f.template_id).await, (86_400_000, 0, 1_209_600_000, 7_200_000, false));
    assert_eq!(audit_rows(&f, f.template_id).await.len(), audit_before + 2);
    f.finish().await;
}

#[tokio::test]
async fn schedule_contract_reads_merges_and_refuses_lifecycle_policies() {
    let Some(f) = Fixture::start("lifecycle_policy_schedule").await else {
        return;
    };
    let spath = format!("/api/v1/templates/{}/schedule", f.template_id);

    // The seeded row carries the schema defaults on the schedule view.
    let (status, view) = f.send(&f.creator, "GET", &spath, None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["failure_ttl_ms"], 0);
    assert_eq!(view["dormant_after_ms"], 0);
    assert_eq!(view["auto_delete_when_dormant_ms"], 0);
    assert_eq!(view["activity_bump_ms"], 3_600_000);
    assert_eq!(view["allow_user_cancel_jobs"], true);

    // Sparse schedule merge: only the sent policy keys move; the bitmap and
    // autostart/autostop flags stay exactly as stored.
    let (status, view) = f
        .send(
            &f.creator,
            "PUT",
            &spath,
            Some(json!({ "dormant_after_ms": 60_000, "activity_bump_ms": 0,
                         "allow_user_cancel_jobs": false })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["dormant_after_ms"], 60_000);
    assert_eq!(view["activity_bump_ms"], 0);
    assert_eq!(view["allow_user_cancel_jobs"], false);
    assert_eq!(view["failure_ttl_ms"], 0);
    assert_eq!(view["auto_delete_when_dormant_ms"], 0);
    assert_eq!(policy_row(&f, f.template_id).await, (0, 60_000, 0, 0, false));

    // An empty merge document changes nothing, and negatives are refused.
    let (status, view) = f.send(&f.creator, "PUT", &spath, Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["dormant_after_ms"], 60_000);
    let (status, body) = f
        .send(
            &f.creator,
            "PUT",
            &spath,
            Some(json!({ "dormant_after_ms": -1 })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "VALIDATION_FAILED");
    assert_eq!(policy_row(&f, f.template_id).await, (0, 60_000, 0, 0, false));
    f.finish().await;
}

#[tokio::test]
async fn deadline_duration_i64_max_is_refused_by_create_patch_and_schedule_put() {
    let Some(f) = Fixture::start("lifecycle_policy_i64_max").await else {
        return;
    };
    let template_fields = [
        "default_ttl_ms",
        "autostop_warn_ms",
        "failure_ttl_ms",
        "dormant_after_ms",
        "auto_delete_when_dormant_ms",
        "activity_bump_ms",
    ];

    for field in template_fields {
        let name = format!("overflow-{field}");
        let (status, body) = f
            .send(
                &f.creator,
                "POST",
                "/api/v1/templates",
                Some(json!({
                    "name": name,
                    "organization_name": "alpha",
                    field: i64::MAX,
                })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {body}");
        assert_eq!(body["code"], "VALIDATION_FAILED");
        assert!(
            body["validations"].as_array().is_some_and(|entries| entries
                .iter()
                .any(|entry| entry["field"].as_str() == Some(field))),
            "create refusal names {field}: {body}"
        );
    }
    let orphan_creates: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM templates WHERE name LIKE 'overflow-%'",
    )
    .fetch_one(&f.pool)
    .await
    .expect("count refused overflow creates");
    assert_eq!(orphan_creates, 0);

    let path = format!("/api/v1/templates/{}", f.template_id);
    let before: (i64, i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT default_ttl_ms, autostop_warn_ms, failure_ttl_ms, dormant_after_ms, \
                auto_delete_when_dormant_ms, activity_bump_ms \
         FROM templates WHERE id = $1",
    )
    .bind(f.template_id)
    .fetch_one(&f.pool)
    .await
    .expect("durations before refused PATCHes");
    let audit_before = audit_rows(&f, f.template_id).await.len();
    for field in template_fields {
        let (status, body) = f
            .send(
                &f.creator,
                "PATCH",
                &path,
                Some(json!({ field: i64::MAX })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {body}");
        assert_eq!(body["code"], "VALIDATION_FAILED");
        assert!(
            body["validations"].as_array().is_some_and(|entries| entries
                .iter()
                .any(|entry| entry["field"].as_str() == Some(field))),
            "PATCH refusal names {field}: {body}"
        );
    }
    let after: (i64, i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT default_ttl_ms, autostop_warn_ms, failure_ttl_ms, dormant_after_ms, \
                auto_delete_when_dormant_ms, activity_bump_ms \
         FROM templates WHERE id = $1",
    )
    .bind(f.template_id)
    .fetch_one(&f.pool)
    .await
    .expect("durations after refused PATCHes");
    assert_eq!(after, before, "refused PATCHes leave every duration unchanged");
    assert_eq!(audit_rows(&f, f.template_id).await.len(), audit_before);

    let schedule_path = format!("/api/v1/templates/{}/schedule", f.template_id);
    for field in [
        "failure_ttl_ms",
        "dormant_after_ms",
        "auto_delete_when_dormant_ms",
        "activity_bump_ms",
    ] {
        let (status, body) = f
            .send(
                &f.creator,
                "PUT",
                &schedule_path,
                Some(json!({ field: i64::MAX })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {body}");
        assert_eq!(body["code"], "VALIDATION_FAILED");
        assert!(
            body["validations"].as_array().is_some_and(|entries| entries
                .iter()
                .any(|entry| entry["field"].as_str() == Some(field))),
            "schedule PUT refusal names {field}: {body}"
        );
    }
    let after_schedule: (i64, i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT default_ttl_ms, autostop_warn_ms, failure_ttl_ms, dormant_after_ms, \
                auto_delete_when_dormant_ms, activity_bump_ms \
         FROM templates WHERE id = $1",
    )
    .bind(f.template_id)
    .fetch_one(&f.pool)
    .await
    .expect("durations after refused schedule PUTs");
    assert_eq!(after_schedule, before);
    f.finish().await;
}

#[tokio::test]
async fn schedule_put_autostart_flag_live_updates_activity_on_existing_workspace() {
    let Some(f) = Fixture::start("lifecycle_autostart_activity_live").await else {
        return;
    };
    sqlx::query("UPDATE templates SET default_ttl_ms = $2, activity_bump_ms = $3 WHERE id = $1")
        .bind(f.template_id)
        .bind(Duration::hours(8).num_milliseconds())
        .bind(Duration::hours(1).num_milliseconds())
        .execute(&f.pool)
        .await
        .expect("seed deadline windows");
    let now = Utc::now()
        .duration_trunc(Duration::minutes(1))
        .expect("minute clock")
        + Duration::minutes(5);
    let next = now + Duration::minutes(30);
    let workspace_id = f
        .seed_workspace("existing-activity", f.creator_id, f.version_two)
        .await;
    sqlx::query(
        "UPDATE workspaces SET autostart_cron = '0 9 * * *', next_start_at = $2, \
         last_used_at = $3 WHERE id = $1",
    )
    .bind(workspace_id)
    .bind(next)
    .bind(now - Duration::days(1))
    .execute(&f.pool)
    .await
    .expect("seed existing autostart");
    sqlx::query("UPDATE workspace_builds SET deadline_at = $2 WHERE workspace_id = $1")
        .bind(workspace_id)
        .bind(now - Duration::minutes(1))
        .execute(&f.pool)
        .await
        .expect("seed existing deadline");

    let schedule_path = format!("/api/v1/templates/{}/schedule", f.template_id);
    let (status, body) = f
        .send(
            &f.creator,
            "PUT",
            &schedule_path,
            Some(json!({ "allow_user_autostart": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let outcome = f
        .record_activity(now, workspace_id)
        .await
        .expect("allowed autostart activity");
    assert!(outcome.deadline_bumped);
    assert_eq!(outcome.deadline_at, Some(next + Duration::hours(8)));

    let later = now + Duration::minutes(1);
    sqlx::query("UPDATE workspace_builds SET deadline_at = $2 WHERE workspace_id = $1")
        .bind(workspace_id)
        .bind(later - Duration::minutes(1))
        .execute(&f.pool)
        .await
        .expect("reset deadline before restricted activity");
    let (status, body) = f
        .send(
            &f.creator,
            "PUT",
            &schedule_path,
            Some(json!({ "allow_user_autostart": false })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let outcome = f
        .record_activity(later, workspace_id)
        .await
        .expect("restricted autostart activity");
    assert!(outcome.deadline_bumped);
    assert_eq!(
        outcome.deadline_at,
        Some(later + Duration::hours(1)),
        "false removes only the autostart refinement, not the ordinary bump"
    );

    let latest = later + Duration::minutes(1);
    sqlx::query("UPDATE workspace_builds SET deadline_at = $2 WHERE workspace_id = $1")
        .bind(workspace_id)
        .bind(latest - Duration::minutes(1))
        .execute(&f.pool)
        .await
        .expect("reset deadline before re-enabled activity");
    let (status, body) = f
        .send(
            &f.creator,
            "PUT",
            &schedule_path,
            Some(json!({ "allow_user_autostart": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let outcome = f
        .record_activity(latest, workspace_id)
        .await
        .expect("re-enabled autostart activity");
    assert_eq!(outcome.deadline_at, Some(next + Duration::hours(8)));
    f.finish().await;
}

#[tokio::test]
async fn schedule_put_autostart_flag_live_updates_enqueue_on_existing_workspace() {
    let Some(f) = Fixture::start("lifecycle_autostart_enqueue_live").await else {
        return;
    };
    sqlx::query("UPDATE templates SET default_ttl_ms = $2 WHERE id = $1")
        .bind(f.template_id)
        .bind(Duration::hours(8).num_milliseconds())
        .execute(&f.pool)
        .await
        .expect("seed enqueue TTL");
    let workspace_id = f
        .seed_workspace("existing-enqueue", f.creator_id, f.version_two)
        .await;
    f.mark_latest_build_stopped(workspace_id).await;
    sqlx::query(
        "UPDATE workspaces SET autostart_cron = '* * * * *', next_start_at = $2 WHERE id = $1",
    )
    .bind(workspace_id)
    .bind(Utc::now())
    .execute(&f.pool)
    .await
    .expect("seed per-minute autostart");
    let schedule_path = format!("/api/v1/templates/{}/schedule", f.template_id);
    let build_path = format!("/api/v1/workspaces/{workspace_id}/builds");

    let (status, body) = f
        .send(
            &f.creator,
            "PUT",
            &schedule_path,
            Some(json!({ "allow_user_autostart": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = f
        .send(
            &f.creator,
            "POST",
            &build_path,
            Some(json!({ "transition": "start" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (deadline, next) = f.latest_deadline_and_next(workspace_id).await;
    let next = next.expect("advanced autostart cursor");
    assert_eq!(
        deadline,
        Some(next + Duration::hours(8)),
        "allowed autostart refines the initial deadline"
    );

    f.mark_latest_build_stopped(workspace_id).await;
    let (status, body) = f
        .send(
            &f.creator,
            "PUT",
            &schedule_path,
            Some(json!({ "allow_user_autostart": false })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = f
        .send(
            &f.creator,
            "POST",
            &build_path,
            Some(json!({ "transition": "start" })),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "manual start remains available when automatic start is disallowed: {body}"
    );
    let (deadline, next) = f.latest_deadline_and_next(workspace_id).await;
    let deadline = deadline.expect("ordinary TTL deadline");
    let next = next.expect("advanced autostart cursor");
    assert_ne!(
        deadline,
        next + Duration::hours(8),
        "false must omit the autostart refinement"
    );
    let remaining = deadline.signed_duration_since(Utc::now());
    assert!(
        remaining > Duration::hours(7) + Duration::minutes(59)
            && remaining <= Duration::hours(8),
        "false retains the ordinary eight-hour window: {remaining}"
    );
    f.finish().await;
}

#[tokio::test]
async fn legacy_i64_max_deadlines_fail_enqueue_and_activity_without_writes() {
    let Some(f) = Fixture::start("lifecycle_deadline_i64_max").await else {
        return;
    };

    // Out-of-band/legacy SQL can still place i64::MAX in the row even though
    // every management write now refuses it. Enqueue must fail and roll back,
    // never insert a start build whose overflow became a NULL deadline.
    sqlx::query("UPDATE templates SET default_ttl_ms = $2 WHERE id = $1")
        .bind(f.template_id)
        .bind(i64::MAX)
        .execute(&f.pool)
        .await
        .expect("seed legacy enqueue overflow");
    let enqueue_workspace = f
        .seed_workspace("legacy-enqueue-overflow", f.creator_id, f.version_two)
        .await;
    f.mark_latest_build_stopped(enqueue_workspace).await;
    sqlx::query(
        "UPDATE workspaces SET autostart_cron = '* * * * *', next_start_at = $2 WHERE id = $1",
    )
    .bind(enqueue_workspace)
    .bind(Utc::now())
    .execute(&f.pool)
    .await
    .expect("seed overflow autostart");
    let (_, next_before) = f.latest_deadline_and_next(enqueue_workspace).await;
    let builds_before = f.build_count(enqueue_workspace).await;
    let build_path = format!("/api/v1/workspaces/{enqueue_workspace}/builds");
    let (status, body) = f
        .send(
            &f.creator,
            "POST",
            &build_path,
            Some(json!({ "transition": "start" })),
        )
        .await;
    assert!(
        status.is_server_error(),
        "overflow must be an explicit enqueue error: {status} {body}"
    );
    assert_eq!(f.build_count(enqueue_workspace).await, builds_before);
    let (deadline, next_after) = f.latest_deadline_and_next(enqueue_workspace).await;
    assert_eq!(deadline, None, "overflow never records a NULL-deadline build");
    assert_eq!(next_after, next_before, "the failed start rolls back its cursor");

    // Activity uses the same loaded-policy guard. The ping, last-used move,
    // and deadline update share one transaction, so all three roll back.
    sqlx::query("UPDATE templates SET default_ttl_ms = $2, activity_bump_ms = $3 WHERE id = $1")
        .bind(f.template_id)
        .bind(Duration::hours(8).num_milliseconds())
        .bind(i64::MAX)
        .execute(&f.pool)
        .await
        .expect("seed legacy activity overflow");
    let activity_workspace = f
        .seed_workspace("legacy-activity-overflow", f.creator_id, f.version_two)
        .await;
    let now = Utc::now()
        .duration_trunc(Duration::minutes(1))
        .expect("minute clock")
        + Duration::minutes(5);
    let original_deadline = now - Duration::minutes(1);
    let original_last_used = now - Duration::days(1);
    sqlx::query(
        "UPDATE workspaces SET autostart_cron = '0 9 * * *', next_start_at = $2, \
         last_used_at = $3 WHERE id = $1",
    )
    .bind(activity_workspace)
    .bind(now + Duration::minutes(30))
    .bind(original_last_used)
    .execute(&f.pool)
    .await
    .expect("seed overflow activity workspace");
    sqlx::query("UPDATE workspace_builds SET deadline_at = $2 WHERE workspace_id = $1")
        .bind(activity_workspace)
        .bind(original_deadline)
        .execute(&f.pool)
        .await
        .expect("seed overflow activity deadline");
    let pings_before: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM workspace_usage_pings WHERE workspace_id = $1",
    )
    .bind(activity_workspace)
    .fetch_one(&f.pool)
    .await
    .expect("activity pings before overflow");
    f.record_activity(now, activity_workspace)
        .await
        .expect_err("activity overflow must not become a no-op");
    let stored_deadline: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT deadline_at FROM workspace_builds WHERE workspace_id = $1 \
         ORDER BY build_number DESC LIMIT 1",
    )
    .bind(activity_workspace)
    .fetch_one(&f.pool)
    .await
    .expect("deadline after refused activity");
    assert_eq!(stored_deadline, Some(original_deadline));
    let stored_last_used: DateTime<Utc> =
        sqlx::query_scalar("SELECT last_used_at FROM workspaces WHERE id = $1")
            .bind(activity_workspace)
            .fetch_one(&f.pool)
            .await
            .expect("last-used after refused activity");
    assert_eq!(stored_last_used, original_last_used);
    let pings_after: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM workspace_usage_pings WHERE workspace_id = $1",
    )
    .bind(activity_workspace)
    .fetch_one(&f.pool)
    .await
    .expect("activity pings after overflow");
    assert_eq!(pings_after, pings_before);
    f.finish().await;
}

#[tokio::test]
async fn lifecycle_policies_live_on_the_template_and_reach_existing_workspaces() {
    let Some(f) = Fixture::start("lifecycle_policy_propagation").await else {
        return;
    };
    let existing = f.seed_workspace("existing", f.creator_id, f.version_two).await;
    let tpath = format!("/api/v1/templates/{}", f.template_id);

    // The policy columns exist only on `templates`: no per-workspace copy can
    // go stale, which is exactly why edits propagate without backfill.
    let copies: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM information_schema.columns \
         WHERE table_name = 'workspaces' AND column_name IN \
         ('failure_ttl_ms', 'dormant_after_ms', 'auto_delete_when_dormant_ms', \
          'activity_bump_ms', 'allow_user_cancel_jobs')",
    )
    .fetch_one(&f.pool)
    .await
    .expect("column inventory");
    assert_eq!(copies, 0, "workspace rows must not copy template policies");

    let (status, _) = f
        .send(
            &f.creator,
            "PATCH",
            &tpath,
            Some(json!({ "dormant_after_ms": 3_600_000, "auto_delete_when_dormant_ms": 604_800_000 })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // The enforcement read path (scheduler candidacy and the dormant
    // auto-delete gate) JOINs the template live: the EXISTING workspace now
    // evaluates against the new values, and no new workspace is needed.
    let joined: (i64, i64, bool) = sqlx::query_as(
        "SELECT t.dormant_after_ms, t.auto_delete_when_dormant_ms, \
                t.auto_delete_when_dormant_ms > 0 \
         FROM workspaces w JOIN templates t ON t.id = w.template_id \
         WHERE w.id = $1 AND w.deleted_at IS NULL",
    )
    .bind(existing)
    .fetch_one(&f.pool)
    .await
    .expect("live join for existing workspace");
    assert_eq!(joined, (3_600_000, 604_800_000, true));

    // Disabling auto-delete (zero) immediately gates the already-dormant
    // deletion path for the same existing workspace — the gate is evaluated
    // from the template row at sweep time.
    f.send(
        &f.creator,
        "PATCH",
        &tpath,
        Some(json!({ "auto_delete_when_dormant_ms": 0 })),
    )
    .await;
    let gate: bool = sqlx::query_scalar(
        "SELECT t.auto_delete_when_dormant_ms > 0 \
         FROM workspaces w JOIN templates t ON t.id = w.template_id WHERE w.id = $1",
    )
    .bind(existing)
    .fetch_one(&f.pool)
    .await
    .expect("auto-delete gate");
    assert!(!gate, "zero disables auto-deletion for existing workspaces too");
    f.finish().await;
}

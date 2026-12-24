//! Real-Postgres coverage for manual workspace dormancy.
//!
//! These tests exercise the mounted route, the shared scheduler transition,
//! owner notifications, and the audit/export-outbox transaction together.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::audit::{AuditOutbox, AuditRecorder, SqlAuditStore};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::{AppState, workspaces};
use serde_json::json;
use sqlx::Row as _;
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    addr: SocketAddr,
    owner_token: String,
    other_token: String,
    outsider_token: String,
    owner_id: Uuid,
    other_id: Uuid,
    organization_id: Uuid,
    template_id: Uuid,
    role_id: Uuid,
    server: tokio::task::JoinHandle<()>,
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
        let owner = auth_store
            .create_user(
                "owner@example.com",
                "owner",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("owner auth user");
        let other = auth_store
            .create_user(
                "other@example.com",
                "other",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("other auth user");
        let outsider = auth_store
            .create_user(
                "outsider@example.com",
                "outsider",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("outsider auth user");
        let owner_session = auth
            .issue_session(&owner, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("owner session");
        let other_session = auth
            .issue_session(&other, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("other session");
        let outsider_session = auth
            .issue_session(&outsider, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("outsider session");

        let organization_id = Uuid::now_v7();
        for (id, username, email) in [
            (owner.id, "owner", "owner@example.com"),
            (other.id, "other", "other@example.com"),
            (outsider.id, "outsider", "outsider@example.com"),
        ] {
            sqlx::query(
                "INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')",
            )
            .bind(id)
            .bind(username)
            .bind(email)
            .execute(&pool)
            .await
            .expect("seed user");
        }
        for id in [owner.id, other.id] {
            sqlx::query(
                "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
            )
            .bind(id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        }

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
        .bind(owner.id)
        .execute(&pool)
        .await
        .expect("seed import job");
        let file_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(file_id)
        .bind(format!("seed-{version_id}"))
        .bind(owner.id)
        .bind(b"seed-source-archive".to_vec())
        .execute(&pool)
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
        .bind(owner.id)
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
        .bind(owner.id)
        .execute(&pool)
        .await
        .expect("seed template");

        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(organization_id)
            .bind(format!("dormant-{role_id}"))
            .execute(&pool)
            .await
            .expect("seed dormant role");
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(other.id)
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("assign dormant role");
        Self::grant(&pool, role_id, "read").await;
        libredev_server::authorization::invalidate_role_cache();

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        state.audit = Arc::new(
            AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone())))
                .without_exporters()
                .with_outbox(Arc::new(AuditOutbox::new(pool.clone()))),
        );
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
                    .layer(AddExtensionLayer::new(auth))
                    .with_state(state.clone()),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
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
            owner_token: owner_session.token,
            other_token: other_session.token,
            outsider_token: outsider_session.token,
            owner_id: owner.id,
            other_id: other.id,
            organization_id,
            template_id,
            role_id,
            server,
        })
    }

    async fn grant(pool: &sqlx::PgPool, role_id: Uuid, action: &str) {
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
             VALUES ($1, 'org', 'allow', 'workspace', $2)",
        )
        .bind(role_id)
        .bind(action)
        .execute(pool)
        .await
        .expect("seed workspace grant");
        libredev_server::authorization::invalidate_role_cache();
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

    async fn request(
        &self,
        token: &str,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> reqwest::Response {
        let mut request = reqwest::Client::new()
            .request(method, self.url(path))
            .bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        request.send().await.expect("request")
    }

    async fn create_workspace(&self, name: &str) -> Uuid {
        let response = self
            .request(
                &self.owner_token,
                reqwest::Method::POST,
                "/api/v1/workspaces",
                Some(json!({ "name": name, "template_id": self.template_id })),
            )
            .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let view: serde_json::Value = response.json().await.expect("workspace view");
        let workspace_id =
            Uuid::parse_str(view["id"].as_str().expect("workspace id")).expect("workspace uuid");
        self.complete_latest_job(workspace_id).await;
        workspace_id
    }

    async fn complete_latest_job(&self, workspace_id: Uuid) {
        let job_id: Uuid = sqlx::query_scalar(
            "SELECT b.job_id FROM workspace_builds b
             WHERE b.workspace_id = $1 ORDER BY b.build_number DESC LIMIT 1",
        )
        .bind(workspace_id)
        .fetch_one(&self.pool)
        .await
        .expect("latest job");
        sqlx::query(
            "UPDATE provisioner_jobs SET started_at = now(), completed_at = now() WHERE id = $1",
        )
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("complete latest job");
    }

    async fn dormant(&self, token: &str, workspace_id: Uuid, dormant: bool) -> reqwest::Response {
        self.request(
            token,
            reqwest::Method::PUT,
            &format!("/api/v1/workspaces/{workspace_id}/dormant"),
            Some(json!({ "dormant": dormant })),
        )
        .await
    }

    async fn audit_and_outbox_counts(&self, workspace_id: Uuid) -> (i64, i64) {
        let audit: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_logs
             WHERE resource_type = 'workspace' AND resource_id = $1
               AND additional_values -> 'additional_fields' ->> 'kind' = 'dormancy'",
        )
        .bind(workspace_id.to_string())
        .fetch_one(&self.pool)
        .await
        .expect("audit count");
        let outbox: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_export_outbox o
             JOIN audit_logs a ON a.id = o.audit_id
             WHERE a.resource_type = 'workspace' AND a.resource_id = $1
               AND a.additional_values -> 'additional_fields' ->> 'kind' = 'dormancy'",
        )
        .bind(workspace_id.to_string())
        .fetch_one(&self.pool)
        .await
        .expect("outbox count");
        (audit, outbox)
    }

    async fn notification_count(&self, workspace_id: Uuid) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM inbox_notifications
             WHERE user_id = $1 AND template_name = 'workspace-dormant'
               AND $2 = ANY(targets)",
        )
        .bind(self.owner_id)
        .bind(workspace_id)
        .fetch_one(&self.pool)
        .await
        .expect("notification count")
    }
}

#[tokio::test]
async fn dormant_mark_clear_is_idempotent_and_audits_with_outbox() {
    let Some(f) = Fixture::start("ws_dormant_mark_clear").await else {
        return;
    };
    sqlx::query("UPDATE templates SET auto_delete_when_dormant_ms = 60000 WHERE id = $1")
        .bind(f.template_id)
        .execute(&f.pool)
        .await
        .expect("set auto-delete window");
    let workspace_id = f.create_workspace("dev").await;
    let before_last_used: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT last_used_at FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_one(&f.pool)
            .await
            .expect("last used");

    let response = f.dormant(&f.owner_token, workspace_id, true).await;
    assert_eq!(response.status(), StatusCode::OK);
    let row = sqlx::query(
        "SELECT dormant_at, deleting_at, last_used_at, next_start_at
         FROM workspaces WHERE id = $1",
    )
    .bind(workspace_id)
    .fetch_one(&f.pool)
    .await
    .expect("dormant row");
    let dormant_at: chrono::DateTime<chrono::Utc> = row.try_get("dormant_at").expect("dormant_at");
    let deleting_at: chrono::DateTime<chrono::Utc> =
        row.try_get("deleting_at").expect("deleting_at");
    let last_used: chrono::DateTime<chrono::Utc> = row.try_get("last_used_at").expect("last_used");
    let next_start: Option<chrono::DateTime<chrono::Utc>> =
        row.try_get("next_start_at").expect("next_start");
    assert!((deleting_at - dormant_at).num_seconds() == 60);
    assert_eq!(last_used, before_last_used, "mark must not bump activity");
    assert!(next_start.is_none(), "dormancy suppresses autostart");
    assert_eq!(f.audit_and_outbox_counts(workspace_id).await, (1, 1));
    assert_eq!(
        f.notification_count(workspace_id).await,
        0,
        "self-mark is silent"
    );
    let builds: i64 =
        sqlx::query_scalar("SELECT count(*) FROM workspace_builds WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_one(&f.pool)
            .await
            .expect("build count");
    assert_eq!(builds, 2, "the shared transition queues one dormancy stop");

    let repeat = f.dormant(&f.owner_token, workspace_id, true).await;
    assert_eq!(repeat.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(f.audit_and_outbox_counts(workspace_id).await, (1, 1));
    let builds_after_repeat: i64 =
        sqlx::query_scalar("SELECT count(*) FROM workspace_builds WHERE workspace_id = $1")
            .bind(workspace_id)
            .fetch_one(&f.pool)
            .await
            .expect("build count after repeat");
    assert_eq!(
        builds_after_repeat, builds,
        "idempotent mark writes no build"
    );

    f.complete_latest_job(workspace_id).await;
    let cleared = f.dormant(&f.owner_token, workspace_id, false).await;
    assert_eq!(cleared.status(), StatusCode::OK);
    let row =
        sqlx::query("SELECT dormant_at, deleting_at, last_used_at FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_one(&f.pool)
            .await
            .expect("cleared row");
    assert!(
        row.try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("dormant_at")
            .expect("dormant")
            .is_none()
    );
    assert!(
        row.try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("deleting_at")
            .expect("deleting")
            .is_none()
    );
    let last_used: chrono::DateTime<chrono::Utc> = row.try_get("last_used_at").expect("last_used");
    assert!(
        last_used > before_last_used,
        "clear records activity without a start"
    );
    assert_eq!(f.audit_and_outbox_counts(workspace_id).await, (2, 2));

    let repeat = f.dormant(&f.owner_token, workspace_id, false).await;
    assert_eq!(repeat.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(f.audit_and_outbox_counts(workspace_id).await, (2, 2));

    // A zero window recomputes to NULL rather than retaining an old schedule.
    sqlx::query("UPDATE templates SET auto_delete_when_dormant_ms = 0 WHERE id = $1")
        .bind(f.template_id)
        .execute(&f.pool)
        .await
        .expect("disable auto-delete window");
    assert_eq!(
        f.dormant(&f.owner_token, workspace_id, true).await.status(),
        StatusCode::OK
    );
    let deleting_at: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT deleting_at FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_one(&f.pool)
            .await
            .expect("deleting_at with disabled window");
    assert!(deleting_at.is_none());
    f.finish().await;
}

#[tokio::test]
async fn dormant_guards_cross_user_rbac_notification_and_delete() {
    let Some(f) = Fixture::start("ws_dormant_guards").await else {
        return;
    };
    let workspace_id = f.create_workspace("shared").await;

    let denied = f.dormant(&f.other_token, workspace_id, true).await;
    assert_eq!(
        denied.status(),
        StatusCode::FORBIDDEN,
        "read-only peer cannot update"
    );
    let foreign = f.dormant(&f.outsider_token, workspace_id, true).await;
    assert_eq!(
        foreign.status(),
        StatusCode::NOT_FOUND,
        "cross-org existence stays hidden"
    );

    Fixture::grant(&f.pool, f.role_id, "update").await;
    let marked = f.dormant(&f.other_token, workspace_id, true).await;
    assert_eq!(marked.status(), StatusCode::OK);
    assert_eq!(f.notification_count(workspace_id).await, 1);
    let notification = sqlx::query(
        "SELECT user_id, targets, title FROM inbox_notifications
         WHERE user_id = $1 AND template_name = 'workspace-dormant'",
    )
    .bind(f.owner_id)
    .fetch_one(&f.pool)
    .await
    .expect("owner notification");
    let targets: Vec<Uuid> = notification.try_get("targets").expect("targets");
    for target in [workspace_id, f.owner_id, f.template_id, f.organization_id] {
        assert!(
            targets.contains(&target),
            "missing notification target {target}"
        );
    }
    let title: String = notification.try_get("title").expect("title");
    assert!(title.contains("shared"), "notification names the workspace");
    let audit_actor: Uuid = sqlx::query_scalar(
        "SELECT user_id FROM audit_logs
         WHERE resource_id = $1 AND additional_values -> 'additional_fields' ->> 'kind' = 'dormancy'",
    )
    .bind(workspace_id.to_string())
    .fetch_one(&f.pool)
    .await
    .expect("audit actor");
    assert_eq!(audit_actor, f.other_id);

    f.complete_latest_job(workspace_id).await;
    sqlx::query("UPDATE workspaces SET is_prebuild = true WHERE id = $1")
        .bind(workspace_id)
        .execute(&f.pool)
        .await
        .expect("mark prebuild");
    let prebuild = f.dormant(&f.owner_token, workspace_id, false).await;
    assert_eq!(prebuild.status(), StatusCode::CONFLICT);
    sqlx::query("UPDATE workspaces SET is_prebuild = false WHERE id = $1")
        .bind(workspace_id)
        .execute(&f.pool)
        .await
        .expect("restore regular workspace");
    assert_eq!(
        f.dormant(&f.owner_token, workspace_id, false)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        f.notification_count(workspace_id).await,
        1,
        "clear is silent"
    );

    let deleted = f
        .request(
            &f.owner_token,
            reqwest::Method::DELETE,
            &format!("/api/v1/workspaces/{workspace_id}"),
            None,
        )
        .await;
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    let deleting = f.dormant(&f.owner_token, workspace_id, true).await;
    assert_eq!(
        deleting.status(),
        StatusCode::CONFLICT,
        "delete cannot be revoked"
    );
    f.finish().await;
}

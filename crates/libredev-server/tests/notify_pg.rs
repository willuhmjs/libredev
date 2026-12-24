//! Real-Postgres tests for the R2 notification inbox (spec 14, inbox only):
//! the lifecycle hooks generate rows through the *real* trigger sites
//! (`WorkspaceService::create` and `BuildProjector::project_job`), kinds
//! render deterministically with their params on the ledger row, the
//! once-per-UTC-day dedupe holds across repeated projections and direct
//! re-enqueues, and the API surface (`GET /notifications` pagination,
//! `GET /notifications/unread`, `PUT /notifications/read`) walks read
//! state idempotently. Owner scoping is proven at the store seam.
//!
//! Harness follows `workspaces_pg.rs` (`TestPg` + migrations + a live
//! axum listener with a session token) and `scheduler_pg.rs` (job
//! terminalization via durable rows).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_notify::{Dispatcher, DispatcherConfig, InboxChannel, Method, RecordingChannel};
use libredev_proto::provisioner::v1 as pb;
use libredev_server::agents::{EphemeralKeyRing, RingEntry};
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, resource_scope_entry,
};
use libredev_server::authn::{AuthService, InMemoryAuthStore, tokens};
use libredev_server::builds::{BuildProjector, PepperedAgentTokenHasher};
use libredev_server::notify::{self, NotifyEvent};
use libredev_server::{AppState, audit, backfill, workspaces};
use prost::Message as _;
use serde_json::json;
use sqlx::Row as _;
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const ROOT_KEY: [u8; 32] = [7_u8; 32];

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    addr: SocketAddr,
    session_token: String,
    other_session_token: String,
    admin_session_token: String,
    server: tokio::task::JoinHandle<()>,
    #[allow(dead_code)]
    user_id: Uuid,
    other_id: Uuid,
    #[allow(dead_code)]
    organization_id: Uuid,
    template_id: Uuid,
    auth: AuthService,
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
        let other_user = auth_store
            .create_user(
                "other@example.com",
                "other",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create other auth user");
        let other_issued = auth
            .issue_session(&other_user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue other session");
        let admin_user = auth_store
            .create_user(
                "admin@example.com",
                "admin",
                "not-a-password-hash",
                Role::Owner,
            )
            .await
            .expect("create admin auth user");
        let admin_issued = auth
            .issue_session(&admin_user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue admin session");

        let user_id = auth_user.id;
        let other_id = other_user.id;
        let admin_id = admin_user.id;
        let organization_id = Uuid::now_v7();
        let template_id = Uuid::now_v7();
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        for (id, username, email) in [
            (user_id, "ada", "ada@example.com"),
            (other_id, "other", "other@example.com"),
            (admin_id, "admin", "admin@example.com"),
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
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user_id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  workspace_tags, completed_at)
             VALUES ($1, $2, $2, 'template_version_import', 'terraform', '{}'::jsonb,
                     '{\"scope\": \"organization\"}'::jsonb, now())",
        )
        .bind(import_job_id)
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("seed import job");
        let source_file_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(source_file_id)
        .bind(format!("seed-{version_id}"))
        .bind(user_id)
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
        .bind(user_id)
        .bind(import_job_id)
        .bind(source_file_id)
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

        // The full inbox read surface: workspaces (triggers), the backfill
        // list/POST-read handlers, and the notify unread/PUT-read routes.
        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        // The fixture assigns its pool after AppState::new, so install the
        // durable audit recorder explicitly for notification mutation tests.
        state.audit = Arc::new(
            audit::AuditRecorder::new(Arc::new(audit::SqlAuditStore::new(pool.clone())))
                .without_exporters(),
        );
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
                    .merge(backfill::backfill_router())
                    .merge(notify::routes())
                    .layer(AddExtensionLayer::new(auth.clone()))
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
            session_token: issued.token,
            other_session_token: other_issued.token,
            admin_session_token: admin_issued.token,
            server,
            user_id,
            other_id,
            organization_id,
            template_id,
            auth,
        })
    }

    /// Mint a PAT for `user` with the exact scope names given (plus a
    /// resource allow-list when provided). An empty scope list stays empty:
    /// the fail-closed credential this suite pins.
    async fn pat(&self, user: Uuid, scopes: &[&str], allowed_resources: &[Uuid]) -> String {
        let (id, secret, token) = tokens::mint("pat").expect("mint PAT");
        let hashed_secret = self
            .auth
            .tokens()
            .hash_secret(&secret)
            .expect("hash PAT secret");
        let mut canonical = scopes
            .iter()
            .map(|scope| (*scope).to_owned())
            .collect::<Vec<_>>();
        canonical.extend(allowed_resources.iter().map(|id| resource_scope_entry(*id)));
        self.auth
            .store()
            .create_token(
                &id,
                NewToken {
                    user_id: user,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes: canonical,
                    name: format!("notify-personal-{id}"),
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

    /// Seed an inbox row directly (same shape as `backfill_api.rs`).
    async fn seed_inbox(&self, id: Uuid, user: Uuid, title: &str, unread: bool) {
        sqlx::query(
            "INSERT INTO inbox_notifications \
                 (id, user_id, template_name, title, content, read_at) \
             VALUES ($1, $2, 'workspace.built', $3, $4, $5)",
        )
        .bind(id)
        .bind(user)
        .bind(title)
        .bind(format!("{title} body"))
        .bind(if unread {
            None
        } else {
            Some(chrono::Utc::now())
        })
        .execute(&self.pool)
        .await
        .expect("seed inbox row");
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

    async fn json_of(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> serde_json::Value {
        self.json_of_as(&self.session_token, method, path, body)
            .await
    }

    async fn json_of_as(
        &self,
        token: &str,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let mut request = reqwest::Client::new()
            .request(method.clone(), self.url(path))
            .bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let value: serde_json::Value = response.json().await.unwrap_or_else(|error| {
            panic!("{method} {path} status {status}: body parse failed: {error}")
        });
        assert!(status.is_success(), "{method} {path} -> {status}: {value}");
        value
    }

    async fn status_of(&self, method: reqwest::Method, path: &str) -> reqwest::StatusCode {
        self.status_of_as(&self.session_token, method, path).await
    }

    async fn status_of_as(
        &self,
        token: &str,
        method: reqwest::Method,
        path: &str,
    ) -> reqwest::StatusCode {
        reqwest::Client::new()
            .request(method.clone(), self.url(path))
            .bearer_auth(token)
            .send()
            .await
            .unwrap_or_else(|_| panic!("{method} {path}"))
            .status()
    }

    async fn status_body_of_as(
        &self,
        token: &str,
        method: reqwest::Method,
        path: &str,
        body: serde_json::Value,
    ) -> reqwest::StatusCode {
        reqwest::Client::new()
            .request(method.clone(), self.url(path))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap_or_else(|_| panic!("{method} {path}"))
            .status()
    }

    async fn status_json_of_as(
        &self,
        token: &str,
        method: reqwest::Method,
        path: &str,
        body: serde_json::Value,
    ) -> reqwest::StatusCode {
        reqwest::Client::new()
            .request(method, self.url(path))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .expect("authenticated JSON request")
            .status()
    }

    /// `POST /api/v1/workspaces`; returns the workspace view JSON.
    async fn create_workspace(&self, name: &str) -> serde_json::Value {
        self.json_of(
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(json!({ "name": name, "template_id": self.template_id })),
        )
        .await
    }

    /// `GET /api/v1/notifications/unread` -> the unread count.
    async fn unread_count(&self) -> i64 {
        let body = self
            .json_of(reqwest::Method::GET, "/api/v1/notifications/unread", None)
            .await;
        body["count"]
            .as_i64()
            .unwrap_or_else(|| panic!("unread count shape: {body}"))
    }

    /// `PUT /api/v1/notifications/read` -> `updated`.
    async fn put_read(&self, ids: &[Uuid]) -> u64 {
        let body = self
            .json_of(
                reqwest::Method::PUT,
                "/api/v1/notifications/read",
                Some(json!({ "ids": ids })),
            )
            .await;
        body["updated"]
            .as_u64()
            .unwrap_or_else(|| panic!("mark-read shape: {body}"))
    }

    /// `GET /api/v1/notifications` paged to exhaustion via `next_cursor`.
    async fn page_through_list(&self) -> Vec<String> {
        let mut ids = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let path = match &cursor {
                Some(cursor) => format!("/api/v1/notifications?limit=2&after={cursor}"),
                None => "/api/v1/notifications?limit=2".to_owned(),
            };
            let page = self.json_of(reqwest::Method::GET, &path, None).await;
            for item in page["items"]
                .as_array()
                .unwrap_or_else(|| panic!("list page: {page}"))
            {
                ids.push(
                    item["id"]
                        .as_str()
                        .unwrap_or_else(|| panic!("item id: {item}"))
                        .to_owned(),
                );
            }
            cursor = page["next_cursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                return ids;
            }
        }
    }

    async fn inbox_rows(&self) -> Vec<(String, String, bool, Vec<Uuid>)> {
        sqlx::query(
            "SELECT template_name, title, (read_at IS NOT NULL) AS is_read, targets
               FROM inbox_notifications
              WHERE deleted_at IS NULL
              ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .expect("inbox rows")
        .iter()
        .map(|row| {
            (
                row.try_get("template_name").expect("template_name"),
                row.try_get("title").expect("title"),
                row.try_get::<bool, _>("is_read").expect("is_read"),
                row.try_get::<Vec<Uuid>, _>("targets").expect("targets"),
            )
        })
        .collect()
    }

    async fn build_id_and_job(&self, workspace_id: Uuid, build_number: i32) -> (Uuid, Uuid) {
        let row = sqlx::query(
            "SELECT id, job_id FROM workspace_builds WHERE workspace_id = $1 AND build_number = $2",
        )
        .bind(workspace_id)
        .bind(build_number)
        .fetch_one(&self.pool)
        .await
        .unwrap_or_else(|_| panic!("build {build_number} of {workspace_id}"));
        (
            row.try_get("id").expect("build id"),
            row.try_get("job_id").expect("job id"),
        )
    }

    /// Terminalize a job the way the provisionerd store does.
    async fn terminalize(&self, job_id: Uuid, payload: &[u8], error: &str) {
        sqlx::query(
            "UPDATE provisioner_jobs
             SET started_at = COALESCE(started_at, now()), completed_at = now(),
                 error = $2, terminal_payload = $3
             WHERE id = $1",
        )
        .bind(job_id)
        .bind(error)
        .bind(payload)
        .execute(&self.pool)
        .await
        .expect("terminalize job");
    }

    async fn fail_job(&self, job_id: Uuid) {
        self.terminalize(job_id, b"", "apply failed").await;
    }

    async fn complete_job(&self, job_id: Uuid) {
        let payload = pb::CompletedJob {
            job_id: job_id.to_string(),
            r#type: Some(pb::completed_job::Type::WorkspaceBuild(
                pb::CompletedWorkspaceBuild {
                    state: Vec::new(),
                    resources: Vec::new(),
                    timings: Vec::new(),
                    modules: Vec::new(),
                    resource_replacements: Vec::new(),
                    daily_cost: 0.0,
                },
            )),
        }
        .encode_to_vec();
        self.terminalize(job_id, &payload, "").await;
    }

    fn projector(&self) -> BuildProjector {
        BuildProjector::new(
            self.pool.clone(),
            Arc::new(PepperedAgentTokenHasher::new(Arc::new(
                EphemeralKeyRing::new(
                    vec![RingEntry {
                        seq: 1,
                        root_key: ROOT_KEY,
                        deletes_at: None,
                    }],
                    1,
                ),
            ))),
        )
    }
}

/// End-to-end over the real trigger sites: workspace creation writes the
/// `workspace-created` row; a failed projected build writes
/// `workspace-build-failed` with its params on the ledger row; re-projection
/// and direct re-enqueue dedupe to one row per UTC day; the paginated list
/// walks every row exactly once; the unread count tracks read state; and
/// `PUT /notifications/read` is idempotent and owner-scoped.
#[tokio::test]
async fn lifecycle_hooks_write_rows_dedupe_and_walk_read_state() {
    let Some(f) = Fixture::start("notify-lifecycle").await else {
        return;
    };

    // Trigger 1: the create hook fires inside POST /workspaces.
    let view = f.create_workspace("dev").await;
    let workspace_id: Uuid = view["id"]
        .as_str()
        .expect("workspace id")
        .parse()
        .expect("uuid");
    let rows = f.inbox_rows().await;
    assert_eq!(rows.len(), 1, "create writes exactly one inbox row");
    assert_eq!(rows[0].0, "workspace-created");
    assert_eq!(rows[0].1, "Workspace dev created");
    assert!(!rows[0].2, "new rows are unread");
    assert_eq!(rows[0].3, vec![workspace_id]);

    // Trigger 2: the projector failure branch fires inside project_job.
    let (build_id, job_id) = f.build_id_and_job(workspace_id, 1).await;
    f.fail_job(job_id).await;
    assert!(f.projector().project_job(job_id).await.expect("project"));
    let rows = f.inbox_rows().await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].0, "workspace-build-failed");
    assert_eq!(rows[1].1, "Workspace dev build #1 failed");
    assert_eq!(rows[1].3, vec![workspace_id, build_id]);

    // Params land on the ledger row's payload jsonb (spec 14
    // rendered-at-enqueue context), already-sent with a dedupe key.
    let ledger = sqlx::query(
        "SELECT method, status, dedupe_key, payload, targets
           FROM notification_messages
          WHERE payload ->> 'build_number' IS NOT NULL
          ORDER BY created_at DESC
          LIMIT 1",
    )
    .fetch_one(&f.pool)
    .await
    .expect("ledger row");
    assert_eq!(
        ledger.try_get::<String, _>("method").expect("method"),
        "inbox"
    );
    assert_eq!(
        ledger.try_get::<String, _>("status").expect("status"),
        "sent"
    );
    let dedupe_key: String = ledger.try_get("dedupe_key").expect("dedupe_key");
    assert!(
        dedupe_key.starts_with("workspace-build-failed:"),
        "{dedupe_key}"
    );
    let payload: serde_json::Value = ledger.try_get("payload").expect("payload");
    assert_eq!(payload["transition"], "start");
    assert_eq!(payload["reason"], "initiator");
    assert_eq!(payload["workspace_name"], "dev");

    // Dedupe: replaying the projection no-ops, and a direct re-enqueue for
    // the same event on the same UTC day inserts nothing.
    assert!(
        !f.projector().project_job(job_id).await.expect("reproject"),
        "already-projected jobs no-op"
    );
    assert!(
        notify::record(
            &f.pool,
            NotifyEvent::BuildFailed {
                workspace_id,
                build_id
            }
        )
        .await
        .is_none(),
        "same-day re-enqueue dedupes via the unique key"
    );
    assert_eq!(f.inbox_rows().await.len(), 2);

    // A second workspace is a distinct target: its own row appears.
    let lab = f.create_workspace("lab").await;
    let lab_id: Uuid = lab["id"]
        .as_str()
        .expect("workspace id")
        .parse()
        .expect("uuid");
    assert_eq!(f.inbox_rows().await.len(), 3);

    // Unread count (the new route) and list pagination (backfill list,
    // paged to exhaustion through next_cursor).
    assert_eq!(f.unread_count().await, 3);
    let ids = f.page_through_list().await;
    assert_eq!(ids.len(), 3, "cursor paging visits every row exactly once");
    assert_eq!(
        ids.iter().collect::<std::collections::HashSet<_>>().len(),
        3
    );

    // Read state walks: mark two read, count drops, repeat is a no-op, and
    // a foreign id changes nothing.
    let first: Vec<Uuid> = ids[..2]
        .iter()
        .map(|id| id.parse().expect("inbox id"))
        .collect();
    assert_eq!(f.put_read(&first).await, 2);
    assert_eq!(f.unread_count().await, 1);
    assert_eq!(f.put_read(&first).await, 0, "already-read ids are skipped");
    assert_eq!(
        f.put_read(&[Uuid::now_v7()]).await,
        0,
        "foreign/unknown ids are skipped"
    );
    let rows = f.inbox_rows().await;
    let read_flags: Vec<bool> = rows.iter().map(|row| row.2).collect();
    assert_eq!(read_flags.iter().filter(|read| **read).count(), 2);

    // Owner scoping at the store seam: another recipient's unread count is
    // its own, and marking ada's rows for a different user updates nothing.
    let other = Uuid::now_v7();
    assert!(
        notify::record(
            &f.pool,
            NotifyEvent::WorkspaceCreated {
                user_id: other,
                workspace_id: lab_id,
                workspace_name: "lab",
                template_name: "dev",
            }
        )
        .await
        .is_some()
    );
    assert_eq!(
        notify::store::count_unread(&f.pool, other)
            .await
            .expect("count"),
        1
    );
    assert_eq!(
        f.unread_count().await,
        1,
        "the other user's row is not ada's"
    );
    assert_eq!(
        backfill::notifications::mark_rows_read(&f.pool, other, &first)
            .await
            .expect("scoped mark"),
        0,
        "ada's ids are outside the other user's scope"
    );

    // The list route answers the same newest-first inbox under its spec-02
    // alias; the other user's row stays out of ada's scope.
    let alias = f
        .json_of(reqwest::Method::GET, "/api/v1/notifications/inbox", None)
        .await;
    assert_eq!(alias["items"].as_array().expect("items").len(), 3);

    f.finish().await;
}

/// Successful transitions notify nothing; the successful `delete`
/// projection writes exactly one `workspace-deleted` row (soft-deleting
/// the workspace along the way), and the same-day re-enqueue dedupes.
#[tokio::test]
async fn delete_projection_writes_one_deleted_row() {
    let Some(f) = Fixture::start("notify-delete").await else {
        return;
    };

    let view = f.create_workspace("doomed").await;
    let workspace_id: Uuid = view["id"]
        .as_str()
        .expect("workspace id")
        .parse()
        .expect("uuid");
    let (_, job_id) = f.build_id_and_job(workspace_id, 1).await;
    f.complete_job(job_id).await;
    assert!(
        f.projector()
            .project_job(job_id)
            .await
            .expect("project start")
    );
    assert_eq!(
        f.inbox_rows().await.len(),
        1,
        "a succeeded start build notifies nothing"
    );

    assert!(
        f.status_of(
            reqwest::Method::DELETE,
            &format!("/api/v1/workspaces/{workspace_id}")
        )
        .await
        .is_success(),
        "delete enqueues the delete build"
    );
    let (_, delete_job) = f.build_id_and_job(workspace_id, 2).await;
    f.complete_job(delete_job).await;
    assert!(
        f.projector()
            .project_job(delete_job)
            .await
            .expect("project delete")
    );

    let rows = f.inbox_rows().await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].0, "workspace-deleted");
    assert_eq!(rows[1].1, "Workspace doomed deleted");
    assert_eq!(rows[1].3, vec![workspace_id]);
    let deleted_at: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT deleted_at FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_one(&f.pool)
            .await
            .expect("workspace row");
    assert!(deleted_at.is_some(), "the delete projection soft-deletes");

    assert!(
        notify::record(&f.pool, NotifyEvent::WorkspaceDeleted { workspace_id })
            .await
            .is_none(),
        "same-day re-enqueue dedupes"
    );
    assert_eq!(f.inbox_rows().await.len(), 2);
    assert_eq!(f.unread_count().await, 2);

    let ids = f.inbox_rows_ids().await;
    assert_eq!(f.put_read(&ids).await, 2);
    assert_eq!(f.unread_count().await, 0);
    f.finish().await;
}

#[tokio::test]
async fn preferences_enforce_defaults_opt_out_opt_in_and_direct_writes() {
    let Some(f) = Fixture::start("notify-preferences").await else {
        return;
    };
    let template_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM notification_templates WHERE name = 'workspace-created'",
    )
    .fetch_one(&f.pool)
    .await
    .expect("lifecycle template");
    let path = "/api/v1/users/me/notifications/preferences";
    let initial = f.json_of(reqwest::Method::GET, path, None).await;
    assert_eq!(initial.as_array().expect("initial preferences").len(), 0);

    let disabled = f
        .json_of(
            reqwest::Method::PUT,
            path,
            Some(json!({ "template_disabled_map": { template_id.to_string(): true } })),
        )
        .await;
    assert_eq!(disabled[0]["disabled"], true);
    let workspace_id = Uuid::now_v7();
    let suppressed = notify::record(
        &f.pool,
        NotifyEvent::WorkspaceCreated {
            user_id: f.user_id,
            workspace_id,
            workspace_name: "suppressed",
            template_name: "dev",
        },
    )
    .await;
    assert!(
        suppressed.is_none(),
        "opt-out must guard the direct service path"
    );
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM inbox_notifications WHERE user_id = $1")
            .bind(f.user_id)
            .fetch_one(&f.pool)
            .await
            .expect("count suppressed inbox");
    assert_eq!(count, 0);
    let dispatcher = Dispatcher::new(
        libredev_notify::Store::new(f.pool.clone()),
        DispatcherConfig::default(),
    )
    .with_channel(Arc::new(InboxChannel::new(libredev_notify::Store::new(
        f.pool.clone(),
    ))));
    dispatcher.tick().await.expect("inhibit opted-out event");
    let inhibited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM notification_messages WHERE status = 'inhibited'")
            .fetch_one(&f.pool)
            .await
            .expect("inhibited count");
    assert_eq!(inhibited, 1);

    let enabled = f
        .json_of(
            reqwest::Method::PUT,
            "/api/v1/users/me/notification-preferences",
            Some(json!({ "disabled": { template_id.to_string(): false } })),
        )
        .await;
    assert_eq!(enabled[0]["disabled"], false);
    let delivered = notify::record(
        &f.pool,
        NotifyEvent::WorkspaceCreated {
            user_id: f.user_id,
            workspace_id: Uuid::now_v7(),
            workspace_name: "delivered",
            template_name: "dev",
        },
    )
    .await;
    assert!(
        delivered.is_some(),
        "explicit opt-in must allow direct delivery"
    );

    // A template disabled by default is suppressed without a row, then an
    // explicit false preference opts the recipient back in.
    let default_off: Uuid = sqlx::query_scalar(
        "SELECT id FROM notification_templates WHERE name = 'workspace-deleted'",
    )
    .fetch_one(&f.pool)
    .await
    .expect("default-off template");
    sqlx::query("UPDATE notification_templates SET enabled_by_default = false WHERE id = $1")
        .bind(default_off)
        .execute(&f.pool)
        .await
        .expect("set default off");
    let default_workspace = Uuid::now_v7();
    sqlx::query("INSERT INTO workspaces (id, organization_id, owner_id, name, template_id) VALUES ($1, $2, $3, 'default-off', $4)")
        .bind(default_workspace)
        .bind(f.organization_id)
        .bind(f.user_id)
        .bind(f.template_id)
        .execute(&f.pool)
        .await
        .expect("seed default-off workspace");
    assert!(
        notify::record(
            &f.pool,
            NotifyEvent::WorkspaceDeleted {
                workspace_id: default_workspace
            }
        )
        .await
        .is_none()
    );
    f.json_of(
        reqwest::Method::PUT,
        path,
        Some(json!({ "template_disabled_map": { default_off.to_string(): false } })),
    )
    .await;
    dispatcher
        .tick()
        .await
        .expect("deliver default-off event after opt-in");
    let default_off_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM inbox_notifications WHERE title = 'Workspace default-off deleted'",
    )
    .fetch_one(&f.pool)
    .await
    .expect("default-off inbox count");
    assert_eq!(default_off_rows, 1);
    f.finish().await;
}

#[tokio::test]
async fn settings_pause_resume_and_admin_rbac_are_enforced() {
    let Some(f) = Fixture::start("notify-pause").await else {
        return;
    };
    let settings = f
        .json_of(reqwest::Method::GET, "/api/v1/notifications/settings", None)
        .await;
    assert_eq!(settings["notifier_paused"], false);
    let member_status = f
        .status_body_of_as(
            &f.session_token,
            reqwest::Method::PUT,
            "/api/v1/notifications/settings",
            json!({ "notifier_paused": true }),
        )
        .await;
    assert_eq!(member_status, reqwest::StatusCode::FORBIDDEN);

    f.json_of_as(
        &f.admin_session_token,
        reqwest::Method::PUT,
        "/api/v1/notifications/settings",
        Some(json!({ "notifier_paused": true })),
    )
    .await;
    let paused: String =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'notifier_paused'")
            .fetch_one(&f.pool)
            .await
            .expect("persisted pause");
    assert_eq!(paused, "true");
    let paused_workspace = Uuid::now_v7();
    assert!(
        notify::record(
            &f.pool,
            NotifyEvent::WorkspaceCreated {
                user_id: f.user_id,
                workspace_id: paused_workspace,
                workspace_name: "paused",
                template_name: "dev",
            },
        )
        .await
        .is_none()
    );
    f.json_of_as(
        &f.admin_session_token,
        reqwest::Method::PUT,
        "/api/v1/notifications/settings",
        Some(json!({ "notifier_paused": false })),
    )
    .await;
    // Retrying the same event after resume must dedupe against the deferred
    // queue row rather than writing a second immediate inbox row.
    assert!(
        notify::record(
            &f.pool,
            NotifyEvent::WorkspaceCreated {
                user_id: f.user_id,
                workspace_id: paused_workspace,
                workspace_name: "paused",
                template_name: "dev",
            },
        )
        .await
        .is_none()
    );
    let dispatcher = Dispatcher::new(
        libredev_notify::Store::new(f.pool.clone()),
        DispatcherConfig::default(),
    )
    .with_channel(Arc::new(InboxChannel::new(libredev_notify::Store::new(
        f.pool.clone(),
    ))));
    dispatcher
        .tick()
        .await
        .expect("deliver paused event after resume");
    let paused_title: String = sqlx::query_scalar(
        "SELECT title FROM inbox_notifications WHERE template_name = 'workspace-created' AND title LIKE 'Workspace paused%'",
    )
    .fetch_one(&f.pool)
    .await
    .expect("paused event delivered after resume");
    assert_eq!(paused_title, "Workspace paused created");
    let paused_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM inbox_notifications WHERE title = 'Workspace paused created'",
    )
    .fetch_one(&f.pool)
    .await
    .expect("paused inbox count");
    assert_eq!(paused_rows, 1);

    let other_path = format!("/api/v1/users/{}/notifications/preferences", f.other_id);
    let denied = f.status_of(reqwest::Method::GET, &other_path).await;
    assert!(
        denied == reqwest::StatusCode::FORBIDDEN || denied == reqwest::StatusCode::NOT_FOUND,
        "member cannot read another user's preferences: {denied}"
    );
    let admin_view = f
        .json_of_as(
            &f.admin_session_token,
            reqwest::Method::GET,
            &other_path,
            None,
        )
        .await;
    assert!(admin_view.is_array());
    let template_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM notification_templates WHERE name = 'workspace-created'",
    )
    .fetch_one(&f.pool)
    .await
    .expect("template id");
    let denied_update = f
        .status_body_of_as(
            &f.session_token,
            reqwest::Method::PUT,
            &other_path,
            json!({}),
        )
        .await;
    assert_eq!(denied_update, reqwest::StatusCode::FORBIDDEN);
    let admin_update = f
        .json_of_as(
            &f.admin_session_token,
            reqwest::Method::PUT,
            &other_path,
            Some(json!({ "template_disabled_map": { template_id.to_string(): true } })),
        )
        .await;
    assert_eq!(admin_update[0]["disabled"], true);
    let target_view = f
        .json_of_as(
            &f.other_session_token,
            reqwest::Method::GET,
            &other_path,
            None,
        )
        .await;
    assert_eq!(target_view[0]["disabled"], true);
    f.finish().await;
}

#[tokio::test]
async fn template_method_endpoint_validates_rbac_audits_and_routes_lifecycle_events() {
    let Some(f) = Fixture::start("notify-template-method").await else {
        return;
    };
    let template_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM notification_templates WHERE name = 'workspace-created'",
    )
    .fetch_one(&f.pool)
    .await
    .expect("template id");
    let path = format!("/api/v1/notifications/templates/{template_id}/method");

    let denied = f
        .status_json_of_as(
            &f.session_token,
            reqwest::Method::PUT,
            &path,
            json!({ "method": "webhook" }),
        )
        .await;
    assert_eq!(denied, reqwest::StatusCode::FORBIDDEN);

    let invalid = f
        .status_json_of_as(
            &f.admin_session_token,
            reqwest::Method::PUT,
            &path,
            json!({ "method": "carrier-pigeon" }),
        )
        .await;
    assert_eq!(invalid, reqwest::StatusCode::BAD_REQUEST);

    let updated = f
        .json_of_as(
            &f.admin_session_token,
            reqwest::Method::PUT,
            &path,
            Some(json!({ "method": "webhook" })),
        )
        .await;
    assert_eq!(updated["method"], "webhook");
    assert_eq!(updated["methods"], json!(["webhook"]));

    let unchanged = f
        .status_json_of_as(
            &f.admin_session_token,
            reqwest::Method::PUT,
            &path,
            json!({ "method": "webhook" }),
        )
        .await;
    assert_eq!(unchanged, reqwest::StatusCode::NOT_MODIFIED);

    let missing = f
        .status_json_of_as(
            &f.admin_session_token,
            reqwest::Method::PUT,
            &format!("/api/v1/notifications/templates/{}/method", Uuid::now_v7()),
            json!({ "method": "inbox" }),
        )
        .await;
    assert_eq!(missing, reqwest::StatusCode::NOT_FOUND);

    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs
          WHERE resource_type = 'notification_template' AND resource_id = $1",
    )
    .bind(template_id.to_string())
    .fetch_one(&f.pool)
    .await
    .expect("audit count");
    assert_eq!(audit_count, 1, "only the real mutation is audited");
    let audit_method: String = sqlx::query_scalar(
        "SELECT additional_values->'additional_fields'->>'method' FROM audit_logs
          WHERE resource_type = 'notification_template' AND resource_id = $1",
    )
    .bind(template_id.to_string())
    .fetch_one(&f.pool)
    .await
    .expect("audit method");
    assert_eq!(audit_method, "webhook");
    let audit_diff: serde_json::Value = sqlx::query_scalar(
        "SELECT diff FROM audit_logs
          WHERE resource_type = 'notification_template' AND resource_id = $1",
    )
    .bind(template_id.to_string())
    .fetch_one(&f.pool)
    .await
    .expect("audit diff");
    assert_eq!(audit_diff["methods"]["new"], json!(["webhook"]));

    // The lifecycle producer now honors the selected route instead of always
    // writing an immediate inbox row.
    let workspace_id = Uuid::now_v7();
    assert!(
        notify::record(
            &f.pool,
            NotifyEvent::WorkspaceCreated {
                user_id: f.user_id,
                workspace_id,
                workspace_name: "routed",
                template_name: "dev",
            },
        )
        .await
        .is_none()
    );
    let queued_method: String = sqlx::query_scalar(
        "SELECT m.method FROM notification_messages m
          JOIN notification_templates t ON t.id = m.notification_template_id
         WHERE t.name = 'workspace-created' AND m.payload->>'title' = 'Workspace routed created'",
    )
    .fetch_one(&f.pool)
    .await
    .expect("routed message");
    assert_eq!(queued_method, "webhook");
    let immediate_inbox: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM inbox_notifications WHERE title = 'Workspace routed created'",
    )
    .fetch_one(&f.pool)
    .await
    .expect("immediate inbox count");
    assert_eq!(immediate_inbox, 0);

    let store = libredev_notify::Store::new(f.pool.clone());
    store
        .update_preferences(f.user_id, &[(template_id, true)].into_iter().collect())
        .await
        .expect("opt out routed event");
    let recorder = RecordingChannel::new(Method::Webhook);
    let dispatcher = Dispatcher::new(store.clone(), DispatcherConfig::default())
        .with_channel(Arc::new(recorder.clone()));
    dispatcher.tick().await.expect("opt-out dispatch");
    assert_eq!(
        recorder.count(),
        0,
        "opt-out must inhibit external delivery"
    );
    let inhibited: String = sqlx::query_scalar(
        "SELECT status FROM notification_messages
          WHERE payload->>'title' = 'Workspace routed created'",
    )
    .fetch_one(&f.pool)
    .await
    .expect("inhibited routed message");
    assert_eq!(inhibited, "inhibited");

    store
        .update_preferences(f.user_id, &[(template_id, false)].into_iter().collect())
        .await
        .expect("opt in routed event");
    store.set_notifier_paused(true).await.expect("pause router");
    assert!(
        notify::record(
            &f.pool,
            NotifyEvent::WorkspaceCreated {
                user_id: f.user_id,
                workspace_id: Uuid::now_v7(),
                workspace_name: "paused-routed",
                template_name: "dev",
            },
        )
        .await
        .is_none()
    );
    let paused = dispatcher.tick().await.expect("paused dispatch");
    assert_eq!((paused.claimed, paused.delivered), (0, 0));
    store
        .set_notifier_paused(false)
        .await
        .expect("resume router");
    dispatcher.tick().await.expect("resume dispatch");
    assert_eq!(
        recorder.count(),
        1,
        "resume delivers the queued webhook row"
    );
    f.finish().await;
}

#[tokio::test]
async fn test_custom_and_dispatch_method_routes_enqueue_durably() {
    let Some(f) = Fixture::start("notify-send-routes").await else {
        return;
    };
    let methods = f
        .json_of(
            reqwest::Method::GET,
            "/api/v1/notifications/dispatch-methods",
            None,
        )
        .await;
    assert_eq!(methods["default"], "inbox");
    assert_eq!(methods["available"].as_array().expect("methods").len(), 0);

    let test_status = f
        .status_of_as(
            &f.admin_session_token,
            reqwest::Method::POST,
            "/api/v1/notifications/test",
        )
        .await;
    assert_eq!(test_status, reqwest::StatusCode::NO_CONTENT);
    let member_test_status = f
        .status_body_of_as(
            &f.session_token,
            reqwest::Method::POST,
            "/api/v1/notifications/test",
            json!({}),
        )
        .await;
    assert_eq!(member_test_status, reqwest::StatusCode::FORBIDDEN);
    let invalid_method_status = f
        .status_body_of_as(
            &f.admin_session_token,
            reqwest::Method::POST,
            "/api/v1/notifications/test",
            json!({ "method": "carrier-pigeon" }),
        )
        .await;
    assert_eq!(invalid_method_status, reqwest::StatusCode::BAD_REQUEST);

    let custom_status = f
        .status_body_of_as(
            &f.session_token,
            reqwest::Method::POST,
            "/api/v1/notifications/custom",
            json!({ "content": { "title": "Hello", "message": "Durable custom body" } }),
        )
        .await;
    assert_eq!(custom_status, reqwest::StatusCode::NO_CONTENT);
    let invalid_custom_status = f
        .status_body_of_as(
            &f.session_token,
            reqwest::Method::POST,
            "/api/v1/notifications/custom",
            json!({ "content": { "title": "", "message": "" } }),
        )
        .await;
    assert_eq!(invalid_custom_status, reqwest::StatusCode::BAD_REQUEST);

    for (name, expected) in [("test-notification", 1), ("custom-notification", 1)] {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM notification_messages m
             JOIN notification_templates t ON t.id = m.notification_template_id
             WHERE t.name = $1 AND m.method = 'inbox'",
        )
        .bind(name)
        .fetch_one(&f.pool)
        .await
        .expect("queued notification count");
        assert_eq!(
            count, expected,
            "{name} must be backed by the durable queue"
        );
    }

    sqlx::query("UPDATE users SET is_system = true WHERE id = $1")
        .bind(f.other_id)
        .execute(&f.pool)
        .await
        .expect("make system user");
    let system_status = f
        .status_body_of_as(
            &f.other_session_token,
            reqwest::Method::POST,
            "/api/v1/notifications/custom",
            json!({ "content": { "title": "Hello", "message": "Not allowed" } }),
        )
        .await;
    assert_eq!(system_status, reqwest::StatusCode::FORBIDDEN);
    f.finish().await;
}

/// The system catalog is the durable Workspace Events group, not a frozen
/// list of names. Both route and store projections must agree with the general
/// catalog, and every returned kind must retain the existing preference and
/// deployment-pause gates.
#[tokio::test]
async fn system_template_catalog_uses_workspace_events_group_and_preserves_gates() {
    let Some(f) = Fixture::start("notify-system-catalog").await else {
        return;
    };

    let general = f
        .json_of(
            reqwest::Method::GET,
            "/api/v1/notifications/templates",
            None,
        )
        .await;
    let system = f
        .json_of(
            reqwest::Method::GET,
            "/api/v1/notifications/templates/system",
            None,
        )
        .await;
    let general_items = general.as_array().expect("general template catalog");
    let system_items = system.as_array().expect("system template catalog");
    let mut expected_names = vec![
        "autostop-reminder",
        "template-deprecated",
        "workspace-auto-upgraded",
        "workspace-build-failed",
        "workspace-created",
        "workspace-deleted",
        "workspace-dormant",
        "workspace-dormant-automatic",
    ];
    expected_names.sort();
    let mut system_names = system_items
        .iter()
        .map(|item| {
            item["name"]
                .as_str()
                .unwrap_or_else(|| panic!("system template name: {item}"))
                .to_owned()
        })
        .collect::<Vec<_>>();
    system_names.sort();
    assert_eq!(system_names, expected_names);

    for excluded in ["test-notification", "custom-notification"] {
        assert!(
            general_items
                .iter()
                .any(|item| item["name"].as_str() == Some(excluded)),
            "{excluded} must remain in the general catalog"
        );
        assert!(
            !system_names.iter().any(|name| name == excluded),
            "{excluded} must not be classified as a system kind"
        );
    }

    let mut general_system_names = general_items
        .iter()
        .filter(|item| item["group_name"].as_str() == Some("Workspace Events"))
        .map(|item| {
            item["name"]
                .as_str()
                .unwrap_or_else(|| panic!("general template name: {item}"))
                .to_owned()
        })
        .collect::<Vec<_>>();
    general_system_names.sort();
    assert_eq!(general_system_names, system_names);
    for item in system_items {
        let general_item = general_items
            .iter()
            .find(|candidate| candidate["name"] == item["name"])
            .unwrap_or_else(|| panic!("system kind missing from general catalog: {item}"));
        assert_eq!(item, general_item);
        assert_eq!(item["group_name"].as_str(), Some("Workspace Events"));
    }

    let store = libredev_notify::Store::new(f.pool.clone());
    let stored = store.templates().await.expect("store template catalog");
    let mut stored_system_names = stored
        .iter()
        .filter(|template| template.group_name == "Workspace Events")
        .map(|template| template.name.clone())
        .collect::<Vec<_>>();
    stored_system_names.sort();
    assert_eq!(stored_system_names, system_names);

    let entries = system_items
        .iter()
        .map(|item| {
            let id = item["id"]
                .as_str()
                .unwrap_or_else(|| panic!("system template id: {item}"))
                .parse()
                .expect("system template UUID");
            let name = item["name"]
                .as_str()
                .unwrap_or_else(|| panic!("system template name: {item}"))
                .to_owned();
            (id, name)
        })
        .collect::<Vec<(Uuid, String)>>();
    let disabled = entries.iter().map(|(id, _)| (*id, true)).collect();
    let preferences = store
        .update_preferences(f.user_id, &disabled)
        .await
        .expect("disable every system kind");
    assert_eq!(preferences.len(), expected_names.len());
    assert!(preferences.iter().all(|preference| preference.disabled));
    for (id, name) in &entries {
        assert!(
            preferences
                .iter()
                .any(|preference| preference.id == *id && preference.disabled),
            "missing disabled preference for {name}"
        );
        assert_eq!(
            store
                .delivery_state(f.user_id, name)
                .await
                .expect("preference delivery state"),
            libredev_notify::DeliveryState::Disabled
        );
    }

    store
        .set_notifier_paused(true)
        .await
        .expect("pause notifier");
    for (_, name) in &entries {
        assert_eq!(
            store
                .delivery_state(f.user_id, name)
                .await
                .expect("paused delivery state"),
            libredev_notify::DeliveryState::Paused
        );
    }
    store
        .set_notifier_paused(false)
        .await
        .expect("resume notifier");
    let enabled = entries.iter().map(|(id, _)| (*id, false)).collect();
    store
        .update_preferences(f.user_id, &enabled)
        .await
        .expect("enable every system kind");
    for (_, name) in &entries {
        assert_eq!(
            store
                .delivery_state(f.user_id, name)
                .await
                .expect("enabled delivery state"),
            libredev_notify::DeliveryState::Allowed
        );
    }

    f.finish().await;
}

impl Fixture {
    async fn inbox_rows_ids(&self) -> Vec<Uuid> {
        sqlx::query_scalar(
            "SELECT id FROM inbox_notifications
              WHERE deleted_at IS NULL AND archived_at IS NULL AND read_at IS NULL
              ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .expect("inbox ids")
    }
}

/// Personal inbox surface scope contract after the personal-literal
/// switch-over: empty-scope and generic-scope credentials fail closed on
/// reads and writes; `read_personal` credentials can list/count but never
/// mutate read state; `update_personal` credentials mutate but cannot
/// read; a full session retains the whole owner path. Mark-all spans every
/// page (rows the caller never listed still transition), per-row
/// transitions support BOTH read and unread, and foreign ids are
/// indistinguishable from missing ones.
#[tokio::test]
async fn inbox_read_state_respects_personal_scopes() {
    let Some(f) = Fixture::start("inbox-personal-scopes").await else {
        return;
    };
    // 30 unread rows — more than any page the test will actually list —
    // plus one row owned by a different user.
    let mut ids = Vec::new();
    for n in 0..30_u32 {
        let id = Uuid::now_v7();
        f.seed_inbox(id, f.user_id, &format!("row {n}"), true).await;
        ids.push(id);
    }
    let foreign = Uuid::now_v7();
    f.seed_inbox(foreign, f.other_id, "not mine", true).await;

    let empty_pat = f.pat(f.user_id, &[], &[]).await;
    let generic_read = f.pat(f.user_id, &["read"], &[]).await;
    let generic_write = f.pat(f.user_id, &["update"], &[]).await;
    let personal_read = f.pat(f.user_id, &["read_personal"], &[]).await;
    let personal_write = f.pat(f.user_id, &["update_personal"], &[]).await;

    // Personal reads: empty and generic-`read` credentials fail closed (the
    // inbox carries only the narrow personal name); `read_personal` passes.
    assert_eq!(
        f.status_of_as(&empty_pat, reqwest::Method::GET, "/api/v1/notifications")
            .await,
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.status_of_as(
            &generic_read,
            reqwest::Method::GET,
            "/api/v1/notifications?limit=2"
        )
        .await,
        reqwest::StatusCode::FORBIDDEN,
        "generic read must not reach the personal inbox"
    );
    assert_eq!(
        f.status_of_as(
            &personal_write,
            reqwest::Method::GET,
            "/api/v1/notifications/unread"
        )
        .await,
        reqwest::StatusCode::FORBIDDEN,
        "the personal write name grants mutations only"
    );
    assert_eq!(
        f.status_of_as(
            &empty_pat,
            reqwest::Method::GET,
            "/api/v1/notifications/unread"
        )
        .await,
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.status_of_as(
            &personal_read,
            reqwest::Method::GET,
            "/api/v1/notifications?limit=2"
        )
        .await,
        reqwest::StatusCode::OK
    );
    assert_eq!(
        f.status_of_as(
            &personal_read,
            reqwest::Method::GET,
            "/api/v1/notifications/unread"
        )
        .await,
        reqwest::StatusCode::OK
    );

    // Personal writes: empty, generic, and personal-read credentials are
    // refused on every mutation verb (batch, mark-all, per-row) before any
    // row is touched.
    assert_eq!(
        f.status_body_of_as(
            &empty_pat,
            reqwest::Method::PUT,
            "/api/v1/notifications/inbox/read-all",
            json!({})
        )
        .await,
        reqwest::StatusCode::FORBIDDEN
    );
    for restricted in [&generic_read, &generic_write, &personal_read] {
        assert_eq!(
            f.status_body_of_as(
                restricted,
                reqwest::Method::PUT,
                "/api/v1/notifications/inbox/read-all",
                json!({})
            )
            .await,
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            f.status_body_of_as(
                restricted,
                reqwest::Method::PUT,
                &format!("/api/v1/notifications/inbox/{}/read", ids[0]),
                json!({ "read": true })
            )
            .await,
            reqwest::StatusCode::FORBIDDEN
        );
        assert_eq!(
            f.status_body_of_as(
                restricted,
                reqwest::Method::PUT,
                "/api/v1/notifications/read",
                json!({ "ids": [&ids[0]] })
            )
            .await,
            reqwest::StatusCode::FORBIDDEN
        );
    }
    let still_unread: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM inbox_notifications WHERE user_id = $1 AND read_at IS NULL",
    )
    .bind(f.user_id)
    .fetch_one(&f.pool)
    .await
    .expect("unread count");
    assert_eq!(still_unread, 30, "scope denials must not transition rows");

    // Mark-all is inbox-wide, not page-wide: it covers the 30 rows even
    // though this test only ever listed two pages of two.
    let body = f
        .json_of_as(
            &f.session_token,
            reqwest::Method::PUT,
            "/api/v1/notifications/inbox/read-all",
            Some(json!({})),
        )
        .await;
    assert_eq!(body["updated"], 30);
    let body = f
        .json_of_as(
            &f.session_token,
            reqwest::Method::PUT,
            "/api/v1/notifications/inbox/read-all",
            Some(json!({})),
        )
        .await;
    assert_eq!(body["updated"], 0, "mark-all is idempotent");
    let foreign_unread: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM inbox_notifications WHERE user_id = $1 AND read_at IS NULL",
    )
    .bind(f.other_id)
    .fetch_one(&f.pool)
    .await
    .expect("foreign unread count");
    assert_eq!(foreign_unread, 1, "mark-all never leaves the owner");

    // Per-row transitions in BOTH directions with the personal-write PAT.
    let row_path = format!("/api/v1/notifications/inbox/{}/read", ids[0]);
    let body = f
        .json_of_as(
            &personal_write,
            reqwest::Method::PUT,
            &row_path,
            Some(json!({ "read": false })),
        )
        .await;
    assert_eq!(body["updated"], 1, "unread transition after mark-all");
    assert_eq!(body["read"], false);
    let body = f
        .json_of_as(
            &personal_write,
            reqwest::Method::PUT,
            &row_path,
            Some(json!({ "read": false })),
        )
        .await;
    assert_eq!(
        body["updated"], 0,
        "re-sending the current state is a no-op"
    );
    let body = f
        .json_of_as(
            &personal_write,
            reqwest::Method::PUT,
            &row_path,
            Some(json!({ "read": true })),
        )
        .await;
    assert_eq!(body["updated"], 1);
    assert_eq!(body["read"], true);

    // Cross-user isolation and unknown ids both answer 404.
    let foreign_path = format!("/api/v1/notifications/inbox/{foreign}/read");
    assert_eq!(
        f.status_body_of_as(
            &personal_write,
            reqwest::Method::PUT,
            &foreign_path,
            json!({ "read": false })
        )
        .await,
        reqwest::StatusCode::NOT_FOUND
    );
    let unknown = Uuid::now_v7();
    let unknown_path = format!("/api/v1/notifications/inbox/{unknown}/read");
    assert_eq!(
        f.status_body_of_as(
            &personal_write,
            reqwest::Method::PUT,
            &unknown_path,
            json!({ "read": true })
        )
        .await,
        reqwest::StatusCode::NOT_FOUND
    );
    let foreign_unread: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM inbox_notifications WHERE user_id = $1 AND read_at IS NULL",
    )
    .bind(f.other_id)
    .fetch_one(&f.pool)
    .await
    .expect("foreign unread count after per-row attempts");
    assert_eq!(
        foreign_unread, 1,
        "per-row attempts must not touch foreign rows"
    );
    f.finish().await;
}

/// Deployment notification administration (pause toggle, template-method
/// routing, test delivery) refuses restricted owner PATs: empty, read-only,
/// and generically-updating credentials are all denied, the narrow
/// `deployment:update` credential passes, and resource-allow-listed
/// credentials fail closed on the ID-less site pseudo-resource. Full
/// sessions retain the deployment-owner path.
#[tokio::test]
async fn notification_admin_rejects_restricted_owner_pats() {
    let Some(f) = Fixture::start("notify-admin-owner-pats").await else {
        return;
    };
    let admin_id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE username = 'admin'")
        .fetch_one(&f.pool)
        .await
        .expect("admin row");
    let template_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM notification_templates WHERE name = 'workspace-created'",
    )
    .fetch_one(&f.pool)
    .await
    .expect("template id");
    let method_path = format!("/api/v1/notifications/templates/{template_id}/method");

    let owner_empty = f.pat(admin_id, &[], &[]).await;
    let owner_read = f.pat(admin_id, &["read"], &[]).await;
    let owner_update = f.pat(admin_id, &["update"], &[]).await;
    let owner_deploy = f.pat(admin_id, &["deployment:update"], &[]).await;
    let owner_deploy_allowlisted = f
        .pat(admin_id, &["deployment:update"], &[Uuid::now_v7()])
        .await;
    let member_read = f.pat(f.user_id, &["read"], &[]).await;

    for restricted in [&owner_empty, &owner_read, &owner_update, &member_read] {
        assert_eq!(
            f.status_body_of_as(
                restricted,
                reqwest::Method::PUT,
                "/api/v1/notifications/settings",
                json!({ "notifier_paused": true })
            )
            .await,
            reqwest::StatusCode::FORBIDDEN,
            "restricted credential must not toggle the pause"
        );
        assert_eq!(
            f.status_body_of_as(
                restricted,
                reqwest::Method::PUT,
                &method_path,
                json!({ "method": "inbox" })
            )
            .await,
            reqwest::StatusCode::FORBIDDEN,
            "restricted credential must not change event routing"
        );
        assert_eq!(
            f.status_body_of_as(
                restricted,
                reqwest::Method::POST,
                "/api/v1/notifications/test",
                json!({})
            )
            .await,
            reqwest::StatusCode::FORBIDDEN,
            "restricted credential must not enqueue deployment test deliveries"
        );
    }

    // Resource-allow-listed credentials fail closed on the ID-less site
    // pseudo-resource even when the credential names the narrow verb.
    assert_eq!(
        f.status_body_of_as(
            &owner_deploy_allowlisted,
            reqwest::Method::PUT,
            "/api/v1/notifications/settings",
            json!({ "notifier_paused": true })
        )
        .await,
        reqwest::StatusCode::FORBIDDEN
    );

    // The narrow deployment-write credential and a full session pass.
    let body = f
        .json_of_as(
            &owner_deploy,
            reqwest::Method::PUT,
            "/api/v1/notifications/settings",
            Some(json!({ "notifier_paused": true })),
        )
        .await;
    assert_eq!(body["notifier_paused"], true);
    let persisted: String =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'notifier_paused'")
            .fetch_one(&f.pool)
            .await
            .expect("persisted pause");
    assert_eq!(persisted, "true");
    let status = f
        .status_of_as(
            &owner_deploy,
            reqwest::Method::POST,
            "/api/v1/notifications/test",
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::NO_CONTENT);
    let status = f
        .status_body_of_as(
            &f.admin_session_token,
            reqwest::Method::PUT,
            &method_path,
            json!({ "method": "inbox" }),
        )
        .await;
    assert!(
        status == reqwest::StatusCode::OK || status == reqwest::StatusCode::NOT_MODIFIED,
        "session routing update should succeed: {status}"
    );
    f.json_of_as(
        &f.admin_session_token,
        reqwest::Method::PUT,
        "/api/v1/notifications/settings",
        Some(json!({ "notifier_paused": false })),
    )
    .await;
    f.finish().await;
}

/// Self-service preference/custom surfaces gate on the narrow personal
/// literals: `read_personal` reads its own preferences, `update_personal`
/// writes them and enqueues self-addressed notifications, and empty,
/// generic-scope (`read`/`update`), and cross-direction personal PATs all
/// fail closed. A personal-write PAT still cannot touch another user's
/// preferences (foreign path keeps the generic gate + ordinary RBAC).
#[tokio::test]
async fn personal_preferences_and_custom_delivery_gate_on_write_scope() {
    let Some(f) = Fixture::start("notify-preference-scopes").await else {
        return;
    };
    let path = "/api/v1/users/me/notifications/preferences";
    let empty_pat = f.pat(f.user_id, &[], &[]).await;
    let generic_read = f.pat(f.user_id, &["read"], &[]).await;
    let generic_write = f.pat(f.user_id, &["update"], &[]).await;
    let personal_read = f.pat(f.user_id, &["read_personal"], &[]).await;
    let personal_write = f.pat(f.user_id, &["update_personal"], &[]).await;

    // Self reads: empty and generic `read` fail closed; `read_personal`
    // passes the gate and the engine's owner-scoped personal floor.
    assert_eq!(
        f.status_of_as(&empty_pat, reqwest::Method::GET, path).await,
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.status_of_as(&generic_read, reqwest::Method::GET, path)
            .await,
        reqwest::StatusCode::FORBIDDEN,
        "generic read must not reach personal preferences"
    );
    assert_eq!(
        f.status_of_as(&personal_read, reqwest::Method::GET, path)
            .await,
        reqwest::StatusCode::OK
    );

    // Self writes: empty, both generic names, and the personal read name
    // are all refused; `update_personal` retains the owner path.
    assert_eq!(
        f.status_body_of_as(&empty_pat, reqwest::Method::PUT, path, json!({}))
            .await,
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.status_body_of_as(&generic_read, reqwest::Method::PUT, path, json!({}))
            .await,
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.status_body_of_as(&generic_write, reqwest::Method::PUT, path, json!({}))
            .await,
        reqwest::StatusCode::FORBIDDEN,
        "generic update must not reach personal preferences"
    );
    assert_eq!(
        f.status_body_of_as(&personal_read, reqwest::Method::PUT, path, json!({}))
            .await,
        reqwest::StatusCode::FORBIDDEN
    );
    let body = f
        .json_of_as(
            &personal_write,
            reqwest::Method::PUT,
            path,
            Some(json!({ "disabled": {} })),
        )
        .await;
    assert!(body.is_array(), "personal-write PAT retains owner updates");

    // A personal-write PAT still cannot touch ANOTHER user's preferences:
    // the foreign path keeps the generic gate and ordinary-verb RBAC.
    let foreign_path = format!("/api/v1/users/{}/notifications/preferences", f.other_id);
    assert_eq!(
        f.status_body_of_as(
            &personal_write,
            reqwest::Method::PUT,
            &foreign_path,
            json!({})
        )
        .await,
        reqwest::StatusCode::FORBIDDEN
    );

    let custom = json!({ "content": { "title": "Scope probe", "message": "personal write" } });
    for restricted in [&generic_read, &generic_write, &personal_read] {
        assert_eq!(
            f.status_body_of_as(
                restricted,
                reqwest::Method::POST,
                "/api/v1/notifications/custom",
                custom.clone()
            )
            .await,
            reqwest::StatusCode::FORBIDDEN
        );
    }
    let status = reqwest::Client::new()
        .post(f.url("/api/v1/notifications/custom"))
        .bearer_auth(&personal_write)
        .json(&custom)
        .send()
        .await
        .expect("custom enqueue")
        .status();
    assert_eq!(status, reqwest::StatusCode::NO_CONTENT);
    f.finish().await;
}

/// Template-deprecation fan-out at the service seam (the PATCH hook in
/// `templates::lifecycle` invokes exactly this function when a PATCH newly
/// applies a non-empty `deprecated_reason`): one inbox row per DISTINCT live
/// workspace owner (an owner's second workspace dedupes; soft-deleted and
/// prebuild workspaces never notify), preference gates run per owner, the
/// once-per-UTC-day ledger makes repeat calls idempotent, and the reason
/// text itself is never rendered into the copy.
#[tokio::test]
async fn template_deprecation_fanout_dedupes_and_respects_preferences() {
    let Some(f) = Fixture::start("notify-deprecation").await else {
        return;
    };
    let third_id = Uuid::now_v7();
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, 'third', 'third@example.com', 'active')")
        .bind(third_id)
        .execute(&f.pool)
        .await
        .expect("seed third user");
    let seed_workspace = |name: &'static str, owner: Uuid, deleted: bool, prebuild: bool| {
        let pool = f.pool.clone();
        let organization_id = f.organization_id;
        let template_id = f.template_id;
        async move {
            sqlx::query(
                "INSERT INTO workspaces
                     (id, organization_id, owner_id, name, template_id, deleted_at, is_prebuild)
                 VALUES ($1, $2, $3, $4, $5, CASE WHEN $6 THEN now() ELSE NULL END, $7)",
            )
            .bind(Uuid::now_v7())
            .bind(organization_id)
            .bind(owner)
            .bind(name)
            .bind(template_id)
            .bind(deleted)
            .bind(prebuild)
            .execute(pool)
            .await
            .expect("seed workspace");
        }
    };
    // Ada: two live workspaces (dedupe to one row). Other: one live
    // workspace but opted out. Third: only excluded workspaces.
    seed_workspace("dep-a", f.user_id, false, false).await;
    seed_workspace("dep-b", f.user_id, false, false).await;
    seed_workspace("dep-c", f.other_id, false, false).await;
    seed_workspace("dep-gone", third_id, true, false).await;
    seed_workspace("dep-pre", third_id, false, true).await;
    // Opt Other out before the first fan-out so the gate is observable.
    sqlx::query(
        "INSERT INTO notification_preferences (user_id, template_id, level, disabled)
         SELECT $1, id, 'all', true FROM notification_templates WHERE name = 'template-deprecated'",
    )
    .bind(f.other_id)
    .execute(&f.pool)
    .await
    .expect("opt other out");

    let delivered = notify::record_template_deprecated(&f.pool, f.template_id, "old-tpl").await;
    assert_eq!(delivered, 1, "only opted-in live owners are notified");
    let count = |user: Uuid| {
        let pool = f.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM inbox_notifications
                 WHERE user_id = $1 AND template_name = 'template-deprecated'",
            )
            .bind(user)
            .fetch_one(&pool)
            .await
            .expect("count")
        }
    };
    assert_eq!(
        count(f.user_id).await,
        1,
        "one row per owner, not per workspace"
    );
    assert_eq!(
        count(f.other_id).await,
        0,
        "the preference gate suppresses delivery"
    );
    assert_eq!(
        count(third_id).await,
        0,
        "deleted and prebuild workspaces never notify"
    );
    let content: String = sqlx::query_scalar(
        "SELECT content FROM inbox_notifications
         WHERE user_id = $1 AND template_name = 'template-deprecated'",
    )
    .bind(f.user_id)
    .fetch_one(&f.pool)
    .await
    .expect("inbox content");
    assert!(
        content.contains("old-tpl") && !content.contains("replaced"),
        "the copy names the template, never the (possibly sensitive) reason"
    );

    // Same-day repeat: the once-per-day ledger dedupes every owner.
    assert_eq!(
        notify::record_template_deprecated(&f.pool, f.template_id, "old-tpl").await,
        0
    );
    assert_eq!(count(f.user_id).await, 1);

    // Other opts back in after the first wave: the next call notifies only
    // the owners without today's row.
    sqlx::query("DELETE FROM notification_preferences WHERE user_id = $1")
        .bind(f.other_id)
        .execute(&f.pool)
        .await
        .expect("opt other back in");
    assert_eq!(
        notify::record_template_deprecated(&f.pool, f.template_id, "old-tpl").await,
        1
    );
    assert_eq!(
        count(f.other_id).await,
        1,
        "the gated owner is not left stale"
    );
    assert_eq!(
        count(f.user_id).await,
        1,
        "the delivered owner is not repeated"
    );
    f.finish().await;
}

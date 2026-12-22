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
use libredev_proto::provisioner::v1 as pb;
use libredev_server::agents::{EphemeralKeyRing, RingEntry};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::builds::{BuildProjector, PepperedAgentTokenHasher};
use libredev_server::notify::{self, NotifyEvent};
use libredev_server::{AppState, backfill, workspaces};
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
    server: tokio::task::JoinHandle<()>,
    #[allow(dead_code)]
    user_id: Uuid,
    #[allow(dead_code)]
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

        let user_id = auth_user.id;
        let organization_id = Uuid::now_v7();
        let template_id = Uuid::now_v7();
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, 'ada', 'ada@example.com', 'active')")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("seed user");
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
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
                    .merge(backfill::backfill_router())
                    .merge(notify::routes())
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
            session_token: issued.token,
            server,
            user_id,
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

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    async fn json_of(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let mut request = reqwest::Client::new()
            .request(method.clone(), self.url(path))
            .bearer_auth(&self.session_token);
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
        reqwest::Client::new()
            .request(method.clone(), self.url(path))
            .bearer_auth(&self.session_token)
            .send()
            .await
            .unwrap_or_else(|_| panic!("{method} {path}"))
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

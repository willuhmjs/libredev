//! Real-PostgreSQL integration tests for the template control surface:
//! import/dry-run log follow and resume, cooperative cancellation, dry-run
//! creation gates, and action-specific RBAC across users and organizations.
//!
//! The sensitive-dry-run test is the disclosure regression guard: dry-run
//! payloads must carry the schema-driven `sensitive` flags (rich JSON
//! Schemas plus the import job's classic variable schema and flagged
//! explicit values) because the provisioner daemon redacts exactly the
//! flagged values from streamed logs and resolved echoes. The public job
//! views must never echo a canary back.
//!
//! Run with: `cargo test -p libredev-server --test templates_control_pg`

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_server::AppState;
use libredev_server::authn::AuthService;
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, InMemoryAuthStore, NewToken, Role, TokenKind, UserStatus,
    resource_scope_entry,
};
use libredev_server::authn::tokens::{self, TokenHasher};
use libredev_server::authorization::invalidate_role_cache;
use libredev_server::templates::templates_routes;
use prost::Message;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const CLASSIC_CANARY: &str = "classic-canary-do-not-leak";
const RICH_CANARY: &str = "rich-canary-do-not-leak";

/// Encode the big-endian length-delimited prost sequence the daemon store
/// uses for schema and resolved-value columns.
fn stored_messages<T: Message>(messages: &[T]) -> Vec<u8> {
    let mut encoded = Vec::new();
    for message in messages {
        let bytes = message.encode_to_vec();
        encoded.extend_from_slice(
            &u32::try_from(bytes.len())
                .expect("message length")
                .to_be_bytes(),
        );
        encoded.extend_from_slice(&bytes);
    }
    encoded
}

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
    auth: AuthService,
    creator_id: Uuid,
    peer_id: Uuid,
    org_a: Uuid,
    template_id: Uuid,
    /// Succeeded import with classic schema (sensitive `token`), explicit
    /// values, redacted resolved echoes, and rich parameters.
    version_ready: Uuid,
    /// Import still pending.
    version_pending: Uuid,
    /// Import failed.
    version_failed: Uuid,
    /// Succeeded but archived.
    version_archived: Uuid,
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
                    name: "control-bare".to_owned(),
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

        let template_id: Uuid = sqlx::query_scalar(
            "INSERT INTO templates (organization_id, name, display_name, description, icon, \
             provisioner, created_by) \
             VALUES ($1, 'docker', 'Docker', '', '', 'terraform'::provisioner_type, $2) \
             RETURNING id",
        )
        .bind(org_a)
        .bind(creator.id)
        .fetch_one(&pool)
        .await
        .expect("seed template");

        // The ready version: a succeeded import whose payload carries the
        // sensitive classic canary, whose schema marks `token` sensitive,
        // and whose resolved echo is daemon-redacted (blank + flagged).
        let payload = pb::TemplateImportJob {
            metadata: None,
            user_variable_values: vec![
                pb::VariableValue {
                    name: "image".to_owned(),
                    value: "alpine".to_owned(),
                    sensitive: false,
                },
                pb::VariableValue {
                    name: "token".to_owned(),
                    value: CLASSIC_CANARY.to_owned(),
                    sensitive: true,
                },
            ],
        }
        .encode_to_vec();
        let schema = stored_messages(&[
            pb::TemplateVariable {
                name: "image".to_owned(),
                r#type: "string".to_owned(),
                default_value: "alpine".to_owned(),
                ..Default::default()
            },
            pb::TemplateVariable {
                name: "token".to_owned(),
                r#type: "string".to_owned(),
                required: true,
                sensitive: true,
                ..Default::default()
            },
        ]);
        let resolved = stored_messages(&[
            pb::VariableValue {
                name: "image".to_owned(),
                value: "alpine".to_owned(),
                sensitive: false,
            },
            pb::VariableValue {
                name: "token".to_owned(),
                value: String::new(),
                sensitive: true,
            },
        ]);
        let version_ready =
            Self::seed_version(&pool, org_a, creator.id, template_id, "v1", true).await;
        sqlx::query(
            "UPDATE provisioner_jobs SET payload = $2, template_variables = $3, \
             resolved_values = $4, resolved_values_set = TRUE, template_source_archive = $5 \
             WHERE id = (SELECT import_job_id FROM template_versions WHERE id = $1)",
        )
        .bind(version_ready)
        .bind(&payload)
        .bind(&schema)
        .bind(&resolved)
        .bind(b"seeded-source-archive")
        .execute(&pool)
        .await
        .expect("seed ready import content");
        sqlx::query(
            "INSERT INTO template_version_parameters (template_version_id, name, schema, display_order) \
             VALUES ($1, 'region', '{\"type\": \"string\", \"default\": \"us-east\"}', 0), \
                    ($1, 'api_key', '{\"type\": \"string\", \"x-libredev\": {\"sensitive\": true}}', 1)",
        )
        .bind(version_ready)
        .execute(&pool)
        .await
        .expect("seed rich parameters");

        let version_pending =
            Self::seed_version(&pool, org_a, creator.id, template_id, "pending", false).await;
        let version_failed =
            Self::seed_version(&pool, org_a, creator.id, template_id, "failed", true).await;
        sqlx::query(
            "UPDATE provisioner_jobs SET error = 'boom' \
             WHERE id = (SELECT import_job_id FROM template_versions WHERE id = $1)",
        )
        .bind(version_failed)
        .execute(&pool)
        .await
        .expect("fail import");
        let version_archived =
            Self::seed_version(&pool, org_a, creator.id, template_id, "archived", true).await;
        sqlx::query("UPDATE template_versions SET archived = TRUE WHERE id = $1")
            .bind(version_archived)
            .execute(&pool)
            .await
            .expect("archive version");

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                templates_routes().layer(AddExtensionLayer::new(service.clone())),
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
            auth: service,
            creator_id: creator.id,
            peer_id: peer.id,
            org_a,
            template_id,
            version_ready,
            version_pending,
            version_failed,
            version_archived,
        })
    }

    /// Import job (completed or pending) plus its version row; returns the
    /// version id. The `status` column derives from the timestamps, so
    /// `completed` toggles the seed between `succeeded` and `pending`.
    async fn seed_version(
        pool: &sqlx::PgPool,
        organization_id: Uuid,
        initiator_id: Uuid,
        template_id: Uuid,
        name: &str,
        completed: bool,
    ) -> Uuid {
        let job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO provisioner_jobs (organization_id, initiator_id, initiator_kind, \
             initiator_name, job_type, provisioner, tags, input, completed_at) \
             VALUES ($1, $2, 'human', 'ada', 'template_version_import', \
                     'terraform'::provisioner_type, '{}'::jsonb, '{}'::jsonb, \
                     CASE WHEN $3 THEN now() END) \
             RETURNING id",
        )
        .bind(organization_id)
        .bind(initiator_id)
        .bind(completed)
        .fetch_one(pool)
        .await
        .expect("seed import job");
        sqlx::query_scalar(
            "INSERT INTO template_versions (template_id, organization_id, name, message, \
             readme, created_by, import_job_id) \
             VALUES ($1, $2, $3, '', '', $4, $5) RETURNING id",
        )
        .bind(template_id)
        .bind(organization_id)
        .bind(name)
        .bind(initiator_id)
        .bind(job_id)
        .fetch_one(pool)
        .await
        .expect("seed version")
    }

    async fn mint_pat(
        &self,
        user_id: Uuid,
        scopes: Vec<String>,
        auth_method: AuthMethod,
        amr: Amr,
    ) -> String {
        let (id, secret, raw) = tokens::mint("pat").expect("mint pat");
        self.auth
            .store()
            .create_token(
                &id,
                NewToken {
                    user_id,
                    kind: TokenKind::Pat,
                    hashed_secret: self
                        .auth
                        .tokens()
                        .hash_secret(&secret)
                        .expect("hash pat secret"),
                    scopes,
                    name: format!("control-pat-{id}"),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method,
                    amr,
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("store pat");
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
        self.auth
            .store()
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

    /// A second ready template/version with the same import projection and
    /// parameter schema as the primary ready version.
    async fn seed_ready_template(&self, name: &str) -> (Uuid, Uuid) {
        let template_id: Uuid = sqlx::query_scalar(
            "INSERT INTO templates (organization_id, name, provisioner, created_by) \
             VALUES ($1, $2, 'terraform'::provisioner_type, $3) RETURNING id",
        )
        .bind(self.org_a)
        .bind(name)
        .bind(self.creator_id)
        .fetch_one(&self.pool)
        .await
        .expect("seed second template");
        let version_id = Self::seed_version(
            &self.pool,
            self.org_a,
            self.creator_id,
            template_id,
            "v1",
            true,
        )
        .await;
        sqlx::query(
            "UPDATE provisioner_jobs AS dst
             SET payload = src.payload, template_variables = src.template_variables,
                 resolved_values = src.resolved_values,
                 resolved_values_set = src.resolved_values_set,
                 template_source_archive = src.template_source_archive, tags = src.tags
             FROM provisioner_jobs AS src
             WHERE src.id = (SELECT import_job_id FROM template_versions WHERE id = $1)
               AND dst.id = (SELECT import_job_id FROM template_versions WHERE id = $2)",
        )
        .bind(self.version_ready)
        .bind(version_id)
        .execute(&self.pool)
        .await
        .expect("copy ready import projection");
        sqlx::query(
            "INSERT INTO template_version_parameters \
             (template_version_id, name, schema, display_order) \
             SELECT $2, name, schema, display_order \
             FROM template_version_parameters WHERE template_version_id = $1",
        )
        .bind(self.version_ready)
        .bind(version_id)
        .execute(&self.pool)
        .await
        .expect("copy ready parameters");
        (template_id, version_id)
    }

    async fn create_dry_run(&self, token: &str, version: Uuid, name: &str) -> Uuid {
        let (status, body) = self
            .send(
                token,
                "POST",
                &format!("/api/v1/versions/{version}/dry-run"),
                Some(json!({ "workspace_name": name })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        Uuid::parse_str(body["id"].as_str().expect("dry-run id")).expect("dry-run uuid")
    }

    async fn complete_dry_run(&self, job_id: Uuid) {
        let terminal = pb::CompletedJob {
            job_id: job_id.to_string(),
            r#type: Some(pb::completed_job::Type::TemplateDryRun(
                pb::CompletedTemplateDryRun::default(),
            )),
            ..Default::default()
        }
        .encode_to_vec();
        sqlx::query(
            "UPDATE provisioner_jobs SET terminal_payload = $2, started_at = now(), \
             completed_at = now() WHERE id = $1",
        )
        .bind(job_id)
        .bind(terminal)
        .execute(&self.pool)
        .await
        .expect("complete dry run");
    }

    /// Attach an org-level role with one allow grant per action to `user`.
    async fn grant(&self, user_id: Uuid, actions: &[&str]) {
        self.grant_resource(user_id, "template", actions).await;
    }

    async fn grant_resource(&self, user_id: Uuid, resource_type: &str, actions: &[&str]) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(self.org_a)
            .bind(format!("control-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("role");
        for action in actions {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
                 VALUES ($1, 'org', 'allow', $2, $3)",
            )
            .bind(role_id)
            .bind(resource_type)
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

    async fn import_job_id(&self, version_id: Uuid) -> Uuid {
        sqlx::query_scalar("SELECT import_job_id FROM template_versions WHERE id = $1")
            .bind(version_id)
            .fetch_one(&self.pool)
            .await
            .expect("import job id")
    }

    async fn job_row(&self, job_id: Uuid) -> sqlx::postgres::PgRow {
        sqlx::query(
            "SELECT payload, input, job_type::text AS job_type, status::text AS status, \
                    template_source_archive, canceled_at, completed_at, initiator_id \
             FROM provisioner_jobs WHERE id = $1",
        )
        .bind(job_id)
        .fetch_one(&self.pool)
        .await
        .expect("job row")
    }

    async fn seed_log(&self, job_id: Uuid, output: &str) {
        sqlx::query("INSERT INTO provisioner_job_logs (job_id, output) VALUES ($1, $2)")
            .bind(job_id)
            .bind(output)
            .execute(&self.pool)
            .await
            .expect("seed log line");
    }

    async fn finish(self) {
        let Self {
            pg, fresh, pool, ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
        drop(pg);
    }

    async fn send_with(
        &self,
        token: &str,
        method: &str,
        path: &str,
        body: Option<Value>,
        extra_headers: &[(&str, String)],
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("x-request-id", "control-it")
            .header("authorization", format!("Bearer {token}"));
        for (name, value) in extra_headers {
            builder = builder.header(*name, value);
        }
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
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        (status, value)
    }

    async fn send(
        &self,
        token: &str,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.send_with(token, method, path, body, &[]).await
    }
}

#[tokio::test]
async fn import_logs_are_org_scoped_pages_and_sse_with_resume() {
    let Some(f) = Fixture::start("control_import_logs").await else {
        return;
    };
    let job_id = f.import_job_id(f.version_ready).await;
    f.seed_log(job_id, "Planning: first line").await;
    f.seed_log(job_id, "Planning: second line").await;
    let logs_path = format!("/api/v1/versions/{}/logs", f.version_ready);

    // Existence-hiding before any grant; cross-organization stays invisible.
    let (status, _) = f.send(&f.peer, "GET", &logs_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f.send(&f.outsider, "GET", &logs_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The creator's owner floor reads a JSON page (follow=false).
    let (status, body) = f
        .send(
            &f.creator,
            "GET",
            &format!("{logs_path}?follow=false"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let lines = body.as_array().expect("log page");
    assert_eq!(lines.len(), 2);
    let first_id = lines[0]["id"].as_i64().expect("id");
    assert_eq!(lines[1]["output"], "Planning: second line");

    // Explicit and Last-Event-ID resume cursors both return only newer rows.
    let (status, body) = f
        .send(
            &f.creator,
            "GET",
            &format!("{logs_path}?follow=false&after={first_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.as_array().expect("page").len(), 1);
    let (status, body) = f
        .send_with(
            &f.creator,
            "GET",
            &format!("{logs_path}?follow=false"),
            None,
            &[("last-event-id", first_id.to_string())],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let resumed = body.as_array().expect("page");
    assert_eq!(resumed.len(), 1);
    assert_eq!(resumed[0]["output"], "Planning: second line");

    // Default follow streams SSE and terminates on the succeeded job. The
    // import job is terminal, so the stream drains and closes promptly.
    let (status, body) = f.send(&f.creator, "GET", &logs_path, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let stream = body.as_str().unwrap_or_default();
    assert!(stream.contains("Planning: first line"), "{stream}");
    assert!(stream.contains("terminal"), "{stream}");

    // A template read grant opens the same surface to the org peer; the
    // scope-less PAT is refused before any data access.
    f.grant(f.peer_id, &["read"]).await;
    let (status, body) = f
        .send(&f.peer, "GET", &format!("{logs_path}?follow=false"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = f
        .send(
            &f.bare_pat,
            "GET",
            &format!("{logs_path}?follow=false"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    f.finish().await;
}

#[tokio::test]
async fn cancel_import_requires_update_and_terminates_pending_jobs() {
    let Some(f) = Fixture::start("control_cancel_import").await else {
        return;
    };
    let cancel_path = format!("/api/v1/versions/{}/cancel", f.version_pending);

    // RBAC first, cross-user and cross-org.
    let (status, _) = f.send(&f.peer, "POST", &cancel_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    f.grant(f.peer_id, &["read"]).await;
    let (status, _) = f.send(&f.peer, "POST", &cancel_path, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = f.send(&f.outsider, "POST", &cancel_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f.send(&f.bare_pat, "POST", &cancel_path, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The creator cancels the unclaimed job; the store terminates it in
    // place (canceled_at + completed_at), so the derived status is
    // `canceled` and a second attempt is a 409 through the shared guard.
    let (status, _) = f.send(&f.creator, "POST", &cancel_path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let job_id = f.import_job_id(f.version_pending).await;
    let row = f.job_row(job_id).await;
    assert!(
        row.try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("canceled_at")
            .expect("canceled_at")
            .is_some()
    );
    assert_eq!(
        row.try_get::<String, _>("status").expect("status"),
        "canceled"
    );
    let (status, body) = f.send(&f.creator, "POST", &cancel_path, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // The PATCH alias refuses the already-canceled job the same way, and a
    // succeeded import cannot be canceled either.
    let (status, _) = f.send(&f.creator, "PATCH", &cancel_path, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = f
        .send(
            &f.creator,
            "POST",
            &format!("/api/v1/versions/{}/cancel", f.version_ready),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // A peer holding the update grant may cancel a remaining pending job.
    let spare = Fixture::seed_version(
        &f.pool,
        f.org_a,
        f.creator_id,
        f.template_id,
        "spare-pending",
        false,
    )
    .await;
    f.grant(f.peer_id, &["update"]).await;
    let (status, _) = f
        .send(
            &f.peer,
            "POST",
            &format!("/api/v1/versions/{spare}/cancel"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    f.finish().await;
}

#[tokio::test]
async fn dry_run_creation_gates_are_honest() {
    let Some(f) = Fixture::start("control_dry_run_gates").await else {
        return;
    };
    let path = |version: Uuid| format!("/api/v1/versions/{version}/dry-run");
    let request = json!({ "workspace_name": "preview" });

    // Scope gate before anything else.
    let (status, _) = f
        .send(
            &f.bare_pat,
            "POST",
            &path(f.version_ready),
            Some(request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Cross-organization callers cannot see the version at all.
    let (status, _) = f
        .send(
            &f.outsider,
            "POST",
            &path(f.version_ready),
            Some(request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Version-state gates answer 409 with actionable messages.
    let (status, resp) = f
        .send(
            &f.creator,
            "POST",
            &path(f.version_pending),
            Some(request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{resp}");
    let (status, resp) = f
        .send(
            &f.creator,
            "POST",
            &path(f.version_failed),
            Some(request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{resp}");
    let (status, resp) = f
        .send(
            &f.creator,
            "POST",
            &path(f.version_archived),
            Some(request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{resp}");
    assert!(
        resp["message"]
            .as_str()
            .is_some_and(|message| message.contains("archived")),
        "{resp}"
    );

    // Request validation is strict: names, unknown fields, unknown rich
    // parameter names, and duplicate overrides all reject before insertion.
    let (status, _) = f
        .send(
            &f.creator,
            "POST",
            &path(f.version_ready),
            Some(json!({ "workspace_name": "Nope!" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .send(
            &f.creator,
            "POST",
            &path(f.version_ready),
            Some(json!({ "workspace_name": "preview", "nope": true })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = f
        .send(
            &f.creator,
            "POST",
            &path(f.version_ready),
            Some(json!({ "workspace_name": "preview",
                        "rich_parameter_values": [{"name": "ghost", "value": "x"}] })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _) = f
        .send(
            &f.creator,
            "POST",
            &path(f.version_ready),
            Some(json!({ "workspace_name": "preview",
                        "rich_parameter_values": [
                            {"name": "region", "value": "a"},
                            {"name": "region", "value": "b"}
                        ] })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .send(
            &f.creator,
            "POST",
            &path(f.version_ready),
            Some(json!({ "workspace_name": "preview", "variable_values": {"ghost": "x"} })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A same-organization member may plan a preview of a readable version.
    let (status, job) = f
        .send(&f.peer, "POST", &path(f.version_ready), Some(request))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{job}");
    assert_eq!(job["status"], "pending");
    assert_eq!(job["template_version_id"], f.version_ready.to_string());
    f.finish().await;
}

#[tokio::test]
async fn sensitive_dry_run_flags_payload_and_never_echoes_canaries() {
    let Some(f) = Fixture::start("control_dry_run_canary").await else {
        return;
    };
    let path = format!("/api/v1/versions/{}/dry-run", f.version_ready);
    let (status, job) = f
        .send(
            &f.creator,
            "POST",
            &path,
            Some(json!({
                "workspace_name": "preview",
                "rich_parameter_values": [
                    { "name": "region", "value": "eu-west" },
                    { "name": "api_key", "value": RICH_CANARY }
                ],
                "variable_values": { "image": "debian" }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{job}");
    let job_id = Uuid::parse_str(job["id"].as_str().expect("id")).expect("job id");

    // No API-visible surface of the created job may contain a canary.
    let text = job.to_string();
    assert!(
        !text.contains(RICH_CANARY) && !text.contains(CLASSIC_CANARY),
        "{text}"
    );

    // The stored protobuf payload carries the schema-driven sensitivity
    // flags: `api_key` is sensitive through its x-libredev schema, and the
    // omitted classic `token` resolves to the stored explicit value with
    // its sensitive flag intact. Those flags are what make the daemon
    // redact the values from streamed logs and resolved echoes.
    let row = f.job_row(job_id).await;
    let payload: Vec<u8> = row.try_get("payload").expect("payload");
    let dry = pb::TemplateDryRunJob::decode(payload.as_slice()).expect("decode dry run");
    let rich: Vec<&pb::VariableValue> = dry
        .rich_parameter_values
        .iter()
        .filter(|value| value.name == "api_key")
        .collect();
    assert_eq!(rich.len(), 1);
    assert_eq!(rich[0].value, RICH_CANARY);
    assert!(rich[0].sensitive, "rich schema marks api_key sensitive");
    let region = dry
        .rich_parameter_values
        .iter()
        .find(|value| value.name == "region")
        .expect("region");
    assert_eq!(region.value, "eu-west");
    assert!(!region.sensitive);
    let token = dry
        .variable_values
        .iter()
        .find(|value| value.name == "token")
        .expect("omitted sensitive classic value resolves to the stored value");
    assert_eq!(token.value, CLASSIC_CANARY);
    assert!(
        token.sensitive,
        "classic schema and stored flag mark token sensitive"
    );
    let image = dry
        .variable_values
        .iter()
        .find(|value| value.name == "image")
        .expect("image");
    assert_eq!(image.value, "debian");
    assert!(!image.sensitive);

    // The job is workspace-planning context only: the human-readable input
    // envelope and the source archive reference stay canary-free, and the
    // version, not a workspace, owns the plan.
    let input: Value = row.try_get("input").expect("input");
    let input_text = input.to_string();
    assert!(!input_text.contains(RICH_CANARY) && !input_text.contains(CLASSIC_CANARY));
    let job_type: String = row.try_get("job_type").expect("job type");
    assert_eq!(job_type, "template_version_dry_run");
    let archive: Vec<u8> = row.try_get("template_source_archive").expect("archive");
    assert_eq!(archive, b"seeded-source-archive");

    // Reads: the initiator sees the job; org peers and outsiders get 404
    // (existence hidden), including through the log routes.
    let job_path = format!("/api/v1/versions/{}/dry-run/{job_id}", f.version_ready);
    let (status, fetched) = f.send(&f.creator, "GET", &job_path, None).await;
    assert_eq!(status, StatusCode::OK, "{fetched}");
    assert!(!fetched.to_string().contains(RICH_CANARY));
    let (status, _) = f.send(&f.peer, "GET", &job_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f.send(&f.outsider, "GET", &job_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let logs_path = format!("{job_path}/logs");
    let (status, logs) = f
        .send(
            &f.creator,
            "GET",
            &format!("{logs_path}?follow=false"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{logs}");
    assert!(logs.as_array().expect("empty logs").is_empty());
    let (status, _) = f
        .send(&f.peer, "GET", &format!("{logs_path}?follow=false"), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Even seeded log lines reach only the initiator. Canceling first makes
    // the job terminal, so the default follow stream drains and closes with
    // the terminal event instead of polling forever.
    f.seed_log(job_id, "Planning: preview only").await;
    let (status, _) = f
        .send(
            &f.creator,
            "POST",
            &format!(
                "/api/v1/versions/{}/dry-run/{job_id}/cancel",
                f.version_ready
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = f.send(&f.creator, "GET", &logs_path, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let stream = body.as_str().unwrap_or_default();
    assert!(stream.contains("Planning: preview only"), "{stream}");
    assert!(stream.contains("terminal"), "{stream}");
    f.finish().await;
}

#[tokio::test]
async fn dry_run_cancellation_follows_the_workspace_lane() {
    let Some(f) = Fixture::start("control_cancel_dry_run").await else {
        return;
    };
    let create = format!("/api/v1/versions/{}/dry-run", f.version_ready);
    let (status, job) = f
        .send(
            &f.creator,
            "POST",
            &create,
            Some(json!({ "workspace_name": "preview" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{job}");
    let job_id = Uuid::parse_str(job["id"].as_str().expect("id")).expect("job id");
    let cancel = format!(
        "/api/v1/versions/{}/dry-run/{job_id}/cancel",
        f.version_ready
    );

    // Foreign members cannot even see the dry run to cancel it.
    let (status, _) = f.send(&f.peer, "POST", &cancel, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f.send(&f.outsider, "POST", &cancel, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f.send(&f.bare_pat, "POST", &cancel, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The initiator cancels their own unclaimed plan without holding any
    // template grant; the PATCH alias covers the browser affordance.
    let (status, body) = f.send(&f.creator, "POST", &cancel, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "canceled");
    assert!(body["canceled_at"].is_string());
    let (status, body) = f.send(&f.creator, "POST", &cancel, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // A template+workspace manager may cancel a foreign dry run; a
    // template-only manager cannot (the workspace lane is required too).
    let (status, other) = f
        .send(
            &f.peer,
            "POST",
            &create,
            Some(json!({ "workspace_name": "peer-preview" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{other}");
    let other_id = Uuid::parse_str(other["id"].as_str().expect("id")).expect("job id");
    let other_cancel = format!(
        "/api/v1/versions/{}/dry-run/{other_id}/cancel",
        f.version_ready
    );
    f.grant(f.peer_id, &["read", "update"]).await;
    // The template creator holds the template owner floor but no org
    // workspace grant, and is not the peer's workspace owner: template
    // update alone cannot reach the foreign dry run.
    let (status, _) = f.send(&f.creator, "POST", &other_cancel, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    f.grant_resource(f.creator_id, "workspace", &["read", "update"])
        .await;
    let (status, body) = f.send(&f.creator, "POST", &other_cancel, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "canceled");
    f.finish().await;
}

async fn seed_daemon(
    pool: &sqlx::PgPool,
    organization_id: Uuid,
    name: &str,
    kind: &str,
    tags: Value,
    status: &str,
    last_seen_at: Option<chrono::DateTime<chrono::Utc>>,
) {
    sqlx::query(
        "INSERT INTO provisioners \
         (organization_id, name, provisioners, tags, status, last_seen_at) \
         VALUES ($1, $2, ARRAY[CAST($3 AS provisioner_type)], $4, $5, $6)",
    )
    .bind(organization_id)
    .bind(name)
    .bind(kind)
    .bind(tags)
    .bind(status)
    .bind(last_seen_at)
    .execute(pool)
    .await
    .expect("seed daemon");
}

#[tokio::test]
async fn dry_run_diagnostics_match_tags_and_project_terminal_resources() {
    let Some(f) = Fixture::start("control_dry_run_diagnostics").await else {
        return;
    };
    let region_tags = json!({"scope": "organization", "owner": "", "region": "eu"});
    sqlx::query(
        "UPDATE provisioner_jobs SET tags = $2 \
         WHERE id = (SELECT import_job_id FROM template_versions WHERE id = $1)",
    )
    .bind(f.version_ready)
    .bind(region_tags.clone())
    .execute(&f.pool)
    .await
    .expect("tag import job");

    let create = format!("/api/v1/versions/{}/dry-run", f.version_ready);
    let (status, job) = f
        .send(
            &f.creator,
            "POST",
            &create,
            Some(json!({"workspace_name": "preview"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{job}");
    let job_id = Uuid::parse_str(job["id"].as_str().expect("job id")).expect("job uuid");
    assert_eq!(job["tags"]["region"], "eu");

    let now = chrono::Utc::now();
    seed_daemon(
        &f.pool,
        f.org_a,
        "fresh-match",
        "terraform",
        region_tags.clone(),
        "idle",
        Some(now),
    )
    .await;
    seed_daemon(
        &f.pool,
        f.org_a,
        "stale-match",
        "terraform",
        region_tags.clone(),
        "offline",
        Some(now - libredev_provisionerd::DEFAULT_STALE_INTERVAL * 2),
    )
    .await;
    seed_daemon(
        &f.pool,
        f.org_a,
        "wrong-region",
        "terraform",
        json!({"scope": "organization", "owner": "", "region": "us"}),
        "idle",
        Some(now),
    )
    .await;
    seed_daemon(
        &f.pool,
        f.org_a,
        "wrong-kind",
        "echo",
        region_tags.clone(),
        "idle",
        Some(now),
    )
    .await;
    seed_daemon(
        &f.pool,
        Uuid::now_v7(),
        "other-org",
        "terraform",
        region_tags.clone(),
        "idle",
        Some(now),
    )
    .await;
    seed_daemon(
        &f.pool,
        f.org_a,
        "wrong-owner",
        "terraform",
        json!({"scope": "user", "owner": f.peer_id.to_string(), "region": "eu"}),
        "idle",
        Some(now),
    )
    .await;

    let matched_path = format!(
        "/api/v1/versions/{}/dry-run/{job_id}/matched-provisioners",
        f.version_ready
    );
    let (status, matched) = f.send(&f.creator, "GET", &matched_path, None).await;
    assert_eq!(status, StatusCode::OK, "{matched}");
    assert_eq!(matched["count"], 2, "{matched}");
    assert_eq!(matched["available"], 1, "{matched}");
    assert!(matched["most_recently_seen"].is_string(), "{matched}");

    let resources_path = format!(
        "/api/v1/versions/{}/dry-run/{job_id}/resources",
        f.version_ready
    );
    let (status, pending) = f.send(&f.creator, "GET", &resources_path, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{pending}");
    let (status, _) = f.send(&f.peer, "GET", &resources_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f.send(&f.outsider, "GET", &matched_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f.send(&f.bare_pat, "GET", &matched_path, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let terminal = pb::CompletedJob {
        job_id: job_id.to_string(),
        r#type: Some(pb::completed_job::Type::TemplateDryRun(
            pb::CompletedTemplateDryRun {
                resources: vec![pb::Resource {
                    id: "libredev_instance.preview".to_owned(),
                    name: "preview".to_owned(),
                    r#type: "libredev_instance".to_owned(),
                    metadata: vec![pb::ResourceMetadata {
                        key: "password".to_owned(),
                        value: "do-not-leak".to_owned(),
                        sensitive: true,
                        ..Default::default()
                    }],
                    agents: vec![pb::Agent {
                        id: "agent-preview".to_owned(),
                        name: "main".to_owned(),
                        resource_id: "libredev_instance.preview".to_owned(),
                        env: std::collections::HashMap::from([(
                            "TOKEN".to_owned(),
                            "env-do-not-leak".to_owned(),
                        )]),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            },
        )),
    }
    .encode_to_vec();
    sqlx::query(
        "UPDATE provisioner_jobs SET terminal_payload = $2, started_at = now(), \
         completed_at = now() WHERE id = $1",
    )
    .bind(job_id)
    .bind(terminal)
    .execute(&f.pool)
    .await
    .expect("complete dry run");

    let (status, resources) = f.send(&f.creator, "GET", &resources_path, None).await;
    assert_eq!(status, StatusCode::OK, "{resources}");
    assert_eq!(resources[0]["name"], "preview");
    assert_eq!(resources[0]["transition"], "start");
    assert_eq!(resources[0]["metadata"][0]["value"], "[redacted]");
    assert_eq!(
        resources[0]["agents"][0]["environment_variables"]["TOKEN"],
        "***REDACTED***"
    );
    assert!(!resources.to_string().contains("do-not-leak"));

    let nested = format!(
        "/api/v1/templates/{}/versions/{}/dry-run/{job_id}/resources",
        f.template_id, f.version_ready
    );
    let (status, nested_resources) = f.send(&f.creator, "GET", &nested, None).await;
    assert_eq!(status, StatusCode::OK, "{nested_resources}");
    assert_eq!(nested_resources, resources);
    let nested_matched = format!(
        "/api/v1/templates/{}/versions/{}/dry-run/{job_id}/matched-provisioners",
        f.template_id, f.version_ready
    );
    let (status, _) = f.send(&f.creator, "GET", &nested_matched, None).await;
    assert_eq!(status, StatusCode::OK);

    f.finish().await;
}

#[tokio::test]
async fn pat_resource_scope_covers_import_logs_and_cancel() {
    let Some(f) = Fixture::start("control_import_pat_scope").await else {
        return;
    };
    let (other_template, other_ready) = f.seed_ready_template("other").await;
    let other_pending = Fixture::seed_version(
        &f.pool,
        f.org_a,
        f.creator_id,
        other_template,
        "pending",
        false,
    )
    .await;
    let allowed = f.template_id;
    let read_pat = f
        .mint_pat(
            f.creator_id,
            vec!["read".to_owned(), resource_scope_entry(allowed)],
            AuthMethod::Password,
            Amr::PWD,
        )
        .await;
    let logs_a = format!("/api/v1/versions/{}/logs?follow=false", f.version_ready);
    let logs_b = format!("/api/v1/versions/{other_ready}/logs?follow=false");
    let (status, body) = f.send(&read_pat, "GET", &logs_a, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = f.send(&read_pat, "GET", &logs_b, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let cancel_pat = f
        .mint_pat(
            f.creator_id,
            vec!["template:manage".to_owned(), resource_scope_entry(allowed)],
            AuthMethod::Password,
            Amr::PWD,
        )
        .await;
    let (status, _) = f
        .send(
            &cancel_pat,
            "POST",
            &format!("/api/v1/versions/{}/cancel", f.version_pending),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = f
        .send(
            &cancel_pat,
            "POST",
            &format!("/api/v1/versions/{other_pending}/cancel"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The same boundary applies to a non-creator with template read/update
    // grants rather than the creator owner floor.
    f.grant(f.peer_id, &["read", "update"]).await;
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
    let (status, body) = f.send(&peer_pat, "GET", &logs_a, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = f.send(&peer_pat, "GET", &logs_b, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Empty machine scopes fail at the coarse gate; a valid machine scope is
    // still intersected with the concrete template id.
    let service = f.create_service_account("control-service").await;
    f.grant(service, &["read", "update"]).await;
    let empty = f
        .mint_pat(service, vec![], AuthMethod::None, Amr::empty())
        .await;
    let (status, _) = f.send(&empty, "GET", &logs_a, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let service_read = f
        .mint_pat(
            service,
            vec!["read".to_owned(), resource_scope_entry(allowed)],
            AuthMethod::None,
            Amr::empty(),
        )
        .await;
    let (status, body) = f.send(&service_read, "GET", &logs_a, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = f.send(&service_read, "GET", &logs_b, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let service_pending = Fixture::seed_version(
        &f.pool,
        f.org_a,
        f.creator_id,
        f.template_id,
        "service-pending",
        false,
    )
    .await;
    let service_cancel = f
        .mint_pat(
            service,
            vec!["template:manage".to_owned(), resource_scope_entry(allowed)],
            AuthMethod::None,
            Amr::empty(),
        )
        .await;
    let (status, _) = f
        .send(
            &service_cancel,
            "POST",
            &format!("/api/v1/versions/{service_pending}/cancel"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = f
        .send(
            &service_cancel,
            "POST",
            &format!("/api/v1/versions/{other_pending}/cancel"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    f.finish().await;
}

#[tokio::test]
async fn pat_resource_scope_covers_dry_run_control_and_diagnostics() {
    let Some(f) = Fixture::start("control_dry_run_pat_scope").await else {
        return;
    };
    let (_other_template, other_version) = f.seed_ready_template("other").await;
    let job_a = f
        .create_dry_run(&f.creator, f.version_ready, "preview-a")
        .await;
    let job_b = f
        .create_dry_run(&f.creator, other_version, "preview-b")
        .await;
    f.complete_dry_run(job_a).await;

    // Creation is scoped to the concrete parent version because no job row
    // exists until the request commits.
    let create_pat = f
        .mint_pat(
            f.creator_id,
            vec![
                "workspace:create".to_owned(),
                resource_scope_entry(f.version_ready),
            ],
            AuthMethod::Password,
            Amr::PWD,
        )
        .await;
    let (status, body) = f
        .send(
            &create_pat,
            "POST",
            &format!("/api/v1/versions/{}/dry-run", f.version_ready),
            Some(json!({ "workspace_name": "scoped-create" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, _) = f
        .send(
            &create_pat,
            "POST",
            &format!("/api/v1/versions/{other_version}/dry-run"),
            Some(json!({ "workspace_name": "hidden-create" })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Existing dry runs use their job id. Complete A so the resources route
    // has a successful terminal projection to compare with B's denial.
    let read_pat = f
        .mint_pat(
            f.creator_id,
            vec!["read".to_owned(), resource_scope_entry(job_a)],
            AuthMethod::Password,
            Amr::PWD,
        )
        .await;
    let get_a = format!("/api/v1/versions/{}/dry-run/{job_a}", f.version_ready);
    let get_b = format!("/api/v1/versions/{other_version}/dry-run/{job_b}");
    for (path_a, path_b) in [
        (get_a.clone(), get_b.clone()),
        (
            format!("{get_a}/logs?follow=false"),
            format!("{get_b}/logs?follow=false"),
        ),
        (format!("{get_a}/resources"), format!("{get_b}/resources")),
        (
            format!("{get_a}/matched-provisioners"),
            format!("{get_b}/matched-provisioners"),
        ),
    ] {
        let (status, body) = f.send(&read_pat, "GET", &path_a, None).await;
        assert_eq!(status, StatusCode::OK, "{path_a}: {body}");
        let (status, _) = f.send(&read_pat, "GET", &path_b, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path_b}");
    }

    // Cancellation uses a separate pending job so the successful A response
    // is not masked by the terminal-state guard on the completed read job.
    let cancel_a = f
        .create_dry_run(&f.creator, f.version_ready, "cancel-a")
        .await;
    let cancel_b = f
        .create_dry_run(&f.creator, other_version, "cancel-b")
        .await;
    let cancel_pat = f
        .mint_pat(
            f.creator_id,
            vec![
                "workspace:update".to_owned(),
                resource_scope_entry(cancel_a),
            ],
            AuthMethod::Password,
            Amr::PWD,
        )
        .await;
    let (status, body) = f
        .send(
            &cancel_pat,
            "POST",
            &format!(
                "/api/v1/versions/{}/dry-run/{cancel_a}/cancel",
                f.version_ready
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = f
        .send(
            &cancel_pat,
            "POST",
            &format!("/api/v1/versions/{other_version}/dry-run/{cancel_b}/cancel"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Machine credentials use the same concrete ids and fail closed when their
    // action list is empty.
    let service = f.create_service_account("dry-run-service").await;
    f.grant_resource(service, "workspace", &["read", "create", "update"])
        .await;
    let empty = f
        .mint_pat(service, vec![], AuthMethod::None, Amr::empty())
        .await;
    let (status, _) = f.send(&empty, "GET", &get_a, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let service_read = f
        .mint_pat(
            service,
            vec!["read".to_owned(), resource_scope_entry(job_a)],
            AuthMethod::None,
            Amr::empty(),
        )
        .await;
    let (status, body) = f.send(&service_read, "GET", &get_a, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = f.send(&service_read, "GET", &get_b, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let service_create = f
        .mint_pat(
            service,
            vec![
                "workspace:create".to_owned(),
                resource_scope_entry(f.version_ready),
            ],
            AuthMethod::None,
            Amr::empty(),
        )
        .await;
    let (status, body) = f
        .send(
            &service_create,
            "POST",
            &format!("/api/v1/versions/{}/dry-run", f.version_ready),
            Some(json!({ "workspace_name": "service-create" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    f.finish().await;
}

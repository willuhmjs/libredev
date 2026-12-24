//! PostgreSQL integration coverage for authorized job logs, cancellation,
//! dry-run enqueueing, and failed-publish name recovery.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::templates::DOCKER_LOCAL_ID;
use libredev_server::{AppState, builds, templates, workspaces};
use prost::Message as _;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row as _};
use tower::ServiceExt as _;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

#[derive(Clone)]
struct Actor {
    id: Uuid,
    token: String,
}

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    app: Router,
    organization_id: Uuid,
    template_id: Uuid,
    version_id: Uuid,
    import_job_id: Uuid,
    build_id: Uuid,
    build_job_id: Uuid,
    owner: Actor,
    peer: Actor,
    outsider: Actor,
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let Some(pg) = TestPg::start_or_skip().await.expect("classify postgres") else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh db");
        let pool = PgPoolOptions::new()
            .max_connections(12)
            .connect(&fresh.url)
            .await
            .expect("connect");
        let migrations = bundled_migrations().expect("migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let organization_id = Uuid::now_v7();
        let other_organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'primary'), ($2, 'other')")
            .bind(organization_id)
            .bind(other_organization_id)
            .execute(&pool)
            .await
            .expect("organizations");
        let config = libredev_config::Deployment {
            access_url: Some(url::Url::parse("http://jobs.test/").expect("url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let owner = seed_actor(&auth_store, &auth, &pool, "owner", &[organization_id]).await;
        let peer = seed_actor(&auth_store, &auth, &pool, "peer", &[organization_id]).await;
        let outsider = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "outsider",
            &[other_organization_id],
        )
        .await;

        let template_id = Uuid::now_v7();
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  template_source_archive, payload, started_at, completed_at)
             VALUES ($1, $2, $3, 'template_version_import', 'terraform', $4, $5, $6, now(), now())",
        )
        .bind(import_job_id)
        .bind(organization_id)
        .bind(owner.id)
        .bind(json!({ "template_version_id": version_id }))
        .bind(b"seed-archive".to_vec())
        .bind(pb::TemplateImportJob::default().encode_to_vec())
        .execute(&pool)
        .await
        .expect("import job");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id)
             VALUES ($1, $2, $3, 'v1', $4, $5)",
        )
        .bind(version_id)
        .bind(template_id)
        .bind(organization_id)
        .bind(owner.id)
        .bind(import_job_id)
        .execute(&pool)
        .await
        .expect("version");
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
        .expect("template");

        let workspace_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
             VALUES ($1, $2, $3, $4, 'dev')",
        )
        .bind(workspace_id)
        .bind(organization_id)
        .bind(owner.id)
        .bind(template_id)
        .execute(&pool)
        .await
        .expect("workspace");
        let build_id = Uuid::now_v7();
        let build_job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', $4)",
        )
        .bind(build_job_id)
        .bind(organization_id)
        .bind(owner.id)
        .bind(json!({ "workspace_build_id": build_id }))
        .execute(&pool)
        .await
        .expect("build job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id)
             VALUES ($1, $2, $3, 1, 'start', $4, $5)",
        )
        .bind(build_id)
        .bind(workspace_id)
        .bind(version_id)
        .bind(owner.id)
        .bind(build_job_id)
        .execute(&pool)
        .await
        .expect("build");

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
                    .merge(builds::routes_with_log_poll(Duration::from_millis(10)))
                    .merge(templates::templates_routes())
                    .layer(AddExtensionLayer::new(auth)),
            )
            .with_state(state);
        Some(Self {
            pg,
            fresh,
            pool,
            app,
            organization_id,
            template_id,
            version_id,
            import_job_id,
            build_id,
            build_job_id,
            owner,
            peer,
            outsider,
        })
    }

    async fn finish(self) {
        let Self {
            pg: _, fresh, pool, ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop db");
    }

    async fn send(
        &self,
        actor: &Actor,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let (status, bytes, _) = self
            .send_raw(actor, method, path, body, HeaderMap::new())
            .await;
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        (status, value)
    }

    async fn send_raw(
        &self,
        actor: &Actor,
        method: &str,
        path: &str,
        body: Option<Value>,
        headers: HeaderMap,
    ) -> (StatusCode, Vec<u8>, HeaderMap) {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {}", actor.token));
        for (name, value) in &headers {
            builder = builder.header(name, value);
        }
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        let request = builder
            .body(Body::from(body.map_or_else(Vec::new, |value| {
                value.to_string().into_bytes()
            })))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body")
            .to_vec();
        (status, bytes, headers)
    }

    async fn grant(&self, actor: &Actor, resource_type: &str, actions: &[&str]) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(self.organization_id)
            .bind(format!("job-control-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("role");
        for action in actions {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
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
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(actor.id)
        .bind(self.organization_id)
        .execute(&self.pool)
        .await
        .expect("assignment");
        libredev_server::authorization::invalidate_role_cache();
    }

    async fn seed_logs(&self, job_id: Uuid, outputs: &[&str]) -> Vec<i64> {
        let mut ids = Vec::new();
        for output in outputs {
            let id = sqlx::query_scalar(
                "INSERT INTO provisioner_job_logs (job_id, source, level, stage, output)
                 VALUES ($1, 'provisioner', 'info', 'plan', $2) RETURNING id",
            )
            .bind(job_id)
            .bind(output)
            .fetch_one(&self.pool)
            .await
            .expect("log");
            ids.push(id);
        }
        ids
    }

    async fn job_state(&self, job_id: Uuid) -> (String, bool, bool) {
        let row = sqlx::query(
            "SELECT status::text AS status, completed_at IS NOT NULL AS completed,
                    canceled_at IS NOT NULL AS canceled FROM provisioner_jobs WHERE id = $1",
        )
        .bind(job_id)
        .fetch_one(&self.pool)
        .await
        .expect("job state");
        (row.get("status"), row.get("completed"), row.get("canceled"))
    }
}

async fn seed_actor(
    store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
    username: &str,
    organizations: &[Uuid],
) -> Actor {
    let user = store
        .create_user(
            &format!("{username}@example.com"),
            username,
            "not-used",
            Role::Member,
        )
        .await
        .expect("auth user");
    let token = auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("session")
        .token;
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')")
        .bind(user.id)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .execute(pool)
        .await
        .expect("user row");
    for organization in organizations {
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user.id)
            .bind(organization)
            .execute(pool)
            .await
            .expect("membership");
    }
    Actor { id: user.id, token }
}

#[tokio::test]
async fn workspace_cancel_enforces_rbac_and_cooperative_state() {
    let Some(f) = Fixture::start("job_control_workspace_cancel").await else {
        return;
    };
    let path = format!("/api/v1/builds/{}/cancel", f.build_id);
    let (status, _) = f
        .send(
            &f.owner,
            "POST",
            &format!("{path}?expect_status=canceled"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Same-org membership alone does not permit cancellation or disclose the build.
    let (status, _) = f.send(&f.peer, "POST", &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(f.job_state(f.build_job_id).await.0, "pending");
    let (status, _) = f.send(&f.outsider, "POST", &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Read access produces an explicit mutation denial, not membership-based success.
    f.grant(&f.peer, "workspace", &["read"]).await;
    let (status, _) = f.send(&f.peer, "POST", &path, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(f.job_state(f.build_job_id).await.0, "pending");

    f.grant(&f.peer, "workspace", &["update"]).await;
    let (status, _) = f
        .send(
            &f.peer,
            "POST",
            &format!("{path}?expect_status=running"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, body) = f
        .send(
            &f.peer,
            "POST",
            &format!("{path}?expect_status=pending"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["job"]["status"], "canceled");
    assert_eq!(
        f.job_state(f.build_job_id).await,
        ("canceled".to_owned(), true, true)
    );

    // A claimed job remains canceling until its daemon reports terminal completion.
    sqlx::query(
        "UPDATE provisioner_jobs SET started_at = now(), completed_at = NULL,
         canceled_at = NULL, error = '' WHERE id = $1",
    )
    .bind(f.build_job_id)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, body) = f.send(&f.owner, "POST", &path, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["job"]["status"], "canceling");
    assert_eq!(
        f.job_state(f.build_job_id).await,
        ("canceling".to_owned(), false, true)
    );
    let (status, _) = f.send(&f.owner, "POST", &path, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    sqlx::query("UPDATE provisioner_jobs SET completed_at = now() WHERE id = $1")
        .bind(f.build_job_id)
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(f.job_state(f.build_job_id).await.0, "canceled");
    f.finish().await;
}

#[tokio::test]
async fn import_logs_cancel_rbac_and_failed_publish_retry() {
    let Some(f) = Fixture::start("job_control_import_retry").await else {
        return;
    };
    let ids = f.seed_logs(f.import_job_id, &["one", "two", "three"]).await;
    let logs_path = format!(
        "/api/v1/versions/{}/logs?follow=false&after={}",
        f.version_id, ids[0]
    );
    let (status, body) = f.send(&f.owner, "GET", &logs_path, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let outputs: Vec<_> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|log| log["output"].as_str().unwrap())
        .collect();
    assert_eq!(outputs, ["two", "three"]);

    let (status, _) = f.send(&f.peer, "GET", &logs_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    f.grant(&f.peer, "template", &["read"]).await;
    let (status, _) = f.send(&f.peer, "GET", &logs_path, None).await;
    assert_eq!(status, StatusCode::OK);
    let cancel_path = format!("/api/v1/versions/{}/cancel", f.version_id);
    let (status, _) = f.send(&f.peer, "POST", &cancel_path, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    sqlx::query(
        "UPDATE provisioner_jobs SET completed_at = NULL, started_at = now() WHERE id = $1",
    )
    .bind(f.import_job_id)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, _) = f.send(&f.owner, "POST", &cancel_path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(f.job_state(f.import_job_id).await.0, "canceling");
    let (status, _) = f.send(&f.peer, "POST", &cancel_path, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A failed explicitly named publish can be retried without losing its logs.
    let create_path = format!("/api/v1/templates/{}/versions", f.template_id);
    let publish = json!({ "example_id": DOCKER_LOCAL_ID, "name": "retry-me" });
    let (status, first) = f
        .send(&f.owner, "POST", &create_path, Some(publish.clone()))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let first_id = Uuid::parse_str(first["id"].as_str().unwrap()).unwrap();
    sqlx::query(
        "UPDATE provisioner_jobs SET started_at = now(), completed_at = now(), error = 'parse failed'
         WHERE id = (SELECT import_job_id FROM template_versions WHERE id = $1)",
    )
    .bind(first_id)
    .execute(&f.pool)
    .await
    .unwrap();
    let (status, retry) = f.send(&f.owner, "POST", &create_path, Some(publish)).await;
    assert_eq!(status, StatusCode::CREATED, "{retry}");
    assert_eq!(retry["name"], "retry-me");
    assert_ne!(retry["id"], first["id"]);
    let attempts = sqlx::query(
        "SELECT name, archived FROM template_versions
         WHERE template_id = $1 AND (id = $2 OR name = 'retry-me') ORDER BY created_at",
    )
    .bind(f.template_id)
    .bind(first_id)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(attempts.len(), 2);
    assert!(
        attempts
            .iter()
            .any(|row| row.get::<String, _>("name").starts_with("failed-") && row.get("archived"))
    );
    f.finish().await;
}

#[tokio::test]
async fn dry_run_uses_template_primitive_without_creating_a_workspace() {
    let Some(f) = Fixture::start("job_control_dry_run").await else {
        return;
    };
    let path = format!("/api/v1/versions/{}/dry-run", f.version_id);
    let request = json!({
        "workspace_name": "plan-dev",
        "variable_values": { "image": "alpine" },
        "rich_parameter_values": [{ "name": "region", "value": "eu" }]
    });
    // Cross-organization callers cannot discover the version. Dry-run creation
    // otherwise follows workspace creation permission and organization
    // membership, not template read access: a peer can create its own plan,
    // but still cannot read the owner's job below.
    let (status, _) = f
        .send(&f.outsider, "POST", &path, Some(request.clone()))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, peer_job) = f.send(&f.peer, "POST", &path, Some(request.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{peer_job}");
    assert_eq!(peer_job["status"], "pending");

    let (status, job) = f.send(&f.owner, "POST", &path, Some(request)).await;
    assert_eq!(status, StatusCode::CREATED, "{job}");
    assert_eq!(job["status"], "pending");
    let job_id = Uuid::parse_str(job["id"].as_str().unwrap()).unwrap();
    let row = sqlx::query(
        "SELECT job_type::text AS kind, input, payload FROM provisioner_jobs WHERE id = $1",
    )
    .bind(job_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(row.get::<String, _>("kind"), "template_version_dry_run");
    assert_eq!(
        row.get::<Value, _>("input")["template_version_id"],
        f.version_id.to_string()
    );
    let payload =
        pb::TemplateDryRunJob::decode(row.get::<Vec<u8>, _>("payload").as_slice()).unwrap();
    let metadata = payload.metadata.unwrap();
    assert_eq!(metadata.workspace_name, "plan-dev");
    assert_eq!(metadata.template_version_id, f.version_id.to_string());
    assert_eq!(payload.variable_values[0].name, "image");
    assert_eq!(payload.rich_parameter_values[0].name, "region");
    let workspaces: i64 = sqlx::query_scalar("SELECT count(*) FROM workspaces")
        .fetch_one(&f.pool)
        .await
        .unwrap();
    assert_eq!(workspaces, 1);

    let job_path = format!("{path}/{job_id}");
    let (status, _) = f.send(&f.peer, "GET", &job_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    f.seed_logs(job_id, &["planned"]).await;
    let (status, logs) = f
        .send(
            &f.owner,
            "GET",
            &format!("{job_path}/logs?follow=false"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{logs}");
    assert_eq!(logs[0]["output"], "planned");
    let (status, canceled) = f
        .send(&f.owner, "POST", &format!("{job_path}/cancel"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{canceled}");
    assert_eq!(canceled["status"], "canceled");
    assert_eq!(
        f.job_state(job_id).await,
        ("canceled".to_owned(), true, true)
    );
    f.finish().await;
}

#[tokio::test]
async fn sse_resume_uses_after_and_last_event_id() {
    let Some(f) = Fixture::start("job_control_log_resume").await else {
        return;
    };
    let ids = f.seed_logs(f.build_job_id, &["one", "two", "three"]).await;
    sqlx::query(
        "UPDATE provisioner_jobs SET started_at = now(), completed_at = now() WHERE id = $1",
    )
    .bind(f.build_job_id)
    .execute(&f.pool)
    .await
    .unwrap();
    let path = format!("/api/v1/builds/{}/logs?after={}", f.build_id, ids[0]);
    let (status, _) = f.send(&f.peer, "GET", &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let mut malformed = HeaderMap::new();
    malformed.insert("last-event-id", "not-a-cursor".parse().unwrap());
    let (status, _, _) = f
        .send_raw(
            &f.owner,
            "GET",
            &format!("/api/v1/builds/{}/logs", f.build_id),
            None,
            malformed,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body, _) = f
        .send_raw(&f.owner, "GET", &path, None, HeaderMap::new())
        .await;
    assert_eq!(status, StatusCode::OK);
    let body = String::from_utf8(body).unwrap();
    assert!(!body.contains("\"output\":\"one\""), "{body}");
    assert!(
        body.contains("\"output\":\"two\"") && body.contains("\"output\":\"three\""),
        "{body}"
    );
    assert!(body.contains(&format!("id: {}", ids[1])));
    assert!(body.contains("event: terminal"));

    let mut headers = HeaderMap::new();
    headers.insert("last-event-id", ids[1].to_string().parse().unwrap());
    let (status, body, _) = f
        .send_raw(
            &f.owner,
            "GET",
            &format!("/api/v1/builds/{}/logs", f.build_id),
            None,
            headers,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let body = String::from_utf8(body).unwrap();
    assert!(!body.contains("\"output\":\"two\""), "{body}");
    assert!(body.contains("\"output\":\"three\""), "{body}");
    f.finish().await;
}

//! PostgreSQL integration coverage for the Core provisioner administration
//! surface: `GET /provisioners`, `GET /provisioner-jobs` (filters + keyset
//! page), `GET /provisioner-jobs/{job}`, and the cooperative
//! `POST|PATCH /provisioner-jobs/{job}/cancel` — including the cross-org and
//! grant-scoped authorization behavior and the pending → canceled / claimed →
//! canceling state machine.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::{AppState, provisioners};
use prost::Message as _;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row as _};
use tower::ServiceExt as _;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

/// Item ids of a list page, in wire order.
fn page_ids(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .expect("items array")
        .iter()
        .map(|job| job["id"].as_str().expect("id").to_owned())
        .collect()
}

#[derive(Clone)]
struct Actor {
    id: Uuid,
    token: String,
}

struct Fixture {
    /// Drop guard: the private Postgres container lives as long as the fixture.
    _pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    app: Router,
    auth: AuthService,
    auth_store: Arc<InMemoryAuthStore>,
    organization_id: Uuid,
    other_organization_id: Uuid,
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
        migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");

        let organization_id = Uuid::now_v7();
        let other_organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'primary'), ($2, 'other')")
            .bind(organization_id)
            .bind(other_organization_id)
            .execute(&pool)
            .await
            .expect("organizations");
        let config = libredev_config::Deployment::default();
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let owner = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "owner",
            &[organization_id],
            Role::Owner,
        )
        .await;
        let peer = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "peer",
            &[organization_id],
            Role::Member,
        )
        .await;
        let outsider = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "outsider",
            &[other_organization_id],
            Role::Member,
        )
        .await;

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                provisioners::routes().layer(AddExtensionLayer::new(auth.clone())),
            )
            .with_state(state);
        Some(Self {
            _pg: pg,
            fresh,
            pool,
            app,
            auth,
            auth_store,
            organization_id,
            other_organization_id,
            owner,
            peer,
            outsider,
        })
    }

    async fn finish(self) {
        let Self { fresh, pool, .. } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop db");
    }

    async fn send(&self, actor: &Actor, method: &str, path: &str) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {}", actor.token));
        if method != "GET" {
            builder = builder.header("content-type", "application/json");
        }
        let request = builder.body(Body::empty()).expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body")
            .to_vec();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        (status, value)
    }

    /// `GET` with an arbitrary bearer string (PAT ceiling tests).
    async fn get(&self, bearer: &str, path: &str) -> (StatusCode, Value) {
        let request = Request::builder()
            .method("GET")
            .uri(path)
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::empty())
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body")
            .to_vec();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json body")
        };
        (status, value)
    }

    async fn grant(
        &self,
        actor: &Actor,
        organization: Uuid,
        resource_type: &str,
        actions: &[&str],
    ) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(organization)
            .bind(format!("provisioner-admin-{role_id}"))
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
        .bind(organization)
        .execute(&self.pool)
        .await
        .expect("assignment");
        libredev_server::authorization::invalidate_role_cache();
    }

    /// Seeds one daemon; returns its id.
    async fn seed_daemon(&self, organization: Uuid, name: &str, status: &str) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioners (id, organization_id, name, provisioners, status, version)
             VALUES ($1, $2, $3, ARRAY['terraform']::provisioner_type[], $4, 'v1.0.0')",
        )
        .bind(id)
        .bind(organization)
        .bind(name)
        .bind(status)
        .execute(&self.pool)
        .await
        .expect("daemon");
        id
    }

    /// Mint an owner PAT carrying exactly `scopes` (plain catalog names
    /// and/or `resource:<uuid>` allow-list entries) and return its bearer.
    async fn owner_pat(&self, scopes: &[&str]) -> String {
        let (id, secret, token) = libredev_server::authn::tokens::mint("pat").expect("mint PAT");
        let hashed_secret = self.auth.tokens().hash_secret(&secret).expect("hash PAT");
        self.auth_store
            .create_token(
                &id,
                NewToken {
                    user_id: self.owner.id,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                    name: format!("inventory-pat-{id}"),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method: AuthMethod::Token,
                    amr: Amr::empty(),
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("create owner PAT");
        token
    }

    /// Assign the deployment owner a site-scope role carrying an explicit
    /// `deny` on `organization` `read`: a Site-level deny outranks the
    /// owner's injected site wildcard within the level. Returns the role id
    /// for later removal.
    async fn deny_owner_organization_read(&self) -> Uuid {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, NULL, $2)")
            .bind(role_id)
            .bind(format!("deny-org-read-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("deny role");
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
             VALUES ($1, 'site', 'deny', 'organization', 'read')",
        )
        .bind(role_id)
        .execute(&self.pool)
        .await
        .expect("deny grant");
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(self.owner.id)
        .bind(Uuid::nil())
        .execute(&self.pool)
        .await
        .expect("site assignment");
        libredev_server::authorization::invalidate_role_cache();
        role_id
    }

    async fn remove_role(&self, role_id: Uuid) {
        sqlx::query("DELETE FROM role_assignments WHERE role_id = $1")
            .bind(role_id)
            .execute(&self.pool)
            .await
            .expect("clear assignment");
        sqlx::query("DELETE FROM role_grants WHERE role_id = $1")
            .bind(role_id)
            .execute(&self.pool)
            .await
            .expect("clear grants");
        sqlx::query("DELETE FROM roles WHERE id = $1")
            .bind(role_id)
            .execute(&self.pool)
            .await
            .expect("clear role");
        libredev_server::authorization::invalidate_role_cache();
    }

    /// Seeds one queue job; returns its id. `claimed` marks it started with
    /// an uncompleted lease, `succeeded` marks it terminal.
    async fn seed_job(
        &self,
        organization: Uuid,
        initiator: Uuid,
        job_type: &str,
        claimed: bool,
        succeeded: bool,
    ) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  started_at, completed_at)
             VALUES ($1, $2, $3, $4::provisioner_job_type, 'terraform', '{}'::jsonb,
                     CASE WHEN $5 OR $6 THEN now() ELSE NULL END,
                     CASE WHEN $6 THEN now() ELSE NULL END)",
        )
        .bind(id)
        .bind(organization)
        .bind(initiator)
        .bind(job_type)
        .bind(claimed)
        .bind(succeeded)
        .execute(&self.pool)
        .await
        .expect("job");
        id
    }

    /// Seeds one pending job with an exact `tags` JSONB document; returns
    /// its id. Keeps the multi-value filter tests to one insert each.
    async fn seed_tagged_job(
        &self,
        organization: Uuid,
        initiator: Uuid,
        job_type: &str,
        tags: &str,
    ) -> Uuid {
        let id = self
            .seed_job(organization, initiator, job_type, false, false)
            .await;
        sqlx::query("UPDATE provisioner_jobs SET tags = $2::jsonb WHERE id = $1")
            .bind(id)
            .bind(tags)
            .execute(&self.pool)
            .await
            .expect("job tags");
        id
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

    /// Seeds a policy-consistent `workspace_build` job: a template (with an
    /// active version and import job, cancel flag at its baseline default),
    /// one workspace, one build, and the queue job. The cancel gate resolves
    /// the template policy through `workspace_builds JOIN workspaces`, so
    /// seeds that drive cancellation must be whole rows, not bare queue
    /// entries; returns the job id.
    async fn seed_workspace_build_job(
        &self,
        organization: Uuid,
        initiator: Uuid,
        claimed: bool,
        succeeded: bool,
    ) -> Uuid {
        let suffix = Uuid::now_v7();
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
        .bind(organization)
        .bind(initiator)
        .bind(json!({ "template_version_id": version_id }))
        .bind(b"seed-archive".to_vec())
        .bind(pb::TemplateImportJob::default().encode_to_vec())
        .execute(&self.pool)
        .await
        .expect("import job");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id)
             VALUES ($1, $2, $3, 'v1', $4, $5)",
        )
        .bind(version_id)
        .bind(template_id)
        .bind(organization)
        .bind(initiator)
        .bind(import_job_id)
        .execute(&self.pool)
        .await
        .expect("version");
        sqlx::query(
            "INSERT INTO templates
                 (id, organization_id, name, provisioner, active_version_id, created_by)
             VALUES ($1, $2, $3, 'terraform', $4, $5)",
        )
        .bind(template_id)
        .bind(organization)
        .bind(format!("cancel-matrix-{suffix}"))
        .bind(version_id)
        .bind(initiator)
        .execute(&self.pool)
        .await
        .expect("template");
        let workspace_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(workspace_id)
        .bind(organization)
        .bind(initiator)
        .bind(template_id)
        .bind(format!("ws-{suffix}"))
        .execute(&self.pool)
        .await
        .expect("workspace");
        let build_id = Uuid::now_v7();
        let job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  started_at, completed_at)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', $4,
                     CASE WHEN $5 OR $6 THEN now() ELSE NULL END,
                     CASE WHEN $6 THEN now() ELSE NULL END)",
        )
        .bind(job_id)
        .bind(organization)
        .bind(initiator)
        .bind(json!({ "workspace_build_id": build_id }))
        .bind(claimed)
        .bind(succeeded)
        .execute(&self.pool)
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
        .bind(initiator)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("build");
        job_id
    }
}

async fn seed_actor(
    store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
    username: &str,
    organizations: &[Uuid],
    role: Role,
) -> Actor {
    let user = store
        .create_user(
            &format!("{username}@example.com"),
            username,
            "not-used",
            role,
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
async fn provisioner_job_list_filters_pages_and_respects_grants() {
    let Some(f) = Fixture::start("provisioner_jobs_list").await else {
        return;
    };

    let pending_a = f
        .seed_job(
            f.organization_id,
            f.owner.id,
            "workspace_build",
            false,
            false,
        )
        .await;
    let pending_b = f
        .seed_job(
            f.organization_id,
            f.owner.id,
            "workspace_build",
            false,
            false,
        )
        .await;
    let dry_run = f
        .seed_job(
            f.organization_id,
            f.owner.id,
            "template_version_dry_run",
            false,
            false,
        )
        .await;
    let succeeded = f
        .seed_job(f.organization_id, f.owner.id, "workspace_build", true, true)
        .await;
    let foreign = f
        .seed_job(
            f.other_organization_id,
            f.outsider.id,
            "workspace_build",
            false,
            false,
        )
        .await;

    // Deployment owner: the site wildcard opens every organization, so the
    // unfiltered page is the whole queue, newest first by queue sequence.
    let (status, page) = f.send(&f.owner, "GET", "/api/v1/provisioner-jobs").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let ids: Vec<&str> = page["items"]
        .as_array()
        .expect("items array")
        .iter()
        .map(|job| job["id"].as_str().expect("id"))
        .collect();
    assert_eq!(
        ids,
        [
            foreign.to_string(),
            succeeded.to_string(),
            dry_run.to_string(),
            pending_b.to_string(),
            pending_a.to_string(),
        ],
        "site wildcard sees both organizations, newest first: {page}"
    );
    assert_eq!(page["next_cursor"], Value::Null);

    // Status filter scoped to one organization (the organization filter rides
    // the same statement): pending jobs carry live queue stats.
    let (status, page) = f
        .send(
            &f.owner,
            "GET",
            &format!(
                "/api/v1/provisioner-jobs?status=pending&organization_id={}",
                f.organization_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"].as_array().expect("items").len(), 3);

    let (status, job) = f
        .send(
            &f.owner,
            "GET",
            &format!("/api/v1/provisioner-jobs/{pending_a}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{job}");
    assert_eq!(job["status"], "pending");
    assert_eq!(job["kind"], "workspace_build");
    assert_eq!(job["queue_size"], 3, "three pending in the org: {job}");
    assert!((0..3).contains(&job["queue_position"].as_i64().expect("position")));
    assert_eq!(job["file_id"], "00000000-0000-0000-0000-000000000000");

    let (status, job) = f
        .send(
            &f.owner,
            "GET",
            &format!("/api/v1/provisioner-jobs/{succeeded}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{job}");
    assert_eq!(job["status"], "succeeded");
    assert_eq!(job["queue_position"], 0, "terminal jobs are not queued");
    assert_eq!(job["queue_size"], 0);

    // Kind filter.
    let (status, page) = f
        .send(
            &f.owner,
            "GET",
            "/api/v1/provisioner-jobs?kind=template_version_dry_run",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let items = page["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], dry_run.to_string());

    // Keyset page: limit=1 walks newest → oldest through next_cursor.
    let (status, first) = f
        .send(&f.owner, "GET", "/api/v1/provisioner-jobs?limit=1")
        .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let mut seen: Vec<String> = first["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|job| job["id"].as_str().expect("id").to_owned())
        .collect();
    let mut cursor = first["next_cursor"].as_str().map(str::to_owned);
    while let Some(after) = cursor {
        let (status, page) = f
            .send(
                &f.owner,
                "GET",
                &format!("/api/v1/provisioner-jobs?limit=1&after={after}"),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        for job in page["items"].as_array().expect("items") {
            seen.push(job["id"].as_str().expect("id").to_owned());
        }
        cursor = page["next_cursor"].as_str().map(str::to_owned);
    }
    assert_eq!(
        seen.len(),
        5,
        "one extra probe row bounds the page: {seen:?}"
    );

    // Invalid filters answer 400 with a field validation.
    for query in [
        "kind=build",
        "status=queued",
        "status=unknown",
        "limit=0",
        "after=soon",
    ] {
        let (status, body) = f
            .send(
                &f.owner,
                "GET",
                &format!("/api/v1/provisioner-jobs?{query}"),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
    }

    // Same-org membership alone discloses nothing: the list filters to empty
    // and the detail of an invisible job is a 404, not a 403-with-existence.
    let (status, page) = f.send(&f.peer, "GET", "/api/v1/provisioner-jobs").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(page["items"].as_array().expect("items").is_empty());
    let (status, _) = f
        .send(
            &f.peer,
            "GET",
            &format!("/api/v1/provisioner-jobs/{pending_b}"),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Invisible rows still consume their keyset slot: a tiny-page walk for a
    // caller with no grants advances through the hidden queue via
    // next_cursor and terminates, instead of stranding on an empty page.
    let (status, first) = f
        .send(&f.peer, "GET", "/api/v1/provisioner-jobs?limit=1")
        .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert!(first["items"].as_array().expect("items").is_empty());
    let mut cursor = first["next_cursor"].as_str().map(str::to_owned);
    let mut hidden_probes = 1;
    while let Some(after) = cursor {
        let (status, page) = f
            .send(
                &f.peer,
                "GET",
                &format!("/api/v1/provisioner-jobs?limit=1&after={after}"),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(page["items"].as_array().expect("items").is_empty());
        cursor = page["next_cursor"].as_str().map(str::to_owned);
        hidden_probes += 1;
        assert!(
            hidden_probes <= 8,
            "hidden-row paging must terminate: {cursor:?}"
        );
    }
    // limit=1 fetches a two-row window; both rows are invisible so both are
    // consumed per page: 5 hidden rows walk in three bounded pages.
    assert_eq!(
        hidden_probes, 3,
        "hidden rows still page the keyset: {hidden_probes}"
    );

    // An explicit organization the caller cannot address is an explicit 403.
    let (status, _) = f
        .send(
            &f.peer,
            "GET",
            &format!(
                "/api/v1/provisioner-jobs?organization_id={}",
                f.organization_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = f
        .send(
            &f.outsider,
            "GET",
            &format!(
                "/api/v1/provisioner-jobs?organization_id={}",
                f.organization_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Cross-organization reads never leak the foreign row to either side.
    // The outsider needs a grant in their own organization first: plain
    // membership discloses nothing (asserted below by the earlier 403s).
    f.grant(
        &f.outsider,
        f.other_organization_id,
        "provisioner_job",
        &["read"],
    )
    .await;
    let (status, page) = f
        .send(
            &f.outsider,
            "GET",
            &format!(
                "/api/v1/provisioner-jobs?organization_id={}",
                f.other_organization_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let items = page["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], foreign.to_string());
    // The unfiltered outsider page stays inside their own organization.
    let (status, page) = f.send(&f.outsider, "GET", "/api/v1/provisioner-jobs").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let items = page["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], foreign.to_string());

    // A read grant on provisioner_job opens the same surface for the peer.
    f.grant(&f.peer, f.organization_id, "provisioner_job", &["read"])
        .await;
    let (status, page) = f.send(&f.peer, "GET", "/api/v1/provisioner-jobs").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"].as_array().expect("items").len(), 4);
    let (status, job) = f
        .send(
            &f.peer,
            "GET",
            &format!("/api/v1/provisioner-jobs/{pending_b}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{job}");
    assert_eq!(job["id"], pending_b.to_string());

    f.finish().await;
}

#[tokio::test]
async fn provisioner_job_cancel_follows_the_cooperative_state_machine() {
    let Some(f) = Fixture::start("provisioner_jobs_cancel").await else {
        return;
    };

    let pending = f
        .seed_workspace_build_job(f.organization_id, f.owner.id, false, false)
        .await;
    let claimed = f
        .seed_workspace_build_job(f.organization_id, f.owner.id, true, false)
        .await;
    let done = f
        .seed_workspace_build_job(f.organization_id, f.owner.id, true, true)
        .await;
    let path = |id: Uuid| format!("/api/v1/provisioner-jobs/{id}/cancel");

    // Existence is not disclosed before the grant: peer and outsider alike
    // get 404 and the row stays pending.
    let (status, _) = f.send(&f.peer, "POST", &path(pending)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f.send(&f.outsider, "POST", &path(pending)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        f.job_state(pending).await,
        ("pending".to_owned(), false, false)
    );

    // A read grant makes the job visible but still not mutable: 403.
    f.grant(&f.peer, f.organization_id, "provisioner_job", &["read"])
        .await;
    let (status, _) = f.send(&f.peer, "POST", &path(pending)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        f.job_state(pending).await,
        ("pending".to_owned(), false, false)
    );

    // The deployment owner cancels the unclaimed job: canceled is terminal.
    let (status, job) = f.send(&f.owner, "POST", &path(pending)).await;
    assert_eq!(status, StatusCode::OK, "{job}");
    assert_eq!(job["status"], "canceled");
    assert!(job["canceled_at"].is_string());
    assert_eq!(
        f.job_state(pending).await,
        ("canceled".to_owned(), true, true)
    );

    // Re-canceling answers 409, and so does canceling a terminal job.
    let (status, body) = f.send(&f.owner, "POST", &path(pending)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = f.send(&f.owner, "POST", &path(done)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = f.send(&f.owner, "PATCH", &path(done)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // A claimed job moves to canceling and stays there: the daemon still
    // owns the terminal transition. PATCH is the alias route. Canceling a
    // `workspace_build` job through this generic route requires BOTH
    // ceilings (gate 68): the `provisioner_job` update grant alone is a
    // visible refusal, so the peer also needs the parent `workspace` update
    // grant before the cooperative cancel proceeds.
    f.grant(&f.peer, f.organization_id, "provisioner_job", &["update"])
        .await;
    let (status, body) = f.send(&f.peer, "PATCH", &path(claimed)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        f.job_state(claimed).await,
        ("running".to_owned(), false, false),
        "the job-update-only ceiling refusal must touch nothing"
    );
    f.grant(&f.peer, f.organization_id, "workspace", &["update"])
        .await;
    let (status, job) = f.send(&f.peer, "PATCH", &path(claimed)).await;
    assert_eq!(status, StatusCode::OK, "{job}");
    assert_eq!(job["status"], "canceling");
    assert_eq!(
        f.job_state(claimed).await,
        ("canceling".to_owned(), false, true)
    );
    let (status, body) = f.send(&f.peer, "POST", &path(claimed)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // Unknown ids never reach the store as a mutation: 404.
    let (status, _) = f.send(&f.owner, "POST", &path(Uuid::now_v7())).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    f.finish().await;
}

#[tokio::test]
async fn provisioner_inventory_reflects_the_registry_and_lease_state() {
    let Some(f) = Fixture::start("provisioner_inventory").await else {
        return;
    };

    let idle = f.seed_daemon(f.organization_id, "tf-idle", "idle").await;
    let busy = f.seed_daemon(f.organization_id, "tf-busy", "busy").await;
    f.seed_daemon(f.organization_id, "tf-offline", "offline")
        .await;
    let foreign = f
        .seed_daemon(f.other_organization_id, "tf-other", "idle")
        .await;

    // busy holds an unclaimed-completion lease: current_job rides that row,
    // and the idle daemon picks up available_worker_ids on pending jobs.
    let job_id = f
        .seed_job(
            f.organization_id,
            f.owner.id,
            "workspace_build",
            true,
            false,
        )
        .await;
    sqlx::query("UPDATE provisioners SET tags = '{\"region\":\"eu\"}'::jsonb WHERE id = $1")
        .bind(busy)
        .execute(&f.pool)
        .await
        .expect("tags");
    sqlx::query("UPDATE provisioner_jobs SET worker_id = $2 WHERE id = $1")
        .bind(job_id)
        .bind(busy)
        .execute(&f.pool)
        .await
        .expect("lease");

    let (status, body) = f.send(&f.owner, "GET", "/api/v1/provisioners").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = body.as_array().expect("plain array");
    assert_eq!(rows.len(), 4, "owner sees every organization: {body}");
    let by_id = |want: Uuid| {
        rows.iter()
            .find(|row| row["id"] == want.to_string())
            .cloned()
            .unwrap_or(Value::Null)
    };
    assert_eq!(by_id(idle)["status"], "idle");
    assert_eq!(
        by_id(foreign)["organization_id"],
        f.other_organization_id.to_string()
    );
    assert_eq!(
        by_id(idle)["key_id"],
        "00000000-0000-0000-0000-000000000000"
    );
    assert_eq!(
        json!(by_id(busy)["tags"]),
        json!({"region": "eu"}),
        "tags decode"
    );
    assert_eq!(
        by_id(busy)["kinds"],
        json!(["terraform"]),
        "provisioner kinds decode"
    );
    assert_eq!(by_id(busy)["current_job"]["id"], job_id.to_string());
    assert_eq!(by_id(busy)["current_job"]["status"], "running");
    assert_eq!(by_id(idle)["current_job"], Value::Null);

    // Status filter narrows server-side; q matches names case-insensitively.
    let (status, rows) = f
        .send(&f.owner, "GET", "/api/v1/provisioners?status=busy")
        .await;
    assert_eq!(status, StatusCode::OK, "{rows}");
    assert_eq!(rows.as_array().expect("rows").len(), 1);
    let (status, rows) = f
        .send(&f.owner, "GET", "/api/v1/provisioners?q=TF-OTHER")
        .await;
    assert_eq!(status, StatusCode::OK, "{rows}");
    assert_eq!(rows.as_array().expect("rows").len(), 1);
    let (status, body) = f
        .send(&f.owner, "GET", "/api/v1/provisioners?status=paused")
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // Members with no grants see nothing; an org read opens their own rows
    // only, and an explicit foreign organization is an explicit 403.
    let (status, rows) = f.send(&f.peer, "GET", "/api/v1/provisioners").await;
    assert_eq!(status, StatusCode::OK, "{rows}");
    assert!(rows.as_array().expect("rows").is_empty());
    f.grant(&f.peer, f.organization_id, "organization", &["read"])
        .await;
    let (status, rows) = f.send(&f.peer, "GET", "/api/v1/provisioners").await;
    assert_eq!(status, StatusCode::OK, "{rows}");
    assert_eq!(
        rows.as_array().expect("rows").len(),
        3,
        "primary only: {rows}"
    );
    let (status, _) = f
        .send(
            &f.peer,
            "GET",
            &format!(
                "/api/v1/provisioners?organization_id={}",
                f.other_organization_id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // available_worker_ids: pending jobs list the online daemons of their
    // org that serve the job provisioner kind.
    let pending = f
        .seed_job(
            f.organization_id,
            f.owner.id,
            "workspace_build",
            false,
            false,
        )
        .await;
    let (status, job) = f
        .send(
            &f.owner,
            "GET",
            &format!("/api/v1/provisioner-jobs/{pending}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{job}");
    let workers = job["available_worker_ids"]
        .as_array()
        .expect("workers")
        .iter()
        .map(|v| v.as_str().expect("id").to_owned())
        .collect::<Vec<_>>();
    assert!(workers.contains(&idle.to_string()));
    assert!(workers.contains(&busy.to_string()));
    assert!(!workers.contains(&foreign.to_string()));

    f.finish().await;
}

fn inventory_row(rows: &[Value], name: &str) -> Value {
    rows.iter()
        .find(|row| row["name"].as_str() == Some(name))
        .cloned()
        .unwrap_or(Value::Null)
}

/// PI-02: deployment-owner fast paths must never bypass a PAT ceiling on
/// `GET /provisioners`. Org A / org B fixture: a full-scope owner credential
/// rides the site wildcard through the real funnel (byte-for-byte
/// regression), a broad `read` owner PAT answers the same full projection,
/// an org-A-pinned owner PAT projects only org A rows and org-A-addressed
/// jobs (the drifted org-B lease is withheld), a restricted read scope and
/// an empty PAT see nothing and get explicit 403s on organization prechecks,
/// and a site-level explicit deny outranks the owner wildcard for both the
/// session and the full-scope PAT.
#[tokio::test]
async fn provisioner_inventory_ceilings_follow_the_owner_pat_scope() {
    let Some(f) = Fixture::start("provisioner_inventory_ceilings").await else {
        return;
    };
    let org_a = f.organization_id;
    let org_b = f.other_organization_id;

    // Two daemons in organization A and one in organization B. `tf-held`
    // carries a same-org current lease plus a same-org terminal history;
    // `tf-drifted` simulates queue drift — its most recent terminal job
    // belongs to organization B while the daemon row still lives in A.
    let held = f.seed_daemon(org_a, "tf-held", "busy").await;
    let drifted = f.seed_daemon(org_a, "tf-drifted", "busy").await;
    f.seed_daemon(org_b, "tf-foreign", "idle").await;

    let current_a = f
        .seed_job(org_a, f.owner.id, "workspace_build", true, false)
        .await;
    sqlx::query("UPDATE provisioner_jobs SET worker_id = $2 WHERE id = $1")
        .bind(current_a)
        .bind(held)
        .execute(&f.pool)
        .await
        .expect("current lease");
    let history_a = f
        .seed_job(org_a, f.owner.id, "workspace_build", true, true)
        .await;
    sqlx::query("UPDATE provisioner_jobs SET worker_id = $2, completed_at = now() WHERE id = $1")
        .bind(history_a)
        .bind(held)
        .execute(&f.pool)
        .await
        .expect("same-org history");
    let history_b = f
        .seed_job(org_b, f.outsider.id, "workspace_build", true, true)
        .await;
    sqlx::query("UPDATE provisioner_jobs SET worker_id = $2, completed_at = now() WHERE id = $1")
        .bind(history_b)
        .bind(drifted)
        .execute(&f.pool)
        .await
        .expect("foreign history");

    // Owner session (`libredev:all`): every organization, and the drifted
    // org-B history discloses itself because organization B is readable.
    let (status, session) = f.get(&f.owner.token, "/api/v1/provisioners").await;
    assert_eq!(status, StatusCode::OK, "{session}");
    let rows = session.as_array().expect("plain array");
    let names: Vec<&str> = rows
        .iter()
        .map(|row| row["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, ["tf-drifted", "tf-foreign", "tf-held"], "{session}");
    assert_eq!(
        inventory_row(rows, "tf-held")["current_job"]["id"],
        current_a.to_string()
    );
    assert_eq!(
        inventory_row(rows, "tf-held")["previous_job"]["id"],
        history_a.to_string()
    );
    assert_eq!(
        inventory_row(rows, "tf-drifted")["previous_job"]["id"],
        history_b.to_string()
    );
    assert_eq!(
        inventory_row(rows, "tf-drifted")["current_job"],
        Value::Null
    );

    // Full-scope owner PAT (`libredev:all`, no allow-list): the intended
    // unrestricted posture is preserved byte-for-byte through the funnel.
    let full_pat = f.owner_pat(&["libredev:all"]).await;
    let (status, full) = f.get(&full_pat, "/api/v1/provisioners").await;
    assert_eq!(status, StatusCode::OK, "{full}");
    assert_eq!(full, session, "full-scope owner PAT regains the owner view");

    // Broad read PAT: unaddressed scope, so the same projection.
    let read_pat = f.owner_pat(&["read"]).await;
    let (status, read) = f.get(&read_pat, "/api/v1/provisioners").await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read, session, "read PAT regains the owner view");

    // Org-A-pinned owner PAT: rows, counts, and job attachments all answer
    // the org-A-addressed projection; the org-B drifted history stays hidden.
    let pinned = f.owner_pat(&["read", &format!("resource:{org_a}")]).await;
    let (status, pinned_body) = f.get(&pinned, "/api/v1/provisioners").await;
    assert_eq!(status, StatusCode::OK, "{pinned_body}");
    let rows = pinned_body.as_array().expect("plain array");
    let names: Vec<&str> = rows
        .iter()
        .map(|row| row["name"].as_str().expect("name"))
        .collect();
    assert_eq!(
        names,
        ["tf-drifted", "tf-held"],
        "pinned rows: {pinned_body}"
    );
    assert_eq!(
        inventory_row(rows, "tf-held")["current_job"]["id"],
        current_a.to_string(),
        "same-org lease still attaches"
    );
    assert_eq!(
        inventory_row(rows, "tf-held")["previous_job"]["id"],
        history_a.to_string(),
        "same-org history still attaches"
    );
    assert_eq!(
        inventory_row(rows, "tf-drifted")["previous_job"],
        Value::Null,
        "cross-org attached jobs do not leak"
    );
    let (status, pinned_a) = f
        .get(
            &pinned,
            &format!("/api/v1/provisioners?organization_id={org_a}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{pinned_a}");
    assert_eq!(pinned_a.as_array().expect("rows").len(), 2);
    let (status, denied_b) = f
        .get(
            &pinned,
            &format!("/api/v1/provisioners?organization_id={org_b}"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied_b}");

    // Restricted read scope and empty PAT: the row filter projects nothing
    // and the explicit organization precheck answers a 403, not an empty
    // success, for an organization the scope cannot address.
    let audit_read = f.owner_pat(&["audit_log:read"]).await;
    let empty_pat = f.owner_pat(&[]).await;
    for bearer in [&audit_read, &empty_pat] {
        let (status, body) = f.get(bearer, "/api/v1/provisioners").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.as_array().expect("rows").is_empty(), "rows: {body}");
        let (status, body) = f
            .get(
                bearer,
                &format!("/api/v1/provisioners?organization_id={org_a}"),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }

    // A site-level explicit deny outranks the injected owner wildcard
    // within the level: rows hide and organization prechecks 403 for the
    // session and for the full-scope owner PAT alike (roles deny).
    let deny_role = f.deny_owner_organization_read().await;
    let (status, denied) = f.get(&f.owner.token, "/api/v1/provisioners").await;
    assert_eq!(status, StatusCode::OK, "{denied}");
    assert!(denied.as_array().expect("rows").is_empty(), "{denied}");
    let (status, denied) = f
        .get(
            &f.owner.token,
            &format!("/api/v1/provisioners?organization_id={org_a}"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
    let (status, denied) = f.get(&full_pat, "/api/v1/provisioners").await;
    assert_eq!(status, StatusCode::OK, "{denied}");
    assert!(denied.as_array().expect("rows").is_empty(), "{denied}");

    // Removing the deny restores the full owner view.
    f.remove_role(deny_role).await;
    let (status, restored) = f.get(&f.owner.token, "/api/v1/provisioners").await;
    assert_eq!(status, StatusCode::OK, "{restored}");
    assert_eq!(restored, session, "deny removal restores the owner view");

    f.finish().await;
}

/// The `ids`/`tags`/`initiator`/multi-status filters bind through the same
/// static statement as kind/org/cursor: repeated and comma-separated values
/// agree, tag maps match by JSONB containment (supersets match, missing
/// pairs do not), initiator pins one `initiator_id`, every malformed value
/// is a 400, and the queue-sequence cursor survives filter narrowing — the
/// keyset is the queue, not the filtered subset.
#[tokio::test]
async fn provisioner_job_filters_bind_ids_tags_and_initiators() {
    let Some(f) = Fixture::start("provisioner_jobs_filters").await else {
        return;
    };

    // Seeded oldest → newest; the list is newest-first by queue sequence.
    let dry_run = f
        .seed_tagged_job(
            f.organization_id,
            f.owner.id,
            "template_version_dry_run",
            "{}",
        )
        .await;
    let eu_gold = f
        .seed_tagged_job(
            f.organization_id,
            f.owner.id,
            "workspace_build",
            r#"{"region":"eu","tier":"gold"}"#,
        )
        .await;
    // `eu` is claimed (running): the pending-only expectations below prove
    // the status filter actually excludes rows.
    let eu = f
        .seed_job(
            f.organization_id,
            f.owner.id,
            "workspace_build",
            true,
            false,
        )
        .await;
    sqlx::query("UPDATE provisioner_jobs SET tags = '{\"region\":\"eu\"}'::jsonb WHERE id = $1")
        .bind(eu)
        .execute(&f.pool)
        .await
        .expect("eu tags");
    let us = f
        .seed_tagged_job(
            f.organization_id,
            f.peer.id,
            "workspace_build",
            r#"{"region":"us"}"#,
        )
        .await;
    let foreign = f
        .seed_tagged_job(
            f.other_organization_id,
            f.outsider.id,
            "workspace_build",
            r#"{"region":"eu"}"#,
        )
        .await;
    let eu_gold_bigger = f
        .seed_tagged_job(
            f.organization_id,
            f.owner.id,
            "workspace_build",
            r#"{"region":"eu","tier":"gold","arch":"v2"}"#,
        )
        .await;
    let s = |id: Uuid| id.to_string();

    // Multi-status any-of, comma-separated, across the owner's whole view.
    let (status, page) = f
        .send(
            &f.owner,
            "GET",
            "/api/v1/provisioner-jobs?status=pending,failed",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(
        page_ids(&page),
        [s(eu_gold_bigger), s(foreign), s(us), s(eu_gold), s(dry_run),],
        "the claimed `eu` job is not pending: {page}"
    );

    // Multi-kind, repeated: every seeded row is one of the two kinds.
    let (status, page) = f
        .send(
            &f.owner,
            "GET",
            "/api/v1/provisioner-jobs?kind=workspace_build&kind=template_version_dry_run",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page_ids(&page).len(), 6);

    // ids: comma-separated and repeated forms agree; only named rows return,
    // newest first regardless of the order the ids arrived in.
    let (status, page) = f
        .send(
            &f.owner,
            "GET",
            &format!("/api/v1/provisioner-jobs?ids={eu},{us}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page_ids(&page), [s(us), s(eu)]);
    let (status, page) = f
        .send(
            &f.owner,
            "GET",
            &format!("/api/v1/provisioner-jobs?ids={us}&ids={eu}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page_ids(&page), [s(us), s(eu)], "repeated ids: {page}");

    // Exact tag containment: the requested map must be contained in the
    // job's tags. A superset job still matches; a job missing any pair does
    // not.
    let (status, page) = f
        .send(&f.owner, "GET", "/api/v1/provisioner-jobs?tags=region=eu")
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(
        page_ids(&page),
        [s(eu_gold_bigger), s(foreign), s(eu), s(eu_gold)]
    );
    let (status, page) = f
        .send(
            &f.owner,
            "GET",
            "/api/v1/provisioner-jobs?tags=region=eu,tier=gold",
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(
        page_ids(&page),
        [s(eu_gold_bigger), s(eu_gold)],
        "jobs without tier=gold drop out: {page}"
    );

    // Initiator pins one `initiator_id` and composes with other filters.
    let (status, page) = f
        .send(
            &f.owner,
            "GET",
            &format!("/api/v1/provisioner-jobs?initiator={}", f.peer.id),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page_ids(&page), [s(us)]);
    let (status, page) = f
        .send(
            &f.owner,
            "GET",
            &format!(
                "/api/v1/provisioner-jobs?initiator={}&tags=region=eu,status=pending",
                f.owner.id
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(
        page_ids(&page),
        [s(eu_gold_bigger), s(eu_gold)],
        "the running `eu` job drops out of the pending set: {page}"
    );

    // Malformed multi-value and scalar inputs are 400s, not silent misses.
    for query in [
        "ids=nonsense",
        &format!("ids={eu},soon"),
        "tags=nonsense",
        "tags=region=",
        "tags==eu",
        "initiator=nonsense",
        "status=pending,queued",
        "kind=workspace_build,build",
        "limit=101",
    ] {
        let (status, body) = f
            .send(
                &f.owner,
                "GET",
                &format!("/api/v1/provisioner-jobs?{query}"),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
    }

    // Cursor stability: a cursor opened on the unfiltered queue keeps
    // walking the same keyset when the next request adds filters — the
    // cursor is the queue sequence, not a position in the filtered subset.
    let (status, first) = f
        .send(&f.owner, "GET", "/api/v1/provisioner-jobs?limit=2")
        .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(page_ids(&first), [s(eu_gold_bigger), s(foreign)]);
    let cursor = first["next_cursor"].as_str().expect("cursor");
    let (status, page) = f
        .send(
            &f.owner,
            "GET",
            &format!("/api/v1/provisioner-jobs?limit=2&after={cursor}&status=pending"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(
        page_ids(&page),
        [s(eu_gold), s(dry_run)],
        "pending rows strictly older than the cursor: {page}"
    );
    assert!(
        page["next_cursor"].is_null(),
        "the narrowed walk drains the queue without stranding: {page}"
    );

    f.finish().await;
}

/// PI-02 mirrored onto `GET /provisioner-jobs`: the organization precheck is
/// a plain `authz.require` with the credential scope attached and no
/// deployment-owner shortcut. A full-scope owner PAT rides the site
/// wildcard byte-for-byte; a read PAT sees the same rows but cannot cancel;
/// an organization-pinned PAT answers org prechecks but no rows (rows ask
/// the job-id question); a job-pinned PAT sees exactly its pinned row and
/// cannot address the organization at all; restricted and empty PATs see
/// nothing and take explicit 403s on the precheck.
#[tokio::test]
async fn provisioner_job_list_ceilings_follow_the_owner_pat_scope() {
    let Some(f) = Fixture::start("provisioner_jobs_ceilings").await else {
        return;
    };
    let org_a = f.organization_id;
    let org_b = f.other_organization_id;

    let job_a1 = f
        .seed_job(org_a, f.owner.id, "workspace_build", false, false)
        .await;
    let job_a2 = f
        .seed_job(org_a, f.owner.id, "workspace_build", false, false)
        .await;
    let job_b = f
        .seed_job(org_b, f.outsider.id, "workspace_build", false, false)
        .await;
    let s = |id: Uuid| id.to_string();

    // Owner session: the site wildcard opens both organizations.
    let (status, session) = f.get(&f.owner.token, "/api/v1/provisioner-jobs").await;
    assert_eq!(status, StatusCode::OK, "{session}");
    assert_eq!(page_ids(&session), [s(job_b), s(job_a2), s(job_a1)]);

    // Full-scope owner PAT (`libredev:all`, no allow-list): byte-identical.
    let full_pat = f.owner_pat(&["libredev:all"]).await;
    let (status, full) = f.get(&full_pat, "/api/v1/provisioner-jobs").await;
    assert_eq!(status, StatusCode::OK, "{full}");
    assert_eq!(full, session, "full-scope owner PAT regains the owner view");

    // Read-only owner PAT: same reads through the scope intersection …
    let read_pat = f.owner_pat(&["read"]).await;
    let (status, read) = f.get(&read_pat, "/api/v1/provisioner-jobs").await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read, session, "read PAT regains the owner view");
    // … but a read scope never reaches the cancel mutation: 403 (visible),
    // and the row stays pending.
    let read_actor = Actor {
        id: f.owner.id,
        token: read_pat.clone(),
    };
    let (status, body) = f
        .send(
            &read_actor,
            "POST",
            &format!("/api/v1/provisioner-jobs/{job_a1}/cancel"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        f.job_state(job_a1).await,
        ("pending".to_owned(), false, false)
    );

    // Organization-pinned owner PAT: the pinned organization answers the
    // precheck (its own org and no other), while the rows themselves ask the
    // job-id question the pin cannot address — an empty page, not a leak.
    let org_pinned = f.owner_pat(&["read", &format!("resource:{org_a}")]).await;
    let (status, unfiltered) = f.get(&org_pinned, "/api/v1/provisioner-jobs").await;
    assert_eq!(status, StatusCode::OK, "{unfiltered}");
    assert!(
        page_ids(&unfiltered).is_empty(),
        "an org pin does not address job rows: {unfiltered}"
    );
    let (status, pinned_a) = f
        .get(
            &org_pinned,
            &format!("/api/v1/provisioner-jobs?organization_id={org_a}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{pinned_a}");
    assert!(page_ids(&pinned_a).is_empty());
    let (status, denied_b) = f
        .get(
            &org_pinned,
            &format!("/api/v1/provisioner-jobs?organization_id={org_b}"),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied_b}");
    let (status, _) = f
        .get(&org_pinned, &format!("/api/v1/provisioner-jobs/{job_a1}"))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "row stays invisible");

    // Job-pinned owner PAT: exactly the pinned row is visible; the pinned
    // row's own organization is still unaddressable by the precheck, so an
    // explicit `organization_id` answers a fail-closed 403.
    let job_pinned = f.owner_pat(&["read", &format!("resource:{job_a1}")]).await;
    let (status, pinned) = f.get(&job_pinned, "/api/v1/provisioner-jobs").await;
    assert_eq!(status, StatusCode::OK, "{pinned}");
    assert_eq!(page_ids(&pinned), [s(job_a1)], "exactly the pinned row");
    let (status, detail) = f
        .get(&job_pinned, &format!("/api/v1/provisioner-jobs/{job_a1}"))
        .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let (status, _) = f
        .get(&job_pinned, &format!("/api/v1/provisioner-jobs/{job_a2}"))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, denied_org) = f
        .get(
            &job_pinned,
            &format!("/api/v1/provisioner-jobs?organization_id={org_a}"),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a row pin does not address the organization: {denied_org}"
    );

    // Restricted and empty owner PATs: the row filter projects nothing and
    // every organization precheck answers a 403, never an empty success.
    let audit_read = f.owner_pat(&["audit_log:read"]).await;
    let empty_pat = f.owner_pat(&[]).await;
    for bearer in [&audit_read, &empty_pat] {
        let (status, body) = f.get(bearer, "/api/v1/provisioner-jobs").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(page_ids(&body).is_empty(), "rows: {body}");
        for organization in [org_a, org_b] {
            let (status, body) = f
                .get(
                    bearer,
                    &format!("/api/v1/provisioner-jobs?organization_id={organization}"),
                )
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        }
    }

    f.finish().await;
}

/// Gate-68 ceiling on the generic cancel route: a `workspace_build` job
/// requires BOTH the `provisioner_job` update ceiling and the authoritative
/// parent `workspace` update ceiling. `provisioner_job` read+update alone is
/// the visible-refusal `403` with the row untouched; adding the parent
/// workspace grant lets the cooperative cancel proceed. Non-`workspace_build`
/// kinds keep the single-ceiling behavior (the import job below is canceled
/// by the same job-grant-only actor), and an unresolvable build row stays a
/// fail-closed `503` for a fully job-granted actor (the parent is unknown,
/// so its ceiling cannot be evaluated — never defaulted).
#[tokio::test]
async fn provisioner_job_cancel_requires_the_parent_workspace_ceiling() {
    let Some(f) = Fixture::start("provisioner_jobs_cancel_ws_ceiling").await else {
        return;
    };
    let claimed = f
        .seed_workspace_build_job(f.organization_id, f.owner.id, true, false)
        .await;
    let import = f
        .seed_job(f.organization_id, f.owner.id, "template_version_import", true, false)
        .await;
    let orphan = f
        .seed_job(f.organization_id, f.owner.id, "workspace_build", true, false)
        .await;
    f.grant(&f.peer, f.organization_id, "provisioner_job", &["read", "update"])
        .await;

    // Job ceiling only: visible refusal, zero side effects.
    let (status, body) = f
        .send(&f.peer, "POST", &format!("/api/v1/provisioner-jobs/{claimed}/cancel"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        f.job_state(claimed).await,
        ("running".to_owned(), false, false),
        "the missing workspace ceiling must cancel nothing"
    );

    // Same actor, different policy family: the import job keeps the
    // single-ceiling behavior, byte-identical to before the gate.
    let (status, job) = f
        .send(&f.peer, "POST", &format!("/api/v1/provisioner-jobs/{import}/cancel"))
        .await;
    assert_eq!(status, StatusCode::OK, "{job}");
    assert_eq!(job["status"], "canceling");

    // Same actor, `workspace_build` kind with no resolvable parent: the
    // ceiling cannot be evaluated, so the route fails closed with 503.
    let (status, body) = f
        .send(&f.peer, "POST", &format!("/api/v1/provisioner-jobs/{orphan}/cancel"))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        f.job_state(orphan).await,
        ("running".to_owned(), false, false),
        "an unknown parent must cancel nothing"
    );

    // Parent workspace grant added: both ceilings pass and the cooperative
    // cancel proceeds.
    f.grant(&f.peer, f.organization_id, "workspace", &["update"])
        .await;
    let (status, job) = f
        .send(&f.peer, "PATCH", &format!("/api/v1/provisioner-jobs/{claimed}/cancel"))
        .await;
    assert_eq!(status, StatusCode::OK, "{job}");
    assert_eq!(job["status"], "canceling");
    assert_eq!(
        f.job_state(claimed).await,
        ("canceling".to_owned(), false, true)
    );

    f.finish().await;
}

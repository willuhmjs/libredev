//! Real-PostgreSQL integration tests for provisioner-tag intake on the
//! template import and dry-run paths (`templates::job_tags`).
//!
//! These tests pin what a tagged daemon actually acquires: the exact
//! `provisioner_jobs.tags` row persisted behind each API shape — omitted
//! field (inherit), explicit override, and explicit empty map — plus the
//! reserved-owner spoof refusal (no job or file row exists afterwards),
//! active-version inheritance with reserved-pair re-pinning, and the
//! cross-organization isolation of every tag path. The dry-run
//! matched-provisioners diagnostic is asserted against the persisted row so
//! the observable "which daemons can claim this job" answer covers the
//! stamped tags, not just whatever the caller submitted.
//!
//! Run with: `cargo test -p libredev-server --test template_provisioner_tags_pg`

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::authn::AuthService;
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, InMemoryAuthStore, Role};
use libredev_server::authn::tokens::TokenHasher;
use libredev_server::templates::templates_routes;
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const ORG_DEFAULT: &str = r#"{"scope": "organization", "owner": ""}"#;

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    app: Router,
    /// Full-scope session for the org A template creator.
    creator: String,
    /// Full-scope session for a second org A member.
    peer: String,
    /// Full-scope session for the org B template creator.
    outsider: String,
    creator_id: Uuid,
    peer_id: Uuid,
    outsider_id: Uuid,
    org_a: Uuid,
    org_b: Uuid,
    /// Org A template (no active version yet).
    template_a: Uuid,
    /// Org B template (no active version yet).
    template_b: Uuid,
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
        let service = AuthService::with_hashers(
            auth_store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            TokenHasher::test_default(),
        );

        let creator = auth_store
            .create_user("ada@example.com", "ada", "not-a-hash", Role::Member)
            .await
            .expect("create creator");
        let peer = auth_store
            .create_user("dan@example.com", "dan", "not-a-hash", Role::Member)
            .await
            .expect("create peer");
        let outsider = auth_store
            .create_user("bob@example.com", "bob", "not-a-hash", Role::Member)
            .await
            .expect("create outsider");
        let creator_id = creator.id;
        let peer_id = peer.id;
        let outsider_id = outsider.id;
        let creator_session = service
            .issue_session(&creator, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("creator session")
            .token;
        let peer_session = service
            .issue_session(&peer, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("peer session")
            .token;
        let outsider_session = service
            .issue_session(&outsider, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("outsider session")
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

        let template_a: Uuid = sqlx::query_scalar(
            "INSERT INTO templates (organization_id, name, provisioner, created_by) \
             VALUES ($1, 'alpha-docker', 'terraform'::provisioner_type, $2) RETURNING id",
        )
        .bind(org_a)
        .bind(creator.id)
        .fetch_one(&pool)
        .await
        .expect("seed org A template");
        let template_b: Uuid = sqlx::query_scalar(
            "INSERT INTO templates (organization_id, name, provisioner, created_by) \
             VALUES ($1, 'beta-docker', 'terraform'::provisioner_type, $2) RETURNING id",
        )
        .bind(org_b)
        .bind(outsider.id)
        .fetch_one(&pool)
        .await
        .expect("seed org B template");

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                templates_routes().layer(AddExtensionLayer::new(service)),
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
            creator_id,
            peer_id,
            outsider_id,
            org_a,
            org_b,
            template_a,
            template_b,
        })
    }

    /// Succeeded import + version with the given persisted job tags; returns
    /// the version id. Mirrors the control-suite seed so dry runs clear the
    /// succeeded-import and archive gates.
    async fn seed_version(&self, template: Uuid, org: Uuid, name: &str, tags: Value) -> Uuid {
        let initiator = if org == self.org_a {
            self.creator_id
        } else {
            self.outsider_id
        };
        let job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO provisioner_jobs (organization_id, initiator_id, initiator_kind, \
             initiator_name, job_type, provisioner, tags, input, completed_at) \
             VALUES ($1, $2, 'human', 'seed', 'template_version_import', \
                     'terraform'::provisioner_type, $3, '{}'::jsonb, now()) \
             RETURNING id",
        )
        .bind(org)
        .bind(initiator)
        .bind(tags)
        .fetch_one(&self.pool)
        .await
        .expect("seed import job");
        sqlx::query_scalar(
            "INSERT INTO template_versions (template_id, organization_id, name, message, \
             readme, created_by, import_job_id) \
             VALUES ($1, $2, $3, '', '', $4, $5) RETURNING id",
        )
        .bind(template)
        .bind(org)
        .bind(name)
        .bind(initiator)
        .bind(job_id)
        .fetch_one(&self.pool)
        .await
        .expect("seed version")
    }

    async fn set_active(&self, template: Uuid, version: Uuid) {
        sqlx::query("UPDATE templates SET active_version_id = $2 WHERE id = $1")
            .bind(template)
            .bind(version)
            .execute(&self.pool)
            .await
            .expect("activate version");
    }

    async fn job_tags(&self, job_id: Uuid) -> Value {
        sqlx::query_scalar("SELECT tags FROM provisioner_jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(&self.pool)
            .await
            .expect("job tags")
    }

    async fn version_tags(&self, version_id: Uuid) -> Value {
        self.job_tags(
            sqlx::query_scalar("SELECT import_job_id FROM template_versions WHERE id = $1")
                .bind(version_id)
                .fetch_one(&self.pool)
                .await
                .expect("import job id"),
        )
        .await
    }

    async fn count_rows(&self, table: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
            .fetch_one(&self.pool)
            .await
            .expect("count")
    }

    async fn dry_run_job_count(&self) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM provisioner_jobs \
             WHERE job_type = 'template_version_dry_run'",
        )
        .fetch_one(&self.pool)
        .await
        .expect("dry-run count")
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
            .header("x-request-id", "tags-it")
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
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        (status, value)
    }

    async fn finish(self) {
        let Self {
            pg, fresh, pool, ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
        drop(pg);
    }
}

fn organization_default() -> Value {
    serde_json::from_str(ORG_DEFAULT).expect("static")
}

/// An omitted `provisioner_tags` field keeps the historical behavior exactly:
/// the dry-run row carries the version's import tags, re-pinned to the
/// submitter, and the response view echoes them.
#[tokio::test]
async fn omitted_dry_run_tags_inherit_the_import_row() {
    let Some(f) = Fixture::start("tags_dry_run_inherit").await else {
        return;
    };
    let inherited = json!({"scope": "organization", "owner": "", "region": "eu"});
    let version = f
        .seed_version(f.template_a, f.org_a, "v1", inherited.clone())
        .await;
    let (status, job) = f
        .send(
            &f.creator,
            "POST",
            &format!("/api/v1/versions/{version}/dry-run"),
            Some(json!({ "workspace_name": "preview" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{job}");
    assert_eq!(job["tags"], inherited, "view echoes the persisted row");
    let job_id = Uuid::parse_str(job["id"].as_str().expect("id")).expect("job id");
    assert_eq!(f.job_tags(job_id).await, inherited);
    f.finish().await;
}

/// An explicit map overrides inheritance; an explicit empty map is the wire
/// spelling of the organization default and never inherits the richer row.
#[tokio::test]
async fn explicit_dry_run_tags_override_inheritance() {
    let Some(f) = Fixture::start("tags_dry_run_override").await else {
        return;
    };
    let version = f
        .seed_version(
            f.template_a,
            f.org_a,
            "v1",
            json!({"scope": "organization", "owner": "", "region": "eu"}),
        )
        .await;
    let path = format!("/api/v1/versions/{version}/dry-run");

    let (status, job) = f
        .send(
            &f.creator,
            "POST",
            &path,
            Some(json!({ "workspace_name": "a", "provisioner_tags": {"tier": "gold"} })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{job}");
    let job_id = Uuid::parse_str(job["id"].as_str().expect("id")).expect("job id");
    assert_eq!(
        f.job_tags(job_id).await,
        json!({"scope": "organization", "owner": "", "tier": "gold"}),
        "override drops the inherited region and re-pins the reserved pair"
    );

    let (status, job) = f
        .send(
            &f.creator,
            "POST",
            &path,
            Some(json!({ "workspace_name": "b", "provisioner_tags": {} })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{job}");
    let job_id = Uuid::parse_str(job["id"].as_str().expect("id")).expect("job id");
    assert_eq!(f.job_tags(job_id).await, organization_default());
    f.finish().await;
}

/// A submitted foreign `owner` is a spoofing claim: it refuses with a
/// field-scoped 400 before the job exists; a malformed scope fails closed
/// too; the submitter's own uuid is not a spoof and pins user scope.
#[tokio::test]
async fn reserved_owner_spoofing_refuses_before_the_job_exists() {
    let Some(f) = Fixture::start("tags_spoof").await else {
        return;
    };
    let version = f
        .seed_version(
            f.template_a,
            f.org_a,
            "v1",
            json!({"scope": "organization", "owner": ""}),
        )
        .await;
    let path = format!("/api/v1/versions/{version}/dry-run");
    let before = f.dry_run_job_count().await;

    for (body, field) in [
        (
            json!({"workspace_name": "a", "provisioner_tags":
                   {"scope": "user", "owner": f.peer_id.to_string()}}),
            "provisioner_tags.owner",
        ),
        (
            json!({"workspace_name": "b", "provisioner_tags":
                   {"owner": f.peer_id.to_string()}}),
            "provisioner_tags.owner",
        ),
        (
            json!({"workspace_name": "c", "provisioner_tags": {"scope": "production"}}),
            "provisioner_tags.scope",
        ),
    ] {
        let (status, reply) = f.send(&f.creator, "POST", &path, Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
        assert_eq!(
            reply["validations"][0]["field"].as_str(),
            Some(field),
            "{reply}"
        );
    }
    assert_eq!(
        f.dry_run_job_count().await,
        before,
        "refusals create no job"
    );

    // The submitter's own owner claim is consistent, not a spoof, and pins
    // user scope to themselves — only their user daemons may claim the job.
    let (status, job) = f
        .send(
            &f.creator,
            "POST",
            &path,
            Some(json!({"workspace_name": "mine", "provisioner_tags":
                        {"scope": "user", "owner": f.creator_id.to_string()}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{job}");
    let job_id = Uuid::parse_str(job["id"].as_str().expect("id")).expect("job id");
    assert_eq!(
        f.job_tags(job_id).await,
        json!({"scope": "user", "owner": f.creator_id.to_string()}),
        "a consistent own-claim pins user scope to the submitter"
    );
    f.finish().await;
}

/// Import tag intake: the durable default without an active version, active-
/// version inheritance (including re-pinning a user-scope owner to the new
/// submitter), explicit override, and the spoof refusal leaving no version,
/// job, or example-push file row behind.
#[tokio::test]
async fn import_tags_inherit_the_active_version_and_refuse_spoofs() {
    let Some(f) = Fixture::start("tags_import").await else {
        return;
    };
    let import_path = format!("/api/v1/templates/{}/versions", f.template_a);

    // No active version yet: the omitted field keeps the durable store's
    // organization default exactly (no stamp write at all).
    let (status, created) = f
        .send(
            &f.creator,
            "POST",
            &import_path,
            Some(
                json!({"example_id": libredev_server::templates::DOCKER_LOCAL_ID,
                        "name": "v-default"}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let default_version = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    assert_eq!(
        f.version_tags(default_version).await,
        organization_default()
    );

    // Make a user-scoped (peer-owned) tagged version active; the next omit
    // inherits the custom keys but re-pins the owner to the importer.
    let active = f
        .seed_version(
            f.template_a,
            f.org_a,
            "v-active",
            json!({"scope": "user", "owner": f.peer_id.to_string(), "region": "eu"}),
        )
        .await;
    f.set_active(f.template_a, active).await;
    let (status, created) = f
        .send(
            &f.creator,
            "POST",
            &import_path,
            Some(
                json!({"example_id": libredev_server::templates::DOCKER_LOCAL_ID,
                        "name": "v-inherit"}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let inherited = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    assert_eq!(
        f.version_tags(inherited).await,
        json!({"scope": "user", "owner": f.creator_id.to_string(), "region": "eu"}),
        "inheritance re-pins the reserved pair to the importer, keeping custom keys"
    );

    // An explicit override beats the active version.
    let (status, created) = f
        .send(
            &f.creator,
            "POST",
            &import_path,
            Some(
                json!({"example_id": libredev_server::templates::DOCKER_LOCAL_ID,
                        "name": "v-override",
                        "provisioner_tags": {}}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let overridden = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    assert_eq!(f.version_tags(overridden).await, organization_default());

    // A spoofed owner refuses before the tag intake boundary: no version,
    // no import job, and no example-push file row were persisted.
    let versions_before = f.count_rows("template_versions").await;
    let files_before = f.count_rows("files").await;
    let (status, reply) = f
        .send(
            &f.creator,
            "POST",
            &import_path,
            Some(
                json!({"example_id": libredev_server::templates::DOCKER_LOCAL_ID,
                        "name": "v-spoof",
                        "provisioner_tags":
                            {"scope": "user", "owner": f.peer_id.to_string()}}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
    assert_eq!(
        reply["validations"][0]["field"].as_str(),
        Some("provisioner_tags.owner"),
        "{reply}"
    );
    assert_eq!(f.count_rows("template_versions").await, versions_before);
    assert_eq!(f.count_rows("files").await, files_before);
    f.finish().await;
}

/// Tag reads and writes never cross organizations: an org B caller cannot
/// reach an org A version at all, and each template inherits only its own
/// active version's tags.
#[tokio::test]
async fn tag_workflows_keep_organizations_isolated() {
    let Some(f) = Fixture::start("tags_isolation").await else {
        return;
    };
    let a_version = f
        .seed_version(
            f.template_a,
            f.org_a,
            "v1",
            json!({"scope": "organization", "owner": "", "region": "org-a"}),
        )
        .await;
    let b_version = f
        .seed_version(
            f.template_b,
            f.org_b,
            "v1",
            json!({"scope": "organization", "owner": "", "region": "org-b"}),
        )
        .await;
    f.set_active(f.template_a, a_version).await;
    f.set_active(f.template_b, b_version).await;

    // Cross-org dry-run of the org A version is existence-hidden, whatever
    // tags the caller tries to carry.
    let (status, _) = f
        .send(
            &f.outsider,
            "POST",
            &format!("/api/v1/versions/{a_version}/dry-run"),
            Some(json!({"workspace_name": "sneak",
                        "provisioner_tags": {"region": "org-a"}})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Cross-org import into the org A template is existence-hidden too.
    let (status, _) = f
        .send(
            &f.outsider,
            "POST",
            &format!("/api/v1/templates/{}/versions", f.template_a),
            Some(
                json!({"example_id": libredev_server::templates::DOCKER_LOCAL_ID,
                        "provisioner_tags": {"region": "org-b"}}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A same-organization peer inherits the same org A tags: isolation is
    // per-organization, not per-user.
    let (status, job) = f
        .send(
            &f.peer,
            "POST",
            &format!("/api/v1/versions/{a_version}/dry-run"),
            Some(json!({ "workspace_name": "peer-preview" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{job}");
    assert_eq!(job["tags"]["region"], "org-a");
    assert_eq!(job["tags"]["owner"], "");
    // The owner floor lets the creator plan as well.
    let (status, job) = f
        .send(
            &f.creator,
            "POST",
            &format!("/api/v1/versions/{a_version}/dry-run"),
            Some(json!({ "workspace_name": "preview" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{job}");
    assert_eq!(job["tags"]["region"], "org-a");

    // Each template's import inherits exactly its own active version's tags.
    let (status, created) = f
        .send(
            &f.creator,
            "POST",
            &format!("/api/v1/templates/{}/versions", f.template_a),
            Some(json!({"example_id": libredev_server::templates::DOCKER_LOCAL_ID})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let a_import = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    assert_eq!(f.version_tags(a_import).await["region"], "org-a");

    let (status, created) = f
        .send(
            &f.outsider,
            "POST",
            &format!("/api/v1/templates/{}/versions", f.template_b),
            Some(json!({"example_id": libredev_server::templates::DOCKER_LOCAL_ID})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let b_import = Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid");
    assert_eq!(f.version_tags(b_import).await["region"], "org-b");
    f.finish().await;
}

/// The acquisition-relevant predicate on the persisted row: the matched-
/// provisioner diagnostic counts only daemons whose tags contain the job's
/// *effective* (server-pinned, possibly overridden) tags — the same
/// containment the provisionerd claim store applies when a daemon acquires.
#[tokio::test]
async fn matched_provisioners_track_the_effective_tags() {
    let Some(f) = Fixture::start("tags_matched").await else {
        return;
    };
    let version = f
        .seed_version(
            f.template_a,
            f.org_a,
            "v1",
            json!({"scope": "organization", "owner": "", "region": "eu"}),
        )
        .await;
    // Override away the inherited region and route to `tier=gold` instead.
    let (status, job) = f
        .send(
            &f.creator,
            "POST",
            &format!("/api/v1/versions/{version}/dry-run"),
            Some(json!({"workspace_name": "preview",
                        "provisioner_tags": {"tier": "gold"}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{job}");
    let job_id = Uuid::parse_str(job["id"].as_str().expect("id")).expect("job id");
    let matched_path = format!("/api/v1/versions/{version}/dry-run/{job_id}/matched-provisioners");

    let seed_daemon = |name: &str, tags: Value| {
        let pool = f.pool.clone();
        let org = f.org_a;
        async move {
            sqlx::query(
                "INSERT INTO provisioners \
                 (organization_id, name, provisioners, tags, status, last_seen_at) \
                 VALUES ($1, $2, ARRAY['terraform'::provisioner_type], $3, 'idle', now())",
            )
            .bind(org)
            .bind(name)
            .bind(tags)
            .execute(&pool)
            .await
            .expect("seed daemon");
        }
    };
    seed_daemon(
        "gold",
        json!({"scope": "organization", "owner": "", "tier": "gold", "region": "eu"}),
    )
    .await;
    seed_daemon(
        "eu-only",
        json!({"scope": "organization", "owner": "", "region": "eu"}),
    )
    .await;

    let (status, matched) = f.send(&f.creator, "GET", &matched_path, None).await;
    assert_eq!(status, StatusCode::OK, "{matched}");
    assert_eq!(matched["count"], 1, "the override retargets acquisition");
    assert_eq!(matched["available"], 1);
    f.finish().await;
}

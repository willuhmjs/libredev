//! Real-PostgreSQL route tests for `GET /versions/{version_id}/resources`.
//! The projection comes only from the version's own completed import job;
//! no workspace or build rows are needed.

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
    Amr, AuthMethod, AuthStore, InMemoryAuthStore, NewToken, Role, TokenKind, resource_scope_entry,
};
use libredev_server::authn::tokens::{self, TokenHasher};
use libredev_server::authorization::invalidate_role_cache;
use libredev_server::templates::templates_routes;
use prost::Message as _;
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const METADATA_CANARY: &str = "route-metadata-canary";
const ENV_CANARY: &str = "route-env-canary";

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    app: Router,
    creator: String,
    peer: String,
    outsider: String,
    bare_pat: String,
    restricted_pat: String,
    peer_id: Uuid,
    org_a: Uuid,
    template_id: Uuid,
    other_template_id: Uuid,
    version_ready: Uuid,
    other_version: Uuid,
    version_pending: Uuid,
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
            .max_connections(10)
            .connect(&fresh.url)
            .await
            .expect("connect pool");
        let migrations = bundled_migrations().expect("load migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let config = libredev_config::Deployment::default();
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let token_hasher = TokenHasher::test_default();
        let service = AuthService::with_hashers(
            auth_store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            token_hasher.clone(),
        );
        let creator = auth_store
            .create_user("ada@example.com", "ada", "not-used", Role::Member)
            .await
            .expect("creator");
        let peer = auth_store
            .create_user("dan@example.com", "dan", "not-used", Role::Member)
            .await
            .expect("peer");
        let outsider = auth_store
            .create_user("bob@example.com", "bob", "not-used", Role::Member)
            .await
            .expect("outsider");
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
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'alpha'), ($2, 'beta')")
            .bind(org_a)
            .bind(org_b)
            .execute(&pool)
            .await
            .expect("organizations");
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
        .expect("users");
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
        .expect("memberships");

        let (pat_id, pat_secret, bare_pat) = tokens::mint("pat").expect("mint pat");
        auth_store
            .create_token(
                &pat_id,
                NewToken {
                    user_id: creator.id,
                    kind: TokenKind::Pat,
                    hashed_secret: token_hasher.hash_secret(&pat_secret).expect("hash pat"),
                    scopes: Vec::new(),
                    name: "resources-bare".to_owned(),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method: AuthMethod::Password,
                    amr: Amr::PWD,
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("bare pat");

        let template_id = seed_template(&pool, org_a, creator.id, "alpha").await;
        let other_template_id = seed_template(&pool, org_a, creator.id, "beta").await;
        let version_ready = seed_version(
            &pool,
            org_a,
            creator.id,
            template_id,
            "v1",
            true,
            Some(import_payload("alpha-main")),
        )
        .await;
        let other_version = seed_version(
            &pool,
            org_a,
            creator.id,
            other_template_id,
            "v1",
            true,
            Some(import_payload("beta-main")),
        )
        .await;
        let version_pending = seed_version(
            &pool,
            org_a,
            creator.id,
            template_id,
            "pending",
            false,
            None,
        )
        .await;

        let (restricted_id, restricted_secret, restricted_pat) =
            tokens::mint("pat").expect("mint restricted pat");
        auth_store
            .create_token(
                &restricted_id,
                NewToken {
                    user_id: creator.id,
                    kind: TokenKind::Pat,
                    hashed_secret: token_hasher
                        .hash_secret(&restricted_secret)
                        .expect("hash restricted pat"),
                    scopes: vec!["read".to_owned(), resource_scope_entry(other_template_id)],
                    name: "resources-restricted".to_owned(),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method: AuthMethod::Password,
                    amr: Amr::PWD,
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("restricted pat");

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
            bare_pat,
            restricted_pat,
            peer_id: peer.id,
            org_a,
            template_id,
            other_template_id,
            version_ready,
            other_version,
            version_pending,
        })
    }

    async fn send(&self, token: Option<&str>, path: &str) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method("GET")
            .uri(path)
            .header("x-request-id", "version-resources-it");
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let response = self
            .app
            .clone()
            .oneshot(builder.body(Body::empty()).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body");
        let value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, value)
    }

    async fn grant_template_read(&self) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(self.org_a)
            .bind(format!("resources-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("role");
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
             VALUES ($1, 'org', 'allow', 'template', 'read')",
        )
        .bind(role_id)
        .execute(&self.pool)
        .await
        .expect("template read grant");
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(self.peer_id)
        .bind(self.org_a)
        .execute(&self.pool)
        .await
        .expect("role assignment");
        invalidate_role_cache();
    }

    async fn finish(self) {
        let Self {
            pg: _pg,
            fresh,
            pool,
            ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }
}

async fn seed_template(
    pool: &sqlx::PgPool,
    organization_id: Uuid,
    creator_id: Uuid,
    name: &str,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO templates (organization_id, name, provisioner, created_by) \
         VALUES ($1, $2, 'terraform', $3) RETURNING id",
    )
    .bind(organization_id)
    .bind(name)
    .bind(creator_id)
    .fetch_one(pool)
    .await
    .expect("template")
}

fn import_payload(resource_name: &str) -> Vec<u8> {
    pb::CompletedJob {
        job_id: String::new(),
        r#type: Some(pb::completed_job::Type::TemplateImport(
            pb::CompletedTemplateImport {
                start_resources: vec![pb::Resource {
                    id: format!("libredev_instance.{resource_name}"),
                    name: resource_name.to_owned(),
                    r#type: "libredev_instance".to_owned(),
                    metadata: vec![pb::ResourceMetadata {
                        key: "secret".to_owned(),
                        value: METADATA_CANARY.to_owned(),
                        sensitive: true,
                        ..Default::default()
                    }],
                    agents: vec![pb::Agent {
                        id: format!("agent-{resource_name}"),
                        name: "main".to_owned(),
                        resource_id: format!("libredev_instance.{resource_name}"),
                        env: std::collections::HashMap::from([(
                            "TOKEN".to_owned(),
                            ENV_CANARY.to_owned(),
                        )]),
                        apps: vec![pb::App {
                            slug: "code".to_owned(),
                            display_name: "Code Server".to_owned(),
                            url: "http://127.0.0.1:8080".to_owned(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            },
        )),
    }
    .encode_to_vec()
}

async fn seed_version(
    pool: &sqlx::PgPool,
    organization_id: Uuid,
    creator_id: Uuid,
    template_id: Uuid,
    name: &str,
    completed: bool,
    payload: Option<Vec<u8>>,
) -> Uuid {
    let job_id: Uuid = sqlx::query_scalar(
        "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, \
         input, workspace_tags, completed_at, terminal_payload) \
         VALUES ($1, $2, 'template_version_import', 'terraform', '{}'::jsonb, \
                 '{}'::jsonb, CASE WHEN $3 THEN now() END, $4) RETURNING id",
    )
    .bind(organization_id)
    .bind(creator_id)
    .bind(completed)
    .bind(payload.unwrap_or_default())
    .fetch_one(pool)
    .await
    .expect("import job");
    sqlx::query_scalar(
        "INSERT INTO template_versions (template_id, organization_id, name, created_by, import_job_id) \
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(template_id)
    .bind(organization_id)
    .bind(name)
    .bind(creator_id)
    .bind(job_id)
    .fetch_one(pool)
    .await
    .expect("version")
}

#[tokio::test]
async fn projects_only_the_versions_own_import_and_masks_declarations() {
    let Some(f) = Fixture::start("version_resources_projection").await else {
        return;
    };
    let path = format!("/api/v1/versions/{}/resources", f.version_ready);
    let (status, body) = f.send(Some(&f.creator), &path).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let resources = body.as_array().expect("resource array");
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0]["name"], "alpha-main");
    assert_eq!(resources[0]["transition"], "start");
    assert_eq!(resources[0]["agents"][0]["name"], "main");
    assert_eq!(resources[0]["agents"][0]["apps"][0]["slug"], "code");
    assert_eq!(resources[0]["metadata"][0]["value"], "[redacted]");
    assert_eq!(
        resources[0]["agents"][0]["environment_variables"]["TOKEN"],
        "***REDACTED***"
    );
    let encoded = body.to_string();
    assert!(!encoded.contains(METADATA_CANARY));
    assert!(!encoded.contains(ENV_CANARY));

    let nested = format!(
        "/api/v1/templates/{}/versions/{}/resources",
        f.template_id, f.version_ready
    );
    let (status, nested_body) = f.send(Some(&f.creator), &nested).await;
    assert_eq!(status, StatusCode::OK, "{nested_body}");
    assert_eq!(nested_body, body);
    let mismatched = format!(
        "/api/v1/templates/{}/versions/{}/resources",
        f.other_template_id, f.version_ready
    );
    let (status, mismatch) = f.send(Some(&f.creator), &mismatched).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{mismatch}");

    // A different template/version has a different payload; no rows leak across
    // template boundaries even though both versions belong to the same caller.
    let (status, other) = f
        .send(
            Some(&f.creator),
            &format!("/api/v1/versions/{}/resources", f.other_version),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{other}");
    assert_eq!(other.as_array().expect("other resources").len(), 1);
    assert_eq!(other[0]["name"], "beta-main");
    assert!(!other.to_string().contains("alpha-main"));

    let (status, pending) = f
        .send(
            Some(&f.creator),
            &format!("/api/v1/versions/{}/resources", f.version_pending),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{pending}");
    let (status, missing) = f
        .send(
            Some(&f.creator),
            &format!("/api/v1/versions/{}/resources", Uuid::now_v7()),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    f.finish().await;
}

#[tokio::test]
async fn route_requires_template_read_and_hides_foreign_organizations() {
    let Some(f) = Fixture::start("version_resources_rbac").await else {
        return;
    };
    let path = format!("/api/v1/versions/{}/resources", f.version_ready);

    let (status, _) = f.send(None, &path).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = f.send(Some(&f.peer), &path).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "same-org membership is not read RBAC"
    );
    let (status, _) = f.send(Some(&f.outsider), &path).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "cross-org existence stays hidden"
    );
    let (status, _) = f.send(Some(&f.bare_pat), &path).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "missing read token scope");
    let (status, _) = f.send(Some(&f.restricted_pat), &path).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "resource allow-list excludes this template"
    );
    let (status, other) = f
        .send(
            Some(&f.restricted_pat),
            &format!("/api/v1/versions/{}/resources", f.other_version),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{other}");
    assert_eq!(other[0]["name"], "beta-main");

    f.grant_template_read().await;
    let (status, body) = f.send(Some(&f.peer), &path).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body[0]["name"], "alpha-main");
    let (status, _) = f.send(Some(&f.outsider), &path).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    f.finish().await;
}

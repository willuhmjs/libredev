//! Real-Postgres coverage for the owner-only workspace favorite lane.
//!
//! The fixture mounts the real workspace router and uses durable SQL audit and
//! export-outbox stores. Workspaces are seeded directly to keep these tests
//! focused on favorite authorization and projection rather than build setup.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::audit::{AuditOutbox, AuditRecorder, SqlAuditStore};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::{AppState, workspaces};
use serde_json::{Value, json};
use sqlx::Row as _;
use sqlx::postgres::PgPoolOptions;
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
    pool: sqlx::PgPool,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    organization_id: Uuid,
    template_id: Uuid,
    owner: Actor,
    delegated_peer: Actor,
    shared_reader: Actor,
    administrator: Actor,
    site_owner: Actor,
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

        let organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'favorite-test')")
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed organization");

        let config = libredev_config::Deployment {
            access_url: Some(url::Url::parse("http://favorites.test/").expect("access url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let owner = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "owner",
            Role::Member,
            &[organization_id],
        )
        .await;
        let delegated_peer = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "delegated",
            Role::Member,
            &[organization_id],
        )
        .await;
        let shared_reader = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "reader",
            Role::Member,
            &[organization_id],
        )
        .await;
        let administrator = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "admin",
            Role::Member,
            &[organization_id],
        )
        .await;
        // A site owner has the built-in site grant but no membership in the
        // workspace's organization. It must still fail the owner check.
        let site_owner = seed_actor(&auth_store, &auth, &pool, "root", Role::Owner, &[]).await;

        let template_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO templates
                 (id, organization_id, name, provisioner, created_by)
             VALUES ($1, $2, 'dev', 'terraform', $3)",
        )
        .bind(template_id)
        .bind(organization_id)
        .bind(owner.id)
        .execute(&pool)
        .await
        .expect("seed template");

        // Give the administrator real organization read/update grants. This
        // makes the test distinguish an owner check from an Update RBAC check.
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(organization_id)
            .bind(format!("favorite-admin-{role_id}"))
            .execute(&pool)
            .await
            .expect("seed administrator role");
        for action in ["read", "update"] {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
                 VALUES ($1, 'org', 'allow', 'workspace', $2)",
            )
            .bind(role_id)
            .bind(action)
            .execute(&pool)
            .await
            .expect("seed administrator grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id)
             VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(administrator.id)
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("assign administrator role");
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
            server,
            organization_id,
            template_id,
            owner,
            delegated_peer,
            shared_reader,
            administrator,
            site_owner,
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

    async fn workspace(&self, name: &str) -> Uuid {
        let workspace_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(workspace_id)
        .bind(self.organization_id)
        .bind(self.owner.id)
        .bind(self.template_id)
        .bind(name)
        .execute(&self.pool)
        .await
        .expect("seed workspace");
        workspace_id
    }

    async fn share(&self, workspace_id: Uuid, actor: &Actor, actions: &[&str]) {
        let acl = json!({ actor.id.to_string(): actions });
        sqlx::query("UPDATE workspaces SET user_acl = user_acl || $2::jsonb WHERE id = $1")
            .bind(workspace_id)
            .bind(acl)
            .execute(&self.pool)
            .await
            .expect("share workspace");
        libredev_server::authorization::invalidate_role_cache();
    }

    async fn request(
        &self,
        actor: &Actor,
        method: reqwest::Method,
        path: &str,
    ) -> (StatusCode, Value) {
        let response = reqwest::Client::new()
            .request(method, format!("http://{}{path}", self.addr))
            .bearer_auth(&actor.token)
            .send()
            .await
            .expect("request");
        let status = response.status();
        let body = response.json().await.unwrap_or(Value::Null);
        (status, body)
    }

    async fn json_of(&self, actor: &Actor, method: reqwest::Method, path: &str) -> Value {
        let (status, body) = self.request(actor, method.clone(), path).await;
        assert!(status.is_success(), "{method} {path} -> {status}: {body}");
        body
    }

    async fn stored_favorite(&self, workspace_id: Uuid) -> bool {
        sqlx::query_scalar("SELECT favorite FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_one(&self.pool)
            .await
            .expect("stored favorite")
    }

    async fn assert_non_owners_forbidden(&self, workspace_id: Uuid) {
        // All of these actors can read the row; the delegated peer and
        // administrator additionally have Update. None may star or unstar it.
        for actor in [
            &self.delegated_peer,
            &self.administrator,
            &self.site_owner,
            &self.shared_reader,
        ] {
            for method in [reqwest::Method::PUT, reqwest::Method::DELETE] {
                let (status, body) = self
                    .request(
                        actor,
                        method.clone(),
                        &format!("/api/v1/workspaces/{workspace_id}/favorite"),
                    )
                    .await;
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{} as {} must be forbidden: {body}",
                    method,
                    actor.id
                );
            }
        }
    }

    async fn favorite_audit_counts(&self, workspace_id: Uuid) -> (i64, i64) {
        let audit: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_logs
             WHERE resource_type = 'workspace' AND resource_id = $1
               AND diff ? 'favorite'",
        )
        .bind(workspace_id.to_string())
        .fetch_one(&self.pool)
        .await
        .expect("favorite audit count");
        let outbox: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_export_outbox o
             JOIN audit_logs a ON a.id = o.audit_id
             WHERE a.resource_type = 'workspace' AND a.resource_id = $1
               AND a.diff ? 'favorite'",
        )
        .bind(workspace_id.to_string())
        .fetch_one(&self.pool)
        .await
        .expect("favorite outbox count");
        (audit, outbox)
    }
}

async fn seed_actor(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &sqlx::PgPool,
    username: &str,
    role: Role,
    organizations: &[Uuid],
) -> Actor {
    let user = auth_store
        .create_user(
            &format!("{username}@example.com"),
            username,
            "not-a-password-hash",
            role,
        )
        .await
        .expect("create auth user");
    let session = auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')")
        .bind(user.id)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .execute(pool)
        .await
        .expect("seed user");
    for organization_id in organizations {
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user.id)
            .bind(organization_id)
            .execute(pool)
            .await
            .expect("seed organization membership");
    }
    Actor {
        id: user.id,
        token: session.token,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn favorite_routes_reject_non_owners_even_with_update_access() {
    let Some(f) = Fixture::start("favorite-owner-gate").await else {
        return;
    };
    let workspace = f.workspace("private").await;
    f.share(workspace, &f.delegated_peer, &["read", "update"])
        .await;
    f.share(workspace, &f.shared_reader, &["read"]).await;

    f.assert_non_owners_forbidden(workspace).await;
    assert!(!f.stored_favorite(workspace).await);

    // Positive control: the actual owner can star, and non-owners still
    // cannot unstar (or idempotently re-star) while the flag is true.
    let (status, body) = f
        .request(
            &f.owner,
            reqwest::Method::PUT,
            &format!("/api/v1/workspaces/{workspace}/favorite"),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "owner star: {body}");
    assert!(f.stored_favorite(workspace).await);
    f.assert_non_owners_forbidden(workspace).await;
    assert!(f.stored_favorite(workspace).await);

    let (status, body) = f
        .request(
            &f.owner,
            reqwest::Method::DELETE,
            &format!("/api/v1/workspaces/{workspace}/favorite"),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "owner unstar: {body}");
    assert!(!f.stored_favorite(workspace).await);
    f.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn favorite_projection_and_filter_are_visible_only_to_the_owner() {
    let Some(f) = Fixture::start("favorite-owner-projection").await else {
        return;
    };
    let workspace = f.workspace("shared").await;
    f.share(workspace, &f.delegated_peer, &["read", "update"])
        .await;
    f.share(workspace, &f.shared_reader, &["read"]).await;
    let (status, body) = f
        .request(
            &f.owner,
            reqwest::Method::PUT,
            &format!("/api/v1/workspaces/{workspace}/favorite"),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "owner star: {body}");

    for actor in [
        &f.owner,
        &f.delegated_peer,
        &f.shared_reader,
        &f.administrator,
        &f.site_owner,
    ] {
        let view = f
            .json_of(
                actor,
                reqwest::Method::GET,
                &format!("/api/v1/workspaces/{workspace}"),
            )
            .await;
        assert_eq!(
            view["favorite"],
            json!(actor.id == f.owner.id),
            "detail projection for {}",
            actor.id
        );

        let page = f
            .json_of(actor, reqwest::Method::GET, "/api/v1/workspaces")
            .await;
        let item = page["items"]
            .as_array()
            .expect("list items")
            .iter()
            .find(|item| {
                item["id"].as_str().and_then(|id| Uuid::parse_str(id).ok()) == Some(workspace)
            })
            .expect("readable workspace in list");
        assert_eq!(
            item["favorite"],
            json!(actor.id == f.owner.id),
            "list projection for {}",
            actor.id
        );

        let favorites = f
            .json_of(
                actor,
                reqwest::Method::GET,
                "/api/v1/workspaces?favorites=true",
            )
            .await;
        if actor.id == f.owner.id {
            assert_eq!(favorites["items"].as_array().expect("items").len(), 1);
        } else {
            assert!(
                favorites["items"].as_array().expect("items").is_empty(),
                "another viewer must not receive the owner's favorites filter"
            );
        }
    }

    let (status, body) = f
        .request(
            &f.owner,
            reqwest::Method::DELETE,
            &format!("/api/v1/workspaces/{workspace}/favorite"),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "owner unstar: {body}");
    let view = f
        .json_of(
            &f.owner,
            reqwest::Method::GET,
            &format!("/api/v1/workspaces/{workspace}"),
        )
        .await;
    assert_eq!(view["favorite"], json!(false));
    f.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn favorite_audit_and_outbox_commit_with_the_mutation() {
    let Some(f) = Fixture::start("favorite-audit-outbox").await else {
        return;
    };
    let workspace = f.workspace("audited").await;
    let path = format!("/api/v1/workspaces/{workspace}/favorite");
    let (status, body) = f.request(&f.owner, reqwest::Method::PUT, &path).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "owner star: {body}");
    assert_eq!(f.favorite_audit_counts(workspace).await, (1, 1));

    let row = sqlx::query(
        "SELECT action, user_id, resource_target, diff->'favorite' AS favorite
         FROM audit_logs
         WHERE resource_type = 'workspace' AND resource_id = $1
           AND diff ? 'favorite'",
    )
    .bind(workspace.to_string())
    .fetch_one(&f.pool)
    .await
    .expect("favorite audit row");
    assert_eq!(row.get::<String, _>("action"), "write");
    assert_eq!(row.get::<Uuid, _>("user_id"), f.owner.id);
    assert_eq!(row.get::<String, _>("resource_target"), "audited");
    let favorite: Value = row.get("favorite");
    assert_eq!(favorite["old"], json!(false));
    assert_eq!(favorite["new"], json!(true));

    // Force the outbox insert to fail. The workspace update, audit row, and
    // queue entry must all roll back rather than leaving a star without an
    // audit trail (or an audit trail without its mutation).
    sqlx::query(
        "CREATE FUNCTION fail_favorite_outbox() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'forced favorite outbox failure'; END;
         $$",
    )
    .execute(&f.pool)
    .await
    .expect("create failing outbox function");
    sqlx::query(
        "CREATE TRIGGER fail_favorite_outbox
         BEFORE INSERT ON audit_export_outbox
         FOR EACH ROW EXECUTE FUNCTION fail_favorite_outbox()",
    )
    .execute(&f.pool)
    .await
    .expect("create failing outbox trigger");
    let (status, body) = f.request(&f.owner, reqwest::Method::DELETE, &path).await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "outbox failure should fail the request: {body}"
    );
    assert!(f.stored_favorite(workspace).await);
    assert_eq!(f.favorite_audit_counts(workspace).await, (1, 1));

    sqlx::query("DROP TRIGGER fail_favorite_outbox ON audit_export_outbox")
        .execute(&f.pool)
        .await
        .expect("drop failing outbox trigger");
    sqlx::query("DROP FUNCTION fail_favorite_outbox()")
        .execute(&f.pool)
        .await
        .expect("drop failing outbox function");
    let (status, body) = f.request(&f.owner, reqwest::Method::DELETE, &path).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "owner unstar: {body}");
    assert!(!f.stored_favorite(workspace).await);
    assert_eq!(f.favorite_audit_counts(workspace).await, (2, 2));
    let unstar = sqlx::query(
        "SELECT diff->'favorite' AS favorite FROM audit_logs
         WHERE resource_type = 'workspace' AND resource_id = $1
           AND diff->'favorite'->>'new' = 'false'",
    )
    .bind(workspace.to_string())
    .fetch_one(&f.pool)
    .await
    .expect("favorite unstar audit row");
    let unstar_diff: Value = unstar.get("favorite");
    assert_eq!(unstar_diff["old"], json!(true));
    assert_eq!(unstar_diff["new"], json!(false));
    f.finish().await;
}

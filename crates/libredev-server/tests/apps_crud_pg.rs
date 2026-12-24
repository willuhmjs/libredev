//! Real-Postgres coverage for the workspace-apps lane: registration
//! upsert, sharing visibility, RBAC boundaries, port-share CRUD, the
//! host-token sharing gates, the auth-redirect zone pinning, and the JWKS
//! cache policy. Skips cleanly when no test Postgres is available.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::apps::{self, AppJwks};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

/// All hosts live under the fixture's wildcard zone.
const ZONE: &str = "apps.example.com";
const ISSUER: &str = "http://control.test";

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
    alice: Actor,
    bob: Actor,
    carol: Actor,
    dan: Actor,
    workspace_id: Uuid,
    agent_id: Uuid,
}

impl Fixture {
    /// Brings up Postgres, migrations, four users with distinct RBAC
    /// positions, and one live agent in alice's workspace (`devbox`):
    ///
    /// * alice: workspace owner, org-member level `read`/`update`/`connect`.
    /// * bob: colleague with org-level `read`/`connect` (no `update`).
    /// * carol: colleague with org-level `read` only.
    /// * dan: not an organization member and holding no grants at all.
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
            .max_connections(8)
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
            wildcard_domain: Some(format!("*.{ZONE}")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);

        let organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name, display_name) VALUES ($1, $2, $2)")
            .bind(organization_id)
            .bind(format!("org-{tag}"))
            .execute(&pool)
            .await
            .expect("seed organization");

        let alice = Self::make_user(&auth_store, &auth, &pool, "alice").await;
        let bob = Self::make_user(&auth_store, &auth, &pool, "bob").await;
        let carol = Self::make_user(&auth_store, &auth, &pool, "carol").await;
        let dan = Self::make_user(&auth_store, &auth, &pool, "dan").await;
        for member in [&alice, &bob, &carol] {
            sqlx::query(
                "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
            )
            .bind(member.id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        }

        // alice acts on her own workspace (org_member level grants fire
        // only for owned resources); bob and carol act across the org.
        Self::grant_role(
            &pool,
            organization_id,
            "member-role",
            "org_member",
            &["read", "update", "connect"],
            alice.id,
        )
        .await;
        Self::grant_role(
            &pool,
            organization_id,
            "peer-role",
            "org",
            &["read", "connect"],
            bob.id,
        )
        .await;
        Self::grant_role(
            &pool,
            organization_id,
            "viewer-role",
            "org",
            &["read"],
            carol.id,
        )
        .await;

        // One live agent: workspace -> latest build -> resource -> agent.
        // Port-share fixtures opt into the broadest cap so their existing
        // sharing scenarios remain independent of the new default-owner cap.
        let template_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO templates
                 (id, organization_id, name, provisioner, created_by, max_port_sharing_level)
             VALUES ($1, $2, $3, 'terraform'::provisioner_type, $4, 'public')",
        )
        .bind(template_id)
        .bind(organization_id)
        .bind(format!("template-{tag}"))
        .bind(alice.id)
        .execute(&pool)
        .await
        .expect("seed template");
        let workspace_id = Uuid::now_v7();
        let resource_id = Uuid::now_v7();
        let agent_id = Uuid::now_v7();
        let job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
             VALUES ($1, $2, $3, $4, 'devbox')",
        )
        .bind(workspace_id)
        .bind(organization_id)
        .bind(alice.id)
        .bind(template_id)
        .execute(&pool)
        .await
        .expect("seed workspace");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, job_id)
             VALUES ($1, $2, $3, 1, 'start', $4, $5)",
        )
        .bind(Uuid::now_v7())
        .bind(workspace_id)
        .bind(Uuid::now_v7())
        .bind(alice.id)
        .bind(job_id)
        .execute(&pool)
        .await
        .expect("seed build");
        sqlx::query(
            "INSERT INTO workspace_resources (id, job_id, transition, type, name)
             VALUES ($1, $2, 'start', 'docker_container', 'dev')",
        )
        .bind(resource_id)
        .bind(job_id)
        .execute(&pool)
        .await
        .expect("seed resource");
        sqlx::query(
            "INSERT INTO workspace_agents
                 (id, resource_id, name, auth_token_hash, architecture,
                  operating_system, first_connected_at)
             VALUES ($1, $2, 'main', '\\x00', 'amd64', 'linux', now())",
        )
        .bind(agent_id)
        .bind(resource_id)
        .execute(&pool)
        .await
        .expect("seed agent");

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                apps::routes()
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
            alice,
            bob,
            carol,
            dan,
            workspace_id,
            agent_id,
        })
    }

    async fn make_user(
        auth_store: &Arc<InMemoryAuthStore>,
        auth: &AuthService,
        pool: &sqlx::PgPool,
        username: &str,
    ) -> Actor {
        let record = auth_store
            .create_user(
                &format!("{username}@example.com"),
                username,
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create auth user");
        sqlx::query(
            "INSERT INTO users (id, username, email, name, status)
             VALUES ($1, $2, $3, $2, 'active')",
        )
        .bind(record.id)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .execute(pool)
        .await
        .expect("seed user row");
        let issued = auth
            .issue_session(&record, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");
        Actor {
            id: record.id,
            token: issued.token,
        }
    }

    async fn grant_role(
        pool: &sqlx::PgPool,
        organization_id: Uuid,
        name: &str,
        level: &str,
        actions: &[&'static str],
        user_id: Uuid,
    ) {
        let role_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO roles (id, organization_id, name, display_name, is_system)
             VALUES ($1, $2, $3, $3, TRUE)",
        )
        .bind(role_id)
        .bind(organization_id)
        .bind(name)
        .execute(pool)
        .await
        .expect("seed role");
        for action in actions {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
                 VALUES ($1, $2, 'allow', 'workspace', $3)",
            )
            .bind(role_id)
            .bind(level)
            .bind(action)
            .execute(pool)
            .await
            .expect("seed grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(user_id)
        .bind(organization_id)
        .execute(pool)
        .await
        .expect("assign role");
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

    async fn call(
        &self,
        actor: Option<&Actor>,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = no_redirect_client().request(method.clone(), self.url(path));
        if let Some(actor) = actor {
            request = request.bearer_auth(&actor.token);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
    }

    async fn ok(
        &self,
        actor: &Actor,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Value {
        let (status, value) = self.call(Some(actor), method.clone(), path, body).await;
        assert!(status.is_success(), "{method} {path} -> {status}: {value}");
        value
    }

    async fn register(
        &self,
        actor: &Actor,
        slug: &str,
        extra: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut body = json!({
            "slug": slug,
            "display_name": format!("{slug} app"),
            "url": "http://127.0.0.1:8080",
            "subdomain": true,
        });
        if let Some(extra) = extra.as_ref().and_then(serde_json::Value::as_object) {
            body.as_object_mut().expect("object").extend(
                extra
                    .iter()
                    .map(|(key, value)| (key.clone(), value.clone())),
            );
        }
        self.call(
            Some(actor),
            reqwest::Method::POST,
            &format!("/api/v1/agents/{}/apps", self.agent_id),
            Some(body),
        )
        .await
    }

    fn app_path(&self, slug: &str) -> String {
        format!("/api/v1/agents/{}/apps/{slug}", self.agent_id)
    }

    #[allow(clippy::unused_self)] // method-call syntax used at every helper call site
    fn host(&self, label: &str) -> String {
        format!("{label}--devbox--alice.{ZONE}")
    }

    async fn host_token(&self, actor: &Actor, host: &str) -> (StatusCode, Value) {
        self.call(
            Some(actor),
            reqwest::Method::POST,
            "/api/v1/apps/host-token",
            Some(json!({ "host": host })),
        )
        .await
    }

    async fn slugs(&self, actor: &Actor) -> Vec<String> {
        let listed = self
            .ok(
                actor,
                reqwest::Method::GET,
                &format!("/api/v1/agents/{}/apps", self.agent_id),
                None,
            )
            .await;
        let mut slugs: Vec<String> = listed["apps"]
            .as_array()
            .expect("apps array")
            .iter()
            .map(|app| app["slug"].as_str().expect("slug").to_owned())
            .collect();
        slugs.sort();
        slugs
    }
}

/// The sharing fixture: one app per level, registered by alice. Registration
/// itself always lands at `owner` (the agent cannot pick sharing), so the
/// wider levels are applied with PATCH, as the dashboard does.
async fn set_port_cap(fx: &Fixture, level: &str) {
    let template_id: Uuid = sqlx::query_scalar("SELECT template_id FROM workspaces WHERE id = $1")
        .bind(fx.workspace_id)
        .fetch_one(&fx.pool)
        .await
        .expect("workspace template");
    sqlx::query(
        "UPDATE templates SET max_port_sharing_level = $2::app_sharing_level WHERE id = $1",
    )
    .bind(template_id)
    .bind(level)
    .execute(&fx.pool)
    .await
    .expect("set port cap");
}

async fn grant_site_connect(fx: &Fixture, user_id: Uuid) {
    let role_id = Uuid::now_v7();
    let name = format!("site-connect-{role_id}");
    sqlx::query(
        "INSERT INTO roles (id, organization_id, name, display_name, is_system)
         VALUES ($1, NULL, $2, $2, TRUE)",
    )
    .bind(role_id)
    .bind(&name)
    .execute(&fx.pool)
    .await
    .expect("site role");
    sqlx::query(
        "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
         VALUES ($1, 'site', 'allow', 'workspace', 'connect')",
    )
    .bind(role_id)
    .execute(&fx.pool)
    .await
    .expect("site connect grant");
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id)
         VALUES ($1, $2, $3)",
    )
    .bind(role_id)
    .bind(user_id)
    .bind(Uuid::nil())
    .execute(&fx.pool)
    .await
    .expect("site role assignment");
    libredev_server::authorization::invalidate_role_cache();
}

async fn seed_apps(fx: &Fixture) {
    for (slug, level) in [
        ("hub", "public"),
        ("staff", "authenticated"),
        ("team", "organization"),
        ("topsecret", "owner"),
    ] {
        let (status, value) = fx.register(&fx.alice, slug, None).await;
        assert_eq!(status, StatusCode::CREATED, "{slug}: {value}");
        if level != "owner" {
            let (status, value) = fx
                .call(
                    Some(&fx.alice),
                    reqwest::Method::PATCH,
                    &fx.app_path(slug),
                    Some(json!({ "share_level": level })),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "share {slug}: {value}");
        }
    }
}

#[tokio::test]
async fn app_crud_lifecycle() {
    let Some(fx) = Fixture::start("apps-crud").await else {
        return;
    };
    // Registration answers 201 with the agent-declared defaults; sharing
    // starts at `owner` and is never agent-controlled.
    let (status, app) = fx
        .register(
            &fx.alice,
            "devtool",
            Some(json!({
                "icon": "/icon.svg",
                "healthcheck": { "url": "/healthz", "interval_ms": 30000, "threshold": 5 },
                "headers": { "Authorization": "Basic probe-secret-do-not-echo" },
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    assert_eq!(app["slug"], "devtool");
    assert_eq!(app["display_name"], "devtool app");
    assert_eq!(app["sharing_level"], "owner");
    assert_eq!(app["subdomain"], true);
    assert_eq!(app["healthcheck"]["url"], "/healthz");
    assert_eq!(app["healthcheck"]["interval_ms"], 30000);
    assert_eq!(app["healthcheck"]["threshold"], 5);
    // Probe header values are credentials: they reach the agent manifest
    // but never any dashboard response (the wire DTO has no headers field).
    let stored_headers: Value = sqlx::query_scalar(
        "SELECT headers FROM workspace_apps WHERE agent_id = $1 AND slug = 'devtool'",
    )
    .bind(&fx.agent_id)
    .fetch_one(&fx.pool)
    .await
    .expect("stored headers");
    assert_eq!(
        stored_headers["Authorization"],
        json!("Basic probe-secret-do-not-echo")
    );
    assert!(
        !app.to_string().contains("probe-secret-do-not-echo"),
        "registration must not echo probe header values: {app}"
    );

    // Re-registration (the agent heartbeat re-declares the same slug) is an
    // upsert over the same row, not a duplicate.
    let (status, again) = fx.register(&fx.alice, "devtool", None).await;
    assert_eq!(status, StatusCode::CREATED, "{again}");
    assert_eq!(again["id"], app["id"], "re-registration must reuse the row");

    let listed = fx
        .ok(
            &fx.alice,
            reqwest::Method::GET,
            &format!("/api/v1/agents/{}/apps", fx.agent_id),
            None,
        )
        .await;
    assert_eq!(listed["apps"].as_array().expect("array").len(), 1);
    assert!(
        !listed.to_string().contains("probe-secret-do-not-echo"),
        "the app list must not echo probe header values: {listed}"
    );

    // PATCH owns the user-managed fields, including the sharing level the
    // registration path deliberately does not accept.
    let (status, patched) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::PATCH,
            &fx.app_path("devtool"),
            Some(json!({ "display_name": "Dev Tool", "share_level": "public", "group": "tools" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["display_name"], "Dev Tool");
    assert_eq!(patched["sharing_level"], "public");
    assert_eq!(patched["group"], "tools");

    // An unknown sharing level is rejected before anything is written.
    let (status, value) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::PATCH,
            &fx.app_path("devtool"),
            Some(json!({ "share_level": "world" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    // Agent-declared bodies cannot smuggle sharing in.
    let (status, value) = fx
        .register(
            &fx.alice,
            "devtool",
            Some(json!({ "share_level": "public" })),
        )
        .await;
    assert!(
        !status.is_success(),
        "deny_unknown_fields keeps sharing off the agent surface: {status} {value}"
    );

    // Delete is a soft unregister: gone from the API, row retained.
    let (status, value) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::DELETE,
            &fx.app_path("devtool"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{value}");
    let (status, value) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::GET,
            &fx.app_path("devtool"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
    let deleted_at: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
        "SELECT deleted_at FROM workspace_apps WHERE agent_id = $1 AND slug = 'devtool'",
    )
    .bind(fx.agent_id)
    .fetch_one(&fx.pool)
    .await
    .expect("read deleted row");
    assert!(deleted_at.is_some(), "delete must be a soft tombstone");
    // And the slug is immediately reusable (the unique index is partial).
    let (status, _) = fx.register(&fx.alice, "devtool", None).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "slug must be reusable after delete"
    );

    // Slugs are the host-label alphabet: uppercase and over-long slugs fail.
    let (status, value) = fx.register(&fx.alice, "Bad-Slug-Too-Long", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    fx.finish().await;
}

#[tokio::test]
async fn sharing_visibility_matrix() {
    let Some(fx) = Fixture::start("apps-visible").await else {
        return;
    };
    seed_apps(&fx).await;

    assert_eq!(
        fx.slugs(&fx.alice).await,
        ["hub", "staff", "team", "topsecret"],
        "the owner sees every app"
    );
    let shared = ["hub", "staff", "team"];
    assert_eq!(
        fx.slugs(&fx.bob).await,
        shared,
        "colleagues see shared apps only"
    );
    assert_eq!(fx.slugs(&fx.carol).await, shared);

    // The management GET is RBAC-gated, not sharing-gated: a workspace
    // reader can see the row (the dashboard manages what it can read).
    let (status, _) = fx
        .call(
            Some(&fx.bob),
            reqwest::Method::GET,
            &fx.app_path("topsecret"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    // Management writes follow RBAC update, not ownership: bob has no
    // update grant, carol neither has update nor connect.
    for actor in [&fx.bob, &fx.carol] {
        let (status, value) = fx
            .call(
                Some(actor),
                reqwest::Method::PATCH,
                &fx.app_path("hub"),
                Some(json!({ "display_name": "hijacked" })),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
        let (status, _) = fx
            .call(
                Some(actor),
                reqwest::Method::DELETE,
                &fx.app_path("hub"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    // Outside the organization there is no workspace read at all.
    let (status, value) = fx
        .call(
            Some(&fx.dan),
            reqwest::Method::GET,
            &format!("/api/v1/agents/{}/apps", fx.agent_id),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    fx.finish().await;
}

#[tokio::test]
async fn host_token_enforces_the_sharing_gates() {
    let Some(fx) = Fixture::start("apps-hosttoken").await else {
        return;
    };
    seed_apps(&fx).await;

    // The owner opens their own app (workspace `connect` grant).
    let (status, value) = fx.host_token(&fx.alice, &fx.host("topsecret")).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let token = value["host_token"].as_str().expect("token");
    assert_eq!(token.split('.').count(), 3, "host token is a compact JWS");

    // Deliberate sharing restriction (spec 37 scoped dial grants): the
    // broker mints proxy grants only for viewers who could actually dial,
    // and every mesh dial requires workspace `connect`. Public shares
    // still admit visibility, but bob (org-level `connect`) is the only
    // non-owner here holding it: carol (org read only) and dan (outsider)
    // get an honest 403 instead of a cookie that could never dial.
    let (status, value) = fx.host_token(&fx.bob, &fx.host("hub")).await;
    assert_eq!(status, StatusCode::OK, "public hub with connect: {value}");
    for actor in [&fx.carol, &fx.dan] {
        let (status, value) = fx.host_token(actor, &fx.host("hub")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "public hub: {value}");
    }
    // `authenticated` means "signed in to this deployment" for visibility,
    // but the dial gate still demands `connect` (spec 09 "Access control"
    // restricted by spec 37).
    let (status, _) = fx.host_token(&fx.dan, &fx.host("staff")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // `organization` stops at organization membership.
    let (status, _) = fx.host_token(&fx.bob, &fx.host("team")).await;
    assert_eq!(status, StatusCode::OK);
    let (status, value) = fx.host_token(&fx.dan, &fx.host("team")).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "org app for outsider: {value}"
    );

    // `owner` apps are invisible to resolve for everyone else: the refusal
    // does not reveal that the app exists.
    for actor in [&fx.bob, &fx.carol, &fx.dan] {
        let (status, _) = fx.host_token(actor, &fx.host("topsecret")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    // An explicit share makes the row resolvable, but owner-level entry
    // still requires the workspace `connect` permission, which carol lacks.
    sqlx::query(
        "INSERT INTO workspace_app_shares (app_id, owner_id, user_id)
         SELECT a.id, w.owner_id, $1
         FROM workspace_apps a
         JOIN workspace_agents ag ON ag.id = a.agent_id
         JOIN workspace_resources r ON r.id = ag.resource_id
         JOIN workspace_builds wb ON wb.job_id = r.job_id
         JOIN workspaces w ON w.id = wb.workspace_id
         WHERE a.agent_id = $2 AND a.slug = 'topsecret' AND a.deleted_at IS NULL",
    )
    .bind(fx.carol.id)
    .bind(fx.agent_id)
    .execute(&fx.pool)
    .await
    .expect("share topsecret with carol");
    let (status, value) = fx.host_token(&fx.carol, &fx.host("topsecret")).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "visible without connect: {value}"
    );

    // Unknown and malformed hosts never mint a token.
    let (status, _) = fx.host_token(&fx.alice, &fx.host("ghost")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = fx.host_token(&fx.alice, "not an app host").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Anonymous is rejected by the authentication extractor itself.
    let (status, value) = fx
        .call(
            None,
            reqwest::Method::POST,
            "/api/v1/apps/host-token",
            Some(json!({ "host": fx.host("hub") })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
    assert_eq!(value["code"], "UNAUTHENTICATED");

    // The minted grant verifies against the published JWKS, pinned to this
    // deployment and viewer.
    let (status, jwks) = fx
        .call(None, reqwest::Method::GET, "/api/v1/apps/jwks.json", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{jwks}");
    let (status, mint) = fx.host_token(&fx.alice, &fx.host("hub")).await;
    assert_eq!(status, StatusCode::OK, "{mint}");
    let grant = mint["host_token"].as_str().expect("token");
    let claims = libredev_server::apps::verify_app_grant(
        grant,
        &serde_json::from_value::<AppJwks>(jwks.clone()).expect("jwks"),
        Some(ISSUER),
        Some(fx.alice.id),
        Some(&fx.host("hub")),
        chrono::Utc::now(),
    )
    .expect("the published key must verify the minted grant");
    assert_eq!(claims.sub, fx.alice.id);
    assert_eq!(claims.host, fx.host("hub"));
    assert_eq!(claims.iss, ISSUER);
    // And the grant of one host never verifies for another.
    assert!(
        libredev_server::apps::verify_app_grant(
            grant,
            &serde_json::from_value::<AppJwks>(jwks).expect("jwks"),
            Some(ISSUER),
            Some(fx.alice.id),
            Some(&fx.host("staff")),
            chrono::Utc::now(),
        )
        .is_err()
    );

    fx.finish().await;
}

#[tokio::test]
async fn port_share_crud_and_foreign_agent_guard() {
    let Some(fx) = Fixture::start("apps-portshares").await else {
        return;
    };
    let shares = format!("/api/v1/workspaces/{}/port-shares", fx.workspace_id);

    // Creation answers 201; the view is camelCase wire shape.
    let (status, view) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::POST,
            &shares,
            Some(json!({ "agent_name": "main", "port": 5500, "share_level": "authenticated" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{view}");
    assert_eq!(view["shareLevel"], "authenticated");
    assert_eq!(view["protocol"], "http");

    // A second POST over the triple replaces the level (upsert semantics).
    let (status, view) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::POST,
            &shares,
            Some(json!({
                "agent_name": "main",
                "port": 5500,
                "share_level": "public",
                "protocol": "https",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{view}");
    assert_eq!(view["shareLevel"], "public");
    assert_eq!(view["protocol"], "https");

    let listed = fx.ok(&fx.alice, reqwest::Method::GET, &shares, None).await;
    assert_eq!(listed.as_array().expect("array").len(), 1);

    // Validation: port range and foreign agents.
    let (status, _) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::POST,
            &shares,
            Some(json!({ "agent_name": "main", "port": 0, "share_level": "public" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::POST,
            &shares,
            Some(json!({ "agent_name": "main", "port": 70000, "share_level": "public" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, value) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::POST,
            &shares,
            Some(json!({ "agent_name": "ghost", "port": 5501, "share_level": "public" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "foreign agent: {value}");

    // RBAC: bob reads (org read) but cannot write; dan can do neither.
    let (status, _) = fx
        .call(Some(&fx.bob), reqwest::Method::GET, &shares, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = fx
        .call(
            Some(&fx.bob),
            reqwest::Method::POST,
            &shares,
            Some(json!({ "agent_name": "main", "port": 5502, "share_level": "public" })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = fx
        .call(Some(&fx.dan), reqwest::Method::GET, &shares, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A public port share keeps its port host resolvable to everyone, but
    // the broker mints only for dials that can actually happen: workspace
    // `connect` decides (deliberate sharing restriction, spec 37).
    let (status, _) = fx
        .host_token(&fx.bob, &format!("5500--main--devbox--alice.{ZONE}"))
        .await;
    assert_eq!(status, StatusCode::OK, "public port share with connect");
    let (status, _) = fx
        .host_token(&fx.dan, &format!("5500--main--devbox--alice.{ZONE}"))
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "public port share without connect"
    );
    // The PORT-share API rejects `owner`: a share delegates access the
    // caller already controls, so the delegable levels start at
    // `authenticated` (coder parity). App-level owner sharing is
    // unaffected (the visibility matrix covers it).
    let (status, value) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::POST,
            &shares,
            Some(json!({ "agent_name": "main", "port": 5503, "share_level": "owner" })),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "owner is not a delegable port-share level: {value}"
    );

    // Reserved service ports (0-8) are not shareable; 9 - coder's agent
    // minimum listening port - is the admitted boundary.
    let (status, _) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::POST,
            &shares,
            Some(json!({ "agent_name": "main", "port": 8, "share_level": "public" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "reserved port 8");
    let (status, value) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::POST,
            &shares,
            Some(json!({ "agent_name": "main", "port": 9, "share_level": "authenticated" })),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "minimum shareable port: {value}"
    );

    // `owner` rows still resolve (the agent registration path and legacy
    // rows can produce them): the host-token gate sends them through the
    // workspace `connect` check, so bob's grant opens one and carol's
    // absence does not.
    sqlx::query(
        "INSERT INTO workspace_agent_port_shares
             (workspace_id, agent_name, port, share_level, protocol)
         VALUES ($1, 'main', 5503, 'owner', 'http')",
    )
    .bind(fx.workspace_id)
    .execute(&fx.pool)
    .await
    .expect("seed owner-level share row");
    let (status, _) = fx
        .host_token(&fx.bob, &format!("5503--main--devbox--alice.{ZONE}"))
        .await;
    assert_eq!(status, StatusCode::OK, "connect grant opens owner share");
    let (status, _) = fx
        .host_token(&fx.carol, &format!("5503--main--devbox--alice.{ZONE}"))
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "no connect grant on owner share"
    );
    // An unshared port on a real agent resolves as implicit owner. The
    // workspace owner with connect can mint a grant, while a caller without
    // connect still cannot. An unknown agent remains a true not-found case.
    let implicit = format!("5599--main--devbox--alice.{ZONE}");
    let (status, _) = fx.host_token(&fx.alice, &implicit).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "implicit owner with connect: {status}"
    );
    let (status, _) = fx.host_token(&fx.carol, &implicit).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "implicit owner still requires connect"
    );
    let (status, _) = fx
        .host_token(&fx.alice, &format!("5599--ghost--devbox--alice.{ZONE}"))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Delete returns the removed view; a second delete is 404.
    let (status, view) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::DELETE,
            &format!("{shares}/main/5500"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["port"], 5500);
    let (status, _) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::DELETE,
            &format!("{shares}/main/5500"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Shares must name an agent of the LATEST build: once build 2 exists,
    // 'main' (started in build 1) is no longer shareable.
    sqlx::query(
        "INSERT INTO workspace_builds
             (id, workspace_id, template_version_id, build_number, transition,
              initiator_id, job_id)
         VALUES ($1, $2, $3, 2, 'start', $4, $5)",
    )
    .bind(Uuid::now_v7())
    .bind(fx.workspace_id)
    .bind(Uuid::now_v7())
    .bind(fx.alice.id)
    .bind(Uuid::now_v7())
    .execute(&fx.pool)
    .await
    .expect("seed second build");
    let (status, value) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::POST,
            &shares,
            Some(json!({ "agent_name": "main", "port": 5510, "share_level": "public" })),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "agent is not in the latest build: {value}"
    );

    fx.finish().await;
}

/// The auth-redirect and host-token legs assert 3xx/4xx directly; never
/// let reqwest chase the wildcard host (DNS for `.apps.example.com` is out
/// of scope for this suite).
fn no_redirect_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client")
}

#[tokio::test]
async fn auth_redirect_pins_to_the_wildcard_zone() {
    let Some(fx) = Fixture::start("apps-redirect").await else {
        return;
    };
    seed_apps(&fx).await;
    let host = fx.host("hub");
    let endpoint = "/api/v1/apps/auth-redirect";

    // In-zone handoff: 303 with the single-use token in the fragment.
    let response = no_redirect_client()
        .get(fx.url(&format!(
            "{endpoint}?host={host}&redirect_uri=http://{host}/cb"
        )))
        .bearer_auth(&fx.alice.token)
        .send()
        .await
        .expect("redirect request");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get("location")
        .expect("location")
        .to_str()
        .expect("location header")
        .to_owned();
    assert!(
        location.starts_with(&format!("http://{host}/cb#libredev_app_token=")),
        "token must travel in the fragment: {location}"
    );
    let signin = location
        .split("#libredev_app_token=")
        .nth(1)
        .expect("token fragment")
        .to_owned();

    // Outside the zone: refused before any token is minted.
    for outside in [
        "http://evil.example.com/cb",
        "http://apps.example.com.evil.net/cb",
        "http://",
    ] {
        let (status, value) = fx
            .call(
                Some(&fx.alice),
                reqwest::Method::GET,
                &format!("{endpoint}?host={host}&redirect_uri={outside}"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{outside}: {value}");
    }
    // Malformed app hosts never enter the handoff.
    let (status, _) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::GET,
            &format!("{endpoint}?host=garbage&redirect_uri=http://{host}/cb"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Anonymous never gets a handoff either.
    let (status, _) = fx
        .call(
            None,
            reqwest::Method::GET,
            &format!("{endpoint}?host={host}&redirect_uri=http://{host}/cb"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The handoff token trades for a grant exactly once at the broker.
    let (status, value) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::POST,
            "/api/v1/apps/host-token",
            Some(json!({ "host": host, "signin_token": signin })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (status, value) = fx
        .call(
            Some(&fx.alice),
            reqwest::Method::POST,
            "/api/v1/apps/host-token",
            Some(json!({ "host": host, "signin_token": signin })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "sign-in replay: {value}");

    fx.finish().await;
}

#[tokio::test]
async fn jwks_is_public_and_never_cacheable() {
    let Some(fx) = Fixture::start("apps-jwks").await else {
        return;
    };
    // Prime the ephemeral signer through one real mint, then read the JWKS
    // anonymously (the proxy fetches it without credentials).
    let (status, _) = fx.register(&fx.alice, "anyone", None).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = fx.host_token(&fx.alice, &fx.host("anyone")).await;
    assert_eq!(status, StatusCode::OK, "mint primes the signer");
    let response = no_redirect_client()
        .get(fx.url("/api/v1/apps/jwks.json"))
        .send()
        .await
        .expect("jwks request");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    let jwks: Value = response.json().await.expect("jwks body");
    let keys = jwks["keys"].as_array().expect("keys array");
    assert!(!keys.is_empty(), "the ephemeral key must be published");
    for key in keys {
        assert_eq!(key["kty"], "EC");
        assert_eq!(key["crv"], "P-256");
        assert!(key["kid"].as_str().is_some_and(|kid| !kid.is_empty()));
    }
    fx.finish().await;
}

#[tokio::test]
async fn port_share_cap_covers_mutation_and_every_host_token_open() {
    let Some(fx) = Fixture::start("apps-port-share-cap").await else {
        return;
    };
    let shares = format!("/api/v1/workspaces/{}/port-shares", fx.workspace_id);
    async fn post(fx: &Fixture, shares: &str, port: i32, level: &str) -> (StatusCode, Value) {
        fx.call(
            Some(&fx.alice),
            reqwest::Method::POST,
            shares,
            Some(json!({ "agent_name": "main", "port": port, "share_level": level })),
        )
        .await
    }

    // Owner is the secure default: no delegated level can be written, while
    // an unshared port still resolves as implicit owner for connect holders.
    set_port_cap(&fx, "owner").await;
    for level in ["owner", "organization", "authenticated", "public"] {
        let (status, value) = post(&fx, &shares, 5600, level).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{level}: {value}");
    }
    let implicit = format!("5699--main--devbox--alice.{ZONE}");
    assert_eq!(fx.host_token(&fx.alice, &implicit).await.0, StatusCode::OK);
    assert_eq!(fx.host_token(&fx.bob, &implicit).await.0, StatusCode::OK);
    assert_eq!(
        fx.host_token(&fx.carol, &implicit).await.0,
        StatusCode::FORBIDDEN,
        "implicit owner still requires connect"
    );
    assert_eq!(
        fx.host_token(&fx.dan, &implicit).await.0,
        StatusCode::FORBIDDEN
    );
    grant_site_connect(&fx, fx.dan.id).await;

    // Organization permits only that delegation. Bob has both membership and
    // connect; Carol has membership but no connect, and Dan is outside the org.
    set_port_cap(&fx, "organization").await;
    assert_eq!(
        post(&fx, &shares, 5601, "organization").await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        post(&fx, &shares, 5602, "authenticated").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post(&fx, &shares, 5603, "public").await.0,
        StatusCode::BAD_REQUEST
    );
    let organization_host = format!("5601--main--devbox--alice.{ZONE}");
    assert_eq!(
        fx.host_token(&fx.bob, &organization_host).await.0,
        StatusCode::OK
    );
    assert_eq!(
        fx.host_token(&fx.carol, &organization_host).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        fx.host_token(&fx.dan, &organization_host).await.0,
        StatusCode::FORBIDDEN
    );

    // A row written before a cap change is still re-checked on every open;
    // it is never reinterpreted as an implicit owner share.
    sqlx::query(
        "INSERT INTO workspace_agent_port_shares
             (workspace_id, agent_name, port, share_level, protocol)
         VALUES ($1, 'main', 5604, 'public', 'http')",
    )
    .bind(fx.workspace_id)
    .execute(&fx.pool)
    .await
    .expect("seed stale public share");
    let stale_public = format!("5604--main--devbox--alice.{ZONE}");
    assert_eq!(
        fx.host_token(&fx.bob, &stale_public).await.0,
        StatusCode::FORBIDDEN
    );

    set_port_cap(&fx, "authenticated").await;
    assert_eq!(
        post(&fx, &shares, 5605, "authenticated").await.0,
        StatusCode::CREATED
    );
    let authenticated_host = format!("5605--main--devbox--alice.{ZONE}");
    assert_eq!(
        fx.host_token(&fx.dan, &authenticated_host).await.0,
        StatusCode::OK,
        "an outsider with connect can use authenticated sharing"
    );
    assert_eq!(
        post(&fx, &shares, 5606, "public").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        fx.host_token(&fx.bob, &stale_public).await.0,
        StatusCode::FORBIDDEN
    );

    set_port_cap(&fx, "public").await;
    assert_eq!(
        post(&fx, &shares, 5607, "public").await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        fx.host_token(&fx.bob, &stale_public).await.0,
        StatusCode::OK
    );
    assert_eq!(
        fx.host_token(&fx.dan, &stale_public).await.0,
        StatusCode::OK,
        "public sharing admits an outsider with connect"
    );
    // Implicit owner remains available at every cap, with connect still gated.
    assert_eq!(fx.host_token(&fx.alice, &implicit).await.0, StatusCode::OK);

    fx.finish().await;
}

#[tokio::test]
async fn app_share_cap_covers_patch_and_proxy_open() {
    let Some(fx) = Fixture::start("apps-app-share-cap").await else {
        return;
    };
    let (status, value) = fx.register(&fx.alice, "app", None).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let path = fx.app_path("app");
    async fn patch(fx: &Fixture, path: &str, level: &str) -> (StatusCode, Value) {
        fx.call(
            Some(&fx.alice),
            reqwest::Method::PATCH,
            path,
            Some(json!({ "share_level": level })),
        )
        .await
    }

    set_port_cap(&fx, "owner").await;
    for level in ["organization", "authenticated", "public"] {
        assert_eq!(
            patch(&fx, &path, level).await.0,
            StatusCode::BAD_REQUEST,
            "{level}"
        );
    }
    assert_eq!(patch(&fx, &path, "owner").await.0, StatusCode::OK);

    set_port_cap(&fx, "organization").await;
    assert_eq!(patch(&fx, &path, "organization").await.0, StatusCode::OK);
    assert_eq!(
        patch(&fx, &path, "authenticated").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(patch(&fx, &path, "public").await.0, StatusCode::BAD_REQUEST);

    set_port_cap(&fx, "authenticated").await;
    assert_eq!(patch(&fx, &path, "authenticated").await.0, StatusCode::OK);
    assert_eq!(patch(&fx, &path, "public").await.0, StatusCode::BAD_REQUEST);

    set_port_cap(&fx, "public").await;
    assert_eq!(patch(&fx, &path, "public").await.0, StatusCode::OK);
    let host = fx.host("app");
    assert_eq!(fx.host_token(&fx.alice, &host).await.0, StatusCode::OK);

    // Changing the cap directly simulates a legacy row or a missed
    // reconciliation. The next open is denied rather than using the old share.
    set_port_cap(&fx, "owner").await;
    assert_eq!(
        fx.host_token(&fx.alice, &host).await.0,
        StatusCode::FORBIDDEN
    );
    set_port_cap(&fx, "public").await;
    assert_eq!(fx.host_token(&fx.alice, &host).await.0, StatusCode::OK);

    fx.finish().await;
}

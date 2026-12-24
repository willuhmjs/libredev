//! Real-PostgreSQL SSE coverage for devcontainer watch credential ceilings.
//! These tests use `PgAuthStore` deliberately: scope and resource-allow-list
//! changes must be visible to an already-open stream, not just to a new
//! request. They skip cleanly when test Postgres is unavailable.

use std::{sync::Arc, time::Duration};

use axum::Router;
use http::StatusCode;
use libredev_crypto::ring::KeyRing;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::audit::{AuditRecorder, SqlAuditStore};
use libredev_server::authn::AuthService;
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::pg_store::PgAuthStore;
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, UserRecord, resource_scope_entry,
};
use libredev_server::authn::tokens::{self, TokenHasher};
use libredev_server::devcontainers;
use serde_json::Value;
use sqlx::PgPool;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct Actor {
    credential_id: String,
    token: String,
}

impl Actor {
    fn bearer(&self) -> String {
        self.token.clone()
    }
}

struct Fixture {
    _pg: TestPg,
    _fresh: FreshDb,
    pool: PgPool,
    base: String,
    server: tokio::task::JoinHandle<()>,
    auth: AuthService,
    store: Arc<PgAuthStore>,
    actor: UserRecord,
    session: Actor,
    workspace_id: Uuid,
    parent_agent_id: Uuid,
    devcontainer_id: Uuid,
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
        let pool = fresh.pool().await.expect("pool");
        migrate(
            &pool,
            &bundled_migrations().expect("load migrations"),
            MigrateDirection::Up,
        )
        .await
        .expect("migrate");

        let ring = Arc::new(KeyRing::new(1, [0x42; 32]));
        let store = Arc::new(PgAuthStore::new(pool.clone(), ring.clone()));
        let config = libredev_config::Deployment::default();
        let auth = AuthService::with_hashers(
            store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            TokenHasher::with_ring(ring.as_ref().clone()),
        );
        let actor = store
            .create_user(
                "owner@example.com",
                "owner",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create owner");
        let issued = auth
            .issue_session(&actor, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");
        let session = Actor {
            credential_id: issued.record.id.clone(),
            token: issued.token,
        };

        let organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, $2)")
            .bind(organization_id)
            .bind(format!("org-{tag}"))
            .execute(&pool)
            .await
            .expect("seed organization");
        sqlx::query(
            "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
        )
        .bind(actor.id)
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("seed membership");
        let role_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO roles (id, organization_id, name, display_name, is_system) \
             VALUES ($1, $2, 'reader', 'reader', TRUE)",
        )
        .bind(role_id)
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("seed role");
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
             VALUES ($1, 'org_member', 'allow', 'workspace', 'read')",
        )
        .bind(role_id)
        .execute(&pool)
        .await
        .expect("seed read grant");
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(actor.id)
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("assign role");
        libredev_server::authorization::invalidate_role_cache();

        let workspace_id = Uuid::now_v7();
        let resource_id = Uuid::now_v7();
        let parent_agent_id = Uuid::now_v7();
        let child_agent_id = Uuid::now_v7();
        let devcontainer_id = Uuid::now_v7();
        let job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) \
             VALUES ($1, $2, $3, $4, 'devbox')",
        )
        .bind(workspace_id)
        .bind(organization_id)
        .bind(actor.id)
        .bind(Uuid::now_v7())
        .execute(&pool)
        .await
        .expect("seed workspace");
        sqlx::query(
            "INSERT INTO workspace_builds \
             (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id) \
             VALUES ($1, $2, $3, 1, 'start', $4, $5)",
        )
        .bind(Uuid::now_v7())
        .bind(workspace_id)
        .bind(Uuid::now_v7())
        .bind(actor.id)
        .bind(job_id)
        .execute(&pool)
        .await
        .expect("seed build");
        sqlx::query(
            "INSERT INTO workspace_resources (id, job_id, transition, type, name) \
             VALUES ($1, $2, 'start', 'docker_container', 'dev')",
        )
        .bind(resource_id)
        .bind(job_id)
        .execute(&pool)
        .await
        .expect("seed resource");
        sqlx::query(
            "INSERT INTO workspace_agents \
             (id, resource_id, name, auth_token_hash, architecture, operating_system, first_connected_at) \
             VALUES ($1, $2, 'main', '\\x00', 'amd64', 'linux', now())",
        )
        .bind(parent_agent_id)
        .bind(resource_id)
        .execute(&pool)
        .await
        .expect("seed parent");
        sqlx::query(
            "INSERT INTO workspace_agents \
             (id, resource_id, name, auth_token_hash, architecture, operating_system, parent_id, audience) \
             VALUES ($1, $2, 'child', NULL, 'amd64', 'linux', $3, 'devcontainer_child')",
        )
        .bind(child_agent_id)
        .bind(resource_id)
        .bind(parent_agent_id)
        .execute(&pool)
        .await
        .expect("seed child");
        sqlx::query(
            "INSERT INTO workspace_devcontainers \
             (id, organization_id, workspace_id, parent_agent_id, agent_id, name, \
              workspace_folder, config_path, image, config_hash, status, forward_ports) \
             VALUES ($1, $2, $3, $4, $5, 'alpha', '/work/alpha', \
                     '/work/alpha/.devcontainer/devcontainer.json', 'initial-image', \
                     'sha256:seed', 'running', '{}')",
        )
        .bind(devcontainer_id)
        .bind(organization_id)
        .bind(workspace_id)
        .bind(parent_agent_id)
        .bind(child_agent_id)
        .execute(&pool)
        .await
        .expect("seed devcontainer");

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        state.auth = auth.clone();
        state.audit = Arc::new(AuditRecorder::new(Arc::new(SqlAuditStore::new(
            pool.clone(),
        ))));
        let app = Router::new()
            .nest(
                "/api/v1",
                devcontainers::routes_with_watch_poll(Duration::from_millis(50))
                    .layer(AddExtensionLayer::new(auth.clone()))
                    .with_state(state.clone()),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let base = format!("http://{}", listener.local_addr().expect("listener address"));
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Some(Self {
            _pg: pg,
            _fresh: fresh,
            pool,
            base,
            server,
            auth,
            store,
            actor,
            session,
            workspace_id,
            parent_agent_id,
            devcontainer_id,
        })
    }

    async fn pat(&self, scopes: &[&str], allowed_resources: &[Uuid]) -> Actor {
        let (id, secret, full) = tokens::mint("pat").expect("mint PAT");
        let hashed_secret = self
            .auth
            .tokens()
            .hash_secret(&secret)
            .expect("hash PAT secret");
        let mut canonical_scopes = scopes
            .iter()
            .map(|scope| (*scope).to_owned())
            .collect::<Vec<_>>();
        canonical_scopes.extend(allowed_resources.iter().map(|id| resource_scope_entry(*id)));
        self.store
            .create_token(
                &id,
                NewToken {
                    user_id: self.actor.id,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes: canonical_scopes,
                    name: format!("devcontainer-watch-{id}"),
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
        Actor {
            credential_id: id,
            token: full,
        }
    }

    fn watch_path(&self) -> String {
        format!(
            "/api/v1/agents/{}/devcontainers/watch",
            self.parent_agent_id
        )
    }

    async fn open_watch(&self, actor: &Actor) -> reqwest::Response {
        reqwest::Client::new()
            .get(format!("{}{}", self.base, self.watch_path()))
            .bearer_auth(actor.bearer())
            .header(http::header::ACCEPT, "text/event-stream")
            .send()
            .await
            .expect("open watch")
    }

    async fn status(&self, actor: &Actor) -> StatusCode {
        reqwest::Client::new()
            .get(format!("{}{}", self.base, self.watch_path()))
            .bearer_auth(actor.bearer())
            .send()
            .await
            .expect("watch status")
            .status()
    }

    async fn finish(self) {
        let Self {
            _pg: _pg,
            server,
            pool,
            _fresh: fresh,
            ..
        } = self;
        server.abort();
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }
}

struct SseReader {
    response: reqwest::Response,
    buffer: Vec<u8>,
}

impl SseReader {
    fn new(response: reqwest::Response) -> Self {
        Self {
            response,
            buffer: Vec::new(),
        }
    }

    async fn next_frame(&mut self) -> Option<String> {
        loop {
            if let Some(frame) = self.take_frame() {
                return Some(frame);
            }
            match tokio::time::timeout(Duration::from_secs(10), self.response.chunk())
                .await
                .expect("SSE frame deadline")
                .expect("SSE chunk")
            {
                Some(chunk) => self.buffer.extend_from_slice(&chunk),
                None => return None,
            }
        }
    }

    async fn next_event_named(&mut self, name: &str) -> Option<Value> {
        loop {
            let frame = self.next_frame().await?;
            if field(&frame, "event").as_deref() == Some(name) {
                return Some(
                    serde_json::from_str(&field(&frame, "data").expect("event data"))
                        .expect("event JSON"),
                );
            }
        }
    }

    fn take_frame(&mut self) -> Option<String> {
        let end = self.buffer.windows(2).position(|window| window == b"\n\n")?;
        let raw: Vec<u8> = self.buffer.drain(..end + 2).collect();
        Some(String::from_utf8_lossy(&raw[..raw.len() - 2]).into_owned())
    }
}

fn field(frame: &str, key: &str) -> Option<String> {
    frame.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name == key).then(|| value.strip_prefix(' ').unwrap_or(value).to_owned())
    })
}

async fn read_initial_dto(reader: &mut SseReader) -> Value {
    reader
        .next_event_named("devcontainer")
        .await
        .expect("initial devcontainer DTO")
}

async fn assert_no_post_denial_dto(reader: &mut SseReader, forbidden: &str) {
    let mut saw_resync = false;
    while let Some(frame) = reader.next_frame().await {
        assert_ne!(
            field(&frame, "event").as_deref(),
            Some("devcontainer"),
            "a DTO was emitted after denial: {frame}"
        );
        assert!(!frame.contains(forbidden), "post-denial DTO leaked: {frame}");
        if field(&frame, "event").as_deref() == Some("resync") {
            let data: Value =
                serde_json::from_str(&field(&frame, "data").expect("resync data"))
                    .expect("resync JSON");
            assert_eq!(data["reason"], "workspace-changed");
            saw_resync = true;
            break;
        }
    }
    assert!(saw_resync, "denial must close with workspace-changed");
}

#[tokio::test]
async fn pat_scope_narrowing_closes_stream_and_refuses_reconnect() {
    let Some(fixture) = Fixture::start("dc-watch-pat-scope").await else {
        return;
    };
    assert_eq!(
        fixture.status(&fixture.session).await,
        StatusCode::OK,
        "the unscoped session retains legitimate read access"
    );
    let pat = fixture.pat(&["read"], &[fixture.workspace_id]).await;
    let response = fixture.open_watch(&pat).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut reader = SseReader::new(response);
    assert_eq!(read_initial_dto(&mut reader).await["name"], "alpha");

    let mut tx = fixture.pool.begin().await.expect("begin scope narrowing");
    sqlx::query(
        "UPDATE api_keys SET scopes = $2, allowed_resources = $3 WHERE token_id = $1",
    )
    .bind(&pat.credential_id)
    .bind(vec!["update".to_owned()])
    .bind(vec![fixture.workspace_id])
    .execute(&mut *tx)
    .await
    .expect("narrow PAT scope");
    sqlx::query(
        "UPDATE workspace_devcontainers SET image = 'scope-revoked-image', \
         workspace_folder = '/scope-revoked-folder', status = 'error', \
         error = 'scope-revoked-error', updated_at = now() WHERE id = $1",
    )
    .bind(fixture.devcontainer_id)
    .execute(&mut *tx)
    .await
    .expect("change DTO with narrowed scope");
    tx.commit().await.expect("commit scope narrowing");

    assert_no_post_denial_dto(&mut reader, "scope-revoked-image").await;
    assert_eq!(fixture.status(&pat).await, StatusCode::FORBIDDEN);
    fixture.finish().await;
}

#[tokio::test]
async fn pat_resource_revocation_closes_stream_and_refuses_reconnect() {
    let Some(fixture) = Fixture::start("dc-watch-pat-resource").await else {
        return;
    };
    let update_only = fixture
        .pat(&["update"], &[fixture.workspace_id])
        .await;
    assert_eq!(
        fixture.status(&update_only).await,
        StatusCode::FORBIDDEN,
        "the plain read scope ceiling is preserved"
    );
    let foreign = fixture.pat(&["read"], &[Uuid::now_v7()]).await;
    assert_eq!(
        fixture.status(&foreign).await,
        StatusCode::FORBIDDEN,
        "the resource allow-list ceiling is preserved"
    );
    let pat = fixture.pat(&["read"], &[fixture.workspace_id]).await;
    let response = fixture.open_watch(&pat).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut reader = SseReader::new(response);
    assert_eq!(read_initial_dto(&mut reader).await["name"], "alpha");

    let foreign = Uuid::now_v7();
    let mut tx = fixture.pool.begin().await.expect("begin resource revocation");
    sqlx::query("UPDATE api_keys SET allowed_resources = $2 WHERE token_id = $1")
        .bind(&pat.credential_id)
        .bind(vec![foreign])
        .execute(&mut *tx)
        .await
        .expect("revoke workspace resource");
    sqlx::query(
        "UPDATE workspace_devcontainers SET image = 'resource-revoked-image', \
         workspace_folder = '/resource-revoked-folder', status = 'error', \
         error = 'resource-revoked-error', updated_at = now() WHERE id = $1",
    )
    .bind(fixture.devcontainer_id)
    .execute(&mut *tx)
    .await
    .expect("change DTO with revoked resource");
    tx.commit().await.expect("commit resource revocation");

    assert_no_post_denial_dto(&mut reader, "resource-revoked-image").await;
    assert_eq!(fixture.status(&pat).await, StatusCode::FORBIDDEN);
    fixture.finish().await;
}

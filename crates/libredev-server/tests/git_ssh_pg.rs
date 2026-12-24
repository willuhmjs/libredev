//! Postgres-backed Git SSH key route and agent-delivery contract tests.

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use libredev_agent_token::AgentToken;
use libredev_crypto::envelope::Keyring as EnvelopeKeyring;
use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::{
    AppState, ServerOptions,
    agents::{AgentService, EphemeralKeyRing, KeyRing},
    authn::{
        AuthService, InMemoryAuthStore,
        passwords::{Argon2Params, PasswordHasher},
        store::{Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, resource_scope_entry},
        tokens::{self, TokenHasher},
    },
    git_ssh,
    secrets::{DeliveryPolicy, SecretsBudgets, SecretsService},
    shutdown::NoopRegistry,
};
use serde_json::{Value, json};
use sqlx::{PgPool, Row as _};
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct Chain {
    organization: Uuid,
    owner: Uuid,
    workspace: Uuid,
    resource: Uuid,
    agent: Uuid,
}

struct Fixture {
    _pg: TestPg,
    pool: PgPool,
    state: AppState,
    app: Router,
    auth: AuthService,
    owner: Uuid,
    other: Uuid,
    owner_token: String,
    other_token: String,
    member_token: String,
    owner_agent_token: String,
    other_agent_token: String,
    owner_chain: Chain,
    other_chain: Chain,
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let pg = match TestPg::start_or_skip().await {
            Ok(Some(pg)) => pg,
            Ok(None) => return None,
            Err(error) => panic!("postgres dependency failed: {error}"),
        };
        let db = pg.fresh_db(tag).await.expect("fresh database");
        let pool = db.pool().await.expect("pool");
        migrate(
            &pool,
            &bundled_migrations().expect("migrations"),
            MigrateDirection::Up,
        )
        .await
        .expect("apply migrations");

        let config = libredev_config::Deployment::default();
        let store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_hashers(
            store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            TokenHasher::test_default(),
        );
        let owner = store
            .create_user("owner@example.com", "owner", "seeded", Role::Owner)
            .await
            .expect("owner");
        let other = store
            .create_user("other@example.com", "other", "seeded", Role::Member)
            .await
            .expect("other");
        let member = store
            .create_user("member@example.com", "member", "seeded", Role::Member)
            .await
            .expect("member");
        for user in [&owner, &other, &member] {
            sqlx::query(
                "INSERT INTO users (id, username, email, name, status) VALUES ($1, $2, $3, $2, 'active')",
            )
            .bind(user.id)
            .bind(&user.username)
            .bind(&user.email)
            .execute(&pool)
            .await
            .expect("seed auth user");
        }
        let owner_token = auth
            .issue_session(&owner, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("owner session")
            .token;
        let other_token = auth
            .issue_session(&other, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("other session")
            .token;
        let member_token = auth
            .issue_session(&member, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("member session")
            .token;

        let owner_chain = seed_chain(&pool, "git-owner-org", &owner.id, "owner").await;
        let other_chain = seed_chain(&pool, "git-other-org", &other.id, "other").await;
        let agent_ring = Arc::new(EphemeralKeyRing::dev());
        let agent_service = Arc::new(AgentService::new(agent_ring.clone()));
        let owner_agent_token = AgentToken::generate().expect("owner agent token");
        let other_agent_token = AgentToken::generate().expect("other agent token");
        insert_agent(
            &pool,
            owner_chain.agent,
            owner_chain.resource,
            &agent_ring.hash(&owner_agent_token).expect("hash"),
        )
        .await;
        insert_agent(
            &pool,
            other_chain.agent,
            other_chain.resource,
            &agent_ring.hash(&other_agent_token).expect("hash"),
        )
        .await;

        let mut state = AppState::with_options(
            config,
            ServerOptions::default(),
            Some(pool.clone()),
            Arc::new(NoopRegistry),
        )
        .with_auth(auth.clone());
        state.secrets = Some(Arc::new(SecretsService::new(
            pool.clone(),
            EnvelopeKeyring::new(1, [0x61; 32]),
            SecretsBudgets::default(),
            DeliveryPolicy::default(),
        )));
        state.agents = agent_service.clone();
        let api = libredev_server::users::routes()
            .merge(git_ssh::routes())
            .merge(libredev_server::agents::agent_routes(agent_service))
            .layer(AddExtensionLayer::new(auth.clone()))
            .with_state(state.clone());
        let app = Router::new().nest("/api/v1", api).with_state(state.clone());

        Some(Self {
            _pg: pg,
            pool,
            state,
            app,
            auth,
            owner: owner.id,
            other: other.id,
            owner_token,
            other_token,
            member_token,
            owner_agent_token: owner_agent_token.as_str().to_owned(),
            other_agent_token: other_agent_token.as_str().to_owned(),
            owner_chain,
            other_chain,
        })
    }

    async fn send(
        &self,
        method: Method,
        uri: &str,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value, HeaderMap) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = bearer {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let (body, has_body) = match body {
            Some(value) => (Body::from(value.to_string()), true),
            None => (Body::empty(), false),
        };
        if has_body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let response = self
            .app
            .clone()
            .oneshot(builder.body(body).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("JSON response")
        };
        (status, value, headers)
    }

    /// Mint a PAT for `user` with the exact scope names given (plus a
    /// resource allow-list when provided).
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
                    name: format!("gitssh-personal-{id}"),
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
}

async fn seed_chain(pool: &PgPool, org_name: &str, owner: &Uuid, username: &str) -> Chain {
    let organization = Uuid::now_v7();
    let template = Uuid::now_v7();
    let import_job = Uuid::now_v7();
    let version = Uuid::now_v7();
    let workspace = Uuid::now_v7();
    let build_job = Uuid::now_v7();
    let build = Uuid::now_v7();
    let resource = Uuid::now_v7();
    let agent = Uuid::now_v7();
    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, $2)")
        .bind(organization)
        .bind(org_name)
        .execute(pool)
        .await
        .expect("organization");
    sqlx::query(
        "INSERT INTO templates (id, organization_id, name, provisioner, created_by) VALUES ($1, $2, $3, 'terraform', $4)",
    )
    .bind(template)
    .bind(organization)
    .bind(format!("{username}-template"))
    .bind(owner)
    .execute(pool)
    .await
    .expect("template");
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input) VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}')",
    )
    .bind(import_job)
    .bind(organization)
    .bind(owner)
    .execute(pool)
    .await
    .expect("import job");
    sqlx::query(
        "INSERT INTO template_versions (id, template_id, organization_id, name, created_by, import_job_id) VALUES ($1, $2, $3, 'v1', $4, $5)",
    )
    .bind(version)
    .bind(template)
    .bind(organization)
    .bind(owner)
    .bind(import_job)
    .execute(pool)
    .await
    .expect("version");
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(workspace)
    .bind(organization)
    .bind(owner)
    .bind(template)
    .bind(format!("{username}-workspace"))
    .execute(pool)
    .await
    .expect("workspace");
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input) VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}')",
    )
    .bind(build_job)
    .bind(organization)
    .bind(owner)
    .execute(pool)
    .await
    .expect("build job");
    sqlx::query(
        "INSERT INTO workspace_builds (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id) VALUES ($1, $2, $3, 1, 'start', $4, $5)",
    )
    .bind(build)
    .bind(workspace)
    .bind(version)
    .bind(owner)
    .bind(build_job)
    .execute(pool)
    .await
    .expect("build");
    sqlx::query(
        "INSERT INTO workspace_resources (id, job_id, transition, type, name) VALUES ($1, $2, 'start', 'docker_container', 'dev')",
    )
    .bind(resource)
    .bind(build_job)
    .execute(pool)
    .await
    .expect("resource");
    Chain {
        organization,
        owner: *owner,
        workspace,
        resource,
        agent,
    }
}

async fn insert_agent(pool: &PgPool, id: Uuid, resource: Uuid, hash: &[u8]) {
    sqlx::query(
        "INSERT INTO workspace_agents (id, resource_id, name, auth_token_hash, architecture, operating_system) VALUES ($1, $2, 'main', $3, 'unknown', 'linux')",
    )
    .bind(id)
    .bind(resource)
    .bind(hash)
    .execute(pool)
    .await
    .expect("agent");
}

async fn stored_pair(pool: &PgPool, user: Uuid) -> (String, String) {
    let row = sqlx::query("SELECT private_key, public_key FROM ssh_keys WHERE user_id = $1")
        .bind(user)
        .fetch_one(pool)
        .await
        .expect("stored pair");
    (row.get("private_key"), row.get("public_key"))
}

#[tokio::test]
async fn routes_encrypt_rotate_and_deliver_only_to_the_bound_agent() {
    let Some(fixture) = Fixture::start("git_ssh_routes").await else {
        return;
    };
    fixture
        .state
        .ensure_git_ssh_key(fixture.owner)
        .await
        .expect("owner key");
    fixture
        .state
        .ensure_git_ssh_key(fixture.other)
        .await
        .expect("other key");

    let (before_private, before_public) = stored_pair(&fixture.pool, fixture.owner).await;
    assert!(before_private.starts_with("ldv1.1."));
    assert!(!before_private.contains("BEGIN OPENSSH PRIVATE KEY"));
    // Replaying the creation hook is non-destructive.
    fixture
        .state
        .ensure_git_ssh_key(fixture.owner)
        .await
        .expect("replayed key creation");
    assert_eq!(
        stored_pair(&fixture.pool, fixture.owner).await,
        (before_private.clone(), before_public.clone())
    );

    let (status, public, _) = fixture
        .send(
            Method::GET,
            "/api/v1/users/me/gitsshkey",
            Some(&fixture.owner_token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{public}");
    assert_eq!(public["public_key"], before_public);
    assert!(public.get("private_key").is_none());

    let (status, _, _) = fixture
        .send(
            Method::GET,
            &format!("/api/v1/users/{}/gitsshkey", fixture.owner),
            Some(&fixture.member_token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "cross-user member read");
    let (status, _, _) = fixture
        .send(
            Method::GET,
            &format!("/api/v1/users/{}/gitsshkey", fixture.other),
            Some(&fixture.owner_token),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "deployment owner may read public key"
    );
    let (status, _, _) = fixture
        .send(
            Method::GET,
            "/api/v1/users/me/gitsshkey",
            Some(&fixture.other_token),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "ordinary users may read their own public key"
    );

    let (status, old_agent, headers) = fixture
        .send(
            Method::GET,
            "/api/v1/agent/gitsshkey",
            Some(&fixture.owner_agent_token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{old_agent}");
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(old_agent["public_key"], before_public);
    assert!(
        old_agent["private_key"]
            .as_str()
            .expect("private")
            .contains("BEGIN OPENSSH PRIVATE KEY")
    );
    let (status, replay, _) = fixture
        .send(
            Method::GET,
            "/api/v1/agent/gitsshkey",
            Some(&fixture.owner_agent_token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay, old_agent, "an unchanged key is safe to retry");

    let (status, regenerated, _) = fixture
        .send(
            Method::PUT,
            "/api/v1/users/me/gitsshkey",
            Some(&fixture.owner_token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{regenerated}");
    assert!(regenerated.get("private_key").is_none());
    assert_ne!(regenerated["public_key"], before_public);
    let (status, rotated_agent, _) = fixture
        .send(
            Method::GET,
            "/api/v1/agent/gitsshkey",
            Some(&fixture.owner_agent_token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(
        rotated_agent["private_key"], old_agent["private_key"],
        "replay after rotation gets current key"
    );
    assert_eq!(rotated_agent["public_key"], regenerated["public_key"]);

    let (status, other_agent, _) = fixture
        .send(
            Method::GET,
            "/api/v1/agent/gitsshkey",
            Some(&fixture.other_agent_token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(
        other_agent["public_key"], rotated_agent["public_key"],
        "foreign owner key isolation"
    );
    let (status, _, _) = fixture
        .send(
            Method::GET,
            "/api/v1/agent/gitsshkey",
            Some("not-an-agent-token"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, created, _) = fixture
        .send(
            Method::POST,
            "/api/v1/users",
            Some(&fixture.owner_token),
            Some(json!({
                "username": "created-by-route",
                "email": "created-by-route@example.com",
                "password": "CorrectHorseBatteryStaple!",
                "organization_ids": [fixture.owner_chain.organization],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let created_id: Uuid = created["id"]
        .as_str()
        .expect("created id")
        .parse()
        .expect("uuid");
    let (created_private, created_public) = stored_pair(&fixture.pool, created_id).await;
    assert!(created_private.starts_with("ldv1.1."));
    assert!(!created_private.contains("BEGIN OPENSSH PRIVATE KEY"));
    assert!(created_public.starts_with("ssh-ed25519 "));

    // Keep the chain fields live in this test: they document the exact tuple
    // used by the agent join rather than a random workspace/owner pair.
    assert_eq!(fixture.owner_chain.owner, fixture.owner);
    assert_eq!(fixture.other_chain.owner, fixture.other);
    assert_ne!(fixture.owner_chain.workspace, fixture.other_chain.workspace);
    assert_ne!(
        fixture.owner_chain.organization,
        fixture.other_chain.organization
    );
}

/// Self-addressed Git SSH key routes enforce the narrow personal literals:
/// empty and generic-scope PATs fail closed on read and regenerate,
/// `read_personal` sees only the public half, `update_personal` retains the
/// owner rotation (and a role-less member self-rotates through the engine's
/// personal floor), and foreign-target mutations stay denied for the
/// generic gate and ordinary-verb RBAC.
#[tokio::test]
async fn self_addressed_key_routes_gate_on_personal_scopes() {
    let Some(f) = Fixture::start("git-personal-scopes").await else {
        return;
    };
    let (status, key, _) = f
        .send(
            Method::PUT,
            "/api/v1/users/me/gitsshkey",
            Some(&f.owner_token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "seed rotation: {key}");
    let (before_private, before_public) = stored_pair(&f.pool, f.owner).await;

    let empty_pat = f.pat(f.owner, &[], &[]).await;
    let generic_read = f.pat(f.owner, &["read"], &[]).await;
    let generic_write = f.pat(f.owner, &["update"], &[]).await;
    let personal_read = f.pat(f.owner, &["read_personal"], &[]).await;
    let personal_write = f.pat(f.owner, &["update_personal"], &[]).await;

    // Reads: empty and generic-`read` credentials fail closed (the personal
    // surface carries only the narrow name); `read_personal` sees the
    // public half through the engine's owner-scoped personal verb.
    let (status, _, _) = f
        .send(
            Method::GET,
            "/api/v1/users/me/gitsshkey",
            Some(&empty_pat),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = f
        .send(
            Method::GET,
            "/api/v1/users/me/gitsshkey",
            Some(&generic_read),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "generic read must not reach the personal key surface"
    );
    let (status, body, _) = f
        .send(
            Method::GET,
            "/api/v1/users/me/gitsshkey",
            Some(&personal_read),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["public_key"], before_public);
    assert!(body.get("private_key").is_none());

    // Regeneration: empty, both generic names, and the personal read name
    // are refused and the stored pair stays byte-identical afterwards.
    for restricted in [&empty_pat, &generic_read, &generic_write, &personal_read] {
        let (status, _, _) = f
            .send(
                Method::PUT,
                "/api/v1/users/me/gitsshkey",
                Some(restricted),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (current_private, current_public) = stored_pair(&f.pool, f.owner).await;
    assert_eq!(current_public, before_public, "denial rotated the key");
    assert_eq!(current_private, before_private, "denial rotated the key");

    // Foreign targets: the generic gate and ordinary-verb RBAC still deny
    // restricted credentials — including the personal-write PAT, whose
    // narrow name carries nothing about other users' rows.
    let foreign_put = format!("/api/v1/users/{}/gitsshkey", f.other);
    for restricted in [&generic_read, &personal_write] {
        let (status, _, _) = f
            .send(Method::PUT, &foreign_put, Some(restricted), None)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    // The personal-write PAT keeps the owner rotation path; a plain member
    // session (no role grants at all) self-rotates through the engine's
    // self-service floor; the full owner session path is unchanged.
    let (status, rotated, _) = f
        .send(
            Method::PUT,
            "/api/v1/users/me/gitsshkey",
            Some(&personal_write),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "personal-write rotation: {rotated}");
    let (_, rotated_public) = stored_pair(&f.pool, f.owner).await;
    assert_ne!(rotated_public, before_public);
    let (status, member_key, _) = f
        .send(
            Method::PUT,
            "/api/v1/users/me/gitsshkey",
            Some(&f.member_token),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "role-less member keeps self-service via the personal floor: {member_key}"
    );
    let (status, _, _) = f
        .send(
            Method::PUT,
            "/api/v1/users/me/gitsshkey",
            Some(&f.owner_token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "full session retains rotation");
}

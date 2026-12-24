use super::*;

struct AgentCredentialChain {
    organization: Uuid,
    owner: Uuid,
    agent: Uuid,
}

async fn seed_agent_credential_chain(
    pool: &sqlx::PgPool,
    organization_name: &str,
    owner_name: &str,
    requirements: serde_json::Value,
    token_hash: &[u8],
) -> AgentCredentialChain {
    let organization = Uuid::now_v7();
    let owner = Uuid::now_v7();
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
        .bind(organization_name)
        .execute(pool)
        .await
        .expect("organization");
    sqlx::query(
        "INSERT INTO users (id, username, email, name, status) VALUES ($1, $2, $3, $2, 'active')",
    )
    .bind(owner)
    .bind(owner_name)
    .bind(format!("{owner_name}@example.com"))
    .execute(pool)
    .await
    .expect("owner");
    sqlx::query(
        "INSERT INTO templates (id, organization_id, name, provisioner, created_by) VALUES ($1, $2, $3, 'terraform', $4)",
    )
    .bind(template)
    .bind(organization)
    .bind(format!("{owner_name}-template"))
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
        "INSERT INTO template_versions (id, template_id, organization_id, name, created_by, import_job_id, external_auth_providers) VALUES ($1, $2, $3, 'v1', $4, $5, $6)",
    )
    .bind(version)
    .bind(template)
    .bind(organization)
    .bind(owner)
    .bind(import_job)
    .bind(requirements)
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
    .bind(format!("{owner_name}-workspace"))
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
    sqlx::query(
        "INSERT INTO workspace_agents (id, resource_id, name, auth_token_hash, architecture, operating_system) VALUES ($1, $2, 'main', $3, 'unknown', 'linux')",
    )
    .bind(agent)
    .bind(resource)
    .bind(token_hash)
    .execute(pool)
    .await
    .expect("agent");
    AgentCredentialChain {
        organization,
        owner,
        agent,
    }
}

#[tokio::test]
async fn pg_agent_external_auth_is_build_owner_and_host_bound() {
    use crate::{
        ServerOptions,
        agents::{AgentService, EphemeralKeyRing, KeyRing},
        shutdown::NoopRegistry,
    };
    use libredev_agent_token::AgentToken;
    use libredev_db::{MigrateDirection, TestPg, bundled_migrations, migrate};
    use sqlx::postgres::PgPoolOptions;

    let Some(pg) = TestPg::start_or_skip().await.expect("classify pg") else {
        eprintln!("SKIP pg_agent_external_auth: Postgres is unavailable");
        return;
    };
    let fresh = pg.fresh_db("agent-external-auth").await.expect("fresh db");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&fresh.url)
        .await
        .expect("pool");
    migrate(
        &pool,
        &bundled_migrations().expect("migrations"),
        MigrateDirection::Up,
    )
    .await
    .expect("migrations");

    let ring = Arc::new(EphemeralKeyRing::dev());
    let agent_service = Arc::new(AgentService::new(ring.clone()));
    let mut tokens = Vec::new();
    let mut chains = Vec::new();
    for (organization, owner, requirements) in [
        (
            "agent-org-a",
            "alice",
            serde_json::json!([{"id":"github","optional":false}]),
        ),
        (
            "agent-org-b",
            "bob",
            serde_json::json!([{"id":"github","optional":false}]),
        ),
        (
            "agent-org-c",
            "carol",
            serde_json::json!([{"id":"github","optional":true}]),
        ),
        (
            "agent-org-d",
            "dave",
            serde_json::json!([{"id":"gitlab","optional":false}]),
        ),
    ] {
        let token = AgentToken::generate().expect("agent token");
        let hash = ring.hash(&token).expect("hash");
        let chain =
            seed_agent_credential_chain(&pool, organization, owner, requirements, &hash).await;
        assert_ne!(chain.organization, Uuid::nil());
        assert_ne!(chain.owner, Uuid::nil());
        assert_ne!(chain.agent, Uuid::nil());
        tokens.push(token.as_str().to_owned());
        chains.push(chain);
    }

    let keyring = keyring();
    let store: Arc<dyn ExternalAuthStore> = Arc::new(
        crate::external_auth::store::PgExternalAuthStore::new(pool.clone(), Arc::clone(&keyring)),
    );
    store
        .save_link(new_tokens(chains[0].owner, ALICE))
        .await
        .expect("alice link");
    store
        .save_link(new_tokens(chains[1].owner, BOB))
        .await
        .expect("bob link");
    let transport = Arc::new(MockTransport::default());
    let service = ExternalAuthService::with_store(
        std::slice::from_ref(&github_config()),
        store,
        transport as Arc<dyn OAuthTransport>,
        Some(access_url()),
    )
    .expect("service");

    let auth_store = Arc::new(InMemoryAuthStore::new());
    let auth = AuthService::with_store(auth_store as Arc<dyn AuthStore>, &Deployment::default());
    let mut state = AppState::with_options(
        Deployment::default(),
        ServerOptions::default(),
        Some(pool.clone()),
        Arc::new(NoopRegistry),
    )
    .with_auth(auth.clone())
    .with_external_auth(Arc::new(service));
    state.agents = agent_service.clone();
    let api = crate::agents::agent_routes(agent_service)
        .merge(crate::external_auth::routes())
        .layer(AddExtensionLayer::new(auth))
        .with_state(state.clone());
    let app = Router::new().nest("/api/v1", api).with_state(state);

    async fn send(
        app: &Router,
        token: &str,
        provider: &str,
        body: serde_json::Value,
    ) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/agent/external-auth/{provider}"))
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .expect("request"),
            )
            .await
            .expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("body");
        (
            status,
            headers,
            serde_json::from_slice(&bytes).expect("JSON"),
        )
    }

    let git_url = serde_json::json!({"url":"https://github.com/owner/repo.git"});
    let (status, headers, body) = send(&app, &tokens[0], "github", git_url.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["authenticated"], true);
    assert_eq!(body["access_token"], ALICE);
    assert!(!body.to_string().contains(BOB));
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );

    let (status, _, body) = send(&app, &tokens[1], "github", git_url.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["access_token"], BOB);
    assert!(!body.to_string().contains(ALICE));

    let (status, _, body) = send(&app, &tokens[2], "github", git_url.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["authenticated"], false);
    assert!(body.get("access_token").is_none());
    assert_eq!(body["login_url"], "/api/v1/external-auth/github/authorize");
    assert!(!body.to_string().contains(ALICE) && !body.to_string().contains(BOB));

    for invalid in [
        serde_json::json!({"url":"https://github.com.evil.example/owner/repo.git"}),
        serde_json::json!({"url":"https://github.com@evil.example/owner/repo.git"}),
    ] {
        let (status, _, body) = send(&app, &tokens[0], "github", invalid).await;
        assert!(status.is_client_error(), "{status} {body}");
        assert!(!body.to_string().contains(ALICE));
    }

    let (status, _, body) = send(
        &app,
        &tokens[0],
        "github",
        serde_json::json!({"url":"https://github.com/owner/repo.git","owner_id":chains[1].owner}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!body.to_string().contains(ALICE) && !body.to_string().contains(BOB));
    let (status, _, _) = send(
        &app,
        &tokens[0],
        "github",
        serde_json::json!({"url":"https://github.com/owner/repo.git","agent_id":chains[1].agent}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Dave's token is bound to another organization and a build declaring
    // gitlab, not github. Alice's token likewise cannot select Dave's provider.
    let (status, _, body) = send(&app, &tokens[3], "github", git_url.clone()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(!body.to_string().contains(ALICE) && !body.to_string().contains(BOB));
    let (status, _, body) = send(&app, &tokens[0], "gitlab", git_url).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(!body.to_string().contains(ALICE));

    // Agent credentials never become user-session credentials on the existing
    // user route, even when its URL is valid.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/external-auth/github/access-token?url=https%3A%2F%2Fgithub.com%2Fowner%2Frepo.git")
                .header(header::AUTHORIZATION, format!("Bearer {}", tokens[0]))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    pool.close().await;
    fresh.destroy().await.expect("drop db");
}

#[test]
fn agent_response_debug_redacts_token_and_login_url_canaries() {
    let response = crate::external_auth::handlers::AgentExternalAuthResponse {
        provider_id: "github".to_owned(),
        authenticated: true,
        access_token: Some("token-canary".to_owned()),
        login_url: Some("/api/v1/external-auth/github/authorize?state=url-canary".to_owned()),
        expires_at: None,
        optional: false,
    };
    let rendered = format!("{response:?}");
    assert!(!rendered.contains("token-canary"));
    assert!(!rendered.contains("url-canary"));
    assert!(rendered.contains("<redacted>"));
}

//! Route tests for the public cloud instance-identity exchange:
//! `POST /api/v1/agent/exchange/{aws,azure,google}-instance-identity`.
//!
//! The provider verifiers are faked *only at the trait seam* injected
//! through [`agent_routes_with_verifiers`]; everything downstream of the
//! verifier — instance-id lookup, agent-name binding, latest-build
//! gating, token mint/rotate, hash-only storage, error envelopes, token
//! redaction — runs against real Postgres through the real router. The
//! cryptographic validation itself (DER, PKCS#7, chains, JWTs) is
//! covered by the real-crypto unit tests in
//! `src/agents/instance_identity/testkit.rs`.
//!
//! Follows the `tests/agents_api.rs` fixture pattern: containerized
//! Postgres, full `organization -> ... -> agent` seed, requests driven
//! with `tower::oneshot`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use libredev_agent_api::HelloRequest;
use libredev_agent_token::AgentToken;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::agents::{
    AgentService, AwsInstanceIdentityVerifier, AzureInstanceIdentityVerifier, DurableAgentKeyRing,
    EphemeralKeyRing, GoogleInstanceIdentityVerifier, IdentityReject, IdentityVerifiers, KeyRing,
    agent_routes_with_verifiers,
};
use libredev_server::audit::{
    AuditAction, AuditEvent, AuditRecorder, AuditResource, AuditResourceType, SqlAuditStore,
};
use libredev_server::authn::rotation::{RotationError, RotationService, load_into_shared};
use libredev_server::shutdown::NoopRegistry;
use libredev_server::{AppState, ServerOptions};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tower::ServiceExt;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Scripted fake verifiers (route seam only)
// ---------------------------------------------------------------------------

/// One scripted credential outcome.
#[derive(Debug, Clone)]
enum ProviderOutcome {
    /// The credential validates and asserts this instance id.
    Accept(String),
    /// The credential is refused with this rejection.
    Reject(IdentityReject),
}

/// Shared lookup table for the three provider fakes: credential material
/// (the provider's own validation input) maps to a scripted outcome.
#[derive(Debug, Default)]
struct FakeTable(HashMap<String, ProviderOutcome>);

impl FakeTable {
    fn accept(&mut self, credential: impl Into<String>, instance_id: &str) {
        self.0.insert(
            credential.into(),
            ProviderOutcome::Accept(instance_id.into()),
        );
    }

    fn reject(&mut self, credential: impl Into<String>, reject: IdentityReject) {
        self.0
            .insert(credential.into(), ProviderOutcome::Reject(reject));
    }

    fn lookup(&self, credential: &str) -> Result<String, IdentityReject> {
        match self.0.get(credential) {
            Some(ProviderOutcome::Accept(instance_id)) => Ok(instance_id.clone()),
            Some(ProviderOutcome::Reject(reject)) => Err(reject.clone()),
            // Unrecognized credential material stands in for every real
            // validation failure (bad signature, tampered payload, foreign
            // chain, expiry): the verifier says Invalid, the route answers 401.
            None => Err(IdentityReject::Invalid(
                "credential not recognized by the fake verifier".into(),
            )),
        }
    }
}

/// AWS document/signature pairs share one key so a swapped signature under
/// a valid document misses the table (the tampered-signature case).
fn aws_credential(document: &str, signature: &str) -> String {
    format!("{document}\u{1f}{signature}")
}

#[derive(Debug, Default)]
struct FakeAws(FakeTable);

impl FakeAws {
    fn accept(&mut self, credential: impl Into<String>, instance_id: &str) {
        self.0.accept(credential, instance_id);
    }

    fn reject(&mut self, credential: impl Into<String>, reject: IdentityReject) {
        self.0.reject(credential, reject);
    }
}

impl AwsInstanceIdentityVerifier for FakeAws {
    fn validate(&self, document: &str, signature_b64: &str) -> Result<String, IdentityReject> {
        self.0.lookup(&aws_credential(document, signature_b64))
    }
}

#[derive(Debug, Default)]
struct FakeAzure(FakeTable);

impl FakeAzure {
    fn accept(&mut self, credential: impl Into<String>, instance_id: &str) {
        self.0.accept(credential, instance_id);
    }

    fn reject(&mut self, credential: impl Into<String>, reject: IdentityReject) {
        self.0.reject(credential, reject);
    }
}

impl AzureInstanceIdentityVerifier for FakeAzure {
    fn validate(&self, signature_b64: &str) -> Result<String, IdentityReject> {
        self.0.lookup(signature_b64)
    }
}

#[derive(Debug, Default)]
struct FakeGoogle(FakeTable);

impl FakeGoogle {
    fn accept(&mut self, credential: impl Into<String>, instance_id: &str) {
        self.0.accept(credential, instance_id);
    }
}

#[async_trait]
impl GoogleInstanceIdentityVerifier for FakeGoogle {
    async fn validate(&self, json_web_token: &str) -> Result<String, IdentityReject> {
        self.0.lookup(json_web_token)
    }
}

/// Verifier bundle the fixture scripts before mounting.
struct Fakes {
    aws: FakeAws,
    azure: FakeAzure,
    google: FakeGoogle,
}

impl Fakes {
    fn new() -> Self {
        Self {
            aws: FakeAws::default(),
            azure: FakeAzure::default(),
            google: FakeGoogle::default(),
        }
    }

    fn mount(self, keyring: Arc<dyn KeyRing>, pool: PgPool) -> Router {
        let service = Arc::new(AgentService::new(keyring));
        let verifiers = Arc::new(IdentityVerifiers::new(
            Arc::new(self.aws),
            Arc::new(self.azure),
            Arc::new(self.google),
        ));
        let state = AppState::with_options(
            libredev_config::Deployment::default(),
            ServerOptions::default(),
            Some(pool),
            Arc::new(NoopRegistry),
        );
        Router::new()
            .nest("/api/v1", agent_routes_with_verifiers(service, verifiers))
            .with_state(state)
    }
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// An agent registered on a live instance, ready to exchange.
struct AgentFixture {
    _pg: TestPg,
    _db: FreshDb,
    pool: PgPool,
    app: Router,
    keyring: Arc<EphemeralKeyRing>,
    agent: Uuid,
    initial_token: AgentToken,
    resource: Uuid,
    workspace: Uuid,
    build: Uuid,
}

/// Seeds the chain, one agent on build 1 with a live instance row (skipped
/// when `instance_id` is empty), and mounts the routes with the scripted
/// fakes.
async fn fixture(
    tag: &str,
    instance_id: &str,
    configure: impl FnOnce(&mut Fakes, &str),
) -> Option<AgentFixture> {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return None,
        Err(error) => panic!("postgres dependency failed: {error}"),
    };
    let db = pg.fresh_db(tag).await.expect("fresh database");
    let pool = db.pool().await.expect("pool");
    let migrations = bundled_migrations().expect("bundled migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("migrate");

    let keyring = Arc::new(EphemeralKeyRing::dev());
    let chain = seed_chain(&pool, 1).await;
    let initial_token = AgentToken::generate().expect("mint initial token");
    let agent = insert_agent(
        &pool,
        chain.resource,
        "agent-a",
        &keyring.hash(&initial_token).expect("hash"),
    )
    .await;
    if !instance_id.is_empty() {
        register_instance(&pool, agent, instance_id).await;
    }

    let mut fakes = Fakes::new();
    configure(&mut fakes, instance_id);
    let app = fakes.mount(keyring.clone(), pool.clone());

    Some(AgentFixture {
        _pg: pg,
        _db: db,
        pool,
        app,
        keyring,
        agent,
        initial_token,
        resource: chain.resource,
        workspace: chain.workspace,
        build: chain.build,
    })
}

struct Chain {
    workspace: Uuid,
    resource: Uuid,
    build: Uuid,
}

/// Full seed chain; `index` differentiates the unique name columns so one
/// database can host several independent workspaces (cross-user tests).
async fn seed_chain(pool: &PgPool, index: u8) -> Chain {
    let suffix = index.to_string();
    let org = Uuid::now_v7();
    let user = Uuid::now_v7();
    let template = Uuid::now_v7();
    let import_job = Uuid::now_v7();
    let version = Uuid::now_v7();
    let workspace = Uuid::now_v7();
    let build_job = Uuid::now_v7();
    let build = Uuid::now_v7();
    let resource = Uuid::now_v7();

    sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, $2)")
        .bind(org)
        .bind(format!("identity-org-{suffix}"))
        .execute(pool)
        .await
        .expect("seed organization");
    sqlx::query(
        "INSERT INTO users (id, username, email, name, status)
         VALUES ($1, $2, $3, $4, 'active')",
    )
    .bind(user)
    .bind(format!("owner-{suffix}"))
    .bind(format!("owner-{suffix}@example.com"))
    .bind("owner")
    .execute(pool)
    .await
    .expect("seed user");
    sqlx::query(
        "INSERT INTO templates (id, organization_id, name, provisioner, created_by)
         VALUES ($1, $2, $3, 'terraform', $4)",
    )
    .bind(template)
    .bind(org)
    .bind(format!("tpl-{suffix}"))
    .bind(user)
    .execute(pool)
    .await
    .expect("seed template");
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
         VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}')",
    )
    .bind(import_job)
    .bind(org)
    .bind(user)
    .execute(pool)
    .await
    .expect("seed import job");
    sqlx::query(
        "INSERT INTO template_versions (id, template_id, organization_id, name, created_by, import_job_id)
         VALUES ($1, $2, $3, 'v1', $4, $5)",
    )
    .bind(version)
    .bind(template)
    .bind(org)
    .bind(user)
    .bind(import_job)
    .execute(pool)
    .await
    .expect("seed template version");
    sqlx::query(
        "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(workspace)
    .bind(org)
    .bind(user)
    .bind(template)
    .bind(format!("identity-ws-{suffix}"))
    .execute(pool)
    .await
    .expect("seed workspace");
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
         VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}')",
    )
    .bind(build_job)
    .bind(org)
    .bind(user)
    .execute(pool)
    .await
    .expect("seed build job");
    sqlx::query(
        "INSERT INTO workspace_builds (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id)
         VALUES ($1, $2, $3, 1, 'start', $4, $5)",
    )
    .bind(build)
    .bind(workspace)
    .bind(version)
    .bind(user)
    .bind(build_job)
    .execute(pool)
    .await
    .expect("seed build");
    sqlx::query(
        "INSERT INTO workspace_resources (id, job_id, transition, type, name)
         VALUES ($1, $2, 'start', 'docker_container', 'dev')",
    )
    .bind(resource)
    .bind(build_job)
    .execute(pool)
    .await
    .expect("seed resource");

    Chain {
        workspace,
        resource,
        build,
    }
}

async fn insert_agent(pool: &PgPool, resource: Uuid, name: &str, hash: &[u8]) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO workspace_agents (id, resource_id, name, auth_token_hash, architecture, operating_system)
         VALUES ($1, $2, $3, $4, 'unknown', 'linux')",
    )
    .bind(id)
    .bind(resource)
    .bind(name)
    .bind(hash)
    .execute(pool)
    .await
    .expect("insert agent");
    id
}

async fn register_instance(pool: &PgPool, agent: Uuid, instance_id: &str) {
    sqlx::query(
        "INSERT INTO workspace_agent_instances (agent_id, instance_id, status)
         VALUES ($1, $2, 'created')",
    )
    .bind(agent)
    .bind(instance_id)
    .execute(pool)
    .await
    .expect("register instance");
}

async fn agent_hash(pool: &PgPool, agent: Uuid) -> Vec<u8> {
    sqlx::query("SELECT auth_token_hash FROM workspace_agents WHERE id = $1")
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("read agent hash")
        .try_get::<Vec<u8>, _>("auth_token_hash")
        .expect("auth_token_hash is bytea")
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

async fn post_json(
    app: &Router,
    path: &str,
    token: Option<&str>,
    payload: &Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(format!("http://localhost/api/v1/agent{path}"))
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = builder
        .body(Body::from(payload.to_string()))
        .expect("request");
    let response = app
        .clone()
        .oneshot(request)
        .await
        .expect("handler response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("read body");
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or(Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, value)
}

fn aws_document(instance_id: &str) -> String {
    format!(
        r#"{{"instanceId":"{instance_id}","region":"us-east-1","expiration":"2999-01-01T00:00:00Z"}}"#
    )
}

fn aws_payload(instance_id: &str, signature: &str, agent_name: Option<&str>) -> Value {
    json!({
        "document": aws_document(instance_id),
        "signature": signature,
        "agent_name": agent_name,
    })
}

async fn exchange(app: &Router, provider: &str, payload: &Value) -> (StatusCode, Value) {
    post_json(
        app,
        &format!("/exchange/{provider}-instance-identity"),
        None,
        payload,
    )
    .await
}

fn hello_payload() -> Value {
    serde_json::to_value(HelloRequest {
        agent_version: "1.0.0-dev".to_owned(),
        os: "linux".to_owned(),
        arch: "amd64".to_owned(),
        pid: 42,
        boot_id: "boot-1".to_owned(),
        hostname: "dev".to_owned(),
        capabilities: Vec::new(),
        resume: None,
    })
    .expect("hello payload")
}

async fn hello(app: &Router, token: &str) -> StatusCode {
    post_json(app, "/hello", Some(token), &hello_payload())
        .await
        .0
}

/// Extracts the exchanged session token, asserting the once-only wire shape.
fn session_token(body: &Value) -> &str {
    body["session_token"]
        .as_str()
        .expect("exchange response carries session_token")
}

/// `AgentToken::as_str` returns an owned `String`; borrow it for the wire.
fn token_str(token: &AgentToken) -> String {
    token.as_str()
}

fn rotation_recorder(pool: &PgPool) -> AuditRecorder {
    AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone()))).without_exporters()
}

fn rotation_event(action: AuditAction, sequence: u32) -> AuditEvent {
    AuditEvent::background(
        action,
        AuditResource::new(
            AuditResourceType::from("encryption_key"),
            format!("token_hash/{sequence}"),
        ),
    )
}

fn stored_sequence(stored: &[u8]) -> u32 {
    u32::from_be_bytes([stored[0], stored[1], stored[2], stored[3]])
}

// ---------------------------------------------------------------------------
// Happy path per provider (routes are public: no token header is sent)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn aws_valid_identity_exchanges_and_token_authenticates() {
    let Some(fx) = fixture("aws-valid", "i-live", |fakes, instance_id| {
        fakes.aws.accept(
            aws_credential(&aws_document(instance_id), "sig-ok"),
            instance_id,
        );
    })
    .await
    else {
        return;
    };

    let (status, body) = exchange(&fx.app, "aws", &aws_payload("i-live", "sig-ok", None)).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let token = session_token(&body).to_owned();
    assert!(token.starts_with("ldv_ag_"), "wire format: {token}");
    assert_eq!(hello(&fx.app, &token).await, StatusCode::OK);
}

#[tokio::test]
async fn azure_valid_identity_exchanges_and_token_authenticates() {
    let Some(fx) = fixture("azure-valid", "vm-abc-123", |fakes, instance_id| {
        fakes.azure.accept("envelope-ok", instance_id);
    })
    .await
    else {
        return;
    };

    let (status, body) = exchange(
        &fx.app,
        "azure",
        &json!({ "signature": "envelope-ok", "agent_name": null }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(hello(&fx.app, session_token(&body)).await, StatusCode::OK);
}

#[tokio::test]
async fn google_valid_identity_exchanges_and_token_authenticates() {
    let Some(fx) = fixture("google-valid", "3782189245123", |fakes, instance_id| {
        fakes.google.accept("header.claims.sig", instance_id);
    })
    .await
    else {
        return;
    };

    let (status, body) = exchange(
        &fx.app,
        "google",
        &json!({ "json_web_token": "header.claims.sig", "agent_name": null }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(hello(&fx.app, session_token(&body)).await, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// Credential rejections (route behavior for every verifier failure kind)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn invalid_signature_is_rejected_without_rotating_token() {
    let Some(fx) = fixture("aws-badsig", "i-live", |fakes, instance_id| {
        fakes.aws.accept(
            aws_credential(&aws_document(instance_id), "sig-ok"),
            instance_id,
        );
    })
    .await
    else {
        return;
    };
    let before = agent_hash(&fx.pool, fx.agent).await;

    // Valid document, wrong signature: the pair misses the verifier table,
    // exactly as a real PKCS#1 verification failure would.
    let (status, body) =
        exchange(&fx.app, "aws", &aws_payload("i-live", "sig-tampered", None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["message"], "Invalid AWS instance identity.");
    assert_eq!(
        agent_hash(&fx.pool, fx.agent).await,
        before,
        "token must not rotate"
    );
}

#[tokio::test]
async fn tampered_document_is_rejected() {
    let Some(fx) = fixture("aws-tampered", "i-live", |fakes, instance_id| {
        fakes.aws.accept(
            aws_credential(&aws_document(instance_id), "sig-ok"),
            instance_id,
        );
    })
    .await
    else {
        return;
    };

    // Same signature, document bytes swapped after signing: the exact-bytes
    // pairing no longer matches (unit tests prove the real crypto path).
    let mut payload = aws_payload("i-live", "sig-ok", None);
    payload["document"] = json!(aws_document("i-victim"));
    let (status, body) = exchange(&fx.app, "aws", &payload).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "body: {body}");
}

#[tokio::test]
async fn expired_identity_detail_does_not_leak_to_the_wire() {
    let Some(fx) = fixture("azure-expired", "vm-live", |fakes, _instance_id| {
        fakes.azure.reject(
            "envelope-expired",
            IdentityReject::Invalid("payload exp 946684800 is in the past".into()),
        );
    })
    .await
    else {
        return;
    };

    let (status, body) = exchange(
        &fx.app,
        "azure",
        &json!({ "signature": "envelope-expired", "agent_name": null }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["message"], "Invalid Azure instance identity.");
    let rendered = body.to_string();
    assert!(
        !rendered.contains("exp") && !rendered.contains("past"),
        "verifier detail leaked: {rendered}"
    );
}

#[tokio::test]
async fn wrong_root_provider_credentials_are_rejected_per_route() {
    // Each route validates only through its own provider's material: an AWS
    // document is not an Azure envelope and not a Google JWT.
    let Some(fx) = fixture("cross-provider", "i-live", |fakes, _instance_id| {
        fakes
            .aws
            .accept(aws_credential(&aws_document("i-live"), "sig-ok"), "i-live");
    })
    .await
    else {
        return;
    };

    let document = aws_document("i-live");
    let (status, _) = post_json(
        &fx.app,
        "/exchange/azure-instance-identity",
        None,
        &json!({ "signature": document, "agent_name": null }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "aws doc at azure route");

    let (status, _) = post_json(
        &fx.app,
        "/exchange/google-instance-identity",
        None,
        &json!({ "json_web_token": document, "agent_name": null }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "aws doc at google route");
}

#[tokio::test]
async fn unconfigured_provider_answers_service_unavailable() {
    let Some(fx) = fixture("aws-unconfigured", "i-live", |fakes, _instance_id| {
        fakes.aws.reject(
            aws_credential(&aws_document("i-live"), "sig-ok"),
            IdentityReject::NotConfigured("LIBREDEV_AWS_IDENTITY_CA_DIR is unset".into()),
        );
    })
    .await
    else {
        return;
    };

    let (status, body) = exchange(&fx.app, "aws", &aws_payload("i-live", "sig-ok", None)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body["message"],
        "AWS instance identity exchange is not configured on this deployment."
    );
}

// ---------------------------------------------------------------------------
// Instance lookup, name binding, build gating
// ---------------------------------------------------------------------------

#[tokio::test]
async fn valid_credential_for_unregistered_instance_is_not_found() {
    // Empty instance id: no rows pre-registered at all.
    let Some(fx) = fixture("aws-unknown", "", |fakes, _instance_id| {
        fakes.aws.accept(
            aws_credential(&aws_document("i-never-seen"), "sig-ok"),
            "i-never-seen",
        );
    })
    .await
    else {
        return;
    };

    let (status, _) = exchange(&fx.app, "aws", &aws_payload("i-never-seen", "sig-ok", None)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "existence-hiding 404");
}

#[tokio::test]
async fn soft_deleted_instance_row_does_not_resolve() {
    let Some(fx) = fixture("aws-softdel", "i-live", |fakes, instance_id| {
        fakes.aws.accept(
            aws_credential(&aws_document(instance_id), "sig-ok"),
            instance_id,
        );
    })
    .await
    else {
        return;
    };
    sqlx::query("UPDATE workspace_agent_instances SET deleted_at = now() WHERE agent_id = $1")
        .bind(fx.agent)
        .execute(&fx.pool)
        .await
        .expect("soft delete instance row");

    let (status, _) = exchange(&fx.app, "aws", &aws_payload("i-live", "sig-ok", None)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn wrong_agent_name_is_not_found() {
    let Some(fx) = fixture("aws-badname", "i-live", |fakes, instance_id| {
        fakes.aws.accept(
            aws_credential(&aws_document(instance_id), "sig-ok"),
            instance_id,
        );
    })
    .await
    else {
        return;
    };

    let (status, _) = exchange(
        &fx.app,
        "aws",
        &aws_payload("i-live", "sig-ok", Some("agent-z")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn ambiguous_instance_without_name_lists_candidates_and_name_selects() {
    let Some(fx) = fixture("aws-ambiguous", "i-live", |fakes, instance_id| {
        fakes.aws.accept(
            aws_credential(&aws_document(instance_id), "sig-ok"),
            instance_id,
        );
    })
    .await
    else {
        return;
    };
    // Second agent on the same resource and instance id.
    let other_token = AgentToken::generate().expect("token");
    let other = insert_agent(
        &fx.pool,
        fx.resource,
        "agent-b",
        &fx.keyring.hash(&other_token).expect("hash"),
    )
    .await;
    register_instance(&fx.pool, other, "i-live").await;
    let mine_before = agent_hash(&fx.pool, fx.agent).await;
    let other_before = agent_hash(&fx.pool, other).await;

    let (status, body) = exchange(&fx.app, "aws", &aws_payload("i-live", "sig-ok", None)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|m| m.contains("[agent-a, agent-b]")),
        "names must be listed: {body}"
    );

    // Resolving with a name mints for that agent only.
    let (status, body) = exchange(
        &fx.app,
        "aws",
        &aws_payload("i-live", "sig-ok", Some("agent-b")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(
        agent_hash(&fx.pool, other).await,
        fx.keyring
            .hash(&AgentToken::parse(session_token(&body)).expect("parse"))
            .expect("hash"),
        "named agent rotated"
    );
    assert_eq!(
        agent_hash(&fx.pool, fx.agent).await,
        mine_before,
        "unnamed agent untouched"
    );
    assert_ne!(other_before, mine_before);
}

#[tokio::test]
async fn stale_build_may_not_exchange() {
    let Some(fx) = fixture("aws-stale", "i-live", |fakes, instance_id| {
        fakes.aws.accept(
            aws_credential(&aws_document(instance_id), "sig-ok"),
            instance_id,
        );
    })
    .await
    else {
        return;
    };
    // A newer build supersedes the one that registered the instance id.
    let (org, owner, version): (Uuid, Uuid, Uuid) = sqlx::query_as(
        "SELECT w.organization_id, w.owner_id, t.id
           FROM workspaces w JOIN templates t ON t.id = w.template_id
          WHERE w.id = $1",
    )
    .bind(fx.workspace)
    .fetch_one(&fx.pool)
    .await
    .expect("workspace meta");
    let job2 = Uuid::now_v7();
    let build2 = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
         VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}')",
    )
    .bind(job2)
    .bind(org)
    .bind(owner)
    .execute(&fx.pool)
    .await
    .expect("seed build2 job");
    sqlx::query(
        "INSERT INTO workspace_builds (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id)
         VALUES ($1, $2, $3, 2, 'start', $4, $5)",
    )
    .bind(build2)
    .bind(fx.workspace)
    .bind(version)
    .bind(owner)
    .bind(job2)
    .execute(&fx.pool)
    .await
    .expect("seed build2");
    let before = agent_hash(&fx.pool, fx.agent).await;

    let (status, body) = exchange(&fx.app, "aws", &aws_payload("i-live", "sig-ok", None)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|m| m.contains("not registered on the latest build")),
        "body: {body}"
    );
    assert_eq!(agent_hash(&fx.pool, fx.agent).await, before);
    assert_ne!(fx.build, build2);
}

#[tokio::test]
async fn instance_id_recycling_to_new_build_exchanges_again() {
    // Mirror of the gating test: once the *latest* build re-registers the
    // instance id, the same credential exchanges successfully.
    let Some(fx) = fixture("aws-recycled", "i-live", |fakes, instance_id| {
        fakes.aws.accept(
            aws_credential(&aws_document(instance_id), "sig-ok"),
            instance_id,
        );
    })
    .await
    else {
        return;
    };
    let (org, owner, version): (Uuid, Uuid, Uuid) = sqlx::query_as(
        "SELECT w.organization_id, w.owner_id, t.id
           FROM workspaces w JOIN templates t ON t.id = w.template_id
          WHERE w.id = $1",
    )
    .bind(fx.workspace)
    .fetch_one(&fx.pool)
    .await
    .expect("workspace meta");
    let job2 = Uuid::now_v7();
    let build2 = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
         VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}')",
    )
    .bind(job2)
    .bind(org)
    .bind(owner)
    .execute(&fx.pool)
    .await
    .expect("seed build2 job");
    sqlx::query(
        "INSERT INTO workspace_builds (id, workspace_id, template_version_id, build_number, transition, initiator_id, job_id)
         VALUES ($1, $2, $3, 2, 'start', $4, $5)",
    )
    .bind(build2)
    .bind(fx.workspace)
    .bind(version)
    .bind(owner)
    .bind(job2)
    .execute(&fx.pool)
    .await
    .expect("seed build2");
    let resource2 = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO workspace_resources (id, job_id, transition, type, name)
         VALUES ($1, $2, 'start', 'docker_container', 'dev')",
    )
    .bind(resource2)
    .bind(job2)
    .execute(&fx.pool)
    .await
    .expect("seed resource2");
    // The agent re-registers on build 2.
    let agent2 = insert_agent(
        &fx.pool,
        resource2,
        "agent-a",
        &fx.keyring
            .hash(&AgentToken::generate().expect("token"))
            .expect("hash"),
    )
    .await;
    register_instance(&fx.pool, agent2, "i-live").await;
    // And the build-1 agent is gone (projection deletes old agent rows).
    sqlx::query("UPDATE workspace_agents SET deleted_at = now() WHERE id = $1")
        .bind(fx.agent)
        .execute(&fx.pool)
        .await
        .expect("retire build1 agent");

    let (status, body) = exchange(&fx.app, "aws", &aws_payload("i-live", "sig-ok", None)).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(
        agent_hash(&fx.pool, agent2).await,
        fx.keyring
            .hash(&AgentToken::parse(session_token(&body)).expect("parse"))
            .expect("hash")
    );
}

// ---------------------------------------------------------------------------
// Cross-user isolation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn foreign_workspace_agents_are_not_shadowed_or_resolved_silently() {
    let Some(fx) = fixture("cross-user", "i-shared", |fakes, instance_id| {
        fakes.aws.accept(
            aws_credential(&aws_document(instance_id), "sig-ok"),
            instance_id,
        );
    })
    .await
    else {
        return;
    };
    // A second organization/owner/workspace registers the SAME instance id
    // under a different agent name.
    let other_chain = seed_chain(&fx.pool, 2).await;
    let other_token = AgentToken::generate().expect("token");
    let other_agent = insert_agent(
        &fx.pool,
        other_chain.resource,
        "agent-foreign",
        &fx.keyring.hash(&other_token).expect("hash"),
    )
    .await;
    register_instance(&fx.pool, other_agent, "i-shared").await;
    let mine_before = agent_hash(&fx.pool, fx.agent).await;

    // Ambiguous across users: never silently picks one, and the name list is
    // only disclosed to a caller with *proven* instance identity (409).
    let (status, body) = exchange(&fx.app, "aws", &aws_payload("i-shared", "sig-ok", None)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|m| m.contains("[agent-a, agent-foreign]")),
        "body: {body}"
    );

    // Naming the foreign agent DOES bind to it (reference parity: the cloud
    // proof is the authority), but it rotates only that agent's token.
    let (status, body) = exchange(
        &fx.app,
        "aws",
        &aws_payload("i-shared", "sig-ok", Some("agent-foreign")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let foreign_token = session_token(&body).to_owned();
    assert_eq!(
        agent_hash(&fx.pool, other_agent).await,
        fx.keyring
            .hash(&AgentToken::parse(&foreign_token).expect("parse"))
            .expect("hash")
    );
    assert_eq!(
        agent_hash(&fx.pool, fx.agent).await,
        mine_before,
        "own workspace's agent must not rotate"
    );
    // The exchanged foreign token authenticates as the *foreign* agent; the
    // seeded local token still authenticates as ours.
    assert_eq!(hello(&fx.app, &foreign_token).await, StatusCode::OK);
    assert_eq!(
        hello(&fx.app, &token_str(&fx.initial_token)).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn deleted_agents_do_not_ambiguity_block_an_instance() {
    let Some(fx) = fixture("cross-deleted", "i-shared", |fakes, instance_id| {
        fakes.aws.accept(
            aws_credential(&aws_document(instance_id), "sig-ok"),
            instance_id,
        );
    })
    .await
    else {
        return;
    };
    let other_chain = seed_chain(&fx.pool, 2).await;
    let other_agent = insert_agent(
        &fx.pool,
        other_chain.resource,
        "agent-foreign",
        &fx.keyring
            .hash(&AgentToken::generate().expect("token"))
            .expect("hash"),
    )
    .await;
    register_instance(&fx.pool, other_agent, "i-shared").await;
    sqlx::query("UPDATE workspace_agents SET deleted_at = now() WHERE id = $1")
        .bind(other_agent)
        .execute(&fx.pool)
        .await
        .expect("soft delete foreign agent");

    // With the foreign agent deleted, the exchange resolves uniquely again.
    let (status, body) = exchange(&fx.app, "aws", &aws_payload("i-shared", "sig-ok", None)).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(
        agent_hash(&fx.pool, fx.agent).await,
        fx.keyring
            .hash(&AgentToken::parse(session_token(&body)).expect("parse"))
            .expect("hash")
    );
}

// ---------------------------------------------------------------------------
// One-time return, rotation, hash-only storage
// ---------------------------------------------------------------------------

#[tokio::test]
async fn exchange_rotates_and_each_token_works_exactly_until_the_next_exchange() {
    let Some(fx) = fixture("aws-rotate", "i-live", |fakes, instance_id| {
        fakes.aws.accept(
            aws_credential(&aws_document(instance_id), "sig-ok"),
            instance_id,
        );
    })
    .await
    else {
        return;
    };
    // Seeded token authenticates before the exchange.
    assert_eq!(
        hello(&fx.app, &token_str(&fx.initial_token)).await,
        StatusCode::OK
    );

    let (status, body) = exchange(&fx.app, "aws", &aws_payload("i-live", "sig-ok", None)).await;
    assert_eq!(status, StatusCode::OK);
    let first = session_token(&body).to_owned();
    assert_eq!(hello(&fx.app, &first).await, StatusCode::OK);
    // Rotation: the pre-exchange token stops verifying the moment the
    // exchange succeeds.
    assert_eq!(
        hello(&fx.app, &token_str(&fx.initial_token)).await,
        StatusCode::UNAUTHORIZED
    );

    // A second exchange rotates again; the first exchanged token dies.
    let (status, body) = exchange(&fx.app, "aws", &aws_payload("i-live", "sig-ok", None)).await;
    assert_eq!(status, StatusCode::OK);
    let second = session_token(&body).to_owned();
    assert_ne!(first, second, "each exchange mints fresh material");
    assert_eq!(hello(&fx.app, &second).await, StatusCode::OK);
    assert_eq!(
        hello(&fx.app, &first).await,
        StatusCode::UNAUTHORIZED,
        "plaintext is one-time: rotation supersedes it"
    );
}

#[tokio::test]
async fn exchange_rehashes_after_rotation_before_returning_plaintext() {
    let pg = match TestPg::start_or_skip().await {
        Ok(Some(pg)) => pg,
        Ok(None) => return,
        Err(error) => panic!("postgres dependency failed: {error}"),
    };
    let db = pg.fresh_db("aws-rotation-race").await.expect("fresh database");
    let pool = db.pool().await.expect("pool");
    let migrations = bundled_migrations().expect("bundled migrations");
    migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("migrate");
    let chain = seed_chain(&pool, 90).await;

    let rotation = RotationService::new(pool.clone(), None)
        .with_audit(rotation_recorder(&pool));
    rotation
        .rotate(Duration::from_secs(3600), |context| {
            rotation_event(AuditAction::Create, context.signing_sequence)
        })
        .await
        .expect("seed sequence 1");
    let shared = load_into_shared(&pool, None).await.expect("load sequence 1");
    let keyring = Arc::new(DurableAgentKeyRing::new(Arc::clone(&shared)));
    let rotation = rotation.with_shared_ring(shared);

    // Start from the ordinary reachable population: a live agent credential
    // minted under sequence 1. The first retirement must refuse while this
    // row still carries that reference; only the guarded exchange can drain it.
    let initial = AgentToken::generate().expect("mint initial agent token");
    let initial_hash = keyring.hash(&initial).expect("hash initial agent token");
    assert_eq!(stored_sequence(&initial_hash), 1);
    let agent = insert_agent(&pool, chain.resource, "agent-race", &initial_hash).await;
    register_instance(&pool, agent, "i-race").await;
    let mut fakes = Fakes::new();
    fakes.aws.accept(
        aws_credential(&aws_document("i-race"), "sig-ok"),
        "i-race",
    );
    let app = fakes.mount(keyring, pool.clone());

    // Hold only the agent row lock. The real exchange generates its sequence-1
    // hash and then blocks before the final write; rotation/retirement do not
    // take agent row locks and can therefore commit in this interval.
    let mut blocker = pool.begin().await.expect("begin blocker");
    sqlx::query("SELECT id FROM workspace_agents WHERE id = $1 FOR UPDATE")
        .bind(agent)
        .execute(&mut *blocker)
        .await
        .expect("lock agent row");
    let pending_app = app.clone();
    let pending = tokio::spawn(async move {
        exchange(
            &pending_app,
            "aws",
            &aws_payload("i-race", "sig-ok", None),
        )
        .await
    });

    // Wait until the exchange is actually blocked on workspace_agents, which
    // proves its pre-write hash already exists. No server test hook is added.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let waiting = sqlx::query_scalar::<_, i64>(
            "SELECT count(*)::bigint FROM pg_stat_activity
              WHERE datname = current_database() AND pid <> pg_backend_pid()
                AND wait_event_type = 'Lock' AND query LIKE '%workspace_agents%'",
        )
        .fetch_one(&pool)
        .await
        .expect("read lock wait");
        if waiting > 0 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "exchange never blocked");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    rotation
        .rotate(Duration::from_secs(3600), |context| {
            rotation_event(AuditAction::Create, context.signing_sequence)
        })
        .await
        .expect("rotate to sequence 2 while exchange is delayed");
    let refusal = rotation
        .retire(1, |_| rotation_event(AuditAction::Delete, 1))
        .await;
    assert!(
        matches!(
            refusal,
            Err(RotationError::TokensExist {
                sequence: 1,
                count: 1
            })
        ),
        "the pre-exchange sequence-1 row still blocks retirement"
    );
    blocker.commit().await.expect("release agent row");

    let (status, body) = tokio::time::timeout(Duration::from_secs(30), pending)
        .await
        .expect("exchange completion")
        .expect("exchange task");
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let plaintext = session_token(&body).to_owned();
    let stored = agent_hash(&pool, agent).await;
    assert_eq!(
        stored_sequence(&stored),
        2,
        "the delayed writer rejects its stale sequence-1 hash and retries under sequence 2"
    );
    assert_eq!(
        hello(&app, &plaintext).await,
        StatusCode::OK,
        "plaintext is returned only after its guarded sequence-2 write commits"
    );

    // The guarded replacement drained sequence 1, so the same forced retire
    // now succeeds and clears material without invalidating the returned token.
    rotation
        .retire(1, |_| rotation_event(AuditAction::Delete, 1))
        .await
        .expect("retire after the exchange drains sequence 1");
    assert_eq!(hello(&app, &plaintext).await, StatusCode::OK);
    let cleared: Option<String> = sqlx::query_scalar(
        "SELECT secret FROM encryption_keys WHERE feature = 'token_hash' AND sequence = 1",
    )
    .fetch_one(&pool)
    .await
    .expect("read retired material");
    assert!(cleared.is_none());
}

#[tokio::test]
async fn database_stores_only_the_keyring_hash() {
    let Some(fx) = fixture("aws-hashonly", "i-live", |fakes, instance_id| {
        fakes.aws.accept(
            aws_credential(&aws_document(instance_id), "sig-ok"),
            instance_id,
        );
    })
    .await
    else {
        return;
    };
    let (status, body) = exchange(&fx.app, "aws", &aws_payload("i-live", "sig-ok", None)).await;
    assert_eq!(status, StatusCode::OK);
    let plaintext = session_token(&body);
    let stored = agent_hash(&fx.pool, fx.agent).await;

    // The stored column is exactly the keyring hash of the returned token,
    // never the plaintext itself (and the hash is far shorter than the
    // plaintext, so the plaintext cannot be embedded in it).
    assert_ne!(stored.as_slice(), plaintext.as_bytes());
    assert!(stored.len() < plaintext.len());
    assert_eq!(
        stored,
        fx.keyring
            .hash(&AgentToken::parse(plaintext).expect("parse"))
            .expect("hash")
    );
}

#[tokio::test]
async fn credential_types_redact_signed_material_and_tokens_in_debug() {
    // The wire DTOs must never echo credentials through `Debug` (logs,
    // tracing layers, panic output).
    let aws: libredev_server::agents::AwsInstanceIdentityToken = serde_json::from_value(json!({
        "signature": "SIGNATURE-SECRET", "document": "DOCUMENT-SECRET", "agent_name": "a",
    }))
    .expect("aws request");
    let rendered = format!("{aws:?}");
    assert!(!rendered.contains("SIGNATURE-SECRET"), "{rendered}");
    assert!(!rendered.contains("DOCUMENT-SECRET"), "{rendered}");
    assert!(rendered.contains("<redacted"));

    let azure: libredev_server::agents::AzureInstanceIdentityToken =
        serde_json::from_value(json!({
            "signature": "ENVELOPE-SECRET",
        }))
        .expect("azure request");
    assert!(!format!("{azure:?}").contains("ENVELOPE-SECRET"));

    let google: libredev_server::agents::GoogleInstanceIdentityToken =
        serde_json::from_value(json!({
            "json_web_token": "JWT-SECRET",
        }))
        .expect("google request");
    assert!(!format!("{google:?}").contains("JWT-SECRET"));

    let response = libredev_server::agents::InstanceIdentityExchangeResponse {
        session_token: "ldv_ag_secret_secret".to_owned(),
    };
    let rendered = format!("{response:?}");
    assert!(
        !rendered.contains("ldv_ag_"),
        "Debug leaked token: {rendered}"
    );
}

// ---------------------------------------------------------------------------
// Route plumbing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn malformed_request_bodies_are_bad_requests() {
    let Some(fx) = fixture("aws-malformed", "i-live", |_fakes, _instance_id| {}).await else {
        return;
    };
    let (status, body) = post_json(
        &fx.app,
        "/exchange/aws-instance-identity",
        None,
        &json!({ "unexpected": true }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
}

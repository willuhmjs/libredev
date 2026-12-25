//! Real-PostgreSQL gate for the agent credential lifecycle (gate 64,
//! `reports/agent-credential-lifecycle.md`): the durable `token_hash` ring
//! shared by agent credentials and API keys, and the two inert
//! `agent.*` config keys made real.
//!
//! Coverage map:
//!
//! - `expired_agent_credentials_read_as_the_uniform_unauthorized` —
//!   `agent.token_ttl` enforcement at authentication (migration 0060
//!   `auth_token_expires_at`): an expired row misses the lookup with the
//!   byte-identical 401 of an unknown credential, a live row authenticates,
//!   and a NULL expiry (pre-migration material) is untouched;
//! - `projected_agent_credentials_carry_the_deployment_token_ttl` — the
//!   build projector stamps `now() + agent.token_ttl` at mint time;
//! - `agent_rows_join_the_retirement_reference_guard` — THE finding-A
//!   lifecycle on real rows through the REAL services: two live agent
//!   credentials under sequence 1 block `retire(1)` with the exact count
//!   (deleted and token-less rows do not), authenticating slides each row
//!   to the signing sequence through the shared `SharedTokenRing`, and
//!   retirement then succeeds — and each already-slid row keeps
//!   authenticating with its ORIGINAL token, because the slide migrated
//!   the ROW (same secret, new sequence's stored HMAC) and retirement
//!   ends sequence MATERIAL, not secrets;
//! - `unmigrated_old_sequence_credential_dies_at_deletes_at` — the
//!   population retirement strands: a row that never authenticated keeps
//!   its sequence-1 stored hash and dies at the `deletes_at` schedule
//!   with the byte-identical 401 of an unknown credential (through both
//!   the restart-replica ring and the listener-refreshed shared handle),
//!   while a current-sequence credential keeps working, the retirement
//!   guard still refuses past the schedule while the dead-hash row is
//!   live, and the material is cleared only after the row drains;
//! - `disconnect_grace_projects_silent_loss_as_disconnected` — the shared
//!   `AGENT_STATUS_SQL` / `AGENT_LIVE_SQL` fragments on real rows: the
//!   `agent.disconnect_grace` window (bound as `$2::interval`) turns a
//!   silent connection loss into `disconnected`, heartbeats inside the
//!   window stay `connected`, explicit close answers immediately, the
//!   never-connected `timeout` lease is untouched, and the window is the
//!   knob (widening the grace re-reads the row as connected);
//! - `membership_grace_sweep_closes_ghost_rows` — `NodeMembership`'s
//!   per-tick grace sweep stamps `disconnected_at` on silent-loss ghosts
//!   while live and never-connected rows ride on untouched.
//!
//! Fresh-database migration application (60 files including
//! `0060_agent_token_expiry.sql`) is asserted by every fixture here and by
//! `libredev-db`'s own migration tests. Follows the
//! `tests/agent_instance_identity_pg.rs` / `tests/external_agent_pg.rs`
//! fixture pattern; skipped when Postgres is unavailable.

use std::sync::Arc;
use std::time::Duration;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use libredev_agent_token::AgentToken;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_proto::provisioner::v1 as pb;
use libredev_server::agents::{
    AgentService, DurableAgentKeyRing, EphemeralKeyRing, KeyRing, RingEntry, agent_routes,
};
use libredev_server::audit::{
    AuditAction, AuditEvent, AuditRecorder, AuditResource, AuditResourceType, SqlAuditStore,
};
use libredev_server::authn::rotation::{
    RotationError, RotationService, load_into_shared, refresh_shared,
};
use libredev_server::builds::{AGENT_LIVE_SQL, AGENT_STATUS_SQL, BuildProjector, PepperedAgentTokenHasher};
use libredev_server::scheduler::NodeMembership;
use libredev_server::shutdown::NoopRegistry;
use libredev_server::{AppState, ServerOptions};
use prost::Message as _;
use serde_json::json;
use sqlx::{PgPool, Row};
use tower::ServiceExt;
use uuid::Uuid;

const ROOT_KEY: [u8; 32] = [7_u8; 32];

/// Test chain ids, mirroring `tests/agent_instance_identity_pg.rs`.
struct Chain {
    workspace: Uuid,
    resource: Uuid,
    build: Uuid,
    build_job: Uuid,
}

/// Fresh database + full migration chain (this also applies
/// `0060_agent_token_expiry.sql` and asserts the complete sequence).
async fn fresh_pool(tag: &str) -> Option<(TestPg, FreshDb, PgPool)> {
    let Some(pg) = TestPg::start_or_skip()
        .await
        .expect("classify test Postgres availability")
    else {
        eprintln!("SKIP {tag}: Postgres is unavailable");
        return None;
    };
    let db = pg.fresh_db(tag).await.expect("fresh database");
    let pool = db.pool().await.expect("pool");
    let migrations = bundled_migrations().expect("bundled migrations");
    let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
        .await
        .expect("migrate the full chain");
    assert_eq!(
        outcome.applied.len(),
        migrations.len(),
        "the bundled chain (including 0060_agent_token_expiry) applies on a fresh database"
    );
    Some((pg, db, pool))
}

async fn seed_chain(pool: &PgPool, suffix: &str) -> Chain {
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
        .bind(format!("cred-org-{suffix}"))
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
    .bind(format!("cred-ws-{suffix}"))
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
        build_job,
    }
}

/// Insert an agent carrying `hash` with an explicit expiry expression
/// (`'NULL'` for the pre-migration shape). Runtime-composed SQL, wrapped
/// per the repo's `AssertSqlSafe` rule; the expression is a test literal.
async fn insert_agent_with_expiry(pool: &PgPool, chain: &Chain, name: &str, hash: &[u8], expiry: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO workspace_agents
             (id, resource_id, name, auth_token_hash, architecture, operating_system,
              auth_token_expires_at, first_connected_at, last_connected_at)
         VALUES ($1, $2, $3, $4, 'amd64', 'linux', {expiry}, now(), now())",
    )))
    .bind(id)
    .bind(chain.resource)
    .bind(name)
    .bind(hash)
    .execute(pool)
    .await
    .expect("insert agent");
    id
}

/// The one `EphemeralKeyRing` shape this gate seeds: a single live
/// sequence 1 under `ROOT_KEY`.
fn static_keyring() -> Arc<EphemeralKeyRing> {
    Arc::new(EphemeralKeyRing::new(
        vec![RingEntry {
            seq: 1,
            root_key: ROOT_KEY,
            deletes_at: None,
        }],
        1,
    ))
}

fn agent_app(pool: PgPool, service: Arc<AgentService>) -> Router {
    let state = AppState::with_options(
        libredev_config::Deployment::default(),
        ServerOptions::default(),
        Some(pool),
        Arc::new(NoopRegistry),
    );
    Router::new()
        .nest("/api/v1", agent_routes(service))
        .with_state(state)
}

async fn hello(app: &Router, token: &str) -> (StatusCode, String) {
    let request = Request::builder()
        .method(Method::POST)
        .uri("http://localhost/api/v1/agent/hello")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(
            json!({
                "agent_version": "0.0.0-test",
                "os": "linux",
                "arch": "amd64",
                "pid": 1_u32,
                "boot_id": "boot",
                "hostname": "host",
            })
            .to_string(),
        ))
        .expect("request");
    let response = app.oneshot(request).await.expect("hello");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body")
        .to_vec();
    (status, String::from_utf8_lossy(&body).into_owned())
}

async fn stored_hash(pool: &PgPool, agent: Uuid) -> Vec<u8> {
    sqlx::query("SELECT auth_token_hash FROM workspace_agents WHERE id = $1")
        .bind(agent)
        .fetch_one(pool)
        .await
        .expect("read agent hash")
        .try_get::<Vec<u8>, _>("auth_token_hash")
        .expect("auth_token_hash is bytea")
}

fn sequence_of(stored: &[u8]) -> u32 {
    u32::from_be_bytes([stored[0], stored[1], stored[2], stored[3]])
}

// ---------------------------------------------------------------------------
// Plain recorder + audit events (mirrors `tests/token_rotation.rs`).
// ---------------------------------------------------------------------------

fn recorder(pool: &PgPool) -> AuditRecorder {
    AuditRecorder::new(Arc::new(SqlAuditStore::new(pool.clone()))).without_exporters()
}

fn keyring_event(action: AuditAction, sequence: u32) -> AuditEvent {
    AuditEvent::background(
        action,
        AuditResource::new(
            AuditResourceType::from("encryption_key"),
            format!("token_hash/{sequence}"),
        ),
    )
}

// ---------------------------------------------------------------------------
// Finding B: agent.token_ttl
// ---------------------------------------------------------------------------

/// Authentication honors the mint-time `auth_token_expires_at` clock: an
/// expired credential is the byte-identical 401 of an unknown-but-valid
/// credential (no state leak), a live credential passes, and NULL — every
/// row that predates migration 0060 — keeps its existing behavior.
#[tokio::test]
async fn expired_agent_credentials_read_as_the_uniform_unauthorized() {
    let Some((_pg, _db, pool)) = fresh_pool("cred_ttl_auth").await else {
        return;
    };
    let chain = seed_chain(&pool, "ttl").await;
    let keyring = static_keyring();
    let token = AgentToken::generate().expect("mint agent token");
    let other = AgentToken::generate().expect("mint second agent token");
    let stored = keyring.hash(&token).expect("hash agent token");
    let agent = insert_agent_with_expiry(
        &pool,
        &chain,
        "ttl-agent",
        &stored,
        "now() - interval '1 second'",
    )
    .await;
    let app = agent_app(
        pool.clone(),
        Arc::new(AgentService::new(keyring).with_token_ttl(Duration::from_secs(60))),
    );

    let (expired_status, expired_body) = hello(&app, &token.as_str()).await;
    let (unknown_status, unknown_body) = hello(&app, &other.as_str()).await;
    assert_eq!(expired_status, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown_status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        expired_body, unknown_body,
        "an expired credential must be indistinguishable from an unknown one"
    );

    sqlx::query("UPDATE workspace_agents SET auth_token_expires_at = now() + interval '1 hour' WHERE id = $1")
        .bind(agent)
        .execute(&pool)
        .await
        .expect("extend expiry");
    assert_eq!(
        hello(&app, &token.as_str()).await.0,
        StatusCode::OK,
        "inside the window the credential verifies"
    );

    sqlx::query("UPDATE workspace_agents SET auth_token_expires_at = NULL WHERE id = $1")
        .bind(agent)
        .execute(&pool)
        .await
        .expect("clear expiry");
    assert_eq!(
        hello(&app, &token.as_str()).await.0,
        StatusCode::OK,
        "NULL = pre-migration row: no expiry recorded, behavior unchanged"
    );
}

/// The build projector mints plan-projected agent credentials with the
/// deployment's `agent.token_ttl` stamped into `auth_token_expires_at`
/// (migration 0060): the mint path is the writer the auth path enforces.
#[tokio::test]
async fn projected_agent_credentials_carry_the_deployment_token_ttl() {
    let Some((_pg, _db, pool)) = fresh_pool("cred_ttl_mint").await else {
        return;
    };
    let chain = seed_chain(&pool, "mint").await;
    // Exercise the production durable projector writer, not the ephemeral
    // dev/test exclusion: sequence 1 exists in encryption_keys before mint.
    RotationService::new(pool.clone(), None)
        .with_audit(recorder(&pool))
        .rotate(Duration::from_secs(3600), |context| {
            keyring_event(AuditAction::Create, context.signing_sequence)
        })
        .await
        .expect("seed durable sequence 1");
    let shared = load_into_shared(&pool, None).await.expect("load durable ring");
    let keyring = Arc::new(DurableAgentKeyRing::new(shared));
    let token = AgentToken::generate().expect("mint agent token");
    let agent_id = Uuid::now_v7();
    let resource_id = Uuid::now_v7();

    let state_document = json!({
        "format_version": "1.0",
        "terraform_version": "1.8.4",
        "resources": [{
            "module_address": "",
            "mode": "managed",
            "type": "libredev_agent",
            "name": "minted",
            "provider_name": "registry.terraform.io/libredev/libredev",
            "instances": [{
                "schema_version": 0,
                "attributes": {
                    "id": agent_id.to_string(),
                    "name": "minted",
                    "token": token.as_str(),
                    "os": "linux",
                    "arch": "amd64",
                    "auth": "token"
                }
            }]
        }]
    })
    .to_string();
    let payload = pb::CompletedJob {
        job_id: chain.build_job.to_string(),
        r#type: Some(pb::completed_job::Type::WorkspaceBuild(
            pb::CompletedWorkspaceBuild {
                state: state_document.into_bytes(),
                resources: vec![pb::Resource {
                    id: resource_id.to_string(),
                    name: "minted".into(),
                    r#type: "libredev_agent".into(),
                    agents: vec![pb::Agent {
                        id: agent_id.to_string(),
                        resource_id: resource_id.to_string(),
                        arch: "amd64".into(),
                        operating_system: "linux".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            },
        )),
    }
    .encode_to_vec();
    sqlx::query(
        "UPDATE provisioner_jobs
         SET started_at = COALESCE(started_at, now()), completed_at = now(),
             error = '', terminal_payload = $2
         WHERE id = $1",
    )
    .bind(chain.build_job)
    .bind(&payload)
    .execute(&pool)
    .await
    .expect("terminalize build job");

    let projector = BuildProjector::new(
        pool.clone(),
        Arc::new(PepperedAgentTokenHasher::new(Arc::clone(&keyring))),
    )
    .with_token_ttl(Duration::from_secs(3600));
    assert_eq!(
        projector.project_pending(10).await.expect("project"),
        1,
        "the terminal build projects"
    );

    let seconds_left: f64 = sqlx::query_scalar(
        "SELECT extract(epoch from (auth_token_expires_at - now())) FROM workspace_agents WHERE id = $1",
    )
    .bind(agent_id)
    .fetch_one(&pool)
    .await
    .expect("read minted expiry");
    assert!(
        (3590.0..=3610.0).contains(&seconds_left),
        "the projected credential carries the deployment agent.token_ttl, got {seconds_left}s"
    );
    let stored = stored_hash(&pool, agent_id).await;
    assert_eq!(sequence_of(&stored), 1, "minting lands under the signing sequence");
}

// ---------------------------------------------------------------------------
// Finding A: agent rows in the keyring reference count / retirement guard
// ---------------------------------------------------------------------------

/// The full finding-A lifecycle on real rows through the real services:
/// live `workspace_agents` rows count against retirement (deleted and
/// token-less rows do not), the shared `SharedTokenRing` adoption makes
/// agent authentication slide each row to the signing sequence inside the
/// keep-old window, and retirement then succeeds while every already-slid
/// credential keeps authenticating with its ORIGINAL token.
#[tokio::test]
async fn agent_rows_join_the_retirement_reference_guard() {
    let Some((_pg, _db, pool)) = fresh_pool("cred_retire").await else {
        return;
    };
    let chain = seed_chain(&pool, "retire").await;
    let service = RotationService::new(pool.clone(), None).with_audit(recorder(&pool));
    let first = service
        .rotate(Duration::from_secs(3600), |context| {
            keyring_event(AuditAction::Create, context.signing_sequence)
        })
        .await
        .expect("seed sequence 1");
    assert_eq!(first.signing_sequence, 1);

    let shared = load_into_shared(&pool, None).await.expect("load shared ring");
    let agent_ring = Arc::new(DurableAgentKeyRing::new(Arc::clone(&shared)));
    let token_a = AgentToken::generate().expect("mint agent token a");
    let token_b = AgentToken::generate().expect("mint agent token b");
    let hash_a = agent_ring.hash(&token_a).expect("hash a");
    let hash_b = agent_ring.hash(&token_b).expect("hash b");
    assert_eq!(sequence_of(&hash_a), 1);
    let agent_a = insert_agent_with_expiry(&pool, &chain, "retire-a", &hash_a, "NULL").await;
    let agent_b = insert_agent_with_expiry(&pool, &chain, "retire-b", &hash_b, "NULL").await;
    // Rows that must NOT hold retirement hostage: a soft-deleted agent
    // (never verifies again) and a bootstrap-reserved child without a
    // permanent token (NULL hash).
    let deleted = insert_agent_with_expiry(&pool, &chain, "retire-deleted", &hash_a, "NULL").await;
    sqlx::query("UPDATE workspace_agents SET deleted_at = now() WHERE id = $1")
        .bind(deleted)
        .execute(&pool)
        .await
        .expect("soft-delete agent");
    let tokenless = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO workspace_agents
             (id, resource_id, name, auth_token_hash, architecture, operating_system)
         VALUES ($1, $2, 'retire-tokenless', NULL, 'amd64', 'linux')",
    )
    .bind(tokenless)
    .bind(chain.resource)
    .execute(&pool)
    .await
    .expect("seed token-less child");

    let service = service.with_shared_ring(Arc::clone(&shared));
    let second = service
        .rotate(Duration::from_secs(3600), |context| {
            keyring_event(AuditAction::Create, context.signing_sequence)
        })
        .await
        .expect("rotate to sequence 2");
    assert_eq!(second.signing_sequence, 2);
    assert_eq!(
        second.superseded,
        Some(1),
        "sequence 1 keeps verifying for the keep-old window"
    );

    let app = agent_app(
        pool.clone(),
        Arc::new(AgentService::new(Arc::new(DurableAgentKeyRing::new(Arc::clone(
            &shared,
        ))))),
    );

    // THE guard: retirement refuses while live agent rows carry the
    // sequence — the count is exactly the two live rows (deleted and
    // token-less rows excluded by the union's legs).
    let refusal = service
        .retire(1, |_| keyring_event(AuditAction::Delete, 1))
        .await
        .expect_err("agent rows must block retirement");
    match refusal {
        RotationError::TokensExist { sequence, count } => {
            assert_eq!((sequence, count), (1, 2), "exactly the live agent rows count");
        }
        other => panic!("expected TokensExist, got {other:?}"),
    }

    // The sliding re-hash (auth.rs) moves each authenticating row to the
    // signing sequence through the SHARED ring the rotation just adopted —
    // no restart, no reconstruction.
    assert_eq!(hello(&app, &token_a.as_str()).await.0, StatusCode::OK);
    assert_eq!(sequence_of(&stored_hash(&pool, agent_a).await), 2);
    let refusal = service
        .retire(1, |_| keyring_event(AuditAction::Delete, 1))
        .await
        .expect_err("agent b still carries sequence 1");
    match refusal {
        RotationError::TokensExist { sequence, count } => {
            assert_eq!((sequence, count), (1, 1), "one agent row remains");
        }
        other => panic!("expected TokensExist, got {other:?}"),
    }
    assert_eq!(hello(&app, &token_b.as_str()).await.0, StatusCode::OK);
    assert_eq!(sequence_of(&stored_hash(&pool, agent_b).await), 2);

    // With the reference count drained, retirement proceeds (and clears
    // the material). Both agents keep working with their ORIGINAL tokens
    // because the slide migrated the ROWS: each row now stores the same
    // secret's HMAC under sequence 2, and verification resolves the
    // sequence from the stored row. Retirement ends SEQUENCE 1 MATERIAL,
    // not these secrets. The population that retirement actually strands
    // — a row that never authenticated and still carries a sequence-1
    // stored hash — fails the moment the schedule passes; that direction
    // is pinned by
    // `unmigrated_old_sequence_credential_dies_at_deletes_at` below.
    let retired = service
        .retire(1, |_| keyring_event(AuditAction::Delete, 1))
        .await
        .expect("retire sequence 1 once no live row carries it");
    assert_eq!(retired.sequence, 1);
    assert!(retired.changed, "the announced schedule was in the future");
    assert_eq!(hello(&app, &token_a.as_str()).await.0, StatusCode::OK);
    assert_eq!(hello(&app, &token_b.as_str()).await.0, StatusCode::OK);
}

/// Sequence-versus-secret boundary, pinned for the population a rotation
/// actually strands: a credential whose stored hash still carries the OLD
/// sequence because its agent never authenticated inside the keep-old
/// window (the sliding re-hash only touches rows that present the token).
///
/// The semantics under test:
/// - the presented SECRET is not what expires — `deletes_at` ends the old
///   key's MATERIAL; a row re-hashed under the new sequence keeps its
///   original secret working forever (pinned by
///   `agent_rows_join_the_retirement_reference_guard`), while an
///   UNMIGRATED row dies when its stored sequence's material dies;
/// - the wall-clock schedule, not the admin `retire()` call, ends
///   verification: reaching `deletes_at` alone makes the row miss the
///   lookup with the byte-identical 401 of an unknown credential;
/// - the retirement reference guard is NOT weakened to construct this
///   state: past the schedule it STILL refuses while a live row carries
///   the prefix, and key material is cleared only after the row drains
///   (removed/re-minted) — never early;
/// - adoption is pinned through BOTH convergence shapes the boot supports:
///   a fresh durable load (restart / new replica) and `refresh_shared`
///   on the existing handle (what the commit-bound epoch listener and its
///   backstop run), never a process-state reconstruction.
#[tokio::test]
async fn unmigrated_old_sequence_credential_dies_at_deletes_at() {
    let Some((_pg, _db, pool)) = fresh_pool("cred_deadline").await else {
        return;
    };
    let chain = seed_chain(&pool, "deadline").await;
    let service = RotationService::new(pool.clone(), None).with_audit(recorder(&pool));
    service
        .rotate(Duration::from_secs(3600), |context| {
            keyring_event(AuditAction::Create, context.signing_sequence)
        })
        .await
        .expect("seed sequence 1");
    let shared = load_into_shared(&pool, None).await.expect("load shared ring");
    let agent_ring = Arc::new(DurableAgentKeyRing::new(Arc::clone(&shared)));

    // The stranded credential: minted under sequence 1, then NEVER used
    // again — no `hello`, so the sliding re-hash never migrates it. (This
    // test deliberately performs no authenticated request as this agent
    // before the boundary: one request would slide the row and destroy
    // the unmigrated premise.)
    let stranded = AgentToken::generate().expect("mint stranded token");
    let stranded_hash = agent_ring.hash(&stranded).expect("hash stranded");
    assert_eq!(sequence_of(&stranded_hash), 1);
    let stranded_row =
        insert_agent_with_expiry(&pool, &chain, "deadline-stranded", &stranded_hash, "NULL").await;

    let service = service.with_shared_ring(Arc::clone(&shared));
    service
        .rotate(Duration::from_secs(3600), |context| {
            keyring_event(AuditAction::Create, context.signing_sequence)
        })
        .await
        .expect("rotate to sequence 2");

    // A current-sequence credential — the "replacement token" population,
    // minted (by definition of `hash()`) under the signing sequence after
    // the rotation adopted into the shared ring.
    let replacement = AgentToken::generate().expect("mint replacement token");
    let replacement_hash = agent_ring.hash(&replacement).expect("hash replacement");
    assert_eq!(sequence_of(&replacement_hash), 2);
    insert_agent_with_expiry(&pool, &chain, "deadline-current", &replacement_hash, "NULL").await;

    let app = agent_app(
        pool.clone(),
        Arc::new(AgentService::new(Arc::new(DurableAgentKeyRing::new(Arc::clone(
            &shared,
        ))))),
    );

    // In-window the unmigrated row's stored hash is still one of the exact
    // lookup candidates authentication queries with. Checked at the
    // candidate level (the SQL side of the live lookup is pinned by
    // `expired_agent_credentials_read_as_the_uniform_unauthorized`) to
    // keep the row unmigrated.
    assert!(
        agent_ring
            .lookup_hashes(&stranded)
            .expect("lookup")
            .iter()
            .any(|(_, hash)| *hash == stranded_hash),
        "the keep-old window keeps the old-sequence candidate live"
    );

    // The guard, before the schedule: the stranded row holds retirement.
    let refusal = service
        .retire(1, |_| keyring_event(AuditAction::Delete, 1))
        .await
        .expect_err("a live row carrying the prefix blocks retirement");
    match refusal {
        RotationError::TokensExist { sequence, count } => assert_eq!((sequence, count), (1, 1)),
        other => panic!("expected TokensExist, got {other:?}"),
    }

    // Reach the boundary the way production does: the WALL CLOCK passes
    // the announced schedule (harness time travel on the row's
    // `deletes_at` — a row value, exactly what a real hour would produce;
    // no material is cleared early and the guard is untouched).
    sqlx::query(
        "UPDATE encryption_keys SET deletes_at = now() - interval '1 second'
          WHERE feature = 'token_hash' AND sequence = 1",
    )
    .execute(&pool)
    .await
    .expect("expire the keep-old schedule");

    // Convergence shape 1 (restart / new replica): a fresh durable load,
    // the same read `boot::load_shared_token_ring` performs.
    let restarted = load_into_shared(&pool, None).await.expect("restart ring");
    let restarted_app = agent_app(
        pool.clone(),
        Arc::new(AgentService::new(Arc::new(DurableAgentKeyRing::new(restarted)))),
    );
    // Convergence shape 2 (live replica): the epoch listener / backstop
    // refreshing the SHARED handle in place — the exact call
    // `spawn_ring_listener` drives.
    refresh_shared(&pool, None, &shared)
        .await
        .expect("listener-shaped refresh");

    let (stranded_status, stranded_body) = hello(&app, &stranded.as_str()).await;
    let unknown = AgentToken::generate().expect("mint unknown token");
    let (unknown_status, unknown_body) = hello(&app, &unknown.as_str()).await;
    assert_eq!(stranded_status, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown_status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        stranded_body, unknown_body,
        "a credential stranded on dead sequence material is indistinguishable from an unknown one"
    );
    assert_eq!(
        hello(&restarted_app, &stranded.as_str()).await.0,
        StatusCode::UNAUTHORIZED,
        "the restart replica refuses identically"
    );
    assert_eq!(
        sequence_of(&stored_hash(&pool, stranded_row).await),
        1,
        "the boundary does not rewrite rows: the dead hash stays in place until the agent is re-minted or removed"
    );

    // The current-sequence credential works through BOTH converged
    // handles — the refusal is scoped to the dead sequence, not to the
    // rotation event.
    assert_eq!(hello(&app, &replacement.as_str()).await.0, StatusCode::OK);
    assert_eq!(
        hello(&restarted_app, &replacement.as_str()).await.0,
        StatusCode::OK
    );

    // An UNRELATED later rotation runs the automatic expired sweep. The
    // stranded live agent still references sequence 1, so expiry must not
    // clear its material; the old reference-blind sweep failed here and made
    // the next forced retire degrade to UnknownSequence.
    let third = service
        .rotate(Duration::from_secs(3600), |context| {
            keyring_event(AuditAction::Create, context.signing_sequence)
        })
        .await
        .expect("unrelated rotation to sequence 3");
    assert_eq!(third.signing_sequence, 3);
    let retained: Option<String> = sqlx::query_scalar(
        "SELECT secret FROM encryption_keys WHERE feature = 'token_hash' AND sequence = 1",
    )
    .fetch_one(&pool)
    .await
    .expect("read stranded sequence material");
    assert!(
        retained.is_some(),
        "the expired sweep preserves material until the live agent drains"
    );

    // The guard past the schedule and after that unrelated sweep: STILL
    // `TokensExist`, never `UnknownSequence`, while the live row carries the
    // dead prefix. Retirement clearing waits for the row to drain.
    let refusal = service
        .retire(1, |_| keyring_event(AuditAction::Delete, 1))
        .await
        .expect_err("the dead-hash row still counts against retirement");
    match refusal {
        RotationError::TokensExist { sequence, count } => assert_eq!((sequence, count), (1, 1)),
        other => panic!("expected TokensExist, got {other:?}"),
    }

    // A stranded agent ends up removed (workspace stop, plan re-projection
    // re-mints under the signing sequence) — deletion drains the guard,
    // and only THIS commit clears the material.
    sqlx::query("UPDATE workspace_agents SET deleted_at = now() WHERE id = $1")
        .bind(stranded_row)
        .execute(&pool)
        .await
        .expect("remove the stranded agent");
    service
        .retire(1, |_| keyring_event(AuditAction::Delete, 1))
        .await
        .expect("retire drains once no live row carries the prefix");
    let secret: Option<String> = sqlx::query_scalar(
        "SELECT secret FROM encryption_keys WHERE feature = 'token_hash' AND sequence = 1",
    )
    .fetch_one(&pool)
    .await
    .expect("read sequence 1 row");
    assert!(secret.is_none(), "material is cleared by retirement, never early");

    // And after the clearing commit the current-sequence credential still
    // authenticates (rows migrated to sequence 2 never depended on
    // sequence 1 material).
    assert_eq!(hello(&app, &replacement.as_str()).await.0, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// Finding B: agent.disconnect_grace
// ---------------------------------------------------------------------------
#[allow(clippy::too_many_arguments)]
async fn seed_liveness_agent(
    pool: &PgPool,
    chain: &Chain,
    name: &str,
    first_age: &str,
    last_age: &str,
    closed: bool,
) -> Uuid {
    let id = Uuid::now_v7();
    let first_expr = if first_age.is_empty() {
        "NULL".to_owned()
    } else {
        format!("now() - interval '{first_age}'")
    };
    let last_expr = if last_age.is_empty() {
        "NULL".to_owned()
    } else {
        format!("now() - interval '{last_age}'")
    };
    let closed_expr = if closed { "now()" } else { "NULL" };
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO workspace_agents
             (id, resource_id, name, auth_token_hash, architecture, operating_system,
              first_connected_at, last_connected_at, disconnected_at)
         VALUES ($1, $2, $3, $4, 'amd64', 'linux', {first_expr}, {last_expr}, {closed_expr})",
    )))
    .bind(id)
    .bind(chain.resource)
    .bind(name)
    .bind(vec![9_u8; 36])
    .execute(pool)
    .await
    .expect("seed liveness agent");
    id
}

async fn projected_status(pool: &PgPool, agent: Uuid, grace: Duration) -> String {
    let sql = format!("SELECT {AGENT_STATUS_SQL} FROM workspace_agents a WHERE a.id = $1");
    sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(sql))
        .bind(agent)
        .bind(chrono::TimeDelta::from_std(grace).expect("test grace fits an interval"))
        .fetch_one(pool)
        .await
        .expect("project status")
}

async fn projected_live(pool: &PgPool, agent: Uuid, grace: Duration) -> bool {
    let sql = format!("SELECT {AGENT_LIVE_SQL} FROM workspace_agents a WHERE a.id = $1");
    sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(sql))
        .bind(agent)
        .bind(chrono::TimeDelta::from_std(grace).expect("test grace fits an interval"))
        .fetch_one(pool)
        .await
        .expect("project liveness")
}

/// The shared status fragment on real rows: heartbeat inside the
/// `agent.disconnect_grace` window reads `connected`; a silent loss past
/// the window reads `disconnected` with NO explicit-close write; explicit
/// close answers immediately; the never-connected `timeout` lease is
/// untouched by the window; and the window itself is the knob.
#[tokio::test]
async fn disconnect_grace_projects_silent_loss_as_disconnected() {
    let Some((_pg, _db, pool)) = fresh_pool("cred_grace").await else {
        return;
    };
    let chain = seed_chain(&pool, "grace").await;
    let heartbeat = seed_liveness_agent(&pool, &chain, "g-heartbeat", "2 seconds", "1 second", false).await;
    let silent = seed_liveness_agent(&pool, &chain, "g-silent", "300 seconds", "90 seconds", false).await;
    let closed = seed_liveness_agent(&pool, &chain, "g-closed", "300 seconds", "1 second", true).await;
    let never_fresh = seed_liveness_agent(&pool, &chain, "g-never", "", "", false).await;
    sqlx::query(
        "UPDATE workspace_agents SET created_at = now() - interval '120 seconds', connection_timeout_s = 60
         WHERE id = $1",
    )
    .bind(never_fresh)
    .execute(&pool)
    .await
    .expect("age the never-connected row past its lease");
    let timed_out = never_fresh;

    let grace = Duration::from_secs(60);
    assert_eq!(projected_status(&pool, heartbeat, grace).await, "connected");
    assert!(projected_live(&pool, heartbeat, grace).await);
    assert_eq!(
        projected_status(&pool, silent, grace).await,
        "disconnected",
        "90 s of silence past a 60 s grace is a silent connection loss"
    );
    assert!(!projected_live(&pool, silent, grace).await);
    assert_eq!(projected_status(&pool, closed, grace).await, "disconnected");
    assert!(!projected_live(&pool, closed, grace).await);
    assert_eq!(
        projected_status(&pool, timed_out, grace).await,
        "timeout",
        "the never-connected timeout lease is not the grace's business"
    );

    // The window is the configured knob: widening the grace past the
    // silence re-reads the row as connected (no writes involved).
    assert_eq!(
        projected_status(&pool, silent, Duration::from_secs(120)).await,
        "connected"
    );
}

/// The membership reap's per-tick grace sweep: a row still marked
/// connected whose `last_connected_at` aged past `agent.disconnect_grace`
/// (no explicit close, live replica — the connection died silently) is
/// stamped `disconnected_at` on the next tick; heartbeating rows and
/// never-connected rows (which ride their own timeout lease) are untouched.
#[tokio::test]
async fn membership_grace_sweep_closes_ghost_rows() {
    let Some((_pg, _db, pool)) = fresh_pool("cred_sweep").await else {
        return;
    };
    let chain = seed_chain(&pool, "sweep").await;
    let membership = NodeMembership::new(pool.clone(), Uuid::now_v7(), "host-sweep", "0.0.0-test")
        .with_disconnect_grace(Duration::from_secs(60));
    membership.register().await.expect("register replica");
    membership.heartbeat().await.expect("heartbeat");

    let ghost = seed_liveness_agent(&pool, &chain, "s-ghost", "300 seconds", "90 seconds", false).await;
    let live = seed_liveness_agent(&pool, &chain, "s-live", "60 seconds", "5 seconds", false).await;
    let never = seed_liveness_agent(&pool, &chain, "s-never", "", "", false).await;

    let report = membership.reap_once().await.expect("reap tick");
    assert!(!report.skipped);
    assert!(report.reaped.is_empty(), "the sole replica is alive");
    assert_eq!(
        report.ghosts_disconnected, 1,
        "exactly the grace-expired silent-loss row is closed"
    );

    let stamps = |id: Uuid, pool: &PgPool| async move {
        sqlx::query_scalar::<_, Option<chrono::DateTime<chrono::Utc>>>(
            "SELECT disconnected_at FROM workspace_agents WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read disconnect stamp")
    };
    assert!(
        stamps(ghost, &pool).await.is_some(),
        "the ghost's silent loss is persisted"
    );
    assert!(stamps(live, &pool).await.is_none(), "a heartbeating row is never swept");
    assert!(
        stamps(never, &pool).await.is_none(),
        "never-connected rows ride their connection_timeout_s lease, not the grace"
    );

    // Idempotent: the closed row is not re-counted on the next tick.
    let report = membership.reap_once().await.expect("second reap tick");
    assert_eq!(report.ghosts_disconnected, 0);
}

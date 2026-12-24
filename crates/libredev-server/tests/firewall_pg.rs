//! Real-PostgreSQL tests for the agent firewall lane (spec 15 governed
//! design): versioned policy validation/publishing, `agent_firewall` RBAC,
//! agent policy pull and decision ingestion (lazy session creation, replay
//! idempotency, batch cap, redaction), and the owner/auditor decision and
//! session reads with sequence-cursor pagination, including session drill-down
//! detail/log scope, bounds, existence hiding, and redaction.
//!
//! Run with: `cargo test -p libredev-server --test firewall_pg`

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{Method, StatusCode};
use chrono::{DateTime, Utc};
use libredev_agent_token::AgentToken;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::agents::{AgentService, EphemeralKeyRing, KeyRing};
use libredev_server::authn::AuthService;
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, InMemoryAuthStore, Role};
use libredev_server::authn::tokens::{self, TokenHasher};
use libredev_server::authorization::invalidate_role_cache;
use libredev_server::firewall;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const URL_CANARY: &str = "sup3r-s3cret-canary";

struct Fixture {
    pool: PgPool,
    app: Router,
    /// Deployment owner (site wildcard grants; no role seeding needed).
    ops: String,
    /// Workspace owner in org A; also the seeded agent's owner.
    owner: String,
    owner_id: Uuid,
    /// Same-org peer with no grants until a test grants one.
    peer: String,
    peer_id: Uuid,
    /// Same-org peer with `audit_log/read` (the auditor path).
    auditor: String,
    /// Foreign-organization member.
    outsider: String,
    org_a: Uuid,
    org_b: Uuid,
    agent: Uuid,
    agent_token: String,
    /// Second agent in org A owned by the peer (session-steal refusals).
    peer_agent: Uuid,
    peer_agent_token: String,
    /// Scope-less PAT for the owner (token gate refusals).
    bare_pat: String,
    _pg: libredev_db::TestPg,
    fresh: FreshDb,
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
        let migrations = bundled_migrations().expect("bundled migrations");
        let outcome = migrate(&pool, &migrations, MigrateDirection::Up)
            .await
            .expect("migrate");
        assert_eq!(outcome.applied.len(), migrations.len());

        let mut config = libredev_config::Deployment::default();
        config.http_address = "127.0.0.1:0".parse().expect("address");
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let token_hasher = TokenHasher::test_default();
        let service = AuthService::with_hashers(
            auth_store.clone(),
            &config,
            PasswordHasher::new(Argon2Params::test_default()),
            token_hasher.clone(),
        );

        let ops = auth_store
            .create_user("ops@example.com", "ops", "not-a-hash", Role::Owner)
            .await
            .expect("ops user");
        let owner = auth_store
            .create_user("ada@example.com", "ada", "not-a-hash", Role::Member)
            .await
            .expect("owner user");
        let peer = auth_store
            .create_user("dan@example.com", "dan", "not-a-hash", Role::Member)
            .await
            .expect("peer user");
        let auditor = auth_store
            .create_user("eve@example.com", "eve", "not-a-hash", Role::Member)
            .await
            .expect("auditor user");
        let outsider = auth_store
            .create_user("bob@example.com", "bob", "not-a-hash", Role::Member)
            .await
            .expect("outsider user");
        let mut sessions = Vec::new();
        for user in [&ops, &owner, &peer, &auditor, &outsider] {
            sessions.push(
                service
                    .issue_session(user, AuthMethod::Password, Amr::PWD, false)
                    .await
                    .expect("session")
                    .token,
            );
        }
        let (pat_id, pat_secret, pat) = tokens::mint("pat").expect("mint pat");
        auth_store
            .create_token(
                &pat_id,
                libredev_server::authn::store::NewToken {
                    user_id: owner.id,
                    kind: libredev_server::authn::store::TokenKind::Pat,
                    hashed_secret: token_hasher.hash_secret(&pat_secret).expect("hash"),
                    scopes: vec![],
                    name: "firewall-bare".to_owned(),
                    lifetime_secs: 3600,
                    absolute_lifetime_secs: Some(3600),
                    auth_method: AuthMethod::Password,
                    amr: Amr::PWD,
                    pending_mfa: false,
                    csrf_token: None,
                },
            )
            .await
            .expect("store pat");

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
             ($1, 'ops', 'ops@example.com', 'active'), \
             ($2, 'ada', 'ada@example.com', 'active'), \
             ($3, 'dan', 'dan@example.com', 'active'), \
             ($4, 'eve', 'eve@example.com', 'active'), \
             ($5, 'bob', 'bob@example.com', 'active')",
        )
        .bind(ops.id)
        .bind(owner.id)
        .bind(peer.id)
        .bind(auditor.id)
        .bind(outsider.id)
        .execute(&pool)
        .await
        .expect("seed users");
        sqlx::query(
            "INSERT INTO organization_members (user_id, organization_id) VALUES \
             ($1, $6), ($2, $6), ($3, $6), ($4, $6), ($5, $7)",
        )
        .bind(ops.id)
        .bind(owner.id)
        .bind(peer.id)
        .bind(auditor.id)
        .bind(outsider.id)
        .bind(org_a)
        .bind(org_b)
        .execute(&pool)
        .await
        .expect("seed memberships");

        // Two agent chains in org A: the owner's and the peer's.
        let keyring = Arc::new(EphemeralKeyRing::dev());
        let (agent, agent_token) = seed_agent_chain(&pool, org_a, owner.id, "ada", &keyring).await;
        let (peer_agent, peer_agent_token) =
            seed_agent_chain(&pool, org_a, peer.id, "dan", &keyring).await;

        // The lane mirrors the product's default org-member role, which
        // hands members org-level `workspace/read` (the startup-logs lane
        // seeds it the same way). The peer deliberately stays ungranted so
        // tests can watch the workspace-read gate fire.
        let member_role = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, 'default-member')",
        )
        .bind(member_role)
        .bind(org_a)
        .execute(&pool)
        .await
        .expect("member role");
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
             VALUES ($1, 'org', 'allow', 'workspace', 'read')",
        )
        .bind(member_role)
        .execute(&pool)
        .await
        .expect("member grant");
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(member_role)
        .bind(owner.id)
        .bind(org_a)
        .execute(&pool)
        .await
        .expect("member assignment");

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        state.agents = Arc::new(AgentService::new(keyring));
        let app = Router::new()
            .nest(
                "/api/v1",
                firewall::routes()
                    .merge(firewall::agent_routes(&state))
                    .layer(AddExtensionLayer::new(service)),
            )
            .with_state(state);

        Some(Self {
            pool,
            app,
            ops: sessions[0].clone(),
            owner: sessions[1].clone(),
            owner_id: owner.id,
            peer: sessions[2].clone(),
            peer_id: peer.id,
            auditor: sessions[3].clone(),
            outsider: sessions[4].clone(),
            org_a,
            org_b,
            agent,
            agent_token,
            peer_agent,
            peer_agent_token,
            bare_pat: pat,
            _pg: pg,
            fresh,
        })
    }

    /// Grant `user` org-level allows on one resource type in org A.
    async fn grant(&self, user_id: Uuid, resource_type: &str, actions: &[&str]) {
        self.grant_in(self.org_a, user_id, resource_type, actions)
            .await;
    }

    /// Grant `user` org-level allows on one resource type in a chosen
    /// organization (cross-tenant tests need the foreign-org arm).
    async fn grant_in(
        &self,
        organization: Uuid,
        user_id: Uuid,
        resource_type: &str,
        actions: &[&str],
    ) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(organization)
            .bind(format!("firewall-{resource_type}-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("role");
        for action in actions {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
                 VALUES ($1, 'org', 'allow', $2, $3)",
            )
            .bind(role_id)
            .bind(resource_type)
            .bind(*action)
            .execute(&self.pool)
            .await
            .expect("grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(user_id)
        .bind(organization)
        .execute(&self.pool)
        .await
        .expect("assignment");
        invalidate_role_cache();
    }

    async fn send_json(
        &self,
        token: &str,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(Method::from_bytes(method.as_bytes()).expect("method"))
            .uri(path)
            .header("x-request-id", "firewall-it")
            .header("authorization", format!("Bearer {token}"));
        let payload = match body {
            Some(value) => serde_json::to_vec(&value).expect("body json"),
            None => Vec::new(),
        };
        if !payload.is_empty() {
            builder = builder.header("content-type", "application/json");
        }
        let response = self
            .app
            .clone()
            .oneshot(builder.body(Body::from(payload)).expect("request"))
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
                .unwrap_or_else(|error| Value::String(format!("{error}: {error}")))
        };
        (status, value)
    }

    fn policy_path(&self, organization: Uuid) -> String {
        format!("/api/v1/organizations/{organization}/firewall/policy")
    }

    fn session_path(&self, organization: Uuid, session: Uuid) -> String {
        format!("/api/v1/organizations/{organization}/network/sessions/{session}")
    }

    async fn insert_session(
        &self,
        session: Uuid,
        agent: Uuid,
        workspace: Uuid,
        organization: Uuid,
        owner: Uuid,
    ) {
        sqlx::query(
            "INSERT INTO agent_network_sessions
                 (id, agent_id, workspace_id, organization_id, owner_id, confined_process_name)
             VALUES ($1, $2, $3, $4, $5, 'test-process')",
        )
        .bind(session)
        .bind(agent)
        .bind(workspace)
        .bind(organization)
        .bind(owner)
        .execute(&self.pool)
        .await
        .expect("insert session fixture");
    }

    async fn put_valid_policy(&self, version: i64) -> Value {
        let body = json!({
            "enabled": true,
            "default_action": "deny",
            "rules": [
                {"action": "deny", "priority": 10, "protocol": "tcp",
                 "port_min": 25, "port_max": 25},
                {"action": "allow", "priority": 100, "network": "0.0.0.0/0"},
            ]
        });
        let (status, value) = self
            .send_json(&self.ops, "PUT", &self.policy_path(self.org_a), Some(body))
            .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["version"].as_i64(), Some(version));
        value
    }

    fn decision_log(sequence: i64, action: &str, destination: &str) -> Value {
        json!({
            "sequence_number": sequence,
            "captured_at": "2026-12-20T00:00:00Z",
            "action": action,
            "protocol": "tcp",
            "direction": "outbound",
            "destination": destination,
            "port": 443,
            "matched_rule": "rule-attribution"
        })
    }

    async fn finish(self) {
        let Self {
            pool, fresh, _pg, ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }
}

/// Seed `template -> version -> workspace -> build -> resource -> agent` for
/// `owner` and mint an agent token through the verification `keyring`.
async fn seed_agent_chain(
    pool: &PgPool,
    organization: Uuid,
    owner: Uuid,
    name: &str,
    keyring: &Arc<EphemeralKeyRing>,
) -> (Uuid, String) {
    let template_id: Uuid = sqlx::query_scalar(
        "INSERT INTO templates (organization_id, name, display_name, description, icon, \
         provisioner, created_by) \
         VALUES ($1, $2, $2, '', '', 'terraform'::provisioner_type, $3) RETURNING id",
    )
    .bind(organization)
    .bind(format!("tpl-{name}"))
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed template");
    let version_job_id: Uuid = sqlx::query_scalar(
        "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, \
         input) VALUES ($1, $2, 'template_version_import', 'terraform'::provisioner_type, \
         '{}'::jsonb) RETURNING id",
    )
    .bind(organization)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed version job");
    let version_id: Uuid = sqlx::query_scalar(
        "INSERT INTO template_versions (template_id, organization_id, name, message, readme, \
         created_by, import_job_id) VALUES ($1, $2, 'v1', '', '', $3, $4) RETURNING id",
    )
    .bind(template_id)
    .bind(organization)
    .bind(owner)
    .bind(version_job_id)
    .fetch_one(pool)
    .await
    .expect("seed version");
    let workspace_id: Uuid = sqlx::query_scalar(
        "INSERT INTO workspaces (organization_id, owner_id, template_id, name) \
         VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(organization)
    .bind(owner)
    .bind(template_id)
    .bind(format!("ws-{name}"))
    .fetch_one(pool)
    .await
    .expect("seed workspace");
    let job_id: Uuid = sqlx::query_scalar(
        "INSERT INTO provisioner_jobs (organization_id, initiator_id, job_type, provisioner, \
         input) VALUES ($1, $2, 'workspace_build', 'terraform'::provisioner_type, '{}'::jsonb) \
         RETURNING id",
    )
    .bind(organization)
    .bind(owner)
    .fetch_one(pool)
    .await
    .expect("seed build job");
    sqlx::query(
        "INSERT INTO workspace_builds (workspace_id, template_version_id, build_number, \
         transition, initiator_id, job_id) VALUES ($1, $2, 1, 'start', $3, $4)",
    )
    .bind(workspace_id)
    .bind(version_id)
    .bind(owner)
    .bind(job_id)
    .execute(pool)
    .await
    .expect("seed build");
    let resource_id: Uuid = sqlx::query_scalar(
        "INSERT INTO workspace_resources (job_id, transition, type, name) \
         VALUES ($1, 'start', 'docker_container', $2) RETURNING id",
    )
    .bind(job_id)
    .bind(format!("res-{name}"))
    .fetch_one(pool)
    .await
    .expect("seed resource");
    let token = AgentToken::generate().expect("mint agent token");
    let agent_id: Uuid = sqlx::query_scalar(
        "INSERT INTO workspace_agents (resource_id, name, auth_token_hash, architecture, \
         operating_system) VALUES ($1, $2, $3, 'amd64', 'linux') RETURNING id",
    )
    .bind(resource_id)
    .bind(format!("agent-{name}"))
    .bind(keyring.hash(&token).expect("hash token"))
    .fetch_one(pool)
    .await
    .expect("seed agent");
    (agent_id, token.as_str().to_owned())
}

fn policy_body(cidr: &str) -> Value {
    json!({
        "enabled": true,
        "default_action": "deny",
        "rules": [{"action": "allow", "network": cidr}]
    })
}

#[tokio::test]
async fn policy_validation_and_versioning() {
    let Some(f) = Fixture::start("firewall_policy").await else {
        return;
    };
    // Unknown organizations hide as 404 before RBAC can answer differently.
    let (status, _) = f
        .send_json(&f.ops, "GET", &f.policy_path(Uuid::now_v7()), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // An organization that never published reads version 0, disabled.
    let (status, body) = f
        .send_json(&f.ops, "GET", &f.policy_path(f.org_b), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["version"].as_i64(), Some(0));
    assert_eq!(body["enabled"], json!(false));
    assert!(body["rules"].as_array().expect("rules").is_empty());

    // Invalid CIDRs are 400 with a field-scoped validation and write nothing.
    let (status, body) = f
        .send_json(
            &f.ops,
            "PUT",
            &f.policy_path(f.org_a),
            Some(policy_body("10.0.0.0/33")),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["validations"][0]["field"], "rules[0].network");
    let (status, body) = f
        .send_json(&f.ops, "GET", &f.policy_path(f.org_a), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["version"].as_i64(),
        Some(0),
        "failed writes must not bump"
    );

    // Valid publishes bump versions monotonically; ids are minted and
    // stable across reads.
    f.put_valid_policy(1).await;
    let first = f.put_valid_policy(2).await;
    let rule_ids: Vec<String> = first["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .map(|rule| rule["id"].as_str().expect("minted id").to_owned())
        .collect();
    assert_eq!(rule_ids.len(), 2);
    assert!(Uuid::parse_str(&rule_ids[0]).is_ok());

    // History answers newest first with publish attribution.
    let (status, body) = f
        .send_json(
            &f.ops,
            "GET",
            &format!("{}/versions", f.policy_path(f.org_a)),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let versions = body.as_array().expect("versions");
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0]["version"].as_i64(), Some(2));
    assert_eq!(versions[1]["version"].as_i64(), Some(1));

    // A scope-less PAT refuses before any data access.
    let (status, _) = f
        .send_json(&f.bare_pat, "GET", &f.policy_path(f.org_a), None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    f.finish().await;
}

#[tokio::test]
async fn policy_rbac_and_cross_tenant_isolation() {
    let Some(f) = Fixture::start("firewall_rbac").await else {
        return;
    };
    let canary = json!({
        "enabled": true,
        "default_action": "allow",
        "rules": [{"action": "allow", "priority": 5, "network": "172.16.0.0/12"}]
    });
    let (status, body) = f
        .send_json(&f.ops, "PUT", &f.policy_path(f.org_a), Some(canary))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Ungranted same-org members refuse with the canonical 403 (never an
    // existence or content oracle); foreign members refuse identically.
    let (status, body) = f
        .send_json(&f.peer, "GET", &f.policy_path(f.org_a), None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, _) = f
        .send_json(&f.outsider, "GET", &f.policy_path(f.org_a), None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Audit authority is not policy authority: the auditor still cannot
    // read the policy without an `agent_firewall` grant.
    f.grant(f.auditor_id().await, "audit_log", &["read"]).await;
    let (status, _) = f
        .send_json(&f.auditor, "GET", &f.policy_path(f.org_a), None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // `agent_firewall/read` opens reads only; publishing needs `update`.
    f.grant(f.peer_id, "agent_firewall", &["read"]).await;
    let (status, body) = f
        .send_json(&f.peer, "GET", &f.policy_path(f.org_a), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["version"].as_i64(), Some(1));
    let (status, _) = f
        .send_json(
            &f.peer,
            "PUT",
            &f.policy_path(f.org_a),
            Some(policy_body("10.0.0.0/8")),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Cross-tenant: org B members never reach org A's policy even when
    // granted the same verbs in their own organization (the grant is bound
    // to org B), and org A's content never appears on their side.
    f.grant_in(
        f.org_b,
        f.outsider_id().await,
        "agent_firewall",
        &["read", "update"],
    )
    .await;
    let (status, body) = f
        .send_json(&f.outsider, "GET", &f.policy_path(f.org_a), None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = f
        .send_json(&f.outsider, "GET", &f.policy_path(f.org_b), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.to_string().contains("172.16"));
    assert_eq!(body["version"].as_i64(), Some(0));
    f.finish().await;
}

impl Fixture {
    async fn auditor_id(&self) -> Uuid {
        // The auditor user's database id, recovered by username.
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE username = 'eve'")
            .fetch_one(&self.pool)
            .await
            .expect("auditor id")
    }

    async fn outsider_id(&self) -> Uuid {
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE username = 'bob'")
            .fetch_one(&self.pool)
            .await
            .expect("outsider id")
    }
}

#[tokio::test]
async fn agent_pulls_policy_and_reports_decisions() {
    let Some(f) = Fixture::start("firewall_ingest").await else {
        return;
    };
    f.put_valid_policy(1).await;

    // The agent pulls the current version through its token.
    let (status, body) = f
        .send_json(&f.agent_token, "GET", "/api/v1/agent/firewall/rules", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["enabled"], json!(true));
    assert_eq!(body["version"].as_i64(), Some(1));
    assert_eq!(body["rules"].as_array().expect("rules").len(), 2);

    // Empty batches ack without touching the trail.
    let empty = json!({"session_id": Uuid::now_v7().to_string(), "logs": []});
    let (status, _) = f
        .send_json(
            &f.agent_token,
            "POST",
            "/api/v1/agent/firewall/logs",
            Some(empty),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // First real batch lazily creates the session and persists decisions.
    let session = Uuid::now_v7();
    let batch = json!({
        "session_id": session.to_string(),
        "confined_process_name": "sandbox",
        "logs": [
            Fixture::decision_log(1, "allow", "https://api.example.com/v1"),
            // A deny claiming a matched rule: the attribution must drop.
            Fixture::decision_log(2, "deny", "93.184.216.34:25"),
            Fixture::decision_log(3, "allow", &format!("https://svc:{URL_CANARY}@dl.example.io/pkg")),
        ]
    });
    let (status, body) = f
        .send_json(
            &f.agent_token,
            "POST",
            "/api/v1/agent/firewall/logs",
            Some(batch.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], json!(true));

    // Owner reads the agent timeline: three decisions, arrival-ordered,
    // with server-assigned cursor and deny-side rule stripping.
    let timeline = format!("/api/v1/agents/{}/network-decisions", f.agent);
    let (status, body) = f.send_json(&f.owner, "GET", &timeline, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Redaction ran at the boundary: the credential canary is nowhere.
    assert!(!body.to_string().contains(URL_CANARY), "{body}");
    let decisions = body["decisions"].as_array().expect("decisions");
    assert_eq!(decisions.len(), 3);
    assert_eq!(decisions[0]["client_sequence_number"].as_i64(), Some(1));
    assert_eq!(decisions[0]["matched_rule"], json!("rule-attribution"));
    assert_eq!(decisions[1]["action"], json!("deny"));
    assert_eq!(
        decisions[1]["matched_rule"],
        Value::Null,
        "denies carry no rule"
    );
    assert_eq!(
        decisions[2]["destination"],
        json!("https://dl.example.io/pkg"),
        "URL userinfo must be stripped before storage"
    );
    assert_eq!(
        body["next_sequence_number"].as_i64(),
        decisions[2]["sequence_number"].as_i64()
    );

    // The lazily created session carries token-scoped attribution.
    let (status, body) = f
        .send_json(
            &f.owner,
            "GET",
            &format!("/api/v1/organizations/{}/network/sessions", f.org_a),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let sessions = body.as_array().expect("sessions");
    // The owner sees only their own session (owner-scope narrowing).
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["id"], session.to_string());
    assert_eq!(
        sessions[0]["owner_id"],
        f.owner_id.to_string(),
        "attribution must come from the token-scoped agent context"
    );
    assert_eq!(sessions[0]["confined_process_name"], "sandbox");
    assert_eq!(sessions[0]["last_sequence_number"].as_i64(), Some(3));

    // A full replay re-acks and stores nothing new.
    let (status, _) = f
        .send_json(
            &f.agent_token,
            "POST",
            "/api/v1/agent/firewall/logs",
            Some(batch),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = f.send_json(&f.owner, "GET", &timeline, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["decisions"].as_array().expect("decisions").len(), 3);
    f.finish().await;
}

#[tokio::test]
async fn ingestion_refuses_oversized_bad_and_stolen_batches() {
    let Some(f) = Fixture::start("firewall_ingest_guards").await else {
        return;
    };
    // Over-cap batches are refused, not truncated.
    let huge: Vec<Value> = (1..=1001)
        .map(|sequence| Fixture::decision_log(sequence, "allow", "host.example:443"))
        .collect();
    let batch = json!({"session_id": Uuid::now_v7().to_string(), "logs": huge});
    let (status, body) = f
        .send_json(
            &f.agent_token,
            "POST",
            "/api/v1/agent/firewall/logs",
            Some(batch),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // Malformed session ids are a 400 (our agent always mints one; the
    // reference's silent persistence skip is deliberately not inherited).
    let batch =
        json!({"session_id": "not-a-uuid", "logs": [Fixture::decision_log(1, "allow", "h:1")]});
    let (status, _) = f
        .send_json(
            &f.agent_token,
            "POST",
            "/api/v1/agent/firewall/logs",
            Some(batch),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A session id already owned by another agent reads as not-found —
    // trails never merge across agents.
    let session = Uuid::now_v7();
    let batch = json!({"session_id": session.to_string(), "logs": [Fixture::decision_log(1, "allow", "h:1")]});
    let (status, _) = f
        .send_json(
            &f.agent_token,
            "POST",
            "/api/v1/agent/firewall/logs",
            Some(batch.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = f
        .send_json(
            &f.peer_agent_token,
            "POST",
            "/api/v1/agent/firewall/logs",
            Some(batch),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Skewed capture clocks cannot store future rows: a batch captured an
    // hour ahead lands with a server-time `captured_at`.
    let future = json!({
        "session_id": session.to_string(),
        "logs": [{
            "sequence_number": 2,
            "captured_at": (Utc::now() + chrono::Duration::hours(1)).to_rfc3339(),
            "action": "allow", "protocol": "tcp", "direction": "outbound",
            "destination": "skew.example:443", "port": 443
        }]
    });
    let (status, _) = f
        .send_json(
            &f.agent_token,
            "POST",
            "/api/v1/agent/firewall/logs",
            Some(future),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = f
        .send_json(
            &f.owner,
            "GET",
            &format!("/api/v1/agents/{}/network-decisions", f.agent),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = body["decisions"].as_array().expect("decisions");
    let skewed = rows
        .iter()
        .find(|row| row["client_sequence_number"].as_i64() == Some(2))
        .expect("the skewed row landed");
    let captured_at = DateTime::parse_from_rfc3339(skewed["captured_at"].as_str().expect("time"))
        .expect("parse")
        .with_timezone(&Utc);
    assert!(
        captured_at < Utc::now() + chrono::Duration::minutes(5),
        "future capture must clamp to server time, got {captured_at}"
    );
    f.finish().await;
}

#[tokio::test]
async fn decision_reads_page_by_cursor_and_owner_or_auditor_scope() {
    let Some(f) = Fixture::start("firewall_reads").await else {
        return;
    };
    f.put_valid_policy(1).await;
    let session = Uuid::now_v7();
    let batch = json!({
        "session_id": session.to_string(),
        "confined_process_name": "sandbox",
        "logs": [
            Fixture::decision_log(1, "allow", "one.example:443"),
            Fixture::decision_log(2, "deny", "two.example:25"),
            Fixture::decision_log(3, "allow", "three.example:443"),
        ]
    });
    let (status, _) = f
        .send_json(
            &f.agent_token,
            "POST",
            "/api/v1/agent/firewall/logs",
            Some(batch),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let timeline = format!("/api/v1/agents/{}/network-decisions", f.agent);
    // Without a workspace-read grant even the same-org peer is refused.
    let (status, _) = f.send_json(&f.peer, "GET", &timeline, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    f.grant(f.peer_id, "workspace", &["read"]).await;
    let (status, body) = f.send_json(&f.peer, "GET", &timeline, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["decisions"].as_array().expect("decisions").len(), 3);

    // Cursor pagination: limit pages, `after` resumes, next cursor echoes.
    let (status, body) = f
        .send_json(&f.owner, "GET", &format!("{timeline}?limit=1"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page = body["decisions"].as_array().expect("page");
    assert_eq!(page.len(), 1);
    assert_eq!(page[0]["destination"], json!("one.example:443"));
    let cursor = body["next_sequence_number"].as_i64().expect("cursor");
    let (status, body) = f
        .send_json(
            &f.owner,
            "GET",
            &format!("{timeline}?after={cursor}&limit=1"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["decisions"].as_array().expect("page")[0]["destination"],
        json!("two.example:25")
    );
    // A decision filter narrows the page without moving the cursor.
    let (status, body) = f
        .send_json(&f.owner, "GET", &format!("{timeline}?decision=deny"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let denied = body["decisions"].as_array().expect("denied page");
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0]["action"], json!("deny"));
    // Malformed cursors are 400; a past-the-end cursor is an empty page.
    let (status, _) = f
        .send_json(&f.owner, "GET", &format!("{timeline}?after=-3"), None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .send_json(&f.owner, "GET", &format!("{timeline}?after=abc"), None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = f
        .send_json(
            &f.owner,
            "GET",
            &format!("{timeline}?after=999999999"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["decisions"].as_array().expect("empty page").is_empty());

    // Org-wide reads: a plain member with workspace read still sees no
    // foreign sessions in the org-wide trail (owner narrowing); `audit_log`
    // read opens it (the auditor path); foreign members are refused 403.
    let org_trail = format!("/api/v1/organizations/{}/network/decisions", f.org_a);
    let (status, body) = f.send_json(&f.peer, "GET", &org_trail, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["decisions"]
            .as_array()
            .expect("peer sees none")
            .is_empty()
    );
    f.grant(f.auditor_id().await, "audit_log", &["read"]).await;
    let (status, body) = f.send_json(&f.auditor, "GET", &org_trail, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["decisions"]
            .as_array()
            .expect("auditor sees all")
            .len(),
        3
    );
    let (status, _) = f.send_json(&f.outsider, "GET", &org_trail, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = f
        .send_json(
            &f.auditor,
            "GET",
            &format!(
                "/api/v1/organizations/{}/network/sessions?agent_id={}",
                f.org_a, f.peer_agent
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.as_array()
            .expect("peer agent has no sessions")
            .is_empty()
    );
    f.finish().await;
}

#[tokio::test]
async fn session_detail_and_logs_enforce_scope_and_hide_foreign_ids() {
    let Some(f) = Fixture::start("firewall_session_detail").await else {
        return;
    };
    let owner_session = Uuid::now_v7();
    let peer_session = Uuid::now_v7();
    let foreign_session = Uuid::now_v7();
    let unknown_session = Uuid::now_v7();
    let owner_batch = json!({
        "session_id": owner_session.to_string(),
        "confined_process_name": "sandbox",
        "logs": [
            Fixture::decision_log(1, "allow", &format!("https://svc:{URL_CANARY}@dl.example.io/pkg")),
            Fixture::decision_log(2, "deny", "blocked.example:25")
        ]
    });
    let (status, body) = f
        .send_json(
            &f.agent_token,
            "POST",
            "/api/v1/agent/firewall/logs",
            Some(owner_batch),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let peer_batch = json!({
        "session_id": peer_session.to_string(),
        "logs": [Fixture::decision_log(1, "allow", "peer.example:443")]
    });
    let (status, body) = f
        .send_json(
            &f.peer_agent_token,
            "POST",
            "/api/v1/agent/firewall/logs",
            Some(peer_batch),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    f.insert_session(
        foreign_session,
        f.peer_agent,
        Uuid::now_v7(),
        f.org_b,
        f.peer_id,
    )
    .await;

    // Simulate legacy/hand-edited rows as well as the ingestion boundary:
    // reads must still remove credentials and deny-side attribution.
    sqlx::query(
        "UPDATE agent_network_decisions SET destination = $2
         WHERE session_id = $1 AND client_sequence_number = 1",
    )
    .bind(owner_session)
    .bind(format!("https://legacy:{URL_CANARY}@legacy.example.io/pkg"))
    .execute(&f.pool)
    .await
    .expect("legacy destination fixture");
    sqlx::query(
        "UPDATE agent_network_decisions SET matched_rule = 'deny-rule-must-not-leak'
         WHERE session_id = $1 AND client_sequence_number = 2",
    )
    .bind(owner_session)
    .execute(&f.pool)
    .await
    .expect("legacy rule fixture");

    let owner_detail = f.session_path(f.org_a, owner_session);
    let (status, body) = f.send_json(&f.owner, "GET", &owner_detail, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["id"], owner_session.to_string());
    assert_eq!(body["agent_name"], "agent-ada");
    assert_eq!(body["workspace_name"], "ws-ada");
    assert_eq!(body["workspace_owner"], "ada");
    assert_eq!(body["can_read_workspace"], true);

    // A plain member can drill into their own session, but another member's
    // id is indistinguishable from an unknown id. Link metadata remains hidden
    // without the member's workspace-read grant.
    let (status, body) = f
        .send_json(&f.peer, "GET", &f.session_path(f.org_a, peer_session), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["can_read_workspace"], false);
    assert!(body["agent_name"].is_null());
    assert!(body["workspace_name"].is_null());
    let (status, body) = f
        .send_json(
            &f.peer,
            "GET",
            &format!("{}/logs", f.session_path(f.org_a, peer_session)),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["decisions"].as_array().expect("member rows").len(), 1);
    let (status, _) = f
        .send_json(&f.peer, "GET", &format!("{owner_detail}/logs"), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f.send_json(&f.peer, "GET", &owner_detail, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .send_json(
            &f.owner,
            "GET",
            &f.session_path(f.org_a, peer_session),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .send_json(
            &f.owner,
            "GET",
            &f.session_path(f.org_a, unknown_session),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Audit authority widens session visibility, not workspace navigation
    // authority. The auditor can read both members' sessions and logs.
    f.grant(f.auditor_id().await, "audit_log", &["read"]).await;
    let (status, body) = f.send_json(&f.auditor, "GET", &owner_detail, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["can_read_workspace"], false);
    assert!(body["workspace_owner"].is_null());
    let (status, body) = f
        .send_json(
            &f.auditor,
            "GET",
            &f.session_path(f.org_a, peer_session),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = f
        .send_json(&f.auditor, "GET", &format!("{owner_detail}/logs"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.to_string().contains(URL_CANARY), "{body}");
    assert!(
        !body.to_string().contains("deny-rule-must-not-leak"),
        "{body}"
    );
    assert_eq!(
        body["decisions"][0]["destination"],
        "https://legacy.example.io/pkg"
    );
    assert_eq!(body["decisions"][1]["matched_rule"], Value::Null);

    // Foreign organization members are refused before any session content is
    // returned; a site-wide reader asking for an id under the wrong org gets
    // the same 404 as an unknown id.
    let (status, _) = f.send_json(&f.outsider, "GET", &owner_detail, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = f
        .send_json(&f.ops, "GET", &f.session_path(f.org_b, owner_session), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The same id is visible only through its actual organization to a
    // site-wide auditor; the wrong-org lookup above cannot be used as an
    // existence oracle.
    let (status, body) = f
        .send_json(
            &f.ops,
            "GET",
            &f.session_path(f.org_b, foreign_session),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["organization_id"], f.org_b.to_string());
    let (status, _) = f
        .send_json(
            &f.ops,
            "GET",
            &format!("{}/logs", f.session_path(f.org_b, owner_session)),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .send_json(
            &f.auditor,
            "GET",
            &format!("{}/logs", f.session_path(f.org_a, foreign_session)),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .send_json(
            &f.auditor,
            "GET",
            &f.session_path(f.org_a, foreign_session),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The optional decision-feed filter uses the same scope and never widens
    // a member's view while allowing an auditor to select any session.
    let (status, body) = f
        .send_json(
            &f.owner,
            "GET",
            &format!(
                "/api/v1/organizations/{}/network/decisions?session_id={owner_session}",
                f.org_a
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["decisions"].as_array().expect("owner rows").len(), 2);
    let (status, body) = f
        .send_json(
            &f.owner,
            "GET",
            &format!(
                "/api/v1/organizations/{}/network/decisions?session_id={peer_session}",
                f.org_a
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["decisions"]
            .as_array()
            .expect("hidden rows")
            .is_empty()
    );
    let (status, body) = f
        .send_json(
            &f.auditor,
            "GET",
            &format!(
                "/api/v1/organizations/{}/network/decisions?session_id={peer_session}",
                f.org_a
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["decisions"].as_array().expect("auditor rows").len(), 1);
    let (status, _) = f
        .send_json(
            &f.owner,
            "GET",
            &format!(
                "/api/v1/organizations/{}/network/decisions?session_id=not-a-uuid",
                f.org_a
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    f.finish().await;
}

#[tokio::test]
async fn session_logs_use_ascending_sequence_cursors_and_bounds() {
    let Some(f) = Fixture::start("firewall_session_logs").await else {
        return;
    };
    let session = Uuid::now_v7();
    let batch = json!({
        "session_id": session.to_string(),
        "logs": (1..=5)
            .map(|sequence| {
                Fixture::decision_log(
                    sequence,
                    if sequence == 4 { "deny" } else { "allow" },
                    &format!("host-{sequence}.example:443"),
                )
            })
            .collect::<Vec<_>>()
    });
    let (status, body) = f
        .send_json(
            &f.agent_token,
            "POST",
            "/api/v1/agent/firewall/logs",
            Some(batch),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let logs = f.session_path(f.org_a, session);
    let logs = format!("{logs}/logs");
    let (status, all) = f.send_json(&f.owner, "GET", &logs, None).await;
    assert_eq!(status, StatusCode::OK, "{all}");
    let all_rows = all["decisions"].as_array().expect("all rows");
    assert_eq!(all_rows.len(), 5);
    let sequences: Vec<i64> = all_rows
        .iter()
        .map(|row| row["sequence_number"].as_i64().expect("sequence"))
        .collect();
    assert!(sequences.windows(2).all(|pair| pair[0] < pair[1]));

    let (status, first) = f
        .send_json(&f.owner, "GET", &format!("{logs}?limit=2"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let first_rows = first["decisions"].as_array().expect("first page");
    assert_eq!(first_rows.len(), 2);
    assert_eq!(
        first_rows[0]["sequence_number"].as_i64(),
        Some(sequences[0])
    );
    assert_eq!(
        first_rows[1]["sequence_number"].as_i64(),
        Some(sequences[1])
    );
    let cursor = first["next_sequence_number"].as_i64().expect("cursor");
    assert_eq!(cursor, sequences[1]);
    let (status, second) = f
        .send_json(
            &f.owner,
            "GET",
            &format!("{logs}?after={cursor}&limit=2"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    let second_rows = second["decisions"].as_array().expect("second page");
    assert_eq!(second_rows.len(), 2);
    assert_eq!(
        second_rows[0]["sequence_number"].as_i64(),
        Some(sequences[2])
    );
    assert_eq!(
        second_rows[1]["sequence_number"].as_i64(),
        Some(sequences[3])
    );

    // Both bounds are exclusive and rows remain ascending inside the window.
    let (status, bounded) = f
        .send_json(
            &f.owner,
            "GET",
            &format!(
                "{logs}?after={}&before={}&limit=10",
                sequences[0], sequences[2]
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{bounded}");
    let bounded_rows = bounded["decisions"].as_array().expect("bounded rows");
    assert_eq!(bounded_rows.len(), 1);
    assert_eq!(
        bounded_rows[0]["sequence_number"].as_i64(),
        Some(sequences[1])
    );
    let (status, denied) = f
        .send_json(&f.owner, "GET", &format!("{logs}?decision=deny"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{denied}");
    assert_eq!(denied["decisions"].as_array().expect("denied").len(), 1);
    assert_eq!(denied["decisions"][0]["action"], "deny");

    for query in [
        "after=-1".to_owned(),
        "before=-1".to_owned(),
        "after=abc".to_owned(),
        "before=abc".to_owned(),
        format!("after={}&before={}", sequences[2], sequences[2]),
        format!("after={}&before={}", sequences[3], sequences[2]),
    ] {
        let (status, body) = f
            .send_json(&f.owner, "GET", &format!("{logs}?{query}"), None)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
    }

    let empty_session = Uuid::now_v7();
    f.insert_session(empty_session, f.agent, Uuid::now_v7(), f.org_a, f.owner_id)
        .await;
    let (status, body) = f
        .send_json(
            &f.owner,
            "GET",
            &format!("{}/logs", f.session_path(f.org_a, empty_session)),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["decisions"].as_array().expect("empty").is_empty());
    assert_eq!(body["next_sequence_number"].as_i64(), Some(0));
    let (status, _) = f
        .send_json(
            &f.owner,
            "GET",
            &format!("{}/logs", f.session_path(f.org_a, Uuid::now_v7())),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    f.finish().await;
}

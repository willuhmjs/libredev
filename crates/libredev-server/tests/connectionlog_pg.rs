//! Real-PostgreSQL tests for the connection-log lane: the `/connectionlog`
//! read surface over seeded `connection_logs` rows — filter vocabulary,
//! keyset cursor pagination walk, owner/auditor organization scope (plain
//! members see their own rows; `audit_log/read` widens per organization;
//! the deployment owner reads site-wide; foreign-organization narrowing is
//! a 403, never an empty-list oracle), read-time redaction canaries, and
//! the mounted route itself.
//!
//! Run with: `cargo test -p libredev-server --test connectionlog_pg`

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{Method, StatusCode};
use chrono::{DateTime, TimeZone, Utc};
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::authn::AuthService;
use libredev_server::authn::passwords::{Argon2Params, PasswordHasher};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, InMemoryAuthStore, Role};
use libredev_server::authn::tokens::{self, TokenHasher};
use libredev_server::authorization::invalidate_role_cache;
use libredev_server::connectionlog;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const CREDENTIAL_CANARY: &str = "sup3r-s3cret-canary";

/// Fixed epoch for seeded `connect_time` stamps; row `i` sits at hour `i`.
fn stamp(hour: i64) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0)
        .single()
        .expect("stamp")
        + chrono::Duration::hours(hour)
}

struct Fixture {
    pool: PgPool,
    app: Router,
    /// Deployment owner (site wildcard; sees every organization's rows).
    ops: String,
    /// Org-A member with rows attributed to them.
    ada: String,
    ada_id: Uuid,
    /// Org-A member, no audit grant: sees only their own rows.
    dan: String,
    dan_id: Uuid,
    /// Org-A member granted org `audit_log/read` by [`Fixture::grant_audit`].
    eve: String,
    eve_id: Uuid,
    /// Org-B member (cross-tenant refusal arm).
    bob: String,
    bob_id: Uuid,
    org_a: Uuid,
    org_b: Uuid,
    workspace_a: Uuid,
    workspace_b: Uuid,
    /// Scope-less PAT for ada (token-scope refusal arm).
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

        let config = libredev_config::Deployment {
            http_address: "127.0.0.1:0".parse().expect("address"),
            ..Default::default()
        };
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
        let ada = auth_store
            .create_user("ada@example.com", "ada", "not-a-hash", Role::Member)
            .await
            .expect("ada user");
        let dan = auth_store
            .create_user("dan@example.com", "dan", "not-a-hash", Role::Member)
            .await
            .expect("dan user");
        let eve = auth_store
            .create_user("eve@example.com", "eve", "not-a-hash", Role::Member)
            .await
            .expect("eve user");
        let bob = auth_store
            .create_user("bob@example.com", "bob", "not-a-hash", Role::Member)
            .await
            .expect("bob user");
        let mut sessions = Vec::new();
        for user in [&ops, &ada, &dan, &eve, &bob] {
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
                    user_id: ada.id,
                    kind: libredev_server::authn::store::TokenKind::Pat,
                    hashed_secret: token_hasher.hash_secret(&pat_secret).expect("hash"),
                    scopes: vec![],
                    name: "connection-bare".to_owned(),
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
        .bind(ada.id)
        .bind(dan.id)
        .bind(eve.id)
        .bind(bob.id)
        .execute(&pool)
        .await
        .expect("seed users");
        sqlx::query(
            "INSERT INTO organization_members (user_id, organization_id) VALUES \
             ($1, $6), ($2, $6), ($3, $6), ($4, $6), ($5, $7)",
        )
        .bind(ops.id)
        .bind(ada.id)
        .bind(dan.id)
        .bind(eve.id)
        .bind(bob.id)
        .bind(org_a)
        .bind(org_b)
        .execute(&pool)
        .await
        .expect("seed memberships");

        // Two workspaces in org A (no full lifecycle needed: the projection
        // LEFT JOINs names; the table carries no FKs by design).
        let workspace_a = Self::seed_workspace(&pool, org_a, ada.id, "ada-dev").await;
        let workspace_b = Self::seed_workspace(&pool, org_a, dan.id, "dan-ci").await;

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                connectionlog::routes().layer(AddExtensionLayer::new(service)),
            )
            .with_state(state);

        Some(Self {
            pool,
            app,
            ops: sessions[0].clone(),
            ada: sessions[1].clone(),
            ada_id: ada.id,
            dan: sessions[2].clone(),
            dan_id: dan.id,
            eve: sessions[3].clone(),
            eve_id: eve.id,
            bob: sessions[4].clone(),
            bob_id: bob.id,
            org_a,
            org_b,
            workspace_a,
            workspace_b,
            bare_pat: pat,
            _pg: pg,
            fresh,
        })
    }

    async fn seed_workspace(pool: &PgPool, organization: Uuid, owner: Uuid, name: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO workspaces (organization_id, owner_id, template_id, name) \
             VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(organization)
        .bind(owner)
        .bind(Uuid::now_v7())
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("seed workspace")
    }

    /// Seed one agent row (name lookup arm of the projection). The table's
    /// `agent_token_or_child` CHECK demands a token hash or a parent, so the
    /// row carries a stand-in hash.
    async fn seed_agent(pool: &PgPool, name: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO workspace_agents \
             (resource_id, name, architecture, operating_system, auth_token_hash) \
             VALUES ($1, $2, 'amd64', 'linux', $3) RETURNING id",
        )
        .bind(Uuid::now_v7())
        .bind(name)
        .bind(b"seed-token-hash".to_vec())
        .fetch_one(pool)
        .await
        .expect("seed agent")
    }

    #[allow(clippy::too_many_arguments)]
    async fn seed_connection(
        &self,
        organization: Uuid,
        workspace: Uuid,
        agent: Option<Uuid>,
        user: Uuid,
        method: &str,
        hour: i64,
        ongoing: bool,
    ) -> Uuid {
        self.seed_connection_full(
            organization,
            workspace,
            agent,
            user,
            method,
            hour,
            ongoing,
            "203.0.113.9",
            "libredev-cli/1.0",
            "clean exit",
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn seed_connection_full(
        &self,
        organization: Uuid,
        workspace: Uuid,
        agent: Option<Uuid>,
        user: Uuid,
        method: &str,
        hour: i64,
        ongoing: bool,
        ip: &str,
        user_agent: &str,
        disconnect_reason: &str,
    ) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO connection_logs \
             (organization_id, workspace_id, agent_id, user_id, method, ip, user_agent, code, \
              connect_time, disconnect_time, disconnect_reason, rx_bytes, tx_bytes, \
              client_session_id) \
             VALUES ($1, $2, $3, $4, $5, $6::inet, $7, 0, $8, \
                     CASE WHEN $9 THEN NULL ELSE $10 END, \
                     CASE WHEN $9 THEN NULL ELSE $11 END, \
                     CASE WHEN $9 THEN NULL ELSE 1234 END, \
                     CASE WHEN $9 THEN NULL ELSE 5678 END, $12) \
             RETURNING id",
        )
        .bind(organization)
        .bind(workspace)
        .bind(agent)
        .bind(user)
        .bind(method)
        .bind(ip)
        .bind(user_agent)
        .bind(stamp(hour))
        .bind(ongoing)
        .bind(stamp(hour) + chrono::Duration::minutes(30))
        .bind(disconnect_reason)
        .bind(format!("session-{hour}"))
        .fetch_one(&self.pool)
        .await
        .expect("seed connection row")
    }

    /// Grant `user` org-level `audit_log/read` in `organization`.
    async fn grant_audit(&self, organization: Uuid, user_id: Uuid) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(organization)
            .bind(format!("cl-audit-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("role");
        sqlx::query(
            "INSERT INTO role_grants (role_id, level, effect, resource_type, action) \
             VALUES ($1, 'org', 'allow', 'audit_log', 'read')",
        )
        .bind(role_id)
        .execute(&self.pool)
        .await
        .expect("grant");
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

    async fn get(&self, token: &str, path: &str) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header("x-request-id", "connectionlog-it")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("body");
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(String::new()))
        };
        (status, value)
    }

    async fn rows(&self, token: &str, query: &str) -> Vec<Value> {
        let suffix = if query.is_empty() { "" } else { query };
        let (status, value) = self
            .get(token, &format!("/api/v1/connectionlog{suffix}"))
            .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        value["items"]
            .as_array()
            .cloned()
            .unwrap_or_else(|| panic!("items array expected in {value}"))
    }

    async fn finish(self) {
        let Self {
            pool, fresh, _pg, ..
        } = self;
        pool.close().await;
        fresh.destroy().await.expect("drop test database");
    }
}

fn id_of(row: &Value) -> Uuid {
    Uuid::parse_str(row["id"].as_str().expect("row id")).expect("uuid id")
}

#[tokio::test]
async fn plain_members_only_see_their_own_rows() {
    let Some(f) = Fixture::start("clog-owner").await else {
        return;
    };
    let agent = Fixture::seed_agent(&f.pool, "main").await;
    f.seed_connection(
        f.org_a,
        f.workspace_a,
        Some(agent),
        f.ada_id,
        "ssh",
        1,
        false,
    )
    .await;
    f.seed_connection(f.org_a, f.workspace_b, None, f.dan_id, "tunnel", 2, true)
        .await;
    f.seed_connection(
        f.org_b,
        f.workspace_a,
        None,
        f.dan_id,
        "port_forwarding",
        3,
        false,
    )
    .await;

    // dan is a plain member: both of his rows, but not ada's — even though
    // ada's row lives in dan's own organization.
    let dan_rows = f.rows(&f.dan, "").await;
    assert_eq!(dan_rows.len(), 2, "{dan_rows:?}");
    assert!(dan_rows.iter().all(|row| row["username"] == "dan"));
    // Own-row scope is per row, not per organization: dan also sees his
    // own org-B session, with the organization name projected correctly.
    let tunnel = dan_rows
        .iter()
        .find(|row| row["method"] == "tunnel")
        .expect("tunnel row");
    assert_eq!(tunnel["organization_name"], "alpha");
    let forward = dan_rows
        .iter()
        .find(|row| row["method"] == "port_forwarding")
        .expect("port_forwarding row");
    assert_eq!(forward["organization_name"], "beta");

    let ada_rows = f.rows(&f.ada, "").await;
    assert_eq!(ada_rows.len(), 1);
    assert_eq!(ada_rows[0]["method"], "ssh");
    assert_eq!(ada_rows[0]["username"], "ada");
    assert_eq!(ada_rows[0]["workspace_name"], "ada-dev");
    assert_eq!(ada_rows[0]["agent_name"], "main");

    f.finish().await;
}

/// 0054 lifecycle contract over the real read surface: rows landed by the
/// agent reporter with no end-user correlation (`user_id IS NULL`) are
/// *unknown* — plain members cannot see them (not even the row's own
/// workspace owner), auditors see them with the user fields projected
/// null; `destination` is projected and read-redacted like other
/// agent-supplied text; and an authenticated attach repairs an already
/// landed row, after which the attributed user can see it.
#[tokio::test]
async fn unknown_end_users_are_auditor_only_and_attaches_repair_rows() {
    use libredev_server::terminal::{SqlTerminalConnectionLog, TerminalAttachFacts, TerminalConnectionLog};

    let Some(f) = Fixture::start("clog-unknown").await else {
        return;
    };
    let agent = Fixture::seed_agent(&f.pool, "main").await;
    let session = Uuid::now_v7();
    let destination = format!(
        "http://user:{CREDENTIAL_CANARY}@db.internal:5432/{}",
        "x".repeat(512)
    );

    // Reporter-shaped unknown-user rows on dan's own workspace: a forward
    // (destination carries the redaction canary) and a PTY lifecycle row.
    let forward_row: Uuid = sqlx::query_scalar(
        "INSERT INTO connection_logs \
         (organization_id, workspace_id, agent_id, user_id, method, destination, \
          connect_time, client_session_id) \
         VALUES ($1, $2, $3, NULL, 'port_forwarding', $4, $5, 'sess-fwd') \
         RETURNING id",
    )
    .bind(f.org_a)
    .bind(f.workspace_b)
    .bind(agent)
    .bind(&destination)
    .bind(stamp(4))
    .fetch_one(&f.pool)
    .await
    .expect("seed forward row");
    let pty_row: Uuid = sqlx::query_scalar(
        "INSERT INTO connection_logs \
         (organization_id, workspace_id, agent_id, user_id, method, connect_time, client_session_id) \
         VALUES ($1, $2, $3, NULL, 'reconnecting_pty', $4, $5) \
         RETURNING id",
    )
    .bind(f.org_a)
    .bind(f.workspace_b)
    .bind(agent)
    .bind(stamp(5))
    .fetch_one(&f.pool)
    .await
    .expect("seed pty row");

    // Unknown rows are nobody's own rows: even dan, owner of the workspace
    // the traffic belongs to, sees nothing — never his own by fallback.
    let dan_rows = f.rows(&f.dan, "").await;
    assert!(dan_rows.is_empty(), "unknown rows leak to the owner: {dan_rows:?}");
    // A cross-tenant member sees neither of them either.
    let bob_rows = f.rows(&f.bob, "").await;
    assert!(bob_rows.is_empty(), "unknown rows leak cross-tenant: {bob_rows:?}");
    // Before an audit grant, eve (plain member of the same org) sees none.
    assert!(f.rows(&f.eve, "").await.is_empty());

    f.grant_audit(f.org_a, f.eve_id).await;
    let audit_rows = f.rows(&f.eve, "").await;
    let ids: Vec<Uuid> = audit_rows.iter().map(id_of).collect();
    assert!(ids.contains(&forward_row) && ids.contains(&pty_row), "{ids:?}");
    let forward = audit_rows
        .iter()
        .find(|row| id_of(row) == forward_row)
        .expect("forward row visible to the auditor");
    assert_eq!(forward["user_id"], Value::Null, "unknown end user projects null");
    assert_eq!(forward["username"], Value::Null);
    assert_eq!(forward["email"], Value::Null);
    // Context still resolves: the workspace owner is named as context, not
    // as the end user, and the destination is projected with credentials
    // redacted of the canary.
    assert_eq!(forward["workspace_owner"], "dan");
    let projected_destination = forward["destination"].as_str().expect("destination");
    assert!(
        !projected_destination.contains(CREDENTIAL_CANARY),
        "destination must be read-redacted: {projected_destination}"
    );
    assert!(projected_destination.contains("db.internal:5432"));
    // The projection is capped at 256 bytes after credential removal.
    assert_eq!(projected_destination.len(), 256);
    assert!(projected_destination.is_char_boundary(256));
    // Site-wide deployment owner sees them too.
    let ops_rows = f.rows(&f.ops, "").await;
    assert_eq!(ops_rows.len(), 2, "{ops_rows:?}");

    // An authenticated attach for the PTY session attributes the landed
    // row (repair path), after which dan — now its end user — can see it.
    SqlTerminalConnectionLog::new(f.pool.clone())
        .record_attach(&TerminalAttachFacts {
            workspace_id: f.workspace_b,
            agent_id: agent,
            user_id: f.dan_id,
            session,
        })
        .await;
    let attributed: Option<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM connection_logs WHERE id = $1")
            .bind(pty_row)
            .fetch_one(&f.pool)
            .await
            .expect("pty row");
    assert_eq!(attributed, Some(f.dan_id), "attach repairs the landed row");
    let dan_rows = f.rows(&f.dan, "").await;
    assert_eq!(dan_rows.len(), 1, "{dan_rows:?}");
    assert_eq!(id_of(&dan_rows[0]), pty_row);
    assert_eq!(dan_rows[0]["username"], "dan");
    // The grant table saw the attach: a later connect for the same
    // session would attribute at insert time.
    let grants: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connection_log_attributions WHERE agent_id = $1 AND client_session_id = $2",
    )
    .bind(agent)
    .bind(session.to_string())
    .fetch_one(&f.pool)
    .await
    .expect("grant count");
    assert_eq!(grants, 1);

    f.finish().await;
}

/// A row with no attach grant remains unknown even when it predates the
/// attribution lifecycle. The same two-row fixture pins the exact keyset page
/// envelope: capped pre-cursor total, a 48-character cursor, and a null cursor
/// on the exhausted page.
#[tokio::test]
async fn legacy_unattributed_rows_stay_unknown_and_page_cursor_is_exact() {
    let Some(f) = Fixture::start("clog-legacy-unknown").await else {
        return;
    };
    let attributed = f
        .seed_connection(
            f.org_a,
            f.workspace_b,
            None,
            f.dan_id,
            "ssh",
            2,
            false,
        )
        .await;
    let legacy_row: Uuid = sqlx::query_scalar(
        "INSERT INTO connection_logs \
         (organization_id, workspace_id, user_id, method, connect_time) \
         VALUES ($1, $2, NULL, 'tunnel', $3) RETURNING id",
    )
    .bind(f.org_a)
    .bind(f.workspace_b)
    .bind(stamp(1))
    .fetch_one(&f.pool)
    .await
    .expect("seed legacy unattributed row");
    let attribution_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connection_log_attributions",
    )
    .fetch_one(&f.pool)
    .await
    .expect("attribution count");
    assert_eq!(attribution_count, 0);

    let (status, first) = f.get(&f.ops, "/api/v1/connectionlog?limit=1").await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["total"].as_u64(), Some(2));
    assert_eq!(first["count_cap"].as_u64(), Some(2_000));
    let first_items = first["items"].as_array().expect("first items");
    assert_eq!(first_items.len(), 1);
    assert_eq!(id_of(&first_items[0]), attributed);
    let cursor = first["next_cursor"].as_str().expect("next cursor");
    assert_eq!(cursor.len(), 48);
    assert!(cursor.is_ascii());

    let (status, second) = f
        .get(
            &f.ops,
            &format!("/api/v1/connectionlog?limit=1&after={cursor}"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["total"].as_u64(), Some(2));
    assert_eq!(second["count_cap"].as_u64(), Some(2_000));
    assert!(second["next_cursor"].is_null());
    let second_items = second["items"].as_array().expect("second items");
    assert_eq!(second_items.len(), 1);
    assert_eq!(id_of(&second_items[0]), legacy_row);
    assert!(second_items[0]["user_id"].is_null());
    assert!(second_items[0]["username"].is_null());
    assert!(second_items[0]["email"].is_null());
    assert!(second_items[0]["destination"].is_null());
    assert!(second_items[0]["client_session_id"].is_null());
    // Owner context remains context, never a replacement end user.
    assert_eq!(second_items[0]["workspace_owner"], "dan");

    // The workspace owner and a cross-tenant member cannot claim the unknown
    // row; only the attributed row is visible to dan.
    let dan_rows = f.rows(&f.dan, "").await;
    assert_eq!(dan_rows.len(), 1, "{dan_rows:?}");
    assert_eq!(id_of(&dan_rows[0]), attributed);
    assert!(f.rows(&f.bob, "").await.is_empty());

    f.grant_audit(f.org_a, f.eve_id).await;
    let audit_rows = f.rows(&f.eve, "").await;
    assert_eq!(audit_rows.len(), 2, "{audit_rows:?}");
    let legacy_view = audit_rows
        .iter()
        .find(|row| id_of(row) == legacy_row)
        .expect("legacy row visible to organization auditor");
    assert!(legacy_view["user_id"].is_null());
    assert!(legacy_view["destination"].is_null());

    f.finish().await;
}

#[tokio::test]
async fn auditor_scope_widens_per_organization_and_refuses_foreign_narrowing() {
    let Some(f) = Fixture::start("clog-auditor").await else {
        return;
    };
    f.seed_connection(f.org_a, f.workspace_a, None, f.ada_id, "ssh", 1, false)
        .await;
    f.seed_connection(f.org_a, f.workspace_b, None, f.dan_id, "tunnel", 2, false)
        .await;
    f.seed_connection(
        f.org_b,
        f.workspace_a,
        None,
        f.ada_id,
        "workspace_app",
        3,
        false,
    )
    .await;

    // Before the grant eve sees nothing (no rows of their own).
    assert_eq!(f.rows(&f.eve, "").await.len(), 0);

    // Eve with org-A audit read: every org-A row, no org-B rows, even
    // though eve is an org-A member with no rows of their own.
    f.grant_audit(f.org_a, f.eve_id).await;
    let eve_rows = f.rows(&f.eve, "").await;
    assert_eq!(eve_rows.len(), 2, "{eve_rows:?}");
    assert!(
        eve_rows
            .iter()
            .all(|row| row["organization_id"] == f.org_a.to_string())
    );

    // Bob (org-B member, no audit grant) sees only his own session and gets
    // the canonical 403 when narrowing into an organization he is not in.
    f.seed_connection(f.org_b, f.workspace_a, None, f.bob_id, "tunnel", 4, false)
        .await;
    let bob_rows = f.rows(&f.bob, "").await;
    assert_eq!(bob_rows.len(), 1, "{bob_rows:?}");
    assert_eq!(bob_rows[0]["organization_id"], f.org_b.to_string());
    let (status, body) = f
        .get(&f.bob, "/api/v1/connectionlog?organization=alpha")
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // Narrowing to a foreign organization is the canonical 403 — never an
    // empty-list oracle. Unknown organizations 404 like any absent row.
    let (status, body) = f
        .get(
            &f.eve,
            &format!("/api/v1/connectionlog?organization={}", f.org_b),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, _) = f
        .get(&f.eve, "/api/v1/connectionlog?organization=gamma")
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Name narrowing works for organizations the caller can read.
    let rows = f.rows(&f.eve, "?organization=alpha").await;
    assert_eq!(rows.len(), 2);

    // The deployment owner reads site-wide, including both org-B rows.
    let ops_rows = f.rows(&f.ops, "").await;
    assert_eq!(ops_rows.len(), 4);
    let total = f.get(&f.ops, "/api/v1/connectionlog").await.1["total"]
        .as_u64()
        .expect("total");
    assert_eq!(total, 4);

    f.finish().await;
}

#[tokio::test]
async fn filters_and_cursor_walk_pages_the_log_newest_first() {
    let Some(f) = Fixture::start("clog-filters").await else {
        return;
    };
    let agent = Fixture::seed_agent(&f.pool, "main").await;
    for hour in 0..7i64 {
        let method = match hour % 5 {
            0 => "ssh",
            1 => "reconnecting_pty",
            2 => "workspace_app",
            3 => "port_forwarding",
            _ => "tunnel",
        };
        f.seed_connection(
            f.org_a,
            f.workspace_a,
            Some(agent),
            f.ada_id,
            method,
            hour,
            hour >= 5,
        )
        .await;
    }

    // Newest-first ordering with the opaque keyset cursor: walking with
    // limit=2 yields all seven ids exactly once, descending.
    let mut seen: Vec<Uuid> = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10 {
        let query = match &cursor {
            Some(after) => format!("?limit=2&after={after}"),
            None => "?limit=2".to_owned(),
        };
        let (status, page) = f
            .get(&f.ops, &format!("/api/v1/connectionlog{query}"))
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let items = page["items"].as_array().expect("items");
        assert!(items.len() <= 2, "limit respected: {items:?}");
        for item in items {
            let id = id_of(item);
            assert!(!seen.contains(&id), "cursor replayed {id}");
            seen.push(id);
        }
        cursor = page["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen.len(), 7, "full walk saw every row once");
    assert_eq!(page_total(&f, &f.ops).await, 7);

    // Method + status filters compose.
    let tunnels = f.rows(&f.ops, "?q=method:tunnel").await;
    assert_eq!(tunnels.len(), 1, "{tunnels:?}"); // hour 4 (hour 9 absent)
    let ongoing = f.rows(&f.ops, "?q=status:ongoing").await;
    assert_eq!(ongoing.len(), 2); // hours 5 and 6
    let combined = f
        .rows(&f.ops, "?q=method:reconnecting_pty%20status:completed")
        .await;
    assert_eq!(combined.len(), 1);

    // Direct parameters and `me` narrowing.
    let ada_only = f.rows(&f.ada, "?username=me").await;
    assert_eq!(ada_only.len(), 7);
    let by_agent = f.rows(&f.ops, &format!("?agent_id={agent}")).await;
    assert_eq!(by_agent.len(), 7);
    let outside = f
        .rows(&f.ops, &format!("?agent_id={}", Uuid::now_v7()))
        .await;
    assert_eq!(outside.len(), 0, "unknown agent filters to empty");
    let window = f
        .rows(
            &f.ops,
            "?connected_after=2026-12-01T03:00:00Z&connected_before=2026-12-01T05:00:00Z",
        )
        .await;
    assert_eq!(window.len(), 3); // hours 3, 4, 5

    // Validation refusals (never silent empty pages).
    for query in [
        "?q=method:sftp",
        "?q=hostname:nope",
        "?q=not-a-key-value",
        "?limit=9999",
        "?after=not-a-cursor",
        "?status=dangling",
        "?workspace_id=nope",
    ] {
        let (status, body) = f
            .get(&f.ops, &format!("/api/v1/connectionlog{query}"))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
    }

    f.finish().await;
}

async fn page_total(f: &Fixture, token: &str) -> u64 {
    let (_, page) = f.get(token, "/api/v1/connectionlog").await;
    page["total"].as_u64().expect("total")
}

#[tokio::test]
async fn client_supplied_free_text_is_redacted_at_read_time() {
    let Some(f) = Fixture::start("clog-redaction").await else {
        return;
    };
    f.seed_connection_full(
        f.org_a,
        f.workspace_a,
        None,
        f.ada_id,
        "workspace_app",
        1,
        false,
        "198.51.100.7",
        &format!("ide-proxy/2 https://user:{CREDENTIAL_CANARY}@proxy.internal/agent"),
        &format!("upstream refused https://tok:{CREDENTIAL_CANARY}@relay.svc"),
    )
    .await;
    // An oversized agent string must be clipped, not passed through raw.
    f.seed_connection_full(
        f.org_a,
        f.workspace_a,
        None,
        f.ada_id,
        "ssh",
        2,
        false,
        "198.51.100.8",
        &"é".repeat(1024),
        "plain close",
    )
    .await;

    let rows = f.rows(&f.ada, "").await;
    assert_eq!(rows.len(), 2, "{rows:?}");
    let body = serde_json::to_string(&rows).expect("json");
    assert!(!body.contains(CREDENTIAL_CANARY), "canary leaked: {body}");
    let app = rows
        .iter()
        .find(|row| row["method"] == "workspace_app")
        .expect("app row");
    // The URL shape survives; only the userinfo is stripped.
    assert_eq!(
        app["user_agent"],
        "ide-proxy/2 https://proxy.internal/agent"
    );
    assert_eq!(
        app["disconnect_reason"],
        "upstream refused https://relay.svc"
    );
    // Audit facts auditors need stay visible for own rows too.
    assert_eq!(app["ip"], "198.51.100.7");
    assert_eq!(app["rx_bytes"], 1234);
    assert_eq!(app["tx_bytes"], 5678);
    assert_eq!(app["client_session_id"], "session-1");
    assert_eq!(app["workspace_owner"], "ada");
    let ssh = rows
        .iter()
        .find(|row| row["method"] == "ssh")
        .expect("ssh row");
    let agent = ssh["user_agent"].as_str().expect("string");
    assert!(agent.len() <= 512 && agent.chars().count() < 1024);

    // Ongoing rows carry no completion fields.
    f.seed_connection(f.org_a, f.workspace_a, None, f.ada_id, "tunnel", 3, true)
        .await;
    let ongoing = f.rows(&f.ada, "?q=status:ongoing").await;
    assert_eq!(ongoing.len(), 1);
    assert!(ongoing[0]["disconnect_time"].is_null());
    assert!(ongoing[0]["disconnect_reason"].is_null());

    f.finish().await;
}

#[tokio::test]
async fn route_is_mounted_and_requires_read_scope() {
    let Some(f) = Fixture::start("clog-route").await else {
        return;
    };
    // Mounted: an unauthenticated probe is refused with 401, never 404.
    let response = f
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/connectionlog")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A scope-less PAT authenticates but fails the `read` scope gate.
    let (status, body) = f.get(&f.bare_pat, "/api/v1/connectionlog").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // Sessions carry full scope and read the (empty) page fine.
    let (status, page) = f.get(&f.ada, "/api/v1/connectionlog").await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["items"].as_array().expect("items").len(), 0);
    assert!(page["next_cursor"].is_null());
    assert_eq!(page["count_cap"].as_u64(), Some(2000));

    f.finish().await;
}

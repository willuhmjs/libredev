//! Real-Postgres tests for delegated workspace creation:
//! `POST /users/{user}/workspaces` and `GET /templates/{template}/available-owners`.
//!
//! The through-line is the initiator/owner split: the workspace row, quota
//! subject, schedule defaults, name-uniqueness scope, prebuild rewrite, and
//! notifications key off the TARGET OWNER, while build initiators, audit
//! actors, and token-scope checks stay with the authenticated caller. Every
//! denial is asserted against the disclosure rules: foreign templates,
//! foreign memberships, and unfetchable users all answer 404, missing grants
//! answer 403.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::authn::store::{
    Amr, AuthMethod, AuthStore, NewToken, Role, TokenKind, resource_scope_entry,
};
use libredev_server::authn::tokens;
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::{AppState, workspaces};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

const MIN_WORKSPACE_TTL_MS: i64 = 60_000;
const MAX_WORKSPACE_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Clone)]
struct Actor {
    id: Uuid,
    username: String,
    token: String,
}

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    auth: AuthService,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    organization_id: Uuid,
    other_organization_id: Uuid,
    template_id: Uuid,
    version_id: Uuid,
    root: Actor,
    delegator: Actor,
    target: Actor,
    plain: Actor,
    outsider: Actor,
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
        let other_organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'primary'), ($2, 'other')")
            .bind(organization_id)
            .bind(other_organization_id)
            .execute(&pool)
            .await
            .expect("seed organizations");

        let config = libredev_config::Deployment {
            access_url: Some(url::Url::parse("http://delegate.test/").expect("access url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        // Site owner without any organization membership: only the site
        // wildcard can authorize its delegated creates.
        let root = seed_person(&auth_store, &auth, &pool, "root", Role::Owner, &[]).await;
        // Plain members of `primary`; the delegator gains powers through
        // custom org roles during the tests that need them.
        let delegator = seed_person(
            &auth_store,
            &auth,
            &pool,
            "delegator",
            Role::Member,
            &[organization_id],
        )
        .await;
        let target = seed_person(
            &auth_store,
            &auth,
            &pool,
            "target",
            Role::Member,
            &[organization_id],
        )
        .await;
        let plain = seed_person(
            &auth_store,
            &auth,
            &pool,
            "plain",
            Role::Member,
            &[organization_id],
        )
        .await;
        // Belongs to the OTHER organization only: cross-organization
        // delegation probes use this account.
        let outsider = seed_person(
            &auth_store,
            &auth,
            &pool,
            "outsider",
            Role::Member,
            &[other_organization_id],
        )
        .await;
        // A suspended primary member: must never appear in the
        // available-owners listing and must refuse a delegated create.
        let sleepy_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users (id, username, email, status)
             VALUES ($1, 'sleepy', 'sleepy@example.com', 'suspended')",
        )
        .bind(sleepy_id)
        .execute(&pool)
        .await
        .expect("seed suspended user");
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(sleepy_id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed suspended membership");

        // Template with an active, import-succeeded version in `primary`.
        let template_id = Uuid::now_v7();
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  workspace_tags, completed_at)
             VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb,
                     '{}'::jsonb, now())",
        )
        .bind(import_job_id)
        .bind(organization_id)
        .bind(target.id)
        .execute(&pool)
        .await
        .expect("seed import job");
        let file_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO files (id, hash, created_by, mimetype, data, kind)
             VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
        )
        .bind(file_id)
        .bind(format!("seed-{version_id}"))
        .bind(target.id)
        .bind(b"seed-source-archive".to_vec())
        .execute(&pool)
        .await
        .expect("seed source file");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id,
                  source_file_id)
             VALUES ($1, $2, $3, 'v1', $4, $5, $6)",
        )
        .bind(version_id)
        .bind(template_id)
        .bind(organization_id)
        .bind(target.id)
        .bind(import_job_id)
        .bind(file_id)
        .execute(&pool)
        .await
        .expect("seed version");
        sqlx::query(
            "INSERT INTO templates
                 (id, organization_id, name, provisioner, active_version_id, created_by)
             VALUES ($1, $2, 'dev', 'terraform', $3, $4)",
        )
        .bind(template_id)
        .bind(organization_id)
        .bind(version_id)
        .bind(target.id)
        .execute(&pool)
        .await
        .expect("seed template");

        // The delegated routes ride `workspaces::routes()` itself; mounting
        // it is the whole wiring.
        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        // The audit assertions read the durable table, so the recorder must
        // target this pool (an `AppState` built without a db would keep an
        // in-memory store).
        state.audit = std::sync::Arc::new(
            libredev_server::audit::AuditRecorder::new(std::sync::Arc::new(
                libredev_server::audit::SqlAuditStore::new(pool.clone()),
            ))
            .without_exporters(),
        );
        let app = Router::new()
            .nest(
                "/api/v1",
                workspaces::routes()
                    .layer(AddExtensionLayer::new(auth.clone()))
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
            auth,
            addr,
            server,
            organization_id,
            other_organization_id,
            template_id,
            version_id,
            root,
            delegator,
            target,
            plain,
            outsider,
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

    async fn request_as(
        &self,
        token: &str,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = reqwest::Client::new()
            .request(method, format!("http://{}{path}", self.addr))
            .bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
    }

    async fn request(
        &self,
        actor: &Actor,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.request_as(&actor.token, method, path, body).await
    }

    fn create_body(&self, name: &str) -> Value {
        json!({ "name": name, "template_id": self.template_id })
    }

    async fn delegated_create(
        &self,
        actor: &Actor,
        owner: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        self.request(
            actor,
            reqwest::Method::POST,
            &format!("/api/v1/users/{owner}/workspaces"),
            Some(body),
        )
        .await
    }

    async fn self_create(&self, actor: &Actor, body: Value) -> (StatusCode, Value) {
        self.request(
            actor,
            reqwest::Method::POST,
            "/api/v1/workspaces",
            Some(body),
        )
        .await
    }

    async fn available_owners(&self, actor: &Actor) -> (StatusCode, Value) {
        self.request(
            actor,
            reqwest::Method::GET,
            &format!("/api/v1/templates/{}/available-owners", self.template_id),
            None,
        )
        .await
    }

    /// PAT with the given canonical scopes plus a resource allow-list
    /// (`resource:<uuid>` entries), returned as a usable actor.
    async fn pat(&self, actor: &Actor, scopes: &[&str], allowed_resources: &[Uuid]) -> Actor {
        let (id, secret, token) = tokens::mint("pat").expect("mint PAT");
        let hashed_secret = self.auth.tokens().hash_secret(&secret).expect("hash PAT");
        let mut canonical_scopes = scopes
            .iter()
            .map(|scope| (*scope).to_owned())
            .collect::<Vec<_>>();
        canonical_scopes.extend(allowed_resources.iter().map(|id| resource_scope_entry(*id)));
        self.auth
            .store()
            .create_token(
                &id,
                NewToken {
                    user_id: actor.id,
                    kind: TokenKind::Pat,
                    hashed_secret,
                    scopes: canonical_scopes,
                    name: format!("delegated-create-{id}"),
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
            id: actor.id,
            username: actor.username.clone(),
            token,
        }
    }

    /// Seed a role granting `resource_type` actions at `level`, assign it to
    /// `actor` in `organization`, and invalidate the process-wide role cache.
    async fn grant_role(
        &self,
        actor: &Actor,
        organization: Uuid,
        level: &str,
        resource_type: &str,
        actions: &[&str],
    ) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(organization)
            .bind(format!("delegated-{resource_type}-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("seed role");
        for action in actions {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
                 VALUES ($1, $2, 'allow', $3, $4)",
            )
            .bind(role_id)
            .bind(level)
            .bind(resource_type)
            .bind(action)
            .execute(&self.pool)
            .await
            .expect("seed role grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id)
             VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(actor.id)
        .bind(organization)
        .execute(&self.pool)
        .await
        .expect("assign role");
        libredev_server::authorization::invalidate_role_cache();
    }

    /// Save a user's default workspace schedule exactly the way the
    /// scheduling surface does (the `user_configs` key the create path
    /// reads inside its transaction).
    async fn seed_user_default(&self, user: Uuid, autostart: &str, ttl_ms: i64) {
        sqlx::query(
            "INSERT INTO user_configs (user_id, key, value, updated_at)
             VALUES ($1, 'default_workspace_schedule', $2, now())
             ON CONFLICT (user_id, key) DO UPDATE
             SET value = EXCLUDED.value, updated_at = now()",
        )
        .bind(user)
        .bind(json!({ "autostart_schedule": autostart, "ttl_ms": ttl_ms }).to_string())
        .execute(&self.pool)
        .await
        .expect("seed user defaults");
    }

    /// Seed an active-lifetime quota policy for `(user, organization)` so
    /// the create's quota-subject derivation is observable via
    /// `fence_version`.
    async fn seed_quota_policy(&self, user: Uuid, organization: Uuid) {
        sqlx::query(
            "INSERT INTO quota_policies
                 (owner_id, organization_id, allowance_ms, consumed_ms, fence_version)
             VALUES ($1, $2, 3_600_000, 0, 1)",
        )
        .bind(user)
        .bind(organization)
        .execute(&self.pool)
        .await
        .expect("seed quota policy");
    }

    async fn quota_fence(&self, user: Uuid, organization: Uuid) -> i64 {
        sqlx::query_scalar(
            "SELECT fence_version FROM quota_policies
             WHERE owner_id = $1 AND organization_id = $2",
        )
        .bind(user)
        .bind(organization)
        .fetch_one(&self.pool)
        .await
        .expect("read quota fence")
    }

    async fn workspace_row(&self, name: &str) -> sqlx::postgres::PgRow {
        sqlx::query(
            "SELECT owner_id, organization_id, autostart_cron, auto_stop_ttl_ms, is_prebuild,
                    is_prebuild_claim
             FROM workspaces WHERE lower(name) = lower($1) AND deleted_at IS NULL",
        )
        .bind(name)
        .fetch_one(&self.pool)
        .await
        .expect("workspace row")
    }

    async fn latest_build_initiator(&self, name: &str) -> Uuid {
        sqlx::query_scalar(
            "SELECT b.initiator_id FROM workspace_builds b
             JOIN workspaces w ON w.id = b.workspace_id
             WHERE lower(w.name) = lower($1)
             ORDER BY b.build_number DESC LIMIT 1",
        )
        .bind(name)
        .fetch_one(&self.pool)
        .await
        .expect("latest build initiator")
    }

    /// The workspace-create audit row only. Quota bookkeeping also writes
    /// `workspace`-resource rows attributed to the quota subject (the
    /// owner); the create action is the record whose actor must be the
    /// initiating caller.
    async fn create_audit(&self, workspace_id: Uuid) -> sqlx::postgres::PgRow {
        sqlx::query(
            "SELECT a.user_id, a.additional_values, u.username AS actor_name
             FROM audit_logs a
             LEFT JOIN users u ON u.id = a.user_id
             WHERE a.resource_type = 'workspace' AND a.resource_id = $1
               AND a.action = 'create'",
        )
        .bind(workspace_id.to_string())
        .fetch_one(&self.pool)
        .await
        .expect("create audit row")
    }

    async fn inbox_recipients(&self) -> Vec<Uuid> {
        sqlx::query_scalar(
            "SELECT user_id FROM inbox_notifications WHERE template_name = 'workspace-created'",
        )
        .fetch_all(&self.pool)
        .await
        .expect("inbox rows")
    }

    async fn create_mutation_counts(&self) -> (i64, i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*)::bigint FROM workspaces),
                    (SELECT count(*)::bigint FROM workspace_builds),
                    (SELECT count(*)::bigint FROM provisioner_jobs),
                    (SELECT count(*)::bigint FROM audit_logs)",
        )
        .fetch_one(&self.pool)
        .await
        .expect("workspace create mutation counts")
    }

    /// Seed a preset on the template's ACTIVE version.
    async fn seed_preset(&self, name: &str) -> Uuid {
        let preset_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO template_presets (id, template_version_id, name)
             VALUES ($1, $2, $3)",
        )
        .bind(preset_id)
        .bind(self.version_id)
        .bind(name)
        .execute(&self.pool)
        .await
        .expect("seed preset");
        preset_id
    }

    /// Seed a pool for `preset_id` plus one READY member: a prebuild-owned
    /// workspace with a succeeded start build, a ready agent, and a ready
    /// instance row (the same facts the reconciler establishes). Returns
    /// `(pool_id, member_workspace_id)`.
    async fn seed_ready_member(&self, preset_id: Uuid) -> (Uuid, Uuid) {
        let prebuilds_id: Uuid =
            sqlx::query_scalar("SELECT id FROM users WHERE username = 'prebuilds'")
                .fetch_one(&self.pool)
                .await
                .expect("prebuilds system user (migration 0012)");
        let pool_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO prebuild_pools
                 (id, organization_id, template_id, preset_id, min_ready, max_ready)
             VALUES ($1, $2, $3, $4, 0, 0)",
        )
        .bind(pool_id)
        .bind(self.organization_id)
        .bind(self.template_id)
        .bind(preset_id)
        .execute(&self.pool)
        .await
        .expect("seed pool");
        let member_workspace_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspaces
                 (id, organization_id, owner_id, template_id, name, is_prebuild, preset_id)
             VALUES ($1, $2, $3, $4, 'pool-member', TRUE, $5)",
        )
        .bind(member_workspace_id)
        .bind(self.organization_id)
        .bind(prebuilds_id)
        .bind(self.template_id)
        .bind(preset_id)
        .execute(&self.pool)
        .await
        .expect("seed member workspace");
        let job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  completed_at, error)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}'::jsonb,
                     now(), '')",
        )
        .bind(job_id)
        .bind(self.organization_id)
        .bind(prebuilds_id)
        .execute(&self.pool)
        .await
        .expect("seed member job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, reason, job_id)
             VALUES ($1, $2, $3, 1, 'start', $4, 'initiator', $5)",
        )
        .bind(Uuid::now_v7())
        .bind(member_workspace_id)
        .bind(self.version_id)
        .bind(prebuilds_id)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("seed member build");
        let resource = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO workspace_resources (id, job_id, transition, type, name)
             VALUES ($1, $2, 'start', 'docker_container', 'dev')",
        )
        .bind(resource)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("seed member resource");
        sqlx::query(
            "INSERT INTO workspace_agents
                 (id, resource_id, name, auth_token_hash, architecture,
                  operating_system, lifecycle_state, ready_at)
             VALUES ($1, $2, 'agent', $3, 'unknown', 'linux', 'ready', now())",
        )
        .bind(Uuid::now_v7())
        .bind(resource)
        .bind(Uuid::now_v7().as_bytes().to_vec())
        .execute(&self.pool)
        .await
        .expect("seed member agent");
        sqlx::query(
            "INSERT INTO prebuild_instances (id, pool_id, workspace_id, state)
             VALUES ($1, $2, $3, 'ready')",
        )
        .bind(Uuid::now_v7())
        .bind(pool_id)
        .bind(member_workspace_id)
        .execute(&self.pool)
        .await
        .expect("seed ready instance");
        (pool_id, member_workspace_id)
    }
}

async fn seed_person(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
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
    let issued = auth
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
    for organization in organizations {
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user.id)
            .bind(organization)
            .execute(pool)
            .await
            .expect("seed membership");
    }
    Actor {
        id: user.id,
        username: username.to_owned(),
        token: issued.token,
    }
}

fn row_uuid(row: &sqlx::postgres::PgRow, column: &str) -> Uuid {
    use sqlx::Row as _;
    row.try_get(column).expect(column)
}

async fn create_with_optional_ttl(
    f: &Fixture,
    delegated: bool,
    name: &str,
    ttl_ms: Option<Value>,
) -> (StatusCode, Value) {
    let mut body = f.create_body(name);
    if let Some(ttl_ms) = ttl_ms {
        body["ttl_ms"] = ttl_ms;
    }
    if delegated {
        f.delegated_create(&f.root, "target", body).await
    } else {
        f.self_create(&f.plain, body).await
    }
}

#[tokio::test]
async fn delegated_create_separates_owner_from_initiator_everywhere() {
    let Some(f) = Fixture::start("delegate_split").await else {
        return;
    };
    // Distinct saved defaults per user: the created row must carry the
    // TARGET's schedule, never the initiator's.
    f.seed_user_default(f.target.id, "CRON_TZ=UTC 30 6 * * *", 7_200_000)
        .await;
    f.seed_user_default(f.root.id, "CRON_TZ=UTC 45 22 * * *", 60_000)
        .await;
    f.seed_quota_policy(f.target.id, f.organization_id).await;
    f.seed_quota_policy(f.root.id, f.organization_id).await;

    let (status, created) = f
        .delegated_create(&f.root, "target", f.create_body("handoff"))
        .await;
    assert_eq!(status, StatusCode::CREATED, "delegated create: {created}");
    assert_eq!(
        created["owner"]["username"], "target",
        "view owner is the target"
    );
    assert_eq!(
        Uuid::parse_str(created["owner"]["id"].as_str().expect("owner id")).expect("uuid"),
        f.target.id
    );
    let workspace_id =
        Uuid::parse_str(created["id"].as_str().expect("workspace id")).expect("uuid");

    let row = f.workspace_row("handoff").await;
    assert_eq!(
        row_uuid(&row, "owner_id"),
        f.target.id,
        "row owner is the target"
    );
    let autostart: Option<String> = {
        use sqlx::Row as _;
        row.try_get("autostart_cron").expect("autostart_cron")
    };
    assert!(
        autostart
            .as_deref()
            .is_some_and(|cron| cron.contains("30 6")),
        "target's default schedule applies: {autostart:?}"
    );
    let ttl: Option<i64> = {
        use sqlx::Row as _;
        row.try_get("auto_stop_ttl_ms").expect("auto_stop_ttl_ms")
    };
    assert_eq!(ttl, Some(7_200_000), "target's default TTL applies");

    // The first build belongs to the initiator: the target never pressed
    // the button.
    assert_eq!(f.latest_build_initiator("handoff").await, f.root.id);

    // Audit records both sides: actor = initiator, payload names the owner.
    let audit = f.create_audit(workspace_id).await;
    let actor_name: Option<String> = {
        use sqlx::Row as _;
        audit.try_get("actor_name").expect("actor_name")
    };
    assert_eq!(
        row_uuid(&audit, "user_id"),
        f.root.id,
        "audit actor is the initiating caller (row actor: {actor_name:?})"
    );
    let additional: Value = {
        use sqlx::Row as _;
        audit
            .try_get("additional_values")
            .expect("additional_values")
    };
    assert_eq!(
        additional["additional_fields"]["owner_id"].as_str(),
        Some(f.target.id.to_string().as_str()),
        "audit payload names the owner: {additional}"
    );

    // The lifecycle notification goes to the OWNER, never the initiator.
    let recipients = f.inbox_recipients().await;
    assert!(
        recipients.contains(&f.target.id),
        "target gets the inbox row"
    );
    assert!(
        !recipients.contains(&f.root.id),
        "the initiating site owner receives no workspace-created notice"
    );

    // Quota follows the workspace row: only the target's (owner, org)
    // policy fence moved.
    assert!(
        f.quota_fence(f.target.id, f.organization_id).await > 1,
        "target's quota subject was touched"
    );
    assert_eq!(
        f.quota_fence(f.root.id, f.organization_id).await,
        1,
        "the initiator's policy is untouched"
    );
    f.finish().await;
}

#[tokio::test]
async fn self_service_create_ignores_forged_owner_fields() {
    let Some(f) = Fixture::start("delegate_forged").await else {
        return;
    };
    // The create document has no owner surface: an injected `owner_id`
    // (and foreign `organization_id`) is inert, the workspace still lands
    // on the caller. This is the regression guard against any future
    // handler starting to trust a body field.
    let mut body = f.create_body("mine");
    body["owner_id"] = json!(f.target.id);
    body["organization_id"] = json!(f.other_organization_id);
    let (status, created) = f.self_create(&f.plain, body).await;
    assert_eq!(status, StatusCode::CREATED, "self create: {created}");
    assert_eq!(created["owner"]["username"], "plain");
    let row = f.workspace_row("mine").await;
    assert_eq!(row_uuid(&row, "owner_id"), f.plain.id);
    assert_eq!(
        row_uuid(&row, "organization_id"),
        f.organization_id,
        "the template's organization wins, never a forged body value"
    );
    f.finish().await;
}

#[tokio::test]
async fn delegation_denials_keep_the_disclosure_rules() {
    let Some(f) = Fixture::start("delegate_denials").await else {
        return;
    };
    // Plain member: no user-read, no workspace-create-on-others grant.
    let (status, _) = f
        .delegated_create(&f.plain, "target", f.create_body("stolen"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "member cannot delegate");

    // Unknown owner answers 404 (after authentication, before any grant).
    let (status, _) = f
        .delegated_create(&f.root, "nobody", f.create_body("ghost"))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "unknown user is 404");

    // Suspended target: known, readable by the site owner, but cannot own
    // a new workspace (400 with a field validation, not a grant refusal).
    let (status, value) = f
        .delegated_create(&f.root, "sleepy", f.create_body("cold"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "suspended target: {value}");
    assert_eq!(value["validations"][0]["field"], "user");

    // Cross-organization target against a primary template: the site owner
    // can read the user, but the workspace would live where the target is
    // not a member — answered exactly like a foreign template (404).
    let (status, _) = f
        .delegated_create(&f.root, "outsider", f.create_body("cross"))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "foreign-org target is hidden"
    );

    // Nothing was created by any of the refusals.
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM workspaces")
        .fetch_one(&f.pool)
        .await
        .expect("count workspaces");
    assert_eq!(count, 0, "every denial left no workspace behind");
    f.finish().await;
}

#[tokio::test]
async fn custom_org_role_delegation_stays_inside_its_organization() {
    let Some(f) = Fixture::start("delegate_roles").await else {
        return;
    };
    // No grants: the delegated route refuses before any create fact.
    let (status, _) = f
        .delegated_create(&f.delegator, "target", f.create_body("early"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "ungranted delegation");
    let (status, _) = f.available_owners(&f.delegator).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "ungranted owner discovery");
    // Even an unrelated org member cannot enumerate owners via the route.
    let (status, _) = f.available_owners(&f.plain).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "plain member cannot list owners"
    );

    // Step one: `read` on `user` at org level unlocks discovery only.
    f.grant_role(&f.delegator, f.organization_id, "org", "user", &["read"])
        .await;
    let (status, body) = f.available_owners(&f.delegator).await;
    assert_eq!(status, StatusCode::OK, "owners after user-read: {body}");
    let usernames: Vec<&str> = body["owners"]
        .as_array()
        .expect("owners array")
        .iter()
        .map(|owner| owner["username"].as_str().expect("username"))
        .collect();
    assert!(
        usernames.contains(&"target"),
        "target is an available owner"
    );
    assert!(
        !usernames.contains(&"outsider"),
        "other-org members stay hidden"
    );
    assert!(
        !usernames.contains(&"sleepy"),
        "suspended accounts stay hidden"
    );
    let (status, _) = f
        .delegated_create(&f.delegator, "target", f.create_body("almost"))
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "user-read alone does not create for others"
    );

    // Step two: `create` on `workspace` at org level completes the pair.
    f.grant_role(
        &f.delegator,
        f.organization_id,
        "org",
        "workspace",
        &["create"],
    )
    .await;
    let (status, created) = f
        .delegated_create(&f.delegator, "target", f.create_body("delegated"))
        .await;
    assert_eq!(status, StatusCode::CREATED, "granted delegation: {created}");
    assert_eq!(created["owner"]["username"], "target");

    // The grant is organization-bound: a foreign-org target answers the
    // same 404 as a foreign template (the membership disclosure rule),
    // so org-scoped delegation never reaches across organizations.
    let (status, _) = f
        .delegated_create(&f.delegator, "outsider", f.create_body("beyond"))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "org-scoped delegation does not reach foreign users"
    );

    // The site owner sees the deployment-wide active listing (outsider
    // included, suspended still excluded), while a member of the OTHER
    // organization cannot probe this template's owners at all.
    let (status, body) = f.available_owners(&f.root).await;
    assert_eq!(status, StatusCode::OK, "owner listing for root: {body}");
    let all: Vec<&str> = body["owners"]
        .as_array()
        .expect("owners array")
        .iter()
        .map(|owner| owner["username"].as_str().expect("username"))
        .collect();
    assert!(
        all.contains(&"outsider"),
        "site owner sees foreign-org users"
    );
    assert!(!all.contains(&"sleepy"), "suspended accounts never appear");
    let (status, _) = f.available_owners(&f.outsider).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "foreign template (and its owners) is hidden from outsiders"
    );
    f.finish().await;
}

#[tokio::test]
async fn restricted_pat_ceilings_must_cover_target_and_organization() {
    let Some(f) = Fixture::start("delegate_pats").await else {
        return;
    };
    f.grant_role(&f.delegator, f.organization_id, "org", "user", &["read"])
        .await;
    f.grant_role(
        &f.delegator,
        f.organization_id,
        "org",
        "workspace",
        &["create"],
    )
    .await;

    // Pinned to the target user only: the USER read rides the pin, but the
    // unaddressed workspace-create question resolves to the ORGANIZATION,
    // which this token's ceiling does not name.
    let pinned_target = f
        .pat(&f.delegator, &["read", "workspace:create"], &[f.target.id])
        .await;
    let (status, _) = f
        .delegated_create(&pinned_target, "target", f.create_body("narrow"))
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "user-pinned PAT cannot answer the org-addressed workspace question"
    );

    // Pinned to the target AND the organization: both checks ride.
    let pinned_both = f
        .pat(
            &f.delegator,
            &["read", "workspace:create"],
            &[f.target.id, f.organization_id],
        )
        .await;
    let (status, body) = f.available_owners(&pinned_both).await;
    assert_eq!(status, StatusCode::OK, "pinned owner discovery: {body}");
    let (status, created) = f
        .delegated_create(&pinned_both, "target", f.create_body("covered"))
        .await;
    assert_eq!(status, StatusCode::CREATED, "covered PAT: {created}");
    let row = f.workspace_row("covered").await;
    assert_eq!(row_uuid(&row, "owner_id"), f.target.id);

    // A read-only PAT never reaches the create, ceiling or not.
    let read_only = f
        .pat(&f.delegator, &["read"], &[f.target.id, f.organization_id])
        .await;
    let (status, _) = f
        .delegated_create(&read_only, "target", f.create_body("quiet"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "read-only PAT cannot create");
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM workspaces WHERE lower(name) = 'quiet'")
            .fetch_one(&f.pool)
            .await
            .expect("count");
    assert_eq!(count, 0);
    f.finish().await;
}

#[tokio::test]
async fn delegated_names_collide_with_the_owner_not_the_initiator() {
    let Some(f) = Fixture::start("delegate_names").await else {
        return;
    };
    // The initiator already owns `dup`.
    let (status, _) = f.self_create(&f.plain, f.create_body("dup")).await;
    assert_eq!(status, StatusCode::CREATED);
    // A delegated create of the same name for a different owner is a fresh
    // namespace: name uniqueness is per OWNER.
    let (status, _) = f
        .delegated_create(&f.root, "target", f.create_body("dup"))
        .await;
    assert_eq!(status, StatusCode::CREATED, "per-owner namespace");
    // Same name, same TARGET: collision.
    let (status, conflict) = f
        .delegated_create(&f.root, "target", f.create_body("dup"))
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "duplicate for target: {conflict}"
    );
    let (status, _) = f
        .delegated_create(&f.root, "plain", f.create_body("dup"))
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "the initiator's own row still blocks their target-plain clone"
    );
    f.finish().await;
}

#[tokio::test]
async fn delegated_inline_claim_rewrites_onto_owner_and_keeps_initiator() {
    let Some(f) = Fixture::start("delegate_claim").await else {
        return;
    };
    let preset_id = f.seed_preset("default").await;
    let (pool_id, member_workspace_id) = f.seed_ready_member(preset_id).await;

    let mut body = f.create_body("warm");
    body["preset_id"] = json!(preset_id);
    let (status, created) = f.delegated_create(&f.root, "target", body).await;
    assert_eq!(status, StatusCode::CREATED, "delegated claim: {created}");
    assert_eq!(
        Uuid::parse_str(created["id"].as_str().expect("id")).expect("uuid"),
        member_workspace_id,
        "the warm member was claimed instead of a cold create"
    );

    // Ownership rewrite landed on the TARGET, and the row is no longer a
    // pool member.
    let row = f.workspace_row("warm").await;
    assert_eq!(
        row_uuid(&row, "owner_id"),
        f.target.id,
        "member became the target's"
    );
    let is_prebuild: bool = {
        use sqlx::Row as _;
        row.try_get("is_prebuild").expect("is_prebuild")
    };
    assert!(!is_prebuild);

    // The member's audit trail records the INITIATOR as the claiming user.
    let claimed_by: Option<Uuid> = sqlx::query_scalar(
        "SELECT claimed_by FROM prebuild_instances WHERE workspace_id = $1 AND state = 'claimed'",
    )
    .bind(member_workspace_id)
    .fetch_one(&f.pool)
    .await
    .expect("claimed instance");
    assert_eq!(claimed_by, Some(f.root.id), "claimed_by is the initiator");

    // The claim build (the member's second build) is the initiator's; the
    // notification belongs to the new owner.
    assert_eq!(f.latest_build_initiator("warm").await, f.root.id);
    let recipients = f.inbox_recipients().await;
    assert!(recipients.contains(&f.target.id), "owner gets the notice");
    assert!(
        !recipients.contains(&f.root.id),
        "delegating site owner is not the notice recipient"
    );
    let pool_state: Vec<String> =
        sqlx::query_scalar("SELECT state::text FROM prebuild_instances WHERE pool_id = $1")
            .bind(pool_id)
            .fetch_all(&f.pool)
            .await
            .expect("pool states");
    assert_eq!(pool_state, vec!["claimed".to_owned()]);
    f.finish().await;
}

#[tokio::test]
async fn create_ttl_boundaries_are_shared_by_direct_and_delegated_routes() {
    let Some(f) = Fixture::start("workspace_create_ttl_boundaries").await else {
        return;
    };
    const INHERITED_TTL_MS: i64 = 7_200_000;
    f.seed_user_default(f.plain.id, "", INHERITED_TTL_MS).await;
    f.seed_user_default(f.target.id, "", INHERITED_TTL_MS).await;

    for delegated in [false, true] {
        let route = if delegated { "delegated" } else { "direct" };
        let owner = if delegated { "target" } else { "plain" };
        let initiator = if delegated { f.root.id } else { f.plain.id };

        for (label, ttl_ms, expected) in [
            ("zero", 0, 0),
            ("minimum", MIN_WORKSPACE_TTL_MS, MIN_WORKSPACE_TTL_MS),
            ("maximum", MAX_WORKSPACE_TTL_MS, MAX_WORKSPACE_TTL_MS),
        ] {
            let name = format!("{route}-{label}");
            let (status, created) =
                create_with_optional_ttl(&f, delegated, &name, Some(json!(ttl_ms))).await;
            assert_eq!(status, StatusCode::CREATED, "{route} {label}: {created}");
            assert_eq!(created["ttl_ms"], json!(expected), "{route} {label}");
            assert_eq!(created["owner"]["username"], owner, "{route} owner");
            assert_eq!(
                f.latest_build_initiator(&name).await,
                initiator,
                "{route} build initiator"
            );
        }

        // Create differs from a scheduling merge: both an omitted and an
        // explicit null TTL inherit the OWNER's saved default. Zero above is
        // the explicit disable and must not inherit this value.
        for (label, ttl_ms) in [
            ("absent", None),
            ("null", Some(serde_json::Value::Null)),
        ] {
            let name = format!("{route}-{label}");
            let (status, created) =
                create_with_optional_ttl(&f, delegated, &name, ttl_ms).await;
            assert_eq!(status, StatusCode::CREATED, "{route} {label}: {created}");
            assert_eq!(
                created["ttl_ms"],
                json!(INHERITED_TTL_MS),
                "{route} {label} must inherit the owner's default"
            );
            assert_eq!(created["owner"]["username"], owner, "{route} owner");
            assert_eq!(f.latest_build_initiator(&name).await, initiator);
        }
    }

    let before_refusals = f.create_mutation_counts().await;
    for delegated in [false, true] {
        let route = if delegated { "delegated" } else { "direct" };
        for (label, ttl_ms, detail) in [
            ("negative", -1, "must not be negative"),
            ("below-minimum", 59_999, "must be at least one minute"),
            // Scheduling truncates to whole minutes before applying its
            // ceiling, so the next whole minute over 30 days is refused.
            (
                "over-maximum",
                MAX_WORKSPACE_TTL_MS + MIN_WORKSPACE_TTL_MS,
                "must not exceed 30 days",
            ),
            ("i64-max", i64::MAX, "must not exceed 30 days"),
        ] {
            let name = format!("{route}-invalid-{label}");
            let (status, body) =
                create_with_optional_ttl(&f, delegated, &name, Some(json!(ttl_ms))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{route} {label}: {body}");
            assert_eq!(body["code"], "VALIDATION_FAILED");
            assert_eq!(body["message"], "Invalid workspace scheduling document.");
            assert_eq!(
                body["validations"],
                json!([{ "field": "ttl_ms", "detail": detail }]),
                "{route} {label} error shape"
            );

            // Refusal happens before the create transaction. These counts are
            // the rollback/no-side-effect assertion: no workspace, first
            // build, provisioner job, or audit row can be left behind.
            assert_eq!(
                f.create_mutation_counts().await,
                before_refusals,
                "{route} {label} wrote durable mutation rows"
            );
        }
    }
    f.finish().await;
}

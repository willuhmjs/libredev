//! Real-router CLI contracts for the Core provisioner administration API.
//! The fixture mounts `provisioners::routes()` on a fresh PostgreSQL database
//! and drives the actual CLI over loopback HTTP. Postgres-unavailable runs
//! skip with the same convention as the server integration suites.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use axum::Router;
use libredev_cli::Env;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::AppState;
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::provisioners;
use serde_json::Value;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct Actor {
    id: Uuid,
    token: String,
}

struct Fixture {
    // Keep the private database container alive until `finish`.
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    organization_id: Uuid,
    owner: Actor,
    peer: Actor,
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

        let config = libredev_config::Deployment::default();
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let owner = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "owner",
            &[organization_id],
            Role::Owner,
        )
        .await;
        let peer = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "peer",
            &[organization_id],
            Role::Member,
        )
        .await;
        let _outsider = seed_actor(
            &auth_store,
            &auth,
            &pool,
            "outsider",
            &[other_organization_id],
            Role::Member,
        )
        .await;

        let mut state = AppState::new(config);
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                provisioners::routes().layer(AddExtensionLayer::new(auth)),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind provisioner listener");
        let addr = listener.local_addr().expect("listener addr");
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
            owner,
            peer,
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

    async fn seed_daemon(&self, organization: Uuid, name: &str, status: &str) {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioners (id, organization_id, name, provisioners, status, version)
             VALUES ($1, $2, $3, ARRAY['terraform']::provisioner_type[], $4, 'v1.0.0')",
        )
        .bind(id)
        .bind(organization)
        .bind(name)
        .bind(status)
        .execute(&self.pool)
        .await
        .expect("seed daemon");
    }

    async fn seed_job(
        &self,
        organization: Uuid,
        initiator: Uuid,
        job_type: &str,
        claimed: bool,
        succeeded: bool,
    ) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  started_at, completed_at)
             VALUES ($1, $2, $3, $4::provisioner_job_type, 'terraform', '{}'::jsonb,
                     CASE WHEN $5 OR $6 THEN now() ELSE NULL END,
                     CASE WHEN $6 THEN now() ELSE NULL END)",
        )
        .bind(id)
        .bind(organization)
        .bind(initiator)
        .bind(job_type)
        .bind(claimed)
        .bind(succeeded)
        .execute(&self.pool)
        .await
        .expect("seed job");
        id
    }

    async fn grant(&self, actor: &Actor, organization: Uuid, resource: &str, actions: &[&str]) {
        let role_id = Uuid::now_v7();
        sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
            .bind(role_id)
            .bind(organization)
            .bind(format!("provisioner-cli-{role_id}"))
            .execute(&self.pool)
            .await
            .expect("role");
        for action in actions {
            sqlx::query(
                "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
                 VALUES ($1, 'org', 'allow', $2, $3)",
            )
            .bind(role_id)
            .bind(resource)
            .bind(action)
            .execute(&self.pool)
            .await
            .expect("grant");
        }
        sqlx::query(
            "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
        )
        .bind(role_id)
        .bind(actor.id)
        .bind(organization)
        .execute(&self.pool)
        .await
        .expect("role assignment");
        libredev_server::authorization::invalidate_role_cache();
    }
}

async fn seed_actor(
    store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
    username: &str,
    organizations: &[Uuid],
    role: Role,
) -> Actor {
    let user = store
        .create_user(
            &format!("{username}@example.com"),
            username,
            "not-a-password-hash",
            role,
        )
        .await
        .expect("create auth user");
    let token = auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session")
        .token;
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')")
        .bind(user.id)
        .bind(username)
        .bind(format!("{username}@example.com"))
        .execute(pool)
        .await
        .expect("seed database user");
    for organization in organizations {
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user.id)
            .bind(organization)
            .execute(pool)
            .await
            .expect("seed membership");
    }
    Actor { id: user.id, token }
}

fn env_for(addr: SocketAddr, actor: &Actor, config_dir: &Path, organization: Option<Uuid>) -> Env {
    let mut env = Env::default()
        .with("LIBREDEV_URL", format!("http://{addr}"))
        .with("LIBREDEV_SESSION_TOKEN", &actor.token)
        .with("LIBREDEV_CONFIG_DIR", config_dir.to_str().unwrap());
    if let Some(organization) = organization {
        env = env.with("LIBREDEV_ORGANIZATION", organization.to_string());
    }
    env
}

async fn run(argv: &[&str], env: &Env) -> (i32, String, String) {
    let mut full = vec!["libredev".to_owned()];
    full.extend(argv.iter().map(|value| (*value).to_owned()));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = libredev_cli::execute(full, env, &mut out, &mut err).await;
    (
        code,
        String::from_utf8(out).expect("stdout is UTF-8"),
        String::from_utf8(err).expect("stderr is UTF-8"),
    )
}

fn json_output(output: &str) -> Value {
    serde_json::from_str(output.trim()).expect("JSON CLI output")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provisioner_list_and_jobs_filters_round_trip_through_real_router() {
    let Some(fx) = Fixture::start("cli-provisioner-list-jobs").await else {
        return;
    };
    fx.seed_daemon(fx.organization_id, "tf-idle", "idle").await;
    fx.seed_daemon(fx.organization_id, "tf-busy", "busy").await;
    let older = fx
        .seed_job(
            fx.organization_id,
            fx.owner.id,
            "workspace_build",
            false,
            false,
        )
        .await;
    let newer = fx
        .seed_job(
            fx.organization_id,
            fx.owner.id,
            "workspace_build",
            false,
            false,
        )
        .await;
    let dir = tempfile::tempdir().expect("config dir");
    let organization = fx.organization_id.to_string();
    let env = env_for(fx.addr, &fx.owner, dir.path(), Some(fx.organization_id));

    let (code, out, err) = run(
        &[
            "provisioner",
            "list",
            "--organization",
            &organization,
            "--status",
            "idle",
            "--q",
            "TF",
            "--limit",
            "1",
            "-o",
            "json",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let daemons = json_output(&out);
    let rows = daemons.as_array().expect("daemon array");
    assert_eq!(rows.len(), 1, "filtered inventory: {daemons}");
    assert_eq!(rows[0]["name"], "tf-idle");

    let (code, out, err) = run(
        &[
            "provisioner",
            "jobs",
            "--organization",
            &organization,
            "--kind",
            "workspace_build",
            "--status",
            "pending",
            "--limit",
            "1",
            "-o",
            "json",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let first = json_output(&out);
    assert_eq!(first["items"][0]["id"], newer.to_string(), "{first}");
    let cursor = first["next_cursor"]
        .as_str()
        .expect("next page cursor")
        .to_owned();

    let (code, out, err) = run(
        &[
            "provisioner",
            "jobs",
            "--organization",
            &organization,
            "--kind",
            "workspace_build",
            "--status",
            "pending",
            "--limit",
            "1",
            "--after",
            &cursor,
            "-o",
            "json",
        ],
        &env,
    )
    .await;
    assert_eq!(code, 0, "stderr: {err}");
    let second = json_output(&out);
    assert_eq!(second["items"][0]["id"], older.to_string(), "{second}");
    assert_eq!(second["next_cursor"], Value::Null);
    fx.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provisioner_cancel_rbac_and_terminal_contracts_through_real_router() {
    let Some(fx) = Fixture::start("cli-provisioner-cancel").await else {
        return;
    };
    let pending = fx
        .seed_job(
            fx.organization_id,
            fx.owner.id,
            "workspace_build",
            false,
            false,
        )
        .await;
    let terminal = fx
        .seed_job(
            fx.organization_id,
            fx.owner.id,
            "workspace_build",
            true,
            true,
        )
        .await;
    let pending = pending.to_string();
    let terminal = terminal.to_string();
    let dir = tempfile::tempdir().expect("config dir");
    let peer_env = env_for(fx.addr, &fx.peer, dir.path(), None);

    // Membership alone does not disclose a job: cancellation is existence-hiding.
    let (code, _out, err) = run(&["provisioner", "cancel", &pending], &peer_env).await;
    assert_eq!(code, 1);
    assert!(err.contains("HTTP 404"), "stderr: {err}");

    // An explicitly selected organization the caller cannot read is a 403.
    let peer_org_env = env_for(fx.addr, &fx.peer, dir.path(), Some(fx.organization_id));
    let (code, _out, err) = run(&["provisioner", "jobs", "-o", "json"], &peer_org_env).await;
    assert_eq!(code, 1);
    assert!(err.contains("HTTP 403"), "stderr: {err}");

    // A read grant makes the job visible, but does not make it cancellable.
    fx.grant(&fx.peer, fx.organization_id, "provisioner_job", &["read"])
        .await;
    let (code, _out, err) = run(&["provisioner", "cancel", &pending], &peer_env).await;
    assert_eq!(code, 1);
    assert!(err.contains("HTTP 403"), "stderr: {err}");

    let owner_env = env_for(fx.addr, &fx.owner, dir.path(), None);
    let (code, out, err) = run(&["provisioner", "cancel", &pending], &owner_env).await;
    assert_eq!(code, 0, "stderr: {err}");
    assert_eq!(json_output(&out)["status"], "canceled");

    // Re-cancellation and cancellation of an already terminal job are conflicts.
    let (code, _out, err) = run(&["provisioner", "cancel", &pending], &owner_env).await;
    assert_eq!(code, 1);
    assert!(err.contains("HTTP 409"), "stderr: {err}");
    let (code, _out, err) = run(&["provisioner", "cancel", &terminal], &owner_env).await;
    assert_eq!(code, 1);
    assert!(err.contains("HTTP 409"), "stderr: {err}");
    fx.finish().await;
}

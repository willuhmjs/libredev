//! Fleet build-update stream acceptance tests (lane: fleet-build-updates).
//!
//! Postgres scenarios on the agent-events harness shape prove what the
//! fleet lane (`GET /api/v1/admin/fleet-build-updates`) can only show with
//! real rows: the deployment-wide (site-scope) workspace-read guard against
//! members and organization-only admins, cross-organization visibility for
//! a site reader with every display fact refetched from the database (the
//! wake payload contributes nothing), backup-poll recovery of a lost
//! publish, per-round re-authorization ending a stream whose grant moved
//! (`fleet-changed`), the terminal drain resync, keyset cursor resume, and
//! the bounded relay's terminal `stream-overflow` resync.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::authorization::invalidate_role_cache;
use libredev_server::realtime::pubsub::Publisher as _;
use libredev_server::realtime::{self, RealtimeHub, RealtimeOptions, Topic};
use libredev_server::{AppState, workspaces};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: PgPool,
    addr: SocketAddr,
    server: tokio::task::JoinHandle<()>,
    hub: RealtimeHub,
    state: AppState,
    /// Organization A (where the member and org admin live).
    organization_id: Uuid,
    /// Organization B — only the fleet reader may see its workspaces.
    other_organization_id: Uuid,
    member_id: Uuid,
    fleet_id: Uuid,
    member_token: String,
    org_admin_token: String,
    fleet_token: String,
}

impl Fixture {
    async fn start(tag: &str, options: RealtimeOptions) -> Option<Self> {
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

        let config = libredev_config::Deployment {
            access_url: Some(url::Url::parse("http://fleet.test/").expect("access url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);

        // Three principals on the same coarse (non-owner) authn role: the
        // fleet answer must come from the role_grants ladder, not the
        // legacy role bit.
        let member = seed_actor(&auth_store, &auth, &pool, "member@example.com", "member").await;
        let org_admin =
            seed_actor(&auth_store, &auth, &pool, "orgadmin@example.com", "orgadmin").await;
        let fleet = seed_actor(&auth_store, &auth, &pool, "fleet@example.com", "fleet").await;

        let organization_id = Uuid::now_v7();
        let other_organization_id = Uuid::now_v7();
        sqlx::query("INSERT INTO organizations (id, name) VALUES ($1, 'alpha'), ($2, 'beta')")
            .bind(organization_id)
            .bind(other_organization_id)
            .execute(&pool)
            .await
            .expect("seed organizations");
        for user in [member.id, org_admin.id] {
            sqlx::query(
                "INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)",
            )
            .bind(user)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        }
        // The organization admin holds real org-scope workspace read —
        // enough to fetch org A's workspaces through the list surface, but
        // not the deployment-wide question the fleet route asks.
        seed_role(
            &pool,
            Some(organization_id),
            organization_id,
            org_admin.id,
            "org",
        )
        .await;
        // The fleet reader holds only a site-scope workspace read (no
        // organization memberships anywhere).
        seed_role(&pool, None, Uuid::nil(), fleet.id, "site").await;
        invalidate_role_cache();

        // One template + version per organization (builds key their
        // template version inside the workspace's organization).
        for organization in [organization_id, other_organization_id] {
            seed_org_template(&pool, organization, member.id).await;
        }

        let hub = RealtimeHub::in_memory(options);
        let mut state = AppState::new(config)
            .with_realtime(hub.clone())
            .with_auth(auth.clone());
        state.db = Some(pool.clone());
        state.audit = Arc::new(
            libredev_server::audit::AuditRecorder::new(Arc::new(
                libredev_server::audit::SqlAuditStore::new(pool.clone()),
            ))
            .with_outbox(Arc::new(libredev_server::audit::AuditOutbox::new(
                pool.clone(),
            ))),
        );
        let app = Router::new()
            .nest(
                "/api/v1",
                realtime::routes()
                    .merge(workspaces::routes())
                    .layer(AddExtensionLayer::new(auth))
                    .with_state(state.clone()),
            )
            .with_state(state.clone());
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
            hub,
            state,
            organization_id,
            other_organization_id,
            member_id: member.id,
            fleet_id: fleet.id,
            member_token: member.token,
            org_admin_token: org_admin.token,
            fleet_token: fleet.token,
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

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    async fn sse_open(&self, token: &str, last_event_id: Option<Uuid>) -> reqwest::Response {
        let mut request = reqwest::Client::new()
            .get(self.url("/api/v1/admin/fleet-build-updates"))
            .bearer_auth(token)
            .header("accept", "text/event-stream");
        if let Some(cursor) = last_event_id {
            request = request.header("last-event-id", cursor.to_string());
        }
        let response = request.send().await.expect("sse request");
        assert_eq!(response.status(), StatusCode::OK, "stream must open");
        response
    }

    async fn sse_status(&self, token: &str) -> StatusCode {
        reqwest::Client::new()
            .get(self.url("/api/v1/admin/fleet-build-updates"))
            .bearer_auth(token)
            .header("accept", "text/event-stream")
            .send()
            .await
            .expect("sse status request")
            .status()
    }

    async fn get_status(&self, token: &str, path: &str) -> StatusCode {
        reqwest::Client::new()
            .get(self.url(path))
            .bearer_auth(token)
            .send()
            .await
            .expect("rest request")
            .status()
    }

    async fn seed_workspace(&self, name: &str, organization: Uuid, owner: Uuid) -> Uuid {
        let id = Uuid::now_v7();
        let template_id: Uuid = sqlx::query_scalar(
            "SELECT id FROM templates WHERE organization_id = $1 LIMIT 1",
        )
        .bind(organization)
        .fetch_one(&self.pool)
        .await
        .expect("template for organization");
        sqlx::query(
            "INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(organization)
        .bind(owner)
        .bind(template_id)
        .bind(name)
        .execute(&self.pool)
        .await
        .expect("seed workspace");
        id
    }

    /// Seed a build (with its provisioner job) on `workspace`; returns the
    /// build id. The job row is what the fleet touch scan keys on, so the
    /// seed order fixes the keyset order the resume test relies on.
    async fn seed_build(&self, workspace: Uuid, organization: Uuid, build_number: i32) -> Uuid {
        let job_id = Uuid::now_v7();
        let build_id = Uuid::now_v7();
        let version_id: Uuid = sqlx::query_scalar(
            "SELECT id FROM template_versions WHERE organization_id = $1 LIMIT 1",
        )
        .bind(organization)
        .fetch_one(&self.pool)
        .await
        .expect("org version");
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}')",
        )
        .bind(job_id)
        .bind(organization)
        .bind(self.member_id)
        .execute(&self.pool)
        .await
        .expect("seed build job");
        sqlx::query(
            "INSERT INTO workspace_builds
                 (id, workspace_id, template_version_id, build_number, transition,
                  initiator_id, job_id)
             VALUES ($1, $2, $3, $4, 'start', $5, $6)",
        )
        .bind(build_id)
        .bind(workspace)
        .bind(version_id)
        .bind(build_number)
        .bind(self.member_id)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("seed build");
        build_id
    }

    /// Move a build's job status (the same row the production state
    /// machine updates) — and optionally deliver the wake the mutation
    /// sites publish through `wake::workspace_in_tx`.
    async fn move_job(&self, build: Uuid, status: &str, publish_wake: bool) {
        sqlx::query(
            "UPDATE provisioner_jobs
                SET status = $2,
                    started_at = COALESCE(started_at, now()),
                    updated_at = now() + INTERVAL '1 microsecond'
              WHERE id = (SELECT job_id FROM workspace_builds WHERE id = $1)",
        )
        .bind(build)
        .bind(status)
        .execute(&self.pool)
        .await
        .expect("move build job");
        if publish_wake {
            self.wake(build).await;
        }
    }

    /// Deliver a fleet wake exactly like the workspace mutation sites do
    /// (global lane, `{workspace_id, build_id, build_number}` vocabulary).
    async fn wake(&self, build: Uuid) {
        let workspace_id: Uuid =
            sqlx::query_scalar("SELECT workspace_id FROM workspace_builds WHERE id = $1")
                .bind(build)
                .fetch_one(&self.pool)
                .await
                .expect("wake workspace");
        let build_number: i32 =
            sqlx::query_scalar("SELECT build_number FROM workspace_builds WHERE id = $1")
                .bind(build)
                .fetch_one(&self.pool)
                .await
                .expect("wake build number");
        let payload = json!({
            "workspace_id": workspace_id,
            "build_id": build,
            "build_number": build_number,
        })
        .to_string();
        self.hub
            .pubsub()
            .publish(&Topic::workspace_updates_all(), payload.as_bytes())
            .await
            .expect("publish fleet wake");
    }
}

struct SeededActor {
    id: Uuid,
    token: String,
}

async fn seed_actor(
    auth_store: &Arc<InMemoryAuthStore>,
    auth: &AuthService,
    pool: &PgPool,
    email: &str,
    username: &str,
) -> SeededActor {
    let user = auth_store
        .create_user(email, username, "not-a-password-hash", Role::Member)
        .await
        .expect("create auth user");
    let issued = auth
        .issue_session(&user, AuthMethod::Password, Amr::PWD, false)
        .await
        .expect("issue session");
    sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, $2, $3, 'active')")
        .bind(user.id)
        .bind(username)
        .bind(email)
        .execute(pool)
        .await
        .expect("seed user row");
    SeededActor {
        id: user.id,
        token: issued.token,
    }
}

/// Seed one role with a `level`-scope workspace/read allow and assign it to
/// `user` (organization `nil` sentinel for site-scope assignments, the
/// shape `workspace_authz_pg.rs` pins).
async fn seed_role(
    pool: &PgPool,
    role_organization: Option<Uuid>,
    assignment_organization: Uuid,
    user: Uuid,
    level: &str,
) {
    let role_id = Uuid::now_v7();
    sqlx::query("INSERT INTO roles (id, organization_id, name) VALUES ($1, $2, $3)")
        .bind(role_id)
        .bind(role_organization)
        .bind(format!("fleet-lane-{level}-{role_id}"))
        .execute(pool)
        .await
        .expect("seed role");
    sqlx::query(
        "INSERT INTO role_grants (role_id, level, effect, resource_type, action)
         VALUES ($1, $2, 'allow', 'workspace', 'read')",
    )
    .bind(role_id)
    .bind(level)
    .execute(pool)
    .await
    .expect("seed role grant");
    sqlx::query(
        "INSERT INTO role_assignments (role_id, user_id, organization_id) VALUES ($1, $2, $3)",
    )
    .bind(role_id)
    .bind(user)
    .bind(assignment_organization)
    .execute(pool)
    .await
    .expect("assign role");
}

/// Seed the template/version chain an organization's builds point at
/// (same row chain as `agent_events_pg.rs`).
async fn seed_org_template(pool: &PgPool, organization: Uuid, initiator: Uuid) {
    let template_id = Uuid::now_v7();
    let version_id = Uuid::now_v7();
    let import_job_id = Uuid::now_v7();
    let source_file_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO provisioner_jobs
             (id, organization_id, initiator_id, job_type, provisioner, input,
              workspace_tags, completed_at)
         VALUES ($1, $2, $3, 'template_version_import', 'terraform', '{}'::jsonb,
                 '{}'::jsonb, now())",
    )
    .bind(import_job_id)
    .bind(organization)
    .bind(initiator)
    .execute(pool)
    .await
    .expect("seed import job");
    sqlx::query(
        "INSERT INTO files (id, hash, created_by, mimetype, data, kind) \
         VALUES ($1, $2, $3, 'application/x-tar', $4, 0)",
    )
    .bind(source_file_id)
    .bind(format!("seed-{version_id}"))
    .bind(initiator)
    .bind(b"seed-source-archive".to_vec())
    .execute(pool)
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
    .bind(organization)
    .bind(initiator)
    .bind(import_job_id)
    .bind(source_file_id)
    .execute(pool)
    .await
    .expect("seed version");
    sqlx::query(
        "INSERT INTO templates
             (id, organization_id, name, provisioner, active_version_id, created_by)
         VALUES ($1, $2, 'dev', 'terraform', $3, $4)",
    )
    .bind(template_id)
    .bind(organization)
    .bind(version_id)
    .bind(initiator)
    .execute(pool)
    .await
    .expect("seed template");
}

/// Minimal SSE frame reader (same shape as `agent_events_pg.rs`): yields
/// data frames as `(id, json)`, skipping comment heartbeats and the
/// `retry:` preamble; `next_resync` waits for the terminal frame.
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

    async fn next_data_frame(&mut self) -> (Option<String>, Value) {
        loop {
            if let Some(frame) = self.take_frame() {
                let Some(data) = field(&frame, "data") else {
                    continue;
                };
                return (
                    field(&frame, "id"),
                    serde_json::from_str(&data).expect("json data"),
                );
            }
            match tokio::time::timeout(Duration::from_secs(10), self.response.chunk())
                .await
                .expect("stream must keep delivering within 10s")
                .expect("read stream chunk")
            {
                Some(chunk) => self.buffer.extend_from_slice(&chunk),
                None => panic!("stream ended before the next frame"),
            }
        }
    }

    async fn next_resync(&mut self) -> Value {
        loop {
            let frame = self.next_frame().await.expect("frames until resync");
            if field(&frame, "event").as_deref() == Some("resync") {
                return serde_json::from_str(&field(&frame, "data").expect("resync data"))
                    .expect("resync json");
            }
            // Data frames preceding the terminal resync are fair game
            // (e.g. the frame a wake round delivered before the terminal
            // condition tripped); swallow them.
        }
    }

    async fn next_frame(&mut self) -> Option<String> {
        loop {
            if let Some(frame) = self.take_frame() {
                return Some(frame);
            }
            match tokio::time::timeout(Duration::from_secs(10), self.response.chunk())
                .await
                .expect("stream must keep delivering within 10s")
                .expect("read stream chunk")
            {
                Some(chunk) => self.buffer.extend_from_slice(&chunk),
                None => return None,
            }
        }
    }

    fn take_frame(&mut self) -> Option<String> {
        let end = self.buffer.windows(2).position(|w| w == b"\n\n")?;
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

fn json_str<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_else(|| panic!("{key} missing"))
}

fn job_status(frame: &Value) -> &str {
    frame["job"]["status"]
        .as_str()
        .unwrap_or_else(|| panic!("job.status missing"))
}

#[tokio::test]
async fn fleet_lane_answers_forbidden_below_deployment_read() {
    // The guard is the deployment-wide question: an ordinary member gets
    // 403, and so does an organization admin whose org-scope workspace
    // read is real (proven by the same-token fetch of an org workspace
    // succeeding). Only the site-scope grant opens the lane.
    let Some(fx) = Fixture::start("fleet-rbac", RealtimeOptions::default()).await else {
        return;
    };
    assert_eq!(
        fx.sse_status(&fx.member_token).await,
        StatusCode::FORBIDDEN,
        "workspace members never get fleet visibility"
    );
    assert_eq!(
        fx.sse_status(&fx.org_admin_token).await,
        StatusCode::FORBIDDEN,
        "organization-only admins never get fleet visibility"
    );
    let alpha = fx
        .seed_workspace("alpha", fx.organization_id, fx.member_id)
        .await;
    assert_eq!(
        fx.get_status(&fx.org_admin_token, &format!("/api/v1/workspaces/{alpha}"))
            .await,
        StatusCode::OK,
        "the org admin's own-scope read is real — the fleet 403 is the \
         scope tier, not a misconfigured grant"
    );
    // The stream opens for the deployment reader (dropping the response
    // tears the stream down with the connection).
    let _stream = fx.sse_open(&fx.fleet_token, None).await;
    fx.finish().await;
}

#[tokio::test]
async fn fleet_stream_carries_refetched_projections_from_every_organization() {
    // One site reader sees BOTH organizations' builds, and every display
    // fact (workspace name, build number, transition, job status) is read
    // from the rows behind the wake: the wake names only ids, the frame
    // carries the projections. A wake naming a build that does not exist
    // contributes nothing — the next frame observed is the next real
    // mutation, never a phantom.
    let Some(fx) = Fixture::start("fleet-projection", RealtimeOptions::default()).await else {
        return;
    };
    let ws_alpha = fx
        .seed_workspace("alpha", fx.organization_id, fx.member_id)
        .await;
    let ws_beta = fx
        .seed_workspace("beta", fx.other_organization_id, fx.fleet_id)
        .await;
    let build_alpha = fx.seed_build(ws_alpha, fx.organization_id, 3).await;
    let build_beta = fx.seed_build(ws_beta, fx.other_organization_id, 7).await;

    let mut reader = SseReader::new(fx.sse_open(&fx.fleet_token, None).await);

    fx.move_job(build_alpha, "failed", true).await;
    let (cursor, frame) = reader.next_data_frame().await;
    assert_eq!(cursor.as_deref(), Some(build_alpha.to_string().as_str()));
    assert_eq!(json_str(&frame, "id"), build_alpha.to_string());
    assert_eq!(json_str(&frame, "workspace_name"), "alpha");
    assert_eq!(frame["workspace_id"], json!(ws_alpha.to_string()));
    assert_eq!(frame["build_number"], json!(3));
    assert_eq!(json_str(&frame, "transition"), "start");
    assert_eq!(job_status(&frame), "failed");
    assert!(
        frame["updated_at"].is_string(),
        "the projection carries its row clock"
    );

    // Cross-organization visibility for the deployment reader.
    fx.move_job(build_beta, "succeeded", true).await;
    let (_, frame) = reader.next_data_frame().await;
    assert_eq!(json_str(&frame, "id"), build_beta.to_string());
    assert_eq!(json_str(&frame, "workspace_name"), "beta");
    assert_eq!(frame["build_number"], json!(7));
    assert_eq!(job_status(&frame), "succeeded");

    // A wake naming a build with no row cannot fabricate a frame: the
    // next frame the reader sees is the NEXT real mutation (beta moving
    // again), never anything about the random id.
    fx.wake(Uuid::now_v7()).await;
    fx.move_job(build_beta, "canceled", true).await;
    let (cursor, frame) = reader.next_data_frame().await;
    assert_eq!(
        cursor.as_deref(),
        Some(build_beta.to_string().as_str()),
        "no phantom frame may precede the next real move"
    );
    assert_eq!(job_status(&frame), "canceled");

    // The same cross-org row stays invisible to the org admin through the
    // ordinary surfaces — the fleet stream is the deployment-wide lane.
    assert_eq!(
        fx.get_status(&fx.org_admin_token, &format!("/api/v1/workspaces/{ws_beta}"))
            .await,
        StatusCode::NOT_FOUND,
        "the org admin cannot even see the other organization's workspace \
         the fleet reader just streamed"
    );
    fx.finish().await;
}

#[tokio::test]
async fn fleet_backup_poll_recovers_a_lost_publish() {
    // The mutation's publish never happened (simulated by moving the row
    // without a wake): the backup tick re-runs the touch scan and the
    // change still streams within about one tick.
    let Some(fx) = Fixture::start(
        "fleet-backup-poll",
        RealtimeOptions {
            backup_poll_interval: Duration::from_millis(150),
            ..RealtimeOptions::default()
        },
    )
    .await
    else {
        return;
    };
    let ws = fx
        .seed_workspace("alpha", fx.organization_id, fx.member_id)
        .await;
    let build = fx.seed_build(ws, fx.organization_id, 1).await;
    let mut reader = SseReader::new(fx.sse_open(&fx.fleet_token, None).await);

    fx.move_job(build, "running", false).await;
    let (cursor, frame) = reader.next_data_frame().await;
    assert_eq!(cursor.as_deref(), Some(build.to_string().as_str()));
    assert_eq!(job_status(&frame), "running");
    fx.finish().await;
}

#[tokio::test]
async fn fleet_revoke_terminates_the_stream_with_fleet_changed() {
    // Per-round re-authorization: a revoked deployment-wide grant ends the
    // live stream with the terminal `fleet-changed` resync (the client
    // refetches and re-opens — the re-open will now be refused).
    let Some(fx) = Fixture::start(
        "fleet-revoke",
        RealtimeOptions {
            backup_poll_interval: Duration::from_millis(150),
            ..RealtimeOptions::default()
        },
    )
    .await
    else {
        return;
    };
    let mut reader = SseReader::new(fx.sse_open(&fx.fleet_token, None).await);
    sqlx::query(
        "DELETE FROM role_grants
          WHERE role_id IN (SELECT role_id FROM role_assignments WHERE user_id = $1)",
    )
    .bind(fx.fleet_id)
    .execute(&fx.pool)
    .await
    .expect("revoke the fleet grant");
    sqlx::query("DELETE FROM role_assignments WHERE user_id = $1")
        .bind(fx.fleet_id)
        .execute(&fx.pool)
        .await
        .expect("drop the assignment");
    invalidate_role_cache();

    let resync = reader.next_resync().await;
    assert_eq!(json_str(&resync, "reason"), "fleet-changed");
    assert_eq!(
        fx.sse_status(&fx.fleet_token).await,
        StatusCode::FORBIDDEN,
        "the re-open after the resync is refused"
    );
    fx.finish().await;
}

#[tokio::test]
async fn fleet_lane_terminates_on_drain() {
    let Some(fx) = Fixture::start("fleet-drain", RealtimeOptions::default()).await else {
        return;
    };
    let ws = fx
        .seed_workspace("alpha", fx.organization_id, fx.member_id)
        .await;
    let build = fx.seed_build(ws, fx.organization_id, 1).await;
    let mut reader = SseReader::new(fx.sse_open(&fx.fleet_token, None).await);
    fx.wake(build).await;
    reader.next_data_frame().await;

    fx.state.drain.mark_draining();
    fx.state.realtime.registry().close_all();
    let resync = reader.next_resync().await;
    assert_eq!(json_str(&resync, "reason"), "connection-drain");
    fx.finish().await;
}

#[tokio::test]
async fn fleet_cursor_resume_replays_only_after_the_anchor() {
    // Last-Event-ID is a build id: the reconnect re-anchors the touch
    // scan at that build's keyset position and replays strictly newer
    // rows (at-least-once under replace-by-build-id). An unknown cursor
    // falls back to the fresh baseline and the stream still works.
    let Some(fx) = Fixture::start("fleet-resume", RealtimeOptions::default()).await else {
        return;
    };
    let ws = fx
        .seed_workspace("alpha", fx.organization_id, fx.member_id)
        .await;
    let older = fx.seed_build(ws, fx.organization_id, 1).await;
    let newer = fx.seed_build(ws, fx.organization_id, 2).await;
    // Deterministic keyset order regardless of seed-clock resolution.
    sqlx::query(
        "UPDATE provisioner_jobs
            SET updated_at = now() - INTERVAL '5 minutes'
          WHERE id = (SELECT job_id FROM workspace_builds WHERE id = $1)",
    )
    .bind(older)
    .execute(&fx.pool)
    .await
    .expect("anchor the older touch");

    let mut reader = SseReader::new(fx.sse_open(&fx.fleet_token, Some(older)).await);
    let (cursor, frame) = reader.next_data_frame().await;
    assert_eq!(
        cursor.as_deref(),
        Some(newer.to_string().as_str()),
        "resume replays the builds after the anchor"
    );
    assert_eq!(frame["build_number"], json!(2));

    // Unknown-cursor fallback: baseline (no replay of the seeded rows),
    // then a post-open wake still streams.
    let mut reader =
        SseReader::new(fx.sse_open(&fx.fleet_token, Some(Uuid::now_v7())).await);
    fx.wake(older).await;
    let (cursor, frame) = reader.next_data_frame().await;
    assert_eq!(
        cursor.as_deref(),
        Some(older.to_string().as_str()),
        "a named wake delivers even from a baseline fallback (empty watermark)"
    );
    assert_eq!(frame["build_number"], json!(1));
    fx.finish().await;
}

#[tokio::test]
async fn fleet_relay_overflow_ends_the_stream_with_resync() {
    // The bounded wake relay never blocks the publisher: a storm larger
    // than the 256-deep relay (arriving inside one pump round) trips the
    // overflow flag, and the pump answers with the terminal
    // `stream-overflow` resync — the consumer must refetch, not trust a
    // partial tail.
    let Some(fx) = Fixture::start("fleet-overflow", RealtimeOptions::default()).await else {
        return;
    };
    let ws = fx
        .seed_workspace("alpha", fx.organization_id, fx.member_id)
        .await;
    let build = fx.seed_build(ws, fx.organization_id, 1).await;
    let mut reader = SseReader::new(fx.sse_open(&fx.fleet_token, None).await);

    // 300 wakes in a tight loop — faster than the pump's per-round DB
    // work, so they pile into the relay within one round.
    for _ in 0..300 {
        fx.wake(build).await;
    }
    let resync = reader.next_resync().await;
    assert_eq!(
        json_str(&resync, "reason"),
        "stream-overflow",
        "a dropped-wake storm must terminate with the refetch contract"
    );
    fx.finish().await;
}

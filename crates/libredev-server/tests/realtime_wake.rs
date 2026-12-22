//! Producer wake acceptance (lane PRODUCER-WAKE).
//!
//! Closes the emission gap recorded in R5.3-SITE-report.md and
//! R5.3-A-report.md: nothing mutated state through the realtime hub, so
//! live clients only saw changes at the 30 s backup poll. These tests
//! drive real mutations through the wake seam and prove the pumps
//! refetch in seconds (the reader bound is 10 s, strictly under the
//! backup interval, so a delivered frame can only be wake-driven):
//!
//! * build-mutation wake -> the new build reaches
//!   `GET /api/v1/workspaces/{id}/events`;
//! * status-only change -> terminal `event: resync` with reason
//!   `workspace-changed`, then stream end (the build-id cursor contract
//!   cannot carry a state-only change; see the lane report);
//! * soft delete -> same terminal resync (the watched resource is gone);
//! * the notification writer (`notify::record`) wakes the owner stream
//!   through the process-wide hub registry, no direct pubsub call;
//! * `RealtimeHub::connect_pg` delivers a commit-atomic `pg_notify`
//!   through its own LISTEN loop (spec 21 section 1 single-process
//!   behavior, and the compose/HA transport).
//!
//! Harness follows `realtime_ha.rs`: `TestPg` held for the fixture's
//! whole life so container teardown cannot race the test.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use libredev_db::{FreshDb, MigrateDirection, TestPg, bundled_migrations, migrate};
use libredev_server::authn::store::{Amr, AuthMethod, AuthStore, Role};
use libredev_server::authn::{AuthService, InMemoryAuthStore};
use libredev_server::notify::{self, NotifyEvent};
use libredev_server::realtime::{RealtimeHub, RealtimeOptions, Topic};
use libredev_server::{AppState, realtime};
use sqlx::postgres::PgPoolOptions;
use tower_http::add_extension::AddExtensionLayer;
use uuid::Uuid;

struct Fixture {
    pg: TestPg,
    fresh: FreshDb,
    pool: sqlx::PgPool,
    addr: SocketAddr,
    session_token: String,
    server: tokio::task::JoinHandle<()>,
    #[allow(dead_code)]
    hub: RealtimeHub,
    user_id: Uuid,
    organization_id: Uuid,
    template_id: Uuid,
    version_id: Uuid,
}

impl Fixture {
    async fn start(tag: &str) -> Option<Self> {
        let pg = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")?;
        Self::start_with(tag, pg, false).await
    }

    /// The compose/HA hub: pg-backed fanout with its own LISTEN loop.
    async fn start_pg(tag: &str) -> Option<Self> {
        let pg = TestPg::start_or_skip()
            .await
            .expect("classify test Postgres availability")?;
        Self::start_with(tag, pg, true).await
    }

    async fn start_with(tag: &str, pg: TestPg, durable_hub: bool) -> Option<Self> {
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
        // Durable mode mirrors compose: the hub's LISTEN loop rides the
        // same freshly migrated database as the app pool, so in-tx
        // NOTIFYs reach it exactly when the mutation commits.
        let hub = if durable_hub {
            RealtimeHub::connect_pg(pool.clone(), RealtimeOptions::default())
                .await
                .expect("realtime LISTEN/NOTIFY backend starts")
        } else {
            RealtimeHub::in_memory(RealtimeOptions::default())
        };

        let config = libredev_config::Deployment {
            access_url: Some(url::Url::parse("http://control.test/").expect("access url")),
            ..libredev_config::Deployment::default()
        };
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let auth = AuthService::with_store(auth_store.clone(), &config);
        let auth_user = auth_store
            .create_user(
                "ada@example.com",
                "ada",
                "not-a-password-hash",
                Role::Member,
            )
            .await
            .expect("create auth user");
        let issued = auth
            .issue_session(&auth_user, AuthMethod::Password, Amr::PWD, false)
            .await
            .expect("issue session");

        let user_id = auth_user.id;
        let organization_id = Uuid::now_v7();
        let template_id = Uuid::now_v7();
        let version_id = Uuid::now_v7();
        let import_job_id = Uuid::now_v7();
        sqlx::query("INSERT INTO users (id, username, email, status) VALUES ($1, 'ada', 'ada@example.com', 'active')")
            .bind(user_id)
            .execute(&pool)
            .await
            .expect("seed user");
        sqlx::query("INSERT INTO organization_members (user_id, organization_id) VALUES ($1, $2)")
            .bind(user_id)
            .bind(organization_id)
            .execute(&pool)
            .await
            .expect("seed membership");
        sqlx::query(
            "INSERT INTO provisioner_jobs
                 (id, organization_id, initiator_id, job_type, provisioner, input,
                  workspace_tags, completed_at)
             VALUES ($1, $2, $2, 'template_version_import', 'terraform', '{}'::jsonb,
                     '{\"scope\": \"organization\"}'::jsonb, now())",
        )
        .bind(import_job_id)
        .bind(organization_id)
        .execute(&pool)
        .await
        .expect("seed import job");
        sqlx::query(
            "INSERT INTO template_versions
                 (id, template_id, organization_id, name, created_by, import_job_id)
             VALUES ($1, $2, $3, 'v1', $4, $5)",
        )
        .bind(version_id)
        .bind(template_id)
        .bind(organization_id)
        .bind(user_id)
        .bind(import_job_id)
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
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("seed template");

        let mut state = AppState::new(config)
            .with_realtime(hub.clone())
            .with_auth(auth.clone());
        state.db = Some(pool.clone());
        let app = Router::new()
            .nest(
                "/api/v1",
                realtime::routes()
                    .layer(AddExtensionLayer::new(auth))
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
            addr,
            session_token: issued.token,
            server,
            hub,
            user_id,
            organization_id,
            template_id,
            version_id,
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
        // Await the cancellation: only once the serve task is reaped is
        // its AppState (and the durable hub's LISTEN connection) released,
        // which `Pool::close` waits for. The timeout bounds the wait even
        // if a hub task lingers; `destroy` force-drops the database anyway.
        let _ = server.await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), pool.close()).await;
        fresh.destroy().await.expect("drop test database");
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    /// Open an SSE stream; returns the streaming response for frame reads.
    async fn sse_open(&self, path: &str, last_event_id: Option<Uuid>) -> reqwest::Response {
        let mut request = reqwest::Client::new()
            .get(self.url(path))
            .bearer_auth(&self.session_token)
            .header("accept", "text/event-stream");
        if let Some(cursor) = last_event_id {
            request = request.header("last-event-id", cursor.to_string());
        }
        let response = request.send().await.expect("sse request");
        assert_eq!(response.status(), 200, "stream must open");
        response
    }

    async fn seed_workspace(&self, name: &str) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query("INSERT INTO workspaces (id, organization_id, owner_id, template_id, name) VALUES ($1, $2, $3, $4, $5)")
            .bind(id)
            .bind(self.organization_id)
            .bind(self.user_id)
            .bind(self.template_id)
            .bind(name)
            .execute(&self.pool)
            .await
            .expect("seed workspace");
        id
    }

    /// Seed one build (with its provisioner job) for `workspace`; the
    /// newest-first reads need distinct build numbers.
    async fn seed_build(&self, workspace: Uuid, build_number: i32) -> Uuid {
        let job_id = Uuid::now_v7();
        let build_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provisioner_jobs (id, organization_id, initiator_id, job_type, provisioner, input)
             VALUES ($1, $2, $3, 'workspace_build', 'terraform', '{}')",
        )
        .bind(job_id)
        .bind(self.organization_id)
        .bind(self.user_id)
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
        .bind(self.version_id)
        .bind(build_number)
        .bind(self.user_id)
        .bind(job_id)
        .execute(&self.pool)
        .await
        .expect("seed build");
        build_id
    }
}

/// Minimal SSE frame reader (same shape as `realtime_ha.rs`): yields raw
/// frames, 10 s per frame (strictly under the 30 s backup poll, so any
/// delivered frame inside the test is wake-driven).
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
                // A real SSE dispatch needs a non-empty data buffer; the
                // `retry:` preamble and comment heartbeats must not shift
                // the frame index the contract asserts on.
                if field(&frame, "data").is_none() {
                    continue;
                }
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

    /// The stream must end (no further data frames) after a terminal signal.
    async fn expect_end(&mut self) {
        match tokio::time::timeout(Duration::from_secs(12), self.next_frame()).await {
            // A silent 12 s window and a clean end both mean "no more frames".
            Err(_) | Ok(None) => {}
            Ok(Some(frame)) => panic!("stream continued after the terminal resync: {frame:?}"),
        }
    }

    fn take_frame(&mut self) -> Option<String> {
        let end = self.buffer.windows(2).position(|w| w == b"\n\n")?;
        let raw: Vec<u8> = self.buffer.drain(..end + 2).collect();
        Some(String::from_utf8_lossy(&raw[..raw.len() - 2]).into_owned())
    }
}

/// A frame's first line with the `field:` prefix (SSE values carry no
/// newlines for our payloads).
fn field(frame: &str, key: &str) -> Option<String> {
    frame.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name == key).then(|| value.strip_prefix(' ').unwrap_or(value).to_owned())
    })
}

// ---------------------------------------------------------------------------
// 1. Build wake: second-scale delivery through the owner topic
// ---------------------------------------------------------------------------

#[tokio::test]
async fn build_mutation_wake_reaches_the_workspace_stream_before_the_backup_poll() {
    let Some(fx) = Fixture::start("wake-build").await else {
        return;
    };
    let workspace = fx.seed_workspace("live").await;
    let first = fx.seed_build(workspace, 1).await;

    let mut reader = SseReader::new(
        fx.sse_open(&format!("/api/v1/workspaces/{workspace}/events"), None)
            .await,
    );
    let frame = reader.next_frame().await.expect("initial replay");
    // Data events are nameless `message`s by design (spec 21 section 2.2:
    // only the terminal `resync` carries an event name); the stream path
    // is the type, the payload the content.
    assert_eq!(
        field(&frame, "id").as_deref(),
        Some(first.to_string().as_str())
    );

    // The exact mutation the enqueue seam performs: build row plus the
    // commit-atomic wake on the owner topic pair.
    let second = fx.seed_build(workspace, 2).await;
    let mut tx = fx.pool.begin().await.expect("begin");
    libredev_server::realtime::wake::workspace_in_tx(
        &mut tx,
        fx.user_id,
        &libredev_server::realtime::wake::workspace_build(workspace, second, 2),
    )
    .await
    .expect("in-tx wake");
    tx.commit().await.expect("commit wake");

    let frame = tokio::time::timeout(Duration::from_secs(10), reader.next_frame())
        .await
        .expect("wake-driven build inside the window")
        .expect("frame");
    assert_eq!(
        field(&frame, "id").as_deref(),
        Some(second.to_string().as_str()),
        "wake-driven replay must carry the new build"
    );
    assert!(frame.contains("\"build_number\":2"), "frame: {frame}");
    drop(reader);
    fx.finish().await;
}

// ---------------------------------------------------------------------------
// 2. Status-only change: terminal resync workspace-changed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn status_only_change_ends_the_stream_with_a_workspace_changed_resync() {
    let Some(fx) = Fixture::start("wake-status").await else {
        return;
    };
    let workspace = fx.seed_workspace("sleeping").await;

    let mut reader = SseReader::new(
        fx.sse_open(&format!("/api/v1/workspaces/{workspace}/events"), None)
            .await,
    );

    // A dormancy transition touches only `workspaces`: exactly the
    // status-blind case the old pump swallowed. Same seam as
    // `scheduler::runner::mark_dormant`.
    let mut tx = fx.pool.begin().await.expect("begin");
    sqlx::query("UPDATE workspaces SET dormant_at = now(), updated_at = now() WHERE id = $1")
        .bind(workspace)
        .execute(&mut *tx)
        .await
        .expect("mark dormant");
    libredev_server::realtime::wake::workspace_in_tx(
        &mut tx,
        fx.user_id,
        &libredev_server::realtime::wake::workspace_status(workspace),
    )
    .await
    .expect("in-tx wake");
    tx.commit().await.expect("commit wake");

    let frame = reader.next_frame().await.expect("resync frame");
    assert_eq!(field(&frame, "event").as_deref(), Some("resync"));
    assert!(
        frame.contains("workspace-changed"),
        "resync must carry the contract reason: {frame}"
    );
    reader.expect_end().await;
    drop(reader);
    fx.finish().await;
}

// ---------------------------------------------------------------------------
// 3. Soft delete: terminal resync, stream end
// ---------------------------------------------------------------------------

#[tokio::test]
async fn workspace_delete_ends_the_stream_with_a_workspace_changed_resync() {
    let Some(fx) = Fixture::start("wake-delete").await else {
        return;
    };
    let workspace = fx.seed_workspace("doomed").await;

    let mut reader = SseReader::new(
        fx.sse_open(&format!("/api/v1/workspaces/{workspace}/events"), None)
            .await,
    );

    let mut tx = fx.pool.begin().await.expect("begin");
    let deleted =
        sqlx::query("UPDATE workspaces SET deleted_at = now(), updated_at = now() WHERE id = $1")
            .bind(workspace)
            .execute(&mut *tx)
            .await
            .expect("soft delete");
    assert_eq!(deleted.rows_affected(), 1);
    libredev_server::realtime::wake::workspace_in_tx(
        &mut tx,
        fx.user_id,
        &libredev_server::realtime::wake::workspace_status(workspace),
    )
    .await
    .expect("in-tx wake");
    tx.commit().await.expect("commit wake");

    let frame = reader.next_frame().await.expect("resync frame");
    assert_eq!(field(&frame, "event").as_deref(), Some("resync"));
    assert!(frame.contains("workspace-changed"), "frame: {frame}");
    reader.expect_end().await;
    drop(reader);
    fx.finish().await;
}

// ---------------------------------------------------------------------------
// 4. Notification writer wake through the process-wide registry
// ---------------------------------------------------------------------------

#[tokio::test]
async fn notification_writer_wakes_the_owner_stream() {
    let Some(fx) = Fixture::start("wake-notify").await else {
        return;
    };
    let workspace = fx.seed_workspace("notified").await;

    // Baseline connect (no cursor): only deliveries after this point stream.
    let mut reader = SseReader::new(fx.sse_open("/api/v1/notifications/stream", None).await);

    // The real producer: `notify::record` inserts the inbox row and its
    // store seam publishes the wake inside the same transaction. No
    // direct pubsub call anywhere in this test.
    let inserted = notify::record(
        &fx.pool,
        NotifyEvent::WorkspaceCreated {
            user_id: fx.user_id,
            workspace_id: workspace,
            workspace_name: "notified",
            template_name: "dev",
        },
    )
    .await
    .expect("inbox row recorded");

    let frame = reader.next_frame().await.expect("notification frame");
    assert_eq!(
        field(&frame, "id").as_deref(),
        Some(inserted.to_string().as_str()),
        "the woken frame carries the recorded row"
    );
    assert!(frame.contains("notified"), "frame: {frame}");
    drop(reader);
    fx.finish().await;
}

// ---------------------------------------------------------------------------
// 5. pg transport: the connect_pg hub delivers its own committed NOTIFY
// ---------------------------------------------------------------------------

#[tokio::test]
async fn connect_pg_hub_delivers_its_own_committed_notifications() {
    let Some(fx) = Fixture::start_pg("wake-pg").await else {
        return;
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let subscription = fx
        .hub
        .pubsub()
        .subscribe(
            &Topic::workspace_updates_all(),
            libredev_server::realtime::pubsub::handler(move |event| {
                let tx = tx.clone();
                async move {
                    if let libredev_server::realtime::pubsub::Event::Payload { payload, .. } = event
                    {
                        let _ = tx.send(payload.to_vec());
                    }
                }
            }),
        )
        .await
        .expect("subscribe");
    // The raw durable publish (no local fanout): nothing may arrive
    // before the commit, and everything must arrive through the LISTEN
    // loop after it. This is the cross-replica transport compose relies
    // on (spec 21 section 1), and it requires the boot hand-off to
    // `RealtimeHub::connect_pg`. The fixture's pool is a distinct pool
    // from the hub listener's, so the NOTIFY really leaves and re-enters
    // this process through Postgres.
    let mut tx = fx.pool.begin().await.expect("begin");
    libredev_server::realtime::pubsub::publish_in_tx(
        &mut tx,
        &Topic::workspace_updates_all(),
        b"hello",
    )
    .await
    .expect("in-tx NOTIFY");
    // Sibling fixtures in this process register their own hubs on the
    // in-process wake bus, so foreign workspace wakes may arrive here at
    // any time. Only this test's payload is contract-relevant.
    let early = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match rx.recv().await {
                Some(payload) if payload.as_slice() == b"hello" => return,
                Some(_) => {}
                None => panic!("subscription channel closed"),
            }
        }
    })
    .await;
    assert!(
        early.is_err(),
        "NOTIFY must be commit-atomic: 'hello' delivered before the commit"
    );
    tx.commit().await.expect("commit wake");

    let got_hello = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match rx.recv().await {
                Some(payload) if payload.as_slice() == b"hello" => return true,
                Some(_) => {}
                None => return false,
            }
        }
    })
    .await
    .expect("wake via the pg LISTEN loop after commit");
    assert!(got_hello, "the committed NOTIFY must arrive via LISTEN");
    drop(subscription);
    fx.finish().await;
}

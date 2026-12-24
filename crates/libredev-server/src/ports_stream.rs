//! Authorized live updates for the agent listening-port snapshot.
//!
//! `GET /agents/{agent_id}/listening-ports/watch` is an SSE view of the same
//! projection as `GET /agents/{agent_id}/listening-ports`. The route performs
//! the same workspace `connect` authorization before opening the stream and
//! only ever reads the agent named in the path, using the authorized
//! workspace id. It re-checks that authorization on every pass so workspace/org
//! moves revoke the stream. Agent reports publish a best-effort in-process wake
//! after the shared snapshot store is updated; a bounded backup poll covers
//! lost wakes and other replicas. No report history is invented: the store is
//! latest-state only, so every connection replays the current full snapshot
//! (including its honest no-data and stale flags), and subsequent frames are
//! emitted when that projection changes.

use std::{sync::LazyLock, time::Duration};

use axum::{
    Router,
    extract::{Path, State},
    http::HeaderMap,
    response::{Response, sse::Event},
    routing::get,
};
use chrono::SecondsFormat;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::{
    ApiError, ApiResult, AppState,
    authn::AuthContext,
    portforward::{ListeningPortsResponse, listening_ports_answer},
    realtime::{
        CloseSignal, StreamKind,
        sse::{self, SseStream, SseWriter},
        ws,
    },
    terminal,
};

/// SSE event name carrying a complete [`ListeningPortsResponse`].
pub const LISTENING_PORTS_WATCH_EVENT: &str = "listening-ports";

/// Maximum delay for a lost wake, including stale-boundary and authorization
/// re-checks. This is server-side safety polling, not the UI's fallback cadence.
const BACKUP_POLL: Duration = Duration::from_secs(5);

/// Best-effort wake fanout. The shared store remains the source of truth; this
/// channel only avoids waiting for the backup poll in the common case. A full
/// snapshot makes lagged/coalesced wakes safe to re-read.
static LISTENING_PORT_WATCH: LazyLock<broadcast::Sender<Uuid>> =
    LazyLock::new(|| broadcast::channel(64).0);

/// Notify watchers after an agent-facing report has been recorded.
pub(crate) fn notify(agent_id: Uuid) {
    // No receivers is normal (the Ports panel may be closed). A full snapshot
    // plus the backup poll covers a lagging receiver or another replica.
    let _ = LISTENING_PORT_WATCH.send(agent_id);
}

/// Mount the user-facing listening-port watch route relative to `/api/v1`.
pub(crate) fn routes() -> Router<AppState> {
    Router::new().route(
        "/agents/{agent_id}/listening-ports/watch",
        get(listening_ports_watch),
    )
}

/// Open an authorized SSE watch. Authorization happens before admission or
/// spawning the pump, so anonymous, wrong-workspace, and foreign-agent
/// callers receive the same refusal as the JSON read.
async fn listening_ports_watch(
    State(state): State<AppState>,
    Path(raw_agent_id): Path<String>,
    // Reading the header is intentionally not required for correctness: the
    // latest-only store replays the full current snapshot on every connect.
    // Keeping the extractor here documents the standard SSE reconnect input
    // and lets a future store add exact cursor replay without changing clients.
    _headers: HeaderMap,
    auth: AuthContext,
) -> Result<Response, ApiError> {
    let agent_id = terminal::parse_agent_id(&raw_agent_id)?;
    // Same contract as the JSON read: `connection:use` token scope plus
    // the allow-list ceiling on every authorization (entry and re-check).
    auth.require_scope("connection:use")?;
    let grant = state
        .terminal
        .authorize_connect(&auth.user, auth.authorization_scope(), agent_id)
        .await?;
    let workspace_id = grant.workspace_id;
    if state.drain.is_draining() {
        return Ok(ws::draining_response());
    }
    let Ok(permit) = state
        .realtime
        .registry()
        .register(StreamKind::Sse, auth.user.id)
    else {
        return Ok(ws::capacity_response("listening-ports SSE stream"));
    };
    let close = state.realtime.registry().close_signal();
    let options = state.realtime.options().clone();
    // Subscribe before the first store read, so a report landing during
    // connection setup causes a re-read rather than being absorbed silently.
    let notifications = LISTENING_PORT_WATCH.subscribe();
    let projection = state.clone();
    let authorization = Some((state.clone(), auth.clone()));
    let sse::SseStream { writer, rx } = SseStream::new(options.sse_writer_capacity);
    tokio::spawn(async move {
        let _permit = permit;
        watch_pump(
            agent_id,
            workspace_id,
            projection,
            writer,
            notifications,
            close,
            options.backup_poll_interval.min(BACKUP_POLL),
            authorization,
        )
        .await;
    });
    Ok(sse::response_from(rx, options.heartbeat_interval))
}

/// The storage seam used by the pump. Production uses the same workspace-scoped
/// async answer as the JSON route; tests can provide deterministic full
/// snapshots without touching the shared store.
#[async_trait::async_trait]
trait ProjectionSource: Send + Sync + 'static {
    async fn projection(
        &self,
        agent_id: Uuid,
        workspace_id: Uuid,
    ) -> ApiResult<ListeningPortsResponse>;
}

#[async_trait::async_trait]
impl ProjectionSource for AppState {
    async fn projection(
        &self,
        agent_id: Uuid,
        workspace_id: Uuid,
    ) -> ApiResult<ListeningPortsResponse> {
        listening_ports_answer(self, agent_id, workspace_id).await
    }
}

/// Pump one agent's current projection until the client or server goes away.
/// `previous` includes `stale`, so crossing the staleness boundary emits an
/// update even when the port list itself is unchanged.
async fn watch_pump<P: ProjectionSource>(
    agent_id: Uuid,
    workspace_id: Uuid,
    projection: P,
    mut writer: SseWriter,
    mut notifications: broadcast::Receiver<Uuid>,
    mut close: CloseSignal,
    backup_poll: Duration,
    authorization: Option<(AppState, AuthContext)>,
) {
    let mut previous: Option<ListeningPortsResponse> = None;
    let mut backup = tokio::time::interval(backup_poll.max(Duration::from_millis(50)));
    backup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut notifications_open = true;

    loop {
        // A stream is not a permanent grant. Re-check workspace/org membership
        // before every projection read; a workspace move or revocation becomes
        // a normal resync and the next connection is authorized afresh.
        if let Some((state, auth)) = &authorization {
            match state
                .terminal
                .authorize_connect(&auth.user, auth.authorization_scope(), agent_id)
                .await
            {
                Ok(grant) if grant.workspace_id == workspace_id => {}
                Ok(_) | Err(_) => {
                    writer
                        .resync_and_close(sse::resync_reason::WORKSPACE_CHANGED)
                        .await;
                    return;
                }
            }
        }
        let current = match projection.projection(agent_id, workspace_id).await {
            Ok(current) => current,
            Err(error) => {
                tracing::warn!(?error, "listening-port stream projection failed");
                writer.resync_and_close(sse::resync_reason::BACKEND).await;
                return;
            }
        };
        if previous.as_ref() != Some(&current) {
            let cursor = listening_ports_cursor(&current);
            let event = Event::default()
                .event(LISTENING_PORTS_WATCH_EVENT)
                .id(cursor)
                .json_data(&current);
            let event = match event {
                Ok(event) => event,
                Err(error) => {
                    tracing::warn!(%error, "listening-port stream payload did not serialize");
                    writer.resync_and_close(sse::resync_reason::BACKEND).await;
                    return;
                }
            };
            if !writer.send(event).await {
                return;
            }
            previous = Some(current);
        }

        tokio::select! {
            () = close.wait_closing() => {
                writer.resync_and_close(sse::resync_reason::DRAIN).await;
                return;
            }
            result = notifications.recv(), if notifications_open => {
                match result {
                    Ok(changed) if changed == agent_id => {}
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => {
                        notifications_open = false;
                    }
                }
            }
            _ = backup.tick() => {}
        }
    }
}

/// A cursor for the latest snapshot, not a fabricated event sequence. RFC3339
/// nanoseconds distinguish normal agent reports; `none` represents the honest
/// never-reported projection. Reconnect always replays the full snapshot, so
/// equal cursors are harmless and no historical event is claimed.
fn listening_ports_cursor(response: &ListeningPortsResponse) -> String {
    response.collected_at.as_ref().map_or_else(
        || "none".to_owned(),
        |collected| collected.to_rfc3339_opts(SecondsFormat::Nanos, true),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authn::{
            CredentialTransport,
            store::{Amr, AuthMethod, Role, TokenKind, UserRecord, UserStatus},
        },
        listening_ports::ListeningPortsSnapshot,
        portforward::listening_ports_answer_from_snapshot,
        terminal::{TerminalAuthorizer, TerminalGrant, TerminalService, UnavailablePtyDial},
    };
    use chrono::Utc;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    fn debug_event(event: axum::response::sse::Event) -> String {
        format!("{event:?}")
    }

    fn no_data(agent_id: Uuid, now: chrono::DateTime<Utc>) -> ListeningPortsResponse {
        listening_ports_answer_from_snapshot(agent_id, None, now)
    }

    fn snapshot(
        agent_id: Uuid,
        workspace_id: Uuid,
        ports: Vec<u16>,
        collected_at: chrono::DateTime<Utc>,
        now: chrono::DateTime<Utc>,
    ) -> ListeningPortsResponse {
        listening_ports_answer_from_snapshot(
            agent_id,
            Some(ListeningPortsSnapshot {
                agent_id,
                organization_id: Uuid::new_v4(),
                workspace_id,
                ports,
                collected_at,
                received_at: now,
            }),
            now,
        )
    }

    #[derive(Clone)]
    struct FakeProjection {
        response: Arc<Mutex<ListeningPortsResponse>>,
    }

    impl FakeProjection {
        fn new(response: ListeningPortsResponse) -> Self {
            Self {
                response: Arc::new(Mutex::new(response)),
            }
        }

        fn set(&self, response: ListeningPortsResponse) {
            *self.response.lock().expect("projection lock") = response;
        }
    }

    #[async_trait::async_trait]
    impl ProjectionSource for FakeProjection {
        async fn projection(
            &self,
            _agent_id: Uuid,
            _workspace_id: Uuid,
        ) -> ApiResult<ListeningPortsResponse> {
            Ok(self.response.lock().expect("projection lock").clone())
        }
    }

    fn test_auth_context(user_id: Uuid) -> AuthContext {
        let now = Utc::now();
        AuthContext {
            user: UserRecord {
                id: user_id,
                email: "ports@example.com".to_owned(),
                username: "ports".to_owned(),
                hashed_password: "hash".to_owned(),
                login_type: AuthMethod::Password,
                role: Role::Member,
                status: UserStatus::Active,
                created_at: now,
                hashed_otp: None,
                otp_expires_at: None,
            },
            token: crate::authn::store::TokenRecord {
                id: "ports-test-token".to_owned(),
                user_id,
                kind: TokenKind::Session,
                hashed_secret: "secret".to_owned(),
                scopes: Vec::new(),
                name: "ports test".to_owned(),
                created_at: now,
                lifetime_secs: 3600,
                last_used_at: None,
                last_used_ip: None,
                expires_at: now + chrono::Duration::hours(1),
                absolute_expires_at: None,
                auth_method: AuthMethod::Password,
                amr: Amr::PWD,
                revoked_at: None,
                csrf_token: None,
                pending_mfa: false,
            },
            transport: CredentialTransport::Bearer,
        }
    }

    struct ToggleAuthorizer {
        agent_id: Uuid,
        workspace_id: Uuid,
        allowed: AtomicBool,
    }

    #[async_trait::async_trait]
    impl TerminalAuthorizer for ToggleAuthorizer {
        async fn authorize_connect(
            &self,
            _user: &UserRecord,
            _token_scope: Option<crate::authorization::model::Scope>,
            agent_id: Uuid,
        ) -> Result<TerminalGrant, ApiError> {
            if agent_id != self.agent_id {
                return Err(ApiError::from(libredev_common::Error::not_found()));
            }
            if !self.allowed.load(Ordering::SeqCst) {
                return Err(ApiError::from(libredev_common::Error::forbidden(
                    "workspace connect revoked",
                )));
            }
            Ok(TerminalGrant {
                workspace_id: self.workspace_id,
            })
        }
    }

    #[test]
    fn cursor_distinguishes_no_data_and_snapshot_timestamp() {
        let agent = Uuid::new_v4();
        let now = Utc::now();
        let empty = no_data(agent, now);
        assert_eq!(listening_ports_cursor(&empty), "none");

        let response = snapshot(agent, Uuid::new_v4(), vec![8080], now, now);
        assert_eq!(
            listening_ports_cursor(&response),
            now.to_rfc3339_opts(SecondsFormat::Nanos, true)
        );
    }

    #[tokio::test]
    async fn pump_emits_no_data_then_full_snapshot_and_stale_projection() {
        let agent = Uuid::new_v4();
        let workspace = Uuid::new_v4();
        let now = Utc::now();
        let projection = FakeProjection::new(no_data(agent, now));
        let state = AppState::new(libredev_config::Deployment::default());
        let close = state.realtime.registry().close_signal();
        let notifications = LISTENING_PORT_WATCH.subscribe();
        let sse::SseStream { writer, mut rx } = SseStream::new(8);
        let task = tokio::spawn(watch_pump(
            agent,
            workspace,
            projection.clone(),
            writer,
            notifications,
            close,
            Duration::from_millis(50),
            None,
        ));

        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("initial no-data event")
            .expect("stream open");
        let first = debug_event(first);
        assert!(first.contains(LISTENING_PORTS_WATCH_EVENT));
        assert!(first.contains("collected_at") && first.contains("null"));
        assert!(first.contains("stale") && first.contains("false"));

        projection.set(snapshot(
            agent,
            workspace,
            vec![8080],
            Utc::now(),
            Utc::now(),
        ));
        notify(agent);
        let second = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("report event")
            .expect("stream open");
        let second = debug_event(second);
        assert!(second.contains("8080"));
        assert!(second.contains("stale") && second.contains("false"));

        // Use an explicitly old timestamp rather than waiting for the 45 s
        // production staleness window in a unit test.
        projection.set(snapshot(
            agent,
            workspace,
            vec![8080],
            Utc::now() - chrono::Duration::seconds(46),
            Utc::now(),
        ));
        // No local wake: the bounded backup pass must discover the shared
        // snapshot change, as it would for a report written by another replica.
        let third = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("stale event")
            .expect("stream open");
        let third = debug_event(third);
        assert!(third.contains("stale") && third.contains("true"));
        assert!(third.contains("8080"));

        task.abort();
    }

    #[tokio::test]
    async fn a_new_connection_replays_the_latest_full_snapshot() {
        let agent = Uuid::new_v4();
        let workspace = Uuid::new_v4();
        let now = Utc::now();
        let projection = FakeProjection::new(snapshot(agent, workspace, vec![8080], now, now));
        let state = AppState::new(libredev_config::Deployment::default());

        // Two independent pumps model an initial connection and a reconnect.
        // There is no history in the store to skip or reconstruct.
        for _ in 0..2 {
            let close = state.realtime.registry().close_signal();
            let notifications = LISTENING_PORT_WATCH.subscribe();
            let sse::SseStream { writer, mut rx } = SseStream::new(8);
            let task = tokio::spawn(watch_pump(
                agent,
                workspace,
                projection.clone(),
                writer,
                notifications,
                close,
                Duration::from_secs(60),
                None,
            ));
            let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("replay event")
                .expect("stream open");
            let rendered = debug_event(event);
            assert!(rendered.contains("8080"));
            assert!(rendered.contains("listening-ports"));
            task.abort();
        }
    }

    #[tokio::test]
    async fn revoked_workspace_authorization_resyncs_without_another_snapshot() {
        let agent = Uuid::new_v4();
        let workspace = Uuid::new_v4();
        let now = Utc::now();
        let projection = FakeProjection::new(no_data(agent, now));
        let authorizer = Arc::new(ToggleAuthorizer {
            agent_id: agent,
            workspace_id: workspace,
            allowed: AtomicBool::new(true),
        });
        let terminal = TerminalService::new(Arc::new(UnavailablePtyDial), authorizer.clone());
        let state =
            AppState::new(libredev_config::Deployment::default()).with_terminal(Arc::new(terminal));
        let close = state.realtime.registry().close_signal();
        let notifications = LISTENING_PORT_WATCH.subscribe();
        let sse::SseStream { writer, mut rx } = SseStream::new(8);
        let task = tokio::spawn(watch_pump(
            agent,
            workspace,
            projection,
            writer,
            notifications,
            close,
            Duration::from_secs(60),
            Some((state, test_auth_context(Uuid::new_v4()))),
        ));
        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("initial authorized snapshot")
            .expect("stream open");
        assert!(debug_event(first).contains("collected_at"));

        // Simulate an org/workspace membership change after the stream opened.
        authorizer.allowed.store(false, Ordering::SeqCst);
        notify(agent);
        let resync = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("revocation resync")
            .expect("stream open");
        let rendered = debug_event(resync);
        assert!(rendered.contains("resync"), "{rendered}");
        assert!(rendered.contains("workspace-changed"), "{rendered}");
        task.abort();
    }

    #[tokio::test]
    async fn a_foreign_agent_wake_does_not_emit_its_snapshot() {
        let agent = Uuid::new_v4();
        let foreign = Uuid::new_v4();
        let workspace = Uuid::new_v4();
        let now = Utc::now();
        let projection = FakeProjection::new(no_data(agent, now));
        let state = AppState::new(libredev_config::Deployment::default());
        let close = state.realtime.registry().close_signal();
        let notifications = LISTENING_PORT_WATCH.subscribe();
        let sse::SseStream { writer, mut rx } = SseStream::new(8);
        let task = tokio::spawn(watch_pump(
            agent,
            workspace,
            projection,
            writer,
            notifications,
            close,
            Duration::from_secs(60),
            None,
        ));
        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("initial event")
            .expect("stream open");
        let first = debug_event(first);
        assert!(first.contains("collected_at") && first.contains("null"));
        notify(foreign);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), rx.recv())
                .await
                .is_err(),
            "another agent's report must not leak into this stream"
        );
        task.abort();
    }
}

//! User-facing agent startup/shutdown log reads (`GET /agents/{agent_id}/startup-logs`).
//!
//! The agent API ships script output (startup scripts, the init stage, and
//! shutdown logs) into `workspace_agent_logs` via `agents::logs::append_logs`;
//! this module is the human half of that pipeline. Reads ride the same
//! workspace gate as the devcontainer agent surface
//! (`devcontainers::store::agent_facts` plus a `workspace/read` RBAC check),
//! so a caller without a workspace grant gets the same 403 as its neighbors,
//! never an enumeration oracle.
//!
//! Contract (migration 0047 onward):
//! - `AgentLog.source_id` is the row's own ingested source; `nil` means the
//!   row predates attribution or arrived through an unregistered source.
//! - The table is LOGGED: committed rows survive crash/restart, so the
//!   `after` cursor never skips a line it has not delivered. The per-source
//!   sequence high-water is still per-process, which is why an agent-side
//!   journal replay after a restart can store duplicate lines; the id
//!   cursor never duplicates them on delivery, and duplicates in storage
//!   are the at-least-once contract the log ack already documents.
//! - `follow=true` switches the route to SSE: one event per row, the event
//!   `id` is the row id, and `Last-Event-ID` (or `after`) resumes exactly
//!   after that row. Delivery is wake-driven (`Topic::agent_logs`) with a
//!   bounded backup poll for cross-replica writes and lost wakes;
//!   authorization is re-checked on every pass, and a revoked grant or a
//!   removed agent ends the stream with a terminal `resync`.
//!
//! Script output may echo deployment secrets (a startup script that prints
//! its environment is the classic leak), so every line passes through
//! [`scrub_secret_assignments`] before it leaves the process — a
//! defense-in-depth net for the assignments the agent did not redact.

use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::response::Response;
use axum::routing::get;
use libredev_types::agents::AgentLog;
use libredev_types::jobs::LogLevel;
use sqlx::PgPool;
use sqlx::Row as _;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::authn::AuthContext;
use crate::authorization::{Action, Authorizer, Resource, resources};
use crate::realtime::{
    CloseSignal, StreamKind,
    sse::{self, SseStream, SseWriter},
    ws,
};
use crate::{ApiError, ApiResult, AppState};

/// Default page size for one startup-log read.
const DEFAULT_LIMIT: i64 = 500;
/// Hard cap so one request cannot drain the log table into a response body.
const MAX_LIMIT: i64 = 5_000;
/// Rows fetched per follow-pass; a backlog longer than this drains across
/// consecutive passes without waiting for a wake.
const FOLLOW_PAGE: i64 = 500;
/// Fixed replacement for redacted assignment values; it never appears in
/// the redaction of anything else, so tests can assert on it.
const REDACTED_MARKER: &str = "***";

/// Query surface mirrors the build-log convention: `after` is a log id
/// cursor, `Last-Event-ID` resumes where an SSE-style poller left off, and
/// `follow=true` upgrades the response to an SSE stream.
#[derive(Debug, serde::Deserialize)]
pub struct StartupLogQuery {
    after: Option<i64>,
    limit: Option<i64>,
    follow: Option<bool>,
}

impl StartupLogQuery {
    fn cursor(&self, headers: &HeaderMap) -> ApiResult<i64> {
        let raw = match self.after {
            Some(after) => Some(after.to_string()),
            None => headers
                .get("last-event-id")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
        };
        let after = match raw.as_deref().map(str::trim) {
            None | Some("") => 0,
            Some(value) => value.parse::<i64>().map_err(|_| invalid_cursor())?,
        };
        if after < 0 {
            return Err(invalid_cursor());
        }
        Ok(after)
    }

    fn limit(&self) -> i64 {
        self.limit
            .filter(|limit| *limit > 0)
            .unwrap_or(DEFAULT_LIMIT)
            .min(MAX_LIMIT)
    }

    /// The opt-in contract: this route's JSON page is the committed client
    /// shape, so `follow` defaults to false (unlike `/builds/{id}/logs`,
    /// which was SSE-first).
    fn follows(&self) -> bool {
        self.follow.unwrap_or(false)
    }
}

fn invalid_cursor() -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid log cursor.")
            .with_validation("after", "expected a non-negative integer"),
    )
}

/// The startup-log routes (paths relative to `/api/v1`).
#[must_use]
pub fn startup_log_routes() -> Router<AppState> {
    Router::new().route("/agents/{agent_id}/startup-logs", get(startup_logs))
}

/// `GET /agents/{agent_id}/startup-logs`: everything the agent shipped for
/// its startup/shutdown lifecycle, oldest first, after an optional id
/// cursor — as a JSON page, or as an SSE follow stream (`?follow=true`).
async fn startup_logs(
    State(state): State<AppState>,
    authz: Authorizer,
    auth: AuthContext,
    Path(agent_id): Path<Uuid>,
    Query(query): Query<StartupLogQuery>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    auth.require_scope("read")?;
    let pool = state.db.clone().ok_or_else(|| {
        ApiError::from(libredev_common::Error::unavailable(
            "Agent logs require a database connection.",
        ))
    })?;
    // Same parent-agent gate as the devcontainer reads: unknown or deleted
    // agents are 404; reads need a workspace-read grant (the deployment's
    // default org-member role provides it to owners and members alike).
    let facts = crate::devcontainers::store::agent_facts(&pool, agent_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::from(libredev_common::Error::not_found()))?;
    let resource = Resource::new(resources::WORKSPACE)
        .with_id(facts.workspace_id)
        .with_owner(facts.owner_id)
        .in_org(facts.organization_id);
    authz.require(Action::Read, &resource)?;
    let after = query.cursor(&headers)?;
    if !query.follows() {
        return Ok(
            Json(read_startup_logs(&pool, agent_id, after, query.limit()).await?).into_response(),
        );
    }

    // Follow: admission first (drain + capacity), subscribe before the
    // first fetch so a batch landing during setup causes a re-read.
    if state.drain.is_draining() {
        return Ok(ws::draining_response());
    }
    let Ok(permit) = state
        .realtime
        .registry()
        .register(StreamKind::Sse, auth.user.id)
    else {
        return Ok(ws::capacity_response("startup-logs SSE stream"));
    };
    let close = state.realtime.registry().close_signal();
    let options = state.realtime.options().clone();
    let (wake_tx, wake_rx) = mpsc::channel::<()>(1);
    let subscription = state
        .realtime
        .pubsub()
        .subscribe(
            &crate::realtime::topic::Topic::agent_logs(agent_id),
            crate::realtime::pubsub::handler(move |_event| {
                let wake_tx = wake_tx.clone();
                async move {
                    wake_tx.try_send(()).ok();
                }
            }),
        )
        .await
        .map_err(ApiError::from)?;
    let sse::SseStream { writer, rx } = SseStream::new(options.sse_writer_capacity);
    tokio::spawn(async move {
        // The permit lives exactly as long as the pump task (the stream).
        let _permit = permit;
        follow_pump(
            pool,
            agent_id,
            after,
            writer,
            subscription,
            wake_rx,
            close,
            options.backup_poll_interval.min(Duration::from_secs(10)),
            authz,
            resource,
        )
        .await;
    });
    Ok(sse::response_from(rx, options.heartbeat_interval))
}

/// Stream rows after `after` until the client or server goes away. Each
/// pass re-checks the workspace facts and the request-scoped grant, so a
/// workspace move, agent removal, or revocation of the request's grants
/// ends the stream with a terminal resync instead of leaking rows.
#[allow(clippy::too_many_arguments)]
async fn follow_pump(
    pool: PgPool,
    agent_id: Uuid,
    mut cursor: i64,
    mut writer: SseWriter,
    // Held for the pump's lifetime: dropping it unsubscribes.
    _subscription: crate::realtime::pubsub::Subscription,
    mut wake_rx: mpsc::Receiver<()>,
    mut close: CloseSignal,
    backup_poll: Duration,
    authz: Authorizer,
    resource: Resource,
) {
    let mut backup = tokio::time::interval(backup_poll.max(Duration::from_millis(50)));
    backup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut wake_open = true;
    loop {
        // A stream is not a permanent grant.
        let facts = match crate::devcontainers::store::agent_facts(&pool, agent_id).await {
            Ok(Some(facts)) => facts,
            Ok(None) => {
                writer
                    .resync_and_close(sse::resync_reason::WORKSPACE_CHANGED)
                    .await;
                return;
            }
            Err(error) => {
                tracing::warn!(?error, "startup-log follow fact lookup failed");
                writer.resync_and_close(sse::resync_reason::BACKEND).await;
                return;
            }
        };
        let current = Resource::new(resources::WORKSPACE)
            .with_id(facts.workspace_id)
            .with_owner(facts.owner_id)
            .in_org(facts.organization_id);
        if current.id != resource.id || !authz.decision(Action::Read, &current).is_allow() {
            writer
                .resync_and_close(sse::resync_reason::WORKSPACE_CHANGED)
                .await;
            return;
        }

        // Drain the backlog page by page before parking on wakes.
        loop {
            let rows = match read_startup_logs(&pool, agent_id, cursor, FOLLOW_PAGE).await {
                Ok(rows) => rows,
                Err(error) => {
                    tracing::warn!(?error, "startup-log follow read failed");
                    writer.resync_and_close(sse::resync_reason::BACKEND).await;
                    return;
                }
            };
            let complete_page = i64::try_from(rows.len()).unwrap_or(i64::MAX) == FOLLOW_PAGE;
            for row in rows {
                cursor = row.id;
                let event = match sse::framed_event(row.id.to_string(), &row) {
                    Ok(event) => event,
                    Err(error) => {
                        tracing::warn!(?error, "startup-log follow payload did not serialize");
                        writer.resync_and_close(sse::resync_reason::BACKEND).await;
                        return;
                    }
                };
                if !writer.send(event).await {
                    return;
                }
            }
            if !complete_page {
                break;
            }
        }

        tokio::select! {
            () = close.wait_closing() => {
                writer.resync_and_close(sse::resync_reason::DRAIN).await;
                return;
            }
            woken = wake_rx.recv(), if wake_open => {
                if woken.is_none() {
                    // Hub gone: park this leg, the backup poll keeps the
                    // stream honest until the pump ends.
                    wake_open = false;
                }
            }
            _ = backup.tick() => {}
        }
    }
}

/// Load one page of startup-log rows (kept extractor-free so the route,
/// the follow pump, and future internal consumers share the exact same
/// decode/redaction path). `AgentLog.source_id` is the row's own ingested
/// source (migration 0047); `nil` marks the honest "unknown" — rows that
/// predate attribution.
async fn read_startup_logs(
    pool: &PgPool,
    agent_id: Uuid,
    after: i64,
    limit: i64,
) -> ApiResult<Vec<AgentLog>> {
    let rows = sqlx::query(
        "SELECT id, created_at, level::text AS level, output, log_source_id \
         FROM workspace_agent_logs \
         WHERE agent_id = $1 AND id > $2 ORDER BY id LIMIT $3",
    )
    .bind(agent_id)
    .bind(after)
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(|error| db_error("fetch agent startup logs", error))?;

    rows.iter()
        .map(|row| {
            let level: String = row
                .try_get("level")
                .map_err(|error| db_error("decode agent log level", error))?;
            let output: String = row
                .try_get("output")
                .map_err(|error| db_error("decode agent log output", error))?;
            let log_source_id: Option<Uuid> = row
                .try_get("log_source_id")
                .map_err(|error| db_error("decode agent log source", error))?;
            Ok(AgentLog {
                id: row
                    .try_get("id")
                    .map_err(|error| db_error("decode agent log id", error))?,
                created_at: row
                    .try_get("created_at")
                    .map_err(|error| db_error("decode agent log time", error))?,
                level: parse_level(&level),
                output: scrub_secret_assignments(&output),
                source_id: log_source_id.unwrap_or_else(Uuid::nil),
            })
        })
        .collect()
}

fn parse_level(raw: &str) -> LogLevel {
    match raw {
        "trace" => LogLevel::Trace,
        "debug" => LogLevel::Debug,
        "warn" => LogLevel::Warn,
        "error" => LogLevel::Error,
        _ => LogLevel::Info,
    }
}

fn db_error(context: &'static str, error: sqlx::Error) -> ApiError {
    ApiError::from(libredev_common::Error::from_source(
        context,
        Box::new(error),
    ))
}

/// Name substrings whose `NAME=value` assignment must never leave the
/// server in plaintext. Matched case-insensitively as a substring — a
/// coarse, deliberately over-broad net (e.g. `bypass=1` gets masked too),
/// because a startup script echoing its environment is the classic secret
/// leak and over-redaction only costs readability.
const SECRET_NAME_MARKERS: &[&str] = &[
    "secret",
    "token",
    "password",
    "passwd",
    "pass",
    "key",
    "credential",
    "authorization",
    "auth",
    "private",
    "session",
];

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

/// True when `name` (an already-extracted assignment name) looks secret.
fn name_is_secret(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SECRET_NAME_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Redaction net for agent script output: any `NAME=<value>` assignment or
/// `NAME: value` / `"NAME": "value"` echo whose name looks secret has its
/// value replaced with a fixed marker. Blank values stay blank. This is
/// best-effort by design: it masks assignment-shaped secrets only, so the
/// log stays useful for everything else.
#[must_use]
pub fn scrub_secret_assignments(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut masks: Vec<(usize, usize)> = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte != b'=' && byte != b':' {
            index += 1;
            continue;
        }
        let separator = byte;
        // Walk back over an optional closing quote (JSON-style keys), then
        // over the name run itself.
        let mut name_end = index;
        if name_end > 0 && (bytes[name_end - 1] == b'"' || bytes[name_end - 1] == b'\'') {
            name_end -= 1;
        }
        let mut name_start = name_end;
        while name_start > 0 && is_name_byte(bytes[name_start - 1]) {
            name_start -= 1;
        }
        let name = &line[name_start..name_end];
        let anchored = name_start == 0
            || matches!(
                bytes[name_start - 1],
                b' ' | b'\t' | b'"' | b'\'' | b'$' | b'{' | b'(' | b',' | b';'
            );
        if name.is_empty() || !anchored || !name.contains(char::is_alphabetic) {
            index += 1;
            continue;
        }
        // Value span: after `=`, a run of non-whitespace (honoring one
        // optional quote pair); after `:`, the trimmed remainder stopping
        // at quotes/commas/braces so JSON-ish echoes mask just the value.
        let mut value_start = index + 1;
        if separator == b':' {
            while value_start < bytes.len()
                && (bytes[value_start] == b' ' || bytes[value_start] == b'\t')
            {
                value_start += 1;
            }
        }
        let quote = b"\"'".contains(&bytes.get(value_start).copied().unwrap_or(b'\0'));
        if quote {
            value_start += 1;
        }
        let mut value_end = value_start;
        while value_end < bytes.len() {
            let byte = bytes[value_end];
            let stop = if quote {
                byte == b'"' || byte == b'\''
            } else if separator == b'=' {
                byte.is_ascii_whitespace()
            } else {
                byte.is_ascii_whitespace() || matches!(byte, b',' | b'}' | b']' | b'"' | b'\'')
            };
            if stop {
                break;
            }
            value_end += 1;
        }
        if name_is_secret(name) && value_end > value_start {
            masks.push((value_start, value_end));
        }
        index = value_end.max(index + 1);
    }
    let mut scrubbed = line.to_owned();
    for (start, end) in masks.into_iter().rev() {
        scrubbed.replace_range(start..end, REDACTED_MARKER);
    }
    scrubbed
}

#[cfg(test)]
mod tests {
    use super::scrub_secret_assignments as scrub;

    #[test]
    fn shell_assignments_with_secret_names_are_masked() {
        assert_eq!(
            scrub("export GH_TOKEN=ghp_supersecret"),
            "export GH_TOKEN=***"
        );
        assert_eq!(scrub("API_KEY=abc123"), "API_KEY=***");
        assert_eq!(scrub("db_password: hunter2"), "db_password: ***");
        assert_eq!(
            scrub("export TOKEN=\"quoted secret value\""),
            "export TOKEN=\"***\""
        );
    }

    #[test]
    fn json_style_echoes_mask_only_the_value() {
        assert_eq!(
            scrub("{\"password\": \"hunter2\", \"region\": \"us-east\"}"),
            "{\"password\": \"***\", \"region\": \"us-east\"}"
        );
    }

    #[test]
    fn ordinary_output_passes_through() {
        assert_eq!(
            scrub("Installing packages (3/10)"),
            "Installing packages (3/10)"
        );
        assert_eq!(scrub("mode=read only=true"), "mode=read only=true");
        assert_eq!(scrub("100% = 1.0 done"), "100% = 1.0 done");
        // A blank assignment has no value to leak.
        assert_eq!(scrub("TOKEN="), "TOKEN=");
        // URLs keep their shape: the scheme colon has no secret name.
        assert_eq!(scrub("GET https://api.test/v1"), "GET https://api.test/v1");
    }

    #[test]
    fn multiple_assignments_in_one_line_are_all_masked() {
        assert_eq!(
            scrub("login --user=ada --password=pw --token=tk --region=eu"),
            "login --user=ada --password=*** --token=*** --region=eu"
        );
    }
}

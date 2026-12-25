//! The setup -> run -> metrics/report engine and the eight scenario
//! bodies from spec 21 section 3.
//!
//! Invariants enforced here:
//!
//! - Every created resource is registered for cleanup the instant it
//!   exists; teardown runs unconditionally after the scenario body, on
//!   every path including aborts and time-budget overruns.
//! - A check that cannot obtain a measurement is `BLOCKED`, and an
//!   unsupported product dependency is `NOT RUN - unsupported product
//!   dependency (C14)`. Neither can contribute to a green run.
//! - Telemetry is read from the deployment's Prometheus endpoint via the
//!   configured [`MetricNames`]; an unexposed metric blocks its checks
//!   instead of defaulting to zero.

use crate::config::{
    Config, ConnectStormParams, LogStreamParams, MetadataBatchParams, MetricNames,
    NotifyBurstParams, ReconnectChurnParams, ReplicaFailureParams, RollupUnderLoadParams,
    ScenarioParams, StreamFanoutParams,
};
use crate::driver::{
    metadata_event_value, AgentHandle, ChaosCommand, ConnectionHandle, DriverError, LoadDriver,
    StreamHandle, StreamKind, WorkspaceHandle, AGENT_CLEANUP_TIMEOUT, AGENT_REQUEST_TIMEOUT,
    MAX_AGENT_WAIT, MAX_SCENARIO_PARTICIPANTS, MAX_SYNTHETIC_MESSAGES, MAX_SYNTHETIC_WATCHERS,
    SYNTHETIC_METADATA_KEY,
};
use crate::metrics::{MetricSet, p99};
use crate::report::{
    CheckResult, Comparator, EnvironmentMetadata, RunReport, ScenarioOutcome, ThresholdCheck,
    blocked_check, direct_check, evaluate,
};
use crate::scenario::{
    LogFrame, cursor_continuity, payload_continuity, resume_is_clean, time_budget,
    victim_selection, watcher_assignment,
};
use crate::setup::{CleanupQueue, CleanupReport, ResourceKind, ResourceRef, RunIdentity};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const MAX_METADATA_KEYS_PER_AGENT: u32 = 100;
const MAX_METADATA_WRITES_PER_AGENT: u32 = 2_000;
const MAX_METADATA_SAMPLES_PER_AGENT: usize = 64;
const MAX_SCENARIO_ERRORS: usize = 16;
const SYNTHETIC_WATCH_DEADLINE: Duration = Duration::from_secs(90);
const SYNTHETIC_WATCH_JOIN_GRACE: Duration = Duration::from_secs(5);

fn record_scenario_error(errors: &Mutex<Vec<String>>, error: String) {
    let mut errors = errors
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if errors.len() < MAX_SCENARIO_ERRORS {
        errors.push(error);
    }
}

/// Everything a scenario body may touch.
#[derive(Clone)]
pub struct RunContext {
    pub driver: Arc<dyn LoadDriver>,
    pub identity: RunIdentity,
    pub cleanup: Arc<CleanupQueue>,
    pub metric_names: MetricNames,
}

/// Best-effort asynchronous session release during panic unwinding. Normal
/// runs disarm this guard only after their explicit, reported release finishes.
struct AgentSessionReleaseGuard {
    driver: Option<Arc<dyn LoadDriver>>,
}

impl AgentSessionReleaseGuard {
    fn new(driver: Arc<dyn LoadDriver>) -> Self {
        Self {
            driver: Some(driver),
        }
    }

    fn disarm(&mut self) {
        self.driver = None;
    }
}

impl Drop for AgentSessionReleaseGuard {
    fn drop(&mut self) {
        let Some(driver) = self.driver.take() else {
            return;
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                drop(handle.spawn(async move {
                    let _ = tokio::time::timeout(
                        AGENT_CLEANUP_TIMEOUT + AGENT_REQUEST_TIMEOUT,
                        driver.release_agent_sessions(),
                    )
                    .await;
                }));
            }));
        }
    }
}

/// What a scenario body produces before cleanup and finalization.
pub struct ScenarioDraft {
    pub checks: Vec<CheckResult>,
    pub metrics: MetricSet,
    pub error: Option<String>,
}

impl ScenarioDraft {
    fn new(checks: Vec<CheckResult>) -> Self {
        Self {
            checks,
            metrics: MetricSet::new(),
            error: None,
        }
    }

    fn aborted(error: String) -> Self {
        Self {
            checks: Vec::new(),
            metrics: MetricSet::new(),
            error: Some(error),
        }
    }
}

// ---------------------------------------------------------------------------
// Shared fan-out helpers
// ---------------------------------------------------------------------------

/// Create `count` uniquely named workspaces with bounded parallelism,
/// registering each for cleanup immediately after creation succeeds.
async fn create_workspaces(
    ctx: &RunContext,
    count: u32,
    parallelism: u32,
) -> (Vec<WorkspaceHandle>, Vec<f64>, u32) {
    // The original requested count remains in each scenario's threshold, so
    // clamping can never turn an over-cap request into a green run.
    let count = count.min(MAX_SCENARIO_PARTICIPANTS);
    let semaphore = Arc::new(Semaphore::new(parallelism.max(1) as usize));
    let mut set = JoinSet::new();
    for index in 0..count {
        let Ok(permit) = Arc::clone(&semaphore).acquire_owned().await else {
            break; // semaphore closed; harness bug, stop launching
        };
        let driver = Arc::clone(&ctx.driver);
        let cleanup = Arc::clone(&ctx.cleanup);
        let name = ctx.identity.resource_name("ws", index);
        set.spawn(async move {
            let started = tokio::time::Instant::now();
            let outcome = driver.create_workspace(&name).await;
            drop(permit);
            match outcome {
                Ok(handle) => {
                    cleanup.register(ResourceRef {
                        kind: ResourceKind::Workspace,
                        label: handle.name.clone(),
                        id: Some(handle.id.clone()),
                    });
                    Ok((handle, started.elapsed().as_secs_f64()))
                }
                Err(err) => Err(err.to_string()),
            }
        });
    }
    let mut handles = Vec::new();
    let mut latencies = Vec::new();
    let mut failures = 0u32;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok((handle, secs))) => {
                handles.push(handle);
                latencies.push(secs);
            }
            Ok(Err(_)) | Err(_) => failures += 1,
        }
    }
    (handles, latencies, failures)
}

/// Wait for one agent per workspace (the standard single-agent template
/// shape) under unbounded fan-out; the server-side wait is a poll loop.
async fn wait_for_agents(
    ctx: &RunContext,
    workspaces: &[WorkspaceHandle],
    timeout: Duration,
) -> (Vec<AgentHandle>, Vec<f64>, u32) {
    let mut set = JoinSet::new();
    for handle in workspaces {
        let driver = Arc::clone(&ctx.driver);
        let id = handle.id.clone();
        set.spawn(async move { driver.wait_agents(&id, 1, timeout).await });
    }
    let mut agents = Vec::new();
    let mut latencies = Vec::new();
    let mut failures = 0u32;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok((mut found, secs))) if !found.is_empty() => {
                // Unwrap: non-empty per the guard.
                if let Some(agent) = found.pop() {
                    agents.push(agent);
                    latencies.push(secs);
                }
            }
            _ => failures += 1,
        }
    }
    (agents, latencies, failures)
}

/// Read a Prometheus gauge a few times; the first sample failing blocks
/// the dependent check (no silent zero defaults).
async fn sample_gauge(
    ctx: &RunContext,
    name: &str,
    samples: u32,
    gap: Duration,
) -> Result<Vec<f64>, String> {
    let mut values = Vec::new();
    for attempt in 0..samples.max(1) {
        match ctx.driver.metric(name).await {
            Ok(metric) => values.extend(metric.values),
            Err(err) => {
                if values.is_empty() {
                    return Err(err.to_string());
                }
                break;
            }
        }
        if attempt + 1 < samples {
            tokio::time::sleep(gap).await;
        }
    }
    if values.is_empty() {
        return Err(format!("metric `{name}` produced no values"));
    }
    Ok(values)
}

async fn counter(ctx: &RunContext, name: &str) -> Result<f64, String> {
    ctx.driver
        .metric(name)
        .await
        .map(|metric| metric.total)
        .map_err(|err| err.to_string())
}

fn created_check(count: u32) -> ThresholdCheck {
    ThresholdCheck::measured(
        "resources_created",
        Comparator::Gte,
        f64::from(count),
        "workspaces",
    )
}

// ---------------------------------------------------------------------------
// Stream followers (shared by log_stream, stream_fanout, replica_failure)
// ---------------------------------------------------------------------------

/// Outcome of one followed stream: delivered rows for cursor- and
/// payload-continuity, resync (Dropped) counting, reconnect timing,
/// delivery latency.
struct FollowerResult {
    kind: StreamKind,
    /// Set only after the driver returned a handle, which by the
    /// [`crate::driver::LoadDriver::open_stream`] contract means the
    /// server's response head already arrived and validated (2xx,
    /// `text/event-stream`). A rejected request is never "connected".
    opened: bool,
    resume_failed: bool,
    frames: Vec<LogFrame>,
    /// Every non-resync event received, including event cursors that are not
    /// numeric log-row ids and therefore do not belong in `frames`.
    events_delivered: u64,
    /// Reopens whose first row did not land strictly after the resume
    /// cursor the follower sent.
    resume_violations: u64,
    resyncs: u64,
    reconnect_secs: Vec<f64>,
    latencies: Vec<f64>,
}

async fn run_follower(
    driver: Arc<dyn LoadDriver>,
    kind: StreamKind,
    resource_id: String,
    deadline: tokio::time::Instant,
    kill_time: Arc<Mutex<Option<tokio::time::Instant>>>,
) -> FollowerResult {
    let mut out = FollowerResult {
        kind,
        opened: false,
        resume_failed: false,
        frames: Vec::new(),
        events_delivered: 0,
        resume_violations: 0,
        resyncs: 0,
        reconnect_secs: Vec::new(),
        latencies: Vec::new(),
    };
    // `Ok` here means the response head was awaited and validated; only
    // now may this follower count as connected.
    let mut stream: StreamHandle = match driver.open_stream(kind, &resource_id, None).await {
        Ok(stream) => stream,
        Err(_) => return out,
    };
    out.opened = true;
    let mut last_id: Option<String> = None;
    let mut resume_cursor: Option<u64> = None;
    let mut drops = 0u32;
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(50), stream.rx.recv()).await {
            Ok(Some(Ok(event))) => {
                if event.event.as_deref() == Some("resync") {
                    out.resyncs += 1;
                } else {
                    out.events_delivered += 1;
                }
                if let Some(row_id) = event.id.as_deref().and_then(|id| id.parse::<u64>().ok()) {
                    if let Some(cursor) = resume_cursor.take()
                        && !resume_is_clean(cursor, Some(row_id))
                    {
                        out.resume_violations += 1;
                    }
                    out.frames.push(LogFrame {
                        row_id,
                        seq: event.seq,
                        payload_len: event.payload.len(),
                    });
                    last_id.clone_from(&event.id);
                }
                if let Some(emitted) = event.emitted_at {
                    let now = chrono::Utc::now().timestamp_millis() as f64 / 1000.0;
                    out.latencies.push((now - emitted).max(0.0));
                }
            }
            Ok(Some(Err(_)) | None) => {
                drops += 1;
                if drops > 16 {
                    out.resume_failed = true;
                    break;
                }
                stream = if let Ok(stream) = driver
                    .open_stream(kind, &resource_id, last_id.as_deref())
                    .await
                {
                    stream
                } else {
                    out.resume_failed = true;
                    break;
                };
                // The next row delivered must land strictly after the
                // cursor this reopen sent (row-id resume, not bytes).
                resume_cursor = last_id.as_deref().and_then(|id| id.parse::<u64>().ok());
                let killed = *kill_time
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(killed) = killed {
                    out.reconnect_secs.push(
                        tokio::time::Instant::now()
                            .saturating_duration_since(killed)
                            .as_secs_f64(),
                    );
                }
            }
            Err(_tick) => {}
        }
    }
    out
}

fn spawn_followers(
    ctx: &RunContext,
    targets: Vec<(StreamKind, String)>,
    deadline: tokio::time::Instant,
    kill_time: &Arc<Mutex<Option<tokio::time::Instant>>>,
) -> JoinSet<FollowerResult> {
    let mut set = JoinSet::new();
    for (kind, target) in targets
        .into_iter()
        .take(MAX_SCENARIO_PARTICIPANTS as usize)
    {
        let driver = Arc::clone(&ctx.driver);
        let kill_time = Arc::clone(kill_time);
        set.spawn(run_follower(driver, kind, target, deadline, kill_time));
    }
    set
}

/// Join followers until every task finishes or the grace window expires;
/// stragglers are aborted with the set (a wedged follower can never hang
/// the gate, and its absence shows up as missing frames -> gap/overlap).
async fn collect_followers(
    mut set: JoinSet<FollowerResult>,
    grace: Duration,
) -> Vec<FollowerResult> {
    let mut results = Vec::new();
    let collect_deadline = tokio::time::Instant::now() + grace;
    while let Some(remaining) = collect_deadline.checked_duration_since(tokio::time::Instant::now())
    {
        if set.is_empty() {
            break;
        }
        match tokio::time::timeout(remaining, set.join_next()).await {
            Ok(Some(Ok(result))) => results.push(result),
            Ok(Some(Err(_))) => {}
            Ok(None) | Err(_) => break,
        }
    }
    results
}

fn no_kill() -> Arc<Mutex<Option<tokio::time::Instant>>> {
    Arc::new(Mutex::new(None))
}

fn mark_kill(kill_time: &Mutex<Option<tokio::time::Instant>>) {
    *kill_time
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(tokio::time::Instant::now());
}

fn clear_kill(kill_time: &Mutex<Option<tokio::time::Instant>>) {
    *kill_time
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

// ---------------------------------------------------------------------------
// Scenario bodies
// ---------------------------------------------------------------------------

/// Spec 21 s.3 #1: 1000 workspaces in parallel, 1000 agents connecting
/// within the window while rollup, purge, and watch run; connection
/// latency, and the pubsub RTT probe are measured (F1: agents connect
/// through the REST/SSE control surface, not yamux).
pub(crate) async fn connect_storm(params: &ConnectStormParams, ctx: &RunContext) -> ScenarioDraft {
    let mut draft = ScenarioDraft::new(Vec::new());
    let (handles, create_latency, create_failures) =
        create_workspaces(ctx, params.workspaces, params.parallelism).await;
    draft
        .metrics
        .record_all("workspace_create_latency_s", &create_latency);
    draft
        .metrics
        .record("workspace_create_failures", f64::from(create_failures));

    let window = Duration::from_secs(params.connect_window_secs);
    let (agents, connect_latency, agent_failures) = wait_for_agents(ctx, &handles, window).await;
    draft
        .metrics
        .record_all("agent_connect_latency_s", &connect_latency);
    draft
        .metrics
        .record("agent_connect_failures", f64::from(agent_failures));

    draft.checks.push(evaluate(
        &created_check(params.workspaces),
        Some(handles.len() as f64),
    ));
    draft.checks.push(evaluate(
        &ThresholdCheck::measured(
            "agent_connections",
            Comparator::Gte,
            f64::from(params.workspaces),
            "agents",
        ),
        Some(agents.len() as f64),
    ));
    draft.checks.push(evaluate(
        &ThresholdCheck::measured(
            "connect_latency_p99",
            Comparator::Lte,
            params.connect_window_secs as f64,
            "s",
        ),
        p99(&connect_latency),
    ));

    // Hold connections while sampling the pubsub self-RTT probe every 5 s
    // (spec 21 s.2.1 item 5).
    let rtt_check = ThresholdCheck::measured(
        "pubsub_rtt_p99",
        Comparator::Lte,
        params.pubsub_rtt_p99_limit_ms,
        "ms",
    );
    let samples = (params.hold_secs / 5 + 1) as u32;
    match sample_gauge(
        ctx,
        &ctx.metric_names.pubsub_rtt_ms,
        samples,
        Duration::from_secs(5),
    )
    .await
    {
        Ok(values) => {
            draft.metrics.record_all("pubsub_rtt_ms", &values);
            draft.checks.push(evaluate(&rtt_check, p99(&values)));
        }
        Err(reason) => draft.checks.push(blocked_check(&rtt_check, &reason)),
    }
    draft
}

/// Spec 21 s.3 #2: kill `churn_percent` of the agents every `interval`,
/// prove disconnect detection within the 2x15 s bound, rehome, and zero
/// ghost connected rows.
pub(crate) async fn reconnect_churn(
    params: &ReconnectChurnParams,
    ctx: &RunContext,
) -> ScenarioDraft {
    let mut draft = ScenarioDraft::new(Vec::new());
    let (handles, _, _) = create_workspaces(ctx, params.agents, params.parallelism).await;
    let (agents, _, _) = wait_for_agents(ctx, &handles, Duration::from_secs(120)).await;
    draft.checks.push(evaluate(
        &created_check(params.agents),
        Some(handles.len() as f64),
    ));

    let detection_check = ThresholdCheck::measured(
        "disconnect_detection_p99",
        Comparator::Lte,
        params.detection_limit_secs,
        "s",
    );
    let ghost_check = ThresholdCheck::measured("ghost_connected_rows", Comparator::Eq, 0.0, "rows");
    let reconnect_check =
        ThresholdCheck::measured("reconnect_failures", Comparator::Eq, 0.0, "agents");
    let Some(control) = ctx.driver.as_agent_control() else {
        let reason = "agent control plane (F1 spec 07 `/api/v1/agent/*`) not wired into the driver";
        draft.checks.push(blocked_check(&detection_check, reason));
        draft.checks.push(blocked_check(&ghost_check, reason));
        draft.checks.push(blocked_check(&reconnect_check, reason));
        return draft;
    };

    let mut live: Vec<(AgentHandle, Option<ConnectionHandle>)> = Vec::new();
    let mut reconnect_failures = 0u32;
    let mut unsupported_reason: Option<String> = None;
    for agent in &agents {
        match control.connect_agent(agent).await {
            Ok(conn) => live.push((agent.clone(), Some(conn))),
            // A deployment whose agents carry no harness-readable agent
            // credential (non-external, instance-identity agents) is a
            // missing dependency: the checks block honestly with the
            // driver's reason instead of failing or measuring nothing.
            Err(crate::driver::DriverError::Unsupported(reason)) => {
                draft.checks.push(blocked_check(&detection_check, &reason));
                draft.checks.push(blocked_check(&ghost_check, &reason));
                draft.checks.push(blocked_check(&reconnect_check, &reason));
                return draft;
            }
            Err(_) => reconnect_failures += 1,
        }
    }

    let mut detection_times = Vec::new();
    let mut ghost_rows: Option<u64> = None;
    let mut ghost_error: Option<String> = None;
    for cycle in 0..params.cycles {
        if cycle > 0 {
            tokio::time::sleep(Duration::from_secs(params.interval_secs)).await;
        }
        let victims = victim_selection(live.len(), params.churn_percent, cycle);
        let mut killed = Vec::new();
        for &index in &victims {
            let conn = live[index].1.take();
            match conn {
                Some(conn) => match control.kill_connection(&conn).await {
                    Ok(()) => killed.push(index),
                    Err(DriverError::Unsupported(reason)) => {
                        unsupported_reason = Some(reason);
                    }
                    Err(_) => reconnect_failures += 1,
                },
                None => reconnect_failures += 1,
            }
        }
        for index in killed {
            let agent = &live[index].0;
            let detection_budget = Duration::from_secs_f64(params.detection_limit_secs + 10.0);
            match control
                .wait_disconnect_detected(agent, detection_budget)
                .await
            {
                Ok(secs) => {
                    draft.metrics.record("disconnect_detection_s", secs);
                    detection_times.push(secs);
                    match control
                        .wait_reconnect_rehome(agent, Duration::from_secs(60))
                        .await
                    {
                        // The reconnect registered a NEW session; the
                        // slot must carry its handle so the next cycle
                        // can kill this agent again without tripping the
                        // stale-generation guard.
                        Ok((rehome, conn)) => {
                            draft.metrics.record("rehome_s", rehome);
                            live[index].1 = Some(conn);
                        }
                        Err(DriverError::Unsupported(reason)) => {
                            unsupported_reason = Some(reason);
                        }
                        Err(_) => reconnect_failures += 1,
                    }
                }
                Err(DriverError::Unsupported(reason)) => {
                    unsupported_reason = Some(reason);
                }
                Err(_) => reconnect_failures += 1,
            }
        }
        match control.ghost_agent_rows().await {
            Ok(rows) => ghost_rows = Some(ghost_rows.unwrap_or(0).max(rows)),
            Err(err) => ghost_error = Some(err.to_string()),
        }
    }

    if let Some(reason) = &unsupported_reason {
        draft.checks.push(blocked_check(&detection_check, reason));
    } else {
        draft
            .checks
            .push(evaluate(&detection_check, p99(&detection_times)));
    }
    if let Some(reason) = ghost_error {
        draft.checks.push(blocked_check(&ghost_check, &reason));
    } else {
        draft
            .checks
            .push(evaluate(&ghost_check, ghost_rows.map(|rows| rows as f64)));
    }
    if let Some(reason) = &unsupported_reason {
        draft.checks.push(blocked_check(&reconnect_check, reason));
    } else {
        draft.checks.push(evaluate(
            &reconnect_check,
            Some(f64::from(reconnect_failures)),
        ));
    }
    draft
}

/// Spec 21 s.3 #4: N log SSE followers with `Last-Event-ID` resume across
/// a rolling restart, split across the two mounted log routes: agent
/// startup logs (`/agents/{agentId}/startup-logs?follow=true`) and build
/// logs (`/builds/{buildId}/logs`, keyed on the build id from the create
/// response — job ids are never a route input).
///
/// Continuity is proven on two independent axes: row-id cursors must
/// resume strictly-after, stay monotonic, and never replay a row; payload
/// completeness comes from the per-source sequence the stream exposes
/// (BLOCKED when no payload carries one). Row ids are database cursors,
/// not byte offsets, so id steps are never read as byte loss. The restart
/// requires the chaos hook.
#[allow(clippy::too_many_lines)] // two continuity axes across two mounted routes
pub(crate) async fn log_stream(params: &LogStreamParams, ctx: &RunContext) -> ScenarioDraft {
    let mut draft = ScenarioDraft::new(Vec::new());
    let (handles, _, _) = create_workspaces(ctx, 1, 1).await;
    let (agents, _, _) = wait_for_agents(ctx, &handles, Duration::from_secs(120)).await;
    let Some(agent) = agents.first() else {
        return ScenarioDraft::aborted(
            "no agent with logs available; cannot exercise the SSE follower path".to_owned(),
        );
    };

    // Map followers onto the mounted routes. Build-log followers carry
    // the build id; without one the build-log half cannot be attempted.
    let build_id = handles.first().and_then(|handle| handle.build_id.clone());
    let (agent_followers, build_followers) = match &build_id {
        Some(_) => {
            let on_agent = params.followers.div_ceil(2).max(1);
            (on_agent, params.followers - on_agent)
        }
        None => (params.followers, 0),
    };
    let mut targets: Vec<(StreamKind, String)> = Vec::new();
    for _ in 0..agent_followers {
        targets.push((StreamKind::AgentLogs, agent.id.clone()));
    }
    if let Some(build_id) = &build_id {
        for _ in 0..build_followers {
            targets.push((StreamKind::BuildLogs, build_id.clone()));
        }
    }

    let kill_time = no_kill();
    let started = tokio::time::Instant::now();
    let deadline = started + Duration::from_secs(params.duration_secs);
    let followers = spawn_followers(ctx, targets, deadline, &kill_time);

    // Trigger the rolling restart once mid-run. The kill timestamp is set
    // before the command so every reconnect is timed against it.
    let mut restart_error: Option<String> = None;
    let until_restart = Duration::from_secs_f64(
        (params.restart_at_secs as f64 - started.elapsed().as_secs_f64()).max(0.0),
    );
    tokio::time::sleep(until_restart).await;
    mark_kill(&kill_time);
    if let Err(err) = ctx.driver.run_chaos(ChaosCommand::RollingRestart).await {
        restart_error = Some(err.to_string());
        clear_kill(&kill_time);
    }

    let results = collect_followers(followers, Duration::from_secs(30)).await;
    let opened = results.iter().filter(|result| result.opened).count();
    let opened_build_followers = results
        .iter()
        .filter(|result| result.opened && result.kind == StreamKind::BuildLogs)
        .count();
    let mut regressions = 0u64;
    let mut duplicates = 0u64;
    let mut resume_violations = 0u64;
    let mut payload_gaps = 0u64;
    let mut payload_evidence = false;
    let mut resyncs = 0u64;
    let mut reconnect_secs = Vec::new();
    let mut resume_failed = 0u32;
    for result in &results {
        let cursor = cursor_continuity(&result.frames);
        regressions += cursor.regressions;
        duplicates += cursor.duplicates;
        draft
            .metrics
            .record("log_follower_rows", cursor.rows as f64);
        draft
            .metrics
            .record("log_follower_payload_bytes", cursor.bytes as f64);
        resume_violations += result.resume_violations;
        // Payload completeness is judged only from the payloads' own
        // per-source sequence; a stream without one yields no evidence.
        if let Some(payload) = payload_continuity(&result.frames) {
            payload_evidence = true;
            payload_gaps += payload.gaps;
            if payload.duplicates > 0 {
                draft
                    .metrics
                    .record("log_payload_seq_duplicates", payload.duplicates as f64);
            }
        }
        resyncs += result.resyncs;
        reconnect_secs.extend(result.reconnect_secs.iter().copied());
        if result.resume_failed {
            resume_failed += 1;
        }
    }
    draft.metrics.record("followers_connected", opened as f64);

    draft.checks.push(evaluate(
        &ThresholdCheck::measured(
            "followers_connected",
            Comparator::Gte,
            f64::from(params.followers),
            "streams",
        ),
        Some(opened as f64),
    ));
    let build_followers_check = ThresholdCheck::measured(
        "build_log_followers_connected",
        Comparator::Gte,
        f64::from(build_followers.max(1)),
        "streams",
    );
    if build_followers > 0 {
        draft
            .checks
            .push(evaluate(&build_followers_check, Some(opened_build_followers as f64)));
    } else {
        draft.checks.push(blocked_check(
            &build_followers_check,
            "no build-log follower could be spawned (no build id on the create response, or a single-follower config); the mounted /builds/{buildId}/logs route went untested",
        ));
    }
    draft.checks.push(evaluate(
        &ThresholdCheck::measured(
            "log_cursor_regressions",
            Comparator::Eq,
            0.0,
            "rows",
        ),
        Some(regressions as f64),
    ));
    draft.checks.push(evaluate(
        &ThresholdCheck::measured("log_row_duplicates", Comparator::Eq, 0.0, "rows"),
        Some(duplicates as f64),
    ));
    draft.checks.push(evaluate(
        &ThresholdCheck::measured(
            "log_resume_violations",
            Comparator::Eq,
            0.0,
            "reopens",
        ),
        Some(resume_violations as f64),
    ));
    let payload_check =
        ThresholdCheck::measured("log_payload_gaps", Comparator::Eq, 0.0, "sequences");
    if payload_evidence {
        draft
            .checks
            .push(evaluate(&payload_check, Some(payload_gaps as f64)));
    } else {
        draft.checks.push(blocked_check(
            &payload_check,
            "no stream payload exposed a per-source sequence; payload completeness cannot be proven from row-id cursors, which are resume positions, not byte offsets",
        ));
    }
    draft.checks.push(evaluate(
        &ThresholdCheck::measured("resync_signals", Comparator::Eq, 0.0, "events"),
        Some(resyncs as f64),
    ));
    draft.checks.push(evaluate(
        &ThresholdCheck::measured("failed_resumes", Comparator::Eq, 0.0, "streams"),
        Some(f64::from(resume_failed)),
    ));

    let outage_check = ThresholdCheck::measured("resume_outage_p99", Comparator::Lte, 1.0, "s");
    match restart_error {
        Some(err) => draft.checks.push(blocked_check(
            &outage_check,
            &format!("rolling restart not executed: {err}"),
        )),
        None => draft
            .checks
            .push(evaluate(&outage_check, p99(&reconnect_secs))),
    }
    draft
}

/// Spec 21 s.3 #7: SIGKILL a replica mid-storm; clients must reconnect,
/// the shard rehome inside the 20 s bound, and the pubsub Dropped signal
/// must drive refetch.
#[allow(clippy::too_many_lines)] // linear chaos scenario: inject, follow, verdict
pub(crate) async fn replica_failure(
    params: &ReplicaFailureParams,
    ctx: &RunContext,
) -> ScenarioDraft {
    let mut draft = ScenarioDraft::new(Vec::new());
    let (handles, _, _) = create_workspaces(ctx, params.workspaces, params.parallelism).await;
    draft.checks.push(evaluate(
        &created_check(params.workspaces),
        Some(handles.len() as f64),
    ));
    if handles.is_empty() {
        draft.error = Some("no workspaces; cannot run the replica kill mid-storm".to_owned());
        return draft;
    }

    let reconnect_check =
        ThresholdCheck::measured("client_reconnect_failures", Comparator::Eq, 0.0, "streams");
    let reconnect_latency_check =
        ThresholdCheck::measured("client_reconnect_p99", Comparator::Lte, 30.0, "s");
    let rehome_check = ThresholdCheck::measured(
        "shard_rehome_p99",
        Comparator::Lte,
        params.rehome_limit_secs,
        "s",
    );
    let refetch_check =
        ThresholdCheck::measured("dropped_driven_refetch", Comparator::Gte, 1.0, "signals");

    // Clients watching workspaces when the replica dies (spec 21 s.2.5:
    // reconnect and refetch, never hang).
    let kill_time = no_kill();
    tokio::time::sleep(Duration::from_secs(params.kill_after_secs)).await;
    let dropped_before = counter(ctx, &ctx.metric_names.dropped_total).await.ok();
    let observe = if params.observe_window_secs == 0 {
        (params.rehome_limit_secs * 2.0 + 30.0).ceil() as u64
    } else {
        params.observe_window_secs
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(observe);
    let targets: Vec<(StreamKind, String)> = handles
        .iter()
        .map(|handle| (StreamKind::WorkspaceEvents, handle.id.clone()))
        .collect();
    let followers = spawn_followers(ctx, targets, deadline, &kill_time);

    mark_kill(&kill_time);
    if let Err(err) = ctx
        .driver
        .run_chaos(ChaosCommand::KillReplica { index: 0 })
        .await
    {
        let reason = err.to_string();
        clear_kill(&kill_time);
        draft.checks.push(blocked_check(&reconnect_check, &reason));
        draft
            .checks
            .push(blocked_check(&reconnect_latency_check, &reason));
        draft.checks.push(blocked_check(&rehome_check, &reason));
        draft.checks.push(blocked_check(&refetch_check, &reason));
        return draft;
    }

    let results = collect_followers(followers, Duration::from_secs(60)).await;
    let failures = results.iter().filter(|result| result.resume_failed).count();
    let reconnect_secs: Vec<f64> = results
        .iter()
        .flat_map(|result| result.reconnect_secs.iter().copied())
        .collect();
    draft
        .metrics
        .record_all("client_reconnect_s", &reconnect_secs);
    draft
        .checks
        .push(evaluate(&reconnect_check, Some(failures as f64)));
    draft
        .checks
        .push(evaluate(&reconnect_latency_check, p99(&reconnect_secs)));

    match sample_gauge(
        ctx,
        &ctx.metric_names.shard_rehome_seconds,
        1,
        Duration::ZERO,
    )
    .await
    {
        Ok(values) => {
            draft.metrics.record_all("shard_rehome_s", &values);
            draft.checks.push(evaluate(&rehome_check, p99(&values)));
        }
        Err(reason) => draft.checks.push(blocked_check(&rehome_check, &reason)),
    }

    let dropped_delta = match (
        dropped_before,
        counter(ctx, &ctx.metric_names.dropped_total).await.ok(),
    ) {
        (Some(before), Some(after)) => Some(after - before),
        _ => None,
    };
    match dropped_delta {
        Some(delta) => draft.checks.push(evaluate(&refetch_check, Some(delta))),
        None => draft.checks.push(blocked_check(
            &refetch_check,
            "pubsub dropped counter unavailable; Dropped-driven refetch cannot be proven",
        )),
    }
    draft
}

/// Spec 21 s.3 #8: change `keys_per_agent` keys on every agent every
/// `change_interval`; the batcher must hold NOTIFY volume at or below the
/// ceiling and UI visibility p99 inside the bound.
pub(crate) async fn metadata_batch(
    params: &MetadataBatchParams,
    ctx: &RunContext,
) -> ScenarioDraft {
    let mut draft = ScenarioDraft::new(Vec::new());
    let (handles, _, _) = create_workspaces(ctx, params.agents, params.parallelism).await;
    let (agents, _, _) = wait_for_agents(ctx, &handles, Duration::from_secs(120)).await;
    draft.checks.push(evaluate(
        &created_check(params.agents),
        Some(handles.len() as f64),
    ));

    let notify_check = ThresholdCheck::measured(
        "notify_rate",
        Comparator::Lte,
        params.notify_ceiling_per_s,
        "NOTIFY/s",
    );
    let visibility_check = ThresholdCheck::measured(
        "metadata_visibility_p99",
        Comparator::Lte,
        params.metadata_p99_limit_secs,
        "s",
    );
    if ctx.driver.as_agent_control().is_none() {
        let reason = "agent control plane (F1 spec 07 `/api/v1/agent/*` metadata API) not wired into the driver";
        draft.checks.push(blocked_check(&notify_check, reason));
        draft.checks.push(blocked_check(&visibility_check, reason));
        return draft;
    }
    if agents.is_empty() {
        draft.error = Some("metadata storm requires at least one agent".to_owned());
        return draft;
    }
    if params.agents > MAX_SCENARIO_PARTICIPANTS {
        draft.error = Some(format!(
            "metadata participant request {} exceeded cap {MAX_SCENARIO_PARTICIPANTS}",
            params.agents
        ));
    }
    if params.keys_per_agent > MAX_METADATA_KEYS_PER_AGENT {
        draft.error = Some(format!(
            "metadata key request {} exceeded per-agent cap {MAX_METADATA_KEYS_PER_AGENT}",
            params.keys_per_agent
        ));
    }
    if params.duration_secs > MAX_AGENT_WAIT.as_secs() {
        draft.error = Some(format!(
            "metadata duration {}s exceeded cap {}s",
            params.duration_secs,
            MAX_AGENT_WAIT.as_secs()
        ));
    }

    let baseline = counter(ctx, &ctx.metric_names.publish_total).await.ok();
    let (sample_tx, mut sample_rx) = tokio::sync::mpsc::unbounded_channel::<f64>();
    let write_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let visibility_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let measure_every = (agents.len() / 10).max(1);
    let workload_started = tokio::time::Instant::now();
    let duration = Duration::from_secs(params.duration_secs).min(MAX_AGENT_WAIT);
    let workload_deadline = workload_started + duration;
    let keys = params.keys_per_agent.min(MAX_METADATA_KEYS_PER_AGENT);
    let mut writers = JoinSet::new();
    for (index, agent) in agents.into_iter().enumerate() {
        let driver = Arc::clone(&ctx.driver);
        let tx = sample_tx.clone();
        let write_errors = Arc::clone(&write_errors);
        let visibility_errors = Arc::clone(&visibility_errors);
        let interval = Duration::from_secs(params.change_interval_secs);
        let measured = index % measure_every == 0;
        writers.spawn(async move {
            let Some(control) = driver.as_agent_control() else {
                record_scenario_error(&write_errors, "agent control capability disappeared".to_owned());
                return;
            };
            let mut iteration = 0u64;
            let mut writes = 0u32;
            let mut samples = 0usize;
            while tokio::time::Instant::now() < workload_deadline {
                iteration += 1;
                let mut last_write: Option<(String, String)> = None;
                for key in 0..keys {
                    if writes >= MAX_METADATA_WRITES_PER_AGENT {
                        record_scenario_error(
                            &write_errors,
                            format!("agent {} exceeded {MAX_METADATA_WRITES_PER_AGENT} writes", agent.id),
                        );
                        return;
                    }
                    let name = format!("k{key}");
                    let value = format!("v{iteration}");
                    if let Err(err) = control.write_agent_metadata(&agent, &name, &value).await {
                        record_scenario_error(
                            &write_errors,
                            format!("agent {} metadata {name}: {err}", agent.id),
                        );
                        return;
                    }
                    writes += 1;
                    last_write = Some((name, value));
                }
                if measured && samples < MAX_METADATA_SAMPLES_PER_AGENT
                    && let Some((name, value)) = &last_write
                {
                    match control
                        .watch_metadata_visible(&agent, name, value, Duration::from_secs(30))
                        .await
                    {
                        Ok(secs) => {
                            samples += 1;
                            if tx.send(secs).is_err() {
                                return;
                            }
                        }
                        Err(err) => {
                            record_scenario_error(
                                &visibility_errors,
                                format!("agent {} metadata {name}: {err}", agent.id),
                            );
                            return;
                        }
                    }
                }
                let next = (tokio::time::Instant::now() + interval).min(workload_deadline);
                tokio::time::sleep_until(next).await;
            }
        });
    }
    drop(sample_tx);
    while let Some(joined) = writers.join_next().await {
        if let Err(err) = joined {
            record_scenario_error(&write_errors, format!("metadata writer join failed: {err}"));
        }
    }
    let elapsed = workload_started.elapsed().as_secs_f64();

    let mut visibility = Vec::new();
    while let Ok(secs) = sample_rx.try_recv() {
        visibility.push(secs);
    }
    draft
        .metrics
        .record_all("metadata_visibility_s", &visibility);

    let mut execution_errors = write_errors
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    execution_errors.extend(
        visibility_errors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned(),
    );
    if !execution_errors.is_empty() {
        let reason = execution_errors.join("; ");
        draft.checks.push(blocked_check(&notify_check, &reason));
        draft.checks.push(blocked_check(&visibility_check, &reason));
        return draft;
    }

    let notify_rate = match (
        baseline,
        counter(ctx, &ctx.metric_names.publish_total).await.ok(),
    ) {
        (Some(before), Some(after)) if after >= before && elapsed > 0.0 => {
            Some((after - before) / elapsed)
        }
        (Some(_), Some(_)) => {
            draft.checks.push(blocked_check(
                &notify_check,
                "pubsub publish counter moved backwards or elapsed time was zero",
            ));
            None
        }
        _ => None,
    };
    match notify_rate {
        Some(rate) => {
            draft.metrics.record("notify_rate_per_s", rate);
            draft.checks.push(evaluate(&notify_check, Some(rate)));
        }
        None if draft.checks.iter().any(|check| check.name == "notify_rate") => {}
        None => draft.checks.push(blocked_check(
            &notify_check,
            "pubsub publish counter unavailable; the NOTIFY ceiling cannot be proven",
        )),
    }
    draft
        .checks
        .push(evaluate(&visibility_check, p99(&visibility)));
    draft
}

/// Spec 21 s.3 #3: watchers spread over workspaces and replicas while
/// transitions are driven; notification-stream coverage stays NOT RUN per
/// C14 and delivery latency is recorded raw (no invented threshold).
pub(crate) async fn stream_fanout(params: &StreamFanoutParams, ctx: &RunContext) -> ScenarioDraft {
    let mut draft = ScenarioDraft::new(Vec::new());
    let (handles, _, _) = create_workspaces(ctx, params.workspaces, params.parallelism).await;
    draft.checks.push(evaluate(
        &created_check(params.workspaces),
        Some(handles.len() as f64),
    ));
    if handles.is_empty() {
        draft.error = Some("no workspaces to watch".to_owned());
        return draft;
    }

    let assignment = watcher_assignment(params.watchers as usize, handles.len());
    let targets: Vec<(StreamKind, String)> = assignment
        .iter()
        .map(|&workspace| (StreamKind::WorkspaceEvents, handles[workspace].id.clone()))
        .collect();
    let duration = Duration::from_secs(params.duration_secs);
    let deadline = tokio::time::Instant::now() + duration;
    let kill_time = no_kill();
    let followers = spawn_followers(ctx, targets, deadline, &kill_time);

    // Drive transitions concurrently while the watchers drain.
    let transitions_check = ThresholdCheck::measured(
        "transitions_driven_rate",
        Comparator::Gte,
        f64::from(params.transitions_per_s),
        "transitions/s",
    );
    let drive_started = tokio::time::Instant::now();
    let drive_result = match ctx.driver.as_agent_control() {
        Some(control) => Some(
            control
                .drive_transitions(&handles, params.transitions_per_s, duration)
                .await,
        ),
        None => None,
    };
    let drive_elapsed = drive_started.elapsed().as_secs_f64();

    let results = collect_followers(followers, Duration::from_secs(30)).await;
    let opened = results.iter().filter(|result| result.opened).count();
    let resyncs: u64 = results.iter().map(|result| result.resyncs).sum();
    let latencies: Vec<f64> = results
        .iter()
        .flat_map(|result| result.latencies.iter().copied())
        .collect();
    let delivered: u64 = results
        .iter()
        .map(|result| result.events_delivered)
        .sum();
    draft.metrics.record("watchers_connected", opened as f64);
    draft.metrics.record("events_delivered", delivered as f64);
    draft.metrics.record_all("delivery_latency_s", &latencies);
    draft.metrics.record(
        "watchers_per_replica_avg",
        opened as f64 / f64::from(params.replicas.max(1)),
    );

    draft.checks.push(evaluate(
        &ThresholdCheck::measured(
            "watchers_connected",
            Comparator::Gte,
            f64::from(params.watchers),
            "streams",
        ),
        Some(opened as f64),
    ));
    match drive_result {
        Some(Ok(driven)) if drive_elapsed > 0.0 => {
            let rate = driven as f64 / drive_elapsed;
            draft.metrics.record("transitions_per_s", rate);
            draft.checks.push(evaluate(&transitions_check, Some(rate)));
        }
        Some(Ok(_)) => draft.checks.push(blocked_check(
            &transitions_check,
            "transition call returned without a measurable elapsed interval",
        )),
        Some(Err(err)) => draft
            .checks
            .push(blocked_check(&transitions_check, &err.to_string())),
        None => draft.checks.push(blocked_check(
            &transitions_check,
            "agent control plane (build-transition driver) not wired into the driver",
        )),
    }
    draft.checks.push(evaluate(
        &ThresholdCheck::measured("dropped_signals", Comparator::Eq, 0.0, "resync events"),
        Some(resyncs as f64),
    ));
    // Notification-stream coverage depends on the deferred notification
    // product (C14): recorded NOT RUN, never silently skipped.
    draft.checks.push(evaluate(
        &ThresholdCheck::unsupported("notification_stream_coverage", "notification product (C14)"),
        None,
    ));
    draft
}

/// Spec 21 s.3 #6: run a connect storm while the rollup interval is 30 s
/// and prove exactly-one-runner election from the runs counter. Rollup
/// duration is recorded raw (the brief forbids inventing a threshold), and
/// the insights assertion is NOT RUN per C14.
pub(crate) async fn rollup_under_load(
    params: &RollupUnderLoadParams,
    ctx: &RunContext,
) -> ScenarioDraft {
    let mut draft = connect_storm(&params.storm, ctx).await;

    let window = if params.sample_window_secs == 0 {
        params.rollup_interval_secs * 2
    } else {
        params.sample_window_secs
    };
    let single_check = ThresholdCheck::measured(
        "rollup_single_runner",
        Comparator::Lte,
        1.05,
        "runners/interval",
    );
    let executed_check =
        ThresholdCheck::measured("rollup_executed", Comparator::Gte, 0.95, "runners/interval");
    let before = counter(ctx, &ctx.metric_names.rollup_runs_total).await.ok();
    tokio::time::sleep(Duration::from_secs(window)).await;
    let after = counter(ctx, &ctx.metric_names.rollup_runs_total).await.ok();
    if let (Some(before), Some(after)) = (before, after) {
        let per_interval =
            (after - before) * params.rollup_interval_secs as f64 / window.max(1) as f64;
        draft
            .metrics
            .record("rollup_runners_per_interval", per_interval);
        draft
            .checks
            .push(evaluate(&single_check, Some(per_interval)));
        draft
            .checks
            .push(evaluate(&executed_check, Some(per_interval)));
    } else {
        let reason = "rollup runner counter unavailable; exactly-one election cannot be proven";
        draft.checks.push(blocked_check(&single_check, reason));
        draft.checks.push(blocked_check(&executed_check, reason));
    }
    if let Ok(metric) = ctx
        .driver
        .metric(&ctx.metric_names.rollup_duration_seconds)
        .await
    {
        draft
            .metrics
            .record_all("rollup_duration_s", &metric.values);
    }
    draft.checks.push(evaluate(
        &ThresholdCheck::unsupported("insights_query_p99", "insights product (C14)"),
        None,
    ));
    draft
}

struct SyntheticWatcherResult {
    delivered: u64,
    overflow: u64,
    latencies: Vec<f64>,
    errors: Vec<String>,
}

#[allow(clippy::too_many_lines)]
async fn collect_synthetic_watcher(
    mut stream: StreamHandle,
    prefix: String,
    started: Arc<Mutex<Option<tokio::time::Instant>>>,
    mut stop: tokio::sync::watch::Receiver<bool>,
    deadline: tokio::time::Instant,
) -> SyntheticWatcherResult {
    let mut result = SyntheticWatcherResult {
        delivered: 0,
        overflow: 0,
        latencies: Vec::new(),
        errors: Vec::new(),
    };
    let mut frames = 0usize;
    loop {
        if frames >= MAX_SYNTHETIC_MESSAGES as usize {
            result.errors.push(format!(
                "synthetic watcher exceeded {MAX_SYNTHETIC_MESSAGES}-frame cap"
            ));
            break;
        }
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => {
                result.errors.push("synthetic watcher reached its hard deadline".to_owned());
                break;
            }
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            next = stream.rx.recv() => {
                frames += 1;
                match next {
                    Some(Ok(event)) => {
                        if event.event.as_deref() == Some("resync") {
                            result.overflow += 1;
                            continue;
                        }
                        match metadata_event_value(&event, SYNTHETIC_METADATA_KEY) {
                            Ok(Some(value)) if value.starts_with(&prefix) => {
                                result.delivered += 1;
                                let started = started
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .clone();
                                if let Some(started) = started {
                                    result.latencies.push(started.elapsed().as_secs_f64());
                                }
                            }
                            Ok(_) => {}
                            Err(err) => {
                                result.errors.push(err.to_string());
                                break;
                            }
                        }
                    }
                    Some(Err(err)) => {
                        result.errors.push(err.to_string());
                        break;
                    }
                    None => {
                        if !*stop.borrow() {
                            result.errors.push("synthetic watch ended before stop".to_owned());
                        }
                        break;
                    }
                }
            }
        }
    }
    result
}

/// Spec 21 s.3 #5: blocked end-to-end under C14 (no notification
// product). The synthetic variant measures real metadata publish/watch flow
/// only; every synthetic check carries the synthetic label so it can never be
/// read as product notification evidence.
#[allow(clippy::too_many_lines)]
pub(crate) async fn notify_burst(params: &NotifyBurstParams, ctx: &RunContext) -> ScenarioDraft {
    let mut draft = ScenarioDraft::new(Vec::new());
    draft.checks.push(evaluate(
        &ThresholdCheck::unsupported("notification_dispatch_e2e", "notification product (C14)"),
        None,
    ));
    if !params.synthetic_pubsub_only {
        return draft;
    }
    let published_check = ThresholdCheck::synthetic(
        "synthetic_publish_completed",
        Comparator::Eq,
        1.0,
        "completions",
    );
    let mut delivered_check = ThresholdCheck::synthetic(
        "synthetic_fanout_delivered",
        Comparator::Gte,
        1.0,
        "watchers with matching frames",
    );
    let overflow_check = ThresholdCheck::synthetic(
        "synthetic_fanout_overflow",
        Comparator::Eq,
        0.0,
        "dropped signals",
    );
    if ctx.driver.as_agent_control().is_none() {
        let reason = "agent control plane is not wired for synthetic metadata publish";
        draft.checks.push(blocked_check(&published_check, reason));
        draft.checks.push(blocked_check(&delivered_check, reason));
        draft.checks.push(blocked_check(&overflow_check, reason));
        return draft;
    }
    let requested_burst =
        u64::from(params.notifications_per_min).saturating_mul(params.duration_secs) / 60;
    let burst = requested_burst.min(u64::from(MAX_SYNTHETIC_MESSAGES));
    if requested_burst > burst {
        draft.error = Some(format!(
            "synthetic message request {requested_burst} exceeded cap {MAX_SYNTHETIC_MESSAGES}"
        ));
    }
    if burst == 0 {
        let reason = "configuration produces zero synthetic messages; no measurement was attempted";
        draft.checks.push(blocked_check(&published_check, reason));
        draft.checks.push(blocked_check(&delivered_check, reason));
        draft.checks.push(blocked_check(&overflow_check, reason));
        return draft;
    }

    let (handles, _, _) = create_workspaces(ctx, 1, 1).await;
    let (agents, _, _) = wait_for_agents(ctx, &handles, Duration::from_secs(120)).await;
    let Some(agent) = agents.first().cloned() else {
        let reason = "synthetic fanout requires one real workspace agent";
        draft.checks.push(blocked_check(&published_check, reason));
        draft.checks.push(blocked_check(&delivered_check, reason));
        draft.checks.push(blocked_check(&overflow_check, reason));
        return draft;
    };
    let watcher_count = params.users.max(1).min(MAX_SYNTHETIC_WATCHERS as u32) as usize;
    delivered_check.limit = watcher_count as f64;
    if params.users as usize > MAX_SYNTHETIC_WATCHERS {
        draft.error = Some(format!(
            "synthetic watcher request {} exceeded cap {MAX_SYNTHETIC_WATCHERS}",
            params.users
        ));
    }
    let mut streams = Vec::with_capacity(watcher_count);
    for _ in 0..watcher_count {
        match ctx
            .driver
            .open_stream(StreamKind::MetadataWatch, &agent.id, None)
            .await
        {
            Ok(stream) => streams.push(stream),
            Err(err) => {
                let reason = err.to_string();
                draft.checks.push(blocked_check(&published_check, &reason));
                draft.checks.push(blocked_check(&delivered_check, &reason));
                draft.checks.push(blocked_check(&overflow_check, &reason));
                return draft;
            }
        }
    }
    draft
        .metrics
        .record("synthetic_watchers_connected", streams.len() as f64);

    let prefix = format!(
        "synthetic wake {}; not a product notification",
        ctx.identity.run_tag
    );
    let started = Arc::new(Mutex::new(None::<tokio::time::Instant>));
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let deadline = tokio::time::Instant::now() + SYNTHETIC_WATCH_DEADLINE;
    let mut watchers = JoinSet::new();
    for stream in streams {
        let prefix = prefix.clone();
        let started = Arc::clone(&started);
        let stop = stop_rx.clone();
        watchers.spawn(collect_synthetic_watcher(
            stream, prefix, started, stop, deadline,
        ));
    }

    *started
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some(tokio::time::Instant::now());
    let publish_result = match ctx.driver.as_agent_control() {
        Some(control) => control
            .publish_synthetic(&agent, burst as u32, prefix.as_bytes())
            .await
            .map_err(|err| err.to_string()),
        None => Err("agent control capability disappeared".to_owned()),
    };
    if publish_result.is_ok() {
        // This is only an observation window. Events and latencies below come
        // from the actual subscribers, never from the sleep itself.
        tokio::time::sleep(Duration::from_secs(params.duration_secs.clamp(1, 15))).await;
    }
    let _ = stop_tx.send(true);
    let mut observations = Vec::new();
    let mut collection_errors = Vec::new();
    let joined = tokio::time::timeout(SYNTHETIC_WATCH_JOIN_GRACE, async {
        while let Some(joined) = watchers.join_next().await {
            match joined {
                Ok(observation) => observations.push(observation),
                Err(err) => collection_errors.push(format!("synthetic watcher join: {err}")),
            }
        }
    })
    .await;
    if joined.is_err() {
        watchers.abort_all();
        collection_errors.push(format!(
            "synthetic watcher drain exceeded {SYNTHETIC_WATCH_JOIN_GRACE:?}"
        ));
    }

    let mut delivered = 0u64;
    let mut watchers_with_delivery = 0u64;
    let mut overflow = 0u64;
    let mut latencies = Vec::new();
    for observation in observations {
        delivered += observation.delivered;
        if observation.delivered > 0 {
            watchers_with_delivery += 1;
        }
        overflow += observation.overflow;
        latencies.extend(observation.latencies);
        collection_errors.extend(observation.errors);
    }
    draft
        .metrics
        .record("synthetic_fanout_frames", delivered as f64);
    draft.metrics.record(
        "synthetic_watchers_with_delivery",
        watchers_with_delivery as f64,
    );
    draft
        .metrics
        .record("synthetic_fanout_overflow", overflow as f64);
    draft
        .metrics
        .record_all("synthetic_fanout_observation_s", &latencies);

    match publish_result {
        Ok(published) => {
            draft
                .metrics
                .record("synthetic_messages_published", published as f64);
            draft.checks.push(evaluate(
                &published_check,
                Some(if published == burst { 1.0 } else { 0.0 }),
            ));
        }
        Err(reason) => {
            draft.checks.push(blocked_check(&published_check, &reason));
            draft.checks.push(blocked_check(&delivered_check, &reason));
            draft.checks.push(blocked_check(&overflow_check, &reason));
            return draft;
        }
    }
    if !collection_errors.is_empty() {
        let reason = collection_errors.join("; ");
        draft.checks.push(blocked_check(&delivered_check, &reason));
        draft.checks.push(blocked_check(&overflow_check, &reason));
        return draft;
    }
    draft.checks.push(evaluate(
        &delivered_check,
        Some(watchers_with_delivery as f64),
    ));
    draft
        .checks
        .push(evaluate(&overflow_check, Some(overflow as f64)));
    draft
}

// ---------------------------------------------------------------------------
// Dispatch + top-level pipeline
// ---------------------------------------------------------------------------

pub(crate) async fn execute(params: &ScenarioParams, ctx: &RunContext) -> ScenarioDraft {
    match params {
        ScenarioParams::ConnectStorm(p) => connect_storm(p, ctx).await,
        ScenarioParams::ReconnectChurn(p) => reconnect_churn(p, ctx).await,
        ScenarioParams::StreamFanout(p) => stream_fanout(p, ctx).await,
        ScenarioParams::LogStream(p) => log_stream(p, ctx).await,
        ScenarioParams::NotifyBurst(p) => notify_burst(p, ctx).await,
        ScenarioParams::RollupUnderLoad(p) => rollup_under_load(p, ctx).await,
        ScenarioParams::ReplicaFailure(p) => replica_failure(p, ctx).await,
        ScenarioParams::MetadataBatch(p) => metadata_batch(p, ctx).await,
    }
}

/// Run one config end-to-end: identity -> setup -> time-boxed body ->
/// unconditional cleanup -> versioned report.
pub async fn run(
    config: &Config,
    driver: Arc<dyn LoadDriver>,
    config_path: Option<&str>,
    build_digest: &str,
) -> RunReport {
    let started_at = chrono::Utc::now();
    let mut agent_session_guard = AgentSessionReleaseGuard::new(Arc::clone(&driver));
    let identity = RunIdentity::new(config.scenario());
    let cleanup = Arc::new(CleanupQueue::new());
    let mut checks: Vec<CheckResult> = Vec::new();
    let mut metrics = MetricSet::new();
    let error: Option<String>;

    if let Err(err) = driver.ensure_target().await {
        error = Some(format!("target unreachable or unauthenticated: {err}"));
    } else {
        let ctx = RunContext {
            driver: Arc::clone(&driver),
            identity: identity.clone(),
            cleanup: Arc::clone(&cleanup),
            metric_names: config.target.metrics.clone(),
        };
        match tokio::time::timeout(time_budget(&config.params), execute(&config.params, &ctx)).await
        {
            Ok(draft) => {
                checks = draft.checks;
                metrics = draft.metrics;
                error = draft.error;
            }
            Err(_elapsed) => {
                error = Some(
                    "scenario exceeded its time budget; result is incomplete, not green".to_owned(),
                );
            }
        }
    }

    // Unconditional teardown on every path. Agent epochs close before their
    // workspaces are deleted; the outer timeout covers a wedged close exchange.
    let session_cleanup_budget = AGENT_CLEANUP_TIMEOUT + AGENT_REQUEST_TIMEOUT;
    let session_cleanup = tokio::time::timeout(
        session_cleanup_budget,
        driver.release_agent_sessions(),
    )
    .await;
    agent_session_guard.disarm();
    let mut cleanup_report: CleanupReport = cleanup.run(driver.as_ref()).await;
    match session_cleanup {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            cleanup_report.failed += 1;
            cleanup_report
                .failures
                .insert(0, format!("agent sessions: {err}"));
        }
        Err(_) => {
            cleanup_report.failed += 1;
            cleanup_report.failures.insert(
                0,
                format!("agent sessions: release exceeded {session_cleanup_budget:?}"),
            );
        }
    }
    checks.push(direct_check(
        "cleanup_complete",
        cleanup_report.is_clean(),
        (!cleanup_report.failures.is_empty()).then(|| cleanup_report.failures.join("; ")),
    ));

    let finished_at = chrono::Utc::now();
    let outcome = ScenarioOutcome::finalize(
        config.scenario(),
        &config.scale,
        checks,
        metrics.summarize(),
        cleanup_report,
        error,
    );
    let environment = EnvironmentMetadata {
        harness_version: env!("CARGO_PKG_VERSION"),
        build_digest: build_digest.to_owned(),
        config_hash: config
            .config_hash()
            .unwrap_or_else(|_| "unavailable".to_owned()),
        config_path: config_path.map(str::to_owned),
        scenario: config.scenario().to_string(),
        scale: config.scale.clone(),
        base_url: config.target.base_url.clone(),
        run_tag: identity.run_tag,
        started_at,
        finished_at,
    };
    RunReport::new(environment, vec![outcome])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::{FakeDriver, FakeOptions};
    use crate::report::{CheckStatus, Coverage};

    fn config_for(raw_params: &str) -> Config {
        Config::from_toml_str(&format!(
            "schema_version = 1\nscale = \"pr\"\n\n[params]\n{raw_params}\n"
        ))
        .expect("test config")
    }

    async fn run_with(driver: FakeDriver, config: &Config) -> RunReport {
        run(config, Arc::new(driver), None, "sha256:test").await
    }

    #[tokio::test]
    async fn connect_storm_passes_with_healthy_fake_and_cleans_everything() {
        let config = config_for(
            "scenario = \"connect_storm\"\nworkspaces = 6\nparallelism = 3\nconnect_window_secs = 5\nhold_secs = 0\n",
        );
        let report = run_with(FakeDriver::default(), &config).await;
        let outcome = &report.scenarios[0];
        assert_eq!(outcome.status, CheckStatus::Pass, "{outcome:?}");
        assert_eq!(outcome.coverage, Coverage::Complete);
        assert_eq!(outcome.cleanup.released, 6);
        assert_eq!(report.aggregate.exit_code, 0);
        assert_eq!(report.environment.build_digest, "sha256:test");
        assert!(report.environment.config_hash.starts_with("sha256:"));
    }

    #[tokio::test]
    async fn missing_telemetry_blocks_not_greens() {
        let options = FakeOptions {
            telemetry: false,
            ..FakeOptions::default()
        };
        let config = config_for(
            "scenario = \"connect_storm\"\nworkspaces = 2\nparallelism = 2\nconnect_window_secs = 5\nhold_secs = 0\n",
        );
        let report = run_with(FakeDriver::new(options), &config).await;
        let outcome = &report.scenarios[0];
        assert_eq!(outcome.status, CheckStatus::Blocked);
        assert_eq!(report.aggregate.exit_code, 2);
        let rtt = outcome
            .checks
            .iter()
            .find(|check| check.name == "pubsub_rtt_p99")
            .expect("rtt check present");
        assert_eq!(rtt.status, CheckStatus::Blocked);
    }

    #[tokio::test]
    async fn cleanup_is_unconditional_even_after_a_crash_like_abort() {
        let driver = FakeDriver::default();
        let cleanup = CleanupQueue::new();
        // Simulate a scenario body that died after creating one resource.
        let handle = driver
            .create_workspace("ldt-abort-ws-0000-abcd1234")
            .await
            .expect("create");
        cleanup.register(ResourceRef {
            kind: ResourceKind::Workspace,
            label: handle.name.clone(),
            id: Some(handle.id),
        });
        let report = cleanup.run(&driver).await;
        assert_eq!(report.released, 1);
        assert!(report.is_clean());
        assert!(cleanup.is_empty());
    }

    #[tokio::test]
    async fn run_releases_agent_sessions_on_success_and_target_error() {
        for target_reachable in [true, false] {
            let driver = Arc::new(FakeDriver::new(FakeOptions {
                target_reachable,
                ..FakeOptions::default()
            }));
            let trait_driver: Arc<dyn LoadDriver> = driver.clone();
            let config = config_for(
                "scenario = \"connect_storm\"\nworkspaces = 1\nparallelism = 1\nconnect_window_secs = 1\nhold_secs = 0\n",
            );
            let _ = run(&config, trait_driver, None, "sha256:test").await;
            assert_eq!(driver.release_calls(), 1, "target_reachable={target_reachable}");
        }
    }

    #[tokio::test]
    async fn run_unwind_guard_releases_sessions_when_scenario_panics() {
        use futures_util::FutureExt as _;

        let driver = Arc::new(FakeDriver::new(FakeOptions {
            panic_in_ensure_target: true,
            ..FakeOptions::default()
        }));
        let trait_driver: Arc<dyn LoadDriver> = driver.clone();
        let config = config_for(
            "scenario = \"connect_storm\"\nworkspaces = 1\nparallelism = 1\nconnect_window_secs = 1\nhold_secs = 0\n",
        );
        let unwind = std::panic::AssertUnwindSafe(run(
            &config,
            trait_driver,
            None,
            "sha256:test",
        ))
        .catch_unwind()
        .await;
        assert!(unwind.is_err());
        tokio::time::timeout(Duration::from_secs(1), async {
            while driver.release_calls() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("unwind guard releases the retained driver");
        assert_eq!(driver.release_calls(), 1);
    }

    #[tokio::test]
    async fn unreachable_target_is_blocked_never_green() {
        let options = FakeOptions {
            target_reachable: false,
            ..FakeOptions::default()
        };
        let config = config_for("scenario = \"connect_storm\"\nworkspaces = 1\n");
        let report = run_with(FakeDriver::new(options), &config).await;
        assert_eq!(report.aggregate.status, CheckStatus::Blocked);
        assert_eq!(report.aggregate.exit_code, 2);
        assert!(
            report.scenarios[0]
                .error
                .as_deref()
                .expect("error")
                .contains("target unreachable")
        );
    }

    #[tokio::test]
    async fn notify_burst_is_always_blocked_with_c14_label() {
        let config = config_for(
            "scenario = \"notify_burst\"\nusers = 2\nnotifications_per_min = 60\nduration_secs = 1\nsynthetic_pubsub_only = true\n",
        );
        let report = run_with(FakeDriver::default(), &config).await;
        let outcome = &report.scenarios[0];
        assert_eq!(outcome.status, CheckStatus::Blocked);
        assert_eq!(report.aggregate.exit_code, 2);
        let e2e = &outcome.checks[0];
        assert_eq!(e2e.status, CheckStatus::NotRun);
        assert!(
            e2e.detail
                .as_deref()
                .expect("detail")
                .contains("unsupported product dependency")
        );
        let synthetic = outcome
            .checks
            .iter()
            .find(|check| check.name == "synthetic_fanout_overflow")
            .expect("synthetic check");
        assert_eq!(synthetic.status, CheckStatus::Pass, "{synthetic:?}");
        assert_eq!(
            synthetic.detail.as_deref(),
            Some("synthetic pubsub only - not product evidence")
        );
        let delivered = outcome
            .checks
            .iter()
            .find(|check| check.name == "synthetic_fanout_delivered")
            .expect("real fake watch delivery check");
        assert_eq!(delivered.status, CheckStatus::Pass, "{delivered:?}");
        assert!(delivered.observed.unwrap_or_default() >= 2.0);
    }

    #[tokio::test]
    async fn log_stream_proves_cursor_resume_and_payload_completeness() {
        let base =
            "scenario = \"log_stream\"\nfollowers = 3\nduration_secs = 2\nrestart_at_secs = 1\n";
        let clean = run_with(FakeDriver::default(), &config_for(base)).await;
        let outcome = &clean.scenarios[0];
        for name in [
            "followers_connected",
            "build_log_followers_connected",
            "log_cursor_regressions",
            "log_row_duplicates",
            "log_resume_violations",
            "log_payload_gaps",
        ] {
            let check = outcome
                .checks
                .iter()
                .find(|check| check.name == name)
                .unwrap_or_else(|| panic!("{name} check present"));
            assert_eq!(check.status, CheckStatus::Pass, "{name}: {outcome:?}");
        }
    }

    #[tokio::test]
    async fn log_stream_detects_lost_payload_without_misreading_row_ids() {
        let base =
            "scenario = \"log_stream\"\nfollowers = 3\nduration_secs = 2\nrestart_at_secs = 1\n";
        let options = FakeOptions {
            emit_gap: true,
            ..FakeOptions::default()
        };
        let gappy = run_with(FakeDriver::new(options), &config_for(base)).await;
        assert_eq!(gappy.aggregate.status, CheckStatus::Fail);
        assert_eq!(gappy.aggregate.exit_code, 1);
        let outcome = &gappy.scenarios[0];
        // The payload axis sees the skipped sequence...
        let payload = outcome
            .checks
            .iter()
            .find(|check| check.name == "log_payload_gaps")
            .expect("payload gaps check");
        assert_eq!(payload.status, CheckStatus::Fail, "{outcome:?}");
        // ...while the cursor axis stays clean: nonconsecutive row ids
        // and a burned sequence slot are not byte loss.
        for name in [
            "log_cursor_regressions",
            "log_row_duplicates",
            "log_resume_violations",
        ] {
            let check = outcome
                .checks
                .iter()
                .find(|check| check.name == name)
                .expect("cursor check present");
            assert_eq!(check.status, CheckStatus::Pass, "{name}: {outcome:?}");
        }
    }

    #[tokio::test]
    async fn real_log_shape_without_payload_seq_remains_blocked() {
        let options = FakeOptions {
            omit_payload_seq: true,
            ..FakeOptions::default()
        };
        let config = config_for(
            "scenario = \"log_stream\"\nfollowers = 2\nduration_secs = 1\nrestart_at_secs = 0\n",
        );
        let report = run_with(FakeDriver::new(options), &config).await;
        let payload = report.scenarios[0]
            .checks
            .iter()
            .find(|check| check.name == "log_payload_gaps")
            .expect("payload gaps check");
        assert_eq!(payload.status, CheckStatus::Blocked, "{payload:?}");
        assert!(payload.observed.is_none());
        assert!(
            payload
                .detail
                .as_deref()
                .unwrap_or_default()
                .contains("no stream payload exposed a per-source sequence")
        );
    }

    #[tokio::test]
    async fn followers_never_connect_when_the_route_fails_http() {
        // `open_stream` must fail when the response head rejects (the
        // unmounted-path shape), and a failed open may never be counted
        // in `followers_connected` / reported as connected.
        let options = FakeOptions {
            stream_http_fail: true,
            ..FakeOptions::default()
        };
        let config = config_for(
            "scenario = \"log_stream\"\nfollowers = 3\nduration_secs = 1\nrestart_at_secs = 0\n",
        );
        let report = run_with(FakeDriver::new(options), &config).await;
        let outcome = &report.scenarios[0];
        let followers = outcome
            .checks
            .iter()
            .find(|check| check.name == "followers_connected")
            .expect("followers check");
        assert_eq!(followers.status, CheckStatus::Fail, "{outcome:?}");
        assert_eq!(followers.observed, Some(0.0));
        let build = outcome
            .checks
            .iter()
            .find(|check| check.name == "build_log_followers_connected")
            .expect("build followers check");
        assert_eq!(build.status, CheckStatus::Fail);
        assert_eq!(build.observed, Some(0.0));
        assert_eq!(report.aggregate.status, CheckStatus::Fail);
    }

    #[tokio::test]
    async fn duplicate_delivery_after_resume_fails_the_cursor_checks() {
        // At-least-once replays of the row AT the resume cursor violate
        // strictly-after resume and duplicate-row delivery; byte-offset
        // math could never see either.
        let options = FakeOptions {
            emit_duplicate: true,
            ..FakeOptions::default()
        };
        let config = config_for(
            "scenario = \"log_stream\"\nfollowers = 2\nduration_secs = 2\nrestart_at_secs = 1\n",
        );
        let report = run_with(FakeDriver::new(options), &config).await;
        let outcome = &report.scenarios[0];
        let duplicates = outcome
            .checks
            .iter()
            .find(|check| check.name == "log_row_duplicates")
            .expect("duplicates check");
        assert_eq!(duplicates.status, CheckStatus::Fail, "{outcome:?}");
        assert!(
            duplicates.observed.unwrap_or_default() >= 1.0,
            "the replayed cursor row must be counted"
        );
        let violations = outcome
            .checks
            .iter()
            .find(|check| check.name == "log_resume_violations")
            .expect("resume violations check");
        assert_eq!(violations.status, CheckStatus::Fail, "{outcome:?}");
        assert_eq!(report.aggregate.status, CheckStatus::Fail);
    }

    #[tokio::test]
    async fn replica_failure_blocked_without_chaos_hook() {
        let options = FakeOptions {
            chaos: false,
            ..FakeOptions::default()
        };
        let config = config_for(
            "scenario = \"replica_failure\"\nworkspaces = 2\nparallelism = 2\nkill_after_secs = 0\nobserve_window_secs = 1\n",
        );
        let report = run_with(FakeDriver::new(options), &config).await;
        assert_eq!(report.aggregate.status, CheckStatus::Blocked);
        assert_eq!(report.aggregate.exit_code, 2);
        let blocked = report.scenarios[0]
            .checks
            .iter()
            .filter(|check| check.status == CheckStatus::Blocked)
            .count();
        assert!(blocked >= 4, "kill-dependent checks must all block");
    }

    #[tokio::test]
    async fn replica_failure_measures_reconnect_and_refetch_with_chaos() {
        let config = config_for(
            "scenario = \"replica_failure\"\nworkspaces = 2\nparallelism = 2\nkill_after_secs = 0\nobserve_window_secs = 1\nrehome_limit_secs = 2.0\n",
        );
        let options = FakeOptions {
            dropped_total: 3.0,
            ..FakeOptions::default()
        };
        let report = run_with(FakeDriver::new(options), &config).await;
        let outcome = &report.scenarios[0];
        let refetch = outcome
            .checks
            .iter()
            .find(|check| check.name == "dropped_driven_refetch")
            .expect("refetch check");
        assert_eq!(refetch.status, CheckStatus::Pass, "{outcome:?}");
    }

    #[tokio::test]
    async fn metadata_batch_enforces_notify_ceiling() {
        let base = "scenario = \"metadata_batch\"\nagents = 2\nparallelism = 2\nkeys_per_agent = 2\nchange_interval_secs = 1\nduration_secs = 1\n";
        let quiet = run_with(FakeDriver::default(), &config_for(base)).await;
        assert_eq!(quiet.aggregate.status, CheckStatus::Pass, "{quiet:?}");

        let loud = FakeOptions {
            publish_step: 900.0,
            ..FakeOptions::default()
        };
        let report = run_with(FakeDriver::new(loud), &config_for(base)).await;
        assert_eq!(report.aggregate.status, CheckStatus::Fail);
        let notify = report.scenarios[0]
            .checks
            .iter()
            .find(|check| check.name == "notify_rate")
            .expect("notify check");
        assert_eq!(notify.status, CheckStatus::Fail);
    }

    #[tokio::test]
    async fn stream_fanout_marks_notification_coverage_not_run() {
        let config = config_for(
            "scenario = \"stream_fanout\"\nwatchers = 4\nreplicas = 1\nworkspaces = 2\ntransitions_per_s = 5\nduration_secs = 2\nparallelism = 2\n",
        );
        let report = run_with(FakeDriver::default(), &config).await;
        let outcome = &report.scenarios[0];
        assert_eq!(outcome.coverage, Coverage::Partial);
        assert_eq!(outcome.status, CheckStatus::Blocked);
        assert_eq!(report.aggregate.exit_code, 2);
        let notification = outcome
            .checks
            .iter()
            .find(|check| check.name == "notification_stream_coverage")
            .expect("c14 marker check");
        assert_eq!(notification.status, CheckStatus::NotRun);
    }

    #[tokio::test]
    async fn rollup_under_load_proves_exactly_one_runner_and_not_runs_insights() {
        let options = FakeOptions {
            rollup_runs_per_s: 1.0 / 30.0, // exactly one runner per 30 s interval
            ..FakeOptions::default()
        };
        let config = config_for(
            "scenario = \"rollup_under_load\"\nrollup_interval_secs = 30\nsample_window_secs = 2\n\n[params.storm]\nworkspaces = 2\nparallelism = 2\nconnect_window_secs = 5\nhold_secs = 0\n",
        );
        let report = run_with(FakeDriver::new(options), &config).await;
        let outcome = &report.scenarios[0];
        let single = outcome
            .checks
            .iter()
            .find(|check| check.name == "rollup_single_runner")
            .expect("single runner check");
        assert_eq!(single.status, CheckStatus::Pass, "{single:?}");
        let insights = outcome
            .checks
            .iter()
            .find(|check| check.name == "insights_query_p99")
            .expect("insights marker");
        assert_eq!(insights.status, CheckStatus::NotRun);
        // The overall run stays non-green while the C14 marker remains.
        assert_eq!(report.aggregate.exit_code, 2);
    }

    #[tokio::test]
    async fn reconnect_churn_meets_detection_limit() {
        let config = config_for(
            "scenario = \"reconnect_churn\"\nagents = 5\nparallelism = 2\nchurn_percent = 40\ncycles = 1\ninterval_secs = 1\ndetection_limit_secs = 30\n",
        );
        let report = run_with(FakeDriver::default(), &config).await;
        let outcome = &report.scenarios[0];
        let detection = outcome
            .checks
            .iter()
            .find(|check| check.name == "disconnect_detection_p99")
            .expect("detection check");
        assert_eq!(detection.status, CheckStatus::Pass, "{outcome:?}");
        assert_eq!(outcome.cleanup.released, 5);
    }

    #[tokio::test]
    async fn missing_agent_control_blocks_churn() {
        let options = FakeOptions {
            agent_control: false,
            ..FakeOptions::default()
        };
        let config = config_for(
            "scenario = \"reconnect_churn\"\nagents = 2\nparallelism = 2\ncycles = 1\ninterval_secs = 1\n",
        );
        let report = run_with(FakeDriver::new(options), &config).await;
        assert_eq!(report.aggregate.status, CheckStatus::Blocked);
        assert_eq!(report.aggregate.exit_code, 2);
    }

    #[tokio::test]
    async fn report_environment_carries_versioned_metadata() {
        let raw = "schema_version = 1\nscale = \"pr\"\n\n[target]\nbase_url = \"http://127.0.0.1:3001\"\ntemplate_id = \"01950000-0000-7000-8000-000000000000\"\n\n[params]\nscenario = \"connect_storm\"\nworkspaces = 1\nparallelism = 1\nconnect_window_secs = 5\nhold_secs = 0\n";
        let config = Config::from_toml_str(raw).expect("target config");
        let report = run_with(FakeDriver::default(), &config).await;
        assert_eq!(report.schema_version, crate::report::RESULT_SCHEMA_VERSION);
        assert_eq!(
            report.environment.harness_version,
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(report.environment.scale, "pr");
        assert_eq!(
            report.environment.base_url.as_deref(),
            Some("http://127.0.0.1:3001")
        );
        assert_eq!(report.environment.run_tag.len(), 8);
        assert!(report.environment.finished_at >= report.environment.started_at);
        let json: serde_json::Value = serde_json::from_str(&report.to_json_string()).expect("json");
        assert_eq!(
            json["environment"]["config_hash"],
            serde_json::json!(report.environment.config_hash)
        );
    }
}

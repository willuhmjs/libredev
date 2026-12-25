//! Two-phase graceful shutdown with a strict order (spec 07 "Graceful
//! shutdown"; the workspace is usually killed ~10s after the signal, so the
//! sequence is load-bearing). `remain`-class work keeps running on the live
//! connection until its bounded wait expires.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use libredev_agent_api::{AgentLifecycle, CloseRequest, ScriptSpec, ScriptStage, ScriptStatus};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::api::AgentApi;
use crate::connreport::ConnReporter;
use crate::lifecycle::LifecycleQueue;
use crate::localapi::LocalApi;
use crate::logs::LogSender;
use crate::mesh::MeshParticipant;
use crate::ptyhost::PtyHost;
use crate::scripts::ScriptRunner;

/// Ordered close steps (spec 07 reference numbering collapsed to the ten
/// observable steps libredev emits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownStep {
    SetShuttingDown,
    DrainSessionHosts,
    StopClass,
    StopScripts,
    TerminalLifecycle,
    AwaitLifecycleAck,
    AwaitConnReports,
    AwaitLogDrain,
    ForceCancel,
    TeardownAndClose,
}

/// The binding close order.
pub const SHUTDOWN_ORDER: [ShutdownStep; 10] = [
    ShutdownStep::SetShuttingDown,
    ShutdownStep::DrainSessionHosts,
    ShutdownStep::StopClass,
    ShutdownStep::StopScripts,
    ShutdownStep::TerminalLifecycle,
    ShutdownStep::AwaitLifecycleAck,
    ShutdownStep::AwaitConnReports,
    ShutdownStep::AwaitLogDrain,
    ShutdownStep::ForceCancel,
    ShutdownStep::TeardownAndClose,
];

/// Session-host drain deadline (terminals close instead of hanging).
const HOST_DRAIN: Duration = Duration::from_secs(5);
const LIFECYCLE_ACK_WAIT: Duration = Duration::from_secs(3);
const CONN_REPORT_WAIT: Duration = Duration::from_secs(2);
const LOG_DRAIN_WAIT: Duration = Duration::from_secs(2);

/// Everything the close sequence may touch.
pub struct CloseContext<'a> {
    pub api: Arc<dyn AgentApi>,
    pub epoch: u64,
    pub lifecycle: &'a Mutex<LifecycleQueue>,
    pub log_sender: &'a LogSender,
    pub conn_reporter: &'a Arc<ConnReporter>,
    pub pty: &'a PtyHost,
    pub mesh: &'a MeshParticipant,
    pub local_api: &'a LocalApi,
    /// `stop`-class cancellation signals (metadata, stats, app health, local
    /// API server).
    pub stop_class: Vec<watch::Sender<bool>>,
    pub stop_class_tasks: Vec<JoinHandle<()>>,
    pub stop_scripts: Vec<ScriptSpec>,
    pub runner: Option<&'a ScriptRunner>,
    pub cwd: PathBuf,
    pub env: Arc<HashMap<String, String>>,
    pub exit_code: i32,
    pub reason: String,
}

/// Run the ordered close. Returns the observed step trace (equal to
/// [`SHUTDOWN_ORDER`]) and the terminal lifecycle state delivered.
pub async fn close(mut ctx: CloseContext<'_>) -> (Vec<ShutdownStep>, AgentLifecycle) {
    let mut trace = Vec::new();
    let record = |step: ShutdownStep, trace: &mut Vec<ShutdownStep>| {
        tracing::info!(?step, "shutdown step");
        trace.push(step);
    };

    // 1. Set lifecycle `shutting_down` before anything is cancelled.
    send_lifecycle(&ctx, AgentLifecycle::ShuttingDown).await;
    record(ShutdownStep::SetShuttingDown, &mut trace);

    // 2. Publish the mesh disconnect, then drain session hosts with 5s so
    //    live terminals close cleanly.
    ctx.mesh.publish_disconnect();
    let _ = tokio::time::timeout(HOST_DRAIN, ctx.pty.drain(HOST_DRAIN)).await;
    record(ShutdownStep::DrainSessionHosts, &mut trace);

    // 3. Stop the `stop` class: metadata, stats, app health, local API.
    ctx.local_api.stop().await;
    for tx in &ctx.stop_class {
        let _ = tx.send(true);
    }
    for task in &mut ctx.stop_class_tasks {
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
    record(ShutdownStep::StopClass, &mut trace);

    // 4. Run stop scripts on the surviving runtime, shipping their logs.
    let mut terminal = AgentLifecycle::Off;
    if let Some(runner) = ctx.runner {
        for spec in &ctx.stop_scripts {
            if !spec.run_on_stop {
                continue;
            }
            let outcome = runner
                .run(spec, ScriptStage::Stop, &ctx.cwd, &ctx.env)
                .await;
            match outcome.status {
                ScriptStatus::TimedOut => terminal = AgentLifecycle::ShutdownTimeout,
                ScriptStatus::Ok | ScriptStatus::PipesLeftOpen => {}
                _ => terminal = AgentLifecycle::ShutdownError,
            }
        }
    }
    record(ShutdownStep::StopScripts, &mut trace);

    // 5. Emit the terminal lifecycle state.
    send_lifecycle(&ctx, terminal).await;
    record(ShutdownStep::TerminalLifecycle, &mut trace);

    // 6. Block until the final lifecycle state is acknowledged (bounded).
    let _ = tokio::time::timeout(LIFECYCLE_ACK_WAIT, async {
        loop {
            let pending = ctx
                .lifecycle
                .lock()
                .expect("lifecycle lock poisoned")
                .pending();
            if pending.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    record(ShutdownStep::AwaitLifecycleAck, &mut trace);

    // 7. Block until pending connection reports are sent (bounded).
    let _ = tokio::time::timeout(CONN_REPORT_WAIT, ctx.conn_reporter.drain(&ctx.api)).await;
    record(ShutdownStep::AwaitConnReports, &mut trace);

    // 8. Block until the log queue is empty; whatever remains stays in the
    //    on-disk spool for the next boot to replay (bounded).
    let _ = tokio::time::timeout(LOG_DRAIN_WAIT, ctx.log_sender.flush_all()).await;
    record(ShutdownStep::AwaitLogDrain, &mut trace);

    // 9. Force-cancel everything else and reap every handle. Dropping an
    // aborted JoinHandle without awaiting it would leave teardown detached
    // from the epoch (notably for a firewall API wait that ignored stop).
    for task in &mut ctx.stop_class_tasks {
        // Step 3 may already have awaited this handle to completion. Only
        // unfinished work needs cancellation and a second teardown barrier.
        if task.is_finished() {
            continue;
        }
        task.abort();
        let _ = task.await;
    }
    record(ShutdownStep::ForceCancel, &mut trace);

    // 10. Close the mesh and announce intentional exit.
    ctx.mesh.close().await;
    let req = CloseRequest {
        epoch: ctx.epoch,
        exit_code: ctx.exit_code,
        reason: ctx.reason.clone(),
    };
    if let Err(e) = ctx.api.close(req).await {
        tracing::debug!(error = %e, "close announcement failed");
    }
    record(ShutdownStep::TeardownAndClose, &mut trace);

    (trace, terminal)
}

async fn send_lifecycle(ctx: &CloseContext<'_>, state: AgentLifecycle) {
    let req = {
        let mut queue = ctx.lifecycle.lock().expect("lifecycle lock poisoned");
        match queue.push(state) {
            Ok(Some(req)) => Some(req),
            Ok(None) => None,
            Err(e) => {
                tracing::warn!(error = %e, "lifecycle transition refused");
                None
            }
        }
    };
    let Some(req) = req else {
        return;
    };
    match tokio::time::timeout(LOG_DRAIN_WAIT, ctx.api.lifecycle(req.clone())).await {
        Ok(Ok(_)) => {
            let mut queue = ctx.lifecycle.lock().expect("lifecycle lock poisoned");
            if let Err(e) = queue.ack(&req.idempotency_key) {
                tracing::warn!(error = %e, "lifecycle ack persist failed");
            }
        }
        Ok(Err(e)) => tracing::warn!(error = %e, state = ?state, "lifecycle report failed"),
        Err(_) => tracing::warn!(state = ?state, "lifecycle report timed out"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::MockApi;
    use chrono::Utc;

    struct Fixture {
        dir: PathBuf,
        api: Arc<MockApi>,
    }

    fn fixture() -> Fixture {
        let dir =
            std::env::temp_dir().join(format!("libredev-agent-close-{}", uuid::Uuid::new_v4()));
        let api = Arc::new(MockApi::default());
        Fixture { dir, api }
    }

    async fn close_with(
        fx: &Fixture,
        stop_scripts: Vec<ScriptSpec>,
    ) -> (Vec<ShutdownStep>, AgentLifecycle) {
        let queue = Mutex::new(LifecycleQueue::open(&fx.dir).unwrap());
        let sender = Arc::new(LogSender::new(
            fx.api.clone(),
            libredev_agent_api::LogLimits::default(),
            fx.dir.join("spool"),
            1 << 20,
        ));
        let conn = Arc::new(ConnReporter::new());
        let pty = PtyHost::new();
        let mesh = MeshParticipant::new();
        let local = LocalApi::new(&fx.dir);
        let runner = ScriptRunner::new(
            fx.api.clone(),
            sender.clone(),
            fx.dir.join("logs"),
            fx.dir.join("data"),
        );
        close(CloseContext {
            api: fx.api.clone(),
            epoch: 1,
            lifecycle: &queue,
            log_sender: &sender,
            conn_reporter: &conn,
            pty: &pty,
            mesh: &mesh,
            local_api: &local,
            stop_class: Vec::new(),
            stop_class_tasks: Vec::new(),
            stop_scripts,
            runner: Some(&runner),
            cwd: std::env::temp_dir(),
            env: Arc::new(HashMap::new()),
            exit_code: 0,
            reason: "signal".to_owned(),
        })
        .await
    }

    #[tokio::test]
    async fn close_step_ordering_trace() {
        let fx = fixture();
        let (trace, terminal) = close_with(&fx, Vec::new()).await;
        assert_eq!(
            trace,
            SHUTDOWN_ORDER.to_vec(),
            "Close() must be strictly ordered"
        );
        assert_eq!(terminal, AgentLifecycle::Off);

        let calls = fx.api.lifecycle_calls();
        assert!(
            matches!(calls.first(), Some(AgentLifecycle::ShuttingDown)),
            "shutting_down is the first lifecycle state: {calls:?}"
        );
        assert!(
            matches!(calls.last(), Some(AgentLifecycle::Off)),
            "off is the terminal state: {calls:?}"
        );
        assert_eq!(fx.api.close_count(), 1, "exactly one close announcement");
        assert_eq!(fx.api.close_requests()[0].epoch, 1);
    }

    #[tokio::test]
    async fn stop_script_failure_maps_terminal_state() {
        let fx = fixture();
        let failing = ScriptSpec {
            id: "stop-1".to_owned(),
            log_source_id: "stop-src".to_owned(),
            script: "exit 7".to_owned(),
            display_name: "stop".to_owned(),
            run_on_stop: true,
            timeout_ms: 5_000,
            ..ScriptSpec::default()
        };
        let (trace, terminal) = close_with(&fx, vec![failing]).await;
        assert_eq!(trace, SHUTDOWN_ORDER.to_vec());
        assert_eq!(terminal, AgentLifecycle::ShutdownError);
        assert!(matches!(
            fx.api.lifecycle_calls().last(),
            Some(AgentLifecycle::ShutdownError)
        ));
    }

    #[tokio::test]
    async fn stop_script_timeout_maps_to_shutdown_timeout() {
        let fx = fixture();
        let slow = ScriptSpec {
            id: "stop-2".to_owned(),
            log_source_id: "stop-src".to_owned(),
            script: "sleep 30".to_owned(),
            display_name: "slow stop".to_owned(),
            run_on_stop: true,
            timeout_ms: 200,
            ..ScriptSpec::default()
        };
        let (_trace, terminal) = close_with(&fx, vec![slow]).await;
        assert_eq!(terminal, AgentLifecycle::ShutdownTimeout);
    }

    #[test]
    fn changed_at_is_recent_and_keys_unique() {
        // Sanity for the idempotency keys the control plane dedupes on.
        let dir =
            std::env::temp_dir().join(format!("libredev-agent-lckey-{}", uuid::Uuid::new_v4()));
        let mut q = LifecycleQueue::open(&dir).unwrap();
        let a = q.push(AgentLifecycle::Created).unwrap().unwrap();
        let b = q.push(AgentLifecycle::Starting).unwrap().unwrap();
        assert_ne!(a.idempotency_key, b.idempotency_key);
        assert!(a.changed_at <= Utc::now());
    }
}

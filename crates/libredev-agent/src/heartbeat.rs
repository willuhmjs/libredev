//! Heartbeat lease loop (spec 07: unlike the reference, `libredev` renews an
//! explicit lease; the control plane flips the agent to `disconnected` when it
//! expires, and the response's `control` value drives agent behavior).

use std::sync::Arc;

use libredev_agent_api::{HeartbeatControl, HeartbeatRequest, HeartbeatResponse};
use tokio::sync::{mpsc, watch};
use tokio::time::{Duration, Instant};

use crate::api::{AgentApi, ApiError, REQUEST_TIMEOUT};

/// Two failed heartbeat intervals fail the epoch.
const LEASE_FAILURES: u32 = 2;

/// Errors ending an epoch from the heartbeat loop.
#[derive(Debug, thiserror::Error)]
pub enum HeartbeatError {
    #[error("heartbeat lease lost: {consecutive} consecutive failures")]
    LeaseLost { consecutive: u32 },
    #[error("stale epoch")]
    StaleEpoch,
}

/// Jitter a server-provided interval by +/- 10%.
#[must_use]
pub fn jitter_interval(interval: Duration) -> Duration {
    let unit = {
        let mut buf = [0u8; 4];
        if getrandom::fill(&mut buf).is_ok() {
            f64::from(u32::from_be_bytes(buf)) / f64::from(u32::MAX)
        } else {
            0.5
        }
    };
    let secs = interval.as_secs_f64() * (0.9 + 0.2 * unit);
    Duration::from_secs_f64(secs.max(0.05))
}

/// Wait until cancellation is requested or the sender disappears. Sender loss
/// is a stop signal so an abandoned task cannot continue reporting forever.
async fn wait_for_stop(stop: &mut watch::Receiver<bool>) {
    loop {
        if *stop.borrow_and_update() {
            return;
        }
        if stop.changed().await.is_err() {
            return;
        }
    }
}

/// Drive `POST /heartbeat` until the lease is lost, shutdown arrives, the stop
/// sender disappears, the control receiver closes, or the server orders a
/// reconnect. Each attempt is bounded by the current interval and the HTTP
/// client's total request budget; timeouts count as lease failures.
pub async fn run(
    api: Arc<dyn AgentApi>,
    epoch: u64,
    initial_interval: Duration,
    started: Instant,
    mut stop: watch::Receiver<bool>,
    control_tx: mpsc::UnboundedSender<HeartbeatControl>,
) -> Result<(), HeartbeatError> {
    let mut interval = jitter_interval(initial_interval);
    let mut seq: u64 = 0;
    let mut consecutive_failures: u32 = 0;
    let mut last_control_ack: Option<String> = None;
    loop {
        tokio::select! {
            () = wait_for_stop(&mut stop) => return Ok(()),
            () = control_tx.closed() => return Ok(()),
            () = tokio::time::sleep(interval) => {}
        }
        seq += 1;
        let req = HeartbeatRequest {
            epoch,
            seq,
            uptime_ms: i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
            last_control_ack: last_control_ack.clone(),
        };
        let result = tokio::select! {
            () = wait_for_stop(&mut stop) => return Ok(()),
            () = control_tx.closed() => return Ok(()),
            result = tokio::time::timeout(interval.min(REQUEST_TIMEOUT), api.heartbeat(req)) => {
                result.unwrap_or_else(|_| {
                    Err(ApiError::Transport("heartbeat request timed out".to_owned()))
                })
            }
        };
        match result {
            Ok(HeartbeatResponse {
                next_interval_ms,
                control,
                control_payload: _,
            }) => {
                consecutive_failures = 0;
                if next_interval_ms > 0 {
                    interval = jitter_interval(Duration::from_millis(
                        u64::try_from(next_interval_ms).unwrap_or(20_000),
                    ));
                }
                if control != HeartbeatControl::None {
                    last_control_ack = Some(format!("seq-{seq}"));
                    if control_tx.send(control).is_err() {
                        return Ok(());
                    }
                    if control == HeartbeatControl::Reconnect {
                        return Ok(());
                    }
                }
            }
            Err(ApiError::StaleEpoch) => return Err(HeartbeatError::StaleEpoch),
            Err(e) => {
                consecutive_failures += 1;
                tracing::warn!(consecutive_failures, error = %e, "heartbeat failed");
                if consecutive_failures >= LEASE_FAILURES {
                    return Err(HeartbeatError::LeaseLost {
                        consecutive: consecutive_failures,
                    });
                }
            }
        }
    }
}

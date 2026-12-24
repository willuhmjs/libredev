//! App health prober: GET each app's healthcheck URL on its interval, count
//! consecutive failures against the threshold, and batch the results
//! (spec 07 "App health"). `stop` class.

use std::collections::HashMap;
use std::sync::Arc;

use libredev_agent_api::{AppHealth, AppHealthReport, AppHealthRequest, AppHealthcheck, AppSpec};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Duration;

use crate::api::AgentApi;

const DEFAULT_INTERVAL: Duration = Duration::from_secs(5);

struct ProbeState {
    failures: u32,
    health: AppHealth,
}

/// Loop probing every app with a healthcheck. Apps without one report
/// `disabled` once. Due probes run concurrently and each is bounded by its own
/// interval. Ends when `stop` fires.
#[allow(
    clippy::too_many_lines,
    reason = "probe scheduling and result folding share one state machine"
)]
pub async fn run(
    api: Arc<dyn AgentApi>,
    http: reqwest::Client,
    apps: Vec<AppSpec>,
    mut stop: watch::Receiver<bool>,
) {
    let mut states: HashMap<String, ProbeState> = HashMap::new();
    let probed: Vec<AppSpec> = apps
        .iter()
        .filter(|app| app.healthcheck.is_some())
        .cloned()
        .collect();
    let disabled: Vec<AppHealthReport> = apps
        .iter()
        .filter(|app| app.healthcheck.is_none())
        .map(|app| AppHealthReport {
            app_id: app.id.clone(),
            health: AppHealth::Disabled,
            reason: None,
        })
        .collect();
    if !disabled.is_empty() {
        let _ = api.app_health(AppHealthRequest { healths: disabled }).await;
    }
    if probed.is_empty() {
        loop {
            if stop.changed().await.is_err() || *stop.borrow() {
                return;
            }
        }
    }

    let initializing: Vec<AppHealthReport> = probed
        .iter()
        .map(|app| AppHealthReport {
            app_id: app.id.clone(),
            health: AppHealth::Initializing,
            reason: None,
        })
        .collect();
    let _ = api
        .app_health(AppHealthRequest {
            healths: initializing,
        })
        .await;

    for app in &probed {
        states.entry(app.id.clone()).or_insert(ProbeState {
            failures: 0,
            health: AppHealth::Initializing,
        });
    }

    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_probe: HashMap<String, tokio::time::Instant> = HashMap::new();
    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
            }
            _ = ticker.tick() => {}
        }

        let now = tokio::time::Instant::now();
        let mut jobs = JoinSet::new();
        for app in &probed {
            let healthcheck = app.healthcheck.as_ref().expect("filtered above");
            let interval = health_interval(healthcheck);
            if last_probe
                .get(&app.id)
                .is_some_and(|last| now.duration_since(*last) < interval)
            {
                continue;
            }
            last_probe.insert(app.id.clone(), now);
            let http = http.clone();
            let healthcheck = healthcheck.clone();
            let app_id = app.id.clone();
            let threshold = healthcheck.failure_threshold.max(1);
            jobs.spawn(async move {
                let result = probe(&http, &healthcheck).await;
                (app_id, threshold, result)
            });
        }

        let mut reports = Vec::new();
        while let Some(joined) = jobs.join_next().await {
            let Ok((app_id, threshold, result)) = joined else {
                tracing::debug!("app health probe task failed");
                continue;
            };
            let state = states.get_mut(&app_id).expect("primed above");
            let reason = match result {
                Ok(()) => {
                    state.failures = 0;
                    state.health = AppHealth::Healthy;
                    None
                }
                Err(error) => {
                    state.failures = state.failures.saturating_add(1);
                    if state.failures >= threshold {
                        state.health = AppHealth::Unhealthy;
                    }
                    Some(error)
                }
            };
            reports.push(AppHealthReport {
                app_id,
                health: state.health,
                reason,
            });
        }
        if !reports.is_empty() {
            if let Err(error) = api.app_health(AppHealthRequest { healths: reports }).await {
                tracing::debug!(%error, "app health report failed");
            }
        }
    }
}

fn health_interval(healthcheck: &AppHealthcheck) -> Duration {
    if healthcheck.interval_ms <= 0 {
        DEFAULT_INTERVAL
    } else {
        Duration::from_millis(u64::try_from(healthcheck.interval_ms).unwrap_or(5_000))
            .max(Duration::from_millis(1))
    }
}

async fn probe(http: &reqwest::Client, healthcheck: &AppHealthcheck) -> Result<(), String> {
    let interval = health_interval(healthcheck);
    let mut request = http.get(&healthcheck.url);
    for (name, value) in &healthcheck.headers {
        // Typed header construction is the last injection guard: names or
        // values the HTTP library rejects are skipped, and the log line
        // names the header without ever quoting its value.
        if let (Ok(name), Ok(value)) = (
            reqwest::header::HeaderName::from_bytes(name.as_bytes()),
            reqwest::header::HeaderValue::from_str(value),
        ) {
            request = request.header(name, value);
        } else {
            tracing::debug!(header = %name, "skipping malformed healthcheck header");
        }
    }
    match tokio::time::timeout(interval, request.send()).await {
        Ok(Ok(response)) if response.status().is_success() => Ok(()),
        Ok(Ok(response)) => Err(format!("healthcheck returned {}", response.status())),
        Ok(Err(error)) => Err(format!("healthcheck request failed: {error}")),
        Err(_) => Err(format!(
            "healthcheck timed out after {} ms",
            interval.as_millis()
        )),
    }
}

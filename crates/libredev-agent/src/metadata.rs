//! Metadata collectors: per-key intervals, at most one in-flight collection
//! per key (skip rather than queue), concurrent collection, and batched reports
//! (spec 07 "Metadata"). `stop` class.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use libredev_agent_api::{
    LogLevel, MetadataCollector, MetadataReport, MetadataRequest, ScriptSpec, ScriptStage,
    ScriptStatus,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Duration;

use crate::api::AgentApi;
use crate::logs::LogSender;
use crate::scripts::ScriptRunner;

const REPORT_BUDGET: Duration = Duration::from_secs(30);
const DEFAULT_ONCE_TIMEOUT_MS: i64 = 5_000;

/// Collector key state.
struct CollectorState {
    last_run: Option<tokio::time::Instant>,
    in_flight: Option<JoinHandle<MetadataReport>>,
}

pub struct MetadataReporter {
    runner: Arc<ScriptRunner>,
    #[allow(dead_code)]
    sender: Arc<LogSender>,
    clock_offset_ms: i64,
    state: HashMap<String, CollectorState>,
    pending_reports: BTreeMap<String, MetadataReport>,
    script_data_dir: PathBuf,
}

impl MetadataReporter {
    #[must_use]
    pub fn new(
        runner: Arc<ScriptRunner>,
        sender: Arc<LogSender>,
        clock_offset_ms: i64,
        script_data_dir: PathBuf,
    ) -> Self {
        Self {
            runner,
            sender,
            clock_offset_ms,
            state: HashMap::new(),
            pending_reports: BTreeMap::new(),
            script_data_dir,
        }
    }

    /// Drop cached keys and cancel work removed by a new manifest so the map
    /// cannot grow unboundedly or overlap a later collector with the same key.
    pub fn retain_keys(&mut self, collectors: &[MetadataCollector]) {
        let keep: std::collections::HashSet<&str> =
            collectors.iter().map(|c| c.key.as_str()).collect();
        self.state.retain(|key, state| {
            let retain = keep.contains(key.as_str());
            if !retain {
                if let Some(task) = state.in_flight.take() {
                    task.abort();
                }
            }
            retain
        });
        self.pending_reports
            .retain(|key, _| keep.contains(key.as_str()));
    }

    /// Reap finished collectors, launch every newly due collector without
    /// waiting for its peers, and batch completed results. A slow collector
    /// remains in flight across ticks and subsequent ticks skip that key.
    pub async fn tick(
        &mut self,
        api: &Arc<dyn AgentApi>,
        collectors: &[MetadataCollector],
        cwd: &std::path::Path,
        env: &HashMap<String, String>,
    ) {
        self.retain_keys(collectors);
        self.reap_finished().await;

        for collector in collectors {
            if self
                .state
                .get(&collector.key)
                .is_some_and(|state| state.in_flight.is_some())
            {
                continue;
            }
            let once = collector.interval_ms <= 0;
            if once && self.state.contains_key(&collector.key) {
                continue;
            }
            let interval = Duration::from_millis(u64::try_from(collector.interval_ms).unwrap_or(0));
            let due = self
                .state
                .get(&collector.key)
                .and_then(|state| state.last_run)
                .is_none_or(|last| last.elapsed() >= interval);
            if !due {
                continue;
            }

            let spec = ScriptSpec {
                id: format!("metadata:{}", collector.key),
                log_source_id: format!("metadata-{}", collector.key),
                script: collector.script.clone(),
                display_name: collector.display_name.clone(),
                timeout_ms: collector_timeout_ms(collector),
                ..ScriptSpec::default()
            };
            let runner = Arc::clone(&self.runner);
            let cwd = cwd.to_path_buf();
            let env = env.clone();
            let collector = collector.clone();
            let collector_key = collector.key.clone();
            let clock_offset_ms = self.clock_offset_ms;
            let task = tokio::spawn(async move {
                let outcome = runner.run(&spec, ScriptStage::Cron, &cwd, &env).await;
                metadata_report(&collector, outcome, clock_offset_ms)
            });
            self.state
                .entry(collector_key)
                .or_insert(CollectorState {
                    last_run: None,
                    in_flight: None,
                })
                .in_flight = Some(task);
        }

        self.send_pending(api).await;
    }

    async fn reap_finished(&mut self) {
        let finished: Vec<String> = self
            .state
            .iter()
            .filter(|(_, state)| {
                state
                    .in_flight
                    .as_ref()
                    .is_some_and(JoinHandle::is_finished)
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in finished {
            let task = self
                .state
                .get_mut(&key)
                .and_then(|state| state.in_flight.take());
            let Some(task) = task else {
                continue;
            };
            let report = match task.await {
                Ok(report) => report,
                Err(error) => MetadataReport {
                    key: key.clone(),
                    collected_at: Utc::now(),
                    age_ms: self.clock_offset_ms.saturating_abs(),
                    value: None,
                    error: Some(format!("collector task failed: {error}")),
                },
            };
            if let Some(state) = self.state.get_mut(&key) {
                state.last_run = Some(tokio::time::Instant::now());
            }
            self.pending_reports.insert(key, report);
        }
    }

    async fn send_pending(&mut self, api: &Arc<dyn AgentApi>) {
        if self.pending_reports.is_empty() {
            return;
        }
        let reports: Vec<MetadataReport> = std::mem::take(&mut self.pending_reports)
            .into_values()
            .collect();
        let result = tokio::time::timeout(
            REPORT_BUDGET,
            api.metadata(MetadataRequest {
                metadata: reports.clone(),
            }),
        )
        .await;
        match result {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                self.requeue(reports);
                tracing::debug!(%error, "metadata report failed; retrying next tick");
            }
            Err(_) => {
                self.requeue(reports);
                tracing::debug!("metadata report timed out; retrying next tick");
            }
        }
    }

    fn requeue(&mut self, reports: Vec<MetadataReport>) {
        for report in reports {
            self.pending_reports
                .entry(report.key.clone())
                .or_insert(report);
        }
    }

    /// Loop wrapper: 1s ticker. Ends when `stop` fires.
    #[allow(clippy::too_many_arguments)]
    pub async fn run(
        mut self,
        api: Arc<dyn AgentApi>,
        collectors: Arc<std::sync::Mutex<Vec<MetadataCollector>>>,
        cwd: PathBuf,
        env: Arc<HashMap<String, String>>,
        mut stop: watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return;
                    }
                }
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            let current = collectors.lock().expect("collectors lock poisoned").clone();
            self.tick(&api, &current, &cwd, &env).await;
        }
    }

    #[must_use]
    pub fn script_data_dir(&self) -> &PathBuf {
        &self.script_data_dir
    }

    #[must_use]
    pub fn log_level() -> LogLevel {
        LogLevel::Debug
    }
}

impl Drop for MetadataReporter {
    fn drop(&mut self) {
        for state in self.state.values_mut() {
            if let Some(task) = state.in_flight.take() {
                task.abort();
            }
        }
    }
}

fn collector_timeout_ms(collector: &MetadataCollector) -> i64 {
    if collector.timeout_ms > 0 {
        collector.timeout_ms
    } else if collector.interval_ms > 0 {
        collector.interval_ms.clamp(1, 60_000)
    } else {
        DEFAULT_ONCE_TIMEOUT_MS
    }
}

fn metadata_report(
    collector: &MetadataCollector,
    outcome: crate::scripts::ScriptOutcome,
    clock_offset_ms: i64,
) -> MetadataReport {
    let mut errors = Vec::new();
    if outcome.status != ScriptStatus::Ok {
        errors.push(format!("collector exited with {:?}", outcome.status));
    }
    if outcome.output_truncated {
        errors.push("collector output exceeded 10 KiB and was truncated".to_owned());
    }
    let value = (outcome.status == ScriptStatus::Ok || !outcome.output.is_empty())
        .then_some(outcome.output);
    MetadataReport {
        key: collector.key.clone(),
        collected_at: Utc::now(),
        age_ms: clock_offset_ms.saturating_abs(),
        value,
        error: (!errors.is_empty()).then(|| errors.join("; ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripts::ScriptOutcome;

    fn collector() -> MetadataCollector {
        MetadataCollector {
            display_name: "disk".to_owned(),
            key: "disk".to_owned(),
            script: "df".to_owned(),
            interval_ms: 60_000,
            timeout_ms: 5_000,
        }
    }

    #[test]
    fn clock_offset_becomes_report_age() {
        let outcome = ScriptOutcome {
            status: ScriptStatus::Ok,
            exit_code: Some(0),
            output: "42%".to_owned(),
            output_truncated: false,
        };
        let report = metadata_report(&collector(), outcome, -2_500);
        assert_eq!(report.age_ms, 2_500, "age_ms is the absolute offset");
        assert_eq!(report.value.as_deref(), Some("42%"));
        assert_eq!(report.error, None);

        let aligned = metadata_report(
            &collector(),
            ScriptOutcome {
                status: ScriptStatus::Ok,
                exit_code: Some(0),
                output: "42%".to_owned(),
                output_truncated: false,
            },
            0,
        );
        assert_eq!(aligned.age_ms, 0);
    }

    #[test]
    fn failed_collector_keeps_output_and_records_errors() {
        let outcome = ScriptOutcome {
            status: ScriptStatus::ExitFailure,
            exit_code: Some(7),
            output: "partial".to_owned(),
            output_truncated: true,
        };
        let report = metadata_report(&collector(), outcome, 1_000);
        assert_eq!(report.age_ms, 1_000);
        assert_eq!(report.value.as_deref(), Some("partial"));
        let error = report.error.expect("failure must be reported");
        assert!(error.contains("ExitFailure"), "{error}");
        assert!(error.contains("truncated"), "{error}");
    }
}

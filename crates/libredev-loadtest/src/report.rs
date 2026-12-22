//! Threshold evaluation and the versioned result document.
//!
//! Evaluation rules are the C14 contract: a measured value is compared to
//! its threshold (`PASS`/`FAIL`), a check whose product dependency does not
//! exist is `NOT RUN` with a `BLOCKED - C14` note, and a check that could
//! not obtain a measurement is `BLOCKED`. Nothing missing ever reports
//! green: the aggregate exit code is nonzero on any `FAIL` or `BLOCKED`.

use crate::config::ScenarioId;
use crate::metrics::MetricSummary;
use crate::setup::CleanupReport;
use serde::Serialize;
use std::collections::BTreeMap;

/// Result-document schema version; `e2e/load/result.schema.json` tracks it.
pub const RESULT_SCHEMA_VERSION: u32 = 1;

/// Comparison a threshold applies to an observed value.
#[derive(Debug, Clone, Copy)]
pub enum Comparator {
    Lt,
    Lte,
    Gt,
    Gte,
    Eq,
}

impl Comparator {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Lt => "<",
            Self::Lte => "<=",
            Self::Gt => ">",
            Self::Gte => ">=",
            Self::Eq => "==",
        }
    }

    #[must_use]
    pub fn holds(self, observed: f64, limit: f64) -> bool {
        match self {
            Self::Lt => observed < limit,
            Self::Lte => observed <= limit,
            Self::Gt => observed > limit,
            Self::Gte => observed >= limit,
            Self::Eq => (observed - limit).abs() < f64::EPSILON,
        }
    }
}

/// What a check's observation comes from, which decides how a missing
/// measurement is reported.
#[derive(Debug, Clone)]
pub enum CheckSource {
    /// Real product behavior under real load.
    Measured,
    /// Harness-generated pubsub load, clearly not product evidence (C14).
    SyntheticOnly,
    /// The product dependency does not exist yet; never executable.
    Unsupported {
        /// Short noun phrase naming the missing product area.
        note: &'static str,
    },
}

/// One declared threshold of a scenario.
#[derive(Debug, Clone)]
pub struct ThresholdCheck {
    pub name: &'static str,
    pub comparator: Comparator,
    pub limit: f64,
    pub unit: &'static str,
    pub source: CheckSource,
}

impl ThresholdCheck {
    #[must_use]
    pub fn measured(
        name: &'static str,
        comparator: Comparator,
        limit: f64,
        unit: &'static str,
    ) -> Self {
        Self {
            name,
            comparator,
            limit,
            unit,
            source: CheckSource::Measured,
        }
    }

    #[must_use]
    pub fn synthetic(
        name: &'static str,
        comparator: Comparator,
        limit: f64,
        unit: &'static str,
    ) -> Self {
        Self {
            name,
            comparator,
            limit,
            unit,
            source: CheckSource::SyntheticOnly,
        }
    }

    #[must_use]
    pub fn unsupported(name: &'static str, note: &'static str) -> Self {
        Self {
            name,
            comparator: Comparator::Eq,
            limit: 0.0,
            unit: "",
            source: CheckSource::Unsupported { note },
        }
    }
}

/// Per-check or per-scenario verdict. `NotRun` only exists on checks (an
/// unsupported product dependency); at scenario level it aggregates into
/// `Blocked`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckStatus {
    Pass,
    Fail,
    Blocked,
    NotRun,
}

/// One evaluated check, serialized verbatim into the result document.
#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub name: String,
    /// Human-readable threshold, e.g. `<= 30 s`.
    pub threshold: String,
    pub observed: Option<f64>,
    pub status: CheckStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// C14 label for unsupported product dependencies (spec 31 C14 interim
/// wording; the brief's `NOT RUN - unsupported product dependency`).
pub const C14_NOT_RUN_PREFIX: &str = "BLOCKED - C14: NOT RUN - unsupported product dependency";

/// Evaluate one declared check against its (possibly missing) observation.
#[must_use]
pub fn evaluate(check: &ThresholdCheck, observed: Option<f64>) -> CheckResult {
    let threshold = if check.unit.is_empty() {
        format!("{} {}", check.comparator.label(), check.limit)
    } else {
        format!(
            "{} {} {}",
            check.comparator.label(),
            check.limit,
            check.unit
        )
    };
    let base = CheckResult {
        name: check.name.to_owned(),
        threshold,
        observed,
        status: CheckStatus::Blocked,
        detail: None,
    };
    match (&check.source, observed) {
        (CheckSource::Unsupported { note }, _) => CheckResult {
            status: CheckStatus::NotRun,
            detail: Some(format!("{C14_NOT_RUN_PREFIX}: {note}")),
            ..base
        },
        (_, None) => CheckResult {
            detail: Some(match &check.source {
                CheckSource::SyntheticOnly => {
                    "no synthetic measurement produced (missing driver capability); never green"
                        .to_owned()
                }
                _ => "no measurement: missing dependency or collection failure; never green"
                    .to_owned(),
            }),
            ..base
        },
        (CheckSource::Measured | CheckSource::SyntheticOnly, Some(value)) => CheckResult {
            status: if check.comparator.holds(value, check.limit) {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            detail: matches!(check.source, CheckSource::SyntheticOnly)
                .then(|| "synthetic pubsub only - not product evidence".to_owned()),
            ..base
        },
    }
}

/// A check that could not be attempted because a prerequisite was absent
/// (chaos hook unconfigured, agent-control endpoints not live, ...).
#[must_use]
pub fn blocked_check(check: &ThresholdCheck, reason: &str) -> CheckResult {
    CheckResult {
        name: check.name.to_owned(),
        threshold: if check.unit.is_empty() {
            format!("{} {}", check.comparator.label(), check.limit)
        } else {
            format!(
                "{} {} {}",
                check.comparator.label(),
                check.limit,
                check.unit
            )
        },
        observed: None,
        status: CheckStatus::Blocked,
        detail: Some(format!("blocked before execution: {reason}")),
    }
}

/// Manual `CheckResult` construction for harness-internal verdicts.
#[must_use]
pub fn direct_check(name: &str, pass: bool, detail: Option<String>) -> CheckResult {
    CheckResult {
        name: name.to_owned(),
        threshold: "expected condition".to_owned(),
        observed: Some(if pass { 1.0 } else { 0.0 }),
        status: if pass {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        detail,
    }
}

/// Worst-of aggregation: any Fail wins, else any non-green wins.
#[must_use]
pub fn status_of(checks: &[CheckResult], error: Option<&str>) -> CheckStatus {
    if checks.iter().any(|check| check.status == CheckStatus::Fail) {
        return CheckStatus::Fail;
    }
    if error.is_some()
        || checks
            .iter()
            .any(|check| matches!(check.status, CheckStatus::Blocked | CheckStatus::NotRun))
    {
        return CheckStatus::Blocked;
    }
    CheckStatus::Pass
}

/// Exit code contract: PASS is the only green outcome (brief R5.4: "a
/// missing dependency produces a nonzero incomplete result, not a green
/// report").
#[must_use]
pub fn exit_code_for(status: CheckStatus) -> i32 {
    match status {
        CheckStatus::Pass => 0,
        CheckStatus::Fail => 1,
        CheckStatus::Blocked | CheckStatus::NotRun => 2,
    }
}

/// How much of a scenario's declared coverage actually executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    Complete,
    Partial,
    Blocked,
}

/// Finalized verdict for one scenario run.
#[derive(Debug, Clone, Serialize)]
pub struct ScenarioOutcome {
    pub scenario: String,
    pub scale: String,
    pub status: CheckStatus,
    pub coverage: Coverage,
    pub checks: Vec<CheckResult>,
    pub metrics: BTreeMap<String, MetricSummary>,
    pub cleanup: CleanupReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ScenarioOutcome {
    /// Derive the final outcome from evaluated checks, metrics, cleanup,
    /// and an optional abort error. Coverage follows the C14 rule: pass is
    /// complete, anything non-green with green parts is partial, and a
    /// scenario where nothing executable ran is blocked.
    #[must_use]
    pub fn finalize(
        scenario: ScenarioId,
        scale: &str,
        checks: Vec<CheckResult>,
        metrics: BTreeMap<String, MetricSummary>,
        cleanup: CleanupReport,
        error: Option<String>,
    ) -> Self {
        let status = status_of(&checks, error.as_deref());
        let coverage = if status == CheckStatus::Pass {
            Coverage::Complete
        } else {
            let any_green = checks.iter().any(|check| check.status == CheckStatus::Pass);
            if any_green {
                Coverage::Partial
            } else {
                Coverage::Blocked
            }
        };
        Self {
            scenario: scenario.to_string(),
            scale: scale.to_owned(),
            status,
            coverage,
            checks,
            metrics,
            cleanup,
            error,
        }
    }
}

/// Versioned environment metadata every result document carries (brief
/// R5.4: build digest + config hash + scale label).
#[derive(Debug, Clone, Serialize)]
pub struct EnvironmentMetadata {
    pub harness_version: &'static str,
    /// Build digest under test (`--digest` / `LIBREDEV_LOADTEST_BUILD_DIGEST`).
    pub build_digest: String,
    /// `sha256:...` over the canonical config JSON.
    pub config_hash: String,
    pub config_path: Option<String>,
    pub scenario: String,
    pub scale: String,
    pub base_url: Option<String>,
    pub run_tag: String,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub finished_at: chrono::DateTime<chrono::Utc>,
}

/// Aggregate verdict over all scenarios in one run.
#[derive(Debug, Clone, Serialize)]
pub struct Aggregate {
    pub status: CheckStatus,
    pub exit_code: i32,
}

/// The result document (schema: `e2e/load/result.schema.json`).
#[derive(Debug, Clone, Serialize)]
pub struct RunReport {
    pub schema_version: u32,
    pub environment: EnvironmentMetadata,
    pub aggregate: Aggregate,
    pub scenarios: Vec<ScenarioOutcome>,
}

impl RunReport {
    #[must_use]
    pub fn new(environment: EnvironmentMetadata, scenarios: Vec<ScenarioOutcome>) -> Self {
        let worst = scenarios
            .iter()
            .map(|outcome| outcome.status)
            .max_by_key(|status| match status {
                CheckStatus::Pass => 0,
                CheckStatus::Blocked | CheckStatus::NotRun => 1,
                CheckStatus::Fail => 2,
            })
            .unwrap_or(CheckStatus::Blocked);
        let aggregate = Aggregate {
            status: worst,
            exit_code: exit_code_for(worst),
        };
        Self {
            schema_version: RESULT_SCHEMA_VERSION,
            environment,
            aggregate,
            scenarios,
        }
    }

    /// Pretty JSON for the `--output` file (the schema-tracked artifact).
    #[must_use]
    pub fn to_json_string(&self) -> String {
        serde_json::to_string_pretty(self)
            .unwrap_or_else(|err| format!("{{\"serialization_error\": \"{err}\"}}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn measured_lte(name: &'static str, limit: f64) -> ThresholdCheck {
        ThresholdCheck::measured(name, Comparator::Lte, limit, "s")
    }

    #[test]
    fn measured_checks_pass_and_fail_on_value() {
        let check = measured_lte("latency", 30.0);
        let pass = evaluate(&check, Some(29.9));
        assert_eq!(pass.status, CheckStatus::Pass);
        let fail = evaluate(&check, Some(30.1));
        assert_eq!(fail.status, CheckStatus::Fail);
        assert_eq!(fail.threshold, "<= 30 s");
    }

    #[test]
    fn missing_measurement_is_blocked_never_green() {
        let check = measured_lte("pubsub_rtt_p99_ms", 150.0);
        let result = evaluate(&check, None);
        assert_eq!(result.status, CheckStatus::Blocked);
        assert!(result.observed.is_none());
        let detail = result.detail.as_ref().expect("reason recorded");
        assert!(detail.contains("never green"), "{detail}");
        // And the exit code is nonzero, so CI cannot go green on it.
        let outcome = ScenarioOutcome::finalize(
            ScenarioId::ConnectStorm,
            "ga",
            vec![result],
            BTreeMap::new(),
            CleanupReport::default(),
            None,
        );
        assert_eq!(outcome.status, CheckStatus::Blocked);
        assert_eq!(exit_code_for(outcome.status), 2);
        assert_eq!(outcome.coverage, Coverage::Blocked);
    }

    #[test]
    fn unsupported_dependencies_are_not_run_with_c14_label() {
        let check = ThresholdCheck::unsupported("insights_p99_s", "insights product (C14)");
        let result = evaluate(&check, Some(1.0));
        assert_eq!(result.status, CheckStatus::NotRun);
        let detail = result.detail.expect("C14 label");
        assert!(
            detail.starts_with("BLOCKED - C14: NOT RUN - unsupported product dependency"),
            "{detail}"
        );
        assert!(detail.contains("insights product"), "{detail}");
    }

    #[test]
    fn synthetic_checks_are_labeled_synthetic() {
        let check =
            ThresholdCheck::synthetic("synthetic_fanout_overflow", Comparator::Eq, 0.0, "events");
        let result = evaluate(&check, Some(0.0));
        assert_eq!(result.status, CheckStatus::Pass);
        assert_eq!(
            result.detail.as_deref(),
            Some("synthetic pubsub only - not product evidence")
        );
    }

    #[test]
    fn scenario_status_worst_of_rules() {
        let pass = evaluate(&measured_lte("a", 1.0), Some(0.5));
        let fail = evaluate(&measured_lte("b", 1.0), Some(2.0));
        let blocked = evaluate(&measured_lte("c", 1.0), None);
        assert_eq!(
            status_of(&[pass.clone(), fail.clone()], None),
            CheckStatus::Fail
        );
        assert_eq!(
            status_of(&[pass.clone(), blocked.clone()], None),
            CheckStatus::Blocked
        );
        assert_eq!(
            status_of(std::slice::from_ref(&pass), None),
            CheckStatus::Pass
        );
        // An abort error forces Blocked even over green checks (never green
        // on an incomplete run).
        assert_eq!(
            status_of(std::slice::from_ref(&pass), Some("boom")),
            CheckStatus::Blocked
        );
    }

    #[test]
    fn exit_codes_are_nonzero_for_fail_and_blocked() {
        assert_eq!(exit_code_for(CheckStatus::Pass), 0);
        assert_eq!(exit_code_for(CheckStatus::Fail), 1);
        assert_eq!(exit_code_for(CheckStatus::Blocked), 2);
        assert_eq!(exit_code_for(CheckStatus::NotRun), 2);
    }

    #[test]
    fn report_aggregates_worst_scenario_and_version() {
        let pass = ScenarioOutcome::finalize(
            ScenarioId::ConnectStorm,
            "pr",
            vec![evaluate(&measured_lte("a", 1.0), Some(0.0))],
            BTreeMap::new(),
            CleanupReport::default(),
            None,
        );
        let blocked = ScenarioOutcome::finalize(
            ScenarioId::NotifyBurst,
            "ga",
            vec![evaluate(
                &ThresholdCheck::unsupported("e2e", "notifications (C14)"),
                None,
            )],
            BTreeMap::new(),
            CleanupReport::default(),
            None,
        );
        let environment = EnvironmentMetadata {
            harness_version: "0.1.0",
            build_digest: "sha256:deadbeef".to_owned(),
            config_hash: "sha256:cafe".to_owned(),
            config_path: None,
            scenario: "all".to_owned(),
            scale: "ga".to_owned(),
            base_url: None,
            run_tag: "abcd1234".to_owned(),
            started_at: chrono::Utc::now(),
            finished_at: chrono::Utc::now(),
        };
        let report = RunReport::new(environment, vec![pass, blocked]);
        assert_eq!(report.schema_version, RESULT_SCHEMA_VERSION);
        assert_eq!(report.aggregate.status, CheckStatus::Blocked);
        assert_eq!(report.aggregate.exit_code, 2);

        let json: serde_json::Value =
            serde_json::from_str(&report.to_json_string()).expect("report serializes to JSON");
        assert_eq!(
            json["schema_version"],
            serde_json::json!(RESULT_SCHEMA_VERSION)
        );
        assert_eq!(json["scenarios"][1]["status"], serde_json::json!("BLOCKED"));
        assert_eq!(
            json["scenarios"][1]["checks"][0]["status"],
            serde_json::json!("NOT_RUN")
        );
        assert!(
            json["scenarios"][1]["checks"][0]["detail"]
                .as_str()
                .expect("detail")
                .contains("C14")
        );
    }

    #[test]
    fn coverage_distinguishes_partial_from_blocked() {
        let green = evaluate(&measured_lte("a", 1.0), Some(0.0));
        let blocked = evaluate(&measured_lte("b", 1.0), None);
        let partial = ScenarioOutcome::finalize(
            ScenarioId::StreamFanout,
            "ga",
            vec![green, blocked],
            BTreeMap::new(),
            CleanupReport::default(),
            None,
        );
        assert_eq!(partial.coverage, Coverage::Partial);
        assert_eq!(partial.status, CheckStatus::Blocked);
    }
}

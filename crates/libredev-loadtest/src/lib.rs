//! `libredev loadtest`: the spec 21 section 3 load-test harness.
//!
//! Pipeline: setup (unique run-scoped resources) -> run (scenario body
//! against a [`LoadDriver`]) -> metrics/report (versioned result JSON with
//! C14 threshold evaluation). Exit codes: `0` PASS, `1` FAIL, `2` BLOCKED
//! (including unsupported product dependencies); anything non-zero means
//! the run is not green evidence.
//!
//! CLI wiring lives behind the `cli` feature so the harness stays usable
//! as a plain library; `libredev-cli` calls [`cli::run_cli`] with a
//! [`cli::LoadtestArgs`] variant.

// Telemetry math crosses integer/float boundaries by design (counters and
// durations feed f64 samples); precision loss beyond 2^53 is far outside
// any run's range. Docs depth on internal error/panic paths stays light.
#![allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc
)]

pub mod config;
pub mod driver;
pub mod fleet;
pub mod metrics;
pub mod report;
pub mod run;
pub mod scenario;
pub mod setup;

pub use config::{Config, ConfigError, ScenarioId, ScenarioParams};
pub use driver::{AgentControl, DriverError, DriverResult, FakeDriver, FakeOptions, LoadDriver};
pub use report::{CheckStatus, RESULT_SCHEMA_VERSION, RunReport};
pub use run::run;

#[cfg(feature = "cli")]
pub mod cli;

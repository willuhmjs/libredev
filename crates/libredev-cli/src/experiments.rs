//! Output helpers for the closed static experiment catalog.
//!
//! This module is intentionally **unregistered** in `cli/lib.rs` for the
//! current integration lane. Later registration can expose a command family
//! without changing the wire contract: JSON is the typed `ExperimentState`
//! object and table output is a stable two-row enabled/disabled rendering.

use anyhow::Result;
use libredev_client::deployment::ExperimentState;
use serde_json::{Value, json};

use crate::cli::OutputFormat;

/// Render an effective experiment snapshot in the requested output format.
///
/// # Errors
/// Returns a JSON serialization error for the JSON output branch.
pub fn render(state: &ExperimentState, output: OutputFormat) -> Result<String> {
    match output {
        OutputFormat::Json => Ok(serde_json::to_string_pretty(state)? + "\n"),
        OutputFormat::Table => Ok(render_table(state)),
    }
}

/// Stable human-readable rendering. Keep the names identical to the wire
/// catalog so scripts and support diagnostics do not invent aliases.
#[must_use]
pub fn render_table(state: &ExperimentState) -> String {
    format!(
        "fleet_build_updates: {}\nfleet_notifications: {}\n",
        if state.fleet_build_updates {
            "enabled"
        } else {
            "disabled"
        },
        if state.fleet_notifications {
            "enabled"
        } else {
            "disabled"
        },
    )
}

/// Decode the experiment object from a build-info response.
///
/// # Errors
/// Returns a decode error when the object is absent, malformed, or contains
/// keys outside the closed SDK catalog.
pub fn from_build_info(buildinfo: &Value) -> std::result::Result<ExperimentState, serde_json::Error> {
    let experiments = buildinfo
        .get("experiments")
        .cloned()
        .unwrap_or(Value::Null);
    serde_json::from_value(experiments)
}

/// Decode effective state from either the basic or full support-bundle shape.
/// The basic renderer stores the fixed projection at `server.experiments`;
/// accepting the nested build-info form also keeps older bundle producers
/// usable without copying arbitrary diagnostic fields into output.
///
/// # Errors
/// Returns a decode error when neither location contains a valid closed state.
pub fn from_support_bundle(bundle: &Value) -> std::result::Result<ExperimentState, serde_json::Error> {
    let server = bundle.get("server").cloned().unwrap_or(Value::Null);
    if server.get("experiments").is_some() {
        return serde_json::from_value(server["experiments"].clone());
    }
    let buildinfo = server.get("buildinfo").cloned().unwrap_or(Value::Null);
    from_build_info(&buildinfo)
}

/// A small fixed JSON projection useful to later command/support integration.
#[must_use]
pub fn state_json(state: &ExperimentState) -> Value {
    json!({
        "fleet_build_updates": state.fleet_build_updates,
        "fleet_notifications": state.fleet_notifications,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_and_table_helpers_keep_flags_independent() {
        let state = ExperimentState {
            fleet_build_updates: false,
            fleet_notifications: true,
        };
        let json = render(&state, OutputFormat::Json).expect("JSON output");
        let decoded: ExperimentState = serde_json::from_str(&json).expect("typed output");
        assert_eq!(decoded, state);
        let table = render(&state, OutputFormat::Table).expect("table output");
        assert!(table.contains("fleet_build_updates: disabled"));
        assert!(table.contains("fleet_notifications: enabled"));
    }

    #[test]
    fn support_projection_does_not_copy_unknown_or_secret_fields() {
        let bundle = json!({
            "server": {
                "experiments": {
                    "fleet_build_updates": false,
                    "fleet_notifications": true,
                    "token": "must-not-be-copied"
                }
            }
        });
        // The SDK's closed deserializer rejects the unknown key instead of
        // silently treating it as an enabled experiment.
        assert!(from_support_bundle(&bundle).is_err());
        let clean = json!({
            "server": {"buildinfo": {"experiments": state_json(&ExperimentState::default())}}
        });
        assert_eq!(
            from_support_bundle(&clean).expect("nested support state"),
            ExperimentState::default()
        );
    }
}

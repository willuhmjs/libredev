//! Closed static experiment catalog and effective configuration snapshots.

use libredev_config::{
    ConfigError, ConfigLoader, Experiment, ExperimentsConfig, ServerConfig, EXPERIMENT_CATALOG,
};
use serde_json::json;

#[test]
fn defaults_preserve_current_behavior_and_catalog_is_closed() {
    let config = ServerConfig::default();
    assert!(config.experiments.fleet_build_updates);
    assert!(config.experiments.fleet_notifications);
    assert_eq!(
        EXPERIMENT_CATALOG
            .iter()
            .map(|experiment| experiment.as_str())
            .collect::<Vec<_>>(),
        ["fleet_build_updates", "fleet_notifications"]
    );
    assert!(EXPERIMENT_CATALOG.iter().all(|experiment| experiment.default_enabled()));
}

#[test]
fn toml_env_and_flag_layers_toggle_each_flag_independently() {
    let from_toml = ServerConfig::from_toml_str(
        "[experiments]\nfleet_build_updates = false\n",
        None,
    )
    .expect("TOML experiment config");
    assert!(!from_toml.experiments.fleet_build_updates);
    assert!(from_toml.experiments.fleet_notifications);

    let from_env = ConfigLoader::new()
        .env("LIBREDEV_FLEET_NOTIFICATIONS", "false")
        .load()
        .expect("environment experiment config");
    assert!(from_env.experiments.fleet_build_updates);
    assert!(!from_env.experiments.fleet_notifications);

    let from_flag = ConfigLoader::new()
        .flag("fleet-build-updates", "false")
        .flag("fleet-notifications", "true")
        .load()
        .expect("flag experiment config");
    assert!(!from_flag.experiments.fleet_build_updates);
    assert!(from_flag.experiments.fleet_notifications);

    let mut independent = ExperimentsConfig::default();
    independent.set(Experiment::FleetNotifications, false);
    assert!(independent.fleet_build_updates);
    assert!(!independent.get(Experiment::FleetNotifications));
}

#[test]
fn unknown_toml_env_and_flag_keys_are_refused() {
    let toml = ServerConfig::from_toml_str(
        "[experiments]\ncoder_agents = true\n",
        None,
    )
    .expect_err("Coder-only and unknown keys must not load");
    assert!(matches!(toml, ConfigError::UnknownTomlKeys { .. }));

    let env = ConfigLoader::new()
        .env("LIBREDEV_FLEET_CODER_AGENTS", "true")
        .load()
        .expect_err("unknown environment key");
    assert!(matches!(env, ConfigError::UnknownEnvVar(_)));

    let flag = ConfigLoader::new()
        .flag("coder-agents", "true")
        .load()
        .expect_err("unknown flag");
    assert!(matches!(flag, ConfigError::UnknownFlag(_)));

    let json = serde_json::from_value::<ExperimentsConfig>(json!({
        "fleet_build_updates": true,
        "fleet_notifications": true,
        "cel_runtime_rules": [],
    }))
    .expect_err("unknown JSON experiment key");
    assert!(json.to_string().contains("unknown field"));
}

#[test]
fn reload_restart_and_replica_snapshots_round_trip_the_same_effective_state() {
    let original = ServerConfig {
        experiments: ExperimentsConfig {
            fleet_build_updates: false,
            fleet_notifications: true,
        },
        ..ServerConfig::default()
    };
    let wire = serde_json::to_value(original.experiments).expect("experiment snapshot JSON");
    let replica: ExperimentsConfig = serde_json::from_value(wire).expect("replica snapshot");
    assert_eq!(replica, original.experiments);

    let reloaded = ServerConfig::from_toml_str(
        "[experiments]\nfleet_build_updates = true\nfleet_notifications = false\n",
        None,
    )
    .expect("reloaded experiment config");
    assert!(reloaded.experiments.fleet_build_updates);
    assert!(!reloaded.experiments.fleet_notifications);
    assert_ne!(reloaded.experiments, original.experiments);
}

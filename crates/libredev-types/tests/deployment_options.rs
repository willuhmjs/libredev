//! Fail-closed semantics for the projected boolean deployment options
//! (`DeploymentConfig::browser_only`, `disable_owner_role_workspace_execution`).
//! Only an actual JSON `true` enables a policy; absent or malformed values
//! must never enable one.

use std::collections::BTreeMap;

use libredev_types::deployment::DeploymentConfig;
use serde_json::{json, Value};

const OPTIONS: [&str; 2] = [
    "browser_only",
    "disable_owner_role_workspace_execution",
];

fn config_with(name: &str, value: Value) -> DeploymentConfig {
    DeploymentConfig {
        read_only: false,
        config: BTreeMap::from([(name.to_owned(), value)]),
        options: Vec::new(),
    }
}

/// Older-server shape: no entry under the option name at all.
fn config_without(name: &str) -> DeploymentConfig {
    let config = config_with("read_only_banner", json!("hello"));
    assert!(!config.config.contains_key(name));
    config
}

/// Read the public reader for `name`, plus its sibling to prove the two
/// options never bleed into each other.
fn readers(config: &DeploymentConfig, name: &str) -> (bool, bool) {
    match name {
        "browser_only" => (
            config.browser_only(),
            config.disable_owner_role_workspace_execution(),
        ),
        _ => (
            config.disable_owner_role_workspace_execution(),
            config.browser_only(),
        ),
    }
}

#[test]
fn json_true_is_the_only_value_that_enables_a_policy() {
    for name in OPTIONS {
        let (own, other) = readers(&config_with(name, json!(true)), name);
        assert!(own, "JSON true must enable {name}");
        assert!(!other, "{name} must not enable its sibling option");
    }
}

#[test]
fn absent_option_reads_false() {
    for name in OPTIONS {
        let (own, other) = readers(&config_without(name), name);
        assert!(!own, "absence must read false for {name}");
        assert!(!other);
    }
}

#[test]
fn non_true_values_fail_closed() {
    let non_true = [
        json!(false),
        Value::Null,
        json!("true"),
        json!("false"),
        json!(""),
        json!(1),
        json!(0),
        json!(-1),
        json!(1.5),
        json!([]),
        json!([true]),
        json!({}),
        json!({ "value": true }),
    ];
    for name in OPTIONS {
        for value in &non_true {
            let (own, other) = readers(&config_with(name, value.clone()), name);
            assert!(!own, "{value:?} must not enable {name}");
            assert!(!other, "{value:?} must not enable the sibling option");
        }
    }
}

#[test]
fn both_public_readers_report_together_when_both_true() {
    let both = DeploymentConfig {
        read_only: false,
        config: BTreeMap::from([
            ("browser_only".to_owned(), json!(true)),
            (
                "disable_owner_role_workspace_execution".to_owned(),
                json!(true),
            ),
        ]),
        options: Vec::new(),
    };
    assert!(both.browser_only());
    assert!(both.disable_owner_role_workspace_execution());
}

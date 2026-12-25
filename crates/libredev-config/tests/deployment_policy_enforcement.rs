//! Deployment-policy enforcement, configuration layer: the pair
//! `disable_password_auth` / `disable_user_secret_file_path` must default
//! false (a policy switch may never disable anything implicitly) and must
//! load through every supported layer — TOML, environment, CLI flag. The
//! consumers (authn/users handlers; `FilePathPolicy` selection at boot) are
//! covered in `libredev-server`'s suites; this file pins only the contract
//! those consumers read.
//!
//! Note: this file references the fields introduced by the
//! deployment-policy-config-root lane (`reports/deployment-policy-config-root.md`);
//! it compiles once those `ServerConfig` fields land.

use libredev_config::{ConfigLoader, ServerConfig};

#[test]
fn both_switches_default_to_false() {
    let defaults = ServerConfig::default();
    assert!(
        !defaults.disable_password_auth,
        "password sign-in must stay enabled by default"
    );
    assert!(
        !defaults.disable_user_secret_file_path,
        "file-path secret delivery must stay enabled by default"
    );
}

#[test]
fn switches_load_from_toml() {
    let from_toml = ServerConfig::from_toml_str(
        "disable_password_auth = true\ndisable_user_secret_file_path = true",
        None,
    )
    .expect("TOML deployment policy");
    assert!(from_toml.disable_password_auth);
    assert!(from_toml.disable_user_secret_file_path);

    // Explicit falses load as falses (an operator can re-enable without
    // deleting the key).
    let re_enabled = ServerConfig::from_toml_str(
        "disable_password_auth = false\ndisable_user_secret_file_path = false",
        None,
    )
    .expect("TOML re-enable");
    assert!(!re_enabled.disable_password_auth);
    assert!(!re_enabled.disable_user_secret_file_path);
}

#[test]
fn switches_load_from_environment() {
    let from_env = ConfigLoader::new()
        .env("LIBREDEV_DISABLE_PASSWORD_AUTH", "true")
        .env("LIBREDEV_DISABLE_USER_SECRET_FILE_PATH", "true")
        .load()
        .expect("environment deployment policy");
    assert!(from_env.disable_password_auth);
    assert!(from_env.disable_user_secret_file_path);
}

#[test]
fn switches_load_from_cli_flags() {
    let from_flag = ConfigLoader::new()
        .flag("disable-password-auth", "true")
        .flag("disable-user-secret-file-path", "true")
        .load()
        .expect("flag deployment policy");
    assert!(from_flag.disable_password_auth);
    assert!(from_flag.disable_user_secret_file_path);
}

#[test]
fn layers_compose_and_the_password_switch_is_independent() {
    // A TOML file-path disable must not bleed into the password switch (and
    // vice versa): the two settings are orthogonal deployment policies.
    let from_toml =
        ServerConfig::from_toml_str("disable_user_secret_file_path = true", None).expect("TOML");
    assert!(from_toml.disable_user_secret_file_path);
    assert!(
        !from_toml.disable_password_auth,
        "the file-path switch must not imply the password switch"
    );

    // Environment overrides TOML on the same key, matching the loader's
    // documented layering used by every other setting.
    let layered = ConfigLoader::new()
        .env("LIBREDEV_DISABLE_PASSWORD_AUTH", "true")
        .load()
        .expect("environment overrides defaults");
    assert!(layered.disable_password_auth);
    assert!(!layered.disable_user_secret_file_path);
}

// ---------------------------------------------------------------------------
// Connection-policy switches (deployment-connection-policies lane):
// `browser_only` (refuse non-browser workspace connections) and
// `disable_owner_role_workspace_execution` (remove the owner role's
// site-wide workspace connect). Both default false so an upgrade keeps
// today's behavior, and both load through TOML, environment, and CLI flag.
// Enforcement lives in `libredev-server`
// (`connection_policy.rs`, `authorization/resolve.rs`); this pins the
// contract those consumers read.
// ---------------------------------------------------------------------------

#[test]
fn connection_policy_switches_default_to_false() {
    let defaults = ServerConfig::default();
    assert!(
        !defaults.browser_only,
        "non-browser connections must stay allowed by default"
    );
    assert!(
        !defaults.disable_owner_role_workspace_execution,
        "the owner role must keep its legacy workspace connect by default"
    );
}

#[test]
fn connection_policy_switches_load_from_toml() {
    let from_toml = ServerConfig::from_toml_str(
        "browser_only = true\ndisable_owner_role_workspace_execution = true",
        None,
    )
    .expect("TOML connection policy");
    assert!(from_toml.browser_only);
    assert!(from_toml.disable_owner_role_workspace_execution);

    let re_enabled = ServerConfig::from_toml_str(
        "browser_only = false\ndisable_owner_role_workspace_execution = false",
        None,
    )
    .expect("TOML re-enable");
    assert!(!re_enabled.browser_only);
    assert!(!re_enabled.disable_owner_role_workspace_execution);
}

#[test]
fn connection_policy_switches_load_from_environment() {
    let from_env = ConfigLoader::new()
        .env("LIBREDEV_BROWSER_ONLY", "true")
        .env("LIBREDEV_DISABLE_OWNER_ROLE_WORKSPACE_EXECUTION", "true")
        .load()
        .expect("environment connection policy");
    assert!(from_env.browser_only);
    assert!(from_env.disable_owner_role_workspace_execution);
}

#[test]
fn connection_policy_switches_load_from_cli_flags() {
    let from_flag = ConfigLoader::new()
        .flag("browser-only", "true")
        .flag("disable-owner-role-workspace-execution", "true")
        .load()
        .expect("flag connection policy");
    assert!(from_flag.browser_only);
    assert!(from_flag.disable_owner_role_workspace_execution);
}

#[test]
fn connection_policy_switches_are_orthogonal_to_each_other() {
    // Browser-only refuses transports for every principal; the owner-role
    // switch trims one role's authority. Neither implies the other, and
    // neither touches the password/file-path switches.
    let browser_only = ServerConfig::from_toml_str("browser_only = true", None).expect("TOML");
    assert!(browser_only.browser_only);
    assert!(!browser_only.disable_owner_role_workspace_execution);
    assert!(!browser_only.disable_password_auth);

    let owner_trimmed = ServerConfig::from_toml_str(
        "disable_owner_role_workspace_execution = true",
        None,
    )
    .expect("TOML");
    assert!(owner_trimmed.disable_owner_role_workspace_execution);
    assert!(!owner_trimmed.browser_only);
}

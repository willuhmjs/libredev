#![cfg(unix)]

mod agent_lifecycle_common;

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;

use agent_lifecycle_common::{config, harness};
use libredev_agent::config::command_environment;
use libredev_agent::scripts::{
    cron_scripts, mark_startup_completed, order_start_scripts, order_stop_scripts, record_outcome,
    startup_marker_path, startup_marker_present,
};
use libredev_agent_api::{
    Manifest, ScriptDependency, ScriptDependencyRequirement, ScriptSpec, ScriptStage, ScriptStatus,
};

#[test]
fn startup_marker_rejects_partial_files_and_is_build_scoped() {
    let harness = harness("startup-marker");
    let marker = startup_marker_path(harness.dir.path(), "build-a");
    std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
    std::fs::write(&marker, "completed_at=").unwrap();
    assert!(!startup_marker_present(harness.dir.path(), "build-a"));

    mark_startup_completed(harness.dir.path(), "build-a").unwrap();
    assert!(startup_marker_present(harness.dir.path(), "build-a"));
    assert!(!startup_marker_present(harness.dir.path(), "build-b"));
    let completed = std::fs::read_to_string(&marker).unwrap();
    mark_startup_completed(harness.dir.path(), "build-a").unwrap();
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), completed);
}

#[tokio::test]
async fn script_uses_aligned_bin_path_and_overrides_script_directories() {
    let harness = harness("script-environment");
    let bin_dir = harness.dir.path().join("script-bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let helper = bin_dir.join("lifecycle-helper");
    std::fs::write(&helper, "#!/bin/sh\nprintf 'helper:%s\\n' \"$1\"\n").unwrap();
    let mut permissions = std::fs::metadata(&helper).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&helper, permissions).unwrap();

    let manifest = Manifest {
        workspace_name: "workspace-a".to_owned(),
        ..Manifest::default()
    };
    let inherited = HashMap::from([("PATH".to_owned(), "/usr/bin:/bin".to_owned())]);
    let mut env = command_environment(&config(harness.dir.path()), &manifest, &inherited);
    env.insert("EXTRA_VALUE".to_owned(), "from-extra".to_owned());
    env.insert(
        "LIBREDEV_SCRIPT_DATA_DIR".to_owned(),
        "/malicious/data".to_owned(),
    );
    env.insert(
        "LIBREDEV_SCRIPT_BIN_DIR".to_owned(),
        "/malicious/bin".to_owned(),
    );
    let spec = script_spec(
        "environment",
        "lifecycle-helper \"$LIBREDEV_WORKSPACE_NAME\"; \
         printf 'data=%s\\nbin=%s\\nextra=%s\\n' \"$LIBREDEV_SCRIPT_DATA_DIR\" \
         \"$LIBREDEV_SCRIPT_BIN_DIR\" \"$EXTRA_VALUE\"; printf 'stderr-value\\n' >&2",
    );

    let outcome = harness
        .runner
        .run(&spec, ScriptStage::Start, harness.dir.path(), &env)
        .await;
    assert_eq!(outcome.status, ScriptStatus::Ok);
    assert!(!outcome.output_truncated);
    assert!(
        outcome.output.contains("helper:workspace-a"),
        "{}",
        outcome.output
    );
    assert!(
        outcome.output.contains(&format!(
            "data={}",
            harness.dir.path().join("script-data/environment").display()
        )),
        "{}",
        outcome.output
    );
    assert!(
        outcome
            .output
            .contains(&format!("bin={}", bin_dir.display())),
        "{}",
        outcome.output
    );
    assert!(outcome.output.contains("extra=from-extra"));
    assert!(outcome.output.contains("stderr-value"));
    assert!(!outcome.output.contains("/malicious"));
}

#[tokio::test]
async fn script_output_capture_is_capped_at_ten_kib() {
    let harness = harness("script-output-cap");
    let outcome = harness
        .runner
        .run(
            &script_spec("output", "printf '%11000s' '' | tr ' ' x"),
            ScriptStage::Cron,
            harness.dir.path(),
            &HashMap::new(),
        )
        .await;
    assert_eq!(outcome.status, ScriptStatus::Ok);
    assert!(outcome.output_truncated);
    assert_eq!(outcome.output.len(), 10 << 10);
    assert!(outcome.output.bytes().all(|byte| byte == b'x'));
}

#[test]
fn start_stop_and_cron_helpers_keep_their_independent_contracts() {
    let prerequisite = script_spec("prerequisite", "true");
    let dependent = ScriptSpec {
        dependencies: vec![ScriptDependency {
            resource_address: "prerequisite".to_owned(),
            requirement: ScriptDependencyRequirement::Success,
        }],
        ..script_spec("dependent", "true")
    };
    let scheduled_start = ScriptSpec {
        cron: "* * * * *".to_owned(),
        run_on_stop: false,
        ..script_spec("scheduled-start", "true")
    };
    let cron_only = ScriptSpec {
        cron: "*/5 * * * *".to_owned(),
        run_on_start: false,
        run_on_stop: false,
        ..script_spec("cron-only", "true")
    };
    let stop_only = ScriptSpec {
        run_on_start: false,
        ..script_spec("stop-only", "true")
    };
    let scripts = vec![
        dependent,
        scheduled_start,
        cron_only,
        stop_only,
        prerequisite,
    ];

    let starts = order_start_scripts(&scripts);
    let start_names = names(&starts);
    assert_eq!(start_names.len(), 3);
    assert!(start_names.contains(&"scheduled-start"));
    assert_before(&start_names, "prerequisite", "dependent");

    let stops = order_stop_scripts(&scripts);
    let stop_names = names(&stops);
    assert_eq!(stop_names.len(), 3);
    assert!(stop_names.contains(&"stop-only"));
    assert!(!stop_names.contains(&"cron-only"));
    assert_before(&stop_names, "prerequisite", "dependent");

    assert_eq!(
        names(&cron_scripts(&scripts)),
        vec!["scheduled-start", "cron-only"]
    );
}

#[tokio::test]
async fn pipes_left_open_fails_the_phase_and_success_prerequisites() {
    let harness = harness("pipes-left-open");
    let pid_path = harness.dir.path().join("holder.pid");
    let spec = script_spec(
        "pipes",
        &format!(
            "sleep 30 & printf '%s' \"$!\" > '{}'; exit 0",
            pid_path.display()
        ),
    );
    let outcome = harness
        .runner
        .run(
            &spec,
            ScriptStage::Start,
            harness.dir.path(),
            &HashMap::new(),
        )
        .await;
    if let Ok(pid) = std::fs::read_to_string(&pid_path) {
        let _ = std::process::Command::new("kill").arg(pid.trim()).status();
    }

    assert_eq!(outcome.status, ScriptStatus::PipesLeftOpen);
    assert_eq!(outcome.exit_code, Some(0));
    assert!(outcome.is_failure());
    assert_ne!(record_outcome(&outcome), Some(0));
}

fn script_spec(name: &str, script: &str) -> ScriptSpec {
    ScriptSpec {
        id: name.to_owned(),
        log_source_id: name.to_owned(),
        resource_address: name.to_owned(),
        display_name: name.to_owned(),
        script: script.to_owned(),
        run_on_start: true,
        run_on_stop: true,
        timeout_ms: 5_000,
        ..ScriptSpec::default()
    }
}

fn names(scripts: &[ScriptSpec]) -> Vec<&str> {
    scripts
        .iter()
        .map(|script| script.resource_address.as_str())
        .collect()
}

fn assert_before(names: &[&str], prerequisite: &str, dependent: &str) {
    let prerequisite = names.iter().position(|name| *name == prerequisite).unwrap();
    let dependent = names.iter().position(|name| *name == dependent).unwrap();
    assert!(prerequisite < dependent, "{names:?}");
}

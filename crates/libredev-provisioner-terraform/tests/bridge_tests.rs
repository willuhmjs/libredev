//! Fixture-driven bridge tests. They run without `OpenTofu` installed by
//! pointing the runner at a POSIX shell fake binary; the real-CLI variant is
//! `#[ignore]`d and gated on `LIBREDEV_TOFU_BIN`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use libredev_provisioner_terraform::proto::provisioner::v1 as pb;
use libredev_provisioner_terraform::{
    self as tfr, CancelToken, JobContext, ParameterValue, Product, Provisioner, RunOpts, Runner,
    Transition,
};
use serde_json::{Value, json};
use sha2::Digest as _;
use tokio::sync::mpsc;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn read_fixture(name: &str) -> String {
    std::fs::read_to_string(fixtures().join(name)).expect("fixture present")
}

fn named_block<'a>(body: &'a hcl::Body, kind: &str, labels: &[&str]) -> &'a hcl::Block {
    body.blocks()
        .find(|block| {
            block.identifier.as_str() == kind
                && block
                    .labels
                    .iter()
                    .map(hcl::BlockLabel::as_str)
                    .eq(labels.iter().copied())
        })
        .unwrap_or_else(|| panic!("missing {kind} block with labels {labels:?}"))
}

fn expression(block: &hcl::Block, name: &str) -> String {
    block
        .body
        .attributes()
        .find(|attribute| attribute.key.as_str() == name)
        .unwrap_or_else(|| panic!("missing attribute {name}"))
        .expr()
        .to_string()
}

fn string_attribute(block: &hcl::Block, name: &str) -> String {
    let attribute = block
        .body
        .attributes()
        .find(|attribute| attribute.key.as_str() == name)
        .unwrap_or_else(|| panic!("missing attribute {name}"));
    match attribute.expr() {
        hcl::Expression::String(value) => value.clone(),
        other => panic!("attribute {name} is not a string: {other}"),
    }
}

fn install_fake(dir: &Path) -> PathBuf {
    let dest = dir.join("fake-terraform");
    // Never open a fake executable for writing in this multithreaded test
    // process. Rust's fork/exec children can inherit that writable descriptor
    // before execve closes it, making an unrelated exec fail with ETXTBSY
    // (rust-lang/rust#114554). A symlink preserves per-test script_dir lookup
    // through $0 while the shared fixture remains read-only to every test.
    std::os::unix::fs::symlink(fixtures().join("fake-terraform.sh"), &dest).expect("link fake");
    dest
}

fn fake_bridge(fake: &Path) -> tfr::TerraformBridge {
    tfr::TerraformBridge::from_binary(tfr::ResolvedBinary {
        path: fake.to_path_buf(),
        product: Product::OpenTofu,
        version: tfr::CliVersion::parse("1.8.4").expect("version"),
    })
}

fn child_env(extra: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut env = vec![("PATH".to_string(), "/bin:/usr/bin".to_string())];
    env.extend(
        extra
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string())),
    );
    env
}

fn basic_ctx() -> JobContext {
    JobContext {
        url: "https://libredev.test".into(),
        transition: Transition::Start,
        workspace_name: "dev".into(),
        workspace_id: "ws-1".into(),
        workspace_build_id: "1".into(),
        owner: "will".into(),
        owner_email: "will@example.com".into(),
        owner_id: "u-1".into(),
        owner_name: "Will".into(),
        owner_groups: vec!["devs".into()],
        variables: BTreeMap::from([("image".to_string(), "ubuntu:24.04".to_string())]),
        parameters: vec![
            ParameterValue {
                name: "image".into(),
                value: "ubuntu:24.04".into(),
                previous: None,
                sensitive: false,
            },
            ParameterValue {
                name: "secret".into(),
                value: "hunter2".into(),
                previous: Some("hunter1".into()),
                sensitive: true,
            },
        ],
        running_agent_tokens: vec![("agent-1".into(), "ldv_ag_old".into())],
        verbose: true,
        ..Default::default()
    }
}

fn template_archive(files: &[(&str, &str)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    {
        let encoder = GzEncoder::new(&mut bytes, Compression::default());
        let mut builder = tar::Builder::new(encoder);
        for (path, contents) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, path, contents.as_bytes())
                .expect("append fixture");
        }
        builder
            .into_inner()
            .expect("finish tar")
            .finish()
            .expect("finish gzip");
    }
    bytes
}

fn config() -> pb::Config {
    pb::Config {
        provisioner_log_level: pb::LogLevel::Debug as i32,
        template_id: "template-1".into(),
        template_version_id: "version-1".into(),
        // The bridge fixtures exercise template import and planning without
        // user-authorized credentials; resolved providers arrive per workspace job.
        external_auth_providers: Vec::new(),
    }
}

fn variable(name: &str, value: &str, sensitive: bool) -> pb::VariableValue {
    pb::VariableValue {
        name: name.into(),
        value: value.into(),
        sensitive,
    }
}

fn metadata() -> pb::Metadata {
    pb::Metadata {
        access_url: "https://libredev.test".into(),
        transition: pb::WorkspaceTransition::Start as i32,
        organization_id: "org-1".into(),
        organization_name: "Libredev".into(),
        workspace_id: "ws-1".into(),
        workspace_name: "dev".into(),
        template_id: "template-1".into(),
        template_name: "Docker".into(),
        template_version_id: "version-1".into(),
        build_id: "build-1".into(),
        workspace_owner_username: "will".into(),
        workspace_owner_email: "will@example.com".into(),
        workspace_owner_full_name: "Will".into(),
        workspace_owner_role_names: vec!["devs".into()],
        workspace_tags: std::collections::HashMap::from([("env".into(), "dev".into())]),
        ..Default::default()
    }
}

fn plan_request() -> pb::PlanRequest {
    pb::PlanRequest {
        metadata: Some(metadata()),
        rich_parameter_values: vec![
            variable("image", "ubuntu:24.04", false),
            variable("secret", "hunter2", true),
        ],
        variable_values: vec![
            variable("image", "ubuntu:24.04", false),
            variable("ssh_key", "argv-secret", true),
        ],
        previous_parameter_values: vec![variable("secret", "hunter1", true)],
        state: Vec::new(),
    }
}

fn log_channel() -> (tfr::LogSink, mpsc::Receiver<pb::Log>) {
    mpsc::channel(4_096)
}

fn drain_logs(rx: &mut mpsc::Receiver<pb::Log>, into: &mut Vec<pb::Log>) {
    while let Ok(log) = rx.try_recv() {
        into.push(log);
    }
}

async fn wait_for_path(path: &Path) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !path.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("fake command started");
}

#[tokio::test]
async fn argv_goldens_for_all_stages() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let fake = install_fake(dir.path());
    std::fs::write(dir.path().join(".fake-argv-on"), "").expect("marker");
    std::fs::write(dir.path().join(".fake-plan-exit"), "2").expect("plan exit");
    let runner = Runner::new(&fake);
    let cancel = CancelToken::new();
    let stages: Vec<(Vec<String>, Vec<i32>)> = vec![
        (tfr::argv_version(), vec![]),
        (tfr::argv_init(), vec![]),
        (tfr::argv_plan(&basic_ctx().variables), vec![2]),
        (tfr::argv_show(tfr::PLAN_FILENAME), vec![]),
        (tfr::argv_apply(tfr::PLAN_FILENAME), vec![]),
        (tfr::argv_show_state(), vec![]),
        (tfr::argv_graph_plan(), vec![]),
        (tfr::argv_graph_state(), vec![]),
    ];
    for (args, allowed) in stages {
        let stage = args[0].clone();
        let opts = RunOpts {
            args,
            env: child_env(&[]),
            allowed_exit_codes: allowed,
            stage,
            ..Default::default()
        };
        runner
            .run(dir.path(), &opts, None, &cancel)
            .await
            .expect("fake command");
    }
    let log = std::fs::read_to_string(dir.path().join(".argv.log")).expect("argv log");
    let golden = "\
CWD <JOB>
ARG version
ARG -json
--
CWD <JOB>
ARG init
ARG -json
ARG -no-color
ARG -input=false
--
CWD <JOB>
ARG plan
ARG -json
ARG -no-color
ARG -input=false
ARG -refresh=true
ARG -out=terraform.tfplan
ARG -var
ARG image=ubuntu:24.04
--
CWD <JOB>
ARG show
ARG -json
ARG -no-color
ARG terraform.tfplan
--
CWD <JOB>
ARG apply
ARG -json
ARG -no-color
ARG -auto-approve
ARG -input=false
ARG terraform.tfplan
--
CWD <JOB>
ARG show
ARG -json
ARG -no-color
--
CWD <JOB>
ARG graph
ARG -plan=terraform.tfplan
ARG -type=plan
--
CWD <JOB>
ARG graph
--
";
    let cwd = std::fs::canonicalize(dir.path()).expect("canonical job dir");
    let actual = log
        .replace(cwd.to_str().expect("utf8 cwd"), "<JOB>")
        .replace(dir.path().to_str().expect("utf8 path"), "<JOB>");
    assert_eq!(actual, golden);
}

#[tokio::test]
async fn cancel_escalates_sigint_to_sigkill() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let fake = install_fake(dir.path());
    let job_dir = dir.path().to_path_buf();
    let runner = Runner::new(&fake);
    let cancel = CancelToken::new();
    let remote_cancel = cancel.clone();
    let handle = tokio::spawn(async move {
        let opts = RunOpts {
            args: vec!["hang".into()],
            env: child_env(&[]),
            stage: "hang".into(),
            ..Default::default()
        };
        runner.run(&job_dir, &opts, None, &remote_cancel).await
    });
    let started = dir.path().join(".started");
    wait_for_path(&started).await;
    let canceled_at = Instant::now();
    cancel.cancel();
    let err = handle.await.expect("task").expect_err("cancelled");
    let elapsed = canceled_at.elapsed();
    assert!(matches!(err, tfr::Error::Cancelled { .. }), "got {err:?}");
    assert!(dir.path().join(".int").exists(), "SIGINT was delivered");
    assert!(
        elapsed >= Duration::from_secs(10),
        "SIGINT grace was shorter than 10s: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(20),
        "SIGKILL did not end the fake command: {elapsed:?}"
    );
}

#[tokio::test]
async fn timeout_is_not_extended_by_output() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let fake = install_fake(dir.path());
    let runner = Runner::new(&fake);
    let started = Instant::now();
    let err = runner
        .run(
            dir.path(),
            &RunOpts {
                args: vec!["noisy".into()],
                env: child_env(&[]),
                timeout: Some(Duration::from_millis(500)),
                stage: "noisy".into(),
                ..Default::default()
            },
            None,
            &CancelToken::new(),
        )
        .await
        .expect_err("output must not extend the deadline");
    assert!(matches!(err, tfr::Error::Timeout { .. }), "got {err:?}");
    assert!(started.elapsed() >= Duration::from_millis(500));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn sensitive_values_redacted_from_streamed_logs_and_errors() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let fake = install_fake(dir.path());
    let runner = Runner::new(&fake);
    let secrets = vec![
        "hunter2".to_string(),
        "argv-secret".to_string(),
        "env-secret".to_string(),
        "previous-secret".to_string(),
    ];
    let (tx, mut rx) = log_channel();
    let output = runner
        .run(
            dir.path(),
            &RunOpts {
                args: vec![
                    "echo-args".into(),
                    "-var".into(),
                    "secret=argv-secret".into(),
                ],
                env: child_env(&[("CURRENT", "env-secret"), ("PREVIOUS", "previous-secret")]),
                secrets: secrets.clone(),
                stage: "echo".into(),
                ..Default::default()
            },
            Some(&tx),
            &CancelToken::new(),
        )
        .await
        .expect("echo command");
    assert!(output.stdout.contains("argv-secret"), "fake emitted argv");
    let mut events = Vec::new();
    drain_logs(&mut rx, &mut events);
    assert_ne!(events, []);
    for event in &events {
        for secret in &secrets {
            assert!(!event.output.contains(secret), "leaked {secret:?}");
        }
    }
    assert!(
        events
            .iter()
            .any(|event| event.output.contains(tfr::REDACTED))
    );

    let err = runner
        .run(
            dir.path(),
            &RunOpts {
                args: vec!["fail".into()],
                env: child_env(&[]),
                secrets,
                stage: "fail".into(),
                ..Default::default()
            },
            None,
            &CancelToken::new(),
        )
        .await
        .expect_err("failing command");
    assert!(!err.to_string().contains("hunter2"));
    assert!(err.to_string().contains(tfr::REDACTED));
    assert_eq!(
        tfr::redact("short long", &["short".into(), "short long".into()]),
        "[redacted]"
    );
}

#[test]
fn sensitive_debug_omits_plan_state_and_runner_values() {
    let plan: tfr::Plan = serde_json::from_value(json!({
        "format_version": "1.2",
        "planned_values": {"root_module": {"resources": [{
            "address": "example.res",
            "mode": "managed",
            "type": "example",
            "name": "res",
            "values": {"token": "debug-secret-marker"}
        }]}},
        "resource_changes": [{
            "address": "example.res",
            "mode": "managed",
            "type": "example",
            "name": "res",
            "change": {
                "actions": ["update"],
                "before": {"token": "debug-secret-marker"},
                "after": {"token": "debug-secret-marker"}
            }
        }]
    }))
    .expect("plan");
    let state: tfr::State = serde_json::from_value(json!({
        "version": 4,
        "values": {"root_module": {"resources": [{
            "address": "example.res",
            "mode": "managed",
            "type": "example",
            "name": "res",
            "values": {"token": "debug-secret-marker"}
        }]}}
    }))
    .expect("state");
    let output = tfr::RunOutput {
        stdout: "debug-secret-marker".into(),
        stderr: "debug-secret-marker".into(),
        code: Some(0),
    };
    let opts = tfr::RunOpts {
        args: vec!["-var".into(), "token=debug-secret-marker".into()],
        env: vec![("TOKEN".into(), "debug-secret-marker".into())],
        secrets: vec!["debug-secret-marker".into()],
        ..Default::default()
    };
    let parameter = tfr::ParameterValue {
        name: "token".into(),
        value: "debug-secret-marker".into(),
        previous: Some("debug-secret-marker".into()),
        sensitive: true,
    };
    let context = tfr::JobContext {
        owner_session_token: Some("debug-secret-marker".into()),
        variables: BTreeMap::from([("token".into(), "debug-secret-marker".into())]),
        sensitive_variables: BTreeSet::from(["token".into()]),
        parameters: vec![parameter.clone()],
        running_agent_tokens: vec![("agent".into(), "debug-secret-marker".into())],
        ..Default::default()
    };
    let debug = [
        ("Plan", format!("{plan:?}")),
        ("Change", format!("{:?}", plan.resource_changes[0].change)),
        ("Values", format!("{:?}", plan.planned_values)),
        (
            "StateResource",
            format!(
                "{:?}",
                state.values.as_ref().expect("values").root_module.resources[0]
            ),
        ),
        ("State", format!("{state:?}")),
        ("RunOutput", format!("{output:?}")),
        ("RunOpts", format!("{opts:?}")),
        ("ParameterValue", format!("{parameter:?}")),
        ("JobContext", format!("{context:?}")),
    ];
    let leaks: Vec<&str> = debug
        .iter()
        .filter(|(_, rendered)| rendered.contains("debug-secret-marker"))
        .map(|(name, _)| *name)
        .collect();
    assert!(
        leaks.is_empty(),
        "Debug leaked sensitive values from {leaks:?}"
    );
    assert_eq!(output.stdout, "debug-secret-marker");
}

#[tokio::test]
async fn version_discovery_and_floors() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let fake = install_fake(dir.path());
    let resolved = tfr::discover(Some(&fake)).await.expect("discover fake");
    assert_eq!(resolved.product, Product::OpenTofu);
    assert_eq!(
        resolved.version,
        tfr::CliVersion::parse("1.6.2").expect("1.6.2")
    );

    std::fs::write(
        dir.path().join("version.json"),
        r#"{"terraform_version":"1.13.2"}"#,
    )
    .expect("compatibility version json");
    std::fs::write(
        dir.path().join("version.banner"),
        "OpenTofu v1.13.2\non darwin_arm64\n",
    )
    .expect("OpenTofu banner");
    let compatibility = tfr::discover(Some(&fake))
        .await
        .expect("OpenTofu compatibility JSON");
    assert_eq!(compatibility.product, Product::OpenTofu);
    assert_eq!(compatibility.version.to_string(), "1.13.2");

    std::fs::write(
        dir.path().join("version.json"),
        r#"{"terraform_version":"1.5.7"}"#,
    )
    .expect("Terraform version json");
    std::fs::write(
        dir.path().join("version.banner"),
        "Terraform v1.5.7\non darwin_arm64\n",
    )
    .expect("Terraform banner");
    let terraform = tfr::discover(Some(&fake)).await.expect("Terraform banner");
    assert_eq!(terraform.product, Product::Terraform);
    assert_eq!(terraform.version.to_string(), "1.5.7");

    let old = tfr::parse_version_json(&json!({"terraform_version": "1.2.9"})).expect("tf json");
    assert_eq!(old.0, Product::Terraform);
    assert!(!tfr::check_floor(old.0, old.1), "1.2.9 below floor");
    assert!(tfr::check_floor(
        old.0,
        tfr::CliVersion::parse("1.3.0").expect("1.3")
    ));

    let (product, version) =
        tfr::detect_text("Terraform v1.5.7\non darwin_arm64").expect("banner parse");
    let tofu =
        tfr::parse_version_json(&json!({"tofu_version": "1.7.0", "terraform_version": "1.7.0"}))
            .expect("tofu json");
    assert_eq!(tofu.0, Product::OpenTofu);
    assert_eq!(product, Product::Terraform);
    assert!(version.at_least(1, 5));
    assert!(tfr::check_floor(Product::Terraform, version));
    assert!(!tfr::check_floor(
        Product::OpenTofu,
        tfr::CliVersion::parse("1.5.0").expect("1.5")
    ));
}

#[test]
fn plan_json_format_version_is_a_floor() {
    for (raw, supported) in [("1.1", false), ("1.2", true), ("1.3", true), ("bad", false)] {
        let plan: tfr::Plan =
            serde_json::from_value(json!({"format_version": raw})).expect("plan format");
        assert_eq!(plan.format_supported(), supported, "format {raw}");
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn session_lifecycle_against_fake_binary() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let fake = install_fake(dir.path());
    let bridge = fake_bridge(&fake);
    let main_tf = read_fixture("vars_basic.tf");
    let tags_tf = read_fixture("vars_tags.tf");
    let plan_json = read_fixture("plan.json");
    let state_json = read_fixture("state.json");
    let raw_state = read_fixture("raw-state.json");
    let graph_dot = "\
digraph {
  \"docker_container.dev\" -> { \"data.libredev_parameter.image\" ; \"libredev_agent.dev\" }
  \"aws_instance.keep\" -> \"libredev_agent.dev\"
  \"kubernetes_pod.pod\" -> \"libredev_agent.second\"
}
";
    let archive = template_archive(&[
        ("main.tf", &main_tf),
        ("tags.tf", &tags_tf),
        ("README.md", "# Fixture\n"),
        ("libredev.yaml", "version: 1\n"),
        ("show.json", &plan_json),
        ("state-show.json", &state_json),
        ("raw-state.json", &raw_state),
        ("graph.json", graph_dot),
        ("emit-env.json", "{}\n"),
    ]);
    let mut session = Provisioner::session(&bridge, config()).await;
    let (tx, mut rx) = log_channel();
    let cancel = CancelToken::new();

    let initialized = session
        .init(
            pb::InitRequest {
                template_source_archive: archive,
                ..Default::default()
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("init");
    assert_eq!(initialized.error, "");
    assert_eq!(initialized.timings.len(), 1);

    let parsed = session
        .parse(pb::ParseRequest {}, tx.clone(), cancel.clone())
        .await
        .expect("parse");
    let names: Vec<&str> = parsed
        .template_variables
        .iter()
        .map(|variable| variable.name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "image",
            "cpus",
            "regions",
            "ssh_key",
            "environment",
            "region"
        ]
    );
    assert_eq!(parsed.readme, b"# Fixture\n");
    assert_eq!(
        parsed.workspace_tags,
        std::collections::HashMap::from([
            ("env".into(), "dev".into()),
            ("arch".into(), "arm64".into()),
            ("cloud".into(), "docker".into()),
            ("summary".into(), "dev-arm64".into()),
        ])
    );
    assert!(!parsed.workspace_tags.contains_key("region"));

    let planned = session
        .plan(plan_request(), tx.clone(), cancel.clone())
        .await
        .expect("plan");
    assert_eq!(planned.error, "");
    let planned_json: Value = serde_json::from_slice(&planned.plan).expect("plan json");
    assert_eq!(
        planned_json,
        serde_json::from_str::<Value>(&plan_json).expect("fixture json")
    );
    assert!((planned.daily_cost - 1.0).abs() < 1e-9);
    assert_eq!(planned.resource_replacements.len(), 1);
    assert_eq!(
        planned.resource_replacements[0].resource,
        "aws_instance.keep"
    );
    assert_eq!(planned.resource_replacements[0].action, "instance_type");

    let plan_graph = session
        .graph(
            pb::GraphRequest {
                metadata: Some(metadata()),
                source: pb::GraphSource::Plan as i32,
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("plan graph");
    assert_eq!(plan_graph.parameters.len(), 1);
    assert_eq!(plan_graph.parameters[0].name, "image");
    assert_eq!(plan_graph.parameters[0].default_value, "ubuntu:24.04");
    let docker = plan_graph
        .resources
        .iter()
        .find(|resource| resource.id == "docker_container.dev")
        .expect("planned docker resource");
    assert_eq!(docker.agents.len(), 1);
    assert_eq!(docker.agents[0].id, "agent-1");

    let applied = session
        .apply(
            pb::ApplyRequest {
                metadata: Some(metadata()),
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("apply");
    assert!(applied.error.is_empty(), "{}", applied.error);
    assert_eq!(applied.state, raw_state.as_bytes());

    let state_graph = session
        .graph(
            pb::GraphRequest {
                metadata: Some(metadata()),
                source: pb::GraphSource::State as i32,
            },
            tx.clone(),
            cancel,
        )
        .await
        .expect("state graph");
    let docker = state_graph
        .resources
        .iter()
        .find(|resource| resource.id == "docker_container.dev")
        .expect("state docker resource");
    assert_eq!(docker.agents.len(), 1);
    assert_eq!(docker.agents[0].instance_id, "container-cid");
    // The full app declaration must survive state -> extract -> proto:
    // healthcheck (url/interval/threshold/headers), grouping, tooltip,
    // hidden state, and the open_in mode (kebab spelling normalized).
    assert_eq!(docker.agents[0].apps.len(), 2);
    let code = &docker.agents[0].apps[0];
    assert_eq!(code.slug, "code");
    assert_eq!(code.share_level, "owner");
    assert!(code.subdomain);
    assert_eq!(code.healthcheck_url, "http://127.0.0.1:19999/healthz");
    assert_eq!(code.healthcheck_interval_ms, 30_000);
    assert_eq!(code.healthcheck_threshold, 3);
    assert_eq!(code.healthcheck_headers["X-Health"], "probe");
    assert_eq!(code.group, "editors");
    assert_eq!(code.order, 1);
    assert_eq!(code.open_in, "slim_window");
    assert!(!code.hidden);
    assert_eq!(code.tooltip, "Open code-server");
    // A numeric-slug subdomain app declares no healthcheck; the port shape
    // host is composed server-side from the slug + agent labels.
    let port_app = &docker.agents[0].apps[1];
    assert_eq!(port_app.slug, "8080");
    assert_eq!(port_app.share_level, "authenticated");
    assert!(port_app.subdomain);
    assert!(port_app.healthcheck_url.is_empty());
    assert!(port_app.group.is_empty());
    assert_eq!(docker.agents[0].display_apps, ["vscode", "web_terminal"]);
    let kubernetes = state_graph
        .resources
        .iter()
        .find(|resource| resource.id == "kubernetes_pod.pod")
        .expect("state kubernetes resource");
    assert_eq!(kubernetes.agents[0].scripts[0].display_name, "welcome");
    assert!(kubernetes.agents[0].scripts[0].start_on_login);
    assert_eq!(kubernetes.agents[0].scripts[0].timeout_seconds, 90);

    let mut events = Vec::new();
    drain_logs(&mut rx, &mut events);
    for secret in [
        "hunter2",
        "hunter1",
        "argv-secret",
        "ldv_ag_dev",
        "ldv_ag_second",
    ] {
        assert!(
            events.iter().all(|event| !event.output.contains(secret)),
            "session log leaked {secret:?}"
        );
    }
    let previous_name = tfr::parameter_env_name_previous("secret");
    assert!(events.iter().any(|event| {
        event
            .output
            .contains(&format!("{previous_name}=[redacted]"))
    }));
}

#[tokio::test]
async fn plan_session_redacts_provider_marked_values_and_secrets() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let fake = install_fake(dir.path());
    let bridge = fake_bridge(&fake);
    let plan = json!({
        "format_version": "1.2",
        "terraform_version": "1.6.2",
        "resource_changes": [{
            "address": "example_resource.res",
            "mode": "managed",
            "type": "example_resource",
            "name": "res",
            "change": {
                "actions": ["update"],
                "before": {
                    "provider_token": "prov-old-token",
                    "password": "hunter1",
                    "quoted": "keep a\"b keep",
                    "path": "keep back\\slash keep",
                    "multiline": "keep line1\nline2 keep"
                },
                "after": {
                    "provider_token": "prov-new-provider-only",
                    "password": "hunter2",
                    "quoted": "keep a\"b2 keep",
                    "path": "keep back\\slash2 keep",
                    "multiline": "keep line1\nline2b keep"
                },
                "before_sensitive": { "provider_token": true },
                "after_sensitive": { "provider_token": true }
            }
        }]
    });
    let archive = template_archive(&[
        ("main.tf", read_fixture("vars_basic.tf").as_str()),
        ("show.json", &plan.to_string()),
    ]);
    let mut session = Provisioner::session(&bridge, config()).await;
    let (tx, mut rx) = log_channel();
    let cancel = CancelToken::new();
    session
        .init(
            pb::InitRequest {
                template_source_archive: archive,
                ..Default::default()
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("init");

    let mut req = plan_request();
    // Values that JSON escaping would otherwise split around a naive
    // post-render substring redaction.
    req.variable_values.extend([
        variable("quoted", "a\"b", true),
        variable("backslash", "back\\slash", true),
        variable("multiline", "line1\nline2", true),
    ]);
    let planned = session
        .plan(req, tx.clone(), cancel.clone())
        .await
        .expect("plan");
    assert_eq!(planned.error, "");

    // The stored plan artifact stays byte-exact; redaction is log-only.
    assert_eq!(
        serde_json::from_slice::<Value>(&planned.plan).expect("plan json"),
        plan
    );

    let mut events = Vec::new();
    drain_logs(&mut rx, &mut events);
    let rendered = events
        .iter()
        .map(|event| event.output.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        rendered.contains("provider_token: [redacted] -> [redacted]"),
        "provider-marked value not redacted: {rendered}"
    );
    for leaked in [
        "prov-old-token",
        "prov-new-provider-only",
        "hunter2",
        "hunter1",
        "a\"b",
        "back\\slash",
        "line1\nline2",
    ] {
        assert!(
            events.iter().all(|event| !event.output.contains(leaked)),
            "plan logs leaked {leaked:?}"
        );
    }
}

#[tokio::test]
async fn stop_preserves_resources_while_delete_plans_a_destroy() {
    for (transition, expect_destroy) in [
        (pb::WorkspaceTransition::Stop, false),
        (pb::WorkspaceTransition::Delete, true),
    ] {
        let dir = tempfile::tempdir().expect("tmpdir");
        let fake = install_fake(dir.path());
        let bridge = fake_bridge(&fake);
        let show = json!({
            "format_version": "1.2",
            "terraform_version": "1.6.2"
        })
        .to_string();
        let archive = template_archive(&[
            ("main.tf", read_fixture("vars_basic.tf").as_str()),
            ("show.json", show.as_str()),
        ]);
        let mut session = Provisioner::session(&bridge, config()).await;
        let (tx, _rx) = log_channel();
        let cancel = CancelToken::new();
        session
            .init(
                pb::InitRequest {
                    template_source_archive: archive,
                    ..Default::default()
                },
                tx.clone(),
                cancel.clone(),
            )
            .await
            .expect("init");
        let job_dir = session.job_dir().expect("job dir").to_path_buf();
        std::fs::write(job_dir.join(".fake-argv-on"), "").expect("argv marker");

        let mut req = plan_request();
        req.metadata.as_mut().expect("metadata").transition = transition as i32;
        session.plan(req, tx, cancel).await.expect("plan");

        let argv = std::fs::read_to_string(job_dir.join(".argv.log")).expect("argv log");
        let plan = argv
            .split("--\n")
            .find(|section| section.contains("ARG plan\n"))
            .expect("plan invocation");
        assert_eq!(
            plan.contains("ARG -destroy\n"),
            expect_destroy,
            "unexpected plan argv for {transition:?}: {plan}"
        );
    }
}

#[tokio::test]
async fn graph_plan_source_uses_saved_plan_argv() {
    // The recorded fake-CLI argv proves the two graph sources stay distinct:
    // `Plan` must run `graph -plan=terraform.tfplan -type=plan`, while `State`
    // stays on the configuration/state-derived graph without `-plan`.
    let dir = tempfile::tempdir().expect("tmpdir");
    let fake = install_fake(dir.path());
    let bridge = fake_bridge(&fake);
    let archive = template_archive(&[
        ("main.tf", read_fixture("vars_basic.tf").as_str()),
        (
            "show.json",
            json!({ "format_version": "1.2", "terraform_version": "1.6.2" })
                .to_string()
                .as_str(),
        ),
        ("raw-state.json", read_fixture("raw-state.json").as_str()),
    ]);
    let mut session = Provisioner::session(&bridge, config()).await;
    let (tx, mut rx) = log_channel();
    let cancel = CancelToken::new();
    session
        .init(
            pb::InitRequest {
                template_source_archive: archive,
                ..Default::default()
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("init");
    session
        .plan(plan_request(), tx.clone(), cancel.clone())
        .await
        .expect("plan");
    session
        .graph(
            pb::GraphRequest {
                metadata: Some(metadata()),
                source: pb::GraphSource::Plan as i32,
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("plan graph");
    session
        .apply(
            pb::ApplyRequest {
                metadata: Some(metadata()),
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("apply");
    session
        .graph(
            pb::GraphRequest {
                metadata: Some(metadata()),
                source: pb::GraphSource::State as i32,
            },
            tx.clone(),
            cancel,
        )
        .await
        .expect("state graph");
    drain_logs(&mut rx, &mut Vec::new());

    let recorded =
        std::fs::read_to_string(dir.path().join("graph-argv.log")).expect("graph argv log");
    let invocations: Vec<&str> = recorded.split("--\n").take(2).collect();
    assert_eq!(
        invocations.len(),
        2,
        "one invocation per source: {recorded}"
    );
    assert!(
        invocations[0].contains("ARG -plan=terraform.tfplan")
            && invocations[0].contains("ARG -type=plan"),
        "plan source must bind the saved plan with an explicit plan type: {}",
        invocations[0]
    );
    assert!(
        !invocations[1].contains("ARG "),
        "state source must run the bare configuration graph: {}",
        invocations[1]
    );
}

#[tokio::test]
async fn graph_preserves_preset_parameter_sensitivity() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let fake = install_fake(dir.path());
    let bridge = tfr::TerraformBridge::from_binary(tfr::ResolvedBinary {
        path: fake,
        product: Product::OpenTofu,
        version: tfr::CliVersion::parse("1.6.2").expect("version"),
    });
    let plan = json!({
        "format_version": "1.2",
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "data.libredev_parameter.image",
                        "mode": "data",
                        "type": "libredev_parameter",
                        "name": "image",
                        "values": {
                            "name": "image",
                            "type": "string",
                            "default": "ubuntu:24.04",
                            "sensitive": false
                        }
                    },
                    {
                        "address": "data.libredev_parameter.secret",
                        "mode": "data",
                        "type": "libredev_parameter",
                        "name": "secret",
                        "values": {
                            "name": "secret",
                            "type": "string",
                            "default": "hunter2",
                            "sensitive": true
                        }
                    },
                    {
                        "address": "data.libredev_workspace_preset.dev",
                        "mode": "data",
                        "type": "libredev_workspace_preset",
                        "name": "dev",
                        "values": {
                            "name": "dev",
                            "description": "Dev bundle",
                            "icon": "/i/dev.svg",
                            "default": true,
                            "parameters": [
                                {"name": "image", "value": "ubuntu:24.04"},
                                {"name": "secret", "value": "hunter2"}
                            ],
                            "prebuild": [{
                                "instances": 2,
                                "expiration_policy": "30m",
                                "scheduling": "@daily"
                            }]
                        }
                    }
                ]
            }
        },
        "resource_changes": []
    });
    let archive = template_archive(&[("main.tf", ""), ("show.json", &plan.to_string())]);
    let mut session = Provisioner::session(&bridge, config()).await;
    let (tx, _rx) = log_channel();
    let cancel = CancelToken::new();
    session
        .init(
            pb::InitRequest {
                template_source_archive: archive,
                ..Default::default()
            },
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("init");
    session
        .plan(plan_request(), tx.clone(), cancel.clone())
        .await
        .expect("plan");
    let graph = session
        .graph(
            pb::GraphRequest {
                metadata: Some(metadata()),
                source: pb::GraphSource::Plan as i32,
            },
            tx,
            cancel,
        )
        .await
        .expect("graph");
    let preset = graph.presets.first().expect("preset");
    let image = preset
        .parameters
        .iter()
        .find(|parameter| parameter.name == "image")
        .expect("image preset value");
    let secret = preset
        .parameters
        .iter()
        .find(|parameter| parameter.name == "secret")
        .expect("secret preset value");
    assert!(!image.sensitive);
    assert!(secret.sensitive, "sensitive preset values stay marked");
    assert_eq!(preset.description, "Dev bundle");
    assert_eq!(preset.icon, "/i/dev.svg");
    assert!(
        preset.default,
        "the default flag survives graph serialization"
    );
    assert_eq!(preset.desired_instances, 2);
    assert_eq!(preset.prebuild_expiration_policy, "30m");
    assert_eq!(preset.prebuild_scheduling, "@daily");
}

#[tokio::test]
async fn cancellation_still_returns_init_complete() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let fake = install_fake(dir.path());
    let bridge = fake_bridge(&fake);
    let started = dir.path().join("session-started");
    let started_raw = started.to_string_lossy().into_owned();
    let archive = template_archive(&[("hang.json", &started_raw)]);
    let mut session = Provisioner::session(&bridge, config()).await;
    let (tx, _rx) = log_channel();
    let cancel = CancelToken::new();
    let remote_cancel = cancel.clone();
    let handle = tokio::spawn(async move {
        session
            .init(
                pb::InitRequest {
                    template_source_archive: archive,
                    ..Default::default()
                },
                tx,
                remote_cancel,
            )
            .await
    });
    wait_for_path(&started).await;
    let canceled_at = Instant::now();
    cancel.cancel();
    let complete = handle
        .await
        .expect("task")
        .expect("cancellation completes normally");
    assert_ne!(complete.error, "");
    assert!(
        started.with_extension("int").exists(),
        "SIGINT was delivered"
    );
    assert!(canceled_at.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn init_rejects_disallowed_archive_files() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let fake = install_fake(dir.path());
    let bridge = fake_bridge(&fake);
    let archive = template_archive(&[("main.tf", ""), ("payload.exe", "not allowed")]);
    let mut session = Provisioner::session(&bridge, config()).await;
    let (tx, _rx) = log_channel();
    let err = session
        .init(
            pb::InitRequest {
                template_source_archive: archive,
                ..Default::default()
            },
            tx,
            CancelToken::new(),
        )
        .await
        .expect_err("disallowed file rejected");
    assert!(err.to_string().contains("disallowed extension"), "{err}");
}

#[tokio::test]
async fn init_rejects_archive_escape_entries() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let unique = dir
        .path()
        .file_name()
        .expect("temporary directory name")
        .to_string_lossy();
    let filename = format!("{unique}-escape.tf");
    let escaped = std::env::temp_dir().join(&filename);
    assert!(!escaped.exists(), "unique escape path must be absent");
    let cases = [
        (format!("../{filename}"), tar::EntryType::Regular, None),
        (
            escaped.to_string_lossy().into_owned(),
            tar::EntryType::Regular,
            None,
        ),
        (
            "link.tf".to_string(),
            tar::EntryType::Symlink,
            Some(escaped.to_string_lossy().into_owned()),
        ),
        (
            "hard.tf".to_string(),
            tar::EntryType::Link,
            Some("main.tf".to_string()),
        ),
    ];
    for (path, kind, link) in cases {
        let contents: &[u8] = if kind.is_file() { b"test" } else { b"" };
        let mut archive = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut archive);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            if let Some(target) = link {
                header.set_link_name(target).expect("fixture link target");
            }
            let path_bytes = path.as_bytes();
            assert!(path_bytes.len() <= 100, "fixture path fits the tar header");
            let header_bytes = header.as_mut_bytes();
            header_bytes[..100].fill(0);
            header_bytes[..path_bytes.len()].copy_from_slice(path_bytes);
            header.set_cksum();
            builder.append(&header, contents).expect("fixture entry");
            builder.finish().expect("finish fixture archive");
        }
        let bridge = tfr::TerraformBridge::from_binary(tfr::ResolvedBinary {
            path: dir.path().join("must-not-run"),
            product: Product::OpenTofu,
            version: tfr::CliVersion::parse("1.8.4").expect("version"),
        });
        let mut session = Provisioner::session(&bridge, config()).await;
        let (tx, _rx) = log_channel();
        let error = session
            .init(
                pb::InitRequest {
                    template_source_archive: archive,
                    ..Default::default()
                },
                tx,
                CancelToken::new(),
            )
            .await
            .expect_err("archive escape must be rejected");
        assert!(error.to_string().contains("archive"), "{error}");
        let did_escape = escaped.exists();
        if did_escape {
            std::fs::remove_file(&escaped).expect("clean escaped fixture");
        }
        assert!(!did_escape, "archive entry escaped to {escaped:?}");
    }
}

#[tokio::test]
async fn init_rejects_backends_that_escape_job_directory() {
    for (name, source, expected) in [
        (
            "main.tf",
            "terraform {\n  backend \"s3\" {}\n}\n",
            "non-local backend",
        ),
        (
            "main.tf.json",
            r#"{"terraform":{"backend":{"s3":{}}}}"#,
            "non-local backend",
        ),
        (
            "main.tf",
            "terraform {\n  backend \"local\" {\n    path = \"/tmp/shared.tfstate\"\n  }\n}\n",
            "local backend path",
        ),
    ] {
        let dir = tempfile::tempdir().expect("tmpdir");
        let bridge = tfr::TerraformBridge::from_binary(tfr::ResolvedBinary {
            path: dir.path().join("must-not-run"),
            product: Product::OpenTofu,
            version: tfr::CliVersion::parse("1.8.4").expect("version"),
        });
        let mut session = Provisioner::session(&bridge, config()).await;
        let (tx, _rx) = log_channel();
        let err = session
            .init(
                pb::InitRequest {
                    template_source_archive: template_archive(&[(name, source)]),
                    ..Default::default()
                },
                tx,
                CancelToken::new(),
            )
            .await
            .expect_err("unsafe backend rejected before process spawn");
        assert!(err.to_string().contains(expected), "got {err}");
    }
}

#[test]
fn module_archive_is_deterministic_and_job_relative() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let modules = dir.path().join(".terraform/modules");
    std::fs::create_dir_all(modules.join("example")).expect("module dirs");
    std::fs::write(modules.join("modules.json"), "{}\n").expect("module manifest");
    let module_file = modules.join("example/main.tf");
    std::fs::write(&module_file, "# module\n").expect("module source");

    let first = tfr::create_module_archive(dir.path())
        .expect("module archive")
        .expect("cache present");
    assert_eq!(
        first.sha256,
        sha2::Sha256::digest(&first.bytes).to_vec(),
        "hash covers the exact archive bytes"
    );
    let mut archive = tar::Archive::new(first.bytes.as_slice());
    let paths = archive
        .entries()
        .expect("tar entries")
        .map(|entry| {
            entry
                .expect("tar entry")
                .path()
                .expect("entry path")
                .into_owned()
        })
        .collect::<Vec<_>>();
    assert!(
        paths
            .iter()
            .any(|path| path.ends_with(".terraform/modules/example/main.tf")),
        "job-relative module path: {paths:?}"
    );
    assert!(
        paths
            .iter()
            .any(|path| path.ends_with(".terraform/modules/modules.json")),
        "module manifest included: {paths:?}"
    );
    assert!(paths.iter().all(|path| {
        path.starts_with(".terraform/modules")
            && !path.is_absolute()
            && !path
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
    }));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&module_file, std::fs::Permissions::from_mode(0o600))
            .expect("change module mode");
    }
    let second = tfr::create_module_archive(dir.path())
        .expect("second module archive")
        .expect("cache present");
    assert_eq!(first, second, "metadata changes do not alter archive bytes");
}

#[cfg(unix)]
#[test]
fn module_archive_rejects_symbolic_links() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let modules = dir.path().join(".terraform/modules");
    std::fs::create_dir_all(&modules).expect("module dir");
    let outside = dir.path().join("outside.tf");
    std::fs::write(&outside, "# outside\n").expect("outside file");
    std::os::unix::fs::symlink(&outside, modules.join("link.tf")).expect("module symlink");
    let error = tfr::create_module_archive(dir.path()).expect_err("symlink rejected");
    assert!(error.to_string().contains("symbolic link"), "{error}");
}

#[tokio::test]
async fn init_returns_module_archive_bytes_without_a_file_ref() {
    for omit in [false, true] {
        let dir = tempfile::tempdir().expect("tmpdir");
        let fake = install_fake(dir.path());
        let bridge = fake_bridge(&fake);
        let mut session = Provisioner::session(&bridge, config()).await;
        let (tx, _rx) = log_channel();
        let initialized = session
            .init(
                pb::InitRequest {
                    template_source_archive: template_archive(&[("main.tf", "")]),
                    omit_module_files: omit,
                    initial_module_tar_hash: b"stale-input-hash".to_vec(),
                },
                tx,
                CancelToken::new(),
            )
            .await
            .expect("init");
        if omit {
            assert_eq!(initialized.module_archive, Vec::<u8>::new());
            assert_eq!(initialized.module_files_hash, Vec::<u8>::new());
        } else {
            assert!(
                !initialized.module_archive.is_empty(),
                "archive bytes cross the session contract"
            );
            let digest = sha2::Sha256::digest(&initialized.module_archive).to_vec();
            assert_eq!(
                digest, initialized.module_files_hash,
                "hash covers the exact archive bytes"
            );
            assert_ne!(initialized.module_files_hash, b"stale-input-hash");
            let mut archive = tar::Archive::new(initialized.module_archive.as_slice());
            let saw_module = archive
                .entries()
                .expect("tar entries")
                .filter_map(|entry| {
                    entry
                        .ok()
                        .map(|entry| entry.path().ok().map(std::borrow::Cow::into_owned))
                })
                .flatten()
                .any(|path| path.ends_with(".terraform/modules/modules.json"));
            assert!(saw_module, "archive restores the module cache");
        }
    }
}

#[test]
fn plan_diff_human_render_golden() {
    let plan: tfr::Plan = serde_json::from_str(&read_fixture("plan.json")).expect("plan");
    let expected = "\
+- aws_instance.keep
  # instance_type forces replacement
+ docker_container.dev
~ google_compute_instance.vm
  machine_type: \"e2-small\" -> \"e2-medium\"
  password: \"hunter1\" -> \"hunter2\"
";
    assert_eq!(tfr::render(&plan, &[]), expected);
    assert_eq!(tfr::replacements(&plan), ["aws_instance.keep"]);
}

#[test]
fn replacement_paths_are_derived_from_before_after() {
    let mut plan: tfr::Plan = serde_json::from_str(&read_fixture("plan.json")).expect("plan");
    let change = &mut plan
        .resource_changes
        .iter_mut()
        .find(|change| change.address == "aws_instance.keep")
        .expect("replacement")
        .change;
    change.replace_paths.clear();
    change.before = Some(json!({
        "instance_type": "t3.medium",
        "network": {"mtu": 1400},
        "tags": ["a"]
    }));
    change.after = Some(json!({
        "instance_type": "t3.large",
        "network": {"mtu": 1500},
        "tags": ["a", "b"]
    }));
    let diffs = tfr::summarize(&plan);
    let replacement = diffs
        .iter()
        .find(|diff| diff.address == "aws_instance.keep")
        .expect("replacement diff");
    assert_eq!(
        replacement.replace_paths,
        ["instance_type", "network.mtu", "tags[1]"]
    );
    let rendered = tfr::render(&plan, &[]);
    assert!(rendered.contains("# network.mtu forces replacement"));
    assert!(rendered.contains("# tags[1] forces replacement"));
}

#[test]
fn render_honors_sensitive_trees_before_encoding() {
    let plan: tfr::Plan = serde_json::from_value(json!({
        "format_version": "1.2",
        "resource_changes": [{
            "address": "example_resource.res",
            "mode": "managed",
            "type": "example_resource",
            "name": "res",
            "change": {
                "actions": ["update"],
                "before": {
                    "list": ["provider-only-token", "visible"],
                    "mixed": "q: quoted\"secret and multi\nline tail",
                    "nested": {"keep": "shown", "token": "provider-only-token"},
                    "password": "x hunter2 y",
                    "plain": "before",
                    "quoted": "a\"b"
                },
                "after": {
                    "computed": "hidden-by-malformed-marker",
                    "list": ["x", "visible"],
                    "mixed": "m2",
                    "nested": {"keep": "shown2", "token": "provider-only-token-2"},
                    "password": "z",
                    "plain": "after",
                    "quoted": "back\\slash and new\nline"
                },
                "before_sensitive": {
                    "list": [true],
                    "nested": {"token": true},
                    "quoted": true
                },
                "after_sensitive": {
                    "computed": "malformed-shape",
                    "list": [true],
                    "nested": {"token": true},
                    "quoted": true
                }
            }
        }]
    }))
    .expect("sensitive plan");
    let secrets = vec![
        "multi\nline".to_string(),
        "quoted\"secret".to_string(),
        "hunter2".to_string(),
    ];
    let expected = "\
~ example_resource.res
  computed: (new) [redacted]
  list: [\"[redacted]\",\"visible\"] -> [\"[redacted]\",\"visible\"]
  mixed: \"q: [redacted] and [redacted] tail\" -> \"m2\"
  nested: {\"keep\":\"shown\",\"token\":\"[redacted]\"} -> {\"keep\":\"shown2\",\"token\":\"[redacted]\"}
  password: \"x [redacted] y\" -> \"z\"
  plain: \"before\" -> \"after\"
  quoted: [redacted] -> [redacted]
";
    assert_eq!(tfr::render(&plan, &secrets), expected);
    let rendered = tfr::render(&plan, &secrets);
    for leaked in [
        "provider-only-token",
        "provider-only-token-2",
        "hidden-by-malformed-marker",
        "hunter2",
        "multi\nline",
        "quoted\"secret",
        "a\"b",
        "back\\slash",
    ] {
        assert!(!rendered.contains(leaked), "leaked {leaked:?}");
    }
}

#[test]
fn render_redacts_nested_json_encoded_secrets() {
    let secrets = vec![
        "quoted\"secret".to_string(),
        "back\\slash".to_string(),
        "multi\nline".to_string(),
    ];
    let plan: tfr::Plan = serde_json::from_value(json!({
        "format_version": "1.2",
        "resource_changes": [{
            "address": "example.res",
            "mode": "managed",
            "type": "example",
            "name": "res",
            "change": {
                "actions": ["update"],
                "before": {"nested": {"old": "old"}},
                "after": {"nested": {
                    "quoted": "prefix quoted\"secret suffix",
                    "backslash": "prefix back\\slash suffix",
                    "multiline": "prefix multi\nline suffix"
                }}
            }
        }]
    }))
    .expect("plan");
    let rendered = tfr::render(&plan, &secrets);
    for secret in &secrets {
        let encoded = serde_json::to_string(secret).expect("encoded secret");
        let encoded_body = &encoded[1..encoded.len() - 1];
        assert!(
            !rendered.contains(secret) && !rendered.contains(encoded_body),
            "nested secret leaked in raw or JSON-encoded form: {secret:?}\n{rendered}"
        );
    }
}

#[test]
fn render_redacts_unknown_values_marked_sensitive() {
    let plan: tfr::Plan = serde_json::from_value(json!({
        "format_version": "1.2",
        "resource_changes": [{
            "address": "example_resource.res",
            "mode": "managed",
            "type": "example_resource",
            "name": "res",
            "change": {
                "actions": ["update"],
                "before": {},
                "after": {"token": null},
                "after_unknown": {"token": true},
                "after_sensitive": {"token": true}
            }
        }]
    }))
    .expect("unknown sensitive plan");
    assert_eq!(
        tfr::render(&plan, &[]),
        "~ example_resource.res\n  token: (new) [redacted]\n"
    );
}

#[test]
fn variable_block_schema_goldens() {
    let vars = tfr::parse_variables(&read_fixture("vars_basic.tf")).expect("parse vars");
    let by_name: BTreeMap<&str, &tfr::TemplateVariable> = vars
        .iter()
        .map(|variable| (variable.name.as_str(), variable))
        .collect();
    assert_eq!(by_name.len(), 4);
    assert_eq!(
        tfr::variable_schema(by_name["image"]),
        json!({
            "type": "string",
            "description": "Container image to run.",
            "default": "ubuntu:24.04",
            "x-libredev": {"required": false, "sensitive": false},
        })
    );
    assert_eq!(
        tfr::variable_schema(by_name["regions"]),
        json!({
            "type": "array",
            "items": {"type": "string"},
            "default": ["eu-west-1"],
            "x-libredev": {"required": false, "sensitive": false},
        })
    );
    let ssh = by_name["ssh_key"];
    assert!(ssh.required && ssh.sensitive);
    assert_eq!(
        tfr::variable_schema(by_name["cpus"]),
        json!({
            "type": "number",
            "description": "CPU limit.",
            "default": 1,
            "x-libredev": {"required": false, "sensitive": false},
        })
    );

    let edge = tfr::parse_variables(&read_fixture("vars_edge.tf")).expect("parse edge");
    for var in &edge {
        assert!(!var.required, "{:?} has a default expression", var.name);
        assert_eq!(var.default, None, "non-literal defaults are not rendered");
    }

    for bad in [
        "variable \"labels\" { type = map(string) }",
        "variable \"anything\" { type = any }",
    ] {
        assert!(
            tfr::parse_variables(bad).is_err(),
            "unsupported type: {bad}"
        );
    }
}

#[test]
fn evaluated_parameter_schema_golden() {
    let plan: tfr::Plan = serde_json::from_str(&read_fixture("plan.json")).expect("plan");
    let values = plan.planned_values.as_ref().expect("planned values");
    let evaluated = tfr::find_evaluated_parameters(values);
    assert_eq!(evaluated.len(), 1);
    let schema = tfr::parameter_schema(&evaluated[0]).expect("parameter schema");
    assert_eq!(
        schema,
        json!({
            "type": "string",
            "title": "Image",
            "description": "Container image",
            "default": "ubuntu:24.04",
            "enum": ["ubuntu:24.04", "debian:12"],
            "x-libredev": {
                "form": "dropdown",
                "icon": "/icon/docker.svg",
                "order": 1,
                "mutable": true,
                "ephemeral": false,
                "sensitive": false,
                "required": true,
                "options": [
                    {"value": "ubuntu:24.04", "name": "Ubuntu"},
                    {"value": "debian:12", "name": "Debian"},
                ],
            },
        })
    );

    let number: BTreeMap<String, Value> = serde_json::from_value(json!({
        "name": "cpus",
        "type": "number",
        "optional": true,
        "form_type": "slider",
        "validation": [{"min": 1, "max": 8, "monotonic": "increasing"}]
    }))
    .expect("number parameter");
    let schema = tfr::parameter_schema(&number).expect("number schema");
    assert_eq!(schema["minimum"], json!(1));
    assert_eq!(schema["maximum"], json!(8));
    assert_eq!(schema["x-libredev"]["monotonic"], json!("increasing"));
    assert_eq!(schema["x-libredev"]["required"], json!(false));

    let numeric_options: BTreeMap<String, Value> = serde_json::from_value(json!({
        "name": "cpus",
        "type": "number",
        "options": [
            {"name": "One", "value": "1"},
            {"name": "Two", "value": "2"},
            {"name": "Four", "value": "4"}
        ],
        "styling": "{\"theme\":\"dark\"}"
    }))
    .expect("numeric options");
    let schema = tfr::parameter_schema(&numeric_options).expect("numeric option schema");
    assert_eq!(schema["enum"], json!([1, 2, 4]));
    assert_eq!(schema["x-libredev"]["options"][0]["value"], json!("1"));
    assert_eq!(schema["x-libredev"]["styling"], json!({"theme": "dark"}));

    let disabled: BTreeMap<String, Value> = serde_json::from_value(json!({
        "name": "cpus",
        "type": "number",
        "validation": [{"min": 1, "min_disabled": true, "max": 8}]
    }))
    .expect("disabled validation");
    let schema = tfr::parameter_schema(&disabled).expect("disabled validation schema");
    assert!(schema.get("minimum").is_none());
    assert_eq!(schema["maximum"], json!(8));
    let rich = tfr::rich_parameter(&disabled).expect("disabled validation proto");
    let validation = rich.validations.expect("validation");
    assert_eq!(validation.min, None);
    assert_eq!(validation.max, Some(8));

    let disabled_max: BTreeMap<String, Value> = serde_json::from_value(json!({
        "name": "cpus",
        "type": "number",
        "validation": [{"min": 1, "max": 8, "max_disabled": true}]
    }))
    .expect("disabled maximum");
    let schema = tfr::parameter_schema(&disabled_max).expect("disabled maximum schema");
    assert_eq!(schema["minimum"], json!(1));
    assert!(schema.get("maximum").is_none());
    let rich = tfr::rich_parameter(&disabled_max).expect("disabled maximum proto");
    let validation = rich.validations.expect("validation");
    assert_eq!(validation.min, Some(1));
    assert_eq!(validation.max, None);

    for styling in [json!("{"), json!("[]"), json!(42)] {
        let invalid: BTreeMap<String, Value> =
            serde_json::from_value(json!({"name": "x", "styling": styling}))
                .expect("invalid styling map");
        assert!(
            tfr::parameter_schema(&invalid).is_err(),
            "invalid styling must be rejected: {styling}"
        );
    }

    let bogus: BTreeMap<String, Value> =
        serde_json::from_value(json!({"name": "x", "form_type": "sliderule"})).expect("map");
    assert!(
        tfr::parameter_schema(&bogus).is_err(),
        "unknown form_type errors"
    );
}

#[test]
fn workspace_tag_static_analysis_golden() {
    let source = read_fixture("vars_tags.tf");
    let analysis = tfr::analyze_workspace_tags([source.as_str()]).expect("tags");
    assert_eq!(
        analysis.values,
        BTreeMap::from([
            ("env".into(), "dev".into()),
            ("arch".into(), "arm64".into()),
            ("cloud".into(), "docker".into()),
            ("summary".into(), "dev-arm64".into()),
        ])
    );
    assert_eq!(analysis.inputs.variables, ["environment", "region"]);
    assert_eq!(analysis.inputs.parameters, ["architecture"]);
}

#[test]
fn tag_parameter_defaults_are_keyed_by_block_label() {
    // `data.libredev_parameter.<key>` is an HCL traversal: the map key is the
    // block label, never the `name` argument. A default keyed by `name` would
    // leave the tag unresolved.
    let source = "
variable \"environment\" {
  type    = string
  default = \"dev\"
}

data \"libredev_parameter\" \"internal_label\" {
  name    = \"architecture\"
  default = \"arm64\"
}

data \"libredev_workspace_tags\" \"tags\" {
  tags = {
    \"static\" = data.libredev_parameter.internal_label.value
    \"named\"  = data.libredev_parameter.internal_label.name
  }
}
";
    let analysis = tfr::analyze_workspace_tags([source]).expect("tags");
    assert_eq!(
        analysis.values,
        BTreeMap::from([
            ("static".into(), "arm64".into()),
            ("named".into(), "architecture".into()),
        ])
    );
    assert_eq!(analysis.inputs.variables, Vec::<String>::new());
    assert_eq!(analysis.inputs.parameters, ["internal_label"]);
}

#[test]
fn parameter_env_hash_goldens() {
    assert_eq!(
        tfr::parameter_env_name("image"),
        "LIBREDEV_PARAMETER_6105d6cc76af400325e94d588ce511be5bfdbb73b437dc51eca43917d7a43e3d"
    );
    assert_eq!(
        tfr::parameter_env_name_previous("region"),
        "LIBREDEV_PARAMETER_PREVIOUS_c697d2981bf416569a16cfbcdec1542b5398f3cc77d2b905819aa99c46ecf6f6"
    );
    let token_env = tfr::running_agent_token_env_name("agent-1");
    let suffix = token_env
        .strip_prefix("LIBREDEV_RUNNING_WORKSPACE_AGENT_TOKEN_")
        .expect("prefix");
    assert_eq!(suffix.len(), 64, "sha256 hex length");
    assert!(
        suffix
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
    );
}

#[test]
fn child_env_injection_golden() {
    let parent = vec![
        ("PATH".to_string(), "/usr/bin".to_string()),
        (
            "LIBREDEV_PG_CONNECTION_URL".to_string(),
            "postgres://secret".to_string(),
        ),
        ("TF_LOG".to_string(), "trace".to_string()),
        ("TF_DATA_DIR".to_string(), "/tmp/stale".to_string()),
    ];
    let mut ctx = basic_ctx();
    ctx.is_prebuild = true;
    ctx.is_prebuild_claim = true;
    ctx.prebuild_count = 3;
    ctx.owner_session_token = Some("owner-secret".into());
    ctx.variables
        .insert("ssh_key".into(), "plain-secret".into());
    ctx.sensitive_variables = BTreeSet::from(["ssh_key".into()]);
    let env = tfr::build_env(&ctx, &parent);
    let owned: BTreeMap<&str, &str> = env
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    assert!(
        !env.iter()
            .any(|(key, _)| key == "LIBREDEV_PG_CONNECTION_URL")
    );
    assert_eq!(owned.get("TF_LOG"), Some(&"JSON"));
    assert_eq!(env.iter().filter(|(key, _)| key == "TF_LOG").count(), 1);
    assert_eq!(owned.get("TF_IN_AUTOMATION"), Some(&"1"));
    assert_eq!(owned.get("TF_INPUT"), Some(&"0"));
    assert_eq!(owned.get("LIBREDEV_URL"), Some(&"https://libredev.test"));
    assert_eq!(owned.get("LIBREDEV_WORKSPACE_TRANSITION"), Some(&"start"));
    assert_eq!(
        owned.get(
            "LIBREDEV_PARAMETER_6105d6cc76af400325e94d588ce511be5bfdbb73b437dc51eca43917d7a43e3d"
        ),
        Some(&"ubuntu:24.04")
    );
    assert_eq!(
        owned.get("LIBREDEV_WORKSPACE_OWNER_GROUPS"),
        Some(&"[\"devs\"]")
    );
    assert_eq!(
        owned.get(
            "LIBREDEV_PARAMETER_PREVIOUS_2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b"
        ),
        Some(&"hunter1"),
        "secret previous value present"
    );
    assert_eq!(owned.get("LIBREDEV_WORKSPACE_IS_PREBUILD"), Some(&"true"));
    assert_eq!(
        owned.get("LIBREDEV_WORKSPACE_IS_PREBUILD_CLAIM"),
        Some(&"true")
    );
    assert_eq!(owned.get("LIBREDEV_WORKSPACE_PREBUILD_COUNT"), Some(&"3"));
    assert!(
        tfr::safe_base_env(&parent)
            .iter()
            .all(|(key, _)| key != "TF_DATA_DIR")
    );
    let secrets = ctx.secrets();
    for secret in [
        "hunter2",
        "hunter1",
        "plain-secret",
        "owner-secret",
        "ldv_ag_old",
    ] {
        assert!(secrets.contains(&secret.to_string()), "missing {secret}");
    }
}

#[test]
fn safe_base_env_passes_agent_scripts_and_strips_other_libredev_vars() {
    let parent = vec![
        (
            "LIBREDEV_AGENT_SCRIPT_LINUX_ARM64".to_string(),
            "exec libredev_agent".to_string(),
        ),
        ("LIBREDEV_SECRET_KEY".to_string(), "nope".to_string()),
        ("LIBREDEV_PROVISIONER_PSK".to_string(), "nope".to_string()),
        ("PATH".to_string(), "/usr/bin".to_string()),
    ];
    let kept = tfr::safe_base_env(&parent);
    let keys: Vec<&str> = kept.iter().map(|(key, _)| key.as_str()).collect();
    assert!(
        keys.contains(&"LIBREDEV_AGENT_SCRIPT_LINUX_ARM64"),
        "provider init_script injection must survive to tofu: {keys:?}"
    );
    assert!(keys.contains(&"PATH"));
    assert!(!keys.contains(&"LIBREDEV_SECRET_KEY"));
    assert!(!keys.contains(&"LIBREDEV_PROVISIONER_PSK"));
}

#[test]
fn safe_base_env_never_leaks_agent_credentials_to_children() {
    // Spec 38, section 4: devcontainer child credentials arrive only through
    // the controller's injection exec. A daemon host that happens to carry
    // agent credentials in its process environment must not leak them into
    // the terraform child through the bridge.
    let parent = vec![
        ("PATH".to_string(), "/usr/bin".to_string()),
        (
            "LIBREDEV_AGENT_TOKEN".to_string(),
            "ldv_ag_leak".to_string(),
        ),
        (
            "LIBREDEV_WORKSPACE_AGENT_NAME".to_string(),
            "devcontainer-leak".to_string(),
        ),
        (
            "LIBREDEV_AGENT_DEVCONTAINERS_ENABLE".to_string(),
            "true".to_string(),
        ),
    ];
    let kept = tfr::safe_base_env(&parent);
    let keys: Vec<&str> = kept.iter().map(|(key, _)| key.as_str()).collect();
    assert_eq!(
        keys,
        ["PATH"],
        "only the neutral parent environment survives: {keys:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines)] // one mirror layout walked end to end
fn provider_filesystem_mirror_materialization() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let source = dir.path().join("provider-src");
    std::fs::write(&source, "placeholder provider binary").expect("placeholder");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o755))
            .expect("chmod provider");
    }
    let mirror = dir.path().join("mirror");
    let config = tfr::materialize(&mirror, "1.0.0", &source, None).expect("materialize");
    let contents = std::fs::read_to_string(&config).expect("cli config");
    assert!(contents.contains("filesystem_mirror"));
    assert!(contents.contains("registry.opentofu.org/libredev/libredev"));
    assert!(contents.contains("registry.terraform.io/libredev/libredev"));
    assert!(contents.contains("exclude ="));
    assert!(!contents.contains("exclusion ="));

    // Catch-all extra mirror (baked third-party providers): rendered after
    // the scoped mirror, before direct, with no include filter.
    let extra = dir.path().join("baked");
    std::fs::create_dir_all(&extra).expect("extra dir");
    let config = tfr::materialize(&mirror, "1.0.0", &source, Some(&extra)).expect("materialize");
    let contents = std::fs::read_to_string(&config).expect("cli config");
    let extra_at = contents
        .find(&extra.display().to_string())
        .expect("extra mirror rendered");
    let direct_at = contents.find("direct {").expect("direct installer");
    assert!(
        extra_at < direct_at,
        "extra mirror must precede the direct installer"
    );
    assert_eq!(
        contents.matches("filesystem_mirror").count(),
        2,
        "scoped and catch-all mirrors: {contents}"
    );
    let missing = dir.path().join("no-such-dir");
    assert!(tfr::materialize(&mirror, "1.0.0", &source, Some(&missing)).is_err());
    let on_disk: Vec<PathBuf> = [
        tfr::provider_binary_path(&mirror, "1.0.0", "registry.opentofu.org"),
        tfr::provider_binary_path(&mirror, "1.0.0", "registry.terraform.io"),
    ]
    .into_iter()
    .filter(|path| path.is_file())
    .collect();
    assert_eq!(on_disk.len(), 2, "provider mirrored for both registries");
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    assert!(on_disk[0].ends_with("darwin_arm64/terraform-provider-libredev_v1.0.0"));
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    assert!(on_disk[0].ends_with("darwin_amd64/terraform-provider-libredev_v1.0.0"));
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    assert!(on_disk[0].ends_with("linux_arm64/terraform-provider-libredev_v1.0.0"));
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    assert!(on_disk[0].ends_with("linux_amd64/terraform-provider-libredev_v1.0.0"));
    {
        use std::os::unix::fs::PermissionsExt;
        assert_ne!(
            std::fs::metadata(&on_disk[0])
                .expect("metadata")
                .permissions()
                .mode()
                & 0o111,
            0
        );
    }

    let job = dir.path().join("job");
    std::fs::create_dir(&job).expect("job dir");
    std::fs::write(
        job.join(".terraform.lock.hcl"),
        r#"# retain this lockfile header
provider "registry.terraform.io/hashicorp/docker" {
  version = "3.0.0"
  hashes  = ["h1:keep"]
}

provider "registry.opentofu.org/libredev/libredev" {
  version = "0.9.0"
  hashes  = ["h1:stale"]
}
"#,
    )
    .expect("existing lockfile");
    tfr::preseed_lockfile(&job, "1.0.0", &["h1:abc".into(), "h1:def".into()]).expect("lockfile");
    let lock = std::fs::read_to_string(job.join(".terraform.lock.hcl")).expect("lock");
    assert!(lock.contains("# retain this lockfile header"));
    assert!(lock.contains("registry.terraform.io/hashicorp/docker"));
    assert!(
        lock.contains("h1:keep"),
        "unrelated provider hash preserved"
    );
    assert!(!lock.contains("h1:stale"), "stale bundled hash replaced");
    assert!(lock.contains("\"1.0.0\""));
    assert!(lock.contains("h1:abc"));
    assert!(lock.contains("registry.opentofu.org/libredev/libredev"));
    assert!(lock.contains("registry.terraform.io/libredev/libredev"));
    let parsed: hcl::Body = lock.parse().expect("updated lockfile HCL");
    for address in [
        "registry.opentofu.org/libredev/libredev",
        "registry.terraform.io/libredev/libredev",
    ] {
        assert_eq!(
            parsed
                .blocks()
                .filter(|block| {
                    block.identifier.as_str() == "provider"
                        && block.labels.first().map(hcl::BlockLabel::as_str) == Some(address)
                })
                .count(),
            1,
            "one current entry for {address}"
        );
    }
}

#[test]
fn daily_cost_validation_is_whole_non_negative_generic_credits() {
    for valid in [0.0, 1.0, f64::from(i32::MAX)] {
        tfr::validate_daily_cost(valid, "test").expect("whole non-negative credit cost");
    }
    for invalid in [
        0.25,
        -1.0,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::from(i32::MAX) + 1.0,
    ] {
        let error = tfr::validate_daily_cost(invalid, "test").expect_err("invalid cost");
        assert!(
            error.to_string().contains("generic credits/day"),
            "unexpected error for {invalid}: {error}"
        );
    }
}

#[test]
fn state_extraction_golden() {
    let state: tfr::State = serde_json::from_str(&read_fixture("state.json")).expect("state");
    let values = state.values.expect("values");
    let dot = "\
digraph {
  \"docker_container.dev\" -> { \"data.libredev_parameter.image\" ; \"libredev_agent.dev\" }
  \"aws_instance.keep\" -> \"libredev_agent.dev\"
  \"kubernetes_pod.pod\" -> \"libredev_agent.second\"
}";
    let graph = tfr::DotGraph::parse(dot);
    let extracted = tfr::convert(&values, Some(&graph)).expect("convert");
    let agents: BTreeMap<&str, &tfr::Agent> = extracted
        .agents
        .iter()
        .map(|agent| (agent.name.as_str(), agent))
        .collect();
    assert_eq!(agents.len(), 2, "both agents extracted");
    let dev = agents["dev"];
    assert_eq!(dev.instance_id.as_deref(), Some("container-cid"));
    assert_eq!(dev.apps.len(), 2, "token references attach apps");
    assert_eq!(dev.apps[0].slug, "code");
    assert_eq!(
        dev.apps[0].healthcheck_url,
        "http://127.0.0.1:19999/healthz"
    );
    assert_eq!(dev.apps[0].healthcheck_interval_ms, 30_000);
    assert_eq!(dev.apps[0].healthcheck_threshold, 3);
    assert_eq!(
        dev.apps[0]
            .healthcheck_headers
            .get("X-Health")
            .map(String::as_str),
        Some("probe")
    );
    assert_eq!(dev.apps[0].group, "editors");
    assert_eq!(dev.apps[0].order, 1);
    assert_eq!(
        dev.apps[0].open_in, "slim_window",
        "the kebab spelling normalizes to the spec 16 snake_case"
    );
    assert!(!dev.apps[0].hidden);
    assert_eq!(dev.apps[0].tooltip, "Open code-server");
    assert_eq!(dev.apps[1].slug, "8080");
    assert!(dev.apps[1].subdomain);
    assert!(
        dev.apps[1].healthcheck_url.is_empty(),
        "no healthcheck block means no probe"
    );
    assert_eq!(dev.display_apps, ["vscode", "web_terminal"]);
    assert_eq!(dev.instance_type.as_deref(), Some("ubuntu:24.04"));
    let second = agents["second"];
    assert!(
        second.display_apps.is_empty(),
        "omitted means no display apps"
    );
    assert_eq!(second.scripts.len(), 1, "id references attach scripts");
    assert!(second.scripts[0].run_on_start);
    assert!(second.scripts[0].start_blocks_login);
    assert_eq!(second.env.get("EXTRA").map(String::as_str), Some("x"));
    let total = tfr::total_daily_cost(&extracted);
    assert!(
        (total - 1.0).abs() < 1e-9,
        "daily credit total, got {total}"
    );

    let bad = r#"{"version":4,"terraform_version":"1.8.4","serial":1,"values":{"root_module":{"resources":[
        {"address":"libredev_agent.bad_name","mode":"managed","type":"libredev_agent",
         "name":"bad_name","values":{"id":"a1","token":"t"}}]}}}"#;
    let bad_state: tfr::State = serde_json::from_str(bad).expect("bad state");
    assert!(
        tfr::convert(bad_state.values.as_ref().expect("values"), None).is_err(),
        "agent names with underscores are rejected"
    );

    for (resource, expected) in [
        (
            json!({
                "address": "libredev_app.orphan",
                "mode": "managed",
                "type": "libredev_app",
                "name": "orphan",
                "values": {"agent_id": "missing", "slug": "orphan"}
            }),
            "unknown agent_id",
        ),
        (
            json!({
                "address": "libredev_metadata.orphan",
                "mode": "managed",
                "type": "libredev_metadata",
                "name": "orphan",
                "values": {"resource_id": "docker_container.missing"}
            }),
            "unknown metadata target",
        ),
    ] {
        let values: tfr::Values = serde_json::from_value(json!({
            "root_module": {"resources": [resource]}
        }))
        .expect("orphan fixture");
        let err = tfr::convert(&values, None).expect_err("orphan reference rejected");
        assert!(err.to_string().contains(expected), "got {err}");
    }
}

/// State shape for external agents: `libredev_external_agent` instances are
/// agents too — they must extract with `external = true`, flip
/// `has_external_agents`, keep children attached, and never leak into the
/// plain compute-resource list.
#[test]
fn external_agents_extract_as_external_agents() {
    let metal_id = "22222222-3333-4333-8444-555555555555";
    let values: tfr::Values = serde_json::from_value(json!({
        "root_module": {
            "resources": [
                {
                    "address": "libredev_external_agent.metal",
                    "mode": "managed",
                    "type": "libredev_external_agent",
                    "name": "metal",
                    "values": {
                        "id": metal_id,
                        "name": "metal",
                        "token": "ldv_ag_metal_secret",
                        "os": "linux",
                        "arch": "amd64",
                        "auth": "token"
                    }
                },
                {
                    "address": "coder_external_agent.vm",
                    "mode": "managed",
                    "type": "coder_external_agent",
                    "name": "vm",
                    "values": {
                        "id": "33333333-4444-4333-8444-555555555555",
                        "name": "vm",
                        "token": "",
                        "os": "windows",
                        "arch": "amd64",
                        "auth": "instance-id"
                    }
                },
                {
                    "address": "libredev_script.setup",
                    "mode": "managed",
                    "type": "libredev_script",
                    "name": "setup",
                    "values": {
                        "agent_id": metal_id,
                        "display_name": "Setup",
                        "script": "apt-get update",
                        "run_on_start": true
                    }
                },
                {
                    "address": "libredev_env.zone",
                    "mode": "managed",
                    "type": "libredev_env",
                    "name": "zone",
                    "values": {"agent_id": "ldv_ag_metal_secret", "name": "ZONE", "value": "eu"}
                },
                {
                    "address": "docker_container.keep",
                    "mode": "managed",
                    "type": "docker_container",
                    "name": "keep",
                    "values": {"id": "container-1"}
                }
            ]
        }
    }))
    .expect("external agent state");
    let extracted = tfr::convert(&values, None).expect("convert");
    assert!(
        extracted.has_external_agents,
        "external agents flip the flag"
    );
    let agents: BTreeMap<&str, &tfr::Agent> = extracted
        .agents
        .iter()
        .map(|agent| (agent.name.as_str(), agent))
        .collect();
    assert_eq!(agents.len(), 2, "both external agents extracted");
    assert!(agents["metal"].external, "libredev_* spells external");
    assert!(agents["vm"].external, "coder_* spells external too");
    assert_eq!(agents["metal"].operating_system, "linux");
    assert_eq!(agents["vm"].operating_system, "windows");
    assert_eq!(
        agents["metal"].id, metal_id,
        "the provider's id rides along like any agent"
    );
    assert_eq!(
        agents["metal"].scripts.len(),
        1,
        "scripts attach to external agents by agent_id"
    );
    assert_eq!(
        agents["metal"].extra_envs.len(),
        1,
        "env attaches through the token reference too"
    );
    assert!(
        !extracted
            .resources
            .iter()
            .any(|resource| resource.address.contains("external_agent")),
        "external agents never appear as compute resources"
    );
    assert_eq!(
        extracted.resources.len(),
        1,
        "only the real compute resource remains"
    );
}

#[test]
fn templates_without_external_agents_never_flip_the_flag() {
    let values: tfr::Values = serde_json::from_value(json!({
        "root_module": {
            "resources": [
                {
                    "address": "libredev_agent.dev",
                    "mode": "managed",
                    "type": "libredev_agent",
                    "name": "dev",
                    "values": {"id": "44444444-5555-4333-8444-555555555555", "token": "t"}
                }
            ]
        }
    }))
    .expect("regular agent state");
    let extracted = tfr::convert(&values, None).expect("convert");
    assert!(!extracted.has_external_agents);
    assert!(!extracted.agents[0].external);
}

#[test]
fn external_agent_names_follow_the_same_rules_as_regular_agents() {
    let bad_name = r#"{"version":4,"terraform_version":"1.8.4","serial":1,"values":{"root_module":{"resources":[
        {"address":"libredev_external_agent.bad_name","mode":"managed","type":"libredev_external_agent",
         "name":"bad_name","values":{"id":"a1","token":"t"}}]}}}"#;
    let state: tfr::State = serde_json::from_str(bad_name).expect("bad name state");
    assert!(
        tfr::convert(state.values.as_ref().expect("values"), None).is_err(),
        "external agent names with underscores are rejected"
    );

    // Duplicate names collide across kinds: a regular agent named `metal`
    // conflicts with an external agent also named `metal`.
    let values: tfr::Values = serde_json::from_value(json!({
        "root_module": {
            "resources": [
                {"address": "libredev_agent.metal", "mode": "managed", "type": "libredev_agent",
                 "name": "metal", "values": {"id": "55555555-6666-4333-8444-555555555555", "token": "t1"}},
                {"address": "libredev_external_agent.metal", "mode": "managed",
                 "type": "libredev_external_agent", "name": "metal",
                 "values": {"id": "66666666-7777-4333-8444-555555555555", "token": "t2"}}
            ]
        }
    }))
    .expect("duplicate fixture");
    let err = tfr::convert(&values, None).expect_err("duplicate name across kinds rejected");
    assert!(
        err.to_string().contains("duplicate agent name"),
        "got {err}"
    );
}

#[test]
fn preset_and_prebuild_schema_surface() {
    let mut document = json!({
        "root_module": {
            "resources": [
                {
                    "address": "data.libredev_parameter.image",
                    "mode": "data",
                    "type": "libredev_parameter",
                    "name": "image",
                    "values": {"name": "image", "type": "string", "default": "ubuntu:24.04"}
                },
                {
                    "address": "data.libredev_workspace_preset.dev",
                    "mode": "data",
                    "type": "libredev_workspace_preset",
                    "name": "dev",
                    "values": {
                        "name": "dev",
                        "description": "Development",
                        "icon": "/icon/dev.svg",
                        "default": true,
                        "parameters": [{"name": "image", "value": "ubuntu:24.04"}],
                        "prebuilds": [{
                            "instances": 2,
                            "expiration_policy": "expire",
                            "scheduling": "always"
                        }]
                    }
                }
            ]
        }
    });
    let values: tfr::Values = serde_json::from_value(document.clone()).expect("values");
    let extracted = tfr::convert(&values, None).expect("preset conversion");
    assert_eq!(extracted.presets.len(), 1);
    let preset = &extracted.presets[0];
    assert_eq!(preset.name, "dev");
    assert_eq!(preset.description, "Development");
    assert_eq!(preset.icon, "/icon/dev.svg");
    assert!(preset.default);
    assert_eq!(
        preset.parameters.get("image").map(String::as_str),
        Some("ubuntu:24.04")
    );
    let prebuild = preset.prebuild.as_ref().expect("prebuild settings");
    assert_eq!(prebuild.instances, 2);
    assert_eq!(prebuild.expiration_policy, "expire");
    assert_eq!(prebuild.scheduling, "always");

    document["root_module"]["resources"][1]["values"]["parameters"][0]["name"] = json!("missing");
    let values: tfr::Values = serde_json::from_value(document).expect("invalid values");
    assert!(
        tfr::convert(&values, None).is_err(),
        "preset references must name declared parameters"
    );
}

#[test]
fn preset_edge_rules_enforce_shape_and_single_default() {
    let document = |presets: Vec<serde_json::Value>| {
        let mut resources = vec![json!({
            "address": "data.libredev_parameter.image",
            "mode": "data",
            "type": "libredev_parameter",
            "name": "image",
            "values": {"name": "image", "type": "string", "default": "ubuntu:24.04"}
        })];
        for (index, values) in presets.into_iter().enumerate() {
            resources.push(json!({
                "address": format!("data.libredev_workspace_preset.p{index}"),
                "mode": "data",
                "type": "libredev_workspace_preset",
                "name": format!("p{index}"),
                "values": values
            }));
        }
        json!({ "root_module": { "resources": resources } })
    };

    // An omitted or empty `prebuild` block means "no pool", not a shape
    // error; the provider data source always echoes the (possibly empty) list.
    let values: tfr::Values = serde_json::from_value(document(vec![json!({
        "name": "plain",
        "parameters": [],
        "prebuild": []
    })]))
    .expect("values");
    let extracted = tfr::convert(&values, None).expect("empty prebuild list reads as no pool");
    assert!(extracted.presets[0].prebuild.is_none());
    assert!(extracted.presets[0].parameters.is_empty());
    assert_eq!(extracted.presets[0].description, "");

    // Exactly one preset per version may claim the default flag.
    let values: tfr::Values = serde_json::from_value(document(vec![
        json!({"name": "first", "default": true}),
        json!({"name": "second", "default": true}),
    ]))
    .expect("values");
    let error = tfr::convert(&values, None).expect_err("two defaults must be rejected");
    assert!(
        error
            .to_string()
            .contains("only one preset may declare default"),
        "unexpected error: {error}"
    );

    // More than one prebuild block is a shape error (max_items = 1).
    let values: tfr::Values = serde_json::from_value(document(vec![json!({
        "name": "greedy",
        "prebuild": [{"instances": 1}, {"instances": 2}]
    })]))
    .expect("values");
    assert!(
        tfr::convert(&values, None).is_err(),
        "at most one prebuild block per preset"
    );

    // Duplicate preset names are rejected before persistence.
    let values: tfr::Values = serde_json::from_value(document(vec![
        json!({"name": "same"}),
        json!({"name": "same"}),
    ]))
    .expect("values");
    assert!(
        tfr::convert(&values, None).is_err(),
        "preset names are unique"
    );
}

#[test]
fn docker_starter_contract() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/templates/docker/main.tf");
    let source = std::fs::read_to_string(path).expect("docker starter");
    let body: hcl::Body = source.parse().expect("docker starter HCL");

    for data_source in [
        "libredev_workspace",
        "libredev_workspace_owner",
        "libredev_provisioner",
    ] {
        named_block(&body, "data", &[data_source, "me"]);
    }
    for parameter in ["image", "cpus", "memory"] {
        let block = named_block(&body, "data", &["libredev_parameter", parameter]);
        assert!(
            block
                .body
                .blocks()
                .any(|block| block.identifier.as_str() == "validation"),
            "{parameter} must declare validation"
        );
    }
    for (resource_type, name) in [
        ("docker_image", "workspace"),
        ("docker_container", "workspace"),
        ("libredev_agent", "main"),
        ("libredev_agent_instance", "main"),
        ("libredev_metadata", "compute"),
        ("libredev_app", "code_server"),
    ] {
        let block = named_block(&body, "resource", &[resource_type, name]);
        assert!(
            expression(block, "count").contains("data.libredev_workspace.me.start_count"),
            "{resource_type}.{name} must follow the workspace transition"
        );
    }

    let container = named_block(&body, "resource", &["docker_container", "workspace"]);
    let env = expression(container, "env");
    assert!(env.contains("LIBREDEV_AGENT_TOKEN"));
    assert!(env.contains("libredev_agent.main[0].token"));
    let entrypoint = expression(container, "entrypoint");
    assert!(entrypoint.contains("code-server"));
    assert!(entrypoint.contains("host.docker.internal"));
    assert!(entrypoint.contains("libredev_agent.main[0].init_script"));

    let metadata = named_block(&body, "resource", &["libredev_metadata", "compute"]);
    assert_eq!(
        string_attribute(metadata, "resource_id"),
        "docker_container.workspace[0]"
    );
    assert!(
        metadata
            .body
            .blocks()
            .any(|block| block.identifier.as_str() == "item")
    );
    let app = named_block(&body, "resource", &["libredev_app", "code_server"]);
    assert_eq!(string_attribute(app, "slug"), "code-server");
    assert!(expression(app, "agent_id").contains("libredev_agent.main[0].id"));
}

#[tokio::test]
#[ignore = "requires_tofu"]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end CLI script stays linear for diagnosability"
)]
async fn real_cli_when_libredev_tofu_bin_is_set() {
    let explicit = std::env::var_os("LIBREDEV_TOFU_BIN").map(PathBuf::from);
    let Some(path) = explicit else {
        return;
    };
    let resolved = tfr::discover(Some(&path)).await.expect("resolved binary");
    let floor = tfr::floor_for(resolved.product);
    assert!(resolved.version >= floor, "version floor met");
    let dir = tempfile::tempdir().expect("tmpdir");
    std::fs::write(
        dir.path().join("main.tf"),
        "terraform { required_version = \">= 1.6.0\" }\n",
    )
    .expect("minimal template");
    let runner = Runner::new(&resolved.path);
    let mut env = child_env(&[]);
    if let Some(home) = std::env::var_os("HOME") {
        env.push((
            "HOME".into(),
            PathBuf::from(home).to_string_lossy().into_owned(),
        ));
    }
    let cancel = CancelToken::new();
    runner
        .run(
            dir.path(),
            &RunOpts {
                args: tfr::argv_init_for(resolved.version),
                env: env.clone(),
                stage: "init".into(),
                ..Default::default()
            },
            None,
            &cancel,
        )
        .await
        .expect("real init");
    runner
        .run(
            dir.path(),
            &RunOpts {
                args: tfr::argv_plan(&BTreeMap::new()),
                env: env.clone(),
                allowed_exit_codes: vec![2],
                stage: "plan".into(),
                ..Default::default()
            },
            None,
            &cancel,
        )
        .await
        .expect("real plan");
    let shown = runner
        .run(
            dir.path(),
            &RunOpts {
                args: tfr::argv_show(tfr::PLAN_FILENAME),
                env: env.clone(),
                stage: "show".into(),
                ..Default::default()
            },
            None,
            &cancel,
        )
        .await
        .expect("real show");
    let plan: tfr::Plan = serde_json::from_str(shown.stdout.trim()).expect("real plan json");
    assert!(plan.format_supported(), "supported plan JSON floor");
    let plan_graph = runner
        .run(
            dir.path(),
            &RunOpts {
                args: tfr::argv_graph_plan(),
                env: env.clone(),
                stage: "graph".into(),
                ..Default::default()
            },
            None,
            &cancel,
        )
        .await
        .expect("real plan graph reads the saved plan with -plan and explicit -type=plan");
    assert!(
        plan_graph.stdout.contains("digraph"),
        "plan graph DOT output"
    );
    let state_graph = runner
        .run(
            dir.path(),
            &RunOpts {
                args: tfr::argv_graph_state(),
                env,
                stage: "graph".into(),
                ..Default::default()
            },
            None,
            &cancel,
        )
        .await
        .expect("real state graph derives from configuration and state");
    assert!(
        state_graph.stdout.contains("digraph"),
        "state graph DOT output"
    );
}

// --- provider bundle wiring (composed-daemon path, spec 06 "Template builds")

fn fake_provider_binary(dir: &Path) -> PathBuf {
    let path = dir.join("terraform-provider-libredev");
    std::fs::write(&path, b"#!/bin/sh\nexit 0\n").expect("write fake provider");
    path
}

async fn init_with_bundle(
    dir: &Path,
    bundle: tfr::ProviderBundle,
) -> Result<(Box<dyn tfr::ProvisionerSession>, mpsc::Receiver<pb::Log>), String> {
    let fake = install_fake(dir);
    let bridge = fake_bridge(&fake).with_provider(bundle);
    let mut session = tfr::Provisioner::session(&bridge, config()).await;
    let (tx, rx) = log_channel();
    let archive = template_archive(&[(
        "main.tf",
        "terraform {\n  required_providers {\n    libredev = {\n      source = \"libredev/libredev\"\n    }\n  }\n}\n",
    )]);
    session
        .init(
            pb::InitRequest {
                template_source_archive: archive,
                ..Default::default()
            },
            tx,
            CancelToken::new(),
        )
        .await
        .map_err(|error| error.to_string())?;
    Ok((session, rx))
}

#[tokio::test]
async fn empty_hash_bundle_materializes_mirror_and_skips_lockfile_preseed() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let (session, _rx) = init_with_bundle(
        dir.path(),
        tfr::ProviderBundle {
            version: "0.1.0".into(),
            binary_source: fake_provider_binary(dir.path()),
            hashes: vec![],
            extra_mirror_dir: None,
        },
    )
    .await
    .expect("init with bundle");
    let job = session.job_dir().expect("job dir after init");
    let mirror = job.join(".libredev-provider");
    // Golden-path mirror layout: raw binary under both registry hostnames.
    for registry in ["registry.opentofu.org", "registry.terraform.io"] {
        assert!(
            tfr::provider_binary_path(&mirror, "0.1.0", registry).is_file(),
            "mirror binary for {registry}"
        );
    }
    let tfrc = std::fs::read_to_string(mirror.join("libredev.tfrc")).expect("cli config");
    assert!(tfrc.contains("filesystem_mirror"));
    assert!(tfrc.contains(&mirror.display().to_string()));
    // Empty hashes deliberately skip the preseed: the fake init (like real
    // tofu against a raw-binary mirror) creates no lockfile the bridge
    // authored.
    assert!(
        !job.join(".terraform.lock.hcl").exists(),
        "empty-hash bundle must not preseed a lockfile"
    );
}

#[tokio::test]
async fn hashed_bundle_preseed_lockfile_for_both_registries() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let (session, _rx) = init_with_bundle(
        dir.path(),
        tfr::ProviderBundle {
            version: "0.1.0".into(),
            binary_source: fake_provider_binary(dir.path()),
            hashes: vec!["h1:zkj8S8Zi5mFfLXk3YqXj3dG6Qk4gqWkY4dC7Zk8QbXc=".into()],
            extra_mirror_dir: None,
        },
    )
    .await
    .expect("init with hashed bundle");
    let lock = std::fs::read_to_string(
        session
            .job_dir()
            .expect("job dir")
            .join(".terraform.lock.hcl"),
    )
    .expect("preseeded lockfile");
    assert!(lock.contains("registry.opentofu.org/libredev/libredev"));
    assert!(lock.contains("registry.terraform.io/libredev/libredev"));
    assert!(lock.contains("h1:zkj8S8Zi5mFfLXk3YqXj3dG6Qk4gqWkY4dC7Zk8QbXc="));
}

#[tokio::test]
async fn bundle_with_missing_binary_fails_init_before_running_cli() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let missing = dir.path().join("no-such-provider");
    let Err(error) = init_with_bundle(
        dir.path(),
        tfr::ProviderBundle {
            version: "0.1.0".into(),
            binary_source: missing.clone(),
            hashes: vec![],
            extra_mirror_dir: None,
        },
    )
    .await
    else {
        panic!("init must fail on a missing provider binary");
    };
    assert!(
        error
            .clone()
            .contains(&format!("provider binary {} not found", missing.display())),
        "got: {error}"
    );
}

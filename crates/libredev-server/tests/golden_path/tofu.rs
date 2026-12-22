//! `OpenTofu` fixture runner for the golden path (spec 20).
//!
//! Rebuilds, with `std::process` only, what the committed bridge does per
//! job: a CLI config that resolves the `libredev/libredev` provider from a
//! locally built `terraform-provider-libredev` binary, the job-local
//! `LIBREDEV_*` child environment, and the exact CLI argv
//! (`crates/libredev-provisioner-terraform/src/runner.rs`, mirrored from
//! spec 20 section 2.3; `bridge.rs:214-219` is where the bridge swaps in its
//! filesystem-mirror config via `provider::materialize`).
//!
//! Provider resolution follows spec 20 section 5.4's mirror-with-
//! dev_overrides-fallback shape, staged under the fixture dir: a
//! `filesystem_mirror` holding the binary at `PROVIDER_VERSION` under both
//! registry hostnames (the same layout as the committed
//! `provider::provider_binary_path`), `dev_overrides` pointing at the
//! unpackaged dev dir, and `direct {}` excluding the libredev provider so a
//! missing mirror fails loudly instead of phoning home. `dev_overrides`
//! alone is not enough: `tofu init` ignores `dev_overrides` and fails on the
//! registry lookup (`OpenTofu` 1.13), and the mirror search rejects `0.0.0` as
//! an "unspecified" version, hence `PROVIDER_VERSION` 0.1.0. The committed
//! mirror builder that cannot be linked here is
//! `libredev_provisioner_terraform::provider::materialize`
//! (`crates/libredev-provisioner-terraform/src/provider.rs:59`): it is not a
//! dependency of `libredev-server`, and adding one is not this lane's edit.
//!
//! The environment contract is copied from the committed
//! `JobContext::job_env` (`crates/libredev-provisioner-terraform/src/env.rs`
//! lines 205-299) so the provider fixture sees byte-identical variable
//! names, including the `LIBREDEV_PARAMETER_<sha256hex(name)>` hashing rule
//! (`env.rs:163`, spec 20 section 5.6).

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use serde_json::json;

use super::{
    Blocked, FixtureDir, HarnessError, HarnessResult, copy_tree, sha256_hex, workspace_root,
};

/// Provider source declared by `templates/docker-local/main.tf` and the
/// rename table (`spec 20 section 5.10`).
const PROVIDER_LOCAL_NAME: &str = "libredev";
/// Version the CLI config resolves the locally built binary at. `0.0.0` is
/// rejected by `OpenTofu`'s mirror search as an "unspecified" version, so the
/// fixture pins the lowest well-formed release instead.
const PROVIDER_VERSION: &str = "0.1.0";
/// Registry hostnames the provider is aliased under, mirroring
/// `provider::{OPENTOFU_REGISTRY, TF_REGISTRY}` (`provider.rs:12-14`).
const PROVIDER_REGISTRIES: [&str; 2] = ["registry.opentofu.org", "registry.terraform.io"];

/// Result of one `tofu` stage.
#[derive(Debug)]
pub struct StageOutput {
    pub stage: &'static str,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl StageOutput {
    /// Echoes the captured streams into test output; stderr is the primary
    /// diagnostic for provider/OpenTofu failures and must never be swallowed.
    pub fn surface(&self) {
        eprintln!(
            "golden-path tofu [{}]: exit {:?}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.stage,
            self.code,
            String::from_utf8_lossy(self.stdout.as_bytes()),
            String::from_utf8_lossy(self.stderr.as_bytes()),
        );
    }
}

/// Where the fixture expects the freshly built provider binary, in order:
/// explicit `LIBREDEV_TEST_PROVIDER_BIN` (set by `scripts/gate-golden.sh`),
/// then the workspace `cargo build` output.
///
/// The bin target is `terraform-provider-libredev`
/// (`crates/terraform-provider-libredev/Cargo.toml:17-19`).
pub fn provider_binary() -> Result<PathBuf, Blocked> {
    if let Some(path) = std::env::var_os("LIBREDEV_TEST_PROVIDER_BIN") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        return Err(Blocked(
            "provider data sources lane: LIBREDEV_TEST_PROVIDER_BIN points at a \
             missing file; the terraform-provider-libredev binary must be built",
        ));
    }
    super::find_built_binary("terraform-provider-libredev").ok_or(Blocked(
        "provider data sources lane: terraform-provider-libredev is not built yet \
         (workspace member in flight); run scripts/gate-golden.sh or \
         `cargo build -p terraform-provider-libredev` and set \
         LIBREDEV_TEST_PROVIDER_BIN",
    ))
}

/// Resolves the `OpenTofu` (or Terraform-compatible) CLI, mirroring the bridge
/// contract `LIBREDEV_TOFU_BIN` or PATH (`bridge.rs:63`, spec 20 section
/// 5.1). Unlike `TerraformBridge::discover` this fixture does not enforce
/// the version floor: the floor check belongs to the bridge under test.
pub fn tofu_binary() -> Result<OsString, Blocked> {
    if let Some(binary) = std::env::var_os("LIBREDEV_TOFU_BIN") {
        return Ok(binary);
    }
    for candidate in ["tofu", "terraform"] {
        if let Some(path) = file_on_path(candidate) {
            return Ok(path.into_os_string());
        }
    }
    Err(Blocked(
        "provisioner tooling: no `tofu`/`terraform` on PATH and LIBREDEV_TOFU_BIN \
         unset (OpenTofu >= 1.6 required, spec 20 section 5.1)",
    ))
}

/// Absolute PATH resolution so the `env_clear()`ed child still finds the CLI.
fn file_on_path(candidate: &str) -> Option<PathBuf> {
    std::env::split_paths(std::env::var_os("PATH").as_deref().unwrap_or_default())
        .map(|dir| dir.join(candidate))
        .find(|path| path.is_file())
}

/// Filesystem-mirror platform directory name (`<os>_<arch>`), mirroring
/// `provider::os_arch` (`provider.rs:22-34`).
fn os_arch() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        other => other,
    };
    format!("{os}_{arch}")
}

fn escape_hcl_path(path: &Path) -> String {
    path.display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

/// Writes the fixture CLI config (spec 20 section 5.4): stages the provider
/// binary at `PROVIDER_VERSION` into a `dev_overrides` dir and into a
/// `filesystem_mirror` tree under each registry hostname, and returns
/// `(TF_CLI_CONFIG_FILE path, dev dir)`. `tofu init` uses the mirror
/// (`dev_overrides` only bypasses plan/apply), and `direct {}` stays for the
/// template's other provider (`kreuzwerker/docker`), which downloads from the
/// registry and needs network.
pub fn write_cli_config(dir: &Path, provider_source: &Path) -> std::io::Result<(PathBuf, PathBuf)> {
    let executable = format!(
        "terraform-provider-{PROVIDER_LOCAL_NAME}_v{PROVIDER_VERSION}{}",
        if cfg!(windows) { ".exe" } else { "" }
    );
    let dev_dir = dir.join("provider-dev");
    std::fs::create_dir_all(&dev_dir)?;
    let mut staged = vec![dev_dir.join(&executable)];
    let mirror_root = dir.join("mirror");
    for registry in PROVIDER_REGISTRIES {
        let mirror_dir = mirror_root
            .join(registry)
            .join(PROVIDER_LOCAL_NAME)
            .join(PROVIDER_LOCAL_NAME)
            .join(PROVIDER_VERSION)
            .join(os_arch());
        std::fs::create_dir_all(&mirror_dir)?;
        staged.push(mirror_dir.join(&executable));
    }
    for dest in &staged {
        std::fs::copy(provider_source, dest)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o755))?;
        }
    }
    let dev = escape_hcl_path(&dev_dir);
    let mirror = escape_hcl_path(&mirror_root);
    let addresses = PROVIDER_REGISTRIES
        .iter()
        .map(|registry| format!("\"{registry}/{PROVIDER_LOCAL_NAME}/{PROVIDER_LOCAL_NAME}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let config = format!(
        r#"provider_installation {{
  dev_overrides {{
    "{PROVIDER_LOCAL_NAME}/{PROVIDER_LOCAL_NAME}" = "{dev}"
    "registry.opentofu.org/{PROVIDER_LOCAL_NAME}/{PROVIDER_LOCAL_NAME}" = "{dev}"
    "registry.terraform.io/{PROVIDER_LOCAL_NAME}/{PROVIDER_LOCAL_NAME}" = "{dev}"
  }}
  filesystem_mirror {{
    path    = "{mirror}"
    include = [{addresses}]
  }}
  direct {{
    exclude = [{addresses}]
  }}
}}
"#
    );
    let config_path = dir.join("libredev.tfrc");
    std::fs::write(&config_path, config)?;
    Ok((config_path, dev_dir))
}

/// Copies `templates/docker-local` (committed template, `templates/` dir)
/// into the job directory.
pub fn copy_docker_local_template(job_dir: &Path) -> std::io::Result<PathBuf> {
    let source = workspace_root().join("templates").join("docker-local");
    let dest = job_dir.join("template");
    copy_tree(&source, &dest)?;
    Ok(dest)
}

/// The job-local `LIBREDEV_*` environment for a start plan of
/// `templates/docker-local`, mirroring `JobContext::job_env`
/// (`env.rs:205-299`) variable-for-variable for the fields this fixture
/// sets. The parent environment is filtered exactly like
/// `safe_base_env` (`env.rs:182-189`): strip every `LIBREDEV_*` variable and
/// the blocked `TF_*` controls, then layer the job variables on top.
#[must_use]
pub fn job_env(access_url: &str, cli_config: &Path) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = std::env::vars()
        .filter(|(key, _)| !key.starts_with("LIBREDEV_"))
        .filter(|(key, _)| {
            // Exactly the blocked set of `env::BLOCKED_TF_ENV` (env.rs:138-153).
            !matches!(
                key.as_str(),
                "TF_LOG"
                    | "TF_LOG_PATH"
                    | "TF_INPUT"
                    | "TF_DATA_DIR"
                    | "TF_WORKSPACE"
                    | "TF_IN_AUTOMATION"
                    | "TF_REGISTRY_DISCOVERY_RETRY"
                    | "TF_REGISTRY_CLIENT_TIMEOUT"
                    | "TF_CLI_CONFIG_FILE"
                    | "TF_PLUGIN_CACHE_DIR"
                    | "TF_APPEND_USER_AGENT"
                    | "TF_REATTACH_PROVIDERS"
                    | "TF_PLUGIN_MAGIC_COOKIE"
                    | "CHECKPOINT_DISABLE"
            )
        })
        .collect();
    let mut push = |key: &str, value: String| env.push((key.to_owned(), value));
    push("TF_IN_AUTOMATION", "1".into());
    push("TF_INPUT", "0".into());
    push("TF_CLI_CONFIG_FILE", cli_config.display().to_string());
    push("LIBREDEV_URL", access_url.into());
    push("LIBREDEV_AGENT_URL", access_url.into());
    push("LIBREDEV_ORGANIZATION_ID", uuid::Uuid::new_v4().to_string());
    push("LIBREDEV_ORGANIZATION_NAME", "default".into());
    push("LIBREDEV_WORKSPACE_TRANSITION", "start".into());
    push("LIBREDEV_WORKSPACE_NAME", "golden-dev".into());
    push("LIBREDEV_WORKSPACE_ID", uuid::Uuid::new_v4().to_string());
    push(
        "LIBREDEV_WORKSPACE_BUILD_ID",
        uuid::Uuid::new_v4().to_string(),
    );
    push("LIBREDEV_WORKSPACE_OWNER", "admin".into());
    push("LIBREDEV_WORKSPACE_OWNER_EMAIL", "admin@localhost".into());
    push(
        "LIBREDEV_WORKSPACE_OWNER_ID",
        uuid::Uuid::new_v4().to_string(),
    );
    push("LIBREDEV_WORKSPACE_OWNER_NAME", "Admin".into());
    push("LIBREDEV_WORKSPACE_OWNER_GROUPS", json!([]).to_string());
    push("LIBREDEV_WORKSPACE_TAGS", json!({}).to_string());
    push("LIBREDEV_WORKSPACE_PREBUILD_COUNT", "0".into());
    // data.libredev_parameter reads LIBREDEV_PARAMETER_<sha256hex(name)>
    // (env.rs:163); these mirror templates/docker-local defaults so the
    // plan needs no interactive input.
    for (name, value) in [
        ("image", json!("codercom/code-server:latest")),
        ("cpus", json!(2)),
        ("memory", json!(2048)),
    ] {
        push(
            &format!("LIBREDEV_PARAMETER_{}", sha256_hex(name)),
            value
                .as_str()
                .map_or_else(|| value.to_string(), str::to_owned),
        );
    }
    env.sort();
    env
}

/// Runs `tofu init` then `tofu plan` in `job_dir`, each with the committed
/// bridge argv shape (`runner.rs` argv builders; spec 20 section 2.3):
/// `init -no-color -input=false` and
/// `plan -no-color -input=false -json -refresh=true -out=terraform.tfplan`.
/// Exit code 2 from plan is tolerated exactly like `bridge.rs:400-408`
/// (`allowed_exit_codes: vec![2]`).
pub async fn run_init_plan(
    tofu: OsString,
    job_dir: PathBuf,
    env: Vec<(String, String)>,
) -> HarnessResult<Vec<StageOutput>> {
    let mut outputs = Vec::new();
    let stages: [(&'static str, Vec<&'static str>); 2] = [
        ("init", vec!["init", "-no-color", "-input=false"]),
        (
            "plan",
            vec![
                "plan",
                "-no-color",
                "-input=false",
                "-json",
                "-refresh=true",
                "-out=terraform.tfplan",
            ],
        ),
    ];
    for (stage, args) in stages {
        let directory = job_dir.clone();
        let binary = tofu.clone();
        let scoped = env.clone();
        let owned: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        let output = tokio::task::spawn_blocking(move || {
            Command::new(binary)
                .args(&owned)
                .current_dir(directory)
                .env_clear()
                .envs(scoped)
                .stdin(Stdio::null())
                .output()
        })
        .await
        .map_err(|error| HarnessError::Other(format!("tofu task panicked: {error}")))??;
        let stage_output = StageOutput {
            stage,
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        };
        stage_output.surface();
        let tolerated =
            output.status.success() || (stage == "plan" && output.status.code() == Some(2));
        if !tolerated {
            return Err(HarnessError::Other(format!(
                "tofu {} exited {:?}; stderr surfaced above",
                stage_output.stage, stage_output.code
            )));
        }
        outputs.push(stage_output);
    }
    Ok(outputs)
}

/// The tofu leg body (called from `tests/golden_path.rs`): resolve binaries,
/// stage the template, run init + plan, assert the plan artifact exists.
pub async fn leg_tofu_plan() -> HarnessResult<()> {
    let provider = provider_binary()?;
    let tofu = tofu_binary()?;
    let fixture = FixtureDir::new("tofu_plan")?;
    let (cli_config, _provider_dir) = write_cli_config(fixture.path(), &provider)?;
    let job_dir = copy_docker_local_template(fixture.path())?;
    let env = job_env("http://127.0.0.1:3001", &cli_config);
    run_init_plan(tofu, job_dir.clone(), env).await?;
    if !job_dir.join("terraform.tfplan").exists() {
        return Err(HarnessError::Other(
            "plan finished but terraform.tfplan was not written".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod unit {
    // Cheap contract tests that run without docker/tofu/provider binaries,
    // keeping the ignored legs honest about the pieces this lane owns.
    use super::*;

    #[test]
    fn parameter_env_names_use_the_bridge_sha256_rule() {
        // Vector from the committed env.rs helper shape: the harness must
        // hash identically to libredev-provisioner-terraform/src/env.rs:157.
        let name = format!("LIBREDEV_PARAMETER_{}", sha256_hex("image"));
        assert_eq!(name.len(), "LIBREDEV_PARAMETER_".len() + 64);
        let suffix = &name.as_bytes()["LIBREDEV_PARAMETER_".len()..];
        assert!(
            suffix
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()),
            "hash suffix must be lowercase hex: {name}"
        );
    }

    #[test]
    fn cli_config_stages_mirror_and_dev_overrides() {
        let dir = std::env::temp_dir().join(format!("libredev-golden-tfrc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let fake_bin = dir.join("terraform-provider-libredev");
        std::fs::write(&fake_bin, b"#!/bin/false\n").expect("fake provider");
        let (config, dev_dir) = write_cli_config(&dir, &fake_bin).expect("cli config written");
        let contents = std::fs::read_to_string(&config).expect("readable");
        assert!(contents.contains("dev_overrides"));
        assert!(contents.contains("libredev/libredev"));
        assert!(contents.contains("registry.opentofu.org/libredev/libredev"));
        assert!(contents.contains("registry.terraform.io/libredev/libredev"));
        assert!(contents.contains("filesystem_mirror"));
        assert!(contents.contains("direct"));
        assert!(
            dev_dir
                .join(format!("terraform-provider-libredev_v{PROVIDER_VERSION}"))
                .is_file()
        );
        // The mirror tree must match the layout `provider::provider_binary_path`
        // builds, or `tofu init` will not find the binary.
        for registry in PROVIDER_REGISTRIES {
            let mirrored = dir
                .join("mirror")
                .join(registry)
                .join("libredev")
                .join("libredev")
                .join(PROVIDER_VERSION)
                .join(os_arch())
                .join(format!("terraform-provider-libredev_v{PROVIDER_VERSION}"));
            assert!(mirrored.is_file(), "missing mirror entry {mirrored:?}");
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}

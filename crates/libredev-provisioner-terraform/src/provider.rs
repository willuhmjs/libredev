//! Bundled-provider delivery via a Terraform CLI config with a
//! `filesystem_mirror` (spec 20 section 5.4). The mirror serves the
//! `libredev/libredev` provider from disk under both the `OpenTofu` and
//! Terraform registry hostnames so air-gapped runs never hit a registry.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// Registry hostname `OpenTofu` prefers.
pub const OPENTOFU_REGISTRY: &str = "registry.opentofu.org";
/// Registry hostname Terraform uses.
pub const TF_REGISTRY: &str = "registry.terraform.io";
/// CLI config file name written next to the mirror.
pub const CLI_CONFIG_FILENAME: &str = "libredev.tfrc";
/// Lockfile preseed target address.
pub const PROVIDER_ADDRESS: &str = "registry.opentofu.org/libredev/libredev";
/// Terraform-compatible lockfile target address.
pub const TF_PROVIDER_ADDRESS: &str = "registry.terraform.io/libredev/libredev";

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

/// Filesystem-mirror path for the provider binary at `version`.
#[must_use]
pub fn provider_binary_path(mirror_root: &Path, version: &str, registry: &str) -> PathBuf {
    let executable = if cfg!(windows) {
        format!("terraform-provider-libredev_v{version}.exe")
    } else {
        format!("terraform-provider-libredev_v{version}")
    };
    mirror_root
        .join(registry)
        .join("libredev")
        .join("libredev")
        .join(version)
        .join(os_arch())
        .join(executable)
}

/// Copy the provider binary into the mirror under both registry hostnames and
/// write the CLI config; returns the config path for `TF_CLI_CONFIG_FILE`.
///
/// `extra_mirror_dir`, when set, is appended to the CLI config as a second,
/// unfiltered `filesystem_mirror` ahead of the direct installer: third-party
/// providers (e.g. `kreuzwerker/docker` in the devcontainer example) resolve
/// from that baked directory without network, and anything it does not carry
/// still installs directly. A configured-but-missing directory is an error;
/// the daemon must fail loudly rather than silently fall back to a registry.
///
/// # Errors
///
/// Returns an error for an invalid version, a missing binary, or an I/O failure.
pub fn materialize(
    mirror_root: &Path,
    version: &str,
    binary_source: &Path,
    extra_mirror_dir: Option<&Path>,
) -> Result<PathBuf> {
    validate_version(version)?;
    if let Some(extra) = extra_mirror_dir
        && !extra.is_dir()
    {
        return Err(Error::Config(format!(
            "provider mirror directory {} is not a directory",
            extra.display()
        )));
    }
    if !binary_source.is_file() {
        return Err(Error::Config(format!(
            "provider binary {} not found",
            binary_source.display()
        )));
    }
    for registry in [OPENTOFU_REGISTRY, TF_REGISTRY] {
        let dest = provider_binary_path(mirror_root, version, registry);
        if let Some(dir) = dest.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::copy(binary_source, &dest)?;
    }
    let config_path = mirror_root.join(CLI_CONFIG_FILENAME);
    std::fs::write(
        &config_path,
        cli_config_contents(mirror_root, extra_mirror_dir),
    )?;
    Ok(config_path)
}

/// Contents of the CLI config: mirror first, direct install excluded for the
/// libredev provider so a missing mirror fails loudly instead of phoning
/// home. With `extra_mirror_dir` the catch-all mirror slots between the
/// scoped mirror and the direct installer (first match wins).
#[must_use]
pub fn cli_config_contents(mirror_root: &Path, extra_mirror_dir: Option<&Path>) -> String {
    let path = mirror_root
        .display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let extra = extra_mirror_dir.map_or_else(String::new, |extra| {
        let extra_path = extra
            .display()
            .to_string()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        format!("  filesystem_mirror {{\n    path    = \"{extra_path}\"\n  }}\n")
    });
    format!(
        r#"provider_installation {{
  filesystem_mirror {{
    path    = "{path}"
    include = ["{OPENTOFU_REGISTRY}/libredev/libredev", "{TF_REGISTRY}/libredev/libredev"]
  }}
{extra}  direct {{
    exclude = ["{OPENTOFU_REGISTRY}/libredev/libredev", "{TF_REGISTRY}/libredev/libredev"]
  }}
}}
"#
    )
}

/// Pre-seed `.terraform.lock.hcl` with both registry addresses, the bundled
/// provider version, and its caller-supplied package hashes. Existing entries
/// for other providers and their comments are preserved.
///
/// # Errors
///
/// Returns an error for invalid input or an I/O failure.
pub fn preseed_lockfile(job_dir: &Path, version: &str, hashes: &[String]) -> Result<()> {
    validate_version(version)?;
    if hashes.is_empty() {
        return Err(Error::Config(
            "at least one bundled provider hash is required".into(),
        ));
    }
    let mut hashes_block = String::new();
    for hash in hashes {
        if hash.contains(['"', '\\', '\n', '\r']) {
            return Err(Error::Config("invalid provider package hash".into()));
        }
        writeln!(hashes_block, "    \"{hash}\",").expect("write to string");
    }
    let block = |address: &str| {
        format!(
            "provider \"{address}\" {{\n  version = \"{version}\"\n  hashes = [\n{hashes_block}  ]\n}}\n"
        )
    };
    let lock_path = job_dir.join(".terraform.lock.hcl");
    let existing = match std::fs::read_to_string(&lock_path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(Error::Io(error)),
    };
    let mut body = if existing.trim().is_empty() {
        hcl::edit::structure::Body::new()
    } else {
        existing
            .parse::<hcl::edit::structure::Body>()
            .map_err(|error| {
                Error::Config(format!("invalid existing provider lockfile: {error}"))
            })?
    };
    let bundled = [PROVIDER_ADDRESS, TF_PROVIDER_ADDRESS];
    let remove: Vec<usize> = body
        .iter()
        .enumerate()
        .filter_map(|(index, structure)| match structure {
            hcl::edit::structure::Structure::Block(block)
                if block.has_ident("provider")
                    && block
                        .labels
                        .first()
                        .is_some_and(|label| bundled.contains(&label.as_str())) =>
            {
                Some(index)
            }
            _ => None,
        })
        .collect();
    for index in remove.into_iter().rev() {
        body.remove(index);
    }

    let mut addition = String::new();
    if existing.trim().is_empty() {
        addition.push_str("# Pins the bundled provider so init never consults a registry.\n\n");
    }
    addition.push_str(&block(PROVIDER_ADDRESS));
    addition.push_str(&block(TF_PROVIDER_ADDRESS));
    let addition = addition
        .parse::<hcl::edit::structure::Body>()
        .map_err(|error| Error::Config(format!("invalid generated provider lockfile: {error}")))?;
    for structure in addition {
        body.push(structure);
    }
    std::fs::write(lock_path, body.to_string())?;
    Ok(())
}

/// True when `version` is usable as a bundled provider version: non-empty and
/// within the character set the mirror layout and lockfile accept. `0.0.0` is
/// syntactically valid here but rejected by `OpenTofu`'s mirror search as an
/// "unspecified" version, so callers should pin a positive release.
#[must_use]
pub fn is_valid_version(version: &str) -> bool {
    validate_version(version).is_ok()
}

fn validate_version(version: &str) -> Result<()> {
    if version.is_empty()
        || !version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+' | b'_'))
    {
        return Err(Error::Config(format!(
            "invalid provider version {version:?}"
        )));
    }
    Ok(())
}

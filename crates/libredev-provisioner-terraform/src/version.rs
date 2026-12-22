//! Binary discovery and version floors (spec 20 section 5.1).

use crate::error::{Error, Result};

/// Which CLI product a binary implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Product {
    /// `OpenTofu` (preferred).
    OpenTofu,
    /// `HashiCorp` Terraform (fallback).
    Terraform,
}

impl Product {
    /// Lowercase product word used in errors and env docs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Product::OpenTofu => "opentofu",
            Product::Terraform => "terraform",
        }
    }
}

/// Major.minor.patch CLI version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CliVersion {
    /// Major component.
    pub major: u64,
    /// Minor component.
    pub minor: u64,
    /// Patch component.
    pub patch: u64,
}

impl CliVersion {
    /// Parse `1.6.2`, `v1.6.2`, or `1.6.0-alpha1`; prerelease suffixes are
    /// ignored for ordering. Returns `None` on garbage input.
    #[must_use]
    pub fn parse(raw: &str) -> Option<CliVersion> {
        let s = raw.trim().trim_start_matches('v');
        let head = s.split(['-', '+']).next().unwrap_or(s);
        let mut parts = head.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor: u64 = match parts.next() {
            None => 0,
            Some(p) => p.parse().ok()?,
        };
        let patch: u64 = match parts.next() {
            None => 0,
            Some(p) => p.parse().ok()?,
        };
        if parts.next().is_some() {
            return None;
        }
        Some(CliVersion {
            major,
            minor,
            patch,
        })
    }

    /// True when this version is at least `major.minor`.
    #[must_use]
    pub fn at_least(&self, major: u64, minor: u64) -> bool {
        (self.major, self.minor) >= (major, minor)
    }
}

impl std::fmt::Display for CliVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Minimum accepted version per product (spec 20 5.1). `OpenTofu` needs 1.6
/// for stable plan JSON `format_version` 1.2; Terraform 1.3 is the parity
/// floor.
#[must_use]
pub const fn floor_for(product: Product) -> CliVersion {
    match product {
        Product::OpenTofu => CliVersion {
            major: 1,
            minor: 6,
            patch: 0,
        },
        Product::Terraform => CliVersion {
            major: 1,
            minor: 3,
            patch: 0,
        },
    }
}

/// True when `version` meets the floor for `product`.
#[must_use]
pub fn check_floor(product: Product, version: CliVersion) -> bool {
    version >= floor_for(product)
}

/// A binary that passed the floor check, ready to build a bridge on.
#[derive(Debug, Clone)]
pub struct ResolvedBinary {
    /// Executable path.
    pub path: std::path::PathBuf,
    /// Which CLI it implements.
    pub product: Product,
    /// Reported version.
    pub version: CliVersion,
}

/// Parse a `version -json` payload into product and version.
///
/// `OpenTofu` is identified by a `tofu_version` field; a payload with only
/// `terraform_version` is Terraform.
#[must_use]
pub fn parse_version_json(json: &serde_json::Value) -> Option<(Product, CliVersion)> {
    let get = |key: &str| -> Option<CliVersion> {
        json.get(key)
            .and_then(serde_json::Value::as_str)
            .and_then(CliVersion::parse)
    };
    if let Some(v) = get("tofu_version") {
        return Some((Product::OpenTofu, v));
    }
    let tf = get("terraform_version")?;
    Some((Product::Terraform, tf))
}

/// Detect product and version from the plain `version` banner, e.g.
/// `OpenTofu v1.6.2` or `Terraform v1.5.7` (pre-`-json` CLIs).
#[must_use]
pub fn detect_text(banner: &str) -> Option<(Product, CliVersion)> {
    for line in banner.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("OpenTofu ") {
            return CliVersion::parse(rest).map(|v| (Product::OpenTofu, v));
        }
        if let Some(rest) = line.strip_prefix("Terraform ") {
            return CliVersion::parse(rest).map(|v| (Product::Terraform, v));
        }
    }
    None
}

/// Run `<bin> version -json` and its plain banner, then report product and
/// version. The banner disambiguates compatibility JSON that contains only
/// `terraform_version`, which current `OpenTofu` releases emit.
pub async fn probe(bin: &std::path::Path) -> Option<(Product, CliVersion)> {
    let json_out = tokio::process::Command::new(bin)
        .args(["version", "-json"])
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .ok()?;
    let json = if json_out.status.success() {
        serde_json::from_slice::<serde_json::Value>(&json_out.stdout).ok()
    } else {
        None
    };
    if let Some(json) = &json
        && json.get("tofu_version").is_some()
        && let Some(found) = parse_version_json(json)
    {
        return Some(found);
    }

    let out = tokio::process::Command::new(bin)
        .args(["version"])
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let (product, banner_version) = detect_text(&String::from_utf8_lossy(&out.stdout))?;
    let json_version = json.as_ref().and_then(|json| {
        ["tofu_version", "terraform_version"]
            .iter()
            .find_map(|key| {
                json.get(*key)
                    .and_then(serde_json::Value::as_str)
                    .and_then(CliVersion::parse)
            })
    });
    Some((product, json_version.unwrap_or(banner_version)))
}

/// Discover the CLI binary (spec 20 section 5.1).
///
/// `explicit` (from `LIBREDEV_TOFU_BIN`) is floor-checked hard: too old is
/// an error. Otherwise `tofu` then `terraform` are probed on `PATH` and the
/// first floor-compliant candidate wins. Auto-download of a pinned `OpenTofu`
/// is not implemented; a missing or stale candidate is a hard error.
///
/// # Errors
///
/// Returns an error when no candidate exists or the selected binary is too old.
pub async fn discover(explicit: Option<&std::path::Path>) -> Result<ResolvedBinary> {
    let explicit = explicit
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("LIBREDEV_TOFU_BIN").map(std::path::PathBuf::from));
    let candidates: Vec<std::path::PathBuf> = match &explicit {
        Some(p) => vec![p.clone()],
        None => path_candidates(),
    };
    let mut stale = None;
    for cand in candidates {
        let Some((product, version)) = probe(&cand).await else {
            continue;
        };
        if check_floor(product, version) {
            return Ok(ResolvedBinary {
                path: cand,
                product,
                version,
            });
        }
        if explicit.is_some() {
            return Err(Error::VersionTooOld {
                product: product.as_str().to_string(),
                version: version.to_string(),
                floor: floor_for(product).to_string(),
            });
        }
        stale = Some((product, version));
    }
    if let Some((product, version)) = stale {
        return Err(Error::VersionTooOld {
            product: product.as_str().to_string(),
            version: version.to_string(),
            floor: floor_for(product).to_string(),
        });
    }
    Err(Error::NoBinary(
        "no floor-compliant `tofu` or `terraform` on PATH and LIBREDEV_TOFU_BIN unset".into(),
    ))
}

/// Discover using the `LIBREDEV_TOFU_BIN` environment variable.
///
/// # Errors
///
/// Returns an error when no supported binary can be resolved.
pub async fn discover_from_env() -> Result<ResolvedBinary> {
    discover(None).await
}

fn path_candidates() -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let Some(path) = std::env::var_os("PATH") else {
        return out;
    };
    for dir in std::env::split_paths(&path) {
        for name in ["tofu", "terraform"] {
            let cand = dir.join(name);
            if cand.is_file() {
                out.push(cand);
            }
        }
    }
    out
}

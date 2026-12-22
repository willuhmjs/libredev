//! Canonical build identity for `libredev version`, `/api/v1/buildinfo`
//! (spec 17 sections 1.2 and 2.8), and the `libredev_build_info` gauge
//! (spec 17 section 2.3).
//!
//! # Airgap contract (spec 17 section 2.8)
//!
//! This module is pure data resolved at compile time. It performs no network
//! calls, reads no files, and touches no environment at runtime: the spec
//! replaces Coder's telemetry/update-check posture ("Does not exist. No
//! telemetry crate, no deployment id, no update ping") with a locally derived
//! answer, and CI enforces the egress story at the crate-graph level (a
//! per-module "no reqwest" test is impractical in Rust, so the guarantee is
//! structural: `buildinfo.rs` imports nothing but `serde` and `std`).
//!
//! The response shape mirrors spec 17 section 2.8's list for
//! `GET /api/v1/buildinfo` ("version, commit, build time, api versions")
//! plus compile-time platform fields. Runtime-only fields of the richer
//! `/api/v1/meta/build` response (spec 02 System rows: `external_url`,
//! `deployment_id`, edge flag) belong to the server lane and `libredev-types`;
//! this module supplies the compile-time half it embeds.

use serde::{Deserialize, Serialize};

/// Canonical agent API version this build speaks. Server, agent, and
/// `/meta/build` all take this value from here; it is the compat contract
/// version, not the crate version.
pub const AGENT_API_VERSION: &str = "1";

/// Canonical provisioner API version this build speaks (matches the daemon
/// handshake major version the server accepts).
pub const PROVISIONER_API_VERSION: &str = "1";

/// What produced this binary. Serialized for `-o json` output and as the
/// compile-time core of the public buildinfo response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildInfo {
    /// Release version (semver). `LIBREDEV_VERSION` at compile time wins
    /// over the crate version, mirroring the server's ldflags-style stamp.
    pub version: String,
    /// Git commit sha, when the binary was built from a checkout with the
    /// `GIT_COMMIT` environment variable set at compile time.
    pub commit: Option<String>,
    /// RFC 3339 build timestamp from `BUILD_TIME` at compile time, when the
    /// release build stamped one.
    pub build_time: Option<String>,
    /// Whether the checkout had uncommitted changes at build time.
    pub dirty: bool,
    /// Operating system the binary was compiled for.
    pub target_os: String,
    /// Architecture the binary was compiled for.
    pub target_arch: String,
    /// Agent API version ([`AGENT_API_VERSION`]).
    pub agent_api_version: String,
    /// Provisioner API version ([`PROVISIONER_API_VERSION`]).
    pub provisioner_api_version: String,
}

impl BuildInfo {
    /// Metadata baked in at compile time. Zero cost, no I/O, deterministic.
    #[must_use]
    pub fn current() -> Self {
        Self {
            version: option_env!("LIBREDEV_VERSION")
                .unwrap_or(env!("CARGO_PKG_VERSION"))
                .to_owned(),
            commit: option_env!("GIT_COMMIT").map(str::to_owned),
            build_time: option_env!("BUILD_TIME").map(str::to_owned),
            dirty: option_env!("GIT_DIRTY").is_some(),
            target_os: std::env::consts::OS.to_owned(),
            target_arch: std::env::consts::ARCH.to_owned(),
            agent_api_version: AGENT_API_VERSION.to_owned(),
            provisioner_api_version: PROVISIONER_API_VERSION.to_owned(),
        }
    }

    /// The single-line form used by `libredev version` (default output):
    /// `libredev <version> (<commit>)[, dirty]`.
    #[must_use]
    pub fn short_string(&self) -> String {
        let mut out = format!("libredev {}", self.version);
        if let Some(commit) = &self.commit {
            out.push_str(" (");
            out.push_str(commit);
            out.push(')');
        }
        if self.dirty {
            out.push_str(", dirty");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_build_has_version_and_target() {
        let info = BuildInfo::current();
        assert_ne!(info.version, "");
        assert_ne!(info.target_os, String::new());
        assert_ne!(info.target_arch, String::new());
        assert_eq!(info.agent_api_version, AGENT_API_VERSION);
        assert_eq!(info.provisioner_api_version, PROVISIONER_API_VERSION);
        assert!(info.short_string().starts_with("libredev "));
    }

    /// Pure data means pure function: same inputs, same output, no side
    /// channel. (No network call is possible here at all; the module has no
    /// HTTP dependency and no runtime env or file reads.)
    #[test]
    fn current_is_deterministic() {
        assert_eq!(BuildInfo::current(), BuildInfo::current());
    }

    #[test]
    fn serializes_snake_case_with_build_identity() {
        let info = BuildInfo {
            version: "0.1.0".into(),
            commit: Some("abc123".into()),
            build_time: Some("2026-12-20T00:00:00Z".into()),
            dirty: false,
            target_os: "linux".into(),
            target_arch: "x86_64".into(),
            agent_api_version: "1".into(),
            provisioner_api_version: "1".into(),
        };
        let json = serde_json::to_string(&info).unwrap();
        assert_eq!(
            json,
            r#"{"version":"0.1.0","commit":"abc123","build_time":"2026-12-20T00:00:00Z","dirty":false,"target_os":"linux","target_arch":"x86_64","agent_api_version":"1","provisioner_api_version":"1"}"#
        );
        let back: BuildInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(back, info);
    }

    #[test]
    fn unset_identity_fields_serialize_as_null() {
        let info = BuildInfo {
            version: "0.0.0-dev".into(),
            commit: None,
            build_time: None,
            dirty: true,
            target_os: "darwin".into(),
            target_arch: "aarch64".into(),
            agent_api_version: AGENT_API_VERSION.into(),
            provisioner_api_version: PROVISIONER_API_VERSION.into(),
        };
        let value = serde_json::to_value(&info).unwrap();
        assert!(value["commit"].is_null());
        assert!(value["build_time"].is_null());
        assert_eq!(info.short_string(), "libredev 0.0.0-dev, dirty");
    }
}

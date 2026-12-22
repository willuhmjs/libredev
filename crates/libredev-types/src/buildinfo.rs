//! Build info payloads.

use serde::{Deserialize, Serialize};

/// `GET /meta/build` response (spec 16 catalog; webpush/oauth2 flags dropped;
/// Coder's `workspace_proxy` flag renamed to `edge` per spec 22 wording).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct BuildInfo {
    pub version: String,
    pub external_url: String,
    pub dashboard_url: String,
    pub deployment_id: uuid::Uuid,
    pub agent_api_version: String,
    pub provisioner_api_version: String,
    pub upgrade_message: String,
    pub edge: bool,
    pub telemetry: bool,
}

/// `GET /buildinfo` response (spec 17 section 2.8): the locally derived
/// build identity mirroring `libredev_common::buildinfo::BuildInfo` plus
/// the runtime reachability field the serving process adds. Zero outbound
/// calls back this payload; there is no update check behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct LocalBuildInfo {
    /// Release version (semver).
    pub version: String,
    /// Git commit sha, when the binary was built from a stamped checkout.
    pub commit: Option<String>,
    /// RFC 3339 build timestamp, when the release build stamped one.
    pub build_time: Option<String>,
    /// Whether the checkout had uncommitted changes at build time.
    pub dirty: bool,
    /// Operating system the binary was compiled for.
    pub target_os: String,
    /// Architecture the binary was compiled for.
    pub target_arch: String,
    /// Agent API version this build speaks.
    pub agent_api_version: String,
    /// Provisioner API version this build speaks.
    pub provisioner_api_version: String,
    /// The URL clients should reach this deployment at. When the server is
    /// not configured with an access URL, the address it listens on is
    /// reported in its place.
    pub external_url: String,
}

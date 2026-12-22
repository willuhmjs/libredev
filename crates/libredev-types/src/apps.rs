//! Workspace app payloads (spec 16 3.3).

use crate::wire_enum;
use serde::{Deserialize, Serialize};
use std::fmt;

wire_enum! {
    /// App healthcheck outcome.
    AppHealth { Disabled, Initializing, Healthy, Unhealthy }
}

wire_enum! {
    /// Live app status reported by the agent.
    AppStatusState { Working, Idle, Complete, Failure }
}

wire_enum! {
    /// Who may open an app or shared port (shared App/port-share levels).
    AppSharingLevel { Owner, Authenticated, Organization, Public }
}

/// Port-share level is the same four-value enum as app sharing (spec 16).
pub type PortShareLevel = AppSharingLevel;

wire_enum! {
    /// Where the dashboard opens the app. Kebab Coder value `slim-window`
    /// renamed to snake_case per the naming rule; `window` is coder's
    /// detached-window mode (`slim-window` inside a new browser window
    /// without the dashboard chrome).
    AppOpenIn { SlimWindow, Tab, Window }
}

/// App healthcheck declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AppHealthcheck {
    pub url: String,
    pub interval_ms: i64,
    pub threshold: i32,
}

/// Workspace app exposed by an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct App {
    pub id: uuid::Uuid,
    pub slug: String,
    #[serde(default)]
    pub url: Option<String>,
    pub external: bool,
    pub display_name: String,
    #[serde(default)]
    pub command: Option<String>,
    pub icon: String,
    pub subdomain: bool,
    #[serde(default)]
    pub subdomain_name: Option<String>,
    pub sharing_level: AppSharingLevel,
    pub healthcheck: Option<AppHealthcheck>,
    pub health: AppHealth,
    #[serde(default)]
    pub group: Option<String>,
    pub hidden: bool,
    pub open_in: AppOpenIn,
    pub tooltip: String,
    pub statuses: Vec<AppStatus>,
}

/// Live status row for an app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AppStatus {
    pub id: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub workspace_id: uuid::Uuid,
    pub agent_id: uuid::Uuid,
    pub app_id: uuid::Uuid,
    pub state: AppStatusState,
    pub message: String,
    pub uri: String,
}

/// Signed host token for entering the app/terminal URL space
/// (`POST /apps/host-token`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AppHostToken {
    pub host_token: String,
}

impl fmt::Debug for AppHostToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppHostToken")
            .field("host_token", &"<redacted>")
            .finish()
    }
}

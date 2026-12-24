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

impl Default for AppSharingLevel {
    fn default() -> Self {
        Self::Owner
    }
}

impl AppSharingLevel {
    /// Whether this is a level this build can enforce. Unknown values fail
    /// closed rather than becoming a sharing bypass.
    #[must_use]
    pub fn is_known(self) -> bool {
        self != Self::Unknown
    }

    /// Whether `self` is no broader than the template's maximum level.
    /// Owner is always compatible with a known cap; unknown levels and caps
    /// are rejected.
    #[must_use]
    pub fn allowed_by_max(self, max: Self) -> bool {
        if !self.is_known() || !max.is_known() {
            return false;
        }
        Self::exposure_rank(self) <= Self::exposure_rank(max)
    }

    /// Clamp a known level to a known maximum. This is useful for legacy
    /// rows and provisioners; authorization should prefer `allowed_by_max`.
    #[must_use]
    pub fn clamp_to_max(self, max: Self) -> Self {
        if !self.is_known() || !max.is_known() {
            return Self::Unknown;
        }
        if Self::exposure_rank(self) > Self::exposure_rank(max) {
            max
        } else {
            self
        }
    }

    fn exposure_rank(level: Self) -> u8 {
        match level {
            Self::Owner => 0,
            Self::Organization => 1,
            Self::Authenticated => 2,
            Self::Public => 3,
            Self::Unknown => u8::MAX,
        }
    }
}

#[cfg(test)]
mod port_share_policy_tests {
    use super::AppSharingLevel;

    #[test]
    fn cap_matrix_covers_every_level() {
        let levels = [
            AppSharingLevel::Owner,
            AppSharingLevel::Organization,
            AppSharingLevel::Authenticated,
            AppSharingLevel::Public,
        ];
        for (max_index, max) in levels.into_iter().enumerate() {
            for (level_index, level) in levels.into_iter().enumerate() {
                assert_eq!(
                    level.allowed_by_max(max),
                    level_index <= max_index,
                    "{level} under {max}"
                );
            }
        }
        assert!(!AppSharingLevel::Public.allowed_by_max(AppSharingLevel::Unknown));
        assert!(!AppSharingLevel::Unknown.allowed_by_max(AppSharingLevel::Public));
    }

    #[test]
    fn clamping_never_widens_a_level() {
        assert_eq!(
            AppSharingLevel::Public.clamp_to_max(AppSharingLevel::Organization),
            AppSharingLevel::Organization
        );
        assert_eq!(
            AppSharingLevel::Organization.clamp_to_max(AppSharingLevel::Authenticated),
            AppSharingLevel::Organization
        );
        assert_eq!(
            AppSharingLevel::Owner.clamp_to_max(AppSharingLevel::Owner),
            AppSharingLevel::Owner
        );
        assert_eq!(
            AppSharingLevel::Public.clamp_to_max(AppSharingLevel::Unknown),
            AppSharingLevel::Unknown
        );
    }
}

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

/// Request body for minting a signed host token (`POST /apps/host-token`).
///
/// `host` is the exact wildcard app host observed by the browser or proxy.
/// `signin_token` is optional and sensitive; it is omitted when `None`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AppHostTokenRequest {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signin_token: Option<String>,
}

impl fmt::Debug for AppHostTokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppHostTokenRequest")
            .field("host", &self.host)
            .field(
                "signin_token",
                &self.signin_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl fmt::Display for AppHostTokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let signin_token = self.signin_token.as_ref().map(|_| "<redacted>");
        write!(
            f,
            "AppHostTokenRequest {{ host: {:?}, signin_token: {:?} }}",
            self.host, signin_token
        )
    }
}

#[cfg(test)]
mod app_host_token_request_tests {
    use super::AppHostTokenRequest;
    use serde_json::json;

    const HOST: &str = "5500--main--dev--alice.apps.example.test";
    const SIGNIN_TOKEN: &str = "app-signin-secret-marker";

    #[test]
    fn wire_shape_is_exact_and_signin_token_is_optional() {
        let without_signin = AppHostTokenRequest {
            host: HOST.to_owned(),
            signin_token: None,
        };
        assert_eq!(
            serde_json::to_value(&without_signin).expect("serialize host-only request"),
            json!({ "host": HOST })
        );

        let with_signin = AppHostTokenRequest {
            host: HOST.to_owned(),
            signin_token: Some(SIGNIN_TOKEN.to_owned()),
        };
        assert_eq!(
            serde_json::to_value(&with_signin).expect("serialize signin request"),
            json!({ "host": HOST, "signin_token": SIGNIN_TOKEN })
        );
        let decoded: AppHostTokenRequest =
            serde_json::from_value(json!({ "host": HOST, "signin_token": SIGNIN_TOKEN }))
                .expect("deserialize signin request");
        assert_eq!(decoded, with_signin);
    }

    #[test]
    fn legacy_coordinates_and_missing_host_are_rejected() {
        let legacy = json!({
            "workspace_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "agent_id": null,
            "slug": "dev"
        });
        assert!(
            serde_json::from_value::<AppHostTokenRequest>(legacy).is_err(),
            "legacy coordinates are not a host-token request"
        );
        assert!(
            serde_json::from_value::<AppHostTokenRequest>(json!({
                "host": HOST,
                "workspace_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55"
            }))
            .is_err(),
            "unknown legacy keys must not be silently accepted"
        );
        assert!(
            serde_json::from_value::<AppHostTokenRequest>(json!({
                "signin_token": SIGNIN_TOKEN
            }))
            .is_err(),
            "host is required"
        );
    }

    #[test]
    fn debug_and_display_redact_the_signin_token() {
        let request = AppHostTokenRequest {
            host: HOST.to_owned(),
            signin_token: Some(SIGNIN_TOKEN.to_owned()),
        };
        for rendered in [format!("{request:?}"), format!("{request}")] {
            assert!(rendered.contains(HOST), "host missing: {rendered}");
            assert!(
                rendered.contains("<redacted>"),
                "redaction missing: {rendered}"
            );
            assert!(
                !rendered.contains(SIGNIN_TOKEN),
                "signin token leaked: {rendered}"
            );
        }
    }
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

// ---- Workspace-app management CRUD (mounted domain SDK lane) ----
//
// Independent registration and patch DTOs mirroring the server handler
// bodies (`apps/handlers.rs::RegisterBody` / `UpdateBody`, both
// `deny_unknown_fields`), so a request body carries exactly the keys the
// route accepts. The response side is the existing [`App`] view.

/// Healthcheck declaration shared by registration and patch. `url` is
/// required whenever a healthcheck object is present (matching the server
/// `HealthcheckBody`). The empty-URL convention: `url: ""` on a patch
/// clears the stored healthcheck (the server stores the empty string and
/// the [`App`] view then reports `healthcheck: null` with `health`
/// disabled), and `url: ""` on a registration registers no healthcheck at
/// all. `interval_ms` defaults to 60000 and `threshold` to 1 when omitted
/// (thresholds below 1 are re-clamped to 1 server-side).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AppHealthcheckInput {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<i32>,
}

impl AppHealthcheckInput {
    /// A healthcheck probing `url` with the server defaults for interval
    /// and threshold.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            interval_ms: None,
            threshold: None,
        }
    }

    /// Explicit probe interval in milliseconds.
    #[must_use]
    pub fn with_interval_ms(mut self, interval_ms: i64) -> Self {
        self.interval_ms = Some(interval_ms);
        self
    }

    /// Explicit consecutive-failure threshold (>= 1).
    #[must_use]
    pub fn with_threshold(mut self, threshold: i32) -> Self {
        self.threshold = Some(threshold);
        self
    }
}

/// `POST /agents/{agent_id}/apps` body: one app registration (declare or
/// re-declare). Shares nothing with the patch document: registration owns
/// the agent-declared coordinates (`slug`, `command`, `url`, `external`,
/// `subdomain`, `headers`) and deliberately cannot set sharing — that is a
/// patch-only field. `display_name` defaults to the slug and `icon`/
/// `tooltip` default to empty when omitted. The slug rule is
/// `[a-z0-9]([a-z0-9-]*[a-z0-9])?` at most 12 characters (DNS-label budget
/// for `{slug}--{workspace}--{owner}` hosts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRegistration {
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default)]
    pub external: bool,
    #[serde(default)]
    pub subdomain: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthcheck: Option<AppHealthcheckInput>,
    /// Proxy headers as a JSON object; defaults to `{}` server-side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tooltip: Option<String>,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_in: Option<AppOpenIn>,
}

impl AppRegistration {
    /// A minimal registration for `slug`; every other field keeps its
    /// server-side default.
    #[must_use]
    pub fn new(slug: impl Into<String>) -> Self {
        Self {
            slug: slug.into(),
            display_name: None,
            icon: None,
            command: None,
            url: None,
            external: false,
            subdomain: false,
            healthcheck: None,
            headers: None,
            tooltip: None,
            hidden: false,
            open_in: None,
        }
    }

    /// Display name override (defaults to the slug server-side).
    #[must_use]
    pub fn with_display_name(mut self, display_name: impl Into<String>) -> Self {
        self.display_name = Some(display_name.into());
        self
    }

    /// Absolute URL the app proxies to (internal apps), mutually managed
    /// with `external`.
    #[must_use]
    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }

    /// Register as an external (redirect-only) app.
    #[must_use]
    pub fn external(mut self, external: bool) -> Self {
        self.external = external;
        self
    }

    /// Request subdomain routing for this app.
    #[must_use]
    pub fn subdomain(mut self, subdomain: bool) -> Self {
        self.subdomain = subdomain;
        self
    }

    /// Attach a healthcheck probe.
    #[must_use]
    pub fn with_healthcheck(mut self, healthcheck: AppHealthcheckInput) -> Self {
        self.healthcheck = Some(healthcheck);
        self
    }

    /// Proxy headers object.
    #[must_use]
    pub fn with_headers(mut self, headers: serde_json::Value) -> Self {
        self.headers = Some(headers);
        self
    }

    /// Start hidden from the dashboard.
    #[must_use]
    pub fn hidden(mut self, hidden: bool) -> Self {
        self.hidden = hidden;
        self
    }

    /// Where the dashboard opens the app.
    #[must_use]
    pub fn with_open_in(mut self, open_in: AppOpenIn) -> Self {
        self.open_in = Some(open_in);
        self
    }
}

/// Wrap the deserialized value in the outer `Some` so a present-but-null
/// `group` decodes as `Some(None)` (explicit clear) instead of collapsing
/// into the missing/`None` (keep) arm. Mirrors the workspace/group merge
/// documents' helper of the same name.
#[allow(clippy::option_option)] // Missing, null, and value are distinct merge operations.
fn deserialize_nullable<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// `PATCH /agents/{agent_id}/apps/{slug}` body: the user-managed fields
/// only. Unknown fields are refused, so agent-owned coordinates (`url`,
/// `command`, `external`, `subdomain`) cannot be patched through this
/// document. Omitted fields keep their stored value; `group` is a nested
/// option — absent keeps the stored group, explicit JSON `null` clears it,
/// a string sets it. `enabled` toggles the app (`false` disables and
/// reports health `disabled`; `true` re-enables to `initializing`). The
/// healthcheck object applies the empty-URL clear convention from
/// [`AppHealthcheckInput`]; `share_level` beyond the template maximum is a
/// validation error naming `share_level`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_level: Option<AppSharingLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub healthcheck: Option<AppHealthcheckInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_in: Option<AppOpenIn>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tooltip: Option<String>,
    /// PATCH tri-state: `None` (absent) keeps the stored group,
    /// `Some(None)` sends JSON `null` to clear it, `Some(Some(g))` sets it.
    /// Nested options are outside the OpenAPI 3.1 surface this crate
    /// registers, so the type deliberately carries no `ToSchema` derive.
    /// The custom deserializer keeps an explicit wire `null` apart from
    /// an absent key (plain serde would collapse both to the outer
    /// `None`).
    #[serde(
        default,
        deserialize_with = "deserialize_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    #[allow(clippy::option_option)] // Missing, null, and value are distinct patch operations.
    pub group: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

impl AppPatch {
    /// An empty patch; combine with the builders below. An all-omitted
    /// body is accepted by the server as a no-op.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the display group; pass `None` to send the clearing `null`.
    #[must_use]
    pub fn with_group(mut self, group: Option<String>) -> Self {
        self.group = Some(group);
        self
    }

    /// Clear the display group (`{"group": null}` on the wire).
    #[must_use]
    pub fn clear_group(mut self) -> Self {
        self.group = Some(None);
        self
    }

    /// Set the sharing level (validated against the template maximum).
    #[must_use]
    pub fn with_share_level(mut self, share_level: AppSharingLevel) -> Self {
        self.share_level = Some(share_level);
        self
    }

    /// Replace or (via an empty URL) clear the healthcheck.
    #[must_use]
    pub fn with_healthcheck(mut self, healthcheck: AppHealthcheckInput) -> Self {
        self.healthcheck = Some(healthcheck);
        self
    }

    /// Enable or disable the app.
    #[must_use]
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = Some(enabled);
        self
    }
}

/// `GET /agents/{agent_id}/apps` response envelope: the agent's apps as
/// visible to the caller, each carrying its latest live status rows. The
/// envelope key is `apps` (not the generic `Page` shape — this list is
/// unpaginated).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AppList {
    pub apps: Vec<App>,
}

#[cfg(test)]
mod management_wire_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn registration_defaults_carry_only_slug_and_bools() {
        assert_eq!(
            serde_json::to_value(AppRegistration::new("code")).expect("serialize"),
            json!({"slug": "code", "external": false, "subdomain": false, "hidden": false})
        );
    }

    #[test]
    fn registration_full_body_uses_exact_server_field_names() {
        let registration = AppRegistration::new("code")
            .with_display_name("Code OSS")
            .with_url("http://127.0.0.1:3000")
            .with_healthcheck(
                AppHealthcheckInput::new("http://127.0.0.1:3000/?health")
                    .with_interval_ms(5_000)
                    .with_threshold(3),
            )
            .with_headers(json!({"X-Forward": "yes"}))
            .hidden(true)
            .with_open_in(AppOpenIn::Tab);
        assert_eq!(
            serde_json::to_value(&registration).expect("serialize"),
            json!({
                "slug": "code",
                "display_name": "Code OSS",
                "url": "http://127.0.0.1:3000",
                "external": false,
                "subdomain": false,
                "healthcheck": {
                    "url": "http://127.0.0.1:3000/?health",
                    "interval_ms": 5000,
                    "threshold": 3,
                },
                "headers": {"X-Forward": "yes"},
                "hidden": true,
                "open_in": "tab",
            })
        );
        // Healthcheck omits interval/threshold when unspecified so the
        // server defaults (60000 / 1) apply.
        assert_eq!(
            serde_json::to_value(AppHealthcheckInput::new("http://x/health")).expect("serialize"),
            json!({"url": "http://x/health"})
        );
    }

    #[test]
    fn patch_omits_absent_fields_and_sends_only_named_keys() {
        assert_eq!(
            serde_json::to_value(AppPatch::new()).expect("empty patch"),
            json!({})
        );
        assert_eq!(
            serde_json::to_value(AppPatch::new().with_share_level(AppSharingLevel::Authenticated))
                .expect("sharing patch"),
            json!({"share_level": "authenticated"})
        );
    }

    #[test]
    fn patch_group_keeps_clears_and_sets_the_nested_group() {
        // Absent key: keep the stored group.
        let keeps = AppPatch::new();
        assert_eq!(serde_json::to_value(&keeps).expect("serialize"), json!({}));
        // Explicit null: clear it.
        assert_eq!(
            serde_json::to_value(AppPatch::new().clear_group()).expect("serialize"),
            json!({"group": null})
        );
        // Value: set it (nested spelling preserved verbatim).
        assert_eq!(
            serde_json::to_value(AppPatch::new().with_group(Some("IDE/Tools".to_owned())))
                .expect("serialize"),
            json!({"group": "IDE/Tools"})
        );
        // Decoding distinguishes all three wire shapes.
        let absent: AppPatch = serde_json::from_value(json!({})).expect("absent");
        assert_eq!(absent.group, None);
        let cleared: AppPatch = serde_json::from_value(json!({"group": null})).expect("null");
        assert_eq!(cleared.group, Some(None));
        let set: AppPatch = serde_json::from_value(json!({"group": "IDE"})).expect("value");
        assert_eq!(set.group, Some(Some("IDE".to_owned())));
    }

    #[test]
    fn empty_healthcheck_url_is_the_clear_convention() {
        // The patch body carries an empty-string url; the server stores it
        // and the App view then reports `healthcheck: null`.
        assert_eq!(
            serde_json::to_value(AppPatch::new().with_healthcheck(AppHealthcheckInput::new("")))
                .expect("serialize"),
            json!({"healthcheck": {"url": ""}})
        );
        let row = App {
            id: uuid::Uuid::nil(),
            slug: "code".to_owned(),
            url: None,
            external: false,
            display_name: "code".to_owned(),
            command: None,
            icon: String::new(),
            subdomain: false,
            subdomain_name: None,
            sharing_level: AppSharingLevel::Owner,
            healthcheck: None,
            health: AppHealth::Disabled,
            group: None,
            hidden: false,
            open_in: AppOpenIn::SlimWindow,
            tooltip: String::new(),
            statuses: Vec::new(),
        };
        let view = serde_json::to_value(&row).expect("view");
        assert_eq!(view["healthcheck"], serde_json::Value::Null);
        assert_eq!(view["health"], json!("disabled"));
    }

    #[test]
    fn apps_envelope_decodes_empty_and_populated_lists() {
        let empty: AppList = serde_json::from_value(json!({"apps": []})).expect("empty");
        assert!(empty.apps.is_empty());
        assert_eq!(
            serde_json::to_value(&empty).expect("serialize"),
            json!({"apps": []})
        );
        let populated: AppList = serde_json::from_value(json!({"apps": [{
            "id": "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7",
            "slug": "code",
            "url": "http://127.0.0.1:3000",
            "external": false,
            "display_name": "Code OSS",
            "command": "code-server",
            "icon": "/icon/code.svg",
            "subdomain": true,
            "subdomain_name": "code",
            "sharing_level": "owner",
            "healthcheck": {"url": "http://127.0.0.1:3000/?health", "interval_ms": 60000, "threshold": 1},
            "health": "healthy",
            "group": "IDE",
            "hidden": false,
            "open_in": "slim_window",
            "tooltip": "In-browser editor",
            "statuses": [],
        }]}))
        .expect("populated");
        let app = &populated.apps[0];
        assert_eq!(app.slug, "code");
        assert_eq!(app.group.as_deref(), Some("IDE"));
        assert_eq!(app.health, AppHealth::Healthy);
        assert_eq!(app.open_in, AppOpenIn::SlimWindow);
        assert_eq!(
            app.healthcheck.as_ref().expect("healthcheck").interval_ms,
            60_000
        );
    }
}

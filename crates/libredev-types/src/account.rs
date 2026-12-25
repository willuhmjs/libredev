//! Account and personal-administration payloads.
//!
//! One shared wire definition per self-service and administration request
//! the account surface exposes, pinned against the mounted server DTOs:
//!
//! - `PATCH /users/me` (`backfill/users.rs` `UpdateUserRequest`): the
//!   self-service profile merge — [`SelfProfileUpdate`].
//! - `PUT /users/{user}/profile` (`users/model.rs` `UpdateProfileRequest`):
//!   the administration profile write — [`UserProfileUpdate`].
//! - `PUT /users/me/password` (`authn/handlers.rs` `ChangePasswordRequest`,
//!   answers `204`, revokes every session, clears the session cookies) and
//!   `PUT /users/{user}/password` (`users/model.rs` `UpdatePasswordRequest`,
//!   admin reset omits `old_password`) — [`OwnPasswordChange`] and
//!   [`AdminPasswordReset`].
//! - `GET /users/roles` / `PUT /users/{user}/roles` (`SiteRoleCatalog` +
//!   [`SiteRole`] mirror `RoleResponse`/`RoleGrantResponse`; the PUT
//!   replaces the whole site-scope set).
//! - `GET`/`PUT /users/me/appearance` (`users/appearance.rs`): the
//!   self-service appearance surface is deliberately owner-scoped — no
//!   caller-supplied user id exists on the route. The accessibility
//!   extension is additive (`theme_mode` `single`/`sync`, the
//!   `theme_light`/`theme_dark` palette slots, and an optional
//!   `terminal_font_size` bounded 8..=32 with an unset value preserving
//!   the 13px default); every new field defaults so pre-extension
//!   responses still decode. Vocabulary, bounds, and the PUT
//!   `terminal_font_size` tri-state (omitted=preserve, integer=set,
//!   explicit null=clear) are reconciled with the appearance lane
//!   (`reports/appearance-accessibility-lane.md`), which is the
//!   vocabulary authority for coordinated renames.
//! - `POST /auth/otp/request` / `POST /auth/otp/change-password`
//!   (`authn/handlers.rs` `OtpRequest`/`OtpChangeRequest`): password
//!   recovery. The redeem body is single-use and its `Debug` redacts both
//!   the passcode and the password — [`RecoveryOtpRequest`] and
//!   [`RecoveryOtpRedeem`].
//! - `POST /auth/password/validate` (`ValidatePasswordRequest`/
//!   `ValidatePasswordResponse`): the always-`200` policy probe,
//!   [`PasswordValidationRequest`] (redacting) /
//!   [`PasswordValidationResult`].
//! - `GET /users/{user}/organizations` (`{"organizations": [...]}` of the
//!   standard organization view).
//! - `GET`/`PUT /users/{user}/gitsshkey` (`git_ssh.rs` `GitSshKey`): only
//!   the public half of the keypair ever reaches this wire type. The
//!   plaintext private key is an agent-only delivery (`/agent/gitsshkey`,
//!   authenticated with the agent token); this crate intentionally has no
//!   type that can carry it, and the PUT rotation answers with the new
//!   public key only.

use serde::{Deserialize, Serialize};

use crate::{Id, Timestamp};

/// `PATCH /users/me` merge document. Present fields replace their stored
/// value (an empty `avatar_url` clears it); omitted fields are untouched,
/// and an all-omitted body is a server-side validation error. Unknown
/// fields (for example `theme_option`) are refused — appearance lives on
/// [`AppearanceUpdate`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SelfProfileUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
}

impl SelfProfileUpdate {
    /// A body that replaces only the fields the caller named.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Display/full name replacement.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Username replacement (server rule: 1-64 `[A-Za-z0-9_-]`).
    #[must_use]
    pub fn with_username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }

    /// Email replacement.
    #[must_use]
    pub fn with_email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }

    /// Avatar URL replacement; an empty string clears it.
    #[must_use]
    pub fn with_avatar_url(mut self, avatar_url: impl Into<String>) -> Self {
        self.avatar_url = Some(avatar_url.into());
        self
    }
}

/// `PUT /users/{user}/profile` body (administration profile write).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserProfileUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
}

/// `PUT /users/me/password` body. Both fields are required: the change is
/// refused unless the caller proves the current password, and on success
/// every session for the user is revoked (the browser path also receives
/// cleared session cookies). `Debug` never renders the secrets.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct OwnPasswordChange {
    pub old_password: String,
    pub new_password: String,
}

impl OwnPasswordChange {
    #[must_use]
    pub fn new(old_password: impl Into<String>, new_password: impl Into<String>) -> Self {
        Self {
            old_password: old_password.into(),
            new_password: new_password.into(),
        }
    }
}

impl std::fmt::Debug for OwnPasswordChange {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OwnPasswordChange")
            .field("old_password", &"<redacted>")
            .field("new_password", &"<redacted>")
            .finish()
    }
}

/// `PUT /users/{user}/password` body. The self-service change proves
/// `old_password`; the administration reset path omits it entirely (the
/// field is absent from the body, not null). `Debug` never renders the
/// secrets.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct AdminPasswordReset {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_password: Option<String>,
    pub password: String,
}

impl AdminPasswordReset {
    /// Administration reset: no `old_password` key on the wire.
    #[must_use]
    pub fn reset(password: impl Into<String>) -> Self {
        Self {
            old_password: None,
            password: password.into(),
        }
    }

    /// The same route with the current password supplied.
    #[must_use]
    pub fn with_old_password(
        old_password: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            old_password: Some(old_password.into()),
            password: password.into(),
        }
    }
}

impl std::fmt::Debug for AdminPasswordReset {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdminPasswordReset")
            .field("old_password", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// One grant statement of a catalog role (`role_grants` row as served;
/// the authoritative permission source).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SiteRoleGrant {
    /// `site`, `org`, `org_member`, or `user`.
    pub level: String,
    /// `allow` or `deny`.
    pub effect: String,
    /// Resource type pattern; `*` is the wildcard.
    pub resource_type: String,
    /// Action pattern; `*` is the wildcard.
    pub action: String,
}

/// One row of `GET /users/roles`: a live role plus its grants. The route
/// filters to site scope, so `organization_id` is `null` in practice; the
/// field still always appears on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SiteRole {
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub id: Id,
    pub name: String,
    pub display_name: String,
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(required))]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<Uuid>))]
    pub organization_id: Option<Id>,
    pub is_system: bool,
    pub grants: Vec<SiteRoleGrant>,
}

/// `GET /users/roles` response envelope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SiteRoleCatalog {
    pub roles: Vec<SiteRole>,
}

/// `PUT /users/{user}/roles` body: the site-scope role set, replaced
/// whole (an empty list revokes every site role).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SiteRolesUpdate {
    /// Site role names (`roles.organization_id IS NULL`).
    pub roles: Vec<String>,
}

/// `GET /users/{user}/organizations` response envelope: every live
/// organization the user belongs to, ordered by creation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserOrganizationMemberships {
    pub organizations: Vec<crate::Organization>,
}

/// Values accepted by the appearance route's `theme_option`.
pub const THEME_OPTIONS: [&str; 3] = ["system", "light", "dark"];

/// Values accepted by the appearance route's `theme_mode` (additive
/// accessibility contract): `single` keeps one explicitly chosen theme in
/// effect (the legacy `theme_option` semantics), while `sync` follows the
/// browser's light/dark preference and applies the per-slot palettes
/// [`AppearanceUpdate::theme_light`] / [`AppearanceUpdate::theme_dark`].
/// Verified identical to the appearance-accessibility lane
/// (`reports/appearance-accessibility-lane.md`), whose migration backfill
/// maps `theme_option = system` → `sync` and `light`/`dark` → `single`.
pub const THEME_MODES: [&str; 2] = ["single", "sync"];

/// Palette identifiers accepted by the `theme_light` / `theme_dark` slots.
/// Verified identical (ids, order, kebab-case) to the appearance lane's
/// server constant and report; any rename must move the report, the
/// server module, `site/src/lib/appearance.ts`, and this constant
/// together. The migration backfills every pre-existing row with the
/// slot defaults `light` / `dark` (reproducing the pre-extension
/// rendering), while rows created afterwards keep NULL slots that GET
/// reads back as those same defaults.
pub const APPEARANCE_PALETTES: [&str; 6] = [
    "light",
    "dark",
    "solarized-light",
    "solarized-dark",
    "high-contrast-light",
    "high-contrast-dark",
];

/// Smallest accepted `terminal_font_size` (px); the DB CHECK duplicates
/// the route's inclusive bound.
pub const TERMINAL_FONT_SIZE_MIN: u16 = 8;
/// Largest accepted `terminal_font_size` (px); the DB CHECK duplicates
/// the route's inclusive bound.
pub const TERMINAL_FONT_SIZE_MAX: u16 = 32;
/// Effective terminal font size while the setting is unset. Omitting the
/// field on `PUT` preserves the stored value; only the explicit-null
/// form ([`AppearanceUpdate::clear_terminal_font_size`]) returns an
/// account to this 13px default.
pub const TERMINAL_FONT_SIZE_DEFAULT: u16 = 13;

/// Whether `size` is inside the server's accepted `terminal_font_size`
/// bounds (8..=32 inclusive, "must be between 8 and 32 pixels"). The
/// route enforces the same range; this is a client-side pre-flight, not
/// a substitute for the validation envelope.
#[must_use]
pub const fn terminal_font_size_in_range(size: u16) -> bool {
    size >= TERMINAL_FONT_SIZE_MIN && size <= TERMINAL_FONT_SIZE_MAX
}

/// Values accepted by the appearance route's `terminal_font`.
pub const TERMINAL_FONTS: [&str; 6] = [
    "jetbrains-mono",
    "fira-code",
    "source-code-pro",
    "ibm-plex-mono",
    "geist-mono",
    "system-mono",
];

/// Complete self-service appearance state (`GET`/`PUT /users/me/appearance`).
/// The accessibility fields are additive: every one carries a serde
/// default so a response from a server build that predates the extension
/// still decodes (`theme_mode` reads as `single`, the slots as their
/// backfill identifiers, and `terminal_font_size` as unset). The current
/// server always answers `theme_light`/`theme_dark` as non-null strings
/// (NULL slots are read as the `light`/`dark` wire defaults) and
/// `terminal_font_size: null` when unset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AppearanceSettings {
    /// `system`, `light`, or `dark`. Preserved verbatim for existing
    /// clients; remains the effective theme while `theme_mode` is `single`.
    pub theme_option: String,
    /// A validated terminal font identifier.
    pub terminal_font: String,
    /// `single` or `sync` (see [`THEME_MODES`]).
    #[serde(default = "default_theme_mode")]
    pub theme_mode: String,
    /// Palette applied to the light slot while `theme_mode` is `sync`
    /// (see [`APPEARANCE_PALETTES`]).
    #[serde(default = "default_theme_light")]
    pub theme_light: String,
    /// Palette applied to the dark slot while `theme_mode` is `sync`
    /// (see [`APPEARANCE_PALETTES`]).
    #[serde(default = "default_theme_dark")]
    pub theme_dark: String,
    /// Terminal font size in px; `None` means unset and the client
    /// renders [`TERMINAL_FONT_SIZE_DEFAULT`] (13px).
    #[serde(default)]
    pub terminal_font_size: Option<u16>,
}

fn default_theme_mode() -> String {
    THEME_MODES[0].to_owned()
}

fn default_theme_light() -> String {
    APPEARANCE_PALETTES[0].to_owned()
}

fn default_theme_dark() -> String {
    APPEARANCE_PALETTES[1].to_owned()
}

impl Default for AppearanceSettings {
    fn default() -> Self {
        Self {
            theme_option: THEME_OPTIONS[0].to_owned(),
            terminal_font: TERMINAL_FONTS[0].to_owned(),
            theme_mode: THEME_MODES[0].to_owned(),
            theme_light: APPEARANCE_PALETTES[0].to_owned(),
            theme_dark: APPEARANCE_PALETTES[1].to_owned(),
            terminal_font_size: None,
        }
    }
}

impl AppearanceSettings {
    /// The size the terminal should actually render at: the stored value
    /// when set, otherwise the preserved 13px unset default.
    #[must_use]
    pub fn effective_terminal_font_size(&self) -> u16 {
        self.terminal_font_size
            .unwrap_or(TERMINAL_FONT_SIZE_DEFAULT)
    }
}

/// `PUT /users/me/appearance` merge body. At least one field must be
/// present (an empty object is a validation error) and explicit JSON
/// `null` is rejected by the server for the string fields, so omitted
/// slots are simply absent from the body. `terminal_font_size` alone is
/// tri-state (reconciled with `reports/appearance-accessibility-lane.md`
/// handoff 3): omitted preserves the stored value, an integer sets it
/// (8..=32 inclusive, validated naming `terminal_font_size` with the
/// detail "must be between 8 and 32 pixels"), and the explicit-`null`
/// form built by [`AppearanceUpdate::clear_terminal_font_size`] clears
/// it back to the true unset/13px default. Switching `theme_mode` to
/// `sync` is validated against the POST-MERGE state: effective sync with
/// a slot that is stored NULL and not named in the same request answers
/// `VALIDATION_FAILED` naming `theme_light`/`theme_dark`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[allow(clippy::option_option)] // Only terminal_font_size is tri-state; the strings reject null.
pub struct AppearanceUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme_option: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_font: Option<String>,
    /// `single` or `sync` (see [`THEME_MODES`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme_mode: Option<String>,
    /// Light-slot palette (see [`APPEARANCE_PALETTES`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme_light: Option<String>,
    /// Dark-slot palette (see [`APPEARANCE_PALETTES`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme_dark: Option<String>,
    /// Tri-state: absent (outer `None`) preserves the stored value,
    /// `Some(Some(px))` sets it (8..=32), `Some(None)` sends the explicit
    /// JSON `null` that clears back to unset (rendering reverts to
    /// [`TERMINAL_FONT_SIZE_DEFAULT`] = 13px).
    #[serde(
        default,
        deserialize_with = "deserialize_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    pub terminal_font_size: Option<Option<u16>>,
}

/// Wrap the deserialized value in the outer `Some` so a present-but-null
/// `terminal_font_size` decodes as `Some(None)` (explicit clear) instead
/// of collapsing into the missing/`None` (preserve) arm. Mirrors the
/// workspace/group merge documents' helper of the same name.
#[allow(clippy::option_option)] // Missing, null, and value are distinct merge operations.
fn deserialize_nullable<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

impl AppearanceUpdate {
    /// An empty merge body; every `with_*` builder names exactly one slot.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Name the legacy theme (`system`, `light`, or `dark`).
    #[must_use]
    pub fn with_theme_option(mut self, theme_option: impl Into<String>) -> Self {
        self.theme_option = Some(theme_option.into());
        self
    }

    /// Name the terminal font.
    #[must_use]
    pub fn with_terminal_font(mut self, terminal_font: impl Into<String>) -> Self {
        self.terminal_font = Some(terminal_font.into());
        self
    }

    /// Set the theme mode (`single` or `sync`).
    #[must_use]
    pub fn with_theme_mode(mut self, theme_mode: impl Into<String>) -> Self {
        self.theme_mode = Some(theme_mode.into());
        self
    }

    /// Set the light-slot palette.
    #[must_use]
    pub fn with_theme_light(mut self, palette: impl Into<String>) -> Self {
        self.theme_light = Some(palette.into());
        self
    }

    /// Set the dark-slot palette.
    #[must_use]
    pub fn with_theme_dark(mut self, palette: impl Into<String>) -> Self {
        self.theme_dark = Some(palette.into());
        self
    }

    /// Set the terminal font size in px (8..=32 server-side; the server
    /// answers the validation envelope otherwise, naming
    /// `terminal_font_size`).
    #[must_use]
    pub fn with_terminal_font_size(mut self, size: u16) -> Self {
        self.terminal_font_size = Some(Some(size));
        self
    }

    /// Clear the terminal font size back to unset (`{"terminal_font_size":
    /// null}` on the wire): the account returns to the preserved 13px
    /// rendering. This is the one explicit-`null` form the route accepts —
    /// the string fields reject `null`.
    #[must_use]
    pub fn clear_terminal_font_size(mut self) -> Self {
        self.terminal_font_size = Some(None);
        self
    }
}

/// Public half of a user's Git SSH keypair
/// (`GET`/`PUT /users/{user}/gitsshkey`). The type deliberately has no
/// private-key field: the sealed private half is server-side storage and
/// the plaintext exit is the agent-only route, never an SDK DTO. The PUT
/// rotates the pair and answers with the new public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct GitSshPublicKey {
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub user_id: Id,
    /// OpenSSH-format single-line public key (`ssh-ed25519 AAAA...`).
    pub public_key: String,
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub created_at: Timestamp,
    #[cfg_attr(feature = "utoipa", schema(value_type = DateTime<Utc>))]
    pub updated_at: Timestamp,
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7";

    #[test]
    fn self_profile_merge_carries_only_named_fields() {
        let body = SelfProfileUpdate::new().with_name("Ada L").with_avatar_url(String::new());
        assert_eq!(
            serde_json::to_value(&body).expect("serialize"),
            serde_json::json!({"name": "Ada L", "avatar_url": ""})
        );
        // The wire document decodes back (the server treats Option fields
        // as omittable); explicit nulls survive the same round trip.
        let parsed: SelfProfileUpdate =
            serde_json::from_str(r#"{"name":"Ada L","avatar_url":""}"#).expect("parse");
        assert_eq!(parsed, body);
        let nulls: SelfProfileUpdate = serde_json::from_str(r#"{"name":null}"#).expect("null");
        assert_eq!(nulls.name, None);
    }

    #[test]
    fn password_bodies_serialize_both_reset_flavours() {
        assert_eq!(
            serde_json::to_value(OwnPasswordChange::new("old", "new")).expect("serialize"),
            serde_json::json!({"old_password": "old", "new_password": "new"})
        );
        // Admin reset: the old_password key is absent, not null.
        assert_eq!(
            serde_json::to_value(AdminPasswordReset::reset("new")).expect("serialize"),
            serde_json::json!({"password": "new"})
        );
        assert_eq!(
            serde_json::to_value(AdminPasswordReset::with_old_password("old", "new"))
                .expect("serialize"),
            serde_json::json!({"old_password": "old", "password": "new"})
        );
    }

    #[test]
    fn password_bodies_redact_in_debug() {
        let own = format!("{:?}", OwnPasswordChange::new("sekret-old", "sekret-new"));
        assert!(!own.contains("sekret-"), "{own}");
        let admin = format!("{:?}", AdminPasswordReset::reset("sekret-new"));
        assert!(!admin.contains("sekret-"), "{admin}");
    }

    #[test]
    fn site_role_catalog_and_membership_envelopes_roundtrip() {
        let body = r#"{"roles":[{"id":"018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6","name":"owner","display_name":"Owner","organization_id":null,"is_system":true,"grants":[{"level":"site","effect":"allow","resource_type":"*","action":"*"}]}]}"#;
        let parsed: SiteRoleCatalog = serde_json::from_str(body).expect("parse");
        assert_eq!(parsed.roles[0].name, "owner");
        assert_eq!(parsed.roles[0].organization_id, None);
        assert_eq!(serde_json::to_string(&parsed).expect("serialize"), body);

        let memberships: UserOrganizationMemberships = serde_json::from_str(
            r#"{"organizations":[{"id":"018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6","name":"acme","display_name":"Acme","icon":"","description":"","is_default":true,"default_member_roles":["member"],"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}]}"#,
        )
        .expect("parse");
        assert_eq!(memberships.organizations[0].name, "acme");
    }

    #[test]
    fn appearance_merge_omits_absent_fields_and_defaults_match_the_server() {
        assert_eq!(
            serde_json::to_value(AppearanceSettings::default()).expect("serialize"),
            serde_json::json!({
                "theme_option": "system",
                "terminal_font": "jetbrains-mono",
                "theme_mode": "single",
                "theme_light": "light",
                "theme_dark": "dark",
                "terminal_font_size": null,
            })
        );
        let update = AppearanceUpdate::new().with_theme_option("dark");
        assert_eq!(
            serde_json::to_value(&update).expect("serialize"),
            serde_json::json!({"theme_option": "dark"})
        );
        // Every advertised choice is accepted by the route's validator.
        for theme in THEME_OPTIONS {
            assert!(
                serde_json::to_string(&AppearanceUpdate::new().with_theme_option(theme))
                    .is_ok()
            );
        }
        assert_eq!(TERMINAL_FONTS.len(), 6);
    }

    #[test]
    fn site_roles_update_always_carries_the_full_set() {
        // An explicit clear-all must send `{"roles": []}`, never `{}`.
        assert_eq!(
            serde_json::to_value(SiteRolesUpdate::default()).expect("serialize"),
            serde_json::json!({"roles": []})
        );
        let parsed: SiteRolesUpdate =
            serde_json::from_str(r#"{"roles":["owner","operator"]}"#).expect("parse");
        assert_eq!(parsed.roles, ["owner", "operator"]);
    }

    #[test]
    fn git_ssh_key_type_carries_only_public_material() {        let body = format!(
            r#"{{"user_id":"{USER}","public_key":"ssh-ed25519 AAAA","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-02T00:00:00Z"}}"#
        );
        let parsed: GitSshPublicKey = serde_json::from_str(&body).expect("parse");
        // An agent-route body (with `private_key`) decodes with the secret
        // ignored, and re-serialization cannot reintroduce it.
        let with_private: GitSshPublicKey = serde_json::from_str(
            &body.replace("\"public_key\"", "\"private_key\": \"PRIVATE\", \"public_key\""),
        )
        .expect("unknown fields are dropped");
        assert_eq!(with_private, parsed);
        assert!(!serde_json::to_string(&with_private).expect("serialize").contains("PRIVATE"));
        assert_eq!(serde_json::to_string(&parsed).expect("serialize"), body);
    }
}

// ---- Account recovery (mounted domain SDK lane) ----
//
// DTOs for the unauthenticated password-recovery pair and the password
// policy probe, pinned against `authn/handlers.rs`:
//
// - `POST /auth/otp/request` (`OtpRequest`): answers `204` unconditionally.
//   A stored passcode exists only for an existing, login-capable account,
//   so the response is deliberately silent about account existence.
// - `POST /auth/otp/change-password` (`OtpChangeRequest`): answers `204`
//   on success. A wrong, expired, or already-consumed passcode answers the
//   same `401 UNAUTHENTICATED` envelope ("single-use redemption: a replay
//   of a consumed passcode reads exactly like a wrong code"), and a new
//   password below the entropy floor answers `400 VALIDATION_FAILED`
//   before the passcode is consumed.
// - `POST /auth/password/validate` (`ValidatePasswordRequest`): always
//   `200` with `{"valid": ...}` — the policy probe never authenticates.

/// `POST /auth/otp/request` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RecoveryOtpRequest {
    pub email: String,
}

impl RecoveryOtpRequest {
    #[must_use]
    pub fn new(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
        }
    }
}

/// `POST /auth/otp/change-password` body. Redeeming consumes the passcode:
/// a second redemption with the same `otp` answers the invalid-OTP
/// envelope. `Debug` never renders the passcode or either password.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryOtpRedeem {
    pub email: String,
    pub otp: String,
    pub password: String,
}

impl RecoveryOtpRedeem {
    #[must_use]
    pub fn new(email: impl Into<String>, otp: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            otp: otp.into(),
            password: password.into(),
        }
    }
}

impl std::fmt::Debug for RecoveryOtpRedeem {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryOtpRedeem")
            .field("email", &self.email)
            .field("otp", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// `POST /auth/password/validate` body: the policy probe carries only the
/// candidate password. `Debug` never renders it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordValidationRequest {
    pub password: String,
}

impl PasswordValidationRequest {
    #[must_use]
    pub fn new(password: impl Into<String>) -> Self {
        Self {
            password: password.into(),
        }
    }
}

impl std::fmt::Debug for PasswordValidationRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PasswordValidationRequest")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// `POST /auth/password/validate` response: the policy verdict, never the
/// probed secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PasswordValidationResult {
    pub valid: bool,
}

#[cfg(test)]
mod recovery_wire_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn otp_request_carries_only_the_email() {
        assert_eq!(
            serde_json::to_value(RecoveryOtpRequest::new("ada@example.com")).expect("serialize"),
            serde_json::json!({"email": "ada@example.com"})
        );
    }

    #[test]
    fn otp_redeem_wire_shape_is_exact() {
        let redeem = RecoveryOtpRedeem::new("ada@example.com", "482913", "correct horse battery");
        assert_eq!(
            serde_json::to_value(&redeem).expect("serialize"),
            json!({"email": "ada@example.com", "otp": "482913", "password": "correct horse battery"})
        );
        let decoded: RecoveryOtpRedeem =
            serde_json::from_value(serde_json::to_value(&redeem).expect("serialize"))
                .expect("roundtrip");
        assert_eq!(decoded, redeem);
    }

    #[test]
    fn recovery_and_validation_debug_redact_every_secret() {
        let redeem = format!("{:?}", RecoveryOtpRedeem::new("a@x", "482913", "new-password"));
        assert!(redeem.contains("a@x"), "email stays addressable: {redeem}");
        assert!(!redeem.contains("482913"), "otp leaked: {redeem}");
        assert!(!redeem.contains("new-password"), "password leaked: {redeem}");
        let probe = format!("{:?}", PasswordValidationRequest::new("candidate-secret"));
        assert!(!probe.contains("candidate-secret"), "probe leaked: {probe}");
    }

    #[test]
    fn password_validation_result_decodes_both_verdicts() {
        let ok: PasswordValidationResult =
            serde_json::from_value(json!({"valid": true})).expect("valid");
        assert!(ok.valid);
        let bad: PasswordValidationResult =
            serde_json::from_value(json!({"valid": false})).expect("invalid");
        assert!(!bad.valid);
        assert_eq!(
            serde_json::to_value(bad).expect("serialize"),
            json!({"valid": false})
        );
    }
}

#[cfg(test)]
mod appearance_extension_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pre_extension_two_field_response_still_decodes() {
        // Backward compatibility: a server build without the additive
        // fields decodes to the preserved defaults (single mode, 13px).
        let settings: AppearanceSettings =
            serde_json::from_value(json!({"theme_option": "light", "terminal_font": "fira-code"}))
                .expect("legacy body");
        assert_eq!(settings.theme_mode, "single");
        assert_eq!(settings.theme_light, "light");
        assert_eq!(settings.theme_dark, "dark");
        assert_eq!(settings.terminal_font_size, None);
        assert_eq!(settings.effective_terminal_font_size(), 13);
    }

    #[test]
    fn full_state_projects_every_slot() {
        let settings: AppearanceSettings = serde_json::from_value(json!({
            "theme_option": "dark",
            "terminal_font": "geist-mono",
            "theme_mode": "sync",
            "theme_light": "solarized-light",
            "theme_dark": "high-contrast-dark",
            "terminal_font_size": 18,
        }))
        .expect("extended body");
        assert_eq!(settings.theme_mode, "sync");
        assert_eq!(settings.theme_light, "solarized-light");
        assert_eq!(settings.theme_dark, "high-contrast-dark");
        assert_eq!(settings.effective_terminal_font_size(), 18);
    }

    #[test]
    fn theme_mode_accepts_single_and_sync() {
        for mode in THEME_MODES {
            assert_eq!(
                serde_json::to_value(AppearanceUpdate::new().with_theme_mode(mode))
                    .expect("serialize"),
                json!({"theme_mode": mode})
            );
        }
        assert_eq!(THEME_MODES, ["single", "sync"]);
    }

    #[test]
    fn light_and_dark_slots_update_independently() {
        // Touching one slot must never send the other.
        assert_eq!(
            serde_json::to_value(AppearanceUpdate::new().with_theme_light("solarized-light"))
                .expect("light only"),
            json!({"theme_light": "solarized-light"})
        );
        assert_eq!(
            serde_json::to_value(AppearanceUpdate::new().with_theme_dark("high-contrast-dark"))
                .expect("dark only"),
            json!({"theme_dark": "high-contrast-dark"})
        );
        // And both may move together in one merge.
        assert_eq!(
            serde_json::to_value(
                AppearanceUpdate::new()
                    .with_theme_mode("sync")
                    .with_theme_light("light")
                    .with_theme_dark("dark")
            )
            .expect("pair"),
            json!({"theme_mode": "sync", "theme_light": "light", "theme_dark": "dark"})
        );
    }

    #[test]
    fn every_palette_identifier_roundtrips_in_both_slots() {
        assert_eq!(APPEARANCE_PALETTES.len(), 6);
        for palette in APPEARANCE_PALETTES {
            let light = serde_json::to_value(AppearanceUpdate::new().with_theme_light(palette))
                .expect("light slot");
            assert_eq!(light, json!({"theme_light": palette}));
            let dark = serde_json::to_value(AppearanceUpdate::new().with_theme_dark(palette))
                .expect("dark slot");
            assert_eq!(dark, json!({"theme_dark": palette}));
            let decoded: AppearanceUpdate = serde_json::from_value(light).expect("decode");
            assert_eq!(decoded.theme_light.as_deref(), Some(palette));
        }
    }

    #[test]
    fn font_size_bounds_and_the_tri_state_wire_contract() {
        // Bounds: 8 and 32 are in range, the neighbours are not (the
        // server detail is "must be between 8 and 32 pixels").
        assert!(terminal_font_size_in_range(TERMINAL_FONT_SIZE_MIN));
        assert!(terminal_font_size_in_range(TERMINAL_FONT_SIZE_MAX));
        assert!(!terminal_font_size_in_range(TERMINAL_FONT_SIZE_MIN - 1));
        assert!(!terminal_font_size_in_range(TERMINAL_FONT_SIZE_MAX + 1));
        // Set: an in-range size travels as a bare number.
        assert_eq!(
            serde_json::to_value(AppearanceUpdate::new().with_terminal_font_size(18))
                .expect("serialize"),
            json!({"terminal_font_size": 18})
        );
        // Preserve: an omitted size keeps the stored (or 13px default)
        // value untouched — the key is simply absent.
        let sparse = AppearanceUpdate::new().with_terminal_font("fira-code");
        assert_eq!(
            serde_json::to_value(&sparse).expect("serialize"),
            json!({"terminal_font": "fira-code"})
        );
        assert!(sparse.terminal_font_size.is_none());
        // Clear: the explicit-null form (reconciled with the appearance
        // lane's tri-state) is the only way to return to unset/13px.
        assert_eq!(
            serde_json::to_value(AppearanceUpdate::new().clear_terminal_font_size())
                .expect("clear"),
            json!({"terminal_font_size": null})
        );
        // Decoding distinguishes all three wire shapes (the
        // `deserialize_nullable` wrapper keeps null apart from absent).
        let absent: AppearanceUpdate = serde_json::from_value(json!({})).expect("absent");
        assert_eq!(absent.terminal_font_size, None);
        let cleared: AppearanceUpdate =
            serde_json::from_value(json!({"terminal_font_size": null})).expect("null");
        assert_eq!(cleared.terminal_font_size, Some(None));
        let set: AppearanceUpdate =
            serde_json::from_value(json!({"terminal_font_size": 18})).expect("value");
        assert_eq!(set.terminal_font_size, Some(Some(18)));
    }

    #[test]
    fn appearance_projections_are_secret_free() {
        // The appearance surface carries only display vocabulary: neither
        // DTO can hold a token/password field, and unknown (rogue) keys are
        // dropped on decode rather than retained.
        let settings: AppearanceSettings = serde_json::from_value(json!({
            "theme_option": "system",
            "terminal_font": "jetbrains-mono",
            "theme_mode": "single",
            "theme_light": "light",
            "theme_dark": "dark",
            "terminal_font_size": null,
            "session_token": "MUST-NOT-BE-RETAINED",
        }))
        .expect("rogue keys dropped");
        let rendered = format!("{settings:?}");
        assert!(!rendered.contains("MUST-NOT-BE-RETAINED"), "{rendered}");
        assert!(!serde_json::to_string(&settings)
            .expect("serialize")
            .contains("MUST-NOT-BE-RETAINED"));
    }
}

//! Self-service appearance settings.
//!
//! The `/users/me/appearance` surface deliberately has no caller-supplied
//! user id. Every read and write is scoped to `auth.user.id`, so knowledge of
//! another user's id, username, or organization cannot be used to address
//! their preferences. The original two values are stored on the owning
//! `users` row; migration 0029 supplies their defaults.
//!
//! The accessibility extension (migration 0055, `reports/appearance-
//! accessibility-lane.md`) is purely additive: `theme_mode` (`single`/`sync`)
//! plus the `theme_light`/`theme_dark` palette slots and the optional
//! `terminal_font_size` join the DTOs while `theme_option` keeps working
//! verbatim for existing clients. Sparse `PUT` bodies behave like before: an
//! omitted field preserves the stored value, explicit JSON `null` stays
//! rejected for the string fields, and an explicit `null` for
//! `terminal_font_size` clears it back to the unset (client-side 13px) state
//! — the one field where `null` is meaningful because the shared SDK types
//! never serialize it, so older clients can never send it by accident.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgRow, Row as _};

use crate::{ApiError, ApiResult, AppState, authn::AuthContext};

use super::{internal, not_found, pool, validation};

/// Theme values accepted by the existing Svelte appearance form.
pub const THEME_OPTIONS: &[&str] = &["system", "light", "dark"];

/// Monospace choices shared by the API and the settings form. Named families
/// use locally installed fonts and always retain a generic monospace fallback.
pub const TERMINAL_FONTS: &[&str] = &[
    "jetbrains-mono",
    "fira-code",
    "source-code-pro",
    "ibm-plex-mono",
    "geist-mono",
    "system-mono",
];

/// Theme modes: `single` keeps the explicit `theme_option` in effect (the
/// legacy semantics); `sync` follows the browser scheme and applies the
/// per-slot palettes below. Names mirror `libredev-types::THEME_MODES`.
pub const THEME_MODES: &[&str] = &["single", "sync"];

/// The six independent, LibreDev-owned colorblind-accessible palette
/// identifiers accepted by the `theme_light`/`theme_dark` slots. The lane
/// report (`reports/appearance-accessibility-lane.md`) is the authority and
/// `libredev-types::APPEARANCE_PALETTES` mirrors this list.
pub const APPEARANCE_PALETTES: &[&str] = &[
    "light",
    "dark",
    "solarized-light",
    "solarized-dark",
    "high-contrast-light",
    "high-contrast-dark",
];

/// Inclusive `terminal_font_size` bounds (px) enforced here and by the
/// `users_terminal_font_size_check` constraint from migration 0055.
pub const TERMINAL_FONT_SIZE_MIN: u16 = 8;
/// Largest accepted `terminal_font_size` (px).
pub const TERMINAL_FONT_SIZE_MAX: u16 = 32;
/// Effective terminal size while the setting is unset; the client keeps
/// rendering its historical 13px when this route answers `null`.
pub const TERMINAL_FONT_SIZE_DEFAULT: u16 = 13;

/// Slot defaults served by GET when a row's slot is still NULL (accounts
/// created before any slot choice). Backfilled rows carry these values.
pub const THEME_LIGHT_DEFAULT: &str = "light";
/// Dark-slot counterpart of [`THEME_LIGHT_DEFAULT`].
pub const THEME_DARK_DEFAULT: &str = "dark";

/// Complete appearance state returned by GET and PUT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppearanceSettings {
    /// `system`, `light`, or `dark`.
    pub theme_option: String,
    /// A validated terminal font identifier.
    pub terminal_font: String,
    /// `single` or `sync` (see [`THEME_MODES`]).
    pub theme_mode: String,
    /// Light-slot palette (see [`APPEARANCE_PALETTES`]); never null on the
    /// wire — unset slots read as [`THEME_LIGHT_DEFAULT`].
    pub theme_light: String,
    /// Dark-slot palette (see [`APPEARANCE_PALETTES`]); never null on the
    /// wire — unset slots read as [`THEME_DARK_DEFAULT`].
    pub theme_dark: String,
    /// Terminal font size in px; `null` means unset and the client renders
    /// [`TERMINAL_FONT_SIZE_DEFAULT`].
    pub terminal_font_size: Option<u16>,
}

impl Default for AppearanceSettings {
    fn default() -> Self {
        Self {
            theme_option: "system".to_owned(),
            terminal_font: "jetbrains-mono".to_owned(),
            theme_mode: "single".to_owned(),
            theme_light: THEME_LIGHT_DEFAULT.to_owned(),
            theme_dark: THEME_DARK_DEFAULT.to_owned(),
            terminal_font_size: None,
        }
    }
}

/// A PUT may update any subset of fields while preserving the others.
/// Omitted string fields are distinct from explicit JSON null, which is
/// rejected by the deserializer; `terminal_font_size` distinguishes omitted
/// (`None`, preserve) from explicit null (`Some(None)`, clear to unset).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateAppearanceRequest {
    #[serde(default, deserialize_with = "present_string")]
    pub theme_option: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    pub terminal_font: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    pub theme_mode: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    pub theme_light: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    pub theme_dark: Option<String>,
    #[serde(default, deserialize_with = "present_or_null_font_size")]
    pub terminal_font_size: Option<Option<u16>>,
}

fn present_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

/// Tri-state font size: field absent → `None` (preserve), explicit `null` →
/// `Some(None)` (clear to unset), an integer → `Some(Some(n))`. A
/// non-integer or a float is a body deserialization failure.
fn present_or_null_font_size<'de, D>(deserializer: D) -> Result<Option<Option<u16>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<u16>::deserialize(deserializer).map(Some)
}

fn validate_choice(field: &str, value: &str, choices: &[&str]) -> ApiResult<()> {
    if choices.contains(&value) {
        return Ok(());
    }
    Err(validation(
        field,
        format!("must be one of: {}", choices.join(", ")),
    ))
}

fn validate_font_size(size: u16) -> ApiResult<()> {
    if (TERMINAL_FONT_SIZE_MIN..=TERMINAL_FONT_SIZE_MAX).contains(&size) {
        return Ok(());
    }
    Err(validation(
        "terminal_font_size",
        format!("must be between {TERMINAL_FONT_SIZE_MIN} and {TERMINAL_FONT_SIZE_MAX} pixels"),
    ))
}

/// Sync mode reads one palette per OS scheme, so both slots must carry a
/// palette. Single mode keeps the legacy `theme_option` semantics and may
/// leave either slot unset. Called with the post-merge effective state so a
/// sparse update can neither switch into sync with unset slots nor bypass a
/// slot it explicitly renames.
fn validate_sync_slots(mode: &str, light: Option<&str>, dark: Option<&str>) -> ApiResult<()> {
    if mode != "sync" {
        return Ok(());
    }
    if light.is_none() {
        return Err(validation(
            "theme_light",
            "must name a palette (or be preserved by an earlier choice) when theme_mode is sync",
        ));
    }
    if dark.is_none() {
        return Err(validation(
            "theme_dark",
            "must name a palette (or be preserved by an earlier choice) when theme_mode is sync",
        ));
    }
    Ok(())
}

fn malformed_body() -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid appearance update payload.").with_validation(
            "body",
            "expected a JSON object containing theme_option, terminal_font, theme_mode, \
             theme_light, theme_dark, and/or terminal_font_size",
        ),
    )
}

/// Map a returned row onto the wire shape. Slots read through the coalescing
/// defaults so the GET/PUT payload always carries a valid palette string,
/// matching the non-null `libredev-types::AppearanceSettings` fields.
fn settings_from_row(row: &PgRow) -> AppearanceSettings {
    let slot = |column: &str, default: &str| -> String {
        row.try_get::<Option<String>, _>(column)
            .ok()
            .flatten()
            .unwrap_or_else(|| default.to_owned())
    };
    AppearanceSettings {
        theme_option: row.get("theme_option"),
        terminal_font: row.get("terminal_font"),
        theme_mode: row.get("theme_mode"),
        theme_light: slot("theme_light", THEME_LIGHT_DEFAULT),
        theme_dark: slot("theme_dark", THEME_DARK_DEFAULT),
        terminal_font_size: row
            .try_get::<Option<i16>, _>("terminal_font_size")
            .ok()
            .flatten()
            .map(|size| size as u16),
    }
}

/// `GET /users/me/appearance`: return the authenticated owner's settings.
pub async fn get(
    State(state): State<AppState>,
    auth: AuthContext,
) -> ApiResult<Json<AppearanceSettings>> {
    auth.require_scope("read")?;
    let pool = pool(&state)?;
    let row = sqlx::query(
        "SELECT theme_option, terminal_font, theme_mode, theme_light, theme_dark, \
                terminal_font_size \
         FROM users WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(auth.user.id)
    .fetch_optional(pool)
    .await
    .map_err(|error| internal("get appearance", &error))?
    .ok_or_else(not_found)?;

    Ok(Json(settings_from_row(&row)))
}

/// `PUT /users/me/appearance`: validate and persist the caller's own choices.
///
/// Every field is optional for compatibility with the original theme-only
/// form. At least one field must be present; an empty object is a validation
/// error rather than a silent no-op. Omitted fields preserve stored values
/// (including unset slots and the unset font size), and the sync-mode slot
/// requirement is validated against the post-merge state.
pub async fn update(
    State(state): State<AppState>,
    auth: AuthContext,
    body: Result<Json<UpdateAppearanceRequest>, JsonRejection>,
) -> ApiResult<Json<AppearanceSettings>> {
    auth.require_scope("user:manage")?;
    let Json(request) = body.map_err(|_| malformed_body())?;
    if request.theme_option.is_none()
        && request.terminal_font.is_none()
        && request.theme_mode.is_none()
        && request.theme_light.is_none()
        && request.theme_dark.is_none()
        && request.terminal_font_size.is_none()
    {
        return Err(validation(
            "body",
            "provide theme_option, terminal_font, theme_mode, theme_light, theme_dark, \
             and/or terminal_font_size",
        ));
    }
    if let Some(theme) = &request.theme_option {
        validate_choice("theme_option", theme, THEME_OPTIONS)?;
    }
    if let Some(font) = &request.terminal_font {
        validate_choice("terminal_font", font, TERMINAL_FONTS)?;
    }
    if let Some(mode) = &request.theme_mode {
        validate_choice("theme_mode", mode, THEME_MODES)?;
    }
    if let Some(light) = &request.theme_light {
        validate_choice("theme_light", light, APPEARANCE_PALETTES)?;
    }
    if let Some(dark) = &request.theme_dark {
        validate_choice("theme_dark", dark, APPEARANCE_PALETTES)?;
    }
    if let Some(Some(size)) = request.terminal_font_size {
        validate_font_size(size)?;
    }

    let pool = pool(&state)?;
    let current = sqlx::query(
        "SELECT theme_mode, theme_light, theme_dark FROM users \
         WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(auth.user.id)
    .fetch_optional(pool)
    .await
    .map_err(|error| internal("update appearance", &error))?
    .ok_or_else(not_found)?;
    let effective_mode: String = request
        .theme_mode
        .clone()
        .unwrap_or_else(|| current.get("theme_mode"));
    let stored_light: Option<String> = current.get("theme_light");
    let stored_dark: Option<String> = current.get("theme_dark");
    let effective_light = request.theme_light.as_deref().or(stored_light.as_deref());
    let effective_dark = request.theme_dark.as_deref().or(stored_dark.as_deref());
    validate_sync_slots(&effective_mode, effective_light, effective_dark)?;

    // `CASE WHEN $7` keeps the explicit-null clear distinct from an omitted
    // field; every other column keeps the historical COALESCE merge.
    let size_present = request.terminal_font_size.is_some();
    let size_value = request.terminal_font_size.flatten().map(|size| size as i16);
    let row = sqlx::query(
        "UPDATE users SET \
           theme_option = COALESCE($2, theme_option), \
           terminal_font = COALESCE($3, terminal_font), \
           theme_mode = COALESCE($4, theme_mode), \
           theme_light = COALESCE($5, theme_light), \
           theme_dark = COALESCE($6, theme_dark), \
           terminal_font_size = CASE WHEN $7::boolean THEN $8::smallint ELSE terminal_font_size END, \
           updated_at = now() \
         WHERE id = $1 AND deleted_at IS NULL \
         RETURNING theme_option, terminal_font, theme_mode, theme_light, theme_dark, \
                   terminal_font_size",
    )
    .bind(auth.user.id)
    .bind(request.theme_option)
    .bind(request.terminal_font)
    .bind(request.theme_mode)
    .bind(request.theme_light)
    .bind(request.theme_dark)
    .bind(size_present)
    .bind(size_value)
    .fetch_optional(pool)
    .await
    .map_err(|error| internal("update appearance", &error))?
    .ok_or_else(not_found)?;

    Ok(Json(settings_from_row(&row)))
}

#[cfg(test)]
mod tests {
    use super::{
        APPEARANCE_PALETTES, AppearanceSettings, TERMINAL_FONT_SIZE_MAX, TERMINAL_FONT_SIZE_MIN,
        TERMINAL_FONTS, THEME_DARK_DEFAULT, THEME_LIGHT_DEFAULT, THEME_MODES, THEME_OPTIONS,
        UpdateAppearanceRequest, validate_choice, validate_font_size, validate_sync_slots,
    };
    use serde_json::json;

    #[test]
    fn defaults_match_existing_system_and_jetbrains_behavior() {
        let settings = AppearanceSettings::default();
        assert_eq!(settings.theme_option, "system");
        assert_eq!(settings.terminal_font, "jetbrains-mono");
    }

    #[test]
    fn additive_defaults_preserve_legacy_rendering() {
        let settings = AppearanceSettings::default();
        assert_eq!(settings.theme_mode, "single");
        assert_eq!(settings.theme_light, THEME_LIGHT_DEFAULT);
        assert_eq!(settings.theme_dark, THEME_DARK_DEFAULT);
        assert_eq!(settings.theme_light, "light");
        assert_eq!(settings.theme_dark, "dark");
        // Unset size is the historical 13px path, never a stored number.
        assert_eq!(settings.terminal_font_size, None);
        assert_eq!(super::TERMINAL_FONT_SIZE_DEFAULT, 13);
    }

    #[test]
    fn request_distinguishes_omitted_null_and_unknown_fields() {
        let omitted: UpdateAppearanceRequest =
            serde_json::from_value(json!({})).expect("empty object");
        assert!(omitted.theme_option.is_none());
        assert!(omitted.terminal_font.is_none());
        assert!(omitted.theme_mode.is_none());
        assert!(omitted.theme_light.is_none());
        assert!(omitted.theme_dark.is_none());
        assert!(omitted.terminal_font_size.is_none());

        let partial: UpdateAppearanceRequest = serde_json::from_value(json!({
            "theme_option": "dark"
        }))
        .expect("partial update");
        assert_eq!(partial.theme_option.as_deref(), Some("dark"));
        assert!(partial.terminal_font.is_none());
        assert!(partial.terminal_font_size.is_none());

        assert!(
            serde_json::from_value::<UpdateAppearanceRequest>(json!({
                "theme_option": null
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<UpdateAppearanceRequest>(json!({
                "theme_mode": null
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<UpdateAppearanceRequest>(json!({
                "theme_light": null
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<UpdateAppearanceRequest>(json!({
                "user_id": "someone-else"
            }))
            .is_err()
        );
    }

    #[test]
    fn font_size_is_tri_state_but_strings_and_floats_fail() {
        let set: UpdateAppearanceRequest =
            serde_json::from_value(json!({ "terminal_font_size": 20 })).expect("set size");
        assert_eq!(set.terminal_font_size, Some(Some(20)));

        let clear: UpdateAppearanceRequest =
            serde_json::from_value(json!({ "terminal_font_size": null })).expect("clear size");
        assert_eq!(clear.terminal_font_size, Some(None));

        assert!(
            serde_json::from_value::<UpdateAppearanceRequest>(json!({
                "terminal_font_size": "20"
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<UpdateAppearanceRequest>(json!({
                "terminal_font_size": 12.5
            }))
            .is_err()
        );
    }

    #[test]
    fn choices_are_closed_and_field_specific() {
        for theme in THEME_OPTIONS {
            assert!(validate_choice("theme_option", theme, THEME_OPTIONS).is_ok());
        }
        for font in TERMINAL_FONTS {
            assert!(validate_choice("terminal_font", font, TERMINAL_FONTS).is_ok());
        }
        for mode in THEME_MODES {
            assert!(validate_choice("theme_mode", mode, THEME_MODES).is_ok());
        }
        for palette in APPEARANCE_PALETTES {
            assert!(validate_choice("theme_light", palette, APPEARANCE_PALETTES).is_ok());
            assert!(validate_choice("theme_dark", palette, APPEARANCE_PALETTES).is_ok());
        }
        assert!(validate_choice("theme_option", "blue", THEME_OPTIONS).is_err());
        assert!(validate_choice("terminal_font", "not-a-font", TERMINAL_FONTS).is_err());
        assert!(validate_choice("theme_mode", "duo", THEME_MODES).is_err());
        assert!(validate_choice("theme_dark", "neon", APPEARANCE_PALETTES).is_err());
    }

    #[test]
    fn palette_vocabulary_is_six_independent_libredev_owned_ids() {
        assert_eq!(APPEARANCE_PALETTES.len(), 6);
        let mut sorted = APPEARANCE_PALETTES.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 6, "palette ids must be unique");
    }

    #[test]
    fn font_size_bounds_are_inclusive_8_to_32() {
        assert_eq!(TERMINAL_FONT_SIZE_MIN, 8);
        assert_eq!(TERMINAL_FONT_SIZE_MAX, 32);
        assert!(validate_font_size(8).is_ok());
        assert!(validate_font_size(13).is_ok());
        assert!(validate_font_size(32).is_ok());
        assert!(validate_font_size(7).is_err());
        assert!(validate_font_size(33).is_err());
        assert!(validate_font_size(0).is_err());
    }

    #[test]
    fn sync_mode_requires_both_slots_after_the_sparse_merge() {
        assert!(validate_sync_slots("sync", Some("light"), Some("dark")).is_ok());
        assert!(validate_sync_slots("sync", None, Some("dark")).is_err());
        assert!(validate_sync_slots("sync", Some("light"), None).is_err());
        assert!(validate_sync_slots("sync", None, None).is_err());
        // Single mode keeps working with unset slots (legacy accounts).
        assert!(validate_sync_slots("single", None, None).is_ok());
        assert!(validate_sync_slots("single", Some("solarized-dark"), None).is_ok());
    }
}

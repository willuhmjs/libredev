//! Shared display sub-objects used across domains.

use serde::{Deserialize, Serialize};

/// Compact user display object embedded in other resources (spec 16:
/// collapses Coder's `MinimalUser`/`UserRef` into one display join).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct UserRef {
    pub id: uuid::Uuid,
    pub username: String,
    /// Full display name.
    pub name: String,
    pub avatar_url: String,
}

/// Day-of-week window for template autostart/autostop requirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct DayWindow {
    /// Weekday names, e.g. `["monday", "tuesday"]`.
    pub days_of_week: Vec<String>,
    pub weeks: i32,
}

/// Single choice inside a parameter's `x-libredev` options list. Kept as a
/// typed sub-object of the JSON Schema, not a top-level API resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ParameterOption {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub value: String,
    #[serde(default)]
    pub icon: String,
}

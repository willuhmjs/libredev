//! Typed client for version-scoped template preset enumeration.
//!
//! Mirrors the server routes mounted in
//! `crates/libredev-server/src/prebuilds/handlers.rs`:
//!
//! * `GET /templates/{template_id}/presets` — the ACTIVE version's presets
//!   (kept as [`crate::Client::template_presets`] in the general endpoints
//!   lane for compatibility).
//! * `GET /templates/{template_id}/versions/{version_id}/presets` — one
//!   specific version's presets ([`Client::template_version_presets`]).
//!
//! Wire contract (pinned against the delivered handlers): both routes answer
//! the same `TemplatePreset` array shape, ordered by preset name; a version
//! without presets is the empty list, as is a template without an active
//! version on the compatibility route. Reads need no token scope; the shared
//! scoped template authorizer applies, so an unreadable template — and any
//! foreign template/version pair — answers `404` (existence hidden), while a
//! readable template with a version of a *different* template also answers
//! `404`, never `403`. A version's import state does not gate the read: pin
//! any version, list its presets, and let create-time preflights refuse a
//! version whose import has not succeeded.

use crate::types::{self, Id};
use crate::{Client, ListQuery, Result};

impl Client {
    /// Parameter presets of one specific template version
    /// (`GET /templates/{template_id}/versions/{version_id}/presets`).
    /// This is the enumeration a creation form needs when it pins a version
    /// other than the active one: the server accepts a `preset_id` only when
    /// it names a preset of the *built* version, so the picker must list the
    /// pinned version's own presets. Ordered by name; `default_values` are
    /// the preset's parameter pins; at most one preset per version carries
    /// `is_default`. Foreign or unknown ids answer `404`; a bound version
    /// without presets answers the empty list.
    pub async fn template_version_presets(
        &self,
        template_id: Id,
        version_id: Id,
    ) -> Result<Vec<types::TemplatePreset>> {
        self.get(
            &format!("/templates/{template_id}/versions/{version_id}/presets"),
            None::<ListQuery>,
        )
        .await
    }
}

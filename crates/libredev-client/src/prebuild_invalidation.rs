//! Typed client for the atomic active-version preset bulk invalidation.
//!
//! Mirrors the server route mounted in
//! `crates/libredev-server/src/prebuilds/handlers.rs`:
//!
//! * `POST /templates/{template_id}/prebuilds/invalidate` — stamp every
//!   eligible preset of the template's ACTIVE version in one locked
//!   transaction ([`Client::invalidate_active_version_presets`]).
//!
//! Wire contract (pinned against the delivered handler): the route takes no
//! body and answers `200` with the shared stamp instant, the active version
//! it stamped, and the ids of every preset it stamped (ordered by preset
//! name, then id). Authorization is exactly the per-preset route's — the
//! `template:manage` token gate plus template `Update` through the shared
//! scoped template authorizer — so an unreadable template and a
//! foreign-allow-listed PAT both answer the existence-hiding `404`, a
//! readable-but-insufficient template answers `403`, and a token without the
//! scope is refused before any RBAC read. A template without an active
//! version answers `409` (the bulk target is the version the reconciler
//! builds); an active version without presets is the successful empty answer
//! — like the enumeration reads there is nothing to conflict about.
//!
//! Draining is not this call's job: the level-triggered reconciler sweep
//! drains every pool member created before the stamp and refills the
//! deficit, exactly as for a per-preset stamp, so callers never need a
//! client-side retry loop. Re-running is idempotent: every call re-stamps
//! the active version's presets to now, and a drained fleet drains nothing.
//!
//! The response view is owned by this module (the OpenAPI surface lane owns
//! registering a shared schema; see `reports/active-version-preset-
//! invalidation.md` for the handoff).

use serde::Deserialize;

use crate::types::Id;
use crate::{Client, Result};

/// Wire view of one bulk active-version invalidation: the durable stamp
/// instant shared by every preset in the sweep, the active version that was
/// stamped, and the ids of the presets it covered.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ActiveVersionPresetInvalidationView {
    /// The template's active version at commit time — the only version
    /// whose presets the statement could stamp.
    pub active_version_id: Id,
    /// The instant every returned preset was stamped with. Members created
    /// after it survive the next sweep; members created before it drain.
    pub invalidated_at: chrono::DateTime<chrono::Utc>,
    /// Ids of the presets stamped by this sweep, ordered by preset name
    /// (then id). Empty when the active version carries no presets.
    pub preset_ids: Vec<Id>,
}

impl Client {
    /// Stamp every preset of the template's active version
    /// (`POST /templates/{template_id}/prebuilds/invalidate`) in one
    /// transactionally locked sweep and return their ids. The next
    /// reconciliation sweep then drains all warm members older than the
    /// stamp across every pool of the version and refills fresh; claimed
    /// workspaces belong to their users and are never touched. Requires the
    /// `template:manage` scope plus template `Update` RBAC; `404` hides
    /// unreadable templates, `403` refuses readable-but-insufficient ones,
    /// and `409` means the template has no active version.
    pub async fn invalidate_active_version_presets(
        &self,
        template_id: Id,
    ) -> Result<ActiveVersionPresetInvalidationView> {
        self.post_empty(format!(
            "/templates/{template_id}/prebuilds/invalidate"
        ))
        .await
    }
}

//! Token-hash keyring rotation ops (spec 35 section 6 step P5).
//!
//! New-files-only lane: `authn/mod.rs` does not declare `rotation` yet, so
//! nothing in this directory compiles into the server crate until the mount
//! lines in [`HANDOFFS.md`] land. The integration harness at
//! `tests/token_rotation.rs` path-includes these files and drives them
//! against real Postgres, so behavior is gated before wiring (the same
//! shape as `authn/pg_store.rs`).
//!
//! Scope (spec 35 section 6 step P5, "ring insert/retire admin surface,
//! sliding re-hash metrics, docs"):
//!
//! - [`service`]: the rotate/retire/state use-cases over `encryption_keys`
//!   rows, with the ring lifecycle decision computed by the additive
//!   `libredev_crypto::ring` API (`insert/retire_now/list_with_state`/
//!   `rotation_decision`). The crypto crate stays the single source of truth
//!   for sequence semantics; this module only persists its decisions.
//! - [`handlers`]: the admin HTTP surface, `POST /auth/tokens/keys/rotate`,
//!   `POST /auth/tokens/keys/retire`, and `GET /auth/tokens/keys`. Gated by
//!   the `Authorizer` funnel (see [`handlers::DEPLOYMENT_RESOURCE`]), with
//!   audit rows written on the rotation transaction itself (the committed
//!   `audit` module's record-then-export contract).
//! - [`metrics`]: the sliding re-hash counters (spec 35 section 3.3) and
//!   [`metrics::MeteredAuthStore`], a decorator over `PgAuthStore` that
//!   counts verification/re-hash outcomes at the `verify_token_secret` call
//!   site without editing `pg_store.rs`.
//!
//! Envelope wrapping (spec 35 section 2.4) stays open (contradiction C1):
//! rotation rows persist exactly what `PgAuthStore::seed_token_hash_ring`
//! persists today, base64url of the raw key material, with the same warning
//! log. When envelope wrapping lands it replaces one function here
//! ([`store::encode_row_secret`]).

mod handlers;
mod metrics;
mod service;
mod store;

pub use metrics::{MeteredAuthStore, RotationMetrics};
pub use service::{DEFAULT_KEEP_OLD_SECS, MAX_KEEP_OLD_SECS, RotationError, RotationService};

use axum::Router;

use crate::AppState;

/// The rotation admin routes (paths relative to `/api/v1`).
pub fn router() -> Router<AppState> {
    Router::new().merge(handlers::router())
}

/// Merge the rotation admin routes into an existing API router.
pub fn mount(api: Router<AppState>) -> Router<AppState> {
    api.merge(router())
}

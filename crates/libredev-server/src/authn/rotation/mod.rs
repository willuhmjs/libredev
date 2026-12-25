//! Token-hash keyring rotation ops (spec 35 section 6 step P5).
//!
//! Mounted: `authn/mod.rs` declares this module and `router.rs` merges
//! [`router`] into the API surface. The integration harness at
//! `tests/token_rotation.rs` drives this published surface against real
//! Postgres (persisted envelope bytes, atomic audit/outbox rollback,
//! two-app-state live-ring adoption). The boot-assembly wiring this lane
//! originally deferred to the boot owner (the handoff in
//! `reports/token-key-rotation-security.md`) has landed: `boot.rs` loads
//! the durable ring through [`load_into_shared`], installs
//! [`MeteredAuthStore::new_shared`] plus the state ring/keyring slots, and
//! starts [`spawn_ring_listener`]; the startup gate and its notes live in
//! `reports/token-rotation-boot-compatibility.md`.
//!
//! Scope (spec 35 section 6 step P5, "ring insert/retire admin surface,
//! sliding re-hash metrics, docs"):
//!
//! - [`service`]: the rotate/retire/state use-cases over `encryption_keys`
//!   rows, with the ring lifecycle decision computed by the additive
//!   `libredev_crypto::ring` API (`insert/retire_now/list_with_state`/
//!   `rotation_decision`). The crypto crate stays the single source of truth
//!   for sequence semantics; this module only persists its decisions. Each
//!   mutation is one transaction with its audit row, export-outbox entry,
//!   and commit-bound ring-epoch notify (spec 18 section 2).
//! - [`handlers`]: the admin HTTP surface, `POST /auth/tokens/keys/rotate`,
//!   `POST /auth/tokens/keys/retire`, and `GET /auth/tokens/keys`. Gated by
//!   the `Authorizer` funnel (see [`handlers::DEPLOYMENT_RESOURCE`]), with
//!   audit rows written on the rotation transaction itself.
//! - [`metrics`]: the sliding re-hash counters (spec 35 section 3.3) and
//!   [`metrics::MeteredAuthStore`], a decorator over `PgAuthStore` that
//!   counts verification/re-hash outcomes at the `verify_token_secret` call
//!   site without editing `pg_store.rs`.
//! - [`ring_sync`]: live-ring propagation — boot loads the full durable
//!   ring into a [`crate::authn::tokens::SharedTokenRing`] every consumer
//!   reads through, and a LISTEN/backstop supervisor adopts rotation and
//!   retirement without a restart (spec 35 section 6 step P5).
//!
//! Envelope wrapping (spec 35 section 2.4, contradiction C1) has landed:
//! [`store`] persists `env1.<key_version>.<base64url>` rows sealed under
//! the deployment envelope keyring with the `(feature, sequence)` identity
//! bound into the row AAD, reads legacy base64url rows until each rotation
//! transaction re-wraps them, and fails closed on any other format.

mod handlers;
mod metrics;
mod ring_sync;
mod service;
mod store;

pub use metrics::{MeteredAuthStore, RotationMetrics};
pub use ring_sync::{
    DEFAULT_RING_BACKSTOP, TOKEN_RING_CHANNEL, load_into_shared, refresh_shared,
    spawn_ring_listener,
};
pub use service::{
    DEFAULT_KEEP_OLD_SECS, MAX_KEEP_OLD_SECS, RetireOutcome, RotateAuditContext, RotateOutcome,
    RotationError, RotationService,
};

/// Durable credential writers share the rotation transaction lock and validate
/// their already-hashed sequence against the durable signing row before the
/// final write. These are crate-internal protocol primitives, not admin API.
pub(crate) use store::{
    api_token_hash_is_signing, lock_credential_writer, token_hash_is_signing,
};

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

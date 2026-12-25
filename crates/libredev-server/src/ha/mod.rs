//! Shared-state control plane for multi-replica deployments (spec 21 §2.6,
//! migration `0039_ha_control_plane.sql`).
//!
//! Every module here exists so several `libredev-server` replicas sharing one
//! Postgres can behave as one control plane:
//!
//! - [`leader`] - session-advisory-lock leader election with a durable,
//!   fenced registry row in `coordination_leaders`.
//! - [`coordination`] - the `realtime::coordination::Coordination` seam
//!   implemented over the same election, one lease per named job.
//! - [`cache_sync`] - role-cache invalidation across replicas: the database
//!   write triggers bump the shared `role_cache` epoch and notify
//!   `libredev_role_cache`; this listener adopts the epoch so every replica
//!   drops cached grants within one notify hop.
//! - [`replay`] - the shared `token_replay_state` one-time-use ledger that
//!   backs dial-grant, relay-token, and app-signin JTI replay across replicas.
//! - [`app_keys`] - purpose-separated app grant/sign-in signing keys derived
//!   from the deployment root and the shared `app_keys` epoch, with grace.
//! - [`dial_keys`] - dial signing keys shared by derivation: the signing key
//!   is the deterministic expansion of (deployment root key,
//!   `coordination_state('dial_keys')` epoch), so every replica mints and
//!   publishes the same keys, and bumping the epoch rotates the deployment's
//!   dial identity (the JWKS keeps the previous epoch during its grace).
//! - [`vapid_keys`] - Web Push VAPID identity rotation invalidation: every
//!   durable VAPID identity replacement bumps the shared `vapid_keys` epoch
//!   and notifies `libredev_vapid_keys` inside the same transaction; this
//!   listener adopts the epoch so no replica keeps signing with cached key
//!   material a committed rotation invalidated.
//! - [`peers`] - the Postgres-backed mesh `PeerStore` so peer facts (public
//!   keys, ULA, endpoints) survive the coordinator replica dying.
//!
//! The whole module is inert on a single-replica deployment (the default
//! posture): leadership is uncontested, the epochs simply idle, and the
//! ledger mirrors claims that this replica's caches already enforce.

pub mod app_keys;
pub mod cache_sync;
pub mod coordination;
pub mod dial_keys;
pub mod leader;
pub mod mesh_runtime;
pub mod peers;
pub mod replay;
pub mod vapid_keys;

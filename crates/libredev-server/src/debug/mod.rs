//! Operator debug surfaces mounted under `/api/v1/debug/*` that are not
//! part of the health probe lane.
//!
//! - [`profile`]: authenticated runtime profile collection
//!   (`GET /debug/profile`, `GET /debug/profile/{profile}`) behind the
//!   deployment-debug authorization boundary.
//! - [`coordinator`]: secret-free live mesh topology and authorized tunnel
//!   pairs (`GET /debug/coordinator`) behind deployment read authorization.
//!
//! The health mute settings (`/debug/health/settings`) and the debug
//! WebSocket echo (`/debug/ws/echo`) stay owned by [`crate::health`];
//! `router::debug_routes()` merges all debug lanes into one tree.

pub mod coordinator;
pub mod profile;

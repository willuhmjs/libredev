//! Devcontainer child bootstrap mechanism per spec 38.
//!
//! The Docker control plane lives in the server process
//! (`libredev_server::devcontainers`, DECISION-B-DOCKER-2026-12-20). What
//! remains here is the child-side half of the contract: the two-variable
//! bootstrap the controller injects into the child container.
//!
//! Security posture (spec 38 sections 4 and 14): agents never hold Docker
//! credentials, a socket mount, or `DOCKER_HOST`. The agent process only ever
//! *is* the child the controller injects; the parent agent scrubs `DOCKER_*`
//! inputs from every command environment it builds
//! ([`crate::config::command_environment`] applies
//! [`bootstrap::is_container_bound_scrubbed`]).
//!
//! The bootstrap contract ([`bootstrap`]) joins the `libredev_agent` startup
//! path via the flag parsing in `main.rs`, the `BootstrapOverrides` merge in
//! [`crate::config`], and the `LDC13` consumed-or-expired rejection in
//! [`crate::run_with_api`].

pub mod bootstrap;

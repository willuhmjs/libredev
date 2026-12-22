//! Golden-path E2E (spec 23): the `docker compose up`-to-terminal loop as
//! Rust integration machinery.
//!
//! This root file only declares the harness module (the real code lives in
//! `tests/golden_path/`) and the four legs. Every leg is `#[ignore]`d with
//! the exact lane it waits on, so `cargo test -p libredev-server` compiles
//! the harness on every CI run without pretending the loop closes. The
//! ignored legs are executed by `scripts/gate-golden.sh`:
//!
//! ```text
//! scripts/gate-golden.sh                      # builds bins, runs the legs
//! cargo test -p libredev-server --test golden_path -- --ignored --nocapture
//! ```
//!
//! Harness usage notes (see also the module docs in `golden_path/mod.rs`):
//!
//! - Postgres comes from the shared `libredev_db::TestPg` harness: a
//!   `postgres:17-alpine` testcontainer unless `LIBREDEV_TEST_PG` names an
//!   admin URL (`crates/libredev-db/src/testutil.rs:1-16`).
//! - The server boots two ways: leg 1 spawns the REAL `libredev server`
//!   binary end to end (`LIBREDEV_TEST_SERVER_BIN`, `golden_path/cluster.rs`
//!   `cli_server_invocation`); legs 2-4 boot IN-PROCESS through the committed
//!   test seam `serve_with_graceful_shutdown` (they need the pool handle and
//!   the assembled `AppState`), and are shut down through the same graceful
//!   path, so the middleware chain under test is byte-for-byte the production
//!   one (`golden_path/cluster.rs` header cites every line).
//! - `LIBREDEV_TEST_SERVER_BIN` / `LIBREDEV_TEST_AGENT_BIN` /
//!   `LIBREDEV_TEST_PROVIDER_BIN` / `LIBREDEV_TOFU_BIN` point the server,
//!   agent, and tofu legs at prebuilt binaries; unset values fall back to
//!   workspace `cargo build` output and PATH, and finally to an honest
//!   failure naming the gate.

#[path = "golden_path/mod.rs"]
mod golden_path;

/// Leg 1: real Postgres + the spawned `libredev server` binary +
/// first-account bootstrap + sectioned health, up to the domain-route
/// mount.
#[tokio::test]
#[ignore = "golden path: leg 1 spawns the BUILT `libredev server` binary (LIBREDEV_TEST_SERVER_BIN, scripts/gate-golden.sh provides it) against docker-provided Postgres; run via scripts/gate-golden.sh"]
async fn golden_path_cluster_bootstraps_serves_health_and_seals_the_loop_entry() {
    golden_path::cluster::leg_server_boot().await.unwrap();
}

/// Leg 2: `OpenTofu` fixture against `templates/docker-local` with a
/// dev-overridden provider (spec 20 section 5.4).
#[tokio::test]
#[ignore = "golden path: blocked on provider data-sources lane - terraform-provider-libredev must build and resolve data.libredev_workspace/parameter/provisioner (spec 20 section 3.3) before init/plan of templates/docker-local closes; the leg reports this reason itself when the provider binary is missing"]
async fn golden_path_tofu_inits_and_plans_docker_local() {
    golden_path::tofu::leg_tofu_plan().await.unwrap();
}

/// Leg 3: the real agent binary bootstrapping against the fixture server,
/// observed through `workspace_agents` rows (hello -> manifest ->
/// heartbeat).
#[tokio::test]
#[ignore = "golden path: agent API mount and token-format agreement have landed (agent.rs assert_agent_token_format_agreement calls the agent parser across crates); the leg needs the built agent binary via LIBREDEV_TEST_AGENT_BIN or workspace cargo build, which scripts/gate-golden.sh provides"]
async fn golden_path_agent_hello_manifest_heartbeat() {
    golden_path::agent::leg_agent_bootstrap().await.unwrap();
}

/// Leg 4: PTY-over-mesh terminal echo per spec 37 Option A (HELLO /
/// `HELLO_AUTH`, then `echo libredev-$((6*7))` proves agent-side execution).
#[tokio::test]
#[ignore = "golden path: mesh dial side mounted in boot and the scripted destination node lands the full relay flow in-process; needs the docker-provided Postgres fixture that scripts/gate-golden.sh supplies"]
async fn golden_path_terminal_pty_echo_over_mesh() {
    golden_path::terminal::leg_terminal_echo().await.unwrap();
}

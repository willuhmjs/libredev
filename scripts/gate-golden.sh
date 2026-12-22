#!/usr/bin/env bash
# Golden-path gate (spec 23, R2.1 lane G): build the three runtime binaries,
# then run the #[ignore]-gated golden-path legs with their fixtures.
#
# What this does:
#   1. docker check      - the TestPg harness starts postgres:17-alpine via
#                          testcontainers unless LIBREDEV_TEST_PG already names
#                          an admin URL (crates/libredev-db/src/testutil.rs).
#   2. cargo build       - `libredev` (CLI/server, spec 19 section 2),
#                          `libredev_agent` (crates/libredev-agent), and
#                          `terraform-provider-libredev` (the bridge provider).
#                          The provider build is fatal: the tofu leg resolves
#                          the libredev provider from that binary through the
#                          fixture's filesystem mirror (spec 20 section 5.4).
#   3. cargo test        - `cargo test -p libredev-server --test golden_path
#                          -- --ignored --nocapture` with
#                          LIBREDEV_TEST_SERVER_BIN / LIBREDEV_TEST_AGENT_BIN
#                          / LIBREDEV_TEST_PROVIDER_BIN / LIBREDEV_TOFU_BIN
#                          exported.
#
# The legs never bind the fixed ops listeners (health :9120, metrics :9121).
# The in-process legs route through serve_with_graceful_shutdown, which binds
# the public listener alone. Leg 1 spawns the real `libredev server` binary,
# whose serve() always binds the dedicated health ops listener; the harness
# remaps it to a probed-free loopback port via LIBREDEV_HEALTHCHECK_ADDRESS
# (the metrics listener stays off: metrics.enable defaults false). All legs
# use ephemeral loopback ports and /api/v1/* paths.
#
# Environment knobs:
#   LIBREDEV_TEST_PG      admin Postgres URL; skips the docker requirement.
#   LIBREDEV_TOFU_BIN     OpenTofu binary; defaults to `tofu` on PATH.
#
# The tofu leg additionally needs network: `tofu init` downloads the
# kreuzwerker/docker provider from the registry (the libredev provider itself
# resolves from the staged mirror and needs no network).
set -euo pipefail

cd "$(dirname "$0")/.."

fail() { echo "FAIL: $1" >&2; exit 1; }
note() { echo "gate-golden: $1"; }

command -v cargo >/dev/null 2>&1 || fail "cargo not on PATH"

# --- 1. docker (unless an external test database is provided) ---------------
if [ -n "${LIBREDEV_TEST_PG:-}" ]; then
  note "LIBREDEV_TEST_PG is set; skipping the docker daemon check"
elif ! docker info >/dev/null 2>&1; then
  fail "docker daemon unreachable: the TestPg harness needs postgres:17-alpine
       (start docker, or export LIBREDEV_TEST_PG=postgres://user:pass@host/db)"
fi

# --- 2. build the binaries the legs spawn ------------------------------------
# Normalize the target dir to an absolute path: an absolute
# CARGO_TARGET_DIR must not get the repo root glued in front of it.
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
case "$TARGET_DIR" in
  /*) ;;
  *) TARGET_DIR="$PWD/$TARGET_DIR" ;;
esac

note "building libredev (cli/server binary, spec 19 section 2)"
cargo build -p libredev-cli --bin libredev
export LIBREDEV_TEST_SERVER_BIN="$TARGET_DIR/debug/libredev"
[ -x "$LIBREDEV_TEST_SERVER_BIN" ] || fail "server binary missing at $LIBREDEV_TEST_SERVER_BIN"

note "building libredev_agent (agent runtime, spec 07)"
cargo build -p libredev-agent --bin libredev_agent
export LIBREDEV_TEST_AGENT_BIN="$TARGET_DIR/debug/libredev_agent"
[ -x "$LIBREDEV_TEST_AGENT_BIN" ] || fail "agent binary missing at $LIBREDEV_TEST_AGENT_BIN"

note "building terraform-provider-libredev (spec 20 bridge provider)"
cargo build -p terraform-provider-libredev --bin terraform-provider-libredev
export LIBREDEV_TEST_PROVIDER_BIN="$TARGET_DIR/debug/terraform-provider-libredev"
[ -x "$LIBREDEV_TEST_PROVIDER_BIN" ] || fail "provider binary missing at $LIBREDEV_TEST_PROVIDER_BIN"

# --- 3. OpenTofu binary for the fixture runner (spec 20 section 5.1) ---------
if [ -z "${LIBREDEV_TOFU_BIN:-}" ]; then
  if command -v tofu >/dev/null 2>&1; then
    LIBREDEV_TOFU_BIN="$(command -v tofu)"
  elif command -v terraform >/dev/null 2>&1; then
    LIBREDEV_TOFU_BIN="$(command -v terraform)"
  else
    note "WARN: no tofu/terraform on PATH; the tofu leg will fail with its"
    note "      Blocked reason (OpenTofu >= 1.6 required by spec 20 section 5.1)"
  fi
fi
[ -n "${LIBREDEV_TOFU_BIN:-}" ] && export LIBREDEV_TOFU_BIN

# --- 4. run the legs ----------------------------------------------------------
note "running golden-path legs (--ignored --nocapture)"
exec cargo test -p libredev-server --test golden_path -- --ignored --nocapture "$@"

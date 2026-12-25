# Gate 137 — consistent CLI BuildInfo identity in verbose diagnostics

Status: **WRITE-ONLY implementation; not compiled, executed, formatted, generated, committed, pushed, or deployed**. Every test described below was written but **not run**. Read-only source/diff inspection is not compilation or test validation. Pre-existing concurrent edits were preserved.

## Exact shared identity contract

Both text surfaces now obtain their fields from `libredev_common::buildinfo::BuildInfo::current()` through the existing CLI `VersionJson::current()` projection. Verbose rendering calls the same `local_version_line` renderer as `libredev version` and `libredev update`; it does not independently read `CARGO_PKG_VERSION`, `GIT_COMMIT`, or `std::env::consts`.

For a stamped build, the exact lines are:

```text
# libredev version (stdout)
libredev v1.2.3 (abc123)

# --verbose version (stderr), with the existing target labels retained
debug: libredev v1.2.3 (abc123) (linux x86_64)
```

For an unstamped development build with no commit on Apple Silicon, the exact lines are:

```text
libredev v0.1.0
debug: libredev v0.1.0 (macos aarch64)
```

The actual development version remains the workspace crate version; `0.1.0` above illustrates the current workspace value rather than a new hard-coded fallback. The platform example is host-dependent: canonical `BuildInfo::current()` uses `std::env::consts::OS` and `std::env::consts::ARCH`, which are `macos` and `aarch64` on Apple Silicon, not the synthetic `darwin`/`arm64` labels. `BuildInfo::current()` retains its existing compile-time precedence: `LIBREDEV_VERSION` wins over `CARGO_PKG_VERSION`, and `GIT_COMMIT` is optional. No commit means no empty `()` identity suffix and no invented development SHA. JSON `version`, `commit`, `os`, and `arch` retain their existing shape and now have stamp-aware test expectations.

The verbose platform suffix remains `(<target_os> <target_arch>)`, using the same `VersionJson` fields as JSON version output. The version/commit portion before that suffix is byte-for-byte the `local_version_line` result.

## Edits

- `crates/libredev-cli/src/lib.rs`
  - Replaced the verbose block's direct `env!("CARGO_PKG_VERSION")` / `std::env::consts` rendering with `VersionJson::current()`.
  - Added the directly related `verbose_identity_line` helper. It embeds `local_version_line(version)` unchanged and appends `version.os` / `version.arch` in the pre-existing verbose platform-label positions.
  - Added a focused unit test with known stamped and development **synthetic, NON-GOLDEN formatting fixtures**. They prove formatting only and are not canonical `BuildInfo::current()` identity/platform evidence. The stamped fixture pins `libredev v1.2.3 (abc123)` inside `libredev v1.2.3 (abc123) (linux x86_64)`; the no-commit fixture uses synthetic `darwin`/`arm64` labels and pins the honest non-empty development form.
  - Did not alter `local_version_line`'s gate-132 format, installation rendering/validation, any unrelated dispatch arm, or loadtest delegation.
- `crates/libredev-cli/tests/gate137_cli_buildinfo_identity.rs` (new)
  - Added injected-`execute_with_input` coverage described below. These tests use no network or live system.
- `crates/libredev-cli/tests/cli.rs`
  - Made `version_json_shape` derive its expected version, optional commit, OS, and architecture from `BuildInfo::current()` instead of incorrectly requiring the crate version even in a stamped build.
- `crates/libredev-cli/tests/honesty.rs`
  - Made the existing `update` identity expectation stamp-aware and exact, including an available commit. The self-update refusal assertions are unchanged; no update dispatch logic was edited.
- `reports/cli-buildinfo-identity.md` (new)
  - This handoff.

No change was made to `crates/libredev-common/src/buildinfo.rs`: its existing canonical source and fallback already provide the required data. No change was made to `cli/client.rs` or the gate-118 `VerboseSink` implementation.

## Tests written (NOT run)

### Inline CLI unit test

`verbose_identity_embeds_the_exact_version_line_and_platform` proves, with fixed fixtures independent of the host build:

- stamped version and commit appear in the exact `libredev version` format;
- verbose identity starts with that exact complete version/commit line, rather than merely sharing a version substring;
- OS/architecture labels are appended consistently;
- a development version without a commit renders no empty commit marker.

### Focused injected-stream integration tests

`verbose_and_version_share_one_buildinfo_identity_and_platform`:

- derives the expected identity from the actual compile-time `BuildInfo`, so a validation compilation with `LIBREDEV_VERSION` and `GIT_COMMIT` set checks those stamped values in both real dispatch output and verbose diagnostics;
- independently constructs the expected identity from `option_env!("LIBREDEV_VERSION")` / `option_env!("GIT_COMMIT")`, explicitly pinning stamped injection rather than only checking self-consistency;
- requires exactly one version line on injected stdout and exactly one identity/diagnostic line on injected stderr, with no debug text contaminating stdout;
- checks text and JSON platform fields against the same BuildInfo target OS/architecture;
- checks JSON version/commit against the same source;
- sets `LIBREDEV_VERBOSE=0` together with explicit `--verbose` and requires verbosity 1, pinning flag-over-environment precedence;
- when compiled without `LIBREDEV_VERSION`, requires the real crate-version fallback; when compiled without `GIT_COMMIT`, requires `None` and no empty commit suffix.

`verbose_identity_preserves_redaction_and_private_path_omission`:

- runs the real injected-stream dispatch with a session token, a secret-bearing deployment query, an Authorization header value, and a private config path;
- requires the query credential to render as `[redacted]`, the header to render by name only, and none of the token/query/header secrets or private config path to appear on either injected stream;
- again requires exactly one identity copy on each of stdout and stderr and no debug output on stdout.

Existing gate-112/gate-118 tests for legacy aliases, transport-line single destination, URL userinfo redaction, global flags, help, and installation behavior were left intact. Existing gate-132 installer tests were not edited.

## Preserved scope and behavior

- Gate-118 single-destination/redacted `VerboseSink` behavior is untouched; this gate changes only the initial debug identity line's source and formatting.
- Flag > env verbosity resolution, global flags, clap help/version parsing, installation/help behavior, and all unrelated dispatch arms are untouched.
- Gate-132 installer contract logic and gate-136 loadtest delegation were not edited. Gate 136 remains queued behind gate 120.
- No Cargo manifest/lockfile, generated file, migration, ledger, `FEATURES_IMPLEMENTED.md`, or `continue.md` was edited.

## Required later validation (not performed here)

1. In an authorized validation lane, compile and run the focused unit test and `gate137_cli_buildinfo_identity` integration suite once unstamped and once with compile-time `LIBREDEV_VERSION=1.2.3` and `GIT_COMMIT=abc123`. The stamped run is required to exercise the actual release-stamped branch; setting these variables only at test runtime is not sufficient.
2. Run `cargo check -p libredev-cli --all-targets`, the complete `cargo test -p libredev-cli` suite (including the updated `cli.rs` and `honesty.rs` tests and existing gate-112/118/132 coverage), Clippy, and the separately authorized formatting check. Apply any formatter only in an authorized formatting lane.
3. Smoke the resulting binary without live systems: `libredev --help`, `libredev version --help`, `libredev version`, `libredev version -o json`, and `libredev --verbose version`. Compare the exact text forms above and confirm one stdout version record plus one stderr debug identity record. Repeat with stamped and unstamped binaries.
4. Against an authorized local fixture, smoke `libredev version --install`, verbose request diagnostics, redaction, flag > env precedence, and injected-stream single delivery to confirm gate-132 installation behavior and gate-118 transport behavior remain unchanged. Do not use a live deployment.

No cargo/rustc/pnpm/test/build/compilation/generator/formatter/migration/network/live-system/commit/push/deploy/OpenAPI-SDK action was performed for this gate.

## Gate 167 addendum — 2026-12-25

This write-only review correction changes no production behavior and runs no test or validation command.

- The development platform example above is corrected to canonical `macos aarch64` for Apple Silicon. Actual output remains host-dependent because `BuildInfo::current()` uses `std::env::consts::OS` and `std::env::consts::ARCH`.
- Both fixtures in `crates/libredev-cli/src/lib.rs::verbose_identity_embeds_the_exact_version_line_and_platform` are explicitly classified here as **synthetic, NON-GOLDEN formatting fixtures**. In particular, its `darwin`/`arm64` development value is not canonical BuildInfo evidence. Gate 136 owns that file, so gate 167 did not edit it; the exact comment-only handoff is recorded in `reports/cli-identity-fixture-hardening.md`.
- `gate137_cli_buildinfo_identity.rs` now checks the actual `option_env!("LIBREDEV_VERSION")` and `option_env!("GIT_COMMIT")` branches as well as the development fallback and dispatch self-consistency.
- The companion config-ssh and support-bundle fixture corrections, preserved archive/byte/timeout checks, and required later stamped/unstamped validation are recorded in `reports/cli-identity-fixture-hardening.md`.

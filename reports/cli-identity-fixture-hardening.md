# Gate 167 — CLI identity fixture hardening

Status: **WRITE ONLY; tests written but not run**. This gate applies the joint gates-127/137/154 review corrections to test fixtures, test assertions, and reports only. No production behavior was changed. No cargo/rustc/pnpm/test/build/compilation/generator/formatter/migration/network/live-system/commit/push/deploy/OpenAPI-SDK action was performed.

## Exact corrections

### 1. Bare-name config-ssh ambiguity fixture

File: `crates/libredev-cli/src/configssh.rs` — test-only module edit.

`existing_ssh_root_ambiguity_is_preserved` previously mounted only the unfiltered `/api/v1/workspaces` route, while bare `dev` resolution actually requests the bounded self-list and then verifies the current user. The fixture now mounts:

1. `GET /api/v1/workspaces?owner=me&name=dev&limit=2`;
2. `GET /api/v1/users/me`;
3. `GET /api/v1/workspaces/workspace-1`;
4. `GET /api/v1/builds/build-1/resources`.

The bounded row, current-user answer, and workspace detail consistently use nested owner/current-user identity `id: user-1` and `username: alice`; the list retains its legacy `owner_name: alice` projection as well. The test asserts that exact four-request sequence before checking the error text, so an early 404 or resolution failure cannot masquerade as the intended multiple-root-agent result. The final assertion still requires `multiple root agents` for bare `dev` with `main` and `worker` roots. No config-ssh or SSH production code was edited.

### 2. Support-bundle CLI identity expectations

File: `crates/libredev-cli/tests/operations.rs`.

`support_bundle_carries_identity_and_never_secrets` now imports `libredev_common::buildinfo::BuildInfo`, calls `BuildInfo::current()`, and derives the expected CLI bundle fields from that value:

- `cli.version` from `build.version`;
- `cli.commit` from `build.commit`;
- `cli.target_os` from `build.target_os`;
- `cli.target_arch` from `build.target_arch`.

This matches production `operations.rs`, which builds the CLI projection from `BuildInfo::current()`, in both stamped and unstamped compilations. The independent server fixture remains intentionally fixed at server version `0.1.0`; `server.buildinfo.version == "0.1.0"` is still asserted separately and is not confused with local CLI identity. Redaction, provenance, URL, archive, and timeout behavior were not rewritten.

In particular, `support_output_file_writes_a_bounded_zip_offline` retains its separate ZIP magic-byte and 8 MiB archive-bound assertions. The distinct per-request `MAX_RESPONSE_BYTES` / `REQUEST_TIMEOUT` assertions in `src/support_bundle.rs` were not edited and remain a separate validation concern.

### 3. Actual compile-time stamp injection

File: `crates/libredev-cli/tests/gate137_cli_buildinfo_identity.rs`.

The former helper checked only the `option_env!(...) == None` fallback branches. `assert_compile_time_identity` now independently derives the expected identity from the integration test's compile-time environment:

- `LIBREDEV_VERSION` present: requires `BuildInfo.version` and the rendered identity to use that exact stamped value;
- `LIBREDEV_VERSION` absent: retains the exact `CARGO_PKG_VERSION` development fallback;
- `GIT_COMMIT` present: requires `BuildInfo.commit == Some(stamp)` and the exact `libredev v<version> (<commit>)` identity;
- `GIT_COMMIT` absent: retains `None` and rejects an empty `()` suffix.

The existing dispatch assertions still compare real text/JSON output with `BuildInfo::current()`, preserving the self-consistency checks while now also pinning actual stamp injection rather than merely deriving every expectation from the same value.

### 4. Canonical platform documentation and synthetic-fixture classification

File: `reports/cli-buildinfo-identity.md` — corrected example plus dated gate-167 addendum.

The Apple Silicon development example now uses canonical `macos aarch64`, matching `BuildInfo::current()` through `std::env::consts::OS` and `std::env::consts::ARCH`. The report explicitly says platform output is host-dependent; `darwin arm64` is not presented as canonical BuildInfo output.

Both fixed inputs in `cli/src/lib.rs::verbose_identity_embeds_the_exact_version_line_and_platform` are classified in the report as **synthetic, NON-GOLDEN formatting fixtures**. They test formatting of supplied `VersionJson` values, not canonical platform discovery. The development fixture's `darwin`/`arm64` values therefore must not be used as documentation or golden identity evidence.

## Remaining gate-136 synthetic-fixture handoff

`crates/libredev-cli/src/lib.rs` was **not edited**: gate 136 owns the current dispatch work, and gate 167 forbids that file.

Exact later handoff: in the gate-136-owned lane, insert this comment immediately before the current `let stamped = VersionJson {` statement in `verbose_identity_embeds_the_exact_version_line_and_platform`:

```rust
// Synthetic NON-GOLDEN formatting fixtures only; not canonical BuildInfo::current() identity or platform evidence.
let stamped = VersionJson {
```

This is a comment-only handoff covering both the stamped fixture and the following development fixture. The synthetic values, including `darwin`/`arm64`, can remain formatting inputs; they must retain the NON-GOLDEN classification and must not replace the canonical `macos`/`aarch64` Apple Silicon example in `reports/cli-buildinfo-identity.md`.

## Tests written or corrected — NOT RUN

- `configssh::tests::existing_ssh_root_ambiguity_is_preserved`: bounded self-list, one consistent identity answer, exact request order, and the original multiple-root ambiguity assertion.
- `operations::support_bundle_carries_identity_and_never_secrets`: BuildInfo-derived local version/commit/platform with independent server fixture and redaction assertions.
- `gate137_cli_buildinfo_identity::verbose_and_version_share_one_buildinfo_identity_and_platform`: explicit stamped and unstamped compile-time identity branches plus existing text/JSON dispatch consistency.
- Existing archive byte-bound and support-bundle request byte/timeout tests were preserved, not run, and not rewritten.

## Required later validation

1. In an authorized validation lane, run the three focused tests above with `LIBREDEV_VERSION` and `GIT_COMMIT` absent. Confirm the config-ssh test reaches agent selection, the support bundle uses the crate-version/no-commit fallback, and gate 137 renders no empty commit marker.
2. Recompile and rerun the same focused tests in a distinct stamped build with compile-time `LIBREDEV_VERSION=1.2.3` and `GIT_COMMIT=abc123`. Setting these only in the test runtime `Env` is insufficient. Confirm exact `libredev v1.2.3 (abc123)` text/JSON identity and BuildInfo-derived support-bundle fields. Use separate target state or otherwise ensure both stamped and unstamped crates are actually recompiled.
3. Run the complete `operations` and `gate137_cli_buildinfo_identity` integration suites, the config-ssh unit tests, and the separate support-bundle bounded byte/timeout tests. Then run the full `cargo test -p libredev-cli` suite to catch request-sequence or request-count fixtures outside this gate's ownership.
4. Run the separately authorized `cargo check -p libredev-cli --all-targets`, Clippy, and formatting check. Apply any formatter only in an authorized formatting lane.
5. Smoke stamped and unstamped binaries without live systems: `libredev version`, `libredev version -o json`, `libredev --verbose version`, and offline `libredev support`. Compare canonical host `std::env::consts` platform values, exact stamp/fallback identity, redaction, and archive/timeout behavior. Do not use a live deployment.

## Preserved ownership

No edit was made to `cli/src/lib.rs`, `cli/src/resolution.rs`, client `workspace_resolution.rs`, production `operations.rs`, other fixtures, generated files, Cargo manifests/lockfiles, the ledger, `FEATURES_IMPLEMENTED.md`, or `continue.md`. No commit, push, or deploy was created.

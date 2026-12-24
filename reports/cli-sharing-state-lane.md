# CLI sharing and raw-state recovery lane

## Scope and behavior

- Added Coder-compatible top-level `sharing status|add|remove` and `state pull|push` groups, with `share`/`list`/`grant`/`revoke` aliases.
- Preserved the existing `ws share` and `ws state` forms. `ws state` accepts both `ws state <workspace> pull|push ...` and `ws state pull|push <workspace> ...`.
- Sharing resolves users through the workspace organization's members endpoint and groups through its groups endpoint, then uses the existing `GET`/`PUT`/`DELETE /workspaces/{id}/permissions` API. Add defaults to `read,connect`; explicit actions and Coder-style `:use`, `:admin`, and `:deleted` suffixes are supported. Status and mutation responses render the server's grants.
- State pull decodes `state_base64` and writes exact bytes to stdout or a mode-0600 file. State push reads a file or stdin, standard-base64 encodes the bytes, and either:
  - uses guarded `PUT /builds/{id}/state` with exact workspace-name confirmation and a non-empty, length-capped audit reason under `--no-build`; or
  - uses the existing create-build `state` field under the default build-triggering path.
- Server authorization and validation errors propagate; no server authorization code or generated files were changed. `client.rs` was not edited.

## Files

- New: `crates/libredev-cli/src/sharing.rs`, `state.rs`, `workspace_recovery.rs`.
- Command definitions/dispatch: `crates/libredev-cli/src/cli.rs`, `src/lib.rs`.
- Dependency: `crates/libredev-cli/Cargo.toml` adds the workspace `base64` dependency.
- Tests: new `crates/libredev-cli/tests/sharing_state.rs`; recovery-specific expectations in `tests/honesty.rs` and `tests/cli.rs` were updated.

## Shared-file coordination

`cli.rs`, `lib.rs`, `Cargo.toml`, `tests/cli.rs`, and `tests/honesty.rs` already contain concurrent work. This lane used targeted edits and did not rewrite those files or touch the shared HTTP client. The new recovery helper is limited to workspace/build lookups shared by these two commands.

## Validation

- Follow-up fixture fix: `mount_workspace` now takes `expected: u64`. The test uses `wiremock 0.6.5` (not mockall); its `Mock::expect<T: Into<Times>>` supports `Times: From<u64>`, but not `From<usize>`. This corrects the typed fixture argument without changing any expected request counts or assertions.
- `cargo test -p libredev-cli --test sharing_state` — PASS (8 tests).
- `cargo check -p libredev-cli --all-targets` — PASS (warnings only; no errors).
- `cargo test -p libredev-cli --test honesty --test cli` — PASS (15 honesty tests and 78 CLI tests).
- Actual `cli.rs` command tree parsed all new and legacy forms in an isolated clap harness; clap `debug_assert` passed.
- Recovery modules passed isolated `cargo check` and Clippy with warnings denied (dead-code warnings from the harness excluded).
- `git diff --check` passed.

# Workspace lifecycle CLI lane

## Scope

Changed only the workspace lifecycle portions of `crates/libredev-cli/src/lib.rs` and `cli.rs`, their directly related CLI wire tests, and this report. No server, client endpoint/type, generated, OpenAPI, migration, or config SSH files were edited.

## Command behavior

- Default `ws create`, `ws start`, and `ws stop` now enqueue exactly as before, then use `wait_for_build` and drain/render the build's terminal log pages through the existing log follower.
- Default `ws restart` and `ws update` wait for and drain a required stop phase before enqueueing start, then wait for and drain the start phase too.
- Failed and canceled terminal jobs return exit code 1 with the job status/error on stderr; final logs are still rendered.
- `--no-wait` is available on all five lifecycle commands. Create/start/stop return after enqueueing. Restart/update retain the mandatory stop wait for API ordering and return after enqueueing start without waiting for that start build. Enqueue response rendering and request bodies are unchanged.
- Orphan delete remains enqueue-only.

## Config-ssh integration handoff

- `config-ssh` dispatch now calls `fetch_deployment_ssh`, `merge_block_options`, and `try_render_block` before writing. A deployment URL is required for the metadata fetch; local-only invocation retains the golden defaults.
- Explicit hostname flags and replayed hostname values win over server values. The strict allowlist is applied by the shared merge helper, and dropped keys are reported as warnings on stderr.
- Deployment `ForwardAgent=yes` requires explicit consent through `--yes` or an explicit user/previous-run `ForwardAgent=yes`; an explicit user choice still wins.
- Fetch/transport failures fall back to local configuration with a warning. Malformed, unsafe, or HTTP 400/422 metadata remains a hard error rather than being silently ignored.

## Tests added or updated

- `crates/libredev-cli/tests/workspace_lifecycle.rs`: CLI flag parsing; default create/start/stop success; provisioner failure; cancellation; restart second-phase failure; update failure; and explicit no-wait wire behavior, including required-stop ordering.
- `crates/libredev-cli/tests/config_ssh_dispatch.rs`: local defaults, server hostname/options and explicit hostname flags, invalid server option refusal without writes, ForwardAgent consent, and fetch-failure fallback.
- `crates/libredev-cli/tests/cli.rs`: existing restart/update fixtures now mount terminal status and final log responses.
- `crates/libredev-cli/tests/workspace_contract.rs`: the active-version update fixture now covers the new terminal wait/log reads.

## Validation

- Passed: `cargo test -p libredev-cli --test workspace_lifecycle` — 10 passed.
- Passed: `cargo test -p libredev-cli --test config_ssh_dispatch` — 5 passed.
- Passed: `cargo test -p libredev-cli --lib configssh` — 12 passed.
- Passed: `cargo test -p libredev-cli --test cli config_ssh` — 4 passed.
- Passed: `cargo test -p libredev-cli --test api_contract config_ssh` — 1 passed.
- Passed: `cargo check -p libredev-cli` (existing warnings only).
- Passed targeted `rustfmt --edition 2024 --config skip_children=true --check` and `git diff --check` on the scoped files.

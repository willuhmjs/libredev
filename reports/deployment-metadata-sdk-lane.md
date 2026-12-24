# Deployment metadata and SDK lane

## Implemented contracts

- `GET /tokens/config` is now called by `libredev-client::Client::token_config` (and the compatibility `token_policy` alias). `TokenConfig` contains both `default_token_lifetime_ms` and `max_token_lifetime_ms`. `set_token_policy` remains an explicit client-side `Unsupported` error for `PUT /tokens/config`; no write route was added.
- Added shared deployment DTOs in `libredev-types/src/deployment.rs` and Rust client methods in `libredev-client/src/deployment.rs` for `GET /deployment/stats` and `GET /deployment/ssh`.
- Added the corresponding TypeScript interfaces and `getDeploymentStats` / `getDeploymentSshConfig` (plus `getDeploymentSSHConfig` alias) in `site/src/lib/api/meta.ts`.
- The server mounts the two metadata routes through the existing `meta::routes()` merge. Statistics require the `deployment:read` token scope and `deployment/read` RBAC; SSH discovery requires only an authenticated `read` credential.

## Statistics behavior

The projection is on demand, with a 15-minute telemetry window and `next_update_at == collected_at` because there is no background cache. It derives status counts from each live, non-prebuild workspace's latest build. Connection-log events provide transport counts and traffic sums; positive agent-reported latency samples provide percentiles; the latest recent report per agent provides app-session gauges.

Missing samples remain null rather than becoming zero. Partial traffic and malformed app-session data set `degraded` and stable warnings (`TRAFFIC_PARTIAL`, `APP_SESSION_DATA_INVALID`). Agent lifetime byte counters are deliberately not summed as interval traffic. App labels are restricted to safe host:port facts; family and icon are null because they are not established by those labels. No workspace/user names, connection free text, credentials, or raw connection rows are returned. No database attached answers `UNAVAILABLE` (503).

## SSH behavior and handoffs

`validated_ssh_config` validates hostname prefixes/suffixes and option syntax/dangerous directives. The shared strict allowlist filters deployment options; case-variant duplicates are dropped. `configssh.rs` can fetch and validate `/deployment/ssh`, merge deployment settings into `BlockOptions`, and requires explicit consent before deployment `ForwardAgent=yes` is written. An explicit user/previous-run ForwardAgent choice wins. Empty prefix/suffix values do not produce `Host *` stanzas, and deployment options are applied to suffix stanzas too.

The current server route emits the safe defaults `libredev-` and `libredev.internal` with an empty option map. The deployment configuration crate does not yet have workspace SSH suffix/option fields in this lane's permitted scope. The configuration/surface owner must pass validated deployment-owned values through `validated_ssh_config` (and must treat option values as non-secret public connection settings) to make those values server-driven beyond the defaults.

The CLI lifecycle owner has completed the `config-ssh` dispatch handoff: `lib.rs` now calls `fetch_deployment_ssh`, `merge_block_options`, and `try_render_block` before writing, passes explicit hostname/replay state and ForwardAgent consent, and reports dropped-key warnings. Local-only and fetch-failure fallback behavior is covered by `crates/libredev-cli/tests/config_ssh_dispatch.rs`; no `configssh.rs` or server metadata change was needed for this integration.

## Config-ssh error resolution

The earlier lifecycle failures were `E0277` errors at the hostname validation calls in `merge_block_options` and `validate_block_options`: `?` could not convert `String` into `anyhow::Error` because `String` does not implement `StdError`. The calls now use `.map_err(|error| anyhow!(error))?`. The current file also passes `rustfmt --edition 2024 --config skip_children=true --check` and `git diff --check`.

## Formatting follow-up

Formatted only `site/src/lib/api/meta.test.ts` with Prettier; `site/src/lib/api/meta.ts` was already compliant and was not rewritten. Focused metadata Vitest passed (3 tests), Prettier passed for both metadata API files, and Rust fmt checks passed for the owned deployment/config files. No test assertions or deployment behavior were changed.

## Path-include shim repair

`tests/backfill_api.rs` path-includes `src/backfill/mod.rs`, so its crate root is the integration-test crate rather than `libredev_server`. The deployment module's `crate::builds::store` import was therefore unavailable (the store is crate-private), and `crate::workspaces` was missing from the shim. The module now decodes `JobStatus` and `Transition` through their existing serde wire enums with the same `Unknown` fallback, avoiding any production status-mapper change. The shim imports the public `libredev_server::workspaces` module. No `builds` visibility change, coder_agents store/migration edit, generated-file edit, or OpenAPI edit was made.

## Status derivation correction

Root cause: the unit fixture used `(transition=start, job_status=running)` but asserted `running == 1`. The shared `workspaces::convert_workspace_status` derivation (unchanged from HEAD) maps that pair to `Starting`; only `(start, succeeded)` maps to `Running`. Coder's deployment rollup has the same semantics: an unfinished start is building/starting, while a completed successful start is running. The stale assertion was corrected to `starting == 1` and `running == 0`; no production mapping or custom-role file was changed. The Postgres fixture already covers a running start and a succeeded start.

## Validation and remaining blockers

Passed:

- `cargo test -p libredev-types`
- `cargo test -p libredev-client --test deployment_contracts --test route_contracts` (2 deployment and 30 route contract tests)
- `cargo test -p libredev-server --lib backfill::insights::deployment` (3 tests)
- `cargo check -p libredev-server --all-targets`
- `cargo test -p libredev-server --test backfill_api --no-run`
- `pnpm --dir site exec vitest run src/lib/api/meta.test.ts` (3 tests)
- `cargo check -p libredev-cli`
- `cargo test -p libredev-cli --lib configssh` (12 tests)
- `cargo test -p libredev-cli --test workspace_lifecycle` (10 tests; lifecycle owner can rerun this suite)
- `cargo test -p libredev-cli --test cli config_ssh` (4 golden/API compatibility tests)
- `cargo test -p libredev-cli --test api_contract config_ssh` (1 test)
- `cargo test -p libredev-cli --test config_ssh_dispatch` (5 dispatch integration tests; completed by the lifecycle owner)
- `cargo test -p libredev-server --test meta_routes` (8 tests)
- `cargo test -p libredev-server --test deployment_stats_pg` (real Postgres empty/degraded/redaction contract)
- `rustfmt --edition 2024 --config skip_children=true --check crates/libredev-cli/src/configssh.rs`
- `git diff --check` on the scoped files

The Postgres test initially exposed a fixture-only enum cast error (`workspace_transition` versus `text`); the test seed now casts `$4::workspace_transition`, and the test passes. No production SQL was changed for that fixture issue.

The aggregate `cargo test -p libredev-types -p libredev-client` command was also attempted, but the client's unrelated `tests/prebuild_authorization_contracts.rs:122` has a `DateTime<_>` parse type-inference error (`E0284`). The focused types and deployment/route client commands above pass; that unrelated test was not edited. The earlier custom-role moved-value error and other concurrent server errors were resolved by their owners and are not part of this lane's changes.

## Surface-owner handoff

The CLI dispatch handoff is complete. Register the exact new routes and DTOs in the OpenAPI/route inventory when the surface owner is ready: `GET /deployment/stats` -> `DeploymentStats`, `GET /deployment/ssh` -> `SshConfigResponse`; nested statistics types are `WorkspaceDeploymentStats`, `WorkspaceConnectionLatencyMs`, `SessionCountDeploymentStats`, and `SessionCountApp`. Do not regenerate or edit generated files in this lane. The new routes are intentionally not represented in the committed OpenAPI snapshot here.

# Gate 119 — loadtest CLI registration

Status: **write-only implementation; not compiled, executed, generated, committed, pushed, deployed, or published**. Compilation and tests remain required.

## Scope and inspected contract

The documented workflow is `libredev loadtest stream_fanout` (also shown by
`e2e/load/stream_fanout.toml`). The loadtest crate already provides the intended
seam:

- `crates/libredev-loadtest/Cargo.toml` defines `cli = ["dep:clap"]`.
- `crates/libredev-loadtest/src/cli.rs` defines `LoadtestArgs`, the scenario
  names, `ScenarioId` parsing through `ConfigError`, and `run_cli`.
- `crates/libredev-loadtest/src/lib.rs` exports that module only with the `cli`
  feature.
- `crates/libredev-loadtest/src/driver.rs` still has the live REST driver's
  default `as_agent_control() -> None`; only the fake driver supplies
  `AgentControl` today.

The Coder scale-test command and output code was inspected only as behavioral
reference. This implementation is independent and does not copy Enterprise
code or alter any license/copyright notice. `LICENSE.enterprise` remains
untouched.

## Exact changes

### Dependency and lock resolution

- Added one normal dependency to `crates/libredev-cli/Cargo.toml`:
  `libredev-loadtest = { path = "../libredev-loadtest", features = ["cli"] }`.
  Enabling the existing feature through normal Cargo feature unification avoids
  a second dependency declaration or a duplicate CLI feature.
- Added the existing `libredev-loadtest` workspace package to the
  `libredev-cli` dependency list in `Cargo.lock`. No package versions, registry
  resolutions, or other lock entries were changed by this lane; the edit was
  made without running Cargo or a generator.

### Command tree

- Added one visible top-level variant in `crates/libredev-cli/src/cli.rs`:
  `Loadtest(Box<libredev_loadtest::cli::LoadtestArgs>)`.
- Clap derives the canonical `loadtest` spelling. The existing argument type
  retains all scenario names in snake_case, including `stream_fanout`, and all
  existing flags (`--config`, `--url`, `--token`, `--metrics-url`,
  `--template-id`, `--output`, and `--digest`).
- The help text explicitly calls the command experimental and unstable. It does
  not describe the API as stable or claim live measurements.

### Dispatch and exit/output behavior

- Added one `Command::Loadtest` arm in `crates/libredev-cli/src/lib.rs`.
- The arm validates the scenario with the existing
  `libredev_loadtest::ScenarioId` parser before starting a run. An unknown
  scenario is reported as a usage error (exit 2), without network or workload
  activity.
- Valid invocations delegate the complete `LoadtestArgs` value to the existing
  `libredev_loadtest::cli::run_cli(*args)`. The arm does not reimplement scenario
  selection, configuration merging, report generation, text rendering, or JSON
  file rendering.
- `run_cli` result codes pass through unchanged: 0 PASS, 1 FAIL, and 2 BLOCKED.
  Clap usage errors remain exit 2. Configuration, missing-input, and output I/O
  errors propagate through the root handled-error path as exit 1.
- The existing renderer remains authoritative: text summaries/check rows and
  optional versioned JSON output are produced by `run_cli`; this lane adds no
  second renderer or OpenAPI/schema surface.

No new `libredev-cli` module declaration was needed because the args and runner
come from the external `libredev-loadtest` crate. No logging/config, driver/run,
server, authorization, boot, migration, generated, OpenAPI, SDK, or Svelte file
was edited. Gate 120 retains `driver.rs` and `run.rs`; gate 121 retains its
logging/config work and later shared `cli/lib.rs` changes.

## Focused tests written (NOT run)

`crates/libredev-cli/tests/gate119_loadtest_cli_registration.rs` covers:

- exactly-once dependency, `cli` feature, lock dependency, clap variant, and
  dispatch registration;
- clap tree validity, experimental/unstable help, every scenario name including
  `stream_fanout`, and all loadtest argument fields;
- `ScenarioId` snake-case parsing and rejection of the wrong spelling;
- dispatch delegation, pass-through result-code contract, and the existing
  text/JSON renderer contract;
- help success (0), missing/unknown scenario and unknown-flag usage errors (2),
  and operational configuration I/O failure (1);
- a blocked `stream_fanout` health-check run that writes and validates versioned
  JSON, returns 2, and makes only the health request (no workload resources);
- preservation of gate-85/94/112/115 commands, aliases, global flags, and hidden
  `ssh`, root `migrate`, and server `healthcheck`/`migrate` verbs.

The blocked case is deliberately not a live measurement. It verifies honest
non-green reporting while gate 120's real `AgentControl` is absent.

## Files changed by this gate

- `crates/libredev-cli/Cargo.toml`
- `crates/libredev-cli/src/cli.rs`
- `crates/libredev-cli/src/lib.rs`
- `crates/libredev-cli/tests/gate119_loadtest_cli_registration.rs`
- `Cargo.lock`
- `reports/loadtest-cli-registration.md`

Pre-existing edits in the shared owned files were preserved. No other files
were edited by this lane.

## Validation and joint handoff

No cargo/rustc build, test, clippy, formatter, generator, migration, OpenAPI/SDK
regeneration, commit, push, deployment, publication, or live-system access
occurred. A whitespace-only `git diff --check` on the owned paths reported no
errors; it is not a substitute for compilation or tests.

Required later validation:

1. `cargo check -p libredev-cli --all-targets`
2. `cargo test -p libredev-cli`
3. `cargo clippy -p libredev-cli --all-targets`
4. `cargo fmt --all -- --check`
5. After gate 120 lands, run `libredev loadtest --help` and authorized local
   scenario smokes, including `libredev loadtest stream_fanout` with the E2E
   configuration. Do not treat registration alone as evidence that live
   scenarios are operational.

**Joint 119/120 rule:** this gate makes the documented command reachable, but
registration alone does not make live scenarios operational or establish real
measurements. Gate 120 must land the real REST `AgentControl`; until then,
agent-dependent checks must remain honestly `BLOCKED`/non-green. Gate 121 can
continue only after this lane releases the shared `cli/lib.rs` changes.

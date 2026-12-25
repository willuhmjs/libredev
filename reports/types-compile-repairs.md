# Type-crate compile repairs

## Scope

Test-only repairs in `crates/libredev-types`; no production logic, generated files,
OpenAPI/SDK surface, manifests, migrations, CLI/client registration, or other active-lane
files were changed. The shared worktree already contained gate 102's modifications to
`crates/libredev-types/src/deployment.rs`; they were preserved.

## Confirmed fixes

- `crates/libredev-types/src/dotfiles.rs:250`: changed the invalid function-style call
  `json("reconciling")` to the imported macro invocation `json!("reconciling")`, fixing
  E0423 without changing the test's expected unknown-status fallback.
- `crates/libredev-types/src/agents.rs:466`: changed the owning `expect` to
  `agent.resource_stats.as_ref().expect("projection present")`, fixing the E0382 partial
  move before `serde_json::to_value(&agent)`. The projected no-data block remains visible
  and the unprojected `None` block remains omitted.

## Reported deployment E0382: handoff / no edit

The latest `crates/libredev-types/src/deployment.rs:560-579` was re-read before any
edit. Its malformed-value matrix and fail-closed assertions are unchanged. The initial
offline check did not emit a deployment diagnostic, and after the two confirmed fixes the
normal all-target check passed. A fresh, isolated-target check also passed:

```text
CARGO_TARGET_DIR=/tmp/opencode/libredev-types-check-target cargo check --offline -p libredev-types --all-targets
Finished `dev` profile [unoptimized + debuginfo] target(s) in 8.86s
```

Thus no full E0382 diagnostic for the current deployment code was reproducible, and no
compiler-supported third edit was made. If another revision still reports E0382 at
`deployment.rs:578`, hand the exact compiler output to the gate 102 owner rather than
guessing at a move site or changing production logic.

## Commands and results

| Command | Result |
| --- | --- |
| `cargo check --offline -p libredev-types --all-targets` (before fixes) | **FAIL** (exit 101): E0423 at `dotfiles.rs:250`; E0382 at `agents.rs:466-468`. No deployment E0382 was emitted by this run. |
| `cargo check --offline -p libredev-types --all-targets` (after the two fixes) | **PASS** (exit 0). |
| `cargo test --offline -p libredev-types` | **PASS** (exit 0): 222 tests passed across unit and integration targets; 0 failed. Doc-tests: 0. No warnings. |
| `cargo check --offline -p libredev-types --no-default-features` | **PASS** (exit 0), no warnings. |
| `cargo check --offline -p libredev-types --no-default-features --all-targets` | **PASS** (exit 0), no warnings. |
| `cargo test --offline -p libredev-types --no-default-features --test deployment_options` | **PASS** (exit 0): 4 passed; 0 failed, preserving gate 102 coverage. |
| `CARGO_TARGET_DIR=/tmp/opencode/libredev-types-check-target cargo check --offline -p libredev-types --all-targets` | **PASS** (exit 0) from a fresh isolated target directory; no deployment E0382. |

An additional `cargo test --offline -p libredev-types --no-run` also passed and built all
test executables. No remaining errors or warnings were observed in the required commands.
Gate-106 schema-resolution and gate-108 client-triage issues were not edited or included in
this type-crate validation scope.

## Files changed by this task

- `crates/libredev-types/src/dotfiles.rs`
- `crates/libredev-types/src/agents.rs`
- `reports/types-compile-repairs.md` (new)

`crates/libredev-types/src/deployment.rs` was not edited by this task; its pre-existing gate
102 changes remain intact.

No commit, push, deploy, network access, or OpenAPI/SDK regeneration was performed.

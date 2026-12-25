# Profiling doc warning fix

## Change

Moved the outer `/// Collected runtime profiles...` documentation into the accepted attribute position inside `wire_enum! { ... }`, immediately before `ProfileKind`. The existing `/// Allow-listed profile kinds.` documentation and all contract text were preserved. The module-level `//!` documentation at lines 1-10, the macro invocation's `ProfileKind { Cpu, Wall, Heap, Alloc }` values/variants, allowlist, and runtime code were not changed.

## Validation

- `cargo check --offline -p libredev-types --all-targets` — **FAIL** (exit code 101).
  - The output contains no `unused doc comment` warning and no diagnostic for `profiling.rs`; the targeted warning is resolved.
  - Cargo reported `error: could not compile libredev-types (lib) due to 260 previous errors` and `error: could not compile libredev-types (lib test) due to 263 previous errors`.
  - Remaining diagnostics are outside the owned file:
    - `E0277`: missing `utoipa::ToSchema` / `PartialSchema` implementations for `uuid::Uuid` and `chrono::DateTime<Utc>` in `account.rs`, `connectionlog.rs`, `firewall.rs`, `insights.rs`, `notifications.rs`, `rotation.rs`, and `template_principals.rs`.
    - `E0423` at `crates/libredev-types/src/dotfiles.rs:250:36`: `json` is used without `!`.
    - `E0382` at `crates/libredev-types/src/agents.rs:468:46`: borrow after partial move of `agent.resource_stats`.
    - `E0382` at `crates/libredev-types/src/deployment.rs:578:19`: borrow after move of `malformed`.
  - The only warning line in the captured output was Cargo's `warning: build failed, waiting for other jobs to finish...`.
- `cargo test --offline -p libredev-types` — **NOT RUN**, because the required check did not succeed.

## Files changed

- `crates/libredev-types/src/profiling.rs`
- `reports/profiling-doc-warning-fix.md`

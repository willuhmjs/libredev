# Deployment boolean option compile fix

## Task

Fix the compiler error behind `cargo check --offline -p libredev-client --all-targets`:
`crates/libredev-types/src/deployment.rs:244` E0271 — `Option::is_some_and` expects a
`bool`-returning predicate but `serde_json::Value::as_bool` returns `Option<bool>`.

Required semantics (per the doc comment at :239-260): return `true` **only** for an
actual JSON boolean `true`. Absent, `false`, `null`, string, number, array, object or
other malformed values must return `false` (fail closed) so a malformed projection can
never accidentally enable a policy.

## Fix

`crates/libredev-types/src/deployment.rs` — `DeploymentConfig::boolean_option`:

```rust
// before (E0271):
self.config.get(name).is_some_and(serde_json::Value::as_bool)

// after — same tolerant-decode pattern as
// crates/libredev-client/src/template_policies.rs:97 (.and_then(Value::as_bool)):
self.config
    .get(name)
    .and_then(serde_json::Value::as_bool)
    .unwrap_or(false)
```

`Value::as_bool` maps only JSON `true`/`false` to `Some`; null, strings, numbers and
containers yield `None`, so `unwrap_or(false)` folds absence **and** every malformed
shape to `false`. No `unwrap_or(true)` semantics change. Doc comment extended to state
the fail-closed behavior. Both public readers (`browser_only`,
`disable_owner_role_workspace_execution`) route through this helper unchanged.

## Tests

- Inline `mod tests` in `deployment.rs`:
  - `boolean_option_only_true_enables_and_every_other_value_fails_closed` — helper-level
    coverage of true / false / null / string / number / array / object / absent.
  - `public_boolean_readers_follow_the_option_values` — both public readers with true
    and the malformed set.
- NEW `crates/libredev-types/tests/deployment_options.rs` (4 tests, integration-level
  through the public API only): `json_true_is_the_only_value_that_enables_a_policy`,
  `absent_option_reads_false`, `non_true_values_fail_closed` (false, null, `"true"`,
  `"false"`, `""`, 1, 0, -1, 1.5, `[]`, `[true]`, `{}`, `{"value":true}`),
  `both_public_readers_report_together_when_both_true`. Each case also asserts the
  sibling reader stays false (no cross-bleeding).

## Commands and results

| Command | Result |
| --- | --- |
| `cargo check --offline -p libredev-types --all-targets` | FAIL (exit 101) — 262 errors, **none in owned files**; all pre-existing other-lane breakage (see below). Before the fix the same run also had `deployment.rs` E0271/E0382. |
| `cargo test --offline -p libredev-types` | FAIL (exit 101) — same pre-existing lib-test compile errors block the target; tests cannot run at default features. |
| `cargo check --offline -p libredev-types --no-default-features` | **PASS** (exit 0, no warnings) — lib (incl. the fixed helper) compiles. |
| `cargo check --offline -p libredev-types --no-default-features --all-targets` | FAIL (exit 101) — only 2 pre-existing errors remain, both outside ownership: `src/agents.rs:468` E0382, `src/dotfiles.rs:250` E0423 (committed at HEAD; those files untouched). Zero deployment-related errors. |
| `cargo test --offline -p libredev-types --no-default-features --test deployment_options` | **PASS** — 4 passed; 0 failed. |
| `cargo check --offline -p libredev-client --all-targets` (original trigger) | `E0271`/`deployment.rs` occurrences: **0** (was 1+) — types compiles under the client's feature set. The client crate itself still fails with 53 pre-existing other-lane errors. |

Inline unit tests compile (they are in the lib-test target that the two broken foreign
unit tests block) — they were verified to compile cleanly; their execution is blocked
only by `agents.rs`/`dotfiles.rs`. The integration file provides equivalent executable
coverage.

## Pre-existing errors outside ownership (not edited, reported only)

At default features (`utoipa`), `libredev-types` lib fails with 260 errors, all
`uuid::Uuid`/`chrono::DateTime<Utc>` failing `ToSchema`/`PartialSchema` bounds inside
`utoipa-6.0.0` (insights.rs, notifications.rs, rotation.rs, etc.; `insights.rs` is
byte-identical to HEAD, so this predates the task). Likely a utoipa 6.0 feature/uuid
mismatch in the workspace dependency setup plus the modified `Cargo.lock` in this
shared tree. The blocked `libredev-types` lib-test target additionally hits committed
test-code errors: `src/agents.rs:468` (E0382 partially moved `agent`),
`src/dotfiles.rs:250` (E0423 `json` used as a function). `libredev-client` itself has
53 further errors (E0277/E0282/E0283/E0432/E0521/E0728) from other active lanes.

## Files changed

- `crates/libredev-types/src/deployment.rs` — fixed `boolean_option`, extended its doc
  comment, added 2 inline tests.
- `crates/libredev-types/tests/deployment_options.rs` — NEW, 4 integration tests.
- `reports/deployment-boolean-option-compile-fix.md` — this report.

No commits, pushes, network access, or OpenAPI/SDK regeneration.

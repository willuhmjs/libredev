# Connection-policy parse repair

## Scope and concurrent-work review

- Re-read `crates/libredev-server/src/connection_policy.rs` and inspected its
  untracked-file diff (`git diff --no-index -- /dev/null ...`) before editing.
  The ordinary `git diff` was empty because the file is untracked.
- The file was stable across the pre-edit reads; no concurrent-edit conflict
  was observed. It remains untracked and owned by the other connection-policy
  lane. No gate-100, gate-99, gate-86, generated, authorization-core, or other
  active-lane source file was edited.
- This was a syntax-only repair. The gate-86 browser-only and owner-role
  policy implementation was not reverted or redesigned.

## Exact parse defects and repairs

Two refusal expressions each had one missing closing parenthesis:

1. The deployment refusal formerly ended its final
   `.with_validation("browser_only", "deployment setting")` call with only
   two closing parentheses after the string. Those closed `with_validation`
   and `ApiError::from`, leaving the outer `Err(` unclosed.
2. The template refusal had the same defect at
   `.with_validation("browser_only", "template setting")`.

Added exactly one `)` to each expression, at current lines 92 and 99. Both
now end in `)));`, closing `with_validation`, `ApiError::from`, and `Err`.
No error wording, validation key, policy condition, or control flow was
changed.

## Static preservation review

- `refuse_non_browser` still returns early for `auth.is_browser_session()`, so
  cookie-transport browser traffic passes through before either refusal.
- The deployment check and the agent/template check remain in their original
  order, preserving the deployment-OR-template posture.
- The deployment and template reference details and the `browser_only`
  validation keys remain intact.
- The owner-role Connect filtering remains in `terminal.rs` and
  `terminal_auth/authorizer.rs`; the owner-row floor condition and the
  authorization resolver/engine deny-overrides branches were not edited.
- Final source and delimiter/structure review was performed manually/static
  only. This is not a claim of rustfmt parsing, type checking, or test
  success.

## Source-contract test added (not executed)

Added `crates/libredev-server/tests/connection_policy_parse_contract.rs`.
It contains a static delimiter scanner for the policy module and source
markers covering:

- browser cookie pass-through, deployment/template checks, reference details,
  and both `browser_only` validation expressions;
- owner-role Connect filtering, owner-row floors, and the existing
  deny-overrides engine markers.

The test was written but not compiled or run. It is not a substitute for the
required compiler and integration-suite validation.

## Validation after the gate-101 authorization update

The latest `connection_policy.rs` revision was re-read before this validation
pass and already contained the two parenthesis repairs above. No additional
source edit was needed in this pass.

- `cargo check --offline -p libredev-server --lib` — **FAIL** (exit 101).
  The check did not reach the server library. `libredev-db` failed first with
  an unclosed delimiter at `crates/libredev-db/src/pool.rs:1564` (the `tests`
  module opened at line 826). `libredev-types` also failed with 260 E0277
  errors, principally missing `ToSchema`/`PartialSchema` implementations for
  `uuid::Uuid` and `chrono::DateTime<Utc>`. The saved compiler output contains
  no `connection_policy.rs` diagnostic.
- `rustfmt --edition 2024 --check crates/libredev-server/src/connection_policy.rs`
  — **FAIL** (exit 1) with formatting diffs only; rustfmt emitted no parse
  error. It proposed import and refusal-expression formatting changes. Those
  changes were not applied, preserving the minimal syntax-only repair.
- The focused `browser_only_connections_pg` and `owner_role_workspace_exec_pg`
  commands were **not run**, because the prerequisite offline library check
  failed. The new source-contract test was also not run.

No network access, commit, push, deploy, migration, or OpenAPI/SDK regeneration
was performed. `cargo fmt --all -- --check` and clippy were not run.

Required later validation after the out-of-scope dependency errors are resolved:

- `cargo check --offline -p libredev-server --lib`
- `cargo test --offline -p libredev-server --test browser_only_connections_pg`
- `cargo test --offline -p libredev-server --test owner_role_workspace_exec_pg`
- the new `connection_policy_parse_contract` test
- formatting and clippy checks

All work remains uncommitted on top of the previously pushed checkpoint
`8f01e5a`; no commit or push was made.

## Files changed

- `crates/libredev-server/src/connection_policy.rs`
- `crates/libredev-server/tests/connection_policy_parse_contract.rs`
- `reports/connection-policy-parse-repair.md`

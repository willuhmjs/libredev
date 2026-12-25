# Gate 123: pool test-contract repairs

## Scope and evidence inspected

This is a separate WRITE ONLY repair of the two `pool.rs` test-contract failures; it does not fold them into gate 109 or gate 122.

Inspected the current `crates/libredev-db/src/pool.rs`, its Git history, and the related reports, especially:

- `reports/idle-reaper-connection-close-fix.md`, which records the earlier historical pool run as 22 passed and 2 failed: the signer counter expected 1 but observed 0, and the factory/options `Debug` strings differed. Those are pre-existing results, not validation run by this gate.
- `reports/deployment-security-config-integration.md` and `reports/aws-rds-iam-postgresql-authentication.md`, which describe the intended fresh-options, base-immutability, and immediate credential-failure contracts.
- The read-only mock signer contract in `crates/libredev-db/tests/aws_iam.rs`: its `MockSigner` increments `calls` before returning either success or `SignerFailed`, and `signer_failure_is_honest_and_never_falls_back_to_password` expects one call.

At the start of this gate, `pool.rs` and the target report had no existing diff. Unrelated worktree changes in `crates/libredev-loadtest/src/driver.rs` and `reports/openapi-surface-integration.md` were present and left untouched. A concurrent `crates/libredev-db/src/idle_reaper.rs` modification appeared during this gate and was also left untouched.

## Pre-existing defects versus new changes

### 1. Failed signer invocation was not counted

**Pre-existing:** the `RecordingSigner` test double returned `SignerFailed` before its only `fetch_add`, while `aws_signer_failure_returns_immediately_without_retry_budget` expected one call. Thus the test double could not distinguish one failed signer invocation from no invocation.

**New gate 123 change:** moved the existing `fetch_add` to the start of the test double's async `sign` body, before the failure branch, and clarified its doc comment that `calls` counts every invocation, including failures. The test's expectation of exactly one call remains unchanged. Successful-call numbering and all production signer/retry logic are unchanged.

**Why this contract choice:** `connect_refreshing_with_retry` explicitly returns credential/signer errors immediately instead of consuming retry budget (`pool.rs` around lines 519-523). The focused test must therefore prove both that the signer was invoked and that it was not invoked again. Changing the assertion to 0 would weaken that proof and contradict the established `aws_iam.rs` mock-signer contract. The defect was in the pool test double's instrumentation, not in production code, so no production instrumentation change was made or justified.

### 2. Factory test compared different `Debug` shapes

**Pre-existing:** `base_debug` captured the derived wrapper debug string for `SqlxPgConnectionFactory`, but the final assertion compared it with the inner `PgConnectOptions` debug string. Those shapes cannot be equal even when the base options are unchanged.

**New gate 123 change:** the initial snapshot and post-attempt immutability assertion now format `factory.base` directly. The final password-options assertion still formats `password_options`, so both sides now represent the same inner `PgConnectOptions` shape. No factory production code changed.

**Contract preserved:** the test still checks that the base is credential-free, that an AWS-token attempt does not mutate the base, and that password credentials produce options identical to that base. Correcting the compared value does not remove or relax any of those assertions.

## Focused tests repaired but NOT run

No additional test case was necessary. These existing focused tests were repaired in place and have **not** been compiled or executed in this gate:

- `pool::tests::aws_signer_failure_returns_immediately_without_retry_budget` — now has an invocation counter that includes the failed call; still asserts one signer call, zero socket attempts, immediate `SignerFailed`, and no token material in the error.
- `pool::tests::factory_hands_each_attempt_its_own_options_without_touching_the_base` — now compares inner base/options `Debug` values while retaining the isolation assertions.

Because `RecordingSigner` is shared by several pool tests, the complete pool test module must also be run later, not only these two filters.

## Required later validation

No validation command was run under this gate's restrictions. A later authorized validation lane should run:

```text
cargo test -p libredev-db --lib pool::tests::aws_signer_failure_returns_immediately_without_retry_budget
cargo test -p libredev-db --lib pool::tests::factory_hands_each_attempt_its_own_options_without_touching_the_base
cargo test -p libredev-db --lib pool
cargo test -p libredev-db --test aws_iam
cargo test -p libredev-db
cargo check -p libredev-db
cargo clippy -p libredev-db --all-targets
cargo fmt --all -- --check
```

## Files changed by gate 123

- `crates/libredev-db/src/pool.rs` — test-double invocation instrumentation/comment and two inner-`Debug` test expressions only.
- `reports/pool-test-contract-repairs.md` — this report.

No production logic was changed. No idle-reaper, AWS-IAM, server, CLI, generated, Cargo, ledger, or feature-list files were edited. No cargo, rustc, pnpm, tests, builds, compilation, generators, formatters, migrations, network/live systems, commits, pushes, deploys, or OpenAPI/SDK regeneration were performed. There is no unresolved contract decision: failed signer invocations are intended to count, and the factory assertion is intended to compare inner options/base state.

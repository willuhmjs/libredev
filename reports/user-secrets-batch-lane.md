# User-secret batch import lane

Ownership: new `crates/libredev-server/src/secrets/batch.rs` and `crates/libredev-server/tests/user_secrets_batch.rs`. Existing list/get/patch/delete handlers, SDK endpoints, generated files, and UI are intentionally untouched.

## Mounted route

`POST /api/v1/users/{user}/secrets/batch` (relative route `/users/{user}/secrets/batch` in `secrets::batch::routes`, merged by `secrets::http::routes`). Request JSON is `{ "format": "env"|"json"|"yaml", "content": "..." }`; raw content is bounded to 1 MiB and the outer body to 8 MiB. At most 50 entries are accepted. The response is `201` with value-free vault metadata.

## Files changed

- `crates/libredev-server/src/secrets/batch.rs`: parsers, redaction, validation aggregation, transactional service, and route handler.
- `crates/libredev-server/tests/user_secrets_batch.rs`: parser tests plus real-Postgres route/service tests for import, rollback, conflicts, bounds, RBAC/tenant isolation, audit/outbox, and budgets.
- `crates/libredev-server/src/secrets/mod.rs`: batch module registration.
- `crates/libredev-server/src/secrets/http.rs`: only the batch route merge and `pub(crate)` visibility for the existing owner-access/wire helpers; no CRUD handler changes.
- `crates/libredev-server/src/secrets/store.rs`, `model.rs`, `error.rs`: vault env-byte budget integration (`vault_env_stored_bytes`, `VaultEnvBytes`).
- `crates/libredev-server/Cargo.toml` and `Cargo.lock`: `serde_yaml` parser dependency resolution (the lockfile also reflects concurrent workspace dependency updates).
- `reports/user-secrets-batch-lane.md`: this coordination report.

## Transaction and audit semantics

Every entry is validated and all field errors are aggregated before encryption or SQL. The service opens one PostgreSQL transaction, takes an organization/owner advisory lock, checks existing plus incoming count/total-stored/env-stored budgets, inserts through `secrets::store::insert_vault`, reads value-free metadata inside the transaction, and commits once. Any validation, unique conflict, budget failure, insert failure, metadata-read failure, or commit failure leaves no partial batch. The HTTP handler emits one audit event and, when configured, one export-outbox row per created secret only after the service commit; rollback paths emit neither.

## Verified tests

- `cargo test --locked -p libredev-server --test user_secrets_batch`: **10 passed** (5 parser tests and 5 real-Postgres tests).
- `cargo test --locked -p libredev-server --test user_secrets_api --test secrets`: **12 passed** (4 user-secret API tests and 8 secrets tests).
- `cargo check --locked -p libredev-server`: passed with pre-existing warnings.
- `cargo clippy --locked -p libredev-server --lib`: passed with pre-existing warnings; the new visitor style warning was corrected.
- `git diff --check`: passed.

## Follow-ups for active owners

- The new route is not yet present in generated `openapi.json` or the SDK surface. The active SDK/OpenAPI owner should align those generated artifacts and the route-inventory manifest; no generated or client/UI files were edited here. The inventory test currently also fails on an unrelated unclassified `agents/detail.rs` route.
- The full library-test target has unrelated concurrent `github_auth` test-code errors; the focused integration target above is the verified test path for this lane.

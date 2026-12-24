# Workspace dormant lane

## Owned surface

- `crates/libredev-server/src/workspaces/dormant.rs`: `PUT /workspaces/{id}/dormant`, update-scope/RBAC checks, prebuild/deletion/active-build guards, idempotent 304 responses, audit diff, and post-commit owner notification.
- `crates/libredev-server/src/workspaces/store.rs`: shared dormancy column transition and latest-delete guard.
- `crates/libredev-server/src/scheduler/runner.rs`: shared dormant snapshot/transition used by both the sweeper and the HTTP route; automatic dormancy is not reimplemented in the route.
- `crates/libredev-server/src/notify/*` and `crates/libredev-db/migrations/0037_workspace_dormant_notification.sql`: related `workspace-dormant` owner notification identity/rendering.
- `site/src/lib/api/workspaces.ts`, `site/src/lib/api/queries/workspaces.ts`, the workspace detail Svelte page, and workspace API/browser tests: mark/clear controls with confirmation and truthful status; clearing does not require a start.
- `crates/libredev-server/tests/workspace_dormant_pg.rs`, `workspaces_handlers.rs`, and `openapi_inventory.rs`: route/state/RBAC/notification/audit coverage. The generated OpenAPI snapshot is intentionally not regenerated; the new router is explicitly excluded in the inventory manifest.

## Coordination notes

The worktree already contained many unrelated uncommitted changes. Edits here are targeted and do not overwrite those changes. Shared scheduler/workspace/notification edits are limited to the dormant transition and its notification identity. Quiet-hours policy and generated OpenAPI files were not edited.

A `cargo check -p libredev-server` attempt was blocked by concurrent in-flight `NewBuild`/`CreateWorkspaceRequest` initializers missing `carry_secrets`/`secrets` fields in `builds/mod.rs`, `prebuilds/*`, `scheduler/runner.rs`, and `workspaces/mod.rs`. Later checks were likewise blocked by unrelated template parameter, agent identity, and firewall errors (the final pass stopped at `crates/libredev-server/src/firewall/mod.rs:25`). No dormant-specific diagnostics appeared in the compiler output; those unrelated files were left untouched for their owners.

Validation completed for the scoped UI: the workspace API Vitest file (16 tests) and the new Playwright dormancy spec (2 tests) pass. The shared SQL retains the scheduler's `dormant_at IS NULL` retry guard, so direct automatic retries remain idempotent as well as HTTP 304 retries.

## Migration reference and final validation

- Updated the report's migration reference to the steward-finalized `crates/libredev-db/migrations/0037_workspace_dormant_notification.sql`. No code, test, e2e, or report references to the previous 0101 filename remain; no dormancy transition, notification, or audit code was changed for the rename.
- Verified 38 SQL migrations numbered sequentially `0001` through `0038`; `0030_template_file_creator_dedup.sql` remains present and was not edited.
- `cargo test -p libredev-server --test workspace_dormant_pg -- --nocapture`: **2 passed, 0 failed** (`dormant_mark_clear_is_idempotent_and_audits_with_outbox`, `dormant_guards_cross_user_rbac_notification_and_delete`).
- `pnpm --dir e2e test tests/workspace-dormancy.spec.ts`: **2 passed, 0 failed**.
- `cargo check -p libredev-server`: **passed** with six unrelated warnings.

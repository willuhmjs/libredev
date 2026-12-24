# Workspace/build PAT resource-allowlist fix

## Root cause and implementation

The workspace resolver returned role grants and the custom workspace-owner floor without attaching the authenticated credential's resource scope. Consequently, workspace list/detail projections, `require_workspace_action`, and build lifecycle checks could evaluate an unrestricted actor even when a PAT had a `resource:<uuid>` allow-list.

Changes are limited to the owned workspace/build files and focused tests:

- `crates/libredev-server/src/workspaces/mod.rs`
  - `resolve_workspace_actor` now sets `resolved.actor.scope = auth.authorization_scope()` immediately after role resolution and before returning the actor. The custom User-level workspace-owner floor, explicit-deny precedence, deployment-owner grants, and all existing coarse `require_scope` checks remain unchanged.
  - The resolver is crate-visible so directly related build authorization can use the same scoped actor.
  - `authorize_template_version_pin` now evaluates through that scoped resolver instead of a separate unrestricted `Authz::check_user` call. This covers the explicit template-version path used by workspace/build creation without editing template handlers or lifecycle code.
- `crates/libredev-server/src/builds/mod.rs`
  - `require_build_state_grant` now uses the scoped workspace resolver and the authorization evaluator rather than a separate unrestricted `Authz::check_user` call. Build creation/start/stop and build reads already pass through `require_workspace_action`/`require_build_access`, so they inherit the root fix.
  - Removed the now-unused direct `Authz`/`Role` imports.
- `crates/libredev-server/tests/workspace_authz_pg.rs`
  - Added real PAT minting with canonical resource entries and a service-account fixture/helper to the existing PostgreSQL authorization fixture.
  - Added `pat_resource_allowlist_covers_workspace_and_build_authorization`: two workspaces with an organization role permitting both; verifies resource-A-only list filtering, workspace/build reads, scheduling and delete mutations, start/stop denial for resource B, valid resource-A access, unrestricted full-scope PAT behavior, and empty coarse-scope denial.
  - Added `service_account_resource_allowlist_cannot_bypass_workspace_or_build_gates`: verifies the same resource boundary for a machine token, valid resource-A access, unrestricted machine-token behavior, and empty machine-scope denial.

No shared authorization guard/resolve files, template/lifecycle or template store/handlers, generated files, OpenAPI surface/inventory, migrations, SDK client/types, or unrelated workspace modules were edited.

## Verification (2026-12-23)

Final focused runs:

- `cargo test -p libredev-server --test workspace_authz_pg` — **8 passed, 0 failed** (6 existing + 2 new regression tests).
- `cargo test -p libredev-server --test workspaces_handlers --test workspaces_pg --test build_resources_pg --test authn_regression --test service_accounts_pg --test templates_version_resources_pg --test provisioner_keys_api_pg` — **57 passed, 0 failed**:
  - `workspaces_handlers`: 8
  - `workspaces_pg`: 20
  - `build_resources_pg`: 5
  - `authn_regression`: 14
  - `service_accounts_pg`: 3
  - `templates_version_resources_pg`: 2
  - `provisioner_keys_api_pg`: 5
- `cargo test -p libredev-server --test job_control_pg --test build_timings_pg` — **7 passed, 0 failed** (`job_control_pg`: 4; `build_timings_pg`: 3).

**Total: 72 passed, 0 failed.**

`rustfmt --edition 2024 --check` on the three owned Rust files and `git diff --check` on those paths both passed. An intermediate combined test attempt encountered unrelated concurrent `default_ttl_ms` errors in template files; those files were not changed by this lane, and the final focused rerun passed after the concurrent edits settled. The test builds retain existing warnings only.

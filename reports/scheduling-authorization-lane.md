# Scheduling authorization lane

## Owned changes

- `crates/libredev-server/src/workspaces/scheduling.rs`
- `crates/libredev-server/src/authn/scope_contract.rs` (pre-provisioned note and enforced-literal sanity check)
- `crates/libredev-server/tests/workspace_authz_pg.rs` (scheduling/PAT regression cases only)
- this report

No template control/sharing, external-auth, connection/app/terminal, authn scope catalog/store, generated file, OpenAPI surface, migration, or Rust client/type file was edited.

## Authorization fixes

### Template schedules

`resource_action` now resolves the actor and assigns `auth.authorization_scope()` before evaluating RBAC. Template schedule GET/PUT and the `can_update` projection therefore enforce both the existing coarse scope (`read` or `template:manage`) and template-row RBAC intersected with a PAT's concrete resource allow-list. Existing GET 404 hiding and PUT 403 denial behavior is unchanged.

The workspace scheduling RBAC helper uses the same scoped evaluator without adding a new owner-floor rule, preserving the existing read-only-role behavior.

### Bulk default schedules

`put_user_default_schedule` now applies the default and all included workspace updates in one transaction. The bulk loop:

1. Selects owned, live, non-prebuild workspace IDs in deterministic ID order.
2. Skips only IDs explicitly present in `excluded_workspace_ids`.
3. Locks each included workspace with `FOR UPDATE` and revalidates its current owner.
4. Performs the direct route's read precheck and scoped `Action::Update` RBAC check.
5. Loads the template policy and calls `check_schedule_policy`, including template autostart/autostop flags, prebuild restrictions, and `lock_autostart`/`lock_autostop`.
6. Updates the workspace only after all checks pass.

The handler explicitly rolls back before returning any error. Thus an unreadable/non-allowlisted included row (404), a readable row without update permission (403), a locked/template-policy rejection (409/400), or a database fault rolls back the saved user default and every earlier workspace update. There are no partial commits. Explicit exclusions are the skip mechanism and commit normally when all remaining rows pass. Stored `NULL` TTL remains the inherit-template-TTL representation; it is not rewritten as an explicit zero disable.

### Deployment quiet hours

GET requires the existing general `read` scope plus `Action::Read` on the site-scoped `deployment` pseudo-resource. The scope-contract handoff marks `deployment:read` as optional, so GET remains on generic `read` rather than making an unrequested compatibility change. PUT now requires the narrow **`deployment:update`** literal plus `Action::Update` on that resource for every caller; the `Role::Owner` early return is gone. The existing `require_scope` compatibility behavior still accepts `libredev:all`, but broad scope is no longer the required literal. Explicit site deployment grants can authorize non-owners.

Deployment settings have no concrete resource ID. A PAT with a resource allow-list cannot prove inclusion of this global pseudo-resource, so such credentials fail closed rather than treating the ID-less type-set check as unrestricted. This applies to both the new `deployment:update` scope and the previous full-scope case. Unrestricted owner/session credentials retain the valid path.

## Final scope contract

The catalog owner has landed `deployment:read` and `deployment:update` with RBAC mappings. `workspaces/scheduling.rs` now enforces `deployment:update` for quiet-hours PUT. `authn/scope_contract.rs` removes `deployment:update` from `DOCUMENTED_PRE_PROVISIONED` and adds it to the scanner's enforced-literal sanity list, proving the handler requirement is inventoried and mapped. `deployment:read` remains documented as pre-provisioned because GET intentionally retains generic `read`; the provisioner daemon entry is unchanged.

## Regression coverage

The PostgreSQL authorization suite adds coverage for:

- two-workspace bulk PAT allowlists, including 404 denial with rollback, explicit exclusion/skip, unrestricted PAT success, and valid direct owner updates;
- readable-but-not-updatable bulk denial (403) with rollback;
- autostart and autostop locks, template policy rejection, locked-row exclusion, and preservation of the prior default;
- an injected PostgreSQL trigger fault on the second workspace update, proving rollback of the first update and the saved default;
- template schedule A/B PAT allowlists, read-only and wrong-scope behavior, existence hiding, and unrestricted/owner success;
- deployment quiet-hours member denial, read-only and wrong-scope PATs, restricted owner PATs with full and narrow scopes, valid unrestricted `deployment:update` writes, owner/session success, and non-owner site deployment RBAC using the narrow scope.

## Verification — narrow-scope follow-up (2026-12-23)

Final real-tree runs after switching quiet-hours PUT to `deployment:update`:

- `cargo test -p libredev-server --lib authn::scope_contract -- --nocapture` — **3 passed, 0 failed**, including `every_required_scope_literal_is_mintable_and_mapped` with `deployment:update` in the enforced-literal sanity list.
- `cargo test -p libredev-server --test workspace_authz_pg deployment_quiet_hours_requires_scope_and_deployment_rbac -- --nocapture` — **1 passed, 0 failed**. The full `workspace_authz_pg` suite also passed **13/13**, covering valid narrow writes, restricted narrow/full-scope denials, and delegated narrow-scope RBAC.
- `cargo test -p libredev-server --test workspaces_pg scheduling` — **2 passed, 0 failed**. The full `workspaces_pg` suite also passed **20/20**.
- `cargo test -p libredev-server --test authn_regression` — **14 passed, 0 failed**.
- `cargo test -p libredev-server --lib workspaces::schedule_policy` — **6 passed, 0 failed**.

`rustfmt --edition 2024 --check` on `scheduling.rs`, `scope_contract.rs`, and `workspace_authz_pg.rs` passed. No external compile blocker remained in the final focused runs.

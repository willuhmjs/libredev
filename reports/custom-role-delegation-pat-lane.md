# Custom-Role Delegation / Owner-PAT Lane Report

## Scope

P0 audit fix: deployment-owner credentials must not bypass custom-role
delegation checks, and restricted owner credentials (read-only PATs, PATs
pinned to concrete resource ids) must not reach user creation or
owner/custom/org role administration. Files owned and changed by this lane:

- `crates/libredev-server/src/users/custom_roles/policy.rs`
- `crates/libredev-server/src/users/custom_roles/handlers.rs`
- `crates/libredev-server/src/users/users_handlers.rs` (gates only)
- `crates/libredev-server/tests/custom_roles_pg.rs`
- `reports/custom-role-delegation-pat-lane.md` (this file)

## Root cause

1. `users/custom_roles/policy.rs` had three deployment-owner short-circuits
   (`ensure_grants`, `allows`, `wildcard_resource_is_safe` each returned
   early when `self.deployment_owner` was set). Any credential of an owner
   user — including a `read`-scoped PAT — could mint or assign arbitrary
   custom roles.
2. `TokenRecord::authorization_scope()` returns `None` for user PATs without
   `resource:<uuid>` allow-list entries, so plain scope names (`read`) were
   inert on the RBAC path: the resolved actor kept the injected site
   wildcard grant and passed every engine check.
3. `create_user` gated only on the engine (`Action::Create` over the user
   type-set), which an owner passes via the site wildcard regardless of
   what the token names.

## Changes

### `users/custom_roles/policy.rs`

- Removed all three owner short-circuits and the `deployment_owner` struct
  field. Owner authority now flows exclusively through the resolved site
  wildcard grant (`authorization::resolve::deployment_owner_grants`)
  evaluated by the normal engine — full-scope owner keeps break-glass,
  identity alone no longer bypasses delegation.
- `Authority::load` now always attaches a credential scope:
  `resolved.actor.scope = Some(auth.token.service_account_authorization_scope())`.
  This intersects every delegation decision with the credential's scope
  names (a `read` PAT maps to `("*", "read")`, `libredev:all` to
  `("*", "*")`), reusing the service-account engine shape.
- Added a fail-closed delegation guard: when the credential pins concrete
  resource ids (`Scope { any_resource: false, .. }` — an allow-listed PAT or
  a service account with resources), **all** delegation checks in
  `ensure_grants` are rejected before engine consultation. Role grants bind
  resource *sets* (one type, or every type) which cannot be proven inside a
  concrete resource-id allow-list, so both wildcard and type-set grants fail
  closed. Only writing no grants delegates nothing.
- Unit tests added: read-only scope intersects site wildcards and org
  grants (mutations denied, pure-read allowed), full-scope credential keeps
  full delegation (break-glass regression), pinned credential fails closed
  on wildcard and type-set grants, site wildcard still covers org-scope
  delegation through the engine (replaces the identity bypass), cross-org
  delegation denied.

### `users/custom_roles/handlers.rs`

- `create_role`, `update_role`, `delete_role` now call
  `auth.require_scope(SCOPE_USER_MANAGE)` after the existing engine gate.
  Custom-role CRUD is member-role administration and must be named by the
  credential vocabulary; read-only owner PATs stop here with 403, sessions
  and `libredev:all`/`user:manage` PATs pass.

### `users/users_handlers.rs`

- `create_user`: added `auth.require_scope(SCOPE_USER_MANAGE)` after
  `authz.require(Action::Create, …)` (pattern precedent:
  `users/appearance.rs`). Read-only owner PATs get 403; full-scope owner PATs
  and sessions (which carry `libredev:all`) keep working.
- `update_site_roles` (site role replacement): added the same
  `auth.require_scope(SCOPE_USER_MANAGE)` gate. The delegation
  (`Authority::ensure_grants`) below it now also intersects the credential
  scope and fails closed for pinned credentials, so read-only and
  allow-listed owner PATs cannot assign the site `owner` role.

### `tests/custom_roles_pg.rs`

- Fixture gained `owner_id`, an `owner_pat(scopes)` helper (mints real PATs
  through the shared `InMemoryAuthStore`), and a keyring-backed secrets
  service so `create_user`'s Git-SSH key provisioning can succeed.
- Four new integration tests covering the audit matrix, each asserting the
  denial AND the full-scope owner regression on the same surface:
  - `owner_pat_site_owner_assignment_requires_credential_authority` —
    read-only and allow-listed owner PATs get 403 on
    `PUT /users/{id}/roles` with `["owner"]` and write no role rows;
    full-scope PAT gets 200 and the assignment lands.
  - `owner_pat_scopes_gate_user_creation` — read-only PAT 403, full-scope
    PAT 201.
  - `owner_pat_scopes_gate_custom_role_wildcards_and_replacement` —
    wildcard-grant create, grant-set replacement, and cross-organization
    create all 403 for read-only and allow-listed PATs, 201/200 for
    full-scope.
  - `owner_pat_scopes_gate_org_role_assignment` — the org member-role
    endpoint (`PUT /organizations/{org}/members/{id}/roles`, orgs lane file,
    zero changes there) inherits the fix through the shared policy: 403 for
    restricted PATs, 200 for full-scope; cross-org role resolution still
    fails for everyone.

## Behavior changes

- Owner credentials are no longer exempt from delegation checks; a
  deployment owner's effective delegation power is exactly what their
  credential's scope vocabulary and resource allow-list can prove.
- Non-owner scoped PATs are now intersected by scope names on the
  delegation path too (`service_account_authorization_scope` is attached
  unconditionally). A user PAT whose scopes name no mutation can no longer
  mint custom roles granting mutations, even if its grants would pass the
  old scope-less evaluation.
- Credentials pinned to concrete resource ids cannot create/update/delete
  custom roles or delegate any role grants at all (they can still perform
  normal resource-scoped operations; role writes delegate unprovable
  resource sets).
- `POST /api/v1/users`, `PUT /api/v1/users/{id}/roles`, and custom-role CRUD
  now require `user:manage` (or `libredev:all`) in the credential.

## Shared-engine requirement (not implemented here — owned by the
authorization engine lane)

`Scope::permits` (`authorization/model.rs`) intentionally never lets the
id allow-list deny a type-set question (`id: None`). The engine therefore
cannot prove that a type-set/wildcard role grant is contained in a pinned
allow-list, which is why this lane implements the local fail-closed guard in
`Authority::ensure_grants` instead. The shared fix would be a
containment-aware scope decision, e.g. `Scope::contains_type_set(action)`
(or `Scope::permits` gaining a "must hold for every resource" mode) that
returns false for `("*", …)` / named-type questions whenever
`any_resource == false` and the id list is non-empty. Once that lands, the
`credential_resources_pinned()` guard in `policy.rs` can be deleted in favor
of it. No shared engine files were edited by this lane.

## Test results (all on the shared tree with concurrent lanes)

- `cargo test -p libredev-server --lib custom_roles` — 13 passed
- `cargo test -p libredev-server --test custom_roles_pg` — 26 passed
  (22 pre-existing + 4 new owner-PAT tests)
- `cargo test -p libredev-server --test users_api` — 28 passed
- `cargo test -p libredev-server --test authorization` — 7 passed
- `cargo test -p libredev-server --test service_accounts_pg` — 3 passed
- `cargo test -p libredev-server --test authn_regression` — 14 passed
- `cargo test -p libredev-server --lib authorization::` — 17 passed
- `cargo test -p libredev-server --lib authn::store` — 12 passed
- clippy: zero warnings attributable to this lane's lines.

## Cross-lane notes

- Coordination follow-up (E0382 in `policy.rs` `pat_scope`): the ownership
  order in that test helper already computes
  `let any_resource = resources.is_empty();` **before** moving `resources`
  into `Scope`, so the reported move-after-borrow cannot reproduce on the
  current file; lib + all custom-role tests compile and pass.
- `cargo test -p libredev-server --lib backfill::insights::deployment`
  fails in `latest_build_status_is_rollups_and_all_status_counts` (asserts
  `running == 1` for a `(start, running)` row). The failing assertion lives
  in the deployment-metadata lane's own new (uncommitted) file projecting
  through `workspaces::convert_workspace_status`, which is byte-identical to
  HEAD and maps `(Running, Start) → Starting` in both HEAD and the working
  tree. The test never touches any code changed by this lane; attribution
  belongs to the deployment lane's expectation vs. the shared status
  derivation.

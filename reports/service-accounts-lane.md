# Service-account / machine-principal lane

## Owned surface and invariants

- Machine principals are persisted with `is_service_account=true` and
  `login_type=none`; they have no email or password and default to active.
- Human creates retain secure defaults: `login_type=password` and
  `is_service_account=false`. Existing SCIM provisioning already passes its
  OIDC login type with `is_service_account=false`; that file was not edited.
- Interactive password, OTP, OIDC, passkey, OAuth, and session issuance is
  refused for `login_type=none`. Only PAT credentials are accepted by the
  request middleware, and machine-token scopes intersect RBAC.
- Lifecycle status is synchronized into memory-only auth state as well as
  Postgres, so disabling a principal also prevents fresh PAT issuance. New
  PAT creation is refused while the principal is suspended. An owner-role
  machine principal can be disabled; the human-owner suspension guard and
  self-suspension guard remain unchanged for human users.
- The migration is `crates/libredev-db/migrations/0042_service_accounts.sql`.
  It was moved from 0039 because concurrent OIDC, SCIM, HA, and workspace
  proxy lanes already own 0039 migrations; 0040/0041 are also occupied.
  No OIDC-reconcile or SCIM migration/protocol file was changed.

## Shared-helper coordination (PAT/authorization owner)

`users::require_principal_action` is now publicly re-exported from
`crates/libredev-server/src/users/mod.rs`; `principal_action_allowed` stays
crate-private for fleet filtering. The users implementation applies the
strict per-organization rule only to machine principals and preserves the
existing human any-org behavior.

`backfill/users.rs` has a local mirror of that read guard because the
path-included `backfill_api` harness has no `crate::users` module. This is a
test-harness compatibility fix, not a second authorization policy to extend
independently. **PAT/authorization owner:** please consolidate both callers
on one public authorization helper (or confirm the public users export and
keep the backfill mirror until that lane lands). Do not change the PAT files
blindly while that consolidation is pending.

## `insert_user` call-site audit

- `users/users_handlers.rs` passes the computed `login_type` and
  `body.service_account`; machine creation therefore persists `none`/`true`.
- `scim/service.rs` already passes `SCIM_LOGIN_TYPE`/`false`; it was left
  untouched as required.
- The in-memory `authn/store.rs::insert_user` is a separate helper and always
  creates ordinary password users; machine records use
  `create_service_account` with `AuthMethod::None`.

## Verification

Passed with the temporary filtered migration directory
(`/tmp/opencode/libredev-migrations`, which omits only the unrelated
`0039_ha_control_plane.sql` collision):

- `cargo test -p libredev-server --test service_accounts_pg`: 3 passed.
- `cargo test -p libredev-server --test users_api`: 22 passed.
- `cargo test -p libredev-server --test backfill_api`: 8 passed.
- `cargo test -p libredev-server --test oidc`: 27 passed, 1 ignored.
- `cargo test -p libredev-server --test authn_regression`: 14 passed.
- `cargo test -p libredev-cli --test cli`: 78 passed.
- `pnpm vitest run src/lib/api/users.test.ts src/lib/user-admin.test.ts 'src/routes/(app)/users/route.test.ts'`: 68 passed.
- `pnpm check`: 0 errors (existing warnings only).
- `cargo test -p libredev-types`: all suites passed.

Normal unfiltered Postgres runs are blocked before these tests execute by
`0039_ha_control_plane.sql` recreating `mesh_peers`, which already exists from
`0004_schema_inventory_reconcile.sql`. That unrelated migration was not
edited. `cargo check --workspace --all-targets` was also run and remains
blocked by concurrent unrelated errors, including `security_properties.rs`
token-type array size, `connectionlog/api.rs` `Uuid::now_v4`, and current
SCIM test/model errors. Generated files, OIDC reconciliation, SCIM, and
unrelated features are intentionally excluded from this lane's edits.

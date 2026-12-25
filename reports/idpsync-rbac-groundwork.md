# Runtime IdP-sync RBAC groundwork (gate 158 / plan slice 1)

Date: 2026-12-25

## Scope and status

This write adds the runtime IdP-sync decision-layer vocabulary and focused pure
unit tests only. It does not mount routes, implement handlers or effective
settings resolution, edit reconciliation, add claim discovery, or touch
client/Svelte/OpenAPI-generated surfaces. The existing slice-2 store and
migration `0053_idpsync_settings.sql` were reused as-is; no migration or durable
IdP-sync store file was edited.

Files changed:

- `crates/libredev-server/src/authorization/model.rs` — resource constant and
  addressing test.
- `crates/libredev-server/src/authorization/engine.rs` — pure owner/admin /
  member / PAT / delegation tests only; evaluator logic is unchanged.
- `crates/libredev-server/src/authn/store.rs` — PAT constants, catalog,
  descriptions, exact engine pairs, and intersection/regression tests.
- `crates/libredev-server/src/authn/scope_contract.rs` — two documented
  pre-provisioned entries because no handler literals exist yet.
- `crates/libredev-server/src/users/custom_roles/model.rs` — organization
  custom-role catalog entry and validation tests.
- `reports/idpsync-rbac-groundwork.md` — this handoff.

## Exact resource, action, and scope contract

| Surface | Exact name | Engine mapping / use |
| --- | --- | --- |
| Resource constant | `authorization::resources::IDPSYNC_SETTINGS` | `"idpsync_settings"` |
| Settings read | `Action::Read` | stored action `"read"` |
| Settings update | `Action::Update` | stored action `"update"` |
| PAT read constant | `SCOPE_IDPSYNC_SETTINGS_READ` | `"idpsync_settings:read"` → `("idpsync_settings", "read")` |
| PAT update constant | `SCOPE_IDPSYNC_SETTINGS_UPDATE` | `"idpsync_settings:update"` → `("idpsync_settings", "update")` |
| Delegation resource | `authorization::resources::ASSIGN_ORG_ROLE` | existing `"assign_org_role"`; unchanged |
| Delegation action | `Action::Update` | existing `"update"`; required separately for every changed role-mapping row |

Both new PAT names were added to `MINTABLE_SCOPES` and `scope_description`, so
the existing public scope-catalog/RFC 9728 projection advertises them. No alias
was added and `SCOPE_ALIASES` is unchanged. No `Action` variant, companion
`scope_pairs` grant, or additional `assign_org_role` PAT scope was invented.
Existing scope names and pairs were not edited.

`PERMISSION_CATALOG` now accepts organization-custom-role grants for
`idpsync_settings` with exactly `read` and `update`. It rejects `create`,
`delete`, `assign`, and `unassign` on this resource. An IdP-sync grant does not
implicitly contain `assign_org_role.update`; that remains a separate explicit
grant.

## Addressing and fail-closed boundaries

- Deployment settings use `Resource::new(IDPSYNC_SETTINGS)` with no organization
  or row id. Its scope address is `None`; an organization-pinned PAT therefore
  cannot answer the deployment type-set check.
- Organization settings use
  `Resource::new(IDPSYNC_SETTINGS).in_org(organization_id)`. Its scope address
  is the organization id, so a PAT resource allow-list can pin exactly that
  organization.
- The deployment owner's existing site wildcard covers `read` and `update` at
  both deployment and organization addresses, still subject to PAT scope
  intersection.
- An explicit organization-level grant works only for a member in the same
  organization. It does not open deployment settings or another organization.
- An ordinary member with no matching grant is denied by default. No owner
  floor, ACL floor, or effective-resolution bypass was added.

### Built-in organization-admin grant remains an explicit handoff

The plan asks for built-in `organization-admin` to receive in-org
`idpsync_settings` `read`/`update`, plus an existing-role backfill/re-seed
decision. That grant was **not** fabricated in this write. Inspection found no
per-organization built-in role seed/grant list in the owned authorization type
modules or elsewhere in the server: `users/bootstrap.rs` only seeds the default
organization and site `owner` wildcard, and the migration directory contains no
`organization-admin` seed. Editing that file would not implement the planned
grant, and migrations/backfills are forbidden here.

Consequently, the admin-allow unit test uses explicit synthetic org grants; it
is not evidence that a built-in `organization-admin` row was backfilled. Until
the RBAC/role-seed owner lands that separate grant and existing-role decision,
only the site wildcard or an explicit matching org grant allows access. This
fail-closed posture leaves existing roles unchanged. Later organization API
work must not claim built-in admin support until this handoff is resolved.

## PAT intersection and delegation requirements for later handlers

The new scopes map only to their exact `(idpsync_settings, read|update)` pairs.
Later handlers must still call the exact
`auth.require_scope("idpsync_settings:read")` or
`auth.require_scope("idpsync_settings:update")` gate, as appropriate, before
`Authorizer::require`; generic `read`/`update` credentials do not pass
that exact route gate merely because their existing wildcard engine pairs can
intersect the new resource.

For role-mapping writes, the planned order remains:

1. Require `idpsync_settings:update` and evaluate `Action::Update` on the
   path-bound `idpsync_settings` resource.
2. For **every added and every removed role-mapping row**, evaluate
   `Authorizer::require(Action::Update, Resource::new(ASSIGN_ORG_ROLE).in_org(path_org))`.
3. Only after all checks pass may the store mutation occur. Org isolation is
   structural; no site-sentinel role-sync write is enabled.

Under the existing PAT vocabulary, a restricted credential performing that
second engine check needs both `idpsync_settings:update` (for the exact handler
gate and settings pair) and generic `update` (whose existing pair is
`("*", "update")`), or unrestricted `libredev:all`. An
`idpsync_settings:update`-only PAT intentionally receives `scope_denied` on
`assign_org_role.update`; generic `update` alone fails the exact IdP-sync
handler gate. This is fail-closed, not a new delegation grant. If a later lane
wants a narrower dedicated delegation PAT, that requires a separately reviewed
scope-contract change rather than a silent companion mapping here.

## Tests written but NOT run

Seven focused pure unit tests were added:

- `authorization::model::tests::idpsync_settings_resource_uses_site_and_organization_addresses`
  — canonical spelling, no owner floor, and site versus org scope addresses.
- `authorization::engine::tests::idpsync_settings_owner_admin_and_member_boundaries`
  — site-owner allow, explicit org-admin same-org allow, deployment/cross-org
  deny, and ordinary-member default deny.
- `authorization::engine::tests::idpsync_settings_pat_scope_intersects_role_allow_exactly`
  — read/update ceilings and separate delegation intersection over role allows.
- `authorization::engine::tests::idpsync_role_mapping_delegation_groundwork_checks_every_change`
  — settings-only RBAC denial, settings-only PAT `scope_denied`, explicit
  add/remove delegation allows, and path-org isolation.
- `authn::store::tests::idpsync_scopes_have_exact_pairs_and_fail_closed_ceilings`
  — mintable names, exact pairs, under-scoped PAT denial, and the combined
  settings/delegation intersection.
- `authn::store::tests::idpsync_scope_allow_lists_pin_orgs_and_existing_pairs_stay_unchanged`
  — org allow-list isolation, deployment fail-closed behavior, and existing
  generic/audit/workspace pair regression checks.
- `users::custom_roles::model::tests::idpsync_settings_delegation_is_narrow_and_separate_from_role_assignment`
  — catalog acceptance, invalid-action rejection, and no implicit role
  assignment grant.

`authn::scope_contract` gained the two required `DOCUMENTED_PRE_PROVISIONED`
entries; its existing
`every_required_scope_literal_is_mintable_and_mapped`,
`catalog_names_are_canonical_unique_and_mapped`, and alias contract tests must
be run by the validating owner. No PostgreSQL test was added or run.

## Validation performed and required later

Performed now: source/diff inspection and `git diff --check` on the five Rust
files (passed). **Not performed:** cargo, rustc, pnpm, tests, builds,
compilation, generators, formatters, migrations, network/live-system access,
commits, pushes, or deploys. In particular, compilation and all tests remain
unverified.

Required validation when execution is permitted:

```text
cargo test -p libredev-server --lib authorization::
cargo test -p libredev-server --lib authn::store::
cargo test -p libredev-server --lib authn::scope_contract::
cargo test -p libredev-server --lib users::custom_roles::model::tests::
cargo test -p libredev-server --test authorization
cargo test -p libredev-server --test authn_regression
cargo check -p libredev-server
```

Run targeted Rustfmt checks on the changed Rust files and repeat
`git diff --check`; do not regenerate OpenAPI/SDK artifacts. The existing
Postgres authorization suite requires its normal test-database arrangement.

## Later-slice handoffs

1. **Deployment API:** use the bare site resource and exact read/update scope
   literals plus RBAC. Do not use an org resource for deployment rows.
2. **Organization API/discovery:** resolve the path organization, bind every
   check with `.in_org(org.id)`, enforce org membership/isolation, and apply the
   per-changed-row `assign_org_role.update` guard before writes. Claim-field /
   value discovery remains unimplemented and must use `idpsync_settings.read`
   at the corresponding site/org scope with its planned redaction and caps.
3. **Scope-contract maintenance:** as each handler literal lands, remove the
   corresponding pre-provisioned entry. The contract test intentionally rejects
   stale entries after enforcement.
4. **RBAC/role-seed owner:** land or explicitly reject the built-in
   `organization-admin` grant and choose the existing-role backfill/re-seed
   path. This is still required by the original plan and is not covered by the
   synthetic unit-test grants.
5. **Storage/effective resolution/client/Svelte/OpenAPI:** remain queued. Store
   migration `0053` is already present; do not redo or renumber it. No routes,
   resolution, typed client, Svelte page, or generated surface changed here.

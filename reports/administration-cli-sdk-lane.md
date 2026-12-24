# Administration CLI / Rust SDK lane

## Owned surface

Changed only the assigned CLI dispatch/parser sections, their directly related
wire tests, the organization/group/custom-role portions of the Rust client and
shared DTOs, and this report. No server, Svelte, generated, OpenAPI snapshot,
or `libredev-client/src/workspace_proxy.rs` file was edited.

## Mounted routes consumed

- Groups: `PATCH /api/v1/groups/{id}`, `GET|PUT
  /api/v1/groups/{id}/members`, and `DELETE /api/v1/groups/{id}`. Group
  membership now reads the mounted `{users: [...]}` envelope and sends
  `{users: [...]}` (not the nonexistent embedded `members` field or legacy
  `user_ids` key). Update supports metadata/rename, explicit credit-quota
  clearing, and the legacy millisecond field; empty updates and invalid quotas
  are rejected without a request. Existing add/remove idempotence avoids a
  redundant whole-set PUT.
- Workspace updates: `ws autoupdate <workspace> <always|never>` and the
  `--always`/`--never` forms PATCH the existing `automatic_updates` field on
  `/api/v1/workspaces/{id}`. `ws rename` still sends only `{"name": ...}`.
- Custom organization roles: `GET|POST|PUT
  /api/v1/organizations/{organization}/members/roles` and `GET|DELETE
  /api/v1/organizations/{organization}/members/roles/{role}`. CLI grants use
  repeatable `--grant EFFECT:RESOURCE:ACTION`; updates read the current row
  first so a full-replacement PUT cannot accidentally erase an unspecified
  display name or grant set. The server remains authoritative for
  `user:manage`, RBAC, role existence, and delegation checks.
- Organization defaults: `PATCH /api/v1/organizations/{organization}` with
  `default_member_roles`. The shared `UpdateOrganizationRequest` now carries
  that optional list and `Organization` decodes the mounted response field.
- Workspace proxies: `PATCH /api/v1/workspaceproxies/{selector}` for metadata
  and explicit `rotate_token: true`. `workspace-proxies update` supports all
  mounted metadata fields and optional combined rotation;
  `workspace-proxies rotate-token` sends rotation only. Empty updates and
  invalid TTL/region/registration-only fields are rejected locally. A
  regenerated token is rendered only from a rotation response that actually
  contains it, with a shown-once warning; metadata reads/updates do not print
  or warn about a token.

## Rust client additions

In `crates/libredev-client/src/endpoints.rs`:

- `organization_roles`, `organization_role`, `create_organization_role`,
  `update_organization_role`, and `delete_organization_role`.
- `update_organization_default_member_roles`, implemented through the existing
  `update_organization` method and the extended DTO.
- Existing `update_group`, `set_group_members`, and `update_workspace` methods
  are reused; no duplicate workspace method was added.

New/shared DTOs are in `crates/libredev-types/src/organizations.rs`:
`RoleGrant`, `RoleGrantInput`, `CreateOrganizationRoleRequest`,
`UpdateOrganizationRoleRequest`, `OrganizationRoleResponse`,
`PermissionOption`, and `OrganizationRoleCatalog`. `groups.rs` now preserves
omitted versus explicit-null versus zero credit allowances. The existing proxy
lane's `UpdateWorkspaceProxy`/`UpdatedWorkspaceProxy` DTOs and
`workspace_proxy.rs` client methods were consumed without modification.

## Cross-lane dependencies

- Organization-role lane: consumed the landed `default_member_roles` field on
  the existing organization PATCH, including its `organization:manage` gate,
  live-role validation, and cache invalidation.
- Proxy-rotation lane: consumed the landed PATCH route and DTOs. Its dedicated
  `crates/libredev-client/src/workspace_proxy.rs` already provides
  `update_workspace_proxy` and `rotate_workspace_proxy_token`; this lane did
  not edit that module or its types.
- Custom-role delegation lane: no CLI-side authorization bypass was added;
  403 scope/delegation responses are surfaced as failures.

## Validation

Passed on the shared tree:

- `cargo test -p libredev-client` — all suites passed, including the proxy
  lane's four existing rotation contracts, plus doc-tests.
- `cargo test -p libredev-types` — all unit/integration suites passed, plus
  doc-tests.
- `cargo check -p libredev-types --all-features` — passed.
- An isolated parser-only harness ran `Cli::command_tree().debug_assert()`
  successfully against the owned `cli.rs`.
- `cargo test -p libredev-cli --test administration --test workspace_proxy --test cli --test honesty`
  — 9 + 7 + 78 + 15 tests passed (109 total).
- `rustfmt --edition 2024` on every owned Rust file.
- `git diff --check` on the owned paths.

Earlier attempts were briefly blocked by unrelated in-flight server errors in
`authn/store.rs`, `scheduler/runner.rs`, and `github_auth/store.rs`. Those
lanes settled without any edits from this lane; the final command above is the
successful run on the shared tree.

## Follow-up: api_contract group-resolution regression (coordinator request)

`api_contract::organization_and_group_resolution_accept_domain_envelopes`
(untracked `crates/libredev-cli/tests/api_contract.rs`, authored concurrently
by the verification wave) failed with HTTP 404 against this lane's group
resolution. Not a public-scope-discovery break: that lane's `lib.rs` diff is
only the `TokensCommand::Scopes` arm, and its report attributes the failure to
this lane's in-flight resolution helpers — correctly.

**Root cause:** the test fixture was pinned to the pre-administration-lane
group contract. It mounted the legacy single-row resolution path
(`GET /groups/{GROUP_ID}`, `expect(1)`) and matched the membership PUT with the
legacy `{"user_ids": [...]}` body, while the delivered code resolves group
names through the org-scoped list route (`GET /organizations/{org}/groups`,
which is exactly what the test's domain-envelope assertion exercises), reads
`GET /groups/{id}/members` before mutating, and PUTs the mounted
`{users: [...]}` envelope (the name the server mounts `GroupMembersRequest`
under, per `reports/openapi-surface-integration.md`). The unmounted members
read produced the 404; the stale `GET /groups/{GROUP_ID}` expectation and the
`user_ids` matcher would have failed `server.verify()` next.

**Fix (test fixture only, in the other lane's untracked file — no CLI, server,
Scopes, or envelope-assertion changes):** replaced the single-row group mock
with the mounted `GET /groups/{GROUP_ID}/members` → `{users: []}` envelope and
retargeted the PUT matcher to the mounted `{"users": [USER_ID]}` body. All
domain-envelope assertions (organizations, org-scoped groups, users) and exact
request counts are preserved and now actually exercised.

**Results after the fix:**

- `cargo test -p libredev-cli --test api_contract organization_and_group_resolution_accept_domain_envelopes`
  — 1 passed.
- `cargo test -p libredev-cli --test administration --test cli --test honesty`
  — 9 + 79 + 15 tests passed.
- `rustfmt --edition 2024 --check` on `api_contract.rs` and `git diff --check`
  on the owned paths — clean.


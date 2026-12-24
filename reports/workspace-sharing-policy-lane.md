# Organization workspace-sharing policy lane — completion report

Owner lane: persisted per-organization workspace-sharing policy
(`none` / `everyone` / `service_accounts`) — settings routes, enforcement
inside every workspace sharing mutation, transactional emergency revocation
with audit + outbox, and the admin UI for it.
Date: 2026-12-23.

Behavioral reference: `/home/will/git/coder/enterprise/coderd/workspacesharing.go`
(read-only reference; independent implementation).

## Files owned (new)

- `crates/libredev-db/migrations/0046_organization_workspace_sharing_policy.sql`
  — `organizations.shareable_workspace_owners text NOT NULL DEFAULT 'everyone'`
  + CHECK over the three wire values. Default `everyone` preserves the
  pre-policy behavior for every existing organization.
- `crates/libredev-server/src/sharing_policy/mod.rs` — `ShareableWorkspaceOwners`
  (block matrix + copy), `WorkspaceSharingSettings`, strict PATCH body model
  with the deprecated `sharing_disabled` bool compat (mode wins; boolean only
  when the mode is absent; neither → 400 on `shareable_workspace_owners`),
  unit tests.
- `crates/libredev-server/src/sharing_policy/store.rs` — `policy_of`,
  `lock_policy` (`FOR UPDATE`, serializes flips against grant writes),
  `set_policy`, `revoke_acls_for_mode` (transactional ACL strip),
  `owner_is_service_account`, `GRANT_UPDATE_SQL` (race-safe grant write).
- `crates/libredev-server/src/sharing_policy/handlers.rs` —
  `GET|PATCH /organizations/{organization}/settings/workspace-sharing`
  (`{organization}` resolves id-or-name; GET = PAT scope `read` + org
  `read`; PATCH = scope `update` + org `update`). No new permission-catalog
  entries, so `custom_roles` was untouched. PATCH transaction order:
  lock → revoke (skipped for `everyone`) → set → audit(+outbox) → commit.
  Audit resource type `organization_sharing_settings`, diff on the mode
  field, additional `kind`/`mode`/`revoked_workspace_count`.
- `crates/libredev-server/tests/org_sharing_policy_pg.rs` — 6 PG tests.
- `crates/libredev-db/tests/org_sharing_policy_migration.rs` — default
  backfill + CHECK vocabulary.
- `site/src/lib/api/organization-sharing.ts` (+ `.test.ts`),
  `site/src/lib/api/queries/organization-sharing.ts`,
  `site/src/routes/(app)/organizations/settings/sharing/+page.svelte`
  (+ `route.test.ts`).

## Shared files touched (small, additive)

- `crates/libredev-server/src/lib.rs` — `pub mod sharing_policy;` (one line).
- `crates/libredev-server/src/router.rs` — `.merge(crate::sharing_policy::routes())`
  after `firewall::routes()` (one line).
- `crates/libredev-server/src/workspaces/sharing.rs` — this lane's
  enforcement half, coordinated with the sharing-UI owner's file:
  1. up-front 403 policy gate in `mutate()` (grant path only; removals
     always proceed), exempting SA-owned workspaces under
     `service_accounts`;
  2. grant writes now go through `sharing_policy::store::GRANT_UPDATE_SQL`,
     which embeds the org-policy predicate in the `UPDATE` itself: a flip
     that commits between the check and the write makes the grant match
     zero rows (rows_affected==0 → workspace-exists recheck → 404 vs 403)
     instead of resurrecting just-revoked ACLs. Removals keep the plain
     UPDATE. `tests/sharing_pg.rs` (12 tests) still passes unchanged.
- `crates/libredev-server/tests/openapi_inventory.rs` — MANIFEST row for
  `sharing_policy/handlers.rs` as `Mount::Excluded` (firewall-lane
  precedent: this lane may not regenerate the committed `openapi.json`).
- Root `Cargo.toml` — added `flate2 = "1"` to `[workspace.dependencies]`.
  Pre-existing breakage: `libredev-cli` declared `flate2 = { workspace = true }`
  with no root entry, which failed *every* workspace-level cargo command
  (nothing referenced flate2 in code; lockfile already had 1.1.11).

## Requests to other owners

1. **OpenAPI surface/regeneration owner**: promote the
   `sharing_policy/handlers.rs` MANIFEST row from `Excluded` to
   `Mount::Api("/api/v1")`, add the GET/PATCH rows for
   `/organizations/{organization}/settings/workspace-sharing`
   (`WorkspaceSharingSettings` body) to `xtask/src/surface.rs`, and run
   `cargo run -p xtask -- openapi --write`. Until then `openapi.json` /
   `types.gen.ts` do not carry the two routes.
2. **Organizations layout owner**: add a "Workspace sharing" tab to
   `site/src/routes/(app)/organizations/+layout.svelte` pointing at
   `/organizations/settings/sharing` (the page exists; this lane avoided
   editing the shared layout). Optional deep link from
   `organizations/settings/+page.svelte` too.
3. **Agent-detail lane**: `agents/detail.rs::agent_detail_routes` has no
   MANIFEST classification yet — `cargo test -p libredev-server --test
   openapi_inventory` currently fails on `every_mounted_route_is_in_snapshot`
   naming that route (verified: the failure is not from this lane's row;
   this lane's three other inventory tests pass).

## Test coverage (all passing 2026-12-23)

| Contract | Test |
| --- | --- |
| policy default `everyone`, id-or-name GET | `settings_default_rbac_and_validation` |
| owner/admin/outsider RBAC, 404 unknown org, 400 validation, bool compat | same |
| audit diff + `additional_fields.kind` + outbox rows per flip | same |
| mutation-block `none` (grants 403, ACLs untouched, DELETE legal) | `none_mode_blocks_grants_but_never_removals` |
| `service_accounts` gates on the workspace owner being a machine principal (owner, site admin, and the SA itself) | `service_accounts_mode_gates_on_workspace_owner` |
| emergency revocation: stricter flip strips user+group ACLs in-txn, revoked peer 404s immediately, SA shares survive, `revoked_workspace_count` audited | `policy_change_revokes_sharing_immediately` |
| rollback: trigger-faulted revocation → 500, mode/ACL/audit/outbox unchanged, retry succeeds | `policy_change_rolls_back_when_revocation_fails` |
| cross-org: flips never touch other orgs' ACLs; enforcement follows the workspace's org | `policy_is_scoped_to_its_own_organization` |
| migration backfill/CHECK | `org_sharing_policy_migration` |
| enum/DTO unit tests | `cargo test -p libredev-server --lib sharing_policy` (3) |
| UI fetch/PATCH paths, revocation confirm logic | `organization-sharing.test.ts` (3 + 3 helper) |
| UI route contract (modes, revocation warnings, invalidation, RBAC gate) | `sharing/route.test.ts` (7) |

Commands: `cargo test -p libredev-server --test org_sharing_policy_pg` (6/6),
`--test sharing_pg` (12/12), `-p libredev-db --test migrations --test
org_sharing_policy_migration` (19+1), site `vitest` (13), `npm run check`
(0 errors), `rustfmt`/`prettier` clean on all lane files. PG-backed tests
skip via `TestPg::start_or_skip` where Docker is unavailable.

## Design notes / scope

- Emergency revocation is same-transaction (mode + ACL strip + audit + outbox
  commit or roll back together); no background sweeper needed.
- Template sharing is deliberately out of scope: workspace ACL documents are
  only written by `workspaces/sharing.rs` (verified by grep), so the
  up-front gate + `GRANT_UPDATE_SQL` predicate cover every workspace
  sharing mutation.
- `PermissionsView` left unchanged (shared with the sharing-UI owner); the
  UI reads the settings endpoint separately.
- Site pages are new files only; the organization layout tab is requested
  above rather than patched into a shared component.

# Delegated Workspace Creation — Lane Report

**Status: READY FOR SURFACE CLEARANCE.** All lane-owned work is complete and
focused/regression tests are green. Two follow-ups belong to other lanes and
are explicitly *not* done here by design (see "Pending surface/shared work").

Feature: an authorized caller can create a workspace **owned by another user**
through an owner-scoped route, plus a template-scoped owner-discovery route.
The initiator/owner split is enforced across membership, name uniqueness,
quota, prebuild claims, schedule defaults, notifications, and audit.
Self-service create behavior is byte-for-byte unchanged (no new RBAC gate).

---

## 1. Mounted routes and path parameters

Both routes are registered inside `workspaces::routes()`
(`crates/libredev-server/src/workspaces/mod.rs`; precedent: the prebuilds
module mounts `/templates/...` routes from its own module).

| Route | Handler | Path params |
| --- | --- | --- |
| `POST /api/v1/users/{user}/workspaces` | `create_workspace_for_user` | `{user}` — uuid **or** username (`resolve_user_id`) |
| `GET /api/v1/templates/{template_id}/available-owners` | `available_owners` | `{template_id}` — uuid (`fetch_template`) **or** template name (`fetch_template_by_org_and_name` / `fetch_visible_templates_by_name`, optional `?organization=`; UPDATE 2026-12-24 — refreshed after gate 77 removed the old `fetch_template_by_ref`; delegated-create owner-list scope below remains intentionally different) |

Parameter names deliberately match the sibling `{user}` / `{template_id}`
trees — axum `merge` panics on divergent names for the same segment shape.

## 2. Owner/initiator semantics

The owner comes **exclusively from the path**; the body is the ordinary
`CreateWorkspaceRequest` with no owner surface.

| Concern | Keyed to |
| --- | --- |
| `workspaces.owner_id`, org-membership gate, name uniqueness `(owner_id, lower(name))` | **target owner** |
| Quota subject (`workspace_quota_subject` derives from the row → `quota_policies` `(owner_id, organization_id)`, `fence_version` bump) | **target owner** |
| Schedule defaults (`user_configs` key `default_workspace_schedule`: autostart cron + TTL) | **target owner** |
| `WorkspaceCreated` inbox notification recipient | **target owner** |
| Prebuild member rewrite (`reassign_claimed_workspace_tx`) | **target owner** |
| `workspace_builds.initiator_id` (first build and claim build) | **initiator** |
| `audit_logs.user_id` of the `create`-action row (`with_actor_id`) | **initiator** |
| `prebuild_instances.claimed_by` and the claim audit row | **initiator** |
| PAT token scopes and resource ceilings | **initiator**'s token |

Every delegated create audit additionally stores
`additional_values.additional_fields.owner_id` naming the target owner.
Pre-existing (unchanged) quirk: quota bookkeeping writes separate
`workspace`-resource audit rows with action `write` attributed to the quota
subject — consumers asking "who created it" must read the `create` row.

## 3. DTO strictness and response shapes

- Request: `libredev_types::workspaces::CreateWorkspaceRequest` — unchanged,
  identical to self-service create. Unknown body fields are **ignored, not
  trusted**: a forged `owner_id`/`organization_id` is inert (test
  `self_service_create_ignores_forged_owner_fields`). Server-side validation
  (`validate_create_request`) runs before any authorization or DB work.
- `POST /users/{user}/workspaces` → `201 WorkspaceView` — field-for-field
  identical to `POST /workspaces`; `owner` names the target user.
- `GET /templates/{template_id}/available-owners` →
  `200 AvailableWorkspaceOwners`:

  ```json
  { "owners": [ { "id": "...", "username": "...", "name": "...", "avatar_url": "..." } ] }
  ```

  Rust DTO: `libredev_types::workspaces::AvailableWorkspaceOwners`
  (`owners: Vec<UserRef>`), registered in the shared
  `libredev_types::openapi` schema list (the only shared-core edit: two
  one-line additions in `crates/libredev-types/src/openapi.rs`).

## 4. Available-owner disclosure limits

Gate order: token scope `read` → template resolution (foreign/unknown
template → **404**, same gate as create) → `authz.require(Read,
USER.in_org(template_org))` (mirrors the organization member list). Listing:
**active users only** (dormant/suspended never appear), site owners get the
deployment-wide active list, everyone else only active members of the
template's organization, limit **256** rows (enumeration bound). Callers
without user-read inside the org get **403** — the site hides the owner
picker on that response.

## 5. RBAC, PAT ceilings, and error mapping

Delegated-create authorization requires **both** sides, through the existing
scoped engine (no new gate type):

1. Target fact gates: target resolvable (404), caller `Read USER` on the
   target (anti-enumeration), target `active` (400), target is a member of
   the template's organization (404 — membership disclosure rule).
2. `authz.require(Action::Create, WORKSPACE.with_owner(target).in_org(template_org))`
   — **no `.with_id()`**, so the question is answered at the organization
   address. Custom org roles granting org-level `user:read` +
   `workspace:create` satisfy this inside their org only.

PAT ceilings (`Authorizer` intersects token scopes with role grants;
`Resource::scope_address()` = `id.or(org)`):

| Check | Addressed by |
| --- | --- |
| `Read USER.with_id(target)` | `resource:<target-uuid>` pin |
| `Create WORKSPACE` (owner+org, no id) | `resource:<org-uuid>` pin |

A restricted PAT therefore needs **both pins** plus plain scopes
`["workspace:create", "read"]` (verified by test). Missing plain scope →
`auth.require_scope` 403 before any DB work.

Error mapping (both routes):

| Situation | Status |
| --- | --- |
| Unknown target user / foreign-org target / foreign or unknown template | 404 |
| Missing token scope, missing RBAC grant, PAT ceiling miss | 403 |
| Suspended/dormant target | 400, `validations[0].field = "user"` |
| Invalid name/TTL | 400 `validations` |
| Name already taken **for that owner** | 409 |

## 6. Prebuild / schedule / quota / secret / audit behavior

- **Prebuilds**: `try_claim` now takes `(owner_id, initiator_id,
  initiator_username, allow_all_orgs)`. A delegated inline claim rewrites the
  warm member onto the **owner** (membership, quota charge, name namespace)
  while the claim build `initiator_id`, `prebuild_instances.claimed_by`, and
  the claim audit keep the **initiator**. Self-claim callers pass
  `(id, id, username)` — same behavior as before.
- **Schedule**: cold creates apply the **owner's** saved defaults
  (`autostart_cron`, `auto_stop_ttl_ms`), never the initiator's.
- **Quota**: charged to the owner because the subject derives from the
  inserted row; the initiator's `quota_policies` row is untouched (fence
  asserted in tests).
- **Secrets**: `request.secrets` rides the create/claim build unchanged for
  both flows; there is no per-user token resolution in the enqueue path, so
  nothing new can leak across users. Nothing to sanitize.
- **Audit**: single `create`-action workspace row per create (actor =
  initiator, org = template org, `additional_fields.owner_id` on delegation);
  inline claims additionally record the pre-existing claim audit with actor =
  initiator.

## 7. UI and SDK files

Rust SDK (`crates/libredev-client`):

- `src/endpoints.rs` — `create_workspace_for_user(user, request)`,
  `available_workspace_owners(template)`; wiremock tests in `tests/client.rs`.

Site:

- `site/src/lib/api/workspaces.ts` — `createWorkspaceForUser`,
  `availableWorkspaceOwners`, plus a **hand-written** `AvailableWorkspaceOwners`
  interface (marked; swap for the generated one after `types.gen.ts` regen).
- `site/src/lib/api/queries/workspaces.ts` —
  `createWorkspaceForUserMutationOptions`, `availableWorkspaceOwnersQueryOptions`
  (`retry: 0`; a 403 simply hides the picker).
- `site/src/lib/workspace-creation.ts` — `ownerForSubmit` (empty/self ⇒ plain
  `POST /workspaces`; any other username ⇒ `POST /users/{user}/workspaces`;
  the owner never travels in the body) and `ownerPickerEntries` (drop the
  caller from the listing so the dedicated "Yourself" entry stays singular).
- `site/src/routes/(app)/workspaces/new/+page.svelte` and
  `site/src/routes/(app)/templates/[name]/new-workspace/+page.svelte` —
  owner `<select>` (default "Yourself"), hidden on available-owners error,
  submit button relabels while delegating, selection resets on template
  change, errors render inline (403/404/409 included).
- Tests: `site/src/lib/api/workspaces.test.ts` (+4 wire-style tests),
  `site/src/lib/workspace-creation.test.ts` (+4 pure-helper tests).

Server files owned: `crates/libredev-server/src/workspaces/{mod.rs,store.rs}`,
`crates/libredev-server/src/prebuilds/{claim.rs,handlers.rs}` (self-claim call
site), `crates/libredev-server/src/notify/service.rs` (recipient docs only),
`crates/libredev-types/src/workspaces.rs` + `openapi.rs` registration,
`crates/libredev-server/tests/delegated_workspace_create_pg.rs`.

## 8. Migration impact

**None.** No schema changes, no new tables/columns/indexes. The feature rides
existing structures: the live `(owner_id, lower(name))` unique index,
`user_configs.default_workspace_schedule`, `quota_policies`,
`prebuild_instances.claimed_by`, `audit_logs.additional_values`.

## 9. Final test counts (all green)

| Suite | Result |
| --- | --- |
| `delegated_workspace_create_pg` (new) | **7 / 7** |
| `workspace_authz_pg` (regression) | 13 / 13 |
| `workspaces_pg` (regression) | 21 / 21 |
| `prebuilds_pg` (regression) | 12 / 12 |
| `quota_pg` (regression) | 9 / 9 |
| `workspace_dormant_pg` (regression) | 2 / 2 |
| `libredev-server --lib` unit tests | 825 / 825 |
| `libredev-types` (all test targets) | 81 / 81 |
| `libredev-client --test client` (wiremock) | 29 / 29 (2 new) |
| site vitest (`workspaces.test.ts`, `workspace-creation.test.ts`, `queries/workspaces.test.ts`) | 29 / 29 (8 new) |
| `svelte-check` on site | 0 errors (pre-existing warnings only) |
| eslint + prettier on all touched site files | clean |

The 7 new PG tests cover exactly the required matrix: cross-organization,
custom-role delegation, restricted-PAT ceilings, target-template disclosure,
available-owner privacy, prebuild/schedule/quota ownership, audit/initiator,
per-owner name uniqueness, and self-service regression (forged body fields).

## 10. Pending surface/shared work (NOT in this lane — by design)

1. **Regenerate the OpenAPI snapshot**: `cargo run -p xtask -- openapi --write`.
   Until then `tests/openapi_inventory.rs` fails by design (the MANIFEST
   auto-classifies both new routes from `workspaces::routes()`; no manual
   manifest edit should be needed).
2. **Regenerate `site/types.gen.ts`** from the refreshed snapshot, then delete
   the hand-written `AvailableWorkspaceOwners` interface in
   `site/src/lib/api/workspaces.ts` in favor of the generated import.

No commits, pushes, or deploys were performed in this lane. Remaining
blockers for full surface clearance are only items 1–2 above.

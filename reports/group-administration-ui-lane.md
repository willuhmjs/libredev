# Group administration UI lane

## Implemented workflows

### Group detail

- `site/src/routes/(app)/groups/[name]/+page.svelte` displays the group avatar, slug, display name, source, member count, group id, and generic credit/day allowance.
- The previously empty membership placeholder is now a live `GET /groups/{group}/members` list with full user labels and ids. Loading, request-error, and no-member states use the shared accessible query-state UI.
- **Group settings** and **Manage members** link to the administration route without crossing organization boundaries.

### Identity and quota settings

- `site/src/routes/(app)/groups/[name]/settings/+page.svelte` provides labelled **Name**, **Display name**, and **Icon URL** inputs. The identity form uses a typed `updateGroupMutationOptions` Svelte mutation and sends only changed fields through `PATCH /groups/{group}`.
- Slug validation mirrors the server’s 1–64 letter/digit/underscore/dash rule. Empty display-name and icon values are sent as empty strings so they can be cleared. A successful rename navigates to the returned slug before refreshing the caches.
- A separate **Credits/day** form edits `quota_allowance_credits`. Blank or **Clear allowance** produces an explicit JSON `null`; `0` remains an explicit zero allowance; fractional, negative, and unsafe values are rejected locally. Deprecated millisecond fields are never converted or submitted by this UI.
- Identity, quota, and membership operations have pending controls, inline API/validation alerts, and saved status messages; organization/group query caches and the derived organization quota cache are invalidated after successful mutations.

### Membership

- The settings route loads the current full member set before enabling changes. **Add member** accepts a username or user id, resolves it through the existing user API, rejects users outside the selected organization, and adds the resolved id without dropping existing members.
- **Remove** asks for confirmation and removes only that user. Both add and remove call the existing `PUT /groups/{group}/members` replacement endpoint with the complete deduplicated `users` array, not a delta. The returned full user list is cached and membership/group-count queries are invalidated.
- The detail route remains read-only; all membership mutations are in settings.

### RBAC and deletion

- Concrete group `authorization/check` queries shape **Update** and **Delete** controls. A denied update shows an explicit read-only message and disables identity, quota, add, and remove controls; a denied delete explains the missing permission. These checks are only UI hints—server authorization is unchanged and remains authoritative.
- **Delete group** opens an accessible labelled dialog with **Cancel** and **Delete group** actions. Confirmation calls the typed delete mutation, invalidates group caches, reports success, and returns to the groups list. Delete API errors remain visible in the dialog.

## API, query, and test changes

- Added typed helpers in `site/src/lib/api/directories.ts` for group detail, partial update, delete, member list, and full-set member replacement.
- Added organization/group-scoped `groupKeys`, detail/member query factories, and typed update/replace/delete mutation factories in `site/src/lib/api/queries/directories.ts`.
- Added pure request-diff, quota, membership, and organization guard helpers in `site/src/lib/group-admin.ts`.
- Added focused coverage for identity/icon edits, add/remove/full replacement, quota set/clear/zero/invalid values, cache isolation, route wiring, delete confirmation, read-only states, and API validation errors.

## Verification

- `pnpm exec vitest run src/lib/group-admin.test.ts src/lib/api/directories.test.ts src/lib/api/queries/groups.test.ts src/lib/api/queries/organizations.test.ts 'src/routes/(app)/groups/[name]/route.test.ts' 'src/routes/(app)/groups/[name]/settings/route.test.ts'` — **6 files passed, 33 tests passed** (including the existing organization query-isolation regression tests).
- `pnpm exec svelte-check --tsconfig ./tsconfig.json` — **0 errors, 39 warnings**; remaining warnings are pre-existing Svelte deprecation notices in unrelated files.
- Focused `pnpm exec eslint ...` over all changed group/API/query/test files — **passed**.
- Focused `pnpm exec prettier --check ...` over all changed group/API/query/test files — **passed**.

## Generated-type and SDK handoff

- No generated files, OpenAPI surface, CLI files, Rust client endpoints, server code, or live systems were changed or accessed.
- The generated catalog already supplies `Group`, `GroupMembersRequest`, and `User`, and those types are reused. `UpdateGroupRequest` and `DeleteGroupResult` are handwritten mirrors in `site/src/lib/api/directories.ts` because the current generated catalog does not expose those DTOs.
- No SDK regeneration is required for this UI. If a later SDK generation adds the update/delete DTOs, reconcile these handwritten mirrors with the generated types in that separate generated-type lane; do not edit generated output as part of this lane.

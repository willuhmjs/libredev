# Workspace settings controls lane

## Implemented controls

### General settings

- Added an accessible **Workspace name** input with `for="workspace-name"`, naming help, and a **Rename workspace** submit button.
- Rename uses the existing `PATCH /workspaces/{id}` contract with a one-key `{ name }` body. Client validation mirrors `WORKSPACE_NAME_PATTERN` (1–64 characters, starting with a lowercase letter).
- An explicit `can_update: false` makes the input and button read-only and explains the missing Update grant. As with the existing workspace detail surface, an omitted optional `can_update` is not treated as a denial.
- Successful renames invalidate the shared workspace query root and navigate to the settings URL for the returned owner/name so the old name-based address is not left behind.
- Validation, API error, pending, and saved feedback remain inline with accessible alert/status roles.

### Schedule settings

- Preserved the existing autostart cron, autostop TTL, validation, loading, error, and saved states.
- Added an **Automatic updates** fieldset with two labelled radio choices:
  - **Never** — keep the current template version on future starts.
  - **Always** — use the template's active version on future starts when available.
- The choices submit the existing `automatic_updates` field through `PUT /workspaces/{id}/scheduling`; no parallel update-policy model was introduced. Schedule and update-policy changes can be saved together, while unchanged fields are omitted.
- Automatic-update radios are disabled when the caller lacks `can_update`, while the workspace is saving, or when `lock_updates` is true. The lock and unknown-policy states have explanatory help. Autostart/autostop locks remain independent.
- Prebuild-pool messaging now includes automatic-update overrides because the scheduling endpoint does not support them for unclaimed prebuilds.

## API and query changes

- Added `updateWorkspaceMutationOptions` in `site/src/lib/api/queries/workspaces.ts` for the existing workspace PATCH mutation.
- Added `invalidateWorkspaceQueries` to invalidate `workspaceKeys.all` after either settings mutation.
- Added pure request-diff, permission/lock, name-validation, and API-error presentation helpers in `site/src/lib/workspace-settings.ts`.

## Regression coverage

Added or extended tests for:

- exact rename PATCH bodies and URL encoding;
- `automatic_updates: 'never'` and `automatic_updates: 'always'` PUT bodies;
- malformed names, unchanged values, and rejection of the generated `unknown` fallback;
- locked and read-only policy behavior;
- workspace mutation factory wiring and missing-id failure;
- shared query-root invalidation;
- rename and scheduling API error envelopes, including field validation details;
- accessible control and preserved schedule-form wiring.

## Verification

- `pnpm exec vitest run src/lib/workspace-settings.test.ts src/lib/api/workspaces.test.ts src/lib/api/queries/workspaces.test.ts 'src/routes/(app)/@[owner]/[workspace]/settings/route.test.ts' src/lib/schedule.test.ts` — **5 files passed, 64 tests passed**.
- `pnpm run check` — **0 errors, 39 warnings in 18 files**; warnings are Svelte deprecation notices, including the existing `{@const}` patterns.
- Focused `pnpm exec eslint ...` over all changed settings/API/query/test files — **passed**.
- Focused `pnpm exec prettier --check ...` over all changed settings/API/query/test files — **passed**.
- `git diff --check` on the changed tracked settings/API/query files — **passed**.

## Generated-type follow-up and scope

No generated files or OpenAPI surface were edited. The generated `AutomaticUpdates` union is `'always' | 'never' | 'unknown'`; `unknown` is intentionally a read-only/unselected fallback and is never submitted as a choice. If the server enum later gains another editable value, regenerate the SDK types and update the radio choices/helper guard in that separate generated-type follow-up. The existing handwritten workspace API types already expose the fields used here, so no immediate generated-type change is required.

No CLI, server, Rust client endpoint, generated file, OpenAPI surface, or live system was changed or accessed.

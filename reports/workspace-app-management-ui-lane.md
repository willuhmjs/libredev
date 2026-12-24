# Workspace app management UI lane

## Implemented workflow

- Added handwritten Svelte wire mirrors for the server's local `RegisterBody`, `HealthcheckBody`, and `UpdateBody` in `site/src/lib/api/apps.ts`. The mirrors retain snake_case fields, optional/null PATCH semantics, the nested `group` clear operation, and the existing `App` response shape. The completed `app_host_token` interface and `mintAppHostToken` section were left unchanged.
- Added `site/src/lib/api/queries/apps.ts` with agent-scoped list/detail query keys, list/detail query factories, and typed create/update/delete mutation factories. Successful writes invalidate both app management queries and the workspace query family so the existing launch/embed projection refreshes too.
- Added `site/src/lib/workspace-app-management.ts` for pure draft initialization, validation, request diffs, permission hints, and API error presentation. Registration does not emit `share_level`, `group`, or `enabled`; those remain update-only server fields. Edit diffs omit unchanged fields, use `group: null` to clear a group, and use `{ "url": "" }` to clear a healthcheck rather than incorrectly using `null`.
- Added `site/src/lib/components/workspace-app-manager.svelte` with labelled create/edit forms for registration identity and declaration fields, sharing, healthchecks, icon/display name/tooltip, grouping, hidden visibility, open mode, and enablement. It includes agent selection, template-cap context, workspace Update/read-only hints, local validation, pending controls, inline API/validation errors, saved status, loading/error/empty states, and exact-slug delete confirmation.
- Enablement is deliberately a three-state edit action: **Keep current state**, **Enabled**, or **Disabled**. The current app response exposes health rather than a separate `enabled` field, so the UI does not guess that every `disabled` health value means an explicit disable (an app may simply have no healthcheck).
- The existing `apps/[slug]/+page.svelte` remains the default slim-window embed experience. A **Manage apps** action opens the manager; **Back to app** returns to the original iframe/offline/unavailable/command-app branches. No launch URL, host-token minting, or embed resolution logic was replaced.

## Server and authorization boundaries

- No server routes, handlers, response shapes, Rust client/types modules, lib registrations, generated files, or OpenAPI surface were changed.
- Template sharing caps are displayed as context from the existing template query; the server still checks the cap on every sharing update.
- Workspace RBAC is a UI hint only. An explicit `can_update: false` produces read-only controls and an explanation, while omitted permission metadata does not fabricate a denial. The server remains authoritative for read, update, sharing, and token-scope checks.
- The completed host-token contract and existing launch/embed behavior are preserved.

## Tests added (not executed)

- `site/src/lib/api/apps.test.ts` — list/detail/create/update/delete routes, exact request bodies, field validation envelopes, and host-token regression coverage.
- `site/src/lib/api/queries/apps.test.ts` — cache isolation, disabled queries, mutation wiring, missing-coordinate failures, and workspace/app invalidation.
- `site/src/lib/workspace-app-management.test.ts` — create/edit field coverage, slug/healthcheck/header validation, unchanged-field omission, group and healthcheck clearing, enablement actions, unknown enum refusal, RBAC hints, and API error details.
- `site/src/lib/components/workspace-app-manager.test.ts` — management form fields, loading/error/empty/read-only states, template-cap context, and delete confirmation/API-error wiring.
- `site/src/routes/(app)/@[owner]/[workspace]/apps/[slug]/route.test.ts` — manager mounting and preservation of the existing embed states.

## Validation required

Tests, compilation, type checking, linting, formatting checks, and live-system validation were **not run** because this task is write-only. Run the focused Vitest files above, then `svelte-check`, focused ESLint/Prettier checks, and the relevant existing app-launch/host-token regression tests before merging. Validation remains required.

## Files changed

- `site/src/lib/api/apps.ts`
- `site/src/lib/api/apps.test.ts` (new)
- `site/src/lib/api/queries/apps.ts` (new)
- `site/src/lib/api/queries/apps.test.ts` (new)
- `site/src/lib/workspace-app-management.ts` (new)
- `site/src/lib/workspace-app-management.test.ts` (new)
- `site/src/lib/components/workspace-app-manager.svelte` (new)
- `site/src/lib/components/workspace-app-manager.test.ts` (new)
- `site/src/routes/(app)/@[owner]/[workspace]/apps/[slug]/+page.svelte`
- `site/src/routes/(app)/@[owner]/[workspace]/apps/[slug]/route.test.ts` (new)
- `reports/workspace-app-management-ui-lane.md`

`site/src/lib/components/resource-agent.svelte` was not changed; the management workflow is mounted from the existing app route instead.

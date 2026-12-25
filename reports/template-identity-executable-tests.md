# Gate 153: executable template-identity test follow-up

## Scope and validation status

This is a WRITE ONLY test-coverage follow-up to gate 128. It adds executable Vitest coverage at the available Svelte SSR, pure identity-helper, query-option, and API-mutation seams. It does not change the gate-128 production repairs or add a production test seam. **Status: report filed / validation-pending / not cleared; full post-publish and `deleteOpen` browser interaction coverage remains pending.**

No cargo, rustc, pnpm, test, build, compilation, generator, formatter, migration, network, or live-system command was run. No commit, push, deploy, or OpenAPI/SDK generation was performed. Every test listed below is **written but not run**. The existing `site/vitest.config.ts` sets `environment: 'node'` and the available component tests use `svelte/server`; there is no DOM interaction runner in this harness. SSR markup and direct helper/API execution are therefore not represented as browser interaction coverage.

## Exact new test titles (all written, none run)

- `settings/variables/route.test.ts`: `renders the empty-list Edit template source href with organization and exact template ID`; `renders Edit source instead with the same resolved identity target`; `resolves the post-publish View version target through the real route and identity helpers`.
- `api/queries/templates.test.ts`: `uses the exact resolved ID in both the runtime cache key and GET target`; `disables unresolved or explicitly disabled lookups and isolates different IDs`; `executes update and delete options against the resolved row ID, never its name`; `refuses update and delete before any request when the resolved ID is missing`; `creates, waits for, and activates a published version through the resolved ID`.
- `settings/route.test.ts`: `executes the exact-name confirmation gate used by the resolved template`.

## Executable coverage added (not run)

### `site/src/routes/(app)/templates/[name]/settings/variables/route.test.ts` (new)

- **Empty-list Edit template source:** renders the actual variables `+page.svelte` with loaded template/version/empty-variable fixtures. It extracts the rendered anchor href and asserts the exact target `/templates/coder/versions/active-v1/edit?organization=org-a&template=tpl-a`, including URL pathname and both query parameters. The page's `$app/paths.resolve` and the real `withTemplateIdentity` helper are in the render path; the identity context and query results are mocked fixtures.
- **Edit source instead:** renders the actual populated-variable form and asserts the same exact resolved source-edit href, organization, and template ID. This is rendered HTML coverage, not a source-string search.
- **Post-publish View version target:** executes the real `resolve('/(app)/templates/[name]/versions/[num]', ...)` and `withTemplateIdentity(...)` with a published version fixture and asserts `/templates/coder/versions/published-v2?organization=org-a&template=tpl-a`.

The first two tests execute the actual page render. The third executes the actual route/identity helpers only: it does **not** execute the page's submit handler, set its private `published` state, render the post-publish branch, click the anchor, or perform browser navigation.

### `site/src/lib/api/queries/templates.test.ts`

- **`templateByIdQueryOptions`:** executes the options factory and query function with a mocked fetch. It asserts the runtime key `['templates', 'by-id', 'tpl-a']`, distinction from the by-name key and from another ID, enablement, and the exact `GET /api/v1/templates/tpl-a` target. It also checks undefined/empty/disabled lookups and per-ID cache isolation.
- **Resolved-ID update/delete mutations:** invokes the actual mutation functions with mocked fetch/CSRF fixtures. It asserts PATCH and DELETE requests target `tpl-a` (not the template name), the update body, the forced DELETE `?force=true` target, and both mutation keys. Missing IDs fail before fetch.
- **Resolved-ID publish flow:** invokes the actual `publishTemplateVersion` with mocked create/poll/activate responses and asserts the POST `/api/v1/templates/tpl-a/versions`, GET `/api/v1/versions/ver-new`, and PUT `/api/v1/templates/tpl-a/versions/active` sequence and activation body.

These are runtime option/API tests with mocked transport. They do not prove that a browser page passes its resolved ID into each call; that page wiring remains part of the browser handoff below.

### `site/src/routes/(app)/templates/[name]/settings/route.test.ts`

- Adds an executable call to the real `templateDeleteConfirmationMatches` helper for empty, case-changed, whitespace-changed, exact, and missing-name inputs. This covers the confirmation predicate, not the dialog's state transitions.
- The pre-existing gate-128 tests in this file remain **source-only** contracts for `deleteOpen`, open/reset, cancel, confirm, force, and error wiring. They are not counted as executable UI coverage.

## Still source-only or browser-validation-only

- The parent `templates/[name]/route.test.ts` source checks for all three variable-link wrappers remain source-only. The new SSR tests cover two rendered links; the post-publish link currently has direct helper coverage plus those source checks, not a full post-publish UI test.
- Actual `deleteOpen` open/reset, Cancel/Escape close, exact-name confirm handler execution, success close/invalidation/navigation, and failure/conflict-stays-open behavior are **not executed** by the new tests. The exact-name predicate and resolved-ID DELETE mutation are executable separately; the local Svelte state/handler composition still requires a DOM/browser runner or a separately authorized production test seam.
- Real organization-context resolution, organization switching, TanStack cache behavior in a mounted app, native dialog focus/Escape behavior, and screen-reader announcements remain browser-validation-only.

## Precise browser-validation handoff

1. Deep-link to a name shared by organizations A and B with `?organization=org-a&template=tpl-a`. On the empty-variable state, activate **Edit template source**; on the populated form, activate **Edit source instead**. Verify both land on the intended version/source editor with the same organization and exact template ID and never retarget to org B or a same-named replacement row.
2. Save/publish a variable update, then activate **View {published.name}**. Verify the post-publish render and subsequent navigation preserve `organization=org-a` and `template=tpl-a`, and that the destination resolves the original row. This specifically covers the branch not mounted by the SSR tests.
3. For deletion, verify opening resets old input/force state and sends no request; Cancel and Escape close without a request; a wrong name cannot confirm; exact-name confirmation sends DELETE to the resolved ID; a workspace 409 leaves the dialog open with its inline error and force escape hatch; forced confirmation uses `?force=true`; success alone closes, invalidates, and navigates to `/templates`. Include keyboard focus return and screen-reader name/error checks.
4. Inspect mounted-app network/cache behavior for direct by-ID reads and resolved-ID update/delete/publish calls, including an organization switch and a deleted/recreated same-name template.

## Later commands (not run here)

```sh
pnpm -C site test -- "src/routes/(app)/templates/[name]/settings/variables/route.test.ts" "src/routes/(app)/templates/[name]/settings/route.test.ts" "src/lib/api/queries/templates.test.ts"
pnpm -C site test
pnpm -C site check
pnpm -C site lint
pnpm -C site format:check
```

## Files changed

- `site/src/routes/(app)/templates/[name]/settings/variables/route.test.ts` (new)
- `site/src/routes/(app)/templates/[name]/settings/route.test.ts`
- `site/src/lib/api/queries/templates.test.ts`
- `reports/template-identity-executable-tests.md` (new)

No production Svelte page, production helper, generated file, package file, ledger, feature list, continuation file, or other route was edited by this lane.

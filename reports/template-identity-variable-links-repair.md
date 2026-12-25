# Gate 128: template identity and variable-link repair

## Scope and evidence

This is a WRITE ONLY repair of the confirmed gate-76 blockers. The current sources showed that `deleteOpen` existed only inside a line comment in template settings, while the delete functions and dialog read/wrote it. The variables page also had three name-addressed links that called `resolve(...)` directly instead of re-carrying the strict organization and template ID identity. The parent template route test did not load the variables page, so its bare-link checks could not catch those regressions.

No compiler, test runner, formatter, generator, migration, network/live system, commit, push, deploy, or OpenAPI/SDK generation command was run. All tests below are written but **not executed**.

## Exact repairs

- `site/src/routes/(app)/templates/[name]/settings/+page.svelte`
  - Split the commented declaration at current lines 211-214 into the existing three-line explanation followed by the executable declaration `let deleteOpen = $state(false);`.
  - No delete handler, confirmation rule, dialog binding, error/force handling, or navigation logic changed. Opening still clears the confirmation name and force flag; cancel still closes; success still closes before invalidation/navigation; failures still surface inline and leave the dialog open.
- `site/src/routes/(app)/templates/[name]/settings/variables/+page.svelte`
  - Wrapped the empty-list **Edit template source** href (current lines 201-211) in `identity.withIdentity(...)`, retaining the active version name/ID as `num`.
  - Wrapped the post-publish **View {published.name}** href (current lines 299-309) in `identity.withIdentity(...)`, retaining `published.name` as `num`.
  - Wrapped the form's **Edit source instead** href (current lines 321-331) in `identity.withIdentity(...)`, retaining the active version name/ID as `num`.
  - The existing `identity.withIdentity` implementation supplies both `organization` and the incoming exact `template` ID pin. No publishing, query, form, loading, error, empty, or animation behavior changed.

No production identity-helper or direct-ID API/query change was necessary.

## Focused tests written — not run

- `site/src/routes/(app)/templates/[name]/settings/route.test.ts`
  - Added source contracts requiring an executable, non-commented `deleteOpen` state declaration and the existing `<Dialog bind:open={deleteOpen}>` binding.
  - Added interaction contracts for open/reset, cancel/close, exact-name confirmation, successful close after the resolved-ID delete mutation, inline delete errors, and the workspace-conflict force checkbox/disabled rule.
- `site/src/routes/(app)/templates/[name]/route.test.ts`
  - Loads `settings/variables/+page.svelte` and includes it in the strict `useTemplateIdentity`/`identity.byName()` and resolving/no-organization checks.
  - Extends the bare-link refusal checks to both variable-page version detail and source-edit URL forms.
  - Identifies each of the three links by its visible source text and checks its route, `name`, `num`, and `identity.withIdentity(...)` wrapper, including the post-publish `published.name` navigation. It also pins the composable's use of both `context.organizationId` and `expectedTemplateId` for links and strict lookup.
  - Pins the existing direct template-ID query (`templateByIdQueryOptions`, its by-ID cache key, `getTemplate(templateId)`, and enablement) and resolved-ID settings delete/variables publish mutations.
  - Pins the variables page's existing loading, error, empty, resolving, missing-organization, and not-found copy.

These are source-level regression contracts, not a substitute for compilation, browser interaction, or network validation. Existing global reduced-motion CSS and all animation markup were left untouched.

## Required later validation

Run the authorized site validation commands:

```text
pnpm -C site check
pnpm -C site test
pnpm -C site lint
pnpm -C site format:check
```

Also perform a focused browser pass:

1. Open a name shared by templates in organizations A and B with an explicit organization A plus template ID pin. Verify empty-list source edit, post-publish version view, and **Edit source instead** all preserve both query parameters and remain on the same resolved row after publishing and organization switches.
2. Verify delete opens without mutating, resets prior input/force state, requires the exact name, closes on cancel, stays open with an inline error and force escape hatch on a workspace conflict, and closes only after successful deletion.
3. Verify existing direct template-ID reads and resolved-ID update/delete/publish requests still target their original IDs.
4. Verify loading/error/empty/missing-organization states remain perceivable and keyboard/screen-reader usable, and check the pages with `prefers-reduced-motion: reduce`.

## Files changed

- `site/src/routes/(app)/templates/[name]/settings/+page.svelte`
- `site/src/routes/(app)/templates/[name]/settings/variables/+page.svelte`
- `site/src/routes/(app)/templates/[name]/settings/route.test.ts`
- `site/src/routes/(app)/templates/[name]/route.test.ts`
- `reports/template-identity-variable-links-repair.md` (this report)

No generated file, site package file, other Svelte route, Rust file, ledger, feature list, continuation file, or other lane file was edited. All work remains uncommitted.

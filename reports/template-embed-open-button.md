# Template embed / open-button workflow

## Scope

This lane adds the template-authoring side of an **Open in LibreDev** button. It does not add an API route, change the CLI/client registration surface, alter generated types, or modify the gate-76 identity modules.

The behavioral reference in `/home/will/git/coder` was consulted only for the manual/automatic and test-navigation concepts. The implementation and SVG here are independent LibreDev work; no Coder implementation or button asset was copied. The Coder `LICENSE.enterprise` terms were respected.

## Files changed

- `site/src/routes/(app)/templates/[name]/+layout.svelte`
  - Adds the **Embed** tab using the existing `identity.withIdentity(tab.path)` navigation path.
- `site/src/routes/(app)/templates/[name]/embed/+page.svelte`
  - New organization-aware route using `useTemplateIdentity` and `identity.byName()`.
  - Loads the active version's parameter schemas and reuses `createParameterEvaluator` / `createEvaluationTransport` for debounced live validation.
  - Resets evaluator state and parameter values when the resolved organization/template/version changes.
  - Provides accessible template, parameter-loading, and no-active-version states.
- `site/src/routes/(app)/templates/[name]/embed/embed-view.svelte`
  - New manual/automatic mode controls, parameter form, manual-only Test action, button preview, Markdown copy action, and readonly manual-copy fallback.
  - Exposes evaluation progress with `role="status"`, evaluation failures with `role="alert"`, and warnings with an aria-live diagnostic region.
- `site/src/routes/(app)/templates/[name]/embed/embed.ts`
  - New pure URL, Markdown, parameter-filtering, and clipboard helpers.
  - Generated destinations use the resolved row's canonical `organization_id` and `id`, rather than a same-named row from another organization.
  - URLs contain `organization`, `template`, `mode`, and `param.<name>` values. Existing destination queries/fragments and origin userinfo are not inherited.
  - Sensitive, ephemeral, and credential-like parameter values are excluded. Ambient credential query keys are also removed from Markdown destinations.
  - `testEmbedButtonUrl` overrides every selected mode to `mode=manual`; the embed page contains no workspace-create mutation.
- `site/src/routes/(app)/templates/[name]/embed/embed.test.ts`
  - Tests organization/template URL generation, cache-key and organization-switch isolation, live evaluator input updates, manual/automatic modes, forced-manual testing, Markdown generation, clipboard success/fallback, explicit empty values, and credential non-embedding.
- `site/src/routes/(app)/templates/[name]/embed/embed-view.test.ts`
  - Server-renders the view to check mode/test/asset alt text and accessible loading, error, and diagnostic states.
- `site/src/routes/(app)/templates/[name]/embed/route.test.ts`
  - Checks the layout tab, strict identity/evaluator wiring, absence of create mutations, and accessible/manual-copy source contracts.
- `site/static/open-in-libredev.svg`
  - New LibreDev-owned static button with an SVG title/description. The view supplies `alt="Open in LibreDev button"` to the rendered image; copied Markdown uses the link text `Open in LibreDev`.
- `reports/template-embed-open-button.md`
  - This report.

## URL and destination handoff

The generated button targets the existing resolved route:

```text
/templates/<template-name>/new-workspace?organization=<organization-id>&template=<template-id>&mode=<manual|auto>&param.<name>=<value>
```

The `template` parameter is an exact id pin, while `organization` is the resolved row's organization id. This preserves the gate-76 strict name lookup and prevents a same-named template in another organization from being selected. ID-addressed routes and the existing query-cache implementation were not changed.

**Destination integration remains a focused validation item:** this owned file set does not edit the gate-76 `new-workspace` page. The later navigation check must confirm that the existing creation flow consumes `mode` and `param.*` as intended, especially for automatic mode; the authoring route itself never creates a workspace during Test.

## Static-asset handoff

`site/static/open-in-libredev.svg` is delivered through SvelteKit's existing `static/` asset directory at `/open-in-libredev.svg`. The copied Markdown uses an absolute deployment-origin asset URL. No server route, OpenAPI entry, generated file, or `libredev-config` change is required. After the later build, verify that the static asset is present in the deployed output alongside the other `site/static` files.

No gate-76 identity-module edit was necessary.

## Tests written — not executed

Per the write-only instruction, no compiler, generator, test runner, formatter, migration, deployment, or live-system command was run.

Required later validation:

1. `pnpm -C site check`
2. `pnpm -C site test`
3. `pnpm -C site lint`
4. `pnpm -C site format:check`
5. Focused embed navigation/copy contracts:
   - deep-link a colliding template name in organization A while organization B is active;
   - switch organizations and verify the resolved row, cache key, and generated URL do not cross organizations;
   - select Automatic and verify Test still opens `mode=manual` and creates nothing automatically;
   - edit parameters and verify live validation updates the test/Markdown values;
   - verify clipboard success and manual textarea fallback;
   - verify sensitive/credential-like values and ambient URL credentials never appear in copied Markdown;
   - verify `/open-in-libredev.svg` is served with the accessible preview alt text.

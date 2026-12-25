# Template embed destination integration

## Classification

**Confirmed static integration bug; destination-side fix written; runtime validation remains required.** This was not a false positive. Gate 93 generates destinations of the form:

```text
/templates/<template-name>/new-workspace?organization=<organization-id>&template=<template-id>&mode=<manual|auto>&param.<name>=<value>
```

Its Markdown helper puts that absolute, same-origin destination in the copied button link and uses `/open-in-libredev.svg` for the image. Before this review, the destination page used the gate-76 strict template lookup but did not read `mode` or any `param.*` key. Consequently, manual links did not prefill their values and automatic links did not implement the advertised creation flow. The destination now consumes the handoff without changing the gate-93 or gate-76 modules.

No compiler, test runner, formatter, generator, migration, deployment, commit, or push was run. The tests below are written, not executed.

## Evidence reviewed

- `site/src/routes/(app)/templates/[name]/embed/embed.ts`
  - Requires canonical organization and template IDs and emits `organization`, `template`, `mode`, and `param.<name>`.
  - Clears inherited destination queries/fragments and origin userinfo.
  - Omits sensitive, ephemeral, and credential-like parameter values; Markdown sanitization also removes credential-like ambient query keys.
  - `testEmbedButtonUrl` forces `mode=manual`, including when the author selected `auto`.
- `site/src/routes/(app)/templates/[name]/embed/embed-view.svelte` and `embed/+page.svelte`
  - The Test action calls the forced-manual helper and opens a link; the authoring page has no workspace-create mutation.
  - The authoring page uses the existing live parameter evaluator and exposes evaluation errors/warnings.
- `site/src/lib/template-identity.svelte.ts`, `template-identity.ts`, and `api/queries/templates.ts`
  - `organization` selects the organization and `template` pins the exact row.
  - `identity.byName()` performs the organization-scoped, exactly-one-match lookup and rejects an ID-pin mismatch.
  - `templateKeys.byName(name, organizationId, expectedTemplateId)` includes organization and ID pin in the cache key.
- The destination's original creation path issued mutations only from its form submit handler and used the resolved row's `id`; it had no `mode`/`param.*` consumption.

## Destination changes

### Mode and parameter mapping

- Added destination-local parsing for `mode=manual|auto`, optional automatic `name`, and `param.<name>` values.
- Missing or invalid/ambiguous mode fails closed to manual mode with an accessible diagnostic. Duplicate modes, duplicate parameter values, and missing parameter names are reported without reflecting their values.
- Explicit empty values are preserved. Values are applied only after the resolved template/version schemas arrive, then submitted through the existing `creationParameterOverrides` and live evaluator path.
- Unknown, sensitive, ephemeral, and credential-like URL parameters are omitted and diagnosed. Destination parsing uses prototype-free value maps and does not log the source query.
- Manual mode retains the ordinary reviewable creation form with the supplied safe values.
- Automatic mode shows a confirmation panel. It does not mutate on navigation, evaluation, or organization changes. Only the explicit **Confirm and create** button calls the shared creation function. **Review and edit instead** abandons automatic mode without a mutation.
- Gate 93 does not emit a workspace `name`; the destination accepts an optional `name` and, for automatic links without one, generates a valid `workspace-<suffix>` name for review in the confirmation panel. The name is shown before confirmation and invalid supplied names are not reflected as a usable name.
- The automatic path preserves the ordinary default-preset selection without overriding a manual Custom choice. Evaluation errors, warnings, pending state, and transport failures are visible while the form is hidden; embed evaluation pending/failure blocks creation.

### Identity, switching, links, and credentials

- The destination continues to use `useTemplateIdentity` and `identity.byName()`; creation still uses the resolved row's `tpl.id`, never a name-based fallback.
- Destination-owned values and automatic state reset when the resolved organization/template/source identity changes. The automatic path also checks that the resolved row still matches the active organization before confirmation. As gate 76 specifies, an explicit `organization` deep link continues to win over the persisted switcher choice; the reset occurs when the resolved identity actually changes.
- The versions back link now re-carries gate-76 identity instead of dropping it. Other back/cancel links continue through `identity.withIdentity`, which carries organization/template identity but not the embed parameter query.
- No destination link, log statement, or new evaluation error reflects the raw source query. Sensitive/credential-like values are filtered again at the destination rather than relying only on the authoring route.
- Existing direct-route behavior and accessible resolving, missing-organization, query loading/error, empty-version, and diagnostic states remain in place. No gate-76 identity module, direct-ID route, generated type, OpenAPI surface, CLI/client, authorization core, boot, migration, or other active-lane file was edited.

## Focused tests written — not executed

`site/src/routes/(app)/templates/[name]/new-workspace/route.test.ts` contains focused contracts for:

1. Actual gate-93 URL/Markdown generation and the destination's mode/`param.*` receiving contract.
2. Forced-manual Test navigation, absence of authoring create mutations, and the destination effect/mutation boundary.
3. Explicit automatic confirmation and the absence of effect-driven creation.
4. Malformed/ambiguous input diagnostics and evaluator error/warning regions.
5. Organization/template cache-key isolation and destination state reset.
6. Sensitive/ephemeral/credential filtering in both generated links and destination guards.
7. Strict identity, existing form/mutation wiring, and accessible states.

The URL/Markdown and cache-key assertions use the real helpers. The Svelte assertions are source-contract checks, not a substitute for a browser/network test; in particular, the later runtime pass must prove that the forced-manual Test link produces no mutation request and that automatic creation occurs only after confirmation.

## Required later validation

Run all of the following; none was run during this write-only review:

1. `pnpm -C site check`
2. `pnpm -C site test`
3. `pnpm -C site lint`
4. `pnpm -C site format:check`
5. Focused embed navigation/copy contracts:
   - open a colliding template name in organization A while B is active and verify the organization/template ID pin;
   - switch organizations and verify resolved row, cache key, parameters, and generated destination do not cross organizations;
   - select Automatic, verify Test still opens `mode=manual`, and verify the Test network activity contains no workspace-create mutation;
   - verify automatic mode creates nothing on navigation/evaluation and creates only after **Confirm and create**;
   - edit parameters and verify live evaluation, errors, warnings, and copied values update;
   - verify malformed/duplicate parameters produce safe diagnostics and cannot trigger an ambiguous automatic create;
   - verify clipboard success/manual fallback and that sensitive, ephemeral, credential-like, ambient, userinfo, and Markdown-added credentials do not appear in copied links or error/log output;
   - verify `/open-in-libredev.svg` and the accessible preview/copy contracts.

## Files changed

- `site/src/routes/(app)/templates/[name]/new-workspace/+page.svelte`
- `site/src/routes/(app)/templates/[name]/new-workspace/route.test.ts` (new)
- `reports/template-embed-destination-integration.md` (this report)

The destination page already contained uncommitted gate-76 work before this review; those changes were preserved. All work remains uncommitted. Compilation and tests are still required.

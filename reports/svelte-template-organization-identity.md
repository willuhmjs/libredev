# Template organization identity on name-addressed routes

Template names are unique per organization only
(`templates_org_name_active ON templates (organization_id, lower(name))` in
`crates/libredev-db/migrations/0001_baseline_core.sql`), while
`GET /templates` without a filter spans every organization the caller
belongs to. Before this change every `/(app)/templates/[name]/...` route
resolved its row with a first-match scan over that cross-organization list,
so a name collision could silently show, edit, or mutate the wrong
organization's template. This lane now carries organization identity through
every by-name navigation and resolves names strictly.

## What changed

- `site/src/lib/template-identity.ts` (new, pure)
  - `resolveTemplateName(items, name)`: exactly-one case-insensitive match
    over an organization-scoped listing; `not-found` and `ambiguous` are
    first-class outcomes — there is no first-match path anywhere.
  - `templateIdentitySearch` / `withTemplateIdentity`: carry identity on
    links as `?organization=<id>` (the same deep-link override
    `stores/organization.svelte.ts` already validates) plus `?template=<id>`
    when the navigation source knows the exact row.
- `site/src/lib/template-identity.svelte.ts` (new, route-bound)
  - `useTemplateIdentity(me)`: organization from `?organization=` → persisted
    switcher selection → membership fallback (exactly
    `useOrganizationContext`, so org switching keeps working and deep links
    win); reads the `?template=` pin; exposes `resolving`/`missing`
    pre-query states and identity-preserving `search`/`withIdentity`.
- `site/src/lib/api/queries/templates.ts`
  - `templateKeys.byName(name, organizationId, expectedTemplateId = '')`:
    organization id (and id pin) are part of the cache key, so same-named
    templates in different organizations never share a cache entry.
  - `templateByNameQueryOptions(name, organizationId, options?)`: queries
    `listTemplates(organizationId)` (`GET /templates?organization=<id|slug>`,
    server-scoped), then requires exactly one match — 404 `NOT_FOUND` on
    zero, 409 `AMBIGUOUS_TEMPLATE_NAME` on a duplicate listing (fail closed,
    never picks a row), 409 `TEMPLATE_IDENTITY_MISMATCH` when the resolved
    row differs from the pinned `?template=` id (deleted-and-recreated
    template), 400 `ORGANIZATION_REQUIRED` if invoked without an
    organization. Disabled until name and organization are known.
  - Dependent keys (versions/variables/presets/source/schedule) stay keyed
    by globally-unique template/version ids — collision-safe by construction
    once `byName` resolves strictly; mutations already target `template.id`.
- Template lane pages (`templates/[name]/...`)
  - Overview, docs, versions, version detail, version source edit, insights,
    settings (general/variables/prebuilds/permissions), settings layout, and
    new-workspace all resolve via `identity.byName()` — no direct
    `templateByNameQueryOptions(name)` call remains on the lane.
  - Every in-lane link re-carries identity: layout tabs and settings
    sections go through `identity.withIdentity`, version links, the rename
    redirect, workspace-creation entry/back links, and the post-publish
    links included.
  - Accessible states before/around the query: `identity.resolving` renders
    a `role="status"` loading line, `identity.missing` renders a "No
    organization selected" empty state (query stays disabled — no perpetual
    spinner, no wrong row), and not-found copy now reads "No template with
    this name exists in the selected organization". Prebuilds pages
    suppress the id-gated pool queries' loading/empty flags until the
    template resolves and banner the unavailable case.
- Entry links pin the row they came from
  - Templates list: rows gained an Organization column
    (`organizationsQueryOptions` + `organizationLabel`) and row links carry
    `?organization=<tpl.organization_id>&template=<tpl.id>`.
  - Workspace detail and workspaces list: the template link carries
    `ws.organization_id` + `ws.template_id` from the workspace record.
  - `templates/new` and `templates/new/builder` post-create landings carry
    the new row's organization and id.
  - ID-addressed routes (`/templates/<id>` links via other surfaces,
    workspace links) are untouched — they never had this ambiguity.
- Org switching: unchanged by design. The switcher updates an existing
  `?organization=` in place, so a template page follows the switch (new
  query key, new lookup) and a deep link continues to win while present.

## Tests (written, not executed)

- `site/src/lib/template-identity.test.ts` (new): strict resolution
  (case-insensitive/trimmed, no prefix match), `not-found` vs `ambiguous`
  (duplicates fail closed instead of picking the first), and link/param
  builders (`?organization=`, `&template=`, existing-query merging,
  encoding).
- `site/src/lib/api/queries/templates.test.ts`: two orgs sharing the name
  `coder` — org-scoped request URL, right row per org, no cross-org
  fallback, 404/409-ambiguous/409-mismatch/400 envelopes, `enabled` gating,
  and cache-key isolation (`byName` per org, pinned vs unpinned, dependent
  + mutation keys by id).
- `site/src/routes/(app)/templates/[name]/route.test.ts` (new): all lane
  sections resolve through `useTemplateIdentity` + `identity.byName()` with
  no bare `templateByNameQueryOptions(` call or identity-free link left;
  tabs, workspace-creation entry, rename redirect, and back links re-carry
  identity; honest resolving/no-organization states.
- `site/src/routes/(app)/templates/route.test.ts` (new): list rows show
  their organization and pin org+id; workspace views and post-creation
  landings carry org+id; the old identity-free link forms must not return.

## Validation still required (not run per task constraints)

- `pnpm -C site check`, `pnpm -C site test`, `pnpm -C site lint`, and
  `pnpm -C site format --check` (the new markup should be prettier-clean but
  verify, especially the wrapped `new-workspace` body).
- E2E TypeScript checks (`e2e/tests/site-contract.spec.ts` navigates
  `/templates/<name>/new-workspace` without the new params — flows still
  resolve through the active-organization fallback, but confirm).
- Focused runtime pass worth doing once tests can run: deep-link into a
  colliding name in org A while the switcher sits on org B; switch orgs on
  an open template page; rename inside org A with a same-named template in
  org B.

## Handoff notes

- No server, OpenAPI, generated (`types.gen.ts`), boot, libredev-config, or
  migration changes were needed: `GET /templates?organization=` already
  scopes exactly, and all writes ride template ids. Nothing for gate 75
  (CLI) or gate 77 (server workspaces / client endpoints).
- `/home/will/git/coder` was consulted for the org-qualified-route
  behavior only; no code copied (see `LICENSE.enterprise` handling).
- Unrelated in-progress changes exist in this working tree from other lanes
  (`crates/libredev-cli/*`, `crates/libredev-client/*`,
  `reports/delegated-workspace-create-lane.md`); this lane did not touch
  them. An automatic checkpoint commit absorbed part of this lane's work
  before this session continued; the remainder is uncommitted and no
  commits were made here.

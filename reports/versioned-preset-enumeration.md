# Versioned preset enumeration

## What changed

- `crates/libredev-server/src/prebuilds/handlers.rs`
  - Added the nested route
    `GET /templates/{template_id}/versions/{version_id}/presets`
    (`list_version_presets`) while retaining the active-version route
    `GET /templates/{template_id}/presets` (`list_presets`) byte-identical in
    behavior for compatibility (delivered SDK, CLI, and pre-dated callers).
  - Both routes reuse the same store query (`store::list_presets_for_version`)
    and the same `preset_dto`; the version route first verifies the
    (template, version) binding through `store::version_belongs_to_template`
    and answers the route's `404` for foreign pairs, unknown ids, and
    malformed id segments — existence is hidden identically to every sibling
    read, never `403`.
  - Authorization is exactly the active-version route's: template `Read`
    through the shared scoped authorizer (`authorize_template_action`, the
    `templates::lifecycle::authorize_template` mirror), so resolved role
    grants intersected with the credential's PAT resource allow-list, the
    creator floor, and template ACLs all apply unchanged. Reads carry no
    token scope, matching sibling template GETs.
  - Reads never conflict: a template without an active version, a version
    without presets, or a version whose import has not settled all answer
    `200 []`. Import-state gates stay where they belong (create preflights).
- `crates/libredev-server/src/prebuilds/store.rs`
  - `list_presets_for_version` is the version-generic enumeration both routes
    share (it always keyed on the version id; the docs now name both
    callers). Added `version_belongs_to_template`: the pair-keyed binding
    proof (`SELECT ... WHERE id = $1 AND template_id = $2`), so the raw
    version id alone is never authoritative. `template_versions` rows are
    immutable and never soft-deleted, so no lifecycle filter applies.
- `crates/libredev-client/src/presets.rs` (new) + `src/lib.rs` registration
  - `Client::template_version_presets(template_id, version_id)` calls the
    nested route and decodes the shared `TemplatePreset` array. The
    active-version call stays `Client::template_presets` in the general
    endpoints lane, untouched. `lib.rs` gained only `pub mod presets;`.
- `crates/libredev-cli/src/cli.rs` and `src/lib.rs`
  - `templates presets <template>` gained `--template-version <VERSION>`
    (name or id). With it, the CLI resolves the version through the template's
    versions list (`resolve_version_id`) and enumerates the version-scoped
    route; without it the active-version compatibility route remains the
    default. Help output lists the flag under `templates presets`.
- `site/src/lib/api/prebuilds.ts`
  - `listTemplateVersionPresets(templateId, versionId)` for the nested route
    (ids URI-encoded); `listTemplatePresets` retained for the active route.
- `site/src/lib/api/queries/templates.ts`
  - `templateKeys.versionPresets(templateId, versionId)` keys presets by
    template AND version, so a pinned version's listing can never be served
    from (or poison) the active version's cache entry.
    `templateVersionPresetsQueryOptions(templateId, versionId)` is disabled
    while either id is missing. `templatePresetsQueryOptions` (keyed by
    template alone, active route) is retained for existing callers and the
    un-pinned default enumeration.
- Both creation pages — `site/src/routes/(app)/workspaces/new/+page.svelte`
  and `site/src/routes/(app)/templates/[name]/new-workspace/+page.svelte`
  - Preset selection now follows the *built* version:
    `buildVersionId = workspaceVersionForSubmit(...) || active_version_id`,
    and the picker is fed by `templateVersionPresetsQueryOptions(templateId,
    buildVersionId)`. Every selectable succeeded version — older pinned
    versions included, for template managers — offers its own preset picker;
    non-managers stay on the active version and see the active preset list.
  - Switching the version (or template) clears `selectedPresetId`, so a
    preset id can never travel across versions; the submitted `preset_id` is
    valid for the create by construction because the picker only lists the
    built version's presets.

## Route semantics (pinned by tests)

- Both routes answer the same `TemplatePreset[]` shape, ordered by name then
  id; `default_values` are the preset's parameter pins; `is_default` marks at
  most one preset per version; `updated_at` mirrors `created_at` (preset rows
  are created immutable).
- The (template, version) pair is the key. A version of another template
  under a readable template answers `404` (`NOT_FOUND` envelope), identical
  to an unknown version id; an unreadable template answers `404` before any
  version lookup matters.
- Restricted PATs ride the same ceilings on both routes: an allow-list
  covering the template reads both; an allow-list pinned to an unrelated id
  is the existence-hiding `404` on both, intersecting even the creator floor.
- Active-route compatibility: for the active version the nested route's body
  equals the compatibility route's exactly, and every pre-dated caller path
  (no-version CLI call, `Client::template_presets`,
  `templatePresetsQueryOptions`) is unchanged.

## Tests added (NOT executed — see Verification)

- `crates/libredev-server/tests/templates_presets_pg.rs`
  - `version_presets_enumerate_any_bound_version`: active-route parity,
    cross-version isolation (older version lists only its own preset;
    sibling-template presets never join the listing), empty bound version →
    `200 []` (including a freshly seeded preset-less older version),
    foreign template/version pair → `404`, unknown/malformed ids → `404`,
    outside-the-org caller → `404`.
  - `version_presets_respect_restricted_read_pats`: allow-listed PAT reads
    both routes; foreign-allow-list PAT gets the hiding `404` on both.
- `crates/libredev-client/tests/preset_version_contracts.rs` (new): exact
  request (path + bearer header, `expect(1)`) on the nested route; empty
  array on both routes; foreign pair decodes as the typed `NotFound` error,
  never a fabricated `403`.
- `crates/libredev-cli/tests/cli.rs`: default `templates presets` hits only
  the active route; `--template-version v2` resolves the name through
  `/templates` + `/templates/{id}/versions` and hits exactly the nested
  route (active route never mounted); help/usage snapshot includes the flag.
- `site/src/lib/api/queries/templates.test.ts`: key is
  `['templates','presets',templateId,versionId]`, exact fetch URL, disabled
  without both ids, distinct cache entries per version, empty listing stays
  `[]`; compatibility options keep the template-only key and active URL.
- `site/src/lib/api/prebuilds.test.ts`: exact encoded URL for
  `listTemplateVersionPresets`, empty array, foreign-version `404` surfaces
  as `ApiError`.

## Handoffs left (not owned here)

- **OpenAPI surface/inventory** (untouched per lane boundaries):
  `/templates/{template_id}/versions/{version_id}/presets` is mounted but not
  yet advertised. `openapi.json` and the snapshot generator
  (`crates/xtask/src/surface.rs`, prebuilds section) document only
  `/templates/{template_id}/presets`. Until registered, the inventory parity
  test (`crates/libredev-server/tests/openapi_inventory.rs`, which diffs
  mounted routes against the snapshot) will report the path in
  `missing_from_snapshot`. Exact entry to add next to the active route in
  `surface.rs` (then regenerate the snapshot):
  ```rust
  Op {
      method: "get",
      path: "/templates/{template_id}/versions/{version_id}/presets",
      summary: "List the parameter presets of one template version",
      public: false,
      req: Req::None,
      ok: Success::json("200", Res::Arr(&Res::Ref("TemplatePreset"))),
      query: &[],
  },
  ```
- **DTO**: none new. The route reuses the existing `TemplatePreset` schema
  (`crates/libredev-types/src/templates.rs`), which already carries
  `template_version_id`, so no DTO handoff is required.

## Files

- `crates/libredev-server/src/prebuilds/handlers.rs`
- `crates/libredev-server/src/prebuilds/store.rs` (version binding proof only)
- `crates/libredev-client/src/presets.rs` (new)
- `crates/libredev-client/src/lib.rs` (`pub mod presets;` only)
- `crates/libredev-cli/src/cli.rs`
- `crates/libredev-cli/src/lib.rs`
- `site/src/lib/api/prebuilds.ts`
- `site/src/lib/api/queries/templates.ts`
- `site/src/routes/(app)/workspaces/new/+page.svelte`
- `site/src/routes/(app)/templates/[name]/new-workspace/+page.svelte`
- `crates/libredev-server/tests/templates_presets_pg.rs`
- `crates/libredev-client/tests/preset_version_contracts.rs` (new)
- `crates/libredev-cli/tests/cli.rs`
- `site/src/lib/api/prebuilds.test.ts`
- `site/src/lib/api/queries/templates.test.ts`
- `reports/versioned-preset-enumeration.md` (this file)

Not touched (other lanes): `prebuilds/reconciler.rs`, `prebuilds/metrics.rs`,
`prebuilds/claim.rs`, `prebuilds/reinit.rs`, authorization core, OpenAPI
surface/inventory, generated files (`openapi.json`, `types.gen.ts`).

## Verification

Validation is still required: this lane was write-only — no build, compile,
or test command was executed. Pending validation includes
`cargo test -p libredev-server --test templates_presets_pg` (needs the PG
harness), the client/CLI wiremock tests, `pnpm vitest` for the site query and
API tests, and `cargo run -p xtask` snapshot regeneration once the OpenAPI
handoff above lands (the inventory parity test will flag the new route until
then).

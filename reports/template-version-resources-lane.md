# Template version Resources lane

## Owned implementation

- Added `GET /api/v1/versions/{version_id}/resources` and the nested compatibility
  alias `GET /api/v1/templates/{template_id}/versions/{version_id}/resources` in
  `crates/libredev-server/src/templates/control.rs`. The nested form rejects a
  mismatched template id before reading the import payload.
- Added `crates/libredev-server/src/templates/resources.rs`, which decodes the
  version's own `CompletedTemplateImport` terminal payload on demand. It projects
  start/stop resources, agents, apps, scripts, log sources, and metadata into the
  existing `libredev_types::resources::Resource` / agent / app wire types. No
  workspace or build rows are created and no build-detail resource code changed.
- The route uses the existing `authorized_version(..., Action::Read)` path, including
  the `read` token scope and template role/ACL/owner-floor RBAC. Missing or
  cross-organization versions remain existence-hiding 404s. Version/template and
  version/job organization mismatches are also rejected as 404. An unfinished import
  returns 400; a missing version/job binding returns 404.
- Sensitive resource and agent-targeted metadata is rendered as `[redacted]`.
  Nonempty agent environment values are rendered as `***REDACTED***`, matching the
  Coder declaration-read behavior; keys remain visible. Null metadata is omitted.
- Provider UUIDs are preserved; Terraform string addresses and missing ids are
  converted to deterministic UUIDv5 projection ids, so repeated reads are stable
  without persisting synthetic workspace rows.
- Added `crates/libredev-server/tests/templates_version_resources_pg.rs` covering
  projection, masking, start/stop and agent/app mapping, cross-template isolation,
  pending/unknown versions, token scope and resource allow-lists, template-read
  grants, and cross-org denial.
- Added pure projection/masking unit tests in `templates/resources.rs`.

## Resources tab and client

- Added `getTemplateVersionResources` and a version resources query key/options in
  `site/src/lib/api/templates.ts` and `site/src/lib/api/queries/templates.ts`.
- Added reusable `resource-list.svelte` and `resource-agent.svelte` display components,
  plus `template-version-resources.svelte` for loading/error/empty states.
- Added Details/Resources tabs to
  `site/src/routes/(app)/templates/[name]/versions/[num]/+page.svelte`. The resource
  query is enabled only while the Resources tab is active; existing details, logs,
  dry-run, archive, and edit behavior remains intact.
- Added API, SSR component, and route-contract tests:
  `site/src/lib/api/templates.test.ts`,
  `site/src/lib/components/template-version-resources.test.ts`, and
  `site/src/routes/(app)/templates/[name]/versions/[num]/route.test.ts`.

## Shared-file coordination / preserved work

- `crates/libredev-server/src/templates/mod.rs`: only added the crate-private
  `resources` module declaration.
- `crates/libredev-server/src/templates/control.rs`: only added the resources route
  and its thin authorized handler; the file was already untracked concurrent control
  lane work and all other content was preserved.
- `crates/xtask/src/surface.rs`: added the flat and nested mounted operation rows
  with the existing `Resource` response schema. No generated `openapi.json` or
  `types.gen.ts` was edited or regenerated, as requested.
- The version page, template API, and query files already contained concurrent
  changes; edits were targeted and those changes were preserved.

## Verification (2026-12-23)

Passed:

- `cargo test -p libredev-server --lib templates::resources` — 4/4.
- `cargo test -p libredev-server --test templates_version_resources_pg` — 2/2.
- `cargo test -p libredev-server --test templates_control_pg` — 5/5.
- `pnpm vitest run` — 103 files / 1114 tests passed (including the targeted API/UI/route tests).
- `pnpm check` — 0 errors (33 pre-existing warnings in other files).
- ESLint on all owned site files, Prettier check, and `git diff --check` — clean.

Broader checks with unrelated concurrent-work drift:

- `cargo test -p libredev-server --lib templates::` — 75 passed, 1 failed in the
  pre-existing `classic_variables_redact_secrets_and_inherit_into_new_versions`
  handler test because its `main.tf` fixture is rejected by the concurrent dynamic
  parameter parser. This lane did not edit that handler or parser.
- `cargo test -p libredev-server --test openapi_inventory` — 3 passed, 1 failed:
  the generated snapshot does not yet contain the new resources routes (and already
  has other lanes' missing routes). Central OpenAPI regeneration remains for the
  parent; it was intentionally not run here.
- `cargo clippy -p libredev-server --lib` completes with the repository's existing
  warning set; no unrelated warnings were suppressed or changed.

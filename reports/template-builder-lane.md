# Template Builder lane — shared-file touches

Configuration-gated Template Builder (Coder-parity lane): Rust catalog +
compose endpoints (`/api/v1/templates/builder/{bases,modules,compose}`) and
the Svelte wizard at `/templates/new/builder`. Composed archives publish
through the existing upload/import path; the feature is fail-closed behind
`template_builder_enabled` (default false) and 404s (existence-hiding) while
off.

## Files owned by this lane (new)

- `crates/libredev-server/src/templates/builder.rs` (+ `builder/tests.rs`)
- `crates/libredev-server/src/templates/builder/assets/**` (base + module .tf)
- `site/src/lib/api/template-builder.ts` (+ `.test.ts`)
- `site/src/lib/template-builder.ts` (+ `.test.ts`)
- `site/src/routes/(app)/templates/new/builder/+page.svelte`

## Shared files touched (coordinate before editing)

- `crates/libredev-config/src/lib.rs` — added
  `Deployment::template_builder_enabled: bool` (field + `Default` +
  `template-builder-enabled` / `LIBREDEV_TEMPLATE_BUILDER_ENABLED` binding).
- `crates/libredev-server/src/meta.rs` — one
  `safe_option("template_builder_enabled", …)` entry in
  `deployment_config_view`.
- `crates/libredev-server/src/templates/mod.rs` — `pub mod builder;` +
  re-export of `build_archive` from `archive`.
- `crates/libredev-server/src/templates/archive.rs` — added
  `build_archive(&[ArchiveFile])` (deterministic tar builder; round-trip
  target of `validate_archive`). No changes to validation logic.
- `crates/libredev-server/src/templates/examples.rs` — added
  `manifest(id)` accessor (starter manifest bytes for compose).
- `crates/libredev-server/src/templates/handlers.rs` — widened three
  helpers to `pub(crate)` (`SCOPE_TEMPLATE_MANAGE`, `validation_field`,
  `parse_json`) and merged `builder::routes()` into `templates_routes()`.
- `site/src/routes/(app)/templates/+page.svelte` — "Build a template" header
  button, shown only when the builder catalog probe succeeds (404 = off).
- `crates/libredev-server/tests/openapi_inventory.rs` — MANIFEST entry
  `("templates/builder.rs", "routes", Mount::Api("/api/v1"))` (routes always
  mounted; handler-level 404 existence-hiding while disabled).
- `crates/xtask/src/surface.rs` — three `Op` rows: `GET
  /templates/builder/bases` (`{bases, total}`), `GET
  /templates/builder/modules` (`base` query, `{modules, total}`), `POST
  /templates/builder/compose` (`base_id` + optional `base_variables`/`modules`
  → `{base_id, module_ids, files, readme, hash, archive, warnings}`); summaries
  note the disabled-404 and `template:manage` scope. `openapi.json` itself is
  untouched — parent regenerates centrally (`xtask openapi --write` now emits
  the three operations; verified via a standalone probe outside the repo).

## Verification (2026-12-23)

- `cargo test -p libredev-server --lib templates::builder` — 15/15 pass.
- `cargo test -p libredev-server --lib templates::` — 52/52 pass.
- `cargo check -p libredev-server --all-targets` — exit 0 (remaining
  warnings are other lanes' WIP test files).
- `cargo clippy -p libredev-server --all-targets` — no warnings in this
  lane's files.
- Site: `pnpm vitest run` — 73 files / 939 tests pass; `svelte-check` —
  0 errors; eslint clean on new/edited files.
- No generated files touched (openapi.json / types.gen.ts untouched); no
  lifecycle/sharing/control files touched; upload and starter flows
  unchanged.

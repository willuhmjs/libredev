# Template version bulk cleanup lane

## Scope

Server-enforced transactional bulk cleanup of template versions, its typed
Rust client module, the accessible Svelte bulk action, and this report.
Owned edits: `crates/libredev-server/src/templates/{store.rs,lifecycle.rs}`
(+ one identifier added to the existing `templates/mod.rs` re-export list for
test access), `crates/libredev-client/src/template_version_cleanup.rs` (+
`pub mod` registration line in `libredev-client/src/lib.rs`),
`crates/libredev-server/tests/templates_lifecycle_pg.rs`,
`site/src/lib/api/templates.ts`, `site/src/lib/api/templates.test.ts`,
`site/src/lib/template-cleanup.ts` (+test),
`site/src/lib/components/template-cleanup-panel.svelte` (+test),
`site/src/routes/(app)/templates/[name]/versions/+page.svelte`, and this
report. No CLI file, generated file, OpenAPI snapshot/inventory/registry,
notification, authorization-core, or `libredev-types` file was edited.

## Route and contract

- `POST /api/v1/templates/{template_id}/versions/cleanup`, mounted inside
  the existing `lifecycle.rs::routes()` (already classified
  `Mount::Api("/api/v1")` in the surface MANIFEST — drift only, no
  MANIFEST change).
- Request `CleanupVersionsRequest`: `{ "failed_only": bool }` —
  `deny_unknown_fields`, field defaults to `false`. The body can only
  NARROW the sweep; no shape names or widens the version set.
- Response `CleanupVersionsResponse`: `{ "archived_version_ids": [uuid] }`
  — exactly the versions this call archived, oldest first; an idempotent
  replay answers `[]`.
- Gates: `template:manage` API scope first, then `Action::Update` RBAC on
  the template resource via `authorize_template` — unseen/cross-org
  templates answer 404 (existence-hiding), readers 403, grant-less PATs
  403.

## Server-enforced predicate (never a client approximation)

Implemented in `store.rs::cleanup_versions_on` (SQL) and
`InMemoryTemplateStore::cleanup_versions` (same rules on the mirror):

- version is unarchived;
- version is not the template's `active_version_id`
  (`t.active_version_id IS DISTINCT FROM v.id`);
- no live non-prebuild workspace (`deleted_at IS NULL AND
  is_prebuild = FALSE`) of the template whose NEWEST build
  (`ORDER BY b.build_number DESC LIMIT 1` over `workspace_builds`,
  mirroring `template_workspaces` exactly) pins the version — superseded
  builds never protect a version;
- with `failed_only`, additionally `provisioner_jobs.status = 'failed'` on
  the version's import job.

The template row is locked `FOR UPDATE` before selection (same
serialization posture as `create_import_version_on`), selection runs `FOR
UPDATE OF v`, and the `UPDATE … WHERE archived = FALSE RETURNING id`
re-check makes the reported changed set exactly what this transaction
flipped — replays change and report nothing.

## Transaction and audit posture

- Durable stores: one transaction wraps selection, the bulk archive, and
  one `AuditEvent` per changed version (`record_audit_tx`), then commits —
  any audit failure rolls the whole sweep back. The in-memory store
  (`conn() == None`) keeps the standalone `record_audit` posture of the
  other lifecycle handlers.
- Audit events reuse `archive_event` verbatim (action `write`, resource
  `template_version`, target `template-name/version-name`, per-field diff
  `archived: {old: false, new: true}` alongside the name/message snapshot);
  the before image is exact without a re-read because selection admits only
  `archived = FALSE` rows.

## Client (SDK)

New lane module `crates/libredev-client/src/template_version_cleanup.rs`
(precedent: `oidc_claims.rs`): `Client::cleanup_template_versions(Id,
failed_only) -> CleanupTemplateVersionsResponse`, with local serde DTOs
(`libredev-types` is not in this lane's ownership; precedent: proxy rows
carry unregistered DTOs). Path is passed un-prefixed like every other lane
module; the client core adds `/api/v1`.

## Site

- `templates.ts`: `cleanupTemplateVersions(templateId, { failedOnly })` +
  `CleanupTemplateVersionsResult`; route map header updated.
- `template-cleanup.ts`: pure preview/confirmation/result-projection
  logic. The preview is documented as an informational upper bound (the
  versions list cannot see newest-build consumption); the result
  projection is built from the server reply only.
- `template-cleanup-panel.svelte`: bulk action with a `failed_only`
  checkbox, preview line, and a Dialog (Dialog wires
  `aria-labelledby`/`aria-describedby`) whose destructive confirm stays
  `disabled` until an explicit acknowledgement checkbox and while pending;
  errors render in-dialog with `role="alert"`, the committed outcome
  renders as a `role="status"` Projection, and an empty reply projects
  the no-op sentence. Page mounts the panel with query invalidation on
  success.

## Tests added

- `templates/store.rs` units: selection modes, newest-build consumer and
  active protection, replay no-op, unknown-template 404 shape (2 tests).
- `templates_lifecycle_pg.rs`: `cleanup_archives_only_unused_versions_and_
replays_clean` (older-build usage does NOT protect, newest-build does;
active excluded; failed-only filter; idempotent replay; version-list
flags; per-version audit row count/content/diff; outbox pairing),
`cleanup_requires_scope_and_update_grant_and_hides_foreign_templates`
(cross-org 404, bare PAT 403, reader 403, update grant 200, unknown
template 404, body schema strictness — callers cannot name versions),
`cleanup_sweep_audit_and_export_roll_back_and_commit_together` (rolled-
back sweep persists nothing and replays identically; committed sweep
lands write+audit+export together).
- `libredev-client` module tests: exact wire path/method/body/decode for
  both modes (2 tests).
- Site: `templates.test.ts` +2 wire tests; `template-cleanup.test.ts` (7);
`template-cleanup-panel.test.ts` (3 SSR/accessibility tests).

## OpenAPI surface handoff (regeneration is HOLDed by the surface lane)

Against the 11:27:53 baseline (246 paths / 330 operations / 169 schemas),
this lane owes exactly one snapshot delta row when regeneration lifts:

- `POST /api/v1/templates/{template_id}/versions/cleanup` → +1 path, +1
  operation, +0 registered schemas (request/response render inline, like
  the existing PATCH archive row): body `ObjStrict { failed_only:
  bool(required=false, default false) }`, response `Obj {
  archived_version_ids: Arr(Str/uuid) }`, 200 on success, 400/401/403/404
  per the archive row's error envelope.

`openapi_inventory`'s MANIFEST needs no change (route lives in the already
classified `lifecycle.rs::routes()`); the inventory gate remains blocked at
baseline by the other lane's unclassified
`github_auth/handlers.rs::github_routes_with_db` mount, per
`reports/openapi-surface-integration.md`.

## CLI handoff (not this lane's files)

The batch-import lane owns `libredev-cli` `lib.rs`/`cli.rs`. A cleanup
command should ride this endpoint: `template versions cleanup
<template> [--failed-only] [--all]` — the CLI performs no local
eligibility computation; it POSTs the selected mode and prints the reply's
`archived_version_ids`. `--all` (or an interactive prompt) must gate the
call behind an explicit confirmation; without confirmation the command
exits without calling. Use
`libredev_client::template_version_cleanup::Client::cleanup_template_versions`.

## Validation

- Passed: `cargo test -p libredev-server --test templates_lifecycle_pg` — 17/17 (14 existing + 3 new cleanup tests, real PostgreSQL).
- Passed: `cargo test -p libredev-server --lib templates::store::tests::cleanup` — 2 passed (re-run at report time is blocked by another lane's in-flight `cfg(test)` edits in `audit/pg_tests.rs`, `authn/service.rs`, `firewall/retention.rs`, `prebuilds/metrics.rs`, `scheduler/dormancy.rs`; none in `templates/`. The same predicate is proven end-to-end by the PG suite).
- Passed: `cargo test -p libredev-client` — 111 passed, 0 failed (whole crate, includes the 2 new module tests).
- Passed: `cargo check -p libredev-server --lib` (existing warnings only).
- Baseline-documented: `cargo test -p libredev-server --test openapi_inventory` — 3/4; the single failure is the pre-existing other-lane blocker (`unclassified router surface: github_auth/handlers.rs::github_routes_with_db`), no new failure class from this lane. This lane additionally owes the documented snapshot-drift row above once regeneration lifts.
- Passed: `npx vitest run` (whole site suite) — 141 files, all green.
- Passed: `npm run check` path (`svelte-kit sync` + `svelte-check`) — 0 errors; all 40 warnings are pre-existing `{@const}` deprecations in other lanes' files, none in this lane's files.
- Passed: `rustfmt --edition 2024 --check` on every touched Rust file, `prettier --check` on every touched site file, and `git diff --check` on the scoped paths.

## Working-tree incident review — resolved, zero content lost

While editing `site/src/routes/(app)/templates/[name]/versions/+page.svelte`
(this lane's mount point for the cleanup panel; the follow-up review request
cited `versions/[num]/+page.svelte` — that file was **never written by this
lane**, see item 6) this lane briefly overwrote that file with a partial
write before reconstructing it. The original review note claimed only
render-identity. A full source-level audit now proves **byte-exact
preservation**:

1. **Authoritative before-state recovered.** `git fsck` surfaced a dangling
   stash commit `9fded0b168e87d7935f8c0764b631010172b122a` ("WIP on main",
   created 2026-12-23 07:02:50 — before this lane's first write) containing
   the pre-incident blob
   `5cf1d5e31ba95d439235375aecffae2113439859` for this exact path. It
   matches every independent fingerprint: 103 lines (the pre-overwrite
   session read length) and positional grep anchors — `{#if version.archived}`
   at line 54, `archived` at line 56 — taken from the working tree before
   the overwrite. (An earlier, weaker source — the 03:19
   `.svelte-kit/output` server render — was superseded by this blob.)
2. **Before/after diff.** `diff <stash blob> <current file>` now shows
   **only** this lane's intended additions, with zero removed or altered
   lines: four new imports (`useQueryClient`, `templateKeys`,
   `cleanupTemplateVersions`, `TemplateCleanupPanel`), two new script lines
   (`templateId` derived, `queryClient`), and the guarded
   `{#if versionList.length > 0 && templateId}<TemplateCleanupPanel …>{/if}`
   block. Every pre-existing line is identical, including whitespace.
3. **Uncommitted additions enumerated and confirmed present**: name wrapper
   `div` + "Edit source" link to `versions/[num]/edit`, active-version chip,
   archived chip (`border-line … rounded-full`), workspace-count chip with
   the `title="Live workspaces whose newest build pins this version"`, and
   the restyled `<time>` element. None lost.
4. **Source-only content audit.** The script block is identical except this
   lane's additions; the stash-blob version contained no comments, test
   hooks, or unused bindings beyond the above, so the earlier compiled-
   artifact reconstruction could not have dropped invisible content — and
   the formatting it produced had already converged to the stash bytes
   under the repo's prettier pass (item 2 is the proof, not the inference).
5. **Restoration required: none.** No user or other-lane work was lost; the
   prior note's hedge ("render-identical, not guaranteed byte-identical")
   is retired in favor of the byte-exact evidence above. The dangling stash
   commit was left untouched.
6. **`versions/[num]/+page.svelte` disambiguation.** Unmodified by this
   lane: mtime 07:03:xx (before this session's first write), still 522
   lines, archive-dialog content intact. Its `M` status against HEAD
   belongs to another lane (captured in the same 07:02 stash) and was not
   touched.
7. **Gates rerun after the review.** Focused site tests
   (`template-cleanup.test.ts`, `template-cleanup-panel.test.ts`,
   `api/templates.test.ts`): 32/32 passed. `svelte-check`: **0 errors**
   (40 pre-existing `{@const}` deprecation warnings in other lanes' files;
   zero diagnostics in any file this lane owns). `prettier --check` on the
   page: clean.

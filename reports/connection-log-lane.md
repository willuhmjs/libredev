# Connection-log lane — shared-file touches

Self-hosted Enterprise connection-log capability: a filtered, RBAC-scoped
`GET /api/v1/connectionlog` over the existing `connection_logs` table
(0001 baseline; written by the agents lane's `POST /agent/connections`
reporter and the terminal lane's `reconnecting_pty` writer). Independent
implementation — the proprietary enterprise reference was used only
behaviorally (filter vocabulary, ongoing/completed status, count cap).

## Files owned by this lane (new)

- `crates/libredev-server/src/connectionlog/` — `mod.rs`, `store.rs`
  (row view + keyset `(connect_time, id)` cursor + `QueryBuilder`
  filters + count-with-cap), `api.rs` (route, `q` grammar + direct
  params, owner/auditor organization scope, read-time redaction of
  URL credentials in `user_agent`/`disconnect_reason`, unit tests).
- `crates/libredev-server/tests/connectionlog_pg.rs` — pg tests: filter
  + cursor pagination walk, owner scope (own rows only for plain
  members), auditor org scope + cross-org refusal, deployment-owner
  site-wide read, redaction canary, route mount.
- Site: `site/src/lib/api/connection-log.ts` (+ test) and
  `site/src/lib/connection-log.ts` (+ test) — wire DTOs/query encoding
  plus pure pager-reducer/label/format helpers (firewall-timeline
  style: the page drives its own cursor loads, so no query-cache
  factory), and the replaced
  `site/src/routes/(app)/monitoring/connection-log/+page.svelte`
  (+ `route.test.ts`) — real connection rows (ssh, reconnecting_pty/IDE
  terminal, workspace_app, port_forwarding, tunnel), method/user/status
  filters with URL deep links, cursor load-more, loading/error/empty
  states, workspace + agent + user links.

## Behavior notes (contract)

- Scope: deployment owner and site `audit_log/read` see all rows; per
  organization, holders of `audit_log/read` see every row and plain
  members see rows whose `user_id` is themselves. Filtering
  `organization:` (id or name) to an organization you neither belong to
  nor can audit refuses with the canonical 403 (no empty-list oracle).
- Cursor: opaque 48-char keyset token over `(connect_time DESC, id
  DESC)`; response is the repo-standard `{items, next_cursor, total,
  count_cap}`; total caps at 2000 like the reference count cap.
- Redaction is a store-projection concern (the writers are other lanes'
  files): URL credentials are stripped and oversized strings clipped at
  read time. `ip`/`user_agent` are audit facts and stay visible to
  auditors.
- `method` values are the table CHECK vocabulary; the UI labels
  `reconnecting_pty` as the terminal/IDE attach.

## Shared files touched (already coordinated or scheduled)

- `crates/libredev-server/src/lib.rs` — one line: `pub mod connectionlog;`.
- `crates/libredev-server/src/router.rs` — one `.merge(crate::
  connectionlog::routes())` line in `api_router_with_auth`.
- `crates/libredev-server/tests/openapi_inventory.rs` — MANIFEST row for
  `connectionlog/api.rs` classified `Mount::Excluded` with the firewall
  lane's deferral reason (snapshot regeneration stays with the openapi
  lane; `xtask openapi --write` + `surface.rs` row are the follow-up).
- `site/src/routes/(app)/monitoring/+page.svelte` — replaces the
  "connection log is queryable through the audit view" claim with a
  real link to `/monitoring/connection-log`. Later run through the
  repo's standard `prettier --write` (site Prettier gate); the diff is
  confined to this lane's added card.
- `site/src/lib/components/app-shell.svelte` — one breadcrumb line:
  `'connection-log': 'Connection log'` beside the existing
  `monitoring` entry so the new route crumbs correctly.
- NOT touched on purpose: `audit/api.rs`, `audit/store.rs`,
  `agents/reports.rs`, `terminal.rs`, `firewall/*`, `types.gen.ts`,
  `openapi.json`. Request for the audit lane (no action needed by them
  now): if `audit::api::database_access` ever becomes `pub(crate)`, the
  connection-log scope resolver can share it; this lane resolves scope
  through `Authorizer::decision` in-memory instead, so no coupling.

## Follow-ups for other lanes

- openapi lane: regenerate the snapshot and add the `/connectionlog`
  row to `crates/xtask/src/surface.rs`, then reclassify the MANIFEST
  entry as `Mount::Api("/api/v1")`.

## Verification (delivered state)

- `cargo test -p libredev-server --lib connectionlog` — 12 unit tests
  pass (cursor round-trips/rejections, `q` grammar, validation, method
  vocabulary, limit bounds, redaction + clipping).
- `cargo test -p libredev-server --test connectionlog_pg` — 5 pg tests
  pass (owner scope incl. cross-org own-rows, auditor widening + 403
  foreign-narrowing + 404 unknown org + deployment-owner site-wide,
  7-row cursor walk with limit=2 seeing every row exactly once, filter
  composition incl. direct params and `me`, read-time redaction canary,
  route mount + scope gate).
- `cargo test -p libredev-server --test openapi_inventory` — 4 tests
  pass with the new `Mount::Excluded` MANIFEST row.
- `cargo clippy` (lib + this test target): zero warnings in
  `connectionlog/*` and `connectionlog_pg.rs`.
- Site: `vitest` 33 tests pass across the api/lib/route suites;
  `eslint` and `svelte-check --threshold error` clean for the lane's
  files.
- Note: the pg suite is momentarily blocked whenever a concurrent lane
  leaves a schema-creating migration mid-rework (e.g. an HA-lane
  `0039` re-creating `mesh_peers` from `0004`); that breaks every
  fresh-DB pg test repo-wide, not this lane specifically. Re-run once
  those files settle.

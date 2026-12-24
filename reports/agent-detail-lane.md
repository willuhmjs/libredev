# Agent detail / log-attribution lane — completion report

Owner lane: agent detail + log routes, agent log ingestion/store/migrations,
realtime integration (wake producers/consumers only, no `realtime/*` edits),
client endpoints, and their tests.
Date: 2026-12-23. **Lane complete**; one expected-drift inventory test left
red for the parent (see "OpenAPI" below).

## Audit findings closed

1. **Detail read**: `GET /agents/{agent_id}` (workspace-read RBAC) now exists,
   projecting through `builds::store::fetch_agent_view` — the SAME fan-out
   `GET /builds/{buildId}/resources` embeds (extracted shared projector
   `project_agent_rows`, so the two cannot drift). The client's
   `Client::agent()` stub became a real call.
2. **Source attribution**: `workspace_agent_logs.log_source_id` (migration
   0047) is bound by every writer — `agents::logs::append_logs` (the
   `POST /logs/{source_id}` path id, validated owned) and
   `devcontainers::store::append_reserved_log_line` (the child's reserved
   source, row ensured in the same tx). `read_startup_logs` reports each
   row's own source; `nil` honestly marks unattributed rows (legacy or
   unregistered path). The "first registered source" fabrication is gone.
3. **Durable retention**: migration 0047 flips `workspace_agent_logs` AND
   `workspace_agent_metadata` to LOGGED (asserted `relpersistence='p'` in
   `libredev-db/tests/migrations.rs`). Historical rows keep
   `log_source_id = NULL` deliberately — backfilling the fabricated value
   would perpetuate the misattribution.
4. **Metadata watch**: `GET /agents/{agent_id}/metadata/watch` (SSE) streams
   the full current metadata set (sensitive values masked through the shared
   `metadata_entry` converter), refetched on `Topic::agent_metadata` wakes
   published commit-atomically from `POST /agent/metadata`
   (`wake::publish_in_tx` + post-commit local re-wake), backup poll for
   cross-replica. SSE-only — matches the listening-ports/devcontainers
   watch precedent (no WS twin exists for agent watches; the client has no
   WS client). No `realtime/*` files edited; wake vocabulary + topics were
   already registered.
5. **Follow**: `GET /agents/{agent_id}/startup-logs?follow=true` → SSE, one
   event per row with the row id as the cursor (`after`/`Last-Event-ID`
   resume exactly). Wake-driven off `Topic::agent_logs` (published
   commit-atomically by both append paths), backlog drained page-by-page,
   authorization re-checked every pass (workspace move/removal/revocation =
   terminal `resync`). `follow` defaults to false here: the JSON page is the
   committed client contract (unlike SSE-first `/builds/{id}/logs`).

## Files touched

- `crates/libredev-db/migrations/0047_agent_log_source_attribution.sql` (new;
  renumbered from 0046 by the migration steward because the organization
  workspace-sharing policy lane owns 0046)
- `crates/libredev-db/tests/migrations.rs` — persistence + column + index +
  insert-contract test for 0047
- `crates/libredev-server/src/agents/logs.rs` — append tx, per-row source
  bind, commit-atomic follow wake; docs updated (warn-and-store is now the
  documented at-least-once contract, not UNLOGGED lossiness)
- `crates/libredev-server/src/agents/reports.rs` — metadata upsert in one tx
  + commit-atomic `agent_metadata` wake
- `crates/libredev-server/src/devcontainers/store.rs` — reserved log line:
  tx, reserved source row ensured + bound, wake (devcontainers-lane seam,
  behavior-compatible)
- `crates/libredev-server/src/builds/store.rs` — extracted
  `project_agent_rows`/`metadata_entry` (no behavior change), added
  `fetch_agent_view` + `fetch_agent_metadata`; also added the
  `max_port_sharing_level` select/join the apps lane's `AppRow` gained
  (fixed the fan-out that shared it — build_resources_pg is green again)
- `crates/libredev-server/src/agents/startup_logs.rs` — per-row attribution,
  follow SSE pump, docs
- `crates/libredev-server/src/agents/detail.rs` (new) — detail read +
  metadata watch
- `crates/libredev-server/src/agents/mod.rs`, `router.rs` — one `pub use`,
  one `merge`
- `crates/libredev-client/src/endpoints.rs` — real `agent()`,
  `agent_startup_logs_after`, `follow_agent_startup_logs`,
  `watch_agent_metadata`; stub docs fixed
- `crates/xtask/src/surface.rs` — +3 new rows: `GET /agents/{agent_id}`,
  `GET /agents/{agent_id}/metadata/watch` (+ `SSE_AGENT_METADATA` static),
  `GET /agents/{agent_id}/startup-logs` (`after`/`limit`/`follow`); none of
  these rows existed in HEAD
- `crates/libredev-server/tests/openapi_inventory.rs` — MANIFEST:
  `agents/detail.rs::agent_detail_routes` → `Mount::Api("/api/v1")`
- tests: `agents_startup_logs_pg.rs` (attribution + follow + resume +
  follow-authz), `agents_detail_pg.rs` (new: detail RBAC/projection/masking,
  watch refusal + wake-driven stream), `agents_api.rs` (per-row source +
  wake e2e through the real agent API; restart durability: rows survive a
  fresh `AgentService`/router and a replayed seq batch warn-and-stores)

## Route inventory (MANIFEST + surface table)

Classifications added to `tests/openapi_inventory.rs::MANIFEST` — both are
real always-mounted `/api/v1` product API (unconditional `merge` into
`api_router_with_auth`, nested at `/api/v1`), so `Mount::Api`, never
`Excluded`:

- `("agents/startup_logs.rs", "startup_log_routes", Mount::Api("/api/v1"))`
- `("agents/detail.rs", "agent_detail_routes", Mount::Api("/api/v1"))`

Handwritten `xtask/src/surface.rs` rows (verified field-by-field against the
handlers): `GET /agents/{agent_id}/startup-logs` (`q("after")`, `q("limit")`,
`q("follow")`, JSON-array 200 — the committed default contract),
`GET /agents/{agent_id}` (200 JSON), `GET /agents/{agent_id}/metadata/watch`
(`Success::event_stream(&SSE_AGENT_METADATA)`; `SSE_AGENT_METADATA =
Res::Arr(&AGENT_METADATA_ENTRY)` matches `builds::store::metadata_entry`
exactly: optional `collected_at`, `age_seconds`, `key`, `display_name`,
`value`, `error`).

## OpenAPI regeneration expectation (for the parent/surface owner)

`openapi.json` is NOT touched here (and the working-tree copy has since been
regenerated centrally — still without this lane's routes). Relative to the
current snapshot this lane contributes **+3 operations / +3 path entries**:

- `GET /api/v1/agents/{agent_id}/startup-logs` — new route (the whole
  `startup_logs.rs` router is this lane's; not in the snapshot at all)
- `GET /api/v1/agents/{agent_id}` — new route
- `GET /api/v1/agents/{agent_id}/metadata/watch` — new route

Zero removals. After `cargo run -p xtask -- openapi --write` plus the missing
`secrets/batch.rs::routes` MANIFEST classification (another lane's router —
not ours to classify), `every_mounted_route_is_in_snapshot` should go green
for this lane's contribution.

Inventory test state as of this writing: 3/4 green
(`snapshot_has_been_generated`, `every_snapshot_operation_is_mounted`,
`snapshot_advertises_no_dormant_routes`). `every_mounted_route_is_in_snapshot`
pans with `unclassified router surface: secrets/batch.rs::routes` — the
earlier `agents/detail.rs::agent_detail_routes` panic is RESOLVED by the
MANIFEST entry above (other lanes' reports predate it). Once that lane
classifies, the remaining `mounted but not in snapshot` entries include
exactly the three operations listed above as expected drift.

## Verification

- `cargo test -p libredev-server --lib` — 750 passed
- `--test agents_startup_logs_pg` (7), `--test agents_detail_pg` (4),
  `--test agents_api` (22), `--test devcontainers_pg` (3),
  `--test build_resources_pg` (5), `--test realtime_wake` (5) — all green
- `cargo test -p libredev-db --test migrations` — 19 passed (incl. the new
  0047 contract test)
- `cargo test -p libredev-client`, `-p libredev-cli` — green
- clippy: no warnings attributable to this lane's code (remaining hits in
  touched files are pre-existing lines); files rustfmt-clean

## Coordination notes

- `realtime/*`, `ports_stream.rs`, `stream.rs`: untouched.
- App-launch health-header work (`libredev-agent/`, `apphealth`): untouched.
- No generated files edited.
- The apps lane's uncommitted `AppRow.max_port_share_level` had silently
  broken the builds fan-out (shared row type); fixed here — flagging so the
  apps lane knows their follow-up (duplicate line in
  `apps/store.rs::APP_COLS` at the `a.external…` select) remains theirs.

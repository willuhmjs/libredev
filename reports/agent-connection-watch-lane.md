# Agent connection watch lane — completion report

Owner lane: agent-event SSE/WS routes on the existing realtime machinery, the
agent liveness projection + wake producers, the agent-event DTOs in
`libredev-types`, a focused Rust stream client, the Svelte query invalidation,
and their tests. Date: 2026-12-23. **Code complete; nothing validated** — the
lane forbids builds/tests, so every file below is written-not-run. One
expected-drift inventory test is left for the surface owner (see "OpenAPI").

## What was built

1. **DTO** (`libredev-types/src/agents.rs`): `AgentConnectionEvent` —
   workspace/agent identity, the derived `AgentConnectionStatus` +
   `AgentLifecycle`, `connected`, liveness stamps (`first_connected_at`,
   `last_connected_at`, `disconnected_at`), `observed_at`, and a new
   `AgentEventCause` wire enum (`baseline`/`hello`/`heartbeat`/`close`/
   `lease_expiry`/`lifecycle`, snake_case, `Unknown` fallback). LibreDev-owned
   vocabulary — no Coder wire contract copied.
2. **Routes** (`realtime/mod.rs` + handlers in `realtime/stream.rs`):
   `GET /workspaces/{workspaceId}/agent-events` (SSE) and the
   `agent-events-ws` twin, sharing one `agent_event_pump` over the existing
   `Sink`/`SseStream`/`ws::guard_*`/registry machinery. RBAC mirrors
   `GET /workspaces/{id}` at connect time **and re-runs
   `fetch_workspace + require_workspace_access` on every pump pass** — a
   workspace move/ACL change/deletion ends the stream with a terminal
   `resync workspace-changed`, and the reconnect is refused exactly like a
   fresh request.
3. **Transition derivation from rows only** (spec 21 rule 1): the pump keeps a
   per-agent watermark of the liveness row and diffs; the wake payload
   (`agent_id`, `change`) is a routing/coalescing hint and is never trusted.
   Causes: unseen→`baseline` (also the exact resume contract);
   not-connected→connected = `hello`; connected & `last_connected_at` moved =
   `heartbeat`; connected→disconnected = `close` (explicit `POST /close` and
   the membership ghost-reap write the same row fact — the row cannot
   distinguish them, documented on the enum); connecting→timeout (the derived
   `connection_timeout_s` window elapsing, no writer needed) = `lease_expiry`;
   other connected-row movement = `lifecycle`. The status CASE is the
   private `AGENT_STATUS_SQL` from `builds::store` copied verbatim with a
   parity comment, so the watch cannot disagree with the build fan-out.
4. **Cursor contract**: the agent row has no per-event sequence, so the SSE
   `id:` is a server-minted UUIDv7 observation id and *any* reconnect replays
   every watched agent's current state (`cause: baseline`) — at-least-once
   under client-side replace-by-`agent_id`, never a stale connection fact.
   Documented in the stream module docs, the DTO, and the client.
5. **Wake producers** (`agents/handlers.rs`): `hello`, `heartbeat`
   (after `touch_liveness`), and `close` publish a local wake
   (`wake::publish_local`) on the existing per-owner `workspace_owner` topic
   after their autocommit row writes (`pool(&state)` — statements are
   committed before the publish, so woken pumps never read pre-write state).
   Lease expiry needs no producer: the derived `timeout` status surfaces on
   the backup poll (spec 21 section 2.6), which also carries lost publishes
   and cross-replica writes.
6. **Rust client** (new `libredev-client/src/agent_events.rs`, one-line
   `lib.rs` registration): `Client::watch_workspace_agent_events(workspace_id,
   last_event_id)` over the existing `sse()` machinery, yielding typed
   `AgentEventItem::{Event, Resync}`; unknown enum spellings decode through
   the wire fallbacks; decode failures surface as `Error::Decode`, never a
   silent stream end.
7. **Site**: `followWorkspaceAgentEvents(workspaceId, queryClient)` in
   `queries/workspaces.ts` mirrors `followWorkspace` — every frame/resync
   invalidates `workspaceKeys.all` (invalidate, never patch); the cursor is
   deliberately not persisted because current-state replay makes it moot;
   unmounted route degrades to `polling`. Wired in `(app)/+layout.svelte`
   through a shared `followAll` so both streams follow the identical resolved
   workspace id.

## Files touched

- `crates/libredev-types/src/agents.rs` — `AgentEventCause`,
  `AgentConnectionEvent`, serde tests (wire spellings, unknown fallback,
  roundtrip)
- `crates/libredev-server/src/realtime/stream.rs` — agent-watch section:
  `AgentLivenessRow`/`fetch_agent_liveness` (newest-build agents, status CASE
  verbatim from `builds::store`), pure `agent_event_cause` diff,
  `agent_connection_event` projector, `emit_agent`, `agent_watch_access`
  re-auth probe, `agent_event_pump`, `workspace_agent_events_sse`/`_ws`;
  module docs (route table + cursor-scheme bullet); unit tests: transition
  vocabulary, minted-cursor wire projection, `wait_for_query` wake/poll/drain
  legs, dropped-subscription fallback (pg-free)
- `crates/libredev-server/src/realtime/mod.rs` — two `.route` registrations
- `crates/libredev-server/src/agents/handlers.rs` — `agent_connection_wake`
  payload builder + `publish_agent_watch`, publishes after the hello /
  heartbeat / close row writes; wake-payload unit test (identity + change
  only, three keys)
- `crates/libredev-client/src/agent_events.rs` (new) + `lib.rs` (`pub mod`) —
  watch method, typed stream, decode/unknown-fallback/resync/decode-error
  tests (no network)
- `site/src/lib/api/queries/workspaces.ts` — `followWorkspaceAgentEvents`,
  `workspaceAgentEventsFollowStatus`
- `site/src/routes/(app)/+layout.svelte` — shared `followAll` wiring both
  follows
- `site/src/lib/api/queries/workspaces.test.ts` — invalidation-on-frame /
  invalidation-on-resync + cursor-less reconnect + follow idempotence tests
- `site/src/routes/(app)/@[owner]/[workspace]/route.test.ts` — layout wiring
  assertions
- `crates/libredev-server/tests/agent_events_pg.rs` (new) — Postgres
  acceptance (realtime_ha harness): cross-workspace 404, hello/heartbeat/
  close/lease-expiry stream (wake-driven, causes asserted per frame),
  current-state resume, backup-poll carries a silent write, per-pass
  re-authorization → terminal resync + refused reconnect, drain resync

## Not touched (lane boundaries)

Generated files, `openapi.json`, `xtask/src/surface.rs`,
`tests/openapi_inventory.rs`, authorization core, health files, agent
credential runtime files.

## OpenAPI regeneration expectation (for the parent/surface owner)

Both routes live inside the already-classified `realtime/mod.rs::routes()`
router, so no MANIFEST row is needed; but `openapi.json` has no
`/workspaces/{workspaceId}/agent-events(-ws)` paths yet. Relative to the
snapshot this lane contributes **+2 operations / +2 path entries** (SSE + WS
twin, both `text/event-stream`-style success like the existing `/events`
rows, schema for `AgentConnectionEvent` via its `utoipa` derive). Until
`cargo run -p xtask -- openapi --write` (plus the surface rows), expect
`every_mounted_route_is_in_snapshot` to flag exactly these two.

## Compile blocker fixed — variant doc comments inside `wire_enum!` (surface-owner report, 2026-12-23)

The surface owner found `libredev-types` failing at `agents.rs:221` with doc
comments inside a macro. **Root cause confirmed as this lane's edit**: the
local `wire_enum!` macro (`libredev-types/src/lib.rs:237-247`) matches
`$name:ident { $($variant:ident),+ $(,)? }` — bare identifiers only, with **no
per-variant attribute matcher** — so the `///` comments this lane placed
before `Baseline`/`Hello`/`Heartbeat`/`Close`/`LeaseExpiry`/`Lifecycle` inside
the invocation are `#[doc]` attribute tokens that cannot match `$variant:ident`
and the macro rule fails.

**Fix (this lane's file only):** the six variant docs moved to ordinary `//`
comments inside the invocation (regular comments are stripped by the lexer
before macro matching, so the token stream now matches the rule); the
enum-level `///` block stays, as it is captured by the matcher's leading
`$(#[$meta:meta])*` — the same pattern every existing `wire_enum!` use in the
crate follows. Zero wire-vocabulary change: variant identifiers, snake_case
serde spellings, `AgentConnectionEvent`, routes, and tests are untouched. No
edit to `lib.rs` (the macro) or any other lane's file.

**Validation handoff:** re-run the previously pending `cargo test -p
libredev-types` first (this was the sole reported compile blocker, and it
blocked xtask/inventory/check downstream); the rest of the "Validation pending"
list below is unchanged. If `libredev-types` still fails, the error location
will now be elsewhere — report it rather than assuming this lane.

## Validation pending (all of it)

Nothing in this lane was compiled or executed. Expected first-pass checks:
`cargo test -p libredev-types -p libredev-client -p libredev-server` (the pg
file skips without Postgres), `pnpm -C site test`, `cargo clippy`, plus the
OpenAPI regeneration above. Watch-outs for the validator: the copied status
CASE must stay in lockstep with `builds::store::AGENT_STATUS_SQL`; the site
resync-reconnect test assumes `backoffDelayMs(1) = 500 ms`; the pg drain test
reuses the shared `wait_for_query` drain path.

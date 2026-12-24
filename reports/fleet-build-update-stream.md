# Fleet build-update stream (lane: fleet-build-updates)

Deployment-wide build monitoring: a new admin-only LibreDev route that
consumes the existing global build-update lane
(`Topic::workspace_updates_all()`, the `workspace_updates:all` topic every
workspace mutation already dual-publishes to through `realtime::wake`),
plus a typed Rust client, a loadtest consumer, an optional Svelte admin
monitoring view, and tests. **This lane is write-only: nothing was
compiled, run, or committed. Every test here is written, not executed** —
see *Validation still required*.

## What ships

| Surface | Artifact |
| --- | --- |
| Server route | `crates/libredev-server/src/realtime/fleet_updates.rs` — `GET /api/v1/admin/fleet-build-updates` (SSE) and `GET /api/v1/admin/fleet-build-updates-ws` (WS twin), mounted in `realtime::routes()` |
| Server scan | `store::fleet_builds_touched_after` in `crates/libredev-server/src/builds/store.rs` |
| Client | `crates/libredev-client/src/fleet_updates.rs` — `Client::watch_fleet_build_updates`, `FleetUpdateStream`, `FleetItem`, `FleetBuildUpdate` |
| Loadtest | `crates/libredev-loadtest/src/fleet.rs` — `FleetConsumer`/`consume` + `StreamKind::FleetBuildUpdates` in `driver.rs` |
| Site | `site/src/lib/api/queries/fleet.ts` (+ unit tests), `site/src/routes/(app)/monitoring/fleet-builds/+page.svelte` (+ route contract test), card link from the monitoring index |
| Integration tests | `crates/libredev-server/tests/fleet_build_updates_pg.rs` (write-only) |

No producer changes: the global lane already dual-publishes
(`wake::workspace_in_tx` / `workspace_local`), so the fleet stream rides
the vocabulary already emitted by every mutation site.

## The guard (deployment-wide read, site scope only)

Both handlers and **every pump round** require
`Authorizer::require(Action::Read, &Resource::new(resources::WORKSPACE))`
— the bare type-set resource: no id, no organization, no `any_org`. Per
the engine's level matrix that question fires for **site-level grants
only**: an organization-scope `workspace:read` grant needs a concrete (or
`any_org`) organization on the resource, and member/user-scope grants
need an owner. So:

- ordinary workspace member → 403;
- organization administrator (real org-scope workspace read — the pg test
  proves the same token can `GET /workspaces/{id}`) → 403;
- PAT pinned to concrete resource ids cannot answer the unaddressed
  type-set question → 403;
- site-scope `workspace/read` grant → stream opens.

Revocation mid-stream is caught by the per-round re-authorization: the
stream ends with the terminal `fleet-changed` resync (constant
`FLEET_CHANGED_RESYNC_REASON`), and the re-open is refused.
(`fleet_guard_is_the_bare_type_set_question` pins the resource shape that
makes this site-only.)

## Frame + cursor contract

- **Frame data** is `store::BuildView` (`BuildRow::to_view()`) — the same
  projection `GET /builds/{id}` serves. Workspace name, build number,
  transition, and job status are **refetched from the join row per
  wake**; the wake payload (`{workspace_id, build_id, build_number}`) is
  trusted for nothing but routing (spec 21 §2.1 rule 1). No new DTO, so
  no new wire types (the OpenAPI surface owner still owns registration —
  see *Handoff*).
- **Cursor**: the SSE `id:` / WS envelope id is the **build id** (UUIDv7).
  `Last-Event-ID`/`?lastEventId=` re-anchors the touch scan at that
  build's keyset position and replays **strictly after** it; an
  unresolvable cursor falls back to the fresh baseline. A fresh connect
  baselines at the newest existing row (read by the handler before the
  response head), so the stream is the delta from a prior list read; no
  hello frame — pages read current state through REST.
- **Keyset**: scans order by `(provisioner_jobs.updated_at, build id)`.
  The job row moves on every status transition, so one ordered scan
  catches new builds *and* status moves on old ones. The stream cursor
  advances only after a round's rows were all delivered
  (at-least-once); the per-build `FleetStamp` watermark
  (build_number, row touch, job status) dedups replays.
- **Backfill pages** (`FLEET_BACKFILL_LIMIT` = 100 rows/pass) loop until
  drained, so a long resume gap is complete, not truncated. A wake
  landing mid-catch-up defers to the next round.
- **Wakes without a build id** (workspace-row changes) arm a scan pass,
  never a frame.
- **Pre-commit reprobes**: a wake round that refetched and emitted
  nothing walks the shared `POST_COMMIT_REPROBES` ladder (the in-process
  pubsub fanout fires before the mutation's transaction commits).

## Bounded subscription + resync vocabulary

The wake relay is a dedicated `mpsc::channel::<Event>(FLEET_UPDATE_BUFFER)`
(256) fed by the global-lane subscription via `try_send`; publishers are
never blocked (spec 21 §2.1 rule 2). Terminal conditions:

| Condition | Resync reason |
| --- | --- |
| relay overflow (flag set by the subscription handler) | `stream-overflow` |
| pending set beyond `FLEET_UPDATE_BUFFER` in one round | `stream-overflow` |
| pubsub `Event::Dropped` (queue overflow / backend reset) | `listener-reset` |
| writer overflow / serialization failure (shared sink) | `stream-overflow` / `listener-reset` |
| deployment-wide grant revoked mid-stream | `fleet-changed` |
| server drain | `connection-drain` |
| grant-lookup failure during a round | `listener-reset` |

The backup poll (`RealtimeOptions.backup_poll_interval`, shared
`new_backup_tick`) re-runs the scan so a lost publish delays a frame by
at most one tick (spec 21 §2.6). Reusing `SseSink`/`WsSink`/
`POST_COMMIT_REPROBES`/`new_backup_tick` required **visibility-only**
edits in `realtime/stream.rs` (five `pub(crate)` widenings — none in the
agent-events sections); `sse.rs` is unchanged.

## Tests written (NOT executed)

- `fleet_updates.rs` unit tests: wake-vocabulary parsing, the bare
  type-set guard shape, clean drain vs. scan arming, relay-overflow →
  `stream-overflow`, `Dropped` → `listener-reset`, pending-bound
  overflow, watermark semantics (dedup vs. re-emit), frame-cursor
  round-trip, `TOUCH_ORIGIN` ordering.
- `libredev-client` `fleet_updates.rs` tests: decode of the DB-refetched
  projection, cursor tracking, unknown-field/newer-enum tolerance
  (`Unknown` fallbacks), terminal resync reasons (incl.
  `fleet-changed`), corrupt payload → `Error::Decode`, route pinning.
- `libredev-loadtest` `fleet.rs` tests: mounted-path pinning,
  replace-by-build-id accounting (duplicate vs. transition), contract
  violations recorded-never-counted, terminal resync ends the
  consumption with its reason + surviving cursor, fake-driver end-to-end
  consumption, cursor-carrying reconnect, refused-open never counts a
  follower.
- `site/src/lib/api/queries/fleet.test.ts`: strict frame parsing (wake
  bodies / unknown spellings rejected), replace-by-build-id side table
  (replay replaces, newest-first snapshots, reset), route pinning.
  `…/fleet-builds/route.test.ts`: page contract (permission gate, denied
  copy, loading/error/empty/live/degraded states, teardown, cache
  invalidation).
- `tests/fleet_build_updates_pg.rs` (pg harness): member 403 + org-admin
  403-with-real-org-read contrast; site reader streams both orgs with
  refetched projections (and a phantom-wake probe); backup-poll recovery
  of a lost publish; revoke → `fleet-changed` + refused re-open; drain →
  `connection-drain`; keyset resume replays strictly after the anchor
  (deterministically ordered touches) with unknown-cursor baseline
  fallback; a 300-wake storm (current-thread runtime; relay is the only
  overflow point — the 1024-deep pubsub queue absorbs the burst)
  terminates with `stream-overflow`.

## Validation still required

1. `cargo test -p libredev-server --lib realtime::fleet_updates` (unit)
   and `cargo test -p libredev-server --test fleet_build_updates_pg`
   (needs Docker/Postgres harness like the other `*_pg` suites).
2. `cargo test -p libredev-client`, `-p libredev-loadtest` (incl. the
   new `fleet` module against the fake driver).
3. `pnpm -C site test` (fleet parser/table tests + page contract) and
   `pnpm -C site check`/`build` for Svelte compile honesty.
4. `cargo clippy --workspace` — the pump intentionally carries many
   arguments (`#[allow(clippy::too_many_arguments)]`) and the new
   `pub const`s are re-exported nowhere yet; expect dead-code lint only
   if the client module is feature-gated out.

## Handoff — OpenAPI surface owner

Two new routes exist on the router but are **not** in the OpenAPI
surface/inventory (this lane was told to leave the surface alone):
`GET /api/v1/admin/fleet-build-updates` (SSE, `text/event-stream`) and
`GET /api/v1/admin/fleet-build-updates-ws` (WS upgrade). Both reuse the
existing `Build`-shaped payload (`store::BuildView`), so the doc entries
can reference the current build schema; the SSE/WS contract details are
the module docs of `realtime::fleet_updates`. Until registered, the
generated client (`site/src/lib/api/types.gen.ts`) does not know them —
the site module consumes the raw path through `openEventStream`, which
feature-detects an unmounted route and degrades to `polling`.

## Known judgment calls

- **Overflow is terminal** (stream ends, client refetches) rather than
  self-healing, per the sse.rs module convention that bounded queues
  never lag silently.
- The **site view's permission check is the necessary condition**
  (type-set `workspace/read` via `/authorization/check`); the stream is
  the authority. An org-only admin passes the check but the stream
  answers 403 → `openEventStream` degrades to `polling`, and the page
  shows an honest "the fleet stream has not opened" note instead of a
  fake feed.
- The WS twin shares the pump code path through the shared `Sink`; the
  envelope event name is `update` (`FLEET_UPDATE_EVENT`), while SSE rides
  the default `message` name like every other lane here.

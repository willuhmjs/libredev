# Metrics collector `serve()` attachment

Date: 2026-12-25
Status: **code and focused tests written; no builds or tests executed**

## 1. Scope and result

This gate completes the production handoff left by
`reports/metrics-collection-switches.md` §6. The existing collectors are now
attached by the common production path used by both `serve()` and
`serve_with_redirect_listener()`; no collector, metric family, label, or
config default was reimplemented.

Files changed:

- `crates/libredev-server/src/lib.rs`
- `crates/libredev-server/src/metrics/mod.rs`
- `crates/libredev-server/src/metrics/collectors.rs`
- `crates/libredev-config/src/lib.rs` (one documentation comment only)
- `reports/metrics-collector-serve-attachment.md` (this report)

The older metrics-collection report was not edited; this report records the
completed attachment and supersedes its §6.1 handoff.

## 2. Flag and lifecycle mapping

| Config / option | Production behavior |
| --- | --- |
| `metrics.collect_db_queries` | Installs only the existing digest collector. With the production `AppState::db` pool, `probe_db_queries_source` checks `pg_stat_statements` before registration or task creation. No SQL text or parameters are added to labels. |
| `metrics.collect_agent_stats` | Installs only the existing agent connection, latency, and app-session projection collector. |
| `metrics.collect_workspace_stats` | Installs only the existing workspace status and bounded daily-usage projection collector. |
| `metrics.refresh_interval` | Validated by the existing installer (`MIN_REFRESH_INTERVAL` is 1 second). Each enabled collector gets one refresher, with an immediate first refresh and a sleep of the configured interval after each completed refresh. |
| `metrics.enable` / `ServerOptions::metrics_enable` | Controls only whether the dedicated metrics ops listener is mounted. It does not implicitly enable any collector. The three collection switches remain independent opt-ins. |

All three collection switches retain their shipped `false` defaults. When all
are off, attachment returns `Ok(None)`: no probe, registry registration, or
refresher task occurs, and the existing exposition is unchanged.

Attachment happens in `serve_with_optional_redirect` before
`serve_ops_listeners` is spawned. The serve boundary directly calls
`probe_db_queries_source`, `MetricsCollectors::install`, and
`MetricsCollectors::spawn_refreshers`, using the existing shared `MetricsHandle`
registry, so the already-existing ops renderer exposes the installed families
without a listener or metric-name change.

An enabled collector without its required source, an invalid enabled cadence,
a registration failure, or a failed real DB-source probe returns
`ServeError::MetricsCollector`. Thus an unavailable required source refuses
startup rather than silently exporting zeros or an empty family. Source errors
after a successful attachment retain the existing behavior: the last snapshot
and freshness timestamp remain, the failure counter increments, and later
ticks continue.

## 3. Exact production edits

### `crates/libredev-server/src/lib.rs`

- Added `ServeError::MetricsCollector(#[from] CollectorError)` and documented
  the new serve error.
- Added the private `attach_ops_metrics_collectors` serve-boundary helper and
  its probe-injectable form. The production call passes
  `CollectorSources::new(state.db.clone())` and directly invokes the existing
  probe, install, and refresher-spawn entry points; focused tests can inject
  sources or script probe outcomes through the same boundary.
- Called that helper immediately after creating `OpsStop` and before creating
  or spawning the ops listeners.
- Retained the returned `MetricsCollectorAttachment` across the main serving
  call. On every normal return from that call, `serve` now executes
  `ops_stop.stop()`, awaits `attachment.join()` when present, and then awaits
  the ops task before returning the serving result.

### `crates/libredev-server/src/metrics/collectors.rs`

- Added `MetricsCollectorAttachment`, owning the installed `Arc` and all
  refresher `JoinHandle`s. Its crate-visible constructor accepts the results of
  the serve boundary's existing install/spawn calls. `join()` awaits every
  handle and logs join failures without skipping the remaining handles. Its
  `Drop` guard aborts any handles left by cancellation or an early caller
  return instead of detaching them. A secret-free `Debug` implementation
  exposes only collector ids, cadence, and task count for diagnostics/tests.
- Kept probe injection at the serve boundary solely to script probe outcomes
  in unit tests without a database. Injected digest sources skip the real probe.
- Changed each refresher loop to select the shared stop future against both
  `collector.refresh()` and the between-tick sleep. Stop therefore cancels an
  in-flight refresh; the loop still performs an immediate first tick, handles
  source errors through the existing heartbeat, and has at most one refresh in
  flight per collector. Sleeping after completion avoids catch-up bursts.
- Existing metric names, source projections, label vocabularies, overflow
  folds, and cardinality constants (`128` query digests, `128` app labels,
  `16` connection methods, `256` workspace usage rows) are unchanged.

### `crates/libredev-server/src/metrics/mod.rs`

- Updated module documentation to describe the now-real `serve` attachment and
  the independent listener/collection switches.
- Changed `OpsStop::stop` from `send(true).ok()` to latched
  `send_replace(true)`. A stop issued before a refresher or listener subscribes
  is consequently observed by that later subscriber instead of being lost.

### `crates/libredev-config/src/lib.rs`

Changed only the `collect_agent_stats` documentation from “Collect workspace
resource statistics” to “Collect agent connection, latency, and app-session
statistics.” No config field, default, parser, or validation behavior changed.

## 4. Focused tests written (not run)

### Serve entry-point/boundary tests in `crates/libredev-server/src/lib.rs`

1. `serve_boundary_maps_each_flag_to_only_its_existing_collector` — enables
   each of the three switches independently, checks the enabled collector id,
   one owned refresher, the configured 90-second cadence, rendering through the
   shared handle, and absence of the other two collectors' data families.
2. `serve_boundary_default_disabled_is_byte_for_byte_unchanged` — keeps all
   collection switches at their defaults even with the listener switch on;
   asserts no attachment and byte-for-byte identical rendering.
3. `serve_entry_point_missing_database_is_an_honest_startup_error` — calls the
   actual `serve()` entry point and checks the
   `ServeError::MetricsCollector` / `MissingDatabase` refusal before any ops
   listener starts, with unchanged registry output.
4. `serve_boundary_probe_failure_is_loud_and_has_no_side_effects` — scripts
   `DbSourceUnavailable` at the production boundary and verifies the serve
   error and untouched registry before any listener or refresher is started.
5. `serve_boundary_disabled_switches_do_not_even_probe` — proves the all-off
   path does not invoke the probe and leaves rendering unchanged.

### Collector lifecycle tests in `metrics/collectors.rs`

6. `refresher_honors_the_configured_cadence_without_catch_up_bursts` — uses
   paused time to check immediate first refresh, no tick at 89 seconds of a
   90-second cadence, a tick at 90 seconds, and the existing 128-plus-overflow
   digest bound during refresher-driven export.
7. `stop_before_refresher_subscription_is_latched` — stops before spawning and
   verifies the later subscriber exits without sampling.
8. `stop_cancels_an_in_flight_refresh_and_attachment_join_leaves_no_task` —
   uses a source that never resolves, stops during its first refresh, and
   requires the attachment join to finish; this covers cancellation and
   deterministic joining rather than detached-task behavior.

The pre-existing collector tests still cover the other label caps, exact
overflow totals, projection semantics, refresh-failure freshness, and
PostgreSQL source behavior.

## 5. Validation remaining

No `cargo`, `rustc`, `pnpm`, test, build, compilation, formatter, generator,
migration, network, live-system, commit, push, or deploy command was run for
this gate. In particular, all tests above are **written but not run**.

Before merge, the owning validation lane should:

1. Compile and run `cargo test -p libredev-server`, including the new unit
   tests and the existing `metrics_collectors` integration test.
2. Run `cargo clippy -p libredev-server --all-targets` and the config crate's
   normal checks; pay particular attention to the generic probe seam, pinned
   stop futures, and `JoinHandle` cleanup.
3. Run `cargo test -p libredev-server --test metrics_collectors_pg` where the
   approved PostgreSQL test environment is available, plus an
   extension-enabled `pg_stat_statements` smoke test for the real probe and
   digest source.
4. Exercise one real `serve()` startup/shutdown with each opt-in switch and
   verify the ops scrape, probe-failure startup refusal, and blocked-refresh
   shutdown against the deployed PostgreSQL topology.

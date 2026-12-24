# Metrics collection switches lane

Date: 2026-12-23
Status: **three collectors landed** behind `metrics.collect_db_queries`,
`metrics.collect_agent_stats`, and `metrics.collect_workspace_stats`. Boot
installation (`serve()` in `lib.rs`) and the config-doc mislabel are
**documented handoffs** (§6) — this lane does not edit `boot`-side code,
`libredev-config`, `middleware/metrics.rs`, `prebuilds/metrics.rs`, generated
files, or the OpenAPI surface. Tests are written (§7) and were **not
executed** (§8).

## 1. Scope and ownership

Owned by this lane:

- `crates/libredev-server/src/metrics/collectors.rs` (new) — the three
  switch-gated collectors, the `CollectionMode` refusal surface, the shared
  cadence/freshness/failure heartbeat, source traits
  (`DbQueryStatsSource`, `ProjectionSource`) with their shipped
  implementations (`PgStatStatementsSource`, `DbProjection`), the boot-time
  `probe_db_queries_source`, cardinality caps with exact-total overflow
  folds, and 13 unit tests.
- `crates/libredev-server/src/metrics/mod.rs` — one `pub mod collectors;`
  declaration, module-doc pointer. No listener behavior changed: the metrics
  listener already renders exactly what the shared registry holds.
- `crates/libredev-server/src/backfill/insights/deployment.rs` — **additive
  visibility only**: `TELEMETRY_WINDOW`, `workspace_rows`,
  `project_workspaces`, `WorkspaceRow` (opaque), `connection_rows`,
  `ConnectionStats::methods`, `latency_rows`, `app_rows` become `pub(crate)`
  so the stat collectors reuse the *existing* projections verbatim. Zero
  logic changes; the deployment-stats API response is unaffected.
- `crates/libredev-server/tests/metrics_collectors.rs` (new) — listener
  integration (fake sources, no database).
- `crates/libredev-server/tests/metrics_collectors_pg.rs` (new) —
  real-Postgres ground truth, cap/fold exactness, extension-absent refusal.
- `reports/metrics-collection-switches.md` — this report.

Explicitly **not** touched (handoffs, §6): `lib.rs`/`boot` wiring,
`crates/libredev-config/src/lib.rs` (the flags existed already; their doc
comments stay theirs to fix), `middleware/metrics.rs` (registry owner),
`prebuilds/metrics.rs` (sibling lane; its install/reset-all/overflow idiom is
followed, not edited), scheduler/rollup internals, generated files, OpenAPI.
No HTTP endpoint, no schema change, and — by invariant — **no scrape-time
query**: scrapes read only in-memory values.

## 2. Exported families

All names carry the `libredev_` server prefix and render on the existing ops
metrics listener (`GET :9121/metrics`) once installed. Every family below is
registered **only when its switch is enabled**; with the shipped config (all
three switches off) the module registers literally nothing and the
exposition is what it was before.

| Family | Switch | Type | Labels | Semantics |
| --- | --- | --- | --- | --- |
| `libredev_db_query_executions` | `collect_db_queries` | gauge vec | `queryid` | `pg_stat_statements.calls` (absolute, cumulative; text-free — server-side digest ids only). Tail past the cap folds onto `queryid="overflow"`. |
| `libredev_db_query_duration_seconds` | `collect_db_queries` | gauge vec | `queryid` | Mean execution seconds per digest over the last refresh window (0 = no executions in window). Window resets on server-side counter regressions. |
| `libredev_agent_connection_count` | `collect_agent_stats` | gauge vec | `method` | Connection-log events in the projection window — the *same* `connection_rows` query that backs `GET /api/v1/deployment/stats`. |
| `libredev_agent_connection_latency_ms` | `collect_agent_stats` | gauge vec | `quantile` | p50/p95 of positive agent-reported latencies, same `latency_rows` query. No sample ⇒ no series (zero is never invented). |
| `libredev_agent_app_session_count` | `collect_agent_stats` | gauge vec | `app` | Latest-report app-session gauges, same `app_rows` query (validated `host:port` labels). |
| `libredev_workspace_count` | `collect_workspace_stats` | gauge vec | `status` | The deployment projection's full fixed status vocabulary, zeroes included (`project_workspaces`, reused verbatim). |
| `libredev_workspace_usage_active_ms` | `collect_workspace_stats` | gauge vec | `workspace` | Today's rolled-up active ms per workspace from `usage_rollups` — the rollup sweeper's durable output, read as-is. |
| `libredev_workspace_usage_pings` | `collect_workspace_stats` | gauge vec | `workspace` | Same bounded row set, ping counts. |
| `libredev_metrics_collector_last_refresh_timestamp_seconds` | per enabled collector | gauge vec | `collector` | Unix seconds of the last successful refresh; staleness is `time() - this`. A failed refresh keeps values and does **not** move it. |
| `libredev_metrics_collector_refresh_interval_seconds` | per enabled collector | gauge vec | `collector` | The validated `refresh_interval` — the export cadence is a defined, scraped value. |
| `libredev_metrics_collector_refresh_failures_total` | per enabled collector | counter vec | `collector` | Refresh attempts whose source errored. Staleness + this counter moving is the stalled-collector signal. |

## 3. Consistency model — refreshers write, scrapes read memory

Each installed collector gets one refresher task
(`MetricsCollectors::spawn_refreshers`, first tick immediate, then every
`refresh_interval`, stopping on the shared `OpsStop`). A refresh snapshots
its source and **replace-all** rewrites its gauge vectors (the prebuild
collector's idiom): the exported set always equals the last observation.
On a source error the previous snapshot stays exported, the failure counter
increments, and freshness freezes — visible, never silently zeroed.

- **Agent stats** call `deployment::connection_rows` / `latency_rows` /
  `app_rows` with `now - TELEMETRY_WINDOW` — literally the API's functions
  and window constant, so gauge and `GET /api/v1/deployment/stats` cannot
  drift. No queries of its own beyond the projection's three.
- **Workspace stats** reuse `deployment::workspace_rows` +
  `project_workspaces` for statuses and read only `usage_rollups` (the
  scheduler-owned projection behind its durable watermark) for per-workspace
  usage. **No second aggregation engine**: this lane never touches
  `workspace_usage_pings`, never re-folds pings, never re-derives statuses.
- **DB queries** read `pg_stat_statements` (mode `QueryDigest`) — see §5.

## 4. Bounds — caps with exact-total overflow folds

| Bound | Value | Fold |
| --- | --- | --- |
| `queryid` label sets | 128 (`MAX_QUERY_LABEL_SETS`) | tail (and digest-less rows) → `queryid="overflow"` |
| `app` label sets | 128 (`MAX_APP_LABELS`) | tail sum → `app="overflow"` |
| `method` label sets | 16 (defensive; DDL CHECK allows 5) | tail sum → `method="overflow"` |
| `workspace` usage series | 256 (`MAX_WORKSPACE_USAGE_LABELS`) | folded **in SQL** (ranked CTE) → `workspace="overflow"` |
| `collector` labels | ≤ 3 (fixed vocabulary) | — |

Every fold keeps the per-snapshot **totals exact** (tests assert exported
sum == seeded sum), and `overflow` is neither a UUID nor a numeric digest,
so folds cannot collide with real entities. `DB_SOURCE_FETCH_LIMIT` (4×)
bounds the `pg_stat_statements` fetch and the collector's window-map memory.
`MIN_REFRESH_INTERVAL` (1 s): `refresh_interval` below it refuses
`CollectorError::InvalidCadence` when any switch is enabled — refused, never
clamped.

## 5. SQL-text non-leakage (db collector)

- `QueryStatSample` is all-numeric (`query_id: Option<i64>`, `calls`,
  `total_exec_micros`) — the type *cannot* carry statement text or
  parameters anywhere in the pipeline, including Debug surfaces.
- `PG_STAT_STATEMENTS_SQL` is a constant so the guarantee is greppable: it
  projects `queryid`, `calls`, `total_exec_time` — **never the `query` text
  column** — scoped `toplevel` and to the current database's `dbid`, capped
  by `LIMIT`. Milliseconds convert to microseconds exactly (`×1000`).
- A unit test scans the rendered exposition for statement-shaped tokens and
  asserts every label value parses as an integer digest or is `overflow`.
- Extension availability is probed at boot (`probe_db_queries_source` →
  `CollectorError::DbSourceUnavailable` naming `pg_stat_statements`) so the
  switch is refused loudly where it cannot work; if installed anyway,
  refresh failures are counted and freshness stalls rather than exporting
  silence.

## 6. Handoffs (exact, intentionally not executed by this lane)

### 6.1 Boot attachment — boot lane (`lib.rs` `serve()`)

`install` registers into the registry `state.metrics` already owns and the
listener already renders, so this is the complete attachment, placed next to
the existing `let ops_stop = metrics::OpsStop::new();` in `serve()` and
**before** the `serve_ops_listeners` task spawns (the immediate first tick
means families are live at the first scrape):

```rust
// Opt-in collectors behind metrics.collect_* (reports/metrics-collection-switches.md).
if state.config.metrics.collect_db_queries
    && let Err(error) = metrics::collectors::probe_db_queries_source(
        state.db.as_ref().expect("db_queries requires the control-plane database"),
    )
    .await
{
    // Loud refusal, not silence: the switch is unusable here.
    tracing::error!(%error, "metrics.collect_db_queries is enabled but unavailable");
    // Boot-lane policy call: fail startup (recommended) or force the switch off.
}
let collectors = metrics::collectors::MetricsCollectors::install(
    &state.metrics,
    &state.config.metrics,
    metrics::collectors::CollectorSources::new(state.db.clone()),
);
if let Some(collectors) = collectors.expect("metrics collectors install") {
    // Handles self-terminate when ops_stop stops (line ~754 already stops it);
    // keep the Vec only if boot wants to abort/await them explicitly.
    let _refresher_handles = collectors.spawn_refreshers(&ops_stop);
    // `collectors` must be kept alive for the process lifetime (Arc in a
    // field/struct owned by the serve task); dropping it does NOT unregister
    // the families, but install is the process's one install.
}
```

Notes: with all switches off `install` returns `Ok(None)` and registers
nothing; a second install into one registry refuses `CollectorError::Registration`.
`serve()`'s error surface (`ServeError`) mapping is the boot lane's call.

### 6.2 Config doc mislabel — config lane

`libredev-config/src/lib.rs` documents `collect_agent_stats` as "workspace
resource statistics" (and neighbors the labels of the three flags). The
runtime semantics are: `collect_db_queries` → per-query digest stats,
`collect_agent_stats` → agent connection/latency/app gauges,
`collect_workspace_stats` → workspace status + per-workspace daily usage.
Only the config lane edits those doc comments; nothing behavioral changes.

### 6.3 Dashboard/alert notes

- Stalled collector: `time() - libredev_metrics_collector_last_refresh_timestamp_seconds{collector=...}`
  rising with `libredev_metrics_collector_refresh_failures_total` moving.
- Throughput per digest: `deriv()`/`increase()` over
  `libredev_db_query_executions` (absolute cumulative value; drop first
  sample after restart).
- Fold honesty: summing a family (including `overflow`) gives the exact
  per-snapshot total.

## 7. Tests written (not executed)

Unit (`metrics/collectors.rs`):

1. `disabled_defaults_install_nothing_at_all` — shipped config registers
   nothing, registry untouched.
2. `enabled_db_queries_export_query_and_duration_series_with_cadence` —
   baseline tick honest (0 means), window mean across ticks, interval gauge,
   unix freshness, one heartbeat per enabled collector.
3. `db_label_cardinality_is_capped_and_overflow_fold_keeps_totals_exact` —
   200 digests → 128 + `overflow`, totals exact.
4. `db_exposition_carries_no_statement_text_or_parameters` — exposition
   scan, numeric-or-overflow labels, text-free Debug, SQL never projects
   `query`.
5. `unsupported_collection_modes_are_refused_not_silently_accepted` — every
   forbidden pairing (incl. wrong-collector and disabled-switch cases)
   refuses `UnsupportedMode` and registers nothing.
6. `sub_min_cadence_and_missing_database_refuse_explicitly` — 0/500 ms
   refuse `InvalidCadence`; enabled switch without pool/source refuses
   `MissingDatabase`, registry untouched.
7. `double_install_into_one_registry_is_refused`.
8. `agent_collector_renders_the_projection_exactly_and_bounds_apps` —
   projection-consistency (export == input), missing-quantile omission,
   replace-all, 128+`overflow` cap with exact fold.
9. `workspace_collector_renders_the_projection_vocabulary_and_usage_rows`.
10. `refresh_failure_keeps_the_last_snapshot_and_counts_it`.
11. `registry_rendering_carries_collectors_next_to_the_existing_families` —
    shared-handle render, disabled db switch absent.
12. `modes_default_to_the_supported_pairings` — supported matrix pinned.
13. (fakes) `FakeDbSource`/`FakeProjection` exercise both traits incl.
    scripted failures.

Listener integration (`tests/metrics_collectors.rs`): enabled switches
render families + cadence/freshness through the real `serve_metrics`
listener (immediate first tick, bearer-free loopback); shipped all-off
defaults add zero collector series.

Postgres (`tests/metrics_collectors_pg.rs`, `TestPg` gate): seeded
connection/latency/app/rollup ground truth exported exactly through
`DbProjection` (window boundary included); full status vocabulary at zero;
300-workspace usage export capped at 256 + `overflow` with exact totals;
`probe_db_queries_source` refuses `DbSourceUnavailable` without the
extension and an installed-but-unavailable db collector counts failures,
stamps no freshness, and fabricates no digest series.

## 8. Validation still required

Nothing in this lane was compiled, clippy'd, or run. Required before merge:

1. `cargo test -p libredev-server` (unit + `--test metrics_collectors`;
   `--test metrics_collectors_pg` where Docker is available).
2. `cargo clippy -p libredev-server --all-targets` (workspace lints are
   `clippy::all` + `pedantic` at warn).
3. The §6.1 boot attachment is not in place until the boot lane lands it;
   until then the collectors are library-complete but never installed, and
   the three config flags remain runtime-inert.
4. Confirm the test container's `pg_stat_statements` assumption stays true
   (refusal path is the contract there); an extension-enabled environment
   additionally deserves a real-digests smoke test of
   `PgStatStatementsSource::sample`.
5. The `toplevel` column requires `pg_stat_statements` 1.8+ (PostgreSQL
   15+); deployments on older extensions must refuse the switch (probe
   succeeds but `sample` errors → failure counter path; consider a version
   check in the probe during review).

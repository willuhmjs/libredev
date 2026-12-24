# Deployment health lane — configured health service, cached reports, mute settings

Closes the audit finding that `health.check_threshold_database` and
`health.check_refresh` were advertised but ignored. The authenticated
`GET /api/v1/health` and the ops health listener now serve through a
configured `HealthService` (threshold from config, reports cached for the
configured refresh with `?force=true` rebuild), a new
`GET`/`PUT /api/v1/debug/health/settings` surface persists dismissed
(muted) sections, and the System Health page exposes mute switches.
Reference behavior: coder `coderd/coderd.go` + `coderd/debug.go`.
Date: 2026-12-23. No generated files touched.

## Files owned by this lane

- `crates/libredev-server/src/health.rs` — the core:
  - `HealthReportCache` (std Mutex `Option<CachedReport>` + tokio build
    Mutex single-flight with double-check; freshness on the injected
    `Clock` vs `check_refresh`) and `HealthService` (db, mesh, realtime,
    version, threshold, refresh, cache; `report(force)`).
  - `health_report` handler now takes `HealthReportQuery { force }`
    (exact `"true"` forces a rebuild) and serves via
    `AppState::health_service()`.
  - `build_report`/`build_report_with_realtime`/`database_section`/
    `database_failure` gained a `db_latency_threshold: Duration` param;
    pure `database_report(samples, threshold)` extracted for the LDB02
    median math (unit-tested).
  - Settings store: `SETTINGS_KEY = "health_settings"` on the `settings`
    KV table (same pattern as `oauth2/settings.rs`), `read_settings`/
    `write_settings` (upsert), `dismissed_sections` (fail-open),
    `apply_dismissals` (serve-time marking, never cached into the report,
    severities untouched — dismissal is cosmetic and reversible without a
    rebuild), `validate_settings` (rejects `unknown` wire values and
    duplicates → 400 `VALIDATION_FAILED`).
  - `debug_routes()` — `GET`/`PUT /debug/health/settings` (GET requires
    `Read`, PUT `Update` on the `"deployment"` pseudo-resource via the
    `Authorizer` extractor; 403 envelope, 400 validation before any
    storage touch, 503 `UNAVAILABLE` without a database).
  - `serve_health_listener` gained a `libredev_config::HealthConfig`
    param and owns its own `HealthService` + cache (raw ops contract
    preserved: same top-level keys, `threshold_ms` in database detail;
    dismissals applied at serve time; no `force` query there — probes
    get the cached answer like the reference debug port).
  - Module unit tests: threshold math (over/under/strict-equal boundary,
    failure detail carries configured threshold), cache freshness window
    on `FixedClock` (microsecond granularity — `FixedClock::advance`
    floors to micros), dismissal decorativeness, validation, force
    literal parsing.
- `crates/libredev-types/src/health.rs` — `HealthSettings` wire DTO
  (`#[serde(default)] dismissed_sections`, utoipa `ToSchema` behind the
  feature, `wire_enum` fallback note: `unknown`/newer values decode to
  `HealthSection::Unknown` for the handler to reject) + roundtrip test.
- `crates/libredev-server/tests/health.rs` — rewritten/extended suite:
  canonical shape, authn-before-probe, configured threshold reaches the
  report (`threshold_ms == 250` in the no-db LDB01 detail), zero-refresh
  never caches, cache-serves-within-window + `force=true` rebuild +
  `force=1` does not rebuild (StubMesh probe counter is the observable),
  `FixedClock` expiry through a directly-built `HealthService`, settings
  routes anonymous-401 / member-403 (both verbs) / validation-before-
  storage 400→503, and two Docker-backed pg tests: settings persistence
  roundtrip incl. the raw `settings` row and dismissal marks on every
  report (top-level severity unchanged), and the updated real-database
  probe test (now uses `?force=true` between mesh transitions).
- Site (System Health mute controls):
  - `site/src/lib/api/health.ts` (+ `health.test.ts`) — hand-written
    `HealthSettings` DTO + `getHealthSettings`/`updateHealthSettings`
    (types.gen.ts is generated and does not carry the schema yet; the
    API test pins URL, CSRF header on PUT, full-replace body, and the
    403/400 envelope surfacing).
  - `site/src/routes/(app)/system/health/+page.svelte` (+ `route.test.ts`)
    — replaced the "Health mute controls unavailable" placeholder with an
    accessible switch per mutable section (reported sections ∪ persisted
    mutes so unmuting is always possible), gated on
    `authorizationCheckQueryOptions({ action: 'update', resource:
    'deployment' })`, save states saving/saved/error, invalidates both
    `metaKeys.healthSettings()` and `metaKeys.health()` on success;
    honest copy (checks keep running; dismissal is a display mark).

## Shared files touched (coordinate before editing)

- `crates/libredev-server/src/lib.rs` — new `pub health_reports:
  Arc<HealthReportCache>` field (SystemClock in `with_options`),
  `with_health_clock` builder (mirrors `with_readiness_clock`),
  `health_service()` deriving a per-request service so `with_mesh`/
  `with_realtime` swaps stay visible; removed the now-unused
  `DB_LATENCY_THRESHOLD` const (the config default documents 15 ms).
  Only my `with_health_clock` region was rustfmt'd — the
  `shutdown`/`sharing_policy` module-order diff is another lane's.
- `crates/libredev-server/src/router.rs` — `debug_routes()` delegates to
  `crate::health::debug_routes()` (delegation keeps `.route()` out of
  router.rs so the inventory scan attributes the routes to health.rs);
  stale "placeholder: currently empty" doc replaced.
- `crates/libredev-server/src/metrics/mod.rs` — `serve_ops_listeners`
  passes `state.config.health.clone()` to `serve_health_listener`.
- `crates/libredev-server/tests/ops_listeners.rs` — 4 call sites pass
  `HealthConfig::default()` / `state.config.health.clone()`. All 6 pass.
- `crates/libredev-server/tests/realtime_ha.rs` —
  `build_report_with_realtime` call passes the default threshold. All 11
  pass.
- `crates/xtask/src/surface.rs` — `/health` row gained the `force` query
  param; two new rows for `GET`/`PUT /debug/health/settings`
  (`HealthSettings` request/response refs).
- `crates/libredev-types/src/openapi.rs` — `HealthSettings` registered in
  the shared utoipa catalog (import + `components(schemas(...))`).
- `crates/libredev-types/tests/openapi.rs` — new test pins
  `HealthSettings` in the shared document with its
  `dismissed_sections: array<$ref HealthSection>` shape (prevents a
  dangling `$ref` in the regenerated snapshot).
- `crates/libredev-server/tests/openapi_inventory.rs` — MANIFEST entry
  `("health.rs", "debug_routes", Mount::Api("/api/v1"))` placed BEFORE
  the `("health.rs", "", Mount::Excluded(...))` catch-all (lookup is
  first-match). Follows the surface lane's final convention: mounted and
  live ⇒ `Api`, drift closes centrally.

## OpenAPI integration state (for the parent)

- `cargo run -p xtask -- openapi --check` runs the generator cleanly with
  my rows and still reports staleness exactly as
  `reports/openapi-surface-integration.md` predicts. The next central
  `cargo run -p xtask -- openapi --write` now closes **38** pending
  operations: the documented 36 plus my two
  (`GET /api/v1/debug/health/settings`,
  `PUT /api/v1/debug/health/settings`). The `force` query on `/health`
  changes only the operation's parameters, not the op count. Verified via
  a scratch copy of the inventory test (deleted after one run): scan
  attributes both ops to `health.rs::debug_routes`,
  `in snapshot but not mounted: []`, live-router forward probes green
  (TRACE → 405 on the mounted path, as the harness expects).

## Verification

- `cargo test -p libredev-server --lib` — 750 pass (incl. 10 new/updated
  health module tests).
- `cargo test -p libredev-server --test health` — 11 pass, including 2
  Docker-backed pg tests.
- `cargo test -p libredev-server --test ops_listeners` — 6 pass (ops
  report still equals the authenticated route report).
- `cargo test -p libredev-server --test realtime_ha` — 11 pass.
- `cargo test -p libredev-types` — all targets pass (incl. the new
  catalog pin).
- `cargo check --workspace --all-targets` — green except one external
  failure below.
- Site: `vitest run` full suite 1211 pass; `svelte-check` 0 errors;
  eslint clean; prettier clean on all five touched files.

## Known failures NOT owned by this lane

- `openapi_inventory::every_mounted_route_is_in_snapshot` fails before
  reaching the drift comparison on **two other lanes' unclassified
  routers**: `agents/detail.rs::agent_detail_routes` (untracked,
  agent-detail lane) and `secrets/batch.rs::routes` (user-secrets-batch
  lane). Once those lanes add MANIFEST rows, the remaining failure is
  only the expected snapshot drift (their ops + this lane's 2 + the other
  34 documented), all closed by the parent's regeneration.
- `cargo check --workspace --all-targets` fails on
  `libredev-cli/tests/sharing_state.rs` (`Times: From<usize>` in a
  mockall `.expect`) — cli-sharing-state lane WIP, untracked.
- rustfmt module-order (`shutdown`/`sharing_policy`) and many
  `sharing_policy`/`github_auth`/`boot`/`templates` formatting diffs in
  the server crate belong to concurrent lanes; this lane formatted only
  its own files and its own lib.rs region.

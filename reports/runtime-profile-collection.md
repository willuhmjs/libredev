# Runtime profile collection lane — authenticated profiler adapter, raw-byte SDK, CLI workflow

Adds authenticated runtime profile collection behind the existing
deployment-debug authorization boundary: a server adapter
(`GET /api/v1/debug/profile` catalog + `GET /api/v1/debug/profile/{profile}`
raw-archive collection) on a cancellation-safe single-flight seam with an
explicit profile allow-list, a 10 s default / 60 s maximum duration window,
and a 32 MiB archive ceiling; a raw-byte client in the SDK; a
`libredev debug profile` CLI workflow; and an accessible disclosure (with a
live catalog link) on the System Health page. The default build compiles
**no** profiler backend — the honest contract is `profiler_enabled = false`
in the catalog and `503 UNAVAILABLE` on every collect, so no unauthenticated
or unprofiled deployment can ever be surprised by a running profiler, and
the ops health/metrics listeners deliberately gained no profiler twin. Go
`expvar`/`cmdline`/`goroutine` families are not reproduced: the allow-list
(`cpu`, `wall`, `heap`, `alloc`) is the only vocabulary and anything else
answers `404`. Reference behavior: coder `coderd/debug.go` (pprof mount),
deliberately narrowed through the RBAC funnel instead of a side mux.
Date: 2026-12-23. No generated files touched. **Validation still
required — nothing in this lane was compiled or run** (lane rules:
tests written, not executed).

## Files owned by this lane

- `crates/libredev-types/src/profiling.rs` — the wire DTOs: `ProfileKind`
  (`wire_enum!`; `ALLOWED` is the complete served vocabulary; `from_wire`
  decodes only allow-listed values, `Unknown` never resolves to a route;
  `supports_duration` splits timed (`cpu`/`wall`) from snapshot
  (`heap`/`alloc`) kinds), `ProfileCollectionOptions` (snake_case
  `duration_ms`, absent means server default), `ProfileDescriptor`,
  `ProfileCatalog` (advertises `default_duration_ms = 10_000`,
  `max_duration_ms = 60_000`, `max_archive_bytes = 33_554_432`,
  `profiler_enabled`), and `profile_archive_filename`. Unit tests pin the
  allow-list decode (Go families/casing/newer values → `None`), duration
  applicability, serde shapes, and the documented constants.
- `crates/libredev-server/src/debug/profile.rs` + `debug/mod.rs` (new
  module tree) — the adapter:
  - `ProfileSource` backend seam (cancellation-safety documented as a
    contract: the handler drops the future on client disconnect and
    watchdog timeout) + `DisabledProfileSource` honest default.
  - `ProfileService`: process-wide `OnceLock` shared service (AppState
    untouched), `collect` = enabled-check → single-flight claim (`AtomicBool`
    swap, second caller answers `409 CONFLICT`, never queues) → RAII
    `SlotGuard` (frees the slot on success, failure, watchdog, **and**
    handler-future cancellation) → watchdog (`duration + COLLECTION_GRACE`
    via `tokio::time::timeout`, so a wedged backend cannot hold the slot)
    → hard size ceiling (`413` via `entity_too_large`, refused whole — a
    truncated archive would lie). Backend failure strings are sanitized
    (control chars collapsed, char-boundary truncation) into the spec 17
    envelope, mirroring the health probe sanitizer.
  - Handlers: `GET /debug/profile` (catalog; `Authorizer::require(Read,
    deployment)`) and `GET /debug/profile/{profile}` (collect;
    `require(Update, deployment)` — profiling is an operational act),
    drain check, allow-list 404, duration window enforced before any slot
    claim (absent → default; explicit → integer, `> 0`, `≤ 60_000`,
    rejected on snapshot kinds). Success is a raw `Response`: backend
    content type (octet-stream default, invalid declared types degrade
    instead of 500), `Content-Disposition: attachment` with the stable
    filename, `Cache-Control: no-store`.
  - `routes()` (shared service, mounted by the router) /
    `routes_with(service)` (test seam).
  - Unit tests: allow-list, duration default/max/overflow/zero/garbage/
    snapshot-window refusals; disabled-backend 503-before-claim;
    single-flight conflict and slot re-arm after completion; abort-style
    cancellation freeing the slot (multi-thread runtime); watchdog
    (`start_paused`) cancelling a wedged backend; oversized archives
    refused whole with no bytes served; sanitizer behavior; header shape;
    and mounted-tree tests over the same `Authorizer` funnel as the health
    settings lane (anonymous 401 on both routes before any profiler state,
    member 403 on both, owner catalog 200 shape, byte-for-byte archive
    fidelity including `NUL`/`0xFF`, query duration reaching the backend,
    `duration_ms=60000` accepted / `60001` → `VALIDATION_FAILED`, Go
    families 404, disabled backend 503 + honest catalog, and the
    `router::debug_routes()` mount itself).
- `crates/libredev-server/src/lib.rs`, `crates/libredev-server/src/router.rs`
  — registration only: `pub mod debug;` and `debug_routes()` merging
  `crate::debug::profile::routes()` beside the health settings. Route
  ordering/extension layering follows the existing `api_router_with_auth`
  tail (`AddExtensionLayer::new(auth)` applies across merged debug trees),
  and the ops listeners are explicitly documented as not gaining a profile
  route.
- `crates/libredev-client/src/profiling.rs` — raw-byte SDK (no
  `endpoints.rs` growth): `profile_catalog()`, `collect_profile(kind,
  options)` over the shared `get_bytes` path (credentials + envelope
  decoding identical to JSON calls) returning `ProfileArchive { kind,
  content_type, bytes }` with a Debug impl that prints the byte count, not
  the bytes; convenience verbs per kind; out-of-allow-list kinds refused
  client-side with `Error::Unsupported` (no phantom 404 round trip); timed
  kinds send `duration_ms` only when explicit, snapshots never send one.
  Wiremock tests: catalog decode, 4 KiB binary round-trip byte-for-byte
  (NULs/high bytes), duration query shape, local refusal without network,
  401/403/409/413/503 envelope decoding, and token-redaction of rendered
  errors.
- `crates/libredev-cli/src/cli.rs`, `crates/libredev-cli/src/lib.rs` —
  `libredev debug profile [--list] [NAME] [--duration 15s] [-f FILE]
  [--json]`: catalog listing (human table or `--json`), local shape
  validation (`ms`/`s` duration parsing with overflow check, snapshot
  `--duration` refusal, Go-family names refused with a hint, client-side
  60 s ceiling mirroring the server), raw bytes written verbatim (`-` sends
  the archive on stdout with the summary on stderr so pipes stay
  parseable), empty-archive refusal, and a failure renderer that maps
  401/403/409/413/503 to next steps on top of the envelope (credentials
  never rendered). clap tree tests pin the documented shapes and flag
  constraints; pure-function tests pin parsing, selection, catalog
  rendering, and redaction.
- `site/src/routes/(app)/system/health/+page.svelte` +
  `route.test.ts` — a "Runtime profiling" disclosure card: a real anchor to
  `/api/v1/debug/profile` (a browser session authenticates it), the CLI
  commands spelled out, and the read/update grant split named honestly.
  Contract tests pin the heading, link, commands, and grant copy.
- `crates/libredev-types/src/lib.rs`, `crates/libredev-client/src/lib.rs`
  — registration-only `pub mod profiling;` lines in the mounted-domain
  style (no re-export churn).

## Handoffs left to the surface owner

- OpenAPI: the two new paths and `ProfileCatalog`/`ProfileDescriptor`/
  `ProfileKind` schemas need the generated `openapi.json` snapshot +
  inventory update (xtask flow); `utoipa::ToSchema` is already derived
  behind the feature for registration.
- Boot wiring for a real backend: hand `ProfileService::new` (or a per-
  state variant) a native `ProfileSource` implementation when a profiler
  crate is adopted; until then the shared `DisabledProfileSource` is the
  contract, and the catalog says so.

## Validation still required

Not compiled, not run (lane rule). First commands for the validator:
`cargo test -p libredev-types -p libredev-client -p libredev-cli -p
libredev-server profiling`, the debug-profile mounted tests inside
`cargo test -p libredev-server debug::profile`, and
`pnpm -C site test route` for the health-page contract; plus clippy for
the new modules.

# Access/WebSocket health-probe lane — active access-surface probes and the debug echo endpoint

Closes the declared-but-missing `websocket` and `access_url` health
sections (spec 17 section 2.2 code table `LWS01..LWS06`, `LAU01..LAU04`).
`HealthService` now actively probes the operator-configured `access_url`:
the `websocket` section runs bounded text/binary echo rounds against this
deployment's own debug endpoint (`GET /api/v1/debug/ws/echo`) through the
access URL, authenticating with a short-lived health-scoped `ldvh_`
ticket (never a user PAT or session); the `access_url` section performs
one bounded `GET {access_url}/healthz` recording reachability, HTTP
status, and a size-capped body. Both dials ride the shared
`crate::net::validated_dial` SSRF guard (policy check once, addresses
pinned to the connection, private ranges allowed for loopback/private
access URLs, always-blocked ranges stay blocked). The System Health page
renders both probe summaries and a manual "Re-run checks" button
(`GET /health?force=true`). Date: 2026-12-23. No generated files,
OpenAPI surface/inventory, authorization core, `authn/handlers.rs`,
`authn/store.rs`, coder_agents, or external_auth files touched.

## Files owned by this lane

- `crates/libredev-server/src/health.rs` — the whole access-surface half:
  - Stable codes `LWS01..LWS06` / `LAU01..LAU04` as `pub const
    CODE_WS_*` / `CODE_AU_*` (append-only wire contract; module docs
    carry the code table).
  - `ProbePolicy { dial, handshake, round, http, overall }` (production
    defaults; tests shorten the deadlines so timeout coverage settles in
    milliseconds) and `AccessProbes { access_url, tickets, policy }` —
    the cheap-to-clone probe bundle `HealthService` carries.
  - `HealthService::with_access_probes(probes)`: every cache-miss build
    runs `websocket_probe` and `access_url_probe` concurrently under the
    `overall` deadline (a wedged listener pays its own deadline, never
    doubling the report's latency), pushes both sections, and recomputes
    the aggregate severity through the shared `aggregate_severity`
    (sections and declared severity can never disagree). No access URL
    configured → `probes: None` → both sections omitted exactly like the
    unwired mesh; dismissal marking tolerates the absent sections.
    Muting stays serve-time-only (probed verdicts never cached over),
    `?force=true` still bypasses the cache and re-runs the probes.
  - `ProbeFailure { code, stage, round, status, detail }` renders the
    section's `failure` detail JSON + stable-code warning; `LWS06`
    (ticket mint failure) is a Warning with nothing dialed, everything
    else an Error; `reachable`/`upgraded` are derived from the code so
    the detail never lies. `sanitize_detail` collapses control
    characters and cuts on char boundaries before any transport string
    enters the report. `dial_or_blocked` splits the validated-dial
    guard's "is blocked" refusal (LWS05/LAU04) from DNS/connect failures
    (LWS01/LAU01).
  - Health-scoped tickets: `TICKET_PREFIX = "ldvh_"` (the bearer pipeline
    rejects the shape as a malformed token, so only the echo route's
    `redeem_ticket` accepts it), `TICKET_TTL = 30 s`,
    `HealthTicketStore` seam with `PgTicketStore` (hash-only rows on the
    shared `settings` KV, `FOR UPDATE` redeem-and-delete single use,
    TTL + opportunistic sweep) and the process-global
    `MemoryTicketStore` for state-only assemblies; `default_ticket_store`
    picks per pool. `HealthTicket`'s `Display` redacts the secret.
    `parse_health_ticket` shape-checks before any store touch.
  - `websocket_probe`: mint ticket → `echo_target` (fixed
    `WS_ECHO_PATH` at the access URL's origin, http(s)/ws(s) only) →
    `validated_dial(target, allow_private = true)` → per-address pinned
    TCP connect, rustls wrap with SNI against the *original* host (pin
    never changes identity) → `client_async` handshake under the
    handshake deadline with the bearer ticket → `WS_ECHO_ROUNDS = 3`
    alternating text/binary nonce-stamped rounds with per-round send/
    receive deadlines; frame-kind or content mismatch is `LWS03`,
    refused upgrade/socket drop `LWS04`, deadline `LWS02`.
  - `access_url_probe`: `healthz_target` (origin + fixed
    `ACCESS_HEALTHZ_PATH`) → `validated_dial` → reqwest with redirects
    off, DNS pinned to the validated address (same rule as the audit
    webhook), whole-request deadline; body read capped at
    `ACCESS_BODY_CAP = 4 KiB` with a `body_truncated` flag; non-200 is
    `LAU03` (and `reachable: true` — an HTTP status proves the dial),
    timeout `LAU02`, read failure `LAU01`, policy refusal `LAU04`.
  - `debug_ws_echo` (`GET /api/v1/debug/ws/echo`, merged by
    `debug_routes()`): pre-upgrade gates answer plain HTTP in order —
    drain (503 + `Retry-After`), Origin (`crate::terminal::origin_allowed`,
    403), credential (`ldvh_` ticket redeems → nil principal so probes
    never consume a user's cap, uniform 401 otherwise; else session +
    deployment `Read` grant, 401/403), then the realtime registry's
    WebSocket admission (503 + `Retry-After`, never evicting live
    streams). Post-upgrade: verbatim text/binary echo under
    `ECHO_MAX_MESSAGE_BYTES = 64 KiB` (transport refuses oversized with
    1009), first-frame/idle/session deadlines
    (`ECHO_FIRST_FRAME_TIMEOUT`/`ECHO_IDLE_TIMEOUT`/`ECHO_SESSION_CAP`),
    per-write budget, registry drain honored with close 1001, permit
    dropped exactly when the transport exits.
  - `serve_health_listener` gained `access_url: Option<Url>` +
    `health: libredev_config::HealthConfig` params and attaches the same
    `AccessProbes` to its own `HealthService`, so the ops port's
    unauthenticated report carries the probe sections whenever the
    deployment configures an access URL.
  - Module unit tests: ticket parse/issue/redeem (single use, expiry,
    wrong secret, unknown id), target mapping (scheme/host/port +
    non-dialable refusals), sanitizer boundaries, policy-vs-dial split,
    failure→section shapes (`reachable`/`upgraded`/`rounds_completed`/
    `status`), display redaction.
- `crates/libredev-types/src/health.rs` — `HealthSection` extended
  append-only with `Websocket` / `AccessUrl` (wire values `websocket`,
  `access_url`); the section report already flattens the probe detail.
- `crates/libredev-server/src/lib.rs` — `AppState::health_service()`
  attaches `AccessProbes` (config `access_url` + `default_ticket_store`
  over the same pool + `ProbePolicy::default`), so every replica redeems
  what any replica minted; `debug_ws_echo`'s redeem side resolves the
  identical store.
- `crates/libredev-server/src/router.rs` — `/api/v1/health` handler and
  the `debug_routes()` merge (settings routes + `/debug/ws/echo`).
- `crates/libredev-server/src/metrics/mod.rs` — the
  `serve_ops_listeners` call site (`:373`) now passes
  `state.config.access_url.clone()` and `state.config.health.clone()`
  into `serve_health_listener` (the two new params, in order).
- `crates/libredev-server/Cargo.toml` + workspace `Cargo.toml` —
  `tokio-tungstenite 0.30` (features `connect`, `handshake`,
  `rustls-tls-webpki-roots`), `webpki-roots 1`, reqwest `stream`/`form`
  features; `rustls`, `tokio-rustls 0.26`, `hex`, `sha2`, `subtle` were
  already direct deps.
- `site/src/lib/api/health.ts` (+ `health.test.ts`) — `getHealthReport(force)`
  and tolerant decoders `websocketProbeSummary` / `accessUrlProbeSummary`
  (unknown payloads read as no-summary, stable failure codes passed
  through verbatim).
- `site/src/routes/(app)/system/health/+page.svelte` (+ `route.test.ts`)
  — per-row echo-round/access-URL detail blocks (rounds, RTTs, dial/
  upgrade state, status/latency/body size + truncation, `code stage —
  detail` failures) and the "Re-run checks" mutation that force-rebuilds
  and publishes the forced report straight into the polled query's cache
  slot with pending/success/error lines.

## Naming/visibility stabilized (code only)

- `Message` stays the single server-side section-message struct (pub)
  consumed by `health.rs`, `realtime/mod.rs`, and `provisionerd_host`;
  the axum socket type is imported as `WsMessage` and the tungstenite
  client type as `ClientMessage` inside the probe functions — three
  `Message` kinds, no aliasing collision, and the integration suite
  imports `health::Message` directly.
- `AccessProbes` fields are `pub` (built by `lib.rs`,
  `serve_health_listener`, and the test harness); `ProbeFailure` fields
  stay private (constructed only inside the module, rendered via
  `message()`/`error_json()`); `ProbePolicy` fields are `pub` for the
  test harness. Probe functions (`websocket_probe`, `access_url_probe`,
  `run_ws_rounds`, `run_healthz`, `dial_pinned`, `dial_tls`) stay
  module-private behind `HealthService::report`; only `debug_ws_echo`,
  `default_ticket_store`, `redeem_ticket`, `parse_health_ticket`, and
  the code/const surface are `pub`.
- `default_ticket_store` returns `Arc<dyn HealthTicketStore>` — pool →
  `PgTicketStore`, no pool → the process-global `MemoryTicketStore`
  (probe and echo route share one map in a state-only assembly).

## Verification performed here (build/test forbidden)

No compile or test run was possible in this pass, so every external seam
was cross-checked statically against the exact vendored sources and the
lockfile:

- axum 0.8.9 (tokio-tungstenite 0.29 wire types behind its own
  `ws::Message`/`CloseFrame { code: u16, reason: Utf8Bytes }`,
  `From<&str> for Utf8Bytes`) vs the direct tokio-tungstenite 0.30 /
  tungstenite 0.30 client types (`Message::Text(Utf8Bytes)`,
  `Error::Http(Box<Response<Option<Vec<u8>>>>`, `close(None)`,
  `MaybeTlsStream::Rustls` under the enabled `__rustls-tls`,
  `IntoClientRequest for &str`, `From<String> for Utf8Bytes`) — the two
  versions never exchange values.
- reqwest 0.13 `resolve(&str, SocketAddr)`, `chunk()` behind `stream`;
  rustls 0.23.49 `RootCertStore: Extend<TrustAnchor<'static>>` +
  `webpki-roots 1`'s `TLS_SERVER_ROOTS: &[TrustAnchor<'static>]`;
  `aws_lc_rs::default_provider`.
- `crate::net::validated_dial(&Url, bool) -> Result<ValidatedDial, String>`,
  `realtime::ws::{draining_response, capacity_response}` (`pub mod ws`),
  `terminal::origin_allowed`, `require_session(&AuthService, &Parts)`
  (the `&mut parts` call sites coerce), `Authorizer::from_context`,
  `AuthService` reached via the API's `AddExtensionLayer`,
  `libredev_common::Code`/`Error` surface, `DrainState`, `FixedClock`.

## Left as handoffs (deliberately not done here)

- **Required offline tests — present but never executed.** All eight
  case classes exist in `crates/libredev-server/tests/health.rs` against
  local stub/echo servers with `fast_policy()` deadlines: dial failure +
  policy block (LWS01/LWS05/LAU01/LAU04), ticket write (issue) + read
  (redeem, single-use both sockets), wrong-message echo (LWS03),
  non-200 `/healthz` (LAU03 with status), timeouts (LWS02 handshake/
  round, LAU02 request, `overall` backstop), RBAC gates (anonymous 401,
  member-without-grant 403, origin 403, drain 503, cap 503 +
  Retry-After, drain close 1001), and mute (probe sections mute like
  every other section end-to-end). `cargo test -p libredev-server
  --test health` (plus the two Docker-backed pg cases) still has to run
  in a validating environment — nothing in this lane has been compiled
  or executed.
- **Route/DTO handoff:** `/api/v1/debug/ws/echo` is intentionally absent
  from the OpenAPI snapshot (upgrade endpoints stay out of the
  inventory, matching the realtime streams), and `HealthSettings` is
  hand-declared in `site/src/lib/api/health.ts` until the next
  `xtask openapi --write` regeneration publishes it into
  `types.gen.ts`; the OpenAPI surface/inventory files were not touched.
- CLI `server healthcheck` keeps working unchanged: the ops report
  preserves the top-level shape; consumers keying on section names will
  simply see two new sections (and the CLI lane may choose to surface
  them later).

## Known failures NOT owned by this lane

- Everything else in the shared working tree (agent-events streams,
  credential catalog projections, site lanes) is unvalidated here; a
  full-workspace build/test sweep is still required before merge.

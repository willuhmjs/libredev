# First-party app-status producer

Date: 2026-12-23

## Owned changes

- `crates/libredev-agent-api/src/lib.rs`
- `crates/libredev-agent/src/api.rs`
- `crates/libredev-agent/src/appstatus.rs` (new)
- `crates/libredev-agent/src/localapi.rs`
- `crates/libredev-agent/src/lib.rs`
- `reports/first-party-app-status-producer.md`

No server files, generated files, OpenAPI surface, or Svelte files were changed. The agent's app-health probing (`apphealth.rs`) is untouched and remains an independent reporting lane.

## Producer behavior

The agent is now the first-party producer for the `AppStatus` channel (spec 16), completing the path from an in-workspace app to `POST /api/v1/agent/app-status`:

- **DTO (`libredev-agent-api`).** `AppStatusRequest` mirrors the server's `AppStatusBody` wire exactly (`app_id`, `state`, optional `message` skipped when empty, optional `uri` skipped when `None`, `deny_unknown_fields`). `AppStatusState` is the server's snake_case vocabulary with `from_wire`/`as_str` and no unknown-value fallback — producer-authored data must be exact. `MAX_APP_STATUS_MESSAGE_BYTES = 160` mirrors the server's stored cap so intake refuses rather than letting the server silently truncate; `MAX_APP_STATUS_URI_BYTES = 2048` bounds the uri.
- **HTTP client (`api.rs`).** `AgentApi::app_status` posts the transition and consumes the server's `204 No Content` through a new `send_nocontent` helper (a synthetic `Ack`), mapping `409` to `ApiError::StaleEpoch`. The trait default returns a transport error so existing test doubles keep compiling.
- **Local intake (`localapi.rs`).** New route `POST /api/v0/app-status` on the agent unix socket. The declared `Content-Length` is checked against an 8 KiB cap before a single body byte is read; the body is read exactly with a 10 s timeout; the JSON intake schema (`app`, `state`, optional `message`, optional `uri`) rejects unknown fields. Validation order is app resolution, state, message size, uri size/scheme. Every socket answer — success and refusal — is a compile-time static string, so neither the agent credential nor any control-plane error material has a path to a workspace app. Success answers `202` when the transition is queued, not when it is stored.
- **Identity resolution and forwarding (`appstatus.rs`).** `AppStatusReporter` is built once per epoch from the agent's own manifest: slugs resolve to manifest app UUIDs, slugs with non-UUID app ids are remembered and refused as `ManifestMismatch`, and foreign slugs are refused as `UnknownApp` — the server's ownership check is never reached with an unresolvable app. Apps submit only their slug, never a UUID. `submit` is a non-blocking `try_send` into a bounded 32-slot queue (full or closing answers `503`/`QueueFull`, never buffers); a `stop`-class drain task forwards each transition with the agent credential, logs forward failures, and keeps draining — control-plane flakiness never ends the epoch, mirroring app-health semantics. A redial rebuilds reporter and socket together against the fresh manifest.
- **Supervisor wiring (`lib.rs`).** The reporter is constructed from the epoch's manifest before the local API and handed to it as a submission handle; the drain task joins the epoch's stop-class task set. The credential stays behind `submit`.

## Focused tests

- `app_status_dto_tests` in `libredev-agent-api`: wire spellings round-trip, minimal and full serialization (empty/`None` fields skipped), unknown fields and missing state rejected.
- `api.rs`: `app_status` posts the transition and returns the synthetic ack; `409` maps to `StaleEpoch`.
- `appstatus.rs` tests: slug→UUID resolution, unknown slug and non-UUID manifest id refusal, exact state vocabulary, message and uri bounds, uri scheme acceptance, queue-bound refusal, forward-failure survival and continued draining, clean stop, independence from the app-health path (`app_health_calls` stays zero), and `Debug` output that never names the credential.
- `localapi.rs` intake tests: routing (POST intake, GET → 405, POST never reaches the tcp forward path), end-to-end over a real socket (valid transition → 202 and the resolved UUID forwarded; foreign slug → 404; broken manifest id → 503; invalid state → 400; oversized message or uri → 413; disallowed uri scheme → 400; malformed or unknown-field JSON → 400; oversized `Content-Length` refused from the head; truncated body ends the connection without an answer), queue backpressure → 503, failed forwards still answered `202` with nothing credential-shaped in any answer, and reconnect (epoch one stops cleanly, epoch two serves the intake again with a fresh reporter).

**These tests were written but not executed.** Per the write-only restriction, no build or test command was run; the files were verified to parse via standalone `rustfmt`. Compilation, the focused Rust tests, and clippy/fmt checks are still required.

## Explicit handoffs

- The server endpoint, its ownership check, and ingestion sanitization are unchanged and remain the authority; this producer is upstream hygiene, not validation.
- No OpenAPI surface or inventory change: the agent API wire is not part of the public OpenAPI contract (matching how the existing app-health lane ships).
- The workspace-side producer SDK (teaching app templates to call the intake) is out of scope here; the intake contract is `POST /api/v0/app-status` with `{"app","state","message","uri"}`.
- Deferred Svelte status-link rendering work is excluded from this change; see `reports/app-status-ingestion-safety.md` for its render-time validation requirements.

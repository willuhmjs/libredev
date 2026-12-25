# HTTP trailer preservation for timeout bodies

## Scope and root cause

This gate replaces only the deadline body adapter in
`crates/libredev-server/src/middleware/timeouts.rs`. The previous adapter called
`Body::into_data_stream`, consumed that stream's data-only `Stream`
implementation, and rebuilt the body with `Body::from_stream`. In the locked
`axum-core 0.5.6`, that stream implementation discards non-data frames,
including trailers.

No listener, canonicalization, routing, generated OpenAPI/SDK, rotation/agent,
idle-reaper, pool, shutdown, loadtest, ledger, `FEATURES_IMPLEMENTED.md`, or
`continue.md` files were changed.

## Implementation

- Renamed the private `DeadlineStream` adapter to `DeadlineBody` and store the
  original axum `Body` directly instead of a `BodyDataStream`.
- Implemented `http_body::Body` (imported as `HttpBody`) for `DeadlineBody`.
  `poll_frame` polls the inner body with `poll_frame` and returns every
  `Frame<Bytes>` unchanged and in order, including trailers after data.
- Delegated `size_hint` and `is_end_stream` to the inner body.
- Changed `deadline_body` to return `Body::new(DeadlineBody::new(...))`; the
  data-only `Body::from_stream` reconstruction is gone.
- Kept the existing absolute sleep deadline, read/write timeout messages and
  `io::ErrorKind::TimedOut` mapping, and guard handling. Data and trailer frames
  do not finish the guard; end-of-stream and body errors finish it, timeout
  finishes it through the existing deadline branch, and dropping an unfinished
  body still finishes it through `RequestGuard::drop`.
- Left the all-timeouts-disabled early return, request/read and response/write
  wrapping sites, SSE/WebSocket exemptions, streaming classification, and
  content-length preservation logic unchanged.

## Dependency and lockfile status

Axum 0.8.9 re-exports the `HttpBody` trait but not `Frame` or `SizeHint`, so a
direct `http-body` dependency is required to implement and test the frame-level
adapter without relying on a transitive crate.

Changed only:

- `Cargo.toml`: added workspace dependency `http-body = "1.1.0"`.
- `crates/libredev-server/Cargo.toml`: added `http-body = { workspace = true }`.

`http-body 1.1.0` was already present in `Cargo.lock`. **`Cargo.lock` was not
edited and still needs an authorized refresh** to record the new direct
dependency edge in the `libredev-server` package's dependency list. Consequently,
`--locked` Cargo validation is expected to refuse the current manifests until
that refresh occurs. An authorized Cargo resolution command must be run without
`--locked` before locked validation; inspect the resulting lockfile diff rather
than hand-editing it.

## Focused source tests written (not executed)

The existing `middleware::timeouts` test module now has a small frame-based test
body and coverage for:

- `request_read_wrapper_preserves_data_then_trailers`: two data frames followed
  by a trailer through the actual request read-deadline middleware path.
- `response_write_wrapper_preserves_data_then_trailers`: the same ordering
  through the actual response write-deadline middleware path.
- `guard_only_wrapper_preserves_frames_and_finishes_at_end`: response framing
  with no read/write body deadline, guard still active after each data frame and
  the trailer, then idle after end-of-stream.
- `guard_finishes_on_error_and_drop`: guard remains active after data, finishes
  on an inner body error, and finishes when a trailer-bearing body is dropped
  before a subsequent end poll.
- `read_and_write_body_deadlines_are_enforced`: paused-time read and write
  deadlines, including the existing timed-out I/O error kind and exact messages.
- `disabled_timeouts_pass_request_and_response_frames_through`: request and
  response data/trailer ordering with every timeout disabled, and no request
  guard created by the early-return path.
- `deadline_body_delegates_size_hint_and_end_stream`: explicit hint delegation.

Existing SSE and socket-deadline tests remain in place. No test, build, compiler,
formatter, clippy, generator, migration, network, or live-system command was run
under this write-only gate.

## Validation and generation handoff

1. Refresh `Cargo.lock` through Cargo without `--locked`; confirm that the
   lockfile change is limited to the required direct-dependency metadata and
   does not hand-edit or regenerate unrelated files.
2. Run `cargo test -p libredev-server --locked middleware::timeouts`, then the
   broader workspace locked tests, formatting check, and clippy as authorized.
3. Run later-authorized plain-HTTP and TLS wire smokes with trailer-bearing
   chunked requests and responses under read, write, and guard-only wrapping.
   Verify data/trailers reach the peer in order, timeout and guard behavior,
   content-length handling, and unchanged SSE/WebSocket exemptions on both
   transports. These wire smokes were not run here.

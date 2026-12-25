# HTTP deadline-body terminal state

## Scope

Gate 152 is a write-only follow-up to gate 125 (`reports/http-trailer-preservation.md`). It addresses the focused review finding that `DeadlineBody` could poll an expired sleep again after inner end, emit a fresh timeout on every poll, and delegate an end hint that contradicted the next poll.

Changed only:

- `crates/libredev-server/src/middleware/timeouts.rs`
- `reports/http-trailer-terminal-state.md` (this report)

No manifest, lockfile, listener, other server domain, ledger, feature-list, continuation, generated OpenAPI/SDK, or other generated file was edited. The existing `http-body` dependency edges were left unchanged.

## Terminal-state contract

`DeadlineBodyState` now makes the wrapper state explicit:

| State | Poll behavior | `is_end_stream()` | `size_hint()` | Deadline/guard |
| --- | --- | --- | --- | --- |
| `Open`, deadline not expired | Deadline has priority; otherwise poll the inner body and preserve each data/trailer frame | Delegate to the inner body | Delegate to the inner body | Deadline remains armed; guard remains active |
| `Open`, deadline expired | Return the configured timeout error once, then enter `Failed` | `false`, even if the inner body is empty | Default bounds (`lower = 0`, unknown upper), because the next item is an error rather than known data | Deadline is cleared and guard finished when the error is emitted |
| `Ended` | `Ready(None)` on every subsequent poll | `true` | Exact zero | Entered after inner `Ready(None)`; deadline cleared and guard finished |
| `Failed` | `Ready(None)` on every subsequent poll; the first timeout/body error is never repeated | `true`, consistent with terminal `None` polls | Exact zero | Entered after emitting the first timeout or inner body error; deadline cleared and guard finished |

While open, deadline priority is intentional. Thus an expired empty inner body does not advertise end: its next poll produces one timeout, after which the wrapper is terminal and returns `None`. Before expiry, an empty inner body's end hint and exact-zero size hint still delegate normally.

The first inner body error is returned unchanged, preserving its kind, message, and source. Timeout construction retains the existing `io::ErrorKind::TimedOut` values and exact read/write messages. Data and trailer frames remain unchanged and ordered; neither kind of successful frame terminates the wrapper. Dropping an open body still uses `RequestGuard::drop` as the RAII fallback.

`DeadlineBody::terminate` clears the sleep and takes the guard. `RequestGuard::finish` continues to take its request ID before calling `ConnectionControl::finish_request`, so explicit termination followed by guard drop cannot finish the request twice. A test-only finish-call counter now verifies call counts directly instead of inferring exactly-once behavior from the idle phase.

## Exact source edits

In `crates/libredev-server/src/middleware/timeouts.rs`:

- Added `DeadlineBodyState::{Open, Ended, Failed}` and stored it in `DeadlineBody` (currently around lines 257-280).
- Added `DeadlineBody::terminate` to record terminal state, clear `deadline`, and finish/take the guard (around lines 299-307).
- Added `deadline_expired` using the sleep's absolute `deadline()` compared with `Instant::now()` (around lines 309-314). This deliberately does not rely only on `Sleep::is_elapsed()`, which Tokio reports as false before the sleep's first poll.
- Updated `poll_frame` (around lines 322-352) to:
  - return `None` immediately for either terminal state;
  - retain deadline-before-inner priority while open;
  - emit one timeout and then enter `Failed`;
  - enter `Ended` after inner `Ready(None)`;
  - emit the original inner error once and then enter `Failed`;
  - pass successful frames through without changing their order.
- Updated `is_end_stream` and `size_hint` (around lines 356-372) to apply the open/expired/terminal contract above.
- Added `#[cfg(test)]` finish-call accounting to `ControlState` and a `finish_count` test helper (around lines 89-166). Production request tracking is unchanged.
- Added focused test helpers and tests in the existing `middleware::timeouts::tests` module.

The request/read and response/write wrapping sites, all-timeouts-disabled early return, guard-only wrapping, streaming classification, SSE/WebSocket exemptions, socket read/write/idle deadlines, and `preserve_content_length` logic were not changed.

## Focused tests written (not executed)

New tests in `middleware::timeouts::tests` cover:

- `poll_after_inner_end_is_none_before_and_after_deadline`: repeated `None` before and after the original deadline, deadline clearing, terminal hints, and no duplicate guard finish on later polls or drop.
- `repeated_poll_after_timeout_is_none_and_guard_finishes_once`: exact first timeout kind/message, repeated terminal `None`, no later fresh timeout, and exactly one guard finish.
- `repeated_poll_after_body_error_is_none_and_guard_finishes_once`: exact first inner error kind/message, no queued frame after the error, no later timeout, and exactly one guard finish.
- `expired_empty_body_hint_agrees_with_timeout_then_terminal_none`: initial inner hints, expired-open `false`/default hints, one timeout, then terminal `true`/exact-zero hints and `None`.
- `hints_transition_from_inner_to_terminal_wrapper_state`: open inner delegation followed by wrapper-owned terminal hints across repeated polls.
- `guard_finishes_exactly_once_when_open_body_is_dropped`: no finish after an ordinary data frame and one finish on drop.
- `terminal_wrapper_preserves_data_then_trailers`: two data frames, then trailers, then repeated end polls with the new terminal state.

The gate-125 request/read, response/write, guard-only, disabled-passthrough, error/drop, SSE, socket-deadline, and wire tests remain in place. In particular, the existing middleware-level data-plus-trailer regressions were retained.

**No test, cargo/rustc command, build, compilation, formatter, clippy run, generator, migration, network command, live-system check, commit, push, or deploy was executed under this gate.**

## Lockfile and validation handoffs

1. The gate-125 direct `http-body 1.1.0` dependency edges still require their separately authorized `Cargo.lock` refresh. Do not hand-edit the lockfile. After an authorized Cargo resolution without `--locked`, inspect that the diff is limited to the required direct-dependency metadata; this gate changed no dependency edge.
2. Once that lock refresh and test execution are authorized, run the focused `libredev-server` timeout tests with `--locked`, then the broader locked workspace tests, formatting check, and clippy. These remain unrun here.
3. Later-authorized plain-HTTP and TLS wire validation should exercise trailer-bearing chunked requests/responses through read, write, and guard-only wrappers; repeated body polls after end/timeout/error; exact first error behavior; guard completion; content-length preservation; disabled passthrough; and unchanged SSE/WebSocket exemptions. No wire or live-system validation was run here.

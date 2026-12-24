# Loadtest log-follower contract — mounted routes, cursor vs payload continuity

Scope: make the `libredev-loadtest` SSE followers request the routes the server
router actually mounts, stop the driver from reporting a follower as connected
before the HTTP response was even awaited, replace byte-offset continuity math
with separate row-id-cursor and payload analyses, and make the fake driver emit
streams realistic enough for those analyses to be provable. No production
server routes, generated files, OpenAPI surface, or Svelte files were touched.

## Files owned by this lane

- `crates/libredev-loadtest/src/driver.rs` — the fix proper:
  - `StreamKind::JobLogs` renamed to `StreamKind::BuildLogs` (`resource_id` is
    a build id; the mounted route resolves the build's provisioner job
    server-side, job ids are never a route input).
  - `StreamKind::request_path(resource_id) -> Option<String>` is the single
    source of truth for request construction, pinned by contract tests.
  - `LoadDriver::open_stream` trait doc now states the contract: `Ok` only
    after the response head arrived and validated as 2xx +
    `text/event-stream`. `RestDriver::open_stream` now `send().await`s and
    validates status and content type **before** returning a `StreamHandle`
    (previously it spawned and returned `Ok` immediately, so a 404 on an
    unmounted path still counted as a connected follower).
  - `WorkspaceHandle.build_id` carries the create response's
    `latest_build.id` so build-log followers can key `/builds/{buildId}/logs`.
  - `StreamEvent.seq` exposes a per-source payload sequence when the payload
    carries one (`frame_seq`), kept separate from the row-id cursor `id`.
  - `FakeDriver` rewritten: shared per-`(kind, resource_id)` `FakeLogSource`
    (committed rows, table-like row ids starting at 1000 with nonconsecutive
    steps 3..=13, per-source `seq`), a producer task alive while followers
    watch the source, `tokio::sync::watch` wakeups, kind-shaped JSON payloads
    (`AgentLog`-like / `JobLog`-like with `stage` / event-like, each with
    RFC 3339 `created_at` and `seq`). New knobs: `emit_duplicate` (at-least-once
    replay of the cursor row on resume) and `stream_http_fail` (404 before any
    handle); `emit_gap` now skips a payload sequence while row ids keep
    advancing (realistic payload loss, not fake byte loss).
  - Tests (written, **not executed**): mounted-path pinning including negative
    pins against `/jobs/{id}/logs` and `/agents/{id}/logs`; realistic
    nonconsecutive ids and JSON payloads; strictly-after resume; armed
    duplicate resume; `stream_http_fail` yields no handle; `emit_gap` breaks
    sequences but not row monotonicity; raw-`TcpListener` `RestDriver`
    contract tests capturing request heads — exact mounted paths,
    `Last-Event-ID` on resume, 404 → `Err`, 200 JSON page → `Err`.
- `crates/libredev-loadtest/src/scenario.rs` — `byte_continuity`/`Continuity`
  replaced by `LogFrame { row_id, seq, payload_len }` plus:
  - `cursor_continuity` — duplicates (id == max seen) and regressions (id <
    max); id steps carry no information and are never byte loss.
  - `resume_is_clean(cursor, first_row_id)` — the first resumed row must be
    strictly greater than the cursor the reopen sent.
  - `payload_continuity(&[LogFrame]) -> Option<PayloadContinuity>` — judged
    only from the payloads' own `seq`; `None` (→ BLOCKED upstream) when no
    payload carries one. It never consults row ids; `next_id ==
    previous_id + payload_len` byte inference is gone.
  - Tests for all of the above, including "wildly scattered ids with an
    unbroken sequence are complete" and "row ids alone are no evidence".
- `crates/libredev-loadtest/src/run.rs` —
  - `FollowerResult` gains `kind`, `frames: Vec<LogFrame>`,
    `resume_violations`; `opened` is set only after `open_stream` returns
    `Ok`, which by the trait contract means the response already validated.
  - `run_follower` records the resume cursor on every reopen and flags the
    first resumed row that is not strictly after it.
  - `spawn_followers` takes `Vec<(StreamKind, String)>` so one scenario can
    follow both mounted log routes.
  - `log_stream` splits followers: `followers.div_ceil(2).max(1)` on
    `/agents/{agentId}/startup-logs?follow=true`, the remainder on
    `/builds/{buildId}/logs` keyed on `WorkspaceHandle.build_id`. Checks:
    `followers_connected`, `build_log_followers_connected` (BLOCKED when no
    build id is known — honest C14-style verdict), `log_cursor_regressions`
    Eq 0, `log_row_duplicates` Eq 0, `log_resume_violations` Eq 0,
    `log_payload_gaps` Eq 0 (BLOCKED when no payload exposes a sequence),
    `resync_signals`, `failed_resumes`, `resume_outage_p99`. Metrics:
    `log_follower_rows`, `log_follower_payload_bytes`,
    `log_payload_seq_duplicates`. `log_byte_gaps`/`log_byte_overlaps` and the
    `log_follower_bytes` metric are retired.
  - Scenario tests (written, not executed): clean run passes both axes;
    `emit_gap` fails only the payload axis while cursor checks stay green;
    `stream_http_fail` reports 0 connected (Fail, not Pass); `emit_duplicate`
    fails duplicates and resume violations.
- `crates/libredev-loadtest/Cargo.toml` — untouched (workspace `tokio` has
  `features = ["full"]`, so contract tests need no new dependencies).

## Route contract (mounted surface, read-only reference)

| StreamKind        | Request (under `/api/v1`)                          | Resume                     | resource_id |
| ----------------- | -------------------------------------------------- | -------------------------- | ----------- |
| `BuildLogs`       | `GET /builds/{buildId}/logs` (follow defaults true) | `Last-Event-ID` row id, strictly-after | build id (from create response `latest_build.id`) |
| `AgentLogs`       | `GET /agents/{agentId}/startup-logs?follow=true`    | `Last-Event-ID` row id, strictly-after | agent id    |
| `WorkspaceEvents` | `GET /workspaces/{id}/events`                       | event cursor               | workspace id |
| `Notifications`   | — (deferred product; `request_path` → `None`)       | —                          | —           |

Never requested: `/jobs/{id}/logs`, `/agents/{id}/logs` (unmounted; pinned by
`stream_paths_are_the_mounted_routes` and the captured-head assertions).
Reference sources: `crates/libredev-server/src/agents/startup_logs.rs`,
`crates/libredev-server/src/builds/mod.rs`, `crates/libredev-server/src/router.rs`.

## Cursor vs payload separation

The mounted log routes carry database row ids as SSE event ids. Ids only ever
increase; they skip whenever any other writer commits to the shared table, and
the step has no relationship to payload size. Therefore:

- **Cursor axis** (row ids): monotonicity, duplicates, and strictly-after
  resume. Nonconsecutive ids are normal, never loss.
- **Payload axis** (per-source `seq` / fixture): every payload exactly once.
  Against real deployments (`AgentLog`/`JobLog` payloads carry no `seq`) the
  payload check reports BLOCKED rather than silently passing or inferring
  byte loss — which is the honest behavior until the product exposes a
  per-source sequence or a fixture is negotiated.

## Verification — still required

This lane ran under a write-only constraint: **no cargo/rustc/pnpm/vitest
commands were executed**. All tests above are written but not run, and the
change is not validated. Before merging, run at least:

- `cargo test -p libredev-loadtest` (driver contract tests incl. the raw-TCP
  `RestDriver` head captures, scenario analyzer tests, scenario tests incl.
  the four `log_stream` outcome tests).
- `cargo clippy -p libredev-loadtest --all-targets` (new code targets the
  pedantic set used by the crate).
- `cargo fmt --check -p libredev-loadtest` (new code was hand-formatted).

Known follow-ups out of this lane's scope: wiring a real per-source sequence
(or fixture route) into the product payloads so `log_payload_gaps` can move
from BLOCKED to measured against live deployments.

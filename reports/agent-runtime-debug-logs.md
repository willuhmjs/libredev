# Agent runtime debug logs — rotating file appender and the bounded `GET /api/v0/debug/logs` local read

Closes the agent-side half of the agent-runtime debug-log gap: the agent
now persists its own `tracing` stream to a rotating, owner-only file under
the configured log directory and serves it over the agent's unix-socket
local API for support bundles. The existing process-stream subscriber is
**preserved verbatim in behavior** (`RUST_LOG`/`EnvFilter` default `info`,
`LIBREDEV_AGENT_LOG_JSON` line-format toggle, stderr output): it is now
composed as a `Layer` so the rotating debug-log layer is *additive* — one
subscriber, two sinks. Coder's `agent/debuglogs.go` (same route name, 10
MiB active / 100 MiB combined ceilings) was consulted as a behavioral
reference only; this is an independent implementation and no Coder source
is copied (`LICENSE.enterprise` not implicated). Date: 2026-12-23. No
server files, `libredev-client`, CLI, `support_bundle.rs`, `boot.rs`,
authorization, config, OpenAPI, or generated files touched. No new Cargo
dependencies (std + chrono + thiserror + tracing-subscriber, all already
agent deps).

## Wire contract (pinned — the integration lane builds against this)

`GET /api/v0/debug/logs[?after=<RFC3339>]` on the agent's unix socket
(`<state_dir>/agent.sock`). Credential-free by construction: the read never
consults the control plane, so the agent credential (`ldv_ag…`) has no
path to this socket.

- **200 success**: body is *raw log bytes* — `Content-Type: text/plain;
  charset=utf-8`, never a JSON envelope, byte-exact line structure
  (newline-terminated records, oldest first). Every 200 carries
  `X-LibreDev-Logs-Truncated: true|false`
  ([`LOGS_TRUNCATED_HEADER`](../crates/libredev-agent/src/localapi.rs)),
  plus an exact `Content-Length` and `Connection: close`.
- **`?after=` cursor**: at most one `after` key, value percent-decoded,
  must be a full RFC 3339 timestamp (`2026-12-23T10:00:00Z`,
  `…T10:00:00.500Z`, or `…T10:00:00+02:00`). Absent key = newest window.
  An empty, duplicate, or unparsable value is an honest **400** (a silently
  ignored malformed cursor would silently widen or empty the window).
  Unknown query keys are ignored — they cannot change what the read may
  return.
- **Status map**: non-GET → 405 · malformed cursor → 400 · route unwired or
  log root/active file missing (e.g. an older agent that never created it)
  → 503 with a one-line reason · active/rotated file open failure or
  blocking-pool panic → 500. **An empty 200 is never produced for a
  failure**; a legitimately-empty window (future cursor) *is* a 200 with an
  empty body and `X-LibreDev-Logs-Truncated: false`, which is honest — the
  records provably predate the cursor.
- Error bodies are static strings plus OS error material for paths under
  the agent's own log root; no request content, no environment values, no
  credential-shaped material (covered by test).

Truncation honesty is two-layered on purpose:

- **Authoritative**: the `X-LibreDev-Logs-Truncated` header. Its value is
  chosen from `DebugLogRead::truncated` by the response writer; log bytes
  cannot influence it. Consumers must trust the header, not the body.
- **Advisory in-body markers**: every omission also inserts a line prefixed
  `# libredev-debuglogs ` (constant `MARKER_PREFIX`) at the chronological
  position of the gap. These are *advisory*: a workspace user who can write
  the log directory can forge the prefix inside log content, which is why
  the header (not the markers) is the signal, and why forged markers can at
  worst add noise, never hide a real omission (the header still says
  `true`).

Marker vocabulary (code + human text, `true` alongside in the header):

| Code | Meaning |
| --- | --- |
| `REFUSED_ENTRY` | N names matching the log grammar were symlinks/non-regular — skipped, never opened, never followed |
| `FILE_COUNT_OMITTED` | Older files beyond the file-count bound were not read |
| `CEILING_OMITTED` | The oldest bytes (whole lines) at a file's head exceeded the per-file read ceiling |
| `CURSOR_OMITTED` | Leading lines before any timestamped record could not be placed in time and cannot satisfy `after` |
| `BUDGET_OMITTED` | Oldest whole lines / whole older files exceeded the combined response ceiling |
| `FILE_VANISHED` | A file disappeared or was swapped for a non-regular file between enumeration and open (rotation race) |
| `RETENTION_OMITTED` | `after` predates the oldest retained generation while the store is at its retention bound — the requested window was deleted by rotation, not missed |

## Bounds (constants in `debuglogs.rs`, defaults = contract)

- Read side (`ReadLimits`, injectable for tests): active-read ceiling
  `DEBUG_LOGS_ACTIVE_MAX_BYTES = 10 MiB` (per file, newest tail kept),
  combined response ceiling `DEBUG_LOGS_COMBINED_MAX_BYTES = 100 MiB`
  (newest files budgeted first), `DEBUG_LOGS_MAX_FILES = 64` matching files
  considered at all, `DEBUG_LOGS_MAX_DIR_ENTRIES = 1024` directory entries
  inspected. Every bound hit sets the truncation flag and a marker.
- Write side (`RotationConfig`): rotation at `DEFAULT_ACTIVE_MAX_BYTES = 8
  MiB`, retention `DEFAULT_MAX_ROTATED_FILES = 5` rotated generations.

## Storage layout, rotation, permissions

Root is `<log_dir>/runtime/` (`debug_log_root()` is the single path helper
shared by the appender at binary startup and the local API per epoch, so
the halves cannot drift); `log_dir` is `LIBREDEV_AGENT_LOG_DIR`, default
`<state_dir>/logs`. The subdir keeps runtime logs separate from the
per-script log files the script runner already writes under `log_dir` —
the reader never scans script output and the existing `logs` shipper module
is untouched.

Files: active `agent.log`, rotated `agent.log.1` (newest rotated) …
`agent.log.N`; higher index = older. Rotation is size-triggered *before*
each flush (the filesystem is the size authority, so external renames or
failed rotations stay visible), deletes the oldest retained generation
first, then shifts `.N-1 → .N` from the oldest end, renames the active
file to `.1` and opens a fresh one — all inside the single writer mutex, so
concurrent emitters never interleave records or race the rename sequence.
A failed rotation degrades honestly: the event still appends (bounded by
the read ceilings), the process stream gets a warn **at most once per
writer**, and no `tracing` call is ever made while holding the writer lock
(the layer *is* this writer; logging under the lock would re-enter the
non-reentrant mutex and deadlock — the once-latch also prevents a failing
warn from re-triggering itself).

Permissions are restrictive and explicit, never umask-inherited (same
stance as the credential writer): directory `0700`, every log file `0600`.
The writer refuses to open through a planted symlink (or any non-regular
file) at the active path, and `rotate_locked` refuses to delete a
non-regular file at a rotated name (it is left for the read side to refuse
visibly).

## Read-side semantics (`read_debug_logs`)

- Enumeration is by *exact name grammar* only (`classify_name`: `agent.log`
  or `agent.log.` + 1–4 ASCII digits, no index `0`). No request input ever
  becomes a path component — that, plus refusing every non-regular entry
  at enumeration **and** re-checking with `symlink_metadata` immediately
  before each open, is the structural confinement/root-escape defence (no
  `open_root` needed: names are generated, never user-supplied).
- Files are budgeted newest-first (active, `.1`, `.2`, …) so ceilings keep
  the *newest* bytes; the emitted body is chronological (oldest segment
  first) so a support bundle reads as a log. A per-file ceiling hit keeps
  the file's newest whole-line tail; a combined-budget hit keeps whole
  newest files, then the oldest kept file's newest fitting lines.
- Cursor: **exclusive** (`ts > cursor`) over the leading RFC 3339 token of
  each record's first line. The writer stamps every line with
  `Rfc3339UtcTime` (millis, UTC, `Z`) as the first token, so writer output
  always satisfies the grammar; hand-edited or foreign lines are tolerated:
  a line without a parsable leading timestamp is a *continuation* of the
  preceding record and shares its verdict (including backtrace frames).
  Lines before any timestamped record cannot be placed in time — without a
  cursor they are kept; with a cursor they are omitted with
  `CURSOR_OMITTED`, never silently.
- Retention honesty: `RETENTION_OMITTED` fires only when the cursor is
  older than the oldest timestamp physically present in *any* enumerated
  file's pre-cursor content **and** `agent.log.5` (the oldest retained
  generation name) exists — i.e. the writer has provably deleted at least
  one generation. A cursor inside the retained window is answered without
  the flag even though it drops old records (that is visibility, not
  omission).
- Races: vanish/swap between enumerate and open is the marked
  `FILE_VANISHED` success path; `Root`/`Active`/`File` errors are explicit
  and map to 503/500/500. The blocking filesystem walk runs on
  `tokio::task::spawn_blocking`, never on the accept-loop task.

## main.rs composition

`init_tracing(&cfg.log_dir)` builds
`Registry + EnvFilter(RUST_LOG, default info) + process-stream fmt layer
(json toggle preserved, boxed)` + `debuglogs::runtime_log_layer` (ANSI off,
`Rfc3339UtcTime`). If the appender cannot be created (read-only volume,
planted symlink), the subscriber still installs with the process-stream
layer and the failure is a single warning — the supervisor's own output is
never held hostage to the debug surface. `lib.rs::run_epoch` wires
`.with_debug_logs(debuglogs::debug_log_root(&cfg.log_dir))` per epoch.

## Files owned by this lane

- `crates/libredev-agent/src/debuglogs.rs` (new) — both halves:
  `RuntimeLogWriter`/`RuntimeLogEvent`/`MakeWriter` rotating appender,
  `Rfc3339UtcTime`, `runtime_log_layer`, `rotate_locked`, owner-only
  helpers; `read_debug_logs`, `ReadLimits`, `DebugLogRead`,
  `DebugLogReadError`, `classify_name`, cursor/ceiling/budget/retention
  machinery, marker assembly. Unit tests cover: name grammar, rotation
  bound + generation ordering + byte-order across the seam, 0700/0600
  modes, symlink refusal (write side *and* read side, target content never
  served), cursor exclusivity + continuation + orphan-line handling,
  line-boundary tail cutting, per-file ceiling, combined budget, file-count
  bound, vanished-file race, missing root/active = explicit error,
  unreadable active = explicit error, retention-omission both ways,
  malformed-line survival.
- `crates/libredev-agent/src/localapi.rs` — route constant
  `DEBUG_LOGS_PATH`, `LOGS_TRUNCATED_HEADER`, `debug_log_root` field +
  `with_debug_logs` builder, `Decision::DebugLogs`/`DebugCursor` routing
  (query split, percent-decode, duplicate-`after` rejection), `
  serve_debug_logs` (spawn_blocking + status map), `respond_debug_logs`
  (raw 200 writer). Tests cover: GET-only + exact-path semantics, cursor
  parsing strictness/percent-decoding, and the full endpoint contract over
  a real socket (200 shape + headers + body, future-cursor empty window,
  400, 405, unwired 503, missing-root 503, credential-shape absence).
- `crates/libredev-agent/src/main.rs` — `init_tracing(&cfg.log_dir)` layer
  composition described above.
- `crates/libredev-agent/src/lib.rs` — `pub mod debuglogs;` + per-epoch
  `.with_debug_logs(...)` wiring.
- `crates/libredev-agent/tests/agent_debug_logs.rs` (new) — public-seam
  integration: the rotating layer is **additive** (one event reaches both
  the process-stream stand-in sink and the file), writer lines start with
  reader-parsable RFC 3339 tokens, cursor-at-now empties honestly,
  rotation/retention/permissions hold through `MakeWriter` only, and an
  older agent's missing root is an explicit error.

## Integration handoff (server proxy / CLI support bundle)

- Consume the header, not the markers, for the truncation verdict; surface
  markers as informational lines only. Treat the body as opaque UTF-8 text;
  do not JSON-wrap or re-encode it.
- Status handling: pass through 400/405 verbatim (caller error), map 503 to
  "agent logs not available yet" and 500 to "agent log read failed"
  distinctly in the support bundle — neither may be recorded as
  "logs empty/clean".
- Continuation cursors: feed back the last record's leading timestamp; the
  cursor is exclusive and continuation lines always ride their record, so a
  strict `after=<last-seen ts>` never duplicates a record or splits a
  backtrace — but note it *can* re-return an earlier file's tail that shares
  that millisecond only if wall clocks repeat; the marker/header pair is
  the honesty signal, the body is data.
- The route exists on the unix socket only; anything that can connect to
  `agent.sock` (workspace-root level) can read these logs — acceptable at
  the same trust level as TCP forwarding, and the reason the files are
  0600 under a 0700 root (a workspace *user* without the agent's uid still
  cannot read them directly off disk).

## Validation status

This lane is write-only: nothing was compiled, tested, or clippy-run.
**Required before merge:** `cargo test -p libredev-agent`,
`cargo clippy -p libredev-agent --all-targets`, and a socket-level smoke of
`GET /api/v0/debug/logs` (the contract test
`debug_logs_endpoint_contract_over_the_socket` exercises it).

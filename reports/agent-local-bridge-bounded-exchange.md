# Agent-local bridge: bounded heads and one whole-exchange deadline

Gate 140 / support-debug findings 4–5. **WRITE-ONLY lane.** This change set
was not compiled, formatted, tested, or run. No cargo/rustc/pnpm command,
generator, migration, network access, real socket, mesh session, commit, or
push was used. The tests below are written but **NOT RUN**.

## Files changed

* `crates/libredev-agent/src/agent_local_bridge.rs` — bounded head reader,
  transport-independent exchange core, single-deadline/cancellation state
  machine, and inline paused-time mock-duplex tests.
* `reports/agent-local-bridge-bounded-exchange.md` — this report.

No generated file, Cargo manifest/lockfile, server/CLI/site file,
`debuglogs.rs`, `mesh_attach.rs`, `dial.rs`, existing integration test,
ledger, `FEATURES_IMPLEMENTED.md`, or `continue.md` was edited in this lane.

## Finding 4: bounded `fill_buf` head reading

`read_head_text` no longer calls `read_until` and no longer has a separate
unbounded line `Vec`. Both the remote request head and local reply head use
the same `read_head_into` loop:

* The production head buffer starts with fixed capacity **16 KiB**
  (`MAX_HEAD_BYTES`). A checked addition and the 16 KiB comparison happen
  **before every** `extend_from_slice`; there is no append-after-check path.
* The metadata bound remains **64 lines**, including the terminating blank
  line. EOF, CRLF, UTF-8, 400, and 413 error reasons remain static.
* Only the fixed `BufReader` read-ahead buffer exists in addition to the head
  allocation: the request reader uses Tokio's default 8 KiB buffer and the
  local reply/body reader uses the existing fixed **64 KiB**
  (`PUMP_BUF_BYTES`) buffer. A flooded line cannot grow either buffer
  dynamically.
* Newline search is limited to the remaining head budget. CR/LF pairs split
  across two `fill_buf` chunks are recognized using the previous consumed
  byte. The returned head still includes the exact `\r\n\r\n` terminator;
  reply-head bytes and body read-ahead remain in the same `BufReader`.
* `String::from_utf8` consumes the bounded byte vector directly rather than
  making another head-sized copy. Request parsing, cursor validation,
  canonical request rebuilding, reply framing, and redaction are unchanged.

The reply-body ceiling is also unchanged:
`DEBUG_LOGS_COMBINED_MAX_BYTES + 1 MiB` (100 MiB + 1 MiB marker slack), with
64 KiB pump chunks and backpressure preserved.

## Finding 5: exact deadline and cancellation state machine

There is one absolute instant, `deadline = start + 50 s`, captured before the
mesh byte stream is split. The old independent 30 s head/request-write and
5 s connect timeouts are removed. No phase computes a fresh timeout or
restarts the budget after progress.

1. **Request read/validation (pre-watcher).** The request-head read runs in
   `await_phase`, which selects only that phase and the absolute deadline.
   Parsing is synchronous and operates on the bounded head. A refusal caused
   by a head read/framing error also runs inside `await_phase`, so its write,
   flush, and shutdown cannot extend the exchange. The peer watcher is
   deliberately not armed before validation; the same 50 s deadline still
   bounds this phase.
2. **Validation result / watcher arm.** Immediately after
   `parse_local_request` returns, the exchange constructs the peer-death
   future. It owns the *same* request `BufReader`, so follow-up bytes already
   read ahead cannot be hidden from it. The first peer read completion —
   EOF, reset/error, or an unexpected follow-up byte — completes the watcher.
   A validation-error refusal is raced against this watcher and the deadline.
3. **Valid request phases.** Connect, rebuilt-request `write_all` + flush,
   local reply-head read, reply-head peer write, every body `fill_buf`, every
   backpressured body peer write, and final peer flush + shutdown all use
   `await_monitored_phase`. Its biased select is:
   * peer watcher complete → `PeerCancelled` → return `Ok(())` and drop the
     local stream immediately (no fabricated HTTP success);
   * the one absolute deadline → `Deadline` → return `DialError::Timeout`;
   * otherwise return the phase's I/O result for the existing explicit
     mapping.

   Thus peer writes and backpressure are inside the cancellation/timeout
   select, not outside it. Final flush/shutdown and refusal writes are inside
   it as well.
4. **Normal completion.** Local EOF ends the bounded body pump. The monitored
   flush and graceful peer shutdown then finish the exchange with `Ok(())`.
   The authoritative `X-LibreDev-Logs-Truncated` header and body bytes are
   still passed through verbatim.

Explicit status/error mapping remains static and sanitized: request contract
errors retain their 400/404/405/413 shapes; immediate connect and local
request-write failures retain 503; malformed local reply heads/bodies retain
sanitized protocol errors; the body bound retains its honest unavailable
error. The static phrase table, including 408, is unchanged. **Deadline
expiry itself now has one uniform outcome, `DialError::Timeout`, in every
phase.** The bridge does not start a new HTTP 408/503 response after the single
budget has expired, because that response write would itself exceed the
required whole-exchange bound. This is an honest failed dial/read for the
proxy, never an invented or truncated success.

## Tests written (all paused-time, all in-memory, NONE executed)

Twenty-five `#[tokio::test(start_paused = true)]` tests are inline in
`bridge_deadline_tests`. They exercise the private transport-independent core
directly, avoiding public test-only hooks. `GatedStream` delegates reads to
`tokio::io::duplex` and deterministically blocks selected writes, flushes, or
shutdowns; connectors return another duplex endpoint or a pending future.
No test opens a Unix/TCP socket or uses a mesh.

* **Head bounds and framing:** flooded-head length *and capacity* checks with
  both 8 KiB and 64 KiB reader buffers; EOF-terminated partial request → 400
  with zero connector calls; flooded request → 413 with zero connector calls;
  EOF-terminated partial and flooded local reply heads → sanitized protocol
  abort with no fabricated peer response; still-open partial request/reply
  lines reach the deadline without unbounded growth; one-byte fragmented CRLF
  regression.
* **Every exchange phase at the deadline:** request-head read;
  pre-validation refusal write; post-validation 503 refusal write; connect;
  local request write; reply-head read; reply-head peer write; body read;
  backpressured body write; final flush; final shutdown. Each advances virtual
  time to 49 s, checks the exchange is still running, then advances to 50 s
  and requires
  `DialErrorKind::Timeout`.
* **One cumulative budget:** delayed request at 20 s and reply head at 40 s
  do not reset the deadline; the exchange is alive at 49 s and times out at
  50 s.
* **Prompt peer cancellation:** pending connect; blocked local request write;
  stalled reply-head read; stalled body read; blocked reply-head peer write;
  backpressured body write; and final flush. Tests require prompt `Ok(())`,
  and the local-write/read cases also verify that the local duplex endpoint
  observes EOF.
* **Normal regression:** an encoded valid cursor and unknown query key are
  rebuilt canonically; caller `Host`/`Authorization` material is not
  forwarded; truncation header, marker-containing body, framing, and graceful
  EOF survive verbatim.

## Required later validation (authorized executor only)

```sh
cargo fmt --all -- --check
cargo clippy -p libredev-agent --all-targets -- -D warnings
cargo test -p libredev-agent --lib agent_local_bridge::bridge_contract_tests
cargo test -p libredev-agent --lib agent_local_bridge::bridge_deadline_tests
cargo test -p libredev-agent --test agent_local_debug_log_bridge
cargo test -p libredev-agent --test mesh_attach
cargo test -p libredev-agent --test agent_debug_logs
cargo test -p libredev-mesh --test dial
```

After unit/integration authorization, perform the existing real
local-socket/mesh validation: normal debug-log reads and cursor windows;
chunked and close-delimited replies; truncation-header preservation;
malformed/oversized/never-terminated heads in both directions; missing socket
and stuck connect; stalled request/reply/body phases; peer cancellation
during head, write, body, and backpressure; and verification that the local
socket closes promptly. Measure a deliberately stalled complete exchange
against the agent's 50 s absolute deadline and the server proxy's 60 s budget,
and confirm the proxy sees an honest failure rather than a complete-looking
partial response. Re-run terminal/app/SSH attach regressions to show the
agent-local change did not alter other dial lanes.

Gate-141 ownership note: the existing
`agent_local_debug_log_bridge.rs` oversized-head case synchronously writes a
40 KiB flood before reading. A bounded reader may now answer 413 and close
while that write is still backpressured. Its owner should make the flood write
concurrent with the response read, or explicitly allow the resulting reset,
while retaining the 413/no-socket-call assertion. That file was not edited here.

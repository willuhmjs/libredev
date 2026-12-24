# Agent-side `agent-local.v1` dial handler + mesh→unix-socket bridge

WRITE-ONLY lane. Nothing in this change set was compiled, run, or committed
in this session (no cargo/rustc/vitest/pnpm execution); `rustfmt` was used
solely to leave the touched files format-clean. The validation commands
below are the required proof steps for an executor.

## What this closes

`reports/support-bundle-dial-wiring.md` (blocker at lines 92–111): the
server's gate-62 debug-log proxy (`GET /api/v1/agents/{id}/debug/logs` →
`MeshAgentLocalApiDial` → `agent-local.v1`) could never reach an agent,
because the agent's `RoutingDialHandler` declared only `terminal.v1` and
the app/SSH/forward loopback grammar — `DialHost::handle_stream` rejects
unhandled services with `UnknownService` **before** the authorizer runs, so
every proxy read ended in an honest 503 ("dial was refused
(UnknownService)"). The proto/mesh grammar for this lane (`AGENT_LOCAL_API_
DIAL_SERVICE`, `DialScope::agent_local_api`, host/port-refusing validation)
already landed with gate 62; no `libredev-mesh` / `libredev-mesh-proto`
change was needed here, and none was made.

## What was built

### New module `crates/libredev-agent/src/agent_local_bridge.rs`

`AgentLocalBridge` — a `DialHandler` for the fixed service name
`agent-local.v1` that bridges one accepted, authorized dial session onto
the agent's own LocalApi unix socket:

* **Fixed destination.** The socket path is `<state_dir>/agent.sock`
  (`localapi::SOCKET_NAME`), decided at construction from the epoch config.
  Nothing reads the request `Host:` or any dial/routing material; the
  service grammar itself admits no host/port (`DialScope::validate` refuses
  them), and suffixed look-alikes (`agent-local.v1:evil:9999`) are not
  handled at all — they stay `UnknownService` refusals (no repointing).
  `handles()` is false on non-unix targets, which keeps those builds at the
  same honest 503 posture as an older agent.
* **Exact request contract.** The request head the server proxy writes
  (`GET /api/v0/debug/logs[?…] HTTP/1.1\r\nHost: …\r\nAccept:
  text/plain\r\n\r\n`) is parsed under the local API's own head bounds
  (16 KiB bytes, 64 lines, 30 s). Only `GET` on the exact debug-log path is
  bridged; other methods answer the local 405 shape, other paths (including
  traversal/suffix look-alikes) an honest 404, malformed heads 400,
  oversized 413 — all without touching the socket. The forwarded request is
  **rebuilt** (`Connection: close`, fixed headers, validated query verbatim),
  so caller bytes cannot inject headers/requests and no credential ever
  rides the local call.
* **Cursor contract.** `after` is validated with the local contract's exact
  rules (≤1 `after` key, percent-decoded — `+` literal, invalid escapes
  stay literal, unknown keys ignored, decoded value must parse RFC 3339).
  Invalid → bridge-local honest 400. Valid cursors ride verbatim to the
  local parser, which re-checks them — no semantic drift.
* **Reply handling.** The local reply head is forwarded verbatim (bounded),
  the body is streamed with `fill_buf`/`write_all` backpressure in 64 KiB
  chunks. `X-LibreDev-Logs-Truncated` is the untouched completeness
  authority (the server proxy still treats a missing/unparsable success
  header as incomplete); `# libredev-debuglogs ` markers pass through as
  body content. `Connection: close` bodies end with a graceful
  `shutdown()` so the proxy sees a clean EOF.
* **Budgets (nothing raised, ceilings preserved).** Request head 16 KiB /
  30 s; socket connect 5 s; reply head 16 KiB / 30 s; reply body
  `DEBUG_LOGS_COMBINED_MAX_BYTES` (100 MiB) + 1 MiB marker slack — the
  agent reader's combined ceiling stays 100 MiB and the server proxy stays
  12 MiB; whole post-head exchange 50 s, strictly under the server proxy's
  60 s `EXCHANGE_TIMEOUT`. Any overrun aborts the stream (honest proxy-side
  failure, never a truncated-but-"complete" answer).
* **Cancellation/epoch.** A concurrent watcher reads the peer half during
  the pump; the proxy sends nothing after its request, so EOF/reset (server
  cancel, mesh reconnect, epoch-stop session teardown) promptly ends the
  session and closes the local socket.
* **Error hygiene.** Every bridge-generated status line/reason/body is a
  compile-time constant; no caller material, no path disclosure, and no
  agent credential is ever placed in the local request or reflected into
  any answer.

### Wiring `crates/libredev-agent/src/mesh_attach.rs`

* `RoutingDialHandler` gains a `local: AgentLocalBridge` field; `handles()`
  unions it, `handle()` routes `service == AGENT_LOCAL_API_SERVICE` to it.
  Terminal and app/SSH/forward routing are untouched.
* `MeshAttachment::prepare` constructs the bridge with
  `AgentLocalBridge::for_state_dir(&cfg.state_dir)` — the same derivation
  `LocalApi::new(&cfg.state_dir)` uses at the `lib.rs` call site, so no
  signature change and no runtime registration in `lib.rs`/`localapi.rs`
  was required beyond the module declaration.
* The `AgentDialAuthorizer` path was verified, not modified: agent-local is
  non-terminal, so it already flows through
  `verify_dial_acceptance_scoped` (identity pair + live-session nonce +
  exact scope + `jti` consumed at outer acceptance); the doc comment now
  states this.

### `crates/libredev-agent/src/lib.rs`

One line: `pub mod agent_local_bridge;` (alphabetical, first entry).

### Tests `crates/libredev-agent/tests/agent_local_debug_log_bridge.rs` (written, NOT executed)

Full coordinator/bridge/gateway harness mirroring `tests/mesh_attach.rs`,
plus a stand-in local API bound to `<state_dir>/agent.sock` before each
dial. Coverage: verbatim 200 bridge + canonical credential-free forwarded
request + authoritative truncation header + forged-marker body passthrough;
cursor contract (verbatim/percent-encoded/unknown-key pass; empty,
duplicate, `%zz`, `+`-literal, `%20`-space refusals with zero socket hits);
future-cursor header-bearing empty 200; method/path/`Host`-shape refusals
and service-suffix `UnknownService` (no repointing); malformed head 400 and
40 KiB head 413; missing socket honest 503 (never an empty 200); chunked
framing + `truncated: true` verbatim; grant enforcement (foreign key,
foreign workspace, foreign agent, stale nonce, terminal-grant-on-local-API,
`jti` replay) with zero socket hits; peer-cancellation closes the local
socket promptly and epoch stop ends the attach loop; terminal/app lane
routing regression; unknown family stays refused. The pure contract helpers
(parse/cursor/decode/rebuild) also have inline unit tests in the module.

## Files changed

* `crates/libredev-agent/src/agent_local_bridge.rs` (new)
* `crates/libredev-agent/src/mesh_attach.rs` (routing + prepare + docs)
* `crates/libredev-agent/src/lib.rs` (one-line module declaration)
* `crates/libredev-agent/tests/agent_local_debug_log_bridge.rs` (new)
* `reports/agent-local-debug-log-bridge.md` (this file)

Shared-protocol crates (`libredev-mesh`, `libredev-mesh-proto`) and all
server-side files (boot.rs, debug_proxy.rs, local_api_dial.rs), the
authorization core, OpenAPI surface, and config were **not** touched.
No new OpenAPI surface: the agent adds no HTTP endpoint; it registers a
mesh dial handler only.

## Required validation (executor)

```sh
cargo fmt --all -- --check
cargo clippy -p libredev-agent --all-targets -- -D warnings
cargo test -p libredev-agent --lib agent_local_bridge::bridge_contract_tests
cargo test -p libredev-agent --test agent_local_debug_log_bridge
cargo test -p libredev-agent --test mesh_attach          # terminal/attach regression
cargo test -p libredev-agent --test agent_debug_logs     # local-side contract regression
cargo test -p libredev-mesh --test dial                  # dial-host ordering unchanged
```

End-to-end smoke (socket + mesh): start an agent with `LIBREDEV_AGENT_MESH`
against a dev server with a workspace the operator can read; confirm
`GET /api/v1/agents/{id}/debug/logs` returns the agent's log bytes (200 with
the truncation header) instead of the previous 503, that
`?after=<RFC3339>` windows and future cursors behave per contract, and that
an agent built before this change still yields the honest 503.

## Known caveats / notes for reviewers

* `rustfmt` (write pass, this session) normalized formatting in
  `mesh_attach.rs`/`lib.rs` alongside the functional edits; all prior
  content there was already part of this in-flight work tree.
* The bridge trusts the local API's framing for pass-through (it does not
  re-frame bodies); this matches the proxy, which parses Content-Length,
  chunked, and close-delimited answers itself.
* The 50 s bridge budget is a *local* invariant (proxy budget lives
  server-side); if the server `EXCHANGE_TIMEOUT` ever drops below ~55 s,
  lower `EXCHANGE_BUDGET` in lockstep.

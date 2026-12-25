# Gate 155: oversized-head flood fixture compatibility

## Status and ownership

Narrow WRITE-ONLY cross-lane test fix for gates 140/141. No cargo, rustc,
pnpm, test, build, compilation, generator, formatter, migration, network,
live-system, commit, push, or deploy command was run. No test was executed,
and no real socket or mesh was contacted. The changed fixture is source for a
later authorized executor.

Files changed in this lane:

* `crates/libredev-agent/tests/agent_local_debug_log_bridge.rs`
* `reports/bridge-flood-test-compatibility.md` (this report)

No production bridge/dial file, debug-log implementation, server/CLI/site
file, generated file, Cargo file, ledger, `FEATURES_IMPLEMENTED.md`, or
`continue.md` was edited. Gate 140's allocation/deadline checks and gate 141's
epoch resource-closure assertions were left intact.

## Fixture synchronization and reset contract

The existing `malformed_or_oversized_heads_are_honest_failures` case still
constructs the same approximately 40 KiB oversized request-head flood and
still requires `HTTP/1.1 413`. Its dial remains independently bounded by
`WAIT`. The fixture exchange now has this exact contract:

1. The accepted `MeshStream` is split into read and write halves.
2. One `tokio::join!` polls the flood `write_all`/best-effort `flush`
   concurrently with `read_to_end`; the client no longer has to finish a
   potentially backpressured write before it can read the refusal.
3. One outer `tokio::time::timeout(WAIT, ...)` bounds the joined exchange,
   including both halves. A stuck writer, stuck reader, or missing close fails
   with `oversized-head flood and response exchange finishes in time` instead
   of hanging the test. No writer task is detached.
4. The flood write/flush is deliberately best-effort. Once the bounded reader
   rejects the head, its 413 response and close may race the remaining write;
   a write-side reset/close is therefore not treated as a fixture failure.
   This does not replace the response assertion: the received bytes must still
   start with `HTTP/1.1 413 `.
5. The response read still runs to EOF. A terminal read error is accepted only
   after those 413 bytes have arrived, and only for close/reset-shaped errors
   (`ConnectionReset`, `ConnectionAborted`, `BrokenPipe`, `UnexpectedEof`, or
   `NotConnected`), because unread flood bytes can make close surface as a
   reset rather than EOF. Any other read error fails. A reset before a 413
   status line also fails the status assertion.
6. The fake local API request recorder must remain empty after the malformed
   and oversized exchanges, retaining the assertion that rejected heads do not
   reach the upstream socket. Gate 140's separate zero-connector-call,
   allocation-ceiling, and absolute-deadline tests were not changed.

Gate 141's accepted-session EOF/error checks, fake-local-socket closure checks,
post-stop listener refusal checks, and fresh-dial refusal checks were not
edited.

## Tests written, NOT run

The existing oversized-head integration case was updated as described above;
no test was run in this lane. In particular, the concurrent reset behavior and
the outer timeout remain to be validated by an authorized executor.

## Later joint gate 140/141 validation

Run the focused compatibility case and gate 140's in-memory contract/deadline
suites first, then both gate 141 teardown paths and the broader regressions:

```sh
cargo test -p libredev-agent --test agent_local_debug_log_bridge malformed_or_oversized_heads_are_honest_failures
cargo test -p libredev-agent --lib agent_local_bridge::bridge_contract_tests
cargo test -p libredev-agent --lib agent_local_bridge::bridge_deadline_tests
cargo test -p libredev-agent --test agent_local_debug_log_bridge epoch_stop_closes_an_accepted_local_session_before_refusing_new_dials
cargo test -p libredev-agent --test agent_local_debug_log_bridge supervisor_abort_also_closes_accepted_sessions_and_the_dial_listener
cargo test -p libredev-agent --test agent_local_debug_log_bridge
cargo test -p libredev-agent --test mesh_attach
cargo test -p libredev-agent --lib mesh_attach
cargo test -p libredev-agent --test agent_debug_logs
cargo test -p libredev-mesh --test dial
cargo test -p libredev-mesh --test connect
cargo clippy -p libredev-agent -p libredev-mesh --all-targets -- -D warnings
cargo fmt --all -- --check
```

Joint review must confirm that the flood case proves both 413 and zero
upstream requests without requiring the flood write to win the close race;
that all gate 140 allocation and 50 s deadline tests still pass unchanged; and
that both gate 141 paths still close accepted mesh/local sessions and refuse
new listener/dial connections. Any live mesh or non-loopback smoke requires
separate explicit authorization; none was performed here.

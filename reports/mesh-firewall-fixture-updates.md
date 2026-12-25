# Gate 160: mesh firewall test-caller follow-up

## Status and restrictions

WRITE-ONLY test-fixture/report follow-up to gate 156. No cargo, rustc, pnpm,
test, build, compilation, generator, formatter, migration, network, live-system,
commit, push, deploy, or OpenAPI-SDK command was run. No test was executed, and
no mesh, TCP, Unix, or other socket was opened by this gate. The existing
loopback integration tests were edited as source only; they were not run.

Files changed in this lane:

* `crates/libredev-agent/tests/mesh_attach.rs`
* `crates/libredev-agent/tests/agent_local_debug_log_bridge.rs`
* `crates/libredev-agent/tests/agent_lifecycle_common/mod.rs` — the existing
  shared integration-test `AgentApi` fixture, extended only as essential
  reporter/report-recording plumbing for the two owned test targets
* `reports/mesh-firewall-fixture-updates.md` (this report)

No production mesh/attach/lib/localapi/firewall/dial/bridge file, server/CLI/site
file, generated or Cargo file, ledger, `FEATURES_IMPLEMENTED.md`, or
`continue.md` was edited.

## Exact fixture changes

### Shared test API and fail-open reporter

`agent_lifecycle_common::TestApi` now records `FirewallLogsRequest` values and
returns an explicit acknowledgement from `report_firewall_logs`, with a
`firewall_reports()` accessor for request assertions. Its `firewall_rules`
implementation returns `FirewallRulesResponse::default()`; no policy refresh or
reporting worker was added.

The shared `fail_open_firewall()` fixture constructs one test-API-backed
`Arc<FirewallReporter>` with `FirewallReporter::new`, session id
`018f2f6d-7d60-7d6f-8d6f-2f6d7d60d6f2`, and process name `libredev-agent`.
This uses the production fresh-engine fixture rather than an allow-all policy:
`assert_fail_open_policy` requires all of the following before the attachment
is prepared:

* `enabled == false`;
* `version == 0` (unpublished); and
* `default_action == FirewallAction::Deny`.

Thus the expected allow is the real disabled/unpublished fail-open decision,
not weakened enforcement. The fixture never calls `FirewallReporter::run` and
creates no second production worker.

### `mesh_attach.rs` callers

All seven owned calls now supply the seventh `Arc<FirewallReporter>` argument:

1. `spawn_scoped_attachment` constructs the fail-open fixture, checks its
   policy, passes `Arc::clone(&firewall)` to `prepare`, and retains both the
   reporter and recording API in the new `ScopedAttachment` fixture.
2. `agent_attaches_serves_terminal_dials_and_persists_resume` constructs and
   checks the same fail-open setup and passes its reporter to `prepare`.
3. `key_file_bound_to_another_agent_refuses_and_input_validation_is_honest`
   constructs and checks one reporter, then shares clones across all five
   successful/error `prepare` calls. Its identity-binding and input-validation
   assertions are unchanged.

No terminal, grant, replay, resume, scope, or loopback-connection assertion was
removed or relaxed.

### `agent_local_debug_log_bridge.rs` caller

The sole owned `MeshAttachment::prepare` call in `harness` now receives a clone
of one checked fail-open reporter. `Harness` retains that reporter and its
recording `TestApi`, so every existing local-bridge test uses the same explicit
setup without spawning a reporter worker. The gate-141 `local_addr`, stop,
accepted-session drain, abort, listener-refusal, and fresh-dial-refusal fixture
logic remains intact.

## Focused assertions written, NOT run

* `app_dials_enforce_scope_before_loopback_and_reject_replay` now waits for the
  three previously authorized app/TCP/range dials to reach the retained
  reporter, flushes it explicitly, and requires one recorded request with the
  fixture session/process, exactly three logs numbered 0 through 2, and for
  every log: `Allow`, TCP, outbound, `127.0.0.1:<test-port>`, the concrete port,
  and no matched rule. The existing exactly-three-loopback-connections check
  and every scope/replay refusal remain in place. This is the request-level
  proof that the seventh `prepare` argument is wired to the app dial handler.
* `terminal_and_app_lanes_keep_routing` now requires the app lane to reach the
  same retained reporter and records exactly one request/one log: sequence 0,
  fail-open `Allow`, outbound TCP, `127.0.0.1:9099`, port 9099, and no matched
  rule. The terminal lane therefore adds no decision, and the existing forged
  terminal and unknown-service assertions remain unchanged.
* Every constructed attachment/harness fixture checks disabled, unpublished,
  deny-default setup before `prepare`; the key-validation test also exercises
  the compile contract for sharing one reporter across repeated calls.

The gate-156 inline allow/deny/decision-error/shared-retry/worker-stop tests
were not edited. These new integration assertions are source-only and remain
uncompiled and unexecuted.

## Caller handoff

A repository-wide Rust source search found nine `MeshAttachment::prepare`
callers: the already-updated production caller in `src/lib.rs`, seven callers in
`tests/mesh_attach.rs`, and one in `tests/agent_local_debug_log_bridge.rs`.
All eight test callers are updated above. No additional out-of-scope caller was
found and no callsite edit remains handed off. Compilation is still not
claimed; the remaining handoff is authorized validation only.

## Joint 141/155/156 validation handoff

No validation command below was run. An authorized executor should run the new
request assertions first, then the focused gate-155/141 cases, the complete
owned targets, and gate 156's in-memory tests:

```sh
cargo test -p libredev-agent --test mesh_attach app_dials_enforce_scope_before_loopback_and_reject_replay
cargo test -p libredev-agent --test agent_local_debug_log_bridge terminal_and_app_lanes_keep_routing
cargo test -p libredev-agent --test agent_local_debug_log_bridge malformed_or_oversized_heads_are_honest_failures
cargo test -p libredev-agent --test agent_local_debug_log_bridge epoch_stop_closes_an_accepted_local_session_before_refusing_new_dials
cargo test -p libredev-agent --test agent_local_debug_log_bridge supervisor_abort_also_closes_accepted_sessions_and_the_dial_listener
cargo test -p libredev-agent --test mesh_attach
cargo test -p libredev-agent --test agent_local_debug_log_bridge
cargo test -p libredev-agent --lib mesh_attach::firewall_mesh_tests
cargo test -p libredev-agent --lib mesh_attach
cargo test -p libredev-mesh --test dial
```

Joint review must confirm:

* **141:** normal stop and supervisor abort still close accepted mesh/local
  sessions, refuse new listener connections and fresh authorized dials, and
  retain the managed accept/handshake/session abort-and-drain behavior.
* **155:** the same concurrent 40 KiB flood remains bounded by `WAIT`; the 413
  status is mandatory; only the documented close/reset-shaped read errors are
  accepted after those 413 bytes; and the fake upstream request recorder stays
  empty. That fixture was not edited in this lane.
* **156:** every caller supplies the reporter, non-firewall dialing retains
  disabled/unpublished fail-open with a deny default, request logs demonstrate
  the actual argument wiring, no test spawns another reporting worker, and the
  existing deny/error-before-connect and static-error contracts remain intact.

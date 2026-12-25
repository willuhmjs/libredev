# Gate 156: mesh loopback firewall integration

## Status and restrictions

WRITE-ONLY code/report integration from gates 150 and 141. No cargo, rustc,
pnpm, test, build, compilation, generator, formatter, migration, network,
live-system, commit, push, deploy, or OpenAPI-SDK command was run. No test was
executed, and no mesh, TCP, Unix, or other live socket was opened. The new
tests use only the crate's in-memory `MockApi`, decision queues, watch/Notify
primitives, and `tokio::io::duplex` streams.

Files changed by this gate:

* `crates/libredev-agent/src/mesh_attach.rs`
* `crates/libredev-agent/src/lib.rs` (only the supervisor `MeshAttachment::prepare` argument)
* `reports/agent-firewall-mesh-integration.md` (this report)

No generated or Cargo file, `mesh/dial.rs`, `localapi.rs`, `firewall.rs`,
`agent_local_debug_log_bridge.rs`, server/config/retention file, ledger,
`FEATURES_IMPLEMENTED.md`, or `continue.md` was edited.

## Reporter ownership and enforcement path

Gate 150's supervisor-owned `Arc<FirewallReporter>` is now passed through the
mesh attachment path; gate 156 creates no additional reporter, policy
refresher, or worker.

1. `run_with_api_and_identity` remains the sole reporter constructor. The same
   allocation is supplied to `run_epoch`, which performs the initial policy
   refresh before opening epoch sockets.
2. `run_epoch` already clones that reporter into `LocalApi` and the epoch's
   stop-owned `FirewallReporter::run` worker. The `MeshAttachment::prepare`
   call now additionally passes `Arc::clone(firewall_reporter)`.
3. `MeshAttachment::prepare` accepts `firewall: Arc<FirewallReporter>` and
   moves that same allocation into `AppDialHandler`. Terminal and
   `agent-local.v1` handlers are unchanged.
4. `AppDialHandler` is the common app/SSH/TCP loopback handler. After the
   existing authorized service-port parse and `127.0.0.1:<port>` target
   construction, but before invoking its connector, it builds:
   * direction `Outbound`;
   * protocol `Tcp`;
   * address `127.0.0.1`; and
   * the parsed port.

   It calls `self.firewall.decide(&flow, target.to_string())` and inspects the
   returned log's action. Thus the reported destination is the concrete
   `127.0.0.1:<port>` target, matching the localapi flow shape.
5. An allow continues through the existing `TcpStream::connect`, connect
   latency sample, app-session gauge, counted bidirectional pump, and gauge
   close. A deny returns exactly
   `DialError::refused(DialRejectCode::NotPermitted, "firewall policy denied")`
   without invoking the connector. A decision/queue error returns exactly
   `DialError::unavailable("firewall decision unavailable")` without invoking
   the connector; neither the error nor the static warning includes raw API or
   reporter error text.
6. Disabled, version-zero/unpublished, and fresh-engine behavior remains the
   intentional allow implemented by `DecisionEngine`. Grant authorization,
   terminal HELLO/session handling, SSH/app accounting, and non-firewall dial
   behavior are unchanged. The authenticated control-plane HTTP client is not
   routed through this loopback handler and was not modified, preserving its
   existing exclusion.

The production trait `handle` supplies `TcpStream::connect` to the common
`handle_with_connector` path. The connector parameter is also the focused test
seam: tests can prove decision-before-dial ordering and exercise the allow/pump
path entirely with in-memory duplex streams.

## Gate-141 teardown preservation

The landed managed-dial teardown was not rewritten. `MeshAttachment::run`
still retains `DialHost::spawn_managed` in a `DialServerHandle`, leaves the
dial host up across coordinate reconnects, and on final epoch exit awaits
`dialing.shutdown().await`. The managed handle therefore still aborts/joins the
accept task and aborts/drains accepted handshake/session tasks, including their
mesh and local streams. Its cancellation/drop fallback is unchanged.

Firewall reporting uses the supervisor's existing epoch stop channel, not a
mesh-owned task. Stopping an epoch can cancel an in-flight report while the
surviving reporter retains the unacknowledged mesh decision for the next epoch;
this is independent of, and does not replace, the gate-141 dial-session drain.
No `mesh/dial.rs` change was made.

## Focused tests written, NOT run

Six tests were added inline in `mesh_attach.rs` under
`firewall_mesh_tests`:

1. `mesh_firewall_allow_uses_loopback_tcp_attempt_and_continues_in_memory_dial`
   — proves the concrete outbound TCP loopback flow, parsed target, reported
   allow/rule attribution, connector continuation, and counted-pump completion
   using duplex streams.
2. `mesh_firewall_deny_returns_not_permitted_before_connector` — proves the
   exact `NotPermitted` refusal, zero connector calls, and deny reporting for a
   TCP-family dial.
3. `mesh_firewall_decision_error_fails_closed_before_connector` — advances the
   public reporter queue to sequence exhaustion, then proves the static
   unavailable error, no raw reporter detail, zero connector calls, and no new
   queued decision.
4. `mesh_firewall_disabled_and_unpublished_policies_fail_open` — covers a
   disabled deny policy, version-zero unpublished deny policy, and a fresh
   engine on the SSH loopback service; each reaches the in-memory connector and
   reports an unattributed allow.
5. `mesh_and_localapi_share_reporter_and_retry_identical_reports` (Unix, like
   the existing localapi decision seam) — queues one localapi and one mesh
   decision on the same `Arc`, fails the first report, and proves the retry has
   identical logs, one session id, and contiguous sequence numbers.
6. `mesh_firewall_epoch_stop_reaps_worker_and_retains_mesh_report` — gates an
   in-flight mesh report with `Notify`, stops and awaits the worker, proves the
   decision remains pending, then replays the identical report after the gate
   is removed.

These are source-only tests. They were not run and no live socket fixture is
needed by them.

## Joint 141/150/155/156 callsite and validation handoff

### Required callsite coordination before full-crate validation

The required new `prepare` parameter is landed in production, but ownership
restrictions prevented this gate from editing the existing integration-test
callers. The following owners must add the seventh `Arc<FirewallReporter>`
argument before compiling those test targets:

* Gate 141/mesh-test owner: `crates/libredev-agent/tests/mesh_attach.rs` calls
  currently at lines 228, 299, 736, 748, 762, 773, and 786.
* Gate 155 owner: `crates/libredev-agent/tests/agent_local_debug_log_bridge.rs`
  call currently at line 206. This file was deliberately not edited by gate
  156.

Each harness should pass its existing test-API-backed reporter, normally with a
disabled/unpublished engine when the test is not specifically exercising
firewall policy, and should not spawn another reporting worker. Tests that
intentionally exercise app/SSH/TCP enforcement should instead install an
explicit test policy on that same reporter. Until these owned callsite updates
land, the affected integration-test targets are expected not to compile; this
is an explicit joint handoff, not a validated full-crate result.

### Later authorized validation

After the callsite updates above, run the focused gate-156 tests first, then
the joint regression set:

```sh
cargo test -p libredev-agent --lib mesh_attach::firewall_mesh_tests
cargo test -p libredev-agent firewall_runtime_tests
cargo test -p libredev-agent firewall_api_preserves_the_authenticated_routes_and_wire_contract
cargo test -p libredev-agent --test localapi_tcp_forward
cargo test -p libredev-agent --test agent_supervisor_integration
cargo test -p libredev-agent --lib mesh_attach
cargo test -p libredev-agent --test mesh_attach
cargo test -p libredev-agent --test agent_local_debug_log_bridge epoch_stop_closes_an_accepted_local_session_before_refusing_new_dials
cargo test -p libredev-agent --test agent_local_debug_log_bridge supervisor_abort_also_closes_accepted_sessions_and_the_dial_listener
cargo test -p libredev-agent --test agent_local_debug_log_bridge
cargo test -p libredev-mesh --test dial
cargo test -p libredev-mesh --test connect
```

Joint review must verify: one supervisor reporter/session across localapi and
mesh; no mesh policy/report worker; deny/error before any loopback connect;
static error text; disabled/unpublished fail-open; unchanged authenticated
control-plane exclusion; identical failed-report retry; awaited epoch-worker
stop with pending-work retention; and gate 141's accept/handshake/session
abort-and-drain behavior. Any live mesh or non-loopback smoke test requires
separate explicit authorization; none was performed here.

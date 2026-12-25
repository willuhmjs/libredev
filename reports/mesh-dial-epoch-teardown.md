# Gate 141: mesh dial epoch teardown

## Status and ownership

WRITE-ONLY code/report change. No cargo, rustc, pnpm, test, build,
compilation, generator, formatter, migration, network, live-system, commit,
push, or deploy command was run. No test was executed and no real mesh or
socket was contacted. The test fixtures below are source-only loopback /
in-memory fixtures for a later authorized executor.

Files changed by this gate:

* `crates/libredev-agent/src/mesh_attach.rs`
* `crates/libredev-mesh/src/dial.rs` (required to own accepted-session tasks)
* `crates/libredev-agent/tests/agent_local_debug_log_bridge.rs`
* `reports/mesh-dial-epoch-teardown.md` (this report)

No `agent/src/lib.rs`, `agent_local_bridge.rs`, debug-log, server, CLI, site,
generated, Cargo, ledger, `FEATURES_IMPLEMENTED.md`, or `continue.md` file was
edited. The existing raw `DialHost::spawn` signature remains available to
other embedders; the agent no longer uses the nested-spawn pattern.

## Finding and ownership model

`MeshAttachment::run` previously wrapped `DialHost::spawn` in another
`tokio::spawn`. Aborting the outer attachment could therefore detach the actual
accept task. `DialHost::serve` also spawned each inbound handshake/session with
an unowned `tokio::spawn`, so stopping only the accept loop said nothing about
accepted local/API sessions. The old test awaited only the outer attach handle.

`DialHost::spawn_managed` now returns a `DialServerHandle` containing:

* the accept task's `JoinHandle`;
* a shared `tokio::sync::Mutex<JoinSet<()>>` containing every inbound
  handshake and accepted-session task; and
* explicit state preventing a joined accept handle from being polled twice or
  accept-task abortion from being requested twice during cancellation.

The accept loop registers and reaps connection tasks in that set. Connection
tasks never acquire the set lock, so a stalled handler or transport cannot
deadlock teardown while holding a lock needed by the drain.

## Teardown sequence

### Normal final epoch exit

1. Coordinate reconnect backoff still runs exactly as before and deliberately
   leaves the same dial host available across reconnects.
2. On final stop/draining exit, `MeshAttachment::run` calls
   `DialServerHandle::shutdown().await`.
3. Shutdown requests accept-task abortion and awaits that task. Joining it
   releases the connection-set mutex guard and establishes that no producer
   can register another connection.
4. Shutdown calls `abort_all()` on the connection set and awaits every task
   with `join_next()`. Dropping those tasks drops their `MeshStream` /
   `ByteStream` and handler state; an accepted `agent-local.v1` bridge thus
   drops its local Unix socket as well as its mesh side.
5. Only after that drain does `MeshAttachment::run` return and drop its listener
   reference. Subsequent direct TCP connects and fresh end-to-end dials fail.

Natural listener closure/error also runs the connection abort-and-drain before
the managed accept task returns. The older `DialHost::serve` path now has the
same owned-`JoinSet` behavior on natural listener exit.

### Supervisor abort, panic unwinding, and cancellation during shutdown

Rust `Drop` cannot await. On outer-task abortion or panic unwinding, the managed
handle therefore synchronously requests accept-task abortion and schedules a
cleanup waiter on the current runtime. That waiter owns and awaits any
unfinished accept join, then aborts and joins the connection set. Panic and
supervisor-abort paths use this same drop fallback.

Shutdown records completion of each step. If the attachment is aborted while
already inside `shutdown().await`, drop resumes only the unfinished step: it
does not poll an already joined accept handle and does not request accept
abortion twice. Successful shutdown leaves the handle inert. Outside a runtime
there is no executor on which to await joins, so the fallback synchronously
aborts what it can; the agent path always drops inside its Tokio runtime.

The aborted outer `JoinHandle` is **not** claimed to be an asynchronous cleanup
barrier: drop schedules the waiter, and the waiter performs the awaits. Tests
for this path consequently prove mesh EOF/reset, local-socket closure, listener
refusal, and fresh-dial refusal independently instead of treating outer-handle
completion as sufficient evidence.

## Exact edits

* `mesh_attach.rs`: replaced nested `tokio::spawn(DialHost::spawn(...))` with
  one retained `spawn_managed` handle; removed the dummy `let _ = &dialing`;
  added the final awaited shutdown and documented reconnect versus final-epoch
  behavior.
* `dial.rs`: added `DialServerHandle`, shared connection ownership, managed
  spawn/shutdown/drop cleanup, accept-then-drain ordering, cancellation state,
  and connection-task reaping. Existing `spawn` remains source-compatible.
* `agent_local_debug_log_bridge.rs`: retained the bound `local_addr` in the
  harness; added whole-attachment stop and post-stop refusal helpers; modified
  the old outer-handle-only assertion; added accepted-session teardown coverage
  for both watch-stop and supervisor-abort paths. Also made the existing mpsc
  receiver mutable for its `recv()` call.

## Tests written, NOT run

The existing peer-cancellation test now also stops the attachment, proves the
bound TCP listener refuses a new connection, and proves a freshly signed local
API grant cannot establish a new end-to-end dial.

Two new tests drive a common stalled-session fixture:

* `epoch_stop_closes_an_accepted_local_session_before_refusing_new_dials`
* `supervisor_abort_also_closes_accepted_sessions_and_the_dial_listener`

The fixture completes an authorized local dial, sends a valid request, reads a
partial response, and leaves both mesh and fake local API sides stalled. After
watch-stop or outer-task abort it requires:

1. the already accepted mesh stream to return EOF or a transport error;
2. the fake local API to observe its Unix socket close;
3. a direct connection to the old bound listener address to fail; and
4. a fresh, validly signed end-to-end dial to fail.

These are behavioral assertions about the accepted sessions and listener, not
merely assertions that the outer attach task completed. Nothing here was
executed.

## Later authorized validation

Run the focused tests first, then the existing attach/dial regressions:

```sh
cargo test -p libredev-agent --test agent_local_debug_log_bridge epoch_stop_closes_an_accepted_local_session_before_refusing_new_dials
cargo test -p libredev-agent --test agent_local_debug_log_bridge supervisor_abort_also_closes_accepted_sessions_and_the_dial_listener
cargo test -p libredev-agent --test agent_local_debug_log_bridge
cargo test -p libredev-agent --test mesh_attach
cargo test -p libredev-agent --lib mesh_attach
cargo test -p libredev-mesh --test dial
cargo test -p libredev-mesh --test connect
cargo clippy -p libredev-mesh -p libredev-agent --all-targets -- -D warnings
cargo fmt --check
```

Required review points are accept-join before set-drain, no duplicate accept
join/abort during cancellation, unchanged dial availability across coordinate
reconnects, and all four behavioral postconditions in both new tests. Any live
mesh or non-loopback socket smoke requires separate explicit authorization;
none was performed for this gate.

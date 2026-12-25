# Agent firewall runtime attachment — gate 150

Status: code/report edits only. **No build, compiler, formatter, test, live
agent/mesh, network, generated-file, or OpenAPI-SDK command was run.** The new
tests below are written but unexecuted.

## Actual enforcement path found

The agent has two production loopback TCP mediation paths:

1. `crates/libredev-agent/src/localapi.rs`: the Unix-socket
   `GET /api/v0/tcp/<port>` upgrade reaches `LocalApi::forward`, which dials
   `127.0.0.1:<port>` and then runs `copy_bidirectional`. This path is now
   attached to the shared `DecisionEngine` and `FirewallReporter` before the
   dial.
2. `crates/libredev-agent/src/mesh_attach.rs`: `MeshAttachment::prepare`
   constructs `RoutingDialHandler`/`AppDialHandler`; `AppDialHandler::handle`
   dials the same kind of loopback target and then enters `pump_counted`.
   This file is owned by gate 141 and was **not edited**. The exact remaining
   integration is specified below; mesh app/SSH/TCP dials are not claimed as
   enforced until that handoff lands.

This is enforcement at agent-mediated connection seams, not a claim of
kernel firewall, network-namespace, or arbitrary PTY/child-process egress
confinement. Control-plane HTTP itself is deliberately not firewalled: the
same authenticated API is required to pull policy and report decisions.

## Exact edits

### `crates/libredev-agent/src/lib.rs`

- Construct one `FirewallReporter` per agent runtime, outside the reconnect
  loop, with a UUIDv7 network-session id and the static process label
  `libredev-agent`. Passing the same reporter into each epoch preserves the
  engine, sequence high-water mark, and unacknowledged queue across redials.
- Refresh policy through the existing `AgentApi::firewall_rules()` before the
  epoch opens its local/mesh dial workers. A first-pull failure leaves the
  fresh disabled engine fail-open; a later failure retains the last good
  published policy. Error text is not logged because HTTP/transport errors can
  reflect request material.
- Install the reporter with `LocalApi::with_firewall` and spawn
  `FirewallReporter::run` in the existing `stop_tasks` set. This is the real
  epoch worker, not a parallel unused worker. Redial already aborts and awaits
  every stop task; graceful close receives the same handle.
- Extend only the crate's test `MockApi` with scripted policy responses,
  report acknowledgements/failures, captured report bodies, and an in-flight
  report gate for teardown tests.

### `crates/libredev-agent/src/firewall.rs`

- Add the epoch worker: policy refresh every 30 seconds after the supervisor's
  initial pull, and a reporting pass every 2 seconds. The first reporting pass
  is immediate so work retained from a prior epoch can replay. Each pass may
  acknowledge at most four wire batches; every wire batch remains capped by
  the existing `MAX_FIREWALL_LOGS_PER_BATCH` (1,000).
- Add `flush_bounded(max_batches)`. The first transport error or negative ack
  returns an error and leaves the exact batch at the queue head. The next
  scheduled pass retries those same sequence numbers. Retry is bounded per
  pass and by the 2-second schedule, while unacknowledged decisions are
  retained for later passes rather than dropped.
- Race both policy and report API waits against the epoch stop watch. Worker
  failures use fixed log messages without raw API error text.
- Preserve `DecisionEngine::decide`'s intentional disabled/version-zero
  fail-open branch unchanged. Destination userinfo redaction, destination
  clipping, per-session sequencing, explicit-ack removal, and deny-side rule
  stripping remain in the existing reporter.

### `crates/libredev-agent/src/localapi.rs`

- Add `with_firewall` and a crate-visible `firewall_allows` decision seam.
  The flow is concrete outbound TCP to `127.0.0.1:<port>`; the reported
  destination is the actual loopback target, not the client session header or
  a credential-bearing URL.
- Call that seam immediately before `TcpStream::connect`:
  - allow: continue the existing upgrade/dial/pump path;
  - deny: emit the paired connection-audit close, answer static `403
    Forbidden`, and do not dial;
  - decision/queue error: answer static `503` and do not dial. Valid disabled
    and unpublished policies return an allow decision and therefore retain
    their intentional fail-open behavior.
- Standalone `LocalApi` construction without the builder remains unwired for
  existing library users/tests; the production supervisor always installs the
  reporter.

### `crates/libredev-agent/src/shutdown.rs`

- At force-cancel, abort and await every still-unfinished stop-class handle.
  Handles already reaped in stop step 3 are skipped, avoiding a second poll
  after completion. Together with the existing redial abort/await loop, this
  prevents the new worker from being detached during epoch teardown.

### `crates/libredev-agent/src/api.rs`

- Production HTTP code is unchanged: policy still uses authenticated
  `GET /api/v1/agent/firewall/rules`, and reports still use authenticated
  `POST /api/v1/agent/firewall/logs`.
- Add one written-but-not-run contract test using the existing mock HTTP
  fixture. It checks both routes, bearer authentication, the policy response,
  and the report DTO/ack. It also checks that the token is in the auth header
  only, not the JSON body.

## Lifecycle, retry, and secrecy behavior

- The network-session id and pending queue survive connection epochs but not
  process restart, matching the reporter's existing durability contract. The
  server's `(session_id, sequence_number)` uniqueness deduplicates a retry
  whose ack was lost.
- Policy versions remain monotonic; stale/duplicate pulls cannot rewind the
  engine. Disabled or version-zero policy allows without inventing rule
  attribution.
- Reporting is explicit-ack only. A cancelled, failed, or negatively
  acknowledged request remains pending. Each runtime pass is bounded; there
  is no silent conversion of failure into an empty/successful report.
- Production local-forward destinations are fixed loopback strings. The
  reporter still removes URL userinfo and clips destinations before queueing.
  Denies carry no `matched_rule`. The runtime does not log raw policy/report
  API errors, and no agent token is placed in a decision DTO.

## Tests written but NOT run

New file: `crates/libredev-agent/src/firewall_runtime_tests.rs` (registered
under `#[cfg(test)]` in `lib.rs`). It uses the mock `AgentApi`, in-memory
queues, and watch/notify fixtures; its local-forward cases call the exact
crate-visible decision function used immediately before the production dial
and open no socket.

1. `local_forward_seam_enforces_and_reports_allow_deny_without_secrets` —
   allowed/denied decisions on the real local-forward decision seam, report
   DTO attribution, and credential-canary redaction.
2. `local_forward_seam_preserves_disabled_and_unpublished_fail_open` —
   disabled, version-zero, and fresh-engine allow behavior on that same seam.
3. `policy_refresh_success_failure_and_stale_responses_keep_last_good` —
   successful pull, failed pull retaining enforcement, and stale-version
   refusal.
4. `bounded_reporting_caps_batches_and_replays_the_same_failed_prefix` —
   the 1,000-entry wire cap, one-batch pass bound, identical retry payload,
   and eventual remainder drain.
5. `epoch_worker_refreshes_policy_retries_reports_and_stops` — actual worker
   policy refresh, negative-ack retry on the schedule, and awaited stop.
6. `epoch_stop_cancels_an_in_flight_report_and_reaps_the_worker` — stop races
   a gated in-flight API call, the handle is awaited, and unacknowledged work
   remains for the next epoch.

Also written but not run:
`api::tests::firewall_api_preserves_the_authenticated_routes_and_wire_contract`
in `api.rs`, using only the existing local mock HTTP responder.

## Required gate-141 mesh integration handoff

Do not create another reporter or worker for mesh. Pass the supervisor's
existing `Arc<FirewallReporter>` through this exact path:

1. At the current `mesh_attach.rs:180-187` `MeshAttachment::prepare`
   signature, add a `firewall: Arc<FirewallReporter>` parameter. At the
   `lib.rs` `MeshAttachment::prepare` call (currently around lines 458-465),
   pass `Arc::clone(firewall_reporter)`.
2. At current `mesh_attach.rs:224-226`, initialize
   `AppDialHandler { counters: stats_counters, firewall }`. Add the matching
   `firewall: Arc<FirewallReporter>` field to `AppDialHandler` at current
   lines 665-667.
3. In `AppDialHandler::handle` (current lines 675-685), after parsing the
   authorized port and constructing `target`, but **before**
   `TcpStream::connect`, build the same concrete outbound TCP
   `ConnectionAttempt` used by localapi (`127.0.0.1`, parsed port), call
   `self.firewall.decide(&flow, target.to_string())`, and inspect the returned
   log's action.
   - Allow: continue the existing connect/stats/pump path.
   - Deny: return `DialError::refused(DialRejectCode::NotPermitted, "firewall
     policy denied")` without dialing.
   - Decision/queue error: fail closed with a static
     `DialError::unavailable("firewall decision unavailable")`; do not log raw
     API/reporter error text.
4. Reuse the epoch stop-owned reporter worker for all mesh reports. No new
   policy/refresher task and no `mesh/dial.rs` change are needed for this
   decision seam. Coordinate the edit with gate 141's in-flight managed
   dial-host teardown work, and add mesh-owner tests for allow/deny-before-
   dial, disabled/unpublished fail-open, report retry, and epoch stop using
   in-memory dial fixtures.

Until that owner lands the handoff, only the localapi mediation path is
attached; mesh loopback dials remain an explicit validation gap.

## Retention and validation handoffs

- Retention configuration/boot is queued separately and was not touched. The
  retention owner should wire the existing server purger/configuration in its
  own lane. No server route, retention, boot, migration, generated, Cargo, or
  OpenAPI file was changed here.
- Process-restart durability for the agent's in-memory decision queue is not
  claimed. If required, it needs a separately designed persistent spool; it
  is not part of server retention bootstrapping.
- Later validation should run the new focused tests, the existing
  `libredev-agent` firewall/localapi/supervisor suites, and then the gate-141
  mesh tests after the handoff. Suggested commands for the validation owner
  (not executed here): `cargo test -p libredev-agent firewall_runtime_tests`,
  `cargo test -p libredev-agent firewall_api_preserves_the_authenticated_routes_and_wire_contract`,
  `cargo test -p libredev-agent --test localapi_tcp_forward`, and
  `cargo test -p libredev-agent --test agent_supervisor_integration`.

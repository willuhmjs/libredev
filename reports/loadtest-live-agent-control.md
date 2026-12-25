# Gate 120 — live loadtest `RestDriver` `AgentControl`

Status: **write-only repair/implementation; UNVERIFIED and not operational proof**. No compilation, tests, generators, formatters, migrations, network calls, live-system commands, commits, pushes, deploys, or publication were performed. All tests listed below were **written but not run**. No live measurements were taken.

## 1. Baseline and discrepancy handling

The starting HEAD was `d92981f`. Its `crates/libredev-loadtest/src/driver.rs` already contained a substantial agent-control checkpoint: local agent wire DTOs, an agent-session/token registry, `RestDriver::as_agent_control() -> Some(self)`, and an `impl AgentControl for RestDriver`. Those lines were treated as pre-existing, unverified work, not as this lane's accomplishment.

The checkpoint was not complete or internally consistent:

- `run.rs` still called `publish_synthetic` with the old string argument and expected `()`, while the trait checkpoint required `&AgentHandle` and returned `u64`.
- `CreateBuildRequest` construction omitted fields present in the current product DTO.
- `run()` did not call `release_agent_sessions`, despite comments claiming unconditional session teardown.
- Metadata visibility polled agent detail instead of using the mounted metadata watch.
- Synthetic fanout created no agent and no subscriber, so it could not measure fanout.
- Finite requests, SSE response heads, polling reads, and chaos children had unbounded paths.
- SSE tasks were detached and their channels/buffers were unbounded.
- The checkpoint advertised agent subsystems and an agent directory that the harness does not implement or own.
- A wire fixture invented a top-level `seq` in an agent-log payload.

Useful checkpoint structure was preserved: product-issued credentials, fresh hello epochs, startup/heartbeat/close calls, per-agent generations, stale-handle protection, the mounted transition client, and the real capability seam. The implementation below repairs rather than duplicates that work.

`continue.md`, `FEATURES_IMPLEMENTED.md`, and gate 119's report still describe the older default-`None` state. They were forbidden files and were not edited. Gate 119 registration is therefore not evidence that this implementation compiles or that live scenarios pass.

## 2. Product contract inspected

The implementation uses existing mounted product surfaces only; **no server route is needed or added**:

- `GET /api/v1/workspaces/{workspaceId}/external-agent/{agentName}/credentials`
  - Supplies the existing `ldv_ag_...` token for token-auth external agents.
  - Requires the product's connect credential scope/authorization. Instance-identity agents without a readable token remain honestly `Unsupported`.
- `POST /api/v1/agent/hello`, `/startup`, `/heartbeat`, `/close`, and `/metadata`
  - Current `libredev-agent-api` request shapes were re-read after the checkpoint.
  - Hello/startup establish a fresh epoch. Heartbeat sequence numbers are the protocol's actual per-session heartbeat counters; they are not log-payload sequences.
  - Startup now sends `subsystems: []` and `expanded_directory: ""`; the harness does not claim unimplemented subsystems or an owned agent directory.
- `GET /api/v1/agents/{agentId}`
  - Supplies the server-derived `AgentConnectionStatus` used for disconnect/reconnect observations.
- `GET /api/v1/agents/{agentId}/metadata/watch`
  - Supplies the real `agent-metadata` SSE full-projection/refetch flow used for metadata visibility and synthetic subscribers.
- `POST /api/v1/workspaces/{id}/builds`
  - Drives real stop/start transitions through `libredev-client`.

No Enterprise source was copied. No Coder reference tree was needed or used, and `LICENSE.enterprise` was untouched.

## 3. Actual driver edits

### Lifecycle and RAII cleanup

- Retained `RestDriver::as_agent_control() -> Some(self)` and the epoch/session registry.
- Added a shared async lifecycle lock around connect, kill, token-cache acquisition, and release. This prevents release-from-draining from racing a new connect.
- Added caps of 1,000 harness sessions and cached agent credentials, and 1,000 scenario participants.
- Connect now closes an already-created hello epoch if startup fails.
- Replacement connects abort and join the previous heartbeat pump; the new product hello has already retired the old epoch.
- Kill is deliberately abrupt: it sends no close request, aborts and joins the matching heartbeat, and refuses stale generations without harming the replacement. Unknown/already-released nonzero handles remain idempotent; generation zero is rejected.
- Reconnect timeout/error kills the newly registered session instead of leaving it until final driver drop.
- A reconnect reported `connected` is accepted only while the matching harness heartbeat task is still live.
- Explicit release aborts/joins heartbeats, attempts every graceful close concurrently, and has bounded per-close and total-drain deadlines. Close/join failures are returned honestly; lease expiry is documented only as the dead-target backstop.
- `Drop` aborts all pumps and makes a bounded best-effort close attempt when a runtime exists. Spawning is guarded against runtime-shutdown double panic. Without a runtime, client/socket drop and product lease expiry are the backstop.
- SSE `StreamHandle` now owns and aborts its socket task on drop.
- Chaos children use `kill_on_drop(true)`, a 60-second limit, and a bounded kill/reap path.

### Real observations and product flows

- Disconnect and reconnect waits poll actual agent detail status at 250 ms cadence with caller deadlines capped at 120 seconds. Sleeps only pace polling; they never determine the verdict.
- Metadata writes are real agent-token metadata reports. Visibility is measured through the real metadata-watch SSE route, including frame/deadline bounds and malformed-frame errors.
- Transition requests are real create-build calls. Each workspace has an async lock and alternates stop/start only after accepted responses; a global semaphore bounds in-flight calls. Any failed request fails the call rather than being hidden behind partial success.
- Synthetic publish sends real metadata reports and counts only accepted responses. Subscribers measure actual matching watch frames, resyncs, and observation latencies.
- Finite agent/API/metric exchanges have a five-second bound and a 1 MiB response cap. SSE heads have a bounded open timeout; stream buffers, events, and channels are bounded.
- Live SSE parsing now buffers bytes until complete frames, avoiding lossy split-codepoint decoding. Invalid complete UTF-8 frames are errors.
- Credential refusal is distinguished from transport/server failure instead of mislabeling every network error as a missing credential.

### Bounds

- Agent wait: caller deadline, maximum 120 s; polling cadence 250 ms.
- Finite request: 5 s; response body: 1 MiB.
- SSE buffer: 2 MiB; event: 1 MiB; channel: 64 messages.
- Metadata visibility: 128 frames and 256 entries/frame; report key/value bounds are 128/4,096 bytes.
- Harness sessions/credentials and general scenario participants: 1,000.
- Transition participants: 256; total messages: 10,000; in-flight: 32; minimum tick: 5 ms; drain: 30 s; duration maximum: 120 s.
- Synthetic messages: 2,000 per call; watchers: 8; overall publish deadline: 60 s. Every complete synthetic value, including its `#message` attribution suffix, fits 1,024 bytes and valid UTF-8 boundaries.
- Metadata batch: 100 keys/agent, 2,000 writes/agent, 64 visibility samples/agent, and bounded error collection.

## 4. Actual `run.rs` edits

- Added unconditional `release_agent_sessions()` before workspace deletion, with an outer timeout and cleanup-report failures.
- Added an unwind guard that asynchronously releases sessions if `run` panics even when its caller retains another `Arc` to the driver. Normal runs disarm it only after explicit release finishes.
- Reconnect stores each new generation, handles `Unsupported` separately from measured failures, and no longer converts an unavailable ghost metric into a reconnect failure.
- Metadata batch now uses real watch visibility, stops on write/watch errors, bounds participants/work/samples, uses actual elapsed time, and blocks on partial execution errors or counter regression.
- `stream_fanout` uses actual wall time for transition rate rather than an artificial one-second denominator. Delivered events are counted independently of numeric log-row cursors, so nonnumeric workspace-event cursors are not reported as zero delivery.
- `notify_burst` now creates a real workspace agent, opens bounded metadata watchers before publishing, publishes through `AgentControl`, and requires a matching observation on **every** watcher. One busy subscriber can no longer hide silent subscribers. Raw frames, per-watcher coverage, resyncs, and actual observation latencies are recorded separately. Product notification dispatch remains `NOT RUN` under C14.
- Workspace/follower creation is participant-bounded; original requested thresholds remain, so clamping cannot produce a green over-cap run.
- The fake now has latest-wins metadata state and wake-driven watch behavior for scenario wiring tests. Its legacy `metadata_visible_s` knob is retained for source compatibility but ignored; fake results are not live evidence.

## 5. Separate payload-`seq` limitation — unchanged and still BLOCKED

Real `AgentLog` and `JobLog` payloads do **not** contain a per-source payload `seq`. Row ids remain resume cursors, not completeness sequences. No product payload, generated file, or OpenAPI/SDK file was changed to invent one.

Accordingly:

- Live `frame_seq` returns `None` for the real log shape.
- `log_payload_gaps` remains **BLOCKED** when no real payload sequence exists, pending a product sequence/completeness decision.
- The pre-existing REST agent-log fixture was corrected to omit `seq` and assert `None`.
- Sequence-bearing payloads remain only in explicit fake/analyzer fixtures. Synthetic metadata's `#message` text suffix is attribution content, not a log-payload `seq` field and is never used for log completeness.

## 6. Focused tests written (NONE RUN)

### New raw-TCP wire suite

File: `crates/libredev-loadtest/tests/gate120_live_agent_control.rs` (894 lines). Its product double records methods, paths, headers, and JSON bodies and emits product-shaped JSON/SSE. It does not supply driver timing verdicts.

1. `reconnect_uses_product_status_and_stale_generations_are_refused`
   - Multiple real detail states, measured poll/reconnect timing, fresh generations, stale-handle refusal, abrupt kills, and honest hello/startup capabilities.
2. `metadata_report_becomes_visible_through_the_real_watch_route`
   - Credential/user versus agent auth, exact metadata report shape, and visibility caused by a real watch frame after the POST.
3. `transitions_are_real_alternating_per_workspace_and_errors_are_not_hidden`
   - Actual create-build requests, per-workspace stop/start alternation, accepted-count equality, and HTTP failure propagation.
4. `synthetic_publish_has_real_subscribers_and_bounded_values`
   - Real metadata subscriber frames, accepted publish count, suffix visibility, value caps, and absence of payload `seq` fields.
5. `synthetic_message_cap_bounds_actual_http_requests`
   - Requests above the cap produce exactly `MAX_SYNTHETIC_MESSAGES` real HTTP reports, no more.
6. `release_closes_the_epoch_and_stops_heartbeats`
   - Graceful close and no subsequent heartbeat.
7. `release_reports_close_failure_after_stopping_the_heartbeat`
   - Close failure is returned while heartbeat cleanup still completes.
8. `startup_error_closes_the_already_opened_epoch`
   - Error-path close and no orphan heartbeat pump.
9. `panic_unwind_drops_the_session_and_attempts_close`
   - Drop during actual panic unwinding and subsequent heartbeat silence.
10. `reconnect_timeout_kills_the_new_lease_without_a_graceful_close`
    - Timeout cleanup, no fabricated close, and no later heartbeat.
11. `polling_deadlines_and_response_caps_return_without_hanging`
    - Wedged detail response, oversized credential body, and invisible metadata all return within outer no-hang guards.
12. `unsupported_dependencies_and_participant_caps_are_honest`
    - Missing credential, missing metrics, deferred notifications, and transition participant cap without network fanout.
13. `real_agent_log_shape_never_gets_an_invented_payload_seq`
    - Real `AgentLog` JSON yields `StreamEvent.seq == None`.
14. `synthetic_value_cap_includes_suffix_and_preserves_utf8_boundaries`
    - Invalid/large input remains bounded, UTF-8-safe, and suffixed.

### New/updated unit and scenario tests

- `driver.rs`: `byte_sse_frames_keep_split_utf8_until_the_frame_is_complete` (new).
- `driver.rs`: `rest_driver_follows_mounted_agent_startup_logs_path` (updated to the real no-`seq` shape).
- `run.rs`: `run_releases_agent_sessions_on_success_and_target_error` (new).
- `run.rs`: `run_unwind_guard_releases_sessions_when_scenario_panics` (new; panic is injected on the direct target-check path so it cannot be swallowed by a `JoinSet`).
- `run.rs`: `real_log_shape_without_payload_seq_remains_blocked` (new).
- `run.rs`: `notify_burst_is_always_blocked_with_c14_label` (updated to require actual fake-watch delivery on every subscriber while retaining the C14 non-green verdict).

Pre-existing fake sequence/analyzer tests were preserved only as explicit fake fixtures; they are not represented as real product evidence.

## 7. Files edited by this lane

- `crates/libredev-loadtest/src/driver.rs`
- `crates/libredev-loadtest/src/run.rs`
- `crates/libredev-loadtest/tests/gate120_live_agent_control.rs` (new)
- `reports/loadtest-live-agent-control.md` (new)

No CLI, manifest/lockfile, logging/config, server/authz/boot/migration/Svelte, generated/OpenAPI/SDK, `continue.md`, `FEATURES_IMPLEMENTED.md`, or other report file was edited by this lane. The worktree contains numerous concurrent changes outside these files; they were not touched or claimed.

## 8. Static checks actually performed

- Read-only source/DTO/router inspection and `git diff`/status inspection only.
- `git diff --check` on the owned tracked Rust files reported no whitespace errors.
- The new test file was checked for trailing whitespace; none was found.
- These are not compilation, lint, test, or live-validation results.

## 9. Required remaining validation (DEFERRED)

After write restriction is lifted and concurrent API changes are reviewed:

1. `cargo check -p libredev-loadtest --all-targets`
2. `cargo test -p libredev-loadtest`
3. `cargo clippy -p libredev-loadtest --all-targets`
4. `cargo fmt --all -- --check`
5. Joint gate 119/120 review, then `cargo check -p libredev-cli --all-targets` and CLI tests.
6. Only with explicit environment authorization: `libredev loadtest --help` and authorized local scenario smokes using a token-auth external-agent template and credentials with both credential-connect and agent-read permissions.
7. Verify success, API error, panic, scenario-time-budget timeout, and release against the real deployment; inspect server epochs/tasks/sockets afterward. Mock tests alone are not operational proof.

## 10. Remaining blockers and review state

- **Everything remains uncompiled and unexecuted.** Type/lint issues may remain, especially because concurrent client/type worktree changes must be reviewed together.
- **Payload completeness:** `log_payload_gaps` intentionally remains BLOCKED for real `AgentLog`/`JobLog` payloads.
- **Ghost-row telemetry:** no `libredev_agent_ghost_rows` definition was found in the current server tree. The driver honestly returns `Unsupported` when the configured real gauge is absent; no zero is substituted.
- **Publish telemetry:** no `libredev_pubsub_publish_total` definition was found in the current server tree. Metadata `notify_rate` remains blocked unless a real configured counter is available.
- **Credential shape:** instance-identity/non-external agents without a readable build-scoped token remain unsupported by design. This is not bypassed with minted credentials or a new route.
- **Joint 119/120 review remains OPEN.** Gate 119 makes the command reachable; this write-only gate does not establish live operability or real measurements. Registration alone is insufficient.

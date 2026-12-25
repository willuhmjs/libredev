# Gate 172 — prebuild agent reinit SSE stream and shared DTO (P0-3)

Date: 2026-12-25
Status: **SOURCE AND TESTS WRITTEN; VALIDATION PENDING**. This was a write-only
implementation of `reports/prebuild-agent-reinit-plan.md` §1/§3 P0-3. Gate 162's
conditional emission, transactional NOTIFY, post-commit local re-wake, topic,
and identity payload remain unchanged. P1 agent wait/spawn remains queued.

## Verification boundary

No cargo/rustc/pnpm command, test, build, compilation, formatter, generator,
migration, network operation, live system, commit, push, deploy, or OpenAPI/SDK
generation was used. **Every test named below is written but NOT run.** No
compilation or runtime correctness is claimed. The only execution performed
was read-only source inspection and `git diff --check` on the owned files; that
whitespace check was clean.

## Exact HTTP, authentication, and RBAC contract

### Mount and query

- `GET /api/v1/agent/reinit?wait=true` and `?wait=false` are mounted by
  `agents/reinit.rs::reinit_routes`, merged inside the existing `/agent` nest
  in `agents/mod.rs`. `router.rs` needed no edit.
- `PrebuildReinitQuery` has exactly one required boolean field, `wait`, and
  uses `deny_unknown_fields`. Missing, non-boolean, duplicate, or extra fields
  (`workspace_id`, `agent_id`, `build_id`, `owner_id`, etc.) answer 400.
- `AuthenticatedAgent` is extracted before the query extractor. Anonymous,
  unknown, wrong-type, revoked, and ordinary member-session credentials get
  401 rather than a query/content oracle. There is no user-session fallback.

### Authorization precedes reinit existence or event disclosure

The handler and every pump pass use this order:

1. Verify the presented agent credential through the existing
   `AuthenticatedAgent` exact-hash/expiry authentication path.
2. Re-read the live agent -> resource -> build -> workspace chain, pinned to
   the token-derived agent, workspace, and organization. This query checks
   soft deletion, workspace deletion, and token expiry and **does not read
   `prebuild_claim_reinits`**.
3. Evaluate the agent credential's implicit least-privilege RBAC scope using
   the existing authorization `Scope` model: `workspace:read` only on the
   derived workspace id and `workspace_agent:read` only on the derived agent
   id. This is deliberately not organization-user role authorization; a
   member session cannot substitute for the agent credential.
4. Bind the original build id/number and stored credential verifier hash from
   that same fresh read. The hash is held only in pump memory, is omitted from
   `Debug`, and is never serialized into a DTO, log, wake, or SSE frame.
5. Only then parse the resume cursor, admit the bounded stream, subscribe to
   `Topic::prebuild_reinit(derived_workspace_id)`, and read durable reinit
   state. Subscription precedes the initial reinit read.

Every later wake, `Event::Dropped`, and backup poll repeats steps 2–4 before
re-reading reinit state. Soft deletion, workspace/organization movement,
expiry, or credential-hash rotation ends the old stream with terminal
`resync(workspace-changed)` before another reinit read. A new connection must
authenticate again; the old credential receives 401 after rotation/revocation.

The original authenticated build must be the claim build or its immediate
predecessor. The live agent may make the intended predecessor -> claim-build
projection transition. Later builds, non-adjacent jumps, and identity mismatches
answer `409 already_handled`; a multi-build jump does not become valid merely
because the agent later lands on the claim build. Owner id is intentionally not
pinned to the old workspace owner: the claim changes ownership atomically, and
the event's NEW `owner_id` comes only from the durable reinit row.

Multiple agents in one workspace may each subscribe with their own authorized
credential, matching the plan's workspace-scoped topic contract. No request
parameter can select another agent or workspace. Other-workspace query fields
are strict-query 400s; a valid UUID cursor from another workspace/build on an
emitted outcome is `400 invalid_cursor`, never a fallback replay. An independent
terminal durable conflict keeps its documented 409 rather than being masked by
cursor validation.

## Durable outcome and commit-visibility contract

The authoritative read joins workspace flags, the reinit row, its exact claim
build and generated job status, latest build number, and derived `EXISTS`
supersede. NOTIFY payloads are never parsed or trusted.

| Durable/authorized state | Initial `wait=true` result |
| --- | --- |
| Warm prebuild, no row, agent on current latest build | Open and wait |
| Row pending, including job terminalized but not projected/emitted | Open and wait; no early event |
| `emitted_at` set and claim job `succeeded` | Seed exactly one event from the row, then close normally |
| `terminal_status='failed'` | 409 `claim_build_failed` |
| Later build exists, agent build is later, or build binding is stale/non-adjacent | 409 `already_handled` |
| Legacy claim flag, no row, latest build is not #1 | 409 `already_handled` |
| Legacy claim flag, no row, latest build/agent build is #1 | Wait, preserving the plan's pre-0052 shape |
| Ordinary workspace, neither flag and no row | 409 `not_prebuilt` |
| Missing claim join, emit without commit-visible success, unknown reason, or incoherent flags | 503 `reinit_state_unavailable`; no invented event |
| Deleted/unreadable agent workspace at the authorization gate | 403 `agent_reinit_forbidden`; a workspace disappearing before the durable read is 404; an established stream gets terminal `workspace-changed` resync |

Supersede outranks later emission. Failure and success remain durable-row
states written by Gate 162; a job status alone never manufactures either one.
Thus an immediate pre-commit local hint can only re-read old committed state,
while the existing post-commit local re-wake, transactional NOTIFY, and backup
poll converge on the newly committed row. Rollback exposes neither row
transition nor NOTIFY.

## SSE, replay, resume, and payload contract

### Two deliberately different payloads

- The existing Gate 162 pubsub wake remains exactly
  `{workspace_id, build_id, change:"prebuild-reinit"}`. It is identity-only,
  fixed-bounded (256-byte constructor assertion plus the existing 8000-byte
  publish cap), and contains no owner/reason/status/error/sequence/token or
  secret material. The stream treats it solely as a hint.
- The authorized SSE `data:` body is exactly
  `{workspace_id, owner_id, reason:"prebuild_claimed"}` from the durable row.
  `owner_id` is the NEW owner stored by the claim. The claim `build_id` is the
  SSE `id:` cursor and is not duplicated in the body. There is no invented
  payload `seq`, token, plaintext, ciphertext, provisioner state, or error.
  The route checks the fixed reason and rejects JSON above 512 bytes before
  framing.

`libredev-types::prebuild_reinit` registers the shared
`PrebuildReinitQuery`, `PrebuildReinitWake`, and `PrebuildReinitEvent` source
DTOs. All use `deny_unknown_fields`; the event/query DTOs are on the real route
path. Gate 162's emission constructor was not edited.

### `wait=true` (the planned agent contract)

- No cursor + emitted row: one durable replay frame, then normal stream end.
- Matching `Last-Event-ID`: **at-least-once replay of the same build identity
  and body exactly once on that connection**, then normal end. This is required
  for a crash after frame receipt but before the P1 marker write. It mirrors
  the repository's inclusive-cursor convention; it is not suppression as
  `already_handled`.
- Malformed/non-canonical/nil/duplicate/oversized cursor: 400
  `invalid_cursor`. A foreign valid UUID on an emitted/waiting outcome is also
  400; an independent terminal durable conflict keeps its 409. There is no
  full-replay fallback or event disclosure.
- Duplicate local/HA hints cannot produce a second frame on one connection.
  Cross-connection replay has the same build id so the queued P1 marker can
  deduplicate owner setup.
- Pending row: stream remains open until committed emission, failure,
  supersede, disconnect, or drain.

### `wait=false` (legacy listen shape)

- The handler performs no initial reinit read and no handler-time seed.
- Subsequent wakes, `Dropped`, and backup ticks are live listens: they still
  perform real authorized durable reads and can emit a real event. The stream
  remains open after delivery and deduplicates repeated reads by claim build
  id. A matching live resume replays that identity once; a foreign valid UUID
  on a wait/event outcome is discovered on the first live pass and ends with
  `resync(invalid-cursor)` rather than disclosure (a terminal durable conflict
  keeps its own reason). A later fresh `wait=true` request answers the actual
  400 on that wait/event path. New agent code should use `wait=true`.

### Ended/unavailable states and bounds

- HTTP status cannot change after a 200 SSE response. A mid-stream failure or
  supersede therefore sends terminal `resync` with the same reason
  (`claim_build_failed` / `already_handled`) and closes; reconnect receives the
  real 409 from the initial durable check. This is the honest transport mapping
  of the plan's terminal conflict, not a fabricated mid-stream HTTP status.
- Drain uses `connection-drain`; authorization/workspace loss uses
  `workspace-changed`; backend/frame failures use `listener-reset`; existing
  bounded-writer overflow uses `stream-overflow`. Initial drain and per-agent
  stream-cap refusal use the shared paced 503 responses. Missing database or
  inconsistent/ unavailable durable state uses 503 rather than a silent wait.
- Wake subscription and relay channels use configured bounded capacities and
  non-blocking `try_send`; the SSE writer retains its existing bounded
  overflow-to-resync behavior. Cursors are exactly 36 canonical UUID bytes.
  The default 30-second backup poll remains the lost-NOTIFY liveness bound.
- `SseWriter::wait_disconnected` is an additive helper allowing this idle pump
  to release its subscription/permit when the response receiver disappears;
  existing stream pump behavior was not changed.

## Files edited

- `crates/libredev-server/src/agents/reinit.rs` **new**
  - Mounted handler, derived authn/RBAC/build/verifier binding, authoritative
    state read and pure outcome derivation, strict cursor/query handling,
    bounded SSE pump, replay/resume/dedup, HA re-reads, and focused unit tests.
- `crates/libredev-server/src/agents/mod.rs`
  - Added `mod reinit;`, one nested route merge, and route-documentation update.
- `crates/libredev-server/src/realtime/sse.rs`
  - Added only `SseWriter::wait_disconnected`; no existing helper semantics
    changed.
- `crates/libredev-types/src/prebuild_reinit.rs` **new**
  - Shared strict query, identity wake, and authorized event DTOs/constants and
    DTO tests.
- `crates/libredev-types/src/lib.rs`
  - Added `pub mod prebuild_reinit;` only; no generated registration edit.
- `crates/libredev-server/tests/agents_reinit_pg.rs` **new**
  - Hermetic route/stream suite described below.
- `reports/prebuild-reinit-sse-stream.md` **new**
  - This contract and handoff record.

No emission/topic/projector/claim file, agent runtime file, router file,
config/boot/OIDC file, migration, generated file, Cargo/xtask/surface file,
ledger, `FEATURES_IMPLEMENTED.md`, or `continue.md` was edited.

## Tests written but NOT run

### Shared DTO tests (`libredev-types/src/prebuild_reinit.rs`)

1. `query_is_strict_and_requires_one_boolean_wait`
2. `wake_is_bounded_identity_only`
3. `event_has_exact_row_projection_and_rejects_unknown_fields`

### Route/pump unit tests (`agents/reinit.rs`)

1. `workspace_agent_read_scope_rejects_cross_identity_and_organization`
   - Derived workspace/agent/org scope, rotated verifier denial, and Debug
     redaction.
2. `durable_state_machine_covers_wait_replay_failure_supersede_and_legacy`
   - Warm/ordinary/legacy/pending/emitted/failed/superseded states, intended
     predecessor -> claim transition, multi-build jump refusal, and
     emit-without-success refusal.
3. `resume_cursor_is_canonical_and_matching_resume_replays_same_identity`
   - Canonical parser, matching replay admission, foreign/pending cursor 400,
     malformed/nil/uppercase/oversized/duplicate rejection.
4. `matching_resume_emits_one_frame_and_an_immediate_duplicate_emits_none`
   - Direct bounded-writer proof of one resume frame and zero duplicate frames.
5. `event_frames_are_bounded_and_contain_no_invented_sequence_or_secrets`
   - Exact event/wake fields, claim-build `id:`, 512-byte refusal, and redaction.

### Hermetic route/stream tests (`tests/agents_reinit_pg.rs`)

1. `agent_auth_and_workspace_binding_deny_anonymous_member_other_agent_and_cross_workspace`
   - Authorized subscribe, anonymous/member/unknown/revoked denial,
     other-agent/cross-workspace query and cursor isolation, and exact event.
2. `credential_rotation_ends_the_old_stream_before_any_further_event_read`
   - Verifier rotation causes `workspace-changed` before another reinit read;
     old credential gets 401 and the rotated credential can subscribe/receive.
3. `strict_query_and_cursor_reject_malformed_tampered_and_duplicate_inputs`
   - Missing/duplicate/unknown query fields and malformed/tampered/duplicate
     cursors without payload disclosure.
4. `initial_replay_and_matching_resume_each_deliver_the_same_identity_once`
   - Downtime replay and crash-safe matching resume, one frame per connection.
5. `pending_subscribe_waits_for_commit_then_local_duplicates_deliver_once`
   - Subscribe before claim, no intent-only or job-only event, local emission,
     and duplicate-hint suppression.
6. `wait_false_has_no_handler_time_seed_but_live_wakes_flow_and_deduplicate`
   - No handler-time replay, real local flow on a PG backend, persistent listen,
     duplicate suppression, and matching live resume.
7. `terminal_conflicts_failure_supersede_legacy_and_midstream_end_are_honest`
   - Ordinary/failure/supersede/legacy 409s and mid-stream terminal resync +
     fresh-request conflict behavior.
8. `rollback_is_invisible_then_commit_delivers_local_and_raw_notify`
   - Pre-commit local hint and rollback produce no event/NOTIFY; commit exposes
     exactly one local event and one raw identity NOTIFY.
9. `raw_cross_replica_notify_drives_pg_replica_without_local_publish`
   - Direct SQL UPDATE + `pg_notify`, a raw independent listener, and a second
     PG-LISTEN replica with a 30-second backup interval, isolating NOTIFY from
     process-local publish and backup recovery.
10. `bounded_wake_burst_and_backup_poll_recover_without_duplicate_frames`
    - Configured channel bounds, non-blocking 64-wake burst, quiescence, then a
      no-new-publish durable emission recovered by backup poll exactly once.
11. `payload_redaction_and_existing_notification_stream_regressions`
    - Secret-shaped names/token absence, wake/event field separation, ordinary
      owner-wake isolation, and the existing notification SSE on the same router.
12. `capacity_and_drain_are_honest_and_release_the_stream`
    - Per-agent cap 503, terminal drain resync, stream end, and post-drain 503.

The pre-existing Gate 162 projector/raw-LISTEN/rollback tests and ordinary
realtime suites remain separate validation inputs; none was run or claimed as
run here.

## Owed route/DTO surface rows (report only; no surface files edited)

- **Inventory classification:** add to `MANIFEST` in
  `crates/libredev-server/tests/openapi_inventory.rs`:
  `("agents/reinit.rs", "reinit_routes", Mount::Api("/api/v1/agent"))`.
- **Operation:** `GET /api/v1/agent/reinit` — agent bearer security; required
  boolean query parameter `wait`; 200 `text/event-stream` with `retry`,
  heartbeat, claim-build `id:`, and the event shape above; documented 400,
  401, 403, 404, 409 (`claim_build_failed` / `already_handled` /
  `not_prebuilt`), and paced 503 responses plus terminal `resync` behavior.
  Expected route delta is **+1 path / +1 operation**.
- **HTTP DTO registration/probe:** `PrebuildReinitQuery` and
  `PrebuildReinitEvent` are the route DTOs owed the standing shared-types
  registry + rendered-drift decision in `libredev-types/src/openapi.rs` and the
  surface owner's operation row. `PrebuildReinitWake` is pubsub-only, not an
  HTTP request/response body; it must not gain an invented operation, and its
  schema inclusion is only a standing-registration-rule decision. No exact
  schema-count claim is made before that registry/probe.
- Generated `openapi.json`, OpenAPI-SDK/site outputs, and inventory/surface
  sources were intentionally untouched under this gate. Until the surface owner
  records/regenerates them, route-inventory/generated-drift validation remains
  an expected open handoff, not a passing result.

## P1 handoff (still queued; no agent runtime edits)

- Implement the agent loop against `wait=true`, canonical claim-build
  `Last-Event-ID`, and the shared event DTO. Matching resume intentionally
  replays, so `state_dir/reinit-applied/<claim_build_id>` marker check/write
  remains mandatory before `HeartbeatControl::ManifestChanged`.
- Treat initial 409 as terminal; treat `resync`, socket drop, and transport
  failure as redial/backoff. In particular, mid-stream `claim_build_failed` or
  `already_handled` resync reconnects to the actual terminal 409.
- Do not use `wait=false` for the new loop; it is the no-handler-time-seed
  legacy listen shape.
- Preserve the existing manifest refetch for owner environment/secrets/scripts.
  No token, plaintext, ciphertext, credential, or environment plumbing belongs
  in the event or wake.
- The `libredev-agent/src/lib.rs` spawn remains gated on the credential-consumer
  ownership lane. No agent wait/spawn logic was added here.

## Validation handoffs

- Run the new DTO/unit/PG suites and the existing agent, realtime, HA,
  projector-emission, rollback, secret-redaction, and ordinary-stream
  regression suites in the validation lane.
- Exercise a real claim -> projector -> predecessor/claim agent reprojection,
  including the plan's agent-id/token-rebind risk, rather than relying only on
  the route fixture's manual durable transitions.
- Run formatting/compile/clippy and generated-surface drift checks only after
  the surface owner records the rows above. No such command was run here.
- No migration or emission change is requested by this slice. Any observed
  integration blocker in Gate 162 files should be reported back to that owner
  rather than edited in this lane.

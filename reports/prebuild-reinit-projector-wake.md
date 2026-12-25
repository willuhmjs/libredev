# Gate 162 — prebuild reinit projector emission and topic/wake (P0-2)

## Scope and verification boundary

Implemented only the projector-emission and realtime topic/wake slice of
`reports/prebuild-agent-reinit-plan.md`. The P0-1 claim/intent transaction is
preserved. No agent SSE route, stream DTO, agent wait loop, agent spawn, or
credential-delivery plumbing was added.

Per the gate restrictions, **no tests were run**. No cargo/rustc/pnpm command,
build, compilation, formatter, generator, migration, network operation, live
system, commit, push, or deploy was used. Tests below are written but unrun;
this report is not a claim of compilation or runtime verification. Only
source/report edits and Git diff/whitespace inspection were performed.

## Exact emission and transaction contract

### Durable intent remains claim-atomic

`prebuilds/claim.rs` still calls `insert_reinit_intent_tx` in the claim
transaction immediately after enqueueing the claim build. The row therefore
commits or rolls back with the ownership rewrite, consumed member, claim build,
and audit outbox. Its `build_id`, `build_number`, and NEW `owner_id` remain the
authoritative identity for later emission and for the P0-3 event body. The only
claim-file edit in this gate was an outdated comment update.

### Success emission

For a terminal `workspace_build` job, `BuildProjector::project_job` now calls
`prebuilds::reinit::emit_reinit_tx` only when all of these are true:

- the build transition is `start`;
- the job has no error and is not canceled;
- terminal economics are valid and quota settlement did not fail the build;
- the normal projection, including the existing superseded-secret clearing,
  has succeeded up to the emission point.

The helper performs one conditional `UPDATE ... RETURNING` against
`prebuild_claim_reinits`, matching `workspace_id`, `build_id`, and
`build_number`, and requiring both `emitted_at IS NULL` and
`terminal_status IS NULL`. A matching pending row is stamped `emitted_at =
now()`. In that same projector transaction, the helper publishes through
`realtime::wake::publish_in_tx`, whose `SELECT pg_notify($1, $2)` rides the
same commit.

Consequences:

- a claim intent or a terminalized job without projection emits nothing;
- a non-start build is gated before the helper; a later/different build, an
  ordinary workspace, or an already-terminal row is an UPDATE no-match; all
  emit nothing;
- an emission UPDATE or NOTIFY error propagates before commit and rolls back
  the row transition, NOTIFY, secret clearing, and the rest of that projection;
- success and failure cannot both be stamped, including during an explicitly
  forced re-projection; the schema's emission/failure XOR remains intact;
- existing credential mint/rotation and manifest delivery paths are untouched.

### Failure/cancellation emission

For a matching pending claim `start` build, the corresponding
`fail_reinit_tx` path sets `terminal_status = 'failed'` and publishes the same
identity-only wake in the same transaction. It is used for:

- ordinary job failure (`provisioner_jobs.error` non-empty);
- cancellation (`canceled_at` set), including an unclaimed cancellation with
  empty error and empty terminal payload;
- invalid daily-cost terminalization;
- quota-exceeded completion.

The projector now reads `canceled_at` explicitly so an empty canceled payload
cannot fall through and look like a successful empty `CompletedJob`. This routes
canceled builds through the existing failed-build projection/notification path;
ordinary successful workspace wake behavior is unchanged.

After a successful commit, the projector calls `publish_reinit_local` only when
the conditional row transition actually occurred. Existing post-commit
`BuildFailed`/delete notifications and the ordinary `workspace_local` owner /
optional fleet wake remain in their existing order after the reinit re-wake.

### Commit/notify/local-wake ordering

There are deliberately two local-delivery concepts, matching the existing wake
module contract:

1. `publish_in_tx` issues transactional `pg_notify` and also performs the
   module's established immediate process-local hint. PostgreSQL recipients
   cannot observe that NOTIFY before commit. If a later statement or commit
   fails, the NOTIFY and row update roll back. An immediate local hint can thus
   be stale; it is only a hint and consumers must re-query.
2. After the projector's commit succeeds, `publish_reinit_local` supplies the
   authoritative local re-wake for memory transports and closes the local
   pre-commit read race. It is not called on a rolled-back or no-match
   emission. Local delivery remains best-effort after commit.

Accordingly, an initial success or failure emission can produce two
process-local hints (the established in-transaction hint and the post-commit
re-wake), but
only one durable row transition and one transactional NOTIFY. Ordinary replay
adds neither. Consumers must deduplicate by re-reading durable state, never by
counting wakes.

### Payload and topic

`Topic::prebuild_reinit(workspace_id)` is the additive family
`prebuild_reinit:<uuid>`. Constructor output round-trips through `Topic::parse`,
so the existing PG listener can LISTEN, deliver, re-LISTEN after reconnect, and
issue its existing `Event::Dropped` resync signals for this family. No listener,
epoch, or backup-poll implementation was changed.

The wake JSON contains exactly:

```json
{
  "workspace_id": "<uuid>",
  "build_id": "<uuid>",
  "change": "prebuild-reinit"
}
```

It contains no owner profile, reason, status, error, token, plaintext,
ciphertext, provisioner state, or caller-sized value. `owner_id` and `reason`
remain in the durable row for P0-3 to read. The payload constructor accepts only
two UUIDs and a fixed literal, has a 256-byte fixed-bound debug assertion, and
also remains subject to the pubsub system's 8000-byte hard publish cap.

HA recovery remains durable-row based: a replica receiving NOTIFY re-queries;
listener reconnect supplies `Dropped`; a lost wake is bounded by the existing
30-second stream backup poll once P0-3 mounts its pump. Agent epoch behavior is
unchanged in this server-only slice.

## Files edited

- `crates/libredev-server/src/prebuilds/reinit.rs`
  - Added pending-row conditional success/failure transitions.
  - Added same-transaction identity NOTIFY and explicit post-commit local
    re-wake helper.
  - Updated module/field documentation from substrate-only to emitted state.
- `crates/libredev-server/src/builds/project.rs`
  - Hooked success, job failure, cancellation, invalid-cost, and quota-failure
    paths.
  - Added post-commit local re-wake without altering the existing ordinary
    owner/fleet wake calls or credential projection logic.
  - Reads `canceled_at` so cancellation cannot emit success.
- `crates/libredev-server/src/realtime/topic.rs`
  - Added constructor, parse family, topic-table row, and focused grammar tests.
- `crates/libredev-server/src/realtime/wake.rs`
  - Added the bounded identity payload constructor and routing/redaction /
    ordinary-wake tests.
- `crates/libredev-server/src/prebuilds/claim.rs`
  - Comment only; claim/intent SQL and transaction ordering unchanged.
- `crates/libredev-server/tests/prebuild_claim_reinit_pg.rs`
  - Added real claim-to-projector emission coverage and updated stale comments.
- `crates/libredev-server/tests/prebuild_reinit_wake.rs` (new)
  - Added hermetic projector/raw-LISTEN/local-hub coverage described below.
- `reports/prebuild-reinit-projector-wake.md` (new)
  - This contract and handoff record.

No migration, generated, Cargo, xtask, agent route/SSE/DTO, agent/lib/mesh,
config/boot/OIDC, workspace-mod, ledger, FEATURES_IMPLEMENTED, or continue file
was edited.

## Tests written but NOT run

### Real claim / projector

- `prebuild_claim_reinit_pg.rs::claim_intent_to_projector_emission_preserves_identity_and_idempotency`
  - Drives the existing real pool reconciler and claim entry point.
  - Proves the claim-written intent stays pending after job terminalization
    alone, emits on projection of the exact claim build, preserves NEW owner /
    reason / build identity, and does not restamp on ordinary replay.

### Projector and realtime integration (`prebuild_reinit_wake.rs`)

- `pending_intent_emits_one_commit_visible_ha_wake_only_after_success`
  - Pending intent and job completion alone produce no raw NOTIFY or local wake.
  - Successful projection produces the exact redacted payload.
  - A raw dedicated `PgListener`, deliberately outside the process-local hub
    registry, models HA recipient delivery from transactional NOTIFY only.
  - Local subscriber handlers re-query the row; the second/post-commit hint must
    observe `emitted_at`, and ordinary replay adds no hint.
- `commit_failure_rolls_back_row_and_notify_and_forced_replay_does_not_duplicate`
  - Uses a deferred constraint trigger to fail at COMMIT after the build UPDATE
    and reinit UPDATE/NOTIFY.
  - Asserts no raw NOTIFY, pending reinit state, and an unprojected build after
    rollback; retries successfully after removing the trigger.
  - Forces `updated_at` backwards to bypass the normal projector replay guard,
    proving the conditional reinit UPDATE itself cannot duplicate emission or
    NOTIFY.
- `failed_and_canceled_claim_builds_wake_with_failure_only_in_the_durable_row`
  - Covers both ordinary failure and empty-error/empty-payload cancellation.
  - Asserts `terminal_status = 'failed'`, NULL `emitted_at`, identity-only wake
    payload, and no duplicate on replay.
- `ordinary_success_keeps_owner_wake_and_never_emits_reinit`
  - Asserts the existing ordinary owner payload still arrives locally and that
    an ordinary build produces neither local nor raw-NOTIFY reinit emission.

### Focused unit tests

- `realtime/topic.rs::prebuild_reinit_topics_are_workspace_scoped_and_require_one_uuid`
  - Exact channel, workspace isolation, malformed UUID/extra segment rejection;
    the existing constructor round-trip list now includes the new family.
- `realtime/wake.rs::prebuild_reinit_wake_is_bounded_and_contains_only_approved_identity`
  - Exact three-field object, fixed bound, pubsub cap, and forbidden-field /
    secret-marker checks.
- `realtime/wake.rs::prebuild_reinit_wake_routes_by_workspace_and_preserves_ordinary_wakes`
  - Matching workspace subscriber wakes; another workspace and ordinary owner
    topic stay silent; a subsequent ordinary owner wake still arrives and does
    not leak onto reinit topics.

## P0-3 handoff — stream/DTO remains queued

The next slice still owns `agents/reinit.rs`, route merging, strict `wait: bool`
query DTO, shared event DTOs, and any implementation-time OpenAPI surface work.
It must:

- subscribe to `Topic::prebuild_reinit(workspace_id)` **before** reading reinit
  state;
- treat every payload and `Event::Dropped` only as a reason to re-query the
  durable row, with the existing backup poll as lost-wake recovery;
- derive the event body from the row (`workspace_id`, NEW `owner_id`, stored
  `reason`) and use claim `build_id` as the SSE cursor;
- seed exactly one event only for emitted success, and derive terminal 409s for
  failure/cancellation, supersede, legacy/already-handled, and ordinary
  workspaces from durable state;
- preserve subscribe-before-check, downtime replay, cross-workspace isolation,
  listener reconnect, and backup-poll tests from plan section 7.

No SSE route was mounted here.

## P1 handoff — agent wait/gated spawn remains queued

The agent wait loop, reconnect backoff, `state_dir/reinit-applied/<claim_build_id>`
marker, duplicate suppression, `HeartbeatControl::ManifestChanged` redial, and
epoch stop handling remain unimplemented. The gated `libredev-agent/src/lib.rs`
spawn remains deferred until the credential-consumer/lib ownership gates allow
it. No agent/lib/mesh file was touched. Credential and secret delivery must
continue through the existing manifest refetch after redial; this slice added no
token, plaintext, ciphertext, or environment plumbing.

# Prebuild claim → agent reinitialization & durable replay — implementation plan

Date: 2026-12-23
Status: PLAN ONLY. No production code, route stubs, generated files, or
migrations were created. Coder sources under `/home/will/git/coder`
(`coderd/workspaceagents.go` `workspaceAgentReinit`,
`codersdk/agentsdk/agentsdk.go` `WaitForReinit`/`WaitForReinitLoop`,
`coderd/prebuilds/claim.go`, `coderd/provisionerdserver` publish site) were
consulted **behaviorally only**; every artifact below is an independent design
against this repo's own architecture (AGPL reference not reproduced).

## 0. Audit findings (what exists today)

- **Claim transaction** (`crates/libredev-server/src/prebuilds/claim.rs`
  `claim_one_pool`, `prebuilds/store.rs`): one transaction locks the member +
  workspace (`FOR NO KEY UPDATE SKIP LOCKED`), flips `workspaces.is_prebuild`
  false / `is_prebuild_claim` true, renames, consumes the member
  (`claimed_by`), enqueues the claim start build (initiator = claimer;
  member build #1 stays attributed to the prebuilds system user), writes audit
  + outbox, commits. **After commit it only logs** — no pubsub wake of any
  kind (grep confirms zero `wake`/`Topic`/`publish` calls in `prebuilds/`).
- **Build success projection** (`crates/libredev-server/src/builds/project.rs`
  `BuildProjector::project_job`): terminal job → build/resources/agents rows
  in one transaction, then a post-commit `wake::workspace_local` re-wake on
  the `workspace_owner:<owner>` / `workspace_updates:all` pair. This is the
  one durable place where "the claim build succeeded" becomes visible, and it
  owns its commit — the correct emission seam.
- **Agent connection** (`crates/libredev-agent/src/lib.rs`): supervisor loop →
  `run_epoch` = `hello` → `GET /manifest` **once per epoch** → tasks →
  heartbeat lease. `HeartbeatControl::ManifestChanged | Reconnect` breaks the
  epoch with `CloseReason::Redial` (abort tasks, backoff via
  `backoff::ReconnectBackoff`, then hello+manifest refetch). Build-scoped
  local markers already exist and are the dedup precedent:
  `scripts::startup_marker_present/mark_startup_completed(state_dir,
  manifest.workspace_build_id)` and `LifecycleQueue::open_for_build`. There is
  **no wait/reinit operation** and nothing else pushes server-initiated work
  (`AgentService::push_control` is in-memory, per-replica — not HA-durable and
  lost on control-plane restart, so it cannot be the claim channel).
- **Server auth** (`crates/libredev-server/src/agents/auth.rs`,
  `agents/store.rs`): `AuthenticatedAgent` resolves `AgentContext`
  (agent/workspace/owner/build/org/template) by token hash; every agent route
  is scoped by `context.agent_id`. This is exactly the "derived, never
  caller-supplied" surface the reinit route needs.
- **Realtime spine** (`crates/libredev-server/src/realtime/`): `Topic`
  constructors + grammar (`topic.rs`), `wake::publish_in_tx` (commit-atomic
  `pg_notify`) + `wake::publish_local` (post-commit memory re-wake),
  `sse.rs` conventions (subscribe-before-query, per-event `id:` cursor,
  terminal `resync`, 15 s heartbeat, `retry: 3000`), `PgListenPubsub`
  dedicated listener with reconnect → `Event::Dropped` resync, and
  `BACKUP_POLL_INTERVAL` (30 s) as the lost-NOTIFY liveness floor.
- **Migrations** run to `0051` (`reports/migration-coordination.md` governs
  the sequence). Claim entry paths both funnel through
  `prebuilds::claim::try_claim` → `claim_one_pool` (dedicated endpoint in
  `prebuilds/handlers.rs`, inline preset-backed create in
  `workspaces/mod.rs:557`), so the producer hook is a single site.
- **Active lane conflict surface**: the agent-credential-consumers lane
  (external Git OAuth + Git SSH credential delivery) currently owns
  `crates/libredev-agent/src/api.rs`, the runtime credential module
  `crates/libredev-agent/src/credentials.rs`, `crates/libredev-agent/src/lib.rs`,
  `crates/libredev-agent-api/src/lib.rs`, the external-auth/Git-SSH route
  files (`crates/libredev-server/src/external_auth/`, `github_auth/`,
  `git_ssh.rs`, the `/external-auth/{provider_id}` + `/gitsshkey` lines in
  `agents/handlers.rs`, `libredev-types/src/external_auth.rs`, site
  external-auth api/queries). **None of these files may be edited by this
  lane.** Section 6 enumerates ownership and the exact handoffs.

## 1. Shape of the feature (behavior contract)

Agent-authenticated SSE `GET /api/v1/agent/reinit` (query DTO is strict,
`deny_unknown_fields`, single field `wait: bool`):

- **Derivation (req 1):** the handler takes `AuthenticatedAgent` only.
  Workspace id, current/new owner id, org id, and the agent's build are read
  from `AgentContext` (token-resolved join in `agents/store.rs`). No path or
  query parameter can name a workspace, owner, or build; an extra field in the
  query is a 400 by strict deserialization. Event bodies (from the durable
  reinit row) carry exactly `workspace_id`, `owner_id` (the new owner, read
  from the reinit row written by the claim transaction — never echoed back
  from the request), and `reason: "prebuild_claimed"`. The SSE `id:` cursor is
  the claim build id (identity, used by the agent as its marker key).
- **State machine per workspace** (durable row + derivation; see §2):

  | Durable fact | `wait=true` outcome |
  | --- | --- |
  | `workspaces.is_prebuild = true`, no reinit row | stream open; wait for claim |
  | reinit row, claim build job pending/running | stream open; wait for success |
  | reinit row, claim build job succeeded (`emitted_at` set) | seed **exactly one** event from the row, close (durable replay) |
  | reinit row, claim build job failed/canceled (`terminal_status='failed'`) | **409** `claim_build_failed` (terminal) |
  | a build with `build_number > claim build_number` exists | **409** `already_handled` (superseded) |
  | `is_prebuild_claim = true` but no reinit row and latest build is not build #1 | **409** `already_handled` (pre-0052 claims) |
  | ordinary workspace (neither flag, no row) | **409** `not_prebuilt` (terminal) |

  `wait=false` skips the durable-check/seed block and is pure
  listen-until-disconnect (legacy-compatible shape; agents always send
  `wait=true`). This mirrors the reference's version-skew guard: older shapes
  must not get pre-seeded events.
- **Subscribe-before-check (req 2):** the handler subscribes to
  `Topic::prebuild_reinit(workspace_id)` *before* reading the reinit state
  (the exact ordering the reference documents for its TOCTOU window). A claim
  that commits mid-check is buffered by the subscription; the durable row is
  what the pump trusts on every wake (spec 21 rule 1: wakes are hints,
  consumers refetch). `wait=true` recovery therefore survives full agent or
  server downtime: on any (re)connect, subscribe → read row → seed/409/wait.
- **Emission only after the claim build succeeds (req 3):** the reinit
  **intent** row is written inside the claim transaction (§2); the
  **event** (`emitted_at` stamp + NOTIFY) is written by
  `BuildProjector::project_job` in the terminal transaction, only on job
  success with `transition = 'start'`. Failure marks
  `terminal_status = 'failed'` (also woken so waiters get their terminal 409
  immediately instead of until next redial). Ordinary/failed/superseded/
  already-handled workspaces answer 409 and close, per the table above —
  409 is safe here because the agent client's reinit loop (not the epoch
  protocol) owns it; the epoch 409 convention (`stale_epoch`) lives on the
  reporting routes only, and the loop treats **any** 409 on `/reinit` as
  terminal (stop polling, log at info).
- **Post-commit wake / HA (req 4):** the `emitted_at`/`failed` UPDATE rides
  the projector transaction together with `wake::publish_in_tx`
  (`SELECT pg_notify`), so the wake becomes visible exactly when success
  commits and no watcher can pre-read it. Because the projector owns the
  commit, it additionally calls `publish_local` after commit (the existing
  `workspace_local` pattern at the end of `project_job`) so in-memory
  transports deliver in single-process deployments. Cross-replica:
  `PgListenPubsub` fans the NOTIFY to every replica's listener; a stream on
  replica B re-queries the durable row on wake. Listener reconnect fires
  `Event::Dropped` → pump full re-query (never trusts replay); a lost NOTIFY
  is bounded by `BACKUP_POLL_INTERVAL` (30 s) backup poll. Drain closes the
  SSE with the terminal `resync` frame; the agent treats `resync`/socket-drop
  like a redial.
- **Agent wait loop (req 5):** a new agent-side task, alive for the epoch,
  keeps `GET /agent/reinit?wait=true` open with `ReconnectBackoff`
  (100 ms → 10 s, reset on each completed stream, like the reference loop).
  On a reinit event:
  1. marker check — if `state_dir/reinit-applied/<claim_build_id>` exists
     (build-scoped, key = SSE `id:`), the event was already applied: do not
     redial again; stop the loop (it will restart on the next epoch anyway).
  2. otherwise atomically write the marker **first** (crash-safe: the worst
     case after a crash is a skip of a redundant re-redial, never a duplicate
     owner-setup, because owner-setup dedup itself is the pre-existing
     `startup_marker_present(state_dir, manifest.workspace_build_id)` /
     per-build secret/scripts application).
  3. send `HeartbeatControl::ManifestChanged` into the existing epoch control
     channel → `CloseReason::Redial` → supervised redial: `hello` (new epoch)
     + `GET /manifest` refetch. The manifest is already owner-derived
     (`manifest_handler` reads environment + `SecretAccess::for_
     organizations(context.owner_id, …)` from the freshly loaded
     `AgentContext`), so the *new owner's* environment/secrets/scripts/apps
     land through the untouched delivery paths — this lane adds no credential
     or env plumbing and touches no credential-consumer file. Startup scripts
     re-run exactly once for the claim build because the startup marker is
     keyed on the new `workspace_build_id`.
  On 409: stop the loop for this epoch (terminal). On transport error:
  backoff and retry. On epoch stop-signal/shutdown: exit.

## 2. Durable state: migration `0052_prebuild_agent_reinit.sql`

(Sequence per `reports/migration-coordination.md`; re-audit before claiming —
`0050`/`0051` were both contested recently. Forward-only, no Down block,
down-mirror test in the coordination report's style.)

```sql
CREATE TABLE prebuild_claim_reinits (
  workspace_id    uuid PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
  build_id        uuid NOT NULL REFERENCES workspace_builds(id) ON DELETE CASCADE,
  build_number    integer NOT NULL,
  owner_id        uuid NOT NULL REFERENCES users(id),   -- the NEW owner, from the claim tx
  reason          text   NOT NULL DEFAULT 'prebuild_claimed',
  claimed_at      timestamptz NOT NULL DEFAULT now(),
  emitted_at      timestamptz,                          -- set by the projector on success
  terminal_status text                                    -- NULL | 'failed'
);
```

- One row per workspace (a workspace can only be claimed once: its member row
  is terminal and re-claims take a different member), written by
  `store::insert_reinit_intent_tx(&mut tx, &member, enqueued.build_id,
  build_number, owner_id)` called inside `claim_one_pool` immediately after
  `enqueue_claim_build_tx` — same transaction as the ownership rewrite, so a
  rolled-back claim leaves no phantom reinit (the audit-sink discipline of
  the claim tx is preserved).
- `superseded` is **derived** at read time (`EXISTS` later `build_number`),
  not stored: one fewer write path, and it stays true if rows predate a
  supersede.
- `terminal_status = 'failed'` is written by the projector on
  fail/cancel-terminalize of the claim build.

## 3. Server-side pieces (all new files except three additive hunks)

| File | Content |
| --- | --- |
| `crates/libredev-db/migrations/0052_prebuild_agent_reinit.sql` | table above |
| `crates/libredev-server/src/prebuilds/reinit.rs` | store helpers: `insert_reinit_intent_tx` (claim tx); `load_reinit_state(pool, workspace_id) -> Option<ReinitState>` single authoritative read joining `prebuild_claim_reinits` + `workspace_builds` + `provisioner_jobs.status` + supersede `EXISTS` + workspace flags; pure `derive_wait_outcome(state) -> WaitOutcome::{Wait, Event(evt), Conflict(reason)}` unit-testable without DB |
| `crates/libredev-server/src/agents/reinit.rs` | handler `GET /agent/reinit` + its own `reinit_routes() -> Router<AppState>` (merge pattern of `instance_identity::instance_identity_routes`, *not* a line in `handlers.rs`); SSE pump following `realtime/stream.rs` conventions: `subscribe_wakes`-style subscription → re-query on every wake and on `Dropped` → seed/409/wait; registry `StreamPermit` + `sse` helpers reused as-is |
| `crates/libredev-server/src/prebuilds/claim.rs` | one call to `insert_reinit_intent_tx` inside `claim_one_pool` (this lane owns the prebuilds dir; the file is unmodified in the tree) |
| `crates/libredev-server/src/builds/project.rs` | in the terminal transaction: on success mark `emitted_at` + `wake::publish_in_tx(Topic::prebuild_reinit(workspace_id), identity_payload)`; on fail/cancel mark `terminal_status='failed'` + publish; post-commit `publish_local` alongside the existing `workspace_local` call. Gated on the reinit row existing, so ordinary builds pay one indexed no-match read |
| `crates/libredev-types/src/prebuild_reinit.rs` | wire DTOs shared server↔agent without touching `libredev-agent-api`: `PrebuildReinitEvent { workspace_id, owner_id, reason }` (`deny_unknown_fields` on the agent parser) and the wake payload `{workspace_id, build_id, change:"prebuild-reinit"}` (identity only, spec 21 rule 1) |
| `crates/libredev-server/src/realtime/topic.rs` | additive `Topic::prebuild_reinit(workspace_id)` (`prebuild_reinit:<uuid>`), grammar parse family, table comment |

Wake payload cap compliance is automatic (UUIDs only). No OpenAPI surface is
regenerated by this plan; the implementation slice that lands the route runs
the surface xtask and updates `openapi.json` the way the surface-integration
report prescribes (generated file — implementation-time only, never by hand).

## 4. Agent-side pieces

| File | Content |
| --- | --- |
| `crates/libredev-agent/src/reinit.rs` (new) | SSE client (own small `reqwest::Client` per the `apphealth::run(api, reqwest::Client::new(), …)` precedent — **does not import `api.rs` beyond nothing**; own frame parser; test seam `trait ReinitSource` so offline tests drive events directly); `wait_loop(cfg.state_dir, url, token, stop_rx, control_tx)` implementing §1 req 5 (markers under `state_dir/reinit-applied/`, backoff from `backoff::ReconnectBackoff`, terminal on 409 or already-applied marker) |
| `crates/libredev-agent/src/lib.rs` | **handoff hunk only** (see §6): spawn `reinit::wait_loop` alongside the other stop-class tasks with the epoch's `hb_tx`, `stop_rx`, and the config's url/token |

No change to `heartbeat.rs`, `lifecycle.rs`, `scripts/`, `main.rs`, or the
`AgentApi` trait: redial rides the existing
`HeartbeatControl::ManifestChanged → CloseReason::Redial` arm, and manifest
refetch is what every redial already does.

## 5. Sequencing within this lane (slices, P0 first)

1. **P0 — durable substrate:** migration 0052 + `prebuilds/reinit.rs` store
   reads/derive fn + `insert_reinit_intent_tx` wired into `claim_one_pool` +
   migration unit test. No behavior change yet (row is written, unread).
   Independently landable; the claim tx keeps its all-or-nothing audit shape.
2. **P0 — emission:** projector hooks (success→`emitted_at`+wake,
   fail→terminal+fail) + `Topic::prebuild_reinit` + `realtime_wake`-style
   wake test. Still no route: emission is observable only via `pg_listen`
   test harness.
3. **P0 — reinit stream:** `agents/reinit.rs` handler + routes fn + the
   additive `agents/mod.rs` merge + DTO module in `libredev-types`; full PG
   suite (§7). Surface/OpenAPI regeneration happens in this slice.
4. **P1 — agent loop:** `reinit.rs` agent module + offline tests; lands
   everything except the single spawn.
5. **P1 — integration hunk (gated):** the `libredev-agent/src/lib.rs` spawn
   hunk, applied **after** the credential-consumers lane's `lib.rs`/`api.rs`
   changes merge, then the supervisor integration test joins the existing
   `agent_lifecycle_common` harness.

## 6. Ownership & handoffs (req 6) — exact and credential-lane-safe

Authored/owned by this lane (all new or prebuilds/projector files, none
touched by the credential-consumers lane):
`prebuilds/reinit.rs`, `agents/reinit.rs`, `libredev-agent/src/reinit.rs`,
`libredev-types/src/prebuild_reinit.rs`, migration `0052` + its
`libredev-db` test, `tests/agents_reinit_pg.rs`, `tests/prebuild_reinit_wake.rs`,
agent `tests/reinit_wait_loop.rs`.

Additive hunks in shared files (each is a whole-new-symbol or one-line merge;
none edits a credential lane's symbols):

| Shared file | Hunk | Conflict posture |
| --- | --- | --- |
| `prebuilds/claim.rs` | one `insert_reinit_intent_tx` call in `claim_one_pool` | unmodified in tree; prebuilds-authorization lane's work is committed |
| `builds/project.rs` | terminal-tx emission block + post-commit re-wake line | unmodified in tree |
| `realtime/topic.rs` | new constructor + parse family + doc row | additive; coordinate with `realtime` lane reviewers |
| `libredev-types/src/lib.rs` | one `pub mod prebuild_reinit;` | file unmodified in tree |
| `agents/mod.rs` | one `.merge(reinit::reinit_routes())` in `agent_routes_with_verifiers` + `mod reinit;` | shared; rebase-safe single lines, mirrors the `instance_identity` merge precedent |
| `libredev-agent/src/lib.rs` | ~8-line spawn block in `run_epoch` | **owned by credential-consumers lane — deferred handoff**: post this lane's slices 1–4, file a handoff note with the exact diff; apply only after their `lib.rs`/`api.rs`/`credentials.rs` work lands. Until then the wait loop is fully covered by direct-call tests and the server side is live |

Explicitly **not touched** (credential-consumers ownership, incl. the external
Git OAuth / Git SSH credential-delivery work this plan is deliberately
separate from): `libredev-agent/src/api.rs`, `libredev-agent/src/credentials.rs`,
`libredev-agent-api/src/lib.rs`, `libredev-server/src/external_auth/`,
`github_auth/`, `git_ssh.rs`, the `/external-auth/*` + `/gitsshkey` route
lines in `agents/handlers.rs`, `libredev-types/src/external_auth.rs`, all
site external-auth files. The reinit design needs none of them: identity and
secrets land through the untouched manifest path after redial.

## 7. Offline test matrix (req 7)

PG suites use the repo's local-Postgres harness (`libredev-db::testutil`,
pattern of `prebuilds_pg.rs` / `agents_api.rs`); "offline" = hermetic, no live
systems.

1. **Live claim end-to-end** (`agents_reinit_pg.rs`): build warm member,
   claim, `wait=true` stream open *before* claim build terminalizes → exactly
   one event after `project_job` success, body =
   `{workspace_id, owner_id: new owner, reason: "prebuild_claimed"}`, SSE id =
   claim build id; before success the stream stays open (no early event at
   claim-commit time — proves "after the claim build succeeds", not after the
   claim transaction).
2. **Downtime replay:** claim + succeed with no listener attached; new
   `wait=true` request seeds exactly one event (subscribe-before-check makes
   the ordering irrelevant; also assert check-after-claim-commit-but-
   before-emission keeps waiting).
3. **Failure:** fail the claim job → `wait=true` gets terminal 409
   `claim_build_failed` (both mid-stream via failure wake and fresh-request
   via durable read).
4. **Later-build suppression:** succeed claim build, then enqueue+complete a
   later start build → fresh `wait=true` answers 409 `already_handled`
   (supersede `EXISTS` derivation); a stale pending waiter also resolves 409
   on its next wake.
5. **Already-handled / ordinary:** workspace with `is_prebuild_claim=false` →
   409 `not_prebuilt` immediately; legacy claim fixture (flag set, no row,
   latest build ≠ #1) → 409 `already_handled`.
6. **Cross-agent/org isolation:** agent tokens of workspaces A and B (
   different orgs, both with claimed prebuilds): A's stream never receives
   B's events; route ignores/400s extra query fields
   (`owner_id=…, workspace_id=…` rejected by strict DTO); a second agent of
   the same workspace receives its own seed (workspace-scoped topic).
7. **HA failover / wake infra** (`prebuild_reinit_wake.rs`, pattern of
   `realtime_wake.rs` + `realtime_ha.rs`): emission inside the projector tx
   reaches a subscriber on a second `RealtimeHub` sharing the pool
   (`connect_pg`); `Event::Dropped` (listener reset simulation via injected
   backend) makes the pump re-query and still deliver the seeded event; a
   dropped wake is recovered by the backup poll (short-cadence test option).
8. **Agent loop** (`reinit_wait_loop.rs`, fake `ReinitSource`): event →
   marker written → `ManifestChanged` control exactly once; second delivery
   of the same build id → no control, loop stops (duplicate owner-setup
   suppression); 409 → loop stops; transport error → bounded backoff retries;
   stop signal ends the loop; marker survives "restart" (new loop over same
   temp `state_dir`).
9. **Migration** (`crates/libredev-db/tests/prebuild_reinit_migration.rs`):
   fresh-chain application, concurrent startup idempotence, down-mirror
   reapply, `ON DELETE CASCADE` cleanup with the workspace.

## 8. Risks / open questions

- **Migration number** must be re-audited at implementation time against
  `migration-coordination.md` (0050/0051 were contested twice recently).
- **Agent-row rebind across the claim build:** if `project_job` re-projects
  the same agent id/token hash (it rewrites resources delete-then-insert per
  job), confirm on the P0-substrate slice that the live agent's token keeps
  authenticating through `AGENT_CONTEXT_SQL` during the claim build; if a
  future projection rotation mints a new token, the wait loop must be fed the
  rotated credential the same way `hello` does today (out of scope; flag to
  the projection lane).
- `is_prebuild_claim` legacy rows (pre-0052 claims) get the derived
  `already_handled` 409 — no backfill (an agent that missed those claims
  already redialed through normal reconnects).
- Multi-agent workspaces (parent + devcontainer children) share the
  workspace-scoped topic; children reinitializing on claim is intended (the
  reference is per-agent-"me" but subscribes workspace-wide).

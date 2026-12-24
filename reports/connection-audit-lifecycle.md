# Connection-audit lifecycle lane (2A–2D)

Fixes four lifecycle/attribution defects in the `connection_logs` audit lane so
the log tells the truth about *which connection*, *whether it closed*, *who
did it*, and *where it went*. Write-only lane: everything below compiles by
inspection only — **no build, test, or lint command was executed** (see
Validation).

## Defects and fixes

### 2A — LocalApi forwards: canonical method, one connection id

`crates/libredev-agent/src/localapi.rs` previously emitted `method: "tcp"`
(never a `connection_logs` CHECK value, so the server *silently skipped every
forward event*) with a fresh UUID per event, so a forward opened rows that
could never be matched or closed.

- `forward()` now allocates **one connection id (UUID v7) per forward** in a
  `ForwardAudit` guard and reuses it for the `connect` and the single
  `disconnect`.
- Method is the canonical `port_forwarding` (already accepted by
  `normalize_method`).
- A failed dial (502/504) pairs its `connect` with an immediate `disconnect`
  under the same id, so a dead dial never leaves an open row.
- The guard's `Drop` emits the close when the copy never returns (task abort
  during shutdown): status 500, reason `forward interrupted`. Settled closes
  carry `101` and the `copy_bidirectional` byte totals.

### 2B — PTY sessions: exactly one close per session

`crates/libredev-agent/src/ptyhost.rs` previously reported a *connect per
attach* with a fresh id each time and **no close at all** — every terminal
session left an eternally-open row.

- `Session` now owns `connection_id` (allocated once at session creation),
  `rx_bytes`/`tx_bytes` counters (rx = client input written into the PTY,
  tx = bytes read out of it), and a `close_reported` guard.
- Exactly one `disconnect` per session, from whichever path ends it:
  - process exit (`finish`): reason `pty exited [with code N]`, status = exit
    code (500 for signal-style statuses);
  - shutdown drain: reason `agent shutdown`;
  - detached-session reaper: reason `detached session reaped`.
  The guard makes later paths silent, so exit-then-drain/then-reap closes
  once.
- Re-attaches report `connect` under the session's **original** connection
  id; the server's `ON CONFLICT (id) DO NOTHING` makes replays and re-attaches
  duplicate-proof. Detach alone is not a session end and emits nothing.
- The host's event hook is now an `Arc<Mutex<..>>` shared with live sessions,
  and `run_epoch` no longer uninstalls it on redial: a close that happens
  while the connection is down lands in the epoch-independent
  `ConnReporter` queue and is delivered next epoch instead of vanishing.
- The temporary-identity `RedialDiscardPty` path now performs a bounded
  `pty.drain()` before dropping the host, so discarded sessions also close
  their rows.

`ConnectionEvent` wire semantics (id reuse, close carries reason/status/bytes)
are documented on the DTO in `libredev-agent-api` (docs only, wire shape
unchanged).

### 2C — End-user attribution: server-side correlation only

The reporter previously bound `context.owner_id` as `user_id` for *every*
agent event — a fabrication, since the wire DTO carries no identity.

- New migration **`0054_connection_audit_lifecycle.sql`** makes
  `connection_logs.user_id` nullable and adds
  `connection_log_attributions (agent_id, client_session_id) -> user_id` — the
  durable, DB-shared (HA-safe) correlation written by the terminal WebSocket
  layer **at its own authenticated boundary**.
- `terminal.rs`: `TerminalConnectionLog::record_attach` (new trait method with
  a default no-op) records the grant on **every** authorized attach
  (plain and container; re-attaches refresh it) and back-fills
  already-landed `user_id IS NULL` rows for that `(agent, session)`. The old
  container-attach `INSERT` into `connection_logs` is **gone**: the agent PTY
  lifecycle report is now the authoritative row, so attach no longer produces
  a duplicate `reconnecting_pty` row (spec-38 `container_user` stays on the
  structured log line; org id is derived from `workspaces`, TTL swept on
  attach).
- `agents/reports.rs`: the connect `INSERT` resolves `user_id` via a
  subquery against the attribution table — never `context.owner_id`, never a
  guess; uncorrelated events (forwards, tunnels, terminal rows whose grant
  never lands) record NULL = unknown end user. The close `UPDATE`
  self-heals `user_id` (grant landed after the connect) and keeps a
  `destination` first seen on the close.
- Projections/RBAC (`connectionlog/store.rs`): `ConnectionLogView.user_id` is
  `Option<Uuid>` projected as JSON `null` with null `username`/`email`; the
  RBAC predicate is unchanged SQL whose NULL-never-equals semantics are now
  *the* contract: unknown rows are invisible to owner-scoped reads (an owner
  cannot see an unattributed row as their own) and visible to auditor/site
  scopes with `workspace_owner` kept as context. Legacy rows are not
  rewritten.
- `agent_stats.user_id` (usage/metrics lane) intentionally keeps owner
  semantics — out of the connection-audit scope.

### 2D — Destination column

`ConnectionEvent.app_name` (app slug for PTY/app sessions, `127.0.0.1:<port>`
for forwards) previously vanished at ingest. 0054 adds
`connection_logs.destination`; the reporter persists it (empty → NULL) and
the connection-log projection exposes it through `sanitize_text` like other
agent-supplied free text (URL credentials redacted, 256-byte cap). It is
audit content only — no authorization path reads it.

## Migration — steward handoff

- Sequence re-audit at write time: contiguous unique prefixes `0001`–`0053`
  present, `0054` **free** across `crates/libredev-db/migrations/` and
  `reports/` (the openapi-surface, idp-sync, and usage-retention reports all
  name `0054` as the next claim). **Claimed: `0054_connection_audit_lifecycle`.**
  A parallel lane's untracked `0055_appearance_accessibility.sql` (users
  appearance settings) is present in the same worktree; it does not touch
  `connection_logs` and the chain `0001`–`0055` remains contiguous and
  unique.
- Forward-only; no FKs/triggers/functions; documented manual Down mirror in
  the file header (rollback re-fills unknown users with `organization_id`
  because `SET NOT NULL` cannot hold "unknown" — prefer deleting post-0054
  rows). No existing migration file was edited.
- Objects: `user_id` DROP NOT NULL, `destination text`, table
  `connection_log_attributions` (+ `granted_at` index), partial index
  `connection_logs_unattributed_session` for the repair UPDATE.

## Files changed

- `crates/libredev-db/migrations/0054_connection_audit_lifecycle.sql` (new)
- `crates/libredev-agent-api/src/lib.rs` (DTO lifecycle docs only)
- `crates/libredev-agent/src/localapi.rs` (2A + `ForwardAudit`)
- `crates/libredev-agent/src/ptyhost.rs` (2B + lifecycle contract tests)
- `crates/libredev-agent/src/lib.rs` (hook kept across redial; discard drains)
- `crates/libredev-server/src/agents/reports.rs` (2C/2D ingest)
- `crates/libredev-server/src/terminal.rs` (attach attribution seam; attach-row
  duplicate insert removed)
- `crates/libredev-server/src/connectionlog/store.rs` (nullable user,
  destination, RBAC docs) and `connectionlog/mod.rs` (lane docs)
- Tests: `crates/libredev-agent/tests/localapi_tcp_forward.rs`,
  `crates/libredev-server/tests/agents_api.rs`,
  `crates/libredev-server/tests/connectionlog_pg.rs`,
  `crates/libredev-db/tests/connection_audit_lifecycle_migration.rs` (new)

## Contract tests written (NOT executed)

- ID reuse + exactly-one close, agent side: `ptyhost.rs` unit tests
  `session_reports_one_id_and_exactly_one_close`,
  `exited_session_closes_once_without_drain`, updated
  `connection_hook_observes_attach`.
- Forward lifecycle (method, id reuse, single close, destination, 502
  pairing): `localapi_tcp_forward.rs`.
- Server ingest (idempotent id replay, unknown-user NULL, insert-time grant,
  close self-heal, destination backfill, ghost-close no-op): `agents_api.rs`
  `connections_normalize_terminal_and_close_rows` (extended),
  `connections_attribute_users_only_from_server_side_grants` (new).
- Read surface (auditor-only unknowns, null projection, cross-tenant and
  owner invisibility, destination redaction + 256-byte cap, attach repair +
  grant row, legacy rows without attribution, exact cursor/page envelopes):
  `connectionlog_pg.rs`
  `unknown_end_users_are_auditor_only_and_attaches_repair_rows` (extended),
  `legacy_unattributed_rows_stay_unknown_and_page_cursor_is_exact` (new).
- Mirror DTOs (unknown-user null decode/encode, no owner fallback, optional
  destination, legacy payload compatibility, exact page/cursor round-trip):
  `libredev-types/src/connectionlog.rs` unit tests and
  `libredev-client/src/connectionlog.rs` wiremock tests.
- Migration (nullability/shape, upsert refresh, partial index, Down mirror,
  reapply idempotence incl. raw-script re-execution):
  `connection_audit_lifecycle_migration.rs` (new).

## Validation — STILL REQUIRED

This lane was written under a write-only constraint (no builds/tests run).
Required before merge, in order:

1. `cargo fmt --all` then `cargo clippy --workspace --all-targets -- -D warnings`
   and `cargo test -p libredev-agent` (ptyhost + localapi suites need a real
   `/bin/sh` PTY host).
2. `cargo test -p libredev-db` (fresh chain now 0054; the new migration test
   runs the Down mirror and reapply).
3. `cargo test -p libredev-server --test agents_api --test connectionlog_pg`.
4. `cargo test -p libredev-server` broadly — the projection view widened
   (`user_id` nullable, `destination` added); any consumer constructing
   `ConnectionLogView` outside `view_from_row` would surface here (none found
   by grep, unverified by compiler).
5. `cargo test -p libredev-types -p libredev-client` for the mirror DTO and
   wiremock suites, plus the site connection-log API Vitest test for the
   handwritten TypeScript mirror.

## Integration follow-ups (not owned by this lane)

- The `libredev-types::connectionlog::ConnectionLogView` / `libredev-client`
  mirror-DTO handoff is complete; see the addendum below. `openapi.json` does
  not currently document the `/connectionlog` row schema, so no OpenAPI
  surface or generated inventory was changed by this handoff.
- Insights/backfill queries that group by `connection_logs.user_id` now can
  encounter NULL (unknown end user): aggregations tolerate it (NULL groups /
  `COUNT DISTINCT` skips it), but those lanes may want to surface "unknown"
  explicitly.
- Multi-replica note: attribution is durable in the shared database (attach
  on any replica attributes connects reported by any other), so no in-memory
  correlation is involved.

## Addendum — insights NULL-user attribution handoff (consumer side, write-only)

The second follow-up bullet above (insights surfacing "unknown") is now
done on the **consumer** side; the report DTOs, typed client, and report UI
tolerate NULL users honestly and are ready for the server projection to
start emitting unknown rows:

- `crates/libredev-types/src/insights.rs`: `UserActivity`/`UserLatency`
  model `user_id` as `Option<Id>` (with nullable `username`/`avatar_url`,
  `#[serde(default)]` so absent keys decode as unknown, explicit JSON
  `null` on serialize) plus `is_unknown_user()` — mirroring the 2C
  semantics in `connectionlog::ConnectionLogView`. No owner fallback
  exists in the type.
- `crates/libredev-client/src/insights.rs`: decodes mixed named/unknown
  reports; requests never gain an attribution parameter (query shapes and
  keys unchanged).
- Site: `site/src/lib/api/insights.ts` widened to
  `user_id: string | null` etc. (same contract wording as
  `api/connection-log.ts`); `insights-dashboard.ts` owns the single
  `Unknown user` bucket label, honest subtitle, collision-free row keys,
  and the auditor/site-only disclosure used by the monitoring and
  template-detail insights pages.

Still owned by the aggregation lane (not touched here):
`backfill/insights/reports.rs` still `JOIN users`, so NULL groups are
dropped and the unknown bucket will stay invisible until that query
switches to NULL-tolerant grouping (`COUNT DISTINCT` already skips NULL,
which is honest for the count-style reports). Tests written for the
tolerance above have not been compiled or executed (write-only lane).

## Mirror-DTO handoff addendum (2026-12-23)

- `crates/libredev-types/src/connectionlog.rs`: `ConnectionLogView.user_id`
  is now `Option<uuid::Uuid>`, with serde defaulting for old
  payloads and no skip-serializing attribute, so unknown users encode as
  explicit JSON `null`. `workspace_owner` remains context only; neither the
  DTO nor the client substitutes it for an unknown end user. Added optional
  `destination: Option<String>` in the server projection's field position;
  the server remains responsible for URL-credential stripping and the
  256-byte, UTF-8-safe cap.
- `crates/libredev-client/src/connectionlog.rs`: the typed
  `ConnectionLogPage` path now decodes unknown-user rows and optional
  destinations through the shared DTO. All `ConnectionLogQuery` fields,
  direct/`q` precedence, `after` cursor handling, row/page envelopes,
  `total`, and `count_cap` are unchanged. Added wiremock coverage for null
  round-trips and the exact capped page/cursor contract.
- `site/src/lib/api/connection-log.ts` and its API wire test: the handwritten
  TypeScript mirror now uses `user_id: string | null` and optional
  `destination?: string | null`, preserving the same query/page envelope and
  passing explicit unknown-user nulls through without owner fallback. The
  pager helpers and all Svelte files are untouched.
- `crates/libredev-server/tests/connectionlog_pg.rs`: extended the existing
  auditor/owner/cross-tenant test with destination redaction and the exact
  256-byte cap, and added `legacy_unattributed_rows_stay_unknown_and_page_cursor_is_exact`
  for a row with no attribution, owner/cross-tenant invisibility, auditor
  visibility, and first/second page cursor envelopes.
- Legacy behavior is deliberately unchanged: pre-existing non-null stored
  attribution is retained, while a NULL row with no
  `connection_log_attributions` grant stays NULL. No migration, server
  store/reporter/terminal file, generated file, OpenAPI surface/inventory,
  insights module, or Svelte file was edited for this handoff.
- **Validation is still required.** These edits and tests were written under
  the write-only restriction; no build, test, lint, or formatting command was
  executed. Run the types/client tests, the server `connectionlog_pg` suite,
  and the site connection-log API Vitest test before merge.

## Addendum — insights aggregation now emits the unknown bucket (2026-12-23)

The remaining consumer-side follow-up ("Insights/backfill queries … may
want to surface 'unknown' explicitly") is now done.
`backfill/insights/reports.rs` no longer inner-joins `users`:
`user_activity`/`user_latency` group NULL-tolerantly (`LEFT JOIN users`,
one `user_id: null` bucket with null `username`/`avatar_url`, `NULLS LAST`
ordering), with **no owner fallback** anywhere; named rows stay
wire-identical. The unknown bucket is auditor/site-scope-only at the read
boundary — gated on `audit_log/read` exactly like this lane's
connection-log predicate (site-wide grants anywhere, org grants only for
org-pinned reports) — while callers without it get exactly the pre-0054
inner-join row set. Count-style reports (DAUs, template `active_users`)
keep `COUNT DISTINCT user_id` skipping NULL, matching what this lane's
addendum called the honest posture; the DTO/client/UI mirrors shipped
earlier needed no changes. Details, decisions, and the new
BF-09/BF-10/BF-11 `backfill_api` contract tests (written, **not
executed**) are in `reports/insights-null-aggregation.md`; validation for
that lane remains outstanding until its listed commands pass.

## Addendum — connection-log unknown-user UI (2026-12-23)

- `site/src/routes/(app)/monitoring/connection-log/+page.svelte` now branches
  on `row.user_id === null` before looking at `username`: unattributed rows use
  the existing insights `UNKNOWN_INSIGHTS_USER_LABEL` ("Unknown user") and
  `UNKNOWN_INSIGHTS_USER_NOTE`, while a non-null `user_id` with no username
  retains the existing "Deleted user" state. Named users keep their link, and
  no workspace-owner fallback was introduced.
- Optional `destination` remains optional in the handwritten wire mirror. The
  page renders it only when present and applies the existing
  `redactCredentials` display pass to both its text and title. The cursor,
  `next_cursor`, `total`, `count_cap`, pager, filter, form, and native control
  behavior were not changed. Unknown-row visibility remains server-authoritative:
  plain members receive only their own rows and auditor/site scopes retain
  access to unknown rows.
- Directly related tests written (**NOT executed**): the connection-log route
  contract tests cover the attribution branch, shared vocabulary, auditor/member
  posture, destination rendering/redaction, and current-page/label stability;
  the API tests cover unknown/named/deleted payloads, legacy rows with null
  attribution and no destination key, and page envelopes; the pager/helper tests
  cover mixed rows across cursors, optional destinations, totals/count caps, and
  destination credential redaction.
- No server store/writer/terminal module, migration, generated file, OpenAPI
  surface/inventory, or completed insights DTO/client module was edited. The
  existing server-side auditor/member visibility and redaction tests remain the
  authoritative integration coverage; they were not run for this addendum.
- **Validation is still required.** Under the write-only restriction no build,
  type-check, formatter, linter, or test command was executed. Before merge, run
  the site's normal formatting, `svelte-check`, ESLint, and the connection-log
  route/API/lib Vitest suites, followed by the relevant server integration suite
  if the shared worktree changes require it.

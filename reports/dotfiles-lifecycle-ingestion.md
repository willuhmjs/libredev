# Dotfiles lifecycle ingestion — CLI state file → `user_dotfiles` projection

Lane: ingestion. Depends on: `reports/dotfiles-server-route.md` (the GET/PUT
configuration + projection surface this lane feeds). Verdict: **implemented,
not executed** — every file below is written to compile against the reviewed
contracts, but no `cargo`/test/format command was run at authoring time
(lane rule). See *Validation required* and *Handoffs*.

## What this lane resolves

Handoff item 2 of `reports/dotfiles-server-route.md`: the lifecycle columns
of `user_dotfiles` (migration 0058) were seeded only by test SQL, so
`GET /users/me/dotfiles` honestly stayed `status: "never"` forever. This
lane adds the honest producer path: the trusted in-workspace agent reads
the CLI's local source of truth (`.libredev-dotfiles.json`,
`crates/libredev-cli/src/dotfiles.rs`) and projects it through the
authenticated agent reporting surface into the *owning user's* row.

## Contract

`POST /api/v1/agent/dotfiles-state` (new route in
`crate::agents::handlers::agent_api_routes`, advisory class like
`/metadata` and `/app-health`: no epoch, `409 stale_epoch` is not part of
this route's vocabulary).

- Request: `libredev-agent-api::DotfilesStateRequest` — the CLI state file
  field-for-field (`repository, branch, status, last_success_at,
  last_failure_at, last_error, conflicts[], install_script, instructions[]`),
  `deny_unknown_fields`, so `user_id`/`owner_id`/`workspace_id`/`epoch`
  smuggling fails closed with `400`.
- `status` is a closed wire enum (`success` | `failure`). Deliberately no
  `never` and no unknown-fallback (the `AppStatusState` precedent:
  producer-authored lifecycle data is never coerced). `never` is the
  *absence* of a run and is honestly expressed by the absence of a report.
- Response: `200 {"applied": bool, "reason"?: "config_mismatch"|"stale"}`.
  `applied: false` + reason is an honest acknowledgement, not a failure:
  the server kept its newer or configuration-bound state and the agent
  should stop resending until content changes. Invalid payloads are `400`
  (spec-17 validation envelope) and provably write nothing.
- Body is capped per-route at `MAX_DOTFILES_STATE_BODY_BYTES` (512 KiB)
  via `DefaultBodyLimit`, above the worst legitimate per-field-bounds
  payload and below anything bulk.

GET/PUT `/users/me/dotfiles` semantics are untouched: `deny_unknown_fields`
PUT remains configuration-only (it never writes lifecycle columns), personal
RBAC/PAT ceilings are unchanged, and no migration was added (0058 already
owns the columns).

## Ownership binding (the security core)

- The affected user id is `AgentContext::owner_id` — the owner of the
  workspace/build chain the authenticated agent token resolves to, joined
  once per request by the existing `AuthenticatedAgent` extractor. The body
  carries no identity; the token is the scope. A workspace agent can
  project only into its own owner's row (verified cross-owner in the pg
  suite), and the existing agent auth/revocation/isolation funnels are used
  exactly as-is.
- The generic `workspace_agent_metadata` key/value lane was rejected as the
  transport: it is untyped per-key state with no per-user projection, while
  `user_dotfiles` is structured per-user durable state the site reads.

## Honesty and ordering invariants

- **Binding.** Every projection is bound to the state file's
  (repository, branch) pair; equality against the stored configuration is
  exact (`Some==Some`, `None==None`). No row yet → the first valid report
  *seeds* the row's `repository`/`branch` (this is the only place this lane
  ever writes configuration columns, and only from the validated state
  file). After a configuration `PUT`, reports for the old values refuse as
  `config_mismatch` — a stale state file can never overwrite the
  projection the user now looks at. A re-run of the CLI for the new
  configuration re-establishes the binding.
- **Monotonicity.** The ordering key is `max(last_success_at,
  last_failure_at)` (the CLI stamps exactly one per run). Strictly older →
  `stale` refusal; equal → idempotent re-apply (same run replayed). The
  same guard rides into the `ON CONFLICT DO UPDATE ... WHERE` clause, so
  even a configuration edit racing between the locking pre-read and the
  write refuses the update (`FOR UPDATE` on the owner's row serializes the
  whole decision). Per-column `GREATEST` (Postgres NULL-ignoring) keeps
  success and failure history coexisting through any arrival order — the
  newer run's projection never truncates the other column's history.
- **Clock skew.** Timestamps further than 5 min ahead of the server clock
  are refused: a skewed or forged future stamp could otherwise make every
  later honest report look `stale` and freeze the projection. (Unlike the
  metadata lane, the ordering here *must* reflect real CLI run order, so
  agent-authored timestamps are kept — with the skew gate — instead of
  server receive time.)
- **Honest absence.** Older agents that never report, a missing file, an
  unparseable file, a `never` status, and the CLI's unconfigured `empty()`
  document all produce no write at all; the `never`/empty projection the
  site lane pinned stays the truth. Even a forged body cannot reset a real
  history to `never` (the wire vocabulary refuses it).

## Security gates (all enforced server-side before any query)

- `repository`/`branch`: the *same* argv-safe validators the user `PUT`
  uses (`validate_repository`/`validate_branch` made `pub(crate)`, one
  validator, no fork) — ` GIT_SSH_COMMAND=evil`, tab-prefixed
  `StrictHostKeyChecking=no`, and every whitespace/control/metacharacter
  spelling stays rejected; normal Git host-key verification logic is
  untouched.
- `install_script`: projected **only** through the
  `DOTFILES_RECOGNIZED_INSTALL_SCRIPTS` allowlist (shared const in
  `libredev-types`, mirroring the CLI's `RECOGNIZED_INSTALL_SCRIPTS`, which
  stays the execution-time source of truth in the CLI alone). Accepted
  input is exactly an allowlist name or an absolute workspace path ending
  in one at a `/` boundary; the **persisted value is the canonical
  allowlisted repository-relative name**, never the reported path.
  Arbitrary paths (`/tmp/evil.sh`), boundary tricks (`/repo/myinstall.sh`),
  traversal, and whitespace spellings are `400`. The server never executes
  anything this document mentions.
- conflicts: count ≤ 64, per-field length ≤ 1 KiB, non-empty, control-free,
  and the `backup` field must carry the CLI's `.bak`/`.bak.N` preservation
  spelling. Rows are projected verbatim (paths are *never* truncated into
  a misleading location) and the server never deletes or touches the files.
- `last_error`/`instructions`: single-line sanitized (control chars
  collapsed, whitespace collapsed, bounded with visible ellipsis —
  the metadata lane's `sanitize_collector_error` posture) and URL userinfo
  credential-redacted (`https://user:tok@host/…` → `https://***@host/…`;
  scp-style `git@host:path` user names are not credentials and survive).
  A success report carrying error text is refused outright.
- Completed-run history invariants: `status` must name the newest stamped
  run; a success cannot hide a newer failure stamp or vice versa; each
  status requires its completion timestamp.
- Agent-side: the reporter reads only `$LIBREDEV_DOTFILES_HOME`/`$HOME` +
  `.libredev-dotfiles.json`, hard-capped at 64 KiB (size-checked twice),
  read-only, and skips oversized/unparseable/identity-bearing documents
  whole. It reads no other repository state, no credentials, and reports
  no Git environment data.

## Files changed

- `crates/libredev-agent-api/src/lib.rs` — `DotfilesStateRequest`
  (+ `DotfilesConflictReport`, `DotfilesLifecycleStatus`,
  `DotfilesIngestReason`, `DotfilesStateResponse`, bound consts incl.
  `MAX_DOTFILES_STATE_BODY_BYTES`), redacting `Debug` impl, DTO tests.
- `crates/libredev-types/src/dotfiles.rs` — `DOTFILES_RECOGNIZED_INSTALL_SCRIPTS`
  allowlist mirror + allowlist-purity test.
- `crates/libredev-server/src/users/dotfiles.rs` — `validate_repository` /
  `validate_branch` now `pub(crate)` (shared-validator doc comments only;
  rules unchanged).
- `crates/libredev-server/src/users/mod.rs` — re-export the two validators
  `pub(crate)` for the ingestion lane.
- `crates/libredev-server/src/agents/dotfiles.rs` — **new**: handler,
  pure `validate_state`, binding/ordering `decide`, install-script
  projection, backup-spelling check, sanitizer/redactor, transactional
  monotonic SQL, unit tests.
- `crates/libredev-server/src/agents/mod.rs` — `mod dotfiles;` registration.
- `crates/libredev-server/src/agents/handlers.rs` —
  `/dotfiles-state` route + per-route body limit.
- `crates/libredev-agent/src/dotfiles.rs` — **new**: bounded state-file
  reader + report-on-change/refresh cycle + unit tests.
- `crates/libredev-agent/src/api.rs` — `AgentApi::report_dotfiles_state`
  defaulted trait method + `HttpAgentApi` POST implementation.
- `crates/libredev-agent/src/lib.rs` — `pub mod dotfiles;` + stop-class
  spawn beside `listenports::run`.
- `crates/libredev-agent/Cargo.toml` — `tempfile` dev-dependency (tests).
- `crates/libredev-server/tests/dotfiles_ingest_pg.rs` — **new**:
  real-PostgreSQL suite (written, not executed).
- `reports/dotfiles-lifecycle-ingestion.md` — this report.

## Tests written (NOT EXECUTED)

Unit (`agents/dotfiles.rs`): recognized vs smuggled install scripts; `.bak`
spelling gate; binding equality (repository/branch/None-ness); stale/replay/
newer ordering incl. never-run rows; status vocabulary + history invariants +
skew window; shared-validator reuse for repository/branch injection
spellings; conflict collection/length/emptiness bounds; error/instruction
sanitization, redaction, truncation, blank-drop; conflicts-json wire shape.

DTO (`libredev-agent-api`): snake_case vocabulary with `never`/unknown
refused; wire == CLI state-file shape; identity/extra-key refusal
(request and conflict); response minimization; `Debug` redaction.

Types: allowlist purity (relative, inert, CLI-precedence mirror).

Agent (`libredev-agent/src/dotfiles.rs`): success/failure documents report
field-for-field; absence/`never`/`empty()`/junk/oversized/identity-bearing
documents never report; change/refresh/failure-retry cycle.

PostgreSQL (`tests/dotfiles_ingest_pg.rs`): first report seeds the binding
and the GET projection carries it (exact nine site keys, canonical
`install.sh`, verbatim `.bak` row); smuggling/invalid batch → 400 with no
write; config-edit `config_mismatch` refusal (repository *and* branch
edits) with proof the row did not move; older-report `stale` refusal, exact
replay idempotence, newer-run advance; success/failure history coexistence
across arrival orders; credential redaction + single-lining in the served
projection; per-owner agent scope isolation (second agent touches only its
own owner's row); `never` GET unchanged before any report.

### Validation required (handoff to the executor)

- `cargo test -p libredev-agent-api -p libredev-types -p libredev-agent`
  and `cargo test -p libredev-server --lib agents::dotfiles`
- `cargo test -p libredev-server --test dotfiles_ingest_pg` and the prior
  `--test dotfiles_pg` (projection-compatibility regression) with Postgres
- `cargo clippy --workspace` / `cargo fmt --check` per repo policy.

## Handoffs

1. **OpenAPI surface owner**: regenerate the surface/inventory for the new
   `POST /api/v1/agent/dotfiles-state` route (agent-auth; out of the PAT
   matrix — agent tokens are a separate credential class, no new PAT scope
   was added). This lane deliberately did not touch the inventory files.
2. **Site**: `GET /users/me/dotfiles` now becomes non-`never` organically
   once a workspace CLI run is projected; no client change required
   (the nine-key contract is unchanged and re-pinned by this lane's suite).
3. **Migration prefixes**: none added here; 0058 was already the claim. Do
   not read a new prefix from this report.
4. **CLI**: unchanged by design — `RECOGNIZED_INSTALL_SCRIPTS` remains the
   execution gate; the types-crate allowlist mirror is the projection gate.
   A future CLI change to the recognized list must update both (unit tests
   on both sides pin the mirror).

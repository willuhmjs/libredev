# Devcontainer SSE watch reauthorization

Date: 2026-12-23

## Scope and reference use

This lane fixes the existing `GET /api/v1/agents/{agent_id}/devcontainers/watch`
stream without adding a route, migration, OpenAPI field, generated file, or
configuration surface. Coder was used only as a read-only behavioral contract
reference for `coderd/workspaceagents.go:927-939` (the running-container read
requires workspace read) and its `dbauthz` `ActionRead` references. The
LibreDev implementation is independent; no Coder source was copied.
`LICENSE.enterprise` was respected. `agents/detail.rs`, authorization core,
`boot.rs`, `libredev-config`, migrations, generated files, gate-69 scheduler
files, gate-70 `configssh.rs`, and gate-71 CLI/Svelte files were not edited.

## Files changed

- `crates/libredev-server/src/devcontainers/mod.rs`
- `crates/libredev-server/src/devcontainers/store.rs`
- `crates/libredev-server/tests/devcontainers_pg.rs`
- `crates/libredev-server/tests/devcontainers_watch_pat_pg.rs` (new)
- `reports/devcontainer-watch-reauthorization.md` (this report)

Pre-existing worktree changes, including unrelated changes elsewhere in
`store.rs` and the rest of the repository, were left untouched.

## Implementation

### Request and pump authorization

`watch_handler` still performs the original `watch_target` gate first. It now
passes the request `AppState`, request-scoped `AuthService`, `AuthContext`,
`Authorizer`, and the originally authorized workspace `Resource` into the
pump. Carrying the request `AuthService` matters: tests and embedders can mount
an authentication service extension different from `AppState::auth`, and the
pump must refresh the same credential store that authenticated the request.

Every unfold pass, including a pass that emits a previously queued DTO, now:

1. Re-reads the token and user records through the request `AuthService`.
   Missing, revoked, expired, pending-MFA, suspended, rebound, or otherwise
   invalid credentials deny the pass. Current token scopes and resource
   allow-lists are used rather than the original snapshots.
2. Re-resolves `store::agent_facts` for the parent. Missing/deleted parents
   and changes to workspace id, owner, or organization deny the pass.
3. Checks the plain `read` scope and rebuilds `Authorizer::from_context` with
   the refreshed credential. The previous authorizer is only a continuity
   check; the fresh authorizer makes the decision for the upcoming read.
4. Only then calls `list_by_parent_in_workspace` (or emits a queued DTO).

When rows were just read, a second gate runs before serializing or emitting
any changed DTO. This closes the separate revocation window between the
pre-read check and the row query. Idle/unchanged polls do not pay for that
redundant post-read gate. Queued DTOs are cleared on every terminal outcome,
so they cannot be drained after denial.

The role resolver retains its existing cache-invalidation contract: role and
membership writers must call `authorization::invalidate_role_cache` (or the
shared epoch mechanism must observe their write). The revocation test performs
that same invalidation explicitly; the pump does not globally flush the role
cache on every poll.

### Terminal behavior and bounds

- Authorization denial, credential revocation/narrowing, workspace movement,
  and parent deletion emit the shared `event: resync` frame with reason
  `workspace-changed`, then close. A reconnect runs the normal HTTP gate afresh.
- Credential/facts/grant lookup failures and row-query failures emit the shared
  `listener-reset` resync and close.
- The existing 300 timed-poll response bound remains. Queued DTO emissions do
  not consume that timed budget, matching the prior stream behavior; they are
  still re-authorized and byte-bounded. The bound is not a revocation grace
  period.
- DTO frames retain `event: devcontainer` and the full existing DTO JSON shape.
  The pump now has an explicit 1 MiB serialized-DTO-frame budget per response;
  exceeding it emits `stream-overflow` resync instead of growing an unbounded
  pending queue or truncating a DTO. The existing `unfold` response retains
  backpressure and keepalive behavior.
- `list_by_parent` retains its signature as a current-lineage wrapper. The
  JSON list and SSE watch use the new `list_by_parent_in_workspace` helper,
  which pins the already-resolved workspace and re-checks the parent's
  latest-build lineage in SQL. This prevents both move-time races and a
  reconnect from reading old-workspace rows under the destination grant.

## Tests written (not executed)

Unit tests in `devcontainers/mod.rs` cover the exact poll boundary and the
byte budget's exact-boundary/overflow behavior.

`tests/devcontainers_pg.rs` adds real-PostgreSQL/SSE cases for:

- mid-stream workspace-read role revocation, terminal resync, and fresh 403 on
  reconnect;
- initial anonymous 401, update-only member 403, unknown-parent 404 hiding,
  and authorized org-read root/child DTO fields;
- no DTO emission after denial and no revoked image/folder/error values on the
  wire;
- workspace movement, parent deletion, and prevention of old-workspace rows
  after a fresh authorized reconnect;
- backend failure closing with `listener-reset`.

`tests/devcontainers_watch_pat_pg.rs` uses `PgAuthStore` to add real-PostgreSQL
cases for:

- mid-stream plain PAT scope narrowing, no post-denial DTO, and fresh 403 on
  reconnect;
- mid-stream `resource:` allow-list revocation, no post-denial DTO, and fresh
  403 on reconnect;
- preservation of initial update-only and foreign-resource PAT ceilings and
  legitimate unscoped-session access.

## Validation still required

No build, compile, test, formatter, linter, or live integration command was
run under the write-only restriction. Before merging, run focused validation:

- `cargo test -p libredev-server --lib devcontainers::tests`;
- `cargo test -p libredev-server --test devcontainers_pg` and
  `cargo test -p libredev-server --test devcontainers_watch_pat_pg` (Postgres
  availability must be real for these `_pg` cases);
- `cargo check -p libredev-server`;
- `cargo clippy -p libredev-server --all-targets`;
- `cargo fmt --check`;
- real SSE/PostgreSQL integration runs of `devcontainers_pg` and
  `devcontainers_watch_pat_pg`, including reconnect and mid-stream mutation
  timing.

## Shared watch-helper handoff

No agent/global watch helper was changed and `agents/detail.rs` was not edited.
The devcontainer-local `list_by_parent` store helper did change as described
above, with its signature preserved; the workspace-pinned helper is
`list_by_parent_in_workspace`. The implementation reuses the existing
public(crate) SSE vocabulary
`realtime::sse::{resync_frame, resync_reason}` and the existing
`devcontainers::store::agent_facts` query. `workspace_resource` is local to
`devcontainers/mod.rs`; it was not moved into authorization core. Any future
shared pump must receive the request-scoped `AuthService` as well as
`AuthContext`/`Authorizer`, and must preserve the pre-read and post-read gates
above. `list_by_parent` retains its public signature; new callers that already
have authorized facts should use `list_by_parent_in_workspace` with the parent
id, organization id, and workspace id so the row query remains pinned to that
authorized lineage.

# Connection-Route PAT Scope / Resource-Allow-List Enforcement (P1 fix lane)

Lane: `crates/libredev-server` connection data plane. Closes the P1 bypass
where a resource-allow-listed personal access token (PAT) could reach
terminal/SSH/TCP/listening-port/app-handoff routes and dial mints that its
`resource:<uuid>` allow-list should have capped, because those entries either
required no connection scope at all or evaluated role RBAC without the
credential's allow-list as a ceiling (the owner fast-paths skipped the
engine entirely).

Nothing is committed; changes are staged in the working tree only.

## Enforcement model

Two independent gates at every connection-plane entry, plus the same ceiling
at the dial mint:

1. **Scope-name gate** — `AuthContext::require_scope("connection:use")`.
   Session tokens carry `libredev:all` (`authn/service.rs:323`) and pass;
   read-only or empty-scope PATs are refused (403).
2. **Ceiling** — `AuthContext::authorization_scope()`
   (`Option<authorization::model::Scope>`, `Some` exactly when the token
   carries `resource:<uuid>` allow-list entries) is threaded into every
   authorization decision. `Scope::permits(WORKSPACE, Connect,
   Some(workspace_id))` is evaluated **before** the deployment-/workspace-
   owner fast-paths, so the allow-list caps the owner floors too. The
   dial mints re-check the same ceiling server-side; the dial JWT wire
   claims (`DialScope`) are unchanged.

Pattern: the bearer's ceiling rides the credential through redemption —
terminal tickets store it (`TicketEntry::token_scope`) and redemption
re-authorizes under it; the path-form app proxy carries it from request to
`authorize_open` → `connect_allowed` → dial mint. The stateless app
sign-in/grant JWTs do not carry a ceiling, so the ceiling-gated credentials
must pass the connect decision at the *handoff mint* (`auth_redirect`);
ceiling-free credentials (cookies, `libredev:all`) keep the established
sharing contract (hop 303, honest 403 at the dial re-check).

## Route / scope matrix

All routes relative to `/api/v1`. "Ceiling" = `authorization_scope()`
enforced at that entry (✔ threaded, – none reachable).

| Route | Method | Actor scope required | RBAC action | Ceiling threaded to | Management-plane counterpart (unchanged) |
|---|---|---|---|---|---|
| `/agents/{id}/terminal/ticket` | POST | `connection:use` | `workspace:connect` (owner floors capped by ceiling) | ✔ ticket entry (`TicketEntry.token_scope`) | agents CRUD `update` |
| `/agents/{id}/terminal` | WS redeem | ticket (inherits mint-time scope) **or** ambient bearer `connection:use` | `workspace:connect` re-checked at redemption under ticket ceiling; ambient ceiling checked separately | ✔ `dial_for_user` → `grant_for_user` → `DialAuthorizer` | — |
| `/agents/{id}/ssh` | WS | `connection:use` | `workspace:connect` at entry and again inside the mint | ✔ `dial_upstream_for_user` → `authorize_and_mint_scoped` | — |
| `/agents/{id}/listen?port=N` | WS | `connection:use` | `workspace:connect` at entry and again inside the mint (exact-port grant) | ✔ `dial_upstream_for_user` | — |
| `/agents/{id}/listening-ports` | GET | `connection:use` | `workspace:connect` ("as strict as dialing") | ✔ entry authorize | — |
| `/agents/{id}/listening-ports/watch` | GET SSE | `connection:use` | `workspace:connect` at entry **and** on every periodic re-check | ✔ entry + re-check pump | — |
| `/apps/host-token` | POST | `connection:use` (was `read`) | `workspace:connect` (uniform dial gate) | ✔ shared `authorize()` funnel attaches ceiling to actor | apps CRUD `read`/`update` |
| `/apps/auth-redirect` | GET | `connection:use` (was `read`) | `workspace:connect` on the resolved target — enforced only for ceiling-carrying credentials (see model note) | ✔ `resolve_handoff_target` + `authorize()` | — |
| path-form app proxy (`/@{owner}/{ws}/…`) | GET | bearer must hold `connection:use` to identify the viewer for the dial | `connect` via `authorize_open`/`connect_allowed` | ✔ request → `pat_scope` → `connect_allowed` → `dial_upstream_for_user` | — |
| cookie/subdomain proxy legs | GET | browser-only (no bearer) | `connect` per request (unchanged) | – (role-only by design; ceiling enforced at handoff mint) | — |
| `DialAuthorizer::authorize_and_mint{,_scoped}` | mint | n/a | `workspace:connect` | ✔ `token_scope` pre-ceiling, before owner fast-paths | — |

Dial-JWT consumers (agents) verify `DialScope` claims unchanged; the ceiling
is enforced at mint time, which is the only place the bearer exists.

## Files changed (this lane)

- `src/terminal.rs` — `TerminalAuthorizer::authorize_connect` /
  `authorize_container_connect` + `PtyDial::dial_for_user` take
  `token_scope: Option<Scope>`; `RbacTerminalAuthorizer::evaluate_connect`
  pre-ceiling; `TicketEntry.token_scope`; ticket issue handlers require
  `connection:use` and capture the ceiling; redemption requires
  `connection:use` on any ambient bearer, re-authorizes under the ticket
  ceiling, checks the ambient bearer's ceiling, and passes the effective
  ceiling to `dial_for_user`; `TerminalService::authorize_connect`
  helper takes the ceiling.
- `src/terminal_auth/authorizer.rs` — `authorize_and_mint`,
  `authorize_and_mint_scoped`, `authorize_inner` take `token_scope`;
  `Scope::permits` pre-ceiling before the owner fast-path; unit test for the
  ceiling on all mint paths.
- `src/terminal_mesh.rs` — `DialGrantSource::grant_for_user` and
  `MeshPtyDial::dial_for_user` thread the ceiling.
- `src/ha/mesh_runtime.rs` — `RuntimeAppDial` forwards the ceiling.
- `src/ssh.rs`, `src/portforward.rs` — `connection:use` entry scope +
  ceiling into entry authorize and `dial_upstream_for_user`;
  `listening_ports_read` likewise.
- `src/ports_stream.rs` — watch entry scope + ceiling on every re-check.
- `src/apps/proxy.rs` — `AppDialBackend::dial_upstream_for_user` and
  `MeshAppDialBackend::dial_scoped_for_user` take the ceiling through to the
  mint.
- `src/apps/serve.rs` — path-form leg: viewer only when the bearer holds
  `connection:use`; `pat_scope` through `authorize_open` →
  `connect_allowed` → dial. Cookie/subdomain legs unchanged (`None`).
- `src/apps/handlers.rs` — `authorize()` funnel resolves the actor and
  attaches `actor.scope` so every engine decision intersects the
  allow-list; `host_token` and `auth_redirect` require `connection:use`;
  `auth_redirect` gains the uniform connect gate (ceiling-carrying
  credentials only) via `resolve_handoff_target`.
- Mechanical `token_scope` plumbing through the `UnavailableAppDialBackend`
  default and all test doubles/fixtures.

No edits to: `authn/store.rs` scope catalog, templates/scheduling/
external-auth files, generated files, OpenAPI, migrations, Rust client.
`connection:use` already exists in the mintable catalog
(`authn/handlers.rs` `SCOPES`), so no catalog-owner follow-up is needed.

## Tests

New integration suite `tests/connection_scope_pat_pg.rs` (real Postgres,
real PATs via `NewToken` + `resource_scope_entry`, real RBAC):

- `terminal_ticket_entries_enforce_the_pat_ceiling` — owner + ungranted
  non-owner vs workspace B: empty-scope PAT 403, read-only PAT 403,
  A-allow-listed `connection:use` PAT 403 **even for B's owner**, B-listed
  PAT mints for the owner, A-listed PAT still mints on A.
- `ssh_tcp_and_listening_ports_enforce_the_pat_ceiling` — same matrix for
  `/ssh`, `/listen?port=8080`, `/listening-ports` (GET), and
  `/listening-ports/watch` (SSE): refusals 403; admitted callers reach the
  next honest step (400 non-upgrade GET / 200 JSON / 200 stream).
- `app_handoff_entries_enforce_the_pat_ceiling` — `host-token` +
  `auth-redirect` against an app on B: 403 for empty/read-only/A-listed
  PATs (A-listed even as B's owner); ungranted non-owner sees the hidden
  404 (host-token resolution) / honest 403 (auth-redirect resolution is
  org-visible); B-listed owner PAT gets 200 / 303.
- `terminal_ticket_redemption_keeps_the_pat_ceiling` — B-listed PAT ticket
  redeems under the same ceiling (fails only at the unwired transport,
  503); a session-minted ticket is **not** redeemable by an A-listed
  ambient bearer (401); a read-only ambient bearer is refused at the entry
  scope check (403); session redemption itself unaffected.

Unit coverage: `terminal_auth::authorizer::tests::
token_scope_ceiling_blocks_mints_outside_the_allow_list` (plain mint,
deployment-owner mint, scoped app mint, read-only allow-list — all denied;
listed workspace mints).

### Results

Final code (including the redemption-entry ambient `connection:use` check):

- `cargo test -p libredev-server --lib` — 780 passed, 0 failed (includes
  the new mint-ceiling unit test and updated terminal/ports test doubles).
- `cargo test -p libredev-server` (full package, all integration binaries)
  — every suite green (terminal, terminal_authz, terminal_containers,
  terminal_mesh, portforward_routes, apps_proxy, apps_dial, apps_tokens,
  apps_crud_pg, apps_subdomain, listening_ports_pg,
  listening_ports_routes_pg, connectionlog_pg, golden_path,
  workspace_authz_pg, security suites, HA, templates, oidc/oauth2, …; 0
  failures; `connection_scope_pat_pg` 4 passed).
- Re-run of the terminal + new pg suites after the final redemption-entry
  edit — all green again.
- `cargo clippy -p libredev-server --all-targets` — no new warnings from
  this lane's changes (remaining warnings are pre-existing, from other
  lanes' files).

## Follow-ups (not in scope, flagged)

- App sign-in/grant JWTs are stateless and carry no ceiling; the cookie /
  subdomain proxy legs therefore authorize role-only per request. The
  ceiling is enforced at the handoff mint instead. Carrying the ceiling
  inside the grant JWT (signed claim) would make the legs independently
  enforce it too.
- ~~Binding the dial-mint nonce to the live coordination session nonce
  (documented in `DialAuthorizer`) remains open.~~ Closed by the session-
  binding lane below.

# Addendum: dial-mint session binding (spec 37)

## Threat model

Every dial grant (terminal PTY, app proxy, SSH, TCP forward) is a 10-second,
single-use JWT. Single use was enforced by the `jti` ledger, but only from
*first acceptance* onward, and the mint bound the grant to nothing:
`MeshDialGrants` and `MeshAppDialBackend` passed `Uuid::new_v4()` as the
`nonce` claim while the agent's verifier only required a *non-empty* nonce.

The exploitable window: a grant intercepted after mint but before first
acceptance (compromised proxy leg, log, or network position on the dial
request) is still fresh, unconsumed, and — because the nonce carried no
session meaning — valid on *any* coordination session that agent holds. An
attacker who can cause or wait for a reconnect, resume, or HA-failover rejoin
can replay the captured grant on the new session before the legitimate user
ever presents it, and the replay consumes a PTY/app session as the honest
subject. `jti` replay-after-acceptance and expiry were unaffected; this lane
closes the cross-session, pre-acceptance replay.

## Design

The wire protocol needed no change. The agent already generates a fresh
32-byte session nonce per coordination attach and sends it as the
`session_nonce` query parameter of the coordinate WebSocket; the server
parses it and stores the identical raw bytes in `ConnectionState`. The
verifier half (`DialVerifier::set_expected_nonce`) already existed and was
simply never called. This lane binds the loop at both ends:

- **Canonical encoding**: `libredev_mesh::ws::encode_session_nonce`
  (lowercase hex) is now the single encoder for the coordinate URL, the
  mint side, and the agent verifier (the agent crate has no `hex` dep, so
  both sides share the helper).
- **Mint side** reads the live session in-process via the new
  `libredev_mesh::Coordinator::node_session_nonce(node_id)` (returns the
  nonce only while the node is `Live` on a non-closed connection; honest
  `None` otherwise). It never travels on the wire beyond where it already
  traveled.
- **Verify side**: the agent's attach loop calls the new
  `DialVerifier::bind_session(&nonce)` right after generating each session
  nonce. The binding is *replaced* per session and never cleared back to an
  accept-anything posture; `scoped_expectations` is strictly fail-closed —
  with no session bound, even a fresh, correctly scoped grant is refused
  (`bad-nonce: dial session unbound`).

Both mints fail closed when no live coordination session exists rather than
signing an unbound nonce: terminal returns an honest 503
(`DialMintError::agent_gone`), app/SSH/TCP return `DialError::unavailable`.
`MeshDialGrants::new` (no coordinator wired) refuses every mint — a
misconfigured deployment cannot silently sign unbound grants.

**Check order** (`verify_dial_jwt`: signature → aud → iss → sub → scope →
nonce → empty → expiry → nbf) means forged signatures, wrong agents, and
foreign workspaces still fail *before* the nonce; a session-bound expected
nonce only precedes the expiry verdict, so the expired-grant test now signs
the bound nonce to keep testing expiry.

**HA**: the coordinate WebSocket route is leader-only (followers answer 503),
and the leader task installs this very coordinator into the dial transports
(`boot.rs::assemble_mesh_leader`), so mint and session always resolve
through the same instance. A failover forces the agent to rejoin with a
*new* session nonce, which kills every grant minted pre-failover by
construction — no cross-replica grant state is needed.

## Compatibility

| server | agent | outcome |
| --- | --- | --- |
| new | new | full binding (this lane) |
| new | old | works: old agents send real (non-empty) session nonces, and the mint binds to exactly the value the agent generated and checks loosely |
| old | new | new agents strictly bind; old servers mint random nonces → honest `bad-nonce` refusal. This is the intended backward-compatible refusal posture: never silently accept random nonces |

## Changes

- `libredev-mesh/src/ws.rs`: `encode_session_nonce` (canonical lowercase
  hex; `coordinate_url` now uses it).
- `libredev-mesh/src/coordinator.rs`: `node_session_nonce` in-process
  lookup (Live + non-closed only).
- `libredev-agent/src/mesh.rs`: `DialVerifier::bind_session`; strictly
  fail-closed `scoped_expectations` (no session bound → refuse).
- `libredev-agent/src/mesh_attach.rs`: `attach_once` binds each generated
  session nonce to the verifier (replace-per-session, never clear).
- `libredev-server/src/terminal_auth/authorizer.rs`: `MeshDialGrants`
  gains `with_coordinator` and resolves the live nonce before every
  terminal mint (no session → 503; unwired → internal refusal); stale
  "documented follow-up" docs replaced with the binding contract.
- `libredev-server/src/apps/proxy.rs`: `MeshAppDialBackend::new` takes the
  coordinator; `dial_scoped_for_user` (app, SSH, and TCP all funnel here)
  resolves the live nonce or fails `unavailable`.
- `libredev-server/src/boot.rs`: `assemble_mesh_leader` passes
  `coordinator.clone()` into both transports — the one instance the
  coordinate WebSockets attach to.

## Results

- `cargo test -p libredev-mesh` — all suites green (16 coordinator tests,
  incl. new `node_session_nonce_tracks_the_live_connection`: unknown →
  None, live → its nonce, rejoin → new nonce, disconnect → None).
- `cargo test -p libredev-agent` — lib 118 green incl. four new
  session-binding tests: grants must carry the live nonce; cross-session
  replay of a captured, never-accepted grant refused (`bad-nonce`) before
  and after rejoin while a fresh bound grant works and its replay still
  hits the `jti` ledger; accepted grants do not survive the session they
  authenticated on; unbound session refuses even fresh grants.
  `--test mesh_attach` 3 green — the loopback suite now mints grants from
  the *coordinator's* view of the agent's live session (exactly the
  server's path), proving the agent's generated nonce is the value the
  coordinator and mint share; forged / wrong-agent / wrong-scope refusals
  unchanged.
- `cargo test -p libredev-server --lib` — 783 green, incl. authorizer
  tests asserting the minted ticket's nonce equals the coordinator's
  session nonce, `mesh_grants_follow_the_agent_session_across_rejoin`
  (rejoin re-keys the mint), and `fail_closed_without_a_live_coordination_session`
  (503 / unwired internal).
- `--test apps_dial` — the presented grant's `nonce` equals
  `encode_session_nonce(coordinator.node_session_nonce(agent))` (full
  verify with the nonce pinned), and an orphan-coordinator backend refuses
  `not connected` instead of minting. `terminal_mesh`, `terminal`,
  `terminal_authz`, `terminal_containers`, `apps_proxy`, `mesh_routes`,
  `realtime_ha`, `realtime_ha_coordination_pg`, `portforward_routes`,
  `connection_scope_pat_pg`, `golden_path`, `workspace_proxy_pg` — all
  green.
- `cargo test -p libredev-server` — every suite (lib 783 plus all
  integration suites, ~58 runs): all green, 0 failures.
- `cargo clippy -p libredev-mesh -p libredev-agent -p libredev-server
  --all-targets` — no new warnings from this lane's files.

## Compile-integration follow-up (post-review)

- **`ws` feature on the server's mesh dependency** (mine): the mint sites
  call `libredev_mesh::ws::encode_session_nonce` unconditionally, but
  `libredev-server/Cargo.toml` declared `libredev-mesh` without the `ws`
  feature; test builds only compiled because feature unification across
  dev-dependencies (`libredev-agent`, which enables `ws`) masked it. Fixed
  with the same pattern the `libredev-agent` and `libredev-relay` crates
  use: `libredev-mesh = { path = "../libredev-mesh", features = ["ws"] }`.
  This is the only manifest change and does not alter the session-binding
  design.
- **Borrow-after-move on `pat_scope` in `authorization/engine.rs`**: not
  reproducible at integration time. `cargo check -p libredev-server
  --profile test` compiles clean and the reported helper test
  `personal_floor_still_intersects_pat_scopes` compiles and passes; the
  earlier full test-profile run predated the report's compilation. No
  edit made — nothing was broken to fix.
- Re-checks after the manifest fix: `cargo check -p libredev-server --lib`
  clean (6 remaining warnings are all in other lanes' files:
  builds/instance_identity/secrets/schedule_policy); test-profile check
  clean; `--lib authorization::` 20 green, `--lib terminal_auth` 13
  green; `cargo test -p libredev-mesh` 11 suites green; `terminal_mesh`
  9 green, `apps_dial` 1 green.

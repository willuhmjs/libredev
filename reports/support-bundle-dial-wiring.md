# Support-bundle production dial/boot wiring

Date: 2026-12-23. Scope: the server/mesh half of the handoff in
`reports/support-bundle-agent-diagnostics.md`. **Validation is still required:
no build, test, or other Rust execution was performed in this lane.**

## What is wired

- Added the fixed `agent-local.v1` dial service to the shared dial-scope
  grammar. It binds the authenticated user, workspace, agent, and service;
  it has no caller-selectable host or port. The wire constant is
  `libredev_mesh_proto::dial::AGENT_LOCAL_API_DIAL_SERVICE`, with the matching
  mesh-side `AGENT_LOCAL_API_SERVICE` constant.
- Added `agents::local_api_dial::MeshAgentLocalApiDial`. It uses the existing
  leader-installed `Dialer` and coordinator, resolves the agent's live
  coordination nonce, and presents a short-lived user grant with
  `Dialer::dial_with_grant`. It does not use `MeshAppDialBackend`, the
  workspace-app/connect dial, or an `ldv_ag_` agent credential.
- Added a dedicated `DialAuthorizer::authorize_and_mint_scoped_read` path.
  Existing terminal/app/SSH/TCP mint methods still require `Action::Connect`;
  the diagnostic path requires `Action::Read` both in the bearer token scope
  and in the canonical workspace RBAC check. The provider repeats the
  authoritative workspace/owner/org and liveness checks immediately before
  minting, so a workspace move or cross-owner/org attempt cannot be substituted
  after the route gate.
- Added the agent-local slot to `ha::mesh_runtime::MeshRuntime` and
  `RuntimeAgentLocalApiDial`. The leader installs the real provider; followers
  and leader-loss windows delegate to `UnwiredAgentLocalApiDial` and answer an
  honest `503`, never an empty `200`.
- Boot installs the runtime wrapper once through
  `AgentDebugProxy::set_shared` when mesh runtime composition exists. The
  shared service/provider slots are separate: assembling the already-mounted
  route with the honest default does not consume the one-time production
  provider slot. The first real provider wins; a second installation is
  reported and cannot silently replace it. Explicit `AgentDebugProxy::new`
  services remain isolated for tests.
- The existing workspace-read funnel, existence-hiding 404/403 behavior, and
  drain check are unchanged. Authorization and strict raw-query/RFC 3339
  validation still complete before the first dial. The route is still the
  single mounted `GET /api/v1/agents/{agent_id}/debug/logs` route; no route or
  OpenAPI surface was added.

## Proxy contract and failure posture

The proxy continues to speak the fixed local HTTP contract
`GET /api/v0/debug/logs[?after=<RFC3339>]`, preserving raw successful bytes,
content-length/chunked/close-delimited framing, the authoritative truncation
header, and proxy-side truncation markers. The filed gate-57 implementation
confirms the following semantics, which the server consumes without re-encoding:

- `after` is exclusive (`ts > cursor`); exact timestamp matches are dropped and
  continuation lines ride the preceding record. The proxy canonicalizes the
  validated timestamp to UTC and forwards opaque bytes in their existing
  chronological order after the agent's newest-first budgeting.
- Empty, duplicate, malformed, and invalidly percent-encoded cursors are
  rejected before dialing. Unknown query keys are ignored, `%XX` is decoded,
  `+` remains literal, and malformed escapes remain literal for the strict
  timestamp parse to reject. This corrects gate 58's former treatment of an
  empty `after=` as an absent cursor.
- The agent reads at most 10 MiB per file and 100 MiB combined, considers at
  most 64 matching files and 1024 directory entries, and emits the seven
  documented `# libredev-debuglogs ` markers: `REFUSED_ENTRY`,
  `FILE_COUNT_OMITTED`, `CEILING_OMITTED`, `CURSOR_OMITTED`, `BUDGET_OMITTED`,
  `FILE_VANISHED`, and `RETENTION_OMITTED`. The proxy does not use marker text
  as proof of completeness: only
  `X-LibreDev-Logs-Truncated` determines the served flag, with missing or
  invalid success headers treated as truncated. Markers and proxy markers pass
  through as informational bytes; persistence redaction does not turn them
  into header proof.
- The agent's 200 response is raw `text/plain; charset=utf-8` with an exact
  content length and close framing. A legitimate future-cursor empty window is
  still a header-bearing 200; local 400/405/503/500 failures never become an
  empty success in the proxy.
- Dial and exchange budgets, the 16 KiB response head bound, and gate 58's
  12 MiB proxy body ceiling remain enforced. Chunk-size and trailer lines also
  have a 1 KiB metadata bound so they cannot grow memory before the body bound
  is reached.

Failure responses no longer reflect upstream error bodies or peer-controlled
mesh rejection messages. The public proxy retains gate 58's honest sanitized
503 normalization for local non-success responses and dial failures; stable
status-specific reasons are used instead, and remaining local detail is passed
through token/JWS redaction and bounding. Thus the support bundle records a
collection issue rather than an empty/clean log. Gate 57's suggestion to pass
local 400/405 through verbatim is a separate surface-owner handoff if callers
need that distinction; it is not silently changed here. Successful log bytes
are intentionally byte-faithful for the authorized workspace-read caller; the
support-bundle writer remains the redaction boundary for persisted logs. Agent
credentials are not placed in the local request or presented by the production
provider.

## Agent-side blocker (not edited)

The active gate-57 agent lane was inspected but **not modified**. Its local
HTTP route does exist and matches the path/raw-body/truncation-header/error
contract in `libredev-agent/src/localapi.rs` and `debuglogs.rs`. The mesh half
does **not** yet exist:

- `libredev-agent/src/mesh_attach.rs` constructs `RoutingDialHandler` with only
  `TerminalDialHandler` and `AppDialHandler`.
- `AppDialHandler` accepts only app/TCP-style services with a loopback port of
  at least 9. `agent-local.v1` has no host or port and is not handled.
- `DialHost` rejects an unhandled service with `UnknownService` before the
  agent dial authorizer or a local-API handler runs.
- There is no mesh-to-Unix-socket bridge from that attachment to `LocalApi`.

Consequently, the server provider is installed and fail-closed, but an actual
agent using the current gate-57 mesh attachment will refuse the new service and
the public route will return an honest `503`. Gate 57 must add the
`agent-local.v1` handler and map it to the agent's local Unix socket; this lane
did not edit those agent runtime files or weaken the grant contract.

The response-ceiling difference is intentional for this handoff: the active
agent reader has a 100 MiB combined-response ceiling (plus markers), while gate
58's proxy body bound remains 12 MiB. When local output exceeds that bound, the
proxy stops reading, appends its explicit proxy truncation marker, and serves
`X-LibreDev-Logs-Truncated: true`; it does not claim byte fidelity for the
omitted suffix. This is honest downstream truncation, not a reason to raise the
ceiling in this lane.

The filed agent implementation also confirms the storage behavior relevant to
support collection: rotation is 8 MiB to `agent.log.1` through `agent.log.5`,
the runtime root is `0700` and files are `0600`, and appender/rotation failure
degrades to the preserved process stream with at most one warning per writer.
Those are agent-side behaviors; no agent runtime file was changed here.

## Files changed

- `crates/libredev-mesh-proto/src/dial.rs`
- `crates/libredev-mesh/src/dial.rs`
- `crates/libredev-mesh/src/lib.rs`
- `crates/libredev-server/src/agents/local_api_dial.rs` (new)
- `crates/libredev-server/src/agents/debug_proxy.rs`
- `crates/libredev-server/src/agents/mod.rs`
- `crates/libredev-server/src/terminal_auth/authorizer.rs`
- `crates/libredev-server/src/terminal_auth/mod.rs`
- `crates/libredev-server/src/ha/mesh_runtime.rs`
- `crates/libredev-server/src/boot.rs`
- `crates/libredev-server/tests/agents_detail_pg.rs`
- `reports/support-bundle-dial-wiring.md` (this report)

No generated files, OpenAPI inventory/surface, authorization engine/core under
`src/authorization`, `libredev-config`, CLI/support-bundle code, client code, or
gate-57 agent runtime files were edited. The only authorization-side change is
the directly related dial-mint adapter in `terminal_auth`, which adds the
read-action entry point without changing the engine.

## Focused tests written (not executed)

- Dial-scope parsing, exact agent-local scope, and host/port repointing refusal.
- Read versus connect grant semantics, read-scoped mint success, connect-only
  and no-grant refusal, wrong-workspace and cross-user isolation.
- Production shared-provider installation after default route mounting and
  first-writer-wins behavior.
- Real workspace-read route gate with a dial counter: invalid, empty, duplicate,
  and malformed-percent cursors, denied same-org/foreign-org callers, and
  unknown agents do not dial; an authorized read reaches the dial exactly once.
  Raw-query tests also pin exclusive-cursor canonicalization, percent decoding,
  literal `+`, and unknown-key handling.
- Honest unwired/older-agent/unavailable 503 behavior, dial and exchange
  timeouts, body/head/chunk-metadata bounds, all body framings, truncation
  header/marker propagation, and byte preservation.
- Agent-token, compact-JWS, upstream-error, and mint-error non-disclosure.

## Validation still required

Run at minimum:

```text
cargo test -p libredev-mesh-proto dial
cargo test -p libredev-mesh dial
cargo test -p libredev-server agents::debug_proxy
cargo test -p libredev-server terminal_auth
cargo test -p libredev-server --test agents_detail_pg
cargo test -p libredev-server --test boot_assembly
```

Then run clippy for the touched crates and an end-to-end agent test after gate
57 lands the `agent-local.v1` mesh handler. Validate the intentional 12 MiB
proxy truncation and the support-bundle issue path separately; do not claim full
rotated-log byte fidelity above that ceiling. If local 400/405 statuses must be
passed through instead of normalized to 503, that remains a surface-owner
change outside this lane.

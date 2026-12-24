# Support-bundle agent diagnostics — authorized manifest read, debug-log proxy, redacted bundle section

Closes the two support-bundle findings: (1) the CLI manifest probe targeted a
route that never existed (`GET /api/v1/agents/{id}/manifest`) — it now
consumes the EXISTING authorized projection read
(`GET /api/v1/agents/{agent_id}`) and keeps the build-resources projection
only as an explicitly labelled fallback for older servers; and (2) a
workspace-read-authorized server proxy (`GET
/api/v1/agents/{agent_id}/debug/logs?after=<RFC3339>`) over the agent's
existing authenticated connection, a raw-byte typed client method, and a
redacted `agent/logs.txt` support-bundle section. Like the profile lane, the
stock deployment ships the honest default: no dial backend is wired, so the
route answers `503 UNAVAILABLE` and the bundle records an honest collection
issue — never an empty log file. Reference behavior: coder
`codersdk/workspacesdk/agentconn.go` `FetchLogs` over the agent tunnel and
the agent's own `agent/api.go` `/debug/logs` mount; independently
implemented here against the declared agent-lane local contract. Date:
2026-12-23. No generated files touched. **Validation still required —
nothing in this lane was compiled or run** (lane rules: tests written, not
executed).

## Chosen behavior

### Finding 1 — the manifest section is the authorized detail read

`GET /api/v1/agents/{agent_id}` (`agents/detail.rs::agent_detail`) serves the
exact shared `libredev_types::agents::Agent` projection embedded in build
resources, behind the existence-hiding 404 and the same workspace-read gate.
The bundle now writes `agent/manifest.json` as
`{"source": "agent-detail-read", "note": …, "agent": <live projection>}` with
no collection issue on success; on failure (older server without the route)
it keeps the labelled `build-resources-projection` fallback and records the
error. The agent-credential plane's `GET /api/v1/agent/manifest` is never a
substitute, and the CLI never dials the workspace Unix socket.

### Finding 2 — the runtime debug-log proxy and capture

- **Server** (`agents/debug_proxy.rs`): route order is token `read` scope →
  database → `devcontainers::store::agent_facts` + `workspace/read` RBAC
  (the exact `detail.rs` gate, reused) → drain → RFC 3339 cursor validation
  (invalid → `400 VALIDATION_FAILED` naming `after`) — all **before any
  dial**, so denied callers get no dial-timing oracle. The dial is a narrow
  seam (`AgentLocalApiDial::dial_local_api(user, token_scope, workspace,
  agent) -> Box<dyn DuplexStream>`); the process-wide default is
  `UnwiredAgentLocalApiDial` (honest `503`, message names this report). Over
  the stream the proxy speaks the agent local contract verbatim
  (`GET /api/v0/debug/logs[?after=…]`, raw `text/plain; charset=utf-8`,
  `X-LibreDev-Logs-Truncated` on every success) with bounded head
  (16 KiB), body (12 MiB — above the agent's 10 MiB active ceiling, so a
  compliant agent is never cut), dial budget (15 s) and exchange budget
  (60 s). Truncation is honest end to end: a proxy-side cut stops reading,
  appends an explicit marker and flips the header to `true`; a `2xx` whose
  completeness header is absent or unparseable is served `truncated: true`;
  agent `400/404/5xx` and dial failures answer the sanitized `503` envelope
  — never a fabricated empty `200`. Served responses are raw bytes, the
  completeness header, `Cache-Control: no-store`. The proxy does not
  redact (the caller is workspace-read-authorized and byte fidelity is the
  contract); persistence into weaker stores redacts.
- **SDK** (`libredev-client/src/support_bundle_agent.rs`):
  `Client::agent_debug_logs(agent_id, after)` returns
  `AgentDebugLogs { bytes, truncated }` — bytes byte-for-byte, `truncated`
  false only on an explicit `false` header, Debug printing the count not
  the content; non-2xx decode the spec 17 envelope unchanged.
- **CLI bundle** (`support_bundle.rs::collect_agent_debug_logs`):
  bounded `get_bytes_with_header` read of the proxy route; every failure
  mode (older agent, unwired backend, offline agent, timeout, over-bound
  body) records a collection issue and writes **no** entry; a success that
  reports (or fails to disclaim) truncation is written with an explicit
  in-band marker plus an issue; bytes pass through
  `libredev_common::redact::scrub_text` before the ZIP is written and stay
  inside the 1 MiB entry / 8 MiB total archive bounds.

## Files owned by this lane

- `crates/libredev-server/src/agents/debug_proxy.rs` (new) — the route, the
  gate, the dial seam, the bounded local-contract client, the honest
  unwired default, and `routes_with()`; unit tests pin cursor validation,
  request/cursor canonicalization, all three body framings and their byte
  bounds, head-bound and truncated-head handling, header trust, served
  shape, sanitizer, per-variant dial honesty, byte-for-byte rotation
  forwarding over a scripted in-memory agent, missing-header → truncated,
  agent error → `503`-not-empty-`200`, unwired-default honesty, and
  first-writer-wins `set_shared`.
- `crates/libredev-server/src/agents/detail.rs`, `agents/mod.rs` — minimal
  registration: `pub mod debug_proxy;`, `require_workspace_read` widened to
  `pub(crate)`, and the debug-log tree merged into
  `agent_detail_routes()` over the shared service (the mounted tree and its
  RBAC tests reach the new route without router churn).
- `crates/libredev-client/src/support_bundle_agent.rs` (new) + one
  registration `pub mod` line in `lib.rs` — the raw-byte SDK; wiremock
  tests pin byte fidelity, the `after` query shape (and its absence),
  header trust rules incl. case-insensitivity, `503`/`400` envelope
  decoding, and content-free `Debug`.
- `crates/libredev-cli/src/support_bundle.rs` — the manifest probe
  replacement, `collect_agent_debug_logs`, and tests: complete bundle now
  asserts `source: "agent-detail-read"`, env-value and log-token
  redaction, and `agent/logs.txt` presence; a second test pins that the
  honest `503` records an issue and leaves no log entry.
- `crates/libredev-cli/src/client.rs` — the one deliberate touch outside
  the bundle module: an additive `ControlPlane::get_bytes_with_header`
  default (degrades honestly: bytes only, header `None`) with a real
  `HttpClient` implementation sharing one bounded `get_raw` path with
  `get_bytes` (identical ceiling, timeout, auth, envelope decode).
  Existing implementors compile unchanged.

## Handoffs left to the surface owner

- **OpenAPI**: one new path — `GET /api/v1/agents/{agent_id}/debug/logs`,
  query `after` (RFC 3339), `200` raw `text/plain; charset=utf-8` with the
  `X-LibreDev-Logs-Truncated` response header, plus the standard
  `400/401/403/404/503` envelopes — needs the generated `openapi.json`
  snapshot and inventory update. No new DTOs were introduced (raw body,
  existing `Agent` projection reused), so no schema handoffs.
- **Mesh dial grammar + boot wiring**: a real end-to-end forward requires
  (a) a dial service the agent maps onto its local API socket — the mesh
  dial grammar (`libredev-mesh-proto/src/dial.rs`) currently only accepts
  `terminal.v1`/`app.v1:…`/`tcp.v1:…`, and (b) a boot call to
  `AgentDebugProxy::set_shared(Arc<MeshAgentLocalApiDial::new(...>))` whose
  `dial_local_api` mints a user-scoped grant bound to this exact
  (user, workspace, agent) tuple. The grant MUST be workspace-`read`-backed
  — deliberately NOT `MeshAppDialBackend::dial_upstream_for_user`, which
  requires workspace `connect`. Until then `UnwiredAgentLocalApiDial` is
  the contract and every layer says so.
- **Agent side** (owned by the agent-lane, `reports/agent-runtime-debug-logs.md`):
  serving `/api/v0/debug/logs` on the local Unix-socket API and accepting
  the new dial service; this lane integrates against that declared contract
  only (path, raw text body, truncation header on every success, honest
  `400` for bad cursors, explicit errors for missing/unreadable logs).

## Validation still required

Not compiled, not run (lane rule). First commands for the validator:
`cargo test -p libredev-server agents::debug_proxy`, the agent-detail
mounted tests (`cargo test -p libredev-server --test agents_detail_pg` —
the merged tree now also proves the new route rides the same gate),
`cargo test -p libredev-client support_bundle_agent`, and
`cargo test -p libredev-cli support_bundle` (plus
`cargo test -p libredev-cli client` for the `get_bytes` refactor's
behavior preservation); then clippy across the four touched crates.

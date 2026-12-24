# External Agent lane — shared-file touches

External (physical-machine / VM) agents: the `libredev_external_agent`
provider resource mints an install token into terraform state; the bridge
emits it as a standalone resource; the completion projector records
`workspace_builds.has_external_agent` and `workspace_agents.auth_kind`
(`token` | `instance_id`). The server answers
`GET /workspaces/{workspaceId}/external-agent/{agentName}/credentials`
(connect-gated, `Cache-Control: no-store`, `{command, agent_token}`) and the
public `GET /init-script/{os}/{arch}[/binary]` install surface fed by
`external_agent_binary_dir`. All refusals are the fixed existence-hiding 404;
instance-ID agents mint no token and are refused by rule.

## Files owned by this lane (new)

- `crates/terraform-provider-libredev/src/external_agent.rs` — resource
  (validate/plan/apply, `auth` = `token` | `instance-id`, init-script env
  passthrough, ForceNew on id/token/auth).
- `crates/libredev-db/migrations/0033_external_agents.sql` —
  `workspace_builds.has_external_agent`, `workspace_agents.auth_kind`,
  `workspace_agents_name_live` index. Forward-only; `Down:` comment.
- `crates/libredev-server/src/workspaces/external_agent.rs` (+ `tests`) —
  credentials handler + install-script/binary routes.
- `crates/libredev-server/tests/external_agent_pg.rs` — 6 real-Postgres
  tests (projection flags, command shape, instance-ID refusal, absence
  hiding, connect+scope RBAC matrix, script/binary surface).

## Shared files touched (coordinate before editing)

- `crates/libredev-config/src/lib.rs` — added
  `Deployment::external_agent_binary_dir: Option<String>` (field + `Default`
  + `external-agent-binary-dir` / `LIBREDEV_EXTERNAL_AGENT_BINARY_DIR`).
- `crates/libredev-provisioner-terraform/src/extract.rs` — `Agent.external`,
  `Extracted.has_external_agents`, external agents extracted in pass 1 and
  skipped in the compute-resource pass.
- `crates/libredev-provisioner-terraform/src/bridge.rs` —
  `proto_resources` emits external agents as standalone resources typed
  `libredev_external_agent` / `coder_external_agent`; `GraphComplete.
  has_external_agents` set. Fixed type-sniff to match top-level
  `coder_external_agent.` addresses (no leading dot).
- `crates/libredev-server/src/builds/project.rs` — `StateAgent.external/
  auth`; agent INSERT carries `auth_kind`; instance-ID agents hash a minted
  token (DB requires a hash unless parented) and never expose it;
  `has_external_agent` written on the terminal build UPDATE.
- `crates/libredev-server/src/builds/store.rs` — `has_external_agent`
  through `BuildRow`, `BUILD_COLUMNS`, `BuildView`.
- `crates/libredev-server/src/workspaces/mod.rs` — `pub mod external_agent;`
  + `.merge(external_agent::routes())`.
- `crates/libredev-server/src/router.rs` — merged
  `external_agent::init_script_routes()` into `api_router_with_auth`.
- `crates/libredev-server/tests/openapi_inventory.rs` — MANIFEST rows for
  `workspaces/external_agent.rs::{routes, init_script_routes}` (both
  `Mount::Api`).
- `crates/xtask/src/surface.rs` + `openapi.json` (via
  `cargo run -p xtask -- openapi --write` only) — three operations
  (credentials, script, binary). `xtask openapi --check` is current.

## Verification-round fixes (this pass)

1. `realtime/stream.rs::build_row` double `has_external_agent` — the
   firewall/realtime lane landed their field at the struct tail
   concurrently; this lane's earlier insertion was removed (their line kept,
   value `false`). No semantic change.
2. `project.rs` test-site `StateAgent` — already Default-compat
   (`..Default::default()` ⇒ `external: false`, `auth: None`); regular-agent
   projection semantics unchanged, instance-ID token rule intact.
3. `workspaces/external_agent.rs` — the reported eight errors did not
   reproduce: the file compiles clean at lib, lib-test, and all-targets.
   Current design notes: the credentials handler folds BOTH the
   `connection:use` scope check and the `connect` RBAC denial into the fixed
   404 (mirrors `workspace_update_allowed`; no early `require_scope` 403);
   latest build by `build_number DESC LIMIT 1` (failed builds included —
   the agent is still on the box); token read from
   `workspace_builds.provisioner_state` at request time, never stored in a
   column; access URL trailing slash trimmed so commands never contain
   `//`.
4. Test-harness fixes in `external_agent_pg.rs` (test-only, no product
   change): PAT bearer must be the full `ldv_pat_...` token; PAT secrets
   must be hashed with the authenticating `AuthService`'s hasher;
   `tokens::mint` takes the token kind (`"pat"`); percent-encoded `..` in
   init-script URLs is normalized by the URL layer → 404 asserted (decoded
   `..` rejection is unit-pinned instead).

## Svelte install UI (this round)

- `site/src/lib/external-agent.ts` (+ `.test.ts`) — pure helpers: platform
  matrix pinned to the provider enums, agent extraction from
  `latest_build.resources` (both resource spellings, children skipped,
  out-of-matrix platforms clamped), install/script/binary command shapes
  byte-matching the server handler, token-in-URL ban, and
  `credentialsFailureHint` (fixed 404 combined hint / token-redacted other
  errors).
- `site/src/lib/api/external-agents.ts` (+ wired into
  `site/src/lib/api/queries/external-agents.ts` via tests) — credentials
  GET client; query options are lazy (`enabled` only after explicit user
  load), `retry: 0` (the 404 is terminal), keyed per workspace+agent.
- `site/src/lib/components/external-agent-install.svelte` (+ `.test.ts`)
  — agent + OS + arch selects (platform defaults from the agent
  declaration, override sticks until agent switch), lazy credential load
  with loading/error states, token masked on screen by default with
  reveal toggle, Copy buttons for install/script/binary commands, fixed
  404 combined explanation (connect denial OR instance-ID agent OR no
  such agent — never claims which), honest empty state.
- `site/src/routes/(app)/@[owner]/[workspace]/+page.svelte` — mounted the
  panel under `latestBuild?.has_external_agent` (4 added lines only).
- `site/src/lib/api/builds.ts` — added `has_external_agent?: boolean` to
  the hand-written `BuildView` (one line; rest of that file is the
  build-lane's concurrent work).
- `site/src/routes/(app)/@[owner]/[workspace]/route.test.ts` — source-scan
  gate: panel gated by the server flag, extraction from latest-build
  resources, no token in any URL helper call, masked-by-default + copy
  real command, 404 hint + retry only for non-404, distinct copy targets.

## Test results (this pass)

- `cargo check -p libredev-server --all-targets` — **0 errors** (the other
  lanes' `templates/parameters.rs` and `parameters_evaluation_pg.rs` breakers
  landed fixes concurrently; nothing in this lane touches them).
- `terraform-provider-libredev`: 83 + 25 pass (10 external-agent tests).
- `libredev-provisioner-terraform`: 8 + 44 pass (3 new extract tests +
  1 standalone-emit bridge test).
- `libredev-server --lib`: `workspaces::external_agent` 5 pass;
  `builds::project` 7 pass.
- `libredev-server --test external_agent_pg`: 6 pass (Docker Postgres).
- `libredev-db --test migrations`: 18 pass (the steward finalized this
  lane's file as `0033_external_agents.sql` in the 38 unique-sequential
  numbering, reserved 0030 untouched; re-verified against the final order).
- `libredev-config` 15 pass; `libredev-types` golden pass
  (`Build.has_external_agent`).
- `xtask openapi --check` — current.
- `openapi_inventory`: 3/4 pass; `every_mounted_route_is_in_snapshot` still
  fails on **26 other lanes' mounted-but-unclassified routes** (insights,
  quiet-hours, tokens, appearance, workspace-schedule, template schedule,
  member-roles, build parameters). Pre-existing debt: none of these ever
  existed in the committed snapshot and none are this lane's files; this
  lane's three operations are cleared from the drift list.
- Site: `npx vitest run` — **94 files / 1072 tests pass** including the
  29 new external-agent UI tests (helpers command-shape/platform/
  redaction/hint, API client path+404+GET-shape, query-option gating and
  no-retry, SSR panel empty/idle/matrix/seed states, route wiring
  source-scan). `svelte-check` reports no diagnostics in the new files.

# Deployment connection policies (gate 86)

Date: 2026-12-24

Two deployment connection-policy findings landed as one full-stack lane.
Everything here is UNCOMMITTED and NO compilation, build, or test command
was run by this write-only lane; see "Verification handoff" at the bottom.

## Findings

- **A — `browser_only`**: a deployment-wide setting AND a per-template
  setting (both default false) that refuse NON-BROWSER workspace
  connections (raw SSH tunnel, TCP port forward, non-session terminal
  tickets, desktop SSH transports) while browser dashboard apps, the
  dashboard terminal, and every cookie-session surface keep working.
  The evaluated posture at every non-browser boundary is
  `deployment.browser_only || template.browser_only` — either half
  refusing is enough; both unset reproduces today's behavior exactly.
- **B — `disable_owner_role_workspace_execution`**: a deployment setting
  (default false) that removes the OWNER ROLE's site-wide workspace
  `connect` privilege. Workspace owners' own-row access, delegated
  role grants, explicit-deny precedence, PAT scope intersection, and
  every other owner-role privilege are untouched. Reference behavior:
  Coder's `disable_owner_role_workspace_execution` (see
  `/home/will/git/coder/coderd/rbac/roles.go`, respected under
  `LICENSE.enterprise` — behavior reference only, no code copied).

## Configuration layer (`crates/libredev-config/src/lib.rs`)

- `ServerConfig` (aka `Deployment`) gains `browser_only: bool` and
  `disable_owner_role_workspace_execution: bool`, documented, with
  `Default` entries set to `false` (a policy switch may never disable
  anything implicitly on upgrade).
- Bindings in the flag/env table: `--browser-only` /
  `LIBREDEV_BROWSER_ONLY`, and `--disable-owner-role-workspace-execution`
  / `LIBREDEV_DISABLE_OWNER_ROLE_WORKSPACE_EXECUTION`.
- Safe projection: `crates/libredev-server/src/meta.rs`
  `deployment_config_view` projects both as non-redacted `boolean`
  options named exactly `browser_only` and
  `disable_owner_role_workspace_execution` (unit test extended).

## Migration (0061)

- `crates/libredev-db/migrations/0061_template_browser_only.sql`:
  `ALTER TABLE templates ADD COLUMN IF NOT EXISTS browser_only boolean
  NOT NULL DEFAULT FALSE` + COMMENT. Prefix claim recorded in the file
  header and in `reports/migration-coordination.md` (60-file contiguous
  audit, claims 0061 on 2026-12-24; ledger re-audit after landing:
  61 files, contiguous `0001`–`0061`; next free prefix **0062**).
- Forward-only runner; the documented manual Down mirror in the header:
  `ALTER TABLE templates DROP COLUMN IF EXISTS browser_only;` and
  `DELETE FROM schema_migrations WHERE version =
  '0061_template_browser_only';` (same convention as 0060).
- Default FALSE = default-current: pre-existing templates keep every
  connection path.
- Isolated test: `crates/libredev-db/tests/template_browser_only_migration.rs`.

## Template plumbing (server)

- `templates/store.rs`: `browser_only` on `TemplateRecord` (response
  body), `NewTemplate`, `TemplatePatch`; `DEFAULT_TEMPLATE_BROWSER_ONLY
  = false`; column added to `TEMPLATE_COLUMNS`, `template_from_row`,
  `create_template_on` ($16), and `update_template_on` ($16 COALESCE);
  in-memory store parity; all test literals.
- `templates/handlers.rs`: `CreateTemplateBody.browser_only`
  (deny-unknown-fields body) → `NewTemplate`; fixture updated.
- `templates/lifecycle.rs`: PATCH accepts `browser_only` (merge
  document: absent keeps the stored value, explicit true/false writes),
  the all-absent error string names it, and the lifecycle snapshot /
  TTL-diff carry it.
- The boundary reads the template row LIVE per connection attempt (via
  the agent→resource→job→workspace→template join in
  `agents/store.rs::AGENT_CONTEXT_SQL` as `template_browser_only`), so
  a saved change applies to EXISTING workspaces at their next attempt
  with no restart.

## Enforcement (finding A)

- New module `crates/libredev-server/src/connection_policy.rs`
  (registered in `lib.rs`; `agents/mod.rs` re-exports
  `load_agent_context`):
  - `deployment_refuses_non_browser(state)` — the config half;
  - `agent_connections_are_browser_only(state, agent)` — deployment ||
    template, pool-direct lookup (policy, not user data: independent of
    the caller's template read permission; unresolved agent → false so
    the route's own 404/403 existence-hiding posture is preserved);
  - `refuse_non_browser(state, auth, agent)` — cookie sessions always
    pass; refusals are 403 `ApiError` "Workspace connection refused."
    with detail "Non-browser connections are disabled for this
    template." / "…for this deployment." and validation key
    `browser_only` (reference wording).
- **Browser classification**: `AuthContext::is_browser_session()`
  (`authn/middleware.rs`) — `CredentialTransport::Cookie` is the browser
  plane (browsers attach the session cookie to same-origin HTTP and
  WebSocket; CLIs/IDEs/scripts present Header/Query credentials; the
  mesh/relay `QUERY_TOKEN_ROUTES` echo tokens are not user connections).
- Gate placement (after each route's own authorization, before any
  upgrade/permit/dial):
  - `ssh.rs` (SSH tunnel WebSocket) — after `authorize_connect`;
  - `portforward.rs` (TCP listen/forward WebSocket) — after
    `authorize_connect`;
  - `terminal.rs::issue_ticket_inner` — before the ticket is minted, so
    a non-browser caller can never obtain a ticket; redemption needs no
    second gate (the ticket itself is the browser-issued artifact);
  - the deployment-owner-wide refusal fires even for unknown agents
    (credential-based); the template refusal only fires once the agent
    context resolves (404 posture preserved).
- Agent mesh posture: `agents/manifest.rs` projects
  `disable_direct_connections = state.config.browser_only ||
  context.template_browser_only` so agents avoid p2p/direct paths the
  server would refuse anyway.

### Rejected gate points (deliberate)

- **No blanket `connection:use` gate**: browser app dials, dashboard
  terminal, and desktop-via-browser all share that scope; gating it
  would break the dashboard, which the finding explicitly preserves.
  The browser plane stays open BY CONSTRUCTION (cookie pass-through at
  the boundary routes) and every non-browser principal still needs the
  normal scope + RBAC.
- **`external_auth/handlers.rs` not gated**: those handlers run in the
  workspace runtime plane with an agent token — the connection is
  already established. External-agent daemon credentials / install
  script routes are the provisioning plane and stay open (a
  browser-only deployment must still be able to onboard agents); the
  user-side connects into external agents ride the gated ssh/listen
  routes.
- **Listening-ports READ + `ports_stream` stay open**: reading the
  agent-reported port registry is connections-adjacent telemetry, not a
  connection (mirrors the reference behavior).

## Owner-role execution removal (finding B)

`Action::Connect` is only ever evaluated against `resources::WORKSPACE`
(audit of every call site), which makes an EXPANSION (rather than a deny
overlay) exact and safe:

- `authorization/resolve.rs`:
  - Process latch `OWNER_ROLE_WORKSPACE_EXECUTION_DISABLED`
    (`set_owner_role_workspace_execution_disabled` invalidates the role
    cache on a genuine flip; getter read by the hot paths).
  - `deployment_owner_grants()` when the flag is set = one
    `Grant::allow(Site, "*", action)` per `Action::ALL` except
    `Connect`. Wildcard-equivalent for every other action, including
    free-form resource types — no resource enumeration needed, nothing
    else the owner role holds changes.
  - `collect_grants` rewrites the SEEDED system `owner` role's stored
    mirror rows (site scope, `is_system`, role name `owner`, org-scope
    None) under the flag via `owner_role_site_grants()` — otherwise the
    `role_grants` wildcard inserted by `users/bootstrap.rs` would
    quietly restore `(workspace, connect)` for every funnel that
    resolves with `deployment_owner = false` (`*`/`*` → per-action
    wildcards minus connect; `*`/`connect` and `workspace`/`connect` →
    dropped; every other row, including any ORGANIZATION custom role
    that happens to be named "owner", passes through untouched).
  - The no-DB `resolve_user` fallback flows through the same function,
    so in-memory assemblies get the identical posture.
- **Flag delivery without editing `boot.rs`** (Gate-85 owned): the
  authn middleware `AuthContext::from_request_parts` syncs the latch
  from `state.config` on every request (cheap relaxed atomic; truth on
  restart and across replicas because every replica reads its own
  config through the same middleware). This replaces the boot wiring
  that the handoff anticipated.
- Owner-role SHORTCUTS (the paths that reached `Action::Connect` on a
  foreign workspace without a grant):
  - `terminal.rs::evaluate_connect` — the `Role::Owner` disjunct of the
    connect shortcut is gated by the latch; the `workspace.owner_id ==
    user.id` floor is kept.
  - `terminal_auth/authorizer.rs::authorize_inner` — under the latch,
    the `deployment_owner` bypass is dropped for
    `DialAction::Connect` (interactive dial mints); the workspace-owner
    bypass (`user_id == facts.owner_id`) and the diagnostic
    `DialAction::Read` mint path are untouched. Callers keep passing
    `deployment_owner = user.role == Role::Owner` unchanged.
- What the change does NOT do (by design): it adds no denies, so
  explicit-deny precedence and the OrgMember ACL vote are byte-identical;
  PAT `resource:<uuid>` intersection remains a ceiling only — listing a
  workspace in a `connection:use` token cannot resurrect the removed
  role reach; `apps/handlers.rs authorize()` and `apps/serve.rs
  connect_allowed` resolve with the real `deployment_owner`, so they are
  covered purely by the grant expansion with no route edits.

## Client SDK & site

- `crates/libredev-types/src/deployment.rs`: `DeploymentConfig` gains
  tolerant readers `browser_only()` / `disable_owner_role_workspace_execution()`
  (absence = older server = false). `types/templates.rs`:
  `Template`/`CreateTemplateRequest`/`UpdateTemplateRequest` carry
  tolerant `Option<bool> browser_only` (absent ≠ restriction; sparse
  PATCH key semantics; wire tests).
- `site/src/lib/api/meta.ts`: `deploymentBrowserOnly` /
  `deploymentOwnerWorkspaceExecDisabled` readers + tests.
- `site/src/lib/api/templates.ts`: `browser_only` on `TemplateRecord`,
  `CreateTemplateInput`, `UpdateTemplateInput` with rollout-tolerance
  docs. `site/src/lib/template-settings.ts` + settings page: the
  Browser-only connections checkbox (seeds absent → false, sends the
  key only when it changed, explicit `false` restores); tests added.
- `site/src/routes/(app)/@[owner]/[workspace]/+page.svelte`: the
  desktop `config-ssh` hint switches to a refusal notice when the
  deployment is browser-only (a failed/unauthorized config read reads
  as "not browser only", never as a restriction).

## Tests written (NOT compiled or executed, per lane rules)

- `crates/libredev-config/tests/deployment_policy_enforcement.rs` —
  defaults, TOML/env/flag loading, orthogonality of the two switches.
- `crates/libredev-db/tests/template_browser_only_migration.rs` —
  isolated 0061 apply, idempotent re-apply, default NOT NULL false.
- `crates/libredev-server/src/authorization/resolve.rs` (`mod tests`) —
  latch-guarded: unset = single wildcard; set = wildcard-equivalent
  minus (workspace, connect) incl. free-form types; evaluation falls
  through the Site level while the User own-workspace floor still
  allows; explicit-deny precedence; `owner_role_site_grants` row
  rewrites; latch round-trip.
- `crates/libredev-server/src/meta.rs` — projection pins both options
  on defaults (false, unredacted).
- `crates/libredev-server/tests/browser_only_connections_pg.rs` —
  template-only refusal (bearer 403 w/ reference wording on ssh,
  listen, ticket; cookie admitted on the same routes), live flip of the
  column without restart, deployment-wide refusal covering the plain
  template (deployment wording), cookie plane always open,
  listening-ports read always open.
- `crates/libredev-server/tests/owner_role_workspace_exec_pg.rs` —
  every fixture runs with the flag ON (latch is process-global; the
  default posture is every other suite in the repo): owner role loses
  foreign connects on ticket/ssh/listen incl. an allow-listed PAT;
  keeps own workspace, users/audit/workspace-read; workspace owners,
  delegated org admins, and their PATs untouched; explicit site deny
  outranks org allow; ungranted member still denied.
- `crates/libredev-types/src/templates.rs` — `browser_only` tolerant
  wire contract (absent/None, present round-trip, sparse patch, null
  = unchanged) + create/full request pinning.
- `crates/libredev-client/tests/mounted_endpoint_contracts.rs` —
  `deployment_config()` contract for the two option names, absence →
  false.
- Site: `template-settings.test.ts` and `api/meta.test.ts` additions,
  plus source-level contract tests in
  `site/src/routes/(app)/templates/[name]/settings/route.test.ts` for
  the checkbox binding and its help text.

## Handoffs

- **Gate 85 / boot wiring**: none needed — the latch is synced from
  `state.config` in `authn/middleware.rs` (config truth per replica;
  restart correctness comes from config reload). `boot.rs` untouched.
- **OpenAPI surface/inventory** (owned elsewhere): regenerate to pick
  up `browser_only` on `Template`/create/update (the utoipa annotations
  on the DTOs are in place, `value_type = bool, required` tolerant
  pattern) and the two projected `deployment/config` options. The site
  `types.gen.ts` was not edited; the hand-written `api/templates.ts` /
  `api/meta.ts` carry the fields.
- **CLI** (Gate 85 owned): `libredev` clients are non-browser by
  definition and need no client change; the manifest's
  `disable_direct_connections` already steers agents. A future CLI hint
  could read the two projected config options via the SDK readers.
- **Next migration prefix: 0062** (fresh re-audit required at claim).

## Verification handoff

The lane ran NO cargo/vitest/build commands. Required before merge:
`cargo fmt`, `cargo clippy`, `cargo test -p libredev-config -p
libredev-types -p libredev-db -p libredev-client -p libredev-server`
(incl. the two new `_pg` suites with Postgres available), the site
vitest suite for `template-settings.test.ts` and `api/meta.test.ts`,
svelte-check for the two touched `.svelte` routes, and an OpenAPI
surface regeneration to confirm the annotated fields land.

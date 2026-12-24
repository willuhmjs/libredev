# Dev container child-agent CLI/Svelte workflows — shared agent resolver, SSH/TCP child targets, and child-first panels

Dev container child agents (`parent_id` set) were invisible to the CLI and
the web ports/devcontainer panels even though the server never restricted
those surfaces to root agents: the SSH WebSocket authorizes whatever agent
id it is given (`crates/libredev-server/src/ssh.rs`, `connection:use` scope
plus the PAT resource allow-list) and port-share validation accepts any live
latest-build agent (`apps/store::agent_in_workspace`). The CLI's
`ssh`/`port-forward`/`ports list` and the site's ports panel filtered
children out before selection, so a child could not be reached by name or id
at all. This lane deletes that client-side filter, adds one shared resolver
that keeps every latest-build agent, and gives the Svelte panels honest
child affordances. `parent_id` now drives exactly two things: the root-only
default (a single root is chosen with no explicit request, children never
hijack it, multiple roots stay an ambiguity error) and annotations
(`name (under parent)`) that teach callers children are selectable.
Reference behavior followed `/home/will/git/coder` (`cli/ssh.go`
`getWorkspaceAgent` retains all agents; `AgentDevcontainerCard.tsx` gives
each child its own connect affordances). Date: 2026-12-23. No generated
files, OpenAPI surface/inventory, authorization core, `boot.rs`,
libredev-config, or migrations touched; `configssh.rs` (gate 70), scheduler
files (gate 69), and `devcontainers/mod.rs` (gate 72) untouched. No build,
test, lint, or format command was executed (write-only lane); validation is
listed at the bottom.

## Files owned by this lane

- `crates/libredev-cli/src/agentresolve.rs` (new) — the shared resolver:
  - `AgentCandidate { id, name, parent_id }` + `is_root()`/`is_child()`.
    `parent_id` `None` for roots; empty-string parents normalize to `None`
    exactly like the filter this replaced. `name` falls back to the id.
  - `collect_agents(rows)` flattens `resources[].agents[]` RETAINING
    children; rows without a non-empty id are skipped (nothing can be
    dialed without an id; the old callers could not select them either).
  - `select_agent(agents, requested, workspace, specify_hint)` — explicit
    references match id-or-name with the id winning outright (deliberate
    improvement: the old SSH path matched names only); zero matches error
    `unknown agent {x:?} for workspace {ws}; available agents: ...` (the
    suggestion list annotates children, so it doubles as the explanation
    that children are selectable); duplicate names stay `... is ambiguous
    ...; select it by id (...)`. With no request: exactly one root wins
    even when children exist; zero roots error `has no root agents in its
    latest build; child agents (...) need an explicit selection
    ({specify_hint})`; multiple roots error `has multiple root agents
    (...); {specify_hint} (child agents ... are selectable explicitly)`.
    An empty list errors `workspace {ws} has no agents in its latest
    build`. `specify_hint` keeps each command's own syntax in its own
    errors (SSH host forms vs `--agent`).
  - `describe_agents`/`describe_agent` render the parent NAME resolved from
    the full latest-build set (never from the displayed subset), falling
    back to the raw parent id for orphans: `db (under main)`.
  - `latest_build_agents(cp, ctx, workspace)` fans out workspace → latest
    build → resources (accepting array/`resources`/`items` shapes) and
    retains every agent; a workspace without a latest build errors
    `workspace {ws} has no latest build` instead of falling back to an
    older build.
  - Unit tests cover: child selection by name and id, id-beats-name, root
    default preserved with children present, multiple roots ambiguous with
    the children hint, only-children never default, unknown/ambiguous
    errors, no-agents honesty, idless-row skipping, parent-name annotation
    and orphan fallback.
- `crates/libredev-cli/src/lib.rs` — one line: `mod agentresolve;` (private
  module; the public module list is otherwise untouched).
- `crates/libredev-cli/src/ssh.rs` — the local `select_agent` and the root
  filter are gone; resolution goes through `agentresolve::collect_agents` +
  `select_agent` (hint: `specify agent.workspace.owner or
  owner/workspace.agent`). `ResolvedTarget` gains `child: bool` and
  `host()` now emits the bare `libredev-{workspace}` host only when
  `root_count == 1 && !child` — a selected child always rides the
  agent-qualified `libredev-{agent}.{workspace}.{owner}` because the bare
  host would re-resolve to the root inside the `ProxyCommand`. Tests: the
  existing fake (two roots + child) now asserts the unknown-agent error
  names `child (under main)`; a new single-root-plus-child fake pins the
  unchanged default (`alice/dev` → root, bare host), child-by-name and
  child-by-id (`alice/dev.agent-child`) with qualified hosts; a 403 fake
  pins that server denials surface verbatim from resolution; the moved
  selection unit test became `ssh_ambiguity_error_keeps_the_ssh_disambiguation_hint`
  (the SSH error still carries ITS syntax, not a flag SSH lacks).
- `crates/libredev-cli/src/portforward.rs` — `resolve_agent` delegates to
  `latest_build_agents` + `select_agent` (hint: `pass --agent with an agent
  name or id (dev container children included)`); `WorkspaceAgent` keeps
  its `{id, name}` shape. `ports list` switched to `latest_build_agents`,
  so child agents report their own listening ports next to the roots
  (docs updated: children are ordinary reporting agents). New tests over
  fakes: root default with a child present, child by name and by id,
  unknown-agent error keeps `--agent` hint and the annotated list, no
  latest build / build without agents are honest, 403 propagation through
  both resolution and the listening-ports read (nothing written on
  denial), and `ports list` JSON contains both `main`/8080 and
  `db`/5432 rows.

## Site (Svelte)

- `site/src/lib/components/ports-panel.svelte` — `rootAgents` keeps every
  default (`draftAgentName = draftAgent || rootAgents[0]?.name` is
  unchanged), a new `childAgents` derivation renders each child's
  `AgentListeningPorts` card under a "Dev container agents" heading with
  `note="dev container · under {parent}"`, and the share-agent select lists
  children in an `<optgroup label="Dev container agents">` (label
  `name (under parent)`) next to `<optgroup label="Agents">`. The select is
  disabled only when there are no agents at all; with children but no root
  the placeholder reads `Choose an agent (no root default)`. The
  panel-level empty state moved to the full `agents.length === 0` (string
  `No agents on the latest build.` preserved — every string pinned by
  `ports-panel.test.ts` is untouched); a roots-none-but-children-exist
  line explains the children below still report. The create-form limit note
  now states the CLI reaches children with `--agent` /
  `owner/workspace.agent`.
- `site/src/lib/components/agent-ports.svelte` — optional `note?: string`
  prop rendered as a provenance line under the agent heading
  (`data-agent-note="dev-container"`); the report itself and every state
  (loading/forbidden/error/no-data/stale/empty) are identical for roots and
  children.
- `site/src/lib/components/agent-devcontainers.svelte` — new required
  `workspaceId: string` prop; each child row gains, mirroring the
  reference `AgentDevcontainerCard`: a Copy-SSH button
  (`libredev ssh {owner}/{workspace}.{container.name}`), a Copy-port-forward
  button (`libredev port-forward {owner}/{workspace} --agent {name}
  --tcp LOCAL:{first forward_ports[] or REMOTE}`) — both via
  `writeClipboard` with honest copied/clipboard-unavailable `role="status"`
  feedback — and an inline share row (port input 9-65535 with a
  `forward_ports` datalist, delegable level select, Share button) through
  `upsertPortShareMutationOptions(workspaceId, queryClient)`, rendering the
  server's 403/cap refusal verbatim in a `role="alert"` "Port share
  refused" block. Copy buttons are enabled whenever the child agent row
  exists (the CLI autostarts on demand); Terminal keeps the strict
  running+ready gate. A child whose `agent_id` is not in the latest-build
  agents shows `No agent in latest build` and its child controls are
  disabled with an honest title. Loading (`Loading dev containers for
  agent …`, `role="status"`) and per-parent settled-empty
  (`No dev containers under agent …`) states retained.
- Frontend wiring (reported extra files): `devcontainers-panel.svelte` and
  the workspace route `site/src/routes/(app)/@[owner]/[workspace]/+page.svelte`
  thread `workspaceId={ws.id}` into the panel. No server route, store, DTO,
  or `types.gen.ts` change was needed — the workspace view already ships
  every latest-build agent (children included) to these components.
- Tests (source-contract style, matching the existing files):
  `ports-panel.test.ts` gained child-select/optgroup/note/disabled assertions
  plus a default-and-empty-state test (all eight pre-existing tests'
  pinned strings verified still present); `agent-ports.test.ts` gained the
  note-prop contract; new `agent-devcontainers.test.ts` pins the exact CLI
  command strings, the terminal-ready vs child-present gates, the missing
  child-agent honesty, the share-row mutation path with the server refusal
  rendered, and the loading/empty states.

## Joint contract note for gate 70 (`configssh.rs`)

`AgentCandidate` is the payload-agnostic agent shape: `{ id: String, name:
String, parent_id: Option<String> }`, parent `None` for roots (empty strings
normalize to `None`). `collect_agents(&[serde_json::Value])` consumes
build-resource rows (`resources[].agents[]`, the same JSON both existing
commands read); `select_agent(&[AgentCandidate], Option<&str>, &str, &str)`
returns `anyhow::Result<&AgentCandidate>` with the command-specific
`specify_hint` preserved verbatim in its two "specify it" errors. Once
configssh parses its ApiHosts payload it may reuse `collect_agents` +
`select_agent` (or just `AgentCandidate`) with no re-filtering — the module
is crate-private (`mod agentresolve;`), so intra-crate use needs no export.
Nothing in `configssh.rs` was edited.

## Server authority is unchanged

The resolver only chooses which id to hand the authorized routes; every
deny still comes from the server and surfaces verbatim (tested through
`ClientError::Api { status: 403, .. }` fakes): the SSH WebSocket handshake
(authorization + scope + resource allow-list), the listen-tunnel dial, and
the port-share POST (workspace update permission + template cap +
foreign-agent check). The site share row posts the same snake_case
`PortShareInput` the Ports panel uses — no client-side cap logic, no level
invention.

## Out of scope, noted not edited

`crates/libredev-cli/src/diagnostics.rs` and `support_bundle.rs` repeat the
old root filter for their diagnostic tables. They are different lanes'
files; if those lanes want child visibility they can switch to
`agentresolve::collect_agents` independently. `vscode_display_app_url`'s
root-count usage in `lib.rs` was left as is (display heuristic, not a
connect path).

## Validation pending (not executed in this lane)

- `cargo test -p libredev-cli` / `cargo check` / `clippy` / `fmt --check`
  (resolver unit tests, ssh resolver tests, portforward resolver+list
  tests).
- `pnpm -C site check`, `pnpm -C site test` (ports-panel/agent-ports/
  agent-devcontainers contract tests), `lint`, `format --check`.
- E2E type checks only — no spec references these panels today.

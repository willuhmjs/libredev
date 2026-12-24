# config-ssh workspace payload shape

## Implemented

- `crates/libredev-cli/src/configssh.rs` now reads agents from the mounted
  `Page.items[].latest_build.resources[].agents[]` shape. It does not read a
  synthetic workspace-level `agents` array.
- Root agents and devcontainer child agents are included in the real roster
  count and in sorted, validated `agent.workspace.owner` host stanzas. The bare
  workspace stanza is retained for compatibility and for the existing SSH
  ambiguity behavior.
- Workspace, owner, and agent components are checked before interpolation;
  unsafe names are not emitted. The existing final block validation remains in
  place.
- When the latest build has no start agents, the CLI uses the existing
  `ControlPlane`/`remote` build-list and build-resources routes. It selects the
  most recent successful start at or before the workspace snapshot, requires
  the same template version when that version is known, and fetches resources
  only for the selected build. History cursor traversal is capped at four pages;
  there is no unbounded query loop and no server route or authorization change.
  The existing `resolve_build_id` and `workspace_recovery` helpers were inspected;
  the latter's cursor loop was not reused because it is unbounded. No client API
  change or client handoff is required.
- Empty workspace pages still fail `--no-wildcard` honestly. A workspace with no
  usable agents retains its bare host. Malformed list responses and fallback
  request failures are returned as errors rather than silently inventing hosts.
- Wildcard mode still performs no workspace host lookup.

## Focused tests and fixture

- `crates/libredev-cli/tests/fixtures/configssh_workspace_shape.json` is a
  real-shaped `WorkspaceView` page fixture with nested root and devcontainer
  child agents and no top-level `agents` member.
- Unit tests in `configssh.rs` cover nested root/child emission and count,
  latest-build-without-agents fallback to the most recent successful start,
  stopped workspaces with no successful start, empty pages, wildcard behavior,
  unsafe hostname rejection, the existing SSH multiple-root ambiguity error,
  malformed responses, and the bounded history-page limit.

## Gate-71 resolver contract / handoff

This change did not edit gate-71 files. The current gate-71 `agentresolve.rs`
retains all agents (including children), and `ssh.rs` uses that shared resolver
with a root-only default: one root keeps the bare workspace target, multiple
roots remain ambiguous, and an explicit child is selected by name or id.
`ResolvedTarget::host` likewise qualifies children and multi-root selections.
The configssh emission in this change matches that contract, so no additional
resolver edit is required when gate 71 is present.

If gate 71 is not included in an integration, the precise handoff is to retain
`resources[].agents[]` children in the shared resolver, select explicit child
names/ids, and keep bare-target ambiguity based on root agents only. The server
must continue to authorize every agent/connect operation; this change does not
weaken authorization or alter routes.

## Validation still required (not run in this write-only pass)

- `cargo test -p libredev-cli --lib configssh`
- `cargo check -p libredev-cli --all-targets`
- `cargo clippy -p libredev-cli --all-targets -- -D warnings`
- `cargo fmt --all -- --check`
- A real mounted-payload contract smoke against `GET /api/v1/workspaces`,
  including a root plus devcontainer child and a stopped workspace fallback.

No build, test, formatter, live-system, commit, push, or deployment command was
run.

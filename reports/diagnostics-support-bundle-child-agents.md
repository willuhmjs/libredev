# Diagnostics and support-bundle devcontainer child agents

Date: 2026-12-23. This lane completed the remaining gate-71 handoff for
`diagnostics.rs` and `support_bundle.rs`. It did not build, compile, or run any
tests, and it did not edit server routes/stores, authorization code, generated
files, OpenAPI inventory, boot code, config, migrations, or gate-72
`devcontainers/mod.rs`.

## Shared resolver contract

`crates/libredev-cli/src/agentresolve.rs` remains the single agent-selection
contract. `AgentCandidate` is still exactly `{ id, name, parent_id }`, so the
gate-70 `configssh.rs` emission contract is unchanged and `configssh.rs` was not
edited. `collect_agents` still consumes `resources[].agents[]` and retains valid
root and child rows. Explicit selection still uses `select_agent`: an exact id
match wins over name collisions, duplicate names are ambiguous, unknown names
list the available agents, and children are annotated with their parent (or
raw parent id for an orphan).

Two deliberate contract details are documented and tested:

- Rows without a usable, non-blank string id are skipped. A malformed non-string,
  non-null `parent_id` is also skipped rather than being guessed to be a root;
  otherwise a malformed child could hijack a root-only default. Missing or
  malformed names still fall back to the usable id.
- `first_root_agent` is an additive helper for surfaces whose legacy
  no-request behavior is “choose the first root.” It does not change
  `select_agent`'s diagnostics/SSH behavior of requiring one root and rejecting
  multiple roots.

## Diagnostics

`crates/libredev-cli/src/diagnostics.rs` now resolves through
`agentresolve::latest_build_agents` plus `agentresolve::select_agent`; the old
non-empty-`parent_id` filter and independent name/id lookup are gone. Thus
`netcheck`, `ping`, and `speedtest` can explicitly select a devcontainer child
by name or id. With no request, one root remains the default and multiple roots
remain an ambiguity error; children never become implicit defaults.

Authentication/authorization failures (HTTP 401/403) from resource reads are
returned as command errors instead of being rendered as best-effort diagnostic
reports. Transport/WebSocket denial responses are also propagated before
rendering. Non-denial probe failures retain their existing report/error
behavior. Denial errors are scrubbed before being returned so server-provided
credentials cannot be re-exposed on stderr. No client-side selection grants
access: the selected id is only sent to the existing authorized listen route,
and PAT/resource enforcement remains server-side.

## Support bundles

`crates/libredev-cli/src/support_bundle.rs` now uses `collect_agents` and
`select_agent` for every explicit request, then finds the original resource
projection by the selected id for archive inclusion. The no-request branch
uses `first_root_agent`, preserving the historical first-root choice even with
children present or multiple roots; it does not introduce a new multi-root
ambiguity error. Unknown, ambiguous, malformed, idless, and orphan cases produce
honest selection errors/collection issues rather than silently choosing a
fallback.

The existing archive pipeline is retained for the selected child: environment
values are recursively sanitized, JSON entries pass through the common
redactor, runtime logs are scrubbed, and the existing response, entry, archive,
manifest, and log-page bounds remain in force. A child detail failure other
than an authorization denial still writes the explicitly labelled
build-resources fallback and records the issue; unavailable debug logs still
produce an issue and no empty `agent/logs.txt`.

Authorization denials are deliberately fatal to full-bundle output. Denials
are detected in the legacy basic probe document and in deployment, workspace,
resource, template, agent-detail, and log reads. The first denial is retained
by `BundleBuilder`, checked before finalization, and returned without writing a
ZIP or summary. This is an intentional change from recording a forbidden
section as a successful best-effort bundle; other collection failures remain
best-effort.

## Focused tests written (not executed)

Unit/contract coverage was added in the owned source modules:

- diagnostics explicit child name and id selection, including an id/name
  collision; child-first single-root default; diagnostics multi-root
  ambiguity; unknown, duplicate-name, orphan, idless, and malformed rows;
- support-bundle explicit child name/id selection and id-first behavior;
  first-root default with children and multiple roots; unknown, ambiguous,
  orphan, idless, and malformed rows;
- diagnostics 403 propagation with empty diagnostic output;
- support-bundle 403 propagation with no summary and no ZIP;
- child environment/credential redaction in resource, selected-agent, live
  manifest, fallback manifest, and runtime-log entries;
- archive byte bounds, labelled child manifest fallback, and honest child
  manifest/debug-log collection issues;
- basic-bundle denial detection without treating arbitrary selection text as
  an HTTP denial.

## Gate-70/71 handoff

- Gate 70: no `configssh.rs` change and no `AgentCandidate` field change. The
  shared collector remains payload-agnostic; the only collector tightening is
  skipping blank-id and malformed-`parent_id` rows, and `first_root_agent` is
  additive.
- Gate 71: the old root filters in diagnostics and support bundles are removed
  in favor of the shared contract. `vscode_display_app_url` root-count logic in
  `lib.rs` remains intentionally unchanged because it is a display heuristic,
  not a connect path. `lib.rs` already registers `agentresolve`; no duplicate
  registration was added.
- Gate 72/server: no devcontainer route, store, authorization, or generated
  surface changes were made.

## Files changed

- `crates/libredev-cli/src/agentresolve.rs`
- `crates/libredev-cli/src/diagnostics.rs`
- `crates/libredev-cli/src/support_bundle.rs`
- `reports/diagnostics-support-bundle-child-agents.md`

## Validation still required

Nothing below was executed in this write-only lane:

- `cargo test -p libredev-cli`
- `cargo check -p libredev-cli`
- `cargo clippy -p libredev-cli --all-targets`
- `cargo fmt --all -- --check`
- Focused diagnostics/support contract smokes:
  `cargo test -p libredev-cli diagnostics::tests`,
  `cargo test -p libredev-cli support_bundle::tests`, and
  `cargo test -p libredev-cli --test diagnostics`.

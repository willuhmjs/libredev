# CLI organization-safe target resolution

Lane report for two related CLI fixes, implemented together:

- **A — organization-safe template name resolution.** Every template-name
  command (`push`, `plan`, `pull`, `modify`, `delete`, presets, versions) now
  resolves names only inside the configured/default organization.
- **B — bounded workspace reference resolution.** Workspace references
  (`owner/name`, bare `name`, or id) resolve through one filtered, bounded
  query instead of unbounded page scanning, and `support bundle` reuses the
  same resolver.

Design rule for both: the CLI never guesses. A name that does not resolve to
exactly one row *in the correct scope* is an error, never a silent fallback
to another organization, another owner, or a paginated full scan.

## Behavior

### Template resolution (`find_template_row` / `find_template_id` / `resolve_template_id`)

1. Explicit UUIDs stay direct ids — no list request at all.
2. A name resolves against `GET /api/v1/templates?organization=<configured-or-default org id>`
   (the org id comes from `resolve_organization_id`, which short-circuits at
   zero requests when `LIBREDEV_ORGANIZATION` already holds a UUID).
3. The rows are then re-verified client-side: exactly one case-insensitive
   name match whose `organization_id` equals the resolved organization (rows
   missing `organization_id` — legacy projections — are kept). Zero matches →
   `no template <name> found in organization <org>`; two matches → `matches
   multiple records in organization <org>; use a template id instead`; a body
   without an `items` array is reported as a malformed list, not a miss.
4. Pagination is never followed for this unpaginated endpoint; the
   `templates push` create path reconciles a concurrent-create `409` with the
   same scoped lookup.
5. A same-named template in *another* organization can never be targeted: it
   is invisible to the scoped request and the client-side filter refuses it
   even if the endpoint ignores its filter.

`template pull`'s version selection (`select_version`) and `templates
plan/versions/preset` all route through this one resolver — there is no
second name-lookup path left in the CLI.

### Workspace resolution (`resolve_workspace_id`, plus bounded variant)

1. The reference is parsed locally: `owner/name` (both parts non-empty) or a
   bare `name`, which defaults the owner to `me` (the caller). Malformed
   references fail before any request, so RBAC/existence stay unprobed.
2. A UUID-shaped reference performs one `GET /workspaces/{id}`. On `404` it
   retries as a name **only** if the reference satisfies the server's name
   rules (`^[a-z][a-z0-9-]{0,63}$`, which admits dashed lowercase UUIDs);
   digit-leading or uppercase UUID-shaped ids return the 404 verbatim (RBAC
   existence hiding preserved). Every non-404 failure (403, network, …)
   surfaces unchanged with no list fallback.
3. Name lookups are one bounded request:
   `GET /workspaces?owner=<owner>&name=<name>&limit=2`, never a cursor scan.
   Returned rows are re-verified client-side (case-insensitive name match;
   for an explicit owner, the row's owner identity must match — a row without
   owner metadata is refused for explicit owners). Zero → `no workspace …
   found for owner …`; two → `multiple workspaces match …; use a workspace id
   instead`; contract-violating bodies report as unavailable, not missing.

### Support bundle

`support bundle`'s private workspace lookup — a 40-page × 25-row first-match
scan that reported "not found" for legal targets past 1,000 rows — is
deleted. It calls the shared resolver's bounded variant, which additionally
keeps the bundle's response-size ceiling and per-request timeout
(`get_bytes` + tokio timeout). Byte- and request-boundedness of the bundle is
unchanged (now stricter: a named target costs one filtered request instead of
up to 40 unfiltered ones).

## Files changed

### Implementation

| File | Change |
| --- | --- |
| `crates/libredev-cli/src/resolution.rs` | **New.** Shared template + workspace resolvers (`find_template_row`, `find_template_id`, `resolve_template_id`, `split_workspace_reference`, `is_workspace_name`, `resolve_workspace_id`, `resolve_workspace_id_bounded`) with a `WorkspaceResolutionError` enum whose `Failed(ClientError)` variant is `#[error(transparent)]` so `anyhow` downcasts still reach `ClientError`. Includes 13 unit tests against a path-recording fake control plane. |
| `crates/libredev-cli/src/lib.rs` | `mod resolution;` + thin re-exports so historic call sites keep working; `resolve_api_id` delegates `"templates"` to the scoped resolver; old unscoped `find_template_id`, local `resolve_template_id`, and page-scanning `resolve_workspace_id` deleted; `list_rows`/`resolve_organization_id`/`is_uuid` now `pub(crate)`; push create/409 reconciliation uses the scoped lookup; `ws schedule` validates durations locally before any resolver traffic. |
| `crates/libredev-cli/src/template.rs` | `select_version` (pull) and `plan` use the scoped lookup with organization-named miss errors; old multi-org heuristics deleted. |
| `crates/libredev-cli/src/support_bundle.rs` | Page-scan resolver removed; `collect_workspace` uses `resolve_workspace_id_bounded`; fake control plane answers the bounded filtered query; new test proves the scan is gone. |
| `crates/libredev-cli/src/ssh.rs`, `src/portforward.rs` | Internal test fakes answer the resolver's bounded `?owner=…&name=…&limit=2` query shape. |
| `crates/libredev-client/src/workspace_resolution.rs` | **New (optional SDK deliverable).** Client-side `resolve_workspace` / `resolve_workspace_id` / `split_workspace_reference` / `is_workspace_name` mirroring the CLI contract, built only on the existing public primitives (`Client::workspaces` with `ListWorkspacesQuery{limit:2, owner, name}`, `Client::workspace(id)`). |
| `crates/libredev-client/src/lib.rs` | Registers `pub mod workspace_resolution;`. |

### Tests

| File | Change |
| --- | --- |
| `crates/libredev-cli/tests/resolution.rs` | **New.** Resolver-focused wiremock suite: case-variant name resolves, duplicate names are ambiguous and untargetable, malformed scoped listing is an error not a miss, malformed references never touch the wire, owner-scoped listings are verified before use (ambiguity + wrong-row rejection). |
| `crates/libredev-cli/tests/cli.rs` | Template create test asserts the scoped `organization=` query and mounts an unscoped decoy with `expect(0)`; pagination-cycle test replaced by a single-request/no-cursor-following contract test; new tests: foreign-org template never targeted (error names the searched org), foreign rows in a scoped listing rejected, bare names default to `owner=me` with client-side owner verification, UUID-shaped names fall back to a name lookup after an id 404, non-404 id failures surface verbatim with no retry. Restart/update/watch GET-detail counts bumped for the resolver's existence read. |
| `crates/libredev-cli/tests/administration.rs`, `job_control.rs`, `sharing_state.rs`, `workspace_contract.rs`, `workspace_lifecycle.rs` | Added the resolver's id-verification reads (`expect` bumps, `mount_id_read` helpers, no-wait test now allows exactly the resolver read + the enqueue POST). |
| `crates/libredev-client/tests/workspace_resolution_contracts.rs` | **New.** SDK wire contracts: exactly one bounded `limit=2` filtered query with owner/name (self `me` default), identity verification (including case-insensitive), two-row ambiguity with the cursor never followed, UUID id-read, 404-on-illegal-name-shape final, UUID-shaped-name 404 fallback, non-404 verbatim, split/name-validation unit checks. |

Untouched by design: server code, `libredev-client/src/endpoints.rs`, the
OpenAPI surface, generated files, Svelte/site files, authorization core.

## Behavior changes users can observe

- A template name that exists only in another organization now fails with
  `no template "x" found in organization <org>` instead of silently
  operating on the foreign template (or an ambiguous one).
- Ambiguous names (possible only if the server's per-org uniqueness is
  bypassed) are hard errors pointing at template ids.
- `ws` commands take `owner/name` and bare names (bare = caller-owned), so a
  shared same-named workspace owned by someone else is never selected; a bare
  name that is not the caller's now reports "no workspace … found for owner
  me".
- Every workspace **id** reference now costs one extra existence-check read
  per command (visible in `--verbose` logs and mocked request counts).
- `ws schedule` rejects `--hours`/`--extend` conflicts locally, before any
  request.
- `support bundle` resolves named targets that sit past the old 1,000-row
  scan bound.

## Validation still required

This lane was write-only (no compiler was run). Before merge:

1. `cargo fmt --check` on `libredev-cli` + `libredev-client`.
2. `cargo clippy --all-targets` — expect the usual `too_many_lines`-style
   lints to need review on `resolution.rs` and the schedule arm.
3. `cargo test -p libredev-cli` — the bumped `expect(…)` counts and the new
   suites encode this lane's request contracts; a failure there means a
   resolver request-order change, not a flake.
4. `cargo test -p libredev-client` — new `workspace_resolution_contracts.rs`
   plus existing suites.
5. Manual smoke against a dev server: `templates delete <name>` with a
   same-named template in two orgs; `ws stop <bare-name>` on a workspace
   shared with a second user; `support bundle -w <owner/name>`.

## Optional SDK handoff notes

`libredev_client::workspace_resolution` is additive, public, and uses no new
server route. The Go SDK's `ResolveWorkspace` contract (self-defaulting
owner, bounded filtered query, UUID id-read, name-validation-gated 404
fallback, verbatim non-404) is reproduced 1:1; `OWNER_SELF` is exported so
callers can name the self filter explicitly. Consumers that need the full
row get `types::Workspace` from `resolve_workspace`; `resolve_workspace_id`
returns `types::Id`. Errors are module-owned
(`WorkspaceResolutionError`), with the transport variant `#[from]
crate::Error` so existing `Error`-matching code keeps working through
`source()`. No changes were made to `endpoints.rs` (frozen surface) or any
existing SDK behavior.

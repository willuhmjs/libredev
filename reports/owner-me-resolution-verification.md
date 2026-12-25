# Owner=`me` workspace resolution verification — gate 127

**Status: WRITE ONLY. Tests are written but have not been run.** No compiler,
formatter, build, generator, migration, network command, or live system was
used. No generated file, Cargo manifest, or `Cargo.lock` was edited.

## Confirmed gap

The gate-75 resolvers verified owner metadata for an explicit `owner/name`, but
skipped that verification when the requested owner was `me`:

- `crates/libredev-cli/src/resolution.rs` accepted every case-insensitive name
  match returned by `GET /workspaces?owner=me&name=...&limit=2`.
- `crates/libredev-client/src/workspace_resolution.rs` did the same in the
  public Rust SDK resolver.

Consequently, a filter-ignoring endpoint or proxy could return another user's
same-named row and both clients would select it. The existing mismatch tests
covered explicit `alice/dev`, not a foreign row returned for `owner=me`.

## Implementation

### CLI — `crates/libredev-cli/src/resolution.rs`

- The workspace list request is unchanged: one `owner`/`name` filtered page
  with `limit=2`; cursors are never followed.
- After decoding the list, the resolver looks for a case-insensitive name match
  with a nonempty owner username (a "verifiable name candidate"). Empty pages,
  wrong-name pages, and pages whose matching rows lack that username still finish
  with one request and do **not** fetch identity.
- For a self-scoped verifiable candidate, normal resolution calls the existing
  typed `client::whoami()` API (`GET /api/v1/users/me`). The support-bundle bounded
  variant cannot use that plain-JSON helper without losing its transport budget,
  so it decodes the existing `client::Whoami` response type through the same
  bounded `read_json` path as the workspace list, with the same per-request
  `max_bytes` and timeout.
- Identity is fetched at most once per resolver invocation and reused for all
  candidates on the bounded page. There is no cross-invocation cache: neither
  `Context` nor the session store contains a trusted current-user identity, and
  adding one would risk reusing identity across credentials or deployments.
- Self-scoped rows must have a nonempty `owner_name` or nested `owner.username`
  matching the current username case-insensitively. If both the row and current
  user provide an id, the ids must also match. This rejects foreign and
  internally inconsistent rows. Legacy `owner_name`-only projections remain
  supported. A nested display `owner.name` alone is deliberately insufficient
  for self verification.
- Explicit-owner matching is unchanged, including its legacy metadata rules,
  and never fetches `/users/me`. Successful direct UUID reads and all local
  reference-validation/error paths are also unchanged.

### Public Rust SDK — `crates/libredev-client/src/workspace_resolution.rs`

- The bounded `ListWorkspacesQuery { limit: 2, owner, name }` and UUID fast path
  are unchanged.
- A self-scoped verifiable name candidate calls the existing typed `Client::me()`
  once per resolution and caches that answer locally for the whole page. No
  identity request occurs for explicit owners, empty/mismatched or username-less
  pages, malformed list decoding, or successful direct UUID reads.
- Typed workspace rows carry both owner id and username, so self verification
  requires `workspace.owner.id == me.id` and a case-insensitive username match.
  Foreign rows are removed before the zero/one/many match decision; a foreign
  row beside one valid current-user row therefore does not create a false
  ambiguity.
- Transport and typed decode failures remain `WorkspaceResolutionError::Api`.
  An empty current username uses the existing `Error::Decode` path as a
  malformed identity rather than an ordinary missing workspace; the public
  `WorkspaceResolutionError` enum shape is unchanged.

No identity API module needed modification: the CLI already had
`client::whoami`/`client::Whoami`, and the SDK already had `Client::me()`.

**Concurrent worktree note:** another lane added `has_external_agent` to
`ListWorkspacesQuery` in `endpoints.rs` during this review. The corresponding
`has_external_agent: None` resolver initializer was preserved, and the focused
wire tests now prove that key remains absent from the request. This gate did not
edit `endpoints.rs` or revert that unrelated work.

## Identity-request and bounding contract

| Resolution case | Workspace reads | Current-user reads | Result |
| --- | ---: | ---: | --- |
| Explicit `owner/name` | one bounded list | 0 | Existing explicit-owner verification only |
| Bare name, empty list or no verifiable name candidate | one bounded list | 0 | `NotFound` without an unnecessary identity request |
| Bare name with a verifiable name candidate | one bounded list | at most 1 | Verify every candidate against the cached identity |
| Successful UUID/id read | one detail read | 0 | Existing direct-id fast path |
| UUID read with final 404/non-404 | one detail read | 0 | Existing error behavior |
| Legal UUID-shaped name after id 404, with verifiable candidate | one detail + one bounded list | at most 1 | Existing fallback plus self verification |
| Malformed workspace list | one bounded list | 0 | Malformed-response error, not a miss |

The extra self-identity request is unavoidable under the stated threat model:
a returned row's owner fields describe that row's owner but cannot prove that
the owner is the authenticated caller, and neither client context stores a
trusted current username/id. Compliant servers already expose the existing
typed `/users/me` API. A self-scoped name resolution with a verifiable candidate
therefore costs at most two reads instead of one; identity request failures
surface rather than weakening verification or falling back to the unverified row.

For support bundles, the identity read has the same **per-request** byte and
timeout ceiling as the list read. A bundle resolving several separate bare-name
targets can perform one identity read per target invocation; there is no
unbounded row-driven or pagination-driven identity loop.

Configured organization behavior is unchanged. In particular, organization
membership or a matching `organization_id` is not treated as proof of ownership:
a foreign row in the configured/same organization is still rejected. Template
organization resolution was not modified.

## Focused tests written (NOT RUN)

### CLI

- `crates/libredev-cli/src/resolution.rs` unit tests now cover:
  - correct current-user rows, including case-insensitive nested identity and
    legacy `owner_name` through the bounded variant;
  - foreign `owner=me` rows in the configured organization;
  - a mixed foreign/current-user bounded page selecting only the valid row;
  - no identity request when no verifiable name candidate exists;
  - explicit-owner behavior with exactly one request;
  - two verified current-user rows remaining ambiguous without cursor scans;
  - malformed list, malformed `/users/me`, display-name-only owner metadata
    (rejected without an identity request), and inconsistent owner id/username
    responses;
  - direct UUID behavior, legal UUID-shaped-name fallback, non-404 propagation,
    and bounded list-plus-identity request paths.
- `crates/libredev-cli/tests/cli.rs` now mounts typed current-user answers for
  successful bare-name and UUID-shaped-name flows, adds a same-organization
  foreign-row command test with the mutation mounted at `expect(0)`, and checks
  exact request counts and zero identity requests for explicit/id-denial paths.
- `crates/libredev-cli/tests/resolution.rs` now covers identity-aware ambiguity
  and proves a wrong-name page does not fetch identity.

### SDK

`crates/libredev-client/tests/workspace_resolution_contracts.rs` now covers:

- one bounded self list plus one typed identity read, with case-insensitive
  correct-current-user acceptance;
- foreign rows in the same organization and mixed foreign/own pages;
- no identity read for wrong-name or owner-username-less pages;
- explicit-owner behavior with `/users/me` mounted at `expect(0)`;
- two own rows remaining ambiguous with `limit=2`, no `after`, and an ignored
  `next_cursor`;
- direct UUID and non-404/illegal-name 404 paths with zero identity reads;
- UUID-shaped-name fallback with exactly detail + list + identity reads;
- malformed current identity, malformed typed workspace rows, and inconsistent
  owner id/username responses.

## Out-of-scope fixture handoff

Static inspection found pre-existing bare-name test doubles outside this gate's
ownership that will also need the new identity answer (and, where absent, valid
owner metadata) before the **full** CLI suite can pass. They were deliberately
not edited:

- `crates/libredev-cli/src/support_bundle.rs` bounded fake control plane;
- `crates/libredev-cli/src/external_workspaces.rs` agent-instruction fakes;
- `crates/libredev-cli/src/ssh.rs` bare-name resolver fakes;
- `crates/libredev-cli/tests/gate94_cli_registration.rs` agent-instruction
  lookup helper (its rows also need owner metadata);
- `crates/libredev-cli/tests/honesty.rs` bare-name workspace-state mock.

`crates/libredev-cli/src/portforward.rs` was audited: its shown resolver calls
use explicit `alice/dev`, so they do not need self-identity answers. Other
owners should audit any additional generic bare-name workspace mocks when running
the full suite. These are fixture/request-count updates only; production files
outside the two resolvers were not changed.

## Remaining validation

1. Run `cargo fmt --check` and `cargo clippy --all-targets` for `libredev-cli`
   and `libredev-client` (neither was run here).
2. Update the out-of-scope fixtures listed above, then run the focused tests:
   - `cargo test -p libredev-cli resolution`
   - `cargo test -p libredev-cli --test cli bare_workspace_names`
   - `cargo test -p libredev-cli --test cli uuid_shaped_workspace_names`
   - `cargo test -p libredev-client --test workspace_resolution_contracts`
3. Run `cargo test -p libredev-cli` and `cargo test -p libredev-client` to catch
   request-count changes in other callers.
4. Smoke-test a compliant development server with a bare owned name, a shared
   foreign same-named row, an explicit `owner/name`, a direct UUID, and a
   support-bundle bare-name target. Verify the single additional `/users/me`
   request appears only for self-scoped verifiable name candidates and that
   bounded support-bundle behavior remains within its configured per-request
   limits.

## Gate-166 addendum — 2026-12-25

**WRITE ONLY; the new tests described here and in
`reports/owner-me-contract-hardening.md` have not been run.** This addendum
narrows the earlier unqualified phrase "explicit owners": it means **explicit
non-`me` owners only**. A bare name, explicit `me/dev`, and explicit `ME/dev`
are all self-scoped. Any case-insensitive `owner=me` retains fail-closed
identity verification; explicit `me`/`ME` must never bypass `/users/me`.
Empty, wrong-name, and username-less pages still need zero identity reads, as
do explicit non-`me` owners and successful direct UUID reads.

The earlier flat/nested verification description is also superseded. The CLI
now checks every supplied flat/nested username and id instead of allowing
`owner_name`/`owner_id` to mask `owner.username`/`owner.id`. All supplied
usernames must match the current username, at least one username is required,
and all supplied ids must match a nonempty current-user id. Conflicting or
wrongly typed supplied fields are rejected; empty/null optional fields remain
"not supplied". Consistent flat-only, nested-only, and dual projections remain
valid. See `reports/owner-me-contract-hardening.md` for the authoritative
contract, focused tests, and validation handoffs. The same "explicit owner"
wording in `reports/owner-me-fixture-updates.md` is likewise limited to
explicit non-`me` owners; its history is unchanged.

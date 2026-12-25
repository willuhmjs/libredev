# Owner-resolution contract hardening — gate 166

**Date: 2026-12-25. Status: WRITE ONLY. Tests are written but have not been run.**
This is the focused follow-up to the joint gate-127/137/154 owner-resolution
review. It supersedes the ambiguous explicit-owner and flat/nested wording in
`reports/owner-me-resolution-verification.md` and
`reports/owner-me-fixture-updates.md` without erasing those reports; the former
also has a dated addendum.

No compiler, rustc, Cargo command, test, pnpm command, build, formatter,
generator, migration, network command, live system, commit, push, deploy, or
OpenAPI-SDK generation was used. No generated file, Cargo manifest, or lockfile
was edited.

## Security disposition and authoritative owner contract

The review proposal to skip identity for an explicitly written owner was
**not** adopted. Skipping identity for explicit `me` would reopen the
foreign-row vulnerability that gate 127 closed. The safe contract is:

| Reference/result page | Workspace reads | Current-user reads | Contract |
| --- | ---: | ---: | --- |
| Bare `dev` | one `owner=me&name=dev&limit=2` list | 0 or 1 | Self-scoped; verify every candidate against cached current identity. |
| Explicit `me/dev` | one `owner=me&name=dev&limit=2` list | 0 or 1 | Exactly the same fail-closed self contract as a bare name. |
| Explicit `ME/dev` | one `owner=ME&name=dev&limit=2` list | 0 or 1 | `me` detection is case-insensitive; the query retains the supplied spelling, but this is still self-scoped. |
| Explicit non-`me` owner, such as `alice/dev` | one bounded filtered list | 0 | Existing named-owner row verification is unchanged. |
| Successful direct UUID read | one detail read | 0 | Existing direct-id fast path is unchanged. |
| Wrong-name page, empty page, or matching page with no nonempty string owner username | one bounded list | 0 | No verifiable name candidate; return `NotFound` without fetching identity. |
| Self-scoped page with at least one matching row supplying a nonempty string username | one bounded list | at most 1 | Fetch once per resolution and reuse for the whole page; never fetch per row or follow a cursor. |
| Legal UUID-shaped name after detail 404 | one detail plus one bounded list | 0 or 1 | Existing fallback plus the same self-scoped identity rule. |

Thus "explicit owners need zero identity" is narrowed to **explicit non-`me`
owners**. For every case-insensitive `owner=me`, including explicit `me` and
`ME`, a correct own row is accepted and a foreign row is rejected. Identity
transport/decode failures still surface rather than weakening verification.
A malformed duplicate field does not suppress a needed identity read when
another projection supplies a usable username; the row is rejected after the
cached identity arrives.

## CLI metadata-consistency contract

Production changes are confined to self-scoped verification in
`crates/libredev-cli/src/resolution.rs`:

- Both flat `owner_name` and nested `owner.username` are inspected. Every
  supplied nonempty string username must equal the current username
  case-insensitively, and at least one username is required. This also rejects
  flat/nested username conflicts; neither projection has precedence.
- Both flat `owner_id` and nested `owner.id` are inspected. Every supplied
  nonempty string id must equal the current id case-insensitively. If any row
  id is supplied, `/users/me` must supply a nonempty id too; otherwise the id
  cannot be checked and the row is rejected. This also rejects flat/nested id
  conflicts and consistent-but-foreign ids.
- Empty or null optional fields retain their historic meaning of "not
  supplied". A present field of the wrong type is invalid rather than missing,
  and a non-object/non-null nested `owner` is invalid. A valid duplicate cannot
  mask either malformed shape.
- An id alone or display `owner.name` alone is not ownership proof.
  Display-name-only and other username-less rows are rejected without an
  identity request. Display names are not cross-checked as usernames.
- Consistent legacy flat-only rows, current nested-only rows, and consistent
  dual-projection rows remain valid. Invalid/foreign rows are removed before
  the zero/one/many decision: a mixed invalid/own page can select the unique
  valid own row, while two valid own rows remain ambiguous.
- Explicit non-`me` owner resolution retains its historic matching rules; the
  new every-field/current-identity rule above is for self-scoped `owner=me`
  verification.

The CLI source comments now state the explicit-non-`me` exception and the
all-supplied-fields rule. The bounded support-bundle transport still applies
the same per-request byte/timeout ceiling to list and identity reads.

## Public Rust SDK contract

`crates/libredev-client/src/workspace_resolution.rs` needed **comment-only**
production edits: its existing case-insensitive `self_owner` check already
treats explicit `me`/`ME` as self-scoped. No SDK resolution logic was changed.

The typed SDK path decodes `types::Workspace` with one nested owner id and
username, so it does not have the CLI's flat-versus-nested precedence bug. Self
verification continues to require both nested id equality and case-insensitive
nested username equality. New regression coverage puts each kind of
inconsistent typed row beside a valid own row, proving that a matching username
cannot mask a foreign id and a matching id cannot mask a foreign username.

## Focused tests written (NOT RUN)

### CLI inline tests — `crates/libredev-cli/src/resolution.rs`

- **New `explicit_me_owners_remain_self_scoped_and_verify_identity`:** for both
  `me/dev` and `ME/dev`, proves the exact bounded list path, exactly one cached
  identity read for a verifiable candidate, acceptance of a consistent own dual
  projection, and rejection of a foreign row. Each resolution performs two
  requests, never a row-driven identity loop or pagination.
- **New `self_verification_rejects_conflicting_or_malformed_dual_owner_fields`:**
  proves flat alice/current-id cannot mask nested mallory, a matching flat id
  cannot mask a foreign nested id, and a wrongly typed flat id cannot be
  ignored in favor of a valid nested id. A mixed conflicting/valid page selects
  only the consistent own row with one list plus one identity read.
- **New `self_verification_preserves_flat_only_and_nested_only_projections`:**
  proves consistent legacy flat and nested rows still resolve.
- **Extended `owner_me_skips_identity_when_no_name_candidate_exists`:** now
  covers wrong-name, empty, and id/display-name-only username-less pages with
  exactly one list request and zero identity requests.
- **Extended `malformed_self_identity_and_owner_metadata_are_not_accepted`:**
  proves an id-bearing row is rejected when current identity lacks an id needed
  for cross-checking. Existing malformed-list, malformed-identity,
  display-name-only, and foreign-id coverage remains.
- Existing explicit `alice/dev`, direct-UUID, wrong-name, ambiguity, and bounded
  transport tests remain; explicit-owner assertion text now says non-`me`.

### Public SDK wire tests — `crates/libredev-client/tests/workspace_resolution_contracts.rs`

- **New `explicit_me_owners_remain_self_scoped_and_verify_identity`:** for both
  `me/dev` and `ME/dev`, mounts the exact bounded owner/name/limit query and one
  identity answer; proves own-row acceptance, foreign-row `NotFound`, two total
  requests, and wiremock expectation verification.
- **Extended `self_lookup_skips_identity_without_a_verifiable_candidate`:** adds
  an empty page to the existing wrong-name and empty-username cases, with
  `/users/me` mounted at `expect(0)` and exactly one received request.
- **New `typed_nested_identity_rejects_each_conflict_beside_a_valid_own_row`:**
  covers foreign-id/own-username and own-id/foreign-username rows beside a valid
  own row; only the fully consistent row resolves.
- Existing named-non-`me`, direct-UUID, UUID-fallback, malformed-response, and
  mixed foreign/own tests remain unchanged.

## Fixture and validation handoffs

- No out-of-scope fixture file was edited. Focused fixtures were added only in
  the owned inline CLI tests and SDK wire-contract test. Explicit-`me` behavior
  was preserved, so this follow-up itself adds no new identity-answer
  requirement to existing fixtures.
- Gate 154's five fixture owners should rerun their focused support-bundle,
  external-workspace, SSH, gate94, and honesty tests. Those fixtures were
  previously updated with matching flat/nested metadata and current-user ids;
  they must remain internally consistent under the new every-field check.
- **Gate 167 handoff:** audit and run the owned
  `crates/libredev-cli/src/configssh.rs`,
  `crates/libredev-cli/tests/operations.rs`, and
  `crates/libredev-cli/tests/gate137_cli_buildinfo_identity.rs` files. In
  particular, check any self-scoped row carrying both projections for matching
  usernames/ids, and check that every id-bearing row has a current-user fixture
  with a nonempty matching id. Static inspection found no owner fixtures in the
  two test files; the inspected `configssh.rs` dual row has matching
  alice/user-1 metadata and current id, while its other nested rows are
  username-only. Those files were deliberately not edited and still need
  gate-167 validation.
- **Gate 136 handoff:** `cli/lib.rs` and its shared `workspace_owner_name`
  helper were deliberately not edited. Explicit non-`me` behavior remains the
  historic path; gate 136 should include it in full-suite validation.
- The generic fixture audit listed in gate 127 remains relevant. Any other
  self-scoped fake with conflicting or wrongly typed duplicate metadata, or
  with a row id but an id-less `/users/me` answer, intentionally needs
  correction before the full CLI suite can pass.
- Later validation (not performed here) should run:
  - `cargo test -p libredev-cli resolution`
  - `cargo test -p libredev-client --test workspace_resolution_contracts`
  - the gate-154 and gate-167 focused suites above;
  - `cargo test -p libredev-cli` and `cargo test -p libredev-client` after
    fixture handoffs;
  - `cargo fmt --check` and the gate-127 clippy targets.
- A later compliant-development-server smoke test should cover bare, explicit
  `me/dev`, explicit `ME/dev`, explicit non-`me`, direct UUID, wrong-name,
  empty, and username-less flows. Confirm one bounded list, at most one identity
  read only for self-scoped verifiable candidates, and zero identity reads for
  explicit non-`me`/direct-id/no-candidate paths. Hostile conflicting-metadata
  cases belong in the focused fake/wire tests rather than a compliant server.

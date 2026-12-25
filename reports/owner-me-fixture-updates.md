# Owner=`me` fixture updates — gate 154

**Status: WRITE ONLY. Tests are written but have not been run.** This lane changed only the five assigned test-fixture files and this report. No production resolver, client endpoint, registration dispatch, generated file, Cargo manifest, or lockfile was edited. No compiler, test, formatter, build, generator, migration, network command, live system, commit, push, or deploy was used.

## Exact fixture changes

### `crates/libredev-cli/src/support_bundle.rs`

- The bounded fake's `owner=me&name=dev&limit=2` row now carries `owner_name: alice` plus nested `owner.id`/`owner.username`.
- Added `GET /api/v1/users/me` with the same user id and `alice` username. The existing `MAX_RESPONSE_BYTES` and `REQUEST_TIMEOUT` constants and all archive/redaction logic are unchanged.
- Added a test-only `BoundedRecordingControlPlane` wrapper that records bounded paths, byte ceilings, and timeouts while delegating to the established fake.
- Updated the named-bundle comment to include the single identity read. Existing bundle collection, debug-log, redaction, and byte-bound tests were not rewritten.

### `crates/libredev-cli/src/external_workspaces.rs`

- Added shared fixture builders for a typed current-user answer and an owned workspace row. The row retains legacy `owner_name` and adds matching nested owner id/username metadata.
- `agent_instructions_answers()` now mounts exactly one `/api/v1/users/me` answer between the bounded self list and canonical workspace detail answer.
- Audited the additional bare-name agent-selection fixtures (child refusal, root/child collision, and multiple-root selector refusal). All three now use the same owned row and identity answer, so they still reach their original agent-selection assertions instead of stopping at resolution.
- The explicit-owner and no-candidate tests deliberately mount no identity answer. Existing credential, external-list, direct-UUID 404, token/identity rendering, and secret-note behavior remains intact.

### `crates/libredev-cli/src/ssh.rs`

- Both resolver fakes now return the same owned row shape (`owner_name` plus nested owner id/username), the matching `/users/me` answer, and owner id metadata on the canonical workspace detail.
- The principal fake records request paths. Its construction changed from a unit value to `FakeControlPlane::default()`; agent selection, host rendering, denial behavior, and SSH transport tests are unchanged.

### `crates/libredev-cli/tests/gate94_cli_registration.rs`

- External rows and the canonical workspace view now carry nested owner id/username metadata.
- `mount_agent_instructions_lookups` now mounts one typed-shape `/users/me` answer with the same id/username and retains `expect(1)` on the bounded list and detail reads.
- Existing registration/parser/dispatch assertions and external-list request ceilings are unchanged. The collision case now also calls `server.verify()` so its mounted request expectations are checked.

### `crates/libredev-cli/tests/honesty.rs`

- The bare-name workspace-state list mock now pins `owner=me`, `name=dev`, and `limit=2`, and returns nested owner id/username metadata.
- Added the matching `/users/me` answer with `expect(1)`. The existing detail and build-state mocks and state-envelope assertions remain unchanged.

## Focused tests written or adjusted (NOT RUN)

- **Support bundle:**
  - `bounded_bare_name_uses_one_identity_read_with_the_same_byte_and_timeout_bounds` proves exactly one bounded list plus one identity read, with `MAX_RESPONSE_BYTES` and `REQUEST_TIMEOUT` on both.
  - `bounded_direct_uuid_uses_one_detail_read_and_no_identity_read` proves the direct-UUID path is exactly one detail read with zero identity requests.
  - The existing `a_named_bundle_target_resolves_through_the_shared_bounded_lookup` now has the identity answer required by the completed resolver.
- **External workspaces:**
  - `agent_instructions_token_answer_preserves_the_token_shape` now decodes the fixture as `client::Whoami`, checks owner/current-user id and username equality, and expects exactly list + identity + detail control-plane calls.
  - `explicit_owner_keeps_the_existing_request_count_and_skips_identity` proves explicit `alice/metal-dev` remains list + detail with no identity answer mounted.
  - `wrong_name_and_empty_self_pages_skip_identity` proves each no-candidate page is exactly one list request, returns the expected not-found error, and never needs an identity answer.
  - The existing direct-UUID existence-hiding test remains exactly one detail request with no identity mock.
- **SSH:**
  - `bare_name_fetches_one_consistent_identity_while_explicit_owner_fetches_none` checks matching fixture id/username values, explicit-owner list + detail + resources with zero identity reads, and bare-name list + one identity + detail + resources.
- **Gate 94:**
  - The registered token-instruction test now asserts the exact four-request sequence: bounded list, `/users/me`, workspace detail, credentials.
- **Honesty:**
  - `workspace_state_pull_reads_the_latest_build_state` now asserts the exact four-request sequence: bounded list, `/users/me`, workspace detail, build state.

Foreign-row fixtures were not rewritten as current-user rows. No foreign-row fixture in these five files required adjustment.

## Concurrent-worktree preservation

Unrelated existing/concurrent hunks were left untouched: the external-workspace `has_external_agent` list work, the support-bundle HTTP debug-log denial wrapper/tests, and the unrelated `BuildInfo` update assertion in `honesty.rs`. They are not gate-154 fixture changes.

## Remaining handoff and later validation

- The directed audit of the five owned files found no additional bare-name mock needing an identity answer, and no additional out-of-scope fixture was edited or confirmed. Generic mocks outside this ownership still need their owners' full-suite audit as noted in `reports/owner-me-resolution-verification.md`.
- Static inspection and `git diff --check` only were performed; compilation and test passage remain unverified.
- Later validation should run the focused support-bundle, external-workspace, SSH, gate94, and honesty tests above, then `cargo test -p libredev-cli` and `cargo test -p libredev-client` to catch any remaining request-count fixtures.
- After those suites pass, run the gate-127 formatting/lint validation and the compliant-development-server smoke test for bare owned names, foreign same-named rows, explicit owners, direct UUIDs, and a support-bundle bare-name target. Confirm `/users/me` appears at most once per self-scoped verifiable resolution and never for explicit-owner, direct-ID, wrong-name, or empty-page paths.

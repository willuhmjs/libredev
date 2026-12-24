# Coder Agents store lane (slice 2)

## Scope and migration sequence

Implemented the durable schema and store foundation only. No routes, RBAC
resource/action constants, authn changes, client/site changes, generated
artifacts, commits, deployments, or live-system calls were added.

**Migration prefix:** `0050_coder_agents`

- File: `crates/libredev-db/migrations/0050_coder_agents.sql`
- Previous inspected migration: `0049_prebuild_preset_invalidation`
- Next available sequence after this file: `0051`
- Forward-only SQL; no legacy aliases, down SQL, foreign keys, triggers, or
  edits to existing migrations.
- Steward coordination: confirm that no concurrent lane has claimed `0050` or
  `0051`, and preserve this file's checksum if the steward finalizes the
  sequence metadata.

The migration creates all sixteen planned tables:

- Chat/transfer: `coder_chats`, `coder_chat_messages`, `coder_chat_runs`,
  `coder_chat_events`, `coder_attachments`.
- Providers: `ai_providers`, `ai_provider_credentials`,
  `user_ai_provider_credentials`.
- MCP: `mcp_servers`, `mcp_credentials`, `mcp_oauth_states`,
  `mcp_oauth_tokens`.
- Skills: `user_skills`, `organization_skills`,
  `organization_skill_settings`, `user_skill_preferences`.

Schema conventions include UUIDv7 defaults for surrogate IDs, `deleted_at`
soft deletion, runtime SQL, no foreign keys/triggers, revision columns where
mutable, per-chat message/event numbers, and partial live-row unique indexes.
The active-run invariant is enforced by `coder_chat_runs_one_active` for live
`queued`/`running` rows, with the store taking the parent chat lock first.
Credential, attachment, lease, PKCE, access-token, and refresh-token material
is stored as ciphertext plus key-version metadata; there are no plaintext
credential columns. Skill names/content and instruction text have durable
bounds.

## Store implementation

Added `crates/libredev-server/src/coder_agents/` with:

- `store.rs`: `CoderAgentStore`, shared errors, encrypted input types,
  metadata-only result types, internal row projections, and DTO/ACL conversion.
- `postgres.rs`: `SqlCoderAgentStore`, using runtime SQL and transactions.
- `memory.rs`: `InMemoryCoderAgentStore`, using a mutex-protected state with
  the same revision, uniqueness, numbering, and isolation semantics.
- `mod.rs`: public exports; `src/lib.rs` has the minimal module registration.

Coverage includes:

- Chat create/get/update/delete and transactional ACL replacement.
- Message create/update/list, including revision checks and normalized replay
  events in the same transaction.
- Run create/get/finish, active-run conflicts, and status events.
- Event append/list with chat-row locking and unique per-chat numbering.
- Attachment create/get/ciphertext access, actor-owned deduplication, and
  cross-tenant predicates.
- Provider create/update/delete/get with credential summaries, organization
  credentials, and personal provider credentials with revision-checked
  rotation and revocation.
- MCP server create/update/delete/get, static-header credential rotation and
  revocation, OAuth state creation/single-use consumption, and encrypted token
  put/get/delete.
- User and organization skill create/update/delete, organization skill ACLs,
  settings upserts, and membership-gated preference upserts.

Writes are transactional in Postgres and atomic under the in-memory mutex.
Provider/credential/skill/settings mutations check revisions. Organization
creation verifies that the server-assigned owner is a current organization
member. Organization and owner predicates are applied to reads and writes;
provider/workspace, attachment, skill, and preference references are checked
for tenant isolation.
Message and attachment writes take an explicit actor ID so personal-skill
checks and attachment ownership do not incorrectly use the chat owner. No
store result exposes plaintext credentials, credential ciphertext, OAuth
tokens, PKCE verifiers, or lease ciphertext.

## Tests and verification

- `cargo test -p libredev-db` — **76 passed**.
- `cargo test -p libredev-db --test coder_agents_migration` — **4 passed**.
  Covers sequence/idempotence, schema and ciphertext-only columns, live
  indexes, concurrent startup, and atomic rollback.
- `cargo test -p libredev-server --test coder_agents_store` — **4 passed**.
  Covers revisions, ACLs, isolation, rollback, active runs, concurrent event
  numbering, credentials, OAuth, skills, and soft-delete uniqueness.
- `cargo test -p libredev-server --test coder_agents_store_pg` — **3 passed**.
  Runs the same parity contract in memory and Postgres, plus real-Postgres
  concurrent event numbering.
- `cargo check -p libredev-db --all-targets` — passed.
- `cargo check -p libredev-server --lib` — passed with six pre-existing
  warnings outside this lane.
- `cargo fmt -p libredev-db -p libredev-server -- --check` — passed.
- `git diff --check -- crates/libredev-server/src/lib.rs` — passed; new files
  also passed trailing-whitespace checks.
- Focused Clippy runs completed; short logs contain no `coder_agents`
  warnings. Existing repository warnings remain.

### Unrelated all-target blocker

`cargo check -p libredev-db -p libredev-server --all-targets` is blocked by an
existing test shim, not by this lane:

- `crates/libredev-server/tests/backfill_api.rs` includes
  `src/backfill/insights/deployment.rs` through `#[path]`.
- The shim does not import `builds` or `workspaces` into the test crate root,
  producing E0433 at `deployment.rs:24` (`cannot find builds`) and E0432 at
  `deployment.rs:25` (`unresolved import crate::workspaces`).

The library and the focused database/store targets pass. This file was not
edited because it is outside the owned scope.

## Remaining slice-3 RBAC dependencies

The store provides durable ACL JSONB and revision-checked mutation primitives,
but deliberately makes no authorization decision. Slice 3 must still add:

1. Resource constants for `coder_chat`, `coder_attachment`, `ai_provider`,
   `mcp_server`, and `coder_skill`.
2. `Run`/`ReadSecret` engine actions and PAT mappings for
   `coder_agents:create`, `coder_agents:run`, and `coder_agents:read_secret`.
3. Owner floors, ACL principal eligibility and escalation checks, SQL resource
   probes, and the complete owner/member/admin/direct-user/group/site and
   cross-organization test matrix.
4. Route handlers and the later encrypted credential/attachment brokers. No
   routes are mounted by this slice.

## Security hardening addendum

- Added dedicated `libredev-crypto` purposes for lease tokens, attachments,
  MCP static headers, PKCE verifiers, and OAuth access/refresh tokens. Sealed
  values use a version prefix plus table/row/purpose/key-version AAD and
  prefix/mirror checks.
- `create_run` now generates a 32-byte random lease token inside the store and
  encrypts it before insertion. `lease_owner` is restricted to
  `worker_<UUIDv7>` and is validated again during public projection. Lease
  ciphertext is available only through the redacted sealed runtime row and
  `CoderAgentSecurityBroker::open_lease`.
- `put_oauth_state` generates the OAuth state and PKCE verifier inside the
  store, computes SHA-256 at the producer, and returns the raw state only in a
  redacted write-only producer result. Consume/runtime lookup hashes the raw
  state instead of accepting an arbitrary stored hash. PKCE opening is
  broker-only.
- `put_oauth_token` encrypts write-only access/refresh plaintext with the
  dedicated purposes. `put_mcp_credential` normalizes and encrypts static
  headers. Attachment creation computes plaintext SHA-256 and size, then
  encrypts content. Sealed attachment, MCP, OAuth state, and OAuth token rows
  redact ciphertext; metadata projections contain no plaintext or ciphertext.
- Event writes and event projections now canonicalize payloads by event kind,
  reject unknown/credential-bearing/raw-upstream fields, and remove disallowed
  text control characters. Invalid lease owners, error codes, key-version
  pairs, and tampered envelopes fail closed.
- Added low-level tamper/wrong-key/version/context tests, in-memory broker
  roundtrip/redaction tests, and a real-Postgres broker parity test. The
  existing AI-provider broker was left unchanged.
- Successful checks in this pass: `libredev-crypto` 54 tests; types
  credential/DTO tests 14 tests; `coder_agents::security` 4 tests;
  `coder_agents_store_pg` 4 tests; `coder_agents_store` 4 tests. Later
  combined runs were blocked by unrelated active-lane errors in
  `scheduler/dormancy.rs`, `audit/api.rs`, `authn/service.rs`,
  `prebuilds/metrics.rs`, and `firewall/retention.rs`; no `coder_agents`
  compiler errors remained in the inspected logs.
- The inventory test was not edited, as required by the coordination
  instruction. The four previously unresolved columns now have verified
  producers and redaction/projection evidence, but their inventory
  classifications remain an owner handoff. The inventory run also encountered
  unrelated `authn/service.rs` and `firewall/retention.rs` compile errors.

## Stability note

- `CARGO_INCREMENTAL=0 cargo check -p libredev-server --lib` passes with only
  pre-existing warnings.
- `cargo test -p libredev-server --test coder_agents_store` — **4 passed**.
- `cargo test -p libredev-server --test coder_agents_store_pg` — **4 passed**.
- `cargo test -p libredev-server --test coder_agents_rbac_pg` — **6 passed**.
- Owned-file `rustfmt --check` and `git diff --check` pass.
- The workspace-wide format check and `--all-targets` check are blocked by
  unrelated active edits in `authn/rotation`, `provisioners/jobs.rs`,
  `templates/control.rs`, `templates/handlers.rs`, and other lanes. The
  `--lib` test target is separately blocked by unrelated `authn/rotation`
  errors. No `coder_agents` errors appear in the inspected final logs.
- The inventory gate was not edited or bypassed. Its four classifications
  remain with the inventory owner; the current all-target compile blockers
  must be cleared before that gate can be rerun.

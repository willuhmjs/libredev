# Coder Agents provider lane (slice 4)

## Status

Implemented the real AI-provider metadata and encrypted-credential slice. The
routes are mounted through `crates/libredev-server/src/router.rs` under the
vertical-owned `/api/v1/coder-agents/v1` prefix and the self-service `/me`
prefix. No outbound AI/provider/MCP requests, live-system access, commits,
pushes, deployments, generated OpenAPI/TypeScript edits, client/site edits, or
surface/inventory edits were performed.

The implementation builds on the completed DTO, store, and RBAC lanes. The
new provider code is in `crates/libredev-server/src/coder_agents/routes.rs` and
`crypto_broker.rs`; directly related store extensions are in `store.rs`,
`postgres.rs`, and `memory.rs`.

## Mounted routes and wire handoff

All paths below are relative to `/api/v1`:

| Method | Path | Behavior |
|---|---|---|
| `GET` | `/coder-agents/v1/ai/providers?organization_id=<uuid>` | Explicit-organization collection; filters each row through the resolved vertical actor and returns a versioned `CoderAgentPage<AiProvider>`. |
| `POST` | `/coder-agents/v1/ai/providers` | Creates an organization provider from `CreateAiProvider`; applies the vertical create gate and restricted-PAT refusal. |
| `GET` | `/coder-agents/v1/ai/providers/{provider_id}` | Reads provider metadata with existence-hiding RBAC. |
| `PATCH` | `/coder-agents/v1/ai/providers/{provider_id}` | Revision-checked metadata/model/enabled update from `UpdateAiProvider`. |
| `DELETE` | `/coder-agents/v1/ai/providers/{provider_id}?expected_revision=<n>` | Revision-checked soft delete. |
| `POST` | `/coder-agents/v1/ai/providers/{provider_id}/credentials` | Creates an encrypted organization API key; returns only `AiProviderCredentialSummary`. |
| `PUT` | `/coder-agents/v1/ai/providers/{provider_id}/credentials/{credential_id}` | Revision-checked organization-key rotation/re-encryption. |
| `DELETE` | `/coder-agents/v1/ai/providers/{provider_id}/credentials/{credential_id}?expected_revision=<n>` | Revision-checked organization-key revocation. |
| `GET` | `/me/ai-provider-credentials` | Lists only the authenticated actor's personal-key metadata. |
| `PUT` | `/me/ai-provider-credentials/{provider_id}` | Creates or rotates the actor's personal key; the user ID comes only from `AuthContext`. |
| `DELETE` | `/me/ai-provider-credentials/{provider_id}?expected_revision=<n>` | Revokes the actor's own key, including after organization-membership loss. |

`CredentialWrite` now carries `expected_revision`: zero for creation and the
current credential revision for rotation. Credential summaries carry the same
revision for the next mutation. Deletes use the explicit revision query shown
above. The collection currently returns all visible rows with `next_cursor:
null`; a supplied cursor is rejected rather than silently ignored. Organization
IDs are UUIDs in this slice; slug resolution is left to the surface owner.

Provider reads require `read`; credential metadata requires `read_secret`;
organization credential writes require both `update` and `read_secret`.
Personal-key routes use the existing `read_personal`/`update_personal` gates
and owner floor, with provider-ID allow-list checks; new personal rows also
require the vertical create gate.
Read-only provider shares therefore receive configuration/model metadata but
not credential labels or rotation metadata. Unknown, foreign, and unauthorized
IDs use the same 404 posture; a caller that can read a row but lacks a mutation
authority receives 403. Creation rejects credentials with a concrete resource
allow-list, including malformed raw `resource:` entries, before insertion.

## Store and validation changes

- Added explicit-organization provider listing, personal metadata listing,
  current personal revision lookup, and broker-only sealed-row reads to both
  Postgres and in-memory stores.
- Personal runtime reads are keyed by exactly `(user_id, provider_id)` plus the
  provider organization. There is no any-user personal-key query or fallback.
  Runtime resolution also requires current organization membership, so former
  members cannot decrypt keys; self-service revocation does not decrypt.
- Organization runtime selection is deterministic by `created_at, id`; personal
  selection is unique per `(user_id, provider_id)`.
- Provider create/update validates adapter type, name, model allowlist, and
  base URL at the persistence boundary as well as at the route boundary.
  Unsupported adapters, duplicate/invalid model names, plain HTTP, userinfo,
  query/fragment URLs, malformed URLs, local/metadata hosts, and non-public IP
  targets are rejected. No private-network opt-in was invented for v1.
- `EncryptedCredential` can carry the row UUID used for AAD. Legacy callers
  may leave it `None`; the broker always supplies it before insertion. Rotation
  verifies that it matches the target row.
- Public provider/model/credential projections contain no plaintext or
  ciphertext. `SealedCredential` keeps ciphertext in private fields for the
  broker only and redacts its `Debug` output.

## Encryption and runtime broker

Added dedicated `Purpose::AiProviderCredential` and
`Purpose::UserAiProviderCredential` values to the existing
`libredev_crypto::envelope::Keyring` implementation. Sealed bytes contain a
four-byte big-endian key-version prefix followed by the existing HKDF +
AES-256-GCM envelope. The mirror column, prefix version, and Keyring AAD are
checked together. AAD binds table name, row UUID, purpose, and key version.

`CredentialBroker` supports:

- organization and personal create/rotation with secrets accepted only through
  zeroizing, write-only `CredentialWrite` values;
- old-key decryption when an extended keyring retains old versions, with new
  writes using the active version;
- deterministic personal-owner-key-then-organization runtime selection;
- honest failure when a selected personal row is invalid instead of falling
  back to the organization or another user;
- honest `Unavailable` refusal for missing keys/credentials and disabled
  providers.

A broker with no keyring never generates an ephemeral key and never stores
plaintext. Production composition requires `deployment.secret_key`; when present
it reuses the deployment's existing shared keyring, while keyless
`dangerous-ephemeral-auth` state has no credential keyring. HTTP handlers never
call the decrypt-and-return runtime path. `resolve_for_user` is the future
runtime adapter boundary; this slice makes no outbound request.

## Redaction, audit, and errors

- `WriteOnlySecret` owns a byte buffer that is zeroized on drop; credential
  DTOs have redacted `Debug`/`Display` and fail serialization rather than
  emitting a secret.
- HTTP/store metadata projections are explicit allow-lists. Credential create,
  rotation, revocation, and error responses contain no secret or ciphertext.
- Audit events contain actor/request context, organization/resource IDs,
  provider/credential IDs, action, and revision only. No request body, secret,
  ciphertext, URL userinfo, or upstream response is included. Recorder errors
  are logged as a fixed message rather than interpolated.
- Store/broker/HTTP error mapping uses fixed sanitized messages. Revision
  conflicts contain only expected/actual revision numbers.

## Focused tests and verification

Passed:

- `cargo test -p libredev-server --lib` — **825 passed**.
- `cargo test -p libredev-server --test coder_agents_provider_pg` — **6 passed**
  (real fresh-Postgres route/RBAC/revision/redaction/ephemeral/full-router and
  personal-PAT coverage).
- `cargo test -p libredev-server --test coder_agents_provider_store` — **2
  passed** (listing, tenant/owner isolation, sealed metadata, configuration
  validation).
- `cargo test -p libredev-server --test coder_agents_store` — **4 passed**.
- `cargo test -p libredev-server --test coder_agents_store_pg` — **3 passed**.
- `cargo test -p libredev-server --test coder_agents_rbac_pg` — **6 passed**.
- `cargo test -p libredev-server --lib authn::scope_contract` — **3 passed**.
- `cargo test -p libredev-server --test security_grep_gates` — **5 passed**.
- `cargo test -p libredev-db --test coder_agents_migration` — **7 passed**.
- `cargo test -p libredev-types --all-features` and
  `cargo test -p libredev-types --no-default-features` — passed, including the
  new credential revision/redaction contract test.
- `cargo test -p libredev-crypto` — passed, including envelope property tests
  extended with both new purposes.
- `cargo check -p libredev-db -p libredev-types -p libredev-crypto
  -p libredev-server --lib` — passed.
- `cargo check -p libredev-db -p libredev-server --all-targets` — passed.
- Focused Clippy runs completed; no warnings remain in the new provider,
  broker, route, or new test files. The repository's existing warnings remain,
  including the prior `coder_agents/rbac.rs` collapsible-if warning.
- `rustfmt --edition 2024 --check` over all owned Rust files — passed.
- `git diff --check` — passed.

The broker tests cover wrong keys, wrong/mismatched versions, row/table/purpose
 tampering, ciphertext tampering, key rotation, revocation, personal-versus-
organization selection, invalid-personal no-fallback, and ephemeral refusal.
Route tests cover CRUD, model allowlist/enabled/revisions, personal isolation,
read-secret projection filtering, cross-organization 404s, restricted and
malformed PATs, revision conflicts, audit/HTTP redaction canaries, and the
full server router mount.

## Surface-owner handoff (intentional)

The read-only probe
`cargo test -p libredev-server --test openapi_inventory` currently reports
**3 passed / 1 failed**. The sole failure is the expected new unclassified
router surface:

```text
unclassified router surface: coder_agents/routes.rs::routes registers
"/coder-agents/v1/ai/providers"; classify it in the MANIFEST of
tests/openapi_inventory.rs ... and add the matching row to the xtask surface
table if it is mounted API
```

The other three inventory tests pass. Per the slice boundary, this lane did
**not** edit `tests/openapi_inventory.rs`, `xtask/src/surface.rs`,
`openapi.json`, or `types.gen.ts`. The surface owner should classify all mounted route families above, add their exact query/body/response rows (including
`CredentialWrite.expected_revision`, delete revision queries, and summary
revisions), and perform the consolidated generated-contract update.

Later dependencies, not implemented or stubbed here:

1. Chat/run workers and provider adapters must call `CredentialBroker` only at
   the outbound boundary, with rustls, redirect/proxy policy, timeouts, response
   caps, and the existing validated dialer.
2. Attachments, MCP credentials/OAuth, and skills need their own dedicated
   envelope purposes and route/store slices; no chat, attachment, MCP, or skill
   routes were mounted by this lane.
3. A rewrap sweep/retention pass and production keyring rotation listener remain
   for the later HA/hardening slice. The broker already supports retained old
   versions and active-version writes.
4. Cursor pagination and organization-slug resolution remain surface-owner
   contract work; no placeholder pagination or slug behavior was added.

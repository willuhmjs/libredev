# Secret inventory coordination

Date: 2026-12-23

## Scope and result

Audited the six columns reported by the focused `security_secret_inventory` run across HA, external-auth device flow, mesh peer persistence, and workspace proxies. Added only these six exact rows to `ALLOWLIST` in `crates/libredev-server/tests/security_secret_inventory.rs`; no gate logic, feature implementation, migration, generated file, OpenAPI surface, SSRF dialer, or `apps/store` file was changed. Unrelated pre-existing edits in the shared test file were left intact.

The initial focused run failed only `every_secret_named_column_is_classified_in_the_inventory`, with exactly:

```text
coordination_leaders.fencing_token
coordination_state.key
external_auth_device_flows.device_code_hash
mesh_peer_state.public_key
workspace_proxies.hashed_secret
workspace_proxies.token_id
```

## Classifications and evidence

| Column | Added classification | Persistence and protection evidence | Redaction, logging, and projection evidence |
| --- | --- | --- | --- |
| `coordination_state.key` | `PublicIdentifier` | Migration `0039_ha_control_plane.sql` seeds the internal labels `role_cache` and `dial_keys`; these select epoch rows, not cryptographic keys. `src/ha/cache_sync.rs` and `src/ha/dial_keys.rs` read only those labels and epochs. Dial signing material is derived from the deployment root key plus epoch; neither the root key nor derived private key is stored in this column. | No secret value is needed for encryption or redaction. Logged/read values are internal labels and numeric epochs, not key material; no API projection exposes a secret through this column. |
| `coordination_leaders.fencing_token` | `PublicIdentifier` | Migration `0039` defines a positive monotonically increasing `bigint`. `src/ha/leader.rs::register_term` increments it under the session advisory lock as a term fence, not as an authentication credential. | `LeaderHandle`/`RecordedLeader` debug output and leader-election logs contain only the numeric term value. The internal recorded-leader read projects that numeric metadata; no credential or plaintext secret is present. |
| `mesh_peer_state.public_key` | `PublicIdentifier` | Migration `0039` requires 32 bytes and documents peer public keys. `src/ha/peers.rs` writes `PeerRecord.public_key.as_bytes()` and reads it back through the same public-key type. `libredev-mesh/src/store.rs::PeerRecord::to_node` deliberately projects it as `node_pub`; no private key enters persistence. | The value is public by construction and safe for mesh peer projection and derived debug output. `PgPeerStore` debug output is opaque, and write-failure logs carry node id/error rather than key material. |
| `external_auth_device_flows.device_code_hash` | `Hashed` | Migration `0027` stores only SHA-256 of the high-entropy RFC 8628 `device_code`. `src/external_auth/device.rs` hashes on begin and again for exchange lookup; the unique digest is only a lookup key, so the polling credential is not recoverable from storage. | `NewDeviceFlow` debug redacts the digest, while `DeviceAuthorization`, `DeviceCodeBody`, and `ExternalAuthDevice` debug redact the raw code. PostgreSQL insert `RETURNING` and lookup projections exclude the digest, and `DeviceFlowRecord` does not contain it. The authorized begin response returns the raw code by RFC 8628 design; it is not persisted or returned by the exchange projection. |
| `workspace_proxies.token_id` | `PublicIdentifier` | Migration `0044` defines the public 12-character id segment of `ldv_px_`. `workspace_proxy/mod.rs` mints id and secret separately; `workspace_proxy/plane.rs` uses the id only to select a row and then verifies the separate secret. The id alone authenticates nothing. | Management `SELECT_COLUMNS` projections exclude `token_id`. Audit diffs intentionally name it as `public_id`, matching the provisioner-key precedent. The one-time create response contains the full credential, but `CreatedWorkspaceProxy` debug redacts the token. |
| `workspace_proxies.hashed_secret` | `Hashed` | Migration `0044` specifies canonical sequence-prefixed peppered-HMAC bytes. `workspace_proxy/mod.rs` calls `hash_secret_bytes` at mint; `workspace_proxy/plane.rs` calls `verify_bytes` with the presented preimage. The plaintext secret is not stored. | Management and relay-map projections exclude the hash. Audit uses `TrackedField::hashed` and records only `hashed_secret: {secret: true}` presence, never old/new bytes. Proxy logs and `AuthenticatedProxy` debug do not expose the hash or bearer credential. |

No column required envelope encryption: the two hashed values are one-way verifier/lookup artifacts, and the other four values are public identifiers or public key material. No blanket allowance or gate weakening was introduced.

## Verification

All commands below passed (72 tests total):

- `cargo test -p libredev-server --test security_secret_inventory` — **4 passed**; includes the real migrated-schema inventory gate and all three key-version tests.
- `cargo test -p libredev-server --test ha_failover_pg` — **7 passed**; leader fencing and durable mesh peer registry.
- `cargo test -p libredev-server --test ha_shared_state_pg` — **3 passed**; shared role-cache and dial-key epochs.
- `cargo test -p libredev-server --lib external_auth::device` — **23 passed**; digest-only flow state, binding, one-time exchange, and HTTP behavior.
- `cargo test -p libredev-server --test workspace_proxy_pg` — **3 passed**; hashed-only credential storage, closed management response shape, revocation, and audit redaction.
- `cargo test -p libredev-server --test security_redaction` — **7 passed**.
- `cargo test -p libredev-config --test security_redaction` — **4 passed**.
- `cargo test -p libredev-types --test credential_redaction` — **5 passed**.
- `cargo test -p libredev-types --lib` — **16 passed**, including external-auth device-code debug redaction.
- `git diff --check -- crates/libredev-server/tests/security_secret_inventory.rs` — clean.

## Remaining concerns / owner follow-up

None found for these six columns. No plaintext secret, reversible device credential, private mesh key, or unredacted credential hash was found in the inspected persistence, logging, audit, or API projection paths. No feature-owner security follow-up is required from this audit.

## Addendum: Coder Agents / migration 0050 follow-up

### Focused result and scope

The first current run failed `every_secret_named_column_is_classified_in_the_inventory` on exactly 13 columns:

```text
ai_provider_credentials.key_version
coder_attachments.key_version
coder_chat_runs.idempotency_key
coder_chat_runs.lease_key_version
coder_chat_runs.lease_token_ciphertext
mcp_credentials.key_version
mcp_oauth_states.pkce_key_version
mcp_oauth_states.state_hash
mcp_oauth_tokens.access_key_version
mcp_oauth_tokens.access_token_ciphertext
mcp_oauth_tokens.refresh_key_version
mcp_oauth_tokens.refresh_token_ciphertext
user_ai_provider_credentials.key_version
```

Added 11 narrowly scoped entries to `ALLOWLIST` in `crates/libredev-server/tests/security_secret_inventory.rs`. No gate logic, feature implementation, migration, generated file, OpenAPI surface, SSRF dialer, or `security_grep_gates` file was changed.

The final focused run resolves 9 of the 13 reported columns but intentionally remains red on exactly these 4 unverified security-named columns:

```text
coder_chat_runs.lease_token_ciphertext
mcp_oauth_states.state_hash
mcp_oauth_tokens.access_token_ciphertext
mcp_oauth_tokens.refresh_token_ciphertext
```

The other three inventory tests pass. These four were not allowed because the current stores accept caller-supplied bytes/text without a verified encryption or hashing producer. This is preferable to a blanket allowance that would certify unverified protection.

### Verified entries added

| Column | Classification | Evidence |
| --- | --- | --- |
| `ai_provider_credentials.ciphertext` | `EnvelopeEncrypted` | `coder_agents/crypto_broker.rs` seals with HKDF/AES-GCM, table/row/purpose AAD, a version prefix, and mirror checks. `SealedCredential` redacts ciphertext and credential summaries exclude it. Ciphertext remains sensitive; it is not `PublicIdentifier`. |
| `ai_provider_credentials.key_version` | `PublicIdentifier` | The positive integer is checked against the sealed prefix by the broker and is intentionally exposed as numeric metadata in `AiProviderCredentialSummary`; it contains no secret. |
| `user_ai_provider_credentials.ciphertext` | `EnvelopeEncrypted` | The personal-credential broker uses the same sealed envelope construction with the personal table/purpose, redacts runtime plaintext, and returns metadata-only summaries. |
| `user_ai_provider_credentials.key_version` | `PublicIdentifier` | The broker verifies the numeric mirror against the envelope prefix; `UserAiProviderCredentialSummary` intentionally exposes only that numeric version. |
| `coder_attachments.key_version` | `PublicIdentifier` | Migration 0050 defines a positive integer key-version field. `AttachmentRow`/`NewAttachment` keep it numeric and `ChatAttachment` excludes it. This classifies only the numeric metadata, not the unverified attachment ciphertext. |
| `coder_chat_runs.idempotency_key` | `PublicIdentifier` | `create_run` uses it for per-chat idempotency/conflict detection and the partial unique index; `ChatRun` excludes it and it is not a lease credential. |
| `coder_chat_runs.lease_key_version` | `PublicIdentifier` | The nullable positive integer is paired with lease ciphertext by DDL/store checks and is excluded from `ChatRun`; its numeric value contains no secret. |
| `mcp_credentials.key_version` | `PublicIdentifier` | The positive integer appears only in opaque `CredentialRecord`/`McpCredentialSummary` metadata; no static header or ciphertext is projected. |
| `mcp_oauth_states.pkce_key_version` | `PublicIdentifier` | The positive integer is excluded from metadata-only `OAuthStateRecord` and the public MCP OAuth status. |
| `mcp_oauth_tokens.access_key_version` | `PublicIdentifier` | The positive integer is excluded from `OAuthTokenRecord` and `McpOAuthStatus`; no access token is projected. |
| `mcp_oauth_tokens.refresh_key_version` | `PublicIdentifier` | The nullable positive integer is paired with refresh ciphertext and excluded from `OAuthTokenRecord`/`McpOAuthStatus`. |

### Unverified columns and exact feature-owner follow-up

Only the AI-provider routes are mounted in `router.rs`. No production chat/run/attachment/MCP/OAuth callers were found, so this audit did not demonstrate an active plaintext leak through those unmounted paths. However, their public store contracts currently accept arbitrary bytes or text, so encryption/hash/public classification is not verified.

| Column(s) | Evidence and required feature-owner action |
| --- | --- |
| `coder_chat_runs.lease_token_ciphertext` | `NewChatRun` accepts `Option<Vec<u8>>` and checks only presence/nonemptiness/pairing; no lease encryption broker or production caller exists. Add a dedicated lease envelope purpose, seal the random lease token before `create_run`, and verify table/row/purpose/version on every lease fence. Keep ciphertext out of DTOs/logs and add plaintext-canary tests before allowing it. |
| `coder_attachments.ciphertext` | `NewAttachment` likewise accepts arbitrary bytes without an attachment broker. Add dedicated attachment encryption, mirror/AAD validation, and authenticated-download decryption with round-trip and tamper tests before allowing it. |
| `mcp_credentials.ciphertext` | `put_mcp_credential` accepts `EncryptedCredential` bytes but only checks nonemptiness; no MCP static-header broker exists. Add a dedicated MCP credential purpose, sealing on write, and authenticated runtime opening before allowing it. |
| `mcp_oauth_states.pkce_verifier_ciphertext` | `put_oauth_state` accepts arbitrary nonempty verifier bytes. Add dedicated PKCE encryption and callback-side opening with row/purpose/version binding and replay/tamper tests before allowing it. |
| `mcp_oauth_tokens.access_token_ciphertext`, `mcp_oauth_tokens.refresh_token_ciphertext` | `put_oauth_token` accepts arbitrary access/refresh bytes without an OAuth token broker. Add dedicated token encryption, rotation/opening with mirror/AAD checks, and no-token response/log tests before allowing either column. |
| `mcp_oauth_states.state_hash` | The store accepts any nonempty string and tests use literals such as `state`/`state-hash`; no hash computation was found. Hash the OAuth state at begin and look up/consume by that digest, with proof that raw state is never persisted, before classifying this as `Hashed`. |
| `coder_attachments.sha256` | The store checks only `length = 64`; the Postgres test supplies `"a".repeat(64)`, and no SHA-256 computation was found. `ChatAttachment` exposes the raw value. Compute and validate the content digest at the upload boundary, retain chat/owner-scoped deduplication, and confirm the intended metadata projection before classification. |
| `coder_chat_runs.lease_owner` | This is a raw `Option<String>` returned verbatim in `ChatRun`; tests use `None` and no producer or format validation exists. Define and validate a non-secret worker-owner identifier format before treating this public projection as `PublicIdentifier`. |
| `coder_chat_events.payload` | `append_event` accepts any JSON `Value`, and `EventRow::to_dto` returns it verbatim as `ChatEventFrame.data`; the DTO's sanitized-payload comment is not enforced. Normalize and sanitize events at the store/route boundary, reject credential-bearing/raw upstream payloads, and add secret-canary tests before classification or mounting event routes. |

### Verification results

- `cargo test -p libredev-server --test security_secret_inventory` — initial **3 passed / 1 failed** on 13 columns; final **3 passed / 1 failed** on the exact 4 unverified columns above.
- `cargo test -p libredev-server --test coder_agents_provider_pg` — **6 passed**, including route/audit redaction and personal-credential isolation.
- `cargo test -p libredev-server --test coder_agents_provider_store` — **2 passed**.
- `cargo test -p libredev-server --test coder_agents_store` — **4 passed**.
- `cargo test -p libredev-server --test coder_agents_store_pg` — **3 passed**.
- `cargo test -p libredev-server --lib coder_agents::crypto_broker` — **5 passed**, including wrong key/version/purpose/tamper refusal and no plaintext fallback.
- `cargo test -p libredev-types --test credential_redaction` — **5 passed**.
- `cargo test -p libredev-types --test coder_agents` — **9 passed**, including metadata-only public credential projections.
- `cargo test -p libredev-crypto` — **54 passed** across unit, envelope-property, redaction, and token-property tests.
- `cargo test -p libredev-db --test coder_agents_migration` — **7 passed** for schema/migration shape; this was not treated as proof of runtime encryption.
- `git diff --check -- crates/libredev-server/tests/security_secret_inventory.rs` — clean.

The feature/redaction/crypto suites total **95 passing tests**. The remaining real concern is potential plaintext persistence or unsanitized projection if the unmounted chat/MCP store paths are wired without the follow-up controls above. The inventory gate remains intentionally red rather than weakened to hide that owner work.

## Addendum: Coder Agents producer-hardening rerun — external compile block

### Rerun result

`cargo test -p libredev-server --test security_secret_inventory` was attempted against the current tree, but `libredev-server` did not compile. The test binary did not run, so this is **not** a successful inventory verification and no new ALLOWLIST entries were made in this follow-up.

The exact blockers are:

| Location | Compiler error | Owner |
| --- | --- | --- |
| `crates/libredev-server/src/prebuilds/store.rs:322` | **E0283**: `query_scalar(...).fetch_optional(...).map(|row| row.is_some())` cannot infer the `Option<_>` scalar type. | Prebuilds store owner. |
| `crates/libredev-server/src/provisioners/jobs.rs:119` | **E0599**: `RawQuery` has no `as_deref` method in `parse_list_query(raw.as_deref())`. | Provisioner jobs owner. |
| `crates/libredev-server/src/templates/control.rs:635` | **E0308**: `serde_json::Error` from `serde_json::to_value` is passed to `db_error`, which expects `sqlx::Error`. | Template files owner. |
| `crates/libredev-server/src/templates/handlers.rs:1144` | **E0277**: `stamp_import_job_tags(...).await?` cannot convert `sqlx::Error` into `ApiError`. | Template files owner. |

There is also a non-fatal unused-import warning at `crates/libredev-server/src/templates/job_tags.rs:29`. The external authn/rotation, provisioner-jobs, and template-file owners must resolve their compile errors; the prebuilds store owner must resolve the additional E0283 before the server test can run.

### Source inspection, not a test-verified classification

The current Coder source now contains `security.rs` and `security_tests.rs`, plus dedicated `Purpose` variants in `libredev-crypto/src/envelope.rs` for lease tokens, attachments, MCP credentials, PKCE verifiers, and OAuth access/refresh tokens. Source inspection shows random 32-byte lease tokens sealed before persistence, SHA-256 OAuth state hashing, sealed access/refresh tokens, broker-only opening with table/row/purpose/version checks, and redacted metadata projections. These are promising producer fixes, but the server-lib compile block prevents validating them through the requested server tests. Accordingly, the four previously failing columns remain unclassified in `ALLOWLIST` for now:

```text
coder_chat_runs.lease_token_ciphertext
mcp_oauth_states.state_hash
mcp_oauth_tokens.access_token_ciphertext
mcp_oauth_tokens.refresh_token_ciphertext
```

No classification was inferred solely from the new source or test names. After the external compile fixes, the focused inventory test and the Coder store/security/RBAC/redaction suites must be rerun before these four columns are allowed.

### Independent verification that did complete

The following targeted suites passed (**26 tests total**):

- `cargo test -p libredev-crypto --test envelope_properties` — **7 passed**, including domain separation, context binding, tamper refusal, and key-version checks.
- `cargo test -p libredev-crypto --test security_redaction` — **5 passed**.
- `cargo test -p libredev-types --test coder_agents` — **9 passed**, including metadata-only credential projections.
- `cargo test -p libredev-types --test credential_redaction` — **5 passed**.

A full `cargo test -p libredev-crypto` attempt was not counted as a pass: its 33 unit tests passed before the process was killed with `SIGKILL` before the remaining targets; parallel attempts were terminated with `SIGTERM` while waiting on Cargo locks. The targeted results above are the confirmed independent evidence.

`git diff --check -- crates/libredev-server/tests/security_secret_inventory.rs reports/secret-inventory-coordination.md` is clean. The inventory gate remains unchanged and the exact external compile blockers above remain the next owner action.

## Security follow-up addendum

The durable store boundary now has verified producers for all four previously
unresolved columns:

| Column | Implemented evidence |
| --- | --- |
| `coder_chat_runs.lease_token_ciphertext` | `create_run` generates a 32-byte random lease token and seals it with `Purpose::CoderAgentLeaseToken`, table/row/purpose/key-version AAD, and prefix/mirror checks. `SealedLease` and `ChatRun` exclude ciphertext; only `CoderAgentSecurityBroker::open_lease` opens it. |
| `mcp_oauth_states.state_hash` | `put_oauth_state` generates a 32-byte random state and computes SHA-256 at the producer. Consume/runtime lookup hashes the raw state; arbitrary caller hashes are rejected. The raw state is confined to a redacted write-only producer result and is never persisted. |
| `mcp_oauth_tokens.access_token_ciphertext` | `put_oauth_token` encrypts write-only access-token plaintext with `Purpose::CoderAgentOAuthAccessToken` and the same row/purpose/version AAD. `SealedOAuthToken` redacts it and metadata projections exclude it; only the broker opens it. |
| `mcp_oauth_tokens.refresh_token_ciphertext` | Refresh plaintext uses `Purpose::CoderAgentOAuthRefreshToken` with the same checks. A ciphertext/key-version mismatch is a hard error, never a “no refresh token” fallback. |

Adjacent controls now compute attachment plaintext SHA-256 and size before
sealing, normalize and encrypt MCP static headers, encrypt PKCE verifiers,
validate `lease_owner` as `worker_<UUIDv7>` during writes and projections,
and canonicalize/sanitize event payloads by kind. Sealed runtime rows redact
ciphertext and broker-only opening rejects wrong keys, wrong versions,
wrong row/table/purpose contexts, tampering, and plaintext fallback.

Verification in this pass:

- `cargo test -p libredev-crypto` — **54 passed**.
- `cargo test -p libredev-types --test credential_redaction --test coder_agents` — **14 passed**.
- `cargo test -p libredev-server --lib coder_agents::security` — **4 passed**.
- `cargo test -p libredev-server --test coder_agents_store_pg` — **4 passed**, including the new Postgres broker parity test.
- `cargo test -p libredev-server --test coder_agents_store` — **4 passed** on the last successful focused run.
- Low-level tamper/wrong-key/version/context tests and in-memory broker
  redaction tests pass.

The inventory test itself was not edited, per the coordination instruction.
The four columns now have implementation evidence for the inventory owner to
classify, but the gate has not been weakened or bypassed. Current combined
runs are also blocked by unrelated active-lane errors in
`scheduler/dormancy.rs`, `audit/api.rs`, `authn/service.rs`,
`prebuilds/metrics.rs`, and `firewall/retention.rs`; the inventory attempt
specifically encountered missing `Utc` in `authn/service.rs` and missing
`ApiError` conversions in `firewall/retention.rs`.

### Final stability result

- `CARGO_INCREMENTAL=0 cargo check -p libredev-server --lib` passes.
- `coder_agents_store` — **4 passed**; `coder_agents_store_pg` — **4 passed**;
  `coder_agents_rbac_pg` — **6 passed**.
- Owned-file formatting and diff checks pass. Workspace-wide formatting and
  `--all-targets` remain blocked by unrelated active-lane edits, including
  `authn/rotation/ring_sync.rs`, `provisioners/jobs.rs`, and template files.
  The `--lib` test target is separately blocked by unrelated `authn/rotation`
  errors; no `coder_agents` errors appear in the final inspected logs.
- The inventory test was not edited. The four columns have verified producer
  evidence for the inventory owner, but their classifications and a successful
  inventory rerun remain pending that owner and the unrelated compile fixes.

## Inventory verification rerun — latest external compile block

A final focused attempt of
`cargo test -p libredev-server --test security_secret_inventory` was made after
the store-hardening addendum above. Concurrent owners have changed the tree;
the earlier template errors cleared, but the server still did not compile.
This latest attempt supersedes the earlier compile-block lists in the preceding
addenda and does not overwrite the store-hardening owner's report.

The current exact blockers are:

| Location | Compiler error | Owner |
| --- | --- | --- |
| `crates/libredev-server/src/oauth2/service.rs:460` | **E0308**: the `verify_client_secret` match arm `Ok(true)` expects `Option<Uuid>` but finds `bool`. | OAuth2 owner. |
| `crates/libredev-server/src/oauth2/service.rs:461` | **E0308**: the `Ok(false) | Err(...)` arm has the same `Option<Uuid>` versus `bool` mismatch. | OAuth2 owner. |
| `crates/libredev-server/src/oauth2/service.rs:685` | **E0063**: `CodeExchangeParams` initializer is missing `app_secret_id`. | OAuth2 owner. |
| `crates/libredev-server/src/oauth2/service.rs:732` | **E0063**: `RefreshRotationParams` initializer is missing `app_secret_id`. | OAuth2 owner. |
| `crates/libredev-server/src/prebuilds/store.rs:322` | **E0283**: the `query_scalar`/`fetch_optional` result cannot infer the `Option<_>` scalar type. | Prebuilds store owner. |
| `crates/libredev-server/src/provisioners/jobs.rs:119` | **E0599**: `RawQuery` has no `as_deref` method. | Provisioner jobs owner. |

The test binary did not run. No inventory metadata was changed in this
follow-up, and the four columns remain unclassified pending a stable server-lib
build and a successful focused rerun:

```text
coder_chat_runs.lease_token_ciphertext
mcp_oauth_states.state_hash
mcp_oauth_tokens.access_token_ciphertext
mcp_oauth_tokens.refresh_token_ciphertext
```

The independent targeted results remain **26 passing tests** (7 envelope
properties, 5 crypto redaction, 9 Coder DTO, and 5 credential redaction).
They do not substitute for the blocked server inventory run. The next action is
for the OAuth2, prebuilds, and provisioner-jobs owners to resolve the errors
above; the inventory owner should then rerun the focused test and the Coder
store/security/RBAC/redaction suites before classifying the four columns.

# Coder Agents OSS vertical — read-only implementation plan

**Status:** planning only; no production code, generated files, migrations, tests, generators, commits, deployment, or live-system access was performed.  
**Scope:** an independent LibreDev implementation of the absent chat, AI-provider, outbound MCP, and user/organization skills vertical. Hosted AI gateway, proxy routing, and spend/cost behavior are excluded.

## Prioritized summary

1. **Start with the contract and tenant boundary:** versioned DTOs, organization/user ownership, RBAC probes, PAT scope mappings, and cross-organization tests.
2. **Build durable foundations before network behavior:** Postgres stores, encrypted credential/attachment storage, chat messages, runs, and an append-only event log.
3. **Land real vertical slices, not stubs:** provider configuration, chat CRUD/messages, authenticated attachments, a leased chat worker with SSE/WebSocket replay, skills, and outbound MCP tool calling.
4. **Finish with clients and accessible UI:** Rust and TypeScript clients, generated-contract integration through the existing tools, and Svelte routes with loading/error/empty/reduced-motion states.
5. **Preserve independence:** both repositories are AGPL-3.0-only, but Coder source, SDK types, queries, generated artifacts, and branding must not be copied. Use the local Coder files only as behavioral references.

## 1. Verified OSS route/capability inventory and explicit exclusions

### 1.1 LibreDev baseline verified in this checkout

- The API is assembled under `/api/v1` in `crates/libredev-server/src/router.rs:130-285`. Domain routers are merged there; there is no chat, AI-provider, MCP, skills, or Coder Agents module in `crates/libredev-server/src/lib.rs:32-82`.
- The existing `/agent/*` and `/agents/{id}` routes are workspace runtime-agent control and detail routes (`crates/libredev-server/src/agents/mod.rs:306-331`, `agents/detail.rs:53-54`), not the requested product vertical. The new vertical must not reuse or collide with those paths.
- Targeted read-only searches of server, types, client, site routes, database migrations, and `openapi.json` found no chat, `AIProvider`, MCP, or skills mounts/types/clients/Svelte routes. No corresponding durable tables exist in the migrations through `0048`.
- Authentication is request-scoped through `AuthContext`/`require_session`, supporting cookie, bearer, and header credentials, CSRF checks, revocation, expiry, and token scopes (`crates/libredev-server/src/authn/middleware.rs`). Resource-restricted PATs carry a `Scope` that is intersected with RBAC decisions.
- Authorization is default-deny through `Authorizer`, `Authz`, and the pure engine (`crates/libredev-server/src/authorization/{guard,resolve,engine,model}.rs`). The existing owner-floor pattern is visible in `workspaces/mod.rs:1190-1212`: add a User-level grant only for the owned resource, retain explicit denies, and attach the request scope.
- Persistence uses SQLx/Postgres runtime queries, UUIDv7 IDs, soft deletion, and no foreign-key or trigger convention (`crates/libredev-db/migrations`). The existing `files` table and template file authorization are template-specific (`templates/handlers.rs:169-245,344-453`); they are not a safe chat-attachment authorization boundary.
- Realtime already provides SSE and WebSocket twins, cursor resume, bounded queues, drain handling, connection caps, and Postgres `LISTEN`/`NOTIFY` (`crates/libredev-server/src/realtime/{mod,sse,ws,stream}.rs`). These are the intended transport primitives, not a reason to put chat content in pubsub payloads.
- The Rust client uses `reqwest` with rustls and typed DTOs; the site uses cookie credentials plus CSRF, TanStack Query, fetch-stream SSE helpers, and existing loading/error/empty components. The site also has sanitized Markdown and reduced-motion conventions (`site/src/lib/api/client.ts`, `stream.ts`, `markdown.ts`, `app.css`).

### 1.2 Coder reference inventory — reference only, not mounted in LibreDev

The local reference checkout is `/home/will/git/coder`. Its registrations establish the capability families to evaluate; they are **not** LibreDev routes and must not be copied as an API contract.

| Capability | Coder reference registration | LibreDev status and proposed disposition |
|---|---|---|
| Chat core | `/api/v2/chats`: list/create/by-workspace/watch; `/{chat}` get/patch/ACL/messages/attachments/interrupt/stream and related verbs | Absent. Include a bounded chat, message, run, attachment, ACL, and replayable-event core. |
| Chat configuration and advanced state | `/api/v2/chats/config/*`; `/{chat}/cost`, `compact`, `clear`, `reconcile-invalid`, `tool-results`, `title/propose`, `diff`, `workspace-files`, `context`, `queue/*`, `stream/parts`, `stream/git` | Absent. Exclude from v1; do not add placeholder handlers. Advanced state requires a separate product design. |
| Chat projects and automations | `/api/experimental/chats/projects/*`, `/api/experimental/organizations/{organization}/chats/projects/*`, `/chats/automations/*`, automation MCP events, desktop/debug streams | Absent. Exclude projects, memories, automations, and experimental chat routes. |
| AI providers | `/api/v2/ai/providers` CRUD and `/api/v2/users/{user}/ai-provider-keys` list/upsert/delete | Absent. Include organization-scoped provider configuration and self-service personal credentials; do not reproduce deployment-global credential sharing or gateway behavior. |
| MCP configuration | `/api/v2/organizations/{organization}/mcp-servers` CRUD, ACL, and OAuth connect | Absent. Include outbound server configuration, credentials, tool discovery/calling, ACL, and user-bound OAuth lifecycle. |
| Experimental MCP | `/api/experimental/mcp/servers/*`, `/api/experimental/mcp/http`, automation event webhooks | Absent. Exclude the inbound MCP HTTP server, public client-metadata endpoint, and automation event ingestion. |
| Skills | `/api/experimental/users/{user}/skills`, `/api/experimental/organizations/{organization}/skills`, skill settings and member preferences | Absent. Include user skills, organization skills, ACL, settings, and per-organization preferences. Exclude project skills. |

### 1.3 Explicit exclusions and non-goals

- Hosted AI gateway, gateway proxy/hostname-collision behavior, AI spend, cost ledgers, billing, quota-based charging, and hosted telemetry/update checks are out of scope. Local timeouts and concurrency limits are safety controls, not spend accounting.
- No Coder `/api/v2` compatibility aliases, Coder SDK generation, Coder DTO names, Coder database queries, Coder UI assets, or Coder trademarks are part of this implementation.
- No chat projects, memories, automations, project skills, diff/local-file/workspace-file transfer, compaction/clear/reconcile/queue/title operations, debug/desktop streams, or separate model-config ACL system in v1. Provider/model selection is represented directly on the chat and provider DTOs.
- No inbound experimental MCP server, unsigned automation webhook, or unauthenticated OAuth metadata route. Outbound MCP OAuth is included only with the authenticated, state-bound lifecycle described below.
- No public signed download URL and no query-string session token for chat files, streams, or MCP callbacks. Existing query-token allowlisting is not extended to these routes.
- No endpoint stubs, fake `501` implementations, silently disabled providers, or fallback to another user's credentials. Every mounted slice must have real behavior and focused tests.

## 2. Independently designed versioned DTOs and durable stores

### 2.1 Route and wire contract

Use a vertical-owned prefix, avoiding both the workspace-agent planes and Coder compatibility claims:

```text
A = /api/v1/coder-agents/v1
```

All new top-level request/response DTOs carry `schema_version: 1`; list envelopes use `CoderAgentPage<T> { schema_version, items, next_cursor }`. Existing spec-17 error envelopes and request IDs remain unchanged. Wire rules are snake_case, UUIDv7 lowercase IDs, RFC 3339 UTC timestamps, durations with `_ms`, empty collections as `[]`, and unknown enum values decoding to `unknown`.

Inbound DTOs use `deny_unknown_fields`; response DTOs use explicit public projections and additive optional fields only. Resource updates carry `expected_revision` and return a new `revision`, preventing lost updates. A route-version change requires a new vertical version segment (for example, `/v2`); it is not a silent alias. No Coder field aliases are accepted.

Organization-scoped collection routes require an explicit `organization_id` (UUID or validated slug), except self-service `/me` routes. Register static segments such as `by-workspace`, `events`, `attachments`, and `acl` before wildcard resource routes and reject reserved names rather than allowing ambiguous captures.

### 2.2 Proposed LibreDev route inventory

The following are proposed routes, not current or Coder routes. Each family is implemented only when its real behavior is ready.

| Family | Proposed operations under `A` | Purpose and authorization boundary |
|---|---|---|
| AI providers | `GET|POST /ai/providers`; `GET|PATCH|DELETE /ai/providers/{provider_id}`; `POST /ai/providers/{provider_id}/credentials`; `DELETE /ai/providers/{provider_id}/credentials/{credential_id}` | Organization-scoped provider metadata, model catalog, enabled state, and credential rotation. Secret values are write-only. |
| Personal provider keys | `GET /me/ai-provider-credentials`; `PUT|DELETE /me/ai-provider-credentials/{provider_id}` | The actor ID comes only from `AuthContext`; no user-id path parameter and no admin read/decrypt of another user's key. |
| Chats | `GET|POST /chats`; `GET /chats/by-workspace`; `GET|PATCH|DELETE /chats/{chat_id}`; `GET|PATCH /chats/{chat_id}/acl` | Organization-owned chats with optional same-organization workspace linkage and user/group ACL. |
| Messages and runs | `GET|POST /chats/{chat_id}/messages`; `PATCH /chats/{chat_id}/messages/{message_id}`; `POST /chats/{chat_id}/interrupt`; `GET /chats/{chat_id}/runs/{run_id}` | User messages, optimistic edits before an active run, durable run status, and fencing-aware interruption. |
| Chat replay | `GET /chats/{chat_id}/events` (SSE); `GET /chats/{chat_id}/events/page?after=...` (JSON); `GET /chats/{chat_id}/events-ws` | Authenticated, cursor-resumable normalized events with a polling fallback. |
| Attachments | `POST /chats/{chat_id}/attachments`; `GET /chats/{chat_id}/attachments/{attachment_id}`; `GET /chats/{chat_id}/attachments/{attachment_id}/download` | Multipart upload, metadata, and authenticated byte download bound to the parent chat and organization. |
| User skills | `GET|POST /users/me/skills`; `GET|PATCH|DELETE /users/me/skills/{skill_name}` | Self-owned instruction content; no cross-user read or mutation. |
| Organization skills | `GET|POST /organizations/{organization_id}/skills`; `GET|PATCH|DELETE /organizations/{organization_id}/skills/{skill_name}`; `GET|PATCH /organizations/{organization_id}/skills/{skill_name}/acl` | Organization-owned instruction content with same-organization ACL principals. |
| Skill settings | `GET|PUT /organizations/{organization_id}/skill-settings`; `GET|PUT /users/me/skill-preferences`; `GET|PATCH /organizations/{organization_id}/members/{user_id}/skill-preferences` | Organization defaults and per-user enablement/instructions. Target membership and actor authority are checked; self-service remains available after role loss where safe. |
| MCP servers | `GET|POST /mcp/servers`; `GET|PATCH|DELETE /mcp/servers/{server_id}`; `GET|PATCH /mcp/servers/{server_id}/acl` | Organization-scoped outbound Streamable HTTP server configuration and ACL. |
| MCP credentials | `POST /mcp/servers/{server_id}/credentials`; `DELETE /mcp/servers/{server_id}/credentials/{credential_id}` | Encrypted organization static headers; no header value in any response. |
| MCP tools | `POST /mcp/servers/{server_id}/tools/list`; `POST /mcp/servers/{server_id}/tools/{tool_name}/call` | Catalog discovery and allowlisted tool calls with per-user or organization credentials and bounded results. |
| MCP OAuth | `POST /mcp/servers/{server_id}/oauth2/connect`; `GET /mcp/servers/{server_id}/oauth2/callback`; `DELETE /mcp/servers/{server_id}/oauth2/disconnect` | Authenticated, single-use, PKCE-bound outbound OAuth. Disconnect remains self-service for the token owner. |

### 2.3 DTO families

- **Provider:** `AiProvider`, `AiProviderModel`, `AiProviderCredentialSummary`, `UserAiProviderCredentialSummary`, `CreateAiProvider`, `UpdateAiProvider`, `CredentialWrite`. Public rows contain IDs, organization, name/type, base URL, enabled state, model allowlist, revision, timestamps, and credential presence/metadata only. `CredentialWrite` is never serialized back.
- **Chat:** `Chat`, `ChatMessage`, `ChatRun`, `ChatEventFrame`, `CreateChat`, `UpdateChat`, `CreateChatMessage`, `UpdateChatMessage`, `ChatAclView`, `ChatAclMutation`. Messages carry role, content, attachment IDs, and optional skill IDs; runs carry status, provider/model, attempts, lease metadata that is not secret, and sanitized error codes.
- **Transfer:** `ChatAttachment` (metadata only), `AttachmentUploadReceipt`, and raw download bytes. No attachment content appears in list DTOs.
- **MCP:** `McpServer`, `McpTool`, `McpToolCallRequest`, `McpToolCallResult`, `McpCredentialSummary`, and OAuth status DTOs. Tool results are normalized, size-capped JSON/text; credentials and raw upstream bodies are excluded.
- **Skills:** `UserSkill`, `OrganizationSkill`, `SkillSettings`, `SkillPreference`, and skill ACL DTOs. Content is bounded UTF-8 instruction text, not executable code or a remote include directive.
- **Shared:** `CoderAgentPage<T>`, `AclView`, `AclMutation`, and streamed event envelopes. Every streamed payload has its own `schema_version` and a stable event kind.

### 2.4 Durable schema and store design

Create a new forward migration at implementation time; do not edit existing migrations. Follow the repository's UUIDv7, soft-delete, runtime-query, and no-FK/no-trigger conventions.

| Table | Important contents and invariants |
|---|---|
| `coder_chats` | ID, organization ID, owner ID, optional workspace ID, title, provider/model IDs, status, revision, `user_acl`, `group_acl`, timestamps, `deleted_at`. Organization and owner are immutable after creation. |
| `coder_chat_messages` | ID, chat ID, per-chat message number, role, content, attachment IDs, skill IDs, run ID, timestamps. `(chat_id, message_number)` is unique. |
| `coder_chat_runs` | ID, chat/message IDs, status, provider/model, idempotency key, attempts, lease owner/token/expiry, sanitized error code, timestamps. One active run per chat is enforced transactionally. |
| `coder_chat_events` | ID, chat ID, per-chat event number, message/run IDs, normalized kind, JSON payload, timestamp. `(chat_id, event_number)` is unique; this is the replay source of truth. |
| `coder_attachments` | ID, chat/organization/owner IDs, filename, media type, plaintext SHA-256, size, ciphertext, key version, timestamps, `deleted_at`. Bytes are envelope-encrypted and deduplication is never cross-owner or cross-organization. |
| `ai_providers` | ID, organization ID, creator/owner ID, name/type, base URL, enabled state, model allowlist, revision, ACL columns, timestamps, `deleted_at`. Organization-scoped only in v1. |
| `ai_provider_credentials` | ID, provider ID, kind/label, ciphertext, key version, timestamps, `deleted_at`. No plaintext column. |
| `user_ai_provider_credentials` | ID, user ID, provider ID, ciphertext, key version, timestamps, `deleted_at`; unique live `(user_id, provider_id)`. |
| `mcp_servers` | ID, organization/owner IDs, name, URL, transport (`streamable_http` only in v1), enabled state, timeout, revision, ACL columns, timestamps, `deleted_at`. |
| `mcp_credentials` | ID, server ID, kind (`static_headers`), ciphertext, key version, timestamps, `deleted_at`. |
| `mcp_oauth_states` | ID, user/server IDs, state hash, encrypted PKCE verifier, pinned redirect URI, expiry, consumed timestamp. |
| `mcp_oauth_tokens` | ID, user/server IDs, encrypted access/refresh tokens and key versions, expiry, timestamps. Unique live `(user_id, server_id)`. |
| `user_skills` | ID, user ID, name, description, bounded content, revision, timestamps, `deleted_at`; unique live `(user_id, lower(name))`. |
| `organization_skills` | ID, organization/owner IDs, name, description, bounded content, revision, ACL columns, timestamps, `deleted_at`; unique live `(organization_id, lower(name))`. |
| `organization_skill_settings` | Organization ID, enabled skill IDs, default instructions, revision, timestamps. |
| `user_skill_preferences` | User ID + organization ID, enabled skill IDs, instructions, timestamps; target user must be a current member of that organization. |

A `CoderAgentStore` trait should have Postgres and in-memory test implementations. Chat creation/message/run/event writes and ACL changes are transactional. Event numbers are allocated while holding the chat row lock, with a unique constraint as the final guard. Provider/credential and skill/settings mutations use revision-checked transactions. No store method returns a credential plaintext row to an HTTP handler.

## 3. RBAC resources/ACLs and organization/user isolation

### 3.1 Resource and action vocabulary

Add these canonical resource constants to `authorization::model::resources` and their probes:

- `coder_chat`, `coder_attachment`, `ai_provider`, `mcp_server`, and `coder_skill`.
- Add engine actions `run` and `read_secret`; `Run` already exists in the public `RbacAction` wire enum, while `ReadSecret` must be added there too. Update `MINTABLE_SCOPES`, `scope_pair`, and the scope-contract tests for the small set of scopes actually required: `coder_agents:create`, `coder_agents:run`, and `coder_agents:read_secret`, alongside existing `read` and `update` mutation/read gates. No unmapped scope literal may be accepted.

| Resource | Actions and intended use | Default authority |
|---|---|---|
| `coder_chat` | `create`, `read`, `update`, `delete`, `share`, `run` | Owner floor for owned chats; organization roles for delegated management; `run` is separate from read/update so read-only shares cannot invoke models. |
| `coder_attachment` | `create`, `read`, `delete` | Derived from the parent chat: upload requires parent `update` plus the `coder_agents:create` scope; read/delete requires the corresponding parent authority. No independent ACL. |
| `ai_provider` | `create`, `read`, `update`, `delete`, `share`, `run`, `read_secret` | Organization administrator/creator for management and credential metadata; ordinary members may have `read`/`run` only through roles or ACL. `read_secret` never returns plaintext. |
| `mcp_server` | `create`, `read`, `update`, `delete`, `share`, `run`, `read_secret` | Organization administrator/creator for configuration and credentials; tool invocation additionally requires `run`. |
| `coder_skill` | `read`, `update`, `delete`, `share` | User owner floor for personal skills; organization roles/ACL for shared skills. Skill content is instruction text and is never auto-executed. |

The owner-floor helper should follow `workspaces/mod.rs:1190-1212`: resolve roles once, attach `AuthContext::authorization_scope()`, and add a User-level wildcard only for the new resource. It is not an unconditional bypass; explicit higher-level denies and PAT restrictions still apply. Extend `SqlResourceProbe` so id-bearing `/authorization/check` calls resolve owner, organization, and ACL facts for every new resource. Missing facts deny.

### 3.2 ACL rules

- Reuse the existing JSONB ACL model and `principal_is_eligible` validation. Every granted user must be active and a member of the resource's organization; every group must belong to that organization. Cross-organization principals fail with one non-leaking validation response.
- Grantable ACL actions are deliberately narrow: chat `read`, `update`, `run`, `delete`; provider and MCP `read`, `run`; skills `read`. `create`, `share`, and `read_secret` are never peer-grantable. ACL mutation requires `share`, and the caller may only delegate actions they already hold, following `acl.rs`'s escalation rule.
- `share` comes only from ownership or an explicit role/site grant, never transitively from an ACL edit. `read_secret` is role-only and is not grantable through ACL.
- Organization membership removal, suspension, deletion, and group changes take effect on the next authorization resolution and stream reconnect. Existing role-cache invalidation must be preserved. A former member cannot read new content or decrypt credentials; self-service revocation of their own OAuth/personal key remains allowed.

### 3.3 Isolation invariants

- Every by-ID query includes live-row and organization predicates. Authorization happens on authoritative owner/org/ACL facts before any message, attachment bytes, credential ciphertext, or tool result is returned. Unknown and unauthorized IDs answer the same not-found shape.
- Chat, provider, MCP, workspace, skill, and attachment references must all belong to the same organization. Personal skills and personal provider keys are keyed by the authenticated user and cannot be addressed by another user.
- Lists filter by the caller's effective read permission, not merely organization membership. Query caches include user and organization IDs; organization switching and sign-out invalidate them.
- Create-time PATs with a concrete resource allow-list are rejected for new chat/provider/MCP/skill/attachment creation, because a new UUID cannot already be allow-listed. Existing-resource operations still intersect roles with the token's ID allow-list, following the create-file safeguard in `templates/handlers.rs:248-295`.
- Audit records contain actor, request ID, organization/resource IDs, action, and credential/attachment IDs only. Message content, secret values, ciphertext, OAuth codes, and upstream response bodies are not audit diffs.

## 4. Encrypted AI-provider credential handling and secret redaction

### 4.1 At-rest and runtime handling

- Add dedicated envelope purposes for AI-provider credentials, user provider credentials, MCP credentials/OAuth tokens, and chat attachments. Use the existing HKDF + AES-256-GCM `Keyring` with AAD bound to table name, row UUID, purpose, and key version. Mirror `key_version` in a column and reject any mismatch or malformed envelope, following `secrets/atrest.rs`.
- Durable vertical boot requires a deployment root key. The `dangerous-ephemeral-auth` development mode must refuse provider/credential writes and runtime use with an honest unavailable response; it must never select a plaintext fallback. Do not reuse MFA's plaintext compatibility behavior.
- Accept secrets in write-only DTOs using `SecretString`/zeroizing storage, with custom redacted `Debug`/`Display`. Decrypt only inside the runtime credential broker, immediately before an outbound request, and zeroize plaintext where practical. HTTP handlers never call a decrypt-and-return method.
- Credential selection is deterministic: for a chat, use the chat owner's personal key for that provider if present; otherwise use the provider's organization credential. MCP tool calls use the calling user's OAuth token if present, otherwise the server's organization static credential. Never fall back to another user's secret. Missing or invalid credentials produce a sanitized `UNAVAILABLE`/validation error, not a different provider or user.
- Provider adapters are an explicit registry. v1 includes independently written `openai_compatible` and `anthropic` adapters; unsupported types are rejected at configuration time. Additional adapters are separate slices, not accepted-but-unimplemented enum values.
- Key rotation retains old versions for decryption and writes new versions with the active key. A rewrap sweep updates ciphertext and the mirror column transactionally without making rows unreadable. Rotation audit events contain credential IDs, not values or hashes.

### 4.2 Public projections and redaction boundaries

- Public provider/MCP responses contain `configured`, opaque credential IDs, labels, timestamps, and rotation status—not plaintext and not a reversible masked secret. A secret is never returned after create/update. UI secret fields are cleared after submission and are never persisted to browser storage.
- Use explicit allow-listed response projections rather than serializing database rows. Extend redaction rules for provider-specific fields such as `api_key`, `access_key`, `access_key_secret`, `secret_key`, `refresh_token`, `headers`, and nested `settings`; do not rely solely on regular expressions. Existing `redact_json`, `scrub_text`, and `SecretString` remain the final logging boundaries.
- Audit before/after projections exclude credential values and ciphertext. Logs, validation details, SDK errors, and upstream errors must not include request headers, URL userinfo, provider request bodies, or raw upstream response bodies. Sanitize URLs and bearer/basic credentials before rendering errors.
- All outbound AI/MCP clients use rustls, redirects disabled, proxies disabled unless explicitly configured, timeouts, response-size caps, and `crate::net::validated_dial` with DNS pinning. HTTPS is required by default; private network opt-in is explicit per configuration. Link-local, metadata, unspecified, multicast, and other always-blocked ranges remain blocked even in private mode. Add every new dialer to `tests/security_ssrf.rs`'s census.

## 5. Authenticated file transfer and streaming protocols

### 5.1 Attachment transfer

- `POST /chats/{chat_id}/attachments` authenticates and authorizes the parent chat **before parsing or persisting the body**. Use bounded multipart streaming, a per-file limit of 8 MiB, a total batch limit, and a small media-type allowlist. Reject empty, oversized, executable, or malformed uploads with the existing validation/entity-too-large envelopes.
- Sanitize filenames, compute SHA-256 over plaintext, encrypt before insertion, and never deduplicate across owners or organizations. Return metadata with `201`; duplicate content within the same owner/chat namespace may return the existing receipt without exposing another tenant's row.
- `GET .../download` repeats session/bearer authentication and parent-chat RBAC on every request, loads metadata first, and only then decrypts/streams bytes. Responses use `Content-Disposition: attachment`, safe UTF-8 filename encoding, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: sandbox`, `Cache-Control: private, no-store`, and an accurate content length. No signed URL or query token is issued.
- The browser downloads through authenticated fetch and revokes any object URL. Attachments are never rendered as active HTML. Message attachment IDs are validated against the same chat and organization. Retention deletion removes ciphertext and event references according to the configured retention policy.

### 5.2 Chat event streaming

- The durable `coder_chat_events` log is authoritative. SSE `id` is the per-chat event number; `Last-Event-ID` resumes strictly after it. The JSON `/events/page` endpoint uses the same cursor for polling. WebSocket frames use the existing `{id, event, data}` envelope and `?lastEventId=` resume.
- Subscribe to a chat wake topic before the initial database read, then use backup polling. Pubsub carries only a wake, never message content or credentials. Bounded writer overflow, listener reset, and drain produce the existing terminal `resync` behavior; clients refetch and reconnect rather than silently losing events.
- SSE uses `Cache-Control: no-cache, no-transform`, `X-Accel-Buffering: no`, and the existing 15-second heartbeat. WebSocket upgrade performs drain, Origin, session, RBAC, and connection-cap checks before `101`; one writer task, write timeouts, ping/pong liveness, and protocol violation close `1008` are retained. Client data frames are rejected because this is a server-to-client stream.
- A run worker claims queued runs with `FOR UPDATE SKIP LOCKED`, random lease tokens, expiry, and attempts. Completion and event writes are fenced by lease token and transaction. Cancellation and retry use idempotency keys; a crashed worker is requeued after lease expiry without duplicating persisted events.
- Upstream AI and MCP responses are normalized into bounded event kinds (`message`, `delta`, `tool_call`, `tool_result`, `status`, `error`, `done`). Provider-specific SSE/JSON parsing is isolated behind adapters. Raw upstream errors and content are not logged or emitted; clients receive sanitized error codes and retry hints.
- Clients may permanently degrade to JSON polling on `404`, `405`, or `501`, and must reauthorize on reconnect. A revoked chat or lost organization membership closes the stream rather than continuing with previously authorized data.

## 6. Rust/TypeScript SDK and accessible Svelte UI surfaces

### 6.1 Rust and TypeScript clients

- Add `libredev-types/src/coder_agents.rs` with the versioned DTOs and utoipa registration. Add `libredev-client` methods for every mounted operation, including strict JSON, multipart upload, raw attachment download after server-side decryption, run interruption, typed event streams, and MCP tool calls. Reuse existing cookie/CSRF, rustls, error-envelope, and `EventStream` machinery; do not add unsupported endpoint stubs.
- Add handwritten `site/src/lib/api/coder-agents.ts` and `site/src/lib/api/queries/coder-agents.ts` using `api`, `apiMultipart`, and the existing stream helpers. Query keys include user and organization IDs. Secret write types have redacted debug representations and never appear in URLs or cached response data.
- Update the mounted operation table in `crates/xtask/src/surface.rs` and shared schema registration in `libredev-types/src/openapi.rs` as routes land. In the implementation phase, regenerate `openapi.json` with `cargo run -p xtask -- openapi --write` and TypeScript types with `pnpm --dir site gen:sdk`; never hand-edit generated files. `openapi_inventory.rs` must prove mounted routes and snapshot operations agree.

### 6.2 Svelte routes and components

Add these routes under the existing `(app)` layout:

- `/coder-agents` — permission-aware vertical dashboard with Chats, Providers, MCP, and Skills tabs.
- `/coder-agents/chats` and `/coder-agents/chats/[id]` — chat list/new chat, message history, provider/model selection, skill/attachment picker, composer, stop control, and live/reconnecting/polling status.
- `/coder-agents/providers` and `/coder-agents/providers/[id]` — organization provider/model management and credential rotation.
- `/@me/settings/ai-providers` — personal provider-key list, write, rotate, and revoke, integrated with the existing settings layout.
- `/coder-agents/mcp` and `/coder-agents/mcp/[id]` — server configuration, ACL, credential management, tool browser/call, and OAuth connect/disconnect.
- `/coder-agents/skills` and `/coder-agents/skills/[name]` — personal/organization skill editor, ACL, organization settings, and preference controls.

Shared components should include `ChatThread`, `MessageComposer`, `AttachmentPicker`, `ProviderForm`, `McpServerForm`, `SkillEditor`, and an ACL panel. Reuse `QueryState`, `LoadingSkeleton`, `EmptyState`, native dialog patterns, and `renderSanitizedMarkdown` for untrusted model/skill content.

Required UI behavior:

- Initial loading, streaming/reconnecting, empty, not-found, and error states are distinct. Errors preserve drafts and offer retry; empty states explain the next action for no chats, providers, MCP servers, skills, attachments, or organization membership.
- Forms have persistent labels, field-level errors, keyboard-operable controls, focus management, and `aria-describedby` where needed. Run/status changes use `role="status"` or `aria-live="polite"`; token-by-token deltas do not spam screen readers.
- Reduced motion disables fade, shimmer, spinner, smooth scrolling, and automatic scroll animation while retaining textual progress and immediate content updates. Downloads and dialogs remain keyboard accessible.
- No chat content, credential, OAuth token, or attachment bytes are written to localStorage. Untrusted Markdown/HTML is sanitized; provider and skill content is never executed.

## 7. Focused security/correctness test strategy

All tests are offline/unit/Postgres/mock-transport tests; no live provider, MCP server, or Coder system is needed.

1. **DTO and migration contracts:** golden serialization for every `schema_version`, strict unknown-field rejection, unknown enum fallback, empty pages, revision conflicts, credential-field non-serialization, UUID/timestamp/duration shapes, soft-delete uniqueness, ACL JSONB checks, and forward migration idempotence.
2. **RBAC matrix:** owner, organization member, organization administrator, direct user ACL, group ACL, site owner, suspended/deleted users, former members, and every new resource/action. Include cross-organization IDs, cross-organization references, list filtering, ACL escalation, membership/group revocation, missing probe facts, and resource-restricted PAT creation versus existing-ID operations.
3. **Credential security:** known envelope vectors, wrong key/version, row/table/purpose tampering, key-version mismatch, rewrap, no plaintext fallback, personal-versus-organization selection, and canary secrets absent from `Debug`, `Display`, serde output, logs, audit records, validation errors, SDK errors, and mocked upstream errors.
4. **Outbound network policy:** numeric/alternate IP spellings, mixed DNS answers, DNS rebinding, redirects, userinfo, private-network opt-in, metadata/link-local always-blocked ranges, disabled proxies, timeout and response caps. Extend the SSRF dialer census for AI and MCP clients.
5. **Attachments:** authorization before multipart parsing and before byte reads, multipart/byte limits, filename/media-type validation, cross-chat attachment references, cross-owner deduplication resistance, encrypted round trips, download headers, and proof that query tokens are not accepted.
6. **Runs and streaming:** exact cursor resume, duplicate/out-of-order delivery, overflow/resync, drain, reconnect after revocation, HA pubsub loss with backup polling, worker lease expiry/fencing, idempotent retry, cancellation, malformed upstream streams, and secret-free event payloads.
7. **MCP and OAuth:** mock Streamable HTTP JSON and SSE responses, tool allowlisting, bounded tool results, static-header redaction, OAuth state/PKCE binding, callback replay, redirect URI pinning, token refresh, disconnect, and no cross-user token use.
8. **Clients and UI:** Rust route-contract tests against mock servers, multipart/raw-byte/stream decoding; TypeScript parser/reconnect tests, organization/user cache isolation, sanitized Markdown/XSS cases, and component tests for loading/error/empty/reduced-motion and keyboard behavior. Run the existing OpenAPI inventory and generation checks only during the later implementation phase.

## 8. Phased, independently implementable vertical slices

Effort is relative (`1` smallest, `5` largest), not a calendar commitment. Each slice must land with its focused tests and real behavior; it must not leave a route stub for a later slice.

| # | Slice | Dependencies | Effort | Completion condition |
|---|---|---|---|---|
| 1 | Versioned DTO and route-namespace foundation | None | 1 | New DTO module, version/validation rules, resource constants, and contract tests; no routes mounted yet. |
| 2 | Durable schema and store traits | 1 | 3 | Forward migration, Postgres/in-memory stores, transaction and organization-isolation tests. |
| 3 | RBAC, owner floors, ACLs, and probes | 2 | 3 | New resources/actions/scopes, probe facts, ACL validation/mutations, and full tenant matrix. |
| 4 | AI provider metadata and encrypted credentials | 2, 3 | 4 | Provider CRUD/model allowlist, encrypted organization and personal credentials, redaction and rotation tests. |
| 5 | Chat CRUD, messages, and ACL | 2, 3, 4 | 3 | Real chat/message reads and revision-checked mutations with tenant tests. |
| 6 | Authenticated encrypted attachments | 5 | 3 | Bounded upload, metadata, authenticated download, encryption and transfer security tests. |
| 7 | Chat run worker and replayable streaming | 4, 5, 6 | 5 | Leased runs, normalized provider events, SSE/JSON/WS replay, interruption, HA and cancellation tests. |
| 8 | User and organization skills | 2, 3 | 4 | Skill CRUD, ACL, settings/preferences, content validation, and isolation tests. |
| 9 | MCP configuration and static credentials | 2, 3, 4 | 4 | Server CRUD/ACL, encrypted headers, safe outbound configuration validation. |
| 10 | MCP tools and OAuth lifecycle | 9 | 5 | Tool discovery/calls, per-user OAuth state/tokens, safe streaming and replay tests. |
| 11 | Rust and TypeScript SDK integration | 4–10 | 3 | Typed clients for mounted routes, raw transfer and streams, generated-contract updates and client tests. |
| 12 | Accessible Svelte vertical UI | 11 | 5 | All listed routes/components, query invalidation, accessible states, reduced motion, and UI tests. |
| 13 | Final HA, retention, rewrap, and security hardening | 7–12 | 3 | Rewrap/retention sweeps, graceful drain, security census/grep gates, full offline regression pass. |

### License-sensitive behavior and independence

Both `/home/will/git/libredev/LICENSE` and `/home/will/git/coder/LICENSE` are AGPL-3.0-only. AGPL network copyleft and source obligations make provenance important, and the requested independence constraint is stricter than mere license compatibility. The implementation must therefore:

- treat Coder's Go handlers, registrations, SDK types, SQL, tests, generated OpenAPI artifacts, and UI as behavioral references only—not source to copy, adapt, or generate from;
- use LibreDev's own route names, DTOs, schema, stores, adapters, protocols, tests, and branding;
- implement MCP, OAuth, SSE, and WebSocket behavior from their public standards and LibreDev's existing architecture rather than Coder implementation details;
- preserve LibreDev's AGPL notices and obtain legal review for any future third-party code or compatibility layer. No enterprise-only Coder behavior or hosted gateway/spend code is needed for this vertical.

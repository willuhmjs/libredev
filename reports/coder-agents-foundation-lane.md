# Coder Agents foundation lane (slice 1A)

## Status and scope

Implemented the independent, schema-only DTO and route-namespace foundation in
`crates/libredev-types/src/coder_agents.rs`. This is not a mounted API slice:
there are no routes, endpoint stubs, stores, migrations, probes, clients,
network behavior, generated files, commits, deployments, or live-system calls.

The documentation-only namespace constant is:

```text
/api/v1/coder-agents/v1
```

No `/api/v2` alias or compatibility field is defined.

## DTO inventory

### Shared

- `CoderAgentPage<T>` with `schema_version`, `items`, and `next_cursor`.
- Nested ACL projections: `AclGrant`, `AclView`, `AclMutationGrant`, and
  `AclMutation`. ACL action strings remain open for the later RBAC vocabulary.
- `ChatEventFrame` is the versioned normalized stream envelope.

### Provider

- Responses/projections: `AiProvider`, `AiProviderModel`,
  `AiProviderCredentialSummary`, and `UserAiProviderCredentialSummary`.
- Requests: `CreateAiProvider` and `UpdateAiProvider`.
- Write-only credentials: `CredentialWrite`, `WriteOnlySecret`, and
  `WriteOnlyHeaderMap` (the latter is shared with MCP).
- Wire enums: `AiProviderType` and `CredentialKind`.

### Chat

- Responses/projections: `Chat`, `ChatMessage`, `ChatRun`, `ChatEventFrame`,
  `ChatAclView`, and `ChatAttachment` (transfer projection listed below).
- Requests: `CreateChat`, `UpdateChat`, `CreateChatMessage`,
  `UpdateChatMessage`, and `ChatAclMutation`.
- Wire enums: `ChatStatus`, `ChatMessageRole`, `ChatRunStatus`, and
  `ChatEventKind`.

### Transfer

- `ChatAttachment` contains metadata only.
- `AttachmentUploadReceipt` contains the attachment projection and duplicate
  marker. Raw download bytes intentionally have no JSON DTO.

### MCP

- Responses/projections: `McpServer`, `McpTool`, `McpToolCallResult`,
  `McpCredentialSummary`, `McpOAuthStatus`, and `McpServerAclView`.
- Requests: `CreateMcpServer`, `UpdateMcpServer`, `McpToolCallRequest`,
  `McpServerAclMutation`, and write-only `McpCredentialWrite`.
- Wire enums: `McpTransport`, `McpToolResultKind`, and
  `McpOAuthConnectionStatus`.

### Skills

- Responses/projections: `UserSkill`, `OrganizationSkill`, `SkillSettings`,
  `SkillPreference`, `OrganizationSkillAclView`, and the shared ACL projections.
- Requests: `CreateUserSkill`, `UpdateUserSkill`, `CreateOrganizationSkill`,
  `UpdateOrganizationSkill`, `UpdateSkillSettings`, `UpdateSkillPreference`,
  and `OrganizationSkillAclMutation`.

All resource and operation envelopes carry `schema_version: 1`; decoding
missing or unsupported versions is rejected, and serializing an invalid
in-memory version fails. Request DTOs use `deny_unknown_fields`, including
nested ACL mutation grants. Response DTOs are explicit allow-listed
projections with defaulted optional additions. IDs, timestamps, durations,
empty collections, revisions, and unknown enum fallback follow the vertical
plan. Credential values are zeroizing write-only wrappers with redacted
`Debug`/`Display`; serde serialization of credential DTOs and secret wrappers
returns an error rather than emitting a secret.

## Registration

- `crates/libredev-types/src/lib.rs`: added `pub mod coder_agents;` and the
  module's glob re-export, matching the existing type-catalog convention.
- `crates/libredev-types/src/openapi.rs`: imported and registered the new DTO
  and enum schemas, including concrete page instantiations for chats, chat
  messages, providers, MCP servers, user skills, organization skills, and chat
  attachments. Generic page schema keys use names such as
  `CoderAgentPage_Chat`.
- No path or operation was registered. `openapi.json`, `types.gen.ts`, the site
  generator, and all other generated artifacts were left untouched.

## Contract tests

`crates/libredev-types/tests/coder_agents.rs` covers:

- required v1 versioning and rejection of missing/unsupported versions;
- strict unknown fields at outer and nested request layers;
- empty versioned pages with `items: []` and `next_cursor: null`;
- `expected_revision`/`revision`, UUID, RFC 3339 timestamp, and `_ms` shapes;
- unknown fallback for every new wire enum and nested event payloads;
- credential canary absence from `Debug`/`Display`, serialization failure, and
  metadata-only public credential summaries;
- schema registration without mounted vertical routes or `/api/v2` paths.

## Verification

- `cargo test -p libredev-types --all-features` — passed: 80 tests plus doc-tests.
- `cargo test -p libredev-types --no-default-features` — passed: 74 tests plus
  doc-tests.
- `cargo fmt -p libredev-types -- --check` — passed.
- `git diff --check` for the registered existing files — passed.
- `cargo clippy -p libredev-types --all-features --all-targets` — the new module
  has no remaining warnings; two pre-existing warnings remain in `apps.rs` and
  `builds.rs`.

## Explicit deferred handoff and remaining dependencies

This lane deliberately does **not** implement the RBAC/store portions of the
larger plan. The following remain dependencies of later slices:

1. Add the vertical resource constants (`coder_chat`, `coder_attachment`,
   `ai_provider`, `mcp_server`, and `coder_skill`) and their probes in the
   shared-authorization/RBAC slice; do not treat the DTO module as their
   implementation.
2. Add the `Run`/`ReadSecret` action mappings, PAT scope mappings, owner floors,
   ACL validation, and tenant-isolation tests in the later RBAC slices. ACL
   action strings in these DTOs are intentionally not a substitute for that
   work.
3. Add forward migrations, durable stores, transactional revision checks,
   organization isolation, encrypted credential/attachment storage, and run /
   event persistence in the durable store slices.
4. Mount real routes only when their behavior is ready; add provider/chat/MCP/
   skill handlers, authentication/authorization probes, and network adapters in
   their respective vertical slices.
5. Add Rust/TypeScript clients, UI, and generated contract artifacts only after
   the corresponding routes are mounted. No endpoint stubs are provided by
   this foundation.

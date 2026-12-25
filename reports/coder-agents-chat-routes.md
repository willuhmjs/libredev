# Coder Agents chat CRUD, messages, and ACL routes (gate 168 / slice 5)

## Status and scope

**WRITE ONLY / VALIDATION-PENDING / NOT CLEARED.** This lane implements the
slice-5 chat HTTP surface on top of the existing durable store, RBAC probes,
owner floors, ACL helpers, and PAT scope intersection. It does not implement a
run worker, provider adapter, replay stream, attachment transfer, MCP, skills,
SDK/Svelte surface, retention, or rewrap behavior.

No cargo/rustc/pnpm commands, tests, builds, compilation, generators,
formatters, migrations, network/live-system access, commits, pushes, deploys,
or OpenAPI/SDK generation were run. All tests listed below were **written but
not run**. No generated, Cargo, migration, xtask, surface, ledger,
`FEATURES_IMPLEMENTED.md`, or `continue.md` files were edited.

The gate-159 provider implementation in `coder_agents/routes.rs` was left
unchanged. The new chat router is merged beside it in `router.rs`; provider
list/cursor/organization-slug and personal-credential behavior therefore keeps
its existing implementation and cursor key domain.

## Mounted HTTP contract

All paths below are relative to `/api/v1` and are mounted by
`crates/libredev-server/src/coder_agents/chat_routes.rs`.

| Method | Path | Request and success response |
|---|---|---|
| `GET` | `/coder-agents/v1/chats?organization_id=<uuid-or-slug>&limit=<n>&cursor=<opaque>` | Bounded, visibility-filtered `CoderAgentPage<Chat>`; default limit 50, range 1–100. |
| `POST` | `/coder-agents/v1/chats` | `CreateChat`; returns `201` with the public `Chat` projection. |
| `GET` | `/coder-agents/v1/chats/by-workspace?organization_id=<uuid-or-slug>&workspace_id=<uuid>&limit=<n>&cursor=<opaque>` | Bounded `CoderAgentPage<Chat>` for one same-organization workspace, with the same limit defaults/range. |
| `GET` | `/coder-agents/v1/chats/{chat_id}` | Public `Chat`. |
| `PATCH` | `/coder-agents/v1/chats/{chat_id}` | `UpdateChat` with `expected_revision`; returns the revised `Chat`. |
| `DELETE` | `/coder-agents/v1/chats/{chat_id}?expected_revision=<n>` | Revision-checked soft delete; returns the deleted public `Chat` projection with its new revision. |
| `GET` | `/coder-agents/v1/chats/{chat_id}/acl` | `ChatAclView` containing only principal IDs/action strings and the chat revision. |
| `PATCH` | `/coder-agents/v1/chats/{chat_id}/acl` | Full `ChatAclMutation` replacement with `expected_revision`; returns the revised `ChatAclView`. |
| `GET` | `/coder-agents/v1/chats/{chat_id}/messages?limit=<n>&cursor=<opaque>` | Bounded `CoderAgentPage<ChatMessage>` in ascending `message_number` order; default limit 50, range 1–100. |
| `POST` | `/coder-agents/v1/chats/{chat_id}/messages` | `CreateChatMessage`; returns `201` with a user-role `ChatMessage`. No AI/run request is made. |
| `PATCH` | `/coder-agents/v1/chats/{chat_id}/messages/{message_id}` | `UpdateChatMessage` with `expected_revision`; returns the revised `ChatMessage`. Only user messages are editable, and an active queued/running run conflicts with the edit. |

`by-workspace` is registered before the wildcard chat route. No Coder `/api/v2`
aliases, run/interrupt/event/attachment/MCP/skill routes, or placeholder `501`
handlers were added. Unknown path IDs use the same non-leaking 404 posture as
unknown rows.

### Pagination and cursors

- Chat candidates are ordered by `(created_at ASC, id ASC)` and filtered by
  current chat **and linked-workspace** read authority before page slots are
  assigned. Denied rows do not consume slots or cause a non-null cursor.
  Candidate scans are bounded to 100 rows; store batches accept 1–256 rows.
- `next_cursor` is present only when another currently readable row exists.
  Chat cursors are canonical unpadded base64url, HMAC-SHA256 authenticated,
  versioned values binding the organization, optional workspace filter,
  exact timestamp, and chat UUID. Message cursors bind organization, chat,
  and the strict `message_number > cursor` position. Cursor decoding is
  length-bounded and rejects malformed, non-canonical, tampered, wrong-org,
  wrong-workspace, and wrong-chat values with a sanitized 400.
- Collection organization resolution matches gate 159: UUIDs take precedence;
  otherwise a live canonical `organizations.name` slug is accepted
  case-insensitively (1–64 ASCII letters/digits/`-`/`_`). Unknown/non-member
  organizations are 404, malformed slugs are 400, and ambiguous live slugs are
  409. Membership and workspace readability are checked before cursor details
  are accepted. Cursor possession is not an authorization grant; every page
  re-resolves the actor and every row.
- Message history fetches `limit + 1` rows (at most 101), truncates to the
  requested limit, and emits a cursor only for a real following row. Empty
  pages use `items: []` and `next_cursor: null`.

## DTO and validation contract

Existing versioned DTOs are reused; no shared DTO or generated schema file was
changed. Request DTOs retain `schema_version: 1` and `deny_unknown_fields`.
The route and both store backends enforce these additional bounds rather than
silently truncating input:

- Chat title: non-blank, at most **256 Unicode scalar values**, no control
  characters. Model ID: 1–256 non-whitespace/non-control characters.
- Provider selection requires a live same-organization provider, provider
  `read` authority, an enabled provider, and an allowed model. A non-empty
  provider allowlist is enforced; the existing empty-allowlist behavior remains
  unrestricted for compatibility with the durable store lane.
- Message content: non-blank UTF-8, at most **65,536 bytes**, with controls
  rejected except tab, LF, and CR. Attachment and skill ID lists each allow at
  most **64 unique, non-nil UUIDs**. Existing store reference checks still
  require attachments to belong to the same chat/org and skills to be
  same-org or the actor's own personal skills.
- ACL replacement allows at most **128 grants per principal kind**, unique
  non-nil principals, and unique non-empty action lists drawn only from chat
  `read`, `update`, `run`, and `delete`. `create`, `share`, and `read_secret`
  are never peer-grantable. Empty replacement documents are valid and remove
  all ACL grants.
- Chat/message/ACL mutations are revision checked. Invalid JSON, unknown
  fields, unsupported schema versions/enums, malformed queries, invalid
  revisions, and bound violations receive sanitized 400 responses; stale
  revisions receive 409 without echoing request content.

## RBAC, tenancy, and denial behavior

- Every handler uses `AuthContext`; no user ID is accepted as a substitute for
  the authenticated actor. Collection routes require a live explicit
  organization and membership (or the existing deployment-owner exception), and
  by-ID routes recheck the live organization and current membership on every
  request. Membership removal therefore revokes access even if an owner floor
  or old ACL entry remains.
- Chat reads require chat `read` and, when linked, workspace `read`. Chat
  mutations require the requested chat action (`update`, `delete`, or `share`)
  and linked-workspace `update`. As in the existing provider route gate, a
  held write action is sufficient for that write; read is not silently added
  as another prerequisite. Read-only shares cannot post/edit messages or run a
  model. Message posting/editing uses chat `update`, not `coder_agents:run`.
- Chat creation uses the vertical `authorize_create` gate and
  `coder_agents:create`; any concrete resource allow-list is refused for new
  chat creation. Provider selection additionally requires provider `read`.
  Linked creation requires workspace `update`. Existing-resource operations
  intersect roles/owner floors/ACLs with the PAT's action and concrete-ID
  allow-list across chat, provider, and workspace checks. Malformed raw
  resource entries fail closed. The existing catalog has no separate chat
  `delete`/`share` scope literal, so those actions still require a derived
  credential scope that permits the action (normally `libredev:all`); `update`
  alone is not silently widened.
- `GET .../acl` uses chat/workspace read authority. `PATCH .../acl` requires
  chat `share` and linked-workspace `update`, checks that every retained grant
  action is already held by the caller (no escalation), and calls the existing
  `principal_is_eligible` substrate for every retained user/group principal.
  Unknown, suspended, deleted, and cross-organization targets receive one
  non-leaking validation response. Share authority is never transitively
  granted by an ACL edit.
- Unknown, soft-deleted, cross-organization, and unauthorized IDs return the
  same 404 shape. A caller who can read the chat and linked workspace but lacks
  the requested mutation receives 403. List endpoints omit denied rows rather
  than revealing their existence. Message IDs are always resolved beneath the
  authorized parent chat and organization.
- No handler returns lease tokens, provider credential plaintext/ciphertext,
  attachment bytes/ciphertext, OAuth material, or raw upstream data. Chat and
  message responses use the existing explicit public DTO projections; message
  attachment/skill references are IDs only. Audit additions contain actor,
  request, organization/chat/workspace/message IDs, action, and revision only,
  never title/message content, ACL content, credentials, or ciphertext.

## Store contract and migration review

`CoderAgentStore` now has these bounded/read projections (all IDs are UUIDs
and all limits are `usize`):

```text
list_chats_batch(organization_id, workspace_id: Option<Uuid>,
                 after: Option<ChatCursor>, limit)
  -> Result<Vec<Chat>, StoreError>
get_chat_acl(organization_id, chat_id)
  -> Result<Option<ChatAclView>, StoreError>
list_messages_batch(organization_id, chat_id,
                    after: Option<u64>, limit)
  -> Result<Vec<ChatMessage>, StoreError>
```

`ChatCursor` carries `(created_at, id)`. Postgres uses static runtime SQL
with live-row, organization, optional-workspace, and strict keyset predicates;
the in-memory backend applies the same ordering, filtering, limits, and
missing-parent behavior. Existing transactional chat/message/event writes are
retained. Chat/model/message/ACL validation is applied at both HTTP and store
boundaries, and message edits check role and active-run state while holding
the existing chat lock/transaction.

**No essential migration blocker was found.** Existing migration `0050`
already provides `coder_chats`, `coder_chat_messages`, their revisions, ACL
JSONB, per-chat message numbers, and the run/reference tables needed by this
slice. No migration was edited or added. The new input/page bounds are enforced
at the route and store boundaries; this report does not claim new database
`CHECK` constraints.

## Tests written but NOT run

### `crates/libredev-server/tests/coder_agents_chat_store.rs`

- `chat_and_message_batches_are_bounded_ordered_and_tenant_scoped` — chat and
  message first/middle/last batches, workspace filters, cross-tenant isolation,
  cursor-position survival after deletion, store limit errors, invalid message
  DTOs, and reference/duplicate bounds.
- `chat_model_acl_and_message_edit_guards_hold_at_the_store_boundary` — model
  allowlist and empty-allowlist compatibility, revision conflicts, active-run
  edit fencing and post-run editing, ACL vocabulary/duplicate rejection, and
  cross-org ACL reads.

### `crates/libredev-server/tests/coder_agents_chat_pg.rs`

- `chat_crud_messages_acl_revisions_and_existence_hiding` — authentication,
  create/read/update/delete, revisions, message post/list/edit, ACL read/write,
  owner/member/outsider 403-versus-404 behavior, and audit redaction.
- `member_writes_require_chat_and_linked_workspace_acl` — independent
  chat/workspace read/write ACLs, write-only workspace behavior, unlinked
  member writes, inert cross-org ACL entries, and membership revocation.
- `chat_and_message_pagination_are_bounded_filtered_and_cursor_bound` — stable
  chat/message pages, RBAC filtering before pagination, limit/query errors,
  slug resolution, cursor tampering and org/workspace/chat binding, and valid
  workspace keyset continuation.
- `pat_scopes_and_resource_allowlists_cap_every_chat_and_workspace_check` —
  read/update/create/run ceilings, restricted-create refusal, malformed PATs,
  concrete chat IDs, and linked chat+workspace ID intersection.
- `invalid_dtos_bounds_acl_validation_and_message_edit_conflicts_are_sanitized`
  — unknown/missing fields and versions, title/model/content/reference bounds,
  malformed JSON redaction, revision/query errors, cross-chat and non-user
  message edits, and invalid/cross-org ACL replacements.
- `secrets_stay_out_of_chat_projections_and_provider_routes_regress_cleanly` —
  sealed provider/attachment/lease canaries, secret-free chat/message/ACL and
  audit projections, provider credential redaction, gate-159 provider slug and
  cursor pagination, personal-credential routing, and full-router mounting.

## Handoffs

1. The surface owner must classify the six new paths (eleven operations) and
   their exact query/body/response rows in the OpenAPI inventory and xtask
   surface table, then perform the separately authorized generated-contract
   update. No
   inventory, surface, generated OpenAPI, or generated TypeScript file was
   edited here.
2. Slice 7 remains responsible for run creation/workers/provider adapters,
   interruption, and SSE/JSON/WebSocket replay. Slice 6 remains responsible for
   attachment upload/download; slices 8–10 remain responsible for skills/MCP;
   slices 11–12 remain responsible for SDK/Svelte integration; slice 13 remains
   responsible for retention/rewrap/hardening.
3. A validation owner should compile and run the two new focused test targets,
   existing coder-agents store/RBAC/provider targets (especially gate-159
   pagination), formatting/lint checks, and the classified OpenAPI inventory.
   No result is claimed here.

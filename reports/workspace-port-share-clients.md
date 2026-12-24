# Workspace port-share first-party clients/UI lane

Scope: first-party typed clients and dashboard UI for the delivered workspace
port-share routes — `GET|POST /workspaces/{workspace_id}/port-shares` and
`DELETE /workspaces/{workspace_id}/port-shares/{agent_name}/{port}` (mounted in
`crates/libredev-server/src/apps/mod.rs`). Shared DTOs, Rust SDK methods,
Svelte API/query modules, per-port controls in `ports-panel.svelte`, and the
lane tests. No server handler, store, or response shape was touched.

## Wire contract preserved, not normalized

The server view struct `store::PortShareView`
(`crates/libredev-server/src/apps/store.rs:714-722`) is
`#[serde(rename_all = "camelCase")]` and the pg contract test
`crates/libredev-server/tests/apps_crud_pg.rs:841-852`
(`port_share_crud_and_foreign_agent_guard`) pins the camelCase keys
(`workspaceId`, `agentName`, `shareLevel`). This lane deliberately mirrors
that *current* shape verbatim in every consumer and records it as a known
deviation from the spec 16 snake_case rule. A rename is an atomic
server+SDK+dashboard+OpenAPI contract migration, never a silent client-side
normalize. The pinned literal is duplicated as a decoy-breaker in
`libredev-types/src/port_shares.rs` (`PINNED_VIEW`), in the wiremock tests in
`libredev-client/src/port_shares.rs`, and in `site/src/lib/api/ports.test.ts`
(`pinnedShare`).

The opposite spelling is equally pinned: the POST body is snake_case
(`agent_name`, `port`, `share_level`, optional `protocol`) because the server
decoder `handlers::PortShareBody` uses `deny_unknown_fields`. Omitted
`protocol` serializes as absent (never `null`), which the server defaults to
`http`.

## Behavior the clients document and the server enforces

Verified against `crates/libredev-server/src/apps/handlers.rs`:

- Mutation is `POST` (insert-or-replace over the agent/port triple, answered
  `201`); there is no PUT on this surface, and no client issues one.
- Ports `0..=8` and `> 65_535` are rejected (9 is the admitted boundary).
- `share_level` `owner` is rejected — a share only delegates access the
  caller already controls — so the delegable vocabulary is
  `authenticated`/`organization`/`public`; `unknown` decodes tolerantly but
  is never offered as a write choice.
- Levels beyond the workspace template's `max_port_sharing_level` cap are
  rejected; the panel reads the cap through the template query, explains it
  with the shared `portShareCapExplanation`, offers only levels within it,
  and says so plainly when the template is unreadable (the server still
  enforces on save).
- `protocol` is validated `http`/`https`; that is the share's app-route
  protocol label, unrelated to the TCP-only listening-ports/forwarding
  surface, which shares no DTO with this one.
- RBAC: list requires workspace `read`, writes require `update`;
  cross-org/unseen workspaces answer the existence-neutral 404, same-org
  non-writers 403. Existing coverage: `apps_crud_pg.rs` pins org-read-cannot-
  write, cross-org denial, foreign-agent refusal, owner refusal, reserved
  ports, and the connect-gated host-token behavior.

## Files

Owned/added by this lane:

- `crates/libredev-types/src/port_shares.rs` — shared `PortShare` (camelCase
  view) + `PortShareRequest` (snake_case body) DTOs with wire-golden tests.
- `crates/libredev-types/src/lib.rs` — `pub mod port_shares;` + glob re-export
  only.
- `crates/libredev-client/src/port_shares.rs` — typed
  `list_port_shares`/`upsert_port_share`/`delete_port_share` with agent-name
  path encoding, plus wiremock route-contract tests: exact GET/POST/DELETE
  paths under `/api/v1`, POST-not-PUT, snake_case body assertions, camelCase
  decoding, 400 validation and 403/404 RBAC/cross-org envelope decoding.
- `crates/libredev-client/src/lib.rs` — `pub mod port_shares;` only.
- `site/src/lib/api/ports.ts` — port-share fetch functions
  (`listPortShares`/`upsertPortShare`/`deletePortShare`), delegable-level
  vocabulary, share key/lookup helpers, and the contract docs; lives beside
  the listening-ports surface it must not be conflated with.
- `site/src/lib/api/queries/ports.ts` — `portSharesKeys`,
  `portSharesQueryOptions`, and upsert/delete mutation options. Upsert
  invalidates the workspace list `onSuccess` (the server owns list order);
  revoke invalidates `onSettled` so a racing 404 (already-revoked row) still
  settles a drifted list instead of stranding a stale row.
- `site/src/lib/components/ports-panel.svelte` — per-port controls: list,
  create (agent/port/level/protocol), change level/protocol per row via the
  same POST, revoke behind an accessible `role="alertdialog"` confirm
  (one row at a time, cancel path, pending states per row), template-cap
  explanation row, pending/permission/error/empty list states, and mutation
  errors surfaced with their field validations. The intro text now states
  explicitly that port visibility is *not* the workspace collaborator ACL,
  and the misleading `settings/sharing` collaborator-ACL link is not present
  (pinned by `ports-panel.test.ts`).
- `site/src/lib/api/ports.test.ts`, `site/src/lib/api/queries/ports.test.ts`,
  `site/src/lib/components/ports-panel.test.ts` — route exactness (POST
  mutation, DELETE coordinate encoding), camelCase view pins, snake_case
  bodies, CSRF, denial/validation codes, missing-id refusal, invalidation on
  settle, and the UI-state/confirmation/link-removal contracts.
- `reports/workspace-port-share-clients.md` — this report.

Deliberately untouched: `crates/libredev-server/src/apps/{handlers,store,mod}.rs`
response shapes, `crates/libredev-types/src/openapi.rs`, the OpenAPI
surface/inventory and `openapi.json`, `site/src/lib/api/types.gen.ts` and
other generated files, and unrelated client/sitemap sections. `utoipa` schema
derives are feature-gated in the new types module but **registration into the
openapi module is left to the surface owner**.

## Validation status

This lane is write-only: everything above is code and tests that HAVE NOT
BEEN COMPILED OR RUN. Required validation before merge:

- `cargo test -p libredev-types` (view/request golden tests).
- `cargo test -p libredev-client` (route contracts incl. RBAC decoding).
- `pnpm --dir site exec vitest run src/lib/api/ports.test.ts src/lib/api/queries/ports.test.ts src/lib/components/ports-panel.test.ts`.
- `pnpm --dir site check` (Svelte/type check of the panel wiring).
- `cargo test -p libredev-server --test apps_crud_pg port_share_crud_and_foreign_agent_guard`
  to confirm the pinned camelCase contract this lane mirrors is unchanged.
- Surface-owner follow-up: register `PortShare`/`PortShareRequest` in
  `libredev-types/src/openapi.rs` and regenerate the OpenAPI surface; the
  camelCase view keys should be documented as a deliberate exception there
  too.

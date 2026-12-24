# Workspace-proxy PATCH lane (metadata update + explicit token rotation)

Follow-up to `workspace-proxy-lane.md`: adds the reviewed `PATCH
/workspaceproxies/{id|name}` verb to the delivered management surface, a
lane-owned typed client module, and dashboard edit/rotate workflows. The
registration plane, the create/delete lifecycle, and the region failover
path were left behaviorally untouched (and are pinned as such below).

## Owned surface

- `crates/libredev-types/src/workspace_proxies.rs`:
  - `UpdateWorkspaceProxy` — every field optional and
    `skip_serializing_if`; absent means keep. Editable: `display_name`,
    `icon`, `wildcard_hostname`, `heartbeat_ttl_seconds`, `region_id`.
    `name` is immutable (selector/audit identity); `endpoint_host`,
    `wss_path`, `stun_port`, `version` are daemon-owned registration
    facts and are not accepted. `rotate_token: bool` (default `false`,
    never serialized when false) is the explicit rotation verb.
  - `UpdatedWorkspaceProxy { proxy, token: Option<String> }` — `token` is
    `skip_serializing_if = "Option::is_none"`, so a metadata-only response
    carries **no token key**; custom `Debug` redacts it.
  - Unit tests pin: empty-body default (rotation never implicit),
    diff-serialization (absent fields are absent keys), token-once
    serialization, Debug redaction.
- `crates/libredev-server/src/workspace_proxy/mod.rs`:
  - Route: `.route("/workspaceproxies/{proxy}", get(detail).patch(update)
    .delete(remove))` — one line, same path pattern (no new path params).
  - `update` handler: validates the change-set **before** opening the
    transaction (`parse_update` shares create's bounds: TTL 10..=3600,
    `region_id >= 2`, hostname/icon rules; empty change-set without
    rotation is 400 `field: "body"`; a body of only-unknown fields like
    `name` degrades into the same 400, it never edits). Row addressed via
    the same selector funnel, `require(&authz, Action::Update, Some(id))`
    (deny on unreadable row = 404, readable row without the verb = 403).
  - Rotation: credential minted **before** the tx (provisioner-key
    precedent), row `SELECT token_id ... FOR UPDATE` serializes concurrent
    rotations and yields the dying credential's `public_id`, one UPDATE
    with `COALESCE` binds swaps metadata + `token_id`/`hashed_secret`
    together, audit via `record_tx_or_record`, commit, `refresh_regions`.
    The old credential dies at commit because the plane resolves rows by
    the replaced `token_id` (uniform 401); a rolled-back rotation never
    persists the pre-minted bytes.
  - Audit (`AuditAction::Write` — there is no `Update` variant): only
    **actually changed** fields enter the before/after snapshots; rotation
    adds `public_id` old/new (tracked, not secret) and the `hashed_secret`
    presence sentinel (Hashed rule renders `{secret: true}` only — bytes
    never enter the trail). An all-equal PATCH is a legal 200 that audits
    nothing (transitions, not touches — plane precedent).
  - Error mapping: region unique-index conflict → 409; `token_id`
    collision (base62 mint collision, not operator input) → 500 +
    `tracing::error!`, never a 409.
  - Unit tests pin `parse_update` refusals and bounds.
- `crates/libredev-server/src/workspace_proxy/store.rs`: `ProxyUpdate` +
  `fetch_token_id_for_update` + `update_proxy` (single UPDATE, `RETURNING`
  is the same closed 16-field browser-safe projection with derived
  `status`, so a shortened TTL/region change reflects honestly at the next
  read); `TOKEN_INDEX` constant. No migration needed (0044 already has
  `token_id`/`hashed_secret`/`updated_at`).
- `crates/libredev-server/src/audit/diff.rs`: `heartbeat_ttl_seconds`
  added to `WORKSPACE_PROXY_FIELDS` (tracked) so TTL retunes are visible
  in the trail; no rule changes.
- `crates/libredev-client/src/workspace_proxy.rs` (new, lane-owned module;
  `lib.rs` gained one `pub mod` line — `endpoints.rs` untouched): `impl
  Client` methods `workspace_proxies`, `workspace_proxy`,
  `create_workspace_proxy`, `update_workspace_proxy`,
  `rotate_workspace_proxy_token` (PATCH sugar: `{"rotate_token": true}` and
  nothing else), `delete_workspace_proxy`; selectors are percent-encoded
  into the path segment. The `me/*` plane is deliberately **not**
  client-exposed (it authenticates with the `ldv_px_` credential, never a
  user token).
- Site: `site/src/lib/api/workspace-proxies.ts` gained
  `UpdateWorkspaceProxyRequest` / `UpdatedWorkspaceProxy` /
  `updateWorkspaceProxy` / `rotateWorkspaceProxyToken`;
  `(app)/workspaceproxies/+page.svelte` gained an accessible **Edit
  dialog** (prefilled, sends a changed-fields-only diff, refuses a no-op
  client-side, inline `role="alert"` errors, loading state) and a
  **Rotate-token confirmation dialog** (destructive, names the
  consequence), reusing the one-time token panel (same component state as
  create, never cached) with rotation framing.

## Tests delivered

- `cargo test -p libredev-server --test workspace_proxy_pg` — **7 passed**
  (3 prior + 4 new):
  - `patch_updates_metadata_and_rotates_the_credential_transactionally` —
    metadata response keys pinned to `["proxy"]` (no token), row shape
    pinned closed, `/regions` wildcard converges immediately; rotation
    response keys pinned to `["proxy","token"]`; stored `token_id`/hash
    swapped (new verifies, old does not); old token uniform-401 on
    heartbeat **and** register immediately, new token live immediately and
    answers the PATCHed TTL; audit rows describe old/new fields, name both
    `public_id` segments, mark `hashed_secret` presence-only, and neither
    secret string appears in the serialized trail.
  - `patch_conflicts_roll_back_and_only_commits_refresh_the_regions` — a
    `{region_id: taken, rotate_token: true}` body 409s as one unit: no
    token in the response, row bytes and id segment byte-identical, old
    credential still heartbeats, relay map untouched, **no audit row**; a
    committed re-pin moves the region in the map and `/regions` at once.
  - `patch_refuses_empty_and_bad_bodies_without_touching_the_row` — 8
    refusal cases pin the `validations[0].field` (`body` × 3 — including
    `{"name": "renamed"}` proving the name is not editable —,
    `heartbeat_ttl_seconds` × 2, `region_id`, `icon`, `hostname`), the row
    byte-stable after all of them, and the same-value PATCH audited as
    nothing.
  - `patch_requires_a_site_update_grant` — 404s hide existence from
    ungranted/cross-org actors, org-level `update` grants never fire,
    site `read` alone yields 403 (also for `rotate_token`, with the live
    credential provably untouched), site `update` opens the write but not
    the delete.
- `cargo test -p libredev-client` — **all green**, including new
  `tests/workspace_proxy_contracts.rs` (**4 passed**): PATCH sends only
  present keys, token decodes once (`None` otherwise, `Debug`-redacted),
  rotation body pins to exactly `{"rotate_token": true}`, selector
  percent-encoding, 400 envelope validation decode.
- `cargo test -p libredev-types --lib` — **40 passed** (3 new
  `workspace_proxies` DTO pins).
- `cargo test -p libredev-server --lib workspace_proxy` — **11 passed**
  (`parse_update` unit tests); `--lib audit` — **35 passed** (tracked-field
  addition breaks nothing); `--test security_properties` — **27 passed**
  (proxy credential scoping intact).
- Site: `npx vitest run` on the two owned files — **14 passed** (7 API
  wire-contract incl. diff-body and rotate-only body; 7 route-contract
  incl. new pins: PATCH is diff-only, rotation is a confirmed verb, the
  rotated token rides the same one-time state). `eslint` clean on all four
  owned site files; `prettier --check` clean on all four; `svelte-check`:
  **0 errors**.
- Formatting: `rustfmt` clean on all owned Rust files (server
  `mod.rs`/`store.rs`, client module + contract test, types); the earlier
  `UpdateFields: Debug` compile blocker (E0277 via `expect_err`) was fixed
  with a `#[derive(Debug)]`.

## Handoffs (not done here by lane rules)

1. **OpenAPI surface lane** — the gate `openapi_inventory::
   every_mounted_route_is_in_snapshot` is red and will stay red until the
   snapshot is regenerated. Precise state of play:
   - Today it fails **before** reaching the diff on a *different* lane's
    gap: `github_auth/handlers.rs::github_routes_with_db registers
    "/auth/github/login"` is unclassified in the MANIFEST (their lane owns
    that entry).
   - Once that lands, this lane's expected residual failure is exactly:
     `snapshot/mounted inventory drift … mounted but not in snapshot:
     ["PATCH /api/v1/workspaceproxies/{proxy}"]`.
   - Fix belongs to the surface lane: add the Op to
     `crates/xtask/src/surface.rs` after the `{proxy}` delete entry and
     regenerate (`cargo run -p xtask -- openapi --write`). Shape to add:
     ```rust
     Op {
         method: "patch",
         path: "/workspaceproxies/{proxy}",
         summary: "Update proxy metadata and/or rotate its credential (changed fields only; rotate_token returns the one-time token)",
         public: false,
         req: Req::Obj(&[
             opt("display_name", Ty::Str),
             opt("icon", Ty::Str),
             opt("wildcard_hostname", Ty::Str),
             opt("heartbeat_ttl_seconds", Ty::Int),
             opt("region_id", Ty::Int),
             opt("rotate_token", Ty::Bool),
         ]),
         ok: Success::json(
             "200",
             Res::Obj(&[req("proxy", Ty::Any), opt("token", Ty::Str)]),
         ),
         query: &[],
     },
     ```
     No MANIFEST change is needed here: `("workspace_proxy/mod.rs",
     "routes", Mount::Api("/api/v1"))` classifies the whole router fn and
     the scanner already knows `patch`.
2. **Admin CLI lane** — `libredev-cli/src/{lib,cli}.rs` untouched by
   design. Suggested surface (wire contracts already live in
   `libredev_client::Client`): `libredev workspace-proxies update <name>
   [--display-name] [--icon] [--wildcard-hostname] [--ttl] [--region-id]`
   (send only provided flags) and `libredev workspace-proxies
   rotate-token <name>` printing the one-time token with the same
   shown-once warning as `create`.

## External blockers / concurrent-lane state observed (not mine, untouched)

- `openapi_inventory::every_mounted_route_is_in_snapshot` — blocked first
  by the github lane's MANIFEST entry (see handoff), then by this lane's
  expected one-line drift until the surface lane regenerates. This lane
  must not edit `openapi.json`, `crates/xtask/src/surface.rs`, or the
  inventory test.
- `security_secret_inventory::every_secret_named_column_is_classified_in_the_inventory`
  — red on **other lanes'** new columns: `coder_attachments.key_version`,
  `coder_chat_runs.*`, `mcp_credentials.*`, `mcp_oauth_states.*`,
  `mcp_oauth_tokens.*`, `ai_provider_credentials.key_version`,
  `user_ai_provider_credentials.key_version` (their migrations need
  ALLOWLIST rationales). No `workspace_proxies` column is implicated.
- Transient whole-crate breakage from lane churn during this session
  (all self-resolved or owned elsewhere; none referenced this lane's
  files): templates autostop (`autostop_warn_ms`, `WarnAutostop`
  non-exhaustive), identity conversion (`super::cron`, missing
  functions), `external_auth::AgentCredentialRequest` private-visibility
  churn. The final verification round ran with the server lib compiling.
- Pre-existing (prior proxy lane) dead-code warning:
  `Fixture.other_organization_id` never read — left as-is, predates this
  change.

## Coordination notes

- Shared files touched, all additive: `crates/libredev-client/src/lib.rs`
  (one `pub mod` line), `crates/libredev-server/src/audit/diff.rs` (one
  tracked field), `workspace_proxy/{mod,store}.rs` (this module),
  `libredev-types/src/workspace_proxies.rs` (new DTOs in a file this lane
  family owns). `plane.rs`, migrations, `router.rs`, `meta.rs`, mesh,
  `authn/tokens.rs`, and every DO-NOT-EDIT target are untouched.
- RBAC vocabulary: the verb is the existing `Action::Update` → stored
  action string `"update"` on resource type `workspace_proxy` (site level);
  no new action or resource was introduced.

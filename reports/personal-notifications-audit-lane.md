# Personal notifications audit lane

## Owned changes

- `crates/libredev-server/src/git_ssh.rs` (personal scope gates on the self-addressed public-key GET/regenerate)
- `crates/libredev-server/src/backfill/notifications.rs` + `crates/libredev-server/src/backfill/mod.rs` (inbox gates, new inbox-wide mark-all and per-row read/unread routes)
- `crates/libredev-server/src/notify/handlers.rs` (personal gates on unread/preferences/custom; deployment-administration gate on pause, template-method routing, test delivery)
- `crates/libredev-server/src/webpush/routes.rs` (personal gates on config read and subscription/test mutations)
- `crates/libredev-server/tests/notify_pg.rs`, `tests/git_ssh_pg.rs`, `tests/webpush_routes.rs` (PAT credential-tier coverage), `tests/openapi_inventory.rs` (MANIFEST classification for the new router)
- `site/src/lib/api/notifications.ts`, `site/src/lib/api/queries/notifications.ts`, `site/src/lib/api/notifications.test.ts`, `site/src/routes/(app)/notifications/+page.svelte`
- this report

No authorization model/engine, authn core (scope catalog, contract, middleware, service), users/custom-roles/orgs/OAuth settings, prebuild/workspace, Rust client endpoint or type file, migration, or generated file (`openapi.json`, `types.gen.ts`) was edited. No commit, push, or deploy was performed.

## Authorization fixes

Every previously self-bypassing route now applies the credential-scope gate **before** any personal data is read or mutated. Self-addressed requests run through the engine's personal verbs (see "Personal-literal switch-over"); the owner-match early returns that used to skip the engine are gone from `authorize_public`, `authorize_preference`, and `authorize_webpush`. Foreign targets keep their existing gates and resource-RBAC checks (`user`, `notification_preference`, `webpush_subscription` with `.with_owner(target)`).

| Credential | personal reads (inbox, unread count, preferences, webpush config, gitssh public key) | personal writes (mark-read/mark-all/row read, preferences PUT, custom enqueue, webpush mutations, gitssh rotate) | deployment notification admin (pause, template method, test) |
| --- | --- | --- | --- |
| full session (`libredev:all`) | allow | allow | allow (owner RBAC) |
| `read_personal` PAT | allow | **deny** | **deny** |
| `update_personal` PAT | **deny** (mutations only) | allow | **deny** |
| generic `read` PAT | **deny** | **deny** | **deny** |
| generic `update` PAT | **deny** | **deny** | **deny** (needs `deployment:update`) |
| `deployment:update` PAT (no allow-list) | deny | deny | allow (owner RBAC) |
| any resource-allow-listed PAT | per its scopes (personal names address the engine check; see switch-over) | per its scopes | **deny** (fail closed, below) |
| empty PAT | **deny** | **deny** | **deny** |

- **Git SSH key** (`git_ssh.rs`): GET gates on `read_personal` (self) / `read` (foreign), PUT regenerate on `update_personal` (self) / `update` (foreign). Denials happen before any key material is read or rotated; the agent-channel path is unchanged.
- **Inbox** (`backfill/notifications.rs`): `GET /notifications[/inbox]` gates on `read_personal`; `PUT/POST /notifications/read`, `PUT /notifications/inbox/read-all`, and `PUT /notifications/inbox/{id}/read` gate on `update_personal`.
- **Preferences / custom** (`notify/handlers.rs`): self preference GETs gate on `read_personal`, self PUTs and `POST /notifications/custom` on `update_personal`; the foreign `/users/{user}/...` shape keeps the generic `read`/`update` gates — both shapes share the gated helpers. `GET /notifications/unread` gates on `read_personal`.
- **Deployment notification administration** (`notify/handlers.rs`): `put_notifications_settings`, `put_notification_template_method`, and `post_test_notification` share `require_deployment_notifications_update`, mirroring the scheduling lane's quiet-hours contract: the narrow `deployment:update` literal, then fail-closed refusal of resource-allow-listed credentials (the ID-less site pseudo-resource cannot be proven inside an allow-list), then `Action::Update` on `deployment` through the engine. A read-only or empty-scope owner PAT can no longer pause delivery, reroute events, or enqueue test deliveries. This surface is unchanged by the personal switch-over.
- **Web Push** (`webpush/routes.rs`): config GET gates on `read_personal`; self subscription create/delete/test gate on `update_personal` (foreign keeps `update`). Scope denials never reach the push transport and never write subscription rows.

## New inbox routes

- `PUT /notifications/inbox/read-all` → `{ "updated": n }`. Sets `read_at` on every unread, non-archived, non-deleted row the caller owns — the whole inbox, not just loaded pages. Idempotent (second call updates 0 rows).
- `PUT /notifications/inbox/{id}/read` body `{ "read": bool }` → `{ "updated": n, "read": bool }`. Supports **both** directions (read and unread) via `read_at IS DISTINCT FROM $3` so only real transitions count; unknown, archived, deleted, and foreign ids all answer 404 identically.

The verb shapes match the Rust client's documented stubs (`mark_inbox_read_all`, per-row read) so the SDK follow-up is removal-only (now done — see the addendum below).

## Personal-literal switch-over (complete)

Both shared-core prerequisites from `reports/shared-authorization-scope-intersection.md` §5 have landed and this lane has completed the switch-over. The enforced literals and their scanner-verified sites (`SCOPE_CONTRACT_DEBUG=1` inventory):

- **`read_personal`** — `backfill/notifications.rs:140` (`list_inbox`), `git_ssh.rs:329` (self GET), `notify/handlers.rs:105` (`unread_count`), `notify/handlers.rs:466` (self preference GET), `webpush/routes.rs:70` (config GET)
- **`update_personal`** — `backfill/notifications.rs:244/276/302` (`mark_read`, `mark_all_read`, `set_row_read`), `git_ssh.rs:339` (self regenerate), `notify/handlers.rs:404` (`post_custom_notification`), `notify/handlers.rs:492` (self preference PUT), `webpush/routes.rs:228` (self subscription create/delete/test)

Design, per the §5 recipe:

- **Self-addressed requests** evaluate the engine personal verb against the owner-scoped resource — `Action::ReadPersonal`/`Action::UpdatePersonal` with `.with_owner(auth.user.id)` attached (`git_ssh.rs` additionally keeps `.with_id(target)` so an allow-list-pinned credential can address the row; the preference and webpush collections are ID-less and fail closed for pinned credentials by design). The resolve-layer `personal_self_service_floor()` carries role-less members: a member session self-rotates a Git SSH key and self-manages preferences/subscriptions purely through the floor, and the engine still intersects every verdict with the credential's token scope.
- **Foreign targets** keep the previous generic gates (`read`/`update`) and the unchanged ordinary-verb resource RBAC; the personal names carry nothing about other users' rows.
- **Inbox routes** have no foreign shape, so their SQL owner-scoping stands in for the engine owner check; only the gate names changed. All read-all / per-row read-and-unread semantics are untouched.
- **Deployment notification administration** (pause, template-method routing, test delivery) is untouched: still `deployment:update` + fail-closed allow-list refusal + `Action::Update` on the site `deployment` pseudo-resource.

Post-swap credential tiers (all pinned by the route-level tests below): full session / `libredev:all` PAT — everything; `read_personal` PAT — personal reads only; `update_personal` PAT — personal mutations only (reads with it are denied); generic `read`/`update` PATs — no personal surface at all (gate name miss, and `scope_pair` maps them only to `(*, read)`/`(*, update)`, so the engine intersection denies personal verbs too); empty PAT — nothing.

**Confirmation for the core owner: the two `DOCUMENTED_SWITCHOVER` entries in `authn/scope_contract.rs` (`SCOPE_READ_PERSONAL`, `SCOPE_UPDATE_PERSONAL`) can be retired now.** Both literals are enforced and inventoried (site lists above), so the "advertised names are enforced or documented" check passes without the entries, and `authn::scope_contract` plus the full `authn::` lib suite (67 tests) are green with this lane's tree state.

## Route/DTO surface-owner handoff

The new router is registered as `backfill/notifications.rs::inbox_write_routes` and classified `Mount::Excluded` in `tests/openapi_inventory.rs` (precedent: `notify::template_method_routes`). The exclusion note carries the exact shapes. When regenerating `openapi.json` + `site/src/lib/api/types.gen.ts`, flip that MANIFEST entry to `Mount::Api("/api/v1")` and add operations for the two routes above.

## Regression coverage

Postgres suites (`notify_pg`, `git_ssh_pg`, `webpush_routes`) pin, across credential tiers, before and after the literal switch-over:

- empty PAT denied on every personal read and write (gitssh GET/PUT, inbox list, unread count, preferences GET/PUT, webpush config/subscription/test/delete);
- generic `read`/`update` PATs denied on the entire personal surface (reads, mutations, custom enqueue) — the narrow names carry it exclusively;
- `read_personal` PAT: personal reads 200, every personal mutation 403 **before state changes** (stored keypair byte-identical; zero subscription rows; zero transport pushes; unread counts unmoved); `update_personal` PAT: mutations 2xx, personal reads 403 (names are direction-distinct);
- `update_personal` retains owner rotation, preference writes, custom enqueue, inbox write path, and webpush self-service; **role-less member sessions** self-serve through the engine floor (gitssh rotation, webpush upsert/test/delete, preference writes) — no member lock-out; full sessions retain everything;
- personal-write PAT denied against another user's preferences (foreign path keeps the generic gate + ordinary RBAC); cross-user session denials unchanged;
- mark-all spans every page (30 seeded rows, only 2×2 ever listed → `updated: 30`, idempotent replay `updated: 0`) and never leaves the owner;
- per-row transitions in both directions with no-op replay (`updated: 0`); foreign and unknown row ids indistinguishable (404), foreign rows untouched;
- restricted owner PATs (empty/read/`update`) and a member `read` PAT denied pause toggle, template-method change, and test enqueue; allow-listed `deployment:update` PAT fails closed; narrow `deployment:update` PAT and admin session succeed;
- scope contract: `every_required_scope_literal_is_mintable_and_mapped` green with both personal literals enforced (switchover tolerance works as designed); engine floor matrix tests (`personal_floor_allows_the_owner_and_only_the_owner`, `personal_floor_yields_to_explicit_denies`, `personal_floor_still_intersects_pat_scopes`) 3/3;
- site client contracts (`notifications.test.ts`, 17 pass): `markAllInboxRead()` verb/CSRF, `setNotificationRead()` in both directions with id encoding, 404 surfacing.

## Environment notes (concurrent lanes)

Verified against a shared tree with other lanes mid-edit: all owned targets compile, `cargo clippy` is clean for owned files, owned files are rustfmt-clean (edition 2024 config), and owned test suites pass (notify_pg 9/9, webpush_routes 5/5, git_ssh_pg 2/2, inventory 3/4, `authn::` lib 67/67, engine personal-floor 3/3). Known non-owned breakage observed during the lane, none touched by this report's changes: `backfill/insights/deployment.rs` (crate-root imports break the `#[path]`-include `backfill_api` test), `libredev-mesh` ws-feature churn, `openapi_inventory` equality drift from other lanes' new `deployment/*`, `prebuilds/*`, and preset-invalidate routes awaiting the central snapshot regeneration (none of the drift entries are this lane's routes), and — at switch-over time — one failing in-progress core-lane engine unit test (`authorization::engine::tests::allowlist_addresses_rows_orgs_and_type_sets_exactly`, org-pinned credential reason-code expectation) in the core owner's own uncommitted `engine.rs`; it exercises hand-built grants through `evaluate` only and is independent of this lane's route changes.

## Rust SDK follow-up addendum (2026-12-23)

The client stub references above are now superseded by the implemented SDK methods. No server route, authorization/authn core, generated file, or OpenAPI surface was changed for this follow-up.

Public client signatures in `crates/libredev-client/src/endpoints.rs`:

- `pub async fn mark_inbox_read_all(&self) -> Result<u64>` — sends an empty-body `PUT /notifications/inbox/read-all` and returns the decoded `updated` transition count.
- `pub async fn set_inbox_read(&self, id: types::Id, read: bool) -> Result<types::SetInboxReadResponse>` — sends `PUT /notifications/inbox/{id}/read` with the existing `MarkInboxRead { read }` body and decodes both `updated` and `read`; `false` marks the row unread.
- `mark_inbox_read(&self, ids: &[types::Id]) -> Result<u64>` retains its signature but now decodes the shared `MarkInboxReadResponse` DTO.

Shared DTOs in `crates/libredev-types/src/notifications.rs` are `MarkInboxReadResponse { updated: u64 }` and `SetInboxReadResponse { updated: u64, read: bool }`.

Wire contracts in `crates/libredev-client/tests/route_contracts.rs` cover exact verbs, paths, and bodies; read-all and per-row idempotent zero counts; read and unread transitions; and foreign/unknown 404 error envelopes. The old read-all unsupported assertion was removed without removing the other unsupported-route checks.

Validation: `cargo test -p libredev-types` and `cargo test -p libredev-client` passed; targeted `rustfmt --edition 2024 --check` and `git diff --check` passed. Workspace-wide `cargo fmt --all -- --check` still reports the unrelated pre-existing formatting diff in `crates/libredev-server/src/authorization/resolve.rs:285`.

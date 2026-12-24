# SCIM 2.0 provisioning lane

Self-hosted SCIM 2.0 user provisioning/deprovisioning: header-authenticated
identity providers can create, read, list, replace, patch, and delete users
through `/api/v1/scim/v2/*`, reusing the existing users/auth/org stores (no
parallel identity model). Coder's `coderd/scim*` was used as behavioral
reference only; everything here is implemented independently.

Status: **complete and verified** (see Verification).

## Owned files

- `crates/libredev-config/src/lib.rs` — `ScimConfig` (`api_key`,
  `auth_header`, `organization`, `username_attribute`) on `ServerConfig`,
  bindings (`scim-api-key`, `scim-api-key-file`, `scim-auth-header`,
  `scim-organization`, `scim-username-attribute`), validation rules, and the
  closed `username_attribute` set (`userName`, `externalId`,
  `name.formatted`, `name.givenName`, `name.familyName`, `emails.value`).
- `crates/libredev-config/tests/scim.rs` — 9 config tests (defaults,
  bindings, file-sourced secret, validation rejections).
- `crates/libredev-db/migrations/0039_scim_provisioning.sql` —
  `scim_user_links (user_id PK REFERENCES users, external_id UNIQUE
  CHECK 1..512)`.
- `crates/libredev-server/src/scim/` — the whole lane:
  - `mod.rs` — `routes(state)` router + `scim_gate` middleware; when
    `[scim]` is unconfigured every request answers a spec-shaped 404 naming
    `scim.api_key` (the nest carries explicit catch-all routes because axum
    discards a nested router's own fallback).
  - `auth.rs` — configured-header bearer auth (default `Authorization`
    accepts case-insensitive `Bearer` and bare token; custom headers carry
    the bare token only), constant-time compare via `subtle`.
  - `error.rs` — `ScimError` (`application/scim+json`, string `status`,
    `scimType` where the RFC defines one, `WWW-Authenticate` on 401);
    `From<ApiError>` maps 409 → `uniqueness` and 400 → `invalidValue`.
  - `model.rs` — SCIM User rendering (schemas/meta/location), attribute
    mapping, `username_attribute` resolution, username sanitization to the
    users rule, primary-email selection.
  - `filter.rs` — RFC 7644 §3.4.2 parser (`eq ne co sw ew gt lt ge le pr`,
    `and`/`or`/`not`, parens) compiling to a bind-safe SQL predicate over
    `userName`/`emails.value`/`name.formatted`/`externalId`/`active`/`id`;
    case folding except case-exact `externalId`; LIKE metachars escaped;
    unsupported shapes answer 400 `invalidSyntax`.
  - `store.rs` / `service.rs` / `handlers.rs` — directory queries scoped by
    organization, create ladder, PUT/PATCH/DELETE semantics, pagination
    (default 100, clamp ≤200, `count=0` total-only), discovery documents,
    Bulk declared unsupported.
- `crates/libredev-server/tests/scim_pg.rs` — SCIM-01..20 compliance suite
  over real PostgreSQL (TestPg).
- Touches to shared files (surgical only):
  - `crates/libredev-server/src/lib.rs` — `pub mod scim;`
  - `crates/libredev-server/src/router.rs` — `.merge(crate::scim::routes(state))`
    after `users_routes()`.
  - `crates/libredev-server/src/users/mod.rs` — `model`/`store` visibility
    widened to `pub(crate)` for reuse.
  - `crates/libredev-server/tests/openapi_inventory.rs` — MANIFEST entry
    `("scim/mod.rs", "routes", Mount::Excluded(...))` (SCIM shapes are not
    in the OpenAPI surface).

## Semantics worth knowing

- SCIM `id` **is** `users.id`; `externalId` lives in `scim_user_links`.
- POST create ladder: externalId replay (must also claim the same
  username/email) → converge `active`, 200; foreign identity riding a known
  externalId → 409 `uniqueness`; anchor orphaned on a hard-deleted user →
  409; suspended username/email match → adopt + reactivate + relink, 200;
  live claimant → 409 `uniqueness`; else create, 201 (insert_user with
  `login_type='oidc'`, git-ssh-key hook, org membership, anchor, audit —
  one transaction).
- DELETE suspends (never deletes) + revokes all sessions + status trail +
  audit; replayed DELETE stays 204. `active:false` PATCHes suspend the same
  way; reactivation restores access state.
- PUT replaces mapped attributes (`userName` immutable → 400
  `invalidValue`), re-links externalId, drives `active`.
- Every mutation writes an audit row with
  `additional_fields.automatic_subsystem = "scim"` and the nil actor.
- Cross-organization isolation: users outside the configured directory are
  indistinguishable from unknown (404/absent from lists).

## Coordination notes

- The custom migration runner keys on the whole file stem, so multiple
  `0039_*` files coexist by house convention; `0039_scim_provisioning.sql`
  needed no renumber when other lanes landed `0039_*`/`0044_*` siblings.
- The IdP-sync lane's `0043_oidc_group_sync.sql` leaves `group_members.source`
  with no CHECK so a SCIM source tag can be added later; no collision with
  this lane (SCIM anchors live in their own table).

## Verification

The shared worktree carries concurrent lanes' in-flight breakage
(connectionlog `Uuid::now_v4`, service_accounts trait mismatch, etc.), so
verification ran in a scratch copy (`/home/will/libredev-scx`, safe to
delete) with the repo's own sources; two scratch-only test-environment
patches were needed for other lanes' then-broken migrations
(`0039_ha_control_plane` mesh_peers churn, `0043` duplicate column — both
since fixed or renumbered upstream) and were **not** applied to the repo.

- `cargo test -p libredev-config` — green (54+5+9 scim+4 targets).
- `cargo test -p libredev-server --lib "scim::"` — 21/21.
- `cargo test -p libredev-server --test scim_pg` — 20/20 (real Postgres:
  auth failures, disabled 404, custom header, validation, create + audit +
  membership, idempotent replay, duplicate externalId 409, username
  collision 409, cross-org isolation, pagination/clamp/count=0, filter
  matrix incl. invalidSyntax, PUT replace/immutability/email-steal 409,
  PATCH both `active` forms + session revocation, DELETE replay-suspend +
  re-provision adoption, discovery docs + Bulk + fallback 404, audit
  tagging incl. nil actor and reads-not-audited).
- `cargo test -p libredev-server --test openapi_inventory` — 4/4.
- `cargo check -p libredev-server` — zero errors or warnings from any
  `src/scim` file (whole-tree check still blocked by other lanes; no
  full-tree test result claimed).

# Dotfiles server route lane (`/api/v1/users/me/dotfiles`)

## Verdict

The route the completed CLI/site dotfiles lane targets did **not** exist: no
`users/dotfiles.rs`, no `/users/me/dotfiles` mount in `users/mod.rs` or
`router.rs`, no dotfiles DTOs in `libredev-types`, and no typed client method
inspection found anywhere in the server tree (the only prior dotfiles server
artifacts are the template-builder module and its source-contract test, both
from the CLI lane). This lane provides the route, shared DTOs, typed client,
durable store, and wire tests for the exact site-client contract
(`GET` + `PUT /api/v1/users/me/dotfiles`, verified against
`site/src/lib/api/dotfiles.ts`, `site/src/lib/api/client.ts` (`API_BASE =
'/api/v1'`), and `site/src/lib/api/dotfiles.test.ts`).

## Contract provided

- `GET /users/me/dotfiles` — the caller's repository/branch configuration
  plus the latest CLI lifecycle projection (status, last success/failure,
  last error, `.bak` conflict rows, confirmed install script, instructions).
  An account with no stored row answers the same unconfigured shape the CLI
  reports before its first run (`status: "never"`, empty history, the CLI
  `DotfilesState::empty` instruction).
- `PUT /users/me/dotfiles` — body `{repository, branch?}` exactly as the site
  sends it (`branch: null` clears to the repository default; omitted does
  too). Configuration-only: the update never touches lifecycle columns, and
  the DTO uses `deny_unknown_fields`, so `status`/`install_script`/
  confirmation flags cannot be smuggled through the save path. Unknown body
  shape → 400 `VALIDATION_FAILED` with a field-level envelope.
- Responses carry exactly the nine snake_case keys the site interface
  declares, RFC 3339 UTC timestamps, and empty collections as `[]`.

### Security gates (per lane instruction, mirroring the Git SSH key lane)

- Credential literals first: `read_personal` (GET) / `update_personal`
  (PUT) via `AuthContext::require_scope`, before any query — empty-scope and
  generic-`read`/`update` PATs fail closed (403).
- Engine RBAC second: `Action::ReadPersonal`/`Action::UpdatePersonal` on
  `Resource::user` with the actor attached as owner (`with_id` +
  `with_owner` + `in_any_org`), so the resolve-layer self-service floor
  carries ordinary members while the engine intersects roles with the
  credential's derived scope — plain-scope ceilings and PAT resource
  ceilings ride the actor into every `require` (authorization core is
  untouched; only its existing funnel is used).
- Owner scope is structural: the route has no caller-supplied user id
  (same pattern as `/users/me/appearance`); `/users/{name}/dotfiles` is not
  mounted, so foreign addressing 404s like any unknown path.

### Honesty invariants (consistent with the completed CLI `dotfiles.rs`)

- Server never clones, symlinks, or executes: recognized install scripts
  run only in the workspace CLI after explicit confirmation; the persisted
  `install_script` column is a projection, and the API refuses any write to
  it.
- Repository/branch validators reuse the CLI's exact rejection character
  sets (shell metacharacters `;$\`|&<>'"\`, whitespace, controls; Git
  option-leading `-`, `..`, `@{`, `~^:?*[\\`, edge `/ .`) plus bounded
  lengths (repository ≤ 2048, branch ≤ 255 — shared constants in
  `libredev-types`). Values persist as data for one `git` argv item
  (after `--`); no shell interpolation exists anywhere on the path.
- Git host-key verification: no `GIT_SSH_COMMAND`/`StrictHostKeyChecking`
  value can enter the stored configuration (whitespace/`\n`/tab injection
  is rejected — tests pin `... GIT_SSH_COMMAND=evil` and
  `\x09StrictHostKeyChecking=no`), and the route never emits or overrides
  any Git environment.
- `.bak` conflict preservation: conflict rows (source/destination/backup)
  are projected verbatim; a configuration edit preserves them, and the
  server deletes nothing. Success/failure timestamps never overwrite each
  other, mirroring the CLI state-file semantics.

## Migration 0058 and the HARD HOLD

Persistent state is required (the site saves configuration and reads it
back; lifecycle history must outlive requests). Inspection proved no
existing generic per-user KV store exists (the `users` row carries only
appearance/quiet-hours columns; `idpsync_settings` is site-scoped;
`workspace_secrets` is encrypted workspace-scoped secrets with the wrong
semantics), so exactly one migration was added.

HARD HOLD coordination, by direct read-only inspection at dispatch:
the digest renumber **is on disk** — `0056_weekly_failed_build_digest.sql`
is gone, `0057_weekly_failed_build_digest.sql` exists (mtime 21:24:05, after
the collision) with an in-file header recording the old→new mapping, the
first-claimer reason, and "next free prefix after this lane: 0058". The
directory re-audits **contiguous**: 57 `.sql` files, prefixes 0001–0057,
zero duplicates (verified with a `uniq -d` pass). 0058 was therefore
assigned from evidence, not assumption. **Open bookkeeping item:** the
digest lane's own `reports/weekly-failed-build-digest.md` is still unfiled,
so the ledger's formal release line ("report confirms the rename AND
re-audit") cannot be signed by this lane; the release steward should
re-audit at clearance. If the digest owner's report ever contradicts the
on-disk evidence, 0058 is this lane's file to renumber.

## Files changed

- `crates/libredev-server/src/users/dotfiles.rs` (new, owned here) —
  handlers, gates, validators, `user_dotfiles` store integration, unit tests.
- `crates/libredev-server/src/users/mod.rs` — `mod dotfiles;` + one route
  registration next to the appearance route (nothing else touched).
- `crates/libredev-db/migrations/0058_user_dotfiles.sql` (new) —
  `user_dotfiles`: one row per owner (`user_id` PK → `users`), status CHECK
  on `never/success/failure`, length CHECKs matching the shared DTO bounds,
  `conflicts`/`instructions` as jsonb projections, comments recording that
  lifecycle columns are projections with the CLI file as source of truth.
- `crates/libredev-types/src/dotfiles.rs` (new) — `DotfilesStatus`
  (wire enum with `unknown` fallback), `DotfilesConflict`,
  `DotfilesSettings` (+ `unconfigured()`), `UpdateDotfilesRequest`,
  length constants, and serde wire tests pinning the site key set.
- `crates/libredev-types/src/lib.rs` — `pub mod dotfiles;` +
  `pub use dotfiles::*;` only (minimal registration, matching the
  template-principals style).
- `crates/libredev-client/src/dotfiles.rs` (new) — `Client::dotfiles()` /
  `Client::update_dotfiles()`; no `endpoints.rs` growth.
- `crates/libredev-client/src/lib.rs` — `pub mod dotfiles;` only.
- `crates/libredev-client/tests/dotfiles_contracts.rs` (new) — wiremock
  contracts: exact `/api/v1/users/me/dotfiles` GET/PUT paths, the exact site
  save body, cookie CSRF behavior, and `VALIDATION_FAILED`/`FORBIDDEN`
  envelope decoding.
- `crates/libredev-server/tests/dotfiles_pg.rs` (new) — real-Postgres wire
  suite: unauthenticated 401; unconfigured GET with the exact nine site
  keys; PUT roundtrip + owner isolation (second user unaffected, foreign
  path 404); rejected unsafe URLs/branches and lifecycle/install-script
  smuggling with field-level validation envelopes and nothing persisted;
  lifecycle projection (success keeps the earlier failure timestamp, `.bak`
  backups and instructions preserved across configuration edits, failure
  run projected with honest error text); PAT matrix (empty, generic
  `read`/`update`, `read_personal` read-only, `update_personal` write).
- `reports/dotfiles-server-route.md` (this report).

Deliberately untouched: the completed CLI `stat.rs`/`dotfiles.rs`/`cli.rs`/
`lib.rs`, site dotfiles files, generated files and OpenAPI surface/
inventory, authorization core, Git host-verification logic, `boot.rs`,
`libredev-config/src/lib.rs`.

## Tests written — NOT executed

Under the write-only restriction no build, compile, test, or format command
was run. Validation still required:

- `cargo test -p libredev-types` (wire-shape pins), `cargo test -p
  libredev-client --test dotfiles_contracts`, `cargo test -p libredev-server
  --test dotfiles_pg` plus the in-module unit tests, `cargo check`/`clippy`
  for the three crates, and `cargo test -p libredev-db` (the fresh chain
  now includes 0058; also rerun `crates/libredev-db/migrations/validate.sh`).
- Confirm the PAT matrix against `InMemoryAuthStore` + engine behavior
  (the resolve floor + scope intersection is asserted by tests, not run).

## Handoffs outstanding (not this lane's files to touch)

1. **OpenAPI surface/inventory regeneration** — the new path pair and
   `ToSchema` types must be merged into the generated surface by the
   owning lane, as every recent lane has handed off.
2. **CLI lifecycle ingestion** — nothing yet copies `.libredev-dotfiles.json`
   into `user_dotfiles`; until an ingestion lane (agent metadata reporter or
   CLI `dotfiles --status` reporter) writes the lifecycle columns, the
   projection honestly stays `never` after configuration. The store,
   projection, and site rendering are all pinned by tests for that day.
3. Audit-event ruling: configuration saves follow the appearance lane and
   emit no audit event (personal preference surface, no security state);
   flag for the audit lane if policy changes.
4. The migration-chain ledger needs the digest lane's report filed (above).

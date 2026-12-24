# Organization default-member-roles lane

Status: complete (server + resolver + UI + tests). No commits made.

## What was inert before

`organizations.default_member_roles` (migration 0001, `text[] NOT NULL
DEFAULT '{}'`) was selected into every `OrganizationResponse` and rendered
read-only in the settings page, but nothing could change it through the API
(`UpdateOrganizationRequest` is `deny_unknown_fields`, so the field 400'd)
and nothing acted on it: `authorization::resolve::fetch_principal` only
read `role_assignments`. A pre-seeded `{member}` default was a pure
database curiosity.

## Server changes

### DTO — `crates/libredev-server/src/users/model.rs`

- `UpdateOrganizationRequest` gains
  `default_member_roles: Option<Vec<String>>` (`#[serde(default)]`).
  Semantics (pinned by serde unit tests in the same file):
  - omitted **or JSON `null`** → `None` → preserve the stored set;
  - present list (including `[]`) → replace the set whole; `[]` clears it.
- `CreateOrganizationRequest` is unchanged (create starts from the column
  default `{}`; configure afterwards via PATCH).
- `normalize_default_member_roles` (+ `MAX_DEFAULT_MEMBER_ROLES = 32`):
  trims, lowercases, rejects empty / >64 chars / whitespace / control
  characters, refuses case-insensitive duplicates, caps the set size.
  Deliberately NOT reusing `custom_roles::model::validate_role_name` (its
  32-char cap would reject the built-in
  `organization-workspace-creation-ban`, 35 chars).

### Store — `crates/libredev-server/src/users/store.rs`

- `update_organization` takes `default_member_roles: Option<&[String]>` and
  writes it with the presence-flag `CASE WHEN $6::boolean THEN $7::text[]
  ELSE default_member_roles END` pattern (same shape as the group credit
  allowance: `COALESCE` cannot express "write the empty array").
- New `require_org_role_names(pool, org, names, field)`: every normalized
  name must name a live (`deleted_at IS NULL`) role whose
  `organization_id` equals the target organization, matched
  case-insensitively — exactly how `resolve_role_names` and the resolver
  join. Site-scope roles never qualify. Failures report field
  `default_member_roles`, detail `unknown organization role "…"`.

### Handler — `crates/libredev-server/src/users/orgs_handlers.rs`

`PATCH /api/v1/organizations/{organization}` now, in order:

1. coarse PAT gate `auth.require_scope("organization:manage")` (unchanged —
   default-role writes ride the same gate as every org mutation, so
   read-only/generic/empty PATs are 403; OG-06 stays green);
2. engine check `Action::Update` on the organization (cross-org
   isolation comes from the org-scoped grant binding, unchanged);
3. grammar normalize → 400 `validations[{field: "default_member_roles"}]`;
4. live org-role existence → 400 on the same field (runs **before** the
   transaction, so refusals store nothing);
5. transactional update + audit row; when the set actually changed, the
   event carries `additional_values` (wire: `additional_fields`)
   `{"default_member_roles": {"old": [...], "new": [...]}}` — mirroring the
   group quota knob, because the audit lane's `ORGANIZATION_FIELDS` tracked
   list does not carry the column (`organization_snapshot` intentionally
   unchanged);
6. after commit, `invalidate_role_cache()` when the set changed. The 0039
   DB epoch triggers do NOT fire on `organizations` updates, so this
   in-process bump is part of the mutation. **Peer-replica convergence is
   therefore bounded by the 60 s role-cache TTL** — if the HA lane wants
   sub-second convergence for this knob, an epoch-bump trigger on
   `organizations(default_member_roles)` is the missing piece (handoff
   note, not implemented here).

### Resolver — `crates/libredev-server/src/authorization/resolve.rs`

`fetch_principal` runs a second query that derives synthetic assignments
from `organization_members ⋈ live organizations CROSS JOIN LATERAL
unnest(default_member_roles) ⋈ roles (same org, case-insensitive live
name) ⟕ role_grants`, feeding the same `collect_grants` shaping as the
explicit path (shared function now). Guarantees:

- defaults behave exactly like explicit in-org assignments: same level
  ladder (explicit denies and higher-level votes keep precedence), same
  known-org asymmetry (membership re-checked at evaluation), same PAT
  scope intersection in the engine;
- no `role_assignments` rows are fabricated — dropping the membership or
  clearing the config is sufficient to revoke (OG-08 asserts both);
- unknown, soft-deleted, or cross-org names join nothing (silently inert
  at resolve time; only writes validate);
- `site`-level grants on default-derived rows are dropped (an org knob
  must never inject site-wide power), and org-scope roles never produce
  site-context grants;
- equal `(level, effect, resource_type, action, org)` tuples are collapsed,
  so a role that is both explicit and default costs one grant.

Module docs and `invalidate_role_cache` docs now name the knob.

## Site changes

- `site/src/lib/api/organizations.ts`: `UpdateOrganizationRequest` becomes
  an interface extending the old `Partial<CreateOrganizationRequest>` with
  `default_member_roles?: string[]` (hand-maintained mirror; the generated
  `types.gen.ts` is untouched — see handoffs).
- `site/src/routes/(app)/organizations/settings/+page.svelte`: new
  accessible "Default member roles" card — checkbox list from
  `memberRolesQueryOptions` (live org roles), whole-set PATCH submit,
  `fieldset disabled` + explanatory copy when the `update/organization`
  check says `allowed === false` (server stays authoritative),
  loading (`role="status"`), error + Retry, inline save failure
  (`role="alert"`), "Saved." status, and explicit handling of stored
  defaults whose role row was deleted since ("role no longer exists —
  uncheck and save to remove"; save blocked until resolved).
- Tests: `settings/route.test.ts` (source-contract, matching the sharing
  pattern) and a whole-set/empty-array payload test in
  `src/lib/api/organizations.test.ts`.

## Tests

- `users/model.rs` serde/normalize unit tests: omitted/null/present/empty,
  strict-unknown-field retention, duplicate/grammar/cap rules, 35-char
  built-in acceptance.
- `tests/orgs_groups.rs` OG-07 (`default_member_roles` PATCH): pre-seeded
  default reads back; replace with normalization; audit old→new in
  `additional_values`; omission preserves; duplicates/unknown-name/
  site-scope-name/grammar refusals 400 with the right field and leave the
  stored set untouched; `[]` clears; PAT gating per-scope (read/update/
  empty refused, `organization:manage` accepted).
- OG-08 (resolver effect): pre-seeded defaults produced ZERO
  `role_assignments` rows (the "was inert" evidence) yet grant org read via
  HTTP; cross-org and no-default counterparts still deny; explicit +
  default combine; a defaulted org-level deny outranks same-level allows
  with `reason_code == "explicit_deny"` through the cached resolver
  without manual invalidation (proves the PATCH cache bump is transactional
  in spirit); membership removal revokes; a foreign org-admin cannot write
  another org's defaults but can write its own; suspension revokes the
  credential regardless of defaulted roles.
- Site: `organizations.test.ts` + `settings/route.test.ts`.

Run commands:

```
cargo test -p libredev-server --lib users::model
cargo test -p libredev-server --test orgs_groups og_07 og_08   # TestPg skips if postgres is unavailable
cd site && npx vitest run src/lib/api/organizations.test.ts "src/routes/(app)/organizations/settings/route.test.ts"
```

Results (all green, postgres available so TestPg ran for real):

- `cargo test -p libredev-server --lib users::model` — 4 passed.
- `cargo test -p libredev-server --test orgs_groups` — 29 passed / 0
  failed, including `og_07_org_patch_updates_default_member_roles` and
  `og_08_default_member_roles_apply_at_authorization_resolve` alongside
  every pre-existing OG regression.
- Site: `organizations.test.ts` + `settings/route.test.ts` 17/17;
  `svelte-check` 0 errors; ESLint clean on the four owned site files.
- `cargo clippy -p libredev-server --tests`: no lints in any lane file.

Two test-side fixes surfaced by the first real run: the at-cap unit
fixture used one name 32 times (the duplicate rule — correctly — fired
before the cap could be exercised; now distinct names), and the
suspension assertion called the suspend route by username (the route is
id-keyed, matching `tests/users_api.rs`). The first run also exposed a
pre-existing harness gap unrelated to the feature: this file's `AppState`
was not wired through `.with_auth()`, so post-commit authn-store writes
(`apply_status_change` → `set_user_status`) hit a default disconnected
service. The fixture now uses the same `.with_auth()` wiring as
`tests/users_api.rs`; no handler code was involved.

## Formatting pass (central baseline follow-up)

Owned files only; nothing under `scheduler/`, no generated files:

- `rustfmt` (workspace `.rustfmt.toml` pins `edition = "2024"`, default
  style): `users/model.rs`, `users/store.rs` (already clean),
  `users/orgs_handlers.rs`, `authorization/resolve.rs`,
  `tests/orgs_groups.rs` all `--check` clean. Changes are whitespace
  re-wraps plus rustfmt's deterministic import reordering inside `use {}`
  groups (exactly what the baseline `cargo fmt` emits); no token or
  behavior change — the default-role code is untouched.
- Prettier `--write` on `site/src/routes/(app)/organizations/settings/+page.svelte`;
  `--check` now passes for it and `route.test.ts`,
  `src/lib/api/organizations.ts`, `src/lib/api/organizations.test.ts`.
- Post-format verification: targeted Vitest 17/17 green (source-contract
  substrings survived the rewrap), ESLint clean on the four site files,
  `svelte-check` 0 errors project-wide (no warnings in the touched files),
  `cargo check -p libredev-server` green (the scheduler lane landed its
  `WarnAutostop` completion mid-pass; nothing was edited there).

## Handoffs (exact, not done here)

1. **OpenAPI/SDK owners**: the PATCH request body needs
   `"default_member_roles": { "type": "array", "items": { "type": "string" } }`
   (optional, nullable-omitted = preserve) added to the
   `UpdateOrganizationRequest` schema; then `openapi.json`,
   `site/src/lib/api/types.gen.ts`, and the Rust client lane regenerate.
   `crates/libredev-client/tests/route_contracts.rs` (~line 807) already
   sends the field in its fixture and now matches live behavior.
2. **Audit surface owners**: optionally promote `default_member_roles` to a
   tracked field in `ORGANIZATION_FIELDS` (add to the snapshot too); until
   then transitions live in `additional_values` under
   `default_member_roles.old/.new`.
3. **HA lane**: no `coordination_state('role_cache')` epoch trigger fires on
   `organizations.default_member_roles` writes (migration 0039 triggers only
   cover role/assignment/grant/membership tables). Multi-replica deployments
   converge in ≤60 s; add an UPDATE trigger on that column if parity is
   wanted.
4. **UI/CLI surfaces**: member listings (`GET /organizations/{org}/members`)
   keep showing **explicit assignments only**; defaults apply at
   permission-check time, not as rows. Surfacing "effective roles" is a
   separate read-model decision.

# Coder Agents RBAC lane (slice 3)

## Scope

Implemented the authorization layer for the coder-agents vertical only: RBAC
resources and engine actions, PAT scope catalog entries, owner-floor
resolution, ACL validation/mutation helpers, `SqlResourceProbe` extensions,
and the full tenant-matrix tests. **No routes were mounted**; `router.rs`,
generated artifacts, client/site code, migrations, and the OpenAPI surface
were not touched. Nothing was committed.

Owned files touched:

- `crates/libredev-server/src/authorization/model.rs` — resource constants,
  `Action::Run`/`Action::ReadSecret`, unit tests.
- `crates/libredev-server/src/authorization/engine.rs` — engine tests for the
  vertical (floor, deny precedence, scope ceiling, ACL verb precision).
- `crates/libredev-server/src/authorization/resolve.rs` —
  `CODER_AGENTS_RESOURCES` + `coder_agents_owner_floor()`.
- `crates/libredev-server/src/authorization/probe.rs` — vertical probes.
- `crates/libredev-server/src/authn/store.rs` — scope consts, `MINTABLE_SCOPES`,
  `scope_pair` mappings, mapping tests.
- `crates/libredev-server/src/authn/scope_contract.rs` — three
  `DOCUMENTED_PRE_PROVISIONED` entries (no route literals in this slice).
- `crates/libredev-server/src/coder_agents/rbac.rs` (new) + `mod.rs` exports.
- `crates/libredev-server/tests/coder_agents_rbac_pg.rs` (new) — PG matrix.
- This report.

## Resources, actions, scopes (exact spellings)

RBAC resources (`authorization::model::resources`): `coder_chat`,
`coder_attachment`, `ai_provider`, `mcp_server`, `coder_skill`.

Engine actions added: `Action::Run` (`"run"`) and `Action::ReadSecret`
(`"read_secret"`), matching the pre-existing wire spellings
`RbacAction::run`/`RbacAction::read_secret`; both joined `Action::ALL` and
round-trip through `parse`/`as_str`. Grants of base verbs never answer the
new verbs and vice versa (unit-tested).

PAT scopes added to `MINTABLE_SCOPES` (mintable today, route-enforced in
slice 4 — documented as pre-provisioned in `authn::scope_contract`):

| Scope | `scope_pair` | Notes |
| --- | --- | --- |
| `coder_agents:create` | `("*", "create")` | Wildcard pair answers only at concrete addresses; a credential with a concrete resource allow-list fails closed for a new UUID (`Resource::scope_address`), and `authorize_create` vetoes allow-listed credentials up front regardless. |
| `coder_agents:run` | `("*", "run")` | Read-only credentials can never spend models. |
| `coder_agents:read_secret` | `("*", "read_secret")` | Metadata only; plaintext is never a valid outcome; never ACL-grantable. |

No other scope literal was added, and the scope-contract scanner accepts the
catalog: the three names are enforced by no handler literal (routes unmounted)
and are documented; `authorize_create` is a `require_scope` wrapper whose
forwarded `scope_name` parameter the scanner tracks to future call sites.

## Owner floor and decision semantics

`coder_agents::rbac::resolve_coder_agents_actor` mirrors the workspace lane's
`resolve_workspace_actor`: `Authz::resolve_user` + attach the credential
scope + append User-level wildcards over the five resource types
(`coder_agents_owner_floor`). It is the only entry point that adds the floor —
the general `resolve_user` (and `personal_self_service_floor`) is unchanged,
so no surface outside the vertical gains it. Engine semantics keep it narrow:

- User-level grants fire only when `resource.owner == actor.id`; a peer's
  row, an ACL-shared row, or an unowned type-set question never fires it.
- Explicit Site/Org/OrgMember denies (and same-pair User denies) outrank the
  floor through the normal level ladder; ACL shares vote OrgMember and a
  stored `read` never answers `run`, a stored `run` never answers
  `read_secret`.
- Roles ∩ scope always: a run-only credential is `scope_denied` on read even
  when an ACL grants read; an allow-list-pinned credential is exactly pinned
  to its listed ids (other rows and organization-addressed checks fail
  closed).

## ACL vocabulary and mutation helpers (`coder_agents::rbac`)

- Grantable sets: chats `read/update/run/delete`; providers `read/run`;
  MCP servers `read/run`; skills `read` only. `create`, `share`, and
  `read_secret` are in no set (unit-pinned); `grantable_actions` returns
  `None` for `coder_attachment` (no independent ACL — checks run at the
  attachment's id against the parent chat's facts via
  `attachment_resource`).
- `parse_acl_mutation` validates documents through `PermissionMutation::parse`
  against the per-type vocabulary; `require_acl_mutation` gates `Share` on
  the row, then the escalation guard (every handed-out action must be held
  by the caller, scope and denies included); `acl_columns` writes through the
  shared `acl_set_entry`/`acl_remove_entry` jsonb semantics (alias expansion
  on targeted removal, entry dropped when empty). Principal eligibility uses
  `acl::principal_is_eligible` (live, active, same-organization users; live
  same-organization groups).
- `authorize_create` mirrors the templates create-file safeguard: scope name
  check (`libredev:all` accepted), immediate denial of any credential with a
  concrete resource allow-list (fail closed for new UUIDs), non-leaking 404
  for creations into organizations the actor has not joined, then the engine
  `Create` question through the lane resolver (personal skills pass
  `organization: None` and skip the membership check by design).

## Probe extension (`SqlResourceProbe`)

- `coder_chat`, `ai_provider`, `mcp_server`: `owner_id`/`organization_id` +
  both ACL columns from their tables, live rows only.
- `coder_attachment`: inner join on the live parent chat — the chat's
  owner/org/ACL are the authoritative facts; a missing or soft-deleted parent
  yields no row (deny).
- `coder_skill`: `organization_skills` (full facts) `UNION ALL`
  `user_skills` (owner = `user_id`, organization `None`, empty ACL) — org
  role grants never bind to personal rows (org-admin denial is matrix-tested).
- Owner/organization extraction became `Option`-tolerant; all prior types keep
  their exact behavior (`Some` for `workspaces`/`templates`).

## Tests and verification

- `cargo test -p libredev-server --lib` — **820 passed** (authorization
  model/engine/resolve, `authn::store` scope catalog incl. new mapping test,
  `authn::scope_contract` 3, `acl`, `coder_agents::rbac` 7).
- `cargo test -p libredev-server --test coder_agents_rbac_pg` — **6 passed**
  (real Postgres; skips via `TestPg::start_or_skip` when unavailable):
  owner floor on all five types incl. `share`/`read_secret`; member and
  cross-org denial; org-admin wildcard incl. credential metadata; personal-skill
  immunity to org authority; site-owner wildcard; explicit deny beats the
  floor; run-PAT ceiling over ACL (`scope_denied` on read); former-member
  revocation; user/group ACLs with verb precision; inert cross-org ACL
  entries; attachment derivation incl. deleted-parent deny; full
  share→escalation-guard→jsonb-write pipeline (re-share held verbs only);
  group-exit and whole-principal removal revocation; principal eligibility
  (active/suspended/deleted/foreign users, home/foreign groups); probe live/
  deleted/unknown matrix for every type; creation gate (member ok, foreign
  org 404, run scope 403, allow-listed PAT 403 even with role grants,
  personal-skill creation org-free); role revocation takes effect
  immediately after `invalidate_role_cache`.
- `cargo test -p libredev-server --test authorization` — **7 passed**.
- `cargo test -p libredev-server --test workspace_authz_pg` — **13 passed**.
- `cargo test -p libredev-server --test coder_agents_store` — **4 passed**;
  `--test coder_agents_store_pg` — **3 passed**.
- `cargo test -p libredev-server --test security_grep_gates` — **5 passed**
  (no new dynamic SQL builders, no lint escapes, system-grant baseline
  unchanged).
- `rustfmt --edition 2024 --check` over every file in this lane — clean.
  `git diff --check` — clean. (A workspace-wide `cargo fmt --check` currently
  flags only `tests/delegated_workspace_create_pg.rs`, written by the
  concurrent workspaces-delegation lane after this lane's formatting pass;
  that file is untouched here.)
- `cargo check -p libredev-server` — lib compiles with the six pre-existing
  warnings only.

### Environment notes

- A concurrent agent is actively editing this working tree (client,
  workspaces, prebuilds, notify files changed mid-session). Running
  workspace-wide `cargo fmt` consequently reformatted three already-dirty
  foreign-lane files that were not rustfmt-clean:
  `crates/libredev-client/src/endpoints.rs`,
  `crates/libredev-client/tests/client.rs`,
  `crates/libredev-server/src/workspaces/mod.rs`. The changes are
  formatting-only, but the owning lanes should be aware.
- The pre-existing `--all-targets` blocker (`tests/backfill_api.rs` `#[path]`
  shim of `src/backfill/insights/deployment.rs`, E0432/E0433) remains and is
  untouched; all commands above target specific test binaries.

## Remaining slice-4 dependencies

Slice 3 provides the decision layer only. Slice 4 still needs:

1. Route handlers (`/api/v1/coder/*` or the planned surface) mounting the
   verbs; each handler resolves through `resolve_coder_agents_actor`,
   builds resources from store rows (or `facts_of`-style probe reads), and
   calls `authorize_create` / `require_acl_mutation` / `acl_columns`. The
   first `require_scope("coder_agents:create"|"…:run"|"…:read_secret")`
   literals must be paired with removing the three
   `DOCUMENTED_PRE_PROVISIONED` entries (the scope-contract test enforces
   both directions).
2. Attachment handlers must fetch the parent chat first (deny before
   evaluate when it is missing/deleted) and evaluate through
   `attachment_resource`.
3. ACL write handlers: `acl::principal_is_eligible` before grants,
   organization-bound 404/403 posture consistent with the workspace lane,
   audit events with before/after ACL diffs.
4. Credential metadata surfaces (`read_secret`) must return only
   `configured`/label/rotation metadata — never plaintext — and personal
   provider-credential rows (`user_ai_provider_credentials`) key off
   `(user_id, provider_id)`, not the provider ACL: those reads need the
   personal-credential pattern (owner-scoped row), while provider management
   uses the vertical resources above.
5. List filtering: list endpoints must filter per row through the resolved
   actor (floor + roles ∩ scope), never widen via `any_org`.

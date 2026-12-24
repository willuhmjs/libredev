# Shared authorization core: centralized PAT scope intersection

Security-audit lane for the shared authorization core. Fixes the class of
findings where a PAT that *advertises* a narrow scope list still received
full role authority (most sharply: a read-only deployment-owner PAT that
was admin-everywhere because owner RBAC alone decided), and the companion
hole where a concrete-id allow-list did not constrain wildcard/type-set
grants. The changes are in the files owned by this lane:
`authorization/{model,engine,guard}.rs`, `authn/{store,middleware,scope_contract}.rs`,
`users/orgs_handlers.rs`, `oauth2/settings.rs`, plus directly related tests.

## What changed and why

### 1. `authn/store.rs` — `TokenRecord::authorization_scope()` derives a scope for every restricting credential

Previously the derived engine scope was attached **only when the token
carried `resource:<uuid>` entries**; any PAT without an allow-list (a
`read`-only PAT, an empty PAT, anything) returned `None`, which the engine
reads as "no scope restriction" — so the owner bit (`deployment_owner` →
site wildcard in `authorization/resolve.rs`) passed every `require`. Now:

- `Some(scope)` whenever the credential restricts **anything**: plain
  scopes narrower than `libredev:all` (checked through
  `canonical_scope`, so aliases still count as full), and/or a resource
  allow-list. `allow` mirrors the scope names through `scope_pair`
  (unknown names → no pair → fail closed), `resources` pins the allow-list,
  `any_resource` is true iff there is no allow-list.
- `None` (role authority alone) is reserved for credentials carrying
  **neither** restriction: browser sessions and full-scope owner PATs
  (`libredev:all`, no allow-list). This preserves the intended full-scope
  owner posture byte-for-byte.
- Empty-scope human PATs now fail closed (empty `allow` grants nothing),
  matching the machine-principal rule the sharing/templates/connection-log
  lanes already assert.
- Non-PAT kinds (sessions, OAuth app tokens, provisioner keys) keep the
  legacy behavior (intersect only via allow-list) to bound the blast
  radius; service accounts (`login_type == None`) keep
  `service_account_authorization_scope()`, which now shares the same
  private derivation (`derived_authorization_scope`) and therefore agrees
  with the PAT path.
- The derived scope's log name changed `pat-allowlist:<id>` → `pat:<id>`
  (nothing asserted on the string; grep-verified).

`AuthContext::authorization_scope()` (`authn/middleware.rs`) passes this
through unchanged; every existing attachment point (`authorization/guard.rs`,
`authorization/api.rs`, `workspaces/mod.rs`, `templates/*`, `apps/handlers.rs`,
`custom_roles/policy.rs`, `workspaces/scheduling.rs`, terminal/ssh/portforward)
inherits the fix without edits. Sites that test
`authorization_scope().is_some_and(|s| !s.any_resource)` ("allow-list-pinned")
keep their exact semantics: a plain-scope PAT derives `any_resource: true`.

### 2. `authorization/model.rs` — allow-lists now constrain id-less checks

`Scope::permits` previously answered the `id == None` (type-set) question on
the action side alone, so a `libredev:all` + `resource:<uuid>` token passed
"create/list any row of this type" checks. Now `None => self.any_resource`:
a concrete-id allow-list never covers a pure type-set question. The new
`Resource::scope_address()` (row id, else the pinned organization, else
`None`) gives the engine an address so collection/mint checks *inside* an
allow-listed organization are covered when that organization is listed, and
`authorization/engine.rs::intersect_scope` evaluates through it. This is
exactly the boundary the provisioners lane had already hand-enforced and
documented as intent (`provisioner_keys_api_pg.rs` org-pinned PAT tests pass
unchanged).

Also adds the advertised-but-missing self-service action variants:
`Action::ReadPersonal` / `Action::UpdatePersonal` with wire spellings
`read_personal` / `update_personal` (matching `libredev-types::RbacAction`
and `enum_wire_values.rs`). `FromStr`/`as_str`/`Action::ALL` extend
automatically, so custom-role parsing (`custom_roles/model.rs`,
`custom_roles/policy.rs`) accepts and round-trips the new verbs with no
custom-roles edits. The notify/webpush/git_ssh/inbox lanes carry
`SHARED-CORE HANDOFF` comments waiting for exactly these variants; their
self-service route switch-overs are **not** in this lane.

### 3. Coarse scope gates on the two un-gated admin surfaces

Following the house pattern (`firewall`, `sharing_policy`,
`appearance` require a catalog name alongside the RBAC check):

- `users/orgs_handlers.rs` — `create_organization`, `update_organization`,
  `delete_organization` now `auth.require_scope("organization:manage")`
  before the engine check. A read-only owner PAT, a generic `update` PAT,
  and an empty PAT are refused with 403 before roles are consulted;
  sessions (`libredev:all`) and full-scope owner PATs pass.
- `oauth2/settings.rs` — `put_settings` now
  `auth.require_scope("deployment:update")`, mirroring its own
  `(deployment, update)` RBAC check and making that catalog name enforced.

New mintable catalog entries in `authn/store.rs` (`MINTABLE_SCOPES` +
`scope_pair` + constants): `organization:manage` → `(organization, *)`,
`read_personal` → `(*, read_personal)`, `update_personal` →
`(*, update_personal)`. `read_personal`/`update_personal` are listed in
`DOCUMENTED_PRE_PROVISIONED` (no enforcing literal until the self-service
lane switches over); `organization:manage` is enforced by the new literals,
so it needed no list entry, and the scope-contract scanner's
required-scope sanity list now includes it.

### 4. Tests

- `authn/store.rs`: `unrestricted_credentials_carry_no_authorization_scope`
  (session/full-scope-PAT/legacy non-PAT → `None`);
  `pat_plain_scopes_centralize_the_action_intersection` (read-only,
  empty, personal-write, org-manage matrices);
  `wildcard_scopes_cover_both_resources_allow_lists_pin_one` (A-vs-B pinning);
  updated the deployment pseudo-resource test: an allow-list-pinned
  credential no longer answers the ID-less `deployment` type-set question
  (the scheduling lane's own `any_resource` gate stays in front).
- `authorization/model.rs`: id-less pinning semantics, `scope_address`
  precedence, personal-action parse/round-trip/distinctness.
- `authorization/engine.rs`: `allowlist_addresses_rows_orgs_and_type_sets_exactly`
  (row-pinned vs org-pinned vs unpinned across row/org/type-set addresses),
  plus the three personal-floor tests listed under §5. The address test
  initially failed with `not_permitted` vs `scope_denied` — the hand-built
  fixture only allowed `Level::Org` in the primary org, so out-of-org
  checks were RBAC-denied before scope intersection could answer. Fixed by
  granting the stranger org too so the scope decision dominates; the
  containment assertions themselves are unchanged.
- `tests/orgs_groups.rs` — `og_06_org_administration_intersects_owner_pat_scopes`:
  read-only / generic-`update` / empty owner PATs denied create+update+delete
  (reads still work), `organization:manage` owner PAT succeeds end to end,
  full-scope owner PAT and session succeed.
- `tests/oauth2_provider_settings_pg.rs` —
  `provider_settings_gate_intersects_owner_pat_scopes`: read-only and empty
  owner PATs denied the settings flip, `deployment:update` PAT and full
  owner PAT write.

### 5. Self-service personal floor (`authorization/resolve.rs`) — personal-lane prerequisite

The personal/notifications lane (`reports/personal-notifications-audit-lane.md`)
could not swap its interim coarse `read`/`update` gates to the narrow
personal literals because (a) the scope-contract honesty assertion would
fire the moment a handler enforces `read_personal`/`update_personal`, and
(b) ordinary members have no seeded personal grants, so engine-evaluating
the personal verbs would have locked them out of their own Git SSH keys,
preferences, and Web Push subscriptions. Both prerequisites are cleared:

- **Contract transition (completed)**: during the switch the two names
  rode a `DOCUMENTED_SWITCHOVER` tolerance in `authn/scope_contract.rs` —
  contract-legal before and after enforcement, so the personal lane's gate
  swap could never break this lane's test. The personal lane has now
  enforced both literals at all ten sites
  (`reports/personal-notifications-audit-lane.md`), so the tolerance and
  its two entries have been RETIRED: the scanner inventories
  `read_personal`/`update_personal` and the contract is back to the plain
  "enforced or documented pre-provisioned" rule.
- **`resolve::personal_self_service_floor()`**: `Authz::resolve_user`
  (the single funnel behind `Authorizer::from_context`, `check_user`, and
  the authorization API) now extends every resolution with User-level
  Allows for `read_personal`/`update_personal` on
  `PERSONAL_SELF_SERVICE_RESOURCES` = `user`, `notification_preference`,
  `webpush_subscription`. Engine semantics keep it narrow by
  construction: `Level::User` fires only when the resource names the
  actor as owner (cross-user = `no grant`); the personal verbs are
  distinct actions, so ordinary `read`/`update`/`delete` admin checks are
  not widened; the level ladder and same-level deny precedence keep any
  explicit Site/Org/OrgMember/User deny above it; and the engine still
  intersects every allow with the credential's token scope (empty PAT
  fails closed, a `read`-only PAT never reaches `update_personal`,
  full-scope credentials ride free, and an allow-listed credential must
  list the addressed row id). Deployment administration and other users'
  resources are untouched.
- **Tests** (`authorization/engine.rs`):
  `personal_floor_allows_the_owner_and_only_the_owner` (member/self vs
  cross-user vs owner-less resources, admin-verb and site boundaries),
  `personal_floor_yields_to_explicit_denies` (Site/Org/User-level denies),
  `personal_floor_still_intersects_pat_scopes` (read-only, personal-name,
  empty, full-scope, and pinned-allow-list tiers).

### Transition recipe for the personal-route owner (completed 2026-12-23)

> Status: the personal lane executed steps 1–2 at all ten gate sites and
> its suites pin the tier matrix (`reports/personal-notifications-audit-lane.md`).
> Step 4 is done here: the tolerance entries are retired. Step 3's
> guidance stands for any future allow-listed self-service checks.

The switch is now safe and entirely inside the personal lane's files
(`git_ssh.rs`, `notify/handlers.rs`, `webpush/routes.rs`,
`backfill/notifications.rs`):

1. Swap the gate literals: `require_scope("read")` →
   `require_scope("read_personal")`, `require_scope("update")` →
   `require_scope("update_personal")`. The contract tolerates both states.
2. Move each owner-match fast-path onto the engine verb, e.g. self
   requests become
   `authz.require(Action::ReadPersonal, &Resource::new(TYPE).with_owner(auth.user.id))`
   — **the resource must carry `.with_owner(self)`** (the `Level::User`
   floor fires on the owner field, not the id; `git_ssh.rs`'s
   `with_id(target)` shape needs the owner attached). Foreign targets
   keep their existing ordinary-verb resource RBAC.
3. Note for allow-listed PATs: an unaddressed owner-only resource (no
   `with_id`) answers the id-less question, so an allow-list-pinned
   credential fails closed on self-service unless the check addresses a
   concrete row id present in the list (e.g. attach `with_id(row)` where
   a row id exists). Full-scope sessions and unpinned personal-name PATs
   are unaffected.
4. After CI shows the literals enforced, delete the corresponding
   `DOCUMENTED_SWITCHOVER` entries (this lane owns
   `authn/scope_contract.rs`; ping the shared-core lane or remove them —
   the suite stays green either way).
5. Credential-tier expectations after the swap: full session /
   `libredev:all` PAT — everything; `read_personal` PAT — personal reads
   only; `update_personal` PAT — personal mutations only (both need the
   matching literal and scope pair); `read`/`update` generic PATs — no
   personal surface (they carry neither name); empty PAT — nothing;
   admin routes (pause/template-method/test) keep `deployment:update`.

The personal lane's own route-level coverage (member self vs cross-user,
read-only/empty/full tiers on the real routes) belongs to its suites
(`notify_pg`, `git_ssh_pg`, `webpush_routes`); this lane pins the engine
matrix and the contract transition. `users_handlers` personal surfaces
(e.g. `/users/me` profile) were not touched; the `(user,
update_personal)` floor pair is available when they switch over.

## Shared semantics for other lanes (contract)

- `authorization_scope()` returns `Some` for *any* restricting credential.
  Keep testing "allow-list-pinned" via `!scope.any_resource`, never via
  `is_some()`; treat empty `allow` as deny-all.
- Engine-side address (`Resource::scope_address()` = row id, else pinned
  organization, else the id-less type-set question): `Some(row id)` →
  allow-list must contain the row (or be unpinned); `Some(org)` (a check
  pinned to an organization, e.g. collection checks or row checks routed
  through an organization-level resource) → allow-list must contain the
  org — a listed org is the pinning model's organization-wide grant and
  never unlocks a specific foreign row id; `None` (pure type-set /
  ID-less pseudo-resource) → only unpinned scopes pass. Consequence for
  handlers: a check about a CONCRETE row must attach `with_id(row)` to
  the RBAC resource (workspace/connection shape) or row-pinned
  credentials correctly answer the organization question and deny.
  Handler-side pseudo-resource sites keep their explicit `any_resource`
  checks.
- `read_personal`/`update_personal` are available now: mintable scope
  names (`(*, read_personal)` / `(*, update_personal)` pairs plus the
  self-service owner floor in `resolve.rs`), parser/catalog support in
  `Action`, and custom-role pass-through. Self-service lanes evaluate the
  engine action on the concrete owner-attached resource and swap their
  `require_scope` literal per the recipe above, retiring the
  `DOCUMENTED_SWITCHOVER` entries once enforced.
- New mintable names (`organization:manage`, `read_personal`,
  `update_personal`) appear in the advertised catalog
  (`GET` scope catalog + RFC 9728 `scopes_supported` derive from
  `MINTABLE_SCOPES`); client surfaces were not edited.

## Collateral edits and other-lane collisions

Minimal edits outside this lane's ownership, all compile-unblocking or
contract-forced (no other-lane semantics changed):

- `workspaces/store.rs`: removed a stray duplicate `}` (other-lane WIP
  compile blocker).
- `users/custom_roles/policy.rs`: fixed a borrow-after-move in the
  `pat_scope` test helper (other-lane WIP compile blocker).
- `templates/handlers.rs` (`require_file_create`): the id-less creator-floor
  engine check no longer attaches `authorization_scope()` — the
  `template:manage` upload alias maps to `(template, *)`, which the
  action-side intersection vetoed against the `file:*` floor check. The
  coarse `require_scope` name checks and the explicit handler-side
  allow-list denial remain, so restricted uploads are still gated.
- `authn/store.rs` (`scope_pairs`): `template:manage` additionally maps the
  companion pair `(file, read)` — the upload → create-version flow reads
  back its just-uploaded file row before any template links it. Reads of
  OTHER users' files stay gated by role grants and file ACLs; the
  companion grants no file writes.

**Collision resolved — provisioners lane (2026-12-23):**
`tests/provisioner_keys_api_pg.rs::provisioner_key_owner_pat_requires_action_and_resource_scope`
(~line 971): a row-pinned owner PAT (`read`, allow-list `[key_id]`) reads
its own key expecting 200, got 404. Root cause:
`src/provisioners/keys.rs::key_decision` evaluated the row check through
`key_org_resource(organization_id)` — with no row id on the RBAC resource
the engine answered the ORGANIZATION-addressed question, and a row-pinned
credential (which does not list the org) correctly failed closed. Before
this audit the loose id-less arm let it through — precisely the hole the
audit closed. The provisioners lane applied the recommended fix (attach
`.with_id(key_id)` on the row path, mirroring the connection-scope
surface); the suite now passes end to end.

**Observed transient other-lane breakage (untouched by this lane):**
`libredev_mesh::ws::encode_session_nonce` references in
`apps/proxy.rs`/`terminal_auth/authorizer.rs` require
`-F libredev-mesh/ws` on narrowed cargo invocations (workspace-wide
feature unification keeps `cargo check --workspace` green); mid-session
`coder_agents/mod.rs` declared `mod memory;` before `memory.rs` landed.
`backfill::insights::deployment::tests::latest_build_status...` failed
mid-session (pure data projection, unrelated to authorization) and passes
after that lane's own update.

## Verification

Final sweep (shared tree, other lanes' WIP included, `-F
libredev-mesh/ws` on narrowed invocations):

- `cargo test -p libredev-server --lib -F libredev-mesh/ws`: **801 passed,
  0 failed** — includes `authorization::` 21/21 (address containment,
  personal-floor matrix) and `authn::` 67/67.
- Scope contract after retiring the `DOCUMENTED_SWITCHOVER` tolerance:
  `scope_contract` 4/4 in normal mode AND with `SCOPE_CONTRACT_DEBUG=1` —
  the scanner inventories both personal literals at the personal lane's
  ten enforced sites, so the names pass the plain
  "enforced-or-pre-provisioned" rule with no tolerance.
- `cargo fmt --all -- --check`: fully clean (the `resolve.rs:285` diff the
  inbox lane flagged was this lane's floor edit; resolved).
- `rustfmt --edition 2024 --check` on all owned files: clean;
  `git diff --check` on owned paths: clean.
- Integration suites (PG via `TestPg::start_or_skip`):
  `orgs_groups` 25/25 (incl. new `og_06` PAT-matrix test),
  `oauth2_provider_settings_pg` 9/9 (incl. new PAT-gate test),
  `authorization` 7/7, `authn_regression` 14/14,
  `provisioner_keys_api_pg` 5/5 (after that lane's row-addressing fix),
  `connection_scope_pat_pg` 4/4, `service_accounts_pg` 3/3,
  `sharing_pg` 13/13, `templates_version_resources_pg` 2/2,
  `workspace_authz_pg` 13/13, `notify_pg` 9/9, `git_ssh_pg` 2/2,
  `webpush_routes` 5/5.

Central integration can proceed: no owned file is red, the scope contract
is back to its strict form, and the only cross-lane follow-ups (provisioner
`.with_id` row addressing, personal literal switch-over) are already
landed and green.

# Quota owner-PAT authorization fix (CRITICAL audit)

## Root cause

The quota HTTP surface short-circuited the authorization engine for the
coarse deployment-owner bit, bypassing the credential ceiling that
`guard::Authorizer::from_context` installs (`resolved.actor.scope =
auth.authorization_scope()`). The engine therefore never intersected the
owner's site-wide `*/*` grants with the presented credential's plain token
scopes or `resource:<uuid>` allow-list:

- `require_org_read` (org-policy listing and every foreign-target per-user
  quota read) returned `Ok(())` immediately on `authz.is_deployment_owner()`;
- `put_organization_policy` wrapped its `Action::Update` check in
  `if !authz.is_deployment_owner()`, so a **deployment-owner PAT with an
  empty scope list, a `read`-only scope list, or an allow-list pinned to a
  different organization could still list, read, and mutate quota policies in
  any organization** — quota mutation without effective authorization.

## Enforcement model

Both funnels are now unconditional engine evaluations; the owner bit decides
nothing on its own. Owned changes are limited to:

- `crates/libredev-server/src/quotas/mod.rs`
- the directly related `crates/libredev-server/tests/quota_pg.rs` coverage
- this report

### Exact read/write decisions

| Route | Gate order (first failure wins) | Wire on refusal |
|---|---|---|
| `GET /organizations/{organization}/quotas` | 1. `organization_exists` → 404 (existence hiding, pre-gate) 2. coarse scope gate: `auth.require_scope("read")` or `auth.require_scope("organization:manage")` (the management authority that owns allowance writes may read the budgets it administers; the engine below still decides) 3. `authz.require(Action::Read, Resource(organization, id=org, in_org=org))` | 403 generic |
| `PUT /organizations/{organization}/quotas` | 1. `organization_exists` → 404 2. `auth.require_scope("organization:manage")` coarse scope gate (organization-management parity with `users/orgs_handlers.rs`: quota budgets are organization administration) 3. `authz.require(Action::Update, Resource(organization, id=org, in_org=org))` 4. payload validation → 400 5. `is_member(owner)` → 404 (member existence hidden, post-authorization) | 403 generic / 400 / 404 |
| `GET /users/{user}/quota`, `GET /users/{user}/workspace-quota` | 1. `auth.require_scope("read")` (unchanged) 2. `organization_id` required → 400 3. `resolve_user` → 404 4a. **self target**: membership only (intentional self-service posture — never a second organization authorization, so ordinary members keep reaching their own budget) 4b. **foreign target**: `organization_exists` → 404, then `authz.require(Action::Read, ...)` as above | 403 generic / 404 |

Resource addressing follows the shared contract: `Resource::scope_address()`
resolves to the organization id, so a `resource:<org-uuid>` allow-list entry
answers the organization-addressed read/update question for exactly that
organization, and row-pinned or foreign-pinned credentials fail closed
(`scope_denied`). Sessions and unpinned `libredev:all` credentials carry
`authorization_scope() == None` and ride free on role authority alone — the
documented full-scope owner / `libredev:all` posture.

Resulting posture for deployment-owner credentials (engine intersection of
the site-wide `*/*` grant with the credential):

| Owner credential | Read (any org) | Read (pinned org / other org) | Mutate |
|---|---|---|---|
| browser session / `libredev:all` PAT, no allow-list | allow | — | allow (both coarse gates pass, scope `None`) |
| `read` PAT | allow (pair `*/read`) | — | deny (coarse gate, then engine action side) |
| `organization:manage` PAT | allow on the organization quota listing (coarse alternative arm + pair `organization/*`); the per-user quota reads stay plain-`read`-scoped and deny it | — | allow at engine; organization scope still decided by RBAC |
| empty-scope PAT | deny | — | deny (coarse gates; engine empty allow-list would deny too) |
| `libredev:all` PAT pinned `resource:<orgA>` | — | org A allow / org B `scope_denied` | org A allow / org B `scope_denied` |

The listing's `organization:manage` alternative arm widens only the
credential-name side for quota-management tokens: it never helps a plain
member (the engine still requires the organization `Read` role decision, so
an `organization:manage` PAT whose role lacks it is 403), and it accepts
nothing the PUT lane does not already accept as management authority.

Preserved semantics: organization isolation (listings are per-organization;
the known-org asymmetry keeps org-level role grants from voting outside
their organization), existence hiding (unknown organization → 404 before
every gate; non-member target → 404 after authorization), quota units v2
semantics (single-family writes, group sums, fences) untouched, and
**audit-on-success only** — every refusal path returns before
`record_audit`, so denials never write `quota_allowance_updated` rows.

## What was deliberately NOT changed

- Authorization guard/model/engine/resolve, `authn` core, migrations,
  generated files, the OpenAPI surface, Rust client endpoints, and Svelte:
  no projection defect was found or proven; the wire surface is unchanged
  (same routes, same status codes, same bodies).
- The self-quota membership path (`target == auth.user.id`): membership plus
  the coarse `read` token-scope gate, exactly as designed for self-service.
- `quotas/enforce.rs`: transactional admission settles on already-decided
  requests.

## Regression coverage

`crates/libredev-server/tests/quota_pg.rs` (real Postgres, real PATs minted
through the auth store with canonical `resource:<uuid>` entries):

- New `owner_pat_quota_matrix_caps_scopes_allowlists_and_organizations` —
  two organizations, seeded rows on both sides, and an owner holding four
  credentials. Proves: empty-scope PAT denied on list/foreign-read/self-read/
  workspace-read/mutate in **both** organizations with zero audit rows and
  zero stored rows; read-only PAT reads both orgs (per-org isolation of the
  listing) but mutates neither; `libredev:all` PAT pinned to org A reads and
  mutates A (audit row carries org A) and is refused in org B — including a
  PUT whose target owner **is** a member of B, so the 403 can only come from
  the allow-list ceiling — with no stored row and no audit row for B, while
  its own-budget read in B stays membership-allowed; unpinned
  `libredev:all` owner PAT keeps full owner posture in both orgs (one audit
  per successful write); unknown organization → 404 for every credential on
  GET and PUT.
- New `delegated_quota_role_stays_inside_the_granting_organization` —
  org-A `organization` read+update role for a member who is also a plain
  member of org B: session reaches A end to end, org B list/read/mutate are
  403 (grant question, not membership), an `organization:manage` PAT passes
  the listing's management arm and mutates inside A while the role engine
  refuses it everywhere in B, a `read` PAT never mutates, B's seeded row is
  byte-stable across every refusal, exactly the two successful writes
  audited, unknown organization 404.
- Retained regressions: `credit_policy_api_keeps_legacy_units_independent`
  (ungranted member 403, delegated-role session writes both unit families,
  validation 400s) and the self-service reads used by every other test in
  the file.

## Verification — STILL REQUIRED (not executed)

No build, check, format, or test command has been executed for this lane's
final state; the working tree carries concurrent lanes and this lane is
edit-only. The following must be run before this fix is considered landed:

- `cargo test -p libredev-server --test quota_pg` (real Postgres) — the two
  two-organization authorization tests plus the retained quota regressions.
- `cargo check -p libredev-server --tests`.
- `cargo fmt -p libredev-server -- --check` (or `rustfmt --check` on the
  owned files only, to avoid other lanes' known drift).
- `cargo test -p libredev-server --lib authn::scope_contract` — the widened
  listing gate uses only catalog literals (`"read"`,
  `"organization:manage"`) at ordinary `require_scope` call sites, so the
  scope-contract scan is expected to stay green.

Note on working-tree formatting: this crate's working tree is edited by
concurrent lanes, and the crate-wide `cargo fmt --check` is known to report
drift in other lanes' files. This lane formats only its owned files
(`quotas/mod.rs`, `tests/quota_pg.rs`) and deliberately does not reformat
foreign files. No file outside `quotas/mod.rs`, `tests/quota_pg.rs`, and
this report received any semantic edit from this lane.

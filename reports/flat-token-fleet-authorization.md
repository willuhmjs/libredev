# Flat `/tokens/{id}` fleet authorization fix (user-A-pinned owners vs user B)

## Root cause

The three flat credential routes (`GET /tokens/{id}`, `DELETE /tokens/{id}`,
`POST /tokens/{id}/expire`) addressed no owner in the path, and their
ownership gate `owned_token` required only the coarse `token:manage`
credential scope plus one shortcut: when the caller held the coarse
`Role::Owner` bit, **any** token id passed — no `Authorizer`, no
`authorization_scope()` intersection, no fleet RBAC at all. A deployment
owner's PAT pinned to a single user (`libredev:all` scoped,
`allowed_resources = [<user-A-uuid>]`, a credential minted for delegated
single-principal administration) could therefore inspect, expire, and revoke
any other user's PATs, browser sessions, OAuth-app tokens, and provisioner
credentials. This is the same class of defect the quota
(`reports/quota-owner-pat-authorization.md`) and provisioner-key
(`reports/provisioner-key-pat-authorization.md`) lanes closed elsewhere:
the coarse owner bit short-circuiting the engine instead of riding through
it.

## The fix

`owned_token` is gone. The flat handlers now share
`authorized_flat_token` (`crates/libredev-server/src/authn/handlers.rs`),
which:

1. **loads the credential row first** — an unknown id is a uniform 404 for
   every caller before any authorization decision is made;
2. **authorizes through the existing fleet path** — `authorize_fleet` with
   the token's **actual `user_id`** and the operation's verb, exactly the
   gate the `{user}`-addressed `/users/{user}/tokens…` surface uses;
3. **addresses the OWNER UUID as the fleet resource**
   (`Resource::new(resources::API_TOKEN).with_id(owner)`) — token ids are
   12-character base62 strings, not UUIDs, so the `api_token` row pin is the
   owner, the same address the fleet surface answers;
4. **hides foreign denials as 404** — a `FORBIDDEN` denial on a row whose
   owner is not the caller collapses to 404 (the flat path must never
   confirm a credential the caller cannot manage; the pre-fix gate hid
   foreign tokens for everyone but Owners, and the fix keeps that shape
   rather than trading it for a leakier 403). The `{user}`-addressed fleet
   routes keep the canonical 403 because the caller already named the owner
   there.

`Authorizer::from_context` inside `authorize_fleet` attaches the calling
credential's `authorization_scope()` to the actor, so the engine evaluates
roles ∩ credential on every check: roles (the site-wide Owner wildcard) can
no longer outrun the `resource:<uuid>` allow-list.

### Exact per-route decisions (gate order, first failure wins)

| Route | Gates | Wire on refusal |
|---|---|---|
| `GET /tokens/{id}` | 1. `require_scope("token:manage")` 2. `find_token_by_id` → 404 unknown 3. `authorize_fleet(Read)` on `api_token` id=owner UUID | 403 own-row / 404 foreign |
| `POST /tokens/{id}/expire` | same, verb **Update** (a lifecycle change to a live credential, not a removal) | same |
| `DELETE /tokens/{id}` | same, verb **Delete** | same |

Resulting posture (engine intersection of the site `*/*` Owner grant with
the credential scope; `scope_denied` under the pin):

| Caller credential | Own row | Pinned owner A's row | User B's row (any kind) |
|---|---|---|---|
| browser session / unpinned `libredev:all` PAT (`scope == None`) | allow | allow | allow (break-glass) |
| `libredev:all` PAT pinned `resource:<A>` | allow (self path) | allow (addressed id) | **404** (engine deny → foreign hide) |
| member `token:manage` PAT | allow (self path) | — | 404 |
| member session, no grants | — | — | 404 |

Kind is never the axis: PAT, session, `oauth_app`, and provisioner
credentials are all `api_token`-addressed by owner and refuse identically.

## Deliberate self-service exception (documented + tested)

The flat surface keeps its own-row short-circuit inside `authorize_fleet`
(human self-service returns `Ok(())` before the engine runs) instead of
migrating to the `read_personal`/`update_personal` engine floor:

- the token surface predates the personal-verb lanes and gates itself
  through its dedicated `token:manage` credential scope, which every flat
  handler requires before the fleet gate; that scope, not the personal
  verbs, is what the OpenAPI surface, the Rust client endpoints, the CLI,
  and the web all encode for these routes — switching verbs here would be
  an OpenAPI/client-visible change, which this lane does not own;
- the exception is owner-scoped by construction (the short-circuit fires
  only when `token.user_id == auth.user.id`, and `api_token` is absent from
  `PERSONAL_SELF_SERVICE_RESOURCES`, so there is nothing to intersect away);
  the `allowed_resources` pin names *owner-attached* resources — a pinned
  credential reaching the pinned user's rows is the engine path, not the
  exception, and the self path is pinned-id-independent by design;
- reachability of the own-row 403 (engine denial on one's own row) stays
  confined to service-account principals, whose machine path always builds
  the authorizer.

`members_self_service_their_own_credentials_across_kinds` pins the
exception down: a `token:manage` PAT inspects/expires/revokes its owner's
PAT, session, and OAuth-app credentials, cannot reach user A's row (404),
and its own revocation takes effect immediately (401 on the next call).

## Coordination with the retention owner (NO retention files edited)

Active expired-key retention owner: `audit/retention.rs::ExpiredKeyPurger`
+ `authn/pg_store.rs::purge_expired_keys_tx`, documented in
`reports/account-activity-retention-lane.md`. This lane changed **no
retention file and no retention semantics**. Contract, verified unchanged
and asserted by the new tests:

- `POST /tokens/{id}/expire` keeps calling the shared soft `revoke_token`
  (sets `revoked_at`). It is **not** a delete: the soft-revoked row remains
  the revoke audit anchor that the expired-key sweep excludes from hard
  deletion forever (`revoked_at IS NULL` is the sweep's predicate), and the
  row stays inspectable through `GET /tokens/{id}` with `revoked_at`
  stamped (`full_scope_owner_credentials_break_glass_over_every_credential_kind`
  asserts this posture).
- Choosing **Update** as the expire verb is an authorization-side decision
  only; it changes no stored state versus what `owned_token` left behind on
  success paths, so the retention sweep's inputs are byte-identical.
- If the retention lane ever wants distinct `expired` vs `revoked`
  semantics (e.g. its own column or sweep behavior), that is a follow-up on
  **their** side; this lane deliberately did not invent a second state to
  avoid churning the sweep's predicate.

## Owned / untouched

Owned by this lane: the flat-route portion of
`crates/libredev-server/src/authn/handlers.rs` (`get_token`,
`delete_token`, `expire_token`, `authorized_flat_token` and their docs),
the directly related test file
`crates/libredev-server/tests/flat_token_fleet_pg.rs`, and this report.

Not touched (verified by inspection, not by edit): authorization
guard/model/engine/resolve, `authn` core (`store.rs`, `service.rs`,
`middleware.rs`, `tokens.rs`), the `{user}`-addressed fleet routes and
`token_page`, `users::require_principal_action`, retention files
(`audit/retention.rs`, `authn/pg_store.rs`, `scheduler/dormancy.rs`),
migrations, generated files, the OpenAPI surface (`xtask/surface.rs` route
entries are unchanged), Rust client endpoints, CLI, and Svelte. The
`token:manage` literal stays covered by `authn::scope_contract`. No wire
shape changed: same routes, same status codes (403 own-row denials kept,
404 unknown/foreign), same bodies.

## Regression coverage — written, NOT executed

`crates/libredev-server/tests/flat_token_fleet_pg.rs` (real Postgres via
`TestPg` + bundled migrations; authorizer resolves grants from the database;
in-memory credential store behind the real auth router; A/B matrix: owner +
user A + user B + stranger C):

- `unknown_flat_token_ids_answer_404_for_every_caller` — unknown ids 404 on
  all three verbs for the session, break-glass PAT, pinned PAT, and member
  self PAT.
- `owner_pinned_to_user_a_cannot_touch_user_b_credentials_of_any_kind` —
  the regression: a `libredev:all` owner PAT pinned to user A gets 404 (not
  403, not 200) inspecting/expiring/revoking user B's PAT, session,
  OAuth-app, and provisioner credentials; every refused row stays live;
  the same rows stay visible to the unpinned owner session (control: the
  denial answers the pin, not fixture plumbing).
- `pinned_owner_still_reaches_the_pinned_user_credentials` — positive
  control: the pin's Read/Update/Delete all pass on user A's rows (the
  owner UUID is the addressed id).
- `full_scope_owner_credentials_break_glass_over_every_credential_kind` —
  unpinned session and full-scope PAT reach every kind (GET all four,
  expire oauth_app, revoke provisioner); revoked rows remain readable with
  the `revoked_at` stamp (the retention anchor).
- `members_self_service_their_own_credentials_across_kinds` — the
  documented self-service exception, foreign rows 404, self-revocation
  kills the bearer (401).
- `stranger_member_foreign_access_collapses_to_404` — a grant-less member's
  engine denial hides as 404 across all kinds and verbs; victim rows
  untouched.

## Verification (still required — this lane executed no builds or tests)

- `cargo test -p libredev-server --test flat_token_fleet_pg` (Postgres
  fixture-gated: skips without a database).
- `cargo check -p libredev-server --tests` and `rustfmt --check` on the two
  owned files (`authn/handlers.rs`, `tests/flat_token_fleet_pg.rs`); the
  crate working tree is concurrently edited by other lanes, so do not
  reformat foreign files.

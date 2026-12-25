# Group-membership organization boundary (server-side)

## Summary

`PUT /api/v1/groups/{group}/members` authorized the group update and then
validated the requested ids only against the global live-user set
(`users/store.rs` `require_live_users`). Live users with **no
`organization_members` row in the group's organization** could therefore be
inserted into any organization's group, and `GET /groups/{group}/members`
plus the replacement response projected their **full profiles**. The Svelte
settings page had a client-side `userBelongsToOrganization` courtesy check
that any direct API/SDK/CLI caller trivially bypasses.

This lane adds the server-side tenant boundary: the replacement validates
the **entire intended final member set** against the group organization's
live membership, inside the same PostgreSQL transaction as the writes,
before any delete/insert/audit/outbox effect. This mirrors the enterprise
reference behavior (coder `enterprise/coderd/groups.go:179-208` loads target
users through `OrganizationMembers(group.OrganizationID, user)` and refuses
non-members before mutation); the implementation is independent.

Explicitly **not** an ACL story: `authorization/engine.rs` independently
requires organization membership for org-level grants and ACL shares
(`acl_fires`, engine.rs:176-190), and that check is untouched and unweakened.
A cross-org `group_members` row never granted anything at decision time. The
defect fixed here is tenant/membership integrity, cross-tenant profile
disclosure through the member reads, and pre-positioned relationships
(outsider rows silently becoming grants if the user later joins the org).

## Files owned / changed

- `crates/libredev-server/src/users/store.rs`
  - NEW `lock_group_organization(conn, group_id)`: `SELECT organization_id
    FROM groups WHERE id = $1 AND deleted_at IS NULL FOR UPDATE`; returns 404
    on a missing/soft-deleted row (existence hiding unchanged).
  - NEW `require_organization_member_ids(conn, organization_id, user_ids)`:
    compares the **distinct** requested ids against the eligible rows —
    live users (`deleted_at IS NULL`, the pre-existing live rule) joined on
    `organization_members` for the target organization — and refuses with
    the existing-shaped `users` validation error. Eligible
    `organization_members` **and** `users` rows are locked `FOR SHARE`
    inside the transaction, so concurrent membership revocation or user
    deletion queues instead of racing between the check and the writes.
  - REPLACED `group_member_ids` with `group_member_ids_in_organization(pool,
    group_id, organization_id)`: member reads join
    `organization_members` for the group's org (plus the pre-existing live-
    user join). Legacy cross-org rows are filtered out of reads.
  - `require_live_users` unchanged (global gate, still shared); doc now
    records the complementing in-transaction check.
  - `replace_group_members` unchanged SQL; doc records that eligibility is
    validated by the caller first, and that removal by omission (including
    legacy outsiders) is intentional.
- `crates/libredev-server/src/users/groups_handlers.rs`
  - `replace_members`: after `db.begin()`, the transaction now runs
    `lock_group_organization` (serializing concurrent replacements and
    re-deriving the organization from the authoritative locked row) and
    `require_organization_member_ids` **before** `replace_group_members`,
    the audit event, and the outbox enqueue. A refusal returns out of the
    handler and the never-written transaction rolls back.
  - `get_members` and the `replace_members` response project through
    `group_member_ids_in_organization`.
  - RBAC/PAT gates (`authz.require` on the group resource),
    `require_live_users`, group payload/audit construction, success response
    shape, and `invalidate_role_cache` semantics are unchanged.
- `crates/libredev-server/tests/orgs_groups.rs` — OG-03 updated (below).
- `crates/libredev-server/tests/group_membership_organization_pg.rs` — NEW
  focused real-PostgreSQL suite GM-01 … GM-06.

Not touched (gate ownership / lane rules): `authorization/` engine/core,
generated files and OpenAPI surface/inventory, `boot.rs`, `libredev-config`,
migrations, gate-75 CLI/client files, gate-76 Svelte files, gate-77
workspaces files.

## Transaction protocol (replacement)

1. Pre-transaction (unchanged): scope read + `authz.require(update, group)`
   (RBAC and PAT ceilings intact, existence hiding intact), then
   `require_live_users` (unknown/deleted/duplicate ids keep their exact
   pre-existing 400).
2. `BEGIN`.
3. `SELECT … FROM groups … FOR UPDATE` — one serialization point per group.
   Concurrent replacements queue; the loser re-evaluates everything below
   against the winner's committed state. Concurrent group delete/update also
   serializes; a group gone by lock time answers the same 404.
4. Eligibility check with `FOR SHARE` row locks on the
   `organization_members` and `users` rows it certifies. Any requested id
   that is not a live member of the group's organization → 400
   `VALIDATION_FAILED`, validation field `users`, and the transaction is
   dropped: zero deletes, inserts, `audit_logs` rows, or
   `audit_export_outbox` rows.
5. `replace_group_members` (whole-set semantics), audit event via
   `record_audit_tx`, `COMMIT` — the audited diff commits atomically with
   the membership rows exactly as before.

Final-set validation (not additions-only) is what keeps the cleanup
workflow open: a replacement that merely **omits** a legacy cross-org row
validates (the outsider is not in the intended set) and deletes it.

Duplicate ids: the pre-existing whole-set live-count contract already
refuses duplicates (counted live rows can never match a duplicated length);
the org check dedups before comparing so it stays consistent with that
gate. Suspended-but-live members keep being eligible — the lane's live rule
is deliberately identical to `require_live_users` (`deleted_at IS NULL`).

## Wire impact (surface review)

No wire-shape change.

- `PUT /api/v1/groups/{group}/members`
  - Same 400 envelope (`VALIDATION_FAILED`, `validations[].field ==
    "users"`) for previously-valid-but-cross-org requests. New detail
    string: `"every id must name a live member of the group's
    organization"` (the existing `"every id must name a live user"` detail
    is unchanged for the unknown/deleted/duplicate cases, which still fail
    in the earlier pre-transaction gate).
  - Success responses unchanged in shape (`{"users": [User…]}`) — except
    that they can no longer contain cross-organization rows (see reads).
- `GET /api/v1/groups/{group}/members` and the replacement response
  (**read diff**): rows that name a user without a live
  `organization_members` row for the group's organization are **filtered
  out** of `users`. Every remaining entry is byte-identical to the previous
  projection. Group delete timestamps are untouched; `members_count` on the
  group row still counts stored live-member rows (a display count, not a
  profile disclosure) and naturally converges as owners save memberships.
- No new routes, fields, status codes, or resource types; the OpenAPI
  surface/inventory is untouched.

## Legacy-read compatibility decision (handoff note)

Decision: **filter, not redact**. The response is an array of full `User`
profiles; honest redaction (placeholder objects with empty
username/email/organization_ids) would put fake values on the wire and
still leak id + membership existence, while filtering preserves the exact
existing shape and discloses nothing. The removal workflow survives
because reads and writes are consistent about what "member" means: an
administrator's next whole-set save submits the org-eligible members they
can see, so legacy outsiders are dropped as a side effect — and the final-
set rule makes the cleanup itself a plain authorized `PUT` (no migration,
no new endpoint). Tests lock this behavior in (`gm_03_*`, OG-03 legacy
block): hidden from reads, refused when named, removed when omitted.

If product later wants an explicit "N legacy memberships pending removal"
affordance, that requires a new response field — a wire-shape change that
must go through the OpenAPI surface review; it is deliberately not introduced
here.

## Test changes

- `tests/orgs_groups.rs` OG-03: the old fixture created Bob/Carol outside
  organization 2020 and **required** cross-org insertion to succeed — that
  pinned the invalid behavior. Membership rows are now seeded before the
  replacements (policy-consistent), and the security case is replaced by
  explicit coverage, not deleted: outsider refusal (no-org user), cross-org
  refusal (member of a different org), duplicate-id refusal, mixed
  valid/invalid refusal with unchanged membership, legacy-row hidden from
  the member read, refusal to re-admit the legacy outsider, and successful
  removal by omission.
- `tests/group_membership_organization_pg.rs` (new, real PostgreSQL, direct
  HTTP through a loopback server — i.e. the exact bypass of the client-side
  UI check):
  - GM-01 valid replacement success (unchanged response contract), outsider
    refusal alone/mixed/cross-org, and atomicity of refusals: unchanged
    `group_members` rows, unchanged `audit_logs` count, unchanged
    `audit_export_outbox` count; joining the organization makes the same
    id addable.
  - GM-02 duplicate ids, unknown ids, soft-deleted org member all refused
    with the `users` validation; suspended-but-live member stays eligible.
  - GM-03 legacy cross-org rows: no full-profile disclosure through GET or
    the replacement response, refused when named, removable by omission.
  - GM-04 concurrent replacements serialized on the group lock: valid-vs-
    outsider resolves to the valid set + 400; valid-vs-valid resolves to
    exactly one whole committed set, never a torn mix.
  - GM-05 store-level race proof: while a validating transaction is open, a
    concurrent `DELETE` of the certified `organization_members` row blocks
    (FOR SHARE lock) until rollback; the next check refuses.
  - GM-06 empty final set legal; deleted group and unknown group answer the
    indistinguishable 404.

## Required validation (NOT run — write-only lane)

Compilation and tests were intentionally not executed here. Required before
merge:

1. Focused real-PostgreSQL suites:
   `cargo test -p libredev-server --test group_membership_organization_pg`
   and `cargo test -p libredev-server --test orgs_groups` (plus the broader
   group/org suites that ride `users::routes()`).
2. `cargo check`, `cargo clippy`, `cargo fmt --check` across the workspace
   (the store/handler changes are additive to the users lane; the removed
   `group_member_ids` helper had no other callers).
